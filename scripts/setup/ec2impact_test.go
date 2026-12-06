package main

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	ec2AccountInfo   = "account get-account-information"
	ec2RegionsCall   = "ec2 describe-regions --all-regions --filters Name=opt-in-status,Values=opt-in-not-required,opted-in"
	ec2SnapshotsCall = "ec2 describe-snapshots --owner-ids self --restorable-by-user-ids all"
	ec2ImagesCall    = "ec2 describe-images --owners self --filters Name=is-public,Values=true"
	ec2TemplatesCall = "ec2 describe-launch-template-versions --versions $Default $Latest"
	ec2ConfigsCall   = "autoscaling describe-launch-configurations"
	ec2InstancesCall = "ec2 describe-instances --filters Name=instance-state-name,Values=running,stopped Name=metadata-options.http-tokens,Values=optional"
	ec2OtherRegion   = "us-east-1"

	ec2SecurityAccount = `{"AccountId":"222222222222","AccountName":"tabp-security","AccountState":"ACTIVE","AccountCreatedDate":"2026-01-01T00:00:00Z"}`
	ec2EmptyRegions    = `{"Regions":[]}`
	ec2NoSnapshots     = `{"Snapshots":[]}`
	ec2NoImages        = `{"Images":[]}`
	ec2NoTemplates     = `{"LaunchTemplateVersions":[]}`
	ec2NoConfigs       = `{"LaunchConfigurations":[]}`
	ec2NoReservations  = `{"Reservations":[]}`
	ec2NoDatapoints    = `{"Label":"MetadataNoToken","Datapoints":[]}`
	ec2AccessDenied    = "An error occurred (AccessDenied) when calling the DescribeSnapshots operation: User: arn:aws:sts::222222222222:assumed-role/AWSReservedSSO_tabp-read-only_0/alice is not authorized"
)

// ec2MetricCall は、instance id の MetadataNoToken の読み取り。期間は testNow から35日前までで、1時間ごとの合計。
func ec2MetricCall(id string) string {
	return "cloudwatch get-metric-statistics --namespace AWS/EC2 --metric-name MetadataNoToken --dimensions Name=InstanceId,Value=" + id +
		" --start-time 2026-10-22T00:00:00Z --end-time 2026-11-26T00:00:00Z --period 3600 --statistics Sum"
}

func ec2RegionsJSON(regions ...string) string {
	items := make([]string, len(regions))
	for i, r := range regions {
		items[i] = fmt.Sprintf(`{"Endpoint":"ec2.%s.amazonaws.com","RegionName":%q,"OptInStatus":"opt-in-not-required"}`, r, r)
	}

	return `{"Regions":[` + strings.Join(items, ",") + `]}`
}

func ec2SnapshotsJSON(ids ...string) string {
	items := make([]string, len(ids))
	for i, id := range ids {
		items[i] = fmt.Sprintf(`{"Description":"","Encrypted":false,"OwnerId":"222222222222","Progress":"100%%","SnapshotId":%q,"StartTime":"2026-01-01T00:00:00.000Z","State":"completed","VolumeId":"vol-0aaa","VolumeSize":8,"StorageTier":"standard"}`, id)
	}

	return `{"Snapshots":[` + strings.Join(items, ",") + `]}`
}

func ec2ImagesJSON(ids ...string) string {
	items := make([]string, len(ids))
	for i, id := range ids {
		items[i] = fmt.Sprintf(`{"Architecture":"x86_64","CreationDate":"2026-01-01T00:00:00.000Z","ImageId":%q,"ImageLocation":"222222222222/img","ImageType":"machine","Public":true,"OwnerId":"222222222222","State":"available","Name":"img"}`, id)
	}

	return `{"Images":[` + strings.Join(items, ",") + `]}`
}

// ec2TemplateJSON は、起動テンプレートの版の1件。tokens が空なら MetadataOptions を持たない。
func ec2TemplateJSON(id string, version int, isDefault bool, tokens string) string {
	meta := ""
	if tokens != "" {
		meta = fmt.Sprintf(`,"MetadataOptions":{"HttpTokens":%q,"HttpPutResponseHopLimit":1,"HttpEndpoint":"enabled"}`, tokens)
	}

	return fmt.Sprintf(`{"LaunchTemplateId":%q,"LaunchTemplateName":"web","VersionNumber":%d,"CreateTime":"2026-01-01T00:00:00.000Z","CreatedBy":"arn:aws:iam::222222222222:root","DefaultVersion":%t,"LaunchTemplateData":{"ImageId":"ami-0aaa","InstanceType":"t3.micro"%s}}`,
		id, version, isDefault, meta)
}

func ec2TemplatesJSON(versions ...string) string {
	return `{"LaunchTemplateVersions":[` + strings.Join(versions, ",") + `]}`
}

func ec2ConfigJSON(name, tokens string) string {
	return fmt.Sprintf(`{"LaunchConfigurationName":%q,"LaunchConfigurationARN":"arn:aws:autoscaling:ap-northeast-1:222222222222:launchConfiguration:0:launchConfigurationName/%s","ImageId":"ami-0aaa","InstanceType":"t3.micro","MetadataOptions":{"HttpTokens":%q,"HttpPutResponseHopLimit":1,"HttpEndpoint":"enabled"},"CreatedTime":"2026-01-01T00:00:00.000Z"}`,
		name, name, tokens)
}

func ec2ConfigsJSON(configs ...string) string {
	return `{"LaunchConfigurations":[` + strings.Join(configs, ",") + `]}`
}

func ec2InstanceJSON(id, state, tokens string) string {
	code := map[string]int{"running": 16, "stopped": 80}[state]

	return fmt.Sprintf(`{"InstanceId":%q,"InstanceType":"t3.micro","State":{"Code":%d,"Name":%q},"MetadataOptions":{"State":"applied","HttpTokens":%q,"HttpPutResponseHopLimit":1,"HttpEndpoint":"enabled"}}`,
		id, code, state, tokens)
}

func ec2ReservationsJSON(instances ...string) string {
	return `{"Reservations":[{"ReservationId":"r-0aaa","OwnerId":"222222222222","Groups":[],"Instances":[` + strings.Join(instances, ",") + `]}]}`
}

func ec2DatapointsJSON(sums ...float64) string {
	items := make([]string, len(sums))
	for i, s := range sums {
		items[i] = fmt.Sprintf(`{"Timestamp":"2026-11-%02dT03:00:00+00:00","Sum":%s,"Unit":"Count"}`, i+1, strconv.FormatFloat(s, 'f', -1, 64))
	}

	return `{"Label":"MetadataNoToken","Datapoints":[` + strings.Join(items, ",") + `]}`
}

// ec2ImpactCleanWorld は、region を区別しない偽物への、使えるリージョンが1つで、付けると変わるものが何も無い
// security のアカウントの応答。
func ec2ImpactCleanWorld() map[string]awsResult {
	return map[string]awsResult{
		ec2AccountInfo:   ok(ec2SecurityAccount),
		ec2RegionsCall:   ok(ec2RegionsJSON(testRegion)),
		ec2SnapshotsCall: ok(ec2NoSnapshots),
		ec2ImagesCall:    ok(ec2NoImages),
		ec2TemplatesCall: ok(ec2NoTemplates),
		ec2ConfigsCall:   ok(ec2NoConfigs),
		ec2InstancesCall: ok(ec2NoReservations),
	}
}

// regionAWS は、region を区別する aws の偽物。応答は "<region> <引数>"（--output と --region を除く）で引き、無ければ
// "* <引数>" で引く。起動は "<region> <引数>" で覚え、引けない呼び出しはテストを落とす。
type regionAWS struct {
	t         *testing.T
	mu        sync.Mutex
	responses map[string]awsResult
	calls     []string
}

func (f *regionAWS) fn() awsFunc {
	return func(args ...string) awsResult {
		f.mu.Lock()
		defer f.mu.Unlock()

		n := len(args)
		require.GreaterOrEqual(f.t, n, 4)
		require.Equal(f.t, []string{"--output", "json", "--region"}, args[n-4:n-1])

		bare := strings.Join(args[:n-4], " ")
		key := args[n-1] + " " + bare
		f.calls = append(f.calls, key)

		if r, ok := f.responses[key]; ok {
			return r
		}

		if r, ok := f.responses["* "+bare]; ok {
			return r
		}

		f.t.Errorf("想定していない aws の呼び出し: %s", key)

		return awsResult{err: exitError(f.t), stderr: "unexpected"}
	}
}

// ran は、起動した "<region> <引数>" のうち、引数が prefix で始まるものの数。
func (f *regionAWS) ran(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	n := 0

	for _, c := range f.calls {
		if _, bare, _ := strings.Cut(c, " "); strings.HasPrefix(bare, prefix) {
			n++
		}
	}

	return n
}

// ec2ImpactWorld は、security のアカウントで、regions が使え、どのリージョンにも付けると変わるものが無い世界。
func ec2ImpactWorld(t *testing.T, regions ...string) *regionAWS {
	t.Helper()

	return &regionAWS{t: t, responses: map[string]awsResult{
		testRegion + " " + ec2AccountInfo: ok(ec2SecurityAccount),
		testRegion + " " + ec2RegionsCall: ok(ec2RegionsJSON(regions...)),
		"* " + ec2SnapshotsCall:           ok(ec2NoSnapshots),
		"* " + ec2ImagesCall:              ok(ec2NoImages),
		"* " + ec2TemplatesCall:           ok(ec2NoTemplates),
		"* " + ec2ConfigsCall:             ok(ec2NoConfigs),
		"* " + ec2InstancesCall:           ok(ec2NoReservations),
	}}
}

func (f *regionAWS) client() *client {
	return &client{aws: f.fn(), region: testRegion}
}

// runEc2Impact は、policies の ec2-defaults で checkEc2Impact を起動し、出力を返す。
func runEc2Impact(t *testing.T, f *regionAWS, policies string, showIDs bool) (string, error) {
	t.Helper()

	o := ec2Options()
	o.readFile = readFiles(withFile(ec2Files(), policiesFile, policies))
	o.showIDs = showIDs

	var out bytes.Buffer

	err := checkEc2Impact(o, f.client(), &out, testOrg(t))

	return out.String(), err
}

// ec2Plan は、ec2PolicyWith の policy の ec2ImpactPlan。
func ec2Plan(t *testing.T, set map[string]string) ec2ImpactPlan {
	t.Helper()

	want, err := ec2ReadWith(t, set)
	require.NoError(t, err)

	return readEc2ImpactPlan(want)
}

func newEc2ImpactFound() ec2ImpactFound {
	return ec2ImpactFound{ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}, ec2Found{}}
}

func Test_ec2Imposes(t *testing.T) {
	t.Parallel()

	t.Run("期待値が policy の値に対応する値なら課す", func(t *testing.T) {
		t.Parallel()
		assert.True(t, ec2Imposes(ec2Want, ec2SnapshotPath, "block_all_sharing"))
		assert.True(t, ec2Imposes(ec2Want, ec2TokensPath, "required"))
	})

	t.Run("期待値が別の値なら課さない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, ec2Imposes(ec2Want, ec2SnapshotPath, "block_new_sharing"))
	})

	t.Run("期待値に無い項目は課さない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, ec2Imposes(map[string]ec2Expectation{}, ec2TokensPath, "required"))
	})

	t.Run("表の対応に無い値は課さない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, ec2Imposes(ec2Want, ec2TokensPath, "no_such_value"))
	})

	t.Run("入口が名指す path は、どれも表の項目である", func(t *testing.T) {
		t.Parallel()

		for _, p := range []string{ec2SnapshotPath, ec2ImagePath, ec2EnforcedPath, ec2TokensPath} {
			assert.Contains(t, ec2Items, p)
		}

		for p := range ec2ImpactUnread {
			assert.Contains(t, ec2Items, p)
		}
	})
}

func Test_ec2PolicyValue(t *testing.T) {
	t.Parallel()

	t.Run("JSON の値から policy の字面の値を引く", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "disabled", ec2PolicyValue("serial_console_access.status", ec2Want["serial_console_access.status"]))
		assert.Equal(t, "2", ec2PolicyValue("instance_metadata_defaults.http_put_response_hop_limit", ec2Want["instance_metadata_defaults.http_put_response_hop_limit"]))
	})

	t.Run("対応に無ければ JSON の値のまま", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, `"x"`, ec2PolicyValue(ec2TokensPath, ec2Expectation{value: `"x"`}))
	})
}

func Test_ec2Found_total(t *testing.T) {
	t.Parallel()

	t.Run("リージョンをまたいで数える", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, 3, ec2Found{"a": {"1", "2"}, "b": {"3"}}.total())
	})

	t.Run("空なら0", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, 0, ec2Found{}.total())
	})
}

func Test_ec2Found_describe(t *testing.T) {
	t.Parallel()

	f := ec2Found{"us-east-1": {"snap-3"}, "ap-northeast-1": {"snap-1", "snap-2"}, "eu-west-1": nil}

	t.Run("ID を出さなければ、リージョンの順に件数を出す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "（ap-northeast-1 2件、us-east-1 1件）", f.describe(false))
	})

	t.Run("ID を出せば、リージョンの順に ID を出す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "（ap-northeast-1: snap-1・snap-2、us-east-1: snap-3）", f.describe(true))
	})

	t.Run("何も無ければ空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, ec2Found{"a": nil}.describe(true))
	})
}

func Test_readEc2ImpactPlan(t *testing.T) {
	t.Parallel()

	t.Run("既定の fixture は、snapshot の block_all_sharing・AMI の block_new_sharing・enforced・required を読む", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, ec2ImpactPlan{snapshotAll: true, imageNew: true, enforced: true, required: true}, ec2Plan(t, nil))
	})

	t.Run("snapshot の block_new_sharing は注記の側にする", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, ec2ImpactPlan{snapshotNew: true, imageNew: true, enforced: true, required: true},
			ec2Plan(t, map[string]string{ec2SnapshotPath: "block_new_sharing"}))
	})

	t.Run("値を課さないか、在るものを止めない値なら、どれも読まない", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, ec2ImpactPlan{}, ec2Plan(t, map[string]string{
			ec2SnapshotPath: "unblocked", ec2ImagePath: "unblocked", ec2EnforcedPath: "no_preference", ec2TokensPath: "no_preference",
		}))
	})
}

func Test_requireEc2ImpactAccount(t *testing.T) {
	t.Parallel()

	t.Run("資格情報が ACTIVE の <project>-<env> なら読む先を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := ec2ImpactWorld(t, testRegion)
		require.NoError(t, requireEc2ImpactAccount(ec2Options(), f.client(), &out, testOrg(t)))
		assert.Equal(t, "# 読む先: アカウント tabp-security の、使えるすべてのリージョン（一覧は region ap-northeast-1 で読む）\n", out.String())
	})

	for name, account := range map[string]string{
		"別の env のアカウント":     `{"AccountName":"tabp-log-archive","AccountState":"ACTIVE"}`,
		"ACTIVE でないアカウント":   `{"AccountName":"tabp-security","AccountState":"SUSPENDED"}`,
		"状態を返さないアカウント":      `{"AccountName":"tabp-security"}`,
		"組織の管理アカウント（名前が違う）": `{"AccountName":"mgmt","AccountState":"ACTIVE"}`,
	} {
		t.Run(name+"の資格情報なら、errPrecondition で、ほかを読まない", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t, testRegion)
			f.responses[testRegion+" "+ec2AccountInfo] = ok(account)
			err := requireEc2ImpactAccount(ec2Options(), f.client(), &bytes.Buffer{}, testOrg(t))
			require.ErrorIs(t, err, errPrecondition)
			assert.Contains(t, err.Error(), "ACTIVE の tabp-security ではありません")
			assert.Equal(t, []string{testRegion + " " + ec2AccountInfo}, f.calls)
		})
	}

	t.Run("env が対応表に無ければ、AWS を呼ばずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		o := ec2Options()
		o.env = "dev"
		err := requireEc2ImpactAccount(o, f.client(), &bytes.Buffer{}, testOrg(t))
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "env dev は対応表に在りません")
		assert.Empty(t, f.calls)
	})

	t.Run("アカウントの情報の読み取りが拒まれれば、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[testRegion+" "+ec2AccountInfo] = fail(t, strings.Replace(ec2AccessDenied, "DescribeSnapshots", "GetAccountInformation", 1))
		err := requireEc2ImpactAccount(ec2Options(), f.client(), &bytes.Buffer{}, testOrg(t))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied（GetAccountInformation）")
		assert.NotContains(t, err.Error(), "alice")
	})

	t.Run("アカウントの情報の応答が JSON の object でなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[testRegion+" "+ec2AccountInfo] = ok(`null`)
		require.ErrorIs(t, requireEc2ImpactAccount(ec2Options(), f.client(), &bytes.Buffer{}, testOrg(t)), errAWSResponse)
	})
}

func Test_ec2UsableRegions(t *testing.T) {
	t.Parallel()

	t.Run("opt-in が要らないものと opt-in したものを、整列して返す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[testRegion+" "+ec2RegionsCall] = ok(`{"Regions":[{"Endpoint":"ec2.us-east-1.amazonaws.com","RegionName":"us-east-1","OptInStatus":"opt-in-not-required"},` +
			`{"Endpoint":"ec2.ap-east-1.amazonaws.com","RegionName":"ap-east-1","OptInStatus":"opted-in"}]}`)
		got, err := ec2UsableRegions(f.client())
		require.NoError(t, err)
		assert.Equal(t, []string{"ap-east-1", "us-east-1"}, got)
		assert.Equal(t, []string{testRegion + " " + ec2RegionsCall}, f.calls)
	})

	t.Run("0件なら空を返す", func(t *testing.T) {
		t.Parallel()

		got, err := ec2UsableRegions(ec2ImpactWorld(t).client())
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, body := range map[string]string{
		"条件の外の状態（not-opted-in）のリージョン": `{"Regions":[{"RegionName":"me-south-1","OptInStatus":"not-opted-in"}]}`,
		"名前の無いリージョン":                  `{"Regions":[{"RegionName":"","OptInStatus":"opted-in"}]}`,
		"Regions の無い応答":               `{}`,
		"JSON でない応答":                  `Regions: none`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[testRegion+" "+ec2RegionsCall] = ok(body)
			_, err := ec2UsableRegions(f.client())
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("拒まれれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[testRegion+" "+ec2RegionsCall] = fail(t, strings.Replace(ec2AccessDenied, "DescribeSnapshots", "DescribeRegions", 1))
		_, err := ec2UsableRegions(f.client())
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied（DescribeRegions）")
	})
}

func Test_ec2ReadPages(t *testing.T) {
	t.Parallel()

	args := []string{"ec2", "describe-snapshots", "--owner-ids", "self", "--restorable-by-user-ids", "all"}

	t.Run("続き（NextToken）を --starting-token で最後まで読む", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = ok(`{"Snapshots":[{"SnapshotId":"snap-1"}],"NextToken":"t1"}`)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall+" --starting-token t1"] = ok(`{"Snapshots":[{"SnapshotId":"snap-2"}]}`)

		var pages []string

		require.NoError(t, ec2ReadPages(f.client(), ec2OtherRegion, args, func(body []byte) error {
			pages = append(pages, string(body))

			return nil
		}))
		assert.Len(t, pages, 2)
		assert.Equal(t, []string{ec2OtherRegion + " " + ec2SnapshotsCall, ec2OtherRegion + " " + ec2SnapshotsCall + " --starting-token t1"}, f.calls)
	})

	t.Run("続きが前と同じなら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = ok(`{"Snapshots":[],"NextToken":"t1"}`)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall+" --starting-token t1"] = ok(`{"Snapshots":[],"NextToken":"t1"}`)
		err := ec2ReadPages(f.client(), ec2OtherRegion, args, func([]byte) error { return nil })
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "続き（NextToken）が進みません")
	})

	t.Run("拒まれれば、リージョンと code と操作の名前だけを持つ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = fail(t, ec2AccessDenied)
		err := ec2ReadPages(f.client(), ec2OtherRegion, args, func([]byte) error { return nil })
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws ec2 describe-snapshots（us-east-1）: AccessDenied（DescribeSnapshots）")
		assert.NotContains(t, err.Error(), "alice")
	})

	for name, body := range map[string]string{"JSON でない応答": `snapshots`, "null": `null`, "NextToken が文字列でない応答": `{"Snapshots":[],"NextToken":1}`} {
		t.Run(name+"なら errAWSResponse で、page を呼ばない", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = ok(body)
			called := false
			err := ec2ReadPages(f.client(), ec2OtherRegion, args, func([]byte) error {
				called = true

				return nil
			})
			require.ErrorIs(t, err, errAWSResponse)
			assert.False(t, called)
		})
	}

	t.Run("page のエラーで止め、続きを読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = ok(`{"Snapshots":[],"NextToken":"t1"}`)
		err := ec2ReadPages(f.client(), ec2OtherRegion, args, func([]byte) error { return errAWSResponse })
		require.ErrorIs(t, err, errAWSResponse)
		assert.Len(t, f.calls, 1)
	})
}

func Test_ec2ReadList(t *testing.T) {
	t.Parallel()

	type snap struct {
		SnapshotID string `json:"SnapshotId"`
	}

	t.Run("ページをまたいで key の配列を足す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = ok(`{"Snapshots":[{"SnapshotId":"snap-1"}],"NextToken":"t1"}`)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall+" --starting-token t1"] = ok(`{"Snapshots":[{"SnapshotId":"snap-2"}]}`)
		got, err := ec2ReadList[snap](f.client(), ec2OtherRegion, "Snapshots", "ec2", "describe-snapshots", "--owner-ids", "self", "--restorable-by-user-ids", "all")
		require.NoError(t, err)
		assert.Equal(t, []snap{{"snap-1"}, {"snap-2"}}, got)
	})

	for name, body := range map[string]string{
		"key の無い応答":      `{"Other":[]}`,
		"key が null の応答": `{"Snapshots":null}`,
		"key が配列でない応答":   `{"Snapshots":{"SnapshotId":"snap-1"}}`,
		"要素の形が合わない応答":    `{"Snapshots":[{"SnapshotId":1}]}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = ok(body)
			_, err := ec2ReadList[snap](f.client(), ec2OtherRegion, "Snapshots", "ec2", "describe-snapshots", "--owner-ids", "self", "--restorable-by-user-ids", "all")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("空の配列なら空", func(t *testing.T) {
		t.Parallel()

		got, err := ec2ReadList[snap](ec2ImpactWorld(t).client(), ec2OtherRegion, "Snapshots", "ec2", "describe-snapshots", "--owner-ids", "self", "--restorable-by-user-ids", "all")
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

func Test_readEc2Impact(t *testing.T) {
	t.Parallel()

	t.Run("公開の snapshot と、Public の AMI を、リージョンの下に足す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = ok(ec2SnapshotsJSON("snap-1", "snap-2"))
		f.responses[ec2OtherRegion+" "+ec2ImagesCall] = ok(`{"Images":[{"ImageId":"ami-1","Public":true},{"ImageId":"ami-2","Public":false}]}`)

		found := newEc2ImpactFound()
		require.NoError(t, readEc2Impact(f.client(), ec2OtherRegion, testNow, ec2ImpactPlan{snapshotAll: true, imageNew: true}, found))
		assert.Equal(t, ec2Found{ec2OtherRegion: {"snap-1", "snap-2"}}, found.snapshots)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"ami-1"}}, found.images)
	})

	plans := map[string]struct {
		plan ec2ImpactPlan
		want []string
	}{
		"snapshot の block_all_sharing": {ec2ImpactPlan{snapshotAll: true}, []string{ec2SnapshotsCall}},
		"snapshot の block_new_sharing": {ec2ImpactPlan{snapshotNew: true}, []string{ec2SnapshotsCall}},
		"AMI の block_new_sharing":      {ec2ImpactPlan{imageNew: true}, []string{ec2ImagesCall}},
		"http_tokens_enforced":         {ec2ImpactPlan{enforced: true}, []string{ec2TemplatesCall, ec2ConfigsCall}},
		"http_tokens の required":       {ec2ImpactPlan{required: true}, []string{ec2InstancesCall}},
		"どれも課さない":                      {ec2ImpactPlan{}, nil},
	}

	for name, tc := range plans {
		t.Run(name+"だけを課せば、その読み取りだけを起動する", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			require.NoError(t, readEc2Impact(f.client(), ec2OtherRegion, testNow, tc.plan, newEc2ImpactFound()))

			want := make([]string, len(tc.want))
			for i, c := range tc.want {
				want[i] = ec2OtherRegion + " " + c
			}

			assert.Equal(t, want, append([]string{}, f.calls...))
		})
	}

	for name, tc := range map[string]struct{ call, body string }{
		"SnapshotId の無い snapshot": {ec2SnapshotsCall, `{"Snapshots":[{"State":"completed"}]}`},
		"ImageId の無い AMI":         {ec2ImagesCall, `{"Images":[{"Public":true}]}`},
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[ec2OtherRegion+" "+tc.call] = ok(tc.body)
			err := readEc2Impact(f.client(), ec2OtherRegion, testNow, ec2ImpactPlan{snapshotAll: true, imageNew: true}, newEc2ImpactFound())
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("読み取りが拒まれれば errAWSFailed で、後の読み取りをしない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = fail(t, ec2AccessDenied)
		err := readEc2Impact(f.client(), ec2OtherRegion, testNow, ec2ImpactPlan{snapshotAll: true, imageNew: true, enforced: true, required: true}, newEc2ImpactFound())
		require.ErrorIs(t, err, errAWSFailed)
		assert.Len(t, f.calls, 1)
	})
}

func Test_readEc2LaunchSettings(t *testing.T) {
	t.Parallel()

	t.Run("既定か最新の版が optional の起動テンプレートの版と、optional の起動設定を足す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2TemplatesCall] = ok(ec2TemplatesJSON(
			ec2TemplateJSON("lt-0aaa", 1, true, "optional"),
			ec2TemplateJSON("lt-0aaa", 1, true, "optional"),
			ec2TemplateJSON("lt-0aaa", 4, false, "optional"),
			ec2TemplateJSON("lt-0bbb", 2, true, "required"),
			ec2TemplateJSON("lt-0ccc", 1, true, ""),
		))
		f.responses[ec2OtherRegion+" "+ec2ConfigsCall] = ok(ec2ConfigsJSON(ec2ConfigJSON("old-lc", "optional"), ec2ConfigJSON("new-lc", "required")))

		found := newEc2ImpactFound()
		require.NoError(t, readEc2LaunchSettings(f.client(), ec2OtherRegion, found))
		assert.Equal(t, ec2Found{ec2OtherRegion: {"lt-0aaa 版 1", "lt-0aaa 版 4"}}, found.templates)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"old-lc"}}, found.launchConfigs)
	})

	for name, tc := range map[string]struct{ templates, configs string }{
		"LaunchTemplateId の無い版":         {`{"LaunchTemplateVersions":[{"VersionNumber":1}]}`, ec2NoConfigs},
		"VersionNumber の無い版":            {`{"LaunchTemplateVersions":[{"LaunchTemplateId":"lt-1"}]}`, ec2NoConfigs},
		"LaunchConfigurationName の無い設定": {ec2NoTemplates, `{"LaunchConfigurations":[{"MetadataOptions":{"HttpTokens":"optional"}}]}`},
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[ec2OtherRegion+" "+ec2TemplatesCall] = ok(tc.templates)
			f.responses[ec2OtherRegion+" "+ec2ConfigsCall] = ok(tc.configs)
			require.ErrorIs(t, readEc2LaunchSettings(f.client(), ec2OtherRegion, newEc2ImpactFound()), errAWSResponse)
		})
	}

	t.Run("起動設定の読み取りが拒まれれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2ConfigsCall] = fail(t, strings.Replace(ec2AccessDenied, "DescribeSnapshots", "DescribeLaunchConfigurations", 1))
		err := readEc2LaunchSettings(f.client(), ec2OtherRegion, newEc2ImpactFound())
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws autoscaling describe-launch-configurations（us-east-1）: AccessDenied（DescribeLaunchConfigurations）")
	})
}

func Test_readEc2Instances(t *testing.T) {
	t.Parallel()

	t.Run("optional の instance を、実行中で使ったもの・使っていないものと、止まっているものに分ける", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2InstancesCall] = ok(ec2ReservationsJSON(
			ec2InstanceJSON("i-used", "running", "optional"),
			ec2InstanceJSON("i-unused", "running", "optional"),
			ec2InstanceJSON("i-stopped", "stopped", "optional"),
			ec2InstanceJSON("i-required", "running", "required"),
		))
		f.responses[ec2OtherRegion+" "+ec2MetricCall("i-used")] = ok(ec2DatapointsJSON(0, 1))
		f.responses[ec2OtherRegion+" "+ec2MetricCall("i-unused")] = ok(ec2DatapointsJSON(0, 0))

		found := newEc2ImpactFound()
		require.NoError(t, readEc2Instances(f.client(), ec2OtherRegion, testNow, found))
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-used"}}, found.imdsUsed)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-unused"}}, found.imdsUnused)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-stopped"}}, found.stopped)
		assert.Equal(t, 2, f.ran("cloudwatch get-metric-statistics"), "止まっているものと required のものの値は読まない")
	})

	t.Run("InstanceId の無い instance なら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2InstancesCall] = ok(`{"Reservations":[{"Instances":[{"State":{"Name":"running"}}]}]}`)
		require.ErrorIs(t, readEc2Instances(f.client(), ec2OtherRegion, testNow, newEc2ImpactFound()), errAWSResponse)
	})

	t.Run("値の読み取りが拒まれれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2InstancesCall] = ok(ec2ReservationsJSON(ec2InstanceJSON("i-1", "running", "optional")))
		f.responses[ec2OtherRegion+" "+ec2MetricCall("i-1")] = fail(t, strings.Replace(ec2AccessDenied, "DescribeSnapshots", "GetMetricStatistics", 1))
		err := readEc2Instances(f.client(), ec2OtherRegion, testNow, newEc2ImpactFound())
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws cloudwatch get-metric-statistics（us-east-1）: AccessDenied（GetMetricStatistics）")
	})
}

func Test_ec2NoTokenSum(t *testing.T) {
	t.Parallel()

	t.Run("now から35日前までの、1時間ごとの合計を、InstanceId の次元で読んで足す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2MetricCall("i-1")] = ok(ec2DatapointsJSON(1, 2.5))
		got, err := ec2NoTokenSum(f.client(), ec2OtherRegion, "i-1", testNow)
		require.NoError(t, err)
		assert.InDelta(t, 3.5, got, 0)
		assert.Equal(t, []string{ec2OtherRegion + " " + ec2MetricCall("i-1")}, f.calls)
	})

	t.Run("期間の終わりは now を UTC にしたもの", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2MetricCall("i-1")] = ok(ec2NoDatapoints)
		_, err := ec2NoTokenSum(f.client(), ec2OtherRegion, "i-1", testNow.In(time.FixedZone("JST", 9*60*60)))
		require.NoError(t, err)
	})

	t.Run("点が無ければ0", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[ec2OtherRegion+" "+ec2MetricCall("i-1")] = ok(ec2NoDatapoints)
		got, err := ec2NoTokenSum(f.client(), ec2OtherRegion, "i-1", testNow)
		require.NoError(t, err)
		assert.Zero(t, got)
	})

	for name, body := range map[string]string{
		"Datapoints の無い応答": `{"Label":"MetadataNoToken"}`,
		"Sum の無い点":         `{"Label":"MetadataNoToken","Datapoints":[{"Timestamp":"2026-11-01T00:00:00+00:00","Unit":"Count"}]}`,
		"JSON でない応答":       `none`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[ec2OtherRegion+" "+ec2MetricCall("i-1")] = ok(body)
			_, err := ec2NoTokenSum(f.client(), ec2OtherRegion, "i-1", testNow)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_judgeEc2Impact(t *testing.T) {
	t.Parallel()

	// judge は、judgeEc2Impact の出力と、❌ の数。
	judge := func(f ec2ImpactFound, plan ec2ImpactPlan, showIDs bool) (string, int) {
		var out bytes.Buffer

		r := newReport(&out, "t")
		judgeEc2Impact(r, &out, showIDs, f, plan)

		return out.String(), r.ngs
	}

	all := ec2ImpactPlan{snapshotAll: true, imageNew: true, enforced: true, required: true}

	t.Run("付けると変わるものが無ければ ✅ と0件の注記だけを出す", func(t *testing.T) {
		t.Parallel()

		out, ngs := judge(newEc2ImpactFound(), all, false)
		assert.Zero(t, ngs)
		assert.Equal(t, "# t\n"+
			"✅ snapshot_block_public_access.state = block_all_sharing: 公開の snapshot が無い\n"+
			"  注記: image_block_public_access.state = block_new_sharing: 公開の AMI が 0 件在る。在るものは公開のまま残り、新しく公開できなくなる\n"+
			"✅ instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版の HttpTokens が optional の起動テンプレートが無い\n"+
			"✅ instance_metadata_defaults.http_tokens_enforced = enabled: HttpTokens が optional の起動設定が無い\n"+
			"✅ instance_metadata_defaults.http_tokens = required: 実行中で HttpTokens が optional の instance のうち、直近35日に IMDSv1 を使ったもの（MetadataNoToken の合計が 0 より大きい）が無い\n"+
			"  注記: instance_metadata_defaults.http_tokens = required: 実行中で HttpTokens が optional の instance のうち、直近35日に IMDSv1 を使っていないものが 0 件在る\n"+
			"  注記: instance_metadata_defaults.http_tokens = required: 止まっていて HttpTokens が optional の instance が 0 件在る。起動したときに IMDSv1 を使うかは読めない\n",
			out)
	})

	found := func() ec2ImpactFound {
		f := newEc2ImpactFound()
		f.snapshots[ec2OtherRegion] = []string{"snap-1"}
		f.images[ec2OtherRegion] = []string{"ami-1", "ami-2"}
		f.templates[testRegion] = []string{"lt-1 版 3"}
		f.launchConfigs[testRegion] = []string{"old-lc"}
		f.imdsUsed[testRegion] = []string{"i-used"}
		f.imdsUnused[testRegion] = []string{"i-unused"}
		f.stopped[ec2OtherRegion] = []string{"i-stopped"}

		return f
	}

	t.Run("付けると変わるものが在れば ❌ と注記を、ID を伏せてリージョンごとの件数で出す", func(t *testing.T) {
		t.Parallel()

		out, ngs := judge(found(), all, false)
		assert.Equal(t, 4, ngs)
		assert.Equal(t, "# t\n"+
			"❌ snapshot_block_public_access.state = block_all_sharing: 公開の snapshot が 1 件在り、付けると非公開になる（us-east-1 1件）\n"+
			"  注記: image_block_public_access.state = block_new_sharing: 公開の AMI が 2 件在る。在るものは公開のまま残り、新しく公開できなくなる（us-east-1 2件）\n"+
			"❌ instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版の HttpTokens が optional の起動テンプレートの版が 1 件在り、付けるとその版での起動が失敗する（ap-northeast-1 1件）\n"+
			"❌ instance_metadata_defaults.http_tokens_enforced = enabled: HttpTokens が optional の起動設定が 1 件在り、付けるとそれでの起動が失敗する（ap-northeast-1 1件）\n"+
			"❌ instance_metadata_defaults.http_tokens = required: 実行中で HttpTokens が optional の instance のうち、直近35日に IMDSv1 を使ったもの（MetadataNoToken の合計が 0 より大きい）が 1 件在り、起動し直すと IMDSv1 を使えなくなる（ap-northeast-1 1件）\n"+
			"  注記: instance_metadata_defaults.http_tokens = required: 実行中で HttpTokens が optional の instance のうち、直近35日に IMDSv1 を使っていないものが 1 件在る（ap-northeast-1 1件）\n"+
			"  注記: instance_metadata_defaults.http_tokens = required: 止まっていて HttpTokens が optional の instance が 1 件在る。起動したときに IMDSv1 を使うかは読めない（us-east-1 1件）\n",
			out)

		for _, id := range []string{"snap-1", "ami-1", "lt-1", "old-lc", "i-used", "i-unused", "i-stopped"} {
			assert.NotContains(t, out, id)
		}
	})

	t.Run("ID を出せば、リージョンごとに ID を出す", func(t *testing.T) {
		t.Parallel()

		out, ngs := judge(found(), all, true)
		assert.Equal(t, 4, ngs)
		assert.Contains(t, out, "公開の snapshot が 1 件在り、付けると非公開になる（us-east-1: snap-1）\n")
		assert.Contains(t, out, "公開の AMI が 2 件在る。在るものは公開のまま残り、新しく公開できなくなる（us-east-1: ami-1・ami-2）\n")
		assert.Contains(t, out, "起動テンプレートの版が 1 件在り、付けるとその版での起動が失敗する（ap-northeast-1: lt-1 版 3）\n")
		assert.Contains(t, out, "起動設定が 1 件在り、付けるとそれでの起動が失敗する（ap-northeast-1: old-lc）\n")
		assert.Contains(t, out, "起動し直すと IMDSv1 を使えなくなる（ap-northeast-1: i-used）\n")
		assert.Contains(t, out, "使っていないものが 1 件在る（ap-northeast-1: i-unused）\n")
		assert.Contains(t, out, "起動したときに IMDSv1 を使うかは読めない（us-east-1: i-stopped）\n")
	})

	t.Run("snapshot の block_new_sharing は、公開の snapshot が在っても注記にとどめる", func(t *testing.T) {
		t.Parallel()

		out, ngs := judge(found(), ec2ImpactPlan{snapshotNew: true}, false)
		assert.Zero(t, ngs)
		assert.Equal(t, "# t\n  注記: snapshot_block_public_access.state = block_new_sharing: 公開の snapshot が 1 件在る。在るものは公開のまま残り、新しく公開できなくなる（us-east-1 1件）\n", out)
	})

	t.Run("課さない項目の行は出さない", func(t *testing.T) {
		t.Parallel()

		out, _ := judge(found(), ec2ImpactPlan{}, false)
		assert.Equal(t, "# t\n", out)
	})
}

func Test_checkEc2Impact(t *testing.T) {
	t.Parallel()

	t.Run("付けると変わるものが無ければ、すべてのリージョンを読んで ✅ で終える", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion, ec2OtherRegion)
		out, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.NoError(t, err)
		assert.Equal(t, "# 読む先: アカウント tabp-security の、使えるすべてのリージョン（一覧は region ap-northeast-1 で読む）\n"+
			"# env security のアカウントで、ec2-defaults を付けると変わって困る resource（3.15 手順3）\n"+
			"✅ 使えるリージョンを読んだ（2: ap-northeast-1・us-east-1）\n"+
			"✅ snapshot_block_public_access.state = block_all_sharing: 公開の snapshot が無い\n"+
			"  注記: image_block_public_access.state = block_new_sharing: 公開の AMI が 0 件在る。在るものは公開のまま残り、新しく公開できなくなる\n"+
			"✅ instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版の HttpTokens が optional の起動テンプレートが無い\n"+
			"✅ instance_metadata_defaults.http_tokens_enforced = enabled: HttpTokens が optional の起動設定が無い\n"+
			"✅ instance_metadata_defaults.http_tokens = required: 実行中で HttpTokens が optional の instance のうち、直近35日に IMDSv1 を使ったもの（MetadataNoToken の合計が 0 より大きい）が無い\n"+
			"  注記: instance_metadata_defaults.http_tokens = required: 実行中で HttpTokens が optional の instance のうち、直近35日に IMDSv1 を使っていないものが 0 件在る\n"+
			"  注記: instance_metadata_defaults.http_tokens = required: 止まっていて HttpTokens が optional の instance が 0 件在る。起動したときに IMDSv1 を使うかは読めない\n"+
			"# 読まないもの\n"+
			"  instance_metadata_defaults.http_put_response_hop_limit = 2: 既定を変えるだけで、明示した設定は変わらない。hop limit が増えて止まる使い方は無い\n"+
			"  serial_console_access.status = disabled: アカウントの設定そのもので、使っているかは resource から読めない。値の違いは手順2 の report の要約が出す\n"+
			"  起動テンプレートと起動設定を使わずに HttpTokens を optional と明示する起動（RunInstances の直接の呼び出し）: 読めない（CloudTrail の記録を読むには、組織の trail の保管先を読む権限が要る）\n",
			out)

		for _, region := range []string{testRegion, ec2OtherRegion} {
			for _, c := range []string{ec2SnapshotsCall, ec2ImagesCall, ec2TemplatesCall, ec2ConfigsCall, ec2InstancesCall} {
				assert.Contains(t, f.calls, region+" "+c)
			}
		}

		assert.Len(t, f.calls, 2+2*5)
	})

	t.Run("付けると変わるものが在れば errNG で、ID を伏せる", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion, ec2OtherRegion)
		f.responses[ec2OtherRegion+" "+ec2SnapshotsCall] = ok(ec2SnapshotsJSON("snap-0public"))
		f.responses[ec2OtherRegion+" "+ec2ImagesCall] = ok(ec2ImagesJSON("ami-0public"))
		f.responses[testRegion+" "+ec2InstancesCall] = ok(ec2ReservationsJSON(ec2InstanceJSON("i-0v1", "running", "optional")))
		f.responses[testRegion+" "+ec2MetricCall("i-0v1")] = ok(ec2DatapointsJSON(3))

		out, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ snapshot_block_public_access.state = block_all_sharing: 公開の snapshot が 1 件在り、付けると非公開になる（us-east-1 1件）\n")
		assert.Contains(t, out, "が 1 件在り、起動し直すと IMDSv1 を使えなくなる（ap-northeast-1 1件）\n")
		assert.Contains(t, out, "  注記: image_block_public_access.state = block_new_sharing: 公開の AMI が 1 件在る。在るものは公開のまま残り、新しく公開できなくなる（us-east-1 1件）\n")
		assert.NotContains(t, out, "snap-0public")
		assert.NotContains(t, out, "ami-0public")
		assert.NotContains(t, out, "i-0v1")
	})

	t.Run("-ids なら ID を出す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[testRegion+" "+ec2SnapshotsCall] = ok(ec2SnapshotsJSON("snap-0public"))

		out, err := runEc2Impact(t, f, ec2PoliciesTF, true)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "（ap-northeast-1: snap-0public）\n")
	})

	t.Run("使えるリージョンが0件なら ❌ で、resource を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		out, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 使えるリージョンが1つも無い\n")
		assert.Equal(t, []string{testRegion + " " + ec2AccountInfo, testRegion + " " + ec2RegionsCall}, f.calls)
	})

	t.Run("読む値を1つも課さなければ ❌ で、resource を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		out, err := runEc2Impact(t, f, ec2PolicyWith(t, map[string]string{
			ec2SnapshotPath: "unblocked", ec2ImagePath: "unblocked", ec2EnforcedPath: "no_preference", ec2TokensPath: "no_preference",
		}), false)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ ec2-defaults が、この入口が読む項目（snapshot_block_public_access.state・image_block_public_access.state・instance_metadata_defaults.http_tokens_enforced・instance_metadata_defaults.http_tokens）に、読む値を課さない\n")
		assert.Contains(t, out, "  snapshot_block_public_access.state = unblocked: 付けても在る resource の使い方を止めない値\n")
		assert.NotContains(t, out, "RunInstances")
		assert.Equal(t, []string{testRegion + " " + ec2AccountInfo, testRegion + " " + ec2RegionsCall}, f.calls)
	})

	t.Run("http_tokens が値を課さなければ、instance と MetadataNoToken を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[testRegion+" "+ec2InstancesCall] = ok(ec2ReservationsJSON(ec2InstanceJSON("i-1", "running", "optional")))
		out, err := runEc2Impact(t, f, ec2PolicyWith(t, map[string]string{ec2TokensPath: "no_preference"}), false)
		require.NoError(t, err)
		assert.Zero(t, f.ran("ec2 describe-instances"))
		assert.Zero(t, f.ran("cloudwatch get-metric-statistics"))
		assert.NotContains(t, out, ec2TokensPath+" = required")
	})

	t.Run("http_tokens_enforced が値を課さなければ、起動テンプレートと起動設定を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		_, err := runEc2Impact(t, f, ec2PolicyWith(t, map[string]string{ec2EnforcedPath: "no_preference"}), false)
		require.NoError(t, err)
		assert.Zero(t, f.ran("ec2 describe-launch-template-versions"))
		assert.Zero(t, f.ran("autoscaling describe-launch-configurations"))
	})

	t.Run("資格情報が env のアカウントでなければ errPrecondition で、リージョンも resource も読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[testRegion+" "+ec2AccountInfo] = ok(`{"AccountName":"tabp-log-archive","AccountState":"ACTIVE"}`)
		_, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errPrecondition)
		assert.Equal(t, []string{testRegion + " " + ec2AccountInfo}, f.calls)
	})

	t.Run("policy と表がずれていれば、AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		_, err := runEc2Impact(t, f, "locals {\n  ec2_declarative_policy = {}\n}\n", false)
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.calls)
	})

	t.Run("あるリージョンの読み取りが拒まれれば、範囲を縮めずに errAWSFailed で止める", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion, ec2OtherRegion)
		f.responses[testRegion+" "+ec2SnapshotsCall] = fail(t, ec2AccessDenied)
		out, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "（ap-northeast-1）: AccessDenied（DescribeSnapshots）")
		assert.NotContains(t, out, "✅ snapshot_block_public_access")
		assert.Zero(t, f.ran("ec2 describe-images"))
	})

	t.Run("JSON でない応答なら errAWSResponse で止める", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[testRegion+" "+ec2TemplatesCall] = ok("LaunchTemplateVersions")
		_, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("リージョンの一覧が読めなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[testRegion+" "+ec2RegionsCall] = ok(`{}`)
		_, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("続きの在る応答を最後まで読み、2ページ目の公開の snapshot も数える", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[testRegion+" "+ec2SnapshotsCall] = ok(`{"Snapshots":[{"SnapshotId":"snap-1"}],"NextToken":"t1"}`)
		f.responses[testRegion+" "+ec2SnapshotsCall+" --starting-token t1"] = ok(ec2SnapshotsJSON("snap-2"))
		out, err := runEc2Impact(t, f, ec2PoliciesTF, true)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "公開の snapshot が 2 件在り、付けると非公開になる（ap-northeast-1: snap-1・snap-2）\n")
	})

	t.Run("snapshot の block_new_sharing なら、公開の snapshot が在っても注記にとどめ ✅ で終える", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[testRegion+" "+ec2SnapshotsCall] = ok(ec2SnapshotsJSON("snap-1"))
		out, err := runEc2Impact(t, f, ec2PolicyWith(t, map[string]string{ec2SnapshotPath: "block_new_sharing"}), false)
		require.NoError(t, err)
		assert.Contains(t, out, "  注記: snapshot_block_public_access.state = block_new_sharing: 公開の snapshot が 1 件在る。在るものは公開のまま残り、新しく公開できなくなる（ap-northeast-1 1件）\n")
	})
}
