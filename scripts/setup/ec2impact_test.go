package main

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	ec2OrgProfile  = "tabp-ec2-report"
	ec2OtherRegion = "us-east-1"
	ec2AnyRegion   = "*"

	ec2SecurityAccount = `{"AccountId":"222222222222","AccountName":"tabp-security","AccountState":"ACTIVE","AccountCreatedDate":"2026-01-01T00:00:00Z"}`
	ec2SecurityCaller  = `{"UserId":"AROAEXAMPLE:alice","Account":"222222222222","Arn":"arn:aws:sts::222222222222:assumed-role/AWSReservedSSO_tabp-read-only_0/alice"}`
	ec2OrgAccounts     = `{"Accounts":[{"Id":"111111111111","Name":"mgmt","State":"ACTIVE"},{"Id":"222222222222","Name":"tabp-security","State":"ACTIVE"}]}`
	ec2NoSnapshots     = `{"Snapshots":[]}`
	ec2NoImages        = `{"Images":[]}`
	ec2NoTemplates     = `{"LaunchTemplateVersions":[]}`
	ec2NoGroups        = `{"AutoScalingGroups":[]}`
	ec2NoConfigs       = `{"LaunchConfigurations":[]}`
	ec2NoReservations  = `{"Reservations":[]}`
	ec2NoDatapoints    = `{"Label":"MetadataNoToken","Datapoints":[]}`
	ec2AccessDenied    = "An error occurred (AccessDenied) when calling the DescribeSnapshots operation: User: arn:aws:sts::222222222222:assumed-role/AWSReservedSSO_tabp-read-only_0/alice is not authorized"
)

var (
	ec2AccountArgs = []string{"account", "get-account-information"}
	ec2CallerArgs  = []string{"sts", "get-caller-identity"}
	ec2OrgArgs     = []string{"organizations", "list-accounts", "--profile", ec2OrgProfile}
	ec2RegionsArgs = []string{"ec2", "describe-regions", "--all-regions", "--filters", "Name=opt-in-status,Values=opt-in-not-required,opted-in"}

	// 続きを読む読み取りは、CLI の続き読みを止めた（--no-paginate）1ページずつの起動になる。
	ec2SnapshotsArgs = []string{"ec2", "describe-snapshots", "--owner-ids", "self", "--restorable-by-user-ids", "all", "--no-paginate"}
	ec2ImagesArgs    = []string{"ec2", "describe-images", "--owners", "self", "--filters", "Name=is-public,Values=true", "--no-paginate"}
	ec2TemplatesArgs = []string{"ec2", "describe-launch-template-versions", "--versions", "$Default", "$Latest", "--include-managed-resources", "--no-paginate"}
	ec2GroupsArgs    = []string{"autoscaling", "describe-auto-scaling-groups", "--no-paginate"}
	ec2ConfigsArgs   = []string{"autoscaling", "describe-launch-configurations", "--no-paginate"}
	ec2InstancesArgs = []string{"ec2", "describe-instances", "--filters", "Name=instance-state-name,Values=running,pending,stopping,stopped",
		"Name=metadata-options.http-tokens,Values=optional", "--include-managed-resources", "--no-paginate"}

	// ec2TestWindow は、testNow（時の頭）の ec2NoTokenRange。
	ec2TestWindow = ec2Window{start: time.Date(2026, 10, 22, 0, 0, 0, 0, time.UTC), end: testNow}
)

// ec2Request は、ec2ReadPages へ渡す引数の列（起動の引数の列から、ec2ReadPages が足す --no-paginate を除いたもの）。
func ec2Request(args []string) []string {
	return slices.Clone(args[:len(args)-1])
}

// at は、region で args（と続き extra）を起動したときの、regionAWS の key。引数の境を NUL で持つので、空白を含む1つの引数と、
// 空白で分かれた2つの引数を取り違えない。
func at(region string, args []string, extra ...string) string {
	return region + "\x00" + strings.Join(append(slices.Clone(args), extra...), "\x00")
}

// ec2MetricArgs は、instance id の MetadataNoToken の読み取り。
func ec2MetricArgs(id, start, end string) []string {
	return []string{"cloudwatch", "get-metric-statistics", "--namespace", "AWS/EC2", "--metric-name", "MetadataNoToken",
		"--dimensions", "Name=InstanceId,Value=" + id, "--start-time", start, "--end-time", end, "--period", "3600", "--statistics", "Sum"}
}

// ec2Metric は、ec2TestWindow の ec2MetricArgs。
func ec2Metric(id string) []string {
	return ec2MetricArgs(id, "2026-10-22T00:00:00Z", "2026-11-26T00:00:00Z")
}

// ec2PinnedArgs は、起動テンプレートの番号の版の読み取り。
func ec2PinnedArgs(kind, ref string, versions ...string) []string {
	args := append([]string{"ec2", "describe-launch-template-versions", kind, ref, "--versions"}, versions...)

	return append(args, "--include-managed-resources", "--no-paginate")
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

// ec2ConfigJSON は、起動設定の1件。tokens が空なら MetadataOptions を持たない。
func ec2ConfigJSON(name, tokens string) string {
	meta := ""
	if tokens != "" {
		meta = fmt.Sprintf(`"MetadataOptions":{"HttpTokens":%q,"HttpPutResponseHopLimit":1,"HttpEndpoint":"enabled"},`, tokens)
	}

	return fmt.Sprintf(`{"LaunchConfigurationName":%q,"LaunchConfigurationARN":"arn:aws:autoscaling:ap-northeast-1:222222222222:launchConfiguration:0:launchConfigurationName/%s","ImageId":"ami-0aaa","InstanceType":"t3.micro",%s"CreatedTime":"2026-01-01T00:00:00.000Z"}`,
		name, name, meta)
}

func ec2ConfigsJSON(configs ...string) string {
	return `{"LaunchConfigurations":[` + strings.Join(configs, ",") + `]}`
}

func ec2GroupsJSON(groups ...string) string {
	return `{"AutoScalingGroups":[` + strings.Join(groups, ",") + `]}`
}

// ec2InstanceJSON は、ec2TestWindow の始まりより前に起動した instance の1件。
func ec2InstanceJSON(id, state, tokens string) string {
	return ec2InstanceLaunchedJSON(id, state, tokens, "2026-01-01T00:00:00+00:00")
}

// ec2InstanceLaunchedJSON は、launched に起動した instance の1件。
func ec2InstanceLaunchedJSON(id, state, tokens, launched string) string {
	code := map[string]int{"pending": 0, "running": 16, "stopping": 64, "stopped": 80}[state]

	return fmt.Sprintf(`{"InstanceId":%q,"InstanceType":"t3.micro","LaunchTime":%q,"State":{"Code":%d,"Name":%q},"MetadataOptions":{"State":"applied","HttpTokens":%q,"HttpPutResponseHopLimit":1,"HttpEndpoint":"enabled"}}`,
		id, launched, code, state, tokens)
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

// ec2ImpactCleanWorld は、region と profile を区別しない fakeAWS への、使えるリージョンが1つで、付けると変わるものが何も
// 無い security のアカウントの応答。
func ec2ImpactCleanWorld() map[string]awsResult {
	join := func(args []string) string { return strings.Join(args, " ") }

	return map[string]awsResult{
		join(ec2OrgArgs):       ok(ec2OrgAccounts),
		join(ec2CallerArgs):    ok(ec2SecurityCaller),
		join(ec2AccountArgs):   ok(ec2SecurityAccount),
		join(ec2RegionsArgs):   ok(ec2RegionsJSON(testRegion)),
		join(ec2SnapshotsArgs): ok(ec2NoSnapshots),
		join(ec2ImagesArgs):    ok(ec2NoImages),
		join(ec2TemplatesArgs): ok(ec2NoTemplates),
		join(ec2GroupsArgs):    ok(ec2NoGroups),
		join(ec2ConfigsArgs):   ok(ec2NoConfigs),
		join(ec2InstancesArgs): ok(ec2NoReservations),
	}
}

// regionAWS は、region と引数の列を区別する aws の偽物。応答は at(region, 引数) で引き、無ければ at("*", 引数) で引く。
// 引数は --output と --region を除いた列で、--profile を含む。起動は key で覚える。引けない呼び出しは、lenient でなければ
// テストを落とし、lenient なら unexpected に覚えて失敗を返す。
type regionAWS struct {
	t          *testing.T
	mu         sync.Mutex
	responses  map[string]awsResult
	calls      []string
	lenient    bool
	unexpected []string
}

func (f *regionAWS) fn() awsFunc {
	return func(args ...string) awsResult {
		f.mu.Lock()
		defer f.mu.Unlock()

		n := len(args)
		require.GreaterOrEqual(f.t, n, 4)
		require.Equal(f.t, []string{"--output", "json", "--region"}, args[n-4:n-1])

		bare := args[:n-4]
		key := at(args[n-1], bare)
		f.calls = append(f.calls, key)

		if r, ok := f.responses[key]; ok {
			return r
		}

		if r, ok := f.responses[at(ec2AnyRegion, bare)]; ok {
			return r
		}

		if f.lenient {
			f.unexpected = append(f.unexpected, key)
		} else {
			f.t.Errorf("想定していない aws の呼び出し: %q", args)
		}

		return awsResult{err: exitError(f.t), stderr: "An error occurred (Unexpected) when calling the Unexpected operation: unexpected"}
	}
}

// ran は、起動した操作（"<service> <operation>"）が name のものの数。
func (f *regionAWS) ran(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	n := 0

	for _, c := range f.calls {
		if parts := strings.Split(c, "\x00"); len(parts) >= 3 && parts[1]+" "+parts[2] == name {
			n++
		}
	}

	return n
}

func (f *regionAWS) client() *client {
	return &client{aws: f.fn(), region: testRegion}
}

func (f *regionAWS) orgClient() *client {
	return &client{aws: f.fn(), region: testRegion, profile: ec2OrgProfile}
}

// ec2ImpactWorld は、security のアカウントの資格情報が組織の ID と一致し、regions が使え、どのリージョンにも付けると変わる
// ものが無い世界。
func ec2ImpactWorld(t *testing.T, regions ...string) *regionAWS {
	t.Helper()

	return &regionAWS{t: t, responses: map[string]awsResult{
		at(testRegion, ec2OrgArgs):         ok(ec2OrgAccounts),
		at(testRegion, ec2CallerArgs):      ok(ec2SecurityCaller),
		at(testRegion, ec2AccountArgs):     ok(ec2SecurityAccount),
		at(testRegion, ec2RegionsArgs):     ok(ec2RegionsJSON(regions...)),
		at(ec2AnyRegion, ec2SnapshotsArgs): ok(ec2NoSnapshots),
		at(ec2AnyRegion, ec2ImagesArgs):    ok(ec2NoImages),
		at(ec2AnyRegion, ec2TemplatesArgs): ok(ec2NoTemplates),
		at(ec2AnyRegion, ec2GroupsArgs):    ok(ec2NoGroups),
		at(ec2AnyRegion, ec2ConfigsArgs):   ok(ec2NoConfigs),
		at(ec2AnyRegion, ec2InstancesArgs): ok(ec2NoReservations),
	}}
}

// ec2ImpactOptions は、security の env と、f の組織の client を持つ options。
func ec2ImpactOptions(f *regionAWS) options {
	o := ec2Options()
	o.orgAWS = f.orgClient()

	return o
}

// runEc2Impact は、policies の ec2-defaults で checkEc2Impact を起動し、出力を返す。
func runEc2Impact(t *testing.T, f *regionAWS, policies string, showIDs bool) (string, error) {
	t.Helper()

	o := ec2ImpactOptions(f)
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

func ec2Versions(t *testing.T, body string) []ec2TemplateVersion {
	t.Helper()

	f := ec2ImpactWorld(t)
	f.responses[at(testRegion, ec2TemplatesArgs)] = ok(body)
	got, err := ec2ReadList[ec2TemplateVersion](f.client(), testRegion, "LaunchTemplateVersions", ec2Request(ec2TemplatesArgs)...)
	require.NoError(t, err)

	return got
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

func Test_ec2NoTokenRange(t *testing.T) {
	t.Parallel()

	t.Run("時の途中の now を UTC の時の頭へ切り上げて終わりにし、その35日前を始まりにする（now までの最後の時間を読み落とさない）", func(t *testing.T) {
		t.Parallel()

		got := ec2NoTokenRange(time.Date(2026, 11, 26, 21, 34, 56, 789, time.FixedZone("JST", 9*60*60)))
		assert.Equal(t, ec2Window{start: time.Date(2026, 10, 22, 13, 0, 0, 0, time.UTC), end: time.Date(2026, 11, 26, 13, 0, 0, 0, time.UTC)}, got)
	})

	t.Run("時の頭の now はそのまま終わりにする", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, ec2TestWindow, ec2NoTokenRange(testNow))
	})
}

func Test_ec2Window_String(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "直近35日（2026-10-22T00:00:00Z から 2026-11-26T00:00:00Z）", ec2TestWindow.String())
}

func Test_newEc2ImpactFound(t *testing.T) {
	t.Parallel()

	f := newEc2ImpactFound()
	for _, m := range []ec2Found{f.snapshots, f.images, f.templates, f.templatesUnset, f.launchConfigs, f.launchConfigsUnset, f.imdsUsed, f.imdsUnused, f.imdsYoung, f.stopped} {
		require.NotNil(t, m)
		m["r"] = append(m["r"], "x")
	}
}

func Test_ec2MetadataOptions_tokens(t *testing.T) {
	t.Parallel()

	optional := ec2Optional

	required := "required"

	for name, tc := range map[string]struct {
		o    *ec2MetadataOptions
		want string
		set  bool
	}{
		"optional":            {&ec2MetadataOptions{HTTPTokens: &optional}, ec2Optional, true},
		"required":            {&ec2MetadataOptions{HTTPTokens: &required}, "required", true},
		"HttpTokens が無い":      {&ec2MetadataOptions{}, "", false},
		"MetadataOptions が無い": {nil, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, set, err := tc.o.tokens()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.set, set)
		})
	}

	for _, v := range []string{"", "Optional", "disabled"} {
		t.Run("値 "+strconv.Quote(v)+" は errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := (&ec2MetadataOptions{HTTPTokens: &v}).tokens()
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_requireEc2ImpactAccount(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, f *regionAWS, o options, w *bytes.Buffer) (string, error) {
		t.Helper()

		return requireEc2ImpactAccount(o, f.client(), w, testOrg(t))
	}

	t.Run("組織で引いた ID と資格情報のアカウントが同じで、名前と状態も合えば、ID を出さずに名前を返す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := ec2ImpactWorld(t, testRegion)
		o := ec2ImpactOptions(f)
		o.showIDs = true
		name, err := check(t, f, o, &out)
		assert.NoError(t, err)
		assert.Equal(t, "tabp-security", name)
		assert.Equal(t, "# 読む先: アカウント tabp-security の、使えるリージョンのうち使うリージョン（一覧は region ap-northeast-1 で読む）\n", out.String())
		assert.Equal(t, []string{at(testRegion, ec2OrgArgs), at(testRegion, ec2CallerArgs), at(testRegion, ec2AccountArgs)}, f.calls)
	})

	t.Run("資格情報のアカウントが組織の ID と違えば errPrecondition で、ID を出さず、ほかを読まない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2CallerArgs)] = ok(`{"UserId":"AROAEXAMPLE:alice","Account":"333333333333","Arn":"arn:aws:sts::333333333333:assumed-role/AWSReservedSSO_tabp-read-only_0/alice"}`)
		_, err := check(t, f, ec2ImpactOptions(f), &out)
		assert.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "資格情報のアカウントは、組織の tabp-security と同じ ID ではありません")

		for _, id := range []string{"111111111111", "222222222222", "333333333333"} {
			assert.NotContains(t, err.Error()+out.String(), id)
		}

		assert.Equal(t, []string{at(testRegion, ec2OrgArgs), at(testRegion, ec2CallerArgs)}, f.calls)
	})

	orgCases := map[string]struct {
		accounts awsResult
		sentinel error
	}{
		"組織に <project>-<env> が無い":          {ok(`{"Accounts":[{"Id":"111111111111","Name":"mgmt","State":"ACTIVE"}]}`), errPrecondition},
		"組織の <project>-<env> が ACTIVE でない": {ok(`{"Accounts":[{"Id":"111111111111","Name":"mgmt","State":"ACTIVE"},{"Id":"222222222222","Name":"tabp-security","State":"SUSPENDED"}]}`), errPrecondition},
		"組織に同じ名前のアカウントが2つ在る":               {ok(`{"Accounts":[{"Id":"111111111111","Name":"tabp-security","State":"ACTIVE"},{"Id":"222222222222","Name":"tabp-security","State":"ACTIVE"}]}`), errAccountName},
		"組織の一覧が読めない":                       {ok(`{"Accounts":[]}`), errAWSResponse},
	}

	for name, tc := range orgCases {
		t.Run(name+"なら止め、資格情報のアカウントを読まない", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t, testRegion)
			f.responses[at(testRegion, ec2OrgArgs)] = tc.accounts
			_, err := check(t, f, ec2ImpactOptions(f), &bytes.Buffer{})
			assert.ErrorIs(t, err, tc.sentinel)
			assert.NotContains(t, err.Error(), "222222222222")
			assert.Equal(t, []string{at(testRegion, ec2OrgArgs)}, f.calls)
		})
	}

	t.Run("組織の一覧が拒まれれば、code と操作の名前だけの errAWSFailed で、資格情報のアカウントを読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2OrgArgs)] = fail(t, "An error occurred (AccessDeniedException) when calling the ListAccounts operation: User: arn:aws:sts::111111111111:assumed-role/tabp-ec2-report/alice is not authorized")
		_, err := check(t, f, ec2ImpactOptions(f), &bytes.Buffer{})
		assert.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws organizations list-accounts: AccessDeniedException（ListAccounts）")
		assert.NotContains(t, err.Error(), "111111111111")
		assert.Equal(t, []string{at(testRegion, ec2OrgArgs)}, f.calls)
	})

	t.Run("env が対応表に無ければ、AWS を呼ばずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		o := ec2ImpactOptions(f)
		o.env = "dev"
		_, err := check(t, f, o, &bytes.Buffer{})
		assert.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "env dev は対応表に在りません")
		assert.Empty(t, f.calls)
	})

	for name, caller := range map[string]string{"アカウント ID の無い": `{"Arn":"arn:aws:sts::222222222222:assumed-role/r/alice"}`, "JSON でない": `null`} {
		t.Run(name+"資格情報の応答なら errAWSResponse で、ほかを読まない", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t, testRegion)
			f.responses[at(testRegion, ec2CallerArgs)] = ok(caller)
			_, err := check(t, f, ec2ImpactOptions(f), &bytes.Buffer{})
			assert.ErrorIs(t, err, errAWSResponse)
			assert.Equal(t, []string{at(testRegion, ec2OrgArgs), at(testRegion, ec2CallerArgs)}, f.calls)
		})
	}

	for name, account := range map[string]string{
		"別の env の名前":   `{"AccountName":"tabp-log-archive","AccountState":"ACTIVE"}`,
		"ACTIVE でない状態": `{"AccountName":"tabp-security","AccountState":"SUSPENDED"}`,
		"状態を返さない応答":    `{"AccountName":"tabp-security"}`,
	} {
		t.Run("ID が合っても、資格情報のアカウントが"+name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t, testRegion)
			f.responses[at(testRegion, ec2AccountArgs)] = ok(account)
			_, err := check(t, f, ec2ImpactOptions(f), &bytes.Buffer{})
			assert.ErrorIs(t, err, errPrecondition)
			assert.Contains(t, err.Error(), "ACTIVE の tabp-security ではありません")
		})
	}

	t.Run("アカウントの情報の読み取りが拒まれれば、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2AccountArgs)] = fail(t, strings.Replace(ec2AccessDenied, "DescribeSnapshots", "GetAccountInformation", 1))
		_, err := check(t, f, ec2ImpactOptions(f), &bytes.Buffer{})
		assert.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied（GetAccountInformation）")
		assert.NotContains(t, err.Error(), "alice")
	})
}

func Test_ec2UsableRegions(t *testing.T) {
	t.Parallel()

	t.Run("opt-in が要らないものと opt-in したものを、整列して返す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(testRegion, ec2RegionsArgs)] = ok(`{"Regions":[{"Endpoint":"ec2.us-east-1.amazonaws.com","RegionName":"us-east-1","OptInStatus":"opt-in-not-required"},` +
			`{"Endpoint":"ec2.ap-east-1.amazonaws.com","RegionName":"ap-east-1","OptInStatus":"opted-in"}]}`)
		got, err := ec2UsableRegions(f.client())
		require.NoError(t, err)
		assert.Equal(t, []string{"ap-east-1", "us-east-1"}, got)
		assert.Equal(t, []string{at(testRegion, ec2RegionsArgs)}, f.calls)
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
			f.responses[at(testRegion, ec2RegionsArgs)] = ok(body)
			_, err := ec2UsableRegions(f.client())
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("拒まれれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(testRegion, ec2RegionsArgs)] = fail(t, strings.Replace(ec2AccessDenied, "DescribeSnapshots", "DescribeRegions", 1))
		_, err := ec2UsableRegions(f.client())
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied（DescribeRegions）")
	})
}

func Test_ec2ReadPages(t *testing.T) {
	t.Parallel()

	noop := func([]byte) error { return nil }

	t.Run("CLI の続き読みを止め、サービスの続き（NextToken）を --next-token で最後まで読む", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(`{"Snapshots":[{"SnapshotId":"snap-1"}],"NextToken":"t1"}`)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs, "--next-token", "t1")] = ok(`{"Snapshots":[{"SnapshotId":"snap-2"}]}`)

		var pages []string

		require.NoError(t, ec2ReadPages(f.client(), ec2OtherRegion, ec2Request(ec2SnapshotsArgs), func(body []byte) error {
			pages = append(pages, string(body))

			return nil
		}))
		assert.Len(t, pages, 2)
		assert.Equal(t, []string{at(ec2OtherRegion, ec2SnapshotsArgs), at(ec2OtherRegion, ec2SnapshotsArgs, "--next-token", "t1")}, f.calls)
	})

	t.Run("続きが前と同じなら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(`{"Snapshots":[],"NextToken":"t1"}`)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs, "--next-token", "t1")] = ok(`{"Snapshots":[],"NextToken":"t1"}`)
		err := ec2ReadPages(f.client(), ec2OtherRegion, ec2Request(ec2SnapshotsArgs), noop)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "続き（NextToken）が前に出たものに戻りました")
	})

	t.Run("続きが A・B・A と巡れば、3回目の前で errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(`{"Snapshots":[],"NextToken":"A"}`)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs, "--next-token", "A")] = ok(`{"Snapshots":[],"NextToken":"B"}`)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs, "--next-token", "B")] = ok(`{"Snapshots":[],"NextToken":"A"}`)
		err := ec2ReadPages(f.client(), ec2OtherRegion, ec2Request(ec2SnapshotsArgs), noop)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Len(t, f.calls, 3)
	})

	t.Run("拒まれれば、リージョンと code と操作の名前だけを持つ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = fail(t, ec2AccessDenied)
		err := ec2ReadPages(f.client(), ec2OtherRegion, ec2Request(ec2SnapshotsArgs), noop)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws ec2 describe-snapshots（us-east-1）: AccessDenied（DescribeSnapshots）")
		assert.NotContains(t, err.Error(), "alice")
	})

	for name, body := range map[string]string{"JSON でない応答": `snapshots`, "null": `null`, "NextToken が文字列でない応答": `{"Snapshots":[],"NextToken":1}`} {
		t.Run(name+"なら errAWSResponse で、page を呼ばない", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(body)
			called := false
			err := ec2ReadPages(f.client(), ec2OtherRegion, ec2Request(ec2SnapshotsArgs), func([]byte) error {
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
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(`{"Snapshots":[],"NextToken":"t1"}`)
		err := ec2ReadPages(f.client(), ec2OtherRegion, ec2Request(ec2SnapshotsArgs), func([]byte) error { return errAWSResponse })
		require.ErrorIs(t, err, errAWSResponse)
		assert.Len(t, f.calls, 1)
	})
}

func Test_ec2ReadList(t *testing.T) {
	t.Parallel()

	type snap struct {
		SnapshotID string `json:"SnapshotId"`
	}

	read := func(f *regionAWS) ([]snap, error) {
		return ec2ReadList[snap](f.client(), ec2OtherRegion, "Snapshots", ec2Request(ec2SnapshotsArgs)...)
	}

	t.Run("ページをまたいで key の配列を足す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(`{"Snapshots":[{"SnapshotId":"snap-1"}],"NextToken":"t1"}`)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs, "--next-token", "t1")] = ok(`{"Snapshots":[{"SnapshotId":"snap-2"}]}`)
		got, err := read(f)
		require.NoError(t, err)
		assert.Equal(t, []snap{{"snap-1"}, {"snap-2"}}, got)
	})

	t.Run("2ページ目が key を欠けば errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(`{"Snapshots":[{"SnapshotId":"snap-1"}],"NextToken":"t1"}`)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs, "--next-token", "t1")] = ok(`{}`)
		_, err := read(f)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "Snapshots がありません")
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
			f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(body)
			_, err := read(f)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("空の配列なら空", func(t *testing.T) {
		t.Parallel()

		got, err := read(ec2ImpactWorld(t))
		require.NoError(t, err)
		assert.Empty(t, got)
	})
}

func Test_readEc2Impact(t *testing.T) {
	t.Parallel()

	t.Run("公開の snapshot と、Public の AMI を、リージョンの下に足す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(ec2SnapshotsJSON("snap-1", "snap-2"))
		f.responses[at(ec2OtherRegion, ec2ImagesArgs)] = ok(`{"Images":[{"ImageId":"ami-1","Public":true},{"ImageId":"ami-2","Public":false}]}`)

		found := newEc2ImpactFound()
		require.NoError(t, readEc2Impact(f.client(), ec2OtherRegion, ec2TestWindow, ec2ImpactPlan{snapshotAll: true, imageNew: true}, found))
		assert.Equal(t, ec2Found{ec2OtherRegion: {"snap-1", "snap-2"}}, found.snapshots)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"ami-1"}}, found.images)
	})

	plans := map[string]struct {
		plan ec2ImpactPlan
		want [][]string
	}{
		"snapshot の block_all_sharing": {ec2ImpactPlan{snapshotAll: true}, [][]string{ec2SnapshotsArgs}},
		"snapshot の block_new_sharing": {ec2ImpactPlan{snapshotNew: true}, [][]string{ec2SnapshotsArgs}},
		"AMI の block_new_sharing":      {ec2ImpactPlan{imageNew: true}, [][]string{ec2ImagesArgs}},
		"http_tokens_enforced":         {ec2ImpactPlan{enforced: true}, [][]string{ec2TemplatesArgs, ec2GroupsArgs, ec2ConfigsArgs}},
		"http_tokens の required":       {ec2ImpactPlan{required: true}, [][]string{ec2InstancesArgs}},
		"どれも課さない":                      {ec2ImpactPlan{}, nil},
	}

	for name, tc := range plans {
		t.Run(name+"だけを課せば、その読み取りだけを起動する", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			require.NoError(t, readEc2Impact(f.client(), ec2OtherRegion, ec2TestWindow, tc.plan, newEc2ImpactFound()))

			want := make([]string, len(tc.want))
			for i, args := range tc.want {
				want[i] = at(ec2OtherRegion, args)
			}

			assert.Equal(t, want, append([]string{}, f.calls...))
		})
	}

	for name, tc := range map[string]struct {
		args []string
		body string
	}{
		"SnapshotId の無い snapshot": {ec2SnapshotsArgs, `{"Snapshots":[{"State":"completed"}]}`},
		"ImageId の無い AMI":         {ec2ImagesArgs, `{"Images":[{"Public":true}]}`},
		"Public の無い AMI":          {ec2ImagesArgs, `{"Images":[{"ImageId":"ami-1"}]}`},
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[at(ec2OtherRegion, tc.args)] = ok(tc.body)
			err := readEc2Impact(f.client(), ec2OtherRegion, ec2TestWindow, ec2ImpactPlan{snapshotAll: true, imageNew: true}, newEc2ImpactFound())
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("読み取りが拒まれれば errAWSFailed で、後の読み取りをしない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = fail(t, ec2AccessDenied)
		err := readEc2Impact(f.client(), ec2OtherRegion, ec2TestWindow, ec2ImpactPlan{snapshotAll: true, imageNew: true, enforced: true, required: true}, newEc2ImpactFound())
		require.ErrorIs(t, err, errAWSFailed)
		assert.Len(t, f.calls, 1)
	})
}

func Test_addEc2TemplateVersions(t *testing.T) {
	t.Parallel()

	t.Run("optional の版と指定の無い版を分け、同じ版を重ねず、required の版を足さない", func(t *testing.T) {
		t.Parallel()

		versions := ec2Versions(t, ec2TemplatesJSON(
			ec2TemplateJSON("lt-0aaa", 1, true, "optional"),
			ec2TemplateJSON("lt-0aaa", 1, true, "optional"),
			ec2TemplateJSON("lt-0aaa", 4, false, "optional"),
			ec2TemplateJSON("lt-0bbb", 2, true, "required"),
			ec2TemplateJSON("lt-0ccc", 1, true, ""),
		))

		found := newEc2ImpactFound()
		require.NoError(t, addEc2TemplateVersions("w", testRegion, versions, found))
		assert.Equal(t, ec2Found{testRegion: {"lt-0aaa 版 1", "lt-0aaa 版 4"}}, found.templates)
		assert.Equal(t, ec2Found{testRegion: {"lt-0ccc 版 1"}}, found.templatesUnset)
	})

	for name, body := range map[string]string{
		"LaunchTemplateId の無い版":   `{"LaunchTemplateVersions":[{"VersionNumber":1,"LaunchTemplateData":{}}]}`,
		"VersionNumber の無い版":      `{"LaunchTemplateVersions":[{"LaunchTemplateId":"lt-1","LaunchTemplateData":{}}]}`,
		"LaunchTemplateData の無い版": `{"LaunchTemplateVersions":[{"LaunchTemplateId":"lt-1","VersionNumber":1}]}`,
		"HttpTokens が空文字の版":       `{"LaunchTemplateVersions":[{"LaunchTemplateId":"lt-1","VersionNumber":1,"LaunchTemplateData":{"MetadataOptions":{"HttpTokens":""}}}]}`,
		"HttpTokens が知らない値の版":     ec2TemplatesJSON(ec2TemplateJSON("lt-1", 1, true, "disabled")),
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			err := addEc2TemplateVersions("w", testRegion, ec2Versions(t, body), newEc2ImpactFound())
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_readEc2PinnedVersions(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, body string) (map[string][]string, error) {
		t.Helper()

		f := ec2ImpactWorld(t)
		f.responses[at(testRegion, ec2GroupsArgs)] = ok(body)

		return readEc2PinnedVersions(f.client(), testRegion)
	}

	t.Run("group の起動テンプレートと MixedInstancesPolicy とその overrides が番号で名指す版を、ID か名前ごとに整列して集める", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, ec2GroupsJSON(
			`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-0aaa","LaunchTemplateName":"web","Version":"10"}}`,
			`{"AutoScalingGroupName":"b","LaunchTemplate":{"LaunchTemplateId":"lt-0aaa","Version":"2"}}`,
			`{"AutoScalingGroupName":"c","MixedInstancesPolicy":{"LaunchTemplate":{"LaunchTemplateSpecification":{"LaunchTemplateName":"batch","Version":"3"},`+
				`"Overrides":[{"InstanceType":"t3.micro","LaunchTemplateSpecification":{"LaunchTemplateId":"lt-0bbb","Version":"7"}},{"InstanceType":"t3.small"}]}}}`,
			`{"AutoScalingGroupName":"d","LaunchTemplate":{"LaunchTemplateId":"lt-0ccc","Version":"$Latest"}}`,
			`{"AutoScalingGroupName":"e","LaunchTemplate":{"LaunchTemplateId":"lt-0ddd","Version":"$Default"}}`,
			`{"AutoScalingGroupName":"f","LaunchTemplate":{"LaunchTemplateId":"lt-0eee"}}`,
			`{"AutoScalingGroupName":"g","LaunchConfigurationName":"old-lc"}`,
			`{"AutoScalingGroupName":"h","LaunchTemplate":{"LaunchTemplateId":"lt-0aaa","Version":"2"}}`,
		))
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{
			"--launch-template-id lt-0aaa": {"2", "10"},
			"--launch-template-name batch": {"3"},
			"--launch-template-id lt-0bbb": {"7"},
		}, got)
	})

	t.Run("group が無ければ空", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, ec2NoGroups)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("続きの在る一覧を最後まで読む", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(testRegion, ec2GroupsArgs)] = ok(`{"AutoScalingGroups":[],"NextToken":"t1"}`)
		f.responses[at(testRegion, ec2GroupsArgs, "--next-token", "t1")] = ok(ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-0aaa","Version":"5"}}`))
		got, err := readEc2PinnedVersions(f.client(), testRegion)
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{"--launch-template-id lt-0aaa": {"5"}}, got)
	})

	for name, body := range map[string]string{
		"名前の無い group":             ec2GroupsJSON(`{"LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"1"}}`),
		"ID も名前も無い名指し":            ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"Version":"1"}}`),
		"番号でも $ でもない版":            ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"latest"}}`),
		"0 の版":                    ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"0"}}`),
		"先頭に 0 の付いた版":             ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"01"}}`),
		"AutoScalingGroups の無い応答": `{}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, body)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_readEc2LaunchSettings(t *testing.T) {
	t.Parallel()

	t.Run("既定と最新の版、group が名指す版、起動設定を読み、optional と指定の無いものを分ける", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2TemplatesArgs)] = ok(ec2TemplatesJSON(
			ec2TemplateJSON("lt-0aaa", 1, true, "required"),
			ec2TemplateJSON("lt-0ccc", 1, true, ""),
		))
		f.responses[at(ec2OtherRegion, ec2GroupsArgs)] = ok(ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-0aaa","Version":"3"}}`))
		f.responses[at(ec2OtherRegion, ec2PinnedArgs("--launch-template-id", "lt-0aaa", "3"))] = ok(ec2TemplatesJSON(ec2TemplateJSON("lt-0aaa", 3, false, "optional")))
		f.responses[at(ec2OtherRegion, ec2ConfigsArgs)] = ok(ec2ConfigsJSON(
			ec2ConfigJSON("old-lc", "optional"), ec2ConfigJSON("new-lc", "required"), ec2ConfigJSON("bare-lc", ""),
			`{"LaunchConfigurationName":"half-lc","MetadataOptions":{"HttpEndpoint":"enabled"}}`,
		))

		found := newEc2ImpactFound()
		require.NoError(t, readEc2LaunchSettings(f.client(), ec2OtherRegion, found))
		assert.Equal(t, ec2Found{ec2OtherRegion: {"lt-0aaa 版 3"}}, found.templates)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"lt-0ccc 版 1"}}, found.templatesUnset)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"old-lc", "bare-lc", "half-lc"}}, found.launchConfigs)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"bare-lc", "half-lc"}}, found.launchConfigsUnset)
		assert.Equal(t, []string{
			at(ec2OtherRegion, ec2TemplatesArgs), at(ec2OtherRegion, ec2GroupsArgs),
			at(ec2OtherRegion, ec2PinnedArgs("--launch-template-id", "lt-0aaa", "3")), at(ec2OtherRegion, ec2ConfigsArgs),
		}, f.calls)
	})

	t.Run("名前で名指された版は、名前で読む", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2GroupsArgs)] = ok(ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateName":"web","Version":"2"}}`))
		f.responses[at(ec2OtherRegion, ec2PinnedArgs("--launch-template-name", "web", "2"))] = ok(ec2TemplatesJSON(ec2TemplateJSON("lt-0web", 2, false, "optional")))

		found := newEc2ImpactFound()
		require.NoError(t, readEc2LaunchSettings(f.client(), ec2OtherRegion, found))
		assert.Equal(t, ec2Found{ec2OtherRegion: {"lt-0web 版 2"}}, found.templates)
	})

	t.Run("引数の列で引くので、$Default と $Latest を1つにした引数の応答には当たらない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.lenient = true
		delete(f.responses, at(ec2AnyRegion, ec2TemplatesArgs))
		f.responses[at(ec2AnyRegion, []string{"ec2", "describe-launch-template-versions", "--versions", "$Default $Latest", "--include-managed-resources"})] = ok(ec2NoTemplates)
		err := readEc2LaunchSettings(f.client(), ec2OtherRegion, newEc2ImpactFound())
		require.ErrorIs(t, err, errAWSFailed)
		assert.Equal(t, []string{at(ec2OtherRegion, ec2TemplatesArgs)}, f.unexpected)
	})

	for name, tc := range map[string]struct {
		args []string
		body string
	}{
		"LaunchTemplateData の無い版":       {ec2TemplatesArgs, `{"LaunchTemplateVersions":[{"LaunchTemplateId":"lt-1","VersionNumber":1}]}`},
		"LaunchConfigurationName の無い設定": {ec2ConfigsArgs, `{"LaunchConfigurations":[{"MetadataOptions":{"HttpTokens":"optional"}}]}`},
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[at(ec2OtherRegion, tc.args)] = ok(tc.body)
			require.ErrorIs(t, readEc2LaunchSettings(f.client(), ec2OtherRegion, newEc2ImpactFound()), errAWSResponse)
		})
	}

	for _, v := range []string{"", "disabled"} {
		t.Run("HttpTokens が "+strconv.Quote(v)+" の起動設定なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[at(ec2OtherRegion, ec2ConfigsArgs)] = ok(ec2ConfigsJSON(`{"LaunchConfigurationName":"lc","MetadataOptions":{"HttpTokens":` + strconv.Quote(v) + `}}`))
			err := readEc2LaunchSettings(f.client(), ec2OtherRegion, newEc2ImpactFound())
			require.ErrorIs(t, err, errAWSResponse)
			assert.Contains(t, err.Error(), "autoscaling describe-launch-configurations（us-east-1）")
		})
	}

	t.Run("既定か最新の版と、group が番号で名指す版が同じなら、1件に数える", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2TemplatesArgs)] = ok(ec2TemplatesJSON(ec2TemplateJSON("lt-0aaa", 3, true, "optional")))
		f.responses[at(ec2OtherRegion, ec2GroupsArgs)] = ok(ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-0aaa","Version":"3"}}`))
		f.responses[at(ec2OtherRegion, ec2PinnedArgs("--launch-template-id", "lt-0aaa", "3"))] = ok(ec2TemplatesJSON(ec2TemplateJSON("lt-0aaa", 3, true, "optional")))

		found := newEc2ImpactFound()
		require.NoError(t, readEc2LaunchSettings(f.client(), ec2OtherRegion, found))
		assert.Equal(t, ec2Found{ec2OtherRegion: {"lt-0aaa 版 3"}}, found.templates)
	})

	for name, body := range map[string]string{
		"名指した版の一部しか返さない": ec2TemplatesJSON(ec2TemplateJSON("lt-1", 3, false, "required")),
		"名指さない版も返す":      ec2TemplatesJSON(ec2TemplateJSON("lt-1", 2, false, "required"), ec2TemplateJSON("lt-1", 3, false, "required"), ec2TemplateJSON("lt-1", 4, false, "required")),
		"同じ版を2回返す":       ec2TemplatesJSON(ec2TemplateJSON("lt-1", 2, false, "required"), ec2TemplateJSON("lt-1", 3, false, "required"), ec2TemplateJSON("lt-1", 3, false, "required")),
		"版を1つも返さない":      ec2NoTemplates,
	} {
		t.Run("group が名指した版 2・3 に対し、応答が"+name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[at(ec2OtherRegion, ec2GroupsArgs)] = ok(ec2GroupsJSON(
				`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"3"}}`,
				`{"AutoScalingGroupName":"b","LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"2"}}`))
			f.responses[at(ec2OtherRegion, ec2PinnedArgs("--launch-template-id", "lt-1", "2", "3"))] = ok(body)
			err := readEc2LaunchSettings(f.client(), ec2OtherRegion, newEc2ImpactFound())
			require.ErrorIs(t, err, errAWSResponse)
			assert.Contains(t, err.Error(), "--launch-template-id lt-1 の版 [2 3] を名指したが")
		})
	}

	t.Run("group が名指した版 2・3 を、応答がちょうど返せば読める", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2GroupsArgs)] = ok(ec2GroupsJSON(
			`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"3"}}`,
			`{"AutoScalingGroupName":"b","LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"2"}}`))
		f.responses[at(ec2OtherRegion, ec2PinnedArgs("--launch-template-id", "lt-1", "2", "3"))] = ok(ec2TemplatesJSON(
			ec2TemplateJSON("lt-1", 3, false, "required"), ec2TemplateJSON("lt-1", 2, false, "required")))
		require.NoError(t, readEc2LaunchSettings(f.client(), ec2OtherRegion, newEc2ImpactFound()))
	})

	t.Run("group が名指す版の応答の形が欠ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2GroupsArgs)] = ok(ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"2"}}`))
		f.responses[at(ec2OtherRegion, ec2PinnedArgs("--launch-template-id", "lt-1", "2"))] = ok(`{"LaunchTemplateVersions":[{"LaunchTemplateId":"lt-1"}]}`)
		require.ErrorIs(t, readEc2LaunchSettings(f.client(), ec2OtherRegion, newEc2ImpactFound()), errAWSResponse)
	})

	for name, args := range map[string][]string{
		"group の一覧":   ec2GroupsArgs,
		"group が名指す版": ec2PinnedArgs("--launch-template-id", "lt-1", "2"),
		"起動設定":        ec2ConfigsArgs,
	} {
		t.Run(name+"の読み取りが拒まれれば errAWSFailed", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[at(ec2OtherRegion, ec2GroupsArgs)] = ok(ec2GroupsJSON(`{"AutoScalingGroupName":"a","LaunchTemplate":{"LaunchTemplateId":"lt-1","Version":"2"}}`))
			f.responses[at(ec2OtherRegion, ec2PinnedArgs("--launch-template-id", "lt-1", "2"))] = ok(ec2TemplatesJSON(ec2TemplateJSON("lt-1", 2, false, "required")))
			f.responses[at(ec2OtherRegion, args)] = fail(t, ec2AccessDenied)
			require.ErrorIs(t, readEc2LaunchSettings(f.client(), ec2OtherRegion, newEc2ImpactFound()), errAWSFailed)
		})
	}
}

func Test_readEc2Instances(t *testing.T) {
	t.Parallel()

	t.Run("optional の instance を、実行中か起動中で使ったもの・使っていないものと、止まっているか止まりかけのものに分ける", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2InstancesArgs)] = ok(ec2ReservationsJSON(
			ec2InstanceJSON("i-used", "running", "optional"),
			ec2InstanceJSON("i-unused", "running", "optional"),
			ec2InstanceJSON("i-pending", "pending", "optional"),
			ec2InstanceJSON("i-stopping", "stopping", "optional"),
			ec2InstanceJSON("i-stopped", "stopped", "optional"),
			ec2InstanceJSON("i-required", "running", "required"),
		))
		f.responses[at(ec2OtherRegion, ec2Metric("i-used"))] = ok(ec2DatapointsJSON(0, 1))
		f.responses[at(ec2OtherRegion, ec2Metric("i-unused"))] = ok(ec2DatapointsJSON(0, 0))
		f.responses[at(ec2OtherRegion, ec2Metric("i-pending"))] = ok(ec2DatapointsJSON(4))

		found := newEc2ImpactFound()
		require.NoError(t, readEc2Instances(f.client(), ec2OtherRegion, ec2TestWindow, found))
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-used", "i-pending"}}, found.imdsUsed)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-unused"}}, found.imdsUnused)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-stopping", "i-stopped"}}, found.stopped)
		assert.Equal(t, 3, f.ran("cloudwatch get-metric-statistics"), "止まっているものと required のものの値は読まない")
	})

	for name, body := range map[string]string{
		"Instances の無い Reservation":    `{"Reservations":[{"ReservationId":"r-1"}]}`,
		"InstanceId の無い instance":      ec2ReservationsJSON(`{"State":{"Name":"running"},"MetadataOptions":{"HttpTokens":"optional"}}`),
		"State の無い instance":           ec2ReservationsJSON(`{"InstanceId":"i-1","MetadataOptions":{"HttpTokens":"optional"}}`),
		"State.Name の無い instance":      ec2ReservationsJSON(`{"InstanceId":"i-1","State":{"Code":16},"MetadataOptions":{"HttpTokens":"optional"}}`),
		"MetadataOptions の無い instance": ec2ReservationsJSON(`{"InstanceId":"i-1","State":{"Name":"running"}}`),
		"HttpTokens の無い instance":      ec2ReservationsJSON(`{"InstanceId":"i-1","State":{"Name":"running"},"MetadataOptions":{"HttpEndpoint":"enabled"}}`),
		"知らない状態（terminated）の instance": ec2ReservationsJSON(`{"InstanceId":"i-1","State":{"Name":"terminated"},"MetadataOptions":{"HttpTokens":"optional"}}`),
		"知らない状態の required の instance":  ec2ReservationsJSON(`{"InstanceId":"i-1","State":{"Name":"shutting-down"},"MetadataOptions":{"HttpTokens":"required"}}`),
	} {
		t.Run(name+"なら errAWSResponse で、値を読まない", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[at(ec2OtherRegion, ec2InstancesArgs)] = ok(body)
			require.ErrorIs(t, readEc2Instances(f.client(), ec2OtherRegion, ec2TestWindow, newEc2ImpactFound()), errAWSResponse)
			assert.Zero(t, f.ran("cloudwatch get-metric-statistics"))
		})
	}

	t.Run("window の始まりより後に起動し、合計が 0 のものは、使っていないものに数えず、観測しきれていないものにする", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2InstancesArgs)] = ok(ec2ReservationsJSON(
			ec2InstanceLaunchedJSON("i-at-start", "running", "optional", "2026-10-22T00:00:00+00:00"),
			ec2InstanceLaunchedJSON("i-young", "running", "optional", "2026-10-22T00:00:01+00:00"),
			ec2InstanceLaunchedJSON("i-young-pending", "pending", "optional", "2026-11-25T23:59:59.000Z"),
			ec2InstanceLaunchedJSON("i-young-used", "running", "optional", "2026-11-20T00:00:00+00:00"),
			ec2InstanceLaunchedJSON("i-young-stopped", "stopped", "optional", "2026-11-20T00:00:00+00:00"),
		))
		f.responses[at(ec2OtherRegion, ec2Metric("i-at-start"))] = ok(ec2NoDatapoints)
		f.responses[at(ec2OtherRegion, ec2Metric("i-young"))] = ok(ec2DatapointsJSON(0))
		f.responses[at(ec2OtherRegion, ec2Metric("i-young-pending"))] = ok(ec2NoDatapoints)
		f.responses[at(ec2OtherRegion, ec2Metric("i-young-used"))] = ok(ec2DatapointsJSON(1))

		found := newEc2ImpactFound()
		require.NoError(t, readEc2Instances(f.client(), ec2OtherRegion, ec2TestWindow, found))
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-at-start"}}, found.imdsUnused, "始まりちょうどに起動したものは、期間のすべてを観測している")
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-young", "i-young-pending"}}, found.imdsYoung)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-young-used"}}, found.imdsUsed)
		assert.Equal(t, ec2Found{ec2OtherRegion: {"i-young-stopped"}}, found.stopped)
	})

	for name, launched := range map[string]string{"LaunchTime の無い": "", "LaunchTime が時刻として読めない": "yesterday"} {
		t.Run(name+" instance なら errAWSResponse で、値を読まない", func(t *testing.T) {
			t.Parallel()

			body := ec2InstanceLaunchedJSON("i-1", "running", "optional", launched)
			if launched == "" {
				body = strings.Replace(body, `"LaunchTime":"",`, "", 1)
			}

			f := ec2ImpactWorld(t)
			f.responses[at(ec2OtherRegion, ec2InstancesArgs)] = ok(ec2ReservationsJSON(body))
			err := readEc2Instances(f.client(), ec2OtherRegion, ec2TestWindow, newEc2ImpactFound())
			require.ErrorIs(t, err, errAWSResponse)
			assert.Contains(t, err.Error(), "LaunchTime")
			assert.Zero(t, f.ran("cloudwatch get-metric-statistics"))
		})
	}

	for _, v := range []string{"", "disabled"} {
		t.Run("HttpTokens が "+strconv.Quote(v)+" の instance なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := ec2ImpactWorld(t)
			f.responses[at(ec2OtherRegion, ec2InstancesArgs)] = ok(ec2ReservationsJSON(ec2InstanceJSON("i-1", "running", v)))
			err := readEc2Instances(f.client(), ec2OtherRegion, ec2TestWindow, newEc2ImpactFound())
			require.ErrorIs(t, err, errAWSResponse)
			assert.Contains(t, err.Error(), "ec2 describe-instances（us-east-1）")
		})
	}

	t.Run("Reservation が空の Instances を持つのは、読める", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2InstancesArgs)] = ok(ec2ReservationsJSON())
		require.NoError(t, readEc2Instances(f.client(), ec2OtherRegion, ec2TestWindow, newEc2ImpactFound()))
	})

	t.Run("値の読み取りが拒まれれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2InstancesArgs)] = ok(ec2ReservationsJSON(ec2InstanceJSON("i-1", "running", "optional")))
		f.responses[at(ec2OtherRegion, ec2Metric("i-1"))] = fail(t, strings.Replace(ec2AccessDenied, "DescribeSnapshots", "GetMetricStatistics", 1))
		err := readEc2Instances(f.client(), ec2OtherRegion, ec2TestWindow, newEc2ImpactFound())
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws cloudwatch get-metric-statistics（us-east-1）: AccessDenied（GetMetricStatistics）")
	})
}

func Test_ec2NoTokenSum(t *testing.T) {
	t.Parallel()

	t.Run("window の両端を、InstanceId の次元・1時間・Sum で読んで足す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2Metric("i-1"))] = ok(ec2DatapointsJSON(1, 2.5))
		got, err := ec2NoTokenSum(f.client(), ec2OtherRegion, "i-1", ec2TestWindow)
		require.NoError(t, err)
		assert.InDelta(t, 3.5, got, 0)
		assert.Equal(t, []string{at(ec2OtherRegion, ec2Metric("i-1"))}, f.calls)
	})

	t.Run("時の途中の now から作った window は、両端を時の頭で渡す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2MetricArgs("i-1", "2026-10-22T13:00:00Z", "2026-11-26T13:00:00Z"))] = ok(ec2NoDatapoints)
		_, err := ec2NoTokenSum(f.client(), ec2OtherRegion, "i-1", ec2NoTokenRange(time.Date(2026, 11, 26, 12, 34, 0, 0, time.UTC)))
		require.NoError(t, err)
	})

	t.Run("点が無ければ0", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(ec2OtherRegion, ec2Metric("i-1"))] = ok(ec2NoDatapoints)
		got, err := ec2NoTokenSum(f.client(), ec2OtherRegion, "i-1", ec2TestWindow)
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
			f.responses[at(ec2OtherRegion, ec2Metric("i-1"))] = ok(body)
			_, err := ec2NoTokenSum(f.client(), ec2OtherRegion, "i-1", ec2TestWindow)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

// ec2CleanJudged は、ec2PoliciesTF の課す値で、付けると変わるものが何も無いときの judgeEc2Impact の行。
const ec2CleanJudged = "✅ snapshot_block_public_access.state = block_all_sharing: 公開の snapshot が無い\n" +
	"  注記: image_block_public_access.state = block_new_sharing: 公開の AMI が 0 件在る。在るものは公開のまま残り、新しく公開できなくなる\n" +
	"✅ instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版か、Auto Scaling group が番号で名指す版で、HttpTokens が optional の起動テンプレートの版が無い\n" +
	"  注記: instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版か、Auto Scaling group が番号で名指す版で、HttpTokens の指定が無い起動テンプレートの版が 0 件在る。アカウントの既定に従い、付けると required になるので起動は失敗しない\n" +
	"✅ instance_metadata_defaults.http_tokens_enforced = enabled: HttpTokens が optional か指定の無い起動設定が無い\n" +
	"✅ instance_metadata_defaults.http_tokens = required: 実行中か起動中で HttpTokens が optional の instance のうち、直近35日（2026-10-22T00:00:00Z から 2026-11-26T00:00:00Z）に IMDSv1 を使ったもの（MetadataNoToken の1時間ごとの合計が 0 より大きい）が無い\n" +
	"  注記: instance_metadata_defaults.http_tokens = required: 実行中か起動中で HttpTokens が optional の instance のうち、直近35日（2026-10-22T00:00:00Z から 2026-11-26T00:00:00Z）に IMDSv1 を使っていないものが 0 件在る\n" +
	"  注記: instance_metadata_defaults.http_tokens = required: 止まっているか止まりかけで HttpTokens が optional の instance が 0 件在る。起動したときに IMDSv1 を使うかは読めない\n"

func Test_judgeEc2Impact(t *testing.T) {
	t.Parallel()

	// judge は、judgeEc2Impact の出力と、❌ の数。
	judge := func(f ec2ImpactFound, plan ec2ImpactPlan, showIDs bool) (string, int) {
		var out bytes.Buffer

		r := newReport(&out, "t")
		judgeEc2Impact(r, &out, showIDs, f, plan, ec2TestWindow)

		return out.String(), r.ngs
	}

	all := ec2ImpactPlan{snapshotAll: true, imageNew: true, enforced: true, required: true}

	t.Run("付けると変わるものが無ければ ✅ と0件の注記だけを出す", func(t *testing.T) {
		t.Parallel()

		out, ngs := judge(newEc2ImpactFound(), all, false)
		assert.Zero(t, ngs)
		assert.Equal(t, "# t\n"+ec2CleanJudged, out)
	})

	found := func() ec2ImpactFound {
		f := newEc2ImpactFound()
		f.snapshots[ec2OtherRegion] = []string{"snap-1"}
		f.images[ec2OtherRegion] = []string{"ami-1", "ami-2"}
		f.templates[testRegion] = []string{"lt-1 版 3"}
		f.templatesUnset[testRegion] = []string{"lt-2 版 1"}
		f.launchConfigs[testRegion] = []string{"old-lc", "bare-lc"}
		f.launchConfigsUnset[testRegion] = []string{"bare-lc"}
		f.imdsUsed[testRegion] = []string{"i-used"}
		f.imdsUnused[testRegion] = []string{"i-unused"}
		f.imdsYoung[ec2OtherRegion] = []string{"i-young"}
		f.stopped[ec2OtherRegion] = []string{"i-stopped"}

		return f
	}

	t.Run("IMDSv1 を使ったものが無くても、観測しきれていない instance が在れば、その項目に ✅ を出さず ❌ にする", func(t *testing.T) {
		t.Parallel()

		f := newEc2ImpactFound()
		f.imdsYoung[testRegion] = []string{"i-young"}
		out, ngs := judge(f, ec2ImpactPlan{required: true}, false)
		assert.Equal(t, 1, ngs)
		assert.Contains(t, out, "❌ instance_metadata_defaults.http_tokens = required: 実行中か起動中で HttpTokens が optional の instance のうち、直近35日（2026-10-22T00:00:00Z から 2026-11-26T00:00:00Z）の始まりより後に起動したもの（停止と起動で起動の時刻が新しくなったものを含む）が 1 件在り、IMDSv1 を使うかを観測しきれていないので判定できない（ap-northeast-1 1件）\n")
		assert.NotContains(t, out, "✅ instance_metadata_defaults.http_tokens = required")
	})

	t.Run("付けると変わるものが在れば ❌ と注記を、ID を伏せてリージョンごとの件数で出す", func(t *testing.T) {
		t.Parallel()

		out, ngs := judge(found(), all, false)
		assert.Equal(t, 5, ngs)
		assert.Equal(t, "# t\n"+
			"❌ snapshot_block_public_access.state = block_all_sharing: 公開の snapshot が 1 件在り、付けると非公開になる（us-east-1 1件）\n"+
			"  注記: image_block_public_access.state = block_new_sharing: 公開の AMI が 2 件在る。在るものは公開のまま残り、新しく公開できなくなる（us-east-1 2件）\n"+
			"❌ instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版か、Auto Scaling group が番号で名指す版で、HttpTokens が optional の起動テンプレートの版が 1 件在り、付けるとその版での起動が失敗する（ap-northeast-1 1件）\n"+
			"  注記: instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版か、Auto Scaling group が番号で名指す版で、HttpTokens の指定が無い起動テンプレートの版が 1 件在る。アカウントの既定に従い、付けると required になるので起動は失敗しない（ap-northeast-1 1件）\n"+
			"❌ instance_metadata_defaults.http_tokens_enforced = enabled: HttpTokens が optional か指定の無い起動設定が 2 件在り（うち指定の無いもの 1 件。Auto Scaling は指定が無ければ optional にする）、付けるとそれでの起動が失敗する（ap-northeast-1 2件）\n"+
			"❌ instance_metadata_defaults.http_tokens = required: 実行中か起動中で HttpTokens が optional の instance のうち、直近35日（2026-10-22T00:00:00Z から 2026-11-26T00:00:00Z）に IMDSv1 を使ったもの（MetadataNoToken の1時間ごとの合計が 0 より大きい）が 1 件在り、同じ設定で新しく起動する instance（Auto Scaling の置き換えなど）が IMDSv1 を使えなくなる（ap-northeast-1 1件）\n"+
			"❌ instance_metadata_defaults.http_tokens = required: 実行中か起動中で HttpTokens が optional の instance のうち、直近35日（2026-10-22T00:00:00Z から 2026-11-26T00:00:00Z）の始まりより後に起動したもの（停止と起動で起動の時刻が新しくなったものを含む）が 1 件在り、IMDSv1 を使うかを観測しきれていないので判定できない（us-east-1 1件）\n"+
			"  注記: instance_metadata_defaults.http_tokens = required: 実行中か起動中で HttpTokens が optional の instance のうち、直近35日（2026-10-22T00:00:00Z から 2026-11-26T00:00:00Z）に IMDSv1 を使っていないものが 1 件在る（ap-northeast-1 1件）\n"+
			"  注記: instance_metadata_defaults.http_tokens = required: 止まっているか止まりかけで HttpTokens が optional の instance が 1 件在る。起動したときに IMDSv1 を使うかは読めない（us-east-1 1件）\n",
			out)

		for _, id := range []string{"snap-1", "ami-1", "lt-1", "lt-2", "old-lc", "bare-lc", "i-used", "i-unused", "i-young", "i-stopped"} {
			assert.NotContains(t, out, id)
		}
	})

	t.Run("ID を出せば、リージョンごとに ID を出す", func(t *testing.T) {
		t.Parallel()

		out, ngs := judge(found(), all, true)
		assert.Equal(t, 5, ngs)
		assert.Contains(t, out, "公開の snapshot が 1 件在り、付けると非公開になる（us-east-1: snap-1）\n")
		assert.Contains(t, out, "公開の AMI が 2 件在る。在るものは公開のまま残り、新しく公開できなくなる（us-east-1: ami-1・ami-2）\n")
		assert.Contains(t, out, "起動テンプレートの版が 1 件在り、付けるとその版での起動が失敗する（ap-northeast-1: lt-1 版 3）\n")
		assert.Contains(t, out, "付けると required になるので起動は失敗しない（ap-northeast-1: lt-2 版 1）\n")
		assert.Contains(t, out, "付けるとそれでの起動が失敗する（ap-northeast-1: old-lc・bare-lc）\n")
		assert.Contains(t, out, "IMDSv1 を使えなくなる（ap-northeast-1: i-used）\n")
		assert.Contains(t, out, "使っていないものが 1 件在る（ap-northeast-1: i-unused）\n")
		assert.Contains(t, out, "IMDSv1 を使うかを観測しきれていないので判定できない（us-east-1: i-young）\n")
		assert.Contains(t, out, "起動したときに IMDSv1 を使うかは読めない（us-east-1: i-stopped）\n")
	})

	t.Run("http_tokens に required を課さず enforced だけを課せば、HttpTokens の指定が無い版を ❌ にする", func(t *testing.T) {
		t.Parallel()

		out, ngs := judge(found(), ec2ImpactPlan{enforced: true}, false)
		assert.Equal(t, 3, ngs)
		assert.Contains(t, out, "❌ instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版か、Auto Scaling group が番号で名指す版で、"+
			"HttpTokens の指定が無い起動テンプレートの版が 1 件在る。ec2-defaults が http_tokens に required を課さないので、アカウントか AMI の既定に従って optional になりえて、"+
			"付けるとその版での起動が失敗しうる（ap-northeast-1 1件）\n")
		assert.NotContains(t, out, "注記: instance_metadata_defaults.http_tokens_enforced")
	})

	t.Run("http_tokens に required を課さず enforced だけを課し、HttpTokens の指定が無い版が無ければ ✅", func(t *testing.T) {
		t.Parallel()

		out, ngs := judge(newEc2ImpactFound(), ec2ImpactPlan{enforced: true}, false)
		assert.Zero(t, ngs)
		assert.Contains(t, out, "✅ instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版か、Auto Scaling group が番号で名指す版で、"+
			"HttpTokens の指定が無い起動テンプレートの版が無い（ec2-defaults が http_tokens に required を課さないので、在ればアカウントか AMI の既定に従う）\n")
	})

	t.Run("http_tokens に required を課せば、HttpTokens の指定が無い版は注記にとどめる", func(t *testing.T) {
		t.Parallel()

		f := newEc2ImpactFound()
		f.templatesUnset[testRegion] = []string{"lt-2 版 1"}
		out, ngs := judge(f, ec2ImpactPlan{enforced: true, required: true}, false)
		assert.Zero(t, ngs)
		assert.Contains(t, out, "  注記: instance_metadata_defaults.http_tokens_enforced = enabled: 既定か最新の版か、Auto Scaling group が番号で名指す版で、"+
			"HttpTokens の指定が無い起動テンプレートの版が 1 件在る。アカウントの既定に従い、付けると required になるので起動は失敗しない（ap-northeast-1 1件）\n")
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

	head := "# 読む先: アカウント tabp-security の、使えるリージョンのうち使うリージョン（一覧は region ap-northeast-1 で読む）\n" +
		"# env security のアカウントで、ec2-defaults を付けると変わって困る resource（3.15 手順3）\n" +
		"✅ 資格情報のアカウントが、組織の tabp-security と同じ ID である\n"

	t.Run("付けると変わるものが無ければ、すべてのリージョンを読んで ✅ で終え、ID を出さない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion, ec2OtherRegion)
		out, err := runEc2Impact(t, f, ec2PoliciesTF, true)
		require.NoError(t, err)
		assert.Equal(t, head+
			"✅ 使えるリージョンを読んだ（2: ap-northeast-1・us-east-1）\n"+
			ec2CleanJudged+
			"# 読まないもの\n"+
			"  instance_metadata_defaults.http_put_response_hop_limit = 2: 既定を変えるだけで、明示した設定は変わらない。hop limit が増えて止まる使い方は無い\n"+
			"  serial_console_access.status = disabled: アカウントの設定そのもので、使っているかは resource から読めない。値が変わるかは手順2 の要約が出し、変わるなら、復旧の手順が serial console に頼るかを所有者に確かめる（3.15 手順3）\n"+
			ec2ImpactRunInstances+"\n",
			out)

		for _, region := range []string{testRegion, ec2OtherRegion} {
			for _, args := range [][]string{ec2SnapshotsArgs, ec2ImagesArgs, ec2TemplatesArgs, ec2GroupsArgs, ec2ConfigsArgs, ec2InstancesArgs} {
				assert.Contains(t, f.calls, at(region, args))
			}
		}

		assert.Len(t, f.calls, 4+2*6)
		assert.NotContains(t, out, "111111111111")
		assert.NotContains(t, out, "222222222222")
	})

	// 使うリージョンの外は SCP が人の profile の要求を拒むので、読まずに名指す。
	t.Run("使うリージョンの外の使えるリージョンは読まずに名指し、使うリージョンだけを読む", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion, "eu-west-1", ec2OtherRegion)
		out, err := runEc2Impact(t, f, ec2PoliciesTF, true)
		require.NoError(t, err)
		assert.Contains(t, out, "✅ 使えるリージョンを読んだ（3: ap-northeast-1・eu-west-1・us-east-1）\n"+
			"# 読まないリージョン（1: eu-west-1）: 使うリージョンの外の要求は、SCP（deny-enable-region）が人の profile に拒む。")

		for _, c := range f.calls {
			assert.NotContains(t, c, "eu-west-1", c)
		}

		assert.Len(t, f.calls, 4+2*6)
	})

	t.Run("使えるリージョンに使うリージョンが1つも無ければ errNG で、リージョンの設定を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, "eu-west-1")
		out, err := runEc2Impact(t, f, ec2PoliciesTF, true)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 使えるリージョンのうち、読む使うリージョン（ap-northeast-1 と us-east-1）が1つも無い")
		assert.Len(t, f.calls, 4)
	})

	t.Run("付けると変わるものが在れば errNG で、ID を伏せる", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion, ec2OtherRegion)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = ok(ec2SnapshotsJSON("snap-0public"))
		f.responses[at(ec2OtherRegion, ec2ImagesArgs)] = ok(ec2ImagesJSON("ami-0public"))
		f.responses[at(testRegion, ec2InstancesArgs)] = ok(ec2ReservationsJSON(ec2InstanceJSON("i-0v1", "running", "optional")))
		f.responses[at(testRegion, ec2Metric("i-0v1"))] = ok(ec2DatapointsJSON(3))

		out, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ snapshot_block_public_access.state = block_all_sharing: 公開の snapshot が 1 件在り、付けると非公開になる（us-east-1 1件）\n")
		assert.Contains(t, out, "  注記: image_block_public_access.state = block_new_sharing: 公開の AMI が 1 件在る。在るものは公開のまま残り、新しく公開できなくなる（us-east-1 1件）\n")
		assert.Contains(t, out, "が 1 件在り、同じ設定で新しく起動する instance（Auto Scaling の置き換えなど）が IMDSv1 を使えなくなる（ap-northeast-1 1件）\n")
		assert.NotContains(t, out, "snap-0public")
		assert.NotContains(t, out, "ami-0public")
		assert.NotContains(t, out, "i-0v1")
	})

	t.Run("-ids なら ID を出す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2SnapshotsArgs)] = ok(ec2SnapshotsJSON("snap-0public"))

		out, err := runEc2Impact(t, f, ec2PoliciesTF, true)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "（ap-northeast-1: snap-0public）\n")
	})

	t.Run("時の途中に打てば、MetadataNoToken の期間を時の頭に揃えて読み、出力に両端を出す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2InstancesArgs)] = ok(ec2ReservationsJSON(ec2InstanceJSON("i-1", "running", "optional")))
		f.responses[at(testRegion, ec2MetricArgs("i-1", "2026-10-22T13:00:00Z", "2026-11-26T13:00:00Z"))] = ok(ec2NoDatapoints)

		o := ec2ImpactOptions(f)
		o.now = func() time.Time { return time.Date(2026, 11, 26, 12, 34, 0, 0, time.UTC) }

		var out bytes.Buffer

		require.NoError(t, checkEc2Impact(o, f.client(), &out, testOrg(t)))
		assert.Contains(t, out.String(), "直近35日（2026-10-22T13:00:00Z から 2026-11-26T13:00:00Z）に IMDSv1 を使っていないものが 1 件在る")
	})

	t.Run("使えるリージョンが0件なら ❌ で、resource を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		out, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 使えるリージョンが1つも無い\n")
		assert.Equal(t, []string{at(testRegion, ec2OrgArgs), at(testRegion, ec2CallerArgs), at(testRegion, ec2AccountArgs), at(testRegion, ec2RegionsArgs)}, f.calls)
	})

	t.Run("読む値を1つも課さなければ ❌ で、resource を読まず、課さない値ごとに読まない理由を出す", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		out, err := runEc2Impact(t, f, ec2PolicyWith(t, map[string]string{
			ec2SnapshotPath: "unblocked", ec2ImagePath: "unblocked", ec2EnforcedPath: "disabled", ec2TokensPath: "optional",
		}), false)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ ec2-defaults が、この入口が読む項目（snapshot_block_public_access.state・image_block_public_access.state・instance_metadata_defaults.http_tokens_enforced・instance_metadata_defaults.http_tokens）に、読む値を課さない\n")
		assert.Contains(t, out, "# 読まないもの\n"+
			"  image_block_public_access.state = unblocked: 付けても在る resource の使い方を止めない値\n"+
			"  instance_metadata_defaults.http_put_response_hop_limit = 2: 既定を変えるだけで、明示した設定は変わらない。hop limit が増えて止まる使い方は無い\n"+
			"  instance_metadata_defaults.http_tokens = optional: 付けても在る resource の使い方を止めない値\n"+
			"  instance_metadata_defaults.http_tokens_enforced = disabled: 付けても在る resource の使い方を止めない値\n"+
			"  serial_console_access.status = disabled: ")
		assert.Contains(t, out, "  snapshot_block_public_access.state = unblocked: 付けても在る resource の使い方を止めない値\n")
		assert.NotContains(t, out, "RunInstances")
		assert.Equal(t, []string{at(testRegion, ec2OrgArgs), at(testRegion, ec2CallerArgs), at(testRegion, ec2AccountArgs), at(testRegion, ec2RegionsArgs)}, f.calls)
	})

	for name, set := range map[string]map[string]string{
		"http_tokens_enforced だけ": {ec2TokensPath: "no_preference"},
		"http_tokens だけ":          {ec2EnforcedPath: "no_preference"},
	} {
		t.Run(name+"が値を課しても、RunInstances を読まないことを出す", func(t *testing.T) {
			t.Parallel()

			out, err := runEc2Impact(t, ec2ImpactWorld(t, testRegion), ec2PolicyWith(t, set), false)
			require.NoError(t, err)
			assert.True(t, strings.HasSuffix(out, ec2ImpactRunInstances+"\n"))
		})
	}

	t.Run("http_tokens が値を課さなければ、instance と MetadataNoToken を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2InstancesArgs)] = ok(ec2ReservationsJSON(ec2InstanceJSON("i-1", "running", "optional")))
		out, err := runEc2Impact(t, f, ec2PolicyWith(t, map[string]string{ec2TokensPath: "no_preference"}), false)
		require.NoError(t, err)
		assert.Zero(t, f.ran("ec2 describe-instances"))
		assert.Zero(t, f.ran("cloudwatch get-metric-statistics"))
		assert.NotContains(t, out, ec2TokensPath+" = required")
	})

	t.Run("http_tokens が値を課さず enforced を課せば、HttpTokens の指定が無い起動テンプレートの版で errNG", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2TemplatesArgs)] = ok(ec2TemplatesJSON(ec2TemplateJSON("lt-0ccc", 1, true, "")))
		out, err := runEc2Impact(t, f, ec2PolicyWith(t, map[string]string{ec2TokensPath: "no_preference"}), false)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "HttpTokens の指定が無い起動テンプレートの版が 1 件在る。ec2-defaults が http_tokens に required を課さないので、アカウントか AMI の既定に従って optional になりえて、付けるとその版での起動が失敗しうる（ap-northeast-1 1件）\n")
	})

	t.Run("http_tokens に required を課せば、HttpTokens の指定が無い起動テンプレートの版が在っても ✅ で終える", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2TemplatesArgs)] = ok(ec2TemplatesJSON(ec2TemplateJSON("lt-0ccc", 1, true, "")))
		out, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.NoError(t, err)
		assert.Contains(t, out, "HttpTokens の指定が無い起動テンプレートの版が 1 件在る。アカウントの既定に従い、付けると required になるので起動は失敗しない（ap-northeast-1 1件）\n")
	})

	t.Run("http_tokens_enforced が値を課さなければ、起動テンプレートと group と起動設定を読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		_, err := runEc2Impact(t, f, ec2PolicyWith(t, map[string]string{ec2EnforcedPath: "no_preference"}), false)
		require.NoError(t, err)
		assert.Zero(t, f.ran("ec2 describe-launch-template-versions"))
		assert.Zero(t, f.ran("autoscaling describe-auto-scaling-groups"))
		assert.Zero(t, f.ran("autoscaling describe-launch-configurations"))
	})

	t.Run("資格情報のアカウントが組織の ID と違えば errPrecondition で、リージョンも resource も読まない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2CallerArgs)] = ok(`{"Account":"333333333333","Arn":"arn:aws:sts::333333333333:assumed-role/r/alice"}`)
		out, err := runEc2Impact(t, f, ec2PoliciesTF, true)
		require.ErrorIs(t, err, errPrecondition)
		assert.Equal(t, []string{at(testRegion, ec2OrgArgs), at(testRegion, ec2CallerArgs)}, f.calls)
		assert.NotContains(t, out+err.Error(), "333333333333")
		assert.NotContains(t, out+err.Error(), "222222222222")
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
		f.responses[at(testRegion, ec2SnapshotsArgs)] = fail(t, ec2AccessDenied)
		out, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "（ap-northeast-1）: AccessDenied（DescribeSnapshots）")
		assert.NotContains(t, out, "✅ snapshot_block_public_access")
		assert.Zero(t, f.ran("ec2 describe-images"))
	})

	t.Run("1つ目のリージョンを読み終えた後に2つ目で拒まれても、errAWSFailed で止め、判定の行を出さない", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion, ec2OtherRegion)
		f.responses[at(ec2OtherRegion, ec2SnapshotsArgs)] = fail(t, ec2AccessDenied)
		out, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "（us-east-1）: AccessDenied（DescribeSnapshots）")
		assert.Contains(t, f.calls, at(testRegion, ec2InstancesArgs))
		assert.NotContains(t, out, "snapshot_block_public_access")
		assert.NotContains(t, out, "# 読まないもの")
	})

	t.Run("JSON でない応答なら errAWSResponse で止める", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2TemplatesArgs)] = ok("LaunchTemplateVersions")
		_, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("リージョンの一覧が読めなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t)
		f.responses[at(testRegion, ec2RegionsArgs)] = ok(`{}`)
		_, err := runEc2Impact(t, f, ec2PoliciesTF, false)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("続きの在る応答を最後まで読み、2ページ目の公開の snapshot も数える", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2SnapshotsArgs)] = ok(`{"Snapshots":[{"SnapshotId":"snap-1"}],"NextToken":"t1"}`)
		f.responses[at(testRegion, ec2SnapshotsArgs, "--next-token", "t1")] = ok(ec2SnapshotsJSON("snap-2"))
		out, err := runEc2Impact(t, f, ec2PoliciesTF, true)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "公開の snapshot が 2 件在り、付けると非公開になる（ap-northeast-1: snap-1・snap-2）\n")
	})

	t.Run("snapshot の block_new_sharing なら、公開の snapshot が在っても注記にとどめ ✅ で終える", func(t *testing.T) {
		t.Parallel()

		f := ec2ImpactWorld(t, testRegion)
		f.responses[at(testRegion, ec2SnapshotsArgs)] = ok(ec2SnapshotsJSON("snap-1"))
		out, err := runEc2Impact(t, f, ec2PolicyWith(t, map[string]string{ec2SnapshotPath: "block_new_sharing"}), false)
		require.NoError(t, err)
		assert.Contains(t, out, "  注記: snapshot_block_public_access.state = block_new_sharing: 公開の snapshot が 1 件在る。在るものは公開のまま残り、新しく公開できなくなる（ap-northeast-1 1件）\n")
	})
}

func Test_ec2Atois(t *testing.T) {
	t.Parallel()

	t.Run("10進の整数の文字列を、順のまま整数にする", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []int{2, 10, 3}, ec2Atois([]string{"2", "10", "3"}))
	})

	t.Run("空なら空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, ec2Atois(nil))
	})
}

func Test_splitEc2Regions(t *testing.T) {
	t.Parallel()

	t.Run("-region と us-east-1 を読み、ほかを読まないに分け、どちらも整列を保つ", func(t *testing.T) {
		t.Parallel()

		read, skipped := splitEc2Regions("ap-northeast-1", []string{"ap-northeast-1", "ap-northeast-2", "eu-west-1", "us-east-1", "us-west-2"})
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, read)
		assert.Equal(t, []string{"ap-northeast-2", "eu-west-1", "us-west-2"}, skipped)
	})

	t.Run("使えるリージョンに使うリージョンが無ければ、読むものは空", func(t *testing.T) {
		t.Parallel()

		read, skipped := splitEc2Regions("ap-northeast-1", []string{"eu-west-1"})
		assert.Empty(t, read)
		assert.Equal(t, []string{"eu-west-1"}, skipped)
	})

	t.Run("-region が us-east-1 でも、同じリージョンを2回読まない", func(t *testing.T) {
		t.Parallel()

		read, _ := splitEc2Regions("us-east-1", []string{"ap-northeast-1", "us-east-1"})
		assert.Equal(t, []string{"us-east-1"}, read)
	})
}

func Test_printEc2Skipped(t *testing.T) {
	t.Parallel()

	t.Run("読まないリージョンを数と名前で出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		printEc2Skipped(&out, []string{"eu-west-1", "us-west-2"})
		assert.Equal(t, "# 読まないリージョン（2: eu-west-1・us-west-2）: 使うリージョンの外の要求は、SCP（deny-enable-region）が人の profile に拒む。"+
			"declarative policy の値は、管理アカウントの ec2-report-check がリージョンごとの要約で見る\n", out.String())
	})

	t.Run("読まないリージョンが無ければ何も出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		printEc2Skipped(&out, nil)
		assert.Empty(t, out.String())
	})
}
