package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	ec2Mgmt     = "111111111111"
	ec2Member   = "222222222222"
	ec2Caller   = "arn:aws:sts::111111111111:assumed-role/tabp-ec2-report/s"
	ec2Bucket   = "tabp-ec2-report-111111111111-ap-northeast-1-an"
	ec2ReportID = "dpr-0abc"

	ec2PoliciesTF = `locals {
	ec2_declarative_policy = {
		ec2_attributes = {
			serial_console_access        = { status = { "@@assign" = "disabled" } }
			image_block_public_access    = { state = { "@@assign" = "block_new_sharing" } }
			snapshot_block_public_access = { state = { "@@assign" = "block_all_sharing" } }
			instance_metadata_defaults = {
				http_tokens                 = { "@@assign" = "required" }
				http_put_response_hop_limit = { "@@assign" = "2" }
				http_endpoint               = { "@@assign" = "no_preference" }
				instance_metadata_tags      = { "@@assign" = "no_preference" }
				http_tokens_enforced        = { "@@assign" = "enabled" }
			}
		}
	}
}
`
	ec2DescribeAll = "ec2 describe-declarative-policies-reports"
	ec2DescribeOne = "ec2 describe-declarative-policies-reports --report-ids " + ec2ReportID
	ec2SummaryCall = "ec2 get-declarative-policies-report-summary --report-id " + ec2ReportID
	ec2ListObjects = "s3api list-objects-v2 --bucket " + ec2Bucket
	ec2StartWrite  = "ec2 start-declarative-policies-report --s3-bucket " + ec2Bucket + " --target-id " + ec2Member
	ec2CancelWrite = "ec2 cancel-declarative-policies-report --report-id " + ec2ReportID
)

// ec2Want は、ec2PoliciesTF の no_preference を除いた期待値。
var ec2Want = map[string]ec2Expectation{
	"serial_console_access.status":                           {"serial_console_access", "SerialConsoleAccessEnabled", "false", false},
	"image_block_public_access.state":                        {"image_block_public_access", "ImageBlockPublicAccessState", `"block-new-sharing"`, false},
	"snapshot_block_public_access.state":                     {"snapshot_block_public_access", "State", `"block-all-sharing"`, false},
	"instance_metadata_defaults.http_tokens":                 {"instance_metadata_defaults", "HttpTokens", `"required"`, false},
	"instance_metadata_defaults.http_put_response_hop_limit": {"instance_metadata_defaults", "HttpPutResponseHopLimit", "2", false},
	"instance_metadata_defaults.http_tokens_enforced":        {"instance_metadata_defaults", "HttpTokensEnforced", `"enabled"`, true},
}

// ec2Measured は、sandbox の report の要約の AttributeName と MostFrequentValue の実測。
var ec2Measured = [][2]string{
	{"allowed_images_settings", `{"State":"disabled"}`},
	{"vpc_encryption_control", `{"State":"default-state","Mode":"unmanaged"}`},
	{"instance_metadata_defaults", `{}`},
	{"serial_console_access", `{"SerialConsoleAccessEnabled":false}`},
	{"vpc_block_public_access", `{"InternetGatewayBlockMode":"block-bidirectional","ExclusionsAllowed":"allowed"}`},
	{"snapshot_block_public_access", `{"State":"unblocked"}`},
	{"image_block_public_access", `{"ImageBlockPublicAccessState":"block-new-sharing"}`},
}

// ec2Good は、ec2PoliciesTF の期待値のすべてと揃う要約の属性の名前と最も多い値。
var ec2Good = [][2]string{
	{"image_block_public_access", `{"ImageBlockPublicAccessState":"block-new-sharing"}`},
	{"instance_metadata_defaults", `{"HttpTokens":"required","HttpPutResponseHopLimit":2,"HttpTokensEnforced":"enabled"}`},
	{"serial_console_access", `{"SerialConsoleAccessEnabled":false}`},
	{"snapshot_block_public_access", `{"State":"block-all-sharing"}`},
}

// ec2PolicyLines は、ec2PoliciesTF の表の項目ごとの、値の直前までの行の頭と今の値。
var ec2PolicyLines = map[string][2]string{
	"serial_console_access.status":                           {`serial_console_access        = { status = { "@@assign" = `, "disabled"},
	"image_block_public_access.state":                        {`image_block_public_access    = { state = { "@@assign" = `, "block_new_sharing"},
	"snapshot_block_public_access.state":                     {`snapshot_block_public_access = { state = { "@@assign" = `, "block_all_sharing"},
	"instance_metadata_defaults.http_tokens":                 {`http_tokens                 = { "@@assign" = `, "required"},
	"instance_metadata_defaults.http_put_response_hop_limit": {`http_put_response_hop_limit = { "@@assign" = `, "2"},
	"instance_metadata_defaults.http_tokens_enforced":        {`http_tokens_enforced        = { "@@assign" = `, "enabled"},
	"instance_metadata_defaults.http_endpoint":               {`http_endpoint               = { "@@assign" = `, "no_preference"},
}

// ec2PolicyWith は、ec2PoliciesTF の path の値を set のとおりに置き換えたもの。
func ec2PolicyWith(t *testing.T, set map[string]string) string {
	t.Helper()

	src := ec2PoliciesTF

	for p, v := range set {
		line, ok := ec2PolicyLines[p]
		require.True(t, ok, p)

		require.Contains(t, src, line[0]+`"`+line[1]+`"`, p)
		src = strings.Replace(src, line[0]+`"`+line[1]+`"`, line[0]+`"`+v+`"`, 1)
	}

	return src
}

// ec2ReadWith は、ec2PolicyWith の policy を readEc2Expectations で読んだもの。
func ec2ReadWith(t *testing.T, set map[string]string) (map[string]ec2Expectation, error) {
	t.Helper()

	return readEc2Expectations(readFiles(withFile(ec2Files(), policiesFile, ec2PolicyWith(t, set))), testUsecase)
}

func ec2Files() map[string]string {
	return withFile(fixtureFiles(usecaseMainTF, ouMainTF, accountsTF), policiesFile, ec2PoliciesTF)
}

func ec2Options() options {
	o := testOptionsUC(ec2Files())
	o.env = "security"

	return o
}

func ec2ReportJSON(status, bucket, target string) string {
	return ec2ReportJSONOf(ec2ReportID, status, bucket, target)
}

func ec2ReportJSONOf(id, status, bucket, target string) string {
	return fmt.Sprintf(`{"ReportId":%q,"S3Bucket":%q,"TargetId":%q,"StartTime":"2026-12-06T00:00:00Z","EndTime":"2026-12-06T01:00:00Z","Status":%q}`,
		id, bucket, target, status)
}

func ec2Reports(reports ...string) awsResult {
	return ok(`{"Reports":[` + strings.Join(reports, ",") + `]}`)
}

// ec2Attr は、1つのアカウントの report の要約の属性の1件。unmatched はアカウントの、regional はリージョンごとの揃わない
// アカウントの数。
func ec2Attr(name, value string, unmatched int, regional ...int) string {
	return ec2AttrOf(1-unmatched, name, value, unmatched, regional...)
}

// ec2AttrOf は、最も多い値と揃うアカウントの数を matched にした ec2Attr。
func ec2AttrOf(matched int, name, value string, unmatched int, regional ...int) string {
	regions := make([]string, len(regional))
	for i, n := range regional {
		regions[i] = fmt.Sprintf(`{"RegionName":"r%d","NumberOfMatchedAccounts":%d,"NumberOfUnmatchedAccounts":%d}`, i, matched, n)
	}

	return fmt.Sprintf(`{"AttributeName":%q,"MostFrequentValue":%q,"NumberOfMatchedAccounts":%d,"NumberOfUnmatchedAccounts":%d,"RegionalSummaries":[%s]}`,
		name, value, matched, unmatched, strings.Join(regions, ","))
}

// ec2GoodAttrs は、1つのアカウントの report で、期待値のすべてが揃った属性の並び。
func ec2GoodAttrs() []string {
	return ec2GoodAttrsOf(1)
}

// ec2GoodAttrsOf は、accounts のアカウントの report で、期待値のすべてが揃った属性の並び。
func ec2GoodAttrsOf(accounts int) []string {
	return ec2AttrsOf(accounts, ec2Good)
}

// ec2AttrsOf は、accounts のアカウントの report で、名前と最も多い値の組 pairs のそれぞれが、すべてのアカウントで揃った属性の並び。
func ec2AttrsOf(accounts int, pairs [][2]string) []string {
	out := make([]string, 0, len(pairs))
	for _, kv := range pairs {
		out = append(out, ec2AttrOf(accounts, kv[0], kv[1], 0, 0, 0))
	}

	return out
}

func ec2SummaryJSON(accounts, failed int, attrs ...string) string {
	return fmt.Sprintf(`{"NumberOfAccounts":%d,"NumberOfFailedAccounts":%d,"AttributeSummaries":[%s]}`, accounts, failed, strings.Join(attrs, ","))
}

func ec2SummaryOf(t *testing.T, src string) ec2Summary {
	t.Helper()

	var s ec2Summary

	f := newFakeAWS(t, map[string]awsResult{"ec2 get-declarative-policies-report-summary": ok(src)})
	require.NoError(t, testClient(f).read(&s, "ec2", "get-declarative-policies-report-summary"))

	return s
}

// ec2World は、report の role の資格情報で、security のアカウントが ACTIVE の組織。
func ec2World(t *testing.T) *fakeAWS {
	t.Helper()

	m := callerResult(ec2Mgmt, ec2Caller)
	m["organizations describe-organization"] = ok(`{"Organization":{"MasterAccountId":"` + ec2Mgmt + `"}}`)
	m["organizations list-accounts"] = ok(`{"Accounts":[{"Id":"` + ec2Mgmt + `","Name":"mgmt","State":"ACTIVE"},{"Id":"` + ec2Member + `","Name":"tabp-security","State":"ACTIVE"}]}`)
	m["organizations list-aws-service-access-for-organization"] = ok(principals(ec2Principal))
	m[ec2DescribeAll] = ec2Reports(ec2ReportJSON("complete", ec2Bucket, ec2Member))
	m[ec2DescribeOne] = ec2Reports(ec2ReportJSON("complete", ec2Bucket, ec2Member))
	m[ec2SummaryCall] = ok(ec2SummaryJSON(1, 0, ec2GoodAttrs()...))
	m[ec2ListObjects] = ok(`{"Contents":[{"Key":"ec2_` + ec2Member + `_` + ec2ReportID + `_20261206T0100Z.csv","Size":10}]}`)

	return newFakeAWS(t, m)
}

func Test_ec2ReportBucket(t *testing.T) {
	t.Parallel()

	assert.Equal(t, ec2Bucket, ec2ReportBucket(testProject, ec2Mgmt, testRegion))
}

func Test_ec2ReportRole(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "tabp-ec2-report", ec2ReportRole(testProject))
}

func Test_keysOf(t *testing.T) {
	t.Parallel()

	assert.Equal(t, []string{"a", "b"}, keysOf(map[string]string{"b": "1", "a": "2"}))
	assert.Empty(t, keysOf[string](nil))
}

func Test_flattenEc2Policy(t *testing.T) {
	t.Parallel()

	assign := func(v string) cty.Value { return cty.ObjectVal(map[string]cty.Value{"@@assign": cty.StringVal(v)}) }

	t.Run("属性と項目の path ごとに値を出す", func(t *testing.T) {
		t.Parallel()

		v := cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.ObjectVal(map[string]cty.Value{
			"a": cty.ObjectVal(map[string]cty.Value{"x": assign("1"), "y": assign("no_preference")}),
		})})
		got, err := flattenEc2Policy(v)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"a.x": "1", "a.y": "no_preference"}, got)
	})

	bad := map[string]cty.Value{
		"object でない":                 cty.StringVal("x"),
		"ec2_attributes の外の key が在る": cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.EmptyObjectVal, "z": cty.True}),
		"ec2_attributes が無い":         cty.ObjectVal(map[string]cty.Value{"z": cty.EmptyObjectVal}),
		"属性が1つも無い":                   cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.EmptyObjectVal}),
		"項目の無い属性":                    cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.ObjectVal(map[string]cty.Value{"a": cty.EmptyObjectVal})}),
		"@@assign でない演算子": cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.ObjectVal(map[string]cty.Value{
			"a": cty.ObjectVal(map[string]cty.Value{"x": cty.ObjectVal(map[string]cty.Value{"@@append": cty.StringVal("1")})}),
		})}),
		"値が文字列でない": cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.ObjectVal(map[string]cty.Value{
			"a": cty.ObjectVal(map[string]cty.Value{"x": cty.ObjectVal(map[string]cty.Value{"@@assign": cty.NumberIntVal(1)})}),
		})}),
		"値が空": cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.ObjectVal(map[string]cty.Value{
			"a": cty.ObjectVal(map[string]cty.Value{"x": assign("")}),
		})}),
		"ec2_attributes が null":       cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.NullVal(cty.EmptyObject)}),
		"ec2_attributes が object でない": cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.StringVal("x")}),
		"属性が null": cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.ObjectVal(map[string]cty.Value{
			"a": cty.NullVal(cty.EmptyObject),
		})}),
		"項目が null": cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.ObjectVal(map[string]cty.Value{
			"a": cty.ObjectVal(map[string]cty.Value{"x": cty.NullVal(cty.EmptyObject)}),
		})}),
		"演算子が2つ": cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.ObjectVal(map[string]cty.Value{
			"a": cty.ObjectVal(map[string]cty.Value{"x": cty.ObjectVal(map[string]cty.Value{"@@assign": cty.StringVal("1"), "@@append": cty.StringVal("2")})}),
		})}),
		"@@assign が null": cty.ObjectVal(map[string]cty.Value{"ec2_attributes": cty.ObjectVal(map[string]cty.Value{
			"a": cty.ObjectVal(map[string]cty.Value{"x": cty.ObjectVal(map[string]cty.Value{"@@assign": cty.NullVal(cty.String)})}),
		})}),
	}

	for name, v := range bad {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := flattenEc2Policy(v)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_readEc2Policy(t *testing.T) {
	t.Parallel()

	t.Run("値を課さない項目も含めて、path から policy の値への対応を返す", func(t *testing.T) {
		t.Parallel()

		got, err := readEc2Policy(readFiles(ec2Files()), testUsecase)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{
			"serial_console_access.status":                           "disabled",
			"image_block_public_access.state":                        "block_new_sharing",
			"snapshot_block_public_access.state":                     "block_all_sharing",
			"instance_metadata_defaults.http_tokens":                 "required",
			"instance_metadata_defaults.http_put_response_hop_limit": "2",
			"instance_metadata_defaults.http_endpoint":               "no_preference",
			"instance_metadata_defaults.instance_metadata_tags":      "no_preference",
			"instance_metadata_defaults.http_tokens_enforced":        "enabled",
		}, got)
	})

	t.Run("policies.tf が無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		_, err := readEc2Policy(readFiles(map[string]string{}), testUsecase)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("policies.tf が HCL として読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		_, err := readEc2Policy(readFiles(withFile(ec2Files(), policiesFile, "locals {\n\tec2_declarative_policy = {\n")), testUsecase)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("local が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readEc2Policy(readFiles(withFile(ec2Files(), policiesFile, "locals {\n}\n")), testUsecase)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("local が字面でなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readEc2Policy(readFiles(withFile(ec2Files(), policiesFile, "locals {\n\tec2_declarative_policy = var.policy\n}\n")), testUsecase)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("項目が1つも無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readEc2Policy(readFiles(withFile(ec2Files(), policiesFile, "locals {\n\tec2_declarative_policy = { ec2_attributes = {} }\n}\n")), testUsecase)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_ec2ExpectationsOf(t *testing.T) {
	t.Parallel()

	flat := func(t *testing.T) map[string]string {
		t.Helper()

		got, err := readEc2Policy(readFiles(ec2Files()), testUsecase)
		require.NoError(t, err)

		return got
	}

	t.Run("値を課さない項目を除いた期待値を返し、渡した対応を変えない", func(t *testing.T) {
		t.Parallel()

		in := flat(t)
		got, err := ec2ExpectationsOf(in)
		require.NoError(t, err)
		assert.Equal(t, ec2Want, got)
		assert.Equal(t, flat(t), in)
	})

	t.Run("表の項目がその値を課さない値なら、期待値から外す", func(t *testing.T) {
		t.Parallel()

		in := flat(t)
		in["instance_metadata_defaults.http_put_response_hop_limit"] = "-1"
		in[ec2TokensPath] = ec2NoPreference

		got, err := ec2ExpectationsOf(in)
		require.NoError(t, err)
		assert.NotContains(t, got, "instance_metadata_defaults.http_put_response_hop_limit")
		assert.NotContains(t, got, ec2TokensPath)
		assert.Len(t, got, len(ec2Want)-2)
	})

	t.Run("空の対応なら errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := ec2ExpectationsOf(map[string]string{})
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("表の項目が policy に無ければ、その path を挙げて errDeclShape", func(t *testing.T) {
		t.Parallel()

		in := flat(t)
		delete(in, ec2SnapshotPath)

		_, err := ec2ExpectationsOf(in)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), ec2SnapshotPath)
	})

	t.Run("値を課す項目が表に無ければ、その path を挙げて errDeclShape", func(t *testing.T) {
		t.Parallel()

		in := flat(t)
		in["instance_metadata_defaults.http_endpoint"] = "enabled"

		_, err := ec2ExpectationsOf(in)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "instance_metadata_defaults.http_endpoint")
	})

	t.Run("表の項目の値が対応にも値を課さない値にも無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		in := flat(t)
		in["serial_console_access.status"] = ec2NoPreference

		_, err := ec2ExpectationsOf(in)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_readEc2Expectations(t *testing.T) {
	t.Parallel()

	t.Run("no_preference を除いた期待値を返す", func(t *testing.T) {
		t.Parallel()

		got, err := readEc2Expectations(readFiles(ec2Files()), testUsecase)
		require.NoError(t, err)
		assert.Equal(t, ec2Want, got)
	})

	t.Run("policy に表に無い項目が在れば、その path を挙げて errDeclShape", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(ec2PoliciesTF, `http_tokens_enforced        = { "@@assign" = "enabled" }`,
			`http_tokens_enforced        = { "@@assign" = "enabled" }
				extra = { "@@assign" = "on" }`, 1)
		_, err := readEc2Expectations(readFiles(withFile(ec2Files(), policiesFile, src)), testUsecase)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "表に無い: instance_metadata_defaults.extra")
	})

	t.Run("表の項目が policy に無ければ、その path を挙げて errDeclShape", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(ec2PoliciesTF, `http_tokens                 = { "@@assign" = "required" }`, ``, 1)
		require.NotEqual(t, ec2PoliciesTF, src)
		_, err := readEc2Expectations(readFiles(withFile(ec2Files(), policiesFile, src)), testUsecase)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "policy に無い: instance_metadata_defaults.http_tokens")
	})

	t.Run("表の項目が policy に無く、表に無い項目が値を課せば、両方を挙げて errDeclShape", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(ec2PoliciesTF, `http_tokens                 = { "@@assign" = "required" }`, `extra = { "@@assign" = "on" }`, 1)
		require.NotEqual(t, ec2PoliciesTF, src)
		_, err := readEc2Expectations(readFiles(withFile(ec2Files(), policiesFile, src)), testUsecase)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "ec2-defaults の項目と、report の属性の対応の表が一致しません（policy に無い: instance_metadata_defaults.http_tokens、表に無い: instance_metadata_defaults.extra）")
	})

	hop := "instance_metadata_defaults.http_put_response_hop_limit"

	for name, tc := range map[string]struct{ path, value string }{
		"http_tokens が no_preference":          {"instance_metadata_defaults.http_tokens", "no_preference"},
		"http_tokens_enforced が no_preference": {"instance_metadata_defaults.http_tokens_enforced", "no_preference"},
		"hop limit が -1":                       {hop, "-1"},
	} {
		t.Run(name+"なら、その項目だけを期待値から外す", func(t *testing.T) {
			t.Parallel()

			got, err := ec2ReadWith(t, map[string]string{tc.path: tc.value})
			require.NoError(t, err)

			want := maps.Clone(ec2Want)
			delete(want, tc.path)
			assert.Equal(t, want, got)
		})
	}

	t.Run("値を課さない値を持つ項目をすべて外しても、serial console・AMI・snapshot の期待値が残る", func(t *testing.T) {
		t.Parallel()

		got, err := ec2ReadWith(t, map[string]string{
			"instance_metadata_defaults.http_tokens": "no_preference",
			hop:                                      "-1",
			"instance_metadata_defaults.http_tokens_enforced": "no_preference",
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"image_block_public_access.state", "serial_console_access.status", "snapshot_block_public_access.state"}, keysOf(got))
	})

	for name, tc := range map[string]struct{ path, value string }{
		"表の値の対応に無い値":                     {"serial_console_access.status", "on"},
		"serial console が no_preference": {"serial_console_access.status", "no_preference"},
		"AMI が no_preference":            {"image_block_public_access.state", "no_preference"},
		"snapshot が no_preference":       {"snapshot_block_public_access.state", "no_preference"},
		"hop limit が no_preference":      {hop, "no_preference"},
		"hop limit 以外の項目が -1":            {"instance_metadata_defaults.http_tokens", "-1"},
		"hop limit が範囲の下の外（0）":           {hop, "0"},
		"hop limit が範囲の上の外（65）":          {hop, "65"},
		"hop limit が整数でない":               {hop, "x"},
	} {
		t.Run(name+"なら、AWS を呼ぶ前に path と値を挙げて errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := ec2ReadWith(t, map[string]string{tc.path: tc.value})
			require.ErrorIs(t, err, errDeclShape)
			assert.Contains(t, err.Error(), "ec2-defaults の "+tc.path+" の値 "+tc.value+" は、report の値への対応の表に在りません")
		})
	}

	t.Run("表に無い項目が no_preference でない値を課せば、その path を挙げて errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := ec2ReadWith(t, map[string]string{"instance_metadata_defaults.http_endpoint": "-1"})
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "policy に無い: なし、表に無い: instance_metadata_defaults.http_endpoint")
	})

	mapped := map[string]map[string]string{
		"serial_console_access.status":                    {"disabled": "false", "enabled": "true"},
		"image_block_public_access.state":                 {"block_new_sharing": `"block-new-sharing"`, "unblocked": `"unblocked"`},
		"snapshot_block_public_access.state":              {"block_all_sharing": `"block-all-sharing"`, "block_new_sharing": `"block-new-sharing"`, "unblocked": `"unblocked"`},
		"instance_metadata_defaults.http_tokens":          {"required": `"required"`, "optional": `"optional"`},
		"instance_metadata_defaults.http_tokens_enforced": {"enabled": `"enabled"`, "disabled": `"disabled"`},
		hop: {},
	}

	for n := 1; n <= 64; n++ {
		mapped[hop][strconv.Itoa(n)] = strconv.Itoa(n)
	}

	for p, values := range mapped {
		t.Run(p+" の値の対応が、policy が取りうる値のすべてを持つ", func(t *testing.T) {
			t.Parallel()

			assert.Len(t, ec2Items[p].values, len(values))
		})

		for v, want := range values {
			t.Run(p+" が "+v+" なら、JSON の "+want+" を期待する", func(t *testing.T) {
				t.Parallel()

				got, err := ec2ReadWith(t, map[string]string{p: v})
				require.NoError(t, err)
				assert.Equal(t, want, got[p].value)
			})
		}
	}

	t.Run("local が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readEc2Expectations(readFiles(withFile(ec2Files(), policiesFile, "locals {\n  x = 1\n}\n")), testUsecase)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("literal でなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readEc2Expectations(readFiles(withFile(ec2Files(), policiesFile, "locals {\n  ec2_declarative_policy = var.x\n}\n")), testUsecase)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("policies.tf を読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		_, err := readEc2Expectations(readFiles(fixtureFiles(usecaseMainTF, ouMainTF, accountsTF)), testUsecase)
		require.ErrorIs(t, err, errHCL)
	})

	// ADR-0702 決定17 の但し書き: 写し（対応の表）と正本（policies.tf）のずれを検出する検査は、実物を読む。
	t.Run("実際の organization-baseline の ec2-defaults が表の項目をすべて持ち、値を課す項目がすべて期待値に在る", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		dir := filepath.Join(filepath.Dir(self), "..", "..", "usecases", "organization-baseline")
		got, err := readEc2Expectations(os.ReadFile, dir)
		require.NoError(t, err)

		body, err := parseFile(os.ReadFile, filepath.Join(dir, policiesFile))
		require.NoError(t, err)
		attr, err := singleLocal(body, ec2PolicyLocal)
		require.NoError(t, err)
		v, err := literal(attr)
		require.NoError(t, err)
		flat, err := flattenEc2Policy(v)
		require.NoError(t, err)

		for _, p := range keysOf(ec2Items) {
			require.Contains(t, flat, p)

			if flat[p] != ec2Items[p].unset {
				assert.Contains(t, got, p)
			}
		}
	})

	t.Run("policies.tf が HCL として読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		_, err := readEc2Expectations(readFiles(withFile(ec2Files(), policiesFile, "locals {\n  ec2_declarative_policy = {\n")), testUsecase)
		require.ErrorIs(t, err, errHCL)
	})
}

func Test_requireEc2ReportRole(t *testing.T) {
	t.Parallel()

	t.Run("report の role の、管理アカウントのセッションなら、読み書きする先を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		require.NoError(t, requireEc2ReportRole(ec2Options(), testClient(ec2World(t)), "tabp-ec2-report", &out))
		assert.Equal(t, "# 読み書きする先: profile tabp-ec2-report、region ap-northeast-1、role tabp-ec2-report、組織の管理アカウント\n", out.String())
	})

	t.Run("policy と表がずれていれば、AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := ec2Options()
		o.readFile = readFiles(withFile(ec2Files(), policiesFile, "locals {\n  ec2_declarative_policy = {}\n}\n"))
		require.ErrorIs(t, requireEc2ReportRole(o, testClient(f), "p", &bytes.Buffer{}), errDeclShape)
		assert.Empty(t, f.calls)
	})

	t.Run("-usecase の無い入口は Terraform を読まない", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		o.readFile = func(string) ([]byte, error) { t.Error("読んだ"); return nil, os.ErrNotExist }
		require.NoError(t, requireEc2ReportRole(o, testClient(ec2World(t)), "p", &bytes.Buffer{}))
	})

	bad := map[string]struct {
		caller, master string
		err            error
	}{
		"別の role":           {"arn:aws:sts::111111111111:assumed-role/tabp-organization-admin/s", ec2Mgmt, errPrecondition},
		"IAM user":          {"arn:aws:iam::111111111111:user/x", ec2Mgmt, errPrecondition},
		"別の project の role": {"arn:aws:sts::111111111111:assumed-role/other-ec2-report/s", ec2Mgmt, errPrecondition},
		"ARN のアカウントが違う":     {"arn:aws:sts::333333333333:assumed-role/tabp-ec2-report/s", ec2Mgmt, errPrecondition},
		"管理アカウントでない":        {ec2Caller, "999999999999", errPrecondition},
		"管理アカウントを読めない":      {ec2Caller, "", errAWSResponse},
	}

	for name, tc := range bad {
		t.Run(name+"なら止まる", func(t *testing.T) {
			t.Parallel()

			f := ec2World(t)
			maps.Copy(f.responses, callerResult(ec2Mgmt, tc.caller))
			f.responses["organizations describe-organization"] = ok(`{"Organization":{"MasterAccountId":"` + tc.master + `"}}`)

			var out bytes.Buffer
			require.ErrorIs(t, requireEc2ReportRole(ec2Options(), testClient(f), "p", &out), tc.err)
			assert.Empty(t, out.String())
		})
	}

	for name, call := range map[string]string{
		"呼び手を読めない": "sts get-caller-identity",
		"組織を読めない":  "organizations describe-organization",
	} {
		t.Run(name+"なら errAWSFailed で、読み書きする先を出さない", func(t *testing.T) {
			t.Parallel()

			f := ec2World(t)
			f.responses[call] = fail(t, "An error occurred (AccessDenied) when calling x")

			var out bytes.Buffer
			require.ErrorIs(t, requireEc2ReportRole(ec2Options(), testClient(f), "p", &out), errAWSFailed)
			assert.Empty(t, out.String())
		})
	}
}

func Test_resolveEc2Target(t *testing.T) {
	t.Parallel()

	t.Run("env は ACTIVE のアカウントの ID で、期待するアカウントは1つ", func(t *testing.T) {
		t.Parallel()

		got, err := resolveEc2Target(ec2Options(), testClient(ec2World(t)), testOrg(t))
		require.NoError(t, err)
		assert.Equal(t, ec2Target{id: ec2Member, label: "アカウント tabp-security", expected: 1}, got)
	})

	t.Run("対応表に無い env は、組織を読まずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := ec2Options()
		o.env = "dev"
		_, err := resolveEc2Target(o, testClient(f), testOrg(t))
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, f.calls)
	})

	for name, accounts := range map[string]string{
		"アカウントが無い":   `{"Accounts":[{"Id":"` + ec2Mgmt + `","Name":"mgmt","State":"ACTIVE"}]}`,
		"アカウントが閉鎖済み": `{"Accounts":[{"Id":"` + ec2Member + `","Name":"tabp-security","State":"SUSPENDED"}]}`,
	} {
		t.Run(name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			f := ec2World(t)
			f.responses["organizations list-accounts"] = ok(accounts)
			_, err := resolveEc2Target(ec2Options(), testClient(f), testOrg(t))
			require.ErrorIs(t, err, errPrecondition)
		})
	}

	ouWorld := func(t *testing.T, accounts string) *fakeAWS {
		t.Helper()

		return newFakeAWS(t, map[string]awsResult{
			"organizations list-roots": ok(`{"Roots":[{"Id":"r-1"}]}`),
			"organizations list-organizational-units-for-parent --parent-id r-1":  ok(`{"OrganizationalUnits":[{"Id":"ou-w","Name":"Workloads"}]}`),
			"organizations list-accounts-for-parent --parent-id ou-w":             ok(`{"Accounts":[]}`),
			"organizations list-organizational-units-for-parent --parent-id ou-w": ok(`{"OrganizationalUnits":[{"Id":"ou-p","Name":"Prod"}]}`),
			"organizations list-accounts-for-parent --parent-id ou-p":             ok(accounts),
			"organizations list-organizational-units-for-parent --parent-id ou-p": ok(`{"OrganizationalUnits":[]}`),
		})
	}

	t.Run("OU は Root の直下の OU の ID で、期待するアカウントは入れ子の OU の ACTIVE のもの", func(t *testing.T) {
		t.Parallel()

		o := ec2Options()
		o.env, o.ou = "", "Workloads"
		got, err := resolveEc2Target(o, testClient(ouWorld(t, `{"Accounts":[{"Id":"a","Name":"x","State":"ACTIVE"},{"Id":"b","Name":"y","State":"SUSPENDED"}]}`)), testOrg(t))
		require.NoError(t, err)
		assert.Equal(t, ec2Target{id: "ou-w", label: "OU Workloads", expected: 1}, got)
	})

	t.Run("OU の下の一覧が Accounts を持たなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		o := ec2Options()
		o.env, o.ou = "", "Workloads"
		_, err := resolveEc2Target(o, testClient(ouWorld(t, `{}`)), testOrg(t))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("OU の下に ACTIVE のアカウントが無ければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		o := ec2Options()
		o.env, o.ou = "", "Workloads"
		_, err := resolveEc2Target(o, testClient(ouWorld(t, `{"Accounts":[]}`)), testOrg(t))
		require.ErrorIs(t, err, errPrecondition)
	})

	t.Run("入れ子の OU の名前は、組織を読まずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := ec2Options()
		o.env, o.ou = "", "Workloads/Prod"
		_, err := resolveEc2Target(o, testClient(f), testOrg(t))
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, f.calls)
	})

	t.Run("組織に無い OU は errOUNotFound", func(t *testing.T) {
		t.Parallel()

		o := ec2Options()
		o.env, o.ou = "", "Nope"
		_, err := resolveEc2Target(o, testClient(ouWorld(t, `{"Accounts":[]}`)), testOrg(t))
		require.ErrorIs(t, err, errOUNotFound)
	})

	t.Run("アカウントの一覧を読めなければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses["organizations list-accounts"] = fail(t, "An error occurred (AccessDenied) when calling x")
		_, err := resolveEc2Target(ec2Options(), testClient(f), testOrg(t))
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("同じ名前のアカウントが2つ在れば、対象を決めずに止まる", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses["organizations list-accounts"] = ok(`{"Accounts":[{"Id":"` + ec2Member + `","Name":"tabp-security","State":"ACTIVE"},{"Id":"333333333333","Name":"tabp-security","State":"ACTIVE"}]}`)
		_, err := resolveEc2Target(ec2Options(), testClient(f), testOrg(t))
		require.ErrorIs(t, err, errAccountName)
	})
}

func Test_countActiveAccounts(t *testing.T) {
	t.Parallel()

	t.Run("入れ子の OU を辿って ACTIVE のアカウントを数える", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			"organizations list-accounts-for-parent --parent-id ou-a":             ok(`{"Accounts":[{"Id":"1","Name":"x","State":"ACTIVE"}]}`),
			"organizations list-organizational-units-for-parent --parent-id ou-a": ok(`{"OrganizationalUnits":[{"Id":"ou-b"}]}`),
			"organizations list-accounts-for-parent --parent-id ou-b":             ok(`{"Accounts":[{"Id":"2","Name":"y","State":"ACTIVE"},{"Id":"3","Name":"z","State":"CLOSED"}]}`),
			"organizations list-organizational-units-for-parent --parent-id ou-b": ok(`{"OrganizationalUnits":[]}`),
		})
		n, err := countActiveAccounts(testClient(f), "ou-a")
		require.NoError(t, err)
		assert.Equal(t, 2, n)
	})

	for name, ous := range map[string]string{
		"OrganizationalUnits が無い": `{}`,
		"OU の Id が空":              `{"OrganizationalUnits":[{"Id":""}]}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{
				"organizations list-accounts-for-parent":             ok(`{"Accounts":[]}`),
				"organizations list-organizational-units-for-parent": ok(ous),
			})
			_, err := countActiveAccounts(testClient(f), "ou-a")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	for name, call := range map[string]string{
		"アカウントの一覧": "organizations list-accounts-for-parent",
		"OU の一覧":   "organizations list-organizational-units-for-parent",
	} {
		t.Run(name+"を読めなければ errAWSFailed", func(t *testing.T) {
			t.Parallel()

			m := map[string]awsResult{
				"organizations list-accounts-for-parent":             ok(`{"Accounts":[]}`),
				"organizations list-organizational-units-for-parent": ok(`{"OrganizationalUnits":[]}`),
			}
			m[call] = fail(t, "An error occurred (AccessDenied) when calling x")
			_, err := countActiveAccounts(testClient(newFakeAWS(t, m)), "ou-a")
			require.ErrorIs(t, err, errAWSFailed)
		})
	}
}

func Test_describeEc2Reports(t *testing.T) {
	t.Parallel()

	t.Run("ids を渡せば --report-ids で読む", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		got, err := describeEc2Reports(testClient(f), ec2ReportID)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, ec2Bucket, got[0].S3Bucket)
		assert.Equal(t, []string{ec2DescribeOne}, f.joined())
	})

	t.Run("0件の一覧は空で返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{ec2DescribeAll: ec2Reports()})
		got, err := describeEc2Reports(testClient(f))
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, resp := range map[string]string{
		"Reports が無い": `{}`,
		"続きを残す":       `{"Reports":[],"NextToken":"n"}`,
		"ReportId が空": `{"Reports":[{"Status":"running"}]}`,
		"知らない Status": `{"Reports":[{"ReportId":"x","Status":"pending"}]}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{ec2DescribeAll: ok(resp)})
			_, err := describeEc2Reports(testClient(f))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_runningEc2Reports(t *testing.T) {
	t.Parallel()

	reports := []ec2Report{{ReportID: "a", Status: "running"}, {ReportID: "b", Status: "complete"}}
	assert.Equal(t, []ec2Report{{ReportID: "a", Status: "running"}}, runningEc2Reports(reports))
	assert.Len(t, reports, 2)
	assert.Empty(t, runningEc2Reports(nil))
}

func Test_isExpiredCredentials(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		stderr string
		want   bool
	}{
		"ExpiredToken":          {"An error occurred (ExpiredToken) when calling the AssumeRole operation: x", true},
		"ExpiredTokenException": {"An error occurred (ExpiredTokenException) when calling x", true},
		"RequestExpired":        {"An error occurred (RequestExpired) when calling x", true},
		"AccessDenied":          {"An error occurred (AccessDenied) when calling x", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": fail(t, tc.stderr)})
			err := testClient(f).read(&struct{}{}, "sts", "get-caller-identity")
			assert.Equal(t, tc.want, isExpiredCredentials(err))
		})
	}

	t.Run("aws の失敗でなければ false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, isExpiredCredentials(xerrors.New("(ExpiredToken)")))
		assert.False(t, isExpiredCredentials(nil))
	})
}

func Test_startEc2Report(t *testing.T) {
	t.Parallel()

	startWorld := func(t *testing.T) *fakeAWS {
		t.Helper()

		f := ec2World(t)
		f.responses[ec2DescribeAll] = ec2Reports(ec2ReportJSON("complete", ec2Bucket, ec2Member))
		f.responses[ec2StartWrite] = ok(`{"ReportId":"` + ec2ReportID + `"}`)
		f.onWrite(ec2StartWrite, map[string]awsResult{ec2DescribeOne: ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member))})

		return f
	}

	t.Run("確認の入力の後に始め、ReportId を出し、読み直して出力先と対象を確かめる", func(t *testing.T) {
		t.Parallel()

		f := startWorld(t)
		term, out := tty("tabp\n")
		require.NoError(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)))
		assert.Equal(t, []string{ec2StartWrite}, f.writes())
		assert.Contains(t, out.String(), "ReportId: "+ec2ReportID+"\n")
		assert.Contains(t, out.String(), "s3://"+ec2Bucket+"/")
		assert.Contains(t, out.String(), "✅ report "+ec2ReportID+" が在り")
		assert.NotContains(t, out.String(), "伏せて出しました")
	})

	t.Run("ReportId が12桁の数字を含めば、伏せずに見る経路を出す", func(t *testing.T) {
		t.Parallel()

		f := startWorld(t)
		id := "dpr-123456789012"
		f.responses[ec2StartWrite] = ok(`{"ReportId":"` + id + `"}`)
		f.onWrite(ec2StartWrite, map[string]awsResult{"ec2 describe-declarative-policies-reports --report-ids " + id: ok(
			`{"Reports":[{"ReportId":"` + id + `","S3Bucket":"` + ec2Bucket + `","TargetId":"` + ec2Member + `","Status":"running"}]}`)})
		term, out := tty("tabp\n")
		require.NoError(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)))
		assert.Contains(t, out.String(), "伏せて出しました")
	})

	t.Run("読み直した report の対象が違えば errNG", func(t *testing.T) {
		t.Parallel()

		f := startWorld(t)
		f.onWrite(ec2StartWrite, map[string]awsResult{ec2DescribeOne: ec2Reports(ec2ReportJSON("running", ec2Bucket, "333333333333"))})
		term, _ := tty("tabp\n")
		require.ErrorIs(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)), errNG)
	})

	t.Run("ReportId を読めなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := startWorld(t)
		f.responses[ec2StartWrite] = ok(`{}`)
		term, _ := tty("tabp\n")
		require.ErrorIs(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)), errAWSResponse)
	})

	preconditions := map[string]func(f *fakeAWS){
		"EC2 の信頼アクセスが無い": func(f *fakeAWS) {
			f.responses["organizations list-aws-service-access-for-organization"] = ok(principals("cloudtrail.amazonaws.com"))
		},
		"走っている report が在る": func(f *fakeAWS) {
			f.responses[ec2DescribeAll] = ec2Reports(ec2ReportJSON("running", "x", "y"))
		},
		"対象のアカウントが無い": func(f *fakeAWS) {
			f.responses["organizations list-accounts"] = ok(`{"Accounts":[{"Id":"` + ec2Mgmt + `","Name":"mgmt","State":"ACTIVE"}]}`)
		},
	}

	for name, mutate := range preconditions {
		t.Run(name+"なら書かずに errPrecondition", func(t *testing.T) {
			t.Parallel()

			f := startWorld(t)
			mutate(f)
			term, _ := tty("tabp\n")
			require.ErrorIs(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)), errPrecondition)
			assert.Empty(t, f.writes())
		})
	}

	t.Run("確認の入力が違えば書かない", func(t *testing.T) {
		t.Parallel()

		f := startWorld(t)
		term, _ := tty("nope\n")
		require.ErrorIs(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)), errNotConfirmed)
		assert.Empty(t, f.writes())
	})

	for name, resp := range map[string]awsResult{
		"読み直した report の出力先が違う": ec2Reports(ec2ReportJSON("running", "other", ec2Member)),
		"読み直した report が無い":     ec2Reports(),
		"読み直した report が2つ在る":   ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member), ec2ReportJSON("running", ec2Bucket, ec2Member)),
	} {
		t.Run(name+"なら errNG", func(t *testing.T) {
			t.Parallel()

			f := startWorld(t)
			f.onWrite(ec2StartWrite, map[string]awsResult{ec2DescribeOne: resp})
			term, _ := tty("tabp\n")
			require.ErrorIs(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)), errNG)
		})
	}

	t.Run("始める呼び出しが失敗すれば errAWSFailed で、ReportId を出さない", func(t *testing.T) {
		t.Parallel()

		f := startWorld(t)
		f.responses[ec2StartWrite] = fail(t, "An error occurred (IncorrectState) when calling x")
		term, out := tty("tabp\n")
		require.ErrorIs(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)), errAWSFailed)
		assert.NotContains(t, out.String(), "ReportId:")
	})

	t.Run("始める応答が JSON でなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := startWorld(t)
		f.responses[ec2StartWrite] = ok(`not json`)
		term, out := tty("tabp\n")
		require.ErrorIs(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)), errAWSResponse)
		assert.NotContains(t, out.String(), "ReportId:")
	})

	t.Run("ReportId が12桁の数字を含んでも、IDS=1 なら伏せた旨を出さない", func(t *testing.T) {
		t.Parallel()

		f := startWorld(t)
		id := "dpr-123456789012"
		f.responses[ec2StartWrite] = ok(`{"ReportId":"` + id + `"}`)
		f.onWrite(ec2StartWrite, map[string]awsResult{"ec2 describe-declarative-policies-reports --report-ids " + id: ec2Reports(ec2ReportJSONOf(id, "running", ec2Bucket, ec2Member))})
		o := ec2Options()
		o.showIDs = true
		term, out := tty("tabp\n")
		require.NoError(t, startEc2Report(o, testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)))
		assert.Contains(t, out.String(), "ReportId: "+id+"\n")
		assert.NotContains(t, out.String(), "伏せて出しました")
	})

	t.Run("読み直した report の ReportId が違えば errNG", func(t *testing.T) {
		t.Parallel()

		f := startWorld(t)
		f.onWrite(ec2StartWrite, map[string]awsResult{ec2DescribeOne: ec2Reports(ec2ReportJSONOf("dpr-other", "running", ec2Bucket, ec2Member))})
		term, _ := tty("tabp\n")
		require.ErrorIs(t, startEc2Report(ec2Options(), testClient(f, "ec2 start-declarative-policies-report"), term, testOrg(t)), errNG)
	})
}

func Test_waitEc2Report(t *testing.T) {
	t.Parallel()

	target := ec2Target{id: ec2Member, label: "アカウント tabp-security", expected: 1}

	waitOptions := func(slept *[]time.Duration) options {
		o := ec2Options()
		o.reportID = ec2ReportID
		o.sleep = func(d time.Duration) { *slept = append(*slept, d) }

		return o
	}

	t.Run("running の間は60秒ごとに読み直し、終わった report を返す", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.seq = map[string][]awsResult{ec2DescribeOne: {
			ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member)),
			ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member)),
			ec2Reports(ec2ReportJSON("complete", ec2Bucket, ec2Member)),
		}}

		var slept []time.Duration

		var out bytes.Buffer
		r := newReport(&out, "t")
		got, err := waitEc2Report(waitOptions(&slept), testClient(f), &out, r, ec2Bucket, target)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, "complete", got.Status)
		assert.Equal(t, []time.Duration{time.Minute, time.Minute}, slept)
		assert.Zero(t, r.count)
	})

	for name, resp := range map[string]awsResult{
		"report が見つからない":  ec2Reports(),
		"出力先の Bucket が違う": ec2Reports(ec2ReportJSON("complete", "other", ec2Member)),
		"対象が違う":           ec2Reports(ec2ReportJSON("complete", ec2Bucket, "333333333333")),
	} {
		t.Run(name+"なら ❌ を出し nil", func(t *testing.T) {
			t.Parallel()

			f := ec2World(t)
			f.responses[ec2DescribeOne] = resp

			var slept []time.Duration

			var out bytes.Buffer
			r := newReport(&out, "t")
			got, err := waitEc2Report(waitOptions(&slept), testClient(f), &out, r, ec2Bucket, target)
			require.NoError(t, err)
			assert.Nil(t, got)
			require.ErrorIs(t, r.result(), errNG)
		})
	}

	t.Run("読めなければその error を返す", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses[ec2DescribeOne] = fail(t, "An error occurred (ExpiredToken) when calling x")

		var slept []time.Duration
		_, err := waitEc2Report(waitOptions(&slept), testClient(f), &bytes.Buffer{}, newReport(&bytes.Buffer{}, "t"), ec2Bucket, target)
		require.ErrorIs(t, err, errAWSFailed)
	})

	for name, resp := range map[string]awsResult{
		"別の ReportId の report だけ": ec2Reports(ec2ReportJSONOf("dpr-other", "complete", ec2Bucket, ec2Member)),
		"report が2つ在る":            ec2Reports(ec2ReportJSON("complete", ec2Bucket, ec2Member), ec2ReportJSON("complete", ec2Bucket, ec2Member)),
	} {
		t.Run(name+"なら ❌ を出し nil", func(t *testing.T) {
			t.Parallel()

			f := ec2World(t)
			f.responses[ec2DescribeOne] = resp

			var slept []time.Duration

			var out bytes.Buffer
			r := newReport(&out, "t")
			got, err := waitEc2Report(waitOptions(&slept), testClient(f), &out, r, ec2Bucket, target)
			require.NoError(t, err)
			assert.Nil(t, got)
			require.ErrorIs(t, r.result(), errNG)
			assert.Contains(t, out.String(), "❌ report "+ec2ReportID+" が見つからない")
		})
	}

	t.Run("上限の最後の読み直しで終わっていれば、その report を返す", func(t *testing.T) {
		t.Parallel()

		polls := int(ec2WaitLimit / ec2PollInterval)
		seq := make([]awsResult, 0, polls+1)

		for range polls {
			seq = append(seq, ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member)))
		}

		f := ec2World(t)
		f.seq = map[string][]awsResult{ec2DescribeOne: append(seq, ec2Reports(ec2ReportJSON("complete", ec2Bucket, ec2Member)))}

		var slept []time.Duration

		var out bytes.Buffer
		r := newReport(&out, "t")
		got, err := waitEc2Report(waitOptions(&slept), testClient(f), &out, r, ec2Bucket, target)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, "complete", got.Status)
		assert.Len(t, slept, polls)
		assert.Zero(t, r.count)
	})

	t.Run("上限を過ぎても running なら、読み直しを止めて ❌ を出し nil", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses[ec2DescribeOne] = ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member))

		var slept []time.Duration

		var out bytes.Buffer
		r := newReport(&out, "t")
		got, err := waitEc2Report(waitOptions(&slept), testClient(f), &out, r, ec2Bucket, target)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Len(t, slept, int(ec2WaitLimit/ec2PollInterval))
		require.ErrorIs(t, r.result(), errNG)
		assert.Contains(t, out.String(), "❌ report "+ec2ReportID+" が 24h0m0s を過ぎても running のまま")
	})
}

func Test_zeroCount(t *testing.T) {
	t.Parallel()

	zero, one := 0, 1
	assert.True(t, zeroCount(&zero))
	assert.False(t, zeroCount(&one))
	assert.False(t, zeroCount(nil))
}

func Test_ec2IntValues(t *testing.T) {
	t.Parallel()

	assert.Equal(t, map[string]string{"1": "1", "2": "2", "3": "3"}, ec2IntValues(1, 3))
	assert.Empty(t, ec2IntValues(2, 1))
}

func Test_judgeEc2Value(t *testing.T) {
	t.Parallel()

	serial := ec2Expectation{attribute: "serial_console_access", key: "SerialConsoleAccessEnabled", value: "false"}
	hop := ec2Expectation{attribute: "instance_metadata_defaults", key: "HttpPutResponseHopLimit", value: "2"}
	tokens := ec2Expectation{attribute: "instance_metadata_defaults", key: "HttpTokens", value: `"required"`}
	imds := `{"HttpTokens":"required","HttpPutResponseHopLimit":2,"HttpTokensEnforced":"enabled"}`

	for name, tc := range map[string]struct {
		e    ec2Expectation
		raw  string
		line string
	}{
		"bool の値が等しい":     {serial, `{"SerialConsoleAccessEnabled":false}`, "p の最も多い値が false である（false）"},
		"数の値が等しい":         {hop, imds, "p の最も多い値が 2 である（2）"},
		"文字列の値が等しい":       {tokens, imds, `p の最も多い値が "required" である（"required"）`},
		"前後に空白のある object": {serial, " {\"SerialConsoleAccessEnabled\": false} ", "p の最も多い値が false である（false）"},
	} {
		t.Run(name+"なら ✅", func(t *testing.T) {
			t.Parallel()

			ok, line := judgeEc2Value("p", tc.e, tc.raw)
			assert.True(t, ok)
			assert.Equal(t, tc.line, line)
		})
	}

	for name, tc := range map[string]struct {
		e    ec2Expectation
		raw  string
		line string
	}{
		"bool の値が文字列":  {serial, `{"SerialConsoleAccessEnabled":"false"}`, `p の最も多い値が false である（"false"）`},
		"bool の値が違う":   {serial, `{"SerialConsoleAccessEnabled":true}`, "p の最も多い値が false である（true）"},
		"数の値が文字列":      {hop, `{"HttpPutResponseHopLimit":"2"}`, `p の最も多い値が 2 である（"2"）`},
		"数の値が違う":       {hop, `{"HttpPutResponseHopLimit":1}`, "p の最も多い値が 2 である（1）"},
		"数の値が小数で書かれる":  {hop, `{"HttpPutResponseHopLimit":2.0}`, "p の最も多い値が 2 である（2.0）"},
		"数の値が丸めると等しい":  {hop, `{"HttpPutResponseHopLimit":2.0000000000000001}`, "p の最も多い値が 2 である（2.0000000000000001）"},
		"数の値が指数で書かれる":  {hop, `{"HttpPutResponseHopLimit":2e0}`, "p の最も多い値が 2 である（2e0）"},
		"文字列の値が違う":     {tokens, `{"HttpTokens":"optional"}`, `p の最も多い値が "required" である（"optional"）`},
		"key の値が null": {tokens, `{"HttpTokens":null}`, `p の最も多い値が "required" である（null）`},
		"key が無い":      {tokens, `{}`, "p の最も多い値の instance_metadata_defaults に HttpTokens が無い（アカウントの既定が無い。付けると値が置かれる）"},
		"key の大文字小文字が違う": {
			tokens, `{"httpTokens":"required"}`, "p の最も多い値の instance_metadata_defaults に HttpTokens が無い（アカウントの既定が無い。付けると値が置かれる）",
		},
	} {
		t.Run(name+"なら ❌", func(t *testing.T) {
			t.Parallel()

			ok, line := judgeEc2Value("p", tc.e, tc.raw)
			assert.False(t, ok)
			assert.Equal(t, tc.line, line)
		})
	}

	for name, raw := range map[string]string{
		"JSON でない":     `x`,
		"空":            ``,
		"JSON の配列":     `[{"SerialConsoleAccessEnabled":false}]`,
		"null":         `null`,
		"JSON の文字列":    `"false"`,
		"JSON の数":      `1`,
		"object の後に余り": `{"SerialConsoleAccessEnabled":false}x`,
	} {
		t.Run("最も多い値が"+name+"なら、object として読めない ❌", func(t *testing.T) {
			t.Parallel()

			ok, line := judgeEc2Value("p", serial, raw)
			assert.False(t, ok)
			assert.Equal(t, "p（serial_console_access）の最も多い値を JSON の object として読めない（"+raw+"）", line)
		})
	}
}

func Test_ec2SameJSON(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		a, b string
		want bool
	}{
		"同じ数":           {"2", "2", true},
		"数と、同じ字面の文字列":   {"2", `"2"`, false},
		"数と、小数で書いた同じ数":  {"2", "2.0", false},
		"数と、指数で書いた同じ数":  {"2", "2e0", false},
		"同じ bool":       {"false", "false", true},
		"false と null":  {"false", "null", false},
		"false と 0":     {"false", "0", false},
		"false と空文字":    {"false", `""`, false},
		"同じ文字列":         {`"required"`, `"required"`, true},
		"大文字と小文字が違う文字列": {`"required"`, `"Required"`, false},
		"前後の空白だけが違う":    {"2", " 2 ", true},
		"片方が JSON でない":  {"2", "two", false},
		"両方が JSON でない":  {"two", "two", false},
		"片方が空":          {"2", "", false},
		"両方が空":          {"", "", false},
		"両方が null":      {"null", "null", true},
		"値の後ろに別の値が続く":   {"2", "2 3", false},
		"値の後ろに字が続く":     {"2", "2x", false},
		"両方の後ろに同じ続きが在る": {"2 3", "2 3", false},
		"値の後ろに改行だけが続く":  {"2", "2\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, ec2SameJSON([]byte(tc.a), []byte(tc.b)))
			assert.Equal(t, tc.want, ec2SameJSON([]byte(tc.b), []byte(tc.a)))
		})
	}
}

func Test_ec2KeyAbsent(t *testing.T) {
	t.Parallel()

	e := ec2Expectation{attribute: "instance_metadata_defaults", key: "HttpTokensEnforced", value: `"enabled"`, unreported: true}

	for raw, want := range map[string]bool{
		`{"HttpTokens":"required","HttpPutResponseHopLimit":2}`: true,
		`{}`:                               true,
		`{"HttpTokensEnforced":"enabled"}`: false,
		`{"HttpTokensEnforced":null}`:      false,
		`null`:                             false,
		`[]`:                               false,
		`"x"`:                              false,
		``:                                 false,
		`{"HttpTokens":`:                   false,
	} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, ec2KeyAbsent(e, raw))
		})
	}
	t.Run("object の前後の空白は読み飛ばす", func(t *testing.T) {
		t.Parallel()
		assert.True(t, ec2KeyAbsent(e, "\n {\"HttpTokens\":\"required\"} "))
	})
}

func Test_judgeEc2Summary(t *testing.T) {
	t.Parallel()

	judge := func(t *testing.T, src string, expected int) (string, error) {
		t.Helper()

		var out bytes.Buffer
		r := newReport(&out, "t")
		judgeEc2Summary(r, &out, ec2SummaryOf(t, src), ec2Want, expected)

		return out.String(), r.result()
	}

	const (
		serial  = "serial_console_access"
		imds    = "instance_metadata_defaults"
		hop     = imds + ".http_put_response_hop_limit"
		tokens  = imds + ".http_tokens"
		enforce = imds + ".http_tokens_enforced"
	)

	imdsPaths := []string{tokens, hop, enforce}

	const enforcedSkipped = "  判定しない（report の要約が instance_metadata_defaults の HttpTokensEnforced を返さない。付けた後の値は ec2-defaults-check が直に読む）: " + enforce

	replacedAttr := func(name, attr string) []string {
		attrs := ec2GoodAttrs()
		for i, kv := range ec2Good {
			if kv[0] == name {
				attrs[i] = attr
			}
		}

		return attrs
	}

	t.Run("実測の要約では、値の違う snapshot と、既定の無い IMDS の3項目が ❌ で、ec2-defaults の属性でない3つを判定しない", func(t *testing.T) {
		t.Parallel()

		out, err := judge(t, ec2SummaryJSON(1, 0, ec2AttrsOf(1, ec2Measured)...), 1)
		require.ErrorIs(t, err, errNG)

		lines := strings.Split(out, "\n")
		for _, l := range []string{
			`✅ image_block_public_access.state の最も多い値が "block-new-sharing" である（"block-new-sharing"）`,
			`✅ serial_console_access.status の最も多い値が false である（false）`,
			`❌ snapshot_block_public_access.state の最も多い値が "block-all-sharing" である（"unblocked"）`,
			`❌ instance_metadata_defaults.http_tokens の最も多い値の instance_metadata_defaults に HttpTokens が無い（アカウントの既定が無い。付けると値が置かれる）`,
			`❌ instance_metadata_defaults.http_put_response_hop_limit の最も多い値の instance_metadata_defaults に HttpPutResponseHopLimit が無い（アカウントの既定が無い。付けると値が置かれる）`,
			enforcedSkipped,
		} {
			assert.Contains(t, lines, l)
		}

		for _, p := range keysOf(ec2Want) {
			assert.Contains(t, lines, "✅ "+p+" の値が、どのアカウントとリージョンでも最も多い値と揃っている")
		}

		var skipped []string

		for _, l := range lines {
			if s, ok := strings.CutPrefix(l, "  判定しない（ec2-defaults が値を課さない属性）: "); ok {
				skipped = append(skipped, s)
			}
		}

		assert.Equal(t, []string{
			`allowed_images_settings = {"State":"disabled"}`,
			`vpc_encryption_control = {"State":"default-state","Mode":"unmanaged"}`,
			`vpc_block_public_access = {"InternetGatewayBlockMode":"block-bidirectional","ExclusionsAllowed":"allowed"}`,
		}, skipped)
		assert.Equal(t, 3, strings.Count(out, "❌ "))
		assert.Equal(t, 3+2+len(ec2Want), strings.Count(out, "✅ "))
	})

	imdsWith := func(value string) string {
		return ec2SummaryJSON(1, 0, replacedAttr(imds, ec2AttrOf(1, imds, value, 0, 0, 0))...)
	}

	t.Run("付けた後の実測の要約（HttpTokensEnforced の無い IMDS）では、その項目だけを判定せず、❌ を出さない", func(t *testing.T) {
		t.Parallel()

		out, err := judge(t, imdsWith(`{"HttpTokens":"required","HttpPutResponseHopLimit":2}`), 1)
		require.NoError(t, err)
		assert.Contains(t, strings.Split(out, "\n"), enforcedSkipped)
		assert.NotContains(t, out, enforce+" の最も多い値")
		assert.Contains(t, out, "✅ "+enforce+" の値が、どのアカウントとリージョンでも最も多い値と揃っている")
		assert.NotContains(t, out, "❌")
	})

	t.Run("HttpTokensEnforced の無い要約でも、揃いの行は判定し、揃っていなければ ❌", func(t *testing.T) {
		t.Parallel()

		out, err := judge(t, ec2SummaryJSON(1, 0, replacedAttr(imds, ec2AttrOf(1, imds, `{"HttpTokens":"required","HttpPutResponseHopLimit":2}`, 1, 0, 0))...), 1)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, strings.Split(out, "\n"), enforcedSkipped)
		assert.Contains(t, out, "❌ "+enforce+" の値が、どのアカウントとリージョンでも最も多い値と揃っている")
	})

	t.Run("HttpTokensEnforced が要約に在って値が違えば ❌ で、判定しない行を出さない", func(t *testing.T) {
		t.Parallel()

		out, err := judge(t, imdsWith(`{"HttpTokens":"required","HttpPutResponseHopLimit":2,"HttpTokensEnforced":"disabled"}`), 1)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, `❌ `+enforce+` の最も多い値が "enabled" である（"disabled"）`)
		assert.NotContains(t, out, "report の要約が")
		assert.Equal(t, 1, strings.Count(out, "❌ "))
	})

	t.Run("ほかの項目は、key が無ければ ❌ のまま", func(t *testing.T) {
		t.Parallel()

		out, err := judge(t, imdsWith(`{"HttpPutResponseHopLimit":2,"HttpTokensEnforced":"enabled"}`), 1)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ "+tokens+" の最も多い値の instance_metadata_defaults に HttpTokens が無い（アカウントの既定が無い。付けると値が置かれる）")
		assert.NotContains(t, out, "report の要約が")
		assert.Equal(t, 1, strings.Count(out, "❌ "))

		out, err = judge(t, ec2SummaryJSON(1, 0, replacedAttr(serial, ec2AttrOf(1, serial, `{}`, 0, 0, 0))...), 1)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ serial_console_access.status の最も多い値の serial_console_access に SerialConsoleAccessEnabled が無い")
		assert.NotContains(t, out, "report の要約が")
	})

	t.Run("HttpTokensEnforced の項目でも、object として読めない値は判定しない行にせず ❌", func(t *testing.T) {
		t.Parallel()

		out, err := judge(t, imdsWith(`null`), 1)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ "+enforce+"（instance_metadata_defaults）の最も多い値を JSON の object として読めない（null）")
		assert.NotContains(t, out, "report の要約が")
	})

	t.Run("期待値がすべて揃えば ✅ だけで、ec2-defaults の属性でない属性は判定しないと出す", func(t *testing.T) {
		t.Parallel()

		out, err := judge(t, ec2SummaryJSON(3, 0, append(ec2GoodAttrsOf(3), ec2AttrOf(1, "vpc_block_public_access", `{"InternetGatewayBlockMode":"off"}`, 2, 2))...), 3)
		require.NoError(t, err)
		assert.Contains(t, out, `判定しない（ec2-defaults が値を課さない属性）: vpc_block_public_access = {"InternetGatewayBlockMode":"off"}`)
		assert.NotContains(t, out, "❌")
		assert.NotContains(t, out, "判定しない（ec2-defaults が値を課さない属性）: "+imds)
	})

	replaced := func(name, attr string) []string {
		attrs := ec2GoodAttrs()
		for i, kv := range ec2Good {
			if kv[0] == name {
				attrs[i] = attr
			}
		}

		return attrs
	}

	without := func(name string) []string {
		var attrs []string

		for i, kv := range ec2Good {
			if kv[0] != name {
				attrs = append(attrs, ec2GoodAttrs()[i])
			}
		}

		return attrs
	}

	imdsGood := `{"HttpTokens":"required","HttpPutResponseHopLimit":2,"HttpTokensEnforced":"enabled"}`

	// 項目ごとの行は、IMDS の属性の揃いの ❌ が3項目のすべてに出ることを確かめる。
	imdsRows := func(suffix string) []string {
		out := make([]string, 0, len(imdsPaths))
		for _, p := range imdsPaths {
			out = append(out, "❌ "+p+suffix)
		}

		return out
	}

	bad := map[string]struct {
		src      string
		expected int
		rows     []string
		ngs      int
	}{
		"アカウントが0":          {ec2SummaryJSON(0, 0, ec2GoodAttrsOf(0)...), 0, []string{"❌ report のアカウントの数が 0"}, 1},
		"アカウントの数が期待と違う":    {ec2SummaryJSON(2, 0, ec2GoodAttrsOf(2)...), 3, []string{"❌ report のアカウントの数が 3 である（2）"}, 1},
		"アカウントの数が無い":       {`{"NumberOfFailedAccounts":0,"AttributeSummaries":[` + strings.Join(ec2GoodAttrs(), ",") + `]}`, 1, []string{"❌ report のアカウントの数が 1 である（-1）"}, 1 + len(ec2Want)},
		"取れなかったアカウントが在る":   {ec2SummaryJSON(1, 1, ec2GoodAttrs()...), 1, []string{"❌ 属性を取れなかったアカウントが無い"}, 1},
		"取れなかったアカウントの数が無い": {`{"NumberOfAccounts":1,"AttributeSummaries":[` + strings.Join(ec2GoodAttrs(), ",") + `]}`, 1, []string{"❌ 属性を取れなかったアカウントが無い"}, 1},
		"属性が1つも無い":         {ec2SummaryJSON(1, 0), 1, []string{"❌ 要約に属性が1つも無い"}, 1 + len(ec2Want)},
		"続きを残す":            {`{"NumberOfAccounts":1,"NumberOfFailedAccounts":0,"NextToken":"n","AttributeSummaries":[` + strings.Join(ec2GoodAttrs(), ",") + `]}`, 1, []string{"❌ 要約が続き"}, 1},
		"項目が1つの属性が無い":      {ec2SummaryJSON(1, 0, without(serial)...), 1, []string{"❌ serial_console_access.status（serial_console_access）が要約に見つからない"}, 1},
		"項目が3つの属性が無い":      {ec2SummaryJSON(1, 0, without(imds)...), 1, imdsRows("（" + imds + "）が要約に見つからない"), 3},
		"同じ属性が2つ在る": {
			ec2SummaryJSON(1, 0, append(ec2GoodAttrs(), ec2Attr(imds, imdsGood, 0, 0))...), 1, imdsRows("（" + imds + "）が要約に2つ以上在る"), 3,
		},
		"最も多い値が違う": {
			ec2SummaryJSON(1, 0, replaced(imds, ec2Attr(imds, `{"HttpTokens":"required","HttpPutResponseHopLimit":1,"HttpTokensEnforced":"enabled"}`, 0, 0))...), 1,
			[]string{"❌ " + hop + " の最も多い値が 2 である（1）"}, 1,
		},
		"最も多い値が object でない": {
			ec2SummaryJSON(1, 0, replaced(imds, ec2Attr(imds, `[]`, 0, 0))...), 1, imdsRows("（" + imds + "）の最も多い値を JSON の object として読めない（[]）"), 3,
		},
		"揃わないアカウントが在る":   {ec2SummaryJSON(1, 0, replaced(imds, ec2Attr(imds, imdsGood, 1, 0))...), 1, imdsRows(" の値が"), 3},
		"揃わないリージョンが在る":   {ec2SummaryJSON(1, 0, replaced(imds, ec2Attr(imds, imdsGood, 0, 0, 1))...), 1, imdsRows(" の値が"), 3},
		"リージョンごとの要約が無い":  {ec2SummaryJSON(1, 0, replaced(imds, ec2Attr(imds, imdsGood, 0))...), 1, imdsRows(" の値が"), 3},
		"揃わないアカウントの数が無い": {ec2SummaryJSON(1, 0, replaced(serial, `{"AttributeName":"`+serial+`","MostFrequentValue":"{\"SerialConsoleAccessEnabled\":false}","RegionalSummaries":[{"RegionName":"r","NumberOfUnmatchedAccounts":0}]}`)...), 1, []string{"❌ serial_console_access.status の値が"}, 1},
	}

	for name, tc := range bad {
		t.Run(name+"なら ❌", func(t *testing.T) {
			t.Parallel()

			out, err := judge(t, tc.src, tc.expected)
			require.ErrorIs(t, err, errNG)

			for _, row := range tc.rows {
				assert.Contains(t, out, row)
			}

			assert.Equal(t, tc.ngs, strings.Count(out, "❌ "))
		})
	}

	t.Run("期待値がすべて揃えば、✅ は期待値の項目ごとに2つと要約の3つ", func(t *testing.T) {
		t.Parallel()

		out, err := judge(t, ec2SummaryJSON(1, 0, ec2GoodAttrs()...), 1)
		require.NoError(t, err)
		assert.Equal(t, 3+2*len(ec2Want), strings.Count(out, "✅ "))

		for _, p := range imdsPaths {
			assert.Contains(t, out, "✅ "+p+" の最も多い値が")
		}
	})

	t.Run("期待値が1つも無ければ ❌", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		r := newReport(&out, "t")
		judgeEc2Summary(r, &out, ec2SummaryOf(t, ec2SummaryJSON(1, 0, ec2GoodAttrs()...)), map[string]ec2Expectation{}, 1)
		require.ErrorIs(t, r.result(), errNG)
		assert.Contains(t, out.String(), "❌ ec2-defaults の期待値が1つも無い")
	})

	serialValue := `"MostFrequentValue":"{\"SerialConsoleAccessEnabled\":false}"`

	t.Run("リージョンの揃わないアカウントの数が無ければ ❌", func(t *testing.T) {
		t.Parallel()

		attr := `{"AttributeName":"` + serial + `",` + serialValue + `,"NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0,"RegionalSummaries":[{"RegionName":"r","NumberOfMatchedAccounts":1}]}`
		out, err := judge(t, ec2SummaryJSON(1, 0, replaced(serial, attr)...), 1)
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, 1, strings.Count(out, "❌ "))
		assert.Contains(t, out, "❌ serial_console_access.status の値が")
	})

	t.Run("リージョンの名前が無ければ ❌", func(t *testing.T) {
		t.Parallel()

		attr := `{"AttributeName":"` + serial + `",` + serialValue + `,"NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0,"RegionalSummaries":[{"NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0}]}`
		out, err := judge(t, ec2SummaryJSON(1, 0, replaced(serial, attr)...), 1)
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, 1, strings.Count(out, "❌ "))
		assert.Contains(t, out, "❌ serial_console_access.status の値が")
	})

	for name, attr := range map[string]string{
		"リージョンの揃うアカウントの数が無い":           `{"AttributeName":"` + serial + `",` + serialValue + `,"NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0,"RegionalSummaries":[{"RegionName":"r","NumberOfUnmatchedAccounts":0}]}`,
		"リージョンの揃うアカウントの数がアカウントの数より少ない": `{"AttributeName":"` + serial + `",` + serialValue + `,"NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0,"RegionalSummaries":[{"RegionName":"r","NumberOfMatchedAccounts":0,"NumberOfUnmatchedAccounts":0}]}`,
		"リージョンの揃うアカウントの数がアカウントの数より多い":  `{"AttributeName":"` + serial + `",` + serialValue + `,"NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0,"RegionalSummaries":[{"RegionName":"r","NumberOfMatchedAccounts":2,"NumberOfUnmatchedAccounts":0}]}`,
		"2つのリージョンの1つだけが揃わない":           `{"AttributeName":"` + serial + `",` + serialValue + `,"NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0,"RegionalSummaries":[{"RegionName":"r","NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0},{"RegionName":"s","NumberOfMatchedAccounts":0,"NumberOfUnmatchedAccounts":1}]}`,
		"属性の揃わないアカウントの数だけが無い":          `{"AttributeName":"` + serial + `",` + serialValue + `,"NumberOfMatchedAccounts":1,"RegionalSummaries":[{"RegionName":"r","NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0}]}`,
		"属性の揃わないアカウントの数だけが0でない":        `{"AttributeName":"` + serial + `",` + serialValue + `,"NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":1,"RegionalSummaries":[{"RegionName":"r","NumberOfMatchedAccounts":1,"NumberOfUnmatchedAccounts":0}]}`,
	} {
		t.Run(name+"なら、その属性の項目が ❌", func(t *testing.T) {
			t.Parallel()

			out, err := judge(t, ec2SummaryJSON(1, 0, replaced(serial, attr)...), 1)
			require.ErrorIs(t, err, errNG)
			assert.Equal(t, 1, strings.Count(out, "❌ "))
			assert.Contains(t, out, "❌ serial_console_access.status の値が")
		})
	}

	for name, attr := range map[string]string{
		"揃うアカウントの数がアカウントの数より少ない": ec2AttrOf(2, serial, `{"SerialConsoleAccessEnabled":false}`, 0, 0),
		"揃うアカウントの数が無い":           `{"AttributeName":"` + serial + `",` + serialValue + `,"NumberOfUnmatchedAccounts":0,"RegionalSummaries":[{"RegionName":"r","NumberOfUnmatchedAccounts":0}]}`,
	} {
		t.Run(name+"なら ❌", func(t *testing.T) {
			t.Parallel()

			attrs := ec2GoodAttrsOf(3)
			for i, kv := range ec2Good {
				if kv[0] == serial {
					attrs[i] = attr
				}
			}

			out, err := judge(t, ec2SummaryJSON(3, 0, attrs...), 3)
			require.ErrorIs(t, err, errNG)
			assert.Equal(t, 1, strings.Count(out, "❌ "))
			assert.Contains(t, out, "❌ serial_console_access.status の値が")
		})
	}
}

func Test_ec2ReportObjectExists(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		resp string
		want bool
	}{
		"key の最後の段が名前で始まる":                {`{"Contents":[{"Key":"x/ec2_` + ec2Member + `_` + ec2ReportID + `_20261206T0100Z.csv","Size":10}]}`, true},
		"別の report の object だけ":           {`{"Contents":[{"Key":"ec2_` + ec2Member + `_dpr-other_20261206T0100Z.csv","Size":10}]}`, false},
		"別の対象の object だけ":                 {`{"Contents":[{"Key":"ec2_333333333333_` + ec2ReportID + `_20261206T0100Z.csv","Size":10}]}`, false},
		"Bucket が空":                       {`{}`, false},
		"応答が空":                            {``, false},
		"応答が空白と改行だけ":                      {" \n\t\n", false},
		"名前の段で終わる folder の印だけ":            {`{"Contents":[{"Key":"ec2_` + ec2Member + `_` + ec2ReportID + `_x/","Size":0}]}`, false},
		"空の CSV だけ":                       {`{"Contents":[{"Key":"ec2_` + ec2Member + `_` + ec2ReportID + `_20261206T0100Z.csv","Size":0}]}`, false},
		"名前が .csv で終わる folder の印だけ":       {`{"Contents":[{"Key":"ec2_` + ec2Member + `_` + ec2ReportID + `_x.csv/","Size":10}]}`, false},
		"1バイトの CSV":                       {`{"Contents":[{"Key":"ec2_` + ec2Member + `_` + ec2ReportID + `_20261206T0100Z.csv","Size":1}]}`, true},
		"Size の無い CSV":                    {`{"Contents":[{"Key":"ec2_` + ec2Member + `_` + ec2ReportID + `_20261206T0100Z.csv"}]}`, false},
		"CSV でない object だけ":               {`{"Contents":[{"Key":"ec2_` + ec2Member + `_` + ec2ReportID + `_20261206T0100Z.json","Size":10}]}`, false},
		"report の ID を接頭辞に持つ別の report だけ": {`{"Contents":[{"Key":"ec2_` + ec2Member + `_` + ec2ReportID + `d_20261206T0100Z.csv","Size":10}]}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{ec2ListObjects: ok(tc.resp)})
			got, err := ec2ReportObjectExists(testClient(f), ec2Bucket, ec2Member, ec2ReportID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("読めなければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{ec2ListObjects: fail(t, "An error occurred (AccessDenied) when calling x: arn:aws:s3:::b/k")})
		_, err := ec2ReportObjectExists(testClient(f), ec2Bucket, ec2Member, ec2ReportID)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, err.Error(), "arn:aws:s3")
	})

	for name, resp := range map[string]string{
		"応答が JSON の object でない":        `[]`,
		"応答が JSON でない":                 `{x`,
		"一覧が続きを残す":                     `{"IsTruncated":true,"NextContinuationToken":"n","Contents":[]}`,
		"続きを残す一覧に report の object が在る": `{"IsTruncated":true,"NextContinuationToken":"n","Contents":[{"Key":"ec2_` + ec2Member + `_` + ec2ReportID + `_20261206T0100Z.csv","Size":10}]}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{ec2ListObjects: ok(resp)})
			_, err := ec2ReportObjectExists(testClient(f), ec2Bucket, ec2Member, ec2ReportID)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_checkEc2Report(t *testing.T) {
	t.Parallel()

	checkOptions := func() options {
		o := ec2Options()
		o.reportID = ec2ReportID

		return o
	}

	t.Run("complete の report の要約が期待値と揃い、object が在れば ✅ で、見出しに report と生の属性を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		require.NoError(t, checkEc2Report(checkOptions(), testClient(ec2World(t)), &out, testOrg(t)))
		assert.Contains(t, out.String(), "# report "+ec2ReportID+": 開始 2026-12-06T00:00:00Z、終了 2026-12-06T01:00:00Z、状態 complete\n")
		assert.Contains(t, out.String(), "  serial_console_access = {\"SerialConsoleAccessEnabled\":false}\n")
		assert.Contains(t, out.String(), "✅ Bucket "+ec2Bucket+" に ec2_")
		assert.NotContains(t, out.String(), "❌")
		assert.Equal(t, 1+3+2*len(ec2Want)+1, strings.Count(out.String(), "✅ "))
	})

	t.Run("IMDS の項目がすべて値を課さなければ、IMDS の属性を判定しないと出し、残りの項目で ✅", func(t *testing.T) {
		t.Parallel()

		o := checkOptions()
		o.readFile = readFiles(withFile(ec2Files(), policiesFile, ec2PolicyWith(t, map[string]string{
			"instance_metadata_defaults.http_tokens":                 "no_preference",
			"instance_metadata_defaults.http_put_response_hop_limit": "-1",
			"instance_metadata_defaults.http_tokens_enforced":        "no_preference",
		})))

		var out bytes.Buffer
		require.NoError(t, checkEc2Report(o, testClient(ec2World(t)), &out, testOrg(t)))
		assert.Contains(t, out.String(), `  判定しない（ec2-defaults が値を課さない属性）: instance_metadata_defaults = {"HttpTokens":"required","HttpPutResponseHopLimit":2,"HttpTokensEnforced":"enabled"}`+"\n")
		assert.NotContains(t, out.String(), "instance_metadata_defaults.")
		assert.Equal(t, 1+3+2*3+1, strings.Count(out.String(), "✅ "))
	})

	for _, status := range []string{"cancelled", "error"} {
		t.Run(status+" なら要約を読まずに ❌", func(t *testing.T) {
			t.Parallel()

			f := ec2World(t)
			f.responses[ec2DescribeOne] = ec2Reports(ec2ReportJSON(status, ec2Bucket, ec2Member))

			var out bytes.Buffer
			require.ErrorIs(t, checkEc2Report(checkOptions(), testClient(f), &out, testOrg(t)), errNG)
			assert.Contains(t, out.String(), "❌ report の状態が complete である（"+status+"）")
			assert.NotContains(t, f.joined(), ec2SummaryCall)
		})
	}

	t.Run("object の一覧の応答が空なら ❌", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses[ec2ListObjects] = ok(``)

		var out bytes.Buffer
		require.ErrorIs(t, checkEc2Report(checkOptions(), testClient(f), &out, testOrg(t)), errNG)
		assert.Contains(t, out.String(), "❌ Bucket "+ec2Bucket)
	})

	t.Run("object の一覧が続きを残せば errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses[ec2ListObjects] = ok(`{"IsTruncated":true,"Contents":[]}`)
		require.ErrorIs(t, checkEc2Report(checkOptions(), testClient(f), &bytes.Buffer{}, testOrg(t)), errAWSResponse)
	})

	t.Run("report の object が無ければ ❌", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses[ec2ListObjects] = ok(`{}`)

		var out bytes.Buffer
		require.ErrorIs(t, checkEc2Report(checkOptions(), testClient(f), &out, testOrg(t)), errNG)
		assert.Contains(t, out.String(), "❌ Bucket "+ec2Bucket)
	})

	t.Run("report が見つからなければ要約を読まずに ❌", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses[ec2DescribeOne] = ec2Reports()

		var out bytes.Buffer
		require.ErrorIs(t, checkEc2Report(checkOptions(), testClient(f), &out, testOrg(t)), errNG)
		assert.NotContains(t, f.joined(), ec2SummaryCall)
		assert.Contains(t, out.String(), "❌ report "+ec2ReportID+" が見つからない。make setup-organization-baseline-ec2-report が出した ReportId を渡してください")
	})

	expiredAt := map[string]string{
		"呼び手を読むとき":     "sts get-caller-identity",
		"対象を解くとき":      "organizations list-accounts",
		"待つ間":          ec2DescribeOne,
		"要約を読むとき":      ec2SummaryCall,
		"object を読むとき": ec2ListObjects,
	}

	for name, call := range expiredAt {
		t.Run(name+"に資格情報が切れたら、打ち直しを求める ❌", func(t *testing.T) {
			t.Parallel()

			f := ec2World(t)
			f.responses[call] = fail(t, "An error occurred (ExpiredToken) when calling the AssumeRole operation: expired")

			var out bytes.Buffer
			require.ErrorIs(t, checkEc2Report(checkOptions(), testClient(f), &out, testOrg(t)), errNG)
			assert.Contains(t, out.String(), "❌ 資格情報が切れました。資格情報を取り直して、同じ REPORT_ID で")
		})
	}

	t.Run("資格情報の失効でない失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses[ec2SummaryCall] = fail(t, "An error occurred (AccessDenied) when calling x")
		require.ErrorIs(t, checkEc2Report(checkOptions(), testClient(f), &bytes.Buffer{}, testOrg(t)), errAWSFailed)
	})

	t.Run("policy と表がずれていれば AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := checkOptions()
		o.readFile = readFiles(withFile(ec2Files(), policiesFile, "locals {\n  ec2_declarative_policy = {}\n}\n"))
		require.ErrorIs(t, checkEc2Report(o, testClient(f), &bytes.Buffer{}, testOrg(t)), errDeclShape)
		assert.Empty(t, f.calls)
	})

	t.Run("要約の応答が JSON でなければ ✅ を出さずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		f.responses[ec2SummaryCall] = ok(`x`)

		var out bytes.Buffer
		require.ErrorIs(t, checkEc2Report(checkOptions(), testClient(f), &out, testOrg(t)), errAWSResponse)
		assert.NotContains(t, out.String(), "✅ report のアカウントの数")
	})

	ouWorld := func(t *testing.T, accounts int) *fakeAWS {
		t.Helper()

		f := ec2World(t)
		maps.Copy(f.responses, map[string]awsResult{
			"organizations list-roots": ok(`{"Roots":[{"Id":"r-1"}]}`),
			"organizations list-organizational-units-for-parent --parent-id r-1":  ok(`{"OrganizationalUnits":[{"Id":"ou-w","Name":"Workloads"}]}`),
			"organizations list-accounts-for-parent --parent-id ou-w":             ok(`{"Accounts":[{"Id":"333333333333","Name":"x","State":"ACTIVE"},{"Id":"444444444444","Name":"y","State":"ACTIVE"}]}`),
			"organizations list-organizational-units-for-parent --parent-id ou-w": ok(`{"OrganizationalUnits":[]}`),
		})
		f.responses[ec2DescribeOne] = ec2Reports(ec2ReportJSON("complete", ec2Bucket, "ou-w"))
		f.responses[ec2SummaryCall] = ok(ec2SummaryJSON(accounts, 0, ec2GoodAttrsOf(accounts)...))
		f.responses[ec2ListObjects] = ok(`{"Contents":[{"Key":"ec2_ou-w_` + ec2ReportID + `_20261206T0100Z.csv","Size":10}]}`)

		return f
	}

	ouOptions := func() options {
		o := checkOptions()
		o.env, o.ou = "", "Workloads"

		return o
	}

	t.Run("OU の ACTIVE のアカウント2つと report のアカウントの数が揃えば ✅", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		require.NoError(t, checkEc2Report(ouOptions(), testClient(ouWorld(t, 2)), &out, testOrg(t)))
		assert.Contains(t, out.String(), "✅ report のアカウントの数が 2 である（2）")
	})

	t.Run("OU の ACTIVE のアカウント2つに report のアカウントが1つなら ❌", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		require.ErrorIs(t, checkEc2Report(ouOptions(), testClient(ouWorld(t, 1)), &out, testOrg(t)), errNG)
		assert.Contains(t, out.String(), "❌ report のアカウントの数が 2 である（1）")
	})
}

func Test_cancelEc2Report(t *testing.T) {
	t.Parallel()

	cancelWorld := func(t *testing.T) *fakeAWS {
		t.Helper()

		f := ec2World(t)
		f.responses[ec2DescribeAll] = ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member))
		f.responses[ec2CancelWrite] = ok(`{}`)
		f.onWrite(ec2CancelWrite, map[string]awsResult{ec2DescribeOne: ec2Reports(ec2ReportJSON("cancelled", ec2Bucket, ec2Member))})

		return f
	}

	t.Run("走っている report を示し、確認の入力の後に止め、running でないことを確かめる", func(t *testing.T) {
		t.Parallel()

		f := cancelWorld(t)
		term, out := tty("tabp\n")
		require.NoError(t, cancelEc2Report(testOptions(), testClient(f, "ec2 cancel-declarative-policies-report"), term))
		assert.Equal(t, []string{ec2CancelWrite}, f.writes())
		assert.Contains(t, out.String(), "- report "+ec2ReportID+" を止める")
		assert.Contains(t, out.String(), "✅ report "+ec2ReportID+" が running でない")
	})

	t.Run("止めた後も running なら errNG", func(t *testing.T) {
		t.Parallel()

		f := cancelWorld(t)
		f.onWrite(ec2CancelWrite, map[string]awsResult{ec2DescribeOne: ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member))})
		term, _ := tty("tabp\n")
		require.ErrorIs(t, cancelEc2Report(testOptions(), testClient(f, "ec2 cancel-declarative-policies-report"), term), errNG)
	})

	t.Run("走っている report が無ければ書かない", func(t *testing.T) {
		t.Parallel()

		f := cancelWorld(t)
		f.responses[ec2DescribeAll] = ec2Reports(ec2ReportJSON("complete", ec2Bucket, ec2Member))
		term, out := tty("")
		require.NoError(t, cancelEc2Report(testOptions(), testClient(f, "ec2 cancel-declarative-policies-report"), term))
		assert.Empty(t, f.writes())
		assert.Contains(t, out.String(), "走っている report はありません")
	})

	t.Run("確認の入力が違えば書かない", func(t *testing.T) {
		t.Parallel()

		f := cancelWorld(t)
		term, _ := tty("nope\n")
		require.ErrorIs(t, cancelEc2Report(testOptions(), testClient(f, "ec2 cancel-declarative-policies-report"), term), errNotConfirmed)
		assert.Empty(t, f.writes())
	})

	other := "dpr-0def"
	otherCancel := "ec2 cancel-declarative-policies-report --report-id " + other
	bothAfter := "ec2 describe-declarative-policies-reports --report-ids " + ec2ReportID + " " + other

	twoWorld := func(t *testing.T) *fakeAWS {
		t.Helper()

		f := cancelWorld(t)
		f.responses[ec2DescribeAll] = ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member), ec2ReportJSONOf(other, "running", ec2Bucket, ec2Member))
		f.responses[otherCancel] = ok(`{}`)
		f.onWrite(otherCancel, map[string]awsResult{bothAfter: ec2Reports(ec2ReportJSON("cancelled", ec2Bucket, ec2Member), ec2ReportJSONOf(other, "cancelled", ec2Bucket, ec2Member))})

		return f
	}

	t.Run("走っている report が2つなら、両方を止めて両方を確かめる", func(t *testing.T) {
		t.Parallel()

		f := twoWorld(t)
		term, out := tty("tabp\n")
		require.NoError(t, cancelEc2Report(testOptions(), testClient(f, "ec2 cancel-declarative-policies-report"), term))
		assert.Equal(t, []string{ec2CancelWrite, otherCancel}, f.writes())
		assert.Contains(t, out.String(), "✅ report "+other+" が running でない")
	})

	t.Run("読み直しに止めた report が無ければ errNG", func(t *testing.T) {
		t.Parallel()

		f := cancelWorld(t)
		f.onWrite(ec2CancelWrite, map[string]awsResult{ec2DescribeOne: ec2Reports()})
		term, out := tty("tabp\n")
		require.ErrorIs(t, cancelEc2Report(testOptions(), testClient(f, "ec2 cancel-declarative-policies-report"), term), errNG)
		assert.Contains(t, out.String(), "❌ report "+ec2ReportID+" が running でない")
	})

	t.Run("止める呼び出しが失敗すれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := cancelWorld(t)
		f.responses[ec2CancelWrite] = fail(t, "An error occurred (AccessDenied) when calling x")
		term, _ := tty("tabp\n")
		require.ErrorIs(t, cancelEc2Report(testOptions(), testClient(f, "ec2 cancel-declarative-policies-report"), term), errAWSFailed)
	})

	t.Run("2つ目を止める呼び出しが失敗すれば、1つ目の後で止まり errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := twoWorld(t)
		f.responses[otherCancel] = fail(t, "An error occurred (AccessDenied) when calling x")
		term, _ := tty("tabp\n")
		require.ErrorIs(t, cancelEc2Report(testOptions(), testClient(f, "ec2 cancel-declarative-policies-report"), term), errAWSFailed)
		assert.Equal(t, []string{ec2CancelWrite, otherCancel}, f.writes())
		assert.NotContains(t, f.joined(), bothAfter)
	})
}
