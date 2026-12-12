package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 合成の値。管理アカウントは 111111111111、log-archive は 222222222222 だけを使う。
const (
	auditAdmin    = "111111111111"
	auditLA       = "222222222222"
	auditBucket   = "tabp-log-archive-audit-" + auditLA + "-" + testRegion + "-an"
	auditKeyARN   = "arn:aws:kms:" + testRegion + ":" + auditLA + ":key/0000"
	auditAliasARN = "arn:aws:kms:" + testRegion + ":" + auditLA + ":alias/tabp-log-archive-audit"
	auditTopicARN = "arn:aws:sns:" + testRegion + ":" + auditLA + ":tabp-log-archive-ops-notification"
	auditDestARN  = "arn:aws:logs:" + testRegion + ":" + auditLA + ":delivery-destination:tabp-log-archive-audit-access-log"
	auditSource   = "tabp-log-archive-audit-access-log"
	auditLanding  = "tabp-log-archive-audit-cfg-" + auditLA + "-" + testRegion + "-an"
	auditBatch    = "tabp-log-archive-audit-cfg-batch-replication"
	auditBatchARN = "arn:aws:iam::" + auditLA + ":role/" + auditBatch

	getObjectLock  = "s3api get-object-lock-configuration --bucket " + auditBucket
	getPolicy      = "s3api get-bucket-policy --bucket " + auditBucket
	describeAlarms = "cloudwatch describe-alarms --alarm-names " + auditBucket + "-delivery-stalled --alarm-types MetricAlarm"
	describeDeliv  = "logs describe-deliveries"
	describeAlias  = "kms describe-key --key-id " + auditAliasARN
	describeKeyARN = "kms describe-key --key-id " + auditKeyARN
	callerIdentity = "sts get-caller-identity"
	listOrgAccts   = "organizations list-accounts"
	describeOrg    = "organizations describe-organization"

	auditOrgID         = "o-abcdefghij"
	auditTrailKey      = "AWSLogs/" + auditOrgID + "/" + auditAdmin + "/CloudTrail/" + testRegion + "/2026/12/03/x.json.gz"
	listTrailObj       = "s3api list-objects-v2 --bucket " + auditBucket + " --prefix AWSLogs/" + auditOrgID + "/ --max-keys 1 --no-paginate"
	getRetention       = "s3api get-object-retention --bucket " + auditBucket + " --key " + auditTrailKey
	auditCreated       = "2026-12-03T01:02:03+00:00"
	auditRetainEnd     = "2027-12-03T01:02:03.456000+00:00"
	auditConfigKey     = "AWSLogs/" + auditAdmin + "/Config/" + testRegion + "/2026/12/04/ConfigHistory/x.json.gz"
	getReplicaRet      = "s3api get-object-retention --bucket " + auditBucket + " --key " + auditConfigKey
	replicaCreated     = "2026-12-04T01:00:00+00:00"
	replicaRetainEnd   = "2027-12-04T01:05:00+00:00"
	getLandingLock     = "s3api get-object-lock-configuration --bucket " + auditLanding
	getLandingPolicy   = "s3api get-bucket-policy --bucket " + auditLanding
	getReplication     = "s3api get-bucket-replication --bucket " + auditLanding
	describeReplAlarms = "cloudwatch describe-alarms --alarm-names tabp-log-archive-audit-cfg-replication-failed tabp-log-archive-audit-cfg-replication-delayed --alarm-types MetricAlarm"
	getBatchRole       = "iam get-role --role-name " + auditBatch
)

func auditModuleTF(attrs ...string) string {
	return "module \"audit_evidence\" {\nsource = \"../../usecases/audit-evidence\"\nwriters = local.audit_evidence_writers\n" + strings.Join(attrs, "\n") + "\n}\n" + auditLocalsTF
}

const auditLocalsTF = "locals {\nconfig_source_envs = [\"admin\"]\naudit_evidence_writers = {}\n}\n"

// auditPolicyTF は、保管庫の policy.tf と同じ形の Bucket Policy の文の locals。入れ子の object（Principal・Resource）は
// Sid を持たない。
const auditPolicyTF = `locals {
	deny_statements = [
		{ Sid = "DenyA", Effect = "Deny", Principal = "*" },
		merge(concat(
			[{ Sid = "DenyB", Effect = "Deny" }],
			[for r in [local.objects] : { Resource = r } if length(local.config_accounts) == 0],
		)...),
	]
	cloudtrail_statements = [
		{ Sid = "TrailWrite", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" } },
	]
}
`

// auditLandingPolicyTF は、受けの Bucket の policy.tf と同じ形の Bucket Policy の文の locals。
const auditLandingPolicyTF = `locals {
	deny_statements = [
		{ Sid = "LandDeny", Effect = "Deny", Principal = "*" },
	]
	config_statements = concat(
		[
			{ Sid = "ConfigCheck", Effect = "Allow" },
		],
		[for a in local.config_accounts : { Sid = "AWSConfigBucketDelivery${a}", Effect = "Allow" }],
	)
}
`

var (
	auditRootTF          = auditModuleTF(`project = "tabp"`, `retention_days = 365`)
	auditPolicyAt        = path.Join(testUsecase, "../../usecases/audit-evidence", auditPolicyFile)
	auditLandingPolicyAt = path.Join(testUsecase, "../../usecases/audit-evidence", auditLandingPolicyFile)
)

func auditFiles(root, policy string) map[string]string {
	return auditFilesWith(root, policy, auditLandingPolicyTF)
}

func auditFilesWith(root, policy, landing string) map[string]string {
	return map[string]string{path.Join(testUsecase, auditRootFile): root, auditPolicyAt: policy, auditLandingPolicyAt: landing}
}

func auditOptions(root string) options {
	return auditOptionsWith(root, auditPolicyTF)
}

func auditOptionsWith(root, policy string) options {
	o := testOptions()
	o.usecase = testUsecase
	o.readFile = readFiles(auditFiles(root, policy))

	return o
}

func callerOf(account string) awsResult {
	return ok(`{"Account":"` + account + `","Arn":"arn:aws:sts::` + account + `:assumed-role/AWSReservedSSO_tabp-read-only_x/u"}`)
}

func auditJSON(t *testing.T, v any) string {
	t.Helper()

	b, err := json.Marshal(v)
	require.NoError(t, err)

	return string(b)
}

func auditSids() map[string]string {
	return map[string]string{"DenyA": "Deny", "DenyB": "Deny", "TrailWrite": "Allow"}
}

func landingSids() map[string]string {
	return map[string]string{"LandDeny": "Deny", "ConfigCheck": "Allow", "AWSConfigBucketDelivery" + auditAdmin: "Allow"}
}

func policyOf(t *testing.T, doc string) awsResult {
	t.Helper()

	return ok(auditJSON(t, map[string]string{"Policy": doc}))
}

func policyWith(t *testing.T, sids map[string]string) awsResult {
	t.Helper()

	statements := []map[string]string{}
	for sid, effect := range sids {
		statements = append(statements, map[string]string{"Sid": sid, "Effect": effect})
	}

	return policyOf(t, auditJSON(t, map[string]any{"Statement": statements}))
}

func alarmOf(t *testing.T, state string, enabled bool, actions ...string) awsResult {
	t.Helper()

	return ok(auditJSON(t, map[string]any{"MetricAlarms": []map[string]any{alarmBody(state, enabled, actions, actions, actions)}}))
}

func alarmBody(state string, enabled bool, alarm, okActions, insufficient []string) map[string]any {
	return map[string]any{
		"AlarmName": auditBucket + "-delivery-stalled", "StateValue": state, "ActionsEnabled": enabled,
		"AlarmActions": alarm, "OKActions": okActions, "InsufficientDataActions": insufficient,
	}
}

func deliveriesOf(t *testing.T, ds ...map[string]string) awsResult {
	t.Helper()

	if ds == nil {
		ds = []map[string]string{}
	}

	return ok(auditJSON(t, map[string]any{"deliveries": ds}))
}

func goodDelivery() map[string]string {
	return map[string]string{"deliverySourceName": auditSource, "deliveryDestinationArn": auditDestARN, "deliveryDestinationType": "CWL"}
}

const goodObjectLock = `{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":365}}}}`

// replicationOf は、受けの Bucket の複製の設定。rules は ID・Status・送り先の Bucket の組。
func replicationOf(t *testing.T, rules ...[3]string) awsResult {
	t.Helper()

	rs := []map[string]any{}
	for _, r := range rules {
		rs = append(rs, map[string]any{"ID": r[0], "Status": r[1], "Destination": map[string]string{"Bucket": r[2]}})
	}

	return ok(auditJSON(t, map[string]any{"ReplicationConfiguration": map[string]any{"Role": "arn:aws:iam::" + auditLA + ":role/r", "Rules": rs}}))
}

var goodRule = [3]string{"config-to-vault", "Enabled", "arn:aws:s3:::" + auditBucket}

func replicationAlarmsOf(t *testing.T, names []string, actions ...string) awsResult {
	t.Helper()

	states := make([]string, len(names))
	for i := range states {
		states[i] = "INSUFFICIENT_DATA"
	}

	return replicationAlarmsIn(t, names, states, actions...)
}

// replicationAlarmsIn は、names[i] の alarm を states[i] の状態で返す describe-alarms の応答。
func replicationAlarmsIn(t *testing.T, names, states []string, actions ...string) awsResult {
	t.Helper()

	bodies := []map[string]any{}
	for i, n := range names {
		bodies = append(bodies, map[string]any{
			"AlarmName": n, "StateValue": states[i], "ActionsEnabled": true,
			"AlarmActions": actions, "OKActions": actions, "InsufficientDataActions": actions,
		})
	}

	return ok(auditJSON(t, map[string]any{"MetricAlarms": bodies}))
}

var replicationAlarmNames = []string{"tabp-log-archive-audit-cfg-replication-failed", "tabp-log-archive-audit-cfg-replication-delayed"}

func vaultResponses(t *testing.T) map[string]awsResult {
	t.Helper()

	return map[string]awsResult{
		callerIdentity:     callerOf(auditLA),
		getObjectLock:      ok(goodObjectLock),
		getPolicy:          policyWith(t, auditSids()),
		describeAlarms:     alarmOf(t, "ALARM", true, auditTopicARN),
		describeDeliv:      deliveriesOf(t, map[string]string{"deliverySourceName": "other", "deliveryDestinationArn": "x", "deliveryDestinationType": "S3"}, goodDelivery()),
		getLandingLock:     fail(t, "An error occurred (ObjectLockConfigurationNotFoundError) when calling the GetObjectLockConfiguration operation"),
		getLandingPolicy:   policyWith(t, landingSids()),
		getReplication:     replicationOf(t, goodRule),
		describeReplAlarms: replicationAlarmsOf(t, replicationAlarmNames, auditTopicARN),
	}
}

func with(base map[string]awsResult, key string, r awsResult) map[string]awsResult {
	out := maps.Clone(base)
	out[key] = r

	return out
}

func runVault(t *testing.T, responses map[string]awsResult) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := checkAuditVault(auditOptions(auditRootTF), testClient(newFakeAWS(t, responses)), &out)

	return out.String(), err
}

// GuardDuty の書き手を渡す root と、GuardDuty の受けの Bucket の応答。委任管理者（security）は 333333333333。
const (
	auditSecurity = "333333333333"
	// auditGDWriters は、委任管理者を security に置き、2つのリージョンの detector を持つ GuardDuty の書き手。
	auditGDWriters = "{\nguardduty = {\naccount_id = local.account_ids[\"security\"]\n" +
		"detectors = {\n\"us-east-1\" = \"bbbb\"\n\"ap-northeast-1\" = \"aaaa\"\n}\n}\n}"
	auditGDRootTF = "module \"audit_evidence\" {\nsource = \"../../usecases/audit-evidence\"\nproject = \"tabp\"\nretention_days = 365\nwriters = local.audit_evidence_writers\n}\n" +
		"locals {\nconfig_source_envs = [\"admin\"]\naudit_evidence_writers = " + auditGDWriters + "\n}\n"
	// auditGDLandingPolicyTF は、受けの Bucket の policy.tf と同じ形で、GuardDuty の文の locals も持つ。
	auditGDLandingPolicyTF = auditLandingPolicyTF + `locals {
	folder_writer_statements = [for g in local.x : { Sid = "FolderDeny", Effect = "Deny" }]
	guardduty_statements = flatten([for g in local.x : [
		{ Sid = "GDDenyPlain", Effect = "Deny", Principal = { Service = "guardduty.amazonaws.com" } },
		{ Sid = "GDDenyKey", Effect = "Deny", Principal = { Service = "guardduty.amazonaws.com" } },
		{ Sid = "GDLocation", Effect = "Allow", Principal = { Service = "guardduty.amazonaws.com" } },
		{ Sid = "GDWrite", Effect = "Allow", Principal = { Service = "guardduty.amazonaws.com" } },
	]])
}
`
)

func gdFolderKey(region string) string {
	return "AWSLogs/" + auditSecurity + "/GuardDuty/" + region + "/"
}

func gdFolder(region string) string {
	return "s3api list-objects-v2 --bucket " + gdRetry(auditLanding) + " --prefix " + gdFolderKey(region) + " --max-keys 1 --no-paginate"
}

// folderOf は、key の object を1つ返す list-objects-v2 の応答。
func folderOf(key string, size int) awsResult {
	return ok(fmt.Sprintf(`{"KeyCount":1,"Contents":[{"Key":%q,"Size":%d}]}`, key, size))
}

func gdVaultResponses(t *testing.T) map[string]awsResult {
	t.Helper()

	r := vaultResponses(t)
	r[gdRetry(getLandingLock)] = fail(t, "An error occurred (ObjectLockConfigurationNotFoundError) when calling the GetObjectLockConfiguration operation")
	r[gdRetry(getLandingPolicy)] = policyWith(t, map[string]string{"LandDeny": "Deny", "FolderDeny": "Deny", "GDDenyPlain": "Deny", "GDDenyKey": "Deny", "GDLocation": "Allow", "GDWrite": "Allow"})
	r[gdRetry(getReplication)] = replicationOf(t, [3]string{"guardduty-to-vault", "Enabled", "arn:aws:s3:::" + auditBucket})
	r[gdRetry(describeReplAlarms)] = replicationAlarmsOf(t, []string{"tabp-log-archive-audit-gd-replication-failed", "tabp-log-archive-audit-gd-replication-delayed"}, auditTopicARN)
	r[describeOrg] = orgOf(auditOrgID)
	r[accountIDsParam] = accountIDsOf(t, `{"log-archive":"`+auditLA+`","security":"`+auditSecurity+`"}`)
	r[gdFolder("ap-northeast-1")] = folderOf(gdFolderKey("ap-northeast-1"), 0)
	r[gdFolder("us-east-1")] = folderOf(gdFolderKey("us-east-1"), 0)

	return r
}

func runGDVault(t *testing.T, responses map[string]awsResult) (string, *fakeAWS, error) {
	t.Helper()

	return runGDVaultWith(t, auditGDRootTF, auditGDLandingPolicyTF, responses)
}

func runGDVaultWith(t *testing.T, root, landing string, responses map[string]awsResult) (string, *fakeAWS, error) {
	t.Helper()

	var out bytes.Buffer

	o := testOptions()
	o.usecase = testUsecase
	o.readFile = readFiles(auditFilesWith(root, auditPolicyTF, landing))
	f := newFakeAWS(t, responses)
	err := checkAuditVault(o, testClient(f), &out)

	return out.String(), f, err
}

// rawCalls は、f が受けた aws の引数の列（共通の引数を除く）。
func rawCalls(f *fakeAWS) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([][]string, len(f.calls))
	for i, c := range f.calls {
		out[i] = stripCommon(c)
	}

	return out
}

// assertLinesOnce は、lines の各行が、出力の行としてちょうど1回ずつ在ること。
func assertLinesOnce(t *testing.T, out string, lines []string) {
	t.Helper()

	got := strings.Split(out, "\n")

	for _, l := range lines {
		n := 0

		for _, g := range got {
			if g == l {
				n++
			}
		}

		assert.Equal(t, 1, n, l)
	}
}

// configLandingLines は、Config の受けの Bucket の行（配信元が1つのとき）。GuardDuty の行と並んでも文言を変えない。
var configLandingLines = []string{
	"✅ 受けの Bucket の Object Lock が有効でない",
	"✅ 受けの Bucket の Bucket Policy の文の Sid が空でなく重ならない",
	"✅ 受けの Bucket の Bucket Policy に宣言の文が、宣言の Effect でそろう（Sid と Effect）",
	"✅ 受けの Bucket の Bucket Policy の Config の配信元ごとの文が、宣言の配信元の数だけ在る（1 件、宣言 1）",
	"✅ 受けの Bucket の Bucket Policy に宣言に無い文が無い",
	"✅ 受けの Bucket の複製のルールがただ1つの config-to-vault（1 件）",
	"✅ 複製のルールが Enabled で、送り先が保管庫",
	"✅ 複製の失敗の alarm がただ1つ在る（1 件）",
	"✅ 複製の失敗の alarm の action が有効で、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも ops-notification の Topic だけ",
	"✅ 複製の滞りの alarm がただ1つ在る（1 件）",
	"✅ 複製の滞りの alarm の action が有効で、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも ops-notification の Topic だけ",
}

// gdLandingLines は、GuardDuty の受けの Bucket の12行。env は folder の行に出す書き手の env。
func gdLandingLines(env string) []string {
	return []string{
		"✅ GuardDuty の受けの Bucket の Object Lock が有効でない",
		"✅ GuardDuty の受けの Bucket の Bucket Policy の文の Sid が空でなく重ならない",
		"✅ GuardDuty の受けの Bucket の Bucket Policy に宣言の文が、宣言の Effect でそろう（Sid と Effect）",
		"✅ GuardDuty の受けの Bucket の Bucket Policy に宣言に無い文が無い",
		"✅ GuardDuty の受けの Bucket の複製のルールがただ1つの guardduty-to-vault（1 件）",
		"✅ GuardDuty の複製のルールが Enabled で、送り先が保管庫",
		"✅ GuardDuty の複製の失敗の alarm がただ1つ在る（1 件）",
		"✅ GuardDuty の複製の失敗の alarm の action が有効で、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも ops-notification の Topic だけ",
		"✅ GuardDuty の複製の滞りの alarm がただ1つ在る（1 件）",
		"✅ GuardDuty の複製の滞りの alarm の action が有効で、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも ops-notification の Topic だけ",
		"✅ GuardDuty の受けの Bucket に ap-northeast-1 の folder（AWSLogs/<" + env + ">/GuardDuty/ap-northeast-1/）が 0 byte で在る",
		"✅ GuardDuty の受けの Bucket に us-east-1 の folder（AWSLogs/<" + env + ">/GuardDuty/us-east-1/）が 0 byte で在る",
	}
}

func Test_checkAuditVault_guardduty(t *testing.T) {
	t.Parallel()

	t.Run("GuardDuty の受けの Bucket もそろえば、その行を足して通す", func(t *testing.T) {
		t.Parallel()

		out, f, err := runGDVault(t, gdVaultResponses(t))
		require.NoError(t, err)
		assert.NotContains(t, out, "❌")
		assert.Equal(t, 22+12, strings.Count(out, "✅"))
		assertLinesOnce(t, out, configLandingLines)
		assertLinesOnce(t, out, gdLandingLines("security"))

		for _, region := range []string{"ap-northeast-1", "us-east-1"} {
			assert.Contains(t, rawCalls(f), []string{"s3api", "list-objects-v2", "--bucket", gdRetry(auditLanding), "--prefix", gdFolderKey(region), "--max-keys", "1", "--no-paginate"})
		}

		for _, l := range []string{
			"GuardDuty の受けの Bucket の Object Lock が有効でない",
			"GuardDuty の受けの Bucket の Bucket Policy に宣言の文が、宣言の Effect でそろう（Sid と Effect）",
			"GuardDuty の受けの Bucket の Bucket Policy に宣言に無い文が無い",
			"GuardDuty の受けの Bucket の複製のルールがただ1つの guardduty-to-vault（1 件）",
			"GuardDuty の複製のルールが Enabled で、送り先が保管庫",
			"GuardDuty の複製の失敗の alarm がただ1つ在る（1 件）",
			"GuardDuty の複製の滞りの alarm の action が有効",
			"GuardDuty の受けの Bucket に ap-northeast-1 の folder（AWSLogs/<security>/GuardDuty/ap-northeast-1/）が 0 byte で在る",
			"GuardDuty の受けの Bucket に us-east-1 の folder（AWSLogs/<security>/GuardDuty/us-east-1/）が 0 byte で在る",
		} {
			assert.Contains(t, out, "✅ "+l)
		}

		assert.NotContains(t, out, auditSecurity, "行にアカウントの ID を載せない")
	})

	ngs := map[string]struct {
		key  string
		r    func(t *testing.T) awsResult
		line string
	}{
		"Object Lock が有効": {gdRetry(getLandingLock), func(*testing.T) awsResult { return ok(goodObjectLock) }, "GuardDuty の受けの Bucket の Object Lock が有効でない"},
		"宣言に無い文が在る": {gdRetry(getLandingPolicy), func(t *testing.T) awsResult {
			return policyWith(t, map[string]string{"LandDeny": "Deny", "FolderDeny": "Deny", "GDDenyPlain": "Deny", "GDDenyKey": "Deny", "GDLocation": "Allow", "GDWrite": "Allow", "Extra": "Allow"})
		}, "GuardDuty の受けの Bucket の Bucket Policy に宣言に無い文が無い（Extra）"},
		"宣言の文が欠ける": {gdRetry(getLandingPolicy), func(t *testing.T) awsResult {
			return policyWith(t, map[string]string{"LandDeny": "Deny", "GDDenyPlain": "Deny", "GDDenyKey": "Deny", "GDLocation": "Allow", "GDWrite": "Allow"})
		}, "GuardDuty の受けの Bucket の Bucket Policy に宣言の文が、宣言の Effect でそろう（Sid と Effect）（FolderDeny）"},
		"GuardDuty の文の末尾の Allow が欠ける": {gdRetry(getLandingPolicy), func(t *testing.T) awsResult {
			return policyWith(t, map[string]string{"LandDeny": "Deny", "FolderDeny": "Deny", "GDDenyPlain": "Deny", "GDDenyKey": "Deny", "GDLocation": "Allow"})
		}, "GuardDuty の受けの Bucket の Bucket Policy に宣言の文が、宣言の Effect でそろう（Sid と Effect）（GDWrite）"},
		"GuardDuty の文の先頭の Allow が欠ける": {gdRetry(getLandingPolicy), func(t *testing.T) awsResult {
			return policyWith(t, map[string]string{"LandDeny": "Deny", "FolderDeny": "Deny", "GDDenyPlain": "Deny", "GDDenyKey": "Deny", "GDWrite": "Allow"})
		}, "GuardDuty の受けの Bucket の Bucket Policy に宣言の文が、宣言の Effect でそろう（Sid と Effect）（GDLocation）"},
		"GuardDuty の Allow の文の Effect が Deny": {gdRetry(getLandingPolicy), func(t *testing.T) awsResult {
			return policyWith(t, map[string]string{"LandDeny": "Deny", "FolderDeny": "Deny", "GDDenyPlain": "Deny", "GDDenyKey": "Deny", "GDLocation": "Deny", "GDWrite": "Allow"})
		}, "GuardDuty の受けの Bucket の Bucket Policy に宣言の文が、宣言の Effect でそろう（Sid と Effect）（GDLocation）"},
		"GuardDuty の文の先頭の Deny が欠ける": {gdRetry(getLandingPolicy), func(t *testing.T) awsResult {
			return policyWith(t, map[string]string{"LandDeny": "Deny", "FolderDeny": "Deny", "GDDenyKey": "Deny", "GDLocation": "Allow", "GDWrite": "Allow"})
		}, "GuardDuty の受けの Bucket の Bucket Policy に宣言の文が、宣言の Effect でそろう（Sid と Effect）（GDDenyPlain）"},
		"複製のルールが Config のもの": {gdRetry(getReplication), func(t *testing.T) awsResult { return replicationOf(t, goodRule) }, "GuardDuty の受けの Bucket の複製のルールがただ1つの guardduty-to-vault（1 件）"},
		"複製の alarm が無い":      {gdRetry(describeReplAlarms), func(t *testing.T) awsResult { return replicationAlarmsOf(t, nil) }, "GuardDuty の複製の失敗の alarm がただ1つ在る（0 件）"},
		"folder が無い":         {gdFolder("us-east-1"), func(*testing.T) awsResult { return ok(`{"KeyCount":0}`) }, "GuardDuty の受けの Bucket に us-east-1 の folder"},
		"folder でなく finding の object だけが在る": {gdFolder("us-east-1"), func(*testing.T) awsResult {
			return folderOf(gdFolderKey("us-east-1")+"2026/12/10/x.jsonl.gz", 0)
		}, "GuardDuty の受けの Bucket に us-east-1 の folder"},
		"folder が 0 byte でない": {gdFolder("ap-northeast-1"), func(*testing.T) awsResult { return folderOf(gdFolderKey("ap-northeast-1"), 3) }, "GuardDuty の受けの Bucket に ap-northeast-1 の folder"},
	}

	for name, c := range ngs {
		t.Run(name+"なら、その行を NG にして errNG", func(t *testing.T) {
			t.Parallel()

			out, _, err := runGDVault(t, with(gdVaultResponses(t), c.key, c.r(t)))
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "❌ "+c.line)
		})
	}

	for name, body := range map[string]string{
		"KeyCount が無い":            `{"Contents":[]}`,
		"KeyCount と Contents が違う": `{"KeyCount":1}`,
		"Size が無い":                `{"KeyCount":1,"Contents":[{"Key":"x"}]}`,
		"2件を返す":                   `{"KeyCount":2,"Contents":[{"Key":"x","Size":0},{"Key":"y","Size":0}]}`,
	} {
		t.Run("folder の応答の "+name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := runGDVault(t, with(gdVaultResponses(t), gdFolder("ap-northeast-1"), ok(body)))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("folder の読み取りが落ちれば errAWSFailed で、失敗の文に Bucket の名前と key を載せない", func(t *testing.T) {
		t.Parallel()

		key := gdFolderKey("ap-northeast-1")
		_, _, err := runGDVault(t, with(gdVaultResponses(t), gdFolder("ap-northeast-1"), fail(t, "An error occurred (AccessDenied) when calling the ListObjectsV2 operation: denied on "+gdRetry(auditLanding)+"/"+key)))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied")
		assert.Contains(t, err.Error(), "ListObjectsV2")
		assert.NotContains(t, err.Error(), gdRetry(auditLanding))
		assert.NotContains(t, err.Error(), "GuardDuty/ap-northeast-1")
	})

	for name, c := range map[string]struct {
		r    func(t *testing.T) awsResult
		want error
	}{
		"対応表を読めない": {func(t *testing.T) awsResult {
			return fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation")
		}, errAWSFailed},
		"対応表の値が JSON でない": {func(*testing.T) awsResult { return ok(`{"Parameter":{"Value":"x"}}`) }, errAWSResponse},
	} {
		t.Run(name+"なら、folder を読まない", func(t *testing.T) {
			t.Parallel()

			_, f, err := runGDVault(t, with(gdVaultResponses(t), accountIDsParam, c.r(t)))
			require.ErrorIs(t, err, c.want)
			assert.NotContains(t, f.ops(), "s3api list-objects-v2")
		})
	}

	t.Run("Config の配信元が無くても GuardDuty の受けの Bucket を確かめ、folder は宣言の env のアカウントで読む", func(t *testing.T) {
		t.Parallel()

		const other = "444444444444"

		root := strings.Replace(auditGDRootTF, `config_source_envs = ["admin"]`, `config_source_envs = []`, 1)
		root = strings.Replace(root, `local.account_ids["security"]`, `local.account_ids["sec2"]`, 1)
		r := gdVaultResponses(t)
		r[accountIDsParam] = accountIDsOf(t, `{"log-archive":"`+auditLA+`","security":"`+auditSecurity+`","sec2":"`+other+`"}`)

		for _, region := range []string{"ap-northeast-1", "us-east-1"} {
			key := "AWSLogs/" + other + "/GuardDuty/" + region + "/"
			r["s3api list-objects-v2 --bucket "+gdRetry(auditLanding)+" --prefix "+key+" --max-keys 1 --no-paginate"] = folderOf(key, 0)
		}

		out, f, err := runGDVaultWith(t, root, auditGDLandingPolicyTF, r)
		require.NoError(t, err)
		assert.Equal(t, 11+12, strings.Count(out, "✅"))
		assertLinesOnce(t, out, gdLandingLines("sec2"))

		for _, call := range f.joined() {
			assert.NotContains(t, call, auditLanding, "Config の受けの Bucket を読まない")
			assert.NotContains(t, call, "/"+auditSecurity+"/", "宣言でない env のアカウントで folder を読まない")
		}
	})

	declBad := map[string]struct{ root, landing string }{
		"書き手の local が無い":                   {strings.Replace(auditGDRootTF, "audit_evidence_writers = ", "other_writers = ", 1), auditGDLandingPolicyTF},
		"guardduty が空の object":             {strings.Replace(auditGDRootTF, auditGDWriters, "{\nguardduty = {}\n}", 1), auditGDLandingPolicyTF},
		"detectors が空":                     {strings.Replace(auditGDRootTF, "detectors = {\n\"us-east-1\" = \"bbbb\"\n\"ap-northeast-1\" = \"aaaa\"\n}", "detectors = {}", 1), auditGDLandingPolicyTF},
		"guardduty_statements が無い":         {auditGDRootTF, strings.Replace(auditGDLandingPolicyTF, "guardduty_statements = ", "other_statements = ", 1)},
		"folder_writer_statements が文を持たない": {auditGDRootTF, strings.Replace(auditGDLandingPolicyTF, `[for g in local.x : { Sid = "FolderDeny", Effect = "Deny" }]`, "[]", 1)},
	}

	for name, c := range declBad {
		t.Run(name+"なら、aws を起動せずに errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, f, err := runGDVaultWith(t, c.root, c.landing, gdVaultResponses(t))
			require.ErrorIs(t, err, errDeclShape)
			assert.Empty(t, f.calls)
		})
	}

	t.Run("module の writers が書き手の local を引かなければ、aws を起動せずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		o.usecase = testUsecase
		o.readFile = readFiles(auditFilesWith(strings.Replace(auditGDRootTF, "writers = local.audit_evidence_writers", "writers = merge(local.audit_evidence_writers, {})", 1), auditPolicyTF, auditGDLandingPolicyTF))
		f := newFakeAWS(t, gdVaultResponses(t))
		err := checkAuditVault(o, testClient(f), &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.calls)
	})

	for key, op := range map[string]string{gdRetry(getLandingPolicy): "GetBucketPolicy", gdRetry(getReplication): "GetBucketReplication"} {
		t.Run(op+" の失敗の文は Bucket の名前を載せない", func(t *testing.T) {
			t.Parallel()

			_, _, err := runGDVault(t, with(gdVaultResponses(t), key, fail(t, "An error occurred (AccessDenied) when calling the "+op+" operation: denied on "+gdRetry(auditLanding))))
			require.ErrorIs(t, err, errAWSFailed)
			assert.NotContains(t, err.Error(), gdRetry(auditLanding))
		})
	}

	t.Run("対応表に委任管理者の env が無ければ errPrecondition で、folder を読まない", func(t *testing.T) {
		t.Parallel()

		_, f, err := runGDVault(t, with(gdVaultResponses(t), accountIDsParam, accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`)))
		require.ErrorIs(t, err, errPrecondition)
		assert.NotContains(t, f.ops(), "s3api list-objects-v2")
	})
}

func Test_readGuardDutyWriter(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, writers string) (*auditGuardDutyDecl, error) {
		t.Helper()

		f, diags := hclsyntax.ParseConfig([]byte("locals {\naudit_evidence_writers = "+writers+"\n}\n"), "main.tf", hcl.InitialPos)
		require.False(t, diags.HasErrors(), diags.Error())

		body, ok := f.Body.(*hclsyntax.Body)
		require.True(t, ok)

		return readGuardDutyWriter(body)
	}

	t.Run("guardduty の env と、整列したリージョンを読む", func(t *testing.T) {
		t.Parallel()

		g, err := read(t, `{ guardduty = { account_id = local.account_ids["security"], detectors = { "us-east-1" = "b", "ap-northeast-1" = "a" } } }`)
		require.NoError(t, err)
		assert.Equal(t, "security", g.env)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, g.regions)
	})

	t.Run("guardduty が無ければ nil", func(t *testing.T) {
		t.Parallel()

		g, err := read(t, `{ cloudtrail_organization_trail = {} }`)
		require.NoError(t, err)
		assert.Nil(t, g)
	})

	bad := map[string]string{
		"object でない":               `local.x`,
		"guardduty が object でない":   `{ guardduty = local.g }`,
		"account_id が対応表を引かない":     `{ guardduty = { account_id = "333333333333", detectors = { "us-east-1" = "b" } } }`,
		"account_id が別の local を引く": `{ guardduty = { account_id = local.ids["security"], detectors = { "us-east-1" = "b" } } }`,
		"account_id が無い":           `{ guardduty = { detectors = { "us-east-1" = "b" } } }`,
		"detectors が無い":            `{ guardduty = { account_id = local.account_ids["security"] } }`,
		"detectors が空":             `{ guardduty = { account_id = local.account_ids["security"], detectors = {} } }`,
		"detectors が object でない":   `{ guardduty = { account_id = local.account_ids["security"], detectors = local.d } }`,
		"detectors のキーがリージョンでない":   `{ guardduty = { account_id = local.account_ids["security"], detectors = { "x" = "b" } } }`,
		"detectors のキーが字面でない":      `{ guardduty = { account_id = local.account_ids["security"], detectors = { (local.r) = "b" } } }`,
		"書き手のキーが字面でない":             `{ (local.k) = {} }`,
		"detectors のキーが重なる":        `{ guardduty = { account_id = local.account_ids["security"], detectors = { "us-east-1" = "a", "us-east-1" = "b" } } }`,
	}

	for name, src := range bad {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, src)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("audit_evidence_writers が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		f, _ := hclsyntax.ParseConfig([]byte("locals {\nx = 1\n}\n"), "main.tf", hcl.InitialPos)
		_, err := readGuardDutyWriter(f.Body.(*hclsyntax.Body)) //nolint:forcetypeassert // ParseConfig の Body は常に *hclsyntax.Body
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_isWritersLocal(t *testing.T) {
	t.Parallel()

	attr := func(t *testing.T, src string) *hclsyntax.Attribute {
		t.Helper()

		f, diags := hclsyntax.ParseConfig([]byte("x = "+src+"\n"), "x.tf", hcl.InitialPos)
		require.False(t, diags.HasErrors())

		return f.Body.(*hclsyntax.Body).Attributes["x"] //nolint:forcetypeassert // ParseConfig の Body は常に *hclsyntax.Body
	}

	t.Run("local.audit_evidence_writers そのものなら真", func(t *testing.T) {
		t.Parallel()

		assert.True(t, isWritersLocal(attr(t, "local.audit_evidence_writers")))
	})

	for _, src := range []string{"local.other", "local.audit_evidence_writers.guardduty", "var.audit_evidence_writers", "{}", `merge(local.audit_evidence_writers, {})`} {
		t.Run(src+" は偽", func(t *testing.T) {
			t.Parallel()

			assert.False(t, isWritersLocal(attr(t, src)))
		})
	}

	t.Run("attribute が無ければ偽", func(t *testing.T) {
		t.Parallel()

		assert.False(t, isWritersLocal(nil))
	})
}

func Test_accountIDsLocalEnv(t *testing.T) {
	t.Parallel()

	parse := func(t *testing.T, src string) hclsyntax.Expression {
		t.Helper()

		e, diags := hclsyntax.ParseExpression([]byte(src), "x.tf", hcl.InitialPos)
		require.False(t, diags.HasErrors())

		return e
	}

	t.Run("local.account_ids の字面の添字を env として読む", func(t *testing.T) {
		t.Parallel()

		env, ok := accountIDsLocalEnv(parse(t, `local.account_ids["security"]`))
		assert.True(t, ok)
		assert.Equal(t, "security", env)
	})

	for _, src := range []string{`local.account_ids`, `local.account_ids[0]`, `var.account_ids["security"]`, `local.account_ids["Security"]`, `local.account_ids["security"].x`, `"security"`} {
		t.Run(src+" は読まない", func(t *testing.T) {
			t.Parallel()

			_, ok := accountIDsLocalEnv(parse(t, src))
			assert.False(t, ok)
		})
	}
}

func Test_landingRowPrefix(t *testing.T) {
	t.Parallel()

	t.Run("Config の行は頭を持たず、GuardDuty の行は書き手の名前を頭に持つ", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, landingRowPrefix(configLanding))
		assert.Equal(t, "GuardDuty の", landingRowPrefix(guarddutyLanding))
	})
}

func Test_checkGuardDutyFolders(t *testing.T) {
	t.Parallel()

	t.Run("組織を読めなければ folder を読まない", func(t *testing.T) {
		t.Parallel()

		_, f, err := runGDVault(t, with(gdVaultResponses(t), describeOrg, fail(t, "An error occurred (AccessDeniedException)")))
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, f.ops(), "s3api list-objects-v2")
	})
}

func Test_readCaller(t *testing.T) {
	t.Parallel()

	t.Run("aws 以外の partition を返す", func(t *testing.T) {
		t.Parallel()

		got, err := readCaller(testClient(newFakeAWS(t, map[string]awsResult{callerIdentity: ok(`{"Account":"` + auditLA + `","Arn":"arn:aws-us-gov:sts::` + auditLA + `:assumed-role/r/u"}`)})))
		require.NoError(t, err)
		assert.Equal(t, auditCaller{account: auditLA, partition: "aws-us-gov"}, got)
	})

	t.Run("アカウントと partition を返す", func(t *testing.T) {
		t.Parallel()

		got, err := readCaller(testClient(newFakeAWS(t, map[string]awsResult{callerIdentity: callerOf(auditLA)})))
		require.NoError(t, err)
		assert.Equal(t, auditCaller{account: auditLA, partition: "aws"}, got)
	})

	cases := map[string]string{
		"Account も Arn も無い":  `{}`,
		"Account が11桁":       `{"Account":"` + auditLA[:11] + `","Arn":"arn:aws:sts::` + auditLA[:11] + `:assumed-role/r/u"}`,
		"Account が13桁":       `{"Account":"` + auditLA + `2","Arn":"arn:aws:sts::` + auditLA + `2:assumed-role/r/u"}`,
		"Account が12桁でない":    `{"Account":"1","Arn":"arn:aws:sts::1:assumed-role/r/u"}`,
		"Arn のアカウントが違う":      `{"Account":"` + auditLA + `","Arn":"arn:aws:sts::` + auditAdmin + `:assumed-role/r/u"}`,
		"Arn が ARN でない":      `{"Account":"` + auditLA + `","Arn":"x"}`,
		"Arn の partition が空": `{"Account":"` + auditLA + `","Arn":"arn::sts::` + auditLA + `:assumed-role/r/u"}`,
	}

	for name, raw := range cases {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := readCaller(testClient(newFakeAWS(t, map[string]awsResult{callerIdentity: ok(raw)})))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("aws の失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err := readCaller(testClient(newFakeAWS(t, map[string]awsResult{callerIdentity: fail(t, "x")})))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_readAuditDecl(t *testing.T) {
	t.Parallel()

	t.Run("retention_days と配信元の数と Bucket Policy の文を読む", func(t *testing.T) {
		t.Parallel()

		d, err := readAuditDecl(auditOptions(auditRootTF))
		require.NoError(t, err)
		assert.Equal(t, auditDecl{
			days: 365, configSources: []string{"admin"},
			vault:   map[string]string{"DenyA": "Deny", "DenyB": "Deny", "TrailWrite": "Allow"},
			landing: map[string]string{"LandDeny": "Deny", "ConfigCheck": "Allow"},
		}, d)
	})

	t.Run("上限の 36500 を読む", func(t *testing.T) {
		t.Parallel()

		d, err := readAuditDecl(auditOptions(auditModuleTF(`project = "tabp"`, `retention_days = 36500`)))
		require.NoError(t, err)
		assert.Equal(t, 36500, d.days)
	})

	t.Run("下限の1を読む", func(t *testing.T) {
		t.Parallel()

		d, err := readAuditDecl(auditOptions(auditModuleTF(`project = "tabp"`, `retention_days = 1`)))
		require.NoError(t, err)
		assert.Equal(t, 1, d.days)
	})

	t.Run("HCL でなければ errHCL", func(t *testing.T) {
		t.Parallel()

		_, err := readAuditDecl(auditOptions(`module {`))
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("ファイルが無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := auditOptions(auditRootTF)
		o.usecase = "none"
		_, err := readAuditDecl(o)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("source の先に保管庫の policy.tf が無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := auditOptions(auditRootTF)
		o.readFile = readFiles(map[string]string{path.Join(testUsecase, auditRootFile): auditRootTF, auditLandingPolicyAt: auditLandingPolicyTF})
		_, err := readAuditDecl(o)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("source の先に受けの Bucket の policy.tf が無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := auditOptions(auditRootTF)
		o.readFile = readFiles(map[string]string{path.Join(testUsecase, auditRootFile): auditRootTF, auditPolicyAt: auditPolicyTF})
		_, err := readAuditDecl(o)
		require.ErrorIs(t, err, errHCL)
	})

	cases := map[string]string{
		"module が無い":             "module \"other\" {}\n" + auditLocalsTF,
		"module が2つ":             auditModuleTF(`project = "tabp"`, `retention_days = 365`) + "module \"audit_evidence\" {}\n",
		"source が無い":             "module \"audit_evidence\" {\nproject = \"tabp\"\nretention_days = 365\n}\n" + auditLocalsTF,
		"project が無い":            auditModuleTF(`retention_days = 365`),
		"project が字面でない":         auditModuleTF(`project = var.p`, `retention_days = 365`),
		"project が -project と違う": auditModuleTF(`project = "other"`, `retention_days = 365`),
		"retention_days が無い":     auditModuleTF(`project = "tabp"`),
		"retention_days が文字列":    auditModuleTF(`project = "tabp"`, `retention_days = "365"`),
		"retention_days が小数":     auditModuleTF(`project = "tabp"`, `retention_days = 1.5`),
		"retention_days が0":      auditModuleTF(`project = "tabp"`, `retention_days = 0`),
		"retention_days が上限超え":   auditModuleTF(`project = "tabp"`, `retention_days = 36501`),
		"retention_days が null":  auditModuleTF(`project = "tabp"`, `retention_days = null`),
		"config_source_envs が無い": strings.TrimSuffix(auditModuleTF(`project = "tabp"`, `retention_days = 365`), auditLocalsTF),
	}

	for name, src := range cases {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readAuditDecl(auditOptions(src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("保管庫の Bucket Policy の文を読めなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readAuditDecl(auditOptionsWith(auditRootTF, "locals {}\n"))
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("保管庫の Bucket Policy が配信元ごとの文を持てば errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readAuditDecl(auditOptionsWith(auditRootTF, strings.Replace(auditPolicyTF, `Sid = "TrailWrite"`, `Sid = "AWSConfigBucketDelivery${a}"`, 1)))
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("受けの Bucket の Bucket Policy の配信元ごとの文が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		o := auditOptions(auditRootTF)
		o.readFile = readFiles(auditFilesWith(auditRootTF, auditPolicyTF, strings.Replace(auditLandingPolicyTF, `"AWSConfigBucketDelivery${a}"`, `"Other${a}"`, 1)))
		_, err := readAuditDecl(o)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_configSourceEnvs(t *testing.T) {
	t.Parallel()

	envs := func(t *testing.T, src string) ([]string, error) {
		t.Helper()

		body, err := parseFile(readFiles(map[string]string{"f": src}), "f")
		require.NoError(t, err)

		return configSourceEnvs(body)
	}

	t.Run("env の名前を、宣言の順で返す", func(t *testing.T) {
		t.Parallel()

		got, err := envs(t, "locals {\nconfig_source_envs = [\"security\", \"admin\", \"log-archive\", \"env2\"]\n}\n")
		require.NoError(t, err)
		assert.Equal(t, []string{"security", "admin", "log-archive", "env2"}, got)
	})

	t.Run("空の list は、nil でない空の列を返す", func(t *testing.T) {
		t.Parallel()

		got, err := envs(t, "locals {\nconfig_source_envs = []\n}\n")
		require.NoError(t, err)
		assert.Equal(t, []string{}, got)
	})

	cases := map[string]string{
		"無い":            "locals {}\n",
		"字面でない":         "locals {\nconfig_source_envs = local.x\n}\n",
		"list でない":      "locals {\nconfig_source_envs = \"admin\"\n}\n",
		"文字列の list でない": "locals {\nconfig_source_envs = [1]\n}\n",
		"重複が在る":         "locals {\nconfig_source_envs = [\"admin\", \"admin\"]\n}\n",
		"空の文字列が在る":      "locals {\nconfig_source_envs = [\"\"]\n}\n",
		"null の要素が在る":   "locals {\nconfig_source_envs = [null]\n}\n",
		"null":          "locals {\nconfig_source_envs = null\n}\n",
		"2つ在る":          "locals {\nconfig_source_envs = []\n}\nlocals {\nconfig_source_envs = []\n}\n",
		"12桁の数字の要素":     "locals {\nconfig_source_envs = [\"" + auditAdmin + "\"]\n}\n",
		"大文字を含む要素":      "locals {\nconfig_source_envs = [\"Admin\"]\n}\n",
		"スラッシュを含む要素":    "locals {\nconfig_source_envs = [\"a/b\"]\n}\n",
		"33文字の要素":       "locals {\nconfig_source_envs = [\"" + strings.Repeat("a", 33) + "\"]\n}\n",
	}

	for name, src := range cases {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := envs(t, src)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("32文字の要素は通す", func(t *testing.T) {
		t.Parallel()

		got, err := envs(t, "locals {\nconfig_source_envs = [\""+strings.Repeat("a", 32)+"\"]\n}\n")
		require.NoError(t, err)
		assert.Len(t, got, 1)
	})
}

func Test_readPolicySids(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, src, perAccountIn string, names ...string) (map[string]string, error) {
		t.Helper()

		body, err := parseFile(readFiles(map[string]string{"f": src}), "f")
		require.NoError(t, err)

		return readPolicySids(body, perAccountIn, names...)
	}

	vault := func(t *testing.T, src string) (map[string]string, error) {
		t.Helper()

		return read(t, src, "", "deny_statements", "cloudtrail_statements")
	}

	landing := func(t *testing.T, src string) (map[string]string, error) {
		t.Helper()

		return read(t, src, "config_statements", "deny_statements", "config_statements")
	}

	t.Run("names の文の Sid と Effect を読み、merge の中の文も読む", func(t *testing.T) {
		t.Parallel()

		sids, err := vault(t, auditPolicyTF)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"DenyA": "Deny", "DenyB": "Deny", "TrailWrite": "Allow"}, sids)
	})

	t.Run("配信元ごとの文は返さない", func(t *testing.T) {
		t.Parallel()

		sids, err := landing(t, auditLandingPolicyTF)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"LandDeny": "Deny", "ConfigCheck": "Allow"}, sids)
	})

	t.Run("字面の目印の Sid は配信元ごとでない文として読む", func(t *testing.T) {
		t.Parallel()

		sids, err := landing(t, strings.Replace(auditLandingPolicyTF, `{ Sid = "ConfigCheck", Effect = "Allow" },`, `{ Sid = "ConfigCheck", Effect = "Allow" },
			{ Sid = "AWSConfigBucketDelivery*", Effect = "Allow" },`, 1))
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"LandDeny": "Deny", "ConfigCheck": "Allow", "AWSConfigBucketDelivery*": "Allow"}, sids)
	})

	vaultCases := map[string]string{
		"locals が無い": "",
		"文を持たない local": strings.Replace(auditPolicyTF,
			`{ Sid = "TrailWrite", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" } },`, "", 1),
		"Sid が重なる":                   strings.Replace(auditPolicyTF, `Sid = "DenyB"`, `Sid = "DenyA"`, 1),
		"Effect が字面でない":              strings.Replace(auditPolicyTF, `{ Sid = "DenyB", Effect = "Deny" }`, `{ Sid = "DenyB", Effect = local.e }`, 1),
		"Effect が無い":                 strings.Replace(auditPolicyTF, `{ Sid = "DenyB", Effect = "Deny" }`, `{ Sid = "DenyB" }`, 1),
		"Sid が字面でない":                 strings.Replace(auditPolicyTF, `Sid = "DenyB"`, `Sid = local.s`, 1),
		"Sid を持たない文":                 strings.Replace(auditPolicyTF, `{ Sid = "DenyB", Effect = "Deny" }`, `{ Effect = "Deny" }`, 1),
		"引用符付きのキーの文の Sid が重なる":       strings.Replace(auditPolicyTF, `{ Sid = "DenyB", Effect = "Deny" }`, `{ "Sid" = "DenyA", "Effect" = "Deny" }`, 1),
		"cloudtrail_statements が無い":  strings.Replace(auditPolicyTF, "cloudtrail_statements", "other_statements", 1),
		"perAccountIn が空で配信元ごとの文が在る": strings.Replace(auditPolicyTF, `Sid = "TrailWrite"`, `Sid = "AWSConfigBucketDelivery${a}"`, 1),
	}

	for name, src := range vaultCases {
		t.Run("保管庫の形で"+name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := vault(t, src)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	landingCases := map[string]string{
		"配信元ごとの文が無い": strings.Replace(auditLandingPolicyTF, `"AWSConfigBucketDelivery${a}"`, `"Other${a}"`, 1),
		"配信元ごとの文が2つ": strings.Replace(auditLandingPolicyTF, `{ Sid = "ConfigCheck", Effect = "Allow" },`, `{ Sid = "AWSConfigBucketDelivery${local.x}", Effect = "Allow" },`, 1),
		"Config の中で Sid が重なる": strings.Replace(auditLandingPolicyTF, `{ Sid = "ConfigCheck", Effect = "Allow" },`, `{ Sid = "ConfigCheck", Effect = "Allow" },
			{ Sid = "ConfigCheck", Effect = "Allow" },`, 1),
		"perAccountIn の外に配信元ごとの文": strings.Replace(auditLandingPolicyTF, `Sid = "LandDeny"`, `Sid = "AWSConfigBucketDelivery${local.x}"`, 1),
		"config_statements が無い":   strings.Replace(auditLandingPolicyTF, "config_statements", "other_statements", 1),
	}

	for name, src := range landingCases {
		t.Run("受けの Bucket の形で"+name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := landing(t, src)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_statementSid(t *testing.T) {
	t.Parallel()

	sidOf := func(t *testing.T, obj string) policyStatement {
		t.Helper()

		body, err := parseFile(readFiles(map[string]string{"f": "locals {\nx = " + obj + "\n}\n"}), "f")
		require.NoError(t, err)

		e, ok := body.Blocks[0].Body.Attributes["x"].Expr.(*hclsyntax.ObjectConsExpr)
		require.True(t, ok)

		return statementSid(e)
	}

	cases := map[string]struct {
		obj  string
		want policyStatement
	}{
		"字面の Sid と Effect":     {`{ Sid = "A", Effect = "Deny" }`, policyStatement{sid: "A", effect: "Deny", found: true}},
		"引用符付きのキー":             {`{ "Sid" = "A", "Effect" = "Deny" }`, policyStatement{sid: "A", effect: "Deny", found: true}},
		"配信元ごとの Sid":           {`{ Sid = "AWSConfigBucketDelivery${a}", Effect = "Allow" }`, policyStatement{effect: "Allow", perAccount: true, found: true}},
		"字面の目印の Sid は配信元ごとでない": {`{ Sid = "AWSConfigBucketDelivery*", Effect = "Allow" }`, policyStatement{sid: "AWSConfigBucketDelivery*", effect: "Allow", found: true}},
		"接頭辞の後が字面":             {`{ Sid = "AWSConfigBucketDelivery${"x"}", Effect = "Allow" }`, policyStatement{sid: "AWSConfigBucketDeliveryx", effect: "Allow", found: true}},
		"補間の後に字面が続く":           {`{ Sid = "AWSConfigBucketDelivery${a}x", Effect = "Allow" }`, policyStatement{effect: "Allow", found: true}},
		"補間が先に在る":              {`{ Sid = "${a}AWSConfigBucketDelivery", Effect = "Allow" }`, policyStatement{effect: "Allow", found: true}},
		"別の接頭辞の補間":             {`{ Sid = "Other${a}", Effect = "Allow" }`, policyStatement{effect: "Allow", found: true}},
		"Sid も Effect も持たない":   {`{ Service = "x" }`, policyStatement{}},
		"Effect だけを持つ":         {`{ Effect = "Deny" }`, policyStatement{effect: "Deny", found: true}},
		"Effect が無い":           {`{ Sid = "A" }`, policyStatement{sid: "A", found: true}},
		"Sid が null":           {`{ Sid = null, Effect = "Allow" }`, policyStatement{effect: "Allow", found: true}},
		"Sid が数":               {`{ Sid = 1, Effect = "Allow" }`, policyStatement{effect: "Allow", found: true}},
		"Effect が null":        {`{ Sid = "A", Effect = null }`, policyStatement{sid: "A", found: true}},
		"Effect が字面でない":        {`{ Sid = "A", Effect = local.e }`, policyStatement{sid: "A", found: true}},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, sidOf(t, c.obj))
		})
	}
}

func Test_objectKey(t *testing.T) {
	t.Parallel()

	keyOf := func(t *testing.T, obj string) string {
		t.Helper()

		body, err := parseFile(readFiles(map[string]string{"f": "locals {\nx = " + obj + "\n}\n"}), "f")
		require.NoError(t, err)

		e, ok := body.Blocks[0].Body.Attributes["x"].Expr.(*hclsyntax.ObjectConsExpr)
		require.True(t, ok)

		return objectKey(e.Items[0].KeyExpr)
	}

	cases := map[string][2]string{
		"識別子のキー":    {`{ Sid = 1 }`, "Sid"},
		"引用符付きのキー":  {`{ "Sid" = 1 }`, "Sid"},
		"式のキーは読まない": {`{ (local.k) = 1 }`, ""},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c[1], keyOf(t, c[0]))
		})
	}
}

func Test_literalText(t *testing.T) {
	t.Parallel()

	textOf := func(t *testing.T, expr string) string {
		t.Helper()

		body, err := parseFile(readFiles(map[string]string{"f": "locals {\nx = " + expr + "\n}\n"}), "f")
		require.NoError(t, err)

		return literalText(body.Blocks[0].Body.Attributes["x"].Expr)
	}

	cases := map[string][2]string{
		"字面の文字列": {`"a"`, "a"},
		"数":      {`1`, ""},
		"null":   {`null`, ""},
		"変数":     {`local.a`, ""},
		"補間":     {`"a${b}"`, ""},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c[1], textOf(t, c[0]))
		})
	}

	t.Run("式が無ければ空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, literalText(nil))
	})
}

func Test_auditNames(t *testing.T) {
	t.Parallel()

	t.Run("公開の名前の規則から組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, auditVault{
			bucket:       auditBucket,
			bucketARN:    "arn:aws:s3:::" + auditBucket,
			alarm:        auditBucket + "-delivery-stalled",
			topicARN:     auditTopicARN,
			source:       auditSource,
			destARN:      auditDestARN,
			aliasARN:     auditAliasARN,
			keyARNPrefix: "arn:aws:kms:" + testRegion + ":" + auditLA + ":key/",

			landing:           auditLanding,
			landingARN:        "arn:aws:s3:::" + auditLanding,
			landingRule:       "config-to-vault",
			replicationAlarms: replicationAlarmNames,
			batchRoleARN:      auditBatchARN,
		}, auditNames(testProject, testRegion, auditCaller{account: auditLA, partition: "aws"}))
	})
}

func Test_auditNamesFor(t *testing.T) {
	t.Parallel()

	t.Run("GuardDuty の書き手は gd の受けの Bucket と複製のルールと role を組み、保管庫の名前は同じ", func(t *testing.T) {
		t.Parallel()

		la := auditCaller{account: auditLA, partition: "aws"}
		got := auditNamesFor(testProject, testRegion, la, guarddutyLanding)
		gd := "tabp-log-archive-audit-gd"
		assert.Equal(t, gd+"-"+auditLA+"-"+testRegion+"-an", got.landing)
		assert.Equal(t, "arn:aws:s3:::"+gd+"-"+auditLA+"-"+testRegion+"-an", got.landingARN)
		assert.Equal(t, "guardduty-to-vault", got.landingRule)
		assert.Equal(t, []string{gd + "-replication-failed", gd + "-replication-delayed"}, got.replicationAlarms)
		assert.Equal(t, "arn:aws:iam::"+auditLA+":role/"+gd+"-batch-replication", got.batchRoleARN)
		assert.Equal(t, auditNames(testProject, testRegion, la).bucketARN, got.bucketARN)
	})

	t.Run("Config の書き手は auditNames と同じ", func(t *testing.T) {
		t.Parallel()

		la := auditCaller{account: auditLA, partition: "aws"}
		assert.Equal(t, auditNames(testProject, testRegion, la), auditNamesFor(testProject, testRegion, la, configLanding))
	})
}

func Test_landingWriter_retryDescription(t *testing.T) {
	t.Parallel()

	t.Run("複製のルールの ID に FAILED retry を続ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "config-to-vault FAILED retry "+auditLanding, configLanding.retryDescription(auditLanding))
		assert.Equal(t, auditRetryDescription, configLanding.retryDescription(auditLanding))
		assert.Equal(t, "guardduty-to-vault FAILED retry x", guarddutyLanding.retryDescription("x"))
	})
}

func Test_checkAuditVault(t *testing.T) {
	t.Parallel()

	t.Run("すべてそろえば通す", func(t *testing.T) {
		t.Parallel()

		out, err := runVault(t, vaultResponses(t))
		require.NoError(t, err)
		assert.Contains(t, out, "# log-archive の証跡の保管庫（書き手の前の確認）")
		assert.NotContains(t, out, "❌")
		assert.Equal(t, 22, strings.Count(out, "✅"))
		assertLinesOnce(t, out, configLandingLines)
	})

	t.Run("配信元が0なら受けの Bucket を読まない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		root := strings.Replace(auditRootTF, `["admin"]`, `[]`, 1)
		f := newFakeAWS(t, vaultResponses(t))
		require.NoError(t, checkAuditVault(auditOptions(root), testClient(f), &out))
		assert.Equal(t, 11, strings.Count(out.String(), "✅"))
		assert.NotContains(t, out.String(), "✅ 受けの Bucket")
		assert.Contains(t, out.String(), "GuardDuty の受けの Bucket は確かめていません（宣言の書き手に guardduty が無い）")

		for _, call := range f.joined() {
			assert.NotContains(t, call, auditLanding)
		}
	})

	t.Run("宣言の配信元が2つで配信の文が1つなら、宣言の数で数えた件数の行を NG にする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		root := strings.Replace(auditRootTF, `["admin"]`, `["admin", "log-archive"]`, 1)
		err := checkAuditVault(auditOptions(root), testClient(newFakeAWS(t, vaultResponses(t))), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ 受けの Bucket の Bucket Policy の Config の配信元ごとの文が、宣言の配信元の数だけ在る（1 件、宣言 2）")
	})

	t.Run("受けの Bucket の NG も行に出して errNG", func(t *testing.T) {
		t.Parallel()

		out, err := runVault(t, with(vaultResponses(t), getReplication, fail(t, "An error occurred (ReplicationConfigurationNotFoundError)")))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 受けの Bucket の複製のルールがただ1つの config-to-vault（0 件）")
		assert.Contains(t, out, "✅ 複製の失敗の alarm がただ1つ在る")
	})

	t.Run("宣言を読めなければ aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, vaultResponses(t))
		err := checkAuditVault(auditOptions(""), testClient(f), &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.calls)
	})

	t.Run("読めない応答は確認に通さない", func(t *testing.T) {
		t.Parallel()

		_, err := runVault(t, with(vaultResponses(t), describeDeliv, ok(`null`)))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("aws の失敗は確認に通さず、後の確かめを起動しない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, with(vaultResponses(t), getPolicy, fail(t, "An error occurred (NoSuchBucketPolicy)")))
		err := checkAuditVault(auditOptions(auditRootTF), testClient(f), &out)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, f.joined(), describeAlarms)
		assert.NotContains(t, f.joined(), describeDeliv)
	})

	t.Run("呼び出し元を読めなければ保管庫を読まない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, with(vaultResponses(t), callerIdentity, ok(`{}`)))
		err := checkAuditVault(auditOptions(auditRootTF), testClient(f), &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSResponse)
		assert.Equal(t, []string{callerIdentity}, f.joined())
	})

	t.Run("1つが NG でも残りを確かめて errNG", func(t *testing.T) {
		t.Parallel()

		out, err := runVault(t, with(vaultResponses(t), describeAlarms, alarmOf(t, "OK", true, auditTopicARN)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ alarm の状態が ALARM（書き手の配信の前）")
		assert.Contains(t, out, "✅ delivery の送り先が")
	})
}

func Test_checkAuditObjectLock(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, r awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkAuditObjectLock(testClient(newFakeAWS(t, map[string]awsResult{getObjectLock: r})), rep, auditNames(testProject, testRegion, auditCaller{auditLA, "aws"}), 365)

		return out.String(), err, rep.result()
	}

	const (
		enabledLine = "Object Lock が有効で、既定の保持が在る"
		modeLine    = "既定の保持の mode が COMPLIANCE"
		daysLine    = "既定の保持が 365 日"
	)

	t.Run("COMPLIANCE・365日なら3行とも通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, ok(goodObjectLock))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 3, strings.Count(out, "✅"))
	})

	lock := func(retention string) awsResult {
		return ok(`{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":` + retention + `}}}`)
	}

	cases := map[string]struct {
		r      awsResult
		ng, ok []string
	}{
		"構成が無い":      {ok(`{}`), []string{enabledLine}, nil},
		"有効でない":      {ok(`{"ObjectLockConfiguration":{"Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":365}}}}`), []string{enabledLine}, nil},
		"Rule が空":    {ok(`{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled","Rule":{}}}`), []string{enabledLine}, nil},
		"既定の保持が無い":   {ok(`{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}}`), []string{enabledLine}, nil},
		"GOVERNANCE": {lock(`{"Mode":"GOVERNANCE","Days":365}`), []string{modeLine}, []string{daysLine}},
		"364日":       {lock(`{"Mode":"COMPLIANCE","Days":364}`), []string{daysLine}, []string{modeLine}},
		"366日":       {lock(`{"Mode":"COMPLIANCE","Days":366}`), []string{daysLine}, []string{modeLine}},
		"0日":         {lock(`{"Mode":"COMPLIANCE","Days":0}`), []string{daysLine}, []string{modeLine}},
		"日も年も無い":     {lock(`{"Mode":"COMPLIANCE"}`), []string{daysLine}, []string{modeLine}},
		"年で指定":       {lock(`{"Mode":"COMPLIANCE","Years":1}`), []string{daysLine}, []string{modeLine}},
		"日と年の両方":     {lock(`{"Mode":"COMPLIANCE","Days":365,"Years":1}`), []string{daysLine}, []string{modeLine}},
	}

	for name, c := range cases {
		t.Run(name+"なら、その行だけを NG にする", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, c.r)
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)

			for _, l := range c.ng {
				assert.Contains(t, out, "❌ "+l)
			}

			for _, l := range c.ok {
				assert.Contains(t, out, "✅ "+l)
			}

			if len(c.ok) == 0 {
				assert.Equal(t, 1, strings.Count(out, "\n")-1, "有効でなければ後の行を出さない")
			}
		})
	}

	t.Run("Days が文字列なら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, lock(`{"Mode":"COMPLIANCE","Days":"365"}`))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("aws の失敗は NG にせず errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, fail(t, "An error occurred (ObjectLockConfigurationNotFoundError)"))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_checkAuditBucketPolicy(t *testing.T) {
	t.Parallel()

	vaultWant := map[string]string{"DenyA": "Deny", "DenyB": "Deny", "TrailWrite": "Allow"}
	landingWant := map[string]string{"LandDeny": "Deny", "ConfigCheck": "Allow"}

	runWith := func(t *testing.T, r awsResult, want map[string]string, sources int) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkAuditBucketPolicy(testClient(newFakeAWS(t, map[string]awsResult{getLandingPolicy: r})), rep, auditLanding, "受けの ", want, sources)

		return out.String(), err, rep.result()
	}

	run := func(t *testing.T, r awsResult) (string, error, error) {
		t.Helper()

		return runWith(t, r, landingWant, 1)
	}

	t.Run("宣言の文と配信元ごとの文がそろえば4行とも通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, policyWith(t, landingSids()))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 4, strings.Count(out, "✅"))
	})

	t.Run("配信元が2つなら配信の文を2つ受ける", func(t *testing.T) {
		t.Parallel()

		sids := landingSids()
		sids["AWSConfigBucketDelivery"+auditLA] = "Allow"
		_, err, res := runWith(t, policyWith(t, sids), landingWant, 2)
		require.NoError(t, err)
		require.NoError(t, res)
	})

	t.Run("配信元が0なら件数の行を出さず3行とも通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := runWith(t, policyWith(t, auditSids()), vaultWant, 0)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 3, strings.Count(out, "✅"))
		assert.NotContains(t, out, "配信元ごとの文")
	})

	const (
		missingLine = "受けの に宣言の文が、宣言の Effect でそろう"
		countLine   = "受けの の Config の配信元ごとの文が、宣言の配信元の数だけ在る"
		extraLine   = "受けの に宣言に無い文が無い"
		uniqueLine  = "受けの の文の Sid が空でなく重ならない"
	)

	t.Run("配信元が0なら配信の文を宣言に無い文として NG にする", func(t *testing.T) {
		t.Parallel()

		sids := auditSids()
		sids["AWSConfigBucketDelivery"+auditAdmin] = "Allow"
		out, err, res := runWith(t, policyWith(t, sids), vaultWant, 0)
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ "+extraLine)
	})

	mutate := map[string]struct {
		m   func(map[string]string)
		ng  []string
		out string
	}{
		"Deny の文が欠ける":        {func(s map[string]string) { delete(s, "LandDeny") }, []string{missingLine}, "（LandDeny）"},
		"Deny の文が Allow":     {func(s map[string]string) { s["LandDeny"] = "Allow" }, []string{missingLine}, "（LandDeny）"},
		"Config の固定の文が欠ける":   {func(s map[string]string) { delete(s, "ConfigCheck") }, []string{missingLine}, "（ConfigCheck）"},
		"Config の配信の文が無い":    {func(s map[string]string) { delete(s, "AWSConfigBucketDelivery"+auditAdmin) }, []string{countLine}, "（0 件、宣言 1）"},
		"宣言に無い配信元の文が在る":      {func(s map[string]string) { s["AWSConfigBucketDelivery"+auditLA] = "Allow" }, []string{countLine}, "（2 件、宣言 1）"},
		"宣言に無い文が在る":          {func(s map[string]string) { s["Extra"] = "Allow" }, []string{extraLine}, "（Extra）"},
		"Config の配信の文が Deny": {func(s map[string]string) { s["AWSConfigBucketDelivery"+auditAdmin] = "Deny" }, []string{countLine, extraLine}, ""},
		"Sid の形が違う":          {func(s map[string]string) { s["a:b"] = "Allow" }, []string{extraLine}, "（<形の違う Sid>）"},
		"配信の文の ID が11桁":      {func(s map[string]string) { s["AWSConfigBucketDelivery"+auditAdmin[:11]] = "Allow" }, []string{extraLine}, ""},
		"配信の文の ID が13桁":      {func(s map[string]string) { s["AWSConfigBucketDelivery"+auditAdmin+"1"] = "Allow" }, []string{extraLine}, ""},
	}

	for name, c := range mutate {
		t.Run(name+"なら、その行を NG にする", func(t *testing.T) {
			t.Parallel()

			sids := landingSids()
			c.m(sids)

			out, err, res := run(t, policyWith(t, sids))
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)
			assert.NotContains(t, out, "a:b")

			for _, l := range c.ng {
				assert.Contains(t, out, "❌ "+l)
			}

			assert.Contains(t, out, c.out)
		})
	}

	t.Run("Sid が重なれば errNG", func(t *testing.T) {
		t.Parallel()

		statements := []map[string]string{{"Sid": "LandDeny", "Effect": "Deny"}}
		for sid, effect := range landingSids() {
			statements = append(statements, map[string]string{"Sid": sid, "Effect": effect})
		}

		out, err, res := run(t, policyOf(t, auditJSON(t, map[string]any{"Statement": statements})))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ "+uniqueLine)
		assert.Contains(t, out, "✅ "+missingLine)
	})

	t.Run("Sid が空なら errNG", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, policyOf(t, `{"Statement":[{"Effect":"Deny"}]}`))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ "+uniqueLine)
	})

	shapes := map[string]awsResult{
		"Statement が空":       policyOf(t, `{"Statement":[]}`),
		"Statement が object": policyOf(t, `{"Statement":{"Sid":"x","Effect":"Deny"}}`),
		"Policy が JSON でない":  policyOf(t, `x`),
		"Policy が無い":         ok(`{}`),
	}

	for name, r := range shapes {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err, _ := run(t, r)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("aws の失敗は NG にせず errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, fail(t, "An error occurred (NoSuchBucketPolicy)"))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_listed(t *testing.T) {
	t.Parallel()

	t.Run("空なら何も添えない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, listed(nil))
	})

	t.Run("名前を中黒で繋いで括る", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "（a・b）", listed([]string{"a", "b"}))
	})
}

func Test_auditPublicSid(t *testing.T) {
	t.Parallel()

	cases := map[string][2]string{
		"英数字の Sid はそのまま出す": {"DenyEventHold", "DenyEventHold"},
		"英数字でない Sid は伏せる":  {"a:" + auditLA, "<形の違う Sid>"},
		"64文字はそのまま出す":      {strings.Repeat("a", 64), strings.Repeat("a", 64)},
		"65文字は伏せる":         {strings.Repeat("a", 65), "<形の違う Sid>"},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c[1], auditPublicSid(c[0]))
		})
	}
}

func Test_checkAuditAlarm(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, r awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkAuditAlarm(testClient(newFakeAWS(t, map[string]awsResult{describeAlarms: r})), rep, auditNames(testProject, testRegion, auditCaller{auditLA, "aws"}), "ALARM", "書き手の配信の前")

		return out.String(), err, rep.result()
	}

	const (
		oneLine     = "配信の途絶の alarm がただ1つ在る"
		stateLine   = "alarm の状態が ALARM"
		actionsLine = "alarm の action が有効で"
	)

	topic := []string{auditTopicARN}
	alarms := func(bodies ...map[string]any) awsResult {
		return ok(auditJSON(t, map[string]any{"MetricAlarms": bodies}))
	}

	t.Run("state が OK なら OK の alarm を通し、when を行に出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkAuditAlarm(testClient(newFakeAWS(t, map[string]awsResult{describeAlarms: alarmOf(t, "OK", true, auditTopicARN)})), rep, auditNames(testProject, testRegion, auditCaller{auditLA, "aws"}), "OK", "後")
		require.NoError(t, err)
		require.NoError(t, rep.result())
		assert.Contains(t, out.String(), "✅ alarm の状態が OK（後）")
	})

	for _, state := range []string{"ALARM", "INSUFFICIENT_DATA"} {
		t.Run("state が OK のとき "+state+" なら状態の行を NG にする", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			rep := newReport(&out, "t")
			err := checkAuditAlarm(testClient(newFakeAWS(t, map[string]awsResult{describeAlarms: alarmOf(t, state, true, auditTopicARN)})), rep, auditNames(testProject, testRegion, auditCaller{auditLA, "aws"}), "OK", "後")
			require.NoError(t, err)
			require.ErrorIs(t, rep.result(), errNG)
			assert.Contains(t, out.String(), "❌ alarm の状態が OK（後）")
		})
	}

	t.Run("ALARM で3つの通知先が Topic なら3行とも通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, alarmOf(t, "ALARM", true, auditTopicARN))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 3, strings.Count(out, "✅"))
	})

	otherName := alarmBody("ALARM", true, topic, topic, topic)
	otherName["AlarmName"] = "other"

	cases := map[string]struct {
		r      awsResult
		ng, ok []string
	}{
		"0件":                       {ok(`{"MetricAlarms":[]}`), []string{oneLine}, nil},
		"2件":                       {alarms(alarmBody("ALARM", true, topic, topic, topic), alarmBody("ALARM", true, topic, topic, topic)), []string{oneLine}, nil},
		"別の名前の alarm":              {alarms(otherName), []string{oneLine}, nil},
		"OK":                       {alarmOf(t, "OK", true, auditTopicARN), []string{stateLine}, []string{actionsLine}},
		"INSUFFICIENT_DATA":        {alarmOf(t, "INSUFFICIENT_DATA", true, auditTopicARN), []string{stateLine}, []string{actionsLine}},
		"action が無効":               {alarmOf(t, "ALARM", false, auditTopicARN), []string{actionsLine}, []string{stateLine}},
		"通知先が無い":                   {alarmOf(t, "ALARM", true), []string{actionsLine}, []string{stateLine}},
		"通知先が別の Topic":             {alarmOf(t, "ALARM", true, auditTopicARN+"-x"), []string{actionsLine}, []string{stateLine}},
		"通知先が2つ":                   {alarmOf(t, "ALARM", true, auditTopicARN, auditTopicARN), []string{actionsLine}, []string{stateLine}},
		"OK の通知先が無い":               {alarms(alarmBody("ALARM", true, topic, nil, topic)), []string{actionsLine}, []string{stateLine}},
		"INSUFFICIENT_DATA の通知先が別": {alarms(alarmBody("ALARM", true, topic, topic, []string{auditTopicARN + "-x"})), []string{actionsLine}, []string{stateLine}},
	}

	for name, c := range cases {
		t.Run(name+"なら、その行だけを NG にする", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, c.r)
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)

			for _, l := range c.ng {
				assert.Contains(t, out, "❌ "+l)
			}

			for _, l := range c.ok {
				assert.Contains(t, out, "✅ "+l)
			}

			if len(c.ok) == 0 {
				assert.NotContains(t, out, stateLine, "ただ1つでなければ後の行を出さない")
			}
		})
	}

	shapes := map[string]awsResult{
		"MetricAlarms が無い":      ok(`{}`),
		"MetricAlarms が object": ok(`{"MetricAlarms":{}}`),
		"StateValue が数":         ok(`{"MetricAlarms":[{"StateValue":1}]}`),
	}

	for name, r := range shapes {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err, _ := run(t, r)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("aws の失敗は NG にせず errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, fail(t, "x"))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_checkAuditDelivery(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, r awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkAuditDelivery(testClient(newFakeAWS(t, map[string]awsResult{describeDeliv: r})), rep, auditNames(testProject, testRegion, auditCaller{auditLA, "aws"}))

		return out.String(), err, rep.result()
	}

	const (
		oneLine  = "Bucket の delivery source の delivery がただ1つ在る"
		destLine = "delivery の送り先がアクセスログの Log Group の delivery destination"
	)

	t.Run("Bucket の source の delivery が Log Group へ1つなら2行とも通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, deliveriesOf(t, goodDelivery()))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 2, strings.Count(out, "✅"))
	})

	withDelivery := func(k, v string) map[string]string {
		d := goodDelivery()
		d[k] = v

		return d
	}

	cases := map[string]struct {
		r      awsResult
		ng, ok []string
	}{
		"0件":           {deliveriesOf(t), []string{oneLine, destLine}, nil},
		"別の source だけ": {deliveriesOf(t, withDelivery("deliverySourceName", "x")), []string{oneLine, destLine}, nil},
		"送り先が違う":       {deliveriesOf(t, withDelivery("deliveryDestinationArn", auditDestARN+"-x")), []string{destLine}, []string{oneLine}},
		"送り先の種類が違う":    {deliveriesOf(t, withDelivery("deliveryDestinationType", "S3")), []string{destLine}, []string{oneLine}},
		"2つ在る":         {deliveriesOf(t, goodDelivery(), goodDelivery()), []string{oneLine, destLine}, nil},
		"2つのうち1つだけ正しい": {deliveriesOf(t, goodDelivery(), withDelivery("deliveryDestinationType", "S3")), []string{oneLine, destLine}, nil},
	}

	for name, c := range cases {
		t.Run(name+"なら、その行を NG にする", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, c.r)
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)

			for _, l := range c.ng {
				assert.Contains(t, out, "❌ "+l)
			}

			for _, l := range c.ok {
				assert.Contains(t, out, "✅ "+l)
			}
		})
	}

	shapes := map[string]awsResult{
		"deliveries が無い":      ok(`{}`),
		"deliveries が object": ok(`{"deliveries":{}}`),
	}

	for name, r := range shapes {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err, _ := run(t, r)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("aws の失敗は NG にせず errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, fail(t, "x"))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func accountsOf(t *testing.T, accounts ...orgAccount) awsResult {
	t.Helper()

	return ok(auditJSON(t, map[string]any{"Accounts": accounts}))
}

func describeKeyResponses(t *testing.T) map[string]awsResult {
	t.Helper()

	return map[string]awsResult{
		callerIdentity: callerOf(auditAdmin),
		describeOrg:    ok(`{"Organization":{"MasterAccountId":"` + auditAdmin + `"}}`),
		listOrgAccts: accountsOf(t,
			orgAccount{ID: auditAdmin, Name: "tabp-admin", State: "ACTIVE"},
			orgAccount{ID: auditLA, Name: "tabp-log-archive", State: "ACTIVE"}),
		describeAlias:  ok(`{"KeyMetadata":{"Arn":"` + auditKeyARN + `","KeyState":"Enabled"}}`),
		describeKeyARN: fail(t, "An error occurred (AccessDeniedException) when calling the DescribeKey operation: User: arn:aws:sts::"+auditAdmin+":assumed-role/r/u is not authorized"),
	}
}

func runDescribeKey(t *testing.T, responses map[string]awsResult) (string, *fakeAWS, error) {
	t.Helper()

	var out bytes.Buffer

	f := newFakeAWS(t, responses)
	err := checkAuditDescribeKey(testOptions(), testClient(f), &out)

	return out.String(), f, err
}

func Test_checkAuditDescribeKey(t *testing.T) {
	t.Parallel()

	t.Run("alias の ARN で通り、key の ARN で拒まれれば通す", func(t *testing.T) {
		t.Parallel()

		out, _, err := runDescribeKey(t, describeKeyResponses(t))
		require.NoError(t, err)
		assert.Equal(t, 3, strings.Count(out, "✅"))
	})

	t.Run("key の ARN で通ってしまえば errNG", func(t *testing.T) {
		t.Parallel()

		out, _, err := runDescribeKey(t, with(describeKeyResponses(t), describeKeyARN, ok(`{"KeyMetadata":{}}`)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ key の ARN の DescribeKey が AccessDeniedException で拒まれる")
	})

	t.Run("拒否でない失敗は拒否として通さない", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, with(describeKeyResponses(t), describeKeyARN, fail(t, "An error occurred (NotFoundException) when calling the DescribeKey operation")))
		require.ErrorIs(t, err, errNG)
	})

	t.Run("文の2つ目の error code を読まない", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, with(describeKeyResponses(t), describeKeyARN,
			fail(t, "An error occurred (NotFoundException) when calling the DescribeKey operation: An error occurred (AccessDeniedException) when calling the DescribeKey operation")))
		require.ErrorIs(t, err, errNG)
	})

	t.Run("log-archive のアカウントが無ければ鍵を引かずに errNG", func(t *testing.T) {
		t.Parallel()

		out, f, err := runDescribeKey(t, with(describeKeyResponses(t), listOrgAccts, accountsOf(t, orgAccount{ID: auditAdmin, Name: "tabp-admin", State: "ACTIVE"})))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 組織に ACTIVE の tabp-log-archive のアカウントが在る")
		assert.Len(t, f.calls, 3)
	})

	t.Run("log-archive のアカウントが閉鎖済みなら鍵を引かずに errNG", func(t *testing.T) {
		t.Parallel()

		_, f, err := runDescribeKey(t, with(describeKeyResponses(t), listOrgAccts, accountsOf(t,
			orgAccount{ID: auditAdmin, Name: "tabp-admin", State: "ACTIVE"},
			orgAccount{ID: auditLA, Name: "tabp-log-archive", State: "SUSPENDED"})))
		require.ErrorIs(t, err, errNG)
		assert.Len(t, f.calls, 3)
	})

	t.Run("log-archive の名前が管理アカウントなら鍵を引かずに errNG", func(t *testing.T) {
		t.Parallel()

		out, f, err := runDescribeKey(t, with(describeKeyResponses(t), listOrgAccts, accountsOf(t,
			orgAccount{ID: auditAdmin, Name: "tabp-log-archive", State: "ACTIVE"})))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 組織に ACTIVE の tabp-log-archive のアカウントが在る")
		assert.Len(t, f.calls, 3)
	})

	t.Run("同じ名前のアカウントが2つなら errAccountName", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, with(describeKeyResponses(t), listOrgAccts, accountsOf(t,
			orgAccount{ID: auditAdmin, Name: "tabp-log-archive", State: "ACTIVE"},
			orgAccount{ID: auditLA, Name: "tabp-log-archive", State: "ACTIVE"})))
		require.ErrorIs(t, err, errAccountName)
	})

	keyCases := map[string]string{
		"別のアカウントの鍵": `{"KeyMetadata":{"Arn":"arn:aws:kms:` + testRegion + `:` + auditAdmin + `:key/0000","KeyState":"Enabled"}}`,
		"鍵の id が空":  `{"KeyMetadata":{"Arn":"arn:aws:kms:` + testRegion + `:` + auditLA + `:key/","KeyState":"Enabled"}}`,
	}

	for name, raw := range keyCases {
		t.Run(name+"なら key の ARN を引かずに errNG", func(t *testing.T) {
			t.Parallel()

			responses := describeKeyResponses(t)
			delete(responses, describeKeyARN)

			out, _, err := runDescribeKey(t, with(responses, describeAlias, ok(raw)))
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "確かめていません")
		})
	}

	t.Run("鍵が Enabled でなければ errNG", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, with(describeKeyResponses(t), describeAlias, ok(`{"KeyMetadata":{"Arn":"`+auditKeyARN+`","KeyState":"PendingDeletion"}}`)))
		require.ErrorIs(t, err, errNG)
	})

	t.Run("KeyMetadata が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, with(describeKeyResponses(t), describeAlias, ok(`{}`)))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("alias の ARN の DescribeKey が拒まれれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		responses := describeKeyResponses(t)
		delete(responses, describeKeyARN)

		_, _, err := runDescribeKey(t, with(responses, describeAlias, fail(t, "An error occurred (AccessDeniedException) when calling the DescribeKey operation")))
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("組織のアカウントを読めなければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, map[string]awsResult{callerIdentity: callerOf(auditAdmin), describeOrg: describeKeyResponses(t)[describeOrg], listOrgAccts: fail(t, "x")})
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("資格情報が管理アカウントでなければ鍵を引かずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		_, f, err := runDescribeKey(t, with(describeKeyResponses(t), callerIdentity, callerOf(auditLA)))
		require.ErrorIs(t, err, errPrecondition)
		assert.Len(t, f.calls, 2)
	})

	t.Run("MasterAccountId が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, with(describeKeyResponses(t), describeOrg, ok(`{"Organization":{}}`)))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("組織を読めなければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, map[string]awsResult{callerIdentity: callerOf(auditAdmin), describeOrg: fail(t, "x")})
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("別の操作の AccessDeniedException は拒否として通さない", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, with(describeKeyResponses(t), describeKeyARN, fail(t, "An error occurred (AccessDeniedException) when calling the ListAliases operation")))
		require.ErrorIs(t, err, errNG)
	})

	t.Run("alias の KeyMetadata が空なら key の ARN を引かずに errNG", func(t *testing.T) {
		t.Parallel()

		responses := describeKeyResponses(t)
		delete(responses, describeKeyARN)

		out, _, err := runDescribeKey(t, with(responses, describeAlias, ok(`{"KeyMetadata":{}}`)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "確かめていません")
	})

	t.Run("KeyMetadata が配列なら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		responses := describeKeyResponses(t)
		delete(responses, describeKeyARN)

		_, _, err := runDescribeKey(t, with(responses, describeAlias, ok(`{"KeyMetadata":[]}`)))
		require.ErrorIs(t, err, errAWSResponse)
	})

	denials := map[string]string{
		"error の文を解釈できない":         "x",
		"code が別で操作も別":            "An error occurred (NotFoundException) when calling the ListAliases operation",
		"AccessDenied だが操作の名前が無い": "An error occurred (AccessDeniedException)",
	}

	for name, stderr := range denials {
		t.Run(name+"なら拒否として通さない", func(t *testing.T) {
			t.Parallel()

			out, _, err := runDescribeKey(t, with(describeKeyResponses(t), describeKeyARN, fail(t, stderr)))
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "❌ key の ARN の DescribeKey が AccessDeniedException で拒まれる")
		})
	}

	t.Run("key の ARN の aws を起動できなければ拒否として通さず errAWSStart", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, with(describeKeyResponses(t), describeKeyARN, awsResult{err: errors.New("exec")}))
		require.ErrorIs(t, err, errAWSStart)
		require.NotErrorIs(t, err, errNG)
	})

	t.Run("呼び出し元を読めなければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, _, err := runDescribeKey(t, map[string]awsResult{callerIdentity: fail(t, "x")})
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_metricAlarm_notifiesOnly(t *testing.T) {
	t.Parallel()

	topic := []string{auditTopicARN}
	good := metricAlarm{Enabled: true, Actions: topic, OKActions: topic, InsufActions: topic}

	t.Run("action が有効で3つの通知先が Topic だけなら真", func(t *testing.T) {
		t.Parallel()

		assert.True(t, good.notifiesOnly(auditTopicARN))
	})

	cases := map[string]func(a *metricAlarm){
		"action が無効":                func(a *metricAlarm) { a.Enabled = false },
		"ALARM の通知先が無い":             func(a *metricAlarm) { a.Actions = nil },
		"OK の通知先が別":                 func(a *metricAlarm) { a.OKActions = []string{"x"} },
		"INSUFFICIENT_DATA の通知先が2つ": func(a *metricAlarm) { a.InsufActions = []string{auditTopicARN, auditTopicARN} },
	}

	for name, m := range cases {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()

			a := good
			m(&a)
			assert.False(t, a.notifiesOnly(auditTopicARN))
		})
	}
}

func Test_readMetricAlarms(t *testing.T) {
	t.Parallel()

	t.Run("aws の失敗は、code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"cloudwatch describe-alarms": fail(t,
			"An error occurred (AccessDenied) when calling the DescribeAlarms operation: User: arn:aws:sts::"+auditLA+":assumed-role/role-mark/session-mark is not authorized")})
		_, err := readMetricAlarms(testClient(f), "a")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Equal(t, "aws cloudwatch describe-alarms: AccessDenied（DescribeAlarms）: aws の呼び出しが失敗しました", err.Error())
	})

	t.Run("名前を並べて MetricAlarm だけを引く", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeReplAlarms: replicationAlarmsOf(t, replicationAlarmNames, auditTopicARN)})
		alarms, err := readMetricAlarms(testClient(f), replicationAlarmNames...)
		require.NoError(t, err)
		require.Len(t, alarms, 2)
		assert.Equal(t, replicationAlarmNames[1], alarms[1].Name)
		assert.Equal(t, []string{describeReplAlarms}, f.joined())
	})

	shapes := map[string]awsResult{
		"MetricAlarms が無い":      ok(`{}`),
		"MetricAlarms が object": ok(`{"MetricAlarms":{}}`),
	}

	for name, r := range shapes {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := readMetricAlarms(testClient(newFakeAWS(t, map[string]awsResult{describeAlarms: r})), auditBucket+"-delivery-stalled")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("aws の失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err := readMetricAlarms(testClient(newFakeAWS(t, map[string]awsResult{describeAlarms: fail(t, "x")})), auditBucket+"-delivery-stalled")
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func auditTestNames() auditVault {
	return auditNames(testProject, testRegion, auditCaller{auditLA, "aws"})
}

func Test_checkLandingObjectLock(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, r awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkLandingObjectLock(testClient(newFakeAWS(t, map[string]awsResult{getLandingLock: r})), rep, auditTestNames())

		return out.String(), err, rep.result()
	}

	const line = "受けの Bucket の Object Lock が有効でない"

	t.Run("構成が無い（ObjectLockConfigurationNotFoundError）なら通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, fail(t, "An error occurred (ObjectLockConfigurationNotFoundError)"))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ "+line)
	})

	unreadable := map[string]awsResult{
		"構成が空":                     ok(`{}`),
		"ObjectLockEnabled が無い":    ok(`{"ObjectLockConfiguration":{}}`),
		"ObjectLockEnabled が知らない値": ok(`{"ObjectLockConfiguration":{"ObjectLockEnabled":"Disabled"}}`),
	}

	for name, r := range unreadable {
		t.Run(name+"なら、無いと読まずに errAWSResponse", func(t *testing.T) {
			t.Parallel()

			out, err, _ := run(t, r)
			require.ErrorIs(t, err, errAWSResponse)
			assert.NotContains(t, out, line)
		})
	}

	t.Run("Object Lock が有効なら NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, ok(`{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}}`))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ "+line)
	})

	t.Run("ほかの aws の失敗は NG にせず errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, fail(t, "An error occurred (NoSuchBucket) when calling the GetObjectLockConfiguration operation: The specified bucket does not exist "+auditLanding))
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, err.Error(), auditLanding, "失敗の文は code と操作の名前だけにする")
	})
}

func Test_readLandingReplication(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, r awsResult) ([]replicationRule, error) {
		t.Helper()

		return readLandingReplication(testClient(newFakeAWS(t, map[string]awsResult{getReplication: r})), auditTestNames())
	}

	t.Run("ルールを返す", func(t *testing.T) {
		t.Parallel()

		rules, err := read(t, replicationOf(t, goodRule))
		require.NoError(t, err)
		require.Len(t, rules, 1)
		assert.Equal(t, "config-to-vault", rules[0].ID)
		assert.Equal(t, "Enabled", rules[0].Status)
		assert.Equal(t, "arn:aws:s3:::"+auditBucket, rules[0].Destination.Bucket)
	})

	t.Run("複製の設定が無ければ空", func(t *testing.T) {
		t.Parallel()

		rules, err := read(t, fail(t, "An error occurred (ReplicationConfigurationNotFoundError)"))
		require.NoError(t, err)
		assert.Empty(t, rules)
	})

	t.Run("ReplicationConfiguration が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, ok(`{}`))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("Bucket が無ければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, fail(t, "An error occurred (NoSuchBucket)"))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_replicatesToVault(t *testing.T) {
	t.Parallel()

	v := auditTestNames()
	rule := func(id, status, bucket string) replicationRule {
		r := replicationRule{ID: id, Status: status}
		r.Destination.Bucket = bucket

		return r
	}
	good := rule(goodRule[0], goodRule[1], goodRule[2])

	t.Run("ただ1つの config-to-vault が Enabled で保管庫へ送れば真", func(t *testing.T) {
		t.Parallel()

		assert.True(t, replicatesToVault([]replicationRule{good}, v))
	})

	cases := map[string][]replicationRule{
		"ルールが無い":         nil,
		"ルールが2つ":         {good, rule("other", "Enabled", goodRule[2])},
		"ID が違う":         {rule("other", "Enabled", goodRule[2])},
		"Disabled":       {rule(goodRule[0], "Disabled", goodRule[2])},
		"送り先が受けの Bucket": {rule(goodRule[0], "Enabled", v.landingARN)},
	}

	for name, rules := range cases {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()

			assert.False(t, replicatesToVault(rules, v))
		})
	}
}

func Test_checkLandingReplication(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, r awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkLandingReplication(testClient(newFakeAWS(t, map[string]awsResult{getReplication: r})), rep, auditTestNames())

		return out.String(), err, rep.result()
	}

	const (
		oneLine  = "受けの Bucket の複製のルールがただ1つの config-to-vault"
		destLine = "複製のルールが Enabled で、送り先が保管庫"
	)

	t.Run("ただ1つの config-to-vault が保管庫へ送れば2行とも通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, replicationOf(t, goodRule))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 2, strings.Count(out, "✅"))
	})

	cases := map[string]struct {
		r      awsResult
		ng, ok []string
	}{
		"複製の設定が無い": {fail(t, "An error occurred (ReplicationConfigurationNotFoundError)"), []string{oneLine + "（0 件）"}, nil},
		"ルールが2つ":   {replicationOf(t, goodRule, [3]string{"other", "Enabled", goodRule[2]}), []string{oneLine + "（2 件）"}, nil},
		"ID が違う":   {replicationOf(t, [3]string{"other", "Enabled", goodRule[2]}), []string{oneLine}, nil},
		"Disabled": {replicationOf(t, [3]string{goodRule[0], "Disabled", goodRule[2]}), []string{destLine}, []string{oneLine}},
		"送り先が違う":   {replicationOf(t, [3]string{goodRule[0], "Enabled", goodRule[2] + "-x"}), []string{destLine}, []string{oneLine}},
	}

	for name, c := range cases {
		t.Run(name+"なら、その行を NG にする", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, c.r)
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)

			for _, l := range c.ng {
				assert.Contains(t, out, "❌ "+l)
			}

			for _, l := range c.ok {
				assert.Contains(t, out, "✅ "+l)
			}

			if len(c.ok) == 0 {
				assert.NotContains(t, out, destLine, "ただ1つの config-to-vault でなければ後の行を出さない")
			}
		})
	}

	t.Run("aws の失敗は NG にせず errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, fail(t, "An error occurred (AccessDenied)"))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_checkReplicationAlarmStates(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, r awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkReplicationAlarmStates(testClient(newFakeAWS(t, map[string]awsResult{describeReplAlarms: r})), rep, auditTestNames())

		return out.String(), err, rep.result()
	}

	const (
		failedState  = "複製の失敗の alarm の状態が ALARM でない（OK か INSUFFICIENT_DATA）"
		delayedState = "複製の滞りの alarm の状態が ALARM でない（OK か INSUFFICIENT_DATA）"
	)

	passes := map[string][]string{
		"どちらも OK":                {"OK", "OK"},
		"どちらも INSUFFICIENT_DATA": {"INSUFFICIENT_DATA", "INSUFFICIENT_DATA"},
	}

	for name, states := range passes {
		t.Run(name+"なら4行とも通す", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, replicationAlarmsIn(t, replicationAlarmNames, states, auditTopicARN))
			require.NoError(t, err)
			require.NoError(t, res)
			assert.Equal(t, 4, strings.Count(out, "✅"))
			assert.Contains(t, out, "✅ "+failedState)
			assert.Contains(t, out, "✅ "+delayedState)
		})
	}

	cases := map[string]struct {
		states []string
		ng, ok string
	}{
		"失敗の alarm が ALARM":   {[]string{"ALARM", "OK"}, failedState, delayedState},
		"滞りの alarm が ALARM":   {[]string{"OK", "ALARM"}, delayedState, failedState},
		"失敗の alarm の状態が空":     {[]string{"", "OK"}, failedState, delayedState},
		"滞りの alarm の状態が知らない値": {[]string{"OK", "UNKNOWN"}, delayedState, failedState},
	}

	for name, c := range cases {
		t.Run(name+"なら、その行だけを NG にする", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, replicationAlarmsIn(t, replicationAlarmNames, c.states, auditTopicARN))
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)
			assert.Contains(t, out, "❌ "+c.ng)
			assert.Contains(t, out, "✅ "+c.ok)
		})
	}

	t.Run("失敗の alarm が ALARM で滞りの alarm が無ければ、失敗の状態の行と滞りの件数の行を NG にする", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, replicationAlarmsIn(t, replicationAlarmNames[:1], []string{"ALARM"}, auditTopicARN))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ "+failedState)
		assert.Contains(t, out, "❌ 複製の滞りの alarm がただ1つ在る（0 件）")
		assert.NotContains(t, out, delayedState)
	})

	t.Run("失敗の alarm が2つ（OK と ALARM）なら件数の行を NG にし、その状態の行を出さない", func(t *testing.T) {
		t.Parallel()

		names := []string{replicationAlarmNames[0], replicationAlarmNames[0], replicationAlarmNames[1]}
		out, err, res := run(t, replicationAlarmsIn(t, names, []string{"OK", "ALARM", "OK"}, auditTopicARN))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ 複製の失敗の alarm がただ1つ在る（2 件）")
		assert.NotContains(t, out, failedState)
		assert.Contains(t, out, "✅ "+delayedState)
	})

	t.Run("alarm が0件なら件数の行を NG にし、状態の行を出さない", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, ok(`{"MetricAlarms":[]}`))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ 複製の失敗の alarm がただ1つ在る（0 件）")
		assert.Contains(t, out, "❌ 複製の滞りの alarm がただ1つ在る（0 件）")
		assert.NotContains(t, out, "状態が")
	})

	t.Run("読めない応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, ok(`{}`))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("aws の失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, fail(t, "An error occurred (AccessDenied)"))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_eachReplicationAlarm(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, r awsResult) (string, []string, error, error) {
		t.Helper()

		var (
			out  bytes.Buffer
			seen []string
		)

		f := newFakeAWS(t, map[string]awsResult{describeReplAlarms: r})
		rep := newReport(&out, "t")
		err := eachReplicationAlarm(testClient(f), rep, auditTestNames(), func(label string, a metricAlarm) {
			seen = append(seen, label+"="+a.Name)
		})

		assert.Equal(t, []string{describeReplAlarms}, f.joined(), "2つの alarm を1回で読む")

		return out.String(), seen, err, rep.result()
	}

	t.Run("ただ1つずつ在れば、失敗・滞りの順にラベルと alarm を渡す", func(t *testing.T) {
		t.Parallel()

		out, seen, err, res := run(t, replicationAlarmsOf(t, []string{replicationAlarmNames[1], replicationAlarmNames[0]}, auditTopicARN))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, []string{"複製の失敗=" + replicationAlarmNames[0], "複製の滞り=" + replicationAlarmNames[1]}, seen)
		assert.Equal(t, 2, strings.Count(out, "✅"))
	})

	t.Run("2つ在る alarm と無い alarm は渡さず、件数の行を NG にする", func(t *testing.T) {
		t.Parallel()

		out, seen, err, res := run(t, replicationAlarmsOf(t, []string{replicationAlarmNames[0], replicationAlarmNames[0]}, auditTopicARN))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Empty(t, seen)
		assert.Contains(t, out, "❌ 複製の失敗の alarm がただ1つ在る（2 件）")
		assert.Contains(t, out, "❌ 複製の滞りの alarm がただ1つ在る（0 件）")
	})

	t.Run("失敗の alarm だけが在れば、失敗だけを渡し、滞りの件数の行を NG にする", func(t *testing.T) {
		t.Parallel()

		out, seen, err, res := run(t, replicationAlarmsOf(t, replicationAlarmNames[:1], auditTopicARN))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Equal(t, []string{"複製の失敗=" + replicationAlarmNames[0]}, seen)
		assert.Contains(t, out, "✅ 複製の失敗の alarm がただ1つ在る（1 件）")
		assert.Contains(t, out, "❌ 複製の滞りの alarm がただ1つ在る（0 件）")
	})

	t.Run("読めない応答は渡さずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, seen, err, _ := run(t, ok(`{}`))
		require.ErrorIs(t, err, errAWSResponse)
		assert.Empty(t, seen)
	})
}

func Test_checkReplicationAlarms(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, r awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		rep := newReport(&out, "t")
		err := checkReplicationAlarms(testClient(newFakeAWS(t, map[string]awsResult{describeReplAlarms: r})), rep, auditTestNames())

		return out.String(), err, rep.result()
	}

	const (
		failedOne     = "複製の失敗の alarm がただ1つ在る"
		failedActions = "複製の失敗の alarm の action が有効で"
		delayedOne    = "複製の滞りの alarm がただ1つ在る"
		delayedAction = "複製の滞りの alarm の action が有効で"
	)

	t.Run("2つの alarm が在り通知先が Topic だけなら4行とも通す（状態は見ない）", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, replicationAlarmsOf(t, replicationAlarmNames, auditTopicARN))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 4, strings.Count(out, "✅"))
	})

	t.Run("2つの alarm が ALARM でも、状態を見ずに4行とも通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, replicationAlarmsIn(t, replicationAlarmNames, []string{"ALARM", "ALARM"}, auditTopicARN))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		assert.NotContains(t, out, "状態が")
	})

	cases := map[string]struct {
		r      awsResult
		ng, ok []string
	}{
		"0件":            {ok(`{"MetricAlarms":[]}`), []string{failedOne + "（0 件）", delayedOne + "（0 件）"}, nil},
		"滞りの alarm が無い": {replicationAlarmsOf(t, replicationAlarmNames[:1], auditTopicARN), []string{delayedOne}, []string{failedOne, failedActions}},
		"失敗の alarm が2つ": {replicationAlarmsOf(t, []string{replicationAlarmNames[0], replicationAlarmNames[0], replicationAlarmNames[1]}, auditTopicARN), []string{failedOne + "（2 件）"}, []string{delayedOne, delayedAction}},
		"通知先が別の Topic":  {replicationAlarmsOf(t, replicationAlarmNames, auditTopicARN+"-x"), []string{failedActions, delayedAction}, []string{failedOne, delayedOne}},
		"通知先が無い":        {replicationAlarmsOf(t, replicationAlarmNames), []string{failedActions, delayedAction}, []string{failedOne, delayedOne}},
	}

	for name, c := range cases {
		t.Run(name+"なら、その行を NG にする", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, c.r)
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)

			for _, l := range c.ng {
				assert.Contains(t, out, "❌ "+l)
			}

			for _, l := range c.ok {
				assert.Contains(t, out, "✅ "+l)
			}
		})
	}

	t.Run("読めない応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, ok(`{}`))
		require.ErrorIs(t, err, errAWSResponse)
	})
}

// auditRetryDescription は、Config の受けの Bucket の複製に失敗した版を運ぶ job の Description。
const auditRetryDescription = "config-to-vault FAILED retry " + auditLanding

const (
	retryToken     = "config-replication-retry-20261126T000000.000000000Z"
	retryGenerator = `{"S3JobManifestGenerator":{"EnableManifestOutput":false,"ExpectedBucketOwner":"` + auditLA +
		`","Filter":{"EligibleForReplication":true,"ObjectReplicationStatuses":["FAILED"]},"SourceBucket":"arn:aws:s3:::` + auditLanding + `"}}`
	createJob = "s3control create-job --account-id " + auditLA + ` --no-confirmation-required --operation {"S3ReplicateObject":{}} --report {"Enabled":false}` +
		" --manifest-generator " + retryGenerator + " --priority 10 --role-arn " + auditBatchARN + " --client-request-token " + retryToken +
		" --description config-to-vault FAILED retry " + auditLanding
	describeJob = "s3control describe-job --account-id " + auditLA + " --job-id job-1"
)

// retryWorld は、受けの Bucket と保管庫への複製のルールと Batch Replication の role が在り、create-job が job-1 を作る世界。
func retryWorld(t *testing.T) *fakeAWS {
	t.Helper()

	f := newFakeAWS(t, map[string]awsResult{
		callerIdentity: callerOf(auditLA),
		getReplication: replicationOf(t, goodRule),
		getBatchRole:   ok(`{"Role":{"RoleName":"` + auditBatch + `","Arn":"` + auditBatchARN + `"}}`),
		createJob:      ok(`{"JobId":"job-1"}`),
	})
	f.onWrite(createJob, map[string]awsResult{describeJob: ok(`{"Job":{"JobId":"job-1","Status":"New"}}`)})

	return f
}

// gdRetry は、Config の受けの Bucket の名前・複製のルール・job の token を、GuardDuty の受けの Bucket のものに替える。
func gdRetry(x string) string {
	return strings.NewReplacer("-audit-cfg-", "-audit-gd-", "config-to-vault", "guardduty-to-vault", "config-replication-retry-", "guardduty-replication-retry-").Replace(x)
}

// gdRetryWorld は、retryWorld の GuardDuty の受けの Bucket の版。
func gdRetryWorld(t *testing.T) *fakeAWS {
	t.Helper()

	create := gdRetry(createJob)
	f := newFakeAWS(t, map[string]awsResult{
		callerIdentity:          callerOf(auditLA),
		gdRetry(getReplication): replicationOf(t, [3]string{"guardduty-to-vault", "Enabled", "arn:aws:s3:::" + auditBucket}),
		gdRetry(getBatchRole):   ok(`{"Role":{"RoleName":"` + gdRetry(auditBatch) + `","Arn":"` + gdRetry(auditBatchARN) + `"}}`),
		create:                  ok(`{"JobId":"job-1"}`),
	})
	f.onWrite(create, map[string]awsResult{describeJob: ok(`{"Job":{"JobId":"job-1","Status":"New"}}`)})

	return f
}

func Test_retryReplication(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, f *fakeAWS, input string) (string, error) {
		t.Helper()

		term, out := tty(input)
		o := testOptions()
		o.now = func() time.Time { return testNow }
		o.sleep = func(time.Duration) {}

		err := retryReplication(o, testClient(f, "s3control create-job"), term, configLanding)

		return out.String(), err
	}

	t.Run("確認を受けて job を作り、ID と状態を出す", func(t *testing.T) {
		t.Parallel()

		f := retryWorld(t)
		out, err := run(t, f, "tabp\n")
		require.NoError(t, err)
		assert.Equal(t, []string{createJob}, f.writes())

		created := slices.IndexFunc(rawCalls(f), func(c []string) bool { return op(c) == "s3control create-job" })
		require.GreaterOrEqual(t, created, 0)
		args := rawCalls(f)[created]
		at := slices.Index(args, "--description")
		require.GreaterOrEqual(t, at, 0)
		require.Less(t, at+1, len(args))
		assert.Equal(t, "config-to-vault FAILED retry "+auditLanding, args[at+1], "Description は1つの引数")
		assert.Contains(t, out, "受けの Bucket "+auditLanding+" の、複製の状態が FAILED の版")
		assert.Contains(t, out, "✅ job job-1 を作りました（状態 New）")
	})

	t.Run("GuardDuty の書き手は gd の受けの Bucket と role と複製のルールで job を作る", func(t *testing.T) {
		t.Parallel()

		f := gdRetryWorld(t)
		term, out := tty("tabp\n")
		o := testOptions()
		o.now = func() time.Time { return testNow }
		o.sleep = func(time.Duration) {}
		require.NoError(t, retryReplication(o, testClient(f, "s3control create-job"), term, guarddutyLanding))
		assert.Equal(t, []string{gdRetry(createJob)}, f.writes())
		assert.Contains(t, out.String(), "受けの Bucket "+gdRetry(auditLanding)+" の、複製の状態が FAILED の版")
	})

	t.Run("GuardDuty の受けの Bucket が無ければ書き手の名前を添えて errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			callerIdentity: callerOf(auditLA),
			"s3api get-bucket-replication --bucket tabp-log-archive-audit-gd-" + auditLA + "-" + testRegion + "-an": fail(t, "An error occurred (NoSuchBucket)"),
		})
		term, _ := tty("tabp\n")
		o := testOptions()
		o.now = func() time.Time { return testNow }
		err := retryReplication(o, testClient(f, "s3control create-job"), term, guarddutyLanding)
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "GuardDuty の受けの Bucket")
		assert.Empty(t, f.writes())
	})

	t.Run("確認の入力が違えば書かない", func(t *testing.T) {
		t.Parallel()

		f := retryWorld(t)
		_, err := run(t, f, "other\n")
		require.ErrorIs(t, err, errNotConfirmed)
		assert.Empty(t, f.writes())
	})

	t.Run("端末でなければ書かない", func(t *testing.T) {
		t.Parallel()

		f := retryWorld(t)
		o := testOptions()
		o.now = func() time.Time { return testNow }
		err := retryReplication(o, testClient(f, "s3control create-job"), newTerminal(strings.NewReader("tabp\n"), &bytes.Buffer{}, false), configLanding)
		require.ErrorIs(t, err, errNotTerminal)
		assert.Empty(t, f.writes())
	})

	preconditions := map[string]struct {
		key string
		r   func(t *testing.T) awsResult
	}{
		"受けの Bucket が無い": {getReplication, func(t *testing.T) awsResult { return fail(t, "An error occurred (NoSuchBucket)") }},
		"複製の設定が無い": {getReplication, func(t *testing.T) awsResult {
			return fail(t, "An error occurred (ReplicationConfigurationNotFoundError)")
		}},
		"複製のルールが保管庫へ送らない": {getReplication, func(t *testing.T) awsResult {
			return replicationOf(t, [3]string{goodRule[0], "Enabled", goodRule[2] + "-x"})
		}},
		"Batch Replication の role が無い": {getBatchRole, func(t *testing.T) awsResult { return fail(t, "An error occurred (NoSuchEntity)") }},
	}

	for name, c := range preconditions {
		t.Run(name+"なら書かずに errPrecondition", func(t *testing.T) {
			t.Parallel()

			f := retryWorld(t)
			f.responses[c.key] = c.r(t)
			_, err := run(t, f, "tabp\n")
			require.ErrorIs(t, err, errPrecondition)
			assert.Empty(t, f.writes())
		})
	}

	t.Run("複製の設定を読む aws のほかの失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := retryWorld(t)
		f.responses[getReplication] = fail(t, "An error occurred (AccessDenied)")
		_, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, f.writes())
	})

	t.Run("role を読む aws のほかの失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := retryWorld(t)
		f.responses[getBatchRole] = fail(t, "An error occurred (AccessDenied)")
		_, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, f.writes())
	})

	t.Run("呼び出し元を読めなければ何も読まない", func(t *testing.T) {
		t.Parallel()

		f := retryWorld(t)
		f.responses[callerIdentity] = ok(`{}`)
		_, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errAWSResponse)
		assert.Equal(t, []string{callerIdentity}, f.joined())
	})

	t.Run("作った job の状態を読めなければ ID を添えて errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := retryWorld(t)
		f.onWrite(createJob, map[string]awsResult{describeJob: ok(`{"Job":{"JobId":"job-1"}}`)})
		_, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "job-1")
	})

	t.Run("Batch Replication の role の Arn を読めなければ書かずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := retryWorld(t)
		f.responses[getBatchRole] = ok(`{}`)
		_, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errAWSResponse)
		assert.Empty(t, f.writes())
	})

	t.Run("作った job が読み直しで見えなければ ID を添えて errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := retryWorld(t)
		f.onWrite(createJob, map[string]awsResult{describeJob: ok(`{"Job":{"JobId":"other"}}`)})
		_, err := run(t, f, "tabp\n")
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "job-1")
	})
}

func Test_createReplicationJob(t *testing.T) {
	t.Parallel()

	create := func(t *testing.T, r awsResult, now time.Time) (string, *fakeAWS, error) {
		t.Helper()

		f := newFakeAWS(t, nil)
		o := testOptions()
		o.now = func() time.Time { return now }

		c := testClient(f, "s3control create-job")
		c.aws = func(args ...string) awsResult {
			f.mu.Lock()
			f.calls = append(f.calls, args)
			f.mu.Unlock()

			return r
		}

		id, err := createReplicationJob(o, c, auditTestNames(), auditCaller{auditLA, "aws"}, configLanding)

		return id, f, err
	}

	t.Run("FAILED の版の manifest を S3 に生成させ、report を保存しない job を作る", func(t *testing.T) {
		t.Parallel()

		id, f, err := create(t, ok(`{"JobId":"job-1"}`), testNow)
		require.NoError(t, err)
		assert.Equal(t, "job-1", id)
		assert.Equal(t, []string{createJob}, f.writes())
	})

	t.Run("ClientRequestToken は起動の時刻ごとに違い、64文字以内", func(t *testing.T) {
		t.Parallel()

		_, f1, err := create(t, ok(`{"JobId":"a"}`), testNow)
		require.NoError(t, err)
		_, f2, err := create(t, ok(`{"JobId":"b"}`), testNow.Add(time.Nanosecond))
		require.NoError(t, err)

		token := func(f *fakeAWS) string {
			args := stripCommon(f.calls[0])
			i := slices.Index(args, "--client-request-token")
			require.GreaterOrEqual(t, i, 0)

			return args[i+1]
		}

		assert.NotEqual(t, token(f1), token(f2))
		assert.LessOrEqual(t, len(token(f1)), 64)
	})

	shapes := map[string]awsResult{
		"JobId が無い": ok(`{}`),
		"JSON でない":  ok(`x`),
		"JobId が空":  ok(`{"JobId":""}`),
	}

	for name, r := range shapes {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := create(t, r, testNow)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("aws の失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, _, err := create(t, fail(t, "An error occurred (AccessDenied)"), testNow)
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("書き込みの一覧に無い client では起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := testOptions()
		o.now = func() time.Time { return testNow }
		_, err := createReplicationJob(o, testClient(f), auditTestNames(), auditCaller{auditLA, "aws"}, configLanding)
		require.ErrorIs(t, err, errNotAllowed)
		assert.Empty(t, f.calls)
	})
}

const listJobs = "s3control list-jobs --account-id " + auditLA

// retryJob は、list-jobs の Jobs の1つ。
func retryJob(id, description, status, created string, total, failed int) map[string]any {
	return map[string]any{
		"JobId": id, "Description": description, "Operation": "S3ReplicateObject", "Status": status, "CreationTime": created,
		"ProgressSummary": map[string]int{"TotalNumberOfTasks": total, "NumberOfTasksSucceeded": total - failed, "NumberOfTasksFailed": failed},
	}
}

func jobsOf(t *testing.T, jobs ...map[string]any) awsResult {
	t.Helper()

	if jobs == nil {
		jobs = []map[string]any{}
	}

	return ok(auditJSON(t, map[string]any{"Jobs": jobs}))
}

func Test_checkReplicationRetry(t *testing.T) {
	t.Parallel()

	t.Run("GuardDuty の確認は Config の job を数えない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			callerIdentity: callerOf(auditLA),
			listJobs:       jobsOf(t, retryJob("cfg", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0)),
		})

		var out bytes.Buffer

		err := checkReplicationRetry(testOptions(), testClient(f), &out, guarddutyLanding)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ この入口が作った job が90日以内に在る")
		assert.Contains(t, out.String(), "GuardDuty の複製に失敗した版を運ぶ job")
	})

	run := func(t *testing.T, r awsResult) (string, error) {
		t.Helper()

		var out bytes.Buffer

		f := newFakeAWS(t, map[string]awsResult{callerIdentity: callerOf(auditLA), listJobs: r})
		err := checkReplicationRetry(testOptions(), testClient(f), &out, configLanding)

		return out.String(), err
	}

	const (
		foundLine  = "この入口が作った job が90日以内に在る"
		statusLine = "最新の job の状態が Complete"
		failedLine = "最新の job の失敗した task が無い"
		totalLine  = "最新の job の task が1件以上在る"
	)

	t.Run("最新の job が Complete で失敗が無ければ通し、件数を出す", func(t *testing.T) {
		t.Parallel()

		out, err := run(t, jobsOf(t,
			retryJob("old", auditRetryDescription, "Failed", "2026-11-01T00:00:00.000000+00:00", 3, 3),
			retryJob("new", auditRetryDescription, "Complete", "2026-11-20T00:00:00.500000+00:00", 4, 0),
		))
		require.NoError(t, err)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		assert.Contains(t, out, "最新の job new（作成 2026-11-20T00:00:00Z）: task 全 4・成功 4・失敗 0")
	})

	t.Run("同じ複製のルールでも、ほかの受けの Bucket の job は見ない", func(t *testing.T) {
		t.Parallel()

		other := retryJob("other", "config-to-vault FAILED retry tabp2-log-archive-audit-cfg-"+auditLA+"-"+testRegion+"-an", "Complete", "2026-11-30T00:00:00+00:00", 1, 0)
		out, err := run(t, jobsOf(t, other, retryJob("mine", auditRetryDescription, "Failed", "2026-11-20T00:00:00+00:00", 1, 1)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "最新の job mine")
	})

	t.Run("新しい job の Operation が読めなければ、古い Complete の job へ進まずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		broken := retryJob("new", auditRetryDescription, "Complete", "2026-11-30T00:00:00+00:00", 1, 0)
		delete(broken, "Operation")
		_, err := run(t, jobsOf(t, broken, retryJob("old", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0)))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("ほかの job は見ない", func(t *testing.T) {
		t.Parallel()

		other := retryJob("other", "x", "Failed", "2026-11-30T00:00:00+00:00", 1, 1)
		otherOp := retryJob("op", auditRetryDescription, "Failed", "2026-11-30T00:00:00+00:00", 1, 1)
		otherOp["Operation"] = "S3PutObjectCopy"

		out, err := run(t, jobsOf(t, other, otherOp, retryJob("new", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0)))
		require.NoError(t, err)
		assert.Contains(t, out, "最新の job new")
	})

	cases := map[string]struct {
		r      func(t *testing.T) awsResult
		ng, ok []string
	}{
		"job が無い":  {func(t *testing.T) awsResult { return jobsOf(t) }, []string{foundLine}, nil},
		"Jobs が無い": {func(*testing.T) awsResult { return ok(`{}`) }, []string{foundLine}, nil},
		"最新の job が Active": {func(t *testing.T) awsResult {
			return jobsOf(t, retryJob("j", auditRetryDescription, "Active", "2026-11-20T00:00:00+00:00", 2, 0))
		}, []string{statusLine + "（Active）"}, []string{foundLine, failedLine}},
		"最新の job に失敗した task が在る": {func(t *testing.T) awsResult {
			return jobsOf(t, retryJob("j", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 2, 1))
		}, []string{failedLine + "（1 件）"}, []string{foundLine, statusLine, totalLine}},
		"最新の job の task が 0 件": {func(t *testing.T) awsResult {
			return jobsOf(t, retryJob("j", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 0, 0))
		}, []string{totalLine + "（task 全 0 件"}, []string{foundLine, statusLine, failedLine}},
		"古い job が Complete で最新が Failed": {func(t *testing.T) awsResult {
			return jobsOf(t,
				retryJob("new", auditRetryDescription, "Failed", "2026-11-21T00:00:00+00:00", 0, 0),
				retryJob("old", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0))
		}, []string{statusLine + "（Failed）"}, []string{foundLine}},
	}

	for name, c := range cases {
		t.Run(name+"なら、その行を NG にして errNG", func(t *testing.T) {
			t.Parallel()

			out, err := run(t, c.r(t))
			require.ErrorIs(t, err, errNG)

			for _, l := range c.ng {
				assert.Contains(t, out, "❌ "+l)
			}

			for _, l := range c.ok {
				assert.Contains(t, out, "✅ "+l)
			}

			if len(c.ok) == 0 {
				assert.NotContains(t, out, statusLine, "job が無ければ後の行を出さない")
			}
		})
	}

	shapes := map[string]func(t *testing.T) awsResult{
		"CreationTime を読めない": func(t *testing.T) awsResult {
			return jobsOf(t, retryJob("j", auditRetryDescription, "Complete", "yesterday", 1, 0))
		},
		"ProgressSummary が無い": func(t *testing.T) awsResult {
			j := retryJob("j", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0)
			delete(j, "ProgressSummary")

			return jobsOf(t, j)
		},
		"Jobs が object": func(*testing.T) awsResult { return ok(`{"Jobs":{}}`) },
		"ProgressSummary が空": func(t *testing.T) awsResult {
			j := retryJob("j", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0)
			j["ProgressSummary"] = map[string]int{}

			return jobsOf(t, j)
		},
		"ProgressSummary に失敗の件数が無い": func(t *testing.T) awsResult {
			j := retryJob("j", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0)
			j["ProgressSummary"] = map[string]int{"TotalNumberOfTasks": 1, "NumberOfTasksSucceeded": 1}

			return jobsOf(t, j)
		},
		"Description の合う行に Operation が無い": func(t *testing.T) awsResult {
			j := retryJob("j", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0)
			delete(j, "Operation")

			return jobsOf(t, j)
		},
		"JobId が空": func(t *testing.T) awsResult {
			return jobsOf(t, retryJob("", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0))
		},
	}

	for name, r := range shapes {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := run(t, r(t))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("aws の失敗は NG にせず errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err := run(t, fail(t, "An error occurred (AccessDenied)"))
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("呼び出し元を読めなければ job を読まない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{callerIdentity: ok(`{}`)})
		err := checkReplicationRetry(testOptions(), testClient(f), &bytes.Buffer{}, configLanding)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Equal(t, []string{callerIdentity}, f.joined())
	})
}

func objectsOf(key, modified string) awsResult {
	return ok(`{"KeyCount":1,"IsTruncated":false,"Contents":[{"Key":"` + key + `","LastModified":"` + modified + `"}]}`)
}

func retentionOf(mode, until string) awsResult {
	return ok(`{"Retention":{"Mode":"` + mode + `","RetainUntilDate":"` + until + `"}}`)
}

// orgOf は、組織の ID が id で、管理アカウントが auditAdmin の describe-organization の応答。
func orgOf(id string) awsResult {
	return ok(`{"Organization":{"Id":"` + id + `","MasterAccountId":"` + auditAdmin + `"}}`)
}

func writerResponses(t *testing.T) map[string]awsResult {
	t.Helper()

	return map[string]awsResult{
		callerIdentity:     callerOf(auditLA),
		describeOrg:        orgOf(auditOrgID),
		listTrailObj:       objectsOf(auditTrailKey, auditCreated),
		getRetention:       retentionOf("COMPLIANCE", auditRetainEnd),
		accountIDsParam:    accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`),
		getLandingPolicy:   landingPolicyOf(t, deliveryOf(auditAdmin)),
		listConfigRegions:  regionsOf(auditConfigBase, testRegion),
		listConfigObjects:  objectsOf(auditConfigKey, replicaCreated),
		getReplicaRet:      retentionOf("COMPLIANCE", replicaRetainEnd),
		describeAlarms:     alarmOf(t, "OK", true, auditTopicARN),
		describeReplAlarms: replicationAlarmsIn(t, replicationAlarmNames, []string{"OK", "INSUFFICIENT_DATA"}, auditTopicARN),
	}
}

func runWriter(t *testing.T, responses map[string]awsResult) (string, *fakeAWS, error) {
	t.Helper()

	var out bytes.Buffer

	f := newFakeAWS(t, responses)
	err := checkAuditWriter(auditOptions(auditRootTF), testClient(f), &out)

	return out.String(), f, err
}

func Test_auditTrailPrefix(t *testing.T) {
	t.Parallel()

	t.Run("組織の ID の下の AWSLogs の接頭辞を返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "AWSLogs/"+auditOrgID+"/", auditTrailPrefix(auditOrgID))
	})
}

func Test_checkAuditWriter(t *testing.T) {
	t.Parallel()

	t.Run("保持と alarm がそろえば通す", func(t *testing.T) {
		t.Parallel()

		out, _, err := runWriter(t, writerResponses(t))
		require.NoError(t, err)
		assert.Contains(t, out, "# log-archive の証跡の保管庫（書き手の後の確認）")
		assert.NotContains(t, out, "❌")
		assert.Equal(t, 17, strings.Count(out, "✅"))
		assert.Contains(t, out, "✅ 宣言の配信元と、受けの Bucket の Bucket Policy の配信の文の配信元（Sid・Resource・aws:SourceAccount）が一致する（宣言 1、Bucket Policy 1）")
		assert.Contains(t, out, "✅ Config（admin）が受けの Bucket に配信した object が在る（いつの配信かは見ていない）")
		assert.Contains(t, out, "✅ alarm の状態が OK（書き手の配信の後）")
		assert.Contains(t, out, "✅ 複製の失敗の alarm の状態が ALARM でない")
		assert.Contains(t, out, "✅ 複製の滞りの alarm の状態が ALARM でない")
		assert.Contains(t, out, "✅ Config（admin）: replica の保持の mode が COMPLIANCE")
		assert.Contains(t, out, "  Config（admin）: replica の保持の起点は、受けの Bucket での作成から 5m0s")
		assert.NotContains(t, out, auditOrgID, "組織の ID を出さない")
		assert.NotContains(t, out, "Config/", "Config の key を出さない")
	})

	t.Run("配信元が0なら、Config を確かめていないことを ✅ でない行で出し、対応表も受けの Bucket も読まず、trail と alarm で成否を決める", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		root := strings.Replace(auditRootTF, `["admin"]`, `[]`, 1)
		f := newFakeAWS(t, writerResponses(t))
		require.NoError(t, checkAuditWriter(auditOptions(root), testClient(f), &out))
		assert.Equal(t, 7, strings.Count(out.String(), "✅"))
		assert.Contains(t, out.String(), "\n  Config の配信は確かめていません（宣言の配信元 config_source_envs が0件）\n")
		assert.NotContains(t, out.String(), "✅ Config")
		assert.NotContains(t, f.joined(), accountIDsParam)
		assert.NotContains(t, out.String(), "replica")
		assert.NotContains(t, out.String(), "複製の")
		assert.NotContains(t, f.joined(), describeReplAlarms)

		for _, call := range f.joined() {
			assert.NotContains(t, call, auditLanding)
		}
	})

	t.Run("replica の NG も行に出し、alarm も確かめる", func(t *testing.T) {
		t.Parallel()

		out, _, err := runWriter(t, with(writerResponses(t), getReplicaRet, fail(t, "An error occurred (NoSuchKey) when calling the GetObjectRetention operation: The specified key does not exist.")))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ Config（admin）: 保管庫の同じ key に replica が在る")
		assert.Contains(t, out, "✅ 複製の失敗の alarm の状態が ALARM でない")
		assert.Contains(t, out, "✅ alarm の状態が OK")
	})

	t.Run("受けの Bucket に object が無ければ行に出し、replica を読まず、alarm も確かめる", func(t *testing.T) {
		t.Parallel()

		out, f, err := runWriter(t, with(writerResponses(t), listConfigObjects, ok(noObjects)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ Config（admin）が受けの Bucket に配信した object が在る（いつの配信かは見ていない）")
		assert.Contains(t, out, "✅ alarm の状態が OK")
		assert.NotContains(t, f.joined(), getReplicaRet)
	})

	t.Run("複製の失敗の alarm が ALARM なら NG にし、配信の途絶の alarm も確かめる", func(t *testing.T) {
		t.Parallel()

		out, _, err := runWriter(t, with(writerResponses(t), describeReplAlarms, replicationAlarmsIn(t, replicationAlarmNames, []string{"ALARM", "OK"}, auditTopicARN)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 複製の失敗の alarm の状態が ALARM でない")
		assert.Contains(t, out, "✅ 複製の滞りの alarm の状態が ALARM でない")
		assert.Contains(t, out, "✅ alarm の状態が OK（書き手の配信の後）")
	})

	t.Run("複製の滞りの alarm が ALARM なら NG にする", func(t *testing.T) {
		t.Parallel()

		out, _, err := runWriter(t, with(writerResponses(t), describeReplAlarms, replicationAlarmsIn(t, replicationAlarmNames, []string{"OK", "ALARM"}, auditTopicARN)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "✅ 複製の失敗の alarm の状態が ALARM でない")
		assert.Contains(t, out, "❌ 複製の滞りの alarm の状態が ALARM でない")
	})

	t.Run("複製の alarm が0件なら件数の行を NG にし、配信の途絶の alarm も確かめる", func(t *testing.T) {
		t.Parallel()

		out, _, err := runWriter(t, with(writerResponses(t), describeReplAlarms, ok(`{"MetricAlarms":[]}`)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 複製の失敗の alarm がただ1つ在る（0 件）")
		assert.Contains(t, out, "❌ 複製の滞りの alarm がただ1つ在る（0 件）")
		assert.Contains(t, out, "✅ alarm の状態が OK（書き手の配信の後）")
	})

	t.Run("複製の alarm の読み取りの失敗は確認に通さず、配信の途絶の alarm を読まない", func(t *testing.T) {
		t.Parallel()

		_, f, err := runWriter(t, with(writerResponses(t), describeReplAlarms, fail(t, "An error occurred (AccessDenied)")))
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, f.joined(), describeAlarms)
	})

	t.Run("replica の読み取りの失敗は確認に通さず、alarm を読まない", func(t *testing.T) {
		t.Parallel()

		_, f, err := runWriter(t, with(writerResponses(t), getReplicaRet, fail(t, "An error occurred (AccessDenied)")))
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, f.joined(), describeReplAlarms)
		assert.NotContains(t, f.joined(), describeAlarms)
	})

	t.Run("宣言を読めなければ aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, writerResponses(t))
		err := checkAuditWriter(auditOptions(""), testClient(f), &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.calls)
	})

	t.Run("呼び出し元を読めなければ保管庫を読まない", func(t *testing.T) {
		t.Parallel()

		_, f, err := runWriter(t, with(writerResponses(t), callerIdentity, ok(`{}`)))
		require.ErrorIs(t, err, errAWSResponse)
		assert.Equal(t, []string{callerIdentity}, f.joined())
	})

	orgs := map[string]awsResult{
		"組織の ID が無い":         orgOf(""),
		"組織の ID の形が違う":       orgOf("o-x"),
		"組織の ID が o- の後9文字":  orgOf("o-abcdefghi"),
		"組織の ID が o- の後33文字": orgOf("o-" + strings.Repeat("a", 33)),
		"組織の ID が大文字を含む":     orgOf("o-ABCDEFGHIJ"),
		"管理アカウントの ID が無い":    ok(`{"Organization":{"Id":"` + auditOrgID + `"}}`),
		"null":               ok(`null`),
	}

	for name, r := range orgs {
		t.Run(name+"なら確認に通さず、Bucket を読まない", func(t *testing.T) {
			t.Parallel()

			_, f, err := runWriter(t, with(writerResponses(t), describeOrg, r))
			require.ErrorIs(t, err, errAWSResponse)
			assert.NotContains(t, f.joined(), listTrailObj)
		})
	}

	t.Run("組織の ID が o- の後32文字なら通す", func(t *testing.T) {
		t.Parallel()

		id := "o-" + strings.Repeat("a", 32)
		prefix := "AWSLogs/" + id + "/"
		responses := with(writerResponses(t), describeOrg, orgOf(id))
		delete(responses, listTrailObj)
		delete(responses, getRetention)
		responses["s3api list-objects-v2 --bucket "+auditBucket+" --prefix "+prefix+" --max-keys 1 --no-paginate"] = objectsOf(prefix+"x", auditCreated)
		responses["s3api get-object-retention --bucket "+auditBucket+" --key "+prefix+"x"] = retentionOf("COMPLIANCE", auditRetainEnd)

		_, _, err := runWriter(t, responses)
		require.NoError(t, err)
	})

	t.Run("組織を読む aws の失敗は確認に通さない", func(t *testing.T) {
		t.Parallel()

		_, f, err := runWriter(t, with(writerResponses(t), describeOrg, fail(t, "An error occurred (AccessDeniedException)")))
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, f.joined(), listTrailObj)
	})

	t.Run("配信された object が無ければ NG にし、alarm も確かめる", func(t *testing.T) {
		t.Parallel()

		out, f, err := runWriter(t, with(writerResponses(t), listTrailObj, ok(`{"KeyCount":0}`)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 組織の trail が配信した object が在る")
		assert.NotContains(t, f.joined(), getRetention)
		assert.Contains(t, out, "✅ alarm の状態が OK")
	})

	t.Run("alarm が ALARM なら NG", func(t *testing.T) {
		t.Parallel()

		out, _, err := runWriter(t, with(writerResponses(t), describeAlarms, alarmOf(t, "ALARM", true, auditTopicARN)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ alarm の状態が OK")
		assert.Contains(t, out, "✅ object の保持の mode が COMPLIANCE")
	})

	t.Run("alarm の読み取りの aws の失敗は確認に通さない", func(t *testing.T) {
		t.Parallel()

		_, _, err := runWriter(t, with(writerResponses(t), describeAlarms, fail(t, "An error occurred (AccessDenied)")))
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("alarm が0件なら NG にする", func(t *testing.T) {
		t.Parallel()

		out, _, err := runWriter(t, with(writerResponses(t), describeAlarms, ok(`{"MetricAlarms":[]}`)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 配信の途絶の alarm がただ1つ在る")
	})

	t.Run("object が無く alarm も ALARM なら、両方を NG にする", func(t *testing.T) {
		t.Parallel()

		out, _, err := runWriter(t, with(with(writerResponses(t), listTrailObj, ok(`{"KeyCount":0}`)), describeAlarms, alarmOf(t, "ALARM", true, auditTopicARN)))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 組織の trail が配信した object が在る")
		assert.Contains(t, out, "❌ alarm の状態が OK（書き手の配信の後）")
	})

	t.Run("retention_days を宣言から読んで期限と比べる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		responses := with(writerResponses(t), getRetention, retentionOf("COMPLIANCE", "2027-01-02T01:02:03+00:00"))
		err := checkAuditWriter(auditOptions(auditModuleTF(`project = "tabp"`, `retention_days = 30`)), testClient(newFakeAWS(t, responses)), &out)
		require.NoError(t, err)
		assert.Contains(t, out.String(), "✅ object の保持の期限が、作成から 30 日")
		assert.Contains(t, out.String(), "✅ Config（admin）: replica の保持の期限が、受けの Bucket での作成から 30 日以上")
		assert.Contains(t, out.String(), "  Config（admin）: replica の保持の起点は、受けの Bucket での作成から 8040h5m0s\n")
	})

	t.Run("対応表の log-archive が資格情報のアカウントでなければ、受けの Bucket を読まずに止める", func(t *testing.T) {
		t.Parallel()

		_, f, err := runWriter(t, with(writerResponses(t), accountIDsParam, accountIDsOf(t, `{"log-archive":"`+stagingProdAccount+`"}`)))
		require.ErrorIs(t, err, errPrecondition)
		assert.NotContains(t, f.joined(), getLandingPolicy)
	})

	t.Run("object の読み取りの失敗は確認に通さず、alarm を読まない", func(t *testing.T) {
		t.Parallel()

		_, f, err := runWriter(t, with(writerResponses(t), getRetention, fail(t, "An error occurred (AccessDenied)")))
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, f.joined(), describeAlarms)
	})

	twoSources := func(t *testing.T) (options, map[string]awsResult) {
		t.Helper()

		responses := writerResponses(t)
		for k, v := range sourceResponses(t) {
			responses[k] = v
		}

		return auditOptions(strings.Replace(auditRootTF, `["admin"]`, `["admin", "log-archive"]`, 1)), responses
	}

	t.Run("配信元が2つなら、env の名前の行を2組出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		o, responses := twoSources(t)
		require.NoError(t, checkAuditWriter(o, testClient(newFakeAWS(t, responses)), &out))
		assert.Equal(t, 22, strings.Count(out.String(), "✅"))
		assert.Equal(t, 5, strings.Count(out.String(), "✅ Config（admin）"))
		assert.Equal(t, 5, strings.Count(out.String(), "✅ Config（log-archive）"))
		assert.Contains(t, out.String(), "（宣言 2、Bucket Policy 2）")
	})

	t.Run("配信元の1つが届いていなければ NG にし、ほかの配信元と alarm の行は出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		o, responses := twoSources(t)
		err := checkAuditWriter(o, testClient(newFakeAWS(t, with(responses, listLAObjects, ok(noObjects)))), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ Config（log-archive）が受けの Bucket に配信した object が在る（いつの配信かは見ていない）")
		assert.Equal(t, 1, strings.Count(out.String(), "❌"))
		assert.Equal(t, 5, strings.Count(out.String(), "✅ Config（admin）"))
		assert.Contains(t, out.String(), "✅ alarm の状態が OK")
	})

	t.Run("宣言と Bucket Policy の配信元が合わなければ NG にし、配信元ごとの行を出さず、alarm の行は出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		o, responses := twoSources(t)
		f := newFakeAWS(t, with(responses, getLandingPolicy, landingPolicyOf(t, deliveryOf(auditAdmin))))
		err := checkAuditWriter(o, testClient(f), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "（宣言 2、Bucket Policy 1）")
		assert.Contains(t, out.String(), "  Bucket Policy に配信の文が無い配信元: log-archive\n")
		assert.NotContains(t, out.String(), "Config（")
		assert.NotContains(t, f.joined(), listConfigRegions)
		assert.Contains(t, out.String(), "✅ alarm の状態が OK")
	})

	t.Run("宣言の env が対応表に無ければ確認に通さず、受けの Bucket を読まない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, writerResponses(t))
		err := checkAuditWriter(auditOptions(strings.Replace(auditRootTF, `["admin"]`, `["admin", "dev"]`, 1)), testClient(f), &out)
		require.ErrorIs(t, err, errAWSResponse)
		assert.NotContains(t, f.joined(), getLandingPolicy)
		assert.NotContains(t, out.String(), "Config")
	})

	t.Run("対応表の parameter を読めなければ確認に通さず、受けの Bucket を読まない", func(t *testing.T) {
		t.Parallel()

		_, f, err := runWriter(t, with(writerResponses(t), accountIDsParam, fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: x")))
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, f.joined(), getLandingPolicy)
	})

	t.Run("-since が UTC の時刻でなければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		o := auditOptions(auditRootTF)
		o.since = "2026-12-04T10:00:00+09:00"
		f := newFakeAWS(t, writerResponses(t))
		err := checkAuditWriter(o, testClient(f), &bytes.Buffer{})
		require.ErrorIs(t, err, errUsage)
		assert.Empty(t, f.calls)
	})

	t.Run("-since を渡せば、Config の行をその時刻以後の配信に限り、trail の行は変えない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		region := auditConfigBase + testRegion + "/"
		responses := writerResponses(t)
		delete(responses, listConfigObjects)
		responses[listSegments(region)] = pageOf(t, "", []string{region + "2026/"})
		responses[listSegments(region+"2026/")] = pageOf(t, "", []string{region + "2026/12/"})
		responses[listSegments(region+"2026/12/")] = pageOf(t, "", []string{region + "2026/12/04/"})
		responses[listObjects(region+"2026/12/04/")] = objectsOf(auditConfigKey, replicaCreated)

		o := auditOptions(auditRootTF)
		o.since = "2026-12-04T01:00:01Z"
		err := checkAuditWriter(o, testClient(newFakeAWS(t, responses)), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ Config（admin）が 2026-12-04T01:00:01Z 以後に受けの Bucket に配信した object が在る")
		assert.Contains(t, out.String(), "✅ 組織の trail が配信した object が在る")
	})

	// 最終の出力（12桁を伏せた後）に、アカウントの ID・ARN・Bucket の名前・key・組織の ID・role と session の名前が
	// 現れないことを、成功と、aws の失敗のそれぞれで見る。
	denied := func(operation string) string {
		return "An error occurred (AccessDenied) when calling the " + operation + " operation: User: arn:aws:sts::" + auditLA +
			":assumed-role/role-mark/session-mark is not authorized on resource: arn:aws:s3:::" + auditLanding + "/" + auditConfigKey + " in " + auditOrgID
	}

	nextPage := listLAObjects + " --continuation-token token-mark-1"

	finals := map[string]struct {
		key  string
		resp func(t *testing.T) awsResult
		code int
	}{
		"Bucket Policy の配信元が合わない": {getLandingPolicy, func(t *testing.T) awsResult {
			return landingPolicyOf(t, deliveryOf(auditAdmin), deliveryOf(stagingProdAccount))
		}, 1},
		"Bucket Policy を読めない":       {getLandingPolicy, func(*testing.T) awsResult { return ok(`{"Policy":"not json"}`) }, 2},
		"replica が無い":               {getLAReplicaRet, func(t *testing.T) awsResult { return fail(t, noSuchKey) }, 1},
		"replica に保持が無い":            {getLAReplicaRet, func(t *testing.T) awsResult { return fail(t, noObjectLock) }, 1},
		"replica の保持の mode が違う":     {getLAReplicaRet, func(*testing.T) awsResult { return retentionOf("GOVERNANCE", replicaRetainEnd) }, 1},
		"replica の保持の応答を読めない":       {getLAReplicaRet, func(*testing.T) awsResult { return retentionOf("COMPLIANCE", "later") }, 2},
		"object の一覧の次の頁が拒まれる":       {nextPage, func(t *testing.T) awsResult { return fail(t, denied("ListObjectsV2")) }, 2},
		"object の一覧の継続の token が欠ける": {listLAObjects, func(*testing.T) awsResult { return ok(`{"KeyCount":0,"IsTruncated":true}`) }, 2},
		"対応表の log-archive が別のアカウント": {accountIDsParam, func(t *testing.T) awsResult {
			return accountIDsOf(t, `{"log-archive":"`+stagingProdAccount+`"}`)
		}, 1},
		"組織の ID の形が違う":            {describeOrg, func(*testing.T) awsResult { return orgOf("o-x") }, 2},
		"すべて通る":                   {"", nil, 0},
		"配信元の1つが届いていない":           {listLAObjects, func(*testing.T) awsResult { return ok(noObjects) }, 1},
		"呼び出し元の読み取りが拒まれる":         {callerIdentity, func(t *testing.T) awsResult { return fail(t, denied("GetCallerIdentity")) }, 2},
		"組織の読み取りが拒まれる":            {describeOrg, func(t *testing.T) awsResult { return fail(t, denied("DescribeOrganization")) }, 2},
		"trail の一覧が拒まれる":          {listTrailObj, func(t *testing.T) awsResult { return fail(t, denied("ListObjectsV2")) }, 2},
		"trail の保持の読み取りが拒まれる":     {getRetention, func(t *testing.T) awsResult { return fail(t, denied("GetObjectRetention")) }, 2},
		"対応表の parameter が拒まれる":    {accountIDsParam, func(t *testing.T) awsResult { return fail(t, denied("GetParameter")) }, 2},
		"Bucket Policy が拒まれる":     {getLandingPolicy, func(t *testing.T) awsResult { return fail(t, denied("GetBucketPolicy")) }, 2},
		"region の一覧が拒まれる":         {listConfigRegions, func(t *testing.T) awsResult { return fail(t, denied("ListObjectsV2")) }, 2},
		"object の一覧が拒まれる":         {listLAObjects, func(t *testing.T) awsResult { return fail(t, denied("ListObjectsV2")) }, 2},
		"replica の保持の読み取りが拒まれる":   {getLAReplicaRet, func(t *testing.T) awsResult { return fail(t, denied("GetObjectRetention")) }, 2},
		"複製の alarm の読み取りが拒まれる":    {describeReplAlarms, func(t *testing.T) awsResult { return fail(t, denied("DescribeAlarms")) }, 2},
		"配信の途絶の alarm の読み取りが拒まれる": {describeAlarms, func(t *testing.T) awsResult { return fail(t, denied("DescribeAlarms")) }, 2},
		"region の段の形が違う":          {listLARegions, func(*testing.T) awsResult { return regionsOf(auditLABase, "x") }, 2},
		"対応表の値が読めない":              {accountIDsParam, func(t *testing.T) awsResult { return accountIDsOf(t, `{"log-archive":"`+auditLA+`","dev":"x"}`) }, 2},
	}

	for name, c := range finals {
		t.Run("最終の出力は、"+name+"ときも、ID・ARN・Bucket の名前・key を出さない", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			o, responses := twoSources(t)
			if c.key == nextPage {
				responses[listLAObjects] = pageOf(t, "token-mark-1", nil, [2]string{auditLABase + testRegion + "/2026/12/4/OversizedChangeNotification/z.json.gz", replicaCreated})
			}

			if c.resp != nil {
				responses[c.key] = c.resp(t)
			}

			d := testDeps(newFakeAWS(t, responses), "", nil)
			d.readFile = o.readFile
			code := execute([]string{"audit-writer-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase}, &out, d)
			assert.Equal(t, c.code, code)
			assert.NotEmpty(t, out.String())
			assertNoAuditIdentifiers(t, out.String())

			if c.code == 2 {
				assert.Contains(t, out.String(), "❌ ")
				assert.NotContains(t, out.String(), "not authorized")
			}
		})
	}

	t.Run("最終の出力は、拒まれた操作の code と操作の名前を残す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		o, responses := twoSources(t)
		responses[describeAlarms] = fail(t, denied("DescribeAlarms"))
		d := testDeps(newFakeAWS(t, responses), "", nil)
		d.readFile = o.readFile
		require.Equal(t, 2, execute([]string{"audit-writer-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase}, &out, d))
		assert.True(t, strings.HasSuffix(out.String(), "❌ aws cloudwatch describe-alarms: AccessDenied（DescribeAlarms）: aws の呼び出しが失敗しました\n"))
	})

	sinceFinals := map[string]struct {
		since string
		root  string
		code  int
		want  string
	}{
		"-since が UTC でない":      {"2026-12-04T10:00:00+09:00", auditRootTF, 2, "❌ -since は UTC の RFC 3339 の時刻で渡します"},
		"-since 以後の配信が無い":       {"2028-01-01T00:00:00Z", auditRootTF, 1, "❌ Config（admin）が 2028-01-01T00:00:00Z 以後に受けの Bucket に配信した object が在る"},
		"配信元の宣言の字面が env の名前でない": {"", strings.Replace(auditRootTF, `["admin"]`, `["`+auditAdmin+`"]`, 1), 2, "❌ config_source_envs が"},
	}

	for name, c := range sinceFinals {
		t.Run("最終の出力は、"+name+"ときも、ID・ARN・Bucket の名前・key を出さない", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			region := auditConfigBase + testRegion + "/"
			responses := writerResponses(t)
			responses[listSegments(region)] = pageOf(t, "", []string{region + "2026/"})

			d := testDeps(newFakeAWS(t, responses), "", nil)
			d.readFile = auditOptions(c.root).readFile
			code := execute([]string{"audit-writer-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-since", c.since}, &out, d)
			assert.Equal(t, c.code, code)
			assert.Contains(t, out.String(), c.want)
			assertNoAuditIdentifiers(t, out.String())
		})
	}
}

func Test_checkAuditObjectRetention(t *testing.T) {
	t.Parallel()

	runDays := func(t *testing.T, responses map[string]awsResult, days int) (string, *fakeAWS, error, error) {
		t.Helper()

		var out bytes.Buffer

		f := newFakeAWS(t, responses)
		rep := newReport(&out, "t")
		err := checkAuditObjectRetention(testClient(f), rep, auditNames(testProject, testRegion, auditCaller{auditLA, "aws"}), auditTrailPrefix(auditOrgID), days)

		return out.String(), f, err, rep.result()
	}

	run := func(t *testing.T, responses map[string]awsResult) (string, *fakeAWS, error, error) {
		t.Helper()

		return runDays(t, responses, 365)
	}

	good := func() map[string]awsResult {
		return map[string]awsResult{listTrailObj: objectsOf(auditTrailKey, auditCreated), getRetention: retentionOf("COMPLIANCE", auditRetainEnd)}
	}

	const (
		foundLine = "組織の trail が配信した object が在る"
		lockLine  = "object に保持が付く"
		modeLine  = "object の保持の mode が COMPLIANCE"
		untilLine = "object の保持の期限が、作成から 365 日"
	)

	t.Run("COMPLIANCE で作成から365日なら4行とも通し、key を出さない", func(t *testing.T) {
		t.Parallel()

		out, _, err, res := run(t, good())
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		assert.NotContains(t, out, "CloudTrail/")
	})

	t.Run("days が30なら、作成から30日の期限だけを通す", func(t *testing.T) {
		t.Parallel()

		out, _, err, res := runDays(t, with(good(), getRetention, retentionOf("COMPLIANCE", "2027-01-02T01:02:03+00:00")), 30)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ object の保持の期限が、作成から 30 日")

		_, _, err, res = runDays(t, good(), 30)
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
	})

	t.Run("閏日をまたぐ365日を暦の日で数える", func(t *testing.T) {
		t.Parallel()

		responses := map[string]awsResult{
			listTrailObj: objectsOf(auditTrailKey, "2027-12-03T01:02:03+00:00"),
			getRetention: retentionOf("COMPLIANCE", "2028-12-02T01:02:03+00:00"),
		}
		_, _, err, res := run(t, responses)
		require.NoError(t, err)
		require.NoError(t, res)
	})

	t.Run("期限が1時間未満だけ早いなら通す", func(t *testing.T) {
		t.Parallel()

		_, _, err, res := run(t, with(good(), getRetention, retentionOf("COMPLIANCE", "2027-12-03T00:02:04+00:00")))
		require.NoError(t, err)
		require.NoError(t, res)
	})

	t.Run("期限の差が1時間未満なら通す", func(t *testing.T) {
		t.Parallel()

		_, _, err, res := run(t, with(good(), getRetention, retentionOf("COMPLIANCE", "2027-12-03T02:02:02+00:00")))
		require.NoError(t, err)
		require.NoError(t, res)
	})

	ngs := map[string]struct {
		r    awsResult
		ng   string
		okay []string
	}{
		"期限の差がちょうど1時間":      {retentionOf("COMPLIANCE", "2027-12-03T02:02:03+00:00"), untilLine, []string{modeLine}},
		"期限がちょうど1時間早い":      {retentionOf("COMPLIANCE", "2027-12-03T00:02:03+00:00"), untilLine, []string{modeLine}},
		"期限が364日":           {retentionOf("COMPLIANCE", "2027-12-02T01:02:03+00:00"), untilLine, []string{modeLine}},
		"期限が366日":           {retentionOf("COMPLIANCE", "2027-12-04T01:02:03+00:00"), untilLine, []string{modeLine}},
		"mode が GOVERNANCE": {retentionOf("GOVERNANCE", auditRetainEnd), modeLine, []string{untilLine}},
		"保持が無い":             {fail(t, "An error occurred (NoSuchObjectLockConfiguration) when calling the GetObjectRetention operation"), lockLine, []string{foundLine}},
	}

	for name, c := range ngs {
		t.Run(name+"なら、その行を NG にする", func(t *testing.T) {
			t.Parallel()

			out, _, err, res := run(t, with(good(), getRetention, c.r))
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)
			assert.Contains(t, out, "❌ "+c.ng)

			for _, l := range c.okay {
				assert.Contains(t, out, "✅ "+l)
			}
		})
	}

	t.Run("保持が無ければ mode と期限の行を出さない", func(t *testing.T) {
		t.Parallel()

		out, _, _, _ := run(t, with(good(), getRetention, fail(t, "An error occurred (NoSuchObjectLockConfiguration)")))
		assert.NotContains(t, out, modeLine)
		assert.NotContains(t, out, untilLine)
	})

	t.Run("object が0件なら NG にし、保持を読まない", func(t *testing.T) {
		t.Parallel()

		out, f, err, res := run(t, with(good(), listTrailObj, ok(`{"KeyCount":0}`)))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ "+foundLine)
		assert.NotContains(t, out, lockLine)
		assert.Equal(t, []string{listTrailObj}, f.joined())
	})

	t.Run("Contents が空の配列でも NG", func(t *testing.T) {
		t.Parallel()

		_, _, err, res := run(t, with(good(), listTrailObj, ok(`{"KeyCount":0,"Contents":[]}`)))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
	})

	shapes := map[string]map[string]awsResult{
		"LastModified が時刻でない":       with(good(), listTrailObj, objectsOf(auditTrailKey, "yesterday")),
		"key が空":                    with(good(), listTrailObj, objectsOf("", auditCreated)),
		"key が接頭辞の外":                with(good(), listTrailObj, objectsOf("AWSLogs/"+auditAdmin+"/x", auditCreated)),
		"Contents が object":         with(good(), listTrailObj, ok(`{"KeyCount":1,"Contents":{}}`)),
		"KeyCount が無い":              with(good(), listTrailObj, ok(`{}`)),
		"KeyCount と Contents の数が違う": with(good(), listTrailObj, ok(`{"KeyCount":1}`)),
		"Contents が2件":              with(good(), listTrailObj, ok(`{"KeyCount":2,"Contents":[{"Key":"`+auditTrailKey+`","LastModified":"`+auditCreated+`"},{"Key":"`+auditTrailKey+`","LastModified":"`+auditCreated+`"}]}`)),
		"key が接頭辞だけ":                with(good(), listTrailObj, objectsOf("AWSLogs/"+auditOrgID+"/", auditCreated)),
		"一覧の stdout が空":             with(good(), listTrailObj, ok(``)),
		"Retention が null":          with(good(), getRetention, ok(`{"Retention":null}`)),
		"Retention が空の object":      with(good(), getRetention, ok(`{"Retention":{}}`)),
		"一覧が null":                  with(good(), listTrailObj, ok(`null`)),
		"Retention が無い":             with(good(), getRetention, ok(`{}`)),
		"RetainUntilDate が時刻でない":    with(good(), getRetention, retentionOf("COMPLIANCE", "later")),
	}

	for name, responses := range shapes {
		t.Run(name+"なら確認に通さない", func(t *testing.T) {
			t.Parallel()

			_, _, err, _ := run(t, responses)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("一覧の aws の失敗は確認に通さない", func(t *testing.T) {
		t.Parallel()

		_, f, err, _ := run(t, with(good(), listTrailObj, fail(t, "An error occurred (AccessDenied)")))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Equal(t, []string{listTrailObj}, f.joined())
	})

	t.Run("保持の読み取りの AccessDenied は NG にせず確認に通さず、key と組織の ID を出さない", func(t *testing.T) {
		t.Parallel()

		denied := "An error occurred (AccessDenied) when calling the GetObjectRetention operation: User: x is not authorized to perform: s3:GetObjectRetention on resource: \"arn:aws:s3:::" + auditBucket + "/" + auditTrailKey + "\""
		_, _, err, _ := run(t, with(good(), getRetention, fail(t, denied)))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied（GetObjectRetention）")
		assert.NotContains(t, err.Error(), auditOrgID)
		assert.NotContains(t, err.Error(), "CloudTrail/")
	})

	t.Run("code を読めない aws の失敗の文は出さない", func(t *testing.T) {
		t.Parallel()

		_, _, err, _ := run(t, with(good(), listTrailObj, fail(t, "AWSLogs/"+auditOrgID+"/ broken")))
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, err.Error(), auditOrgID)
	})
}

func xerrorsWrapFailed(line string) error {
	return xerrors.Wrap(errAWSFailed, "aws x: "+line)
}
