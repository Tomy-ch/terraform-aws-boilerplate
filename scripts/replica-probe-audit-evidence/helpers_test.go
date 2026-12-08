package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// 合成の値。アカウント ID は 111111111111 だけを使う。
const (
	work         = "/work"
	region       = "ap-northeast-1"
	residentName = "tabp"
	thisRun      = "itae1a2b3c4d1"
	account      = "111111111111"
	suffix       = "-" + account + "-" + region + "-an"
	tail         = " --region " + region + " --output json"

	vaultKey     = "11111111-1111-4111-8111-111111111111"
	accessLogKey = "22222222-2222-4222-8222-222222222222"
	vaultKeyARN  = "arn:aws:kms:" + region + ":" + account + ":key/" + vaultKey
	logKeyARN    = "arn:aws:kms:" + region + ":" + account + ":key/" + accessLogKey

	name           = thisRun + "-sandbox-audit"
	vaultBucket    = name + suffix
	landingBucket  = name + "-cfg" + suffix
	residentBucket = residentName + "-sandbox-tfstate" + suffix
	logGroup       = name + "-access-log"
	stalledAlarm   = vaultBucket + "-delivery-stalled"
	trailName      = name + "-it"

	prefix    = "AWSLogs/" + account + "/CloudTrail/"
	objectKey = prefix + region + "/2026/12/05/x.json.gz"
	versionID = "v1.aBcDeF"
)

var (
	now      = time.Date(2026, 12, 5, 0, 30, 0, 0, time.UTC)
	modified = time.Date(2026, 12, 5, 0, 10, 0, 0, time.UTC)
)

const declJSON = `{"usecase":"audit-evidence","name_prefix":"itae","project_max_length":13,"fixture_vars":["permissions_boundary_arn"],
"kinds":{
"s3-bucket":{"names":[{"name":"sandbox-audit","output":"bucket_name"},{"name":"sandbox-audit-cfg","output":"landing_bucket_name"}],"delete":"none"},
"kms-key":{"keys":[{"arn_output":"kms_key_arn","id_output":"kms_key_id"},{"arn_output":"access_log_kms_key_arn","id_output":"access_log_kms_key_id"}],"delete":"none"},
"kms-alias":{"names":[{"name":"sandbox-audit","output":"kms_alias_name"},{"name":"sandbox-audit-access-log","output":"access_log_kms_alias_name"}],"delete":"none"},
"iam-role":{"names":[{"name":"sandbox-audit-cfg-replication","output":"replication_role_name"},
{"name":"sandbox-audit-cfg-batch-replication","output":"batch_replication_role_name"}],"delete":"none"},
"log-group":{"names":[{"name":"sandbox-audit-access-log","output":"log_group_name"}],"delete":"none"},
"log-delivery-source":{"names":[{"name":"sandbox-audit-access-log","output":"delivery_source_name"},
{"name":"sandbox-audit-cfg-access-log","output":"landing_delivery_source_name"}],"delete":"none"},
"log-delivery-destination":{"names":[{"name":"sandbox-audit-access-log","output":"delivery_destination_name"}],"delete":"none"},
"metric-alarm":{"names":[{"name":"sandbox-audit-{account-region}-delivery-stalled","output":"delivery_stalled_alarm_name"},
{"name":"sandbox-audit-cfg-replication-failed","output":"replication_failed_alarm_name"},
{"name":"sandbox-audit-cfg-replication-delayed","output":"replication_delayed_alarm_name"}],"delete":"none"},
"cloudtrail-trail":{"names":[{"name":"sandbox-audit-it","output":"trail_name"}],"delete":"none"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["retention","delivery","deny"],
"destroy":["clean"]}`

func toJSON(t *testing.T, v any) string {
	t.Helper()

	raw, err := json.Marshal(v)
	require.NoError(t, err)

	return string(raw)
}

// forbidden は、公開の面に出てはならない合成の値。
var forbidden = []string{account, vaultKey, accessLogKey, thisRun, "itae", "sandbox", "alias/", "arn:", "tabp-", "/work", "AWSLogs", versionID}

func assertPublic(t *testing.T, out string) {
	t.Helper()

	replicatest.AssertPublic(t, out, forbidden...)
}

// testRecord は、宣言の names と keys の順の記録。
func testRecord() replica.Record {
	names := map[string][]string{
		"s3-bucket":                {vaultBucket, landingBucket},
		"kms-alias":                {"alias/" + name, "alias/" + name + "-access-log"},
		"iam-role":                 {name + "-cfg-replication", name + "-cfg-batch-replication"},
		"log-group":                {logGroup},
		"log-delivery-source":      {name + "-access-log", name + "-cfg-access-log"},
		"log-delivery-destination": {name + "-access-log"},
		"metric-alarm":             {stalledAlarm, name + "-cfg-replication-failed", name + "-cfg-replication-delayed"},
		"cloudtrail-trail":         {trailName},
	}
	outputs := map[string][]string{
		"s3-bucket":                {"bucket_name", "landing_bucket_name"},
		"kms-alias":                {"kms_alias_name", "access_log_kms_alias_name"},
		"iam-role":                 {"replication_role_name", "batch_replication_role_name"},
		"log-group":                {"log_group_name"},
		"log-delivery-source":      {"delivery_source_name", "landing_delivery_source_name"},
		"log-delivery-destination": {"delivery_destination_name"},
		"metric-alarm":             {"delivery_stalled_alarm_name", "replication_failed_alarm_name", "replication_delayed_alarm_name"},
		"cloudtrail-trail":         {"trail_name"},
	}

	rec := replica.Record{
		Project: thisRun, Region: region,
		Resources: map[string][]string{"kms-key": {vaultKeyARN, logKeyARN}},
		Outputs: map[string]string{
			"kms_key_arn": vaultKeyARN, "kms_key_id": vaultKey, "access_log_kms_key_arn": logKeyARN, "access_log_kms_key_id": accessLogKey,
		},
	}

	for kind, ids := range names {
		rec.Resources[kind] = ids

		for i, id := range ids {
			rec.Outputs[outputs[kind][i]] = id
		}
	}

	return rec
}

// harness は、偽の aws・file を持つ replica.Env。宣言は decl.json に置く。
type harness struct {
	env replica.Env
	aws *replicatest.FakeAWS
	fs  *replicatest.FakeFS
}

func newHarness(t *testing.T, responses map[string]replicatest.Result) *harness {
	t.Helper()

	h := &harness{aws: replicatest.NewFakeAWS(t, responses), fs: replicatest.NewFakeFS(map[string][]byte{"decl.json": []byte(declJSON)})}
	h.env = replica.Env{
		AWS: h.aws.Run, Terraform: replicatest.NewFakeTF(t).Run, ReadFile: h.fs.ReadFile, WriteFile: h.fs.WriteFile, MkdirAll: h.fs.MkdirAll, Stdout: io.Discard,
	}

	return h
}

func (h *harness) withRecord(t *testing.T, rec replica.Record) *harness {
	t.Helper()

	h.fs.Files[filepath.Join(work, replica.RecordFile)] = []byte(toJSON(t, rec))

	return h
}

// withResult は、同じ run の段 step の結果を置く。
func (h *harness) withResult(step, result string) *harness {
	h.fs.Files[filepath.Join(work, replica.ResultsDir, step)] = []byte(result)

	return h
}

func stageArgs(step string) replica.Args {
	return replica.Args{Step: step, Decl: "decl.json", Region: region, Run: thisRun, Work: work}
}

// fakeClock は、now を返し、待った長さを控える clock。
type fakeClock struct {
	slept []time.Duration
}

func (f *fakeClock) clock() clock {
	return clock{now: func() time.Time { return now }, sleep: func(d time.Duration) { f.slept = append(f.slept, d) }}
}

// runStage は、段の中身を1回呼び、出力と、段の error と、Report の結果を返す。
func runStage(t *testing.T, h *harness, args replica.Args, step func(*replica.Stage) error) (string, error, error) {
	t.Helper()

	var out bytes.Buffer

	decl, err := replica.ReadDeclaration(h.fs.ReadFile, "decl.json")
	require.NoError(t, err)

	s := &replica.Stage{Args: args, Decl: decl, Env: h.env, Report: replica.NewReport(&out)}
	err = step(s)
	assertPublic(t, out.String())

	return out.String(), err, s.Report.Result()
}

func resourceDeny(operation, action string) replicatest.Result {
	return replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", operation, action, "resource-based"))
}

func identityDeny(code, operation, action string) replicatest.Result {
	return replicatest.CLIFailure(replicatest.ExplicitDenyStderr(code, operation, action, "identity-based"))
}

// newStage は、段の中の関数を直に呼ぶための Stage と、その出力を返す。
func newStage(t *testing.T, h *harness, args replica.Args) (*replica.Stage, *bytes.Buffer) {
	t.Helper()

	var out bytes.Buffer

	decl, err := replica.ReadDeclaration(h.fs.ReadFile, "decl.json")
	require.NoError(t, err)

	return &replica.Stage{Args: args, Decl: decl, Env: h.env, Report: replica.NewReport(&out)}, &out
}
