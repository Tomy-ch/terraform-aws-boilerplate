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
	work    = "/work"
	home    = "ap-northeast-1"
	other   = "us-east-1"
	thisRun = "itab1a2b3c4d"
	account = "111111111111"
	tail    = " --output json"

	keyID   = "11111111-1111-4111-8111-111111111111"
	keyARN  = "arn:aws:kms:" + home + ":" + account + ":key/" + keyID
	name    = thisRun + "-sandbox"
	bucket  = name + "-config-" + account + "-" + home + "-an"
	slrARN  = "arn:aws:iam::" + account + ":role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
	prefix  = "AWSLogs/" + account + "/Config/"
	objKey  = prefix + "ConfigWritabilityCheckFile"
	regions = home + " " + other
)

// declJSON は、Config の資源の種類を持たない形の宣言（段の枠が記録を読むのに要る、配信先の Bucket・鍵・alias だけ）。
const declJSON = `{"usecase":"account-baseline","name_prefix":"itab","project_max_length":17,"fixture_vars":[],
"kinds":{
"s3-bucket":{"names":[{"name":"sandbox-config","output":"bucket_name"}],"delete":"none"},
"kms-key":{"keys":[{"arn_output":"kms_key_arn","id_output":"kms_key_id"}],"delete":"none"},
"kms-alias":{"names":[{"name":"sandbox-config","output":"kms_alias_name"}],"delete":"none"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["recording","delivery"],
"destroy":["clean"]}`

func toJSON(t *testing.T, v any) string {
	t.Helper()

	raw, err := json.Marshal(v)
	require.NoError(t, err)

	return string(raw)
}

// forbidden は、公開の面に出てはならない合成の値。
var forbidden = []string{account, keyID, thisRun, "itab", "sandbox", "alias/", "arn:", "/work", "AWSLogs", "ConfigWritabilityCheckFile"}

func assertPublic(t *testing.T, out string) {
	t.Helper()

	replicatest.AssertPublic(t, out, forbidden...)
}

// testRecord は、宣言の種類の記録。recorder を置いた region の集合（regions）は、宣言が資源に結ばないので持たない。
func testRecord() replica.Record {
	return replica.Record{
		Project: thisRun, Region: home,
		Resources: map[string][]string{"s3-bucket": {bucket}, "kms-key": {keyARN}, "kms-alias": {"alias/" + name + "-config"}},
		Outputs:   map[string]string{"bucket_name": bucket, "kms_key_arn": keyARN, "kms_key_id": keyID, "kms_alias_name": "alias/" + name + "-config"},
	}
}

// testTarget は、home と us-east-1 に recorder を置いた run の target。
func testTarget() target {
	return target{partition: "aws", account: account, home: home, name: name, bucket: bucket, keyARN: keyARN, regions: []string{home, other}}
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

func stageArgs(step string) replica.Args {
	return replica.Args{Step: step, Decl: "decl.json", Region: home, Run: thisRun, Work: work}
}

// fakeClock は、待った長さを控える clock。
type fakeClock struct {
	slept []time.Duration
}

func (f *fakeClock) clock() clock {
	return clock{sleep: func(d time.Duration) { f.slept = append(f.slept, d) }}
}

// newStage は、段の中の関数を直に呼ぶための Stage と、その出力を返す。
func newStage(t *testing.T, h *harness) (*replica.Stage, *bytes.Buffer) {
	t.Helper()

	var out bytes.Buffer

	decl, err := replica.ReadDeclaration(h.fs.ReadFile, "decl.json")
	require.NoError(t, err)

	return &replica.Stage{Args: stageArgs("recording"), Decl: decl, Env: h.env, Report: replica.NewReport(&out)}, &out
}

func resourceDeny(operation, action string) replicatest.Result {
	return replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", operation, action, "resource-based"))
}
