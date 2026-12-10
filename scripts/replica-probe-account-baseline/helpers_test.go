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

	keyID  = "11111111-1111-4111-8111-111111111111"
	keyARN = "arn:aws:kms:" + home + ":" + account + ":key/" + keyID
	name   = thisRun + "-sandbox"
	bucket = name + "-config-" + account + "-" + home + "-an"
	slrARN = "arn:aws:iam::" + account + ":role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
	prefix = "AWSLogs/" + account + "/Config/"
	objKey = prefix + "ConfigWritabilityCheckFile"
)

// declJSON は、期待残存の宣言（scripts/replica-test/expected/account-baseline.json）と同じ形の宣言。recorder と delivery channel
// は、run の region と us-east-1 に1つずつ在る。
const declJSON = `{"usecase":"account-baseline","name_prefix":"itab","project_max_length":17,"fixture_vars":[],
"kinds":{
"s3-bucket":{"names":[{"name":"sandbox-config","output":"bucket_name"}],"delete":"none"},
"kms-key":{"keys":[{"arn_output":"kms_key_arn","id_output":"kms_key_id"}],"delete":"none"},
"kms-alias":{"names":[{"name":"sandbox-config","output":"kms_alias_name"}],"delete":"none"},
"config-recorder":{"names":[{"name":"sandbox","output":"recorder_name"},{"name":"sandbox","output":"recorder_name_us_east_1","region":"us-east-1"}],"delete":"none"},
"config-delivery-channel":{"names":[{"name":"sandbox","output":"delivery_channel_name"},{"name":"sandbox","output":"delivery_channel_name_us_east_1","region":"us-east-1"}],"delete":"none"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"pre_probes":["preflight"],
"probes":["recording","delivery"],
"post_probes":["removed"],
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

// testRecord は、宣言の種類の記録。
func testRecord() replica.Record {
	return replica.Record{
		Project: thisRun, Region: home,
		Resources: map[string][]string{
			"s3-bucket": {bucket}, "kms-key": {keyARN}, "kms-alias": {"alias/" + name + "-config"},
			"config-recorder": {name, name}, "config-delivery-channel": {name, name},
		},
		Outputs: map[string]string{
			"bucket_name": bucket, "kms_key_arn": keyARN, "kms_key_id": keyID, "kms_alias_name": "alias/" + name + "-config",
			"recorder_name": name, "recorder_name_us_east_1": name, "delivery_channel_name": name, "delivery_channel_name_us_east_1": name,
		},
	}
}

// testDecl は、declJSON を読んだ宣言。
func testDecl(t *testing.T) replica.Declaration {
	t.Helper()

	d, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(declJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

// homeOnly は、s の宣言と h の記録から、us-east-1 の recorder と delivery channel を外す（記録は宣言に照らして読める）。
func homeOnly(t *testing.T, s *replica.Stage, h *harness) {
	t.Helper()

	rec := testRecord()

	for _, kind := range []string{"config-recorder", "config-delivery-channel"} {
		kd := s.Decl.Kinds[kind]
		kd.Names = kd.Names[:1]
		s.Decl.Kinds[kind] = kd
		rec.Resources[kind] = rec.Resources[kind][:1]
	}

	delete(rec.Outputs, "recorder_name_us_east_1")
	delete(rec.Outputs, "delivery_channel_name_us_east_1")
	h.withRecord(t, rec)

	_, err := s.Record()
	require.NoError(t, err)
}

// cliError は、aws CLI が code で拒んだ応答。
func cliError(code, operation string) replicatest.Result {
	return replicatest.CLIFailure("\nAn error occurred (" + code + ") when calling the " + operation + " operation: x\n")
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
