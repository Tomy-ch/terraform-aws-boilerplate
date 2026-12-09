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
	thisRun      = "itir1a2b3c4d1"
	account      = "111111111111"
	tail         = " --region " + region + " --output json"

	keyID  = "11111111-1111-4111-8111-111111111111"
	keyARN = "arn:aws:kms:" + region + ":" + account + ":key/" + keyID

	apiRepo    = thisRun + "-sandbox/api"
	workerRepo = thisRun + "-sandbox/worker"
	apiRole    = thisRun + "-sandbox-ecr-publish-api"
	workerRole = thisRun + "-sandbox-ecr-publish-worker"
	aliasName  = "alias/" + thisRun + "-sandbox-ecr"

	repoARNBase = "arn:aws:ecr:" + region + ":" + account + ":repository/"
	apiRepoARN  = repoARNBase + apiRepo
	workerARN   = repoARNBase + workerRepo
)

const declJSON = `{"usecase":"image-registry","name_prefix":"itir","project_max_length":16,
"fixture_vars":["integration_role_arn","permissions_boundary_arn"],
"kinds":{
"ecr-repository":{"names":[{"name":"sandbox/api","output":"api_repository_name"},{"name":"sandbox/worker","output":"worker_repository_name"}],"delete":"none"},
"kms-key":{"keys":[{"arn_output":"kms_key_arn","id_output":"kms_key_id"}],"delete":"none"},
"kms-alias":{"names":[{"name":"sandbox-ecr","output":"kms_alias_name"}],"delete":"none"},
"iam-role":{"names":[{"name":"sandbox-ecr-publish-api","output":"api_publisher_role_name"},
{"name":"sandbox-ecr-publish-worker","output":"worker_publisher_role_name"}],"delete":"none"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["grants","settings","policy-deny","deny"],
"post_probes":["grants-retired"],
"destroy":["clean"]}`

func toJSON(t *testing.T, v any) string {
	t.Helper()

	raw, err := json.Marshal(v)
	require.NoError(t, err)

	return string(raw)
}

// forbidden は、公開の面に出てはならない合成の値。
var forbidden = []string{account, keyID, thisRun, "itir", "sandbox", "alias/", "arn:", "tabp-", "/work", "sha256:"}

func assertPublic(t *testing.T, out string) {
	t.Helper()

	replicatest.AssertPublic(t, out, forbidden...)
}

// testRecord は、宣言の names と keys の順の記録。
func testRecord() replica.Record {
	return replica.Record{
		Project: thisRun, Region: region,
		Resources: map[string][]string{
			"ecr-repository": {apiRepo, workerRepo},
			"kms-key":        {keyARN},
			"kms-alias":      {aliasName},
			"iam-role":       {apiRole, workerRole},
		},
		Outputs: map[string]string{
			"api_repository_name": apiRepo, "worker_repository_name": workerRepo,
			"api_publisher_role_name": apiRole, "worker_publisher_role_name": workerRole,
			"kms_key_arn": keyARN, "kms_key_id": keyID, "kms_alias_name": aliasName,
		},
	}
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

// fakeClock は、待った長さを控える clock。
type fakeClock struct {
	slept []time.Duration
}

func (f *fakeClock) clock() clock {
	return clock{sleep: func(d time.Duration) { f.slept = append(f.slept, d) }}
}

// newStage は、段の中の関数を直に呼ぶための Stage と、その出力を返す。
func newStage(t *testing.T, h *harness, args replica.Args) (*replica.Stage, *bytes.Buffer) {
	t.Helper()

	var out bytes.Buffer

	decl, err := replica.ReadDeclaration(h.fs.ReadFile, "decl.json")
	require.NoError(t, err)

	return &replica.Stage{Args: args, Decl: decl, Env: h.env, Report: replica.NewReport(&out)}, &out
}

// runStage は、段の中身を1回呼び、出力と、段の error と、Report の結果を返す。
func runStage(t *testing.T, h *harness, args replica.Args, step func(*replica.Stage) error) (string, error, error) {
	t.Helper()

	s, out := newStage(t, h, args)
	err := step(s)
	assertPublic(t, out.String())

	return out.String(), err, s.Report.Result()
}

func resourceDeny(code, operation, action string) replicatest.Result {
	return replicatest.CLIFailure(replicatest.ExplicitDenyStderr(code, operation, action, "resource-based"))
}

func identityDeny(code, operation, action string) replicatest.Result {
	return replicatest.CLIFailure(replicatest.ExplicitDenyStderr(code, operation, action, "identity-based"))
}

// cliError は、認可の後の失敗（code の API のエラー）の応答。
func cliError(code, operation string) replicatest.Result {
	return replicatest.CLIFailure("\nAn error occurred (" + code + ") when calling the " + operation + " operation: x\n")
}

// implicitDeny は、許す文が無い拒否の応答。
func implicitDeny(code, operation, action string) replicatest.Result {
	return replicatest.CLIFailure("\nAn error occurred (" + code + ") when calling the " + operation + " operation: User: arn:aws:sts::111111111111:assumed-role/" +
		"tabp-sandbox-ci-integration/x is not authorized to perform: " + action + " on resource: x because no identity-based policy allows the " + action + " action\n")
}
