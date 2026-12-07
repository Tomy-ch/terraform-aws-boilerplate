package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// 合成の値。アカウント ID は 111111111111 だけを使う。
const (
	work         = "/work"
	fixture      = "/repo/usecases/state-backend/tests/integration/replica"
	bwFixture    = "/repo/usecases/state-backend/tests/integration/backend-write"
	lockPath     = "/repo/providers/.terraform.lock.hcl"
	roleARN      = "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"
	boundaryARN  = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary"
	ownKeyARN    = "arn:aws:kms:ap-northeast-1:111111111111:key/" + ownKey
	outputKeyARN = "arn:aws:kms:ap-northeast-1:111111111111:key/" + outputKey
	stateBucket  = thisRun + "-sandbox-tfstate-111111111111-ap-northeast-1-an"
	planBucket   = thisRun + "-sandbox-tfplan-111111111111-ap-northeast-1-an"
	applyBucket  = thisRun + "-sandbox-tfapply-111111111111-ap-northeast-1-an"
	residentName = "tabp"

	thisRun     = "itsb1a2b3c4d1"
	pastRun     = "itsb1a2b3c4c1"
	ownKey      = "11111111-1111-4111-8111-111111111111"
	otherKey    = "22222222-2222-4222-8222-222222222222"
	pastKey     = "33333333-3333-4333-8333-333333333333"
	residentKey = "44444444-4444-4444-8444-444444444444"
	awsKey      = "55555555-5555-4555-8555-555555555555"
	outputKey   = "66666666-6666-4666-8666-666666666666"
	mrkKey      = "mrk-77777777777777777777777777777777"
	region      = "ap-northeast-1"
)

var now = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)

const declJSON = `{"usecase":"state-backend","name_prefix":"itsb","project_max_length":16,
"kinds":{
"s3-bucket":{"names":[{"name":"sandbox-tfstate","output":"state_bucket_name"},{"name":"sandbox-tfplan","output":"plan_output_bucket_name"},
{"name":"sandbox-tfapply","output":"apply_output_bucket_name"}],"delete":"nuke"},
"kms-key":{"keys":[{"arn_output":"state_key_arn","id_output":"state_key_id"},{"arn_output":"output_key_arn","id_output":"output_key_id"}],"delete":"schedule"},
"kms-alias":{"names":[{"name":"sandbox-tfstate","output":"state_key_alias_name"},{"name":"sandbox-tfoutput","output":"output_key_alias_name"}],"delete":"nuke"},
"iam-role":{"names_output":"empty_role_names","names":[{"name":"sandbox-ci-plan"},{"name":"sandbox-ci-apply-identity"},
{"name":"sandbox-ci-unlock-identity"},{"name":"sandbox-ci-unlock"}],"delete":"nuke"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["backend-write","e2e","deny"],
"destroy":["not-empty","empty-versions","clean"]}`

func toJSON(t *testing.T, v any) string {
	t.Helper()

	raw, err := json.Marshal(v)
	require.NoError(t, err)

	return string(raw)
}

// forbidden は、公開の面に出てはならない合成の値。
var forbidden = []string{"111111111111", ownKey, outputKey, mrkKey, otherKey, pastKey, residentKey, awsKey, thisRun, pastRun, "itsb", "sandbox", "tfstate", "tfoutput", "alias/", "arn:", "tabp-", "/work", "/repo"}

func assertPublic(t *testing.T, out string) {
	t.Helper()

	replicatest.AssertPublic(t, out, forbidden...)
}

// testRecord は、宣言の順（Bucket は state・plan・apply、role は plan・apply-identity・unlock-identity・unlock）の記録。
func testRecord() replica.Record {
	stateAlias, outputAlias := "alias/"+thisRun+"-sandbox-tfstate", "alias/"+thisRun+"-sandbox-tfoutput"

	return replica.Record{
		Project: thisRun, Region: region,
		Resources: map[string][]string{
			"s3-bucket": {stateBucket, planBucket, applyBucket},
			"kms-key":   {ownKeyARN, outputKeyARN},
			"kms-alias": {stateAlias, outputAlias},
			"iam-role":  {thisRun + "-sandbox-ci-plan", thisRun + "-sandbox-ci-apply-identity", thisRun + "-sandbox-ci-unlock-identity", thisRun + "-sandbox-ci-unlock"},
		},
		Outputs: map[string]string{
			"state_bucket_name": stateBucket, "plan_output_bucket_name": planBucket, "apply_output_bucket_name": applyBucket,
			"state_key_arn": ownKeyARN, "state_key_id": ownKey, "output_key_arn": outputKeyARN, "output_key_id": outputKey,
			"state_key_alias_name": stateAlias, "output_key_alias_name": outputAlias,
		},
	}
}

// key は、1本の鍵の describe-key と list-resource-tags の応答を responses へ足す。deletion が零値なら DeletionDate を
// 持たない。
func key(t *testing.T, responses map[string]replicatest.Result, id, manager, state string, deletion time.Time, tags map[string]string) {
	t.Helper()

	meta := map[string]any{"KeyId": id, "KeyManager": manager, "KeyState": state, "MultiRegion": false}
	if !deletion.IsZero() {
		meta["DeletionDate"] = deletion.Format(time.RFC3339)
	}

	responses["kms describe-key "+id] = replicatest.Result{Out: toJSON(t, map[string]any{"KeyMetadata": meta})}

	list := []map[string]string{}
	for k, v := range tags {
		list = append(list, map[string]string{"TagKey": k, "TagValue": v})
	}

	responses["kms list-resource-tags "+id] = replicatest.Result{Out: toJSON(t, map[string]any{"Tags": list})}
}

func replicaTags(run string) map[string]string {
	return map[string]string{"tabp:run": run, "tabp:usecase": "state-backend"}
}

// withStateKey は、記録の state の鍵を id の鍵に差し替える。
// harness は、偽の aws・terraform・file を持つ replica.Env。宣言は decl.json に置く。
type harness struct {
	env replica.Env
	aws *replicatest.FakeAWS
	tf  *replicatest.FakeTF
	fs  *replicatest.FakeFS
}

func newHarness(t *testing.T, responses map[string]replicatest.Result, steps ...replicatest.TFStep) *harness {
	t.Helper()

	h := &harness{
		aws: replicatest.NewFakeAWS(t, responses), tf: replicatest.NewFakeTF(t, steps...),
		fs: replicatest.NewFakeFS(map[string][]byte{"decl.json": []byte(declJSON)}),
	}
	h.env = replica.Env{
		AWS: h.aws.Run, Terraform: h.tf.Run, ReadFile: h.fs.ReadFile, WriteFile: h.fs.WriteFile, MkdirAll: h.fs.MkdirAll, Stdout: io.Discard,
	}

	t.Cleanup(func() { assert.Equal(t, len(h.tf.Steps), h.tf.Used(), "terraform の起動の数") })

	return h
}

func (h *harness) withRecord(t *testing.T, rec replica.Record) *harness {
	t.Helper()

	h.fs.Files[filepath.Join(work, replica.RecordFile)] = []byte(toJSON(t, rec))

	return h
}

// run は、段の中身 step を、枠（replica.Main）を通さずに1回呼ぶ。
func (h *harness) run(t *testing.T, args replica.Args, out *bytes.Buffer, step func(*replica.Stage) error) error {
	t.Helper()

	decl, err := replica.ReadDeclaration(h.fs.ReadFile, "decl.json")
	require.NoError(t, err)

	return step(&replica.Stage{Args: args, Decl: decl, Env: h.env, Report: replica.NewReport(out)})
}

func stageArgs(step string) replica.Args {
	return replica.Args{Step: step, Decl: "decl.json", Region: region, Run: thisRun, Work: work}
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
