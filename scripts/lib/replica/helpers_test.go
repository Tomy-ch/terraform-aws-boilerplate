package replica_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"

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

func testDecl(t *testing.T) replica.Declaration {
	t.Helper()

	d, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(declJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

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

func outputsJSON(t *testing.T) string {
	t.Helper()

	rec := testRecord()
	v := func(x any) map[string]any { return map[string]any{"sensitive": false, "type": "string", "value": x} }
	out := map[string]any{
		"region": v(rec.Region),
		"empty_role_names": v(map[string]string{
			"plan": thisRun + "-sandbox-ci-plan", "apply_identity": thisRun + "-sandbox-ci-apply-identity",
			"unlock_identity": thisRun + "-sandbox-ci-unlock-identity", "unlock": thisRun + "-sandbox-ci-unlock",
		}),
	}

	for name, value := range rec.Outputs {
		out[name] = v(value)
	}

	return toJSON(t, out)
}

func diagLine(t *testing.T, summary, detail, address string) string {
	t.Helper()

	return toJSON(t, map[string]any{
		"@level": "error", "type": "diagnostic",
		"diagnostic": map[string]any{"severity": "error", "summary": summary, "detail": detail, "address": address},
	})
}

func sdkError(service, operation string, status int, code string) string {
	return fmt.Sprintf("operation error %s: %s, https response error StatusCode: %d, RequestID: R, HostID: H, api error %s: x", service, operation, status, code)
}

func s3Denied(op, action string) replicatest.Result {
	return replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDenied", op, action, "resource-based"))
}

const otherDeclJSON = `{"usecase":"other","name_prefix":"itzz","project_max_length":16,
"kinds":{"s3-bucket":{"names":[{"name":"sandbox-other","output":"bucket_name"}],"delete":"none"}},
"residue":[],"probes":["e2e"],"destroy":["clean"]}`

// testSteps は、テストの宣言の段の一覧（実物の state-backend と同じ10段）。
var testSteps = []string{
	"apply", "present", "drift", "backend-write", "e2e", "deny", "destroy-not-empty", "empty-versions", "destroy-clean", "residue",
}

// harness は、偽の file を持つ。
type harness struct {
	fs *replicatest.FakeFS
}

func newHarness() *harness {
	return &harness{fs: replicatest.NewFakeFS(nil)}
}

func (h *harness) files() replica.Files {
	return replica.Files{MkdirAll: h.fs.MkdirAll, WriteFile: h.fs.WriteFile}
}

func resultPath(step string) string {
	return filepath.Join(work, replica.ResultsDir, step)
}

func allResults(h *harness, code string) {
	for _, s := range testSteps {
		h.fs.Files[resultPath(s)] = []byte(code + "\n")
	}
}

func residueFields(resource, state string, n int) []publicdiag.Field {
	return []publicdiag.Field{
		{Name: "kind", Value: "residue"}, {Name: "resource", Value: resource}, {Name: "state", Value: state}, {Name: "count", Value: strconv.Itoa(n)},
	}
}

func runCheck(t *testing.T, check func(r *replica.Report)) (string, error) {
	t.Helper()

	var out bytes.Buffer

	r := replica.NewReport(&out)
	check(r)
	assertPublic(t, out.String())

	return out.String(), r.Result()
}
