package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"terraform-aws-boilerplate/scripts/lib/replica/replicatest"

	"terraform-aws-boilerplate/scripts/lib/leftover"
	"terraform-aws-boilerplate/scripts/lib/replica"

	"github.com/stretchr/testify/require"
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

const declJSON = `{"usecase":"state-backend","name_prefix":"itsb","project_max_length":16,"fixture_vars":["integration_role_arn","permissions_boundary_arn"],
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

// newSet は、4種類を消す宣言（state-backend）の余剰の集合を組む。aliases は名前から参照先の鍵の ID。
func newSet(buckets, roles []string, aliases map[string]string, keys []string) leftover.Set {
	names := slices.Sorted(maps.Keys(aliases))
	if names == nil {
		names = []string{}
	}

	if aliases == nil {
		aliases = map[string]string{}
	}

	nonNil := func(v []string) []string {
		if v == nil {
			return []string{}
		}

		return v
	}

	return leftover.Set{
		GeneratedAt: now, Region: region,
		Kinds: map[string]string{"s3-bucket": "nuke", "kms-key": "schedule", "kms-alias": "nuke", "iam-role": "nuke"},
		Deletable: map[string][]string{
			"s3-bucket": nonNil(buckets), "iam-role": nonNil(roles), "kms-alias": names, "kms-key": nonNil(keys),
		},
		AliasTargets: aliases, Undeletable: map[string]int{}, Tags: declTags(),
	}
}

func declTags() leftover.Tags {
	return leftover.Tags{RunKey: "tabp:run", RunPrefix: "itsb", RunMaxLength: 16, UsecaseKey: "tabp:usecase", Usecase: "state-backend"}
}

func testDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(declJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

// harness は、偽の aws・terraform・ファイルを持つ deps。宣言は decl.json に置く。
type harness struct {
	d   deps
	aws *replicatest.FakeAWS
	tf  *replicatest.FakeTF
	fs  *replicatest.FakeFS
}

func newHarness(t *testing.T, responses map[string]replicatest.Result, steps ...replicatest.TFStep) *harness {
	t.Helper()

	h := &harness{
		aws: replicatest.NewFakeAWS(t, responses),
		tf:  replicatest.NewFakeTF(t, steps...),
		fs:  replicatest.NewFakeFS(map[string][]byte{"decl.json": []byte(declJSON)}),
	}
	h.d = deps{
		aws: h.aws.Run, terraform: h.tf.Run, now: func() time.Time { return now },
		readFile: h.fs.ReadFile, readDir: h.fs.ReadDir, writeFile: h.fs.WriteFile, mkdirAll: h.fs.MkdirAll, remove: h.fs.Remove,
		lstat:  func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		getenv: func(string) string { return "" },
		sleep:  func(time.Duration) { t.Error("想定しない sleep") },
	}

	return h
}

var provenPath = filepath.Join(work, provenFile)

// fingerprintOf は、宣言 d と run の region で正の対照を起動したときに、作業ディレクトリに残る指紋の file の中身。
func fingerprintOf(d declaration, runRegion string) []byte {
	return []byte((&job{decl: d, o: options{region: runRegion}}).fingerprint() + "\n")
}

func (h *harness) withRecord(t *testing.T, rec replica.Record) *harness {
	t.Helper()

	h.fs.Files[filepath.Join(work, replica.RecordFile)] = []byte(toJSON(t, rec))

	return h
}

func (h *harness) job(t *testing.T, o options, out *bytes.Buffer) *job {
	t.Helper()

	return newJob(o, testDecl(t), h.d, out)
}

func toJSON(t *testing.T, v any) string {
	t.Helper()

	raw, err := json.Marshal(v)
	require.NoError(t, err)

	return string(raw)
}

func names(t *testing.T, list, name string, values ...string) replicatest.Result {
	t.Helper()

	items := []map[string]string{}
	for _, v := range values {
		items = append(items, map[string]string{name: v})
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{list: items})}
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

func listKeys(t *testing.T, ids ...string) replicatest.Result {
	t.Helper()

	return names(t, "Keys", "KeyId", ids...)
}

// destroyed は、destroy の直後の宣言どおりの応答: 接頭辞の資源は無く、この run の2本の鍵が30日後に消える削除待ちで、
// 過去の run の鍵が1本、常駐の鍵と AWS 管理の鍵が在る。
func destroyed(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	r := map[string]replicatest.Result{
		"s3api list-buckets": names(t, "Buckets", "Name", "tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"),
		"kms list-aliases":   names(t, "Aliases", "AliasName", "alias/tabp-sandbox-tfstate", "alias/aws/s3"),
		"iam list-roles":     names(t, "Roles", "RoleName", "tabp-sandbox-ci-apply"),
		"kms list-keys":      listKeys(t, ownKey, outputKey, pastKey, residentKey, awsKey),
	}

	key(t, r, ownKey, "CUSTOMER", "PendingDeletion", now.Add(30*24*time.Hour), replicaTags(thisRun))
	key(t, r, outputKey, "CUSTOMER", "PendingDeletion", now.Add(30*24*time.Hour), replicaTags(thisRun))
	key(t, r, pastKey, "CUSTOMER", "PendingDeletion", now.Add(29*24*time.Hour), replicaTags(pastRun))
	key(t, r, residentKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:bootstrap": "true"})
	key(t, r, awsKey, "AWS", "Enabled", time.Time{}, nil)

	return r
}

// forbidden は、公開の面に出てはならない合成の値。
var forbidden = []string{"111111111111", ownKey, outputKey, mrkKey, otherKey, pastKey, residentKey, awsKey, thisRun, pastRun, eventsRun, eventsPast, "security-sec-guardduty", "itsb", "sandbox", "tfstate", "tfoutput", "alias/", "arn:", "tabp-", "/work", "/repo"}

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

// withCounts は、宣言を counts の種類だけにし、それぞれの名前か鍵を先頭から counts の数に絞る。
func withCounts(t *testing.T, d declaration, counts map[string]int) declaration {
	t.Helper()

	kinds := map[string]replica.KindDecl{}

	for kind, n := range counts {
		kd, ok := d.Kinds[kind]
		require.True(t, ok, kind)
		require.LessOrEqual(t, n, len(kd.Names)+len(kd.Keys), kind)

		if len(kd.Names) > 0 {
			kd.Names = kd.Names[:n]
		} else {
			kd.Keys = kd.Keys[:n]
		}

		kinds[kind] = kd
	}

	d.Kinds = kinds

	return d
}

// withStateKey は、記録の state の鍵を id の鍵に差し替える。
func withStateKey(rec *replica.Record, id string) {
	arn := "arn:aws:kms:ap-northeast-1:111111111111:key/" + id
	rec.Resources["kms-key"][0], rec.Outputs["state_key_arn"], rec.Outputs["state_key_id"] = arn, arn, id
}

// testSteps は、テストの宣言の段の一覧（実物の state-backend と同じ10段）。
var testSteps = []string{
	"apply", "present", "drift", "backend-write", "e2e", "deny", "destroy-not-empty", "empty-versions", "destroy-clean", "residue",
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

// parentsOf は、親の名前だけを持つ（id を持たない）子の列。
func parentsOf(names ...string) []child {
	out := make([]child, 0, len(names))
	for _, n := range names {
		out = append(out, child{parent: n})
	}

	return out
}
