package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/stretchr/testify/assert"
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

// result は、偽の aws の1回の応答。err が nil でなければ out を返さない。
type result struct {
	out string
	err error
}

// fakeAWS は、呼び出しを calls に控え、responses の key（引数の最初の2語と、keyFlags の値を出てくる順に空白で
// 繋いだもの）に当たる応答を返す。queue に同じ key の応答の列があれば、そちらを先頭から返す。当たらない呼び出しは
// テストを失敗させる。
type fakeAWS struct {
	t         *testing.T
	responses map[string]result
	queue     map[string][]result
	mu        sync.Mutex
	calls     []string
}

// keyFlags は、fakeAWS の key に値を入れる flag。
var keyFlags = []string{"--key-id", "--bucket", "--key", "--version-id", "--prefix", "--endpoint-url", "--role-name"}

func newFakeAWS(t *testing.T, responses map[string]result) *fakeAWS {
	t.Helper()

	if responses == nil {
		responses = map[string]result{}
	}

	return &fakeAWS{t: t, responses: responses, queue: map[string][]result{}}
}

func (f *fakeAWS) aws(args ...string) ([]byte, error) {
	parts := slices.Clone(args[:2])

	for i := 2; i+1 < len(args); i++ {
		if slices.Contains(keyFlags, args[i]) {
			parts = append(parts, args[i+1])
		}
	}

	key := strings.Join(parts, " ")

	f.mu.Lock()
	f.calls = append(f.calls, strings.Join(args, " "))

	r, ok := f.responses[key]
	if q := f.queue[key]; len(q) > 0 {
		r, ok, f.queue[key] = q[0], true, q[1:]
	}
	f.mu.Unlock()

	if !ok {
		f.t.Errorf("想定しない aws の呼び出し: %s", strings.Join(args, " "))

		return nil, errAWS
	}

	var ae *awsError
	if errors.As(r.err, &ae) {
		return nil, &awsError{call: strings.Join(args[:2], " "), fields: ae.fields}
	}

	if r.err != nil {
		return nil, r.err
	}

	return []byte(r.out), nil
}

// cliFailure は、aws CLI が stderr に stderr を書いて失敗したときの応答。call は fakeAWS が hostAWS と同じく呼び出しの
// 最初の2語で埋める。
func cliFailure(stderr string) result {
	fields, _ := publicdiag.CLI(stderr)

	return result{err: &awsError{fields: fields}}
}

// explicitDenyStderr は、operation が action の明示の Deny（policy の種類は kind）で拒まれた aws CLI の stderr。
func explicitDenyStderr(code, operation, action, kind string) string {
	return "\nAn error occurred (" + code + ") when calling the " + operation + " operation: User: arn:aws:sts::111111111111:assumed-role/" +
		"tabp-sandbox-ci-integration/x is not authorized to perform: " + action + " on resource: \"arn:aws:s3:::tabp-x\" with an explicit deny in " +
		"a " + kind + " policy\n"
}

// fakeTF は、terraform の起動を steps の順に受け、dir・TF_DATA_DIR・引数列が一致することを確かめて応答する。
type fakeTF struct {
	t     *testing.T
	mu    sync.Mutex
	steps []tfStep
	n     int
}

type tfStep struct {
	dir, dataDir string
	args         []string
	out          string
	code         int
	err          error
}

func (f *fakeTF) terraform(dir, dataDir string, args ...string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.n >= len(f.steps) {
		f.t.Errorf("想定しない terraform の起動: %s", strings.Join(args, " "))

		return nil, 0, errTerraform
	}

	s := f.steps[f.n]
	f.n++

	assert.Equal(f.t, s.dir, dir)
	assert.Equal(f.t, s.dataDir, dataDir)
	assert.Equal(f.t, s.args, args)

	return []byte(s.out), s.code, s.err
}

// fakeFS は、readFile・writeFile・mkdirAll を map で持つ。failRead・failWrite の path と failMkdir は失敗させる。
type fakeFS struct {
	mu         sync.Mutex
	files      map[string][]byte
	perms      map[string]os.FileMode
	failRead   map[string]bool
	failWrite  map[string]bool
	failMkdir  bool
	failRemove bool
	dirs       []string
}

func (f *fakeFS) readFile(path string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.failRead[path] {
		return nil, os.ErrPermission
	}

	b, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}

	return b, nil
}

// readDir は、files のうち path の直下に在るものを名前の順に返す。1つも無ければ os.ErrNotExist にする。
func (f *fakeFS) readDir(path string) ([]os.DirEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.failRead[path] {
		return nil, os.ErrPermission
	}

	var entries []os.DirEntry

	for p := range f.files {
		if filepath.Dir(p) == path {
			entries = append(entries, fakeDirEntry(filepath.Base(p)))
		}
	}

	if len(entries) == 0 {
		return nil, os.ErrNotExist
	}

	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })

	return entries, nil
}

// fakeDirEntry は、名前だけを持つ通常のファイルの os.DirEntry。
type fakeDirEntry string

func (e fakeDirEntry) Name() string             { return string(e) }
func (fakeDirEntry) IsDir() bool                { return false }
func (fakeDirEntry) Type() os.FileMode          { return 0 }
func (fakeDirEntry) Info() (os.FileInfo, error) { return nil, os.ErrNotExist }

func (f *fakeFS) writeFile(path string, data []byte, perm os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.failWrite[path] {
		return os.ErrPermission
	}

	f.files[path] = data
	f.perms[path] = perm

	return nil
}

func (f *fakeFS) remove(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.failRemove {
		return os.ErrPermission
	}

	if _, ok := f.files[path]; !ok {
		return os.ErrNotExist
	}

	delete(f.files, path)

	return nil
}

func (f *fakeFS) mkdirAll(path string, _ os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.failMkdir {
		return os.ErrPermission
	}

	f.dirs = append(f.dirs, path)

	return nil
}

// harness は、偽の aws・terraform・ファイルを持つ deps。宣言は decl.json に置く。
type harness struct {
	d   deps
	aws *fakeAWS
	tf  *fakeTF
	fs  *fakeFS
}

func newHarness(t *testing.T, responses map[string]result, steps ...tfStep) *harness {
	t.Helper()

	h := &harness{
		aws: newFakeAWS(t, responses),
		tf:  &fakeTF{t: t, steps: steps},
		fs:  &fakeFS{files: map[string][]byte{"decl.json": []byte(declJSON)}, perms: map[string]os.FileMode{}, failRead: map[string]bool{}, failWrite: map[string]bool{}},
	}
	h.d = deps{
		aws: h.aws.aws, terraform: h.tf.terraform, now: func() time.Time { return now },
		readFile: h.fs.readFile, readDir: h.fs.readDir, writeFile: h.fs.writeFile, mkdirAll: h.fs.mkdirAll, remove: h.fs.remove,
		lstat:  func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		getenv: func(string) string { return "" },
		sleep:  func(time.Duration) { t.Error("想定しない sleep") },
	}

	t.Cleanup(func() { assert.Equal(t, len(h.tf.steps), h.tf.n, "terraform の起動の数") })

	return h
}

func (h *harness) withRecord(t *testing.T, rec record) *harness {
	t.Helper()

	h.fs.files[filepath.Join(work, recordFile)] = []byte(toJSON(t, rec))

	return h
}

func (h *harness) job(t *testing.T, o options, out *bytes.Buffer) *job {
	t.Helper()

	return &job{o: o, decl: testDecl(t), d: h.d, r: &report{out: out}}
}

func toJSON(t *testing.T, v any) string {
	t.Helper()

	raw, err := json.Marshal(v)
	require.NoError(t, err)

	return string(raw)
}

func names(t *testing.T, list, name string, values ...string) result {
	t.Helper()

	items := []map[string]string{}
	for _, v := range values {
		items = append(items, map[string]string{name: v})
	}

	return result{out: toJSON(t, map[string]any{list: items})}
}

// key は、1本の鍵の describe-key と list-resource-tags の応答を responses へ足す。deletion が零値なら DeletionDate を
// 持たない。
func key(t *testing.T, responses map[string]result, id, manager, state string, deletion time.Time, tags map[string]string) {
	t.Helper()

	meta := map[string]any{"KeyId": id, "KeyManager": manager, "KeyState": state, "MultiRegion": false}
	if !deletion.IsZero() {
		meta["DeletionDate"] = deletion.Format(time.RFC3339)
	}

	responses["kms describe-key "+id] = result{out: toJSON(t, map[string]any{"KeyMetadata": meta})}

	list := []map[string]string{}
	for k, v := range tags {
		list = append(list, map[string]string{"TagKey": k, "TagValue": v})
	}

	responses["kms list-resource-tags "+id] = result{out: toJSON(t, map[string]any{"Tags": list})}
}

func replicaTags(run string) map[string]string {
	return map[string]string{"tabp:run": run, "tabp:usecase": "state-backend"}
}

func listKeys(t *testing.T, ids ...string) result {
	t.Helper()

	return names(t, "Keys", "KeyId", ids...)
}

// destroyed は、destroy の直後の宣言どおりの応答: 接頭辞の資源は無く、この run の2本の鍵が30日後に消える削除待ちで、
// 過去の run の鍵が1本、常駐の鍵と AWS 管理の鍵が在る。
func destroyed(t *testing.T) map[string]result {
	t.Helper()

	r := map[string]result{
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

// assertPublic は、出力の診断の行が許可の文法に当たり、出力のどこにも資源の名前・鍵 ID・run の値・アカウント ID が
// 無いことを確かめる。
func assertPublic(t *testing.T, out string) {
	t.Helper()

	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		if strings.HasPrefix(line, publicdiag.Prefix) {
			assert.True(t, publicdiag.Valid(line), line)
		}
	}

	for _, s := range []string{"111111111111", ownKey, outputKey, mrkKey, otherKey, pastKey, residentKey, awsKey, thisRun, pastRun, "itsb", "sandbox", "tfstate", "tfoutput", "alias/", "arn:", "tabp-", "/work", "/repo"} {
		assert.NotContains(t, out, s)
	}
}

// testRecord は、宣言の順（Bucket は state・plan・apply、role は plan・apply-identity・unlock-identity・unlock）の記録。
func testRecord() record {
	stateAlias, outputAlias := "alias/"+thisRun+"-sandbox-tfstate", "alias/"+thisRun+"-sandbox-tfoutput"

	return record{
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
func withStateKey(rec *record, id string) {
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
