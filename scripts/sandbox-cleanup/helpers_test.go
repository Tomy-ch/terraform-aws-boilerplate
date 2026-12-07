package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	region     = "ap-northeast-1"
	profile    = "tabp-sandbox-ci-cleanup"
	project    = "tabp"
	sandbox    = "111111111111"
	management = "999999999999"
	security   = "222222222222"
	logArchive = "333333333333"
	prd        = "444444444444"
	callerARN  = "arn:aws:sts::" + sandbox + ":assumed-role/" + profile + "/run"
	alias      = project + "-sandbox-" + sandbox
	nukeBin    = "aws-nuke"

	bucket      = "itsb1a2b3c4d1-sandbox-tfstate-" + sandbox + "-" + region + "-an"
	bucket2     = "itsb1a2b3c4d1-sandbox-tfplan-" + sandbox + "-" + region + "-an"
	resBucket   = "tabp-sandbox-tfstate-" + sandbox + "-" + region + "-an"
	role        = "itsb1a2b3c4d1-sandbox-ci-plan"
	resRole     = "tabp-sandbox-ci-cleanup"
	aliasName   = "alias/itsb1a2b3c4d1-sandbox-tfstate"
	resAlias    = "alias/tabp-sandbox-tfstate"
	awsAlias    = "alias/aws/s3"
	keyID       = "11111111-1111-4111-8111-111111111111"
	otherKeyID  = "22222222-2222-4222-8222-222222222222"
	accountIDs  = `{"sandbox":"` + sandbox + `","security":"` + security + `","log-archive":"` + logArchive + `","prd":"` + prd + `"}`
	paramName   = "arn:aws:ssm:" + region + ":" + management + ":parameter/" + project + accountIDsParameter
	describeOrg = `{"Organization":{"MasterAccountId":"` + management + `"}}`
)

var now = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

// identifiers は、公開の出力に現れてはならない値。
var identifiers = []string{sandbox, management, security, alias, bucket, bucket2, resBucket, role, resRole, aliasName, resAlias, profile, keyID, otherKeyID}

// result は、偽の aws の1回の応答。err が nil でなければ out を返さない。
type result struct {
	out string
	err error
}

// fakeAWS は、呼び出しを calls に控え、responses の key（引数の最初の2語。--key-id があれば、その値を空白で繋いだ key を
// 先に引く）に当たる応答を返す。当たらない呼び出しはテストを失敗させる。
type fakeAWS struct {
	t         *testing.T
	responses map[string]result
	mu        sync.Mutex
	calls     []string
}

func (f *fakeAWS) aws(args ...string) ([]byte, error) {
	key := strings.Join(args[:2], " ")

	f.mu.Lock()
	f.calls = append(f.calls, strings.Join(args, " "))

	r, ok := f.responses[key]
	if i := slices.Index(args, "--key-id"); i >= 0 && i+1 < len(args) {
		if kr, kok := f.responses[key+" "+args[i+1]]; kok {
			r, ok = kr, true
		}
	}
	f.mu.Unlock()

	if !ok {
		f.t.Errorf("想定しない aws の呼び出し: %s", strings.Join(args, " "))

		return nil, errAWS
	}

	if r.err != nil {
		return nil, r.err
	}

	return []byte(r.out), nil
}

func guardResponses() map[string]result {
	return map[string]result{
		"sts get-caller-identity":             {out: `{"Account":"` + sandbox + `","Arn":"` + callerARN + `","UserId":"AROAEXAMPLE:run"}`},
		"organizations describe-organization": {out: describeOrg},
		"ssm get-parameter":                   {out: `{"Parameter":{"Name":"x","Value":` + quote(accountIDs) + `}}`},
		"iam list-account-aliases":            {out: `{"AccountAliases":["` + alias + `"]}`},
		"kms list-aliases":                    aliasList([2]string{resAlias, otherKeyID}, [2]string{aliasName, keyID}, [2]string{awsAlias, ""}),
	}
}

func jsonUnmarshal(s string, v any) error {
	return json.Unmarshal([]byte(s), v)
}

func quote(s string) string {
	raw, _ := json.Marshal(s)

	return string(raw)
}

// fakeNuke は、起動の引数を控え、out を返す。err があれば起動できなかったことにする。
type fakeNuke struct {
	mu    sync.Mutex
	calls [][]string
	out   nukeResult
	err   error
	// config は、起動の時点の設定のファイルの中身。
	config []byte
}

func (f *fakeNuke) nuke(bin string, args ...string) (nukeResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, append([]string{bin}, args...))

	if i := slices.Index(args, "--config"); i >= 0 && i+1 < len(args) {
		f.config, _ = os.ReadFile(args[i+1])
	}

	if f.err != nil {
		return nukeResult{}, f.err
	}

	return f.out, nil
}

// testDeps は、作業ディレクトリを t.TempDir() に置き、ファイルの操作は実物、aws と aws-nuke は偽物の deps を返す。
func testDeps(t *testing.T, responses map[string]result) (deps, *fakeAWS, *fakeNuke, string) {
	t.Helper()

	fa := &fakeAWS{t: t, responses: responses}
	fn := &fakeNuke{}

	return deps{
		aws: fa.aws, nuke: fn.nuke, now: func() time.Time { return now },
		readFile: os.ReadFile, readDir: os.ReadDir, writeFile: os.WriteFile, mkdirAll: os.MkdirAll, remove: os.Remove,
		getenv: func(string) string { return "" }, environ: func() []string { return nil },
	}, fa, fn, t.TempDir()
}

func guardArgs(work string) []string {
	return []string{"guard", "-region", region, "-profile", profile, "-work", work, "-project", project, "-expected-account", sandbox}
}

func nukeCLIArgs(work string) []string {
	return []string{"nuke", "-mode", modeDryRun, "-profile", profile, "-work", work, "-aws-nuke", nukeBin}
}

func removeCLIArgs(work string) []string {
	return []string{"nuke", "-mode", modeRemove, "-profile", profile, "-work", work, "-aws-nuke", nukeBin}
}

func scheduleCLIArgs(work string) []string {
	return []string{"schedule-keys", "-profile", profile, "-work", work}
}

// validGuard は、guard が書く形の確認の記録。
func validGuard() guardRecord {
	return guardRecord{
		Region: region, Profile: profile, Project: project, Account: sandbox,
		Blocklist:       []string{security, logArchive, prd, management},
		BlocklistTerms:  []string{"log-archive", "prd", "security"},
		LeftoversSHA256: setDigest(validSet()),
		CheckedAt:       now.Add(-time.Minute),
	}
}

func writeGuard(t *testing.T, work string, g guardRecord) {
	t.Helper()

	slices.Sort(g.Blocklist)

	raw, err := json.Marshal(g)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(work, guardFile), raw, 0o600))
}

func setKinds() map[string]string {
	return map[string]string{"s3-bucket": "nuke", "kms-key": "schedule", "kms-alias": "nuke", "iam-role": "nuke"}
}

func validSet() leftover.Set {
	return leftover.Set{
		GeneratedAt: now.Add(-time.Minute), Region: region, Kinds: setKinds(),
		Deletable: map[string][]string{
			"s3-bucket": {bucket, bucket2}, "iam-role": {role}, "kms-alias": {aliasName}, "kms-key": {keyID},
		},
		AliasTargets: map[string]string{aliasName: keyID}, Undeletable: map[string]int{}, Tags: setTags(),
	}
}

func setTags() leftover.Tags {
	return leftover.Tags{RunKey: "tabp:run", RunPrefix: "itsb", RunMaxLength: 16, UsecaseKey: "tabp:usecase", Usecase: "state-backend"}
}

func emptySet() leftover.Set {
	return leftover.Set{
		GeneratedAt: now.Add(-time.Minute), Region: region, Kinds: setKinds(),
		Deletable:    map[string][]string{"s3-bucket": {}, "iam-role": {}, "kms-alias": {}, "kms-key": {}},
		AliasTargets: map[string]string{}, Undeletable: map[string]int{}, Tags: setTags(),
	}
}

// setDigest は、照合が s を書いた作業ファイルのバイト列の SHA-256（16進）。
func setDigest(s leftover.Set) string {
	raw, err := leftover.Marshal(s)
	if err != nil {
		panic(err)
	}

	sum := sha256.Sum256(raw)

	return hex.EncodeToString(sum[:])
}

// writeLeftovers は、照合が書き終えた作業ファイルと、その結果（results/leftovers の 0）を置き、ファイルの SHA-256 を返す。
func writeLeftovers(t *testing.T, work string, s leftover.Set) string {
	t.Helper()

	raw, err := leftover.Marshal(s)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(work, leftover.File), raw, 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(work, resultsDir), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, leftover.Step), []byte("0\n"), 0o600))

	return setDigest(s)
}

// aliasList は、kms list-aliases の応答。pairs は名前と参照先の組。
func aliasList(pairs ...[2]string) result {
	items := make([]map[string]string, 0, len(pairs))
	for _, p := range pairs {
		items = append(items, map[string]string{"AliasName": p[0], "TargetKeyId": p[1]})
	}

	raw, _ := json.Marshal(map[string]any{"Aliases": items})

	return result{out: string(raw)}
}

func item(typ, owner, name, state string) string {
	msg := msgWouldRemove
	code := 0

	if state == "filtered" {
		msg, code = "filtered: filtered by config", 7
	}

	// aws-nuke v3.69.1 の S3Bucket の行は name が "s3://<名前>"、prop:Name が名前だけ。
	display := name
	if typ == "S3Bucket" && name != "" {
		display = "s3://" + name
	}

	raw, _ := json.Marshal(map[string]any{
		"level": "info", "msg": msg, "name": display, "owner": owner, "prop:Name": name, "prop:CreationDate": "2026-12-01T00:00:00Z",
		"state": state, "state_code": code, "time": "2026-12-06T00:00:00Z", "type": typ,
	})

	return string(raw)
}

func info(msg string, extra map[string]any) string {
	m := map[string]any{"level": "info", "msg": msg, "time": "2026-12-06T00:00:00Z"}
	for k, v := range extra {
		m[k] = v
	}

	raw, _ := json.Marshal(m)

	return string(raw)
}

func logLine(level, msg string, extra map[string]any) string {
	m := map[string]any{"level": level, "msg": msg, "time": "2026-12-06T00:00:00Z"}
	for k, v := range extra {
		m[k] = v
	}

	raw, _ := json.Marshal(m)

	return string(raw)
}

// residents は、sandbox に常に在る、残すべき資源の行。常駐の Bucket の行は出ない —— 掃除の role は常駐の Bucket の
// GetBucketTagging を拒まれ、aws-nuke はその Bucket を log を出さずに一覧から落とす（aws-nuke v3.69.1 の
// resources/s3-bucket.go:84-92）。
func residents() []string {
	return []string{
		item("IAMRole", globalRegion, resRole, "filtered"),
		item("KMSAlias", region, resAlias, "filtered"),
		item("KMSAlias", region, awsAlias, "filtered"),
	}
}

// residentLockDeny は、aws-nuke が常駐の Bucket を列挙して GetObjectLockConfiguration を拒まれた警告の行。その Bucket は
// 続く GetBucketTagging の拒否で黙って一覧から落ちる。
func residentLockDeny() string {
	return logLine("warning", "unknown failure during get object lock configuration", map[string]any{
		"error": "operation error S3: GetObjectLockConfiguration, https response error StatusCode: 403, RequestID: X, HostID: Y, api error AccessDenied: User: x is not authorized to perform: s3:GetBucketObjectLockConfiguration on resource: \"arn:aws:s3:::y\" with an explicit deny in an identity-based policy",
	})
}

// residentScan は、常駐の資源の列挙が出す行の全体 —— 残すべき資源の行と、常駐の Bucket の GetObjectLockConfiguration の拒否の行。
func residentScan() []string {
	return append(residents(), residentLockDeny())
}

// residentCount は、削除の段の Removal requested と Nuke complete の skipped に数えられる、残すべき資源の行の数。
func residentCount() int {
	return len(residents())
}

// removals は、validSet の消してよい識別子をすべて消すとした行。
func removals() []string {
	return []string{
		item("S3Bucket", region, bucket, "new"),
		item("S3Bucket", region, bucket2, "new"),
		item("IAMRole", globalRegion, role, "new"),
		item("KMSAlias", region, aliasName, "new"),
	}
}

// dryRun は、items（資源の行と、ほかの行）を持つ、aws-nuke の dry-run の出力の全体。件数の行と終わりの行は items から数える。
func dryRun(items ...string) string {
	removes, filtered := 0, 0

	for _, l := range items {
		switch {
		case strings.Contains(l, `"state":"new"`):
			removes++
		case strings.Contains(l, `"state":`):
			filtered++
		}
	}

	end := msgDryRun
	if removes == 0 {
		end = msgNone
	}

	lines := []string{
		info("aws-nuke - v3.69.1 - 0123abc", nil),
		info("no-prompt flag set, continuing without prompting user", nil),
		info("waiting 3s before continuing", nil),
		info("starting scan for resources", nil),
	}
	lines = append(lines, items...)
	lines = append(lines,
		info("Scan complete: x", map[string]any{"total": removes + filtered, "nukeable": removes, "filtered": filtered}),
		info(end, nil),
	)

	return strings.Join(lines, "\n") + "\n"
}

func okRun() string {
	return dryRun(append(residents(), removals()...)...)
}

// assertPublic は、出力の診断の行が許可の文法に当たり、どの行も識別子を含まないことを確かめる。
func assertPublic(t *testing.T, out string) {
	t.Helper()

	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasPrefix(line, publicdiag.Prefix) {
			assert.True(t, publicdiag.Valid(line), line)
		}
	}

	for _, id := range identifiers {
		assert.NotContains(t, out, id)
	}

	assert.False(t, regexp.MustCompile(`[0-9]{12}`).MatchString(out), out)
}

func readResult(t *testing.T, work, step string) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join(work, resultsDir, step))
	require.NoError(t, err)

	return strings.TrimSpace(string(raw))
}

func failingWrite(suffix string) func(string, []byte, os.FileMode) error {
	return func(path string, raw []byte, perm os.FileMode) error {
		if strings.HasSuffix(path, suffix) {
			return errors.New("書けない")
		}

		return os.WriteFile(path, raw, perm)
	}
}

// stateItem は、削除の段の資源の1行。state は removeStates の状態。
func stateItem(typ, owner, name, state string) string {
	codes := map[string]int{"pending": 3, "waiting": 5, "failed": 6, "finished": 8}

	display := name
	if typ == "S3Bucket" {
		display = "s3://" + name
	}

	raw, _ := json.Marshal(map[string]any{
		"level": "info", "msg": removeStates[state], "name": display, "owner": owner, "prop:Name": name,
		"state": state, "state_code": codes[state], "time": "2026-12-06T00:00:00Z", "type": typ,
	})

	return string(raw)
}

// removalPhase は、removals の資源をそれぞれ state の順に進める削除の段の行。各周の後に Removal requested の行を置く。
func removalPhase(states ...string) []string {
	targets := [][3]string{
		{"S3Bucket", region, bucket}, {"S3Bucket", region, bucket2}, {"IAMRole", globalRegion, role}, {"KMSAlias", region, aliasName},
	}

	var lines []string

	for _, state := range states {
		for _, t := range targets {
			lines = append(lines, stateItem(t[0], t[1], t[2], state))
		}

		lines = append(lines, requestedLine(roundCounts(state, len(targets))))
	}

	return lines
}

// roundCounts は、n 個の資源がどれも state の周の、Removal requested の waiting・failed・finished。
func roundCounts(state string, n int) (int, int, int) {
	switch state {
	case "failed":
		return 0, n, 0
	case "finished":
		return 0, 0, n
	default:
		return n, 0, 0
	}
}

// requestedLine は、残した資源が residentCount の、削除の1周の Removal requested の行。
func requestedLine(waiting, failed, finished int) string {
	return info("Removal requested: x\n\n", map[string]any{"waiting": waiting, "failed": failed, "skipped": residentCount(), "finished": finished})
}

// removeRun は、scan の資源の行と、削除の段の行と、終わりの行を持つ、aws-nuke の削除の mode の出力の全体。消すとした行が
// 無ければ、削除の段の前の終わりの行（No resource to delete.）で終える。
func removeRun(scan, phase, end []string) string {
	removes, filtered := 0, 0

	for _, l := range scan {
		switch {
		case strings.Contains(l, `"state":"new"`):
			removes++
		case strings.Contains(l, `"state":`):
			filtered++
		}
	}

	prompt := []string{info("no-prompt flag set, continuing without prompting user", nil), info("waiting 3s before continuing", nil)}

	lines := append([]string{info("aws-nuke - v3.69.1 - 0123abc", nil)}, prompt...)
	lines = append(lines, info("starting scan for resources", nil))
	lines = append(lines, scan...)
	lines = append(lines, info("Scan complete: x", map[string]any{"total": removes + filtered, "nukeable": removes, "filtered": filtered}))

	if removes == 0 {
		lines = append(lines, info(msgNone, nil))
	} else {
		lines = append(lines, prompt...)
		lines = append(lines, phase...)
		lines = append(lines, end...)
	}

	return strings.Join(lines, "\n") + "\n"
}

func completeLine(failed, skipped, finished int) string {
	return info("Nuke complete: x\n", map[string]any{"failed": failed, "skipped": skipped, "finished": finished})
}

// removedRun は、validSet の消してよい識別子をすべて消した、削除の mode の出力の全体。
func removedRun() string {
	return removeRun(append(residentScan(), removals()...), removalPhase("pending", "waiting", "finished"), []string{completeLine(0, residentCount(), 4)})
}

// failedRun は、role だけが reason で消せず、ほかは消えた、削除の mode の出力の全体。
func failedRun(reason string) string {
	phase := []string{
		stateItem("S3Bucket", region, bucket, "pending"), stateItem("S3Bucket", region, bucket2, "pending"),
		stateItem("IAMRole", globalRegion, role, "failed"), stateItem("KMSAlias", region, aliasName, "pending"),
		requestedLine(3, 1, 0),
		stateItem("S3Bucket", region, bucket, "finished"), stateItem("S3Bucket", region, bucket2, "finished"),
		stateItem("IAMRole", globalRegion, role, "failed"), stateItem("KMSAlias", region, aliasName, "finished"),
		requestedLine(0, 1, 3),
	}
	end := []string{
		logLine("error", msgFailedMarker, nil),
		stateItem("IAMRole", globalRegion, role, "failed"),
		logLine("error", reason, nil),
		logLine("fatal", "failed", nil),
	}

	return removeRun(append(residentScan(), removals()...), phase, end)
}
