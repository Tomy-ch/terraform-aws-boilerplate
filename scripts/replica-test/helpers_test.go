package main

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 合成の値。アカウント ID は 111111111111 だけを使う。
const (
	thisRun     = "itsb1a2b3c4d1"
	pastRun     = "itsb1a2b3c4c1"
	ownKey      = "11111111-1111-4111-8111-111111111111"
	otherKey    = "22222222-2222-4222-8222-222222222222"
	pastKey     = "33333333-3333-4333-8333-333333333333"
	residentKey = "44444444-4444-4444-8444-444444444444"
	awsKey      = "55555555-5555-4555-8555-555555555555"
	region      = "ap-northeast-1"
)

var now = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)

const declJSON = `{"usecase":"state-backend","name_prefix":"itsb","run_tag":"tabp:run","usecase_tag":"tabp:usecase",
"present":{"s3-bucket":3,"kms-key":1,"kms-alias":1},
"residue_key":{"state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}}`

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

// fakeAWS は、呼び出しを calls に控え、responses の key（引数の最初の2語と、--key-id があればその値を空白で繋いだもの）
// に当たる応答を返す。当たらない呼び出しはテストを失敗させる。
type fakeAWS struct {
	t         *testing.T
	responses map[string]result
	mu        sync.Mutex
	calls     []string
}

func newFakeAWS(t *testing.T, responses map[string]result) *fakeAWS {
	t.Helper()

	return &fakeAWS{t: t, responses: responses}
}

func (f *fakeAWS) aws(args ...string) ([]byte, error) {
	key := strings.Join(args[:2], " ")

	if i := slices.Index(args, "--key-id"); i >= 0 && i+1 < len(args) {
		key += " " + args[i+1]
	}

	f.mu.Lock()
	f.calls = append(f.calls, strings.Join(args, " "))
	f.mu.Unlock()

	r, ok := f.responses[key]
	if !ok {
		f.t.Errorf("想定しない aws の呼び出し: %s", strings.Join(args, " "))

		return nil, errAWS
	}

	if r.err != nil {
		return nil, r.err
	}

	return []byte(r.out), nil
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

	meta := map[string]any{"KeyId": id, "KeyManager": manager, "KeyState": state}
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

// destroyed は、destroy の直後の宣言どおりの応答: 接頭辞の資源は無く、この run の鍵が30日後に消える削除待ちで、
// 過去の run の鍵が1本、常駐の鍵と AWS 管理の鍵が在る。
func destroyed(t *testing.T) map[string]result {
	t.Helper()

	r := map[string]result{
		"s3api list-buckets": names(t, "Buckets", "Name", "tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"),
		"kms list-aliases":   names(t, "Aliases", "AliasName", "alias/tabp-sandbox-tfstate", "alias/aws/s3"),
		"iam list-roles":     names(t, "Roles", "RoleName", "tabp-sandbox-ci-apply"),
		"kms list-keys":      listKeys(t, ownKey, pastKey, residentKey, awsKey),
	}

	key(t, r, ownKey, "CUSTOMER", "PendingDeletion", now.Add(30*24*time.Hour), replicaTags(thisRun))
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

	for _, s := range []string{"111111111111", ownKey, otherKey, pastKey, residentKey, awsKey, thisRun, pastRun, "itsb", "sandbox", "tfstate", "alias/"} {
		assert.NotContains(t, out, s)
	}
}
