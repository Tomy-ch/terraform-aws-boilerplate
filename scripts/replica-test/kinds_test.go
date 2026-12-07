package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// declWith は、テストの宣言の old を1か所だけ replacement に置き換えた宣言を読む。
func declWith(t *testing.T, old, replacement string) declaration {
	t.Helper()
	require.Equal(t, 1, strings.Count(declJSON, old), old)

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(strings.Replace(declJSON, old, replacement, 1)), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

// roleNotDeleted は、role の消し方を none にした宣言。
func roleNotDeleted(t *testing.T) declaration {
	t.Helper()

	return declWith(t, `{"name":"sandbox-ci-unlock"}],"delete":"nuke"}`, `{"name":"sandbox-ci-unlock"}],"delete":"none"}`)
}

func Test_inventory_named(t *testing.T) {
	t.Parallel()

	t.Run("名前で見分ける種類の欄を指し、書き込める", func(t *testing.T) {
		t.Parallel()

		var inv inventory

		*inv.named("s3-bucket") = []string{"b"}
		*inv.named("kms-alias") = []string{"a"}
		*inv.named("iam-role") = []string{"r"}

		assert.Equal(t, inventory{buckets: []string{"b"}, aliases: []string{"a"}, roles: []string{"r"}}, inv)
	})

	t.Run("鍵と、表に無い種類は nil", func(t *testing.T) {
		t.Parallel()

		var inv inventory

		assert.Nil(t, inv.named("kms-key"))
		assert.Nil(t, inv.named("ecr-repository"))
	})
}

func Test_inventory_names(t *testing.T) {
	t.Parallel()

	inv := inventory{buckets: []string{"b"}, aliases: []string{"a"}, roles: []string{"r"}}

	assert.Equal(t, []string{"b"}, inv.names("s3-bucket"))
	assert.Equal(t, []string{"a"}, inv.names("kms-alias"))
	assert.Equal(t, []string{"r"}, inv.names("iam-role"))
	assert.Nil(t, inv.names("kms-key"))
	assert.Nil(t, inventory{}.names("s3-bucket"))
}

func Test_namedLabels(t *testing.T) {
	t.Parallel()

	t.Run("宣言した名前で見分ける種類の呼び名を、列挙する順で返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"Bucket", "alias", "role"}, namedLabels(testDecl(t)))
	})

	t.Run("宣言に無い種類の呼び名を返さない", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"alias"}, namedLabels(withCounts(t, testDecl(t), map[string]int{"kms-alias": 2, "kms-key": 2})))
		assert.Empty(t, namedLabels(withCounts(t, testDecl(t), map[string]int{"kms-key": 2})))
	})
}

func Test_stepLine(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		content *string
		code    int
		line    string
	}{
		"0":     {new("0\n"), 0, "✅ apply: 0\n"},
		"1":     {new("1\n"), 1, "❌ apply: 1\n"},
		"2":     {new("2\n"), 2, "❌ apply: 2\n"},
		"3":     {new("3\n"), 2, "❌ apply: 2\n"},
		"負の数":   {new("-1\n"), 2, "❌ apply: 2\n"},
		"数でない":  {new("x\n"), 2, "❌ apply: 2\n"},
		"空":     {new(""), 2, "❌ apply: 2\n"},
		"結果が無い": {nil, 2, "❌ apply: 結果が無い（2 と読む）\n"},
	} {
		t.Run("結果が"+name+"の段", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			if c.content != nil {
				h.fs.files[resultPath("apply")] = []byte(*c.content)
			}

			var out bytes.Buffer

			assert.Equal(t, c.code, stepLine(h.d, work, "apply", &out))
			assert.Equal(t, c.line, out.String())
		})
	}
}

func Test_verdictWithoutDeclaration(t *testing.T) {
	t.Parallel()

	t.Run("置き場の結果の行をすべて出して errUndecided", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.files[resultPath("apply")] = []byte("0\n")
		h.fs.files[resultPath("probe-x")] = []byte("1\n")

		var out bytes.Buffer

		require.ErrorIs(t, verdictWithoutDeclaration(h.d, work, &out), errUndecided)
		assert.Contains(t, out.String(), "✅ apply: 0\n")
		assert.Contains(t, out.String(), "❌ probe-x: 1\n")
	})

	t.Run("どの段も 0 でも errUndecided", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")

		require.ErrorIs(t, verdictWithoutDeclaration(h.d, work, &bytes.Buffer{}), errUndecided)
	})

	t.Run("置き場を読めなければ、そのことを出して errUndecided", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		require.ErrorIs(t, verdictWithoutDeclaration(newHarness(t, nil).d, work, &out), errUndecided)
		assert.Contains(t, out.String(), "❌ 段の結果の置き場を読めない（2 と読む）\n")
	})
}

// 消し方が none の種類は、列挙して数えるが、消す側の一覧にも aws-nuke の型にも入らない。「残るが消さない」を「見なかった」に
// しない（残る間は照合と削除の後の照合が赤にする）。
func Test_classify_notDeleted(t *testing.T) {
	t.Parallel()

	role := pastRun + "-sandbox-ci-plan"

	t.Run("消し方が none の role は、形に当たっても消さない余剰に数える", func(t *testing.T) {
		t.Parallel()

		set, kept := classify(roleNotDeleted(t), inventory{roles: []string{role}}, nil, region, now)

		assert.Equal(t, map[string]int{"iam-role": 1}, set.Undeletable)
		assert.Equal(t, []held{{Resource: "iam-role", ID: role, Reason: heldNoDelete}}, kept)
		assert.Equal(t, "none", set.Kinds["iam-role"])
		assert.NotContains(t, set.Deletable, "iam-role")
		assert.Nil(t, set.IDs("iam-role"))

		_, err := leftover.Marshal(set)
		require.NoError(t, err, "作業ファイルの形に当たる")
	})

	t.Run("消し方が none の鍵は、削除待ちでなければ消さない余剰に数え、削除待ちは期待残存のまま", func(t *testing.T) {
		t.Parallel()

		d := declWith(t, `"id_output":"output_key_id"}],"delete":"schedule"}`, `"id_output":"output_key_id"}],"delete":"none"}`)
		inv := inventory{keys: []replicaKey{
			{id: otherKey, run: pastRun, state: "Enabled"},
			{id: pastKey, run: pastRun, state: "PendingDeletion", deletion: now.Add(time.Hour)},
		}}

		set, kept := classify(d, inv, nil, region, now)

		assert.Equal(t, []held{{Resource: "kms-key", ID: otherKey, State: "Enabled", Reason: heldNoDelete}}, kept)
		assert.NotContains(t, set.Deletable, "kms-key")
		assert.Equal(t, map[string]int{"kms-key": 1}, set.Undeletable)
	})

	t.Run("消し方が none の alias は、参照先が複製の鍵でも消さない", func(t *testing.T) {
		t.Parallel()

		d := declWith(t, `"output":"output_key_alias_name"}],"delete":"nuke"}`, `"output":"output_key_alias_name"}],"delete":"none"}`)
		alias := "alias/" + pastRun + "-sandbox-tfstate"
		inv := inventory{keys: []replicaKey{{id: otherKey, run: pastRun, state: "Enabled"}}}

		set, kept := classify(d, inv, map[string]string{alias: otherKey}, region, now)

		assert.Contains(t, kept, held{Resource: "kms-alias", ID: alias, Reason: heldNoDelete})
		assert.NotContains(t, set.Deletable, "kms-alias")
		assert.Empty(t, set.AliasTargets)
		assert.Equal(t, []string{otherKey}, set.IDs("kms-key"))
	})

	t.Run("leftovers は、消さない種類も列挙し、残っていれば1で、作業ファイルの消す側に入れない", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		r["iam list-roles"] = names(t, "Roles", "RoleName", "tabp-sandbox-ci-apply", role)
		h := newHarness(t, r)
		h.fs.files["decl.json"] = []byte(strings.Replace(declJSON, `{"name":"sandbox-ci-unlock"}],"delete":"nuke"}`, `{"name":"sandbox-ci-unlock"}],"delete":"none"}`, 1))

		var out bytes.Buffer

		assert.Equal(t, 1, execute([]string{"leftovers", "-decl", "decl.json", "-region", region, "-work", work}, &out, h.d))
		assert.Contains(t, out.String(), "✅ 消してよい余剰\n診断: kind=residue; resource=iam-role; count=0\n")
		assert.Contains(t, out.String(), "❌ 余剰: 所有の根拠を確かめられないか、消せない状態の資源が残っている（人が確かめる）\n診断: kind=residue; resource=iam-role; count=1\n")
		assert.Contains(t, strings.Join(h.aws.calls, "\n"), "iam list-roles")

		set, err := leftover.Parse(h.fs.files[filepath.Join(work, leftover.File)])
		require.NoError(t, err)
		assert.NotContains(t, set.Deletable, "iam-role")
		assert.Equal(t, 1, set.Undeletable["iam-role"])
	})

	t.Run("postcheck は、消さない種類が残る間は NG", func(t *testing.T) {
		t.Parallel()

		d := roleNotDeleted(t)
		pre, _ := classify(d, inventory{roles: []string{role}}, nil, region, now)

		var out bytes.Buffer

		r := &report{out: &out}
		checkPostcheck(r, d, pre, inventory{roles: []string{role}}, nil, region, now)

		require.ErrorIs(t, r.result(), errNG)
		assert.Contains(t, out.String(), "診断: kind=residue; resource=iam-role; count=1\n")
	})
}

// 宣言しない種類は列挙しない（その usecase の検証の role と掃除の role は、その種類の読み取りを持たないことがある）。
func Test_enumerate_declaredKindsOnly(t *testing.T) {
	t.Parallel()

	d := withCounts(t, testDecl(t), map[string]int{"s3-bucket": 3})
	f := newFakeAWS(t, map[string]result{"s3api list-buckets": names(t, "Buckets", "Name", pastRun+"-sandbox-tfstate-x", "tabp-x")})

	inv, err := enumerate(f.aws, d, region)
	require.NoError(t, err)
	assert.Equal(t, inventory{buckets: []string{pastRun + "-sandbox-tfstate-x"}}, inv)
	assert.Equal(t, []string{"s3api list-buckets --output json"}, f.calls)
}

// 2つの usecase の複製が同じアカウントに在っても、片方の宣言の照合は、他方の資源を消す側にも消さない側にも数えない。
func Test_classify_mixedUsecases(t *testing.T) {
	t.Parallel()

	const otherRun = "itzz1a2b3c4c1"

	otherTags := map[string]string{"tabp:run": otherRun, "tabp:usecase": "other"}
	account := "-111111111111-ap-northeast-1-an"

	responses := func(t *testing.T) map[string]result {
		t.Helper()

		r := map[string]result{
			"s3api list-buckets": names(t, "Buckets", "Name", pastRun+"-sandbox-tfstate"+account, otherRun+"-sandbox-tfstate"+account, "tabp-sandbox-tfstate"+account),
			"iam list-roles":     names(t, "Roles", "RoleName", pastRun+"-sandbox-ci-plan", otherRun+"-sandbox-ci-plan", "tabp-sandbox-ci-apply"),
			"kms list-aliases": aliases(t,
				[2]string{"alias/" + pastRun + "-sandbox-tfstate", otherKey}, [2]string{"alias/" + otherRun + "-sandbox-tfstate", pastKey},
				// 自分の名前の形の alias が、他方の usecase の鍵を指す。
				[2]string{"alias/" + pastRun + "-sandbox-tfoutput", pastKey},
			),
			"kms list-keys": listKeys(t, otherKey, pastKey, ownKey),
		}

		key(t, r, otherKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(pastRun))
		key(t, r, pastKey, "CUSTOMER", "Enabled", time.Time{}, otherTags)
		// run の tag は自分の形で、usecase の tag が他方の鍵。
		key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, map[string]string{"tabp:run": pastRun, "tabp:usecase": "other"})

		return r
	}

	t.Run("自分の宣言の照合は、他方の接頭辞と tag の資源を数えない", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)

		inv, err := enumerate(newFakeAWS(t, responses(t)).aws, d, region)
		require.NoError(t, err)

		set, kept := classify(d, inv, inv.targets, region, now)

		assert.Equal(t, []string{pastRun + "-sandbox-tfstate" + account}, set.IDs("s3-bucket"))
		assert.Equal(t, []string{pastRun + "-sandbox-ci-plan"}, set.IDs("iam-role"))
		assert.Equal(t, []string{otherKey}, set.IDs("kms-key"))
		assert.Equal(t, []string{"alias/" + pastRun + "-sandbox-tfstate"}, set.IDs("kms-alias"))
		assert.Equal(t, []held{{Resource: "kms-alias", ID: "alias/" + pastRun + "-sandbox-tfoutput", Reason: heldTarget}}, kept)

		raw, err := leftover.Marshal(set)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), otherRun)
		assert.NotContains(t, string(raw), pastKey)
		assert.NotContains(t, string(raw), ownKey)
	})

	t.Run("他方の宣言の照合は、自分の接頭辞と tag の資源を数えない", func(t *testing.T) {
		t.Parallel()

		d := testDecl(t)
		d.Usecase, d.NamePrefix = "other", "itzz"

		inv, err := enumerate(newFakeAWS(t, responses(t)).aws, d, region)
		require.NoError(t, err)

		set, kept := classify(d, inv, inv.targets, region, now)

		assert.Equal(t, []string{otherRun + "-sandbox-tfstate" + account}, set.IDs("s3-bucket"))
		assert.Equal(t, []string{otherRun + "-sandbox-ci-plan"}, set.IDs("iam-role"))
		assert.Equal(t, []string{pastKey}, set.IDs("kms-key"))
		assert.Equal(t, []string{"alias/" + otherRun + "-sandbox-tfstate"}, set.IDs("kms-alias"))
		// run の tag が他方の形の鍵（usecase の tag は自分）は、消さない余剰。
		assert.Equal(t, []held{{Resource: "kms-key", ID: ownKey, State: "Enabled", Reason: heldRunTag}}, kept)

		raw, err := leftover.Marshal(set)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), pastRun)
		assert.NotContains(t, string(raw), otherKey)
	})
}
