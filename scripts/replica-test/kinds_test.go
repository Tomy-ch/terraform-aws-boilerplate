package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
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
		assert.Nil(t, inv.named("efs-file-system"))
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
				h.fs.Files[resultPath("apply")] = []byte(*c.content)
			}

			var out bytes.Buffer

			assert.Equal(t, c.code, stepLine(h.d, work, "apply", &out))
			assert.Equal(t, c.line, out.String())
		})
	}
}

func Test_stepLine_withheld(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		step, raw string
		want      int
		line      string
	}{
		"名前が形に当たる段は、結果が 0 でも 2": {"vpc-deadbeef", "0\n", 2, replica.Withheld + "\n"},
		"名前が形に当たる段は、結果が 1 でも 2": {"vpc-deadbeef", "1\n", 2, replica.Withheld + "\n"},
		"16進が 7 桁の名前は、形に当たらない":  {"vpc-deadbee", "0\n", 0, "✅ vpc-deadbee: 0\n"},
		"形に当たらない名前の 1 は、そのまま 1": {"vpc-deadbee", "1\n", 1, "❌ vpc-deadbee: 1\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			h.fs.Files[resultPath(c.step)] = []byte(c.raw)

			var out bytes.Buffer

			assert.Equal(t, c.want, stepLine(h.d, work, c.step, &out))
			assert.Equal(t, c.line, out.String())
		})
	}

	t.Run("名前が形に当たる段は、結果が無くても、名前を出さずに 2", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		assert.Equal(t, 2, stepLine(newHarness(t, nil).d, work, "vpc-deadbeef", &out))
		assert.Equal(t, replica.Withheld+"\n", out.String())
	})
}

func Test_verdictWithoutDeclaration(t *testing.T) {
	t.Parallel()

	t.Run("検証の driver が名前を持つ段の結果は行を出し、ほかの名前の結果（usecase の検証の中身の段を含む）は件数だけを出して errUndecided", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[resultPath("apply")] = []byte("0\n")
		h.fs.Files[resultPath("deny")] = []byte("1\n")
		h.fs.Files[resultPath("probe-x")] = []byte("1\n")
		h.fs.Files[resultPath(ownKey)] = []byte("0\n")

		var out bytes.Buffer

		require.ErrorIs(t, verdictWithoutDeclaration(h.d, work, &out), errUndecided)
		assert.Equal(t, "❌ 期待残存の宣言を読めないので、段の一覧が無い（2 と読む）\n✅ apply: 0\n❌ 検証の driver が名前を持つ段でない結果が 3 個在る（宣言が無いので、段の名前を確かめられない）\n", out.String())
		assertPublic(t, out.String())
	})

	t.Run("どの段も 0 でも errUndecided", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")

		var out bytes.Buffer

		require.ErrorIs(t, verdictWithoutDeclaration(h.d, work, &out), errUndecided)
		assert.Equal(t, len(replica.CommonSteps()), strings.Count(out.String(), ": 0\n"))
		assert.Contains(t, out.String(), "❌ 検証の driver が名前を持つ段でない結果が 3 個在る")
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
		h.fs.Files["decl.json"] = []byte(strings.Replace(declJSON, `{"name":"sandbox-ci-unlock"}],"delete":"nuke"}`, `{"name":"sandbox-ci-unlock"}],"delete":"none"}`, 1))

		var out bytes.Buffer

		assert.Equal(t, 1, execute([]string{"leftovers", "-decl", "decl.json", "-region", region, "-work", work}, &out, h.d))
		assert.Contains(t, out.String(), "✅ 消してよい余剰\n診断: kind=residue; resource=iam-role; count=0\n")
		assert.Contains(t, out.String(), "❌ 余剰: 所有の根拠を確かめられないか、消せない状態の資源が残っている（人が確かめる）\n診断: kind=residue; resource=iam-role; count=1\n")
		assert.Contains(t, strings.Join(h.aws.Calls, "\n"), "iam list-roles")

		set, err := leftover.Parse(h.fs.Files[filepath.Join(work, leftover.File)])
		require.NoError(t, err)
		assert.NotContains(t, set.Deletable, "iam-role")
		assert.Equal(t, 1, set.Undeletable["iam-role"])
	})

	t.Run("postcheck は、消さない種類が残る間は NG", func(t *testing.T) {
		t.Parallel()

		d := roleNotDeleted(t)
		pre, _ := classify(d, inventory{roles: []string{role}}, nil, region, now)

		var out bytes.Buffer

		r := replica.NewReport(&out)
		settled, _ := checkPostcheck(r, d, pre, inventory{roles: []string{role}}, nil, region, now)

		require.ErrorIs(t, r.Result(), replica.ErrNG)
		assert.True(t, settled, "消してよい余剰は無いので、読み直しても変わらない")
		assert.Contains(t, out.String(), "✅ 削除の後に、消してよい余剰が残っていない\n診断: kind=residue; resource=iam-role; count=0\n")
		assert.Contains(t, out.String(), "❌ 余剰: 所有の根拠を確かめられないか、消せない状態の資源が残っている（人が確かめる）\n診断: kind=residue; resource=iam-role; count=1\n")
	})
}

// 宣言しない種類は列挙しない（その usecase の検証の role と掃除の role は、その種類の読み取りを持たないことがある）。
func Test_enumerate_declaredKindsOnly(t *testing.T) {
	t.Parallel()

	d := withCounts(t, testDecl(t), map[string]int{"s3-bucket": 3})
	f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{"s3api list-buckets": names(t, "Buckets", "Name", pastRun+"-sandbox-tfstate-x", "tabp-x")})

	inv, err := enumerate(f.Run, d, region, nil)
	require.NoError(t, err)
	assert.Equal(t, inventory{buckets: []string{pastRun + "-sandbox-tfstate-x"}}, inv)
	assert.Equal(t, []string{"s3api list-buckets --output json"}, f.Calls)
}

// 2つの usecase の複製が同じアカウントに在っても、片方の宣言の照合は、他方の資源を消す側にも消さない側にも数えない。
func Test_classify_mixedUsecases(t *testing.T) {
	t.Parallel()

	const otherRun = "itzz1a2b3c4c1"

	otherTags := map[string]string{"tabp:run": otherRun, "tabp:usecase": "other"}
	account := "-111111111111-ap-northeast-1-an"

	responses := func(t *testing.T) map[string]replicatest.Result {
		t.Helper()

		r := map[string]replicatest.Result{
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

		inv, err := enumerate(replicatest.NewFakeAWS(t, responses(t)).Run, d, region, nil)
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

		inv, err := enumerate(replicatest.NewFakeAWS(t, responses(t)).Run, d, region, nil)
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

func Test_undeclared(t *testing.T) {
	t.Parallel()

	full := testDecl(t)
	minimal := declWith(t, `"probes":["backend-write","e2e","deny"],`+"\n"+`"destroy":["not-empty","empty-versions","clean"]`, `"probes":["e2e"],`+"\n"+`"destroy":["clean"]`)

	for name, c := range map[string]struct {
		o             options
		full, minimal bool
	}{
		"版を消す段":                    {options{mode: "empty-versions"}, false, true},
		"版の残る Bucket で止まる destroy": {options{mode: "destroy", expect: expectNotEmpty}, false, true},
		"最後の destroy":              {options{mode: "destroy", expect: expectClean}, false, false},
		"どの宣言も持つ段":                 {options{mode: "residue"}, false, false},
		"検証の段でない入口":                {options{mode: "leftovers"}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.full, undeclared(full, c.o), "destroy の3段を持つ宣言")
			assert.Equal(t, c.minimal, undeclared(minimal, c.o), "destroy が clean だけの宣言")
		})
	}
}

// 段の一覧は宣言が決める。宣言を介さず固定の10段を持つと、検証の段を足した usecase の結果が「段の名前でない結果」になる。
func Test_run_declaredSteps(t *testing.T) {
	t.Parallel()

	minimal := strings.Replace(declJSON, `"probes":["backend-write","e2e","deny"],`+"\n"+`"destroy":["not-empty","empty-versions","clean"]`, `"probes":["e2e"],`+"\n"+`"destroy":["clean"]`, 1)
	require.NotEqual(t, declJSON, minimal)

	steps := []string{"apply", "present", "drift", "e2e", "destroy-clean", "residue"}

	t.Run("project は、宣言の段だけを 2 で置き直す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files["decl.json"] = []byte(minimal)

		assert.Equal(t, 0, execute(projectArgs(), &bytes.Buffer{}, h.d))

		for _, s := range testSteps {
			raw, ok := h.fs.Files[resultPath(s)]
			assert.Equal(t, slices.Contains(steps, s), ok, s)

			if ok {
				assert.Equal(t, "2\n", string(raw), s)
			}
		}
	})

	t.Run("verdict は、宣言の段だけを、宣言の順で読む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files["decl.json"] = []byte(minimal)

		for _, s := range steps {
			h.fs.Files[resultPath(s)] = []byte("0\n")
		}

		var out bytes.Buffer

		assert.Equal(t, 0, execute([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d))
		assert.Equal(t, "✅ apply: 0\n✅ present: 0\n✅ drift: 0\n✅ e2e: 0\n✅ destroy-clean: 0\n✅ residue: 0\n", out.String())
	})

	t.Run("verdict は、宣言に無い段の結果が在れば 2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files["decl.json"] = []byte(minimal)

		for _, s := range append([]string{"deny"}, steps...) {
			h.fs.Files[resultPath(s)] = []byte("0\n")
		}

		var out bytes.Buffer

		assert.Equal(t, 2, execute([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d))
		assert.Contains(t, out.String(), "❌ 段の名前でない結果が 1 個在る（2 と読む）\n")
	})

}

// 鍵を宣言しない usecase では、鍵の照合の行を出さない（列挙していない鍵を「残っていない」「削除待ち」と読まない）。
func Test_noKeyKind(t *testing.T) {
	t.Parallel()

	d := withCounts(t, testDecl(t), map[string]int{"s3-bucket": 3})
	d.Residue = nil
	require.Empty(t, d.DeclaredKinds()[1:])

	t.Run("checkResidue は、名前で見分ける種類の行だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		r := replica.NewReport(&out)
		checkResidue(r, d, inventory{}, thisRun, nil, now, true)

		require.NoError(t, r.Result())
		assert.Equal(t, "✅ 複製の接頭辞の Bucket は残っていない\n", out.String())
	})

	t.Run("checkPostcheck は、鍵の行を出さずに settled", func(t *testing.T) {
		t.Parallel()

		pre, _ := classify(d, inventory{}, nil, region, now)

		var out bytes.Buffer

		r := replica.NewReport(&out)
		settled, pending := checkPostcheck(r, d, pre, inventory{}, nil, region, now)

		require.NoError(t, r.Result())
		assert.True(t, settled)
		assert.Empty(t, pending)
		assert.Equal(t, "✅ 削除の後に、消してよい余剰が残っていない\n診断: kind=residue; resource=s3-bucket; count=0\n", out.String())
	})

	t.Run("classify は、鍵と alias の種類を作業ファイルに持たない", func(t *testing.T) {
		t.Parallel()

		set, kept := classify(d, inventory{buckets: []string{pastRun + "-sandbox-tfstate-111111111111-ap-northeast-1-an"}}, nil, region, now)

		assert.Empty(t, kept)
		assert.Equal(t, map[string]string{"s3-bucket": "nuke"}, set.Kinds)
		assert.Equal(t, map[string][]string{"s3-bucket": {pastRun + "-sandbox-tfstate-111111111111-ap-northeast-1-an"}}, set.Deletable)

		_, err := leftover.Marshal(set)
		require.NoError(t, err)
	})
}

// 照合と違う宣言で削除の後の照合を呼ぶと、照合が余剰とした鍵を列挙しないまま通る。
func Test_job_postcheck_declarationDiffers(t *testing.T) {
	t.Parallel()

	for name, edit := range map[string]func(s *leftover.Set){
		"作業ファイルに、宣言の種類が無い": func(s *leftover.Set) {
			delete(s.Kinds, "kms-alias")
			delete(s.Deletable, "kms-alias")
		},
		"種類の消し方が違う": func(s *leftover.Set) {
			s.Kinds["iam-role"] = "none"
			delete(s.Deletable, "iam-role")
		},
		"usecase の tag の値が違う": func(s *leftover.Set) { s.Tags.Usecase = "other" },
		"run の接頭辞が違う":         func(s *leftover.Set) { s.Tags.RunPrefix = "itzz" },
		"project の上限が違う":      func(s *leftover.Set) { s.Tags.RunMaxLength = 17 },
	} {
		t.Run(name+"なら、aws を起動せずに 2", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			s := preSet()
			edit(&s)
			withPre(t, h, s)

			var out bytes.Buffer

			assert.Equal(t, 2, execute(postcheckArgs(), &out, h.d), out.String())
			assert.Contains(t, out.String(), "余剰の作業ファイルの種類か tag が、-decl の宣言と違います")
			assert.Empty(t, h.aws.Calls)
		})
	}
}

func Test_job_postcheck_undeclaredKind(t *testing.T) {
	t.Parallel()

	t.Run("作業ファイルに、宣言に無い種類が在れば、aws を起動せずに 2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		withPre(t, h, preSet())

		start := strings.Index(declJSON, `"kms-alias":`)
		end := strings.Index(declJSON, `"iam-role":`)
		require.Positive(t, start)
		require.Greater(t, end, start)

		h.fs.Files["decl.json"] = []byte(declJSON[:start] + declJSON[end:])

		var out bytes.Buffer

		assert.Equal(t, 2, execute(postcheckArgs(), &out, h.d), out.String())
		assert.Contains(t, out.String(), "余剰の作業ファイルの種類か tag が、-decl の宣言と違います")
		assert.Empty(t, h.aws.Calls)
	})
}

// 種類の表に名前で見分ける種類を足して、driver の対応を足し忘れると、その種類を列挙しないまま「残っていない」と読む。
func Test_namedKindsCoverTable(t *testing.T) {
	t.Parallel()

	d := testDecl(t)
	labels := namedLabels(d)
	named := namedKinds(d)

	var inv inventory

	for _, k := range replica.Kinds() {
		if k.Identity != replica.ByName {
			continue
		}

		assert.NotNil(t, inv.named(k.Name), k.Name)
		assert.Contains(t, listers, k.Name)
	}

	require.Len(t, labels, len(named))

	for _, l := range labels {
		assert.NotEmpty(t, l)
	}
}

const registryJSON = `{"usecase":"image-registry","name_prefix":"itir","project_max_length":20,"fixture_vars":[],
"kinds":{"ecr-repository":{"names":[{"name":"sandbox/api","output":"api_repository_name"},{"name":"sandbox/worker","output":"worker_repository_name"}],"delete":"none"}},
"residue":[],"probes":["settings"],"post_probes":["grants-retired"],"destroy":["clean"]}`

func registryDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(registryJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

func Test_enumerate_repository(t *testing.T) {
	t.Parallel()

	const call = "ecr describe-repositories"

	t.Run("repository を、宣言の接頭辞で始まる名前だけ集め、引数列に region を持つ", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			call: names(t, "repositories", "repositoryName", "itir1a2b3c-sandbox/api", "tabp-sandbox/app", "itir9z8y7x-sandbox/worker"),
		})

		inv, err := enumerate(f.Run, registryDecl(t), region, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"itir1a2b3c-sandbox/api", "itir9z8y7x-sandbox/worker"}, inv.repositories)
		assert.Equal(t, inv.repositories, inv.names("ecr-repository"))
		assert.Equal(t, []string{"ecr describe-repositories --region ap-northeast-1 --output json"}, f.Calls)
	})

	t.Run("常駐の repository が無い一覧（空）でも、列挙は通る（空の裏づけは residue が持つ）", func(t *testing.T) {
		t.Parallel()

		inv, err := enumerate(replicatest.NewFakeAWS(t, map[string]replicatest.Result{call: {Out: `{"repositories":[]}`}}).Run, registryDecl(t), region, nil)
		require.NoError(t, err)
		assert.Empty(t, inv.repositories)
	})

	for name, out := range map[string]string{
		"list の欄が無い":    `{}`,
		"list の欄が null": `{"repositories":null}`,
		"名前の欄が無い要素":     `{"repositories":[{"repositoryArn":"x"}]}`,
		"続きの頁が在る":       `{"repositories":[],"nextToken":"t"}`,
		"JSON でない":      `<html>`,
	} {
		t.Run("応答が、"+name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := enumerate(replicatest.NewFakeAWS(t, map[string]replicatest.Result{call: {Out: out}}).Run, registryDecl(t), region, nil)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws が失敗すれば、その error を返す", func(t *testing.T) {
		t.Parallel()

		_, err := enumerate(replicatest.NewFakeAWS(t, map[string]replicatest.Result{call: {Err: errors.New("exit 254")}}).Run, registryDecl(t), region, nil)
		require.Error(t, err)
	})
}

func Test_checkResidue_repository(t *testing.T) {
	t.Parallel()

	const run = "itir1a2b3c"

	check := func(t *testing.T, inv inventory, proven bool) (string, []string, error) {
		t.Helper()

		var unproven []string

		out, err := runCheck(t, func(r *replica.Report) {
			unproven = checkResidue(r, registryDecl(t), inv, run, nil, now, proven)
		})

		return out, unproven, err
	}

	t.Run("正の対照が通っていれば、repository の空の一覧を「残っていない」と数える", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, inventory{}, true)
		require.NoError(t, err)
		assert.Empty(t, unproven)
		assert.Equal(t, "✅ 複製の接頭辞の repository は残っていない\n", out)
	})

	t.Run("正の対照が通っていなければ、repository の空の一覧を数えず、その種類を返す", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, inventory{}, false)
		require.NoError(t, err)
		assert.Equal(t, []string{"ecr-repository"}, unproven)
		assert.Equal(t, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=ecr-repository; count=0\n", out)
	})

	for name, repo := range map[string]string{"この run": run + "-sandbox/api", "ほかの run": "itir9z8y7x-sandbox/worker"} {
		t.Run(name+"の repository が残れば NG", func(t *testing.T) {
			t.Parallel()

			out, _, err := check(t, inventory{repositories: []string{repo}}, true)
			require.ErrorIs(t, err, replica.ErrNG)
			assert.Contains(t, out, "❌ 余剰: 複製の接頭辞の資源が destroy の後に残っている\n診断: kind=residue; resource=ecr-repository; count=1\n")
		})
	}
}

// configJSON は、region ごとに同じ名前を置く種類（Config の recorder と delivery channel）を宣言する。
const configJSON = `{"usecase":"account-baseline","name_prefix":"itab","project_max_length":15,"fixture_vars":[],
"kinds":{
"config-recorder":{"names":[{"name":"sandbox","output":"recorder_name"},{"name":"sandbox","output":"recorder_name_us_east_1","region":"us-east-1"}],"delete":"none"},
"config-delivery-channel":{"names":[{"name":"sandbox","output":"delivery_channel_name"},{"name":"sandbox","output":"delivery_channel_name_us_east_1","region":"us-east-1"}],"delete":"none"}},
"residue":[],"probes":["recording"],"post_probes":["removed"],"destroy":["clean"]}`

func configDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(configJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

func Test_enumerate_config(t *testing.T) {
	t.Parallel()

	const (
		recorders = "configservice list-configuration-recorders"
		channels  = "configservice describe-delivery-channels"
	)

	t.Run("recorder と delivery channel を、宣言の接頭辞で始まる名前だけ集め、引数列に region を持つ", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			recorders: names(t, "ConfigurationRecorderSummaries", "name", "itab1a2b3c-sandbox", "AWSConfigurationRecorderForSecurityHub"),
			channels:  names(t, "DeliveryChannels", "name", "itab1a2b3c-sandbox", "default"),
		})

		inv, err := enumerate(f.Run, configDecl(t), "us-east-1", nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"itab1a2b3c-sandbox"}, inv.names("config-recorder"))
		assert.Equal(t, []string{"itab1a2b3c-sandbox"}, inv.names("config-delivery-channel"))
		assert.Equal(t, []string{
			"configservice list-configuration-recorders --region us-east-1 --output json",
			"configservice describe-delivery-channels --region us-east-1 --output json",
		}, f.Calls)
	})

	t.Run("recorder も delivery channel も無い一覧（空）でも、列挙は通る（空の裏づけは residue が持つ）", func(t *testing.T) {
		t.Parallel()

		inv, err := enumerate(replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			recorders: {Out: `{"ConfigurationRecorderSummaries":[]}`},
			channels:  {Out: `{"DeliveryChannels":[]}`},
		}).Run, configDecl(t), region, nil)
		require.NoError(t, err)
		assert.Empty(t, inv.recorders)
		assert.Empty(t, inv.deliveryChannels)
	})

	for _, c := range []struct{ call, list, other, otherOut string }{
		{recorders, "ConfigurationRecorderSummaries", channels, `{"DeliveryChannels":[]}`},
		{channels, "DeliveryChannels", recorders, `{"ConfigurationRecorderSummaries":[]}`},
	} {
		for name, out := range map[string]string{
			"list の欄が無い":          `{}`,
			"list の欄が null":       `{"` + c.list + `":null}`,
			"名前の欄が無い要素":           `{"` + c.list + `":[{"arn":"x"}]}`,
			"続きの頁が在る":             `{"` + c.list + `":[],"NextToken":"t"}`,
			"空の一覧で頁の欄が null":      `{"` + c.list + `":[],"NextToken":null}`,
			"同じ一覧の key の後勝ちで空にする": `{"` + c.list + `":[{"name":"itab1a2b3c-sandbox"}],"` + c.list + `":[]}`,
			"JSON でない":            `<html>`,
		} {
			t.Run(c.call+" の応答が、"+name+"なら replica.ErrResponse", func(t *testing.T) {
				t.Parallel()

				_, err := enumerate(replicatest.NewFakeAWS(t, map[string]replicatest.Result{c.call: {Out: out}, c.other: {Out: c.otherOut}}).Run, configDecl(t), region, nil)
				require.ErrorIs(t, err, replica.ErrResponse)
			})
		}
	}
}
