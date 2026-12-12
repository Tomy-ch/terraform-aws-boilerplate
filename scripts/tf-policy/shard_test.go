package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ids(names ...string) []testID {
	var out []testID
	for _, n := range names {
		pkg, name, _ := strings.Cut(n, ":")
		out = append(out, testID{pkg: pkg, name: name})
	}
	return out
}

func Test_declaredTests(t *testing.T) {
	t.Parallel()

	t.Run("テストの rego の package と行頭の test_ を、package と名前の順に並べる", func(t *testing.T) {
		t.Parallel()
		got, err := declaredTests([]regoFile{
			{rel: "b_test.rego", src: "package plan.b_test\n\ntest_z if true\ntest_a if true\n  test_indented if true\n", test: true},
			{rel: "a.rego", src: "package plan.a\n\ntest_not_a_test if true\n"},
			{rel: "a_test.rego", src: "package plan.a_test\n\ntest_y if true\n", test: true},
		})
		require.NoError(t, err)
		assert.Equal(t, ids("plan.a_test:test_y", "plan.b_test:test_a", "plan.b_test:test_z"), got)
	})

	t.Run("countTests と同じ行を数える", func(t *testing.T) {
		t.Parallel()
		files := []regoFile{{rel: "p_test.rego", src: "package plan.p_test\n\ntest_a if true\nx := `\ntest_in_string\n`\ntest_b if true\n", test: true}}
		got, err := declaredTests(files)
		require.NoError(t, err)
		assert.Len(t, got, countTests(files), "数え方が違うと、割り当てに無いテストを verify-result の件数が数える")
	})

	t.Run("package の行より前のテストは errRead", func(t *testing.T) {
		t.Parallel()
		_, err := declaredTests([]regoFile{{rel: "p_test.rego", src: "test_a if true\npackage plan.p_test\n", test: true}})
		require.ErrorIs(t, err, errRead)
	})

	t.Run("同じテストの2回の宣言は errRead", func(t *testing.T) {
		t.Parallel()
		_, err := declaredTests([]regoFile{
			{rel: "p_test.rego", src: "package plan.p_test\n\ntest_a if true\n", test: true},
			{rel: "q_test.rego", src: "package plan.p_test\n\ntest_a if false\n", test: true},
		})
		require.ErrorIs(t, err, errRead)
		assert.Contains(t, err.Error(), "plan.p_test.test_a")
	})
}

func Test_shardClasses(t *testing.T) {
	t.Parallel()

	t.Run("多い最後の文字から順に、件数の少ない shard へ割り当て、識別子の文字をどれも1つの shard に入れる", func(t *testing.T) {
		t.Parallel()
		got := shardClasses(ids("p:test_a", "p:test_ba", "p:test_ca", "p:test_b", "p:test_c"), 2)
		require.Len(t, got, 2)
		assert.Contains(t, got[0], "a", "最も多い a は1本目")
		assert.Contains(t, got[1], "b")
		assert.Contains(t, got[1], "c", "a の3件に対して、b と c は2本目へ")
		assert.Equal(t, len(identChars), len(got[0])+len(got[1]))
		for _, c := range identChars {
			assert.True(t, strings.ContainsRune(got[0], c) != strings.ContainsRune(got[1], c), "%c はちょうど1つの shard に入る", c)
		}
	})

	t.Run("宣言に現れない文字は1本目に置く", func(t *testing.T) {
		t.Parallel()
		got := shardClasses(ids("p:test_a", "p:test_b"), 2)
		assert.Equal(t, "b", got[1])
		assert.Contains(t, got[0], "Z")
	})
}

func Test_assignShards(t *testing.T) {
	t.Parallel()

	t.Run("名前の最後の1文字が属する shard へ割り当てる（package をまたいで同じ文字は同じ shard）", func(t *testing.T) {
		t.Parallel()
		got := assignShards(ids("p:test_a", "p:test_b", "p:test_c", "q:test_xa", "q:test_xb"), 2)
		assert.Equal(t, [][]testID{ids("p:test_a", "p:test_c", "q:test_xa"), ids("p:test_b", "q:test_xb")}, got)
	})

	t.Run("割り当てを合わせると宣言にちょうど一致する", func(t *testing.T) {
		t.Parallel()
		all := ids("p:test_a", "p:test_b", "p:test_c", "p:test_d", "q:test_a")
		for n := 1; n <= 4; n++ {
			var union []testID
			for _, s := range assignShards(all, n) {
				union = append(union, s...)
			}
			assert.ElementsMatch(t, all, union, "n=%d", n)
		}
	})
}

func Test_shardRegex(t *testing.T) {
	t.Parallel()

	t.Run("最後の1文字が class に入るテストの完全な名前にだけ一致する", func(t *testing.T) {
		t.Parallel()
		re := regexp.MustCompile(shardRegex("ab"))
		assert.True(t, re.MatchString("data.plan.p_test.test_xa"))
		assert.True(t, re.MatchString("data.plan.p_test.test_b"))
		assert.False(t, re.MatchString("data.plan.p_test.test_c"))
		assert.False(t, re.MatchString("plan.p_test.test_a"), "opa は data. から照合する")
	})

	t.Run("全 shard の選択式を合わせると、識別子で終わるどの名前にもちょうど1つが一致する", func(t *testing.T) {
		t.Parallel()
		classes := shardClasses(ids("p:test_a", "p:test_b", "p:test_c"), 3)
		for _, c := range identChars {
			name := "data.plan.p_test.test_" + string(c)
			hits := 0
			for _, class := range classes {
				if regexp.MustCompile(shardRegex(class)).MatchString(name) {
					hits++
				}
			}
			assert.Equal(t, 1, hits, name)
		}
	})
}

func Test_parseShard(t *testing.T) {
	t.Parallel()

	t.Run("番号と本数を返す", func(t *testing.T) {
		t.Parallel()
		k, n, err := parseShard("2/3")
		require.NoError(t, err)
		assert.Equal(t, [2]int{2, 3}, [2]int{k, n})
	})

	for _, s := range []string{"", "1", "0/2", "3/2", "1/0", "a/2", "1/b", "-1/2"} {
		t.Run(fmt.Sprintf("%q は errUsage", s), func(t *testing.T) {
			t.Parallel()
			_, _, err := parseShard(s)
			require.ErrorIs(t, err, errUsage)
		})
	}
}

func Test_runRegoShard(t *testing.T) {
	t.Parallel()

	policy := func(t *testing.T, tests string) string {
		t.Helper()
		return tree(t, map[string]string{"p.rego": policyOK, "p_test.rego": "package plan.p_test\n\n" + tests})
	}

	t.Run("その shard の選択式を書き、件数を出す", func(t *testing.T) {
		t.Parallel()
		dir := policy(t, "test_a if true\ntest_b if true\ntest_c if true\n")
		out := filepath.Join(t.TempDir(), "run.txt")
		var w bytes.Buffer
		require.NoError(t, runRegoShard([]string{"-policy", dir, "-shard", "2/2", "-out", out}, &w))
		assert.Equal(t, `^data\..*[b]$`, readText(t, out))
		assert.Equal(t, "✅ shard 2/2: Rego のテスト 1 件（宣言 3 件）\n", w.String())
	})

	t.Run("テストが0件なら errNoInput で、選択式を書かない", func(t *testing.T) {
		t.Parallel()
		out := filepath.Join(t.TempDir(), "run.txt")
		require.ErrorIs(t, runRegoShard([]string{"-policy", policy(t, ""), "-shard", "1/1", "-out", out}, &bytes.Buffer{}), errNoInput)
		assert.NoFileExists(t, out)
	})

	t.Run("割り当てが空の shard は errNoInput（何も選ばない opa test は0件で通るため）", func(t *testing.T) {
		t.Parallel()
		out := filepath.Join(t.TempDir(), "run.txt")
		require.ErrorIs(t, runRegoShard([]string{"-policy", policy(t, "test_a if true\n"), "-shard", "2/2", "-out", out}, &bytes.Buffer{}), errNoInput)
		assert.NoFileExists(t, out)
	})

	t.Run("本数が宣言のテストより多ければ errNoInput で、選択式を書かない", func(t *testing.T) {
		t.Parallel()
		out := filepath.Join(t.TempDir(), "run.txt")
		require.ErrorIs(t, runRegoShard([]string{"-policy", policy(t, "test_a if true\n"), "-shard", "1/2", "-out", out}, &bytes.Buffer{}), errNoInput)
		assert.NoFileExists(t, out)
	})

	t.Run("番号が本数を超えれば errUsage", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runRegoShard([]string{"-policy", policy(t, "test_a if true\n"), "-shard", "3/2", "-out", "x"}, &bytes.Buffer{}), errUsage)
	})

	t.Run("引数が欠ければ errUsage", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runRegoShard([]string{"-policy", "p", "-shard", "1/1"}, &bytes.Buffer{}), errUsage)
	})

	t.Run("木が読めなければ errRead", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runRegoShard([]string{"-policy", t.TempDir() + "/none", "-shard", "1/1", "-out", "x"}, &bytes.Buffer{}), errRead)
	})
}

func pass(pkg, name string) string {
	return fmt.Sprintf(`{"package":"data.%s","name":%q,"duration":1}`, pkg, name)
}

func opaReport(entries ...string) string { return "[" + strings.Join(entries, ",") + "]" }

func Test_readShardReports(t *testing.T) {
	t.Parallel()

	// 宣言 a・b・c を2本に割ると、1本目が a・c、2本目が b になる。
	declared := ids("plan.p_test:test_a", "plan.p_test:test_b", "plan.p_test:test_c")
	shard1 := opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_c"))
	shard2 := opaReport(pass("plan.p_test", "test_b"))

	t.Run("本数がそろい、各報告が割り当てと名前で一致すれば、合わせた要素を返す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": shard2})
		var w bytes.Buffer
		got, err := readShardReports(dir, declared, &w)
		require.NoError(t, err)
		assert.Len(t, got, 3)
		assert.Equal(t, "✅ shard 2 本の報告が、割り当てと名前で一致しました\n", w.String())
	})

	cases := map[string]struct {
		files map[string]string
		want  error
		msg   string
	}{
		"報告が1つも無ければ errNoInput": {
			map[string]string{}, errNoInput, "shard の報告がありません",
		},
		"欠けた shard があれば errRead": {
			map[string]string{"verify-1-of-2.json": shard1}, errRead, "shard 2/2 の報告がありません",
		},
		"本数のそろわない報告は errRead": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-3.json": shard2}, errRead, "本数がそろっていません",
		},
		"番号が本数を超える報告は errRead": {
			map[string]string{"verify-1-of-1.json": shard1, "verify-0-of-1.json": shard2}, errRead, "本数がそろっていません",
		},
		"同じ番号の報告が2つあれば errRead": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-01-of-2.json": shard1, "verify-2-of-2.json": shard2}, errRead, "shard 1 の報告が2つあります",
		},
		"報告でないファイルがあれば errRead": {
			map[string]string{"verify-1-of-1.json": shard1, "verify.json": shard1}, errRead, "shard の報告でないもの",
		},
		"0件の報告は errNoInput（割り当てと比べる前に）": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": "[]"}, errNoInput, "shard 2/2 が Rego のテストを1件も報告していません",
		},
		"解釈できない報告は errRead": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": "1 error occurred"}, errRead, "shard 2/2",
		},
		"同じテストが2つの shard に出れば errFailed": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": opaReport(pass("plan.p_test", "test_b"), pass("plan.p_test", "test_a"))}, errFailed, "shard 1 と 2 の両方",
		},
		"同じ shard の中で同じテストが2回出れば errFailed": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_a")), "verify-2-of-2.json": shard2}, errFailed, "shard 1 と 1 の両方",
		},
		"欠けた1件を別の1件で埋めた報告は、件数が合っていても errFailed": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_x")), "verify-2-of-2.json": shard2}, errFailed, "欠け 1 件、余分 1 件",
		},
		"割り当てより少ない報告は errFailed": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a")), "verify-2-of-2.json": shard2}, errFailed, "欠け 1 件、余分 0 件",
		},
		"宣言が見落としたテスト（字下げした test_ など）を OPA が走らせれば errFailed": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_c"), pass("plan.p_test", "test_indented")), "verify-2-of-2.json": shard2}, errFailed, "欠け 0 件、余分 1 件",
		},
		"todo_ の skip は割り当てと比べない": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_c"), `{"package":"data.plan.p_test","name":"todo_test_x","skip":true}`), "verify-2-of-2.json": opaReport(pass("plan.p_test", "test_x"))}, errFailed, "shard 2/2 の報告が割り当てと一致しません",
		},
		"本数が宣言のテストより多い報告は errRead": {
			map[string]string{"verify-1-of-4.json": shard1, "verify-2-of-4.json": shard2, "verify-3-of-4.json": shard2, "verify-4-of-4.json": shard2}, errRead, "本数がそろっていません",
		},
		"読めない番号の報告は errRead": {
			map[string]string{"verify-99999999999999999999-of-2.json": shard1}, errRead, "番号か本数を読めません",
		},
		"別の本数で割った報告は errFailed": {
			map[string]string{"verify-1-of-1.json": shard1}, errFailed, "欠け 1 件、余分 0 件",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var w bytes.Buffer
			_, err := readShardReports(tree(t, c.files), declared, &w)
			require.ErrorIs(t, err, c.want)
			assert.Contains(t, err.Error(), c.msg)
		})
	}

	t.Run("割り当てとの食い違いは、テストの名前を出す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_x")), "verify-2-of-2.json": shard2})
		var w bytes.Buffer
		_, err := readShardReports(dir, declared, &w)
		require.ErrorIs(t, err, errFailed)
		assert.Equal(t, "  shard 1/2 が報告していない: plan.p_test.test_c\n  shard 1/2 に割り当てていない: plan.p_test.test_x\n", w.String())
	})

	t.Run("置き場が無ければ errRead", func(t *testing.T) {
		t.Parallel()
		_, err := readShardReports(t.TempDir()+"/none", declared, &bytes.Buffer{})
		require.ErrorIs(t, err, errRead)
	})
}

func Test_runVerifyResult_reportDir(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T, files map[string]string) []string {
		t.Helper()
		policy := tree(t, map[string]string{"p.rego": policyOK, "p_test.rego": "package plan.p_test\n\ntest_pass_a if true\n\ntest_violation_b if true\n"})
		return []string{"-policy", policy, "-report-dir", tree(t, files)}
	}
	// 宣言は test_pass_a と test_violation_b で、2本に割ると1本目が test_pass_a、2本目が test_violation_b になる。
	ok1 := opaReport(pass("plan.p_test", "test_pass_a"))
	ok2 := opaReport(pass("plan.p_test", "test_violation_b"))

	t.Run("shard の報告を合わせて、宣言の数のテストが通れば成功する", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		require.NoError(t, runVerifyResult(setup(t, map[string]string{"verify-1-of-2.json": ok1, "verify-2-of-2.json": ok2}), &w))
		assert.Contains(t, w.String(), "✅ shard 2 本の報告が、割り当てと名前で一致しました\n✅ Rego のテスト 2 件\n")
	})

	t.Run("shard の報告で落ちたテストを名指して errFailed", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		failed := `[{"package":"data.plan.p_test","name":"test_violation_b","fail":true}]`
		require.ErrorIs(t, runVerifyResult(setup(t, map[string]string{"verify-1-of-2.json": ok1, "verify-2-of-2.json": failed}), &w), errFailed)
		assert.Contains(t, w.String(), "  plan.p_test.test_violation_b\n")
	})

	t.Run("skip のケースは通った数に入れず errFailed", func(t *testing.T) {
		t.Parallel()
		skipped := `[{"package":"data.plan.p_test","name":"test_violation_b","skip":true}]`
		require.ErrorIs(t, runVerifyResult(setup(t, map[string]string{"verify-1-of-2.json": ok1, "verify-2-of-2.json": skipped}), &bytes.Buffer{}), errFailed)
	})

	t.Run("欠けた shard は errRead", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runVerifyResult(setup(t, map[string]string{"verify-1-of-2.json": ok1}), &bytes.Buffer{}), errRead)
	})

	t.Run("-report と -report-dir の両方、またはどちらも無ければ errUsage", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runVerifyResult([]string{"-policy", "p", "-report", "r", "-report-dir", "d"}, &bytes.Buffer{}), errUsage)
		require.ErrorIs(t, runVerifyResult([]string{"-policy", "p"}, &bytes.Buffer{}), errUsage)
	})
}

func Test_testID_String(t *testing.T) {
	t.Parallel()

	t.Run("package と名前を . でつなぐ", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "plan.p_test.test_a", testID{pkg: "plan.p_test", name: "test_a"}.String())
	})
}

func Test_compareTestID(t *testing.T) {
	t.Parallel()

	t.Run("package を先に、同じ package なら名前で比べる", func(t *testing.T) {
		t.Parallel()
		assert.Negative(t, compareTestID(testID{"a", "test_z"}, testID{"b", "test_a"}))
		assert.Positive(t, compareTestID(testID{"a", "test_b"}, testID{"a", "test_a"}))
		assert.Zero(t, compareTestID(testID{"a", "test_a"}, testID{"a", "test_a"}))
	})
}

func Test_diffTestIDs(t *testing.T) {
	t.Parallel()

	t.Run("want にだけあるものと got にだけあるものを返す", func(t *testing.T) {
		t.Parallel()
		missing, extra := diffTestIDs(ids("p:test_a", "p:test_b", "q:test_a"), ids("p:test_b", "p:test_c", "q:test_a", "r:test_a"))
		assert.Equal(t, ids("p:test_a"), missing)
		assert.Equal(t, ids("p:test_c", "r:test_a"), extra)
	})

	t.Run("同じなら両方とも空", func(t *testing.T) {
		t.Parallel()
		missing, extra := diffTestIDs(ids("p:test_a"), ids("p:test_a"))
		assert.Empty(t, missing)
		assert.Empty(t, extra)
	})
}
