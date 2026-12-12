package regotest

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ids(names ...string) []TestID {
	var out []TestID
	for _, n := range names {
		pkg, name, _ := strings.Cut(n, ":")
		out = append(out, TestID{Pkg: pkg, Name: name})
	}
	return out
}

func TestDeclaredTests(t *testing.T) {
	t.Parallel()

	t.Run("テストの rego の package と行頭の test_ を、package と名前の順に並べる", func(t *testing.T) {
		t.Parallel()
		got, err := DeclaredTests([]File{
			{Rel: "b_test.rego", Src: "package plan.b_test\n\ntest_z if true\ntest_a if true\n  test_indented if true\n", Test: true},
			{Rel: "a.rego", Src: "package plan.a\n\ntest_not_a_test if true\n"},
			{Rel: "a_test.rego", Src: "package plan.a_test\n\ntest_y if true\n", Test: true},
		})
		require.NoError(t, err)
		assert.Equal(t, ids("plan.a_test:test_y", "plan.b_test:test_a", "plan.b_test:test_z"), got)
	})

	t.Run("CountTests と同じ行を数える", func(t *testing.T) {
		t.Parallel()
		files := []File{{Rel: "p_test.rego", Src: "package plan.p_test\n\ntest_a if true\nx := `\ntest_in_string\n`\ntest_b if true\n", Test: true}}
		got, err := DeclaredTests(files)
		require.NoError(t, err)
		assert.Len(t, got, CountTests(files), "数え方が違うと、割り当てに無いテストを verify-result の件数が数える")
	})

	for name, line := range map[string]string{"行末のコメント": "package plan.p_test # 説明", "空白の無いコメント": "package plan.p_test#説明", "タブ": "package\tplan.p_test", "字下げ": "  package plan.p_test"} {
		t.Run(name+"でも、package の名前だけを読む（opa が報告する名前と突き合わせる）", func(t *testing.T) {
			t.Parallel()
			got, err := DeclaredTests([]File{{Rel: "p_test.rego", Src: line + "\n\ntest_a if true\n", Test: true}})
			require.NoError(t, err)
			assert.Equal(t, ids("plan.p_test:test_a"), got)
		})
	}

	t.Run("package の行より前のテストは ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := DeclaredTests([]File{{Rel: "p_test.rego", Src: "test_a if true\npackage plan.p_test\n", Test: true}})
		require.ErrorIs(t, err, ErrRead)
	})

	t.Run("同じテストの2回の宣言は ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := DeclaredTests([]File{
			{Rel: "p_test.rego", Src: "package plan.p_test\n\ntest_a if true\n", Test: true},
			{Rel: "q_test.rego", Src: "package plan.p_test\n\ntest_a if false\n", Test: true},
		})
		require.ErrorIs(t, err, ErrRead)
		assert.Contains(t, err.Error(), "plan.p_test.test_a")
	})
}

func TestShardClasses(t *testing.T) {
	t.Parallel()

	t.Run("多い最後の文字から順に、件数の少ない shard へ割り当て、識別子の文字をどれも1つの shard に入れる", func(t *testing.T) {
		t.Parallel()
		got := ShardClasses(ids("p:test_a", "p:test_xa", "p:test_ca", "p:test_b", "p:test_c"), 2)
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
		got := ShardClasses(ids("p:test_a", "p:test_b"), 2)
		assert.Equal(t, "b", got[1])
		assert.Contains(t, got[0], "Z")
	})
}

func TestAssignShards(t *testing.T) {
	t.Parallel()

	t.Run("名前の最後の1文字が属する shard へ割り当てる（package をまたいで同じ文字は同じ shard）", func(t *testing.T) {
		t.Parallel()
		got := AssignShards(ids("p:test_a", "p:test_b", "p:test_c", "q:test_xa", "q:test_xb"), 2)
		assert.Equal(t, [][]TestID{ids("p:test_a", "p:test_c", "q:test_xa"), ids("p:test_b", "q:test_xb")}, got)
	})

	t.Run("割り当てを合わせると宣言にちょうど一致する", func(t *testing.T) {
		t.Parallel()
		all := ids("p:test_a", "p:test_b", "p:test_c", "p:test_d", "q:test_a")
		for n := 1; n <= 4; n++ {
			var union []TestID
			for _, s := range AssignShards(all, n) {
				union = append(union, s...)
			}
			assert.ElementsMatch(t, all, union, "n=%d", n)
		}
	})
}

func TestShardRegex(t *testing.T) {
	t.Parallel()

	t.Run("最後の1文字が class に入るテストの完全な名前にだけ一致する", func(t *testing.T) {
		t.Parallel()
		re := regexp.MustCompile(ShardRegex("ab"))
		assert.True(t, re.MatchString("data.plan.p_test.test_xa"))
		assert.True(t, re.MatchString("data.plan.p_test.test_b"))
		assert.False(t, re.MatchString("data.plan.p_test.test_c"))
		assert.False(t, re.MatchString("plan.p_test.test_a"), "opa は data. から照合する")
	})

	t.Run("全 shard の選択式を合わせると、識別子で終わるどの名前にもちょうど1つが一致する", func(t *testing.T) {
		t.Parallel()
		classes := ShardClasses(ids("p:test_a", "p:test_b", "p:test_c"), 3)
		for _, c := range identChars {
			name := "data.plan.p_test.test_" + string(c)
			hits := 0
			for _, class := range classes {
				if regexp.MustCompile(ShardRegex(class)).MatchString(name) {
					hits++
				}
			}
			assert.Equal(t, 1, hits, name)
		}
	})
}

func TestParseShard(t *testing.T) {
	t.Parallel()

	t.Run("番号と本数を返す", func(t *testing.T) {
		t.Parallel()
		k, n, err := ParseShard("2/3")
		require.NoError(t, err)
		assert.Equal(t, [2]int{2, 3}, [2]int{k, n})
	})

	for _, s := range []string{"", "1", "0/2", "3/2", "1/0", "a/2", "1/b", "-1/2"} {
		t.Run(fmt.Sprintf("%q は ErrUsage", s), func(t *testing.T) {
			t.Parallel()
			_, _, err := ParseShard(s)
			require.ErrorIs(t, err, ErrUsage)
		})
	}
}

func pass(pkg, name string) string {
	return fmt.Sprintf(`{"package":"data.%s","name":%q,"duration":1}`, pkg, name)
}

func opaReport(entries ...string) string { return "[" + strings.Join(entries, ",") + "]" }

func TestReadShardReports(t *testing.T) {
	t.Parallel()

	// 宣言 a・b・c を2本に割ると、1本目が a・c、2本目が b になる。
	declared := ids("plan.p_test:test_a", "plan.p_test:test_b", "plan.p_test:test_c")
	shard1 := opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_c"))
	shard2 := opaReport(pass("plan.p_test", "test_b"))

	t.Run("本数がそろい、各報告が割り当てと名前で一致すれば、合わせた要素と受け持つ宣言の数を返す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": shard2})
		var w bytes.Buffer
		got, n, err := ReadShardReports(dir, declared, 2, 0, &w)
		require.NoError(t, err)
		assert.Len(t, got, 3)
		assert.Equal(t, 3, n)
		assert.Equal(t, "✅ shard 2 本の報告が、割り当てと名前で一致しました\n", w.String())
	})

	t.Run("only を渡せば、その shard の報告だけを確かめ、その shard の宣言の数を返す", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		got, n, err := ReadShardReports(tree(t, map[string]string{"verify-2-of-2.json": shard2}), declared, 2, 2, &w)
		require.NoError(t, err)
		assert.Len(t, got, 1)
		assert.Equal(t, 1, n)
		assert.Equal(t, "✅ shard 2/2 の報告が、割り当てと名前で一致しました\n", w.String())
	})

	cases := map[string]struct {
		files       map[string]string
		total, only int
		want        error
		msg         string
	}{
		"報告が1つも無ければ ErrNoInput": {
			map[string]string{}, 2, 0, ErrNoInput, "shard の報告がありません",
		},
		"欠けた shard があれば ErrRead": {
			map[string]string{"verify-1-of-2.json": shard1}, 2, 0, ErrRead, "verify-1-of-2.json・verify-2-of-2.json が要ります",
		},
		"全件を入れた1本の報告は、2本を求める集約を通さない（ErrRead）": {
			map[string]string{"verify-1-of-1.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_b"), pass("plan.p_test", "test_c"))}, 2, 0, ErrRead, "あったもの: verify-1-of-1.json",
		},
		"本数の違う報告が混ざれば ErrRead": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-3.json": shard2}, 2, 0, ErrRead, "が要ります",
		},
		"報告でないファイルがあれば ErrRead": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": shard2, "verify.json": shard1}, 2, 0, ErrRead, "あったもの",
		},
		"only のとき、ほかの shard の報告があれば ErrRead": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": shard2}, 2, 2, ErrRead, "verify-2-of-2.json が要ります",
		},
		"本数が宣言のテストより多ければ ErrUsage": {
			map[string]string{"verify-1-of-4.json": shard1}, 4, 0, ErrUsage, "shard の本数 4（宣言 3 件）",
		},
		"本数が0なら ErrUsage": {
			map[string]string{"verify-1-of-2.json": shard1}, 0, 0, ErrUsage, "shard の本数 0",
		},
		"0件の報告は ErrNoInput（割り当てと比べる前に）": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": "[]"}, 2, 0, ErrNoInput, "shard 2/2 が Rego のテストを1件も報告していません",
		},
		"解釈できない報告は ErrRead": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": "1 error occurred"}, 2, 0, ErrRead, "shard 2/2",
		},
		"同じテストが2つの shard に出れば ErrFailed": {
			map[string]string{"verify-1-of-2.json": shard1, "verify-2-of-2.json": opaReport(pass("plan.p_test", "test_b"), pass("plan.p_test", "test_a"))}, 2, 0, ErrFailed, "shard 1 と 2 の両方",
		},
		"同じ shard の中で同じテストが2回出れば ErrFailed": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_a")), "verify-2-of-2.json": shard2}, 2, 0, ErrFailed, "shard 1 と 1 の両方",
		},
		"欠けた1件を別の1件で埋めた報告は、件数が合っていても ErrFailed": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_x")), "verify-2-of-2.json": shard2}, 2, 0, ErrFailed, "欠け 1 件、余分 1 件",
		},
		"割り当てより少ない報告は ErrFailed": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a")), "verify-2-of-2.json": shard2}, 2, 0, ErrFailed, "欠け 1 件、余分 0 件",
		},
		"宣言が見落としたテスト（字下げした test_ など）を OPA が走らせれば ErrFailed": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_c"), pass("plan.p_test", "test_indented")), "verify-2-of-2.json": shard2}, 2, 0, ErrFailed, "欠け 0 件、余分 1 件",
		},
		"todo_ でない skip は、割り当てに無いものとして ErrFailed": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_c"), `{"package":"data.plan.p_test","name":"test_zz","skip":true}`), "verify-2-of-2.json": shard2}, 2, 0, ErrFailed, "余分 1 件",
		},
		"todo_ の skip は割り当てと比べない": {
			map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_c"), `{"package":"data.plan.p_test","name":"todo_test_x","skip":true}`), "verify-2-of-2.json": opaReport(pass("plan.p_test", "test_x"))}, 2, 0, ErrFailed, "shard 2/2 の報告が割り当てと一致しません",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var w bytes.Buffer
			_, _, err := ReadShardReports(tree(t, c.files), declared, c.total, c.only, &w)
			require.ErrorIs(t, err, c.want)
			assert.Contains(t, err.Error(), c.msg)
		})
	}

	t.Run("割り当てが空の shard があれば、skip だけの報告でも ErrNoInput", func(t *testing.T) {
		t.Parallel()
		sameLast := ids("plan.p_test:test_a", "plan.p_test:test_xa")
		dir := tree(t, map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_xa")), "verify-2-of-2.json": `[{"package":"data.plan.p_test","name":"todo_test_z","skip":true}]`})
		_, _, err := ReadShardReports(dir, sameLast, 2, 0, &bytes.Buffer{})
		require.ErrorIs(t, err, ErrNoInput)
		assert.Contains(t, err.Error(), "shard 2/2 に割り当てた Rego のテストがありません")
	})

	t.Run("割り当てとの食い違いは、テストの名前を出す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"verify-1-of-2.json": opaReport(pass("plan.p_test", "test_a"), pass("plan.p_test", "test_x")), "verify-2-of-2.json": shard2})
		var w bytes.Buffer
		_, _, err := ReadShardReports(dir, declared, 2, 0, &w)
		require.ErrorIs(t, err, ErrFailed)
		assert.Equal(t, "  shard 1/2 が報告していない: plan.p_test.test_c\n  shard 1/2 に割り当てていない: plan.p_test.test_x\n", w.String())
	})

	t.Run("置き場が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, _, err := ReadShardReports(t.TempDir()+"/none", declared, 2, 0, &bytes.Buffer{})
		require.ErrorIs(t, err, ErrRead)
	})
}

func TestReportName(t *testing.T) {
	t.Parallel()

	t.Run("番号と本数を名前に入れる", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "verify-2-of-3.json", ReportName(2, 3))
	})
}

func TestTestID_String(t *testing.T) {
	t.Parallel()

	t.Run("package と名前を . でつなぐ", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "plan.p_test.test_a", TestID{Pkg: "plan.p_test", Name: "test_a"}.String())
	})
}

func Test_compareTestID(t *testing.T) {
	t.Parallel()

	t.Run("package を先に、同じ package なら名前で比べる", func(t *testing.T) {
		t.Parallel()
		assert.Negative(t, compareTestID(TestID{"a", "test_z"}, TestID{"b", "test_a"}))
		assert.Positive(t, compareTestID(TestID{"a", "test_b"}, TestID{"a", "test_a"}))
		assert.Zero(t, compareTestID(TestID{"a", "test_a"}, TestID{"a", "test_a"}))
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
