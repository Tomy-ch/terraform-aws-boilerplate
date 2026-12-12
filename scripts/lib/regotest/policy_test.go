package regotest

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	policyOK     = "package plan.p\n\ndeny contains msg if {\n\tfalse\n\tmsg := \"[PLAN-IAM-01] x\"\n}\n"
	policyTestOK = "package plan.p_test\n\ntest_violation_x if { \"[PLAN-IAM-01]\" }\n\ntest_pass_x if true\n"
)

func TestReadPolicy(t *testing.T) {
	t.Parallel()

	t.Run("木の下の .rego を相対パスの辞書順で読み、テストを見分ける", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"p.rego": "a", "p_test.rego": "b", "lib/l.rego": "c", "README.md": "d"})
		got, err := ReadPolicy(dir)
		require.NoError(t, err)
		assert.Equal(t, []File{{Rel: "lib/l.rego", Src: "c"}, {Rel: "p.rego", Src: "a"}, {Rel: "p_test.rego", Src: "b", Test: true}}, got)
	})

	t.Run("木が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := ReadPolicy(t.TempDir() + "/none")
		require.ErrorIs(t, err, ErrRead)
	})
}

func TestCheckRego(t *testing.T) {
	t.Parallel()

	files := func(extra ...File) []File {
		return append([]File{{Rel: "p.rego", Src: policyOK}, {Rel: "p_test.rego", Src: policyTestOK, Test: true}}, extra...)
	}

	t.Run("形が整っていれば違反なし", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, CheckRego(files()))
	})

	for name, c := range map[string]struct {
		files []File
		want  string
	}{
		"deny if の形":          {files(File{Rel: "x.rego", Src: "package plan.x\n\ndeny if false\n"}), "deny contains 以外の形"},
		"warn の規則":            {files(File{Rel: "x.rego", Src: "package plan.x\n\nwarn contains \"w\" if false\n"}), "deny contains 以外の形"},
		"deny_ で始まる補助の名前":     {files(File{Rel: "x.rego", Src: "package plan.x\n\ndeny_list := {\"x\"}\n"}), "deny contains 以外の形"},
		"違反する入力のテストが無い":       {[]File{{Rel: "p.rego", Src: policyOK}, {Rel: "p_test.rego", Src: "package plan.p_test\n\ntest_pass_x if { \"[PLAN-IAM-01]\" }\n", Test: true}}, "両方のテストを持たない Policy（ADR-0402 決定8・9）: p.rego"},
		"違反しない入力のテストが無い":      {[]File{{Rel: "p.rego", Src: policyOK}, {Rel: "p_test.rego", Src: "package plan.p_test\n\ntest_violation_x if { \"[PLAN-IAM-01]\" }\n", Test: true}}, "両方のテストを持たない"},
		"テストのファイルが無い":         {[]File{{Rel: "p.rego", Src: policyOK}}, "両方のテストを持たない"},
		"ID を持たない deny（1行）":   {files(File{Rel: "p2.rego", Src: "package plan.p2\n\ndeny contains \"unnamed\" if false\n"}, File{Rel: "p2_test.rego", Src: "package plan.p2_test\n\ntest_violation_a if true\n\ntest_pass_a if true\n", Test: true}), "ID（[PLAN-<区分>-<番号>]）を持たない deny 規則があります（ID ごとのテストの要求が届かない）: p2.rego:3"},
		"ID を持たない deny（ブロック）": {files(File{Rel: "p2.rego", Src: "package plan.p2\n\ndeny contains msg if {\n\tmsg := \"x\"\n}\n\nother := \"[PLAN-IAM-01]\"\n"}, File{Rel: "p2_test.rego", Src: "package plan.p2_test\n\ntest_violation_a if true\n\ntest_pass_a if true\n", Test: true}), "p2.rego:3"},
		"テストが名指ししない ID":       {[]File{{Rel: "p.rego", Src: policyOK + "\ndeny contains \"[PLAN-IAM-99]\" if false\n"}, {Rel: "p_test.rego", Src: policyTestOK, Test: true}}, "テストが一度も名指ししない違反の ID（ADR-0402 決定8・9）: [PLAN-IAM-99]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := CheckRego(c.files)
			require.NotEmpty(t, got)
			assert.Contains(t, got[len(got)-1]+"\n"+got[0], c.want)
		})
	}
}

func Test_blockHasID(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		lines []string
		want  bool
	}{
		"1行の規則の ID":        {[]string{"deny contains \"[PLAN-A-1] x\" if false"}, true},
		"1行の規則で ID が無い":    {[]string{"deny contains \"x\" if false", "\"[PLAN-A-1]\""}, false},
		"ブロックの中の ID":       {[]string{"deny contains msg if {", "\tmsg := \"[PLAN-A-1] x\"", "}"}, true},
		"ブロックの後の ID は数えない": {[]string{"deny contains msg if {", "\tmsg := \"x\"", "}", "\"[PLAN-A-1]\""}, false},
		"閉じないブロック":         {[]string{"deny contains msg if {", "\tmsg := \"x\""}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, blockHasID(c.lines, 0))
		})
	}
}

func Test_hasLinePrefix(t *testing.T) {
	t.Parallel()

	t.Run("行頭だけを見る", func(t *testing.T) {
		t.Parallel()
		assert.True(t, hasLinePrefix("a\ntest_pass_x if true\n", "test_pass_"))
		assert.False(t, hasLinePrefix("a\n  test_pass_x if true\n", "test_pass_"))
	})
}

func TestStrayData(t *testing.T) {
	t.Parallel()

	t.Run("木の直下の decl.json と、data でないファイルは返さない", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"decl.json": "{}", "p.rego": policyOK, "README.md": "", "lib/x.rego": ""})
		got, err := StrayData(dir)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("opa test が data に読むほかのファイルを、相対パスの順に返す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"decl.json": "{}", "z.yaml": "", "lib/decl.json": "{}", "a.yml": "", "fixtures/f.json": "{}"})
		got, err := StrayData(dir)
		require.NoError(t, err)
		assert.Equal(t, []string{"a.yml", "fixtures/f.json", "lib/decl.json", "z.yaml"}, got, "直下でない decl.json も data の下の別の位置に載る")
	})

	t.Run("木が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := StrayData(filepath.Join(t.TempDir(), "none"))
		require.ErrorIs(t, err, ErrRead)
	})
}

func TestCheckTree(t *testing.T) {
	t.Parallel()

	t.Run("形が整っていれば、違反なしで木を返す", func(t *testing.T) {
		t.Parallel()
		files, problems, err := CheckTree(tree(t, map[string]string{"p.rego": policyOK, "p_test.rego": policyTestOK, "decl.json": "{}"}))
		require.NoError(t, err)
		assert.Len(t, files, 2)
		assert.Empty(t, problems)
	})

	t.Run("適用が読まない data のファイルを違反として名指す", func(t *testing.T) {
		t.Parallel()
		_, problems, err := CheckTree(tree(t, map[string]string{"p.rego": policyOK, "p_test.rego": policyTestOK, "decl.json": "{}", "fixtures/extra.json": "{}"}))
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], "適用の conftest test は読まないファイル")
		assert.Contains(t, problems[0], "fixtures/extra.json")
	})

	t.Run("形の違反を返す", func(t *testing.T) {
		t.Parallel()
		_, problems, err := CheckTree(tree(t, map[string]string{"p.rego": policyOK + "\nwarn contains \"w\" if false\n", "p_test.rego": policyTestOK}))
		require.NoError(t, err)
		assert.Contains(t, problems[0], "deny contains 以外の形")
	})

	t.Run("Policy が無ければ ErrNoInput", func(t *testing.T) {
		t.Parallel()
		_, _, err := CheckTree(tree(t, map[string]string{"p_test.rego": policyTestOK}))
		require.ErrorIs(t, err, ErrNoInput)
		assert.Contains(t, err.Error(), "Rego のテストが0件です（Policy も無い")
	})

	t.Run("木が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, _, err := CheckTree(t.TempDir() + "/none")
		require.ErrorIs(t, err, ErrRead)
	})
}
