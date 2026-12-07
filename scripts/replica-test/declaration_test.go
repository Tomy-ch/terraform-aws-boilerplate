package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_readDeclaration(t *testing.T) {
	t.Parallel()

	read := func(body string) func(string) ([]byte, error) {
		return func(string) ([]byte, error) { return []byte(body), nil }
	}

	t.Run("宣言の欄を読む", func(t *testing.T) {
		t.Parallel()

		d, err := readDeclaration(read(declJSON), "decl.json")
		require.NoError(t, err)
		assert.Equal(t, declaration{
			Usecase: "state-backend", NamePrefix: "itsb", RunTag: "tabp:run", UsecaseTag: "tabp:usecase",
			Present:    map[string]int{"s3-bucket": 3, "kms-key": 2, "kms-alias": 2, "iam-role": 4},
			ResidueKey: residueKey{State: "PendingDeletion", DeletionAfterDays: 30, ToleranceHours: 24},
		}, d)
	})

	t.Run("読めないファイルは errDeclaration", func(t *testing.T) {
		t.Parallel()

		_, err := readDeclaration(func(string) ([]byte, error) { return nil, errors.New("x") }, "decl.json")
		require.ErrorIs(t, err, errDeclaration)
	})

	// want は error の文に含まれる理由。空なら JSON として読めなかったことだけを、理由を付けずに返す。
	for name, c := range map[string]struct{ body, want string }{
		"知らない欄":            {strings.Replace(declJSON, `"usecase"`, `"extra":1,"usecase"`, 1), ""},
		"2つ目の値":            {declJSON + `{}`, "値が2つ以上あります"},
		"JSON でない":         {`x`, ""},
		"空":                {``, ""},
		"null だけ":          {`null`, ": usecase"},
		"配列":               {`[]`, ""},
		"usecase のほかの欄の欠け": {`{"usecase":"state-backend"}`, ": name_prefix"},
		"residue_key の欠け": {strings.Replace(declJSON, `,
"residue_key":{"state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}`, "", 1), "residue_key.state"},
		"present の欠け": {strings.Replace(declJSON, `
"present":{"s3-bucket":3,"kms-key":2,"kms-alias":2,"iam-role":4},`, "", 1), "present が空です"},
		"present の数が整数でない": {strings.Replace(declJSON, `"s3-bucket":3`, `"s3-bucket":3.5`, 1), ""},
		"present の数が文字列":   {strings.Replace(declJSON, `"s3-bucket":3`, `"s3-bucket":"3"`, 1), ""},
	} {
		t.Run(name+"は errDeclaration", func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, declJSON, c.body, "置き換えが当たっていない")

			_, err := readDeclaration(read(c.body), "decl.json")
			require.ErrorIs(t, err, errDeclaration)

			if c.want == "" {
				assert.Equal(t, "decl.json: "+errDeclaration.Error(), err.Error())
			} else {
				assert.Contains(t, err.Error(), c.want)
			}
		})
	}
}

func Test_declaration_invalid(t *testing.T) {
	t.Parallel()

	t.Run("宣言の見本は通す", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, testDecl(t).invalid())
	})

	const (
		tags    = "run_tag と usecase_tag"
		days    = "residue_key.deletion_after_days は 7 から 30（KMS の削除の猶予の範囲）"
		hours   = "residue_key.tolerance_hours は 1 から 72"
		pending = "residue_key.state は PendingDeletion だけを受けます"
	)

	for name, c := range map[string]struct {
		edit   func(d *declaration)
		reason string
	}{
		"usecase が空":             {func(d *declaration) { d.Usecase = "" }, "usecase"},
		"usecase が65文字":          {func(d *declaration) { d.Usecase = "a" + strings.Repeat("b", 64) }, "usecase"},
		"usecase の先頭が数字":         {func(d *declaration) { d.Usecase = "1state" }, "usecase"},
		"usecase が大文字を含む":        {func(d *declaration) { d.Usecase = "State" }, "usecase"},
		"接頭辞が1文字":                {func(d *declaration) { d.NamePrefix = "i" }, "name_prefix"},
		"接頭辞が9文字":                {func(d *declaration) { d.NamePrefix = "itsbabcde" }, "name_prefix"},
		"接頭辞が数字を含む":              {func(d *declaration) { d.NamePrefix = "it1" }, "name_prefix"},
		"run の tag が形に当たらない":     {func(d *declaration) { d.RunTag = "run" }, tags},
		"usecase の tag が形に当たらない": {func(d *declaration) { d.UsecaseTag = "usecase" }, tags},
		"2つの tag が同じ":            {func(d *declaration) { d.UsecaseTag = d.RunTag }, tags},
		"present が空":             {func(d *declaration) { d.Present = nil }, "present が空です（正の対照が何も見ません）"},
		"present の知らない種類":        {func(d *declaration) { d.Present = map[string]int{"s3-object": 1} }, "present の s3-object"},
		"present の数が0":           {func(d *declaration) { d.Present = map[string]int{"kms-key": 0} }, "present の kms-key"},
		"present の数が100":         {func(d *declaration) { d.Present = map[string]int{"kms-key": 100} }, "present の kms-key"},
		"期待残存の状態が Enabled":       {func(d *declaration) { d.ResidueKey.State = "Enabled" }, pending},
		"削除の日数が6":                {func(d *declaration) { d.ResidueKey.DeletionAfterDays = 6 }, days},
		"削除の日数が31":               {func(d *declaration) { d.ResidueKey.DeletionAfterDays = 31 }, days},
		"窓が0時間":                  {func(d *declaration) { d.ResidueKey.ToleranceHours = 0 }, hours},
		"窓が73時間":                 {func(d *declaration) { d.ResidueKey.ToleranceHours = 73 }, hours},
	} {
		t.Run(name+"なら、その理由を返す", func(t *testing.T) {
			t.Parallel()

			d := testDecl(t)
			c.edit(&d)
			assert.Equal(t, c.reason, d.invalid())
		})
	}

	for name, edit := range map[string]func(d *declaration){
		"usecase が64文字": func(d *declaration) { d.Usecase = "a" + strings.Repeat("b", 63) },
		"接頭辞が2文字":       func(d *declaration) { d.NamePrefix = "it" },
		"接頭辞が8文字":       func(d *declaration) { d.NamePrefix = "itsbabcd" },
		"present の数が99": func(d *declaration) { d.Present = map[string]int{"kms-key": 1, "iam-role": 99} },
		"削除の日数が7":       func(d *declaration) { d.ResidueKey.DeletionAfterDays = 7 },
		"削除の日数が30":      func(d *declaration) { d.ResidueKey.DeletionAfterDays = 30 },
		"窓が1時間":         func(d *declaration) { d.ResidueKey.ToleranceHours = 1 },
		"窓が72時間":        func(d *declaration) { d.ResidueKey.ToleranceHours = 72 },
	} {
		t.Run(name+"は範囲の端として通す", func(t *testing.T) {
			t.Parallel()

			d := testDecl(t)
			edit(&d)
			assert.Empty(t, d.invalid())
		})
	}
}

func Test_declaration_runPattern(t *testing.T) {
	t.Parallel()

	match := func(t *testing.T, prefix, s string) bool {
		t.Helper()

		d := testDecl(t)
		d.NamePrefix = prefix

		return d.runPattern().MatchString(s)
	}

	for name, c := range map[string]struct {
		prefix, s string
		want      bool
	}{
		"接頭辞の後の2文字":       {"itsb", "itsbab", true},
		"全体で16文字":         {"itsb", "itsb" + strings.Repeat("a", 12), true},
		"複製の project の見本": {"itsb", thisRun, true},
		"接頭辞の後の1文字":       {"itsb", "itsba", false},
		"全体で17文字":         {"itsb", "itsb" + strings.Repeat("a", 13), false},
		"別の接頭辞":           {"itsb", "it12345", false},
		"大文字":             {"itsb", "itsbAB", false},
		"記号":              {"itsb", "itsb-ab", false},
		"接頭辞の前の文字":        {"itsb", "xitsbab", false},
		"空":               {"itsb", "", false},
		"2文字の接頭辞で全体16文字":  {"it", "it" + strings.Repeat("a", 14), true},
		"2文字の接頭辞で全体17文字":  {"it", "it" + strings.Repeat("a", 15), false},
		"8文字の接頭辞で全体16文字":  {"itsbabcd", "itsbabcd" + strings.Repeat("a", 8), true},
		"8文字の接頭辞で全体17文字":  {"itsbabcd", "itsbabcd" + strings.Repeat("a", 9), false},
	} {
		t.Run(name+"の判定", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, match(t, c.prefix, c.s))
		})
	}
}

func Test_declaration_keyTags(t *testing.T) {
	t.Parallel()

	t.Run("宣言の run_tag・usecase_tag・usecase・name_prefix と複製の project の長さの上限を写す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, declTags(), testDecl(t).keyTags())
	})

	t.Run("作業ファイルの run の値の形は、runPattern と同じ値を通す", func(t *testing.T) {
		t.Parallel()

		for _, prefix := range []string{"it", "itsb", "itsbabcd"} {
			d := testDecl(t)
			d.NamePrefix = prefix

			for _, s := range []string{
				"", prefix, prefix + "a", prefix + "ab", prefix + "AB", prefix + "a-b", "x" + prefix + "ab",
				prefix + strings.Repeat("a", maxProject-len(prefix)), prefix + strings.Repeat("a", maxProject-len(prefix)+1),
			} {
				assert.Equal(t, d.runPattern().MatchString(s), d.keyTags().RunMatches(s), prefix+" / "+s)
			}
		}
	})
}
