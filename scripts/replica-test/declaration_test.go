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
			Present:    map[string]int{"s3-bucket": 3, "kms-key": 1, "kms-alias": 1},
			ResidueKey: residueKey{State: "PendingDeletion", DeletionAfterDays: 30, ToleranceHours: 24},
		}, d)
	})

	t.Run("読めないファイルは errDeclaration", func(t *testing.T) {
		t.Parallel()

		_, err := readDeclaration(func(string) ([]byte, error) { return nil, errors.New("x") }, "decl.json")
		require.ErrorIs(t, err, errDeclaration)
	})

	for name, body := range map[string]string{
		"知らない欄":    strings.Replace(declJSON, `"usecase"`, `"extra":1,"usecase"`, 1),
		"2つ目の値":    declJSON + `{}`,
		"JSON でない": `x`,
		"空":        ``,
		"欄の欠け":     `{"usecase":"state-backend"}`,
	} {
		t.Run(name+"は errDeclaration", func(t *testing.T) {
			t.Parallel()

			_, err := readDeclaration(read(body), "decl.json")
			require.ErrorIs(t, err, errDeclaration)
		})
	}
}

func Test_declaration_invalid(t *testing.T) {
	t.Parallel()

	t.Run("宣言の見本は通す", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, testDecl(t).invalid())
	})

	for name, c := range map[string]struct {
		edit   func(d *declaration)
		reason string
	}{
		"usecase が空":         {func(d *declaration) { d.Usecase = "" }, "usecase"},
		"接頭辞が1文字":            {func(d *declaration) { d.NamePrefix = "i" }, "name_prefix"},
		"接頭辞が9文字":            {func(d *declaration) { d.NamePrefix = "itsbabcde" }, "name_prefix"},
		"接頭辞が数字を含む":          {func(d *declaration) { d.NamePrefix = "it1" }, "name_prefix"},
		"run の tag が形に当たらない": {func(d *declaration) { d.RunTag = "run" }, "run_tag"},
		"2つの tag が同じ":        {func(d *declaration) { d.UsecaseTag = d.RunTag }, "run_tag"},
		"present が空":         {func(d *declaration) { d.Present = nil }, "present が空"},
		"present の知らない種類":    {func(d *declaration) { d.Present = map[string]int{"s3-object": 1} }, "present の s3-object"},
		"present の数が0":       {func(d *declaration) { d.Present = map[string]int{"kms-key": 0} }, "present の kms-key"},
		"present の数が100":     {func(d *declaration) { d.Present = map[string]int{"kms-key": 100} }, "present の kms-key"},
		"期待残存の状態が Enabled":   {func(d *declaration) { d.ResidueKey.State = "Enabled" }, "residue_key.state"},
		"削除の日数が6":            {func(d *declaration) { d.ResidueKey.DeletionAfterDays = 6 }, "deletion_after_days"},
		"削除の日数が31":           {func(d *declaration) { d.ResidueKey.DeletionAfterDays = 31 }, "deletion_after_days"},
		"窓が0時間":              {func(d *declaration) { d.ResidueKey.ToleranceHours = 0 }, "tolerance_hours"},
		"窓が73時間":             {func(d *declaration) { d.ResidueKey.ToleranceHours = 73 }, "tolerance_hours"},
	} {
		t.Run(name+"なら理由を返す", func(t *testing.T) {
			t.Parallel()

			d := testDecl(t)
			c.edit(&d)
			assert.Contains(t, d.invalid(), c.reason)
		})
	}

	t.Run("範囲の端は通す", func(t *testing.T) {
		t.Parallel()

		for _, edit := range []func(d *declaration){
			func(d *declaration) { d.NamePrefix = "it" },
			func(d *declaration) { d.NamePrefix = "itsbabcd" },
			func(d *declaration) { d.Present = map[string]int{"kms-key": 1, "iam-role": 99} },
			func(d *declaration) { d.ResidueKey.DeletionAfterDays = 7 },
			func(d *declaration) { d.ResidueKey.ToleranceHours = 1 },
			func(d *declaration) { d.ResidueKey.ToleranceHours = 72 },
		} {
			d := testDecl(t)
			edit(&d)
			assert.Empty(t, d.invalid())
		}
	})
}

func Test_declaration_runPattern(t *testing.T) {
	t.Parallel()

	p := testDecl(t).runPattern()

	t.Run("接頭辞の後に2文字から、全体で16文字までを受ける", func(t *testing.T) {
		t.Parallel()

		for _, s := range []string{"itsbab", "itsb" + strings.Repeat("a", 12), thisRun} {
			assert.True(t, p.MatchString(s), s)
		}
	})

	t.Run("短すぎる・長すぎる・別の接頭辞・大文字と記号を受けない", func(t *testing.T) {
		t.Parallel()

		for _, s := range []string{"itsba", "itsb" + strings.Repeat("a", 13), "it12345", "itsbAB", "itsb-ab", "xitsbab", ""} {
			assert.False(t, p.MatchString(s), s)
		}
	})
}
