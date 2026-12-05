package requiredchecks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_read(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, body string) string {
		t.Helper()

		p := filepath.Join(t.TempDir(), "ruleset.json")
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))

		return p
	}

	t.Run("required_status_checks の context を宣言の順に返す", func(t *testing.T) {
		t.Parallel()

		got, err := read(write(t, `{"rules": [{"type": "deletion"}, {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "tf-lint"}, {"context": "go-test"}]}}]}`))
		require.NoError(t, err)
		assert.Equal(t, []string{"tf-lint", "go-test"}, got)
	})

	for name, c := range map[string]struct {
		body string
		want error
	}{
		"required の規則が無ければ0件のエラー": {`{"rules": [{"type": "deletion"}]}`, ErrNone},
		"規則の一覧が空なら0件のエラー":         {`{"rules": [{"type": "required_status_checks", "parameters": {"required_status_checks": []}}]}`, ErrNone},
		"JSON でなければ読めない":          {"nope", ErrRead},
		"rules の形が違えば読めない":        {`{"rules": {}}`, ErrRead},
		"context が空なら読めない":        {`{"rules": [{"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": ""}]}}]}`, ErrRead},
		"context を欠けば読めない":        {`{"rules": [{"type": "required_status_checks", "parameters": {"required_status_checks": [{"integration_id": 1}]}}]}`, ErrRead},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := read(write(t, c.body))
			require.ErrorIs(t, err, c.want)
		})
	}

	t.Run("ファイルが無ければ読めない", func(t *testing.T) {
		t.Parallel()

		_, err := read(filepath.Join(t.TempDir(), "missing.json"))
		require.ErrorIs(t, err, ErrRead)
	})
}

func TestReadDir(t *testing.T) {
	t.Parallel()

	const deletion = `{"rules": [{"type": "deletion"}]}`
	required := func(contexts ...string) string {
		items := make([]string, 0, len(contexts))
		for _, c := range contexts {
			items = append(items, `{"context": "`+c+`"}`)
		}
		return `{"rules": [{"type": "required_status_checks", "parameters": {"required_status_checks": [` + strings.Join(items, ", ") + `]}}]}`
	}
	build := func(t *testing.T, files map[string]string) string {
		t.Helper()

		dir := t.TempDir()
		for name, body := range files {
			p := filepath.Join(dir, name)
			require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
			require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		}

		return dir
	}

	t.Run("ファイル名の順に、各ファイルの宣言の順で、宣言したファイルとともに返す", func(t *testing.T) {
		t.Parallel()

		dir := build(t, map[string]string{
			"lines.json":  required("gate"),
			"common.json": deletion,
			"deploy.json": required("deploy-source-check", "line-gate"),
		})
		got, err := ReadDir(dir)
		require.NoError(t, err)
		assert.Equal(t, []Context{
			{Name: "deploy-source-check", File: filepath.Join(dir, "deploy.json")},
			{Name: "line-gate", File: filepath.Join(dir, "deploy.json")},
			{Name: "gate", File: filepath.Join(dir, "lines.json")},
		}, got)
	})

	t.Run(".json でないファイルとサブディレクトリは読まない", func(t *testing.T) {
		t.Parallel()

		dir := build(t, map[string]string{
			"lines.json":     required("gate"),
			"README.md":      "nope",
			"sub/other.json": required("other"),
		})
		got, err := ReadDir(dir)
		require.NoError(t, err)
		assert.Equal(t, []Context{{Name: "gate", File: filepath.Join(dir, "lines.json")}}, got)
	})

	t.Run(".json で終わる名前のディレクトリと、.json の後ろに続きのあるファイルは読まない", func(t *testing.T) {
		t.Parallel()

		dir := build(t, map[string]string{
			"lines.json":        required("gate"),
			"x.json/other.json": required("other"),
			"deploy.json.bak":   required("stale"),
			"deploy.json~":      "nope",
		})
		got, err := ReadDir(dir)
		require.NoError(t, err)
		assert.Equal(t, []Context{{Name: "gate", File: filepath.Join(dir, "lines.json")}}, got)
	})

	for name, c := range map[string]struct {
		files map[string]string
		want  error
	}{
		"ruleset が1つも無ければ0件のエラー":              {map[string]string{"README.md": "x"}, ErrNone},
		"どの ruleset も required を持たなければ0件のエラー": {map[string]string{"common.json": deletion}, ErrNone},
		"解釈できない ruleset が1つでもあれば読めない":         {map[string]string{"lines.json": required("gate"), "broken.json": "nope"}, ErrRead},
		"context の空な ruleset が1つでもあれば読めない":    {map[string]string{"lines.json": required("gate"), "deploy.json": required("")}, ErrRead},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := ReadDir(build(t, c.files))
			require.ErrorIs(t, err, c.want)
		})
	}

	t.Run("空のディレクトリは0件のエラー", func(t *testing.T) {
		t.Parallel()

		_, err := ReadDir(t.TempDir())
		require.ErrorIs(t, err, ErrNone)
	})

	t.Run("ディレクトリが無ければ読めない", func(t *testing.T) {
		t.Parallel()

		_, err := ReadDir(filepath.Join(t.TempDir(), "missing"))
		require.ErrorIs(t, err, ErrRead)
	})
}
