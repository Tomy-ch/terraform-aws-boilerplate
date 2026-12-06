package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func reportArgs(out string) []string {
	return []string{"leftovers-report", "-decl", "decl.json", "-region", region, "-out", out}
}

// reportHarness は、ファイルの操作を実物の一時ディレクトリで行う harness。
func reportHarness(t *testing.T, responses map[string]result) (*harness, string) {
	t.Helper()

	h := newHarness(t, responses)
	h.d.readFile = func(path string) ([]byte, error) {
		if path == "decl.json" {
			return []byte(declJSON), nil
		}

		return os.ReadFile(path)
	}
	h.d.writeFile, h.d.mkdirAll, h.d.lstat, h.d.remove = os.WriteFile, os.MkdirAll, os.Lstat, os.Remove
	h.d.getenv = func(k string) string {
		if k == "AWS_PROFILE" {
			return "owner"
		}

		return ""
	}

	return h, filepath.Join(t.TempDir(), "report")
}

func Test_job_leftoversReport(t *testing.T) {
	t.Parallel()

	t.Run("消してよい余剰と消さない余剰の識別子と理由を 0700 の置き場の 0600 の報告へ書き、端末には件数と path だけを出し、消さない余剰があれば1", func(t *testing.T) {
		t.Parallel()

		r := stranded(t)
		r["iam list-roles"] = names(t, "Roles", "RoleName", "tabp-sandbox-ci-apply", pastRun+"-sandbox-ci-plan", "itsb-hand-made")
		h, dir := reportHarness(t, r)

		var out bytes.Buffer
		code := execute(reportArgs(dir), &out, h.d)
		assert.Equal(t, 1, code, out.String())

		path := filepath.Join(dir, reportFile)
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		dinfo, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), dinfo.Mode().Perm())

		raw, err := os.ReadFile(path)
		require.NoError(t, err)

		var got leftoversReport
		require.NoError(t, json.Unmarshal(raw, &got))
		assert.Equal(t, []string{pastRun + "-sandbox-ci-plan"}, got.Leftovers.Roles)
		assert.Equal(t, []string{otherKey}, got.Leftovers.Keys)
		assert.Contains(t, got.Undeletable, held{Resource: "iam-role", ID: "itsb-hand-made", Reason: heldNameForm})

		text := out.String()
		assert.Contains(t, text, "❌ 消さない余剰（識別子と理由は報告にある）\n診断: kind=residue; resource=iam-role; count=1\n")
		assert.Contains(t, text, "報告: "+path+"\n")

		public := strings.Replace(text, "報告: "+path+"\n", "", 1)
		for _, s := range []string{"itsb", "111111111111", otherKey, ownKey, "alias/"} {
			assert.NotContains(t, public, s)
		}

		assert.Equal(t, "", options{mode: "leftovers-report"}.step(), "結果を置かない")
	})

	t.Run("余剰が無ければ空の報告を書き、通る", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, destroyed(t))

		var out bytes.Buffer
		require.Equal(t, 0, execute(reportArgs(dir), &out, h.d), out.String())

		raw, err := os.ReadFile(filepath.Join(dir, reportFile))
		require.NoError(t, err)

		var got leftoversReport
		require.NoError(t, json.Unmarshal(raw, &got))
		assert.Equal(t, 0, got.Leftovers.Count())
		assert.NotNil(t, got.Undeletable)
		assert.Empty(t, got.Undeletable)
	})

	t.Run("AWS_PROFILE が無ければ2で、aws を起動せず報告を書かない", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, stranded(t))
		h.d.getenv = func(string) string { return "" }

		var out bytes.Buffer
		assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d))
		assert.Empty(t, h.aws.calls)
		assert.NoDirExists(t, dir)
		assert.Contains(t, out.String(), "AWS_PROFILE が無い")
	})

	t.Run("列挙の失敗では報告を書かない", func(t *testing.T) {
		t.Parallel()

		r := stranded(t)
		r["kms list-keys"] = result{err: errAWS}
		h, dir := reportHarness(t, r)

		var out bytes.Buffer
		assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d))
		assert.NoFileExists(t, filepath.Join(dir, reportFile))
	})

	t.Run("置き場が所有者のほかに開いていれば書かない", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, stranded(t))
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.Chmod(dir, 0o755))

		var out bytes.Buffer
		assert.Equal(t, 2, execute(reportArgs(dir), &out, h.d))
		assert.NoFileExists(t, filepath.Join(dir, reportFile))
	})

	t.Run("前の報告の権限が広くても 0600 で書き直す", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, destroyed(t))
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, reportFile), []byte("old"), 0o644))

		var out bytes.Buffer
		require.Equal(t, 0, execute(reportArgs(dir), &out, h.d), out.String())

		info, err := os.Stat(filepath.Join(dir, reportFile))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})

	t.Run("入口は -out を要り、-work を受けない", func(t *testing.T) {
		t.Parallel()

		_, err := parseArgs([]string{"leftovers-report", "-decl", "decl.json", "-region", region, "-work", work}, func(string) string { return "" })
		require.ErrorIs(t, err, errUsage)
		_, err = parseArgs(reportArgs("relative/dir"), func(string) string { return "" })
		require.ErrorIs(t, err, errUsage)
	})
}

func Test_job_privateDir(t *testing.T) {
	t.Parallel()

	privateDir := func(t *testing.T, setup func(dir string)) error {
		t.Helper()

		h, dir := reportHarness(t, nil)
		setup(dir)

		return (&job{d: h.d}).privateDir(dir)
	}

	t.Run("無ければ 0700 で作って通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, privateDir(t, func(string) {}))
	})

	for name, setup := range map[string]func(dir string){
		"グループに読める（0750）": func(dir string) {
			_ = os.MkdirAll(dir, 0o700)
			_ = os.Chmod(dir, 0o750)
		},
		"ほかの人に入れる（0701）": func(dir string) {
			_ = os.MkdirAll(dir, 0o700)
			_ = os.Chmod(dir, 0o701)
		},
		"ディレクトリへの symlink": func(dir string) {
			target := dir + "-target"
			_ = os.MkdirAll(target, 0o700)
			_ = os.Symlink(target, dir)
		},
		"ファイル": func(dir string) {
			_ = os.WriteFile(dir, nil, 0o600)
		},
	} {
		t.Run(name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, privateDir(t, setup), errPrecondition)
		})
	}

	t.Run("作れなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		h, dir := reportHarness(t, nil)
		h.d.mkdirAll = func(string, os.FileMode) error { return os.ErrPermission }
		require.ErrorIs(t, (&job{d: h.d}).privateDir(dir), errPrecondition)
	})
}
