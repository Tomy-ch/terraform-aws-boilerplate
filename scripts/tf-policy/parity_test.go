package main

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	conftestVersion = "Conftest: 0.71.1\nOPA: 1.21.1\n"
	opaVersion      = "Version: 1.21.1\nBuild Commit: x\nRego Version: v1\n"
)

func Test_readOutput(t *testing.T) {
	t.Parallel()

	t.Run("ファイルの中身を返す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"v.txt": opaVersion})
		got, err := readOutput(filepath.Join(dir, "v.txt"))
		require.NoError(t, err)
		assert.Equal(t, opaVersion, got)
	})

	t.Run("ファイルが無ければ errRead", func(t *testing.T) {
		t.Parallel()
		_, err := readOutput(filepath.Join(t.TempDir(), "none"))
		require.ErrorIs(t, err, errRead)
	})
}

func Test_runOpaParity(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T, conftest, opa string) []string {
		t.Helper()
		dir := tree(t, map[string]string{"c.txt": conftest, "o.txt": opa})
		return []string{"-conftest", filepath.Join(dir, "c.txt"), "-opa", filepath.Join(dir, "o.txt")}
	}

	t.Run("版が同じなら成功し、版を出す", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		require.NoError(t, runOpaParity(setup(t, conftestVersion, opaVersion), &out))
		assert.Equal(t, "✅ opa 1.21.1 は Conftest の内蔵の OPA と同じ版です\n", out.String())
	})

	t.Run("版が違えば両方を名指して errFailed", func(t *testing.T) {
		t.Parallel()
		err := runOpaParity(setup(t, conftestVersion, "Version: 1.23.0\n"), &bytes.Buffer{})
		require.ErrorIs(t, err, errFailed)
		assert.Contains(t, err.Error(), "opa の版 1.23.0 が、Conftest の内蔵の OPA の版 1.21.1 と違います")
	})

	t.Run("Conftest の出力に OPA の行が無ければ errRead", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runOpaParity(setup(t, "Conftest: 0.71.1\n", opaVersion), &bytes.Buffer{}), errRead)
	})

	t.Run("opa の出力が空なら errRead", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runOpaParity(setup(t, conftestVersion, ""), &bytes.Buffer{}), errRead)
	})

	t.Run("引数の誤りは errUsage", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runOpaParity([]string{"-conftest", "c"}, &bytes.Buffer{}), errUsage)
	})
}
