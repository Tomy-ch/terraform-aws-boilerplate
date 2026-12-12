package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_opaVersion(t *testing.T) {
	t.Run("opa version の出力を返す", func(t *testing.T) {
		fakeTools(t, "[]")
		got, err := opaVersion(context.Background(), t.TempDir())
		require.NoError(t, err)
		assert.Equal(t, opaOut, got)
	})
}

func Test_conftestVersion(t *testing.T) {
	t.Run("conftest --version の出力を返す", func(t *testing.T) {
		fakeTools(t, "[]")
		got, err := conftestVersion(context.Background(), t.TempDir())
		require.NoError(t, err)
		assert.Equal(t, conftestOut, got)
	})
}

func Test_opaTest(t *testing.T) {
	t.Run("決めた入力・出力の形式・上限と選択式で opa test を起動し、0 以外の終了コードでも出力を返す", func(t *testing.T) {
		log := fakeTools(t, report(pass("test_pass_a")))
		t.Setenv("FAKE_OPA_EXIT", "2")
		dir := t.TempDir()
		got, err := opaTest(context.Background(), dir, "60s", `^data\..*[a]$`)
		require.NoError(t, err)
		assert.Equal(t, report(pass("test_pass_a")), string(got))
		raw, err := os.ReadFile(filepath.Clean(log))
		require.NoError(t, err)
		assert.Equal(t, `test conftest/plan conftest/hcl/layer/decl.json -f json --timeout 60s --run ^data\..*[a]$`, strings.TrimSpace(string(raw)))
	})
}

func Test_output(t *testing.T) {
	t.Run("道具が無ければ errTool", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		_, err := output(exec.CommandContext(context.Background(), "opa", "version"), t.TempDir())
		require.ErrorIs(t, err, errTool)
	})

	t.Run("シグナルで終わったら errTool", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "opa"), []byte("#!/bin/sh\nkill -9 $$\n"), 0o700))
		t.Setenv("PATH", dir)
		_, err := output(exec.CommandContext(context.Background(), "opa", "version"), t.TempDir())
		require.ErrorIs(t, err, errTool)
	})

	t.Run("作業ディレクトリで起動する", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "opa"), []byte("#!/bin/sh\npwd\n"), 0o700))
		t.Setenv("PATH", dir)
		work, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		got, err := output(exec.CommandContext(context.Background(), "opa", "version"), work)
		require.NoError(t, err)
		assert.Equal(t, work, strings.TrimSpace(string(got)))
	})
}
