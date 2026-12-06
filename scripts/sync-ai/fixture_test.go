package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"
	"github.com/stretchr/testify/require"
)

const (
	contractRel = contractDir + "/commit-contract.md"
	contractMD  = "# 転送契約\n\n- name: commit\n"
	targetRel   = ".codex/skills/commit"
)

// repo は、契約と既存の Codex 側のスキルを持つリポジトリ直下を一時ディレクトリへ建て、そのパスを返します。
func repo(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	writeFile(t, root, contractRel, contractMD)
	writeFile(t, root, targetRel+"/SKILL.md", "# commit\n")
	writeFile(t, root, ".codex/skills/other/SKILL.md", "# other\n")

	return root
}

func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()

	path := filepath.Join(root, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
}

// fakeCodex は、受け取った引数を rec/args へ 1 行ずつ、標準入力を rec/stdin へ書き、action を実行して code で終わる
// 偽の codex を書き、そのパスと rec のパスを返します。
func fakeCodex(t *testing.T, action string, code int) (string, string) {
	t.Helper()

	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	require.NoError(t, os.Mkdir(rec, 0o750))

	path := filepath.Join(dir, "codex")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + rec + "/args'\ncat > '" + rec + "/stdin'\n" +
		action + "\nexit " + strconv.Itoa(code) + "\n"
	fakeexec.Write(t, path, body, 0o700)

	return path, rec
}

func testDeps(root, codexPath string) deps {
	return deps{
		root:     func() (string, error) { return root, nil },
		lookPath: func(string) (string, error) { return codexPath, nil },
		now:      func() time.Time { return time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC) },
	}
}
