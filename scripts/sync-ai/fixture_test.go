package main

import (
	"context"
	"os"
	"os/exec"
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
	// waitForSignal は、偽の codex を SIGINT まで待たせる action。sleep を exec すると、exec の直前に届いた SIGINT を
	// trap ごと落とし得るので、trap を保ったまま短い sleep を繰り返す。
	waitForSignal = "while :; do sleep 0.05; done"
)

// repo は、契約と既存の Codex 側のスキルを持ち、tmp/ を無視する git の作業ツリーを一時ディレクトリへ建て、
// そのパスを返します。
func repo(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	gitIn(t, root, "init", "-q")
	writeFile(t, root, ".gitignore", "tmp/\n")
	writeFile(t, root, contractRel, contractMD)
	writeFile(t, root, targetRel+"/SKILL.md", "# commit\n")
	writeFile(t, root, ".codex/skills/other/SKILL.md", "# other\n")

	return root
}

// gitIn は、root で git を args で起動し、失敗すればテストを止めます。
func gitIn(t *testing.T, root string, args ...string) {
	t.Helper()

	out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", root}, args...)...).CombinedOutput()
	require.NoError(t, err, string(out))
}

func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()

	path := filepath.Join(root, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
}

// fakeCodex は、受け取った引数を rec/args へ 1 行ずつ、標準入力を rec/stdin へ書き、action を実行して code で終わる
// 偽の codex を書き、そのパスと rec のパスを返します。SIGINT は最初から受けて 130 で終わる —— 既定のままでは、
// 前置きの cat の間に届いた SIGINT を sh が捨て、続く action が最後まで走る。
func fakeCodex(t *testing.T, action string, code int) (string, string) {
	t.Helper()

	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	require.NoError(t, os.Mkdir(rec, 0o750))

	path := filepath.Join(dir, "codex")
	body := "#!/bin/sh\ntrap 'exit 130' INT\nprintf '%s\\n' \"$@\" > '" + rec + "/args'\ncat > '" + rec + "/stdin'\n" +
		action + "\nexit " + strconv.Itoa(code) + "\n"
	fakeexec.Write(t, path, body, 0o700)

	return path, rec
}

func testDeps(root, codexPath string) deps {
	return deps{
		root:     func() (string, error) { return root, nil },
		lookPath: func(string) (string, error) { return codexPath, nil },
		list:     gitLsFiles,
		now:      func() time.Time { return time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC) },
	}
}

// cancelOnStart は、偽の codex が rec/args を書いた（起動した）後に cancel を呼びます。
func cancelOnStart(t *testing.T, rec string, cancel context.CancelFunc) {
	t.Helper()

	cancelWhenExists(t, filepath.Join(rec, "args"), cancel)
}

// cancelWhenExists は、path が現れた後に cancel を呼びます。
func cancelWhenExists(t *testing.T, path string, cancel context.CancelFunc) {
	t.Helper()

	done := t.Context().Done()

	go func() {
		for {
			if _, err := os.Stat(path); err == nil {
				cancel()

				return
			}

			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
}
