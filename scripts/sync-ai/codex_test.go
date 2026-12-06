package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_codexArgs(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("承認を求めず workspace-write のまま .codex を書き込み可能な root へ足し、最後の応答を書かせ、標準入力を読ませる", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, []string{
				"-a", "never",
				"exec",
				"--sandbox", "workspace-write",
				"--add-dir", "/repo/.codex",
				"--cd", "/repo",
				"--color", "never",
				"-o", "/repo/tmp/skills/sync-ai/c.last-message.md",
				"-",
			}, codexArgs("/repo", "/repo/tmp/skills/sync-ai/c.last-message.md", ""))
		})

		t.Run("model を渡せば標準入力の - の前へ -m を足す", func(t *testing.T) {
			t.Parallel()

			got := codexArgs("/repo", "/repo/out.md", "m1")
			assert.Equal(t, []string{"-m", "m1", "-"}, got[len(got)-3:])
		})
	})
}

func Test_handoffPrompt(t *testing.T) {
	t.Parallel()

	targets := []string{targetRel, ".codex/agents/review-verifier.toml"}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("Codex 側に manage-skill が在れば、それに従わせる", func(t *testing.T) {
			t.Parallel()

			prompt := handoffPrompt(contractMD, targets, true)
			assert.Contains(t, prompt, "`"+receiverWorkflow+"` に従って")
			assert.NotContains(t, prompt, "はありません")
		})

		t.Run("Codex 側に manage-skill が無ければ、無いことを告げて直接書かせ、報告に残させる", func(t *testing.T) {
			t.Parallel()

			prompt := handoffPrompt(contractMD, targets, false)
			assert.Contains(t, prompt, "`"+receiverWorkflow+"` はありません")
			assert.Contains(t, prompt, "受け手の手順が走らなかったことを報告に書いて")
		})

		t.Run("対象をすべて名指しし、契約を区切りの後ろへ手を加えずに置く", func(t *testing.T) {
			t.Parallel()

			prompt := handoffPrompt(contractMD, targets, true)
			for _, target := range targets {
				assert.Contains(t, prompt, "- `"+target+"`\n")
			}

			assert.True(t, strings.HasSuffix(prompt, "--- TRANSFER CONTRACT ---\n\n"+contractMD))
		})

		t.Run("質問しないこと、連鎖を延ばさないこと、書いてはならない場所を求める", func(t *testing.T) {
			t.Parallel()

			prompt := handoffPrompt(contractMD, targets, true)
			for _, want := range []string{
				"質問しない",
				"ほかのエージェントも同期も始めない",
				"`make sync-ai-handoff`",
				"`scripts/sync-ai`",
				"`.claude/**`・`AGENTS.md`・`CODEX.md`",
				"commit・push をしない",
			} {
				assert.Contains(t, prompt, want)
			}
		})
	})
}

func Test_runCodex(t *testing.T) {
	t.Parallel()

	invoke := func(t *testing.T, path string, timeout time.Duration) (*bytes.Buffer, error) {
		t.Helper()

		var stdout bytes.Buffer

		err := runCodex(t.Context(), invocation{
			path: path, dir: t.TempDir(), args: []string{"exec", "-"}, stdin: "プロンプト",
			stdout: &stdout, stderr: &bytes.Buffer{}, timeout: timeout,
		})

		return &stdout, err
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("引数と標準入力を渡し、出力を流し、0 で終われば nil", func(t *testing.T) {
			t.Parallel()

			codex, rec := fakeCodex(t, "echo 出力", 0)
			stdout, err := invoke(t, codex, time.Minute)
			require.NoError(t, err)
			assert.Equal(t, "出力\n", stdout.String())

			args, err := os.ReadFile(filepath.Join(rec, "args"))
			require.NoError(t, err)
			assert.Equal(t, "exec\n-\n", string(args))

			stdin, err := os.ReadFile(filepath.Join(rec, "stdin"))
			require.NoError(t, err)
			assert.Equal(t, "プロンプト", string(stdin))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("0 以外で終われば、その終了コードを持つ codexExitError", func(t *testing.T) {
			t.Parallel()

			codex, _ := fakeCodex(t, ":", 3)
			_, err := invoke(t, codex, time.Minute)

			var exitErr *codexExitError
			require.ErrorAs(t, err, &exitErr)
			assert.Equal(t, 3, exitErr.code)
		})

		t.Run("上限を過ぎれば SIGINT で止めて errTimeout", func(t *testing.T) {
			t.Parallel()

			codex, _ := fakeCodex(t, "exec sleep 10", 0)
			start := time.Now()
			_, err := invoke(t, codex, 200*time.Millisecond)
			require.ErrorIs(t, err, errTimeout)
			assert.Less(t, time.Since(start), 5*time.Second)
		})

		t.Run("起動できなければ codexExitError でも errTimeout でもないエラー", func(t *testing.T) {
			t.Parallel()

			_, err := invoke(t, filepath.Join(t.TempDir(), "missing"), time.Minute)
			require.Error(t, err)

			var exitErr *codexExitError
			assert.NotErrorAs(t, err, &exitErr)
			require.NotErrorIs(t, err, errTimeout)
		})
	})
}
