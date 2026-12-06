package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_codexArgs(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("承認を求めず workspace-write のまま名指したディレクトリだけを書き込み可能な root へ足し、最後の応答を書かせ、標準入力を読ませる", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, []string{
				"-a", "never",
				"exec",
				"--sandbox", "workspace-write",
				"--add-dir", "/repo/.codex/skills/commit",
				"--add-dir", "/repo/.codex/agents",
				"--cd", "/repo",
				"--color", "never",
				"-o", "/repo/tmp/skills/sync-ai/c.last-message.md",
				"-",
			}, codexArgs("/repo", "/repo/tmp/skills/sync-ai/c.last-message.md", "", []string{targetRel, ".codex/agents"}))
		})

		t.Run("model を渡せば標準入力の - の前へ -m を足す", func(t *testing.T) {
			t.Parallel()

			got := codexArgs("/repo", "/repo/out.md", "m1", []string{targetRel})
			assert.Equal(t, []string{"-m", "m1", "-"}, got[len(got)-3:])
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("ディレクトリが無ければ --add-dir を 1 つも渡さず、.codex/ を書き込み可能にしない", func(t *testing.T) {
			t.Parallel()

			assert.NotContains(t, codexArgs("/repo", "/repo/out.md", "", nil), "--add-dir")
		})
	})
}

func Test_writableRoots(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name    string
			targets []string
			want    []string
		}{
			{"スキルはそのディレクトリ", []string{targetRel}, []string{targetRel}},
			{"スキルの中のファイルもスキルのディレクトリ", []string{targetRel + "/agents/openai.yaml"}, []string{targetRel}},
			{"役は .codex/agents", []string{".codex/agents/x.toml"}, []string{".codex/agents"}},
			{
				"同じディレクトリを重ねず、現れた順に並べる",
				[]string{".codex/agents/x.toml", targetRel + "/SKILL.md", ".codex/agents/y.toml", targetRel},
				[]string{".codex/agents", targetRel},
			},
			{"前方だけ一致する隣のスキルは別のディレクトリ", []string{targetRel, targetRel + "-extra"}, []string{targetRel, targetRel + "-extra"}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				assert.Equal(t, tc.want, writableRoots(tc.targets))
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("対象が無ければ空", func(t *testing.T) {
			t.Parallel()

			assert.Empty(t, writableRoots(nil))
		})
	})
}

func Test_prepareWritableRoots(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("無いディレクトリを途中から作り、後始末で空のものだけを消し、在ったものは残す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			cleanup, err := prepareWritableRoots(root, []string{targetRel, ".codex/skills/new", ".codex/agents"})
			require.NoError(t, err)
			assert.DirExists(t, filepath.Join(root, ".codex/skills/new"))
			assert.DirExists(t, filepath.Join(root, ".codex/agents"))

			writeFile(t, root, ".codex/agents/x.toml", "x")
			cleanup()

			assert.NoDirExists(t, filepath.Join(root, ".codex/skills/new"))
			assert.FileExists(t, filepath.Join(root, ".codex/agents/x.toml"))
			assert.FileExists(t, filepath.Join(root, targetRel, "SKILL.md"))
		})

		t.Run(".codex/ ごと無ければ親から作り、空なら親まで消す", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			cleanup, err := prepareWritableRoots(root, []string{targetRel})
			require.NoError(t, err)
			assert.DirExists(t, filepath.Join(root, targetRel))

			cleanup()
			assert.NoDirExists(t, filepath.Join(root, ".codex"))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("作れなければエラーで、それまでに作ったものを消す", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "読み取り専用のディレクトリへ root は書けてしまう")

			root := repo(t)
			skills := filepath.Join(root, ".codex/skills")
			require.NoError(t, os.Chmod(skills, 0o500))
			t.Cleanup(func() { _ = os.Chmod(skills, 0o750) })

			_, err := prepareWritableRoots(root, []string{".codex/agents", ".codex/skills/new"})
			require.ErrorIs(t, err, fs.ErrPermission)
			assert.NoDirExists(t, filepath.Join(root, ".codex/agents"))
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

	invoke := func(ctx context.Context, t *testing.T, path string, timeout time.Duration) (*bytes.Buffer, error) {
		t.Helper()

		var stdout bytes.Buffer

		err := runCodex(ctx, invocation{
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
			stdout, err := invoke(t.Context(), t, codex, time.Minute)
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
			_, err := invoke(t.Context(), t, codex, time.Minute)

			var exitErr *codexExitError
			require.ErrorAs(t, err, &exitErr)
			assert.Equal(t, 3, exitErr.code)
		})

		t.Run("上限を過ぎれば SIGINT で止めて errTimeout", func(t *testing.T) {
			t.Parallel()

			codex, _ := fakeCodex(t, "exec sleep 10", 0)
			start := time.Now()
			_, err := invoke(t.Context(), t, codex, 200*time.Millisecond)
			require.ErrorIs(t, err, errTimeout)
			require.NotErrorIs(t, err, errInterrupted)
			assert.Less(t, time.Since(start), 5*time.Second)
		})

		t.Run("走っている間に ctx が取り消されれば SIGINT で止めて errInterrupted", func(t *testing.T) {
			t.Parallel()

			codex, rec := fakeCodex(t, "exec sleep 10", 0)
			ctx, cancel := context.WithCancel(t.Context())
			cancelOnStart(t, rec, cancel)

			start := time.Now()
			_, err := invoke(ctx, t, codex, time.Minute)
			require.ErrorIs(t, err, errInterrupted)
			require.NotErrorIs(t, err, errTimeout)
			assert.Less(t, time.Since(start), 5*time.Second)
		})

		t.Run("ctx が起動の前に取り消されていれば起動せず errInterrupted", func(t *testing.T) {
			t.Parallel()

			codex, rec := fakeCodex(t, ":", 0)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			_, err := invoke(ctx, t, codex, time.Minute)
			require.ErrorIs(t, err, errInterrupted)
			assert.NoFileExists(t, filepath.Join(rec, "args"))
		})

		t.Run("起動できなければ codexExitError でも errTimeout でもないエラー", func(t *testing.T) {
			t.Parallel()

			_, err := invoke(t.Context(), t, filepath.Join(t.TempDir(), "missing"), time.Minute)
			require.Error(t, err)

			var exitErr *codexExitError
			assert.NotErrorAs(t, err, &exitErr)
			require.NotErrorIs(t, err, errTimeout)
			require.NotErrorIs(t, err, errInterrupted)
		})
	})
}
