package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_codexExitError_Error(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("Codex の終了コードを文面に入れる", func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, (&codexExitError{code: 9}).Error(), "終了コード 9")
		})

		t.Run("シグナルで終わったなら、終了コードではなくシグナルと書く", func(t *testing.T) {
			t.Parallel()

			msg := (&codexExitError{code: -1}).Error()
			assert.Contains(t, msg, "シグナル")
			assert.NotContains(t, msg, "-1")
		})
	})
}

func Test_execute(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("Codex が対象を書いて成功すれば 0 を返し、stderr へ何も書かない", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, "echo changed >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'", 0)

			var stdout, stderr bytes.Buffer

			code := execute([]string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			assert.Equal(t, 0, code)
			assert.Empty(t, stderr.String())
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("失敗はエラーを stderr へ 1 行書き、対応する終了コードを返す", func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := execute([]string{"-target", targetRel}, &stdout, &stderr, testDeps(repo(t), "/nonexistent"))
			assert.Equal(t, exitUsage, code)
			assert.Contains(t, stderr.String(), "sync-ai: ")
			assert.Contains(t, stderr.String(), "-contract がありません")
		})

		t.Run("Codex が sync-ai の番号と重なる終了コードで終われば 8 を返し、Codex の終了コードを stderr へ書く", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, "echo changed >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'", exitLeaseHeld)

			var stdout, stderr bytes.Buffer

			code := execute([]string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			assert.Equal(t, exitCodexFailed, code)
			assert.Contains(t, stderr.String(), "終了コード 3")
		})

		t.Run("対象の外のファイルの実行権だけが変われば 6 を返す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, "echo changed >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'\n"+
				"chmod +x '"+filepath.Join(root, ".codex/skills/other/SKILL.md")+"'", 0)

			var stdout, stderr bytes.Buffer

			code := execute([]string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			assert.Equal(t, exitOutsideTargets, code)
			assert.Contains(t, stdout.String(), "M .codex/skills/other/SKILL.md")
		})

		t.Run("-h は使い方だけを書き、エラーの行を足さずに 2 を返す", func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			code := execute([]string{"-h"}, &stdout, &stderr, testDeps(repo(t), "/nonexistent"))
			assert.Equal(t, exitUsage, code)
			assert.Contains(t, stderr.String(), "-contract")
			assert.NotContains(t, stderr.String(), "sync-ai: ")
		})
	})
}

func Test_exitCode(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			err  error
			want int
		}{
			{"エラーが無ければ 0", nil, 0},
			{"使い方の誤りは 2", xerrors.Wrap(errUsage, "x"), exitUsage},
			{"契約を読めなければ 2", xerrors.Wrap(errContract, "x"), exitUsage},
			{"対象の誤りは 2", xerrors.Wrap(errTarget, "x"), exitUsage},
			{"-h は 2", flag.ErrHelp, exitUsage},
			{"リースの保持は 3", xerrors.Wrap(errLeaseHeld, "x"), exitLeaseHeld},
			{"codex の不在は 4", xerrors.Wrap(errCodexAbsent, "x"), exitCodexAbsent},
			{"何も書かなかった成功は 5", errNoChange, exitNoChange},
			{"対象の外の変更は 6", xerrors.Wrap(errOutsideTargets, "x"), exitOutsideTargets},
			{"上限で止めたなら 7", xerrors.Wrap(errTimeout, "x"), exitTimeout},
			{"Codex の失敗は、Codex の終了コードによらず 8", &codexExitError{code: 9}, exitCodexFailed},
			{"Codex の終了コードが sync-ai の番号と重なっても 8", &codexExitError{code: exitLeaseHeld}, exitCodexFailed},
			{"Codex の終了コードが 1 でも 8", &codexExitError{code: 1}, exitCodexFailed},
			{"Codex がシグナルで終わったなら 8", &codexExitError{code: -1}, exitCodexFailed},
			{"シグナルを受けて Codex を止めたなら 1", errInterrupted, exitFailure},
			{"ほかのエラーは 1", errors.New("x"), exitFailure},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				assert.Equal(t, tc.want, exitCode(tc.err))
			})
		}
	})
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("組んだ引数と契約を含む前置きで Codex を起動し、対象の変更を報告してリースを手放す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, rec := fakeCodex(t, "echo changed >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'", 0)

			var stdout, stderr bytes.Buffer

			args := []string{"-contract", contractRel, "-target", targetRel + "/", "-model", "m1"}
			require.NoError(t, run(t.Context(), args, &stdout, &stderr, testDeps(root, codex)))

			gotArgs, err := os.ReadFile(filepath.Join(rec, "args"))
			require.NoError(t, err)

			lastMessage := filepath.Join(root, contractDir, "commit-contract.last-message.md")
			assert.Equal(t, strings.Join(codexArgs(root, lastMessage, "m1", []string{targetRel}), "\n")+"\n", string(gotArgs))

			stdin, err := os.ReadFile(filepath.Join(rec, "stdin"))
			require.NoError(t, err)
			assert.True(t, strings.HasSuffix(string(stdin), contractMD))
			assert.Contains(t, string(stdin), "- `"+targetRel+"`\n")

			assert.Contains(t, stdout.String(), "変更あり: "+targetRel+"（1 件）")
			assert.Contains(t, stdout.String(), "M "+targetRel+"/SKILL.md")
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("Codex が tmp/ の下へ書いたものは対象の外の変更に数えない", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, "echo x >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'\n"+
				"echo x > '"+filepath.Join(root, "tmp/scratch.md")+"'", 0)

			var stdout, stderr bytes.Buffer

			require.NoError(t, run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex)))
			assert.NotContains(t, stdout.String(), "tmp/scratch.md")
		})

		t.Run("まだ無いスキルの root を作って Codex へ渡し、書かれたものを変更として数える", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			skill := filepath.Join(root, ".codex/skills/new/SKILL.md")
			codex, rec := fakeCodex(t, "echo x > '"+skill+"'", 0)

			var stdout, stderr bytes.Buffer

			require.NoError(t, run(t.Context(), []string{"-contract", contractRel, "-target", ".codex/skills/new"}, &stdout, &stderr, testDeps(root, codex)))
			assert.Contains(t, stdout.String(), "A .codex/skills/new/SKILL.md")

			gotArgs, err := os.ReadFile(filepath.Join(rec, "args"))
			require.NoError(t, err)
			assert.Contains(t, string(gotArgs), "--add-dir\n"+filepath.Join(root, ".codex/skills/new")+"\n")
		})

		t.Run("新しい対象へ書いたものも変更として数える", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			agent := filepath.Join(root, ".codex/agents/review-verifier.toml")
			codex, _ := fakeCodex(t, "mkdir -p '"+filepath.Dir(agent)+"' && echo x > '"+agent+"'", 0)

			var stdout, stderr bytes.Buffer

			args := []string{"-contract", contractRel, "-target", targetRel, "-target", ".codex/agents/review-verifier.toml"}
			require.NoError(t, run(t.Context(), args, &stdout, &stderr, testDeps(root, codex)))
			assert.Contains(t, stdout.String(), "変更なし: "+targetRel)
			assert.Contains(t, stdout.String(), "A .codex/agents/review-verifier.toml")
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("Codex が成功してもどの対象も変わっていなければ errNoChange", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, ":", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errNoChange)
			assert.Contains(t, stdout.String(), "変更なし: "+targetRel)
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("対象の外の .codex/ が消されれば、対象が変わっていても errOutsideTargets", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, "echo x >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'\n"+
				"rm '"+filepath.Join(root, ".codex/skills/other/SKILL.md")+"'", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errOutsideTargets)
			assert.Contains(t, stdout.String(), "D .codex/skills/other/SKILL.md")
		})

		for _, tc := range []struct {
			name string
			rel  string
		}{
			{"AGENTS.md", "AGENTS.md"},
			{".claude/ の下", ".claude/skills/commit/SKILL.md"},
			{".github/ の下", ".github/workflows/ci.yaml"},
		} {
			t.Run(".codex/ の外の"+tc.name+"へ書けば、対象が変わっていても errOutsideTargets", func(t *testing.T) {
				t.Parallel()

				root := repo(t)
				outside := filepath.Join(root, filepath.FromSlash(tc.rel))
				codex, _ := fakeCodex(t, "echo x >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'\n"+
					"mkdir -p '"+filepath.Dir(outside)+"' && echo x > '"+outside+"'", 0)

				var stdout, stderr bytes.Buffer

				err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
				require.ErrorIs(t, err, errOutsideTargets)
				assert.Contains(t, stdout.String(), "A "+tc.rel)
				assert.Contains(t, stdout.String(), "変更あり: "+targetRel)
			})
		}

		t.Run("追跡している .codex/ の外のファイルを消せば errOutsideTargets", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			writeFile(t, root, "AGENTS.md", "# x\n")
			gitIn(t, root, "add", "AGENTS.md")
			codex, _ := fakeCodex(t, "echo x >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'\n"+
				"rm '"+filepath.Join(root, "AGENTS.md")+"'", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errOutsideTargets)
			assert.Contains(t, stdout.String(), "D AGENTS.md")
		})

		t.Run("Codex が 0 以外で終われば、変更を報告してからその終了コードを返す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, "echo x >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'", 9)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))

			var exitErr *codexExitError
			require.ErrorAs(t, err, &exitErr)
			assert.Equal(t, 9, exitErr.code)
			assert.Contains(t, stdout.String(), "変更あり: "+targetRel)
		})

		t.Run("上限を過ぎれば Codex を止め、変更を報告して errTimeout を返し、リースを手放す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, waitForSignal, 0)

			var stdout, stderr bytes.Buffer

			args := []string{"-contract", contractRel, "-target", targetRel, "-timeout", "200ms"}
			err := run(t.Context(), args, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errTimeout)
			assert.Contains(t, stdout.String(), "変更なし: "+targetRel)
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("シグナルで ctx が取り消されれば Codex を止め、変更を報告して errInterrupted を返し、リースと作った root を片付ける", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			// 止められなければ、sleep の後に対象へ書く。
			codex, rec := fakeCodex(t, "sleep 2\necho x > '"+filepath.Join(root, ".codex/skills/new/SKILL.md")+"'", 0)
			ctx, cancel := context.WithCancel(t.Context())
			cancelOnStart(t, rec, cancel)

			var stdout, stderr bytes.Buffer

			err := run(ctx, []string{"-contract", contractRel, "-target", ".codex/skills/new"}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errInterrupted)
			assert.Contains(t, stdout.String(), "変更なし: .codex/skills/new")
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
			assert.NoDirExists(t, filepath.Join(root, ".codex/skills/new"))
		})

		t.Run("git で作業ツリーを一覧にできなければ errSnapshot で、Codex を起動せずリースを手放す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, rec := fakeCodex(t, ":", 0)
			d := testDeps(root, codex)
			d.list = func(context.Context, string) ([]byte, error) { return nil, errors.New("git が無い") }

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, d)
			require.ErrorIs(t, err, errSnapshot)
			assert.NoFileExists(t, filepath.Join(rec, "args"))
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("起動の後の一覧を得られなければ errSnapshot で、報告を書かずにリースを手放す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, rec := fakeCodex(t, "echo x >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'", 0)
			d := testDeps(root, codex)
			calls := 0
			d.list = func(ctx context.Context, dir string) ([]byte, error) {
				calls++
				if calls > 1 {
					return nil, errors.New("git が無い")
				}

				return gitLsFiles(ctx, dir)
			}

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, d)
			require.ErrorIs(t, err, errSnapshot)
			assert.Equal(t, 2, calls)
			assert.FileExists(t, filepath.Join(rec, "args"))
			assert.NotContains(t, stdout.String(), "対象の変更")
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("Codex を起動できなければそのエラーで、報告を書かずにリースと作った root を片付ける", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			missing := filepath.Join(t.TempDir(), "codex")

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", ".codex/skills/new"}, &stdout, &stderr, testDeps(root, missing))
			require.ErrorIs(t, err, fs.ErrNotExist)
			assert.Empty(t, stdout.String())
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
			assert.NoDirExists(t, filepath.Join(root, ".codex/skills/new"))
		})

		t.Run("報告を書けなければそのエラーを返し、リースを手放す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, "echo x >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'", 0)

			var stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, failingWriter{}, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errWriteFailed)
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("リースを手放せなければ、結果を変えずに stderr へ警告を書く", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, "echo x >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'\n"+
				"rm '"+filepath.Join(root, leaseFile)+"'", 0)

			var stdout, stderr bytes.Buffer

			require.NoError(t, run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex)))
			assert.Contains(t, stderr.String(), "リースを手放せません")
		})

		t.Run("書き込み可能な root を作れなければ、Codex を起動せずリースを手放す", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "読み取り専用のディレクトリへ root は書けてしまう")

			root := repo(t)
			skills := filepath.Join(root, ".codex/skills")
			require.NoError(t, os.Chmod(skills, 0o500))
			t.Cleanup(func() { _ = os.Chmod(skills, 0o750) })
			codex, rec := fakeCodex(t, ":", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", ".codex/skills/new"}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, fs.ErrPermission)
			assert.NoFileExists(t, filepath.Join(rec, "args"))
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("置き場が symlink なら errContract で、Codex を起動せずリースを取らない", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			place := filepath.Join(root, contractDir)
			actual := filepath.Join(root, "tmp/actual")
			require.NoError(t, os.Rename(place, actual))
			require.NoError(t, os.Symlink(actual, place))
			codex, rec := fakeCodex(t, ":", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errContract)
			assert.NoFileExists(t, filepath.Join(rec, "args"))
			assert.NoFileExists(t, filepath.Join(actual, ".handoff.lock"))
		})

		t.Run("契約が symlink なら errContract で、Codex を起動しない", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			require.NoError(t, os.Symlink(filepath.Join(root, contractRel), filepath.Join(root, contractDir, "link.md")))
			codex, rec := fakeCodex(t, ":", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractDir + "/link.md", "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errContract)
			assert.NoFileExists(t, filepath.Join(rec, "args"))
		})

		t.Run("最後の応答のパスが symlink なら errContract で、Codex を起動せずリースを取らない", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			require.NoError(t, os.Symlink(filepath.Join(root, ".gitignore"),
				filepath.Join(root, contractDir, "commit-contract.last-message.md")))
			codex, rec := fakeCodex(t, ":", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errContract)
			assert.NoFileExists(t, filepath.Join(rec, "args"))
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("リースが在れば Codex を起動せず errLeaseHeld を返し、リースを残す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			writeFile(t, root, leaseFile, "held\n")
			codex, rec := fakeCodex(t, ":", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errLeaseHeld)
			assert.NoFileExists(t, filepath.Join(rec, "args"))

			held, err := os.ReadFile(filepath.Join(root, leaseFile))
			require.NoError(t, err)
			assert.Equal(t, "held\n", string(held))
		})

		t.Run("codex が PATH に無ければ errCodexAbsent を返し、リースを取らない", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			d := testDeps(root, "")
			d.lookPath = func(string) (string, error) { return "", errors.New("not found") }

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, d)
			require.ErrorIs(t, err, errCodexAbsent)
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})

		t.Run("対象が許された場所の外なら、契約を読む前に errTarget", func(t *testing.T) {
			t.Parallel()

			codex, rec := fakeCodex(t, ":", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", "missing.md", "-target", ".claude/skills/commit"}, &stdout, &stderr, testDeps(repo(t), codex))
			require.ErrorIs(t, err, errTarget)
			assert.NoFileExists(t, filepath.Join(rec, "args"))
		})

		t.Run("契約が無ければ errContract で、Codex を起動しない", func(t *testing.T) {
			t.Parallel()

			codex, rec := fakeCodex(t, ":", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractDir + "/missing.md", "-target", targetRel}, &stdout, &stderr, testDeps(repo(t), codex))
			require.ErrorIs(t, err, errContract)
			assert.NoFileExists(t, filepath.Join(rec, "args"))
		})

		t.Run("リポジトリの直下を解決できなければ、そのエラーを返す", func(t *testing.T) {
			t.Parallel()

			sentinel := errors.New("直下ではない")
			d := testDeps("", "")
			d.root = func() (string, error) { return "", sentinel }

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, d)
			require.ErrorIs(t, err, sentinel)
		})

		t.Run(".codex/ を読めなければ errSnapshot で、Codex を起動せずリースを手放す", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "読めないファイルを root は読めてしまう")

			root := repo(t)
			unreadable := filepath.Join(root, ".codex/skills/other/SKILL.md")
			require.NoError(t, os.Chmod(unreadable, 0o000))
			codex, rec := fakeCodex(t, ":", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errSnapshot)
			assert.NoFileExists(t, filepath.Join(rec, "args"))
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
		})
	})
}

func Test_verdict(t *testing.T) {
	t.Parallel()

	inside := []change{{kind: "M", path: targetRel + "/SKILL.md"}}
	outside := []change{{kind: "A", path: ".codex/skills/other/x"}}
	codexErr := &codexExitError{code: 9}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("Codex が成功し対象が変わっていれば nil", func(t *testing.T) {
			t.Parallel()

			require.NoError(t, verdict(nil, inside, nil))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("対象の外の変更は Codex の失敗より先に errOutsideTargets で、Codex の失敗を文面に添える", func(t *testing.T) {
			t.Parallel()

			err := verdict(codexErr, inside, outside)
			require.ErrorIs(t, err, errOutsideTargets)
			assert.Contains(t, err.Error(), "終了コード 9")
		})

		t.Run("Codex が成功し対象の外だけが変われば errOutsideTargets", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, verdict(nil, nil, outside), errOutsideTargets)
		})

		t.Run("Codex の失敗は、対象が変わっていてもそのエラー", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, verdict(codexErr, inside, nil), codexErr)
		})

		t.Run("Codex が失敗し何も変わっていなければ errNoChange ではなく Codex のエラー", func(t *testing.T) {
			t.Parallel()

			err := verdict(codexErr, nil, nil)
			require.ErrorIs(t, err, codexErr)
			require.NotErrorIs(t, err, errNoChange)
		})

		t.Run("Codex が成功し何も変わっていなければ errNoChange", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, verdict(nil, nil, nil), errNoChange)
		})
	})
}

func Test_gitLsFiles(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("追跡しているものと、.gitignore が無視しない追跡していないものを NUL 区切りで返し、無視するものは返さない", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			writeFile(t, root, "AGENTS.md", "# x\n")
			gitIn(t, root, "add", "AGENTS.md")

			out, err := gitLsFiles(t.Context(), root)
			require.NoError(t, err)
			assert.ElementsMatch(t, []string{
				"AGENTS.md", ".gitignore", targetRel + "/SKILL.md", ".codex/skills/other/SKILL.md",
			}, strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00"))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("リポジトリでなければ、git の stderr を添えたエラー", func(t *testing.T) {
			t.Parallel()

			_, err := gitLsFiles(t.Context(), t.TempDir())

			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr)
			assert.NotZero(t, exitErr.ExitCode())
			assert.Regexp(t, `git ls-files: [^:\s]`, err.Error(), "git の stderr を添える")
		})
	})
}
