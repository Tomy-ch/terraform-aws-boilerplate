package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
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
			{"Codex の終了コードはそのまま", &codexExitError{code: 9}, 9},
			{"Codex がシグナルで終わったなら 1", &codexExitError{code: -1}, exitFailure},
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
			assert.Equal(t, strings.Join(codexArgs(root, lastMessage, "m1"), "\n")+"\n", string(gotArgs))

			stdin, err := os.ReadFile(filepath.Join(rec, "stdin"))
			require.NoError(t, err)
			assert.True(t, strings.HasSuffix(string(stdin), contractMD))
			assert.Contains(t, string(stdin), "- `"+targetRel+"`\n")

			assert.Contains(t, stdout.String(), "変更あり: "+targetRel+"（1 件）")
			assert.Contains(t, stdout.String(), "M "+targetRel+"/SKILL.md")
			assert.NoFileExists(t, filepath.Join(root, leaseFile))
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

		t.Run("対象の外の .codex/ が変われば、対象が変わっていても errOutsideTargets", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			codex, _ := fakeCodex(t, "echo x >> '"+filepath.Join(root, targetRel, "SKILL.md")+"'\n"+
				"rm '"+filepath.Join(root, ".codex/skills/other/SKILL.md")+"'", 0)

			var stdout, stderr bytes.Buffer

			err := run(t.Context(), []string{"-contract", contractRel, "-target", targetRel}, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errOutsideTargets)
			assert.Contains(t, stdout.String(), "D .codex/skills/other/SKILL.md")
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
			codex, _ := fakeCodex(t, "exec sleep 10", 0)

			var stdout, stderr bytes.Buffer

			args := []string{"-contract", contractRel, "-target", targetRel, "-timeout", "200ms"}
			err := run(t.Context(), args, &stdout, &stderr, testDeps(root, codex))
			require.ErrorIs(t, err, errTimeout)
			assert.Contains(t, stdout.String(), "変更なし: "+targetRel)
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

		t.Run("対象の外の変更は Codex の失敗より先に errOutsideTargets", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, verdict(codexErr, inside, outside), errOutsideTargets)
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
