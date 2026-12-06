package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_parseArgs(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("繰り返した -target を順に集め、-model と -timeout を受ける", func(t *testing.T) {
			t.Parallel()

			got, err := parseArgs([]string{"-contract", "c.md", "-target", "a", "-target", "b", "-model", "m1", "-timeout", "5m"}, io.Discard)
			require.NoError(t, err)
			assert.Equal(t, options{contract: "c.md", targets: []string{"a", "b"}, model: "m1", timeout: 5 * time.Minute}, got)
		})

		t.Run("-timeout を省けば既定の上限", func(t *testing.T) {
			t.Parallel()

			got, err := parseArgs([]string{"-contract", "c.md", "-target", "a"}, io.Discard)
			require.NoError(t, err)
			assert.Equal(t, defaultTimeout, got.timeout)
			assert.Empty(t, got.model)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			args []string
		}{
			{"-contract が無い", []string{"-target", "a"}},
			{"-target が無い", []string{"-contract", "c.md"}},
			{"-timeout が 0", []string{"-contract", "c.md", "-target", "a", "-timeout", "0s"}},
			{"-timeout が負", []string{"-contract", "c.md", "-target", "a", "-timeout", "-1m"}},
			{"余った引数がある", []string{"-contract", "c.md", "-target", "a", "extra"}},
			{"知らない flag", []string{"-contract", "c.md", "-target", "a", "-force"}},
		}

		for _, tc := range cases {
			t.Run(tc.name+"なら errUsage", func(t *testing.T) {
				t.Parallel()

				_, err := parseArgs(tc.args, io.Discard)
				require.ErrorIs(t, err, errUsage)
			})
		}

		t.Run("-h は flag.ErrHelp", func(t *testing.T) {
			t.Parallel()

			_, err := parseArgs([]string{"-h"}, io.Discard)
			require.ErrorIs(t, err, flag.ErrHelp)
		})
	})
}

func Test_validateTarget(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			raw  string
			want string
		}{
			{"既存のスキルのディレクトリ", targetRel, targetRel},
			{"末尾の / を落とす", targetRel + "/", targetRel},
			{"スキルの中のファイル", targetRel + "/agents/openai.yaml", targetRel + "/agents/openai.yaml"},
			{"まだ無いエージェント", ".codex/agents/review-verifier.toml", ".codex/agents/review-verifier.toml"},
			{"途中の . を畳む", ".codex/skills/./commit", targetRel},
		}

		for _, tc := range cases {
			t.Run(tc.name+"を受ける", func(t *testing.T) {
				t.Parallel()

				got, err := validateTarget(repo(t), tc.raw)
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			raw  string
		}{
			{"空", ""},
			{"絶対パス", "/repo/.codex/skills/commit"},
			{".claude の下", ".claude/skills/commit"},
			{"AGENTS.md", "AGENTS.md"},
			{"置き場そのもの", ".codex/skills"},
			{"置き場そのものに / を付けたもの", ".codex/agents/"},
			{".codex そのもの", ".codex"},
			{"前方だけ一致する隣のディレクトリ", ".codex/skillsx/commit"},
			{"置き場から親へ遡る", ".codex/skills/../../AGENTS.md"},
			{"置き場から隣へ遡る", ".codex/skills/../config.toml"},
		}

		for _, tc := range cases {
			t.Run(tc.name+"は errTarget", func(t *testing.T) {
				t.Parallel()

				_, err := validateTarget(repo(t), tc.raw)
				require.ErrorIs(t, err, errTarget)
			})
		}

		t.Run("途中が symlink なら errTarget", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			outside := t.TempDir()
			require.NoError(t, os.Symlink(outside, filepath.Join(root, ".codex/skills/linked")))

			_, err := validateTarget(root, ".codex/skills/linked/SKILL.md")
			require.ErrorIs(t, err, errTarget)
		})

		t.Run(".codex 自身が symlink なら errTarget", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(root, ".codex")))

			_, err := validateTarget(root, targetRel)
			require.ErrorIs(t, err, errTarget)
		})
	})
}

func Test_readContract(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("置き場の中の相対パスを直下から解決し、絶対パスと本文を返す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			path, body, err := readContract(root, contractRel)
			require.NoError(t, err)
			assert.Equal(t, filepath.Join(root, contractRel), path)
			assert.Equal(t, contractMD, body)
		})

		t.Run("置き場の中の絶対パスを受ける", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			path, _, err := readContract(root, filepath.Join(root, contractRel))
			require.NoError(t, err)
			assert.Equal(t, filepath.Join(root, contractRel), path)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			rel  string
		}{
			{"置き場の外", "AGENTS.md"},
			{"置き場から親へ遡る", contractDir + "/../../../AGENTS.md"},
			{"前方だけ一致する隣のディレクトリ", "tmp/skills/sync-ai-other/c.md"},
			{"置き場そのもの", contractDir},
			{"置き場の中の無いファイル", contractDir + "/missing.md"},
		}

		for _, tc := range cases {
			t.Run(tc.name+"は errContract", func(t *testing.T) {
				t.Parallel()

				root := repo(t)
				writeFile(t, root, "AGENTS.md", "# x\n")
				writeFile(t, root, "tmp/skills/sync-ai-other/c.md", "# x\n")

				_, _, err := readContract(root, tc.rel)
				require.ErrorIs(t, err, errContract)
			})
		}

		t.Run("空白だけの契約は errContract", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			writeFile(t, root, contractDir+"/blank.md", " \n\t\n")

			_, _, err := readContract(root, contractDir+"/blank.md")
			require.ErrorIs(t, err, errContract)
		})
	})
}
