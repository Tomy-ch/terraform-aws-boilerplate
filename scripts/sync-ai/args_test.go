package main

import (
	"flag"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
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

		t.Run("tmp 自身が symlink でも、その先の置き場の契約を読む", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			elsewhere := t.TempDir()
			writeFile(t, elsewhere, "skills/sync-ai/c.md", contractMD)
			require.NoError(t, os.Symlink(elsewhere, filepath.Join(root, "tmp")))

			_, body, err := readContract(root, contractDir+"/c.md")
			require.NoError(t, err)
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

		t.Run("契約そのものが symlink なら、置き場の中を指していても errContract", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			require.NoError(t, os.Symlink(filepath.Join(root, contractRel), filepath.Join(root, contractDir, "link.md")))

			_, _, err := readContract(root, contractDir+"/link.md")
			require.ErrorIs(t, err, errContract)
		})

		for _, rel := range placeDirs {
			t.Run("置き場の段の "+rel+" 自身が symlink なら、置き場の中を指していても errContract", func(t *testing.T) {
				t.Parallel()

				root := t.TempDir()
				actual := filepath.Join(root, "tmp/actual")
				writeFile(t, actual, "sync-ai/c.md", contractMD)
				writeFile(t, actual, "c.md", contractMD)

				dest := actual
				if rel == contractDir {
					require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp/skills"), 0o750))
					dest = filepath.Join(actual, "sync-ai")
				}

				require.NoError(t, os.Symlink(dest, filepath.Join(root, filepath.FromSlash(rel))))

				_, _, err := readContract(root, contractDir+"/c.md")
				require.ErrorIs(t, err, errContract)
			})
		}

		t.Run("置き場から契約までの途中のディレクトリが symlink なら errContract", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			outside := t.TempDir()
			writeFile(t, outside, "c.md", contractMD)
			require.NoError(t, os.Symlink(outside, filepath.Join(root, contractDir, "linked")))

			_, _, err := readContract(root, contractDir+"/linked/c.md")
			require.ErrorIs(t, err, errContract)
		})

		t.Run("置き場の中のディレクトリは errContract", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			require.NoError(t, os.Mkdir(filepath.Join(root, contractDir, "dir"), 0o750))

			_, _, err := readContract(root, contractDir+"/dir")
			require.ErrorIs(t, err, errContract)
		})

		t.Run("通常のファイルでないもの（FIFO）は読まずに errContract", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			require.NoError(t, syscall.Mkfifo(filepath.Join(root, contractDir, "fifo.md"), 0o600))

			_, _, err := readContract(root, contractDir+"/fifo.md")
			require.ErrorIs(t, err, errContract)
		})
	})
}

func Test_lastMessagePath(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("まだ無ければ、契約の拡張子を .last-message.md に替えたパス", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			got, err := lastMessagePath(filepath.Join(root, contractRel))
			require.NoError(t, err)
			assert.Equal(t, filepath.Join(root, contractDir, "commit-contract.last-message.md"), got)
		})

		t.Run("拡張子の無い契約には .last-message.md を足す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			got, err := lastMessagePath(filepath.Join(root, contractDir, "c"))
			require.NoError(t, err)
			assert.Equal(t, filepath.Join(root, contractDir, "c.last-message.md"), got)
		})

		t.Run("前回の通常のファイルが在れば、そのパスを返す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			writeFile(t, root, contractDir+"/commit-contract.last-message.md", "前回\n")

			got, err := lastMessagePath(filepath.Join(root, contractRel))
			require.NoError(t, err)
			assert.Equal(t, filepath.Join(root, contractDir, "commit-contract.last-message.md"), got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("symlink が在れば、Codex に辿らせず errContract", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			require.NoError(t, os.Symlink(filepath.Join(root, "AGENTS.md"),
				filepath.Join(root, contractDir, "commit-contract.last-message.md")))

			_, err := lastMessagePath(filepath.Join(root, contractRel))
			require.ErrorIs(t, err, errContract)
		})

		t.Run("ディレクトリが在れば errContract", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			require.NoError(t, os.Mkdir(filepath.Join(root, contractDir, "commit-contract.last-message.md"), 0o750))

			_, err := lastMessagePath(filepath.Join(root, contractRel))
			require.ErrorIs(t, err, errContract)
		})

		t.Run("確かめられなければ errContract", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "検索権の無いディレクトリを root は辿れてしまう")

			root := repo(t)
			dir := filepath.Join(root, contractDir)
			require.NoError(t, os.Chmod(dir, 0o600))
			t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })

			_, err := lastMessagePath(filepath.Join(root, contractRel))
			require.ErrorIs(t, err, errContract)
		})
	})
}

func Test_checkPlace(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("create なら無い段を tmp から作る", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			require.NoError(t, checkPlace(root, true))
			assert.DirExists(t, filepath.Join(root, contractDir))
		})

		t.Run("在る置き場はそのまま通す", func(t *testing.T) {
			t.Parallel()

			require.NoError(t, checkPlace(repo(t), false))
		})

		t.Run("tmp 自身の symlink は許す", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			elsewhere := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(elsewhere, "skills/sync-ai"), 0o750))
			require.NoError(t, os.Symlink(elsewhere, filepath.Join(root, "tmp")))

			require.NoError(t, checkPlace(root, false))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("create でなく置き場が無ければ、作らずにエラー", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			require.ErrorIs(t, checkPlace(root, false), fs.ErrNotExist)
			assert.NoDirExists(t, filepath.Join(root, "tmp"))
		})

		for _, rel := range placeDirs {
			for _, create := range []bool{false, true} {
				t.Run(rel+" が symlink ならエラーで、その先に作らない（create="+strconv.FormatBool(create)+"）", func(t *testing.T) {
					t.Parallel()

					root := t.TempDir()
					outside := t.TempDir()
					path := filepath.Join(root, filepath.FromSlash(rel))
					require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
					require.NoError(t, os.Symlink(outside, path))

					require.Error(t, checkPlace(root, create))

					entries, err := os.ReadDir(outside)
					require.NoError(t, err)
					assert.Empty(t, entries)
				})
			}

			t.Run(rel+" がファイルならエラー", func(t *testing.T) {
				t.Parallel()

				root := t.TempDir()
				writeFile(t, root, rel, "x")

				require.Error(t, checkPlace(root, true))
			})
		}
	})
}
