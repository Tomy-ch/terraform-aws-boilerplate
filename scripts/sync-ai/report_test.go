package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_snapshot(t *testing.T) {
	t.Parallel()

	stubList := func(out []byte, err error) listFunc {
		return func(context.Context, string) ([]byte, error) { return out, err }
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("追跡しているものと追跡していないもののうち、.gitignore が無視しないファイルを .codex/ の外まで直下からのパスで写し、tmp/ は写さない", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			writeFile(t, root, "AGENTS.md", "# x\n")
			gitIn(t, root, "add", "AGENTS.md")
			writeFile(t, root, ".claude/skills/commit/SKILL.md", "# commit\n")

			got, err := snapshot(t.Context(), root, gitLsFiles)
			require.NoError(t, err)
			assert.ElementsMatch(t, []string{
				".gitignore", "AGENTS.md", ".claude/skills/commit/SKILL.md",
				targetRel + "/SKILL.md", ".codex/skills/other/SKILL.md",
			}, slices.Collect(maps.Keys(got)))
		})

		t.Run("内容が同じなら同じ値、違えば違う値", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			first, err := snapshot(t.Context(), root, gitLsFiles)
			require.NoError(t, err)

			again, err := snapshot(t.Context(), root, gitLsFiles)
			require.NoError(t, err)
			assert.Equal(t, first, again)

			writeFile(t, root, targetRel+"/SKILL.md", "# commit 改\n")
			changed, err := snapshot(t.Context(), root, gitLsFiles)
			require.NoError(t, err)
			assert.NotEqual(t, first[targetRel+"/SKILL.md"], changed[targetRel+"/SKILL.md"])
		})

		t.Run("一覧にあって作業ツリーに無いもの（消された追跡ファイル）は写さない", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			got, err := snapshot(t.Context(), root, stubList([]byte(".gitignore\x00gone.md\x00"), nil))
			require.NoError(t, err)
			assert.Equal(t, []string{".gitignore"}, slices.Collect(maps.Keys(got)))
		})

		t.Run("一覧を root で問う", func(t *testing.T) {
			t.Parallel()

			root := repo(t)

			var gotDir string

			list := func(_ context.Context, dir string) ([]byte, error) {
				gotDir = dir

				return []byte(".gitignore\x00"), nil
			}

			_, err := snapshot(t.Context(), root, list)
			require.NoError(t, err)
			assert.Equal(t, root, gotDir)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("git が失敗すれば、狭い範囲へ落とさず errSnapshot", func(t *testing.T) {
			t.Parallel()

			_, err := snapshot(t.Context(), repo(t), stubList(nil, errors.New("git が無い")))
			require.ErrorIs(t, err, errSnapshot)
		})

		t.Run("git のリポジトリでなければ errSnapshot", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			writeFile(t, root, targetRel+"/SKILL.md", "# commit\n")

			_, err := snapshot(t.Context(), root, gitLsFiles)
			require.ErrorIs(t, err, errSnapshot)
		})

		t.Run("一覧が空なら、何も見ずに変更なしと言わず errSnapshot", func(t *testing.T) {
			t.Parallel()

			_, err := snapshot(t.Context(), repo(t), stubList(nil, nil))
			require.ErrorIs(t, err, errSnapshot)
		})

		t.Run("読めないファイルがあれば errSnapshot", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "読めないファイルを root は読めてしまう")

			root := repo(t)
			require.NoError(t, os.Chmod(filepath.Join(root, targetRel, "SKILL.md"), 0o000))

			_, err := snapshot(t.Context(), root, gitLsFiles)
			require.ErrorIs(t, err, errSnapshot)
		})

		t.Run("途中のディレクトリが root の外を指す symlink に替わっていれば、外を読まずに errSnapshot", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			outside := t.TempDir()
			writeFile(t, outside, "SKILL.md", "# 外\n")

			other := filepath.Join(root, ".codex/skills/other")
			require.NoError(t, os.Remove(filepath.Join(other, "SKILL.md")))
			require.NoError(t, os.Remove(other))
			require.NoError(t, os.Symlink(outside, other))

			_, err := snapshot(t.Context(), root, stubList([]byte(".codex/skills/other/SKILL.md\x00"), nil))
			require.ErrorIs(t, err, errSnapshot)
		})

		t.Run("確かめられないパスがあれば errSnapshot", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "検索権の無いディレクトリを root は辿れてしまう")

			root := repo(t)
			dir := filepath.Join(root, ".codex/skills/other")
			require.NoError(t, os.Chmod(dir, 0o600))
			t.Cleanup(func() { _ = os.Chmod(dir, 0o750) })

			_, err := snapshot(t.Context(), root, stubList([]byte(".codex/skills/other/SKILL.md\x00"), nil))
			require.ErrorIs(t, err, errSnapshot)
		})
	})
}

func Test_parseFileList(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("NUL で区切ったパスを順に返す", func(t *testing.T) {
			t.Parallel()

			got, err := parseFileList([]byte("a\x00dir/b c\x00改行\nを含む\x00"))
			require.NoError(t, err)
			assert.Equal(t, []string{"a", "dir/b c", "改行\nを含む"}, got)
		})

		t.Run("末尾が / のもの（追跡していない入れ子のリポジトリ）を受ける", func(t *testing.T) {
			t.Parallel()

			got, err := parseFileList([]byte("nested/\x00"))
			require.NoError(t, err)
			assert.Equal(t, []string{"nested/"}, got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			out  string
		}{
			{"空の出力", ""},
			{"NUL で終わらない出力", "a\x00b"},
			{"NUL だけ", "\x00"},
			{"途中の空のパス", "a\x00\x00b\x00"},
			{"親へ遡るパス", "../a\x00"},
			{"絶対パス", "/etc/passwd\x00"},
		}

		for _, tc := range cases {
			t.Run(tc.name+"は errSnapshot", func(t *testing.T) {
				t.Parallel()

				_, err := parseFileList([]byte(tc.out))
				require.ErrorIs(t, err, errSnapshot)
			})
		}
	})
}

func Test_fingerprint(t *testing.T) {
	t.Parallel()

	openTree := func(t *testing.T) (string, *os.Root) {
		t.Helper()

		dir := t.TempDir()
		tree, err := os.OpenRoot(dir)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tree.Close() })

		return dir, tree
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("通常のファイルは内容の sha256 と実行権のビット", func(t *testing.T) {
			t.Parallel()

			dir, tree := openTree(t)
			writeFile(t, dir, "a", "abc")

			got, err := fingerprint(tree, "a", 0o644)
			require.NoError(t, err)
			assert.Equal(t, "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad exec:000", got)
		})

		t.Run("内容が同じでも実行権のビットが違えば違う値で、読み書きのビットだけの違いは同じ値", func(t *testing.T) {
			t.Parallel()

			dir, tree := openTree(t)
			writeFile(t, dir, "a", "abc")

			plain, err := fingerprint(tree, "a", 0o644)
			require.NoError(t, err)

			exec, err := fingerprint(tree, "a", 0o755)
			require.NoError(t, err)
			assert.NotEqual(t, plain, exec)

			private, err := fingerprint(tree, "a", 0o600)
			require.NoError(t, err)
			assert.Equal(t, plain, private)
		})

		t.Run("symlink は辿らずに指す先", func(t *testing.T) {
			t.Parallel()

			dir, tree := openTree(t)
			require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(dir, "link")))

			got, err := fingerprint(tree, "link", fs.ModeSymlink|0o777)
			require.NoError(t, err)
			assert.Equal(t, "symlink:/etc/passwd", got)
		})

		t.Run("通常のファイルでも symlink でもないものは種別", func(t *testing.T) {
			t.Parallel()

			dir, tree := openTree(t)
			require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600))

			got, err := fingerprint(tree, "fifo", fs.ModeNamedPipe|0o600)
			require.NoError(t, err)
			assert.Equal(t, "mode:"+fs.ModeNamedPipe.String(), got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("無いファイルはエラー", func(t *testing.T) {
			t.Parallel()

			_, tree := openTree(t)

			_, err := fingerprint(tree, "missing", 0)
			require.ErrorIs(t, err, fs.ErrNotExist)
		})

		t.Run("symlink でないものを symlink として読めばエラー", func(t *testing.T) {
			t.Parallel()

			dir, tree := openTree(t)
			writeFile(t, dir, "a", "abc")

			_, err := fingerprint(tree, "a", fs.ModeSymlink)
			require.Error(t, err)
		})

		t.Run("途中の symlink が root の外を指すパスは読まずにエラー", func(t *testing.T) {
			t.Parallel()

			dir, tree := openTree(t)
			outside := t.TempDir()
			writeFile(t, outside, "a", "abc")
			require.NoError(t, os.Symlink(outside, filepath.Join(dir, "linked")))

			_, err := fingerprint(tree, filepath.Join("linked", "a"), 0o644)
			require.Error(t, err)
			require.NotErrorIs(t, err, fs.ErrNotExist)
		})
	})
}

func Test_diffSnapshots(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("足された・変わった・消えたものをパスの順に返し、同じものは返さない", func(t *testing.T) {
			t.Parallel()

			before := map[string]string{"b": "1", "c": "2", "d": "3"}
			after := map[string]string{"a": "0", "b": "1", "c": "9"}

			assert.Equal(t, []change{
				{kind: "A", path: "a"},
				{kind: "M", path: "c"},
				{kind: "D", path: "d"},
			}, diffSnapshots(before, after))
		})

		t.Run("何も変わっていなければ空", func(t *testing.T) {
			t.Parallel()

			assert.Empty(t, diffSnapshots(map[string]string{"a": "1"}, map[string]string{"a": "1"}))
		})
	})
}

func Test_partition(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("対象そのものとその下を内側へ、ほかを外側へ分ける", func(t *testing.T) {
			t.Parallel()

			changes := []change{
				{kind: "M", path: targetRel + "/SKILL.md"},
				{kind: "A", path: ".codex/agents/x.toml"},
				{kind: "A", path: ".codex/skills/commit-extra/SKILL.md"},
				{kind: "D", path: ".codex/skills/other/SKILL.md"},
			}

			inside, outside := partition(changes, []string{targetRel, ".codex/agents/x.toml"})
			assert.Equal(t, changes[:2], inside)
			assert.Equal(t, changes[2:], outside)
		})
	})
}

func Test_within(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name   string
			path   string
			target string
			want   bool
		}{
			{"対象そのもの", ".codex/agents/x.toml", ".codex/agents/x.toml", true},
			{"対象の下", targetRel + "/agents/openai.yaml", targetRel, true},
			{"前方だけ一致する隣", targetRel + "-extra/SKILL.md", targetRel, false},
			{"対象の親", ".codex/skills", targetRel, false},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				assert.Equal(t, tc.want, within(tc.path, tc.target))
			})
		}
	})
}

var errWriteFailed = errors.New("書けない")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errWriteFailed }

func Test_writeReport(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("対象ごとの変更・変更なし、.codex/ の外を含む対象の外の変更、見ていない範囲、最後の応答の場所を書く", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			targets := []string{targetRel, ".codex/agents/x.toml"}
			inside := []change{{kind: "M", path: targetRel + "/SKILL.md"}, {kind: "A", path: targetRel + "/agents/openai.yaml"}}
			outside := []change{{kind: "D", path: ".codex/skills/other/SKILL.md"}, {kind: "M", path: "AGENTS.md"}}

			require.NoError(t, writeReport(&out, targets, inside, outside, "/repo/out.md"))
			assert.Equal(t, "\nsync-ai: 対象の変更（作業ツリーの、.gitignore が無視しないファイルの内容の hash と実行権を起動の前後で比べた結果）\n"+
				"  変更あり: .codex/skills/commit（2 件）\n"+
				"    M .codex/skills/commit/SKILL.md\n"+
				"    A .codex/skills/commit/agents/openai.yaml\n"+
				"  変更なし: .codex/agents/x.toml\n"+
				"  ❌ 対象の外の変更（2 件）:\n"+
				"    D .codex/skills/other/SKILL.md\n"+
				"    M AGENTS.md\n"+
				"  対象の外の変更は戻していません。作業ツリーに残っているので、git status と git diff で確かめて戻してください。\n"+
				"  .gitignore が無視するもの（tmp/ を含む）と .git/ の中は見ていません。\n"+
				"  Codex の最後の応答: /repo/out.md\n", out.String())
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("書けなければエラー", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, writeReport(failingWriter{}, []string{targetRel}, nil, nil, "/repo/out.md"), errWriteFailed)
		})
	})
}
