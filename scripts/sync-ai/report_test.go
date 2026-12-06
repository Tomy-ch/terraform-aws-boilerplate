package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_snapshot(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run(".codex/ の下のファイルだけを、直下からのパスで内容の hash に写す", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			got, err := snapshot(root)
			require.NoError(t, err)
			assert.Len(t, got, 2)
			assert.Contains(t, got, targetRel+"/SKILL.md")
			assert.Contains(t, got, ".codex/skills/other/SKILL.md")
			assert.NotContains(t, got, contractRel)
		})

		t.Run("内容が同じなら同じ値、違えば違う値", func(t *testing.T) {
			t.Parallel()

			root := repo(t)
			first, err := snapshot(root)
			require.NoError(t, err)

			again, err := snapshot(root)
			require.NoError(t, err)
			assert.Equal(t, first, again)

			writeFile(t, root, targetRel+"/SKILL.md", "# commit 改\n")
			changed, err := snapshot(root)
			require.NoError(t, err)
			assert.NotEqual(t, first[targetRel+"/SKILL.md"], changed[targetRel+"/SKILL.md"])
		})

		t.Run(".codex/ が無ければ空の写像", func(t *testing.T) {
			t.Parallel()

			got, err := snapshot(t.TempDir())
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("読めないファイルがあれば errSnapshot", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "読めないファイルを root は読めてしまう")

			root := repo(t)
			require.NoError(t, os.Chmod(filepath.Join(root, targetRel, "SKILL.md"), 0o000))

			_, err := snapshot(root)
			require.ErrorIs(t, err, errSnapshot)
		})
	})
}

func Test_fingerprint(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("通常のファイルは内容の sha256", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			writeFile(t, root, "a", "abc")

			got, err := fingerprint(filepath.Join(root, "a"), 0)
			require.NoError(t, err)
			assert.Equal(t, "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", got)
		})

		t.Run("symlink は辿らずに指す先", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			link := filepath.Join(root, "link")
			require.NoError(t, os.Symlink("/etc/passwd", link))

			got, err := fingerprint(link, fs.ModeSymlink)
			require.NoError(t, err)
			assert.Equal(t, "symlink:/etc/passwd", got)
		})

		t.Run("通常のファイルでも symlink でもないものは種別", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			fifo := filepath.Join(root, "fifo")
			require.NoError(t, syscall.Mkfifo(fifo, 0o600))

			got, err := fingerprint(fifo, fs.ModeNamedPipe)
			require.NoError(t, err)
			assert.Equal(t, "mode:"+fs.ModeNamedPipe.String(), got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("無いファイルはエラー", func(t *testing.T) {
			t.Parallel()

			_, err := fingerprint(filepath.Join(t.TempDir(), "missing"), 0)
			require.ErrorIs(t, err, fs.ErrNotExist)
		})

		t.Run("symlink でないものを symlink として読めばエラー", func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			writeFile(t, root, "a", "abc")

			_, err := fingerprint(filepath.Join(root, "a"), fs.ModeSymlink)
			require.Error(t, err)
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

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("書けない") }

func Test_writeReport(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("対象ごとの変更・変更なし、対象の外の変更、見ていない範囲、最後の応答の場所を書く", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			targets := []string{targetRel, ".codex/agents/x.toml"}
			inside := []change{{kind: "M", path: targetRel + "/SKILL.md"}, {kind: "A", path: targetRel + "/agents/openai.yaml"}}
			outside := []change{{kind: "D", path: ".codex/skills/other/SKILL.md"}}

			require.NoError(t, writeReport(&out, targets, inside, outside, "/repo/out.md"))
			assert.Equal(t, "\nsync-ai: 対象の変更（.codex/ の下の内容の hash を起動の前後で比べた結果）\n"+
				"  変更あり: .codex/skills/commit（2 件）\n"+
				"    M .codex/skills/commit/SKILL.md\n"+
				"    A .codex/skills/commit/agents/openai.yaml\n"+
				"  変更なし: .codex/agents/x.toml\n"+
				"  ❌ 対象の外の .codex/ の変更（1 件）:\n"+
				"    D .codex/skills/other/SKILL.md\n"+
				"  .codex/ の外への書き込みはここでは見ていません。git status で確かめてください。\n"+
				"  Codex の最後の応答: /repo/out.md\n", out.String())
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("書けなければエラー", func(t *testing.T) {
			t.Parallel()

			require.Error(t, writeReport(failingWriter{}, []string{targetRel}, nil, nil, "/repo/out.md"))
		})
	})
}
