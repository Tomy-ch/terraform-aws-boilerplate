package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
)

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

func Test_collectInventory(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("2つの環境のスキルとエージェントを集める", func(t *testing.T) {
			t.Parallel()
			inv, err := collectInventory(fixture(t, soundRepo()))
			require.NoError(t, err)
			assert.Equal(t, pair{claude: set("commit"), codex: set("commit")}, inv.skills)
			assert.Equal(t, pair{claude: set("reviewer"), codex: set("reviewer")}, inv.agents)
		})

		// 片方だけ0件なのは対の欠けであって、何も見なかったことではない。
		t.Run("エージェントが片方の環境にだけ在っても番兵にしない", func(t *testing.T) {
			t.Parallel()
			files := soundRepo()
			delete(files, ".codex/agents/reviewer.toml")
			inv, err := collectInventory(fixture(t, files))
			require.NoError(t, err)
			assert.Empty(t, inv.agents.codex)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			mutate func(map[string]string)
			want   error
		}{
			"エージェントが両方の環境で0件なら番兵": {
				mutate: func(f map[string]string) {
					delete(f, ".claude/agents/reviewer.md")
					delete(f, ".codex/agents/reviewer.toml")
				},
				want: errNoAgent,
			},
			"Codex のスキルの置き場所が無ければエラー": {
				mutate: func(f map[string]string) {
					delete(f, ".codex/skills/commit/SKILL.md")
					delete(f, ".codex/skills/commit/"+codexSkillMeta)
				},
				want: fs.ErrNotExist,
			},
			"Claude Code のスキルが0件なら番兵": {
				mutate: func(f map[string]string) {
					delete(f, ".claude/skills/commit/SKILL.md")
					f[".claude/skills/README.md"] = ""
				},
				want: errNoSkill,
			},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				files := soundRepo()
				tt.mutate(files)
				_, err := collectInventory(fixture(t, files))
				require.ErrorIs(t, err, tt.want)
			})
		}
	})
}

func Test_collectAgents(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("拡張子の合うファイルだけを、拡張子を落として集める", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				".codex/agents/a.toml":         "",
				".codex/agents/b.md":           "",
				".codex/agents/sub/c.toml":     "",
				".codex/agents/dir.toml/.keep": "",
			})
			agents, err := collectAgents(root, codexAgentsDir, codexAgentExt)
			require.NoError(t, err)
			assert.Equal(t, set("a"), agents)
		})

		t.Run("置き場所が無ければ空の集合", func(t *testing.T) {
			t.Parallel()
			agents, err := collectAgents(t.TempDir(), codexAgentsDir, codexAgentExt)
			require.NoError(t, err)
			assert.Empty(t, agents)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("置き場所が読めなければエラー", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "root は読み取りの権限を落としても読めてしまう")
			root := fixture(t, map[string]string{".codex/agents/a.toml": ""})
			dir := filepath.Join(root, ".codex", "agents")
			require.NoError(t, os.Chmod(dir, 0o000))
			t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			_, err := collectAgents(root, codexAgentsDir, codexAgentExt)
			require.ErrorIs(t, err, fs.ErrPermission)
		})

		t.Run("置き場所がファイルならエラー", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{".codex/agents": ""})
			_, err := collectAgents(root, codexAgentsDir, codexAgentExt)
			require.Error(t, err)
		})
	})
}

func Test_checkParity(t *testing.T) {
	t.Parallel()

	balanced := func() inventory {
		return inventory{
			skills: pair{claude: set("commit", "only-claude"), codex: set("commit")},
			agents: pair{claude: set("reviewer"), codex: set("reviewer", "only-codex")},
		}
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("両方に揃っていれば違反なし", func(t *testing.T) {
			t.Parallel()
			inv := inventory{skills: pair{claude: set("a"), codex: set("a")}, agents: pair{claude: set("b"), codex: set("b")}}
			findings, err := checkParity(inv, nil)
			require.NoError(t, err)
			assert.Empty(t, findings)
		})

		t.Run("例外の対象は片方にだけ在ってよい", func(t *testing.T) {
			t.Parallel()
			findings, err := checkParity(balanced(), map[subject]string{
				{kindSkill, "only-claude"}: "Claude Code の hook にだけ在る機能のため",
				{kindAgent, "only-codex"}:  "Codex にだけ在る役のため",
			})
			require.NoError(t, err)
			assert.Empty(t, findings)
		})

		// 種類が違えば別の対象である。名前が同じでも、スキルの例外はエージェントを通さない。
		t.Run("例外は種類ごとに効く", func(t *testing.T) {
			t.Parallel()
			inv := inventory{
				skills: pair{claude: set("x"), codex: set()},
				agents: pair{claude: set("x"), codex: set()},
			}
			findings, err := checkParity(inv, map[subject]string{{kindSkill, "x"}: "理由"})
			require.NoError(t, err)
			require.Len(t, findings, 1)
			assert.Equal(t, ".claude/agents/x.md", findings[0].File)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("片方にだけ在るものを、在る側の場所で、無い側を名指して返す", func(t *testing.T) {
			t.Parallel()
			findings, err := checkParity(balanced(), nil)
			require.NoError(t, err)
			require.Len(t, findings, 2)
			assert.Equal(t, ".claude/skills/only-claude/", findings[0].File)
			assert.Contains(t, findings[0].Message, "`.codex/skills/only-claude/`")
			assert.Equal(t, ".codex/agents/only-codex.toml", findings[1].File)
			assert.Contains(t, findings[1].Message, "`.claude/agents/only-codex.md`")
		})

		exemptions := map[string]struct {
			exemptions map[subject]string
			want       error
		}{
			"理由が空":       {exemptions: map[subject]string{{kindSkill, "only-claude"}: ""}, want: errEmptyReason},
			"理由が空白だけ":    {exemptions: map[subject]string{{kindSkill, "only-claude"}: " \t"}, want: errEmptyReason},
			"対象が両方に在る":   {exemptions: map[subject]string{{kindSkill, "commit"}: "理由"}, want: errStaleExemption},
			"対象がどちらにも無い": {exemptions: map[subject]string{{kindAgent, "absent"}: "理由"}, want: errStaleExemption},
			"種類を取り違えた対象": {exemptions: map[subject]string{{kindAgent, "only-claude"}: "理由"}, want: errStaleExemption},
		}
		for name, tt := range exemptions {
			t.Run("例外の"+name+"ならエラー", func(t *testing.T) {
				t.Parallel()
				findings, err := checkParity(balanced(), tt.exemptions)
				require.ErrorIs(t, err, tt.want)
				assert.Nil(t, findings)
			})
		}

		t.Run("例外の不備はすべて報告する", func(t *testing.T) {
			t.Parallel()
			_, err := checkParity(balanced(), map[subject]string{
				{kindSkill, "only-claude"}: "",
				{kindSkill, "commit"}:      "理由",
			})
			require.ErrorIs(t, err, errEmptyReason)
			require.ErrorIs(t, err, errStaleExemption)
		})
	})
}

func Test_inventory_pairOf(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		inv := inventory{skills: pair{claude: set("s")}, agents: pair{claude: set("a")}}
		assert.Equal(t, inv.skills, inv.pairOf(kindSkill))
		assert.Equal(t, inv.agents, inv.pairOf(kindAgent))
	})
}

const (
	soundEntry = "---\nname: x\ndescription: 説明\n---\n"
	soundMeta  = "interface:\n  display_name: x\n  short_description: 説明\n"
)

func Test_checkCodexLayout(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("両方のファイルが揃えば違反なし", func(t *testing.T) {
			t.Parallel()
			findings, err := checkCodexLayout(fixture(t, soundRepo()), set("commit"))
			require.NoError(t, err)
			assert.Empty(t, findings)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			files       map[string]string
			wantMessage []string
		}{
			"SKILL.md が無い": {
				files:       map[string]string{".codex/skills/x/" + codexSkillMeta: soundMeta},
				wantMessage: []string{"`SKILL.md` がありません"},
			},
			"agents/openai.yaml が無い": {
				files:       map[string]string{".codex/skills/x/SKILL.md": soundEntry},
				wantMessage: []string{"`" + codexSkillMeta + "` がありません"},
			},
			"どちらも無い": {
				files:       map[string]string{".codex/skills/x/.keep": ""},
				wantMessage: []string{"`SKILL.md` がありません", "`" + codexSkillMeta + "` がありません"},
			},
			"SKILL.md がディレクトリ": {
				files:       map[string]string{".codex/skills/x/SKILL.md/.keep": "", ".codex/skills/x/" + codexSkillMeta: soundMeta},
				wantMessage: []string{"`SKILL.md` が通常のファイルではありません"},
			},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				findings, err := checkCodexLayout(fixture(t, tt.files), set("x"))
				require.NoError(t, err)
				require.Len(t, findings, len(tt.wantMessage))
				for i, want := range tt.wantMessage {
					assert.Equal(t, ".codex/skills/x/", findings[i].File)
					assert.Contains(t, findings[i].Message, want)
				}
			})
		}

		// 在るだけで中身の無い宣言は、Codex が読めないまま緑で残る。
		contents := map[string]struct {
			entry, meta string
			wantFile    string
			wantMessage string
		}{
			"SKILL.md が空":            {entry: "", meta: soundMeta, wantFile: ".codex/skills/x/SKILL.md", wantMessage: "front matter がありません"},
			"SKILL.md の name が別のスキル": {entry: "---\nname: y\ndescription: 説明\n---\n", meta: soundMeta, wantFile: ".codex/skills/x/SKILL.md", wantMessage: "`name` がディレクトリ名と食い違います"},
			"openai.yaml が空":         {entry: soundEntry, meta: "", wantFile: ".codex/skills/x/" + codexSkillMeta, wantMessage: "`interface` が mapping ではありません"},
		}
		for name, tt := range contents {
			t.Run(name+"なら違反を返す", func(t *testing.T) {
				t.Parallel()
				root := fixture(t, map[string]string{".codex/skills/x/SKILL.md": tt.entry, ".codex/skills/x/" + codexSkillMeta: tt.meta})
				findings, err := checkCodexLayout(root, set("x"))
				require.NoError(t, err)
				require.Len(t, findings, 1)
				assert.Equal(t, tt.wantFile, findings[0].File)
				assert.Contains(t, findings[0].Message, tt.wantMessage)
			})
		}

		t.Run("確かめられなければエラー", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "root は検索の権限を落としても辿れてしまう")
			root := fixture(t, map[string]string{".codex/skills/x/SKILL.md": ""})
			dir := filepath.Join(root, ".codex", "skills", "x")
			require.NoError(t, os.Chmod(dir, 0o000))
			t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			_, err := checkCodexLayout(root, set("x"))
			require.ErrorIs(t, err, fs.ErrPermission)
		})

		t.Run("中身を読めなければエラー", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "root は読み取りの権限を落としても読めてしまう")
			root := fixture(t, map[string]string{".codex/skills/x/SKILL.md": soundEntry, ".codex/skills/x/" + codexSkillMeta: soundMeta})
			require.NoError(t, os.Chmod(filepath.Join(root, ".codex", "skills", "x", "SKILL.md"), 0o000))
			_, err := checkCodexLayout(root, set("x"))
			require.ErrorIs(t, err, fs.ErrPermission)
		})
	})
}

func Test_checkAgentFiles(t *testing.T) {
	t.Parallel()

	const decl = "description = \"説明\"\ndeveloper_instructions = \"\"\"\n本文\n\"\"\"\n"

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("すべて読めてキーが揃えば違反なし", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				".codex/agents/a.toml": "name = \"a\"\n" + decl,
				".codex/agents/b.toml": "\"name\" = 'b'\n" + decl,
			})
			findings, err := checkAgentFiles(root, set("a", "b"))
			require.NoError(t, err)
			assert.Empty(t, findings)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("キーの欠けた宣言はファイルの位置を添えた違反で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				".codex/agents/a.toml": "name = \"a\"\n" + decl,
				".codex/agents/b.toml": "name = \"c\"\n" + decl,
			})
			findings, err := checkAgentFiles(root, set("a", "b"))
			require.NoError(t, err)
			require.Len(t, findings, 1)
			assert.Equal(t, ".codex/agents/b.toml", findings[0].File)
			assert.Contains(t, findings[0].Message, "`name` がファイル名と食い違います")
		})

		t.Run("空の宣言はキーごとの違反で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{".codex/agents/a.toml": ""})
			findings, err := checkAgentFiles(root, set("a"))
			require.NoError(t, err)
			assert.Len(t, findings, len(agentKeys))
		})

		t.Run("読めない TOML は番兵とファイル名で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				".codex/agents/a.toml": "name = \"a\"\n" + decl,
				".codex/agents/b.toml": "name = \"b\n",
			})
			_, err := checkAgentFiles(root, set("a", "b"))
			require.ErrorIs(t, err, errInvalidTOML)
			assert.Contains(t, err.Error(), ".codex/agents/b.toml")
		})

		t.Run("ファイルが無ければエラー", func(t *testing.T) {
			t.Parallel()
			_, err := checkAgentFiles(t.TempDir(), set("a"))
			require.ErrorIs(t, err, fs.ErrNotExist)
		})
	})
}

func Test_sortedUnion(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			a, b map[string]bool
			want []string
		}{
			"和を並べ替えて返す": {a: set("c", "a"), b: set("b", "a"), want: []string{"a", "b", "c"}},
			"片方が nil":   {a: set("b", "a"), b: nil, want: []string{"a", "b"}},
			"両方が空なら空":   {a: nil, b: nil, want: []string{}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, sortedUnion(tt.a, tt.b))
			})
		}
	})
}

func Test_sortedSubjects(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		got := sortedSubjects(map[subject]string{
			{kindSkill, "b"}: "",
			{kindAgent, "z"}: "",
			{kindSkill, "a"}: "",
		})
		assert.Equal(t, []subject{{kindAgent, "z"}, {kindSkill, "a"}, {kindSkill, "b"}}, got, "種類、次に名前の順")
	})
}
