package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// fixture は、検査対象になる最小のリポジトリを組み立てます。files は root からの相対パスです。
func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
	}
	return root
}

func soundRepo() map[string]string {
	return map[string]string{
		makefile:                                 "include .makefiles/lint.mk\n\n.PHONY: help\nhelp:\n\t@echo\n",
		".makefiles/lint.mk":                     ".PHONY: md-lint ## Markdown を検査\nmd-lint:\n\t@echo\n",
		".claude/skills/commit/SKILL.md":         "`make md-lint` と `make help` と `/commit` と `.makefiles/lint.mk`\n",
		".claude/agents/reviewer.md":             "",
		".codex/skills/commit/SKILL.md":          "---\nname: commit\ndescription: 説明\n---\n`$commit` と `/commit`\n",
		".codex/skills/commit/" + codexSkillMeta: "interface:\n  display_name: commit\n  short_description: 説明\n",
		".codex/agents/reviewer.toml":            "name = \"reviewer\"\ndescription = \"説明\"\ndeveloper_instructions = \"\"\"\n本文\n\"\"\"\n",
	}
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("違反が無ければ件数を添えて成功する", func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			require.NoError(t, run([]string{"-root", fixture(t, soundRepo())}, &out, nil))
			assert.Contains(t, out.String(), "✅ skill-lint")
			assert.Contains(t, out.String(), "文書 2 件の参照 6 件")
			assert.Contains(t, out.String(), "スキル 1 件・エージェント 1 件")
		})

		t.Run("例外の表に理由とともに宣言したスキルは、片方にだけ在っても通す", func(t *testing.T) {
			t.Parallel()
			files := soundRepo()
			files[".claude/skills/solo/SKILL.md"] = "`/commit`\n"
			exemptions := map[subject]string{{kind: kindSkill, name: "solo"}: "Claude Code の側でだけ意味を持つ"}
			var out bytes.Buffer
			require.NoError(t, run([]string{"-root", fixture(t, files)}, &out, exemptions))
			assert.Contains(t, out.String(), "スキル 2 件")
		})

		t.Run("フェンスの中は検査しない", func(t *testing.T) {
			t.Parallel()
			files := soundRepo()
			files[".claude/skills/commit/SKILL.md"] = "```sh\n`make no-such`\n```\n`make md-lint`\n"
			var out bytes.Buffer
			assert.NoError(t, run([]string{"-root", fixture(t, files)}, &out, nil))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		// 違反は errFindings で返し、どの違反かは出力が運ぶ。
		violations := map[string]struct {
			mutate  func(map[string]string)
			wantOut string
		}{
			"存在しない make ターゲット": {
				mutate:  func(f map[string]string) { f[".claude/skills/commit/SKILL.md"] = "`make no-such`\n" },
				wantOut: "存在しない make ターゲット",
			},
			"存在しないスキル": {
				mutate:  func(f map[string]string) { f[".claude/skills/commit/SKILL.md"] = "`/no-such-skill`\n" },
				wantOut: "存在しないスキル",
			},
			"存在しないパス": {
				mutate:  func(f map[string]string) { f[".claude/skills/commit/SKILL.md"] = "`.makefiles/no-such.mk`\n" },
				wantOut: "存在しないパス",
			},
			"Codex の文書の存在しない make ターゲット": {
				mutate: func(f map[string]string) {
					f[".codex/skills/commit/SKILL.md"] = "---\nname: commit\ndescription: 説明\n---\n`$commit` `make no-such`\n"
				},
				wantOut: "  .codex/skills/commit/SKILL.md\n    :5  存在しない make ターゲットを参照しています: `make no-such`",
			},
			"Claude Code の側にだけ在るスキル": {
				mutate:  func(f map[string]string) { f[".claude/skills/solo/SKILL.md"] = "`/commit`\n" },
				wantOut: "`.codex/skills/solo/`",
			},
			"Codex の側にだけ在るエージェント": {
				mutate:  func(f map[string]string) { f[".codex/agents/solo.toml"] = "" },
				wantOut: "`.claude/agents/solo.md`",
			},
			"agents/openai.yaml を欠く Codex のスキル": {
				mutate:  func(f map[string]string) { delete(f, ".codex/skills/commit/"+codexSkillMeta) },
				wantOut: codexSkillMeta,
			},
			"front matter を持たない Codex の SKILL.md": {
				mutate:  func(f map[string]string) { f[".codex/skills/commit/SKILL.md"] = "`$commit`\n" },
				wantOut: "front matter がありません",
			},
			"interface を持たない agents/openai.yaml": {
				mutate:  func(f map[string]string) { f[".codex/skills/commit/"+codexSkillMeta] = "" },
				wantOut: "`interface` が mapping ではありません",
			},
			"developer_instructions を持たない Codex のエージェント": {
				mutate: func(f map[string]string) {
					f[".codex/agents/reviewer.toml"] = "name = \"reviewer\"\ndescription = \"説明\"\n"
				},
				wantOut: "`developer_instructions` がありません",
			},
			"Codex の文書の $ の参照に続く、節を宣言しないスキルの節": {
				mutate: func(f map[string]string) {
					f[".codex/skills/commit/SKILL.md"] = "---\nname: commit\ndescription: 説明\n---\n`$commit` §2\n"
				},
				wantOut: "番号付きの節を宣言しないスキルの節を参照しています: `$commit` §2",
			},
		}
		for name, tt := range violations {
			t.Run(name+"を違反として返す", func(t *testing.T) {
				t.Parallel()
				files := soundRepo()
				tt.mutate(files)
				var out bytes.Buffer
				err := run([]string{"-root", fixture(t, files)}, &out, nil)
				require.ErrorIs(t, err, errFindings)
				assert.Contains(t, out.String(), tt.wantOut)
			})
		}

		sentinels := map[string]struct {
			mutate func(map[string]string)
			want   error
		}{
			"Claude Code のスキルの文書が1件も無い": {
				mutate: func(f map[string]string) {
					delete(f, ".claude/skills/commit/SKILL.md")
					f[".claude/skills/commit/.keep"] = ""
				},
				want: errNoSkillDoc,
			},
			"Codex のスキルの文書が1件も無い": {
				mutate: func(f map[string]string) { delete(f, ".codex/skills/commit/SKILL.md") },
				want:   errNoSkillDoc,
			},
			"Claude Code のスキルが1件も無い": {
				mutate: func(f map[string]string) {
					delete(f, ".claude/skills/commit/SKILL.md")
					f[".claude/skills/README.md"] = ""
				},
				want: errNoSkill,
			},
			"Codex のスキルが1件も無い": {
				mutate: func(f map[string]string) {
					delete(f, ".codex/skills/commit/SKILL.md")
					delete(f, ".codex/skills/commit/"+codexSkillMeta)
					f[".codex/skills/README.md"] = ""
				},
				want: errNoSkill,
			},
			"エージェントが両方の環境で1件も無い": {
				mutate: func(f map[string]string) {
					delete(f, ".claude/agents/reviewer.md")
					delete(f, ".codex/agents/reviewer.toml")
				},
				want: errNoAgent,
			},
			"Claude Code の文書から参照を1件も読めない": {
				mutate: func(f map[string]string) {
					f[".claude/skills/commit/SKILL.md"] = "名指しを1つも持たない散文\n"
				},
				want: errNoReference,
			},
			// 合算で数えると、もう片方の環境の参照で緑になる。
			"Codex の文書から参照を1件も読めない": {
				mutate: func(f map[string]string) {
					f[".codex/skills/commit/SKILL.md"] = "名指しを1つも持たない散文\n"
				},
				want: errNoReference,
			},
			"make のターゲットを1件も読めない": {
				mutate: func(f map[string]string) {
					f[makefile] = "# ターゲットの宣言が無い\n"
					delete(f, ".makefiles/lint.mk")
				},
				want: errNoMakeTarget,
			},
			"include で辿れない .mk が在る": {
				mutate: func(f map[string]string) { f[".makefiles/orphan.mk"] = ".PHONY: orphan\norphan:\n\t@echo\n" },
				want:   errUnreachedMakefile,
			},
			"include の行を解釈できない": {
				mutate: func(f map[string]string) { f[makefile] = "-include .makefiles/lint.mk\n.PHONY: help\nhelp:\n\t@echo\n" },
				want:   errInclude,
			},
			"TOML として読めない Codex のエージェント": {
				mutate: func(f map[string]string) { f[".codex/agents/reviewer.toml"] = "name = \n" },
				want:   errInvalidTOML,
			},
		}
		for name, tt := range sentinels {
			t.Run(name+"なら合格ではなく番兵で返す", func(t *testing.T) {
				t.Parallel()
				files := soundRepo()
				tt.mutate(files)
				var out bytes.Buffer
				require.ErrorIs(t, run([]string{"-root", fixture(t, files)}, &out, nil), tt.want)
				assert.NotContains(t, out.String(), "✅")
			})
		}

		t.Run("例外の表の理由が空ならエラーを返す", func(t *testing.T) {
			t.Parallel()
			files := soundRepo()
			files[".claude/skills/solo/SKILL.md"] = "`/commit`\n"
			exemptions := map[subject]string{{kind: kindSkill, name: "solo"}: " "}
			var out bytes.Buffer
			require.ErrorIs(t, run([]string{"-root", fixture(t, files)}, &out, exemptions), errEmptyReason)
			assert.NotContains(t, out.String(), "✅")
		})

		t.Run("Codex のスキルの置き場所が無ければエラーを返す", func(t *testing.T) {
			t.Parallel()
			files := soundRepo()
			delete(files, ".codex/skills/commit/SKILL.md")
			delete(files, ".codex/skills/commit/"+codexSkillMeta)
			var out bytes.Buffer
			require.ErrorIs(t, run([]string{"-root", fixture(t, files)}, &out, nil), fs.ErrNotExist)
		})

		t.Run("makefile が読めなければエラーを返す", func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			require.ErrorIs(t, run([]string{"-root", t.TempDir()}, &out, nil), fs.ErrNotExist)
		})

		t.Run("解釈できない引数はエラーを返す", func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			require.Error(t, run([]string{"-no-such-flag"}, &out, nil))
		})
	})
}

func Test_checkTree(t *testing.T) {
	t.Parallel()

	targets := targetSet{exact: map[string]bool{"md-lint": true}}
	skills := map[string]bool{"commit": true}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("文書と参照の件数を返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				".codex/skills/commit/SKILL.md":        "`$commit`\n",
				".codex/skills/commit/references/a.md": "`make md-lint` `/commit`\n",
			})
			findings, docs, refs, err := checkTree(root, codexTree, skills, map[string]bool{}, targets)
			require.NoError(t, err)
			assert.Empty(t, findings)
			assert.Equal(t, 2, docs)
			assert.Equal(t, 3, refs)
		})

		// 環境ごとに索引を分ける。Claude Code の側は `$` をスキルの参照として読まない。
		t.Run("Claude Code の側は $ をスキルの参照として数えない", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{".claude/skills/commit/SKILL.md": "`$no-such` `/commit`\n"})
			findings, _, refs, err := checkTree(root, claudeTree, skills, map[string]bool{}, targets)
			require.NoError(t, err)
			assert.Empty(t, findings)
			assert.Equal(t, 1, refs)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("Codex の側の $ も同じ環境の索引で解決する", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{".codex/skills/commit/SKILL.md": "`$no-such`\n"})
			findings, _, _, err := checkTree(root, codexTree, skills, map[string]bool{}, targets)
			require.NoError(t, err)
			require.Len(t, findings, 1)
			assert.Contains(t, findings[0].Message, "`$no-such`")
		})

		t.Run("文書が1件も無ければ番兵で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{".codex/skills/commit/.keep": ""})
			_, _, _, err := checkTree(root, codexTree, skills, map[string]bool{}, targets)
			require.ErrorIs(t, err, errNoSkillDoc)
		})

		t.Run("参照を1件も読めなければ番兵で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{".codex/skills/commit/SKILL.md": "散文\n"})
			_, _, _, err := checkTree(root, codexTree, skills, map[string]bool{}, targets)
			require.ErrorIs(t, err, errNoReference)
		})

		t.Run("置き場所が無ければエラーを返す", func(t *testing.T) {
			t.Parallel()
			_, _, _, err := checkTree(t.TempDir(), codexTree, skills, map[string]bool{}, targets)
			require.ErrorIs(t, err, fs.ErrNotExist)
		})

		t.Run("文書が読めなければエラーを返す", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "root は読み取りの権限を落としても読めてしまう")
			root := fixture(t, map[string]string{".codex/skills/commit/SKILL.md": "`$commit`\n"})
			doc := filepath.Join(root, ".codex", "skills", "commit", "SKILL.md")
			require.NoError(t, os.Chmod(doc, 0o000))
			_, _, _, err := checkTree(root, codexTree, skills, map[string]bool{}, targets)
			require.ErrorIs(t, err, fs.ErrPermission)
		})
	})
}

func Test_checkDoc(t *testing.T) {
	t.Parallel()

	root := fixture(t, map[string]string{
		makefile:                         "",
		".makefiles/lint.mk":             "",
		".claude/skills/commit/SKILL.md": "# commit\n\n## Step 2 — 流れ\n",
		"docs/guide.md":                  "# 案内\n\n## Test Strategy\n\n```\n## フェンスの中\n```\n",
		"docs/other.md":                  "## 別\n",
	})
	newEnv := func() env {
		return env{
			root:     root,
			roots:    map[string]bool{".makefiles": true, ".claude": true, "docs": true},
			targets:  targetSet{exact: map[string]bool{"md-lint": true}},
			skills:   map[string]bool{"commit": true, "repo-ops": true},
			skillRef: claudeTree.skillRef,
			sections: map[string]map[int]bool{"repo-ops": {0: true, 5: true}},
			headings: map[string][]string{},
			spans:    codeSpans,
		}
	}
	const doc = ".claude/skills/commit/SKILL.md"

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			body     string
			wantRefs int
		}{
			"実在する参照は違反を生まず件数に入る":      {body: "`make md-lint` `/commit`", wantRefs: 2},
			"参照が無ければ件数は0":             {body: "ただの散文", wantRefs: 0},
			"フェンスの中は件数にも入らない":         {body: "```\n`make no-such`\n```", wantRefs: 0},
			"実在する節の参照は件数に入る":          {body: "（`repo-ops` §5）", wantRefs: 1},
			"「の」を挟んだ節の参照も読む":          {body: "`repo-ops` の §0", wantRefs: 1},
			"並べた節の参照はそれぞれ数える":         {body: "`repo-ops` §0・§5", wantRefs: 2},
			"§ が続かないスキル名は節の参照でない":     {body: "`repo-ops` を読む", wantRefs: 0},
			"スキルの参照に続く実在する節も確かめる":     {body: "`/repo-ops` §5", wantRefs: 2},
			"スキルでない名前の § は判定しない":      {body: "`no-such` §9", wantRefs: 0},
			"本書の見出しの参照は参照元の文書で解決する":   {body: "本書の `## Step 2 —` を読む", wantRefs: 1},
			"本書のと span の間に空白が無くても読む":  {body: "本書の`## Step 2`", wantRefs: 1},
			"手前の .md のパスの見出しで解決する":    {body: "`docs/guide.md` → `## Test Strategy`", wantRefs: 2},
			"いちばん近い .md のパスで解決する":     {body: "`docs/other.md` と `docs/guide.md` の `## Test`", wantRefs: 3},
			"対になっていない見出しの形は判定しない":     {body: "`## 不具合修正` と `# v6`", wantRefs: 0},
			"見出しが .md のパスより前なら対でない":   {body: "`## 無い` は `docs/guide.md` に", wantRefs: 1},
			"一つに定まらない .md のパスでは判定しない": {body: "`docs/*.md` の `## 無い`", wantRefs: 1},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				findings, refs, err := checkDoc(doc, []byte(tt.body), newEnv())
				require.NoError(t, err)
				assert.Empty(t, findings)
				assert.Equal(t, tt.wantRefs, refs)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			body        string
			wantLine    int
			wantMessage string
			wantRefs    int
		}{
			"存在しない make ターゲット":       {body: "一\n`make no-such`", wantLine: 2, wantMessage: "make ターゲット", wantRefs: 1},
			"存在しないスキル":               {body: "`/no-such`", wantLine: 1, wantMessage: "スキル", wantRefs: 1},
			"存在しないパス":                {body: "`.makefiles/no-such.mk`", wantLine: 1, wantMessage: "パス", wantRefs: 1},
			"存在しない節":                 {body: "`repo-ops` §6", wantLine: 1, wantMessage: "`repo-ops` §6", wantRefs: 1},
			"スキルの参照に続く存在しない節":        {body: "`/repo-ops` §6", wantLine: 1, wantMessage: "`/repo-ops` §6", wantRefs: 2},
			"節を宣言しないスキルの節":           {body: "`commit` §9", wantLine: 1, wantMessage: "番号付きの節を宣言しない", wantRefs: 1},
			"スキルの参照に続く、節を宣言しないスキルの節": {body: "`/commit` §9", wantLine: 1, wantMessage: "番号付きの節を宣言しない", wantRefs: 2},
			"int に収まらない番号の節":         {body: "`repo-ops` §99999999999999999999", wantLine: 1, wantMessage: "§99999999999999999999", wantRefs: 1},
			// スキルの違反1件だけを報告し、節を重ねて報告しない。
			"存在しないスキルに続く節":         {body: "`/no-such` §1", wantLine: 1, wantMessage: "存在しないスキル", wantRefs: 1},
			"並べた節の片方が存在しない":        {body: "`repo-ops` §5・§6", wantLine: 1, wantMessage: "§6", wantRefs: 2},
			"本書に存在しない見出し":          {body: "本書の `## Step 3`", wantLine: 1, wantMessage: "`## Step 3`", wantRefs: 1},
			"手前の .md のパスに存在しない見出し": {body: "`docs/guide.md` の `## Usage`", wantLine: 1, wantMessage: "`docs/guide.md` の `## Usage`", wantRefs: 2},
			// パスの違反1件だけを報告し、見出しを重ねて報告しない。
			"実在しない .md のパスに続く見出し": {body: "`docs/absent.md` の `## 無い`", wantLine: 1, wantMessage: "存在しないパス", wantRefs: 1},
			// フェンスの中の見出しは見出しではない。
			"フェンスの中にだけ在る見出し": {body: "`docs/guide.md` の `## フェンスの中`", wantLine: 1, wantMessage: "見出し", wantRefs: 2},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				findings, refs, err := checkDoc(doc, []byte(tt.body), newEnv())
				require.NoError(t, err)
				require.Len(t, findings, 1)
				assert.Equal(t, tt.wantLine, findings[0].Line)
				assert.Contains(t, findings[0].Message, tt.wantMessage)
				assert.Equal(t, tt.wantRefs, refs, "違反も、実在を確かめた参照として数える")
			})
		}

		t.Run("Codex の $ の参照に続く節も同じ索引で確かめる", func(t *testing.T) {
			t.Parallel()
			e := newEnv()
			e.skillRef = codexTree.skillRef
			findings, refs, err := checkDoc(".codex/skills/commit/SKILL.md", []byte("`$repo-ops` §5・§6"), e)
			require.NoError(t, err)
			require.Len(t, findings, 1)
			assert.Contains(t, findings[0].Message, "`$repo-ops` §6")
			assert.Equal(t, 3, refs)
		})

		t.Run("位置つきの span の抽出が lib/mdscan と食い違えば番兵で返す", func(t *testing.T) {
			t.Parallel()
			e := newEnv()
			// 2つ以上の span を持つ行で、先頭の1つを取りこぼす抽出。
			e.spans = func(line string) []codeSpan {
				if got := codeSpans(line); len(got) > 1 {
					return got[1:]
				}
				return codeSpans(line)
			}
			findings, _, err := checkDoc(doc, []byte("一\n`make md-lint` `/no-such`"), e)
			require.ErrorIs(t, err, errSpanMismatch)
			assert.Contains(t, err.Error(), doc+":2")
			assert.Empty(t, findings, "食い違った行の違反を返さない")
		})

		t.Run("見出しを読む文書が読めなければエラーを返す", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "root は読み取りの権限を落としても読めてしまう")
			r := fixture(t, map[string]string{"docs/locked.md": "## 見出し\n"})
			require.NoError(t, os.Chmod(filepath.Join(r, "docs", "locked.md"), 0o000))
			e := newEnv()
			e.root = r
			_, _, err := checkDoc(doc, []byte("`docs/locked.md` の `## 見出し`"), e)
			require.ErrorIs(t, err, fs.ErrPermission)
		})
	})
}

func Test_checkSectionRefs(t *testing.T) {
	t.Parallel()

	sections := map[string]map[int]bool{"repo-ops": {1: true, 2: true}}
	check := func(name, rest string) ([]string, int) {
		var got []string
		refs := checkSectionRefs(name, name, rest, sections, func(msg string) { got = append(got, msg) })
		return got, refs
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			name     string
			rest     string
			wantRefs int
		}{
			"宣言された節は違反なしで数える":        {name: "repo-ops", rest: " §1・§2", wantRefs: 2},
			"節が続かなければ何も数えない":         {name: "repo-ops", rest: " を読む", wantRefs: 0},
			"節を宣言しないスキルでも節が続かなければ黙る": {name: "commit", rest: "", wantRefs: 0},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, refs := check(tt.name, tt.rest)
				assert.Empty(t, got)
				assert.Equal(t, tt.wantRefs, refs)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			name     string
			rest     string
			want     []string
			wantRefs int
		}{
			"宣言の最大の1つ先の節":  {name: "repo-ops", rest: " §2・§3", want: []string{"存在しない節を参照しています: `repo-ops` §3"}, wantRefs: 2},
			"節を宣言しないスキルの節": {name: "commit", rest: " §1", want: []string{"番号付きの節を宣言しないスキルの節を参照しています: `commit` §1"}, wantRefs: 1},
			"int に収まらない番号": {name: "repo-ops", rest: " §1・§99999999999999999999", want: []string{"§99999999999999999999"}, wantRefs: 2},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, refs := check(tt.name, tt.rest)
				require.Len(t, got, len(tt.want))
				for i, w := range tt.want {
					assert.Contains(t, got[i], w)
				}
				assert.Equal(t, tt.wantRefs, refs)
			})
		}
	})
}

func Test_docFile(t *testing.T) {
	t.Parallel()

	root := fixture(t, map[string]string{"docs/guide.md": "", ".claude/skills/commit/references/note.md": ""})
	const from = ".claude/skills/commit"

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			path string
			want string
		}{
			"ルートから解決したパスを返す":   {path: "docs/guide.md", want: "docs/guide.md"},
			"参照元の隣から解決したパスを返す": {path: "references/note.md", want: ".claude/skills/commit/references/note.md"},
			"ワイルドカードを含めば空":     {path: "docs/*.md", want: ""},
			"プレースホルダを含めば空":     {path: "docs/<name>.md", want: ""},
			"列挙を含めば空":          {path: "docs/{guide,other}.md", want: ""},
			"解決しなければ空":         {path: "docs/absent.md", want: ""},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, docFile(root, from, tt.path))
			})
		}
	})
}

func Test_env_headingsOf(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("見出しの行を返し、2度目は読み直さない", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{"docs/guide.md": "# 案内\n本文\n## 節\n"})
			e := env{root: root, headings: map[string][]string{}}
			heads, err := e.headingsOf("docs/guide.md")
			require.NoError(t, err)
			assert.Equal(t, []string{"# 案内", "## 節"}, heads)

			require.NoError(t, os.WriteFile(filepath.Join(root, "docs", "guide.md"), []byte("## 書き換え\n"), 0o644))
			again, err := e.headingsOf("docs/guide.md")
			require.NoError(t, err)
			assert.Equal(t, heads, again)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("文書が無ければエラーを返す", func(t *testing.T) {
			t.Parallel()
			e := env{root: t.TempDir(), headings: map[string][]string{}}
			_, err := e.headingsOf("docs/absent.md")
			require.ErrorIs(t, err, fs.ErrNotExist)
		})
	})
}

func Test_makeTargets(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			span string
			want []string
		}{
			"1つ":      {span: "make md-lint", want: []string{"md-lint"}},
			"複数":      {span: "make a b", want: []string{"a", "b"}},
			"フラグは飛ばす": {span: "make -s base-branch", want: []string{"base-branch"}},
			"渡せない形が出たら打ち切る":           {span: "make test 2>&1 other", want: []string{"test"}},
			"変数代入が出たら打ち切る":            {span: "make DB=local migrate", want: nil},
			"引数が無ければ空":                {span: "make", want: nil},
			"プレースホルダもターゲットとして拾う":      {span: "make versions-<verb>", want: []string{"versions-<verb>"}},
			"RUNNER_MODE のような後置も打ち切る": {span: "make md-lint RUNNER_MODE=host", want: []string{"md-lint"}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, makeTargets(tt.span))
			})
		}
	})
}

func Test_targetSet_has(t *testing.T) {
	t.Parallel()

	set := targetSet{
		exact:    map[string]bool{"md-lint": true, "versions-apply": true},
		patterns: []*regexp.Regexp{regexp.MustCompile(`^pin-.+$`)},
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			name string
			want bool
		}{
			"厳密一致":     {name: "md-lint", want: true},
			"接尾規則に当たる": {name: "pin-actions", want: true},
			"プレースホルダは実在のターゲットに当てる":   {name: "versions-<verb>", want: true},
			"当たるものが無ければ false":       {name: "no-such", want: false},
			"プレースホルダでも当たらなければ false": {name: "nothing-<verb>", want: false},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, set.has(tt.name))
			})
		}
	})
}

func Test_collectMakeTargets(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("include を辿って断片のターゲットも集める", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, soundRepo())
			set, err := collectMakeTargets(root)
			require.NoError(t, err)
			assert.True(t, set.exact["help"], "注記を持たない help も集める")
			assert.True(t, set.exact["md-lint"], "include した断片のターゲットも集める")
		})

		t.Run("注釈つきの行・複数の名前・入れ子の include を辿る", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				makefile:                 "include .makefiles/a.mk # sample:line\ninclude .makefiles/b.mk ./.makefiles/c.mk\n",
				".makefiles/a.mk":        ".PHONY: a\na:\n",
				".makefiles/b.mk":        ".PHONY: b\nb:\ninclude .makefiles/sub/d.mk\n",
				".makefiles/c.mk":        ".PHONY: c\nc:\ninclude .makefiles/sub/d.mk\n",
				".makefiles/sub/d.mk":    ".PHONY: d\nd:\n",
				".makefiles/sub/note.md": "",
			})
			set, err := collectMakeTargets(root)
			require.NoError(t, err)
			assert.Equal(t, map[string]bool{"a": true, "b": true, "c": true, "d": true}, set.exact,
				"同じ .mk を2か所から include しても1度だけ読み、.mk でないファイルは突き合わせない")
		})

		t.Run(".makefiles が無ければ突き合わせない", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{makefile: ".PHONY: help\nhelp:\n"})
			set, err := collectMakeTargets(root)
			require.NoError(t, err)
			assert.True(t, set.exact["help"])
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("makefile が無ければエラー", func(t *testing.T) {
			t.Parallel()
			_, err := collectMakeTargets(t.TempDir())
			require.ErrorIs(t, err, fs.ErrNotExist)
		})

		t.Run("include した先が無ければエラー", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{makefile: "include .makefiles/missing.mk\n"})
			_, err := collectMakeTargets(root)
			require.ErrorIs(t, err, fs.ErrNotExist)
		})

		t.Run("入れ子の include の先が無ければエラー", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				makefile:          "include .makefiles/a.mk\n",
				".makefiles/a.mk": "include .makefiles/missing.mk\n",
			})
			_, err := collectMakeTargets(root)
			require.ErrorIs(t, err, fs.ErrNotExist)
		})

		t.Run("include が root の外を指せば、先に実体が在ってもエラー", func(t *testing.T) {
			t.Parallel()
			parent := fixture(t, map[string]string{
				"outside.mk":       ".PHONY: outside\noutside:\n\t@echo\n",
				"repo/" + makefile: "include ../outside.mk\n",
			})
			_, err := collectMakeTargets(filepath.Join(parent, "repo"))
			var pathErr *fs.PathError
			require.ErrorAs(t, err, &pathErr, "os.Root が外への脱出を拒む")
			assert.NotErrorIs(t, err, fs.ErrNotExist, "無いのではなく、外を拒んだ")
		})

		t.Run("include で辿れない .mk が在れば番兵で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				makefile:                   "include .makefiles/a.mk\n",
				".makefiles/a.mk":          ".PHONY: a\na:\n",
				".makefiles/sub/orphan.mk": ".PHONY: orphan\norphan:\n",
			})
			_, err := collectMakeTargets(root)
			require.ErrorIs(t, err, errUnreachedMakefile)
			assert.Contains(t, err.Error(), ".makefiles/sub/orphan.mk")
		})

		t.Run("読めない include の行は番兵で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				makefile:          "include .makefiles/a.mk\n",
				".makefiles/a.mk": "sinclude .makefiles/b.mk\n",
				".makefiles/b.mk": "",
			})
			_, err := collectMakeTargets(root)
			require.ErrorIs(t, err, errInclude)
			assert.Contains(t, err.Error(), ".makefiles/a.mk")
		})
	})
}

func Test_includes(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			content string
			want    []string
		}{
			"1つ":              {content: "include a.mk\n", want: []string{"a.mk"}},
			"行末の注釈を落とす":       {content: "include a.mk # sample:line\n", want: []string{"a.mk"}},
			"空白の無い注釈も落とす":     {content: "include a.mk#注釈\n", want: []string{"a.mk"}},
			"複数の名前":           {content: "include a.mk b.mk\n", want: []string{"a.mk", "b.mk"}},
			"複数の行を書かれた順に":     {content: "include b.mk\nx:\ninclude a.mk\n", want: []string{"b.mk", "a.mk"}},
			"先頭の空白":           {content: "  include a.mk\n", want: []string{"a.mk"}},
			"タブの区切り":          {content: "include\ta.mk\n", want: []string{"a.mk"}},
			"レシピ行は読まない":       {content: "x:\n\tinclude a.mk\n", want: nil},
			"注釈の行は読まない":       {content: "# include a.mk\n", want: nil},
			"include で始まる別の語": {content: "includes := a.mk\n", want: nil},
			"include が無ければ空":  {content: ".PHONY: a\na:\n", want: nil},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := includes(tt.content)
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			content  string
			wantLine string
		}{
			"-include":  {content: "x:\n-include a.mk\n", wantLine: "2 行目"},
			"sinclude":  {content: "sinclude a.mk\n", wantLine: "1 行目"},
			"名前が無い":     {content: "include\n", wantLine: "1 行目"},
			"注釈だけ":      {content: "include # a.mk\n", wantLine: "1 行目"},
			"行の継続":      {content: "include a.mk \\\n  b.mk\n", wantLine: "1 行目"},
			"変数":        {content: "include $(DIR)/a.mk\n", wantLine: "1 行目"},
			"glob":      {content: "include .makefiles/*.mk\n", wantLine: "1 行目"},
			"2つ目の名前の変数": {content: "include a.mk ${B}\n", wantLine: "1 行目"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := includes(tt.content)
				require.ErrorIs(t, err, errInclude)
				assert.Contains(t, err.Error(), tt.wantLine)
			})
		}
	})
}

func Test_stripComment(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			line string
			want string
		}{
			"注釈が無い":         {line: "include a.mk", want: "include a.mk"},
			"行末の注釈":         {line: "include a.mk # x", want: "include a.mk "},
			"行全体が注釈":        {line: "# x", want: ""},
			"逃がした # は注釈でない": {line: `a\#b # x`, want: `a\#b `},
			"末尾のバックスラッシュ":   {line: `a\`, want: `a\`},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, stripComment(tt.line))
			})
		}
	})
}

func Test_unreachedMakefiles(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		root := fixture(t, map[string]string{
			".makefiles/a.mk":      "",
			".makefiles/sub/b.mk":  "",
			".makefiles/sub/c.mk":  "",
			".makefiles/README.md": "",
			"other/d.mk":           "",
		})

		tests := map[string]struct {
			reached map[string]bool
			want    []string
		}{
			"すべて辿れば空":        {reached: map[string]bool{".makefiles/a.mk": true, ".makefiles/sub/b.mk": true, ".makefiles/sub/c.mk": true}, want: nil},
			"辿れなかったものを並べて返す": {reached: map[string]bool{".makefiles/sub/b.mk": true}, want: []string{".makefiles/a.mk", ".makefiles/sub/c.mk"}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := unreachedMakefiles(root, tt.reached)
				require.NoError(t, err)
				assert.Equal(t, tt.want, got, ".makefiles の外と .mk でないファイルは見ない")
			})
		}

		t.Run(".makefiles が無ければ空", func(t *testing.T) {
			t.Parallel()
			got, err := unreachedMakefiles(t.TempDir(), nil)
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("走査できなければエラー", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "root は読み取りの権限を落としても読めてしまう")
			root := fixture(t, map[string]string{".makefiles/sub/a.mk": ""})
			sub := filepath.Join(root, ".makefiles", "sub")
			require.NoError(t, os.Chmod(sub, 0o000))
			t.Cleanup(func() { _ = os.Chmod(sub, 0o755) })
			_, err := unreachedMakefiles(root, nil)
			require.ErrorIs(t, err, fs.ErrPermission)
		})
	})
}

func Test_exitCode(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			err  error
			want int
		}{
			"エラーが無ければ 0":            {err: nil, want: exitOK},
			"違反は 1":                 {err: xerrors.Wrap(errFindings, "x"), want: exitFailure},
			"スキルが0件なら 2":            {err: xerrors.Wrap(errNoSkill, "x"), want: exitNotSeen},
			"エージェントが0件なら 2":         {err: xerrors.Wrap(errNoAgent, "x"), want: exitNotSeen},
			"文書が0件なら 2":             {err: xerrors.Wrap(errNoSkillDoc, "x"), want: exitNotSeen},
			"ターゲットが0件なら 2":          {err: errNoMakeTarget, want: exitNotSeen},
			"参照が0件なら 2":             {err: xerrors.Wrap(errNoReference, "x"), want: exitNotSeen},
			"span の抽出の食い違いは 2":      {err: xerrors.Wrap(errSpanMismatch, "x"), want: exitNotSeen},
			"include で辿れない .mk は 2": {err: xerrors.Wrap(errUnreachedMakefile, "x"), want: exitNotSeen},
			"読めない include の行は 1":    {err: xerrors.Wrap(errInclude, "x"), want: exitFailure},
			"TOML として読めないものは 1":     {err: xerrors.Wrap(errInvalidTOML, "x"), want: exitFailure},
			"例外の表の誤りは 1":            {err: xerrors.Wrap(errEmptyReason, "x"), want: exitFailure},
			"ほかのエラーは 1":             {err: xerrors.New("x"), want: exitFailure},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, exitCode(tt.err))
			})
		}
	})
}

func Test_parseTargets(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			content string
			want    []string
		}{
			".PHONY から取る":    {content: ".PHONY: a\n", want: []string{".PHONY:", "a"}[1:]},
			"## の注記を落とす":     {content: ".PHONY: a ## 説明\n", want: []string{"a"}},
			".PHONY の複数宣言":   {content: ".PHONY: a b\n", want: []string{"a", "b"}},
			"規則の行から取る":       {content: "a: b\n", want: []string{"a"}},
			"変数代入は取らない":      {content: "VAR := v\n", want: nil},
			"簡易代入も取らない":      {content: "VAR = v\n", want: nil},
			"POSIX の代入も取らない": {content: "VAR ::= v\n", want: nil},
			"二重コロンの規則は取る":    {content: "a:: b\n", want: []string{"a"}},
			"レシピ行は読まない":      {content: "a:\n\techo x: y\n", want: []string{"a"}},
			"接尾規則も取る":        {content: "%.o: %.c\n", want: []string{"%.o"}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, parseTargets(tt.content))
			})
		}
	})
}

func Test_addTarget(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("通常の名前は厳密一致として持つ", func(t *testing.T) {
			t.Parallel()
			set := targetSet{exact: map[string]bool{}}
			addTarget(&set, "md-lint")
			assert.True(t, set.exact["md-lint"])
		})

		t.Run("% を含む名前は当たる形として持つ", func(t *testing.T) {
			t.Parallel()
			set := targetSet{exact: map[string]bool{}}
			addTarget(&set, "%.o")
			require.Len(t, set.patterns, 1)
			assert.True(t, set.patterns[0].MatchString("a.o"))
			assert.False(t, set.patterns[0].MatchString("a.c"))
		})

		t.Run("空と特殊ターゲットは持たない", func(t *testing.T) {
			t.Parallel()
			set := targetSet{exact: map[string]bool{}}
			addTarget(&set, "")
			addTarget(&set, ".PHONY")
			assert.Empty(t, set.exact)
		})
	})
}

func Test_placeholderPattern(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			text    string
			match   string
			noMatch string
		}{
			"<name> は任意の1語以上に当たる": {text: "versions-<verb>", match: "versions-apply", noMatch: "versions-"},
			"* も任意の1語以上に当たる":      {text: "pin-*", match: "pin-actions", noMatch: "pin-"},
			"閉じない < はそのままの文字":     {text: "a<b", match: "a<b", noMatch: "axb"},
			"約物はそのままの文字として扱う":     {text: "a.b", match: "a.b", noMatch: "axb"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				re := placeholderPattern(tt.text)
				assert.True(t, re.MatchString(tt.match))
				assert.False(t, re.MatchString(tt.noMatch))
			})
		}
	})
}

func Test_collectSkills(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("直下のディレクトリ名を集め、ファイルは集めない", func(t *testing.T) {
			t.Parallel()
			files := soundRepo()
			files[".claude/skills/README.md"] = ""
			skills, err := collectSkills(fixture(t, files), claudeTree.skillsDir)
			require.NoError(t, err)
			assert.Equal(t, map[string]bool{"commit": true}, skills)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("ディレクトリが無ければエラー", func(t *testing.T) {
			t.Parallel()
			_, err := collectSkills(t.TempDir(), claudeTree.skillsDir)
			require.ErrorIs(t, err, fs.ErrNotExist)
		})

		t.Run("ディレクトリが1つも無ければ番兵で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{".codex/skills/README.md": ""})
			_, err := collectSkills(root, codexTree.skillsDir)
			require.ErrorIs(t, err, errNoSkill)
		})
	})
}

func Test_collectDocs(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("配下の Markdown を並べ替えて集める", func(t *testing.T) {
			t.Parallel()
			files := soundRepo()
			files[".claude/skills/commit/references/note.md"] = ""
			files[".claude/skills/commit/script.sh"] = ""
			root := fixture(t, files)
			docs, err := collectDocs(root, claudeTree.skillsDir)
			require.NoError(t, err)
			assert.Equal(t, []string{
				".claude/skills/commit/SKILL.md",
				".claude/skills/commit/references/note.md",
			}, docs, "root からの相対パスで、並べ替えて返す")
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("ディレクトリが無ければエラー", func(t *testing.T) {
			t.Parallel()
			_, err := collectDocs(t.TempDir(), claudeTree.skillsDir)
			require.ErrorIs(t, err, fs.ErrNotExist)
		})
	})
}

func Test_rootEntries(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("直下の名前を集め、作業場所と .git を外す", func(t *testing.T) {
			t.Parallel()
			files := soundRepo()
			files["tmp/x"] = ""
			files[".git/config"] = ""
			roots, err := rootEntries(fixture(t, files))
			require.NoError(t, err)
			assert.True(t, roots[".makefiles"])
			assert.False(t, roots["tmp"], "gitignore された作業場所は在ることを前提にできない")
			assert.False(t, roots[".git"])
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("ディレクトリが無ければエラー", func(t *testing.T) {
			t.Parallel()
			_, err := rootEntries(filepath.Join(t.TempDir(), "absent"))
			require.Error(t, err)
		})
	})
}

func Test_asRepoPath(t *testing.T) {
	t.Parallel()

	root := fixture(t, map[string]string{
		"scripts/lib/xerrors/errors.go":  "",
		".claude/skills/commit/SKILL.md": "",
		"docs/adr/0001-x.md":             "",
	})
	roots := map[string]bool{"scripts": true, "docs": true, ".claude": true}
	const from = ".claude/skills/commit"

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			span string
			want string
			ok   bool
		}{
			"通常のパス":               {span: "docs/adr/0001-x.md", want: "docs/adr/0001-x.md", ok: true},
			"先頭の ./ を落とす":         {span: "./docs/adr/0001-x.md", want: "docs/adr/0001-x.md", ok: true},
			"末尾の / を落としてディレクトリ参照": {span: "docs/adr/", want: "docs/adr", ok: true},
			"スラッシュが無ければパスでない":     {span: "makefile", ok: false},
			"空白を含めばパスでない":         {span: "cd docs/adr", ok: false},
			"約物を含めばパスでない":         {span: "docs/adr/#anchor", ok: false},
			"省略記法を含めばパスでない":       {span: "scripts/.../x.go", ok: false},
			"拡張子の無いファイル参照はパスでない":  {span: "scripts/lib/xerrors", ok: false},
			"パッケージとシンボルの組はパスでない":  {span: "scripts/lib/xerrors.Wrap", ok: false},
			// 前半が実在しなければシンボルの名指しではない。ここを落とすと、綴りを誤った
			// パス参照が「シンボルだから」と検査対象から外れる。
			"前半が実在しなければパスとして扱う":  {span: "scripts/lib/absent.Wrap", want: "scripts/lib/absent.Wrap", ok: true},
			"先頭が直下に無ければパスでない":    {span: "modules/foo/README.md", ok: false},
			"`..` を含む形はここでは弾かない": {span: "docs/../../etc/passwd.txt", want: "docs/../../etc/passwd.txt", ok: true},
			// 先頭が `..` なら親は必ず在るので、先頭セグメントの門は素通りする。
			"先頭が `..` でも弾かない":  {span: "../README.md", want: "../README.md", ok: true},
			"参照元の隣にも無ければパスでない": {span: "references/audit.md", ok: false},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, ok := asRepoPath(tt.span, roots, from, root)
				assert.Equal(t, tt.ok, ok)
				if tt.ok {
					assert.Equal(t, tt.want, got)
				}
			})
		}
	})
}

func Test_existsIn(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		root := fixture(t, map[string]string{"a/b.txt": ""})
		assert.True(t, existsIn(root, "a"))
		assert.False(t, existsIn(root, "absent"))
	})
}

func Test_pathExists(t *testing.T) {
	t.Parallel()

	root := fixture(t, map[string]string{
		".claude/skills/commit/SKILL.md":           "",
		".claude/skills/commit/references/note.md": "",
		".claude/agents/reviewer.md":               "",
		"docs/adr/0001-x.md":                       "",
	})
	const from = ".claude/skills/commit"

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			candidate string
			want      bool
		}{
			"ルートから解決する":            {candidate: "docs/adr/0001-x.md", want: true},
			"参照元の隣から解決する":          {candidate: "references/note.md", want: true},
			"どちらでも解決しなければ false":   {candidate: "docs/absent.md", want: false},
			"列挙はすべて実在して初めて真":       {candidate: ".claude/{skills,agents}/", want: true},
			"列挙の片方が欠ければ偽":          {candidate: ".claude/{skills,commands}/", want: false},
			"展開が上限を超えれば偽":          {candidate: ".claude/{a,b,c,d}/{a,b,c,d}/{a,b,c,d}/{a,b,c,d}/x.md", want: false},
			"列挙へ隠した `..` でも外へ出さない": {candidate: "docs/{../..}/x.md", want: false},
			// asRepoPath が通したそのままの形。admit した側だけを固定すると、拒む側が動いても気づかない。
			"素の `..` でも外へ出さない":       {candidate: "docs/../../etc/passwd.txt", want: false},
			"ワイルドカードはその手前の実在を見る":     {candidate: "docs/adr/*.md", want: true},
			"ワイルドカードの手前が無ければ偽":       {candidate: "docs/absent/*.md", want: false},
			"先頭からワイルドカードなら確かめる部分が無い": {candidate: "**/*.go", want: true},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, pathExists(root, from, tt.candidate))
			})
		}
	})
}

// alternatives は、選択肢を n 個持つ列挙を組み立てます。展開数がちょうど n になります。
func alternatives(n int) string {
	return "{" + strings.TrimSuffix(strings.Repeat("x,", n), ",") + "}"
}

// nested は、`{` を n 個入れ子にした列挙を組み立てます。候補は常に1件です。
func nested(n int) string {
	return strings.Repeat("{", n) + "a" + strings.Repeat("}", n)
}

func Test_expandBraces(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			text string
			want []string
		}{
			"列挙を展開する":        {text: "a/{b,c}/d", want: []string{"a/b/d", "a/c/d"}},
			"直列の列挙を展開する":     {text: "{a,b}/{c,d}", want: []string{"a/c", "a/d", "b/c", "b/d"}},
			"入れ子を展開する":       {text: "a/{b,{c,d}}.tf", want: []string{"a/b.tf", "a/c.tf", "a/d.tf"}},
			"空の選択肢は候補を増やさない": {text: "a/{b,c,}.tf", want: []string{"a/b.tf", "a/c.tf"}},
			"列挙が無ければそのまま":    {text: "a/b", want: []string{"a/b"}},
			"閉じが無ければそのまま":    {text: "a/{b", want: []string{"a/{b"}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, ok := expandBraces(tt.text)
				require.True(t, ok)
				assert.Equal(t, tt.want, got)
			})
		}

		// 上限そのもの。1つ上（異常系）と対にしないと `>` を `>=` へ書き換える退行を区別できない。
		t.Run("上限ちょうどは展開する", func(t *testing.T) {
			t.Parallel()
			got, ok := expandBraces("docs/" + alternatives(maxBraceCandidates) + ".md")
			require.True(t, ok)
			assert.Len(t, got, maxBraceCandidates)
		})

		// 群の数の側にも同じ対が要る。片側だけでは `>` と `>=` を区別できない。
		t.Run("群の数が上限ちょうどなら展開する", func(t *testing.T) {
			t.Parallel()
			got, ok := expandBraces("docs/" + nested(maxBraceGroups) + ".md")
			require.True(t, ok)
			assert.Equal(t, []string{"docs/a.md"}, got)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("入れ子が多すぎたら false を返す", func(t *testing.T) {
			t.Parallel()
			// 候補数の上限では止まらない —— 入れ子は候補を1件しか生まないまま、
			// `{` の数に対して二乗の時間と記憶域を使う。
			got, ok := expandBraces("docs/" + nested(maxBraceGroups+1) + ".md")
			assert.False(t, ok)
			assert.Nil(t, got)
		})

		// 費用は入れ子か並列かを区別しない。数えているのが深さなら、この形が素通りする。
		t.Run("並列でも同じ上限で打ち切る", func(t *testing.T) {
			t.Parallel()
			got, ok := expandBraces("docs/" + strings.Repeat("{x}", maxBraceGroups+1) + ".md")
			assert.False(t, ok)
			assert.Nil(t, got)
		})

		t.Run("上限を1つ超えたら false を返す", func(t *testing.T) {
			t.Parallel()
			// 黙って諦めると、そこだけ検査が消える。
			_, ok := expandBraces("docs/" + alternatives(maxBraceCandidates+1) + ".md")
			assert.False(t, ok)
		})
	})
}

func Test_splitAlternatives(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			inner string
			want  []string
		}{
			"最も外側のカンマで分ける":    {inner: "a,b", want: []string{"a", "b"}},
			"入れ子の中のカンマでは分けない": {inner: "b,{c,d}", want: []string{"b", "{c,d}"}},
			"入れ子が2段でも分けない":    {inner: "b,{c,{d,e}}", want: []string{"b", "{c,{d,e}}"}},
			"カンマが無ければ1つ":      {inner: "a", want: []string{"a"}},
			"末尾のカンマは空の選択肢になる": {inner: "a,b,", want: []string{"a", "b", ""}},
			"空なら空の選択肢1つ":      {inner: "", want: []string{""}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, splitAlternatives(tt.inner))
			})
		}
	})
}

func Test_matchingBrace(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			text  string
			begin int
			want  int
		}{
			"対応する閉じを返す":    {text: "a{b}c", begin: 1, want: 3},
			"入れ子の外側を返す":    {text: "a{b,{c}}d", begin: 1, want: 7},
			"閉じが無ければ -1":   {text: "a{b", begin: 1, want: -1},
			"閉じが足りなければ -1": {text: "a{b,{c}", begin: 1, want: -1},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, matchingBrace(tt.text, tt.begin))
			})
		}
	})
}

func Test_resolves(t *testing.T) {
	t.Parallel()

	root := fixture(t, map[string]string{"docs/adr/0001-x.md": "", ".claude/skills/commit/note.md": ""})

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			fromDir   string
			candidate string
			want      bool
		}{
			"ルートから解決する":      {fromDir: ".", candidate: "docs/adr/0001-x.md", want: true},
			"参照元の隣から解決する":    {fromDir: ".claude/skills/commit", candidate: "note.md", want: true},
			"どちらでも解決しなければ偽":  {fromDir: ".", candidate: "docs/absent.md", want: false},
			"形が置かれる場所が在れば真":  {fromDir: ".", candidate: "docs/adr/<name>.md", want: true},
			"形が置かれる場所が無ければ偽": {fromDir: ".", candidate: "absent/<name>.md", want: false},
			// **外は見ない。** 実在しても偽を返す —— 真偽が漏れると存在の有無のオラクルになる。
			"リポジトリの外は必ず偽":  {fromDir: ".", candidate: "../..", want: false},
			"参照元から辿っても外は偽": {fromDir: ".claude/skills/commit", candidate: "../../../..", want: false},
			// 基点が2つある理由そのもの。1つ目で打ち切ると、参照元から遡る書き方がすべて落ちる。
			"最初の基点が外へ出ても次の基点で解決する": {fromDir: ".claude/skills/commit", candidate: "../../../docs/adr/0001-x.md", want: true},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, resolves(root, tt.fromDir, tt.candidate))
			})
		}

		t.Run("symlink でリポジトリの外を指していれば偽", func(t *testing.T) {
			t.Parallel()
			linked := fixture(t, map[string]string{"docs/.keep": ""})
			outside := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.txt"), []byte(""), 0o644))
			require.NoError(t, os.Symlink(outside, filepath.Join(linked, "docs", "outside")))

			assert.False(t, resolves(linked, ".", "docs/outside/secret.txt"))
		})
	})
}

func Test_locate(t *testing.T) {
	t.Parallel()

	root := fixture(t, map[string]string{"docs/adr/0001-x.md": "", ".claude/skills/commit/note.md": ""})

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			fromDir   string
			candidate string
			want      string
			ok        bool
		}{
			"ルートから解決したパスを返す":   {fromDir: ".claude/skills/commit", candidate: "docs/adr/0001-x.md", want: "docs/adr/0001-x.md", ok: true},
			"参照元の隣から解決したパスを返す": {fromDir: ".claude/skills/commit", candidate: "note.md", want: ".claude/skills/commit/note.md", ok: true},
			"どちらでも解決しなければ偽":    {fromDir: ".", candidate: "docs/absent.md", ok: false},
			"リポジトリの外は偽":        {fromDir: ".", candidate: "../..", ok: false},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, ok := locate(root, tt.fromDir, tt.candidate)
				require.Equal(t, tt.ok, ok)
				if tt.ok {
					assert.Equal(t, filepath.Join(root, filepath.FromSlash(tt.want)), got)
				}
			})
		}

		t.Run("symlink でリポジトリの外を指していれば偽", func(t *testing.T) {
			t.Parallel()
			linked := fixture(t, map[string]string{"docs/.keep": ""})
			outside := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.md"), []byte(""), 0o644))
			require.NoError(t, os.Symlink(outside, filepath.Join(linked, "docs", "outside")))
			_, ok := locate(linked, ".", "docs/outside/secret.md")
			assert.False(t, ok)
		})
	})
}

func Test_escapes(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		const root = "/repo"

		tests := map[string]struct {
			root   string
			target string
			want   bool
		}{
			"root の下は偽": {root: root, target: "/repo/docs/x.md", want: false},
			"root 自身は偽": {root: root, target: "/repo", want: false},
			"ちょうど1段上は真": {root: root, target: "/", want: true},
			"隣は真":       {root: root, target: "/other/x.md", want: true},
			// 文字列の接頭辞で判定すると、これが内側として通る。
			"接頭辞が同じだけの別ディレクトリは真": {root: root, target: "/repository/x.md", want: true},
			// 相対と絶対が混じると filepath.Rel は解けない。**判定できないものは外として扱う。**
			// ここを偽で返すと、解けなかったことが「内側だった」として通る。
			"相対と絶対が混じれば真": {root: root, target: "relative/x.md", want: true},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, escapes(tt.root, filepath.FromSlash(tt.target)))
			})
		}
	})
}

func Test_escapesReal(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("実体が root の下なら偽", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{"docs/x.md": ""})
			assert.False(t, escapesReal(root, filepath.Join(root, "docs", "x.md")))
		})

		t.Run("symlink が外を指していれば真", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{"docs/.keep": ""})
			outside := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "secret.txt"), []byte(""), 0o644))
			link := filepath.Join(root, "docs", "outside")
			require.NoError(t, os.Symlink(outside, link))

			target := filepath.Join(link, "secret.txt")
			require.False(t, escapes(root, target), "字面の門は通ってしまう")
			assert.True(t, escapesReal(root, target))
		})

		t.Run("target を解決できなければ真", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{"docs/x.md": ""})
			assert.True(t, escapesReal(root, filepath.Join(root, "absent", "x.md")))
		})

		// root 側も同じ向きで倒す。片側だけ fail-closed にしても門は開く。
		t.Run("root を解決できなければ真", func(t *testing.T) {
			t.Parallel()
			absent := filepath.Join(t.TempDir(), "absent")
			assert.True(t, escapesReal(absent, filepath.Join(absent, "x.md")))
		})
	})
}

func Test_literalParent(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			candidate string
			want      string
		}{
			"ワイルドカードの手前を返す":    {candidate: "docs/adr/*.md", want: "docs/adr"},
			"プレースホルダの手前を返す":    {candidate: "docs/<a>/x.md", want: "docs"},
			"先頭がワイルドカードなら空":    {candidate: "**/x.go", want: ""},
			"ワイルドカードが無ければそのまま": {candidate: "docs/adr", want: "docs/adr"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, literalParent(tt.candidate))
			})
		}
	})
}
