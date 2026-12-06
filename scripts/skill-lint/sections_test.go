package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/mdscan"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
)

func Test_codeSpans(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			line string
			want []codeSpan
		}{
			"位置と中身を返す":           {line: "a `b` c", want: []codeSpan{{start: 2, end: 5, text: "b"}}},
			"複数を現れた順に返す":         {line: "`a` `b`", want: []codeSpan{{0, 3, "a"}, {4, 7, "b"}}},
			"長さの同じ並びだけを対にする":     {line: "``a`b``", want: []codeSpan{{0, 7, "a`b"}}},
			"中身の前後の空白を落とす":       {line: "`` `x` ``", want: []codeSpan{{0, 9, "`x`"}}},
			"閉じの無い並びはただの文字":      {line: "`` a `b`", want: []codeSpan{{5, 8, "b"}}},
			"バッククォートが無ければ空":      {line: "散文", want: nil},
			"閉じの無い1つだけなら空":       {line: "a ` b", want: nil},
			"長さの違う閉じを飛ばして次の対を探す": {line: "``a`b``c`", want: []codeSpan{{0, 7, "a`b"}}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got := codeSpans(tt.line)
				assert.Equal(t, tt.want, got)
				// 対にする規則が lib/mdscan と同じであること。
				var texts []string
				for _, s := range got {
					texts = append(texts, s.text)
				}
				assert.Equal(t, mdscan.InlineCodes(tt.line), texts, "lib/mdscan と同じ span を返す")
			})
		}
	})
}

func Test_sameSpans(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, sameSpans([]codeSpan{{0, 3, "a"}}, []string{"a"}))
		require.NoError(t, sameSpans(nil, nil))
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			spans []codeSpan
			texts []string
		}{
			"件数が違う":     {spans: []codeSpan{{0, 3, "a"}}, texts: nil},
			"片方だけが空でない": {spans: nil, texts: []string{"a"}},
			"中身が違う":     {spans: []codeSpan{{0, 3, "a"}}, texts: []string{"b"}},
			"順が違う":      {spans: []codeSpan{{0, 3, "a"}, {4, 7, "b"}}, texts: []string{"b", "a"}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				require.ErrorIs(t, sameSpans(tt.spans, tt.texts), errSpanMismatch)
			})
		}
	})
}

func Test_sectionRefs(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			rest string
			want []int
		}{
			"直後の節":          {rest: " §5）", want: []int{5}},
			"空白を挟まない節":      {rest: "§5", want: []int{5}},
			"「の」を挟んだ節":      {rest: " の §2", want: []int{2}},
			"中黒で並べた節":       {rest: " §2・§3", want: []int{2, 3}},
			"読点とカンマで並べた節":   {rest: " §2、§3, §4", want: []int{2, 3, 4}},
			"2桁の節":          {rest: " §10", want: []int{10}},
			"範囲は頭だけを読む":     {rest: " §1–21", want: []int{1}},
			"節が続かなければ空":     {rest: " を読む §5", want: nil},
			"§ だけで番号が無ければ空": {rest: " §", want: nil},
			"空なら空":          {rest: "", want: nil},
			"int の最大は読む":    {rest: " §9223372036854775807", want: []int{9223372036854775807}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := sectionRefs(tt.rest)
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			rest string
			want []int
		}{
			"int の最大の1つ先は番兵で返す":   {rest: " §9223372036854775808", want: nil},
			"溢れる番号だけを番兵へ回し、残りは返す": {rest: " §2・§99999999999999999999・§3", want: []int{2, 3}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := sectionRefs(tt.rest)
				require.ErrorIs(t, err, errSectionNumber)
				assert.Equal(t, tt.want, got)
			})
		}
	})
}

func Test_collectSections(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("2つの見出しの書き方から番号を集める", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				".claude/skills/repo-ops/SKILL.md": "# 題\n## 0. 正本\n## 12. 両方\n### §3 記号\n## 4.題の後ろに空白が無い\n" +
					"```\n## 7. フェンスの中\n```\n",
				".claude/skills/plain/SKILL.md": "# 題\n## Step 1\n",
			})
			sections, err := collectSections(root, claudeTree.skillsDir, set("repo-ops", "plain", "absent"))
			require.NoError(t, err)
			assert.Equal(t, map[string]map[int]bool{"repo-ops": {0: true, 12: true, 3: true}}, sections,
				"番号付きの節を持たないスキルと SKILL.md の無いスキルは持たない")
		})

		t.Run("int の最大の番号は節として持つ", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{".claude/skills/x/SKILL.md": "## 9223372036854775807. int の最大\n"})
			sections, err := collectSections(root, claudeTree.skillsDir, set("x"))
			require.NoError(t, err)
			assert.Equal(t, map[string]map[int]bool{"x": {9223372036854775807: true}}, sections)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("SKILL.md が読めなければエラー", func(t *testing.T) {
			t.Parallel()
			testenv.RequireNonRoot(t, "root は読み取りの権限を落としても読めてしまう")
			root := fixture(t, map[string]string{".claude/skills/x/SKILL.md": "## 1. 題\n"})
			require.NoError(t, os.Chmod(filepath.Join(root, ".claude", "skills", "x", "SKILL.md"), 0o000))
			_, err := collectSections(root, claudeTree.skillsDir, set("x"))
			require.ErrorIs(t, err, fs.ErrPermission)
		})

		t.Run("int の最大の1つ先の番号の見出しは番兵で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{
				".claude/skills/x/SKILL.md": "## 1. 題\n## 9223372036854775808. int の最大の1つ先\n",
			})
			_, err := collectSections(root, claudeTree.skillsDir, set("x"))
			require.ErrorIs(t, err, errSectionNumber)
			assert.Contains(t, err.Error(), ".claude/skills/x/SKILL.md:2")
		})

		t.Run("§ の書き方でも int に収まらない番号は番兵で返す", func(t *testing.T) {
			t.Parallel()
			root := fixture(t, map[string]string{".claude/skills/x/SKILL.md": "## §99999999999999999999 大きすぎる\n"})
			_, err := collectSections(root, claudeTree.skillsDir, set("x"))
			require.ErrorIs(t, err, errSectionNumber)
		})
	})
}

func Test_headingLines(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			content string
			want    []string
		}{
			"ATX 見出しを返す":          {content: "# 一\n本文\n###### 六\n", want: []string{"# 一", "###### 六"}},
			"3つまでの字下げを落とす":        {content: "   ## 字下げ\n", want: []string{"## 字下げ"}},
			"4つの字下げは見出しでない":       {content: "    ## コード\n", want: nil},
			"# の後ろに空白が無ければ見出しでない": {content: "#tag\n", want: nil},
			"7つの # は見出しでない":       {content: "####### 七\n", want: nil},
			"フェンスの中は見出しでない":       {content: "```\n## 例\n```\n", want: nil},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, headingLines([]byte(tt.content)))
			})
		}
	})
}

func Test_hasHeading(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		heads := []string{"## Step 2 — Fan-out", "### 詳細", "## Step60", "## 変更してよい範囲", "## Step 7手順", "## 確認A"}
		tests := map[string]struct {
			span string
			want bool
		}{
			"完全一致":                  {span: "### 詳細", want: true},
			"題の頭で一致":                {span: "## Step 2", want: true},
			"直後が約物なら一致":             {span: "## Step 2 —", want: true},
			"段の違いは一致しない":            {span: "### Step 2", want: false},
			"無い見出し":                 {span: "## Step 3", want: false},
			"数字の続く見出しの完全一致":         {span: "## Step60", want: true},
			"英数字の末尾に数字が続けば一致しない":    {span: "## Step6", want: false},
			"英数字の末尾に英字が続けば一致しない":    {span: "## Step 2 — Fa", want: false},
			"日本語の末尾に日本語が続いても一致":     {span: "## 変更", want: true},
			"日本語の1文字の後ろに日本語が続いても一致": {span: "### 詳", want: true},
			"英数字の末尾に日本語が続けば一致":      {span: "## Step 7", want: true},
			"日本語の末尾に英字が続けば一致":       {span: "## 確認", want: true},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, hasHeading(heads, tt.span))
			})
		}

		t.Run("見出しが1つも無ければ偽", func(t *testing.T) {
			t.Parallel()
			assert.False(t, hasHeading(nil, "## x"))
		})
	})
}

func Test_isASCIIAlnum(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			r    rune
			want bool
		}{
			"ASCII の小文字":  {r: 'a', want: true},
			"ASCII の大文字":  {r: 'Z', want: true},
			"ASCII の数字":   {r: '0', want: true},
			"ASCII の約物":   {r: '-', want: false},
			"空白":          {r: ' ', want: false},
			"日本語の文字":      {r: '変', want: false},
			"ASCII の外の英字": {r: 'é', want: false},
			"全角の数字":       {r: '６', want: false},
			"復号できない文字":    {r: utf8.RuneError, want: false},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, isASCIIAlnum(tt.r))
			})
		}
	})
}
