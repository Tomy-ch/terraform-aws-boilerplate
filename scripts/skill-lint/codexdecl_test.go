package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_checkAgentDecl(t *testing.T) {
	t.Parallel()

	str := func(s string) tomlValue { return tomlValue{str: s, isString: true} }
	sound := func() map[string]tomlValue {
		return map[string]tomlValue{"name": str("reviewer"), "description": str("説明"), "developer_instructions": str("本文\n")}
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("3つのキーが空でない文字列で name がファイル名なら違反なし", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkAgentDecl("reviewer", sound()))
		})

		t.Run("ほかのキーは見ない", func(t *testing.T) {
			t.Parallel()
			values := sound()
			values["model"] = tomlValue{}
			assert.Empty(t, checkAgentDecl("reviewer", values))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			mutate func(map[string]tomlValue)
			want   []string
		}{
			"name が無い":        {mutate: func(m map[string]tomlValue) { delete(m, "name") }, want: []string{"`name` がありません"}},
			"description が空":  {mutate: func(m map[string]tomlValue) { m["description"] = str("") }, want: []string{"`description` が空でない文字列ではありません"}},
			"本文が空白だけ":         {mutate: func(m map[string]tomlValue) { m["developer_instructions"] = str(" \n\t") }, want: []string{"`developer_instructions` が空でない文字列ではありません"}},
			"name が文字列でない":    {mutate: func(m map[string]tomlValue) { m["name"] = tomlValue{} }, want: []string{"`name` が空でない文字列ではありません"}},
			"name がファイル名と違う":  {mutate: func(m map[string]tomlValue) { m["name"] = str("reviewer2") }, want: []string{"`name` がファイル名と食い違います: `reviewer2`"}},
			"name が大文字小文字で違う": {mutate: func(m map[string]tomlValue) { m["name"] = str("Reviewer") }, want: []string{"食い違います"}},
			"何も無い": {
				mutate: func(m map[string]tomlValue) { clear(m) },
				want:   []string{"`name` がありません", "`description` がありません", "`developer_instructions` がありません"},
			},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				values := sound()
				tt.mutate(values)
				got := checkAgentDecl("reviewer", values)
				require.Len(t, got, len(tt.want))
				for i, w := range tt.want {
					assert.Contains(t, got[i], w)
				}
			})
		}
	})
}

func Test_checkSkillFrontMatter(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]string{
			"素の値":       "---\nname: commit\ndescription: 説明\n---\n# 本文\n",
			"折り返しのブロック": "---\nname: commit\ndescription: >-\n  一行目\n  二行目\n---\n",
			"CRLF の改行":  "---\r\nname: commit\r\ndescription: 説明\r\n---\r\n",
			"ほかのキーも許す":  "---\nname: commit\ndescription: 説明\nlicense: MIT\n---\n",
		}

		for name, content := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Empty(t, checkSkillFrontMatter("commit", []byte(content)))
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			content string
			want    []string
		}{
			"空":                 {content: "", want: []string{"front matter がありません"}},
			"閉じない front matter": {content: "---\nname: commit\n", want: []string{"front matter がありません"}},
			"YAML として読めない":      {content: "---\nname: [\n---\n", want: []string{"YAML として読めません"}},
			"name が無い":          {content: "---\ndescription: 説明\n---\n", want: []string{"`name` が空でない文字列ではありません"}},
			"name がディレクトリ名と違う":  {content: "---\nname: commits\ndescription: 説明\n---\n", want: []string{"`name` がディレクトリ名と食い違います: `commits`"}},
			"name が文字列でない":      {content: "---\nname: [commit]\ndescription: 説明\n---\n", want: []string{"`name` が空でない文字列ではありません"}},
			"description が空":    {content: "---\nname: commit\ndescription: \"\"\n---\n", want: []string{"`description` が空でない文字列ではありません"}},
			"description が無い値":  {content: "---\nname: commit\ndescription:\n---\n", want: []string{"`description` が空でない文字列ではありません"}},
			"front matter が空":   {content: "---\n---\n", want: []string{"`name`", "`description`"}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got := checkSkillFrontMatter("commit", []byte(tt.content))
				require.Len(t, got, len(tt.want))
				for i, w := range tt.want {
					assert.Contains(t, got[i], w)
				}
			})
		}
	})
}

func Test_checkSkillMeta(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]string{
			"表示名と短い説明": "interface:\n  display_name: \"commit\"\n  short_description: 説明\n",
			"ほかのキーも許す": "interface:\n  display_name: commit\n  short_description: 説明\n  default_prompt: 使う\npolicy: {}\n",
		}

		for name, content := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Empty(t, checkSkillMeta([]byte(content)))
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			content string
			want    []string
		}{
			"空":                    {content: "", want: []string{"`interface` が mapping ではありません"}},
			"YAML として読めない":         {content: "interface: [\n", want: []string{"YAML として読めません"}},
			"重複したキー":               {content: "interface: {}\ninterface: {}\n", want: []string{"YAML として読めません"}},
			"interface が文字列":       {content: "interface: commit\n", want: []string{"`interface` が mapping ではありません"}},
			"display_name が無い":     {content: "interface:\n  short_description: 説明\n", want: []string{"`interface.display_name`"}},
			"short_description が空": {content: "interface:\n  display_name: commit\n  short_description: \" \"\n", want: []string{"`interface.short_description`"}},
			"display_name が数":      {content: "interface:\n  display_name: 1\n  short_description: 説明\n", want: []string{"`interface.display_name`"}},
			"interface が空":         {content: "interface: {}\n", want: []string{"`interface.display_name`", "`interface.short_description`"}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got := checkSkillMeta([]byte(tt.content))
				require.Len(t, got, len(tt.want))
				for i, w := range tt.want {
					assert.Contains(t, got[i], w)
				}
			})
		}
	})
}

func Test_frontMatter(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			content string
			want    string
		}{
			"間の本文を返す":         {content: "---\na: 1\nb: 2\n---\n本文\n", want: "a: 1\nb: 2"},
			"空の front matter": {content: "---\n---\n", want: ""},
			"最初の閉じで切る":        {content: "---\na: 1\n---\n---\n", want: "a: 1"},
			"CRLF の改行":        {content: "---\r\na: 1\r\n---\r\n", want: "a: 1"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, ok := frontMatter([]byte(tt.content))
				require.True(t, ok)
				assert.Equal(t, tt.want, got)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]string{
			"空":            "",
			"1行目が区切りでない":   "# 題\n---\na: 1\n---\n",
			"区切りの前に空白":     " ---\na: 1\n---\n",
			"閉じが無い":        "---\na: 1\n",
			"区切りの後ろに文字が続く": "--- x\na: 1\n---\n",
		}

		for name, content := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, ok := frontMatter([]byte(content))
				assert.False(t, ok)
			})
		}
	})
}

func Test_stringField(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		got, ok := stringField(map[string]any{"k": " 値 "}, "k")
		require.True(t, ok)
		assert.Equal(t, " 値 ", got, "前後の空白は落とさずに返す")
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]map[string]any{
			"キーが無い":    {},
			"nil の値":   {"k": nil},
			"空の文字列":    {"k": ""},
			"空白だけの文字列": {"k": " \t\n"},
			"文字列でない":   {"k": 1},
			"nil の表":   nil,
		}

		for name, m := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, ok := stringField(m, "k")
				assert.False(t, ok)
			})
		}
	})
}
