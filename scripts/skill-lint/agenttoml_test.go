package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_parseTOML(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]string{
			"Codex のエージェントの形": "name = \"reviewer\"\ndescription = \"説明\"\ndeveloper_instructions = \"\"\"\n本文 \"引用\" と \"\"二重\"\"\n\"\"\"\n",
			"空":               "",
			"注釈と空行だけ":         "# 注釈\n\n   \n",
			"複数行の文字列を同じ行で閉じる": "a = \"\"\"一行\"\"\"\n",
			"閉じの直後の引用符は中身":    "a = \"\"\"x\"\"\"\"\"\n",
			"複数行のリテラル文字列":     "a = '''\n\\ はそのまま\n'''\n",
			"行末のバックスラッシュ":     "a = \"\"\"\n一 \\\n  二\n\"\"\"\n",
			"値の後ろの注釈":         "a = \"x\" # 注釈\nb = '''y''' # 注釈\n",
			"表と配列の表":          "[t]\na = 1\n[[arr]]\nb = true\n[[arr]]\nb = false\n",
			"ドットで区切ったキー":      "a.b = 1\na . c = 2\n\"q\".'r' = 3\n",
			"表が違えば同じキー":       "a = 1\n[t]\na = 2\n",
			"配列とインラインの表":      "a = [1, \"x\", [true], ]\nb = { c = 1, d.e = \"f\" }\nc = []\nd = {}\n",
			"数と日時":            "a = -1_000\nb = 3.14e-2\nc = 0xff\nd = inf\ne = 2026-12-06T10:00:00Z\nf = 07:30:00\n",
			"エスケープ":           "a = \"\\t\\\"\\\\\\u00e9\\U0001F600\"\n",
			"CRLF の改行":        "a = \"x\"\r\nb = \"\"\"\r\ny\r\n\"\"\"\r\n",
		}

		for name, content := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				require.NoError(t, parseTOML([]byte(content)))
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			content  string
			wantLine string
		}{
			"値が無い":              {content: "a =\n", wantLine: "1 行目"},
			"キーと値の組でない":         {content: "a = 1\nこれは何か\n", wantLine: "2 行目"},
			"文字列が閉じない":          {content: "a = \"x\n", wantLine: "1 行目"},
			"リテラル文字列が閉じない":      {content: "a = 'x\n", wantLine: "1 行目"},
			"複数行の文字列が閉じない":      {content: "a = \"\"\"\nx\n", wantLine: "1 行目"},
			"複数行の文字列の後ろに余分な文字":  {content: "a = \"\"\"\nx\n\"\"\" y\n", wantLine: "1 行目"},
			"値の後ろに余分な文字":        {content: "a = \"x\" y\n", wantLine: "1 行目"},
			"キーの重複":             {content: "a = 1\na = 2\n", wantLine: "2 行目"},
			"ドットの空白だけが違うキーの重複":  {content: "a.b = 1\na . b = 2\n", wantLine: "2 行目"},
			"表の重複":              {content: "[t]\n[t]\n", wantLine: "2 行目"},
			"知らないエスケープ":         {content: "a = \"\\q\"\n", wantLine: "1 行目"},
			"複数行の文字列の知らないエスケープ": {content: "x = 1\na = \"\"\"\n\\q\n\"\"\"\n", wantLine: "2 行目"},
			"16進数の足りない \\u":     {content: "a = \"\\u12\"\n", wantLine: "1 行目"},
			"引用符の無い文字列":         {content: "a = reviewer\n", wantLine: "1 行目"},
			"配列が閉じない":           {content: "a = [1, 2\n", wantLine: "1 行目"},
			"配列の区切りが無い":         {content: "a = [1 2]\n", wantLine: "1 行目"},
			"インラインの表の末尾のカンマ":    {content: "a = { b = 1, }\n", wantLine: "1 行目"},
			"インラインの表のキーが無い":     {content: "a = { 1 }\n", wantLine: "1 行目"},
			"数の後ろに続く文字":         {content: "a = 1x\n", wantLine: "1 行目"},
			"閉じない表の見出し":         {content: "[t\n", wantLine: "1 行目"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				err := parseTOML([]byte(tt.content))
				require.ErrorIs(t, err, errInvalidTOML)
				assert.Contains(t, err.Error(), tt.wantLine)
			})
		}
	})
}

func Test_normalizeKey(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			key  string
			want string
		}{
			"素のキー": {key: "name", want: "name"},
			"ドットの前後の空白を落とす": {key: "a . b", want: "a.b"},
			"引用したキーはそのまま":   {key: "\"a b\".'c'", want: "\"a b\".'c'"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, normalizeKey(tt.key))
			})
		}
	})
}

func Test_multilineString(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			first string
			more  []string
			want  int
		}{
			"同じ行で閉じれば0":      {first: `"""x"""`, want: 0},
			"2行後で閉じれば2":      {first: `"""`, more: []string{"a", `b"""`, "c"}, want: 2},
			"リテラルも同じ数え方":     {first: `'''`, more: []string{`\q'''`}, want: 1},
			"閉じの後ろの注釈は受ける":   {first: `"""x""" # 注釈`, want: 0},
			"閉じの直後の引用符2つは中身": {first: `"""x"""""`, want: 0},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := multilineString(tt.first, tt.more)
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			first string
			more  []string
		}{
			"閉じない":   {first: `"""`, more: []string{"a"}},
			"続く行が無い": {first: `"""`},
			"閉じの直後の引用符が3つ以上":  {first: `"""x""""""`},
			"基本文字列の知らないエスケープ": {first: `"""\q"""`},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := multilineString(tt.first, tt.more)
				require.Error(t, err)
			})
		}
	})
}

func Test_parseValue(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			s    string
			rest string
		}{
			"基本文字列":     {s: `"a\"b" # x`, rest: " # x"},
			"リテラル文字列":   {s: `'a\b',`, rest: ","},
			"先頭の空白を落とす": {s: "  true", rest: ""},
			"整数":        {s: "+42]", rest: "]"},
			"小数":        {s: "1.5e3 ", rest: " "},
			"日付":        {s: "2026-12-06", rest: ""},
			"配列":        {s: `[1, "a"] x`, rest: " x"},
			"入れ子の配列":    {s: "[[1], [2]]", rest: ""},
			"インラインの表":   {s: "{ a = 1 }", rest: ""},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				rest, err := parseValue(tt.s)
				require.NoError(t, err)
				assert.Equal(t, tt.rest, rest)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]string{
			"空":            "",
			"空白だけ":         "  ",
			"閉じない基本文字列":    `"a`,
			"閉じを逃がした基本文字列": `"a\"`,
			"閉じないリテラル文字列":  `'a`,
			"引用符の無い語":      "abc",
			"先頭の0":         "01",
			"閉じない配列":       "[1",
		}

		for name, s := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := parseValue(s)
				require.Error(t, err)
			})
		}
	})
}

func Test_parseSeq(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			s      string
			closer byte
			rest   string
		}{
			"空の配列":      {s: "] x", closer: ']', rest: " x"},
			"配列の末尾のカンマ": {s: "1, 2, ]", closer: ']', rest: ""},
			"空の表":       {s: "}", closer: '}', rest: ""},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				rest, err := parseSeq(tt.s, tt.closer, parseValue)
				require.NoError(t, err)
				assert.Equal(t, tt.rest, rest)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			s      string
			closer byte
		}{
			"閉じない":     {s: "1, 2", closer: ']'},
			"区切りが無い":   {s: "1 2]", closer: ']'},
			"表の末尾のカンマ": {s: "1, }", closer: '}'},
			"要素が読めない":  {s: "x]", closer: ']'},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := parseSeq(tt.s, tt.closer, parseValue)
				require.Error(t, err)
			})
		}
	})
}

func Test_validEscapes(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			body      string
			multiline bool
		}{
			"エスケープが無い":  {body: "abc"},
			"1文字のエスケープ": {body: `\b\t\n\f\r\"\\`},
			"4桁の \\u":   {body: `\u00E9`},
			"8桁の \\U":   {body: `\U0001F600`},
			"複数行の行末のバックスラッシュ": {body: "a \\  \n b", multiline: true},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				require.NoError(t, validEscapes(tt.body, tt.multiline))
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			body      string
			multiline bool
		}{
			"知らないエスケープ":   {body: `\q`},
			"末尾で途切れる":     {body: `a\`},
			"3桁の \\u":     {body: `\u00E`},
			"16進数でない \\u": {body: `\u00EG`},
			"7桁の \\U":     {body: `\U0001F60`},
			"1行の文字列の行末のバックスラッシュ": {body: "a \\\n b", multiline: false},
			"複数行でも改行の前に空白以外が在る":  {body: "a \\ x\n b", multiline: true},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				require.Error(t, validEscapes(tt.body, tt.multiline))
			})
		}
	})
}

func Test_isHex(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			s    string
			want bool
		}{
			"数字":       {s: "0123456789", want: true},
			"小文字と大文字":  {s: "afAF", want: true},
			"範囲の外の英字":  {s: "g", want: false},
			"範囲の外の大文字": {s: "G", want: false},
			"空は真":      {s: "", want: true},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, isHex(tt.s))
			})
		}
	})
}
