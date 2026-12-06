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
			"複数行の文字列を同じ行で閉じる":        "a = \"\"\"一行\"\"\"\n",
			"閉じの直後の引用符は中身":           "a = \"\"\"x\"\"\"\"\"\n",
			"複数行のリテラル文字列":            "a = '''\n\\ はそのまま\n'''\n",
			"行末のバックスラッシュ":            "a = \"\"\"\n一 \\\n  二\n\"\"\"\n",
			"値の後ろの注釈":                "a = \"x\" # 注釈\nb = '''y''' # 注釈\n",
			"表と配列の表":                 "[t]\na = 1\n[[arr]]\nb = true\n[[arr]]\nb = false\n",
			"ドットで区切ったキー":             "a.b = 1\na . c = 2\n\"q\".'r' = 3\n",
			"表が違えば同じキー":              "a = 1\n[t]\na = 2\n",
			"配列とインラインの表":             "a = [1, \"x\", [true], ]\nb = { c = 1, d.e = \"f\" }\nc = []\nd = {}\n",
			"数と日時":                   "a = -1_000\nb = 3.14e-2\nc = 0xff\nd = inf\ne = 2026-12-06T10:00:00Z\nf = 07:30:00\n",
			"エスケープ":                  "a = \"\\t\\\"\\\\\\u00e9\\U0001F600\"\n",
			"CRLF の改行":               "a = \"x\"\r\nb = \"\"\"\r\ny\r\n\"\"\"\r\n",
			"ドットのキーで定義した表の下に表を足す":    "[fruit]\napple.color = \"red\"\n[fruit.apple.texture]\nsmooth = true\n",
			"下の表の後に上の表":              "[a.b]\nc = 1\n[a]\nd = 2\n",
			"インラインの表の中のドットのキー":       "a = { b.c = 1, b.d = 2 }\n",
			"別のインラインの表は同じキーを持てる":     "a = { x = 1 }\nb = { x = 1 }\n",
			"配列の要素のインラインの表は同じキーを持てる": "a = [{ x = 1 }, { x = 2 }]\n",
		}

		for name, content := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := parseTOML([]byte(content))
				require.NoError(t, err)
			})
		}

		t.Run("最上位のキーと値を返す", func(t *testing.T) {
			t.Parallel()
			content := `"name" = "a\tb"
d = '''
本文
'''
n = 1
x.y = "ドットのキー"
[t]
z = "表の中"
`
			got, err := parseTOML([]byte(content))
			require.NoError(t, err)
			assert.Equal(t, map[string]tomlValue{
				"name": {str: "a\tb", isString: true},
				"d":    {str: "本文\n", isString: true},
				"n":    {},
			}, got, "ドットで区切ったキーと表の中のキーは最上位ではない")
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			content  string
			wantLine string
		}{
			"値が無い":                    {content: "a =\n", wantLine: "1 行目"},
			"キーと値の組でない":               {content: "a = 1\nこれは何か\n", wantLine: "2 行目"},
			"文字列が閉じない":                {content: "a = \"x\n", wantLine: "1 行目"},
			"リテラル文字列が閉じない":            {content: "a = 'x\n", wantLine: "1 行目"},
			"複数行の文字列が閉じない":            {content: "a = \"\"\"\nx\n", wantLine: "1 行目"},
			"複数行の文字列の後ろに余分な文字":        {content: "a = \"\"\"\nx\n\"\"\" y\n", wantLine: "1 行目"},
			"値の後ろに余分な文字":              {content: "a = \"x\" y\n", wantLine: "1 行目"},
			"キーの重複":                   {content: "a = 1\na = 2\n", wantLine: "2 行目"},
			"引用の有無だけが違うキーの重複":         {content: "name = 1\n\"name\" = 2\n", wantLine: "2 行目"},
			"リテラルの引用だけが違うキーの重複":       {content: "'name' = 1\nname = 2\n", wantLine: "2 行目"},
			"引用だけが違う表の重複":             {content: "[t]\n[\"t\"]\n", wantLine: "2 行目"},
			"スカラー値の範囲の外の \\U":         {content: "a = \"\\U00110000\"\n", wantLine: "1 行目"},
			"ドットの空白だけが違うキーの重複":        {content: "a.b = 1\na . b = 2\n", wantLine: "2 行目"},
			"表の重複":                    {content: "[t]\n[t]\n", wantLine: "2 行目"},
			"知らないエスケープ":               {content: "a = \"\\q\"\n", wantLine: "1 行目"},
			"複数行の文字列の知らないエスケープ":       {content: "x = 1\na = \"\"\"\n\\q\n\"\"\"\n", wantLine: "2 行目"},
			"16進数の足りない \\u":           {content: "a = \"\\u12\"\n", wantLine: "1 行目"},
			"引用符の無い文字列":               {content: "a = reviewer\n", wantLine: "1 行目"},
			"配列が閉じない":                 {content: "a = [1, 2\n", wantLine: "1 行目"},
			"配列の区切りが無い":               {content: "a = [1 2]\n", wantLine: "1 行目"},
			"インラインの表の末尾のカンマ":          {content: "a = { b = 1, }\n", wantLine: "1 行目"},
			"インラインの表のキーが無い":           {content: "a = { 1 }\n", wantLine: "1 行目"},
			"数の後ろに続く文字":               {content: "a = 1x\n", wantLine: "1 行目"},
			"閉じない表の見出し":               {content: "[t\n", wantLine: "1 行目"},
			"値として定義したキーを表として定義":       {content: "name = \"a\"\n[name]\n", wantLine: "2 行目"},
			"値として定義したキーの下に表":          {content: "a = 1\n[a.b]\n", wantLine: "2 行目"},
			"インラインの表を表として定義し直す":       {content: "a = { x = 1 }\n[a]\n", wantLine: "2 行目"},
			"値として定義したキーを配列の表として定義":    {content: "a = 1\n[[a]]\n", wantLine: "2 行目"},
			"表を配列の表として定義":             {content: "[a]\n[[a]]\n", wantLine: "2 行目"},
			"配列の表を表として定義":             {content: "[[a]]\n[a]\n", wantLine: "2 行目"},
			"ドットのキーで定義した表を表の見出しで定義":   {content: "a.b = 1\n[a]\n", wantLine: "2 行目"},
			"値として定義したキーの下にドットのキー":     {content: "a = 1\na.b = 2\n", wantLine: "2 行目"},
			"下にキーを持つキーを値として定義":        {content: "a.b = 1\na = 2\n", wantLine: "2 行目"},
			"表として定義したキーを値として定義":       {content: "[t.x]\n[t]\nx = 1\n", wantLine: "3 行目"},
			"表の見出しで定義した表へドットのキーで書き足す": {content: "[a.b]\nc = 1\n[a]\nb.d = 2\n", wantLine: "4 行目"},
			"インラインの表のキーの重複":           {content: "a = { x = 1, x = 2 }\n", wantLine: "1 行目"},
			"インラインの表の引用だけが違うキーの重複":    {content: "a = { x = 1, \"x\" = 2 }\n", wantLine: "1 行目"},
			"入れ子のインラインの表のキーの重複":       {content: "a = [{ x = 1, x = 2 }]\n", wantLine: "1 行目"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := parseTOML([]byte(tt.content))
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
			"ドットの前後の空白を落とす":        {key: "a . b", want: "a.b"},
			"素のキーで書ける基本の引用は素のキーへ":  {key: `"name"`, want: "name"},
			"素のキーで書けるリテラルの引用も同じ":   {key: `'name'`, want: "name"},
			"素のキーで書けない引用は引用の形へ揃える": {key: `"a b".'c d'`, want: `"a b"."c d"`},
			"ドットを含む引用は1つの部分のまま":    {key: `"a.b"`, want: `"a.b"`},
			"空の引用は空の引用のまま":         {key: `''`, want: `""`},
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
			first   string
			more    []string
			want    int
			wantStr string
		}{
			"同じ行で閉じれば0": {first: `"""x"""`, want: 0, wantStr: "x"},
			"2行後で閉じれば2": {first: `"""`, more: []string{"a", `b"""`, "c"}, want: 2, wantStr: "a\nb"},
			"リテラルも同じ数え方でエスケープを解かない": {first: `'''`, more: []string{`\q'''`}, want: 1, wantStr: `\q`},
			"閉じの後ろの注釈は受ける":          {first: `"""x""" # 注釈`, want: 0, wantStr: "x"},
			"閉じの直後の引用符2つは中身":        {first: `"""x"""""`, want: 0, wantStr: `x""`},
			"エスケープを解く":              {first: `"""a\tb"""`, want: 0, wantStr: "a\tb"},
			"行末のバックスラッシュは次の文字まで落とす": {first: `"""a \`, more: []string{"", `  b"""`}, want: 2, wantStr: "a b"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				str, got, err := multilineString(tt.first, tt.more)
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
				assert.Equal(t, tt.wantStr, str)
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
				_, _, err := multilineString(tt.first, tt.more)
				require.ErrorIs(t, err, errInvalidTOML)
			})
		}
	})
}

func Test_parseString(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			s       string
			wantStr string
			rest    string
		}{
			"基本文字列のエスケープを解く": {s: `"a\"bé" # x`, wantStr: `a"bé`, rest: " # x"},
			"リテラル文字列はそのまま":   {s: `'a\b',`, wantStr: `a\b`, rest: ","},
			"先頭の空白を落とす":      {s: `  ""`, wantStr: "", rest: ""},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				str, rest, err := parseString(tt.s)
				require.NoError(t, err)
				assert.Equal(t, tt.wantStr, str)
				assert.Equal(t, tt.rest, rest)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]string{
			"空":            "",
			"文字列でない":       "1",
			"閉じない基本文字列":    `"a`,
			"閉じを逃がした基本文字列": `"a\"`,
			"閉じないリテラル文字列":  `'a`,
			"知らないエスケープ":    `"\q"`,
		}

		for name, s := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, _, err := parseString(s)
				require.ErrorIs(t, err, errInvalidTOML)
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
			"空":              "",
			"空白だけ":           "  ",
			"閉じない基本文字列":      `"a`,
			"閉じを逃がした基本文字列":   `"a\"`,
			"閉じないリテラル文字列":    `'a`,
			"引用符の無い語":        "abc",
			"先頭の0":           "01",
			"閉じない配列":         "[1",
			"インラインの表のキーの重複":  "{ x = 1, x = 2 }",
			"インラインの表の値の下のキー": "{ a = 1, a.b = 2 }",
		}

		for name, s := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := parseValue(s)
				require.ErrorIs(t, err, errInvalidTOML)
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
				require.ErrorIs(t, err, errInvalidTOML)
			})
		}
	})
}

func Test_unescape(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			body      string
			multiline bool
			want      string
		}{
			"エスケープが無い":        {body: "abc", want: "abc"},
			"1文字のエスケープ":       {body: `\b\t\n\f\r\"\\`, want: "\b\t\n\f\r\"\\"},
			"4桁の \\u":         {body: `\u00e9`, want: "é"},
			"\\u の後ろに文字が続く":   {body: `a\u00e9bc`, want: "aébc"},
			"\\u が並ぶ":         {body: `\u00e9\u00e9`, want: "éé"},
			"8桁の \\U":         {body: `\U0001F600`, want: "\U0001F600"},
			"スカラー値の最大":        {body: `\U0010FFFF`, want: "\U0010FFFF"},
			"複数行の行末のバックスラッシュ": {body: "a \\  \n b", multiline: true, want: "a b"},
			"行末のバックスラッシュは空の行も落とす": {body: "a\\\n\n\tb", multiline: true, want: "ab"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := unescape(tt.body, tt.multiline)
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			body      string
			multiline bool
		}{
			"知らないエスケープ":    {body: `\q`},
			"末尾で途切れる":      {body: `a\`},
			"3桁の \\u":      {body: `\u00E`},
			"16進数でない \\u":  {body: `\u00EG`},
			"7桁の \\U":      {body: `\U0001F60`},
			"スカラー値の最大の1つ先": {body: `\U00110000`},
			"サロゲート":        {body: `\uD800`},
			"32ビットの最大":     {body: `\UFFFFFFFF`},
			"1行の文字列の行末のバックスラッシュ": {body: "a \\\n b", multiline: false},
			"複数行でも改行の前に空白以外が在る":  {body: "a \\ x\n b", multiline: true},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := unescape(tt.body, tt.multiline)
				require.ErrorIs(t, err, errInvalidTOML)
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

func Test_invalid(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		err := invalid("理由")
		require.ErrorIs(t, err, errInvalidTOML)
		assert.Contains(t, err.Error(), "理由")
	})
}

func Test_newKeySpace(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		k := newKeySpace()
		_, err := k.defineValue("", []string{"d", "a"})
		require.NoError(t, err)
		require.NoError(t, k.defineTable("t"))
		require.NoError(t, k.defineArray("arr"))
		assert.Equal(t, keySpace{
			values: map[string]bool{"d.a": true},
			tables: map[string]bool{"t": true},
			arrays: map[string]bool{"arr": true},
			dotted: map[string]bool{"d": true},
		}, k, "定義を書き込める空の集合を返す")
	})
}

// keySpaceOf は、values・tables・arrays・dotted を定義済みとして持つ keySpace を返します。
func keySpaceOf(values, tables, arrays, dotted []string) keySpace {
	k := newKeySpace()
	for _, c := range []struct {
		set  map[string]bool
		keys []string
	}{{k.values, values}, {k.tables, tables}, {k.arrays, arrays}, {k.dotted, dotted}} {
		for _, key := range c.keys {
			c.set[key] = true
		}
	}
	return k
}

func Test_keySpace_defineValue(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			k          keySpace
			current    string
			parts      []string
			want       string
			wantDotted []string
		}{
			"空":       {k: newKeySpace(), parts: []string{"a"}, want: "a"},
			"表の見出しの下": {k: keySpaceOf(nil, []string{"t"}, nil, nil), current: "t", parts: []string{"a"}, want: "t.a"},
			"表の見出しの下のドットのキー":    {k: keySpaceOf(nil, []string{"t"}, nil, nil), current: "t", parts: []string{"a", "b"}, want: "t.a.b", wantDotted: []string{"t.a"}},
			"ドットのキーの兄弟":         {k: keySpaceOf([]string{"a.b"}, nil, nil, []string{"a"}), parts: []string{"a", "c"}, want: "a.c", wantDotted: []string{"a"}},
			"下の表の見出しの後の上の表の値":   {k: keySpaceOf([]string{"a.b.c"}, []string{"a.b", "a"}, nil, nil), current: "a", parts: []string{"d"}, want: "a.d"},
			"名前の頭が同じだけの別のキー":    {k: keySpaceOf([]string{"ab"}, nil, nil, nil), parts: []string{"a", "b"}, want: "a.b", wantDotted: []string{"a"}},
			"3段のドットのキーは途中を2つ持つ": {k: newKeySpace(), parts: []string{"a", "b", "c"}, want: "a.b.c", wantDotted: []string{"a", "a.b"}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := tt.k.defineValue(tt.current, tt.parts)
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
				assert.True(t, tt.k.values[tt.want], "定義したキーを覚える")
				for _, d := range tt.wantDotted {
					assert.True(t, tt.k.dotted[d], "途中の表 %s を覚える", d)
				}
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			k       keySpace
			current string
			parts   []string
			want    string
		}{
			"値の重複":           {k: keySpaceOf([]string{"a"}, nil, nil, nil), parts: []string{"a"}, want: "キーが重複しています"},
			"表と同じキー":         {k: keySpaceOf(nil, []string{"a"}, nil, nil), parts: []string{"a"}, want: "表として定義したキー"},
			"配列の表と同じキー":      {k: keySpaceOf(nil, nil, []string{"a"}, nil), parts: []string{"a"}, want: "表として定義したキー"},
			"値の下のキー":         {k: keySpaceOf([]string{"a"}, nil, nil, nil), parts: []string{"a", "b"}, want: "値として定義したキーの下"},
			"下に値を持つキー":       {k: keySpaceOf([]string{"a.b"}, nil, nil, []string{"a"}), parts: []string{"a"}, want: "下にキーを持つキー"},
			"下に表を持つキー":       {k: keySpaceOf(nil, []string{"t", "t.x.y"}, nil, nil), current: "t", parts: []string{"x"}, want: "下にキーを持つキー"},
			"下に配列の表を持つキー":    {k: keySpaceOf(nil, []string{"t"}, []string{"t.x.y"}, nil), current: "t", parts: []string{"x"}, want: "下にキーを持つキー"},
			"表の見出しの表へドットのキー": {k: keySpaceOf([]string{"a.b.c"}, []string{"a", "a.b"}, nil, nil), current: "a", parts: []string{"b", "d"}, want: "ドットのキーで書き足しています"},
			"配列の表へドットのキー":    {k: keySpaceOf(nil, nil, []string{"a"}, nil), parts: []string{"a", "b"}, want: "ドットのキーで書き足しています"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, err := tt.k.defineValue(tt.current, tt.parts)
				require.ErrorIs(t, err, errInvalidTOML)
				assert.Contains(t, err.Error(), tt.want)
			})
		}
	})
}

func Test_joinKey(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			current string
			parts   []string
			want    string
		}{
			"最上位の1つ":  {parts: []string{"a"}, want: "a"},
			"最上位のドット": {parts: []string{"a", "b"}, want: "a.b"},
			"表の下":     {current: "t", parts: []string{"a"}, want: "t.a"},
			"表の下のドット": {current: "t.u", parts: []string{"a", "b"}, want: "t.u.a.b"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, joinKey(tt.current, tt.parts))
			})
		}
	})
}

func Test_keySpace_defineTable(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			k    keySpace
			path string
		}{
			"空":         {k: newKeySpace(), path: "t"},
			"下の表の後の上の表": {k: keySpaceOf([]string{"a.b.c"}, []string{"a.b"}, nil, nil), path: "a"},
			"ドットのキーで定義した表の下の表": {k: keySpaceOf([]string{"fruit.apple.color"}, []string{"fruit"}, nil, []string{"fruit.apple"}), path: "fruit.apple.texture"},
			"配列の表の下の表":         {k: keySpaceOf(nil, nil, []string{"a"}, nil), path: "a.b"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				require.NoError(t, tt.k.defineTable(tt.path))
				assert.True(t, tt.k.tables[tt.path])
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			k    keySpace
			path string
			want string
		}{
			"表の重複":             {k: keySpaceOf(nil, []string{"t"}, nil, nil), path: "t", want: "表が重複しています"},
			"配列の表と同じ見出し":       {k: keySpaceOf(nil, nil, []string{"t"}, nil), path: "t", want: "配列の表を表として"},
			"値と同じキー":           {k: keySpaceOf([]string{"name"}, nil, nil, nil), path: "name", want: "値として定義したキーを表として"},
			"値の下の表":            {k: keySpaceOf([]string{"a"}, nil, nil, nil), path: "a.b", want: "値として定義したキーの下に表"},
			"ドットのキーで定義した表の見出し": {k: keySpaceOf([]string{"a.b"}, nil, nil, []string{"a"}), path: "a", want: "ドットのキーで定義した表"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				err := tt.k.defineTable(tt.path)
				require.ErrorIs(t, err, errInvalidTOML)
				assert.Contains(t, err.Error(), tt.want)
			})
		}
	})
}

func Test_keySpace_defineArray(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			k    keySpace
			path string
		}{
			"空":          {k: newKeySpace(), path: "a"},
			"同じ見出しの繰り返し": {k: keySpaceOf(nil, nil, []string{"a"}, nil), path: "a"},
			"表の下の配列の表":   {k: keySpaceOf(nil, []string{"t"}, nil, nil), path: "t.a"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				require.NoError(t, tt.k.defineArray(tt.path))
				assert.True(t, tt.k.arrays[tt.path])
			})
		}
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			k    keySpace
			path string
			want string
		}{
			"表と同じ見出し":           {k: keySpaceOf(nil, []string{"a"}, nil, nil), path: "a", want: "表を配列の表として"},
			"値と同じキー":            {k: keySpaceOf([]string{"a"}, nil, nil, nil), path: "a", want: "値として定義したキーを配列の表として"},
			"値の下の配列の表":          {k: keySpaceOf([]string{"a"}, nil, nil, nil), path: "a.b", want: "値として定義したキーの下に配列の表"},
			"ドットのキーで定義した表の配列の表": {k: keySpaceOf([]string{"a.b"}, nil, nil, []string{"a"}), path: "a", want: "ドットのキーで定義した表を、配列の表"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				err := tt.k.defineArray(tt.path)
				require.ErrorIs(t, err, errInvalidTOML)
				assert.Contains(t, err.Error(), tt.want)
			})
		}
	})
}

func Test_keySpace_valueAbove(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		k := keySpaceOf([]string{"a", "x.y"}, []string{"t"}, nil, nil)
		tests := map[string]struct {
			path string
			want bool
		}{
			"値の直下":        {path: "a.b", want: true},
			"値の2段下":       {path: "a.b.c", want: true},
			"ドットの経路の値の下":  {path: "x.y.z", want: true},
			"値そのものは上ではない": {path: "a", want: false},
			"名前の頭が同じだけ":   {path: "ab.c", want: false},
			"表の下は値の下ではない": {path: "t.a", want: false},
			"値の上は値の下ではない": {path: "x", want: false},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, k.valueAbove(tt.path))
			})
		}
	})
}

func Test_keySpace_anyBelow(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		k := keySpaceOf([]string{"v.a"}, []string{"t.a"}, []string{"r.a"}, nil)
		tests := map[string]struct {
			path string
			want bool
		}{
			"下に値":        {path: "v", want: true},
			"下に表":        {path: "t", want: true},
			"下に配列の表":     {path: "r", want: true},
			"同じ経路は下ではない": {path: "t.a", want: false},
			"何も持たない":     {path: "z", want: false},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, k.anyBelow(tt.path))
			})
		}
	})
}

func Test_keyParts(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			key  string
			want []string
		}{
			"素のキー":           {key: "name", want: []string{"name"}},
			"ドットで分ける":        {key: "a . b", want: []string{"a", "b"}},
			"引用は部分ごとに揃える":    {key: `"a".'b c'`, want: []string{"a", `"b c"`}},
			"引用の中のドットでは分けない": {key: `"a.b".c`, want: []string{`"a.b"`, "c"}},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				assert.Equal(t, tt.want, keyParts(tt.key))
			})
		}
	})
}
