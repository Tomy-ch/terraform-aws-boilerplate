package main

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// Codex のエージェントの宣言（.codex/agents/*.toml）を、TOML として読めるかだけ確かめます。
//
// scripts/go.mod は TOML の汎用の解釈器を持たず、依存も足さないので、ここは TOML 1.0 の**部分集合**を
// 読みます。部分集合の外の形は、TOML として正しくてもエラーにします（ADR-0702 決定14）——
// 読めない形を読めたことにすると、Codex が読み込めない宣言が緑で残ります。

// errInvalidTOML は、TOML として解釈できない行があったことを表します。部分集合を読む関数の誤りは、
// すべてこれを包みます。
var errInvalidTOML = xerrors.New("TOML として解釈できません")

// invalid は、why を理由として errInvalidTOML を包みます。
func invalid(why string) error {
	return xerrors.Wrap(errInvalidTOML, why)
}

const (
	tomlKey = `(?:[A-Za-z0-9_-]+|"[^"\\]*"|'[^']*')`
	tomlDot = `(?:\s*\.\s*` + tomlKey + `)*`
)

var (
	tomlTable      = regexp.MustCompile(`^\[\s*(` + tomlKey + tomlDot + `)\s*\]\s*(?:#.*)?$`)
	tomlArrayTable = regexp.MustCompile(`^\[\[\s*(` + tomlKey + tomlDot + `)\s*\]\]\s*(?:#.*)?$`)
	tomlKeyValue   = regexp.MustCompile(`^(` + tomlKey + tomlDot + `)\s*=\s*(.*)$`)
	tomlKeyPart    = regexp.MustCompile(tomlKey)
	tomlBareKey    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// 真偽・数・日時。境界（空白・`,`・`]`・`}`・`#`・行末）までを1つの値として読む。
	tomlScalar = regexp.MustCompile(`^(true|false|[+-]?(?:inf|nan)|` +
		`0x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*|0o[0-7](?:_?[0-7])*|0b[01](?:_?[01])*|` +
		`\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?|\d{2}:\d{2}:\d{2}(?:\.\d+)?|` +
		`[+-]?(?:0|[1-9](?:_?\d)*)(?:\.\d(?:_?\d)*)?(?:[eE][+-]?\d(?:_?\d)*)?)(?:[\s,\]}#]|$)`)
	tomlInlineKey = regexp.MustCompile(`^\s*(` + tomlKey + tomlDot + `)\s*=\s*`)
)

// tomlValue は、表の外（最上位）のキー1つの値です。str は、値が文字列のときのエスケープを解いた中身です。
type tomlValue struct {
	str      string
	isString bool
}

// parseTOML は content が読める TOML か（の部分集合に収まるか）を確かめ、最上位のキーと値を返します。
// キーの重複と、値と表の両方として定義したキーもエラーにします（keySpace）。
func parseTOML(content []byte) (map[string]tomlValue, error) {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	keys := newKeySpace()
	top := map[string]tomlValue{}
	table, arrays := "", map[string]int{}
	fail := func(i int, err error) error {
		return xerrors.Wrapf(err, "%d 行目", i+1)
	}
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := tomlArrayTable.FindStringSubmatch(line); m != nil {
			name := normalizeKey(m[1])
			if err := keys.defineArray(name); err != nil {
				return nil, fail(i, err)
			}
			arrays[name]++
			table = name + "#" + strings.Repeat("+", arrays[name])
			continue
		}
		if m := tomlTable.FindStringSubmatch(line); m != nil {
			table = normalizeKey(m[1])
			if err := keys.defineTable(table); err != nil {
				return nil, fail(i, err)
			}
			continue
		}
		m := tomlKeyValue.FindStringSubmatch(line)
		if m == nil {
			return nil, fail(i, invalid("表の見出しでもキーと値の組でもありません"))
		}
		parts := keyParts(m[1])
		path, err := keys.defineValue(table, parts)
		if err != nil {
			return nil, fail(i, err)
		}
		isTop := table == "" && len(parts) == 1

		value := m[2]
		if strings.HasPrefix(value, `"""`) || strings.HasPrefix(value, `'''`) {
			str, consumed, err := multilineString(value, lines[i+1:])
			if err != nil {
				return nil, fail(i, err)
			}
			if isTop {
				top[path] = tomlValue{str: str, isString: true}
			}
			i += consumed
			continue
		}
		var v tomlValue
		var rest string
		if strings.HasPrefix(value, `"`) || strings.HasPrefix(value, "'") {
			v.isString = true
			v.str, rest, err = parseString(value)
		} else {
			rest, err = parseValue(value)
		}
		if err != nil {
			return nil, fail(i, err)
		}
		if rest = strings.TrimSpace(rest); rest != "" && !strings.HasPrefix(rest, "#") {
			return nil, fail(i, invalid("値の後ろに余分な文字があります"))
		}
		if isTop {
			top[path] = v
		}
	}
	return top, nil
}

// keySpace は、1つの文書か、インラインの表1つの中で定義したキーです。キーは normalizeKey で揃えた、
// 最上位からのドットの経路で持ちます。
//
// TOML 1.0 では、1つのキーは値か表のどちらか一方にしかなれず、どちらも2度は定義できません。ドットの
// キーが途中に作った表（dotted）は、表の見出しで定義し直せません。
type keySpace struct {
	values map[string]bool
	tables map[string]bool
	arrays map[string]bool
	dotted map[string]bool
}

func newKeySpace() keySpace {
	return keySpace{values: map[string]bool{}, tables: map[string]bool{}, arrays: map[string]bool{}, dotted: map[string]bool{}}
}

// defineValue は、表の見出しの経路 current の下で、normalizeKey で揃えた部分の並び parts のキーに値を
// 定義し、定義した経路を返します。
func (k keySpace) defineValue(current string, parts []string) (string, error) {
	path := joinKey(current, parts)
	var middle []string
	for i := 1; i < len(parts); i++ {
		middle = append(middle, joinKey(current, parts[:i]))
	}
	switch {
	case k.values[path]:
		return "", invalid("キーが重複しています")
	case k.tables[path] || k.arrays[path]:
		return "", invalid("表として定義したキーを値として定義しています")
	case k.valueAbove(path):
		return "", invalid("値として定義したキーの下にキーを定義しています")
	case k.anyBelow(path):
		return "", invalid("下にキーを持つキーを値として定義しています")
	}
	for _, m := range middle {
		if k.tables[m] || k.arrays[m] {
			return "", invalid("表の見出しで定義した表へ、ドットのキーで書き足しています")
		}
	}
	for _, m := range middle {
		k.dotted[m] = true
	}
	k.values[path] = true
	return path, nil
}

// joinKey は、表の見出しの経路 current の下の、部分の並び parts の経路を返します。
func joinKey(current string, parts []string) string {
	if current == "" {
		return strings.Join(parts, ".")
	}
	return current + "." + strings.Join(parts, ".")
}

// defineTable は、表の見出し `[path]` を定義します。
func (k keySpace) defineTable(path string) error {
	switch {
	case k.tables[path]:
		return invalid("表が重複しています")
	case k.arrays[path]:
		return invalid("配列の表を表として定義しています")
	case k.values[path]:
		return invalid("値として定義したキーを表として定義しています")
	case k.valueAbove(path):
		return invalid("値として定義したキーの下に表を定義しています")
	case k.dotted[path]:
		return invalid("ドットのキーで定義した表を、表の見出しで定義しています")
	}
	k.tables[path] = true
	return nil
}

// defineArray は、配列の表の見出し `[[path]]` を定義します。同じ見出しの繰り返しは要素を足すことです。
func (k keySpace) defineArray(path string) error {
	switch {
	case k.tables[path]:
		return invalid("表を配列の表として定義しています")
	case k.values[path]:
		return invalid("値として定義したキーを配列の表として定義しています")
	case k.valueAbove(path):
		return invalid("値として定義したキーの下に配列の表を定義しています")
	case k.dotted[path]:
		return invalid("ドットのキーで定義した表を、配列の表として定義しています")
	}
	k.arrays[path] = true
	return nil
}

// valueAbove は、path より上の経路のどれかに値を定義したかを返します。
func (k keySpace) valueAbove(path string) bool {
	for v := range k.values {
		if strings.HasPrefix(path, v+".") {
			return true
		}
	}
	return false
}

// anyBelow は、path より下の経路に値か表を定義したかを返します。
func (k keySpace) anyBelow(path string) bool {
	for _, set := range []map[string]bool{k.values, k.tables, k.arrays} {
		for t := range set {
			if strings.HasPrefix(t, path+".") {
				return true
			}
		}
	}
	return false
}

// keyParts は、ドットで区切ったキーの部分を、それぞれ normalizeKey で揃えて返します。
func keyParts(key string) []string {
	parts := tomlKeyPart.FindAllString(key, -1)
	for i, p := range parts {
		parts[i] = normalizeKey(p)
	}
	return parts
}

// normalizeKey は、ドットで区切ったキーを、各部分の前後の空白を落として結び直します。
//
// 引用したキーは中身で比べます —— `name` と `"name"` と `'name'` は TOML では同じキーです。中身が素のキーで
// 書ける部分は素のキーへ、書けない部分は Go の引用の形へ揃えるので、`"a.b"`（1つの部分）と `a.b`
// （2つの部分）は別のキーのまま残ります。
func normalizeKey(key string) string {
	parts := tomlKeyPart.FindAllString(key, -1)
	for i, p := range parts {
		if p[0] != '"' && p[0] != '\'' {
			continue
		}
		inner := p[1 : len(p)-1]
		if tomlBareKey.MatchString(inner) {
			parts[i] = inner
		} else {
			parts[i] = strconv.Quote(inner)
		}
	}
	return strings.Join(parts, ".")
}

// multilineString は、`"""` か `”'` で始まる値 first を、続く行 more を使って閉じるまで読み、
// 中身と、first の行の後に読んだ行の数を返します。開きの直後の改行は中身に含めません（TOML 1.0）。
func multilineString(first string, more []string) (string, int, error) {
	delim := first[:3]
	body := first[3:]
	for consumed := 0; ; consumed++ {
		if end := strings.Index(body, delim); end >= 0 {
			// 閉じの直後の引用符は、2つまで中身に含まれる（`""""` は中身の `"` と閉じ）。
			after := body[end+3:]
			k := 0
			for ; k < 2 && strings.HasPrefix(after, delim[:1]); k++ {
				after = after[1:]
			}
			str := strings.TrimPrefix(body[:end], "\n") + strings.Repeat(delim[:1], k)
			if delim == `"""` {
				var err error
				if str, err = unescape(str, true); err != nil {
					return "", 0, err
				}
			}
			if rest := strings.TrimSpace(after); rest != "" && !strings.HasPrefix(rest, "#") {
				return "", 0, invalid("値の後ろに余分な文字があります")
			}
			return str, consumed, nil
		}
		if consumed == len(more) {
			return "", 0, invalid("複数行の文字列が閉じていません")
		}
		body += "\n" + strings.TrimSuffix(more[consumed], "\r")
	}
}

// parseString は、1行に収まる基本文字列かリテラル文字列を1つ読み、中身と、その後ろの文字を返します。
func parseString(s string) (string, string, error) {
	s = strings.TrimLeft(s, " \t")
	switch {
	case strings.HasPrefix(s, `"`):
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '"':
				str, err := unescape(s[1:i], false)
				if err != nil {
					return "", "", err
				}
				return str, s[i+1:], nil
			}
		}
		return "", "", invalid("文字列が閉じていません")
	case strings.HasPrefix(s, "'"):
		end := strings.IndexByte(s[1:], '\'')
		if end < 0 {
			return "", "", invalid("文字列が閉じていません")
		}
		return s[1 : end+1], s[end+2:], nil
	}
	return "", "", invalid("文字列ではありません")
}

// parseValue は、1行に収まる値を1つ読み、その後ろの文字を返します。
func parseValue(s string) (string, error) {
	s = strings.TrimLeft(s, " \t")
	switch {
	case s == "":
		return "", invalid("値がありません")
	case s[0] == '"' || s[0] == '\'':
		_, rest, err := parseString(s)
		return rest, err
	case s[0] == '[':
		return parseSeq(s[1:], ']', parseValue)
	case s[0] == '{':
		keys := newKeySpace()
		return parseSeq(s[1:], '}', func(rest string) (string, error) {
			m := tomlInlineKey.FindStringSubmatch(rest)
			if m == nil {
				return "", invalid("インラインの表にキーがありません")
			}
			if _, err := keys.defineValue("", keyParts(m[1])); err != nil {
				return "", err
			}
			return parseValue(rest[len(m[0]):])
		})
	}
	m := tomlScalar.FindStringSubmatchIndex(s)
	if m == nil {
		return "", invalid("値として読めません")
	}
	return s[m[3]:], nil
}

// parseSeq は、配列かインラインの表の、開きの後ろ s を閉じ closer まで読みます。要素1つは item が読みます。
//
// 配列の末尾のカンマは受け、インラインの表の末尾のカンマは受けません（TOML 1.0）。
func parseSeq(s string, closer byte, item func(string) (string, error)) (string, error) {
	first := true
	for {
		s = strings.TrimLeft(s, " \t")
		if s != "" && s[0] == closer && (first || closer == ']') {
			return s[1:], nil
		}
		rest, err := item(s)
		if err != nil {
			return "", err
		}
		s = strings.TrimLeft(rest, " \t")
		first = false
		switch {
		case s == "":
			return "", invalid("配列か表が閉じていません")
		case s[0] == ',':
			s = s[1:]
		case s[0] == closer:
			return s[1:], nil
		default:
			return "", invalid("配列か表の要素の区切りがありません")
		}
	}
}

// unescape は、基本文字列の中身 body のエスケープが TOML 1.0 の形かを確かめ、解いた中身を返します。
// multiline なら、行末のバックスラッシュ（後ろの空白と改行を落とす）も受けます。
func unescape(body string, multiline bool) (string, error) {
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			b.WriteByte(body[i])
			continue
		}
		if i+1 >= len(body) {
			return "", invalid("エスケープが途中で終わっています")
		}
		switch c := body[i+1]; {
		case strings.IndexByte(`btnfr"\`, c) >= 0:
			b.WriteByte(simpleEscapes[c])
			i++
		case c == 'u' || c == 'U':
			n := 4
			if c == 'U' {
				n = 8
			}
			if i+2+n > len(body) || !isHex(body[i+2:i+2+n]) {
				return "", invalid("\\" + string(c) + " の後ろの16進数が足りません")
			}
			v, err := strconv.ParseUint(body[i+2:i+2+n], 16, 32)
			if err != nil || v > utf8.MaxRune {
				return "", invalid("\\" + string(c) + " が Unicode のスカラー値ではありません")
			}
			r := rune(v)
			if !utf8.ValidRune(r) {
				return "", invalid("\\" + string(c) + " が Unicode のスカラー値ではありません")
			}
			b.WriteRune(r)
			i += 1 + n
		case multiline && strings.TrimLeft(body[i+1:], " \t") != "" && strings.TrimLeft(body[i+1:], " \t")[0] == '\n':
			// 行末のバックスラッシュは、後ろの空白と改行を、次の空白でない文字の手前まで落とす。
			i++
			for i+1 < len(body) && strings.IndexByte(" \t\n", body[i+1]) >= 0 {
				i++
			}
		default:
			return "", invalid("知らないエスケープ \\" + string(c) + " があります")
		}
	}
	return b.String(), nil
}

// simpleEscapes は、1文字のエスケープの文字と、それが表す文字です。
var simpleEscapes = map[byte]byte{'b': '\b', 't': '\t', 'n': '\n', 'f': '\f', 'r': '\r', '"': '"', '\\': '\\'}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte("0123456789abcdefABCDEF", s[i]) < 0 {
			return false
		}
	}
	return true
}
