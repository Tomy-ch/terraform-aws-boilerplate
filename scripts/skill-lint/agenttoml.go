package main

import (
	"regexp"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// Codex のエージェントの宣言（.codex/agents/*.toml）を、TOML として読めるかだけ確かめます。
//
// scripts/go.mod は TOML の汎用の解釈器を持たず、依存も足さないので、ここは TOML 1.0 の**部分集合**を
// 読みます。部分集合の外の形は、TOML として正しくてもエラーにします（ADR-0702 決定14）——
// 読めない形を読めたことにすると、Codex が読み込めない宣言が緑で残ります。

// errInvalidTOML は、TOML として解釈できない行があったことを表します。
var errInvalidTOML = xerrors.New("TOML として解釈できません")

const (
	tomlKey = `(?:[A-Za-z0-9_-]+|"[^"\\]*"|'[^']*')`
	tomlDot = `(?:\s*\.\s*` + tomlKey + `)*`
)

var (
	tomlTable      = regexp.MustCompile(`^\[\s*(` + tomlKey + tomlDot + `)\s*\]\s*(?:#.*)?$`)
	tomlArrayTable = regexp.MustCompile(`^\[\[\s*(` + tomlKey + tomlDot + `)\s*\]\]\s*(?:#.*)?$`)
	tomlKeyValue   = regexp.MustCompile(`^(` + tomlKey + tomlDot + `)\s*=\s*(.*)$`)
	tomlKeyPart    = regexp.MustCompile(tomlKey)
	// 真偽・数・日時。境界（空白・`,`・`]`・`}`・`#`・行末）までを1つの値として読む。
	tomlScalar = regexp.MustCompile(`^(true|false|[+-]?(?:inf|nan)|` +
		`0x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*|0o[0-7](?:_?[0-7])*|0b[01](?:_?[01])*|` +
		`\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?|\d{2}:\d{2}:\d{2}(?:\.\d+)?|` +
		`[+-]?(?:0|[1-9](?:_?\d)*)(?:\.\d(?:_?\d)*)?(?:[eE][+-]?\d(?:_?\d)*)?)(?:[\s,\]}#]|$)`)
	tomlInlineKey = regexp.MustCompile(`^\s*(` + tomlKey + tomlDot + `)\s*=\s*`)
)

// parseTOML は content が読める TOML か（の部分集合に収まるか）を返します。キーの重複もエラーにします。
func parseTOML(content []byte) error {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	seen := map[string]bool{}
	table, arrays := "", map[string]int{}
	fail := func(i int, why string) error {
		return xerrors.Wrapf(errInvalidTOML, "%d 行目: %s", i+1, why)
	}
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := tomlArrayTable.FindStringSubmatch(line); m != nil {
			name := normalizeKey(m[1])
			arrays[name]++
			table = name + "#" + strings.Repeat("+", arrays[name])
			continue
		}
		if m := tomlTable.FindStringSubmatch(line); m != nil {
			table = normalizeKey(m[1])
			if seen["["+table+"]"] {
				return fail(i, "表が重複しています")
			}
			seen["["+table+"]"] = true
			continue
		}
		m := tomlKeyValue.FindStringSubmatch(line)
		if m == nil {
			return fail(i, "表の見出しでもキーと値の組でもありません")
		}
		key := table + "." + normalizeKey(m[1])
		if seen[key] {
			return fail(i, "キーが重複しています")
		}
		seen[key] = true

		value := m[2]
		if strings.HasPrefix(value, `"""`) || strings.HasPrefix(value, `'''`) {
			consumed, err := multilineString(value, lines[i+1:])
			if err != nil {
				return fail(i, err.Error())
			}
			i += consumed
			continue
		}
		rest, err := parseValue(value)
		if err != nil {
			return fail(i, err.Error())
		}
		if rest = strings.TrimSpace(rest); rest != "" && !strings.HasPrefix(rest, "#") {
			return fail(i, "値の後ろに余分な文字があります")
		}
	}
	return nil
}

// normalizeKey は、ドットで区切ったキーの各部分の前後の空白を落として結び直します。
func normalizeKey(key string) string {
	return strings.Join(tomlKeyPart.FindAllString(key, -1), ".")
}

// multilineString は、`"""` か `”'` で始まる値 first を、続く行 more を使って閉じるまで読み、
// first の行の後に読んだ行の数を返します。
func multilineString(first string, more []string) (int, error) {
	delim := first[:3]
	body := first[3:]
	for consumed := 0; ; consumed++ {
		if end := strings.Index(body, delim); end >= 0 {
			// 閉じの直後の引用符は、2つまで中身に含まれる（`""""` は中身の `"` と閉じ）。
			after := body[end+3:]
			for k := 0; k < 2 && strings.HasPrefix(after, delim[:1]); k++ {
				after = after[1:]
			}
			if delim == `"""` {
				if err := validEscapes(body[:end], true); err != nil {
					return 0, err
				}
			}
			if rest := strings.TrimSpace(after); rest != "" && !strings.HasPrefix(rest, "#") {
				return 0, xerrors.New("値の後ろに余分な文字があります")
			}
			return consumed, nil
		}
		if consumed == len(more) {
			return 0, xerrors.New("複数行の文字列が閉じていません")
		}
		body += "\n" + strings.TrimSuffix(more[consumed], "\r")
	}
}

// parseValue は、1行に収まる値を1つ読み、その後ろの文字を返します。
func parseValue(s string) (string, error) {
	s = strings.TrimLeft(s, " \t")
	switch {
	case s == "":
		return "", xerrors.New("値がありません")
	case s[0] == '"':
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '"':
				if err := validEscapes(s[1:i], false); err != nil {
					return "", err
				}
				return s[i+1:], nil
			}
		}
		return "", xerrors.New("文字列が閉じていません")
	case s[0] == '\'':
		end := strings.IndexByte(s[1:], '\'')
		if end < 0 {
			return "", xerrors.New("文字列が閉じていません")
		}
		return s[end+2:], nil
	case s[0] == '[':
		return parseSeq(s[1:], ']', parseValue)
	case s[0] == '{':
		return parseSeq(s[1:], '}', func(rest string) (string, error) {
			m := tomlInlineKey.FindString(rest)
			if m == "" {
				return "", xerrors.New("インラインの表にキーがありません")
			}
			return parseValue(rest[len(m):])
		})
	}
	m := tomlScalar.FindStringSubmatchIndex(s)
	if m == nil {
		return "", xerrors.New("値として読めません")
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
			return "", xerrors.New("配列か表が閉じていません")
		case s[0] == ',':
			s = s[1:]
		case s[0] == closer:
			return s[1:], nil
		default:
			return "", xerrors.New("配列か表の要素の区切りがありません")
		}
	}
}

// validEscapes は、基本文字列の中身 body のエスケープが TOML 1.0 の形かを返します。
// multiline なら、行末のバックスラッシュ（後ろの空白と改行を落とす）も受けます。
func validEscapes(body string, multiline bool) error {
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		if i+1 >= len(body) {
			return xerrors.New("エスケープが途中で終わっています")
		}
		switch c := body[i+1]; {
		case strings.IndexByte(`btnfr"\`, c) >= 0:
			i++
		case c == 'u' || c == 'U':
			n := 4
			if c == 'U' {
				n = 8
			}
			if i+2+n > len(body) || !isHex(body[i+2:i+2+n]) {
				return xerrors.New("\\" + string(c) + " の後ろの16進数が足りません")
			}
			i += 1 + n
		case multiline && strings.TrimLeft(body[i+1:], " \t") != "" && strings.TrimLeft(body[i+1:], " \t")[0] == '\n':
			i++
		default:
			return xerrors.New("知らないエスケープ \\" + string(c) + " があります")
		}
	}
	return nil
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte("0123456789abcdefABCDEF", s[i]) < 0 {
			return false
		}
	}
	return true
}
