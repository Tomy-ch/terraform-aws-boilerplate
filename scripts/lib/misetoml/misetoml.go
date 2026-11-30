// Package misetoml は mise.toml の `[tools]` が宣言する版と、`[settings]` の `disable_tools` と、最上位の `min_version` を読みます。
//
// **この宣言を読む実装をここ1つに保ちます。** 同じ表を複数の実装が各々の正規表現で読むと、
// 一方だけが読める宣言が生まれ、もう一方は黙ってその道具を検査の対象から外します。落ちるのは
// 検査そのものではなく、検査の対象の方です。
//
// 解釈できない行をエラーにするのも同じ理由です（ADR-0702 決定14）。読み飛ばしは「そのエントリは
// 検査されなかった」を、何も赤くならないまま作ります。
package misetoml

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// BareKeyPattern は TOML の裸キーに使える文字です。仕様が許すのは ASCII 英数字と `_` `-` だけで、
// **数字始まりも正しい**。`.` は dotted key の区切りであって裸キーの文字ではなく、`:` や `/` を
// 含むキー（`aqua:owner/repo` など）は引用符を要します。
const BareKeyPattern = `[A-Za-z0-9_-]+`

var (
	// ErrInvalidLine は `[tools]` に解釈できない行があった場合のエラー。
	ErrInvalidLine = xerrors.New("mise.toml の [tools] に解釈できない行があります")
	// ErrDuplicateKey は `[tools]` で同一キーが複数回現れた場合のエラー。
	ErrDuplicateKey = xerrors.New("mise.toml の [tools] にキーの重複があります")
	// ErrInvalidDisableTools は `[settings]` の disable_tools を読めない場合のエラー。
	ErrInvalidDisableTools = xerrors.New("mise.toml の [settings] の disable_tools を解釈できません")
	// ErrInvalidLockfilePlatforms は `[settings]` の lockfile_platforms を読めない場合のエラー。
	ErrInvalidLockfilePlatforms = xerrors.New("mise.toml の [settings] の lockfile_platforms を解釈できません")
	// ErrInvalidMinVersion は最上位の min_version を読めない場合のエラー。
	ErrInvalidMinVersion = xerrors.New("mise.toml の min_version を解釈できません")
)

var (
	// sectionRe は TOML の table 見出しと array of tables の見出し（`[[env]]`）。名前は sectionName が正規化する。
	// `[[...]]` を見出しと読まないと、その要素のキーが直前の節のものとして読まれる。array of tables の名前は
	// 内側の角括弧ごと取るので（`[env]`）、`[[tools]]` が `[tools]` の節として読まれることもない。
	sectionRe = regexp.MustCompile(`^\[(\[?[^\]]+\]?)\]\s*(?:#.*)?$`)
	// valueRe は `key = "版"`。キーは裸でも引用符付きでもよい。
	valueRe = regexp.MustCompile(`^(?:"([^"]+)"|(` + BareKeyPattern + `))\s*=\s*"([^"]+)"\s*(?:#.*)?$`)
	// tableRe は tool option 付きの1行宣言 `key = { version = "版", ... }`。
	tableRe = regexp.MustCompile(
		`^(?:"([^"]+)"|(` + BareKeyPattern + `))\s*=\s*\{.*\bversion\s*=\s*"([^"]+)".*\}\s*(?:#.*)?$`,
	)
	// minVersionRe は最上位の `min_version = "値"`。
	minVersionRe  = regexp.MustCompile(`^(?:"min_version"|'min_version'|min_version)\s*=\s*"([^"]+)"\s*(?:#.*)?$`)
	settingItemRe = regexp.MustCompile(`^"([^"]+)"$`)
)

// Entry は `[tools]` の宣言1件です。
type Entry struct {
	// Key は宣言に書かれたキーそのもの。引用符は外すが、`aqua:` などの backend 接頭辞は残す。
	Key string
	// Version は宣言された版の文字列。形の検査はしない —— 何が版として妥当かは呼び手が決める。
	Version string
}

// Parse は `[tools]` の宣言を、書かれた順で返します。
//
// `[settings]` や `[env]` が持つ版らしき値を拾わないよう、節を見て範囲を限ります。`[tools]` の
// 中で解釈できない行に当たったらエラーを返します —— **読み飛ばして先へ進みません。**
//
// 受け付ける形は `key = "版"` と `key = { version = "版", ... }` の2つです。複数版を並べる配列
// （`go = ["1.27.1", "1.26.0"]`）は受け付けません（理由は scripts/README.md の lib/misetoml）。
func Parse(content []byte) ([]Entry, error) {
	var entries []Entry
	seen := make(map[string]int)
	section := ""

	sc := bufio.NewScanner(bytes.NewReader(content))
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := sectionRe.FindStringSubmatch(line); m != nil {
			section = sectionName(m[1])

			continue
		}
		if section != "tools" {
			continue
		}

		key, version, ok := parseLine(line)
		if !ok {
			return nil, xerrors.Wrap(ErrInvalidLine, strconv.Itoa(lineNo)+"行目: "+line)
		}
		if prev, dup := seen[key]; dup {
			return nil, xerrors.Wrap(ErrDuplicateKey,
				strconv.Itoa(lineNo)+"行目: "+key+"（"+strconv.Itoa(prev)+"行目にもあります）")
		}
		seen[key] = lineNo
		entries = append(entries, Entry{Key: key, Version: version})
	}
	if err := sc.Err(); err != nil {
		return nil, xerrors.Wrap(err, "mise.toml の走査")
	}

	return entries, nil
}

// ParseFile は path を読んで Parse します。
func ParseFile(path string) ([]Entry, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, xerrors.Wrap(err, path)
	}

	entries, err := Parse(data)
	if err != nil {
		return nil, xerrors.Wrap(err, path)
	}

	return entries, nil
}

// Lookup は key の版を返します。2つ目の戻り値は宣言が在ったかどうかです。
func Lookup(entries []Entry, key string) (string, bool) {
	for _, e := range entries {
		if e.Key == key {
			return e.Version, true
		}
	}

	return "", false
}

// DisableTools は `[settings]` の disable_tools が並べる道具を、書かれた順で返します。2つ目の
// 戻り値は宣言が在ったかどうかです。
func DisableTools(content []byte) ([]string, bool, error) {
	return settingList(content, "disable_tools", ErrInvalidDisableTools)
}

// DisableToolsFile は path を読んで DisableTools します。
func DisableToolsFile(path string) ([]string, bool, error) {
	return settingListFile(path, DisableTools)
}

// LockfilePlatforms は `[settings]` の lockfile_platforms が並べる platform を、書かれた順で返します。2つ目の
// 戻り値は宣言が在ったかどうかです。
func LockfilePlatforms(content []byte) ([]string, bool, error) {
	return settingList(content, "lockfile_platforms", ErrInvalidLockfilePlatforms)
}

// LockfilePlatformsFile は path を読んで LockfilePlatforms します。
func LockfilePlatformsFile(path string) ([]string, bool, error) {
	return settingListFile(path, LockfilePlatforms)
}

// MinVersion は、節の見出しより前に置いた最上位の min_version の値を返します。2つ目の戻り値は宣言が在ったかどうかです。
//
// 受け付けるのは `min_version = "値"` の1行だけです。表の形（`{ hard = ..., soft = ... }`）、dotted key、重複は
// ErrInvalidMinVersion にします。節の中の同名のキーは別の宣言なので数えません。
func MinVersion(content []byte) (string, bool, error) {
	keyRe := regexp.MustCompile(`^(?:"min_version"|'min_version'|min_version)\s*[=.]`)

	value, found, section := "", false, ""
	sc := bufio.NewScanner(bytes.NewReader(content))
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := strings.TrimSpace(sc.Text())
		if m := sectionRe.FindStringSubmatch(line); m != nil {
			section = sectionName(m[1])

			continue
		}
		if section != "" || !keyRe.MatchString(line) {
			continue
		}
		where := strconv.Itoa(lineNo) + "行目: " + line
		if found {
			return "", false, xerrors.Wrap(ErrInvalidMinVersion, "重複した宣言 "+where)
		}
		m := minVersionRe.FindStringSubmatch(line)
		if m == nil {
			return "", false, xerrors.Wrap(ErrInvalidMinVersion, where)
		}
		value, found = m[1], true
	}
	if err := sc.Err(); err != nil {
		return "", false, xerrors.Wrap(err, "mise.toml の走査")
	}

	return value, found, nil
}

// MinVersionFile は path を読んで MinVersion します。
func MinVersionFile(path string) (string, bool, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", false, xerrors.Wrap(err, path)
	}
	value, found, err := MinVersion(data)
	if err != nil {
		return "", false, xerrors.Wrap(err, path)
	}

	return value, found, nil
}

// settingList は `[settings]` の key が並べる文字列を、書かれた順で返します。
//
// 受け付けるのは `[settings]` の中の1行の文字列の配列だけです。複数行の配列、重複した宣言、
// 節の外の dotted key や inline table は invalid でエラーにします —— 読めない宣言を「無い」と返すと、
// 呼び手は書き忘れと区別できません。
func settingList(content []byte, key string, invalid error) ([]string, bool, error) {
	q := regexp.QuoteMeta(key)
	// 左辺は右辺の形を問わずに当て、読めない右辺をエラーにする。単引用符のキーも当てる。
	keyRe := regexp.MustCompile(`^(?:"` + q + `"|'` + q + `'|` + q + `)\s*=`)
	// 節の外から [settings] の key を書く形（dotted key と inline table）。行内で閉じない inline table は
	// 中身を1行では読めないので、key の有無を問わず当てる。
	outsideRe := regexp.MustCompile(
		`^(?:settings|"settings"|'settings')\s*(?:(?:\.|=\s*\{).*\b` + q + `\b|=\s*\{[^}]*$)`)
	listRe := settingListRe(key)

	var items []string
	found := false
	section := ""

	sc := bufio.NewScanner(bytes.NewReader(content))
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := strings.TrimSpace(sc.Text())
		if m := sectionRe.FindStringSubmatch(line); m != nil {
			section = sectionName(m[1])

			continue
		}
		where := strconv.Itoa(lineNo) + "行目: " + line
		if section == "" && outsideRe.MatchString(line) {
			return nil, false, xerrors.Wrap(invalid, "[settings] の外の宣言 "+where)
		}
		if section != "settings" || !keyRe.MatchString(line) {
			continue
		}
		if found {
			return nil, false, xerrors.Wrap(invalid, "重複した宣言 "+where)
		}
		got, ok := parseSettingList(listRe, line)
		if !ok {
			return nil, false, xerrors.Wrap(invalid, where)
		}
		items, found = got, true
	}
	if err := sc.Err(); err != nil {
		return nil, false, xerrors.Wrap(err, "mise.toml の走査")
	}

	return items, found, nil
}

func settingListFile(path string, read func([]byte) ([]string, bool, error)) ([]string, bool, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, false, xerrors.Wrap(err, path)
	}

	items, found, err := read(data)
	if err != nil {
		return nil, false, xerrors.Wrap(err, path)
	}

	return items, found, nil
}

// settingListRe は `key = ["a", "b"]` の1行の配列。
func settingListRe(key string) *regexp.Regexp {
	q := regexp.QuoteMeta(key)

	return regexp.MustCompile(`^(?:"` + q + `"|` + q + `)\s*=\s*\[([^\]#]*)\]\s*(?:#.*)?$`)
}

// parseSettingList は1行の配列を要素へ割ります。末尾のカンマは許します。
func parseSettingList(listRe *regexp.Regexp, line string) ([]string, bool) {
	m := listRe.FindStringSubmatch(line)
	if m == nil {
		return nil, false
	}
	items := []string{}
	parts := strings.Split(m[1], ",")
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" && i == len(parts)-1 {
			break
		}
		im := settingItemRe.FindStringSubmatch(part)
		if im == nil {
			return nil, false
		}
		items = append(items, im[1])
	}

	return items, true
}

// sectionName は table 見出しの名前を正規化します。
//
// **TOML は角括弧の内側の空白を許し、引用符付きの table 名も許す。** `[ tools ]` も `["tools"]`
// も `[tools]` と同じ table である。正規化しないと、有効な別表記が「`[tools]` ではない節」に
// なり、**その中身が丸ごと読み飛ばされたうえでエラーも出ない**。
func sectionName(raw string) string {
	name := strings.TrimSpace(raw)
	for _, quote := range []string{`"`, `'`} {
		if len(name) >= 2 && strings.HasPrefix(name, quote) && strings.HasSuffix(name, quote) {
			return name[1 : len(name)-1]
		}
	}

	return name
}

// parseLine は `[tools]` の1行を key と版へ割ります。どちらの形にも当たらなければ ok が false。
func parseLine(line string) (key, version string, ok bool) {
	m := valueRe.FindStringSubmatch(line)
	if m == nil {
		m = tableRe.FindStringSubmatch(line)
	}
	if m == nil {
		return "", "", false
	}

	// 両方の群が空になる経路は正規表現が持たない。
	key = m[1]
	if key == "" {
		key = m[2]
	}

	return key, m[3], true
}
