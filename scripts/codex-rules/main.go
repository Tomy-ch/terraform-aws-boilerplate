// Package main は、Codex CLI が走らせてはならない make target を、make target の宣言から
// `.codex/rules/make-targets.rules` へ生成・検証するツール。
//
//	apply   宣言から rules を生成して書く
//	check   書かれた rules が生成し直したものと同じかを検査する（書き換えなし）
//
// **正本は make target の宣言である。** `Makefile` から `include` を辿った各ファイルの
// `.PHONY: <name> ## <説明>` の行で、`make help` が拾う形と同じである。rules を手で書くと、
// target が足されたときに禁止が黙って欠ける。
//
// Codex の prefix_rule は argv の先頭の字句と完全一致で比べる。`make PROFILE=x <target>`・
// `make -C <dir> <target>`・2つ目以降に置いた target は当たらない。rules は誤って走らせることへの
// 歯止めであり、資格情報を持たせないことに代わる境界ではない。
package main

import (
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/atomicwrite"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	rootMakefile = "Makefile"
	makefilesDir = ".makefiles"
	rulesFile    = ".codex/rules/make-targets.rules"
	filePerm     = 0o644
	dirPerm      = 0o755
)

var (
	errUsage       = xerrors.New("usage: codex-rules <apply|check>")
	errRead        = xerrors.New("make の宣言を読めません")
	errShape       = xerrors.New("make の宣言の形が想定と異なります")
	errUnincluded  = xerrors.New("Makefile から include されていない .mk があります")
	errDuplicate   = xerrors.New("同じ名前の target が2度宣言されています")
	errNoTargets   = xerrors.New("`.PHONY: <name> ## <説明>` の宣言が1件もありません")
	errUnknownName = xerrors.New("禁止の名前の一覧に、宣言に無い target があります")
	errNoForbidden = xerrors.New("禁止する target が1件もありません")
	errDrift       = xerrors.New("Codex の rules が make target の宣言からずれています")
)

// Codex に走らせない make target の分類。**判定はここだけが持つ。** 次のどれかに当たる target を
// 禁止する。
//
//   - 説明が forbiddenDescPrefixes のどれかで始まるもの。`[CI]` は CI の job だけが走らせ、CI の
//     資格情報と環境変数を前提にする。`[所有者]` は所有者だけが走らせる（AGENTS.md のトリップワイヤ8）
//   - 説明が forbiddenDescMarkers のどれかを含むもの。管理者が1回だけ走らせる手順である
//   - 名前が forbiddenNamePrefixes のどれかで始まるもの。実 AWS か GitHub の状態を書き換える
//     target と、実 AWS の資格情報を取るか要する target の名前の付け方である
//   - forbiddenNames に名前で挙げたもの
//
// 実 AWS か GitHub の状態を読むだけの target をすべて掴むものではない。どれにも当たらない読み取り
// （`repo-settings-drift`・`deploy-branch-exists`・`pr-plan` など）は許す。リポジトリのファイルだけを
// 書き換える生成の target（`egress-apply`・`pin-actions-apply`・`tf-lock-apply`・`repo-settings-apply`
// など）も禁止しない。`-apply` を接尾辞として掴まないのはそのため。
var (
	forbiddenDescPrefixes = []string{"[CI]", "[所有者]"}
	forbiddenDescMarkers  = []string{"管理者"}
	forbiddenNamePrefixes = []string{
		"apply-", "branch-", "hotfix-", "tag-", "create-", "delete-", "setup-",
		"local-apply-", "local-bpa-", "local-plan-", "local-check-", "ci-", "init-",
		"aws-login", "gh-login",
	}
	// forbiddenNames は、名前と説明の形からは掴めない target。
	forbiddenNames = map[string]string{
		"enable-workflows":        "GitHub の workflow を有効にする（API への書き込み）",
		"sso-login":               "実 AWS の資格情報を取る（aws-login と同じ）",
		"bootstrap-check-account": "実 AWS のアカウントを bootstrap の profile で読む",
		"bootstrap-verify":        "実 AWS のアカウントを人が渡す profile で読む",
		"host-tools-install":      "ホストへ道具を入れる（AGENTS.md の道具の導入）",
	}
)

const justification = "実 AWS のアカウントか GitHub の状態に触れる、CI の job だけが走らせる、" +
	"または所有者だけが走らせる make target である。走らせず、必要なら人に頼む（scripts/codex-rules）。"

// flagForms は、target の前に置いても prefix の一致を外さないように並べる単独の option。
// リポジトリの手順と道具が実際に使う形だけを持つ。
var flagForms = []string{"--silent", "-k", "-s"}

type target struct {
	name string
	desc string
}

// makefile は、include を辿って読んだ1つのファイル。name は root からの相対パスで、誤りの位置に使う。
type makefile struct {
	name    string
	content string
}

// line は、`\` の行継続をつないだ1行。no は継続の始まりの行番号である。
type line struct {
	no   int
	text string
}

// varDef は、単純な代入の値。ok が false なら、追記・shell の代入・define・異なる値の再代入のどれかで、
// 値が1つに決まらない。
type varDef struct {
	value string
	ok    bool
}

var (
	includeRe = regexp.MustCompile(`^include\s+(.*)$`)
	// optIncludeRe は、読めなくても黙って進む include。読めない include を落とす検査が効かなくなるので拒む。
	optIncludeRe = regexp.MustCompile(`^\s*(-include|sinclude)\s`)
	// declRe は `make help` の grep と同じ形を掴む。
	declRe = regexp.MustCompile(`^\.PHONY: ([a-zA-Z0-9_-]+) ##(.*)$`)
	// phonyRe は、declRe と独立に `.PHONY` の行を掴む。`##` を持つのに declRe に当たらない行を落とすため。
	phonyRe = regexp.MustCompile(`^ *\.PHONY[ \t]*:`)
	// ruleRe は prerequisite を持ちうる規則の行。右辺に `=` を持つもの（target 固有の変数）は除く。
	ruleRe = regexp.MustCompile(`^([a-zA-Z0-9_-]+(?:[ \t]+[a-zA-Z0-9_-]+)*)[ \t]*:([^=].*)?$`)
	// assignRe は、行頭の変数の代入。演算子の順は長いものを先に置く。
	assignRe  = regexp.MustCompile(`^(?:(?:export|override)[ \t]+)*([A-Za-z0-9_]+)[ \t]*(\?=|::=|:=|\+=|!=|=)(.*)$`)
	defineRe  = regexp.MustCompile(`^(?:(?:export|override)[ \t]+)*define[ \t]+([A-Za-z0-9_]+)`)
	endefRe   = regexp.MustCompile(`^endef(?:[ \t#]|$)`)
	varNameRe = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

func main() {
	log.SetFlags(0)

	if err := run(os.Args[1:], ".", os.Stdout); err != nil {
		log.Fatalf("%v", err)
	}
}

func run(args []string, root string, out io.Writer) error {
	if len(args) != 1 || (args[0] != "apply" && args[0] != "check") {
		return errUsage
	}

	files, err := readMakefiles(root)
	if err != nil {
		return err
	}
	targets, prereqs, err := parseDecls(files)
	if err != nil {
		return err
	}
	forbidden, err := forbiddenSet(targets, prereqs, forbiddenNames)
	if err != nil {
		return err
	}
	want := render(forbidden)
	path := filepath.Join(root, rulesFile)

	if args[0] == "check" {
		got, err := os.ReadFile(filepath.Clean(path))
		if err != nil && !os.IsNotExist(err) {
			return xerrors.Wrap(err, rulesFile)
		}
		if string(got) != want {
			return xerrors.Wrap(errDrift, rulesFile+" を make codex-rules-apply で生成し直してください")
		}
		fmt.Fprintf(out, "✅ codex-rules: %s が宣言 %d 件のうち禁止 %d 件と一致しています\n", rulesFile, len(targets), len(forbidden))

		return nil
	}

	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return xerrors.Wrap(err, filepath.Dir(rulesFile))
	}
	if err := atomicwrite.Apply(map[string]string{path: want}, filePerm); err != nil {
		return err
	}
	fmt.Fprintf(out, "✅ codex-rules: 宣言 %d 件のうち禁止 %d 件を %s へ書きました\n", len(targets), len(forbidden), rulesFile)

	return nil
}

// readMakefiles は、Makefile から include を辿ったファイルの内容を、辿った順に返します。
//
// 読めない include は落とす —— make 自身も落ちるが、ここで黙って飛ばすとその分の禁止が欠ける。
// `.makefiles/` の下の `.mk` が1つでも辿られなければ errUnincluded で落とす。include の解釈が
// 壊れたことを、走査と独立の経路（ディレクトリの走査）との差で見るためである（ADR-0702 決定15）。
// 読むのは root を開いた os.Root の中だけで、木の外を指す symlink も読まない。
func readMakefiles(root string) ([]makefile, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, xerrors.Wrap(errRead, err.Error())
	}
	defer func() { _ = r.Close() }()

	var files []makefile
	seen := map[string]bool{}
	queue := []string{rootMakefile}

	for len(queue) > 0 {
		rel := queue[0]
		queue = queue[1:]
		if seen[rel] {
			continue
		}
		seen[rel] = true

		data, err := r.ReadFile(rel)
		if err != nil {
			return nil, xerrors.Wrap(errRead, rel+": "+err.Error())
		}
		files = append(files, makefile{name: rel, content: string(data)})

		for _, l := range logicalLines(string(data)) {
			if optIncludeRe.MatchString(l.text) {
				return nil, xerrors.Wrap(errShape, rel+": 読めなくても進む include は使わない: "+l.text)
			}
			m := includeRe.FindStringSubmatch(l.text)
			if m == nil {
				continue
			}
			body, _, _ := strings.Cut(m[1], "#")
			names := strings.Fields(body)
			if len(names) == 0 {
				return nil, xerrors.Wrap(errShape, rel+": 名前の無い include: "+l.text)
			}
			for _, name := range names {
				clean := path.Clean(name)
				if strings.ContainsAny(name, "$*?[") || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
					return nil, xerrors.Wrap(errShape, rel+": 展開や外を要する include は辿れない: "+name)
				}
				queue = append(queue, clean)
			}
		}
	}

	err = fs.WalkDir(r.FS(), makefilesDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && path.Ext(p) == ".mk" && !seen[p] {
			return xerrors.Wrap(errUnincluded, p)
		}

		return nil
	})
	switch {
	case err == nil, xerrors.Is(err, fs.ErrNotExist):
		return files, nil
	case xerrors.Is(err, errUnincluded):
		return nil, err
	default:
		return nil, xerrors.Wrap(errRead, err.Error())
	}
}

// logicalLines は、`\` で終わる行を次の行とつないだ行を返します。make と同じく、継続の `\` の前後の
// 空白は1つの空白にする。`\\` のように偶数個の `\` で終わる行は継続しない。
func logicalLines(content string) []line {
	continued := func(s string) bool { return (len(s)-len(strings.TrimRight(s, `\`)))%2 == 1 }
	raw := strings.Split(content, "\n")
	out := make([]line, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		l := line{no: i + 1, text: raw[i]}
		for continued(l.text) && i+1 < len(raw) {
			i++
			l.text = strings.TrimRight(l.text[:len(l.text)-1], " \t") + " " + strings.TrimLeft(raw[i], " \t")
		}
		out = append(out, l)
	}

	return out
}

// collectVars は、include を辿った各ファイルの行頭の変数の代入を集めます。
//
// recipe の行（tab で始まる）と define の本文は読まない。`=`・`:=`・`::=`・`?=` の代入は値を持ち、
// 同じ変数への異なる値の代入（ifeq の両側など）・`+=`・`!=`・define は値を決めない。
func collectVars(files []makefile) map[string]varDef {
	vars := map[string]varDef{}
	set := func(name string, def varDef) {
		if prev, ok := vars[name]; ok && prev != def {
			def = varDef{}
		}
		vars[name] = def
	}
	for _, f := range files {
		inDefine := false
		for _, l := range logicalLines(f.content) {
			if inDefine {
				inDefine = !endefRe.MatchString(strings.TrimLeft(l.text, " \t"))

				continue
			}
			if strings.HasPrefix(l.text, "\t") {
				continue
			}
			if m := defineRe.FindStringSubmatch(l.text); m != nil {
				inDefine = true
				set(m[1], varDef{})

				continue
			}
			m := assignRe.FindStringSubmatch(l.text)
			if m == nil {
				continue
			}
			if m[2] == "+=" || m[2] == "!=" {
				set(m[1], varDef{})

				continue
			}
			value, _, _ := strings.Cut(m[3], "#")
			set(m[1], varDef{value: strings.TrimSpace(value), ok: true})
		}
	}

	return vars
}

// expand は、s の `$(VAR)`・`${VAR}` を vars の値で展開します。値の中の参照も展開する。
//
// 関数の呼び出し・入れ子の参照・括弧で囲まない参照（`$@`・`$$`）・定義の無い変数・値の決まらない
// 変数・循環する参照は、展開せずに errShape を返す。黙って捨てると、その prerequisite を辿る禁止が欠ける。
func expand(s string, vars map[string]varDef, active map[string]bool) (string, error) {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '$')
		if i < 0 {
			b.WriteString(s)

			return b.String(), nil
		}
		b.WriteString(s[:i])
		rest := s[i+1:]
		if rest == "" || (rest[0] != '(' && rest[0] != '{') {
			return "", xerrors.Wrap(errShape, "括弧で囲まない参照は展開できない: "+s[i:])
		}
		closer := byte(')')
		if rest[0] == '{' {
			closer = '}'
		}
		end := strings.IndexByte(rest, closer)
		if end < 0 {
			return "", xerrors.Wrap(errShape, "閉じていない参照: "+s[i:])
		}
		name := rest[1:end]
		def, ok := vars[name]
		switch {
		case !varNameRe.MatchString(name):
			return "", xerrors.Wrap(errShape, "関数の呼び出しや入れ子の参照は展開できない: "+s[i:i+end+2])
		case !ok:
			return "", xerrors.Wrap(errShape, "定義の無い変数: "+name)
		case !def.ok:
			return "", xerrors.Wrap(errShape, "値が1つに決まらない変数: "+name)
		case active[name]:
			return "", xerrors.Wrap(errShape, "循環する参照: "+name)
		}
		active[name] = true
		v, err := expand(def.value, vars, active)
		delete(active, name)
		if err != nil {
			return "", err
		}
		b.WriteString(v)
		s = rest[end+1:]
	}
}

// parseDecls は、`.PHONY: <name> ## <説明>` の宣言と、規則の行の prerequisite を集めます。
//
// `##` を持つ `.PHONY` の行が宣言の形に当たらなければ errShape で落とす —— `make help` にも出ず、
// 分類からも黙って外れるためである。`##` を持たない `.PHONY` の行は、一覧に出さない補助の target として許す。
// prerequisite の map は、prerequisite を持たない規則も nil の値で持つ。宣言の無い規則も
// forbiddenSet が名前で分類するためである。prerequisite の `$(VAR)` は collectVars の値で展開し、
// 展開できなければ errShape で落とす。order-only の区切りは捨てる。
func parseDecls(files []makefile) ([]target, map[string][]string, error) {
	var targets []target
	declared := map[string]bool{}
	prereqs := map[string][]string{}
	vars := collectVars(files)

	for _, f := range files {
		for _, l := range logicalLines(f.content) {
			at := fmt.Sprintf("%s:%d", f.name, l.no)
			if m := declRe.FindStringSubmatch(l.text); m != nil {
				if declared[m[1]] {
					return nil, nil, xerrors.Wrap(errDuplicate, at+": "+m[1])
				}
				declared[m[1]] = true
				targets = append(targets, target{name: m[1], desc: strings.TrimSpace(m[2])})

				continue
			}
			if phonyRe.MatchString(l.text) && strings.Contains(l.text, "##") {
				return nil, nil, xerrors.Wrap(errShape, at+": `.PHONY: <name> ## <説明>` の形でない宣言: "+l.text)
			}
			m := ruleRe.FindStringSubmatch(l.text)
			if m == nil {
				continue
			}
			rhs, _, _ := strings.Cut(m[2], "#")
			if strings.Contains(rhs, "=") {
				continue
			}
			if strings.Contains(rhs, "$") {
				expanded, err := expand(rhs, vars, map[string]bool{})
				if err != nil {
					return nil, nil, xerrors.Wrap(err, at)
				}
				rhs = expanded
			}
			for _, name := range strings.Fields(m[1]) {
				if _, ok := prereqs[name]; !ok {
					prereqs[name] = nil
				}
				for _, p := range strings.Fields(rhs) {
					if p == "|" {
						continue
					}
					prereqs[name] = append(prereqs[name], p)
				}
			}
		}
	}
	if len(targets) == 0 {
		return nil, nil, errNoTargets
	}

	return targets, prereqs, nil
}

// classify は、target を Codex に走らせないかを返します。基準は分類の var ブロックが持つ。
func classify(t target, names map[string]string) bool {
	if _, ok := names[t.name]; ok {
		return true
	}
	for _, p := range forbiddenDescPrefixes {
		if strings.HasPrefix(t.desc, p) {
			return true
		}
	}
	for _, m := range forbiddenDescMarkers {
		if strings.Contains(t.desc, m) {
			return true
		}
	}
	for _, p := range forbiddenNamePrefixes {
		if strings.HasPrefix(t.name, p) {
			return true
		}
	}

	return false
}

// forbiddenSet は、禁止する target の名前を昇順で返します。
//
// classify に当たる target に加え、prerequisite を辿って禁止の target へ届く target も禁止する。
// make は prerequisite を先に走らせるので、親を許すと子の禁止を迂回できる。宣言の無い規則
// （`help` の一覧に出ない target）も、名前で分類に当たるか禁止へ届くなら含める。
func forbiddenSet(targets []target, prereqs map[string][]string, names map[string]string) ([]string, error) {
	declared := map[string]bool{}
	for _, t := range targets {
		declared[t.name] = true
	}
	for name := range names {
		if !declared[name] {
			return nil, xerrors.Wrap(errUnknownName, name)
		}
	}

	forbidden := map[string]bool{}
	for _, t := range targets {
		if classify(t, names) {
			forbidden[t.name] = true
		}
	}
	for name := range prereqs {
		if !declared[name] && classify(target{name: name}, names) {
			forbidden[name] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for name, ps := range prereqs {
			if forbidden[name] {
				continue
			}
			for _, p := range ps {
				if forbidden[p] {
					forbidden[name] = true
					changed = true

					break
				}
			}
		}
	}
	if len(forbidden) == 0 {
		return nil, errNoForbidden
	}

	sorted := make([]string, 0, len(forbidden))
	for name := range forbidden {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)

	return sorted, nil
}

// render は、禁止する target の rules を返します。
//
// target を先頭に置く形と、flagForms の1つを前に置く形の2つの rule を出す。`match` は Codex が
// rules を読むときに当たることを確かめる例で、当たらなければ Codex が rules の読み込みで落ちる。
func render(forbidden []string) string {
	var b strings.Builder

	b.WriteString("# このファイルは make codex-rules-apply が生成する。手で編集しない。\n")
	b.WriteString("# 正本は Makefile と .makefiles/ の `.PHONY: <name> ## <説明>` の宣言で、分類は scripts/codex-rules が持つ。\n")

	list := func(items []string, indent string) string {
		var l strings.Builder
		l.WriteString("[\n")
		for _, item := range items {
			l.WriteString(indent + "    " + strconv.Quote(item) + ",\n")
		}
		l.WriteString(indent + "]")

		return l.String()
	}
	flags := make([]string, 0, len(flagForms))
	for _, f := range flagForms {
		flags = append(flags, strconv.Quote(f))
	}

	patterns := []struct{ pattern, match string }{
		{
			pattern: `["make", ` + list(forbidden, "    ") + `]`,
			match:   `[["make", ` + strconv.Quote(forbidden[0]) + `]]`,
		},
		{
			pattern: `["make", [` + strings.Join(flags, ", ") + `], ` + list(forbidden, "    ") + `]`,
			match:   `[["make", ` + flags[0] + `, ` + strconv.Quote(forbidden[0]) + `]]`,
		},
	}
	for _, p := range patterns {
		b.WriteString("\nprefix_rule(\n")
		b.WriteString("    pattern = " + p.pattern + ",\n")
		b.WriteString("    decision = \"forbidden\",\n")
		b.WriteString("    justification = " + strconv.Quote(justification) + ",\n")
		b.WriteString("    match = " + p.match + ",\n")
		b.WriteString(")\n")
	}

	return b.String()
}
