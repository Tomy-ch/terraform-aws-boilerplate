// skill-lint は、スキルが名指しした先が実在することと、Claude Code と Codex の2つの環境の
// スキルとエージェントが揃っていることを検査します。
//
// スキルは**検査を持たない散文**です。名指しした make target が消えても、パスが動いても、
// 何も赤くなりません。嘘をついたスキルは、それを読んだ人が叩くまで嘘だと分からず、叩いた人は
// 「この手順は古い」ではなく「自分の環境が壊れている」と読みます。
//
// 見るもの:
//
//  1. `make <target>` の <target> が実在すること
//  2. `/<skill>`（Codex の文書では `$<skill>` も）が、同じ環境のスキルに実在すること
//  3. パスが実在すること
//  4. `<skill>` §<N>（`/<skill>` §<N>・`$<skill>` §<N> も）が、そのスキルの SKILL.md が宣言する
//     番号付きの節に実在すること
//  5. 対になった見出しの参照（`<file>.md` … `## 見出し`、本書の`## 見出し`）が実在すること
//  6. .claude/ と .codex/ のスキルとエージェントが、互いに対を持つこと（parity.go）
//  7. .codex/agents/*.toml が TOML として読め、name・description・developer_instructions を持つこと
//     （agenttoml.go・codexdecl.go）
//  8. Codex のスキルの SKILL.md の front matter と agents/openai.yaml の interface（codexdecl.go）
//
// 3 は**先頭セグメントがリポジトリ直下に実在するものだけ**を対象にします。まだ無い領域を
// 名指しした記述はずれではなく予告であり、その領域が作られた日に検査が自動で始まります。
//
// 例示と参照はフェンスの位置で分けます（lib/mdscan）。フェンスの外の inline code span は
// 実在するものを名指しする、という契約です。**行単位で検査を黙らせる口は持ちません** ——
// 通らない行を通すためのマーカは溜まり、対象が消えても残るためです。存在しないものを
// 述べたい文は、コードスパンに入れずに書きます。
package main

import (
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/lintreport"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/mdscan"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	toolName = "skill-lint"
	// 綴りは実ファイルと厳密に一致させること。macOS はファイル名の大文字小文字を区別しない
	// ので、取り違えても手元では開けてしまい、気づけない。
	makefile = "Makefile"
	// makefilesDir は、include される断片の置き場所です。ここの .mk は、makefile から include で
	// 辿れなければなりません。
	makefilesDir = ".makefiles"
	makefileExt  = ".mk"
	skillDoc     = ".md"
	skillEntry   = "SKILL.md"
	scratchDir   = "tmp"
	// selfPrefix は、見出しの span が参照元の文書そのものを指すことを示す直前の語です。間の空白は問いません。
	selfPrefix = "本書の"
)

// tree は、スキルを置く環境1つです。スキルの参照は、参照元と同じ環境のスキルへ解決します ——
// 2つの環境は移植の途中で食い違い得るので、片方の索引で他方を通すと、移植漏れが緑になります。
type tree struct {
	skillsDir string
	skillRef  *regexp.Regexp
}

var (
	claudeTree = tree{skillsDir: ".claude/skills", skillRef: regexp.MustCompile(`^/([a-z][a-z0-9-]*)$`)}
	codexTree  = tree{skillsDir: ".codex/skills", skillRef: regexp.MustCompile(`^[/$]([a-z][a-z0-9-]*)$`)}
)

var (
	// make の起動。`make foo` / `make foo bar` / `make -s foo` を拾う。
	makeInvocation = regexp.MustCompile(`^make(\s|$)`)
	// make へ渡してよい形。外れた語が出たときの扱いは makeTargets を見よ。
	makeArgument = regexp.MustCompile(`^[A-Za-z0-9_%.<>{},*/-]+$`)
	// include の行。`-include` / `sinclude` も拾うのは、読まずに通すのではなく、誤りとして返すためである。
	includeLine = regexp.MustCompile(`^ *(-include|sinclude|include)(?:[ \t]+(.*))?$`)
	// .PHONY の宣言。`##` 以降はヘルプの注記で、ターゲット名ではない。
	phonyLine = regexp.MustCompile(`^\.PHONY:\s*(.+)$`)
	// 規則の行。`target: prereq` の形。`X = v` はコロンが無いので当たらないが、`X := v` は
	// 当たる —— 代入を規則から外すのは parseTargets である。
	ruleLine = regexp.MustCompile(`^([A-Za-z0-9_%.+/ -]+):(.*)$`)
	// パスに見えて参照ではないもの。空白とシェル / URL の約物を含む span は文章か command である。
	notAPath = regexp.MustCompile("[\\s$\\\\#?!\"'()|`:;@]")
	// Go の再帰指定（`scripts/...` の形）。パスではなく範囲の指定である。
	elision = regexp.MustCompile(`\.\.\.`)
	// `pkg/foo.Bar` —— パスではなく、パッケージと公開シンボルの組。
	packageSymbol = regexp.MustCompile(`^(.*)\.[A-Z][A-Za-z0-9_]*$`)
	// glob とプレースホルダ。含むものは、実体ではなく形を指している。
	wildcard = regexp.MustCompile(`[*<]`)
	// 見出しの形をした span。判定するのは対になったものだけである（checkDoc）。
	headingRef = regexp.MustCompile(`^#{1,6} \S`)
)

// 番兵（ADR-0702 決定13-14）。「違反が無かった」と「何も見なかった」を区別するため、
// 何も見なかったものは違反（1）とは別の終了コードで返す。
var (
	errNoSkill      = xerrors.New("スキルを1件も見つけられません")
	errNoAgent      = xerrors.New("エージェントを1件も見つけられません")
	errNoSkillDoc   = xerrors.New("スキルの文書が1件も見つかりません")
	errNoMakeTarget = xerrors.New("make のターゲットを1件も読めません")
	errNoReference  = xerrors.New("文書から参照を1件も読めません")
	// errSpanMismatch は、位置を持つ span の抽出と lib/mdscan の抽出が食い違ったことを表します
	// （ADR-0702 決定15）。片方が壊れた日に、そこだけ検査が消えるのを防ぎます。
	errSpanMismatch = xerrors.New("inline code span の抽出が lib/mdscan と食い違います")
	// errUnreachedMakefile は、.makefiles/ の .mk を makefile から include で辿れなかったことを表します
	// （ADR-0702 決定15）。include の読み方が壊れた日に、そこのターゲットが黙って集合から落ちるのを防ぎます。
	errUnreachedMakefile = xerrors.New("makefile から include で辿れない .mk があります")
	errInclude           = xerrors.New("include の行を解釈できません")
	errFindings          = xerrors.New("不整合があります")
)

// 終了コード。何を 2 にするかは exitCode が持ちます。
const (
	exitOK      = 0
	exitFailure = 1
	exitNotSeen = 2
)

func main() {
	log.SetFlags(0)
	err := run(os.Args[1:], os.Stdout, platformOnly)
	if err != nil {
		log.Printf("❌ %s: %v", toolName, err)
	}
	os.Exit(exitCode(err))
}

// exitCode は、run の結果を終了コードへ写します。
func exitCode(err error) int {
	switch {
	case err == nil:
		return exitOK
	case xerrors.Is(err, errNoSkill), xerrors.Is(err, errNoAgent), xerrors.Is(err, errNoSkillDoc),
		xerrors.Is(err, errNoMakeTarget), xerrors.Is(err, errNoReference),
		xerrors.Is(err, errSpanMismatch), xerrors.Is(err, errUnreachedMakefile):
		return exitNotSeen
	default:
		return exitFailure
	}
}

func run(args []string, out io.Writer, exemptions map[subject]string) error {
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(out)
	root := fs.String("root", ".", "リポジトリのルート")
	if err := fs.Parse(args); err != nil {
		return xerrors.Wrap(err, "引数の解釈")
	}

	targets, err := collectMakeTargets(*root)
	if err != nil {
		return err
	}
	if len(targets.exact) == 0 && len(targets.patterns) == 0 {
		return errNoMakeTarget
	}

	roots, err := rootEntries(*root)
	if err != nil {
		return err
	}

	inv, err := collectInventory(*root)
	if err != nil {
		return err
	}
	findings, err := checkParity(inv, exemptions)
	if err != nil {
		return err
	}
	layout, err := checkCodexLayout(*root, inv.skills.codex)
	if err != nil {
		return err
	}
	findings = append(findings, layout...)
	agents, err := checkAgentFiles(*root, inv.agents.codex)
	if err != nil {
		return err
	}
	findings = append(findings, agents...)

	docCount, refs := 0, 0
	for _, t := range []struct {
		tree   tree
		skills map[string]bool
	}{{claudeTree, inv.skills.claude}, {codexTree, inv.skills.codex}} {
		f, docs, n, err := checkTree(*root, t.tree, t.skills, roots, targets)
		if err != nil {
			return err
		}
		findings = append(findings, f...)
		docCount += docs
		refs += n
	}

	if len(findings) > 0 {
		lintreport.Sort(findings)
		fmt.Fprintf(out, "❌ %s: %d 件の不整合\n\n", toolName, len(findings))
		fmt.Fprintln(out, lintreport.Format(findings))
		return xerrors.Wrapf(errFindings, "%d 件", len(findings))
	}

	fmt.Fprintf(out, "✅ %s: 文書 %d 件の参照 %d 件が実在し、スキル %d 件・エージェント %d 件が両方の環境に揃っていることを確認しました\n",
		toolName, docCount, refs, len(inv.skills.claude), len(inv.agents.claude))
	return nil
}

// checkTree は、1つの環境の文書をすべて検査し、違反と、文書の件数と、確かめた参照の件数を返します。
//
// 文書0件と参照0件は環境ごとに番兵で返します。合算で見ると、片方の環境の抽出が壊れた日も
// もう片方の件数で緑になります。
func checkTree(root string, t tree, skills, roots map[string]bool, targets targetSet) ([]lintreport.Finding, int, int, error) {
	docs, err := collectDocs(root, t.skillsDir)
	if err != nil {
		return nil, 0, 0, err
	}
	if len(docs) == 0 {
		return nil, 0, 0, xerrors.Wrapf(errNoSkillDoc, "%s", t.skillsDir)
	}
	sections, err := collectSections(root, t.skillsDir, skills)
	if err != nil {
		return nil, 0, 0, err
	}

	e := env{root: root, roots: roots, targets: targets, skills: skills, skillRef: t.skillRef, sections: sections, headings: map[string][]string{}, spans: codeSpans}
	var findings []lintreport.Finding
	refs := 0
	for _, doc := range docs {
		content, err := os.ReadFile(filepath.Clean(filepath.Join(root, doc)))
		if err != nil {
			return nil, 0, 0, xerrors.Wrapf(err, "%s の読み取り", doc)
		}
		f, n, err := checkDoc(doc, content, e)
		if err != nil {
			return nil, 0, 0, err
		}
		findings = append(findings, f...)
		refs += n
	}

	// 対象の文書が在るのに参照が1件も取れないなら、壊れているのは抽出の側である。
	// ここを塞がないと、span を1つも取り出せなくなった日に「参照 0 件」で緑を返す。
	if refs == 0 {
		return nil, 0, 0, xerrors.Wrapf(errNoReference, "%s", t.skillsDir)
	}
	return findings, len(docs), refs, nil
}

type env struct {
	root     string
	roots    map[string]bool
	targets  targetSet
	skills   map[string]bool
	skillRef *regexp.Regexp
	// sections は、番号付きの節を1つ以上宣言するスキルごとの節の番号です。無いスキルは持ちません。
	sections map[string]map[int]bool
	// headings は、見出しを読んだ文書の見出し行です。同じ文書を何度も読まないために持ちます。
	headings map[string][]string
	// spans は、行から位置つきの span を取り出します。checkDoc はその結果を lib/mdscan の抽出と突き合わせます。
	spans func(line string) []codeSpan
}

// checkDoc は文書1件を検査し、違反と、実在を確かめた参照の件数を返します。
//
// 0 件が意味するもの（抽出の破損）とその扱いは、checkTree の errNoReference の分岐が持ちます。
// 見出しの参照先の文書が読めないことはエラーです —— 違反として報告すると、読めない文書の見出しを
// 名指しした参照すべてが、確かめられないまま1件の違反へ畳まれます。
func checkDoc(doc string, content []byte, e env) ([]lintreport.Finding, int, error) {
	var findings []lintreport.Finding
	refs := 0
	dir := filepath.Dir(doc)
	finding := func(line int, msg string) {
		findings = append(findings, lintreport.Finding{File: doc, Line: line, Message: msg})
	}

	for _, line := range mdscan.Lines(content) {
		spans := e.spans(line.Text)
		if err := sameSpans(spans, mdscan.InlineCodes(line.Text)); err != nil {
			return nil, 0, xerrors.Wrapf(err, "%s:%d", doc, line.Number)
		}
		// paired は、この行でここまでに `.md` のパスの span が現れたか、pairedFile はその実体です。
		// 実体が空なら、そのパスは実在しない（違反は既に報告した）か、1つの文書に定まらない。
		paired, pairedFile := false, ""
		for _, s := range spans {
			span := s.text
			switch {
			case makeInvocation.MatchString(span):
				for _, target := range makeTargets(span) {
					refs++
					if !e.targets.has(target) {
						finding(line.Number, "存在しない make ターゲットを参照しています: `make "+target+"`")
					}
				}
			case e.skillRef.MatchString(span):
				refs++
				name := e.skillRef.FindStringSubmatch(span)[1]
				if !e.skills[name] {
					finding(line.Number, "存在しないスキルを参照しています: `"+span+"`")
					continue
				}
				refs += checkSectionRefs(name, span, line.Text[s.end:], e.sections, func(msg string) { finding(line.Number, msg) })
			case e.skills[span]:
				refs += checkSectionRefs(span, span, line.Text[s.end:], e.sections, func(msg string) { finding(line.Number, msg) })
			case headingRef.MatchString(span):
				var file string
				switch {
				case strings.HasSuffix(strings.TrimRight(line.Text[:s.start], " \t"), selfPrefix):
					file = doc
				case paired && pairedFile != "":
					file = pairedFile
				default:
					continue // 対になっていない見出しの形は、出力の雛形などであって参照ではない
				}
				heads, err := e.headingsOf(file)
				if err != nil {
					return nil, 0, err
				}
				refs++
				if !hasHeading(heads, span) {
					finding(line.Number, "存在しない見出しを参照しています: `"+file+"` の `"+span+"`")
				}
			default:
				path, ok := asRepoPath(span, e.roots, dir, e.root)
				if !ok {
					continue
				}
				refs++
				exists := pathExists(e.root, dir, path)
				if !exists {
					finding(line.Number, "存在しないパスを参照しています: `"+span+"`")
				}
				if strings.HasSuffix(path, skillDoc) {
					paired, pairedFile = true, ""
					if exists {
						pairedFile = docFile(e.root, dir, path)
					}
				}
			}
		}
	}
	return findings, refs, nil
}

// docFile は、実在を確かめた `.md` のパスを root からの相対パスへ解決します。glob・プレースホルダ・
// 列挙を含むものは1つの文書に定まらないので空を返します。
func docFile(root, fromDir, path string) string {
	if wildcard.MatchString(path) || strings.Contains(path, "{") {
		return ""
	}
	target, ok := locate(root, fromDir, path)
	if !ok {
		return ""
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}

// checkSectionRefs は、スキル name を名指した span の直後の文字 rest が節の参照なら、その節が
// name の SKILL.md に在るかを確かめ、違反を report へ渡し、確かめた参照の件数を返します。
//
// 番号付きの節を1つも宣言しないスキルへの節の参照は違反です —— 判定しないで通すと、節を持っていた
// スキルが節を失った日に、そのスキルを名指すすべての節の参照が黙って検査の外へ出ます。
func checkSectionRefs(name, span, rest string, sections map[string]map[int]bool, report func(string)) int {
	nums, err := sectionRefs(rest)
	refs := len(nums)
	if err != nil {
		refs++
		report(fmt.Sprintf("存在しない節を参照しています: `%s` の %v", span, err))
	}
	declared := sections[name]
	for _, n := range nums {
		switch {
		case len(declared) == 0:
			report(fmt.Sprintf("番号付きの節を宣言しないスキルの節を参照しています: `%s` §%d", span, n))
		case !declared[n]:
			report(fmt.Sprintf("存在しない節を参照しています: `%s` §%d", span, n))
		}
	}
	return refs
}

// headingsOf は、root からの相対パス file の見出し行を返します。
func (e env) headingsOf(file string) ([]string, error) {
	if heads, ok := e.headings[file]; ok {
		return heads, nil
	}
	content, err := os.ReadFile(filepath.Clean(filepath.Join(e.root, filepath.FromSlash(file))))
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の読み取り", file)
	}
	heads := headingLines(content)
	e.headings[file] = heads
	return heads, nil
}

// makeTargets は `make ...` の span からターゲット名を取り出します。
//
// make へ渡せない形の語が出た時点で**打ち切ります**。`make test 2>&1` の `2>&1` や
// `make DB=local migrate` の `DB=local` は、その後ろにターゲットが続くとは限らず、
// 読み違えて存在しない名前を報告するより、読まないほうが害が小さい。
func makeTargets(span string) []string {
	var targets []string
	for _, token := range strings.Fields(span)[1:] {
		if strings.HasPrefix(token, "-") {
			continue
		}
		if !makeArgument.MatchString(token) {
			break
		}
		targets = append(targets, token)
	}
	return targets
}

type targetSet struct {
	exact    map[string]bool
	patterns []*regexp.Regexp
}

func (t targetSet) has(name string) bool {
	if t.exact[name] {
		return true
	}
	for _, p := range t.patterns {
		if p.MatchString(name) {
			return true
		}
	}
	// 文書の側がプレースホルダで書いている場合、指しているのは特定のターゲットではなく形である。
	// その形に当たる実在のターゲットが1つでもあれば、記述は正しい。
	if wildcard.MatchString(name) {
		re := placeholderPattern(name)
		for exact := range t.exact {
			if re.MatchString(exact) {
				return true
			}
		}
	}
	return false
}

// collectMakeTargets は makefile と、そこから include で辿れる .mk からターゲット名を集めます。
//
// **`make help` の一覧を正としない。** あれは `.PHONY: <name> ##` という注記を持つものだけを
// 並べるため、注記を持たない help 自身が一覧に出ない。include を辿って宣言そのものを読む。
//
// 辿った結果は .makefiles/ の .mk の一覧と突き合わせ、辿れなかったものは errUnreachedMakefile で返します。
func collectMakeTargets(root string) (targetSet, error) {
	set := targetSet{exact: map[string]bool{}}

	r, err := os.OpenRoot(root)
	if err != nil {
		return set, xerrors.Wrapf(err, "%s を開く", root)
	}
	defer func() { _ = r.Close() }()

	reached := map[string]bool{makefile: true}
	for queue := []string{makefile}; len(queue) > 0; queue = queue[1:] {
		f := queue[0]
		c, err := r.ReadFile(f)
		if err != nil {
			return set, xerrors.Wrapf(err, "%s の読み取り", f)
		}
		names, err := includes(string(c))
		if err != nil {
			return set, xerrors.Wrapf(err, "%s", f)
		}
		for _, n := range names {
			n = filepath.ToSlash(filepath.Clean(n))
			if !reached[n] {
				reached[n] = true
				queue = append(queue, n)
			}
		}
		for _, name := range parseTargets(string(c)) {
			addTarget(&set, name)
		}
	}

	unreached, err := unreachedMakefiles(root, reached)
	if err != nil {
		return set, err
	}
	if len(unreached) > 0 {
		return set, xerrors.Wrapf(errUnreachedMakefile, "%s", strings.Join(unreached, ", "))
	}
	return set, nil
}

// includes は、make の断片 content の include の行が名指すファイルを、書かれた順に返します。
//
// 行末の注釈を落とし、1行に並んだ複数の名前を読みます。読めない行は errInclude で返します ——
// 読み飛ばすと、そこが名指す .mk のターゲットが黙って集合から落ちます。`-include` / `sinclude` は
// ファイルが無ければ黙って通るので、集まるターゲットがその日の作業ツリーで変わります。変数と glob は
// 展開しないと名前が定まりません。
func includes(content string) ([]string, error) {
	var files []string
	for i, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "\t") {
			continue // レシピ行
		}
		m := includeLine.FindStringSubmatch(stripComment(line))
		if m == nil {
			continue
		}
		names := strings.Fields(m[2])
		switch {
		case m[1] != "include":
			return nil, xerrors.Wrapf(errInclude, "%d 行目: `%s` は無いファイルを黙って飛ばします", i+1, m[1])
		case strings.HasSuffix(strings.TrimRight(m[2], " \t"), "\\"):
			return nil, xerrors.Wrapf(errInclude, "%d 行目: 行の継続は読みません", i+1)
		case len(names) == 0:
			return nil, xerrors.Wrapf(errInclude, "%d 行目: 名前がありません", i+1)
		}
		for _, n := range names {
			if strings.ContainsAny(n, "$*?[") {
				return nil, xerrors.Wrapf(errInclude, "%d 行目: `%s` は展開しないと名前が定まりません", i+1, n)
			}
		}
		files = append(files, names...)
	}
	return files, nil
}

// stripComment は、make の行から注釈（`\#` で逃がしていない `#` 以降）を落とします。
func stripComment(line string) string {
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '#':
			return line[:i]
		}
	}
	return line
}

// unreachedMakefiles は、.makefiles/ の下の .mk のうち、reached に無いものを root からの相対パスで返します。
// .makefiles/ が無ければ空を返します。
func unreachedMakefiles(root string, reached map[string]bool) ([]string, error) {
	var out []string
	err := filepath.WalkDir(filepath.Join(root, makefilesDir), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, makefileExt) {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if rel = filepath.ToSlash(rel); !reached[rel] {
			out = append(out, rel)
		}
		return nil
	})
	if xerrors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の走査", makefilesDir)
	}
	sort.Strings(out)
	return out, nil
}

func parseTargets(content string) []string {
	var names []string
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "\t") {
			continue // レシピ行
		}
		if m := phonyLine.FindStringSubmatch(line); m != nil {
			decl, _, _ := strings.Cut(m[1], "##")
			names = append(names, strings.Fields(decl)...)
			continue
		}
		m := ruleLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		// 代入は規則ではない。先頭の `:` を落としてから見るのは、`X ::= v` が m[2] に `:= v` を
		// 残すためで、`=` だけを見ると VAR がターゲットとして集まる。`a:: b` は二重コロンの
		// 規則なので、落とした後に `=` が来ない形として残る。
		if strings.HasPrefix(strings.TrimLeft(m[2], ":"), "=") {
			continue
		}
		names = append(names, strings.Fields(m[1])...)
	}
	return names
}

// addTarget は集合へ1件加えます。`%` を含むものは接尾規則なので、当たる名前の形として持ちます。
func addTarget(set *targetSet, name string) {
	if name == "" || strings.HasPrefix(name, ".") {
		return // .PHONY / .DEFAULT_GOAL などの特殊ターゲット
	}
	if strings.Contains(name, "%") {
		parts := strings.Split(name, "%")
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		set.patterns = append(set.patterns, regexp.MustCompile("^"+strings.Join(parts, ".+")+"$"))
		return
	}
	set.exact[name] = true
}

// placeholderPattern は、文書が書いたプレースホルダを、実在のターゲットに当てる形へ変えます。
func placeholderPattern(text string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(text); {
		switch text[i] {
		case '*':
			b.WriteString(".+")
			i++
		case '<':
			if j := strings.IndexByte(text[i:], '>'); j >= 0 {
				b.WriteString(".+")
				i += j + 1
				continue
			}
			b.WriteString(regexp.QuoteMeta(string(text[i])))
			i++
		default:
			b.WriteString(regexp.QuoteMeta(string(text[i])))
			i++
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

// collectSkills は、dir の直下のディレクトリ名をスキルとして集めます。
//
// 0件は番兵で返します。ディレクトリが空になった日に、対の検査も参照の解決も何も見ずに緑になるためです。
func collectSkills(root, dir string) (map[string]bool, error) {
	entries, err := os.ReadDir(filepath.Join(root, dir))
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の読み取り", dir)
	}
	skills := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			skills[e.Name()] = true
		}
	}
	if len(skills) == 0 {
		return nil, xerrors.Wrapf(errNoSkill, "%s", dir)
	}
	return skills, nil
}

// collectDocs は dir の下の Markdown を、root からの相対パスで集めます。
//
// 相対で返すのは、違反の報告が読む人の作業ディレクトリに依らないためです。
func collectDocs(root, dir string) ([]string, error) {
	var docs []string
	err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, skillDoc) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		docs = append(docs, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の走査", dir)
	}
	sort.Strings(docs)
	return docs, nil
}

// rootEntries は、パス参照の先頭セグメントとして認める名前を集めます。
//
// tmp/ を外すのは、gitignore された作業場所であり、在ることを前提にできないためです。
func rootEntries(root string) (map[string]bool, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の読み取り", root)
	}
	roots := map[string]bool{}
	for _, e := range entries {
		if e.Name() != scratchDir && e.Name() != ".git" {
			roots[e.Name()] = true
		}
	}
	return roots, nil
}

// asRepoPath は、span がこのリポジトリのパスとして検査できる形かを判定します。
//
// 門を厳しくしているのは、**パスに見える文字列の大半がパスではない**からです。コマンド行、
// URL、Go の import path、`pkg.Symbol` の組 —— これらを対象に含めると、正しい記述が落ちます。
func asRepoPath(span string, roots map[string]bool, fromDir, root string) (string, bool) {
	text := strings.TrimPrefix(strings.TrimSpace(span), "./")
	if !strings.Contains(text, "/") {
		return "", false
	}
	if notAPath.MatchString(text) || elision.MatchString(text) {
		return "", false
	}
	isDir := strings.HasSuffix(text, "/")
	text = strings.TrimSuffix(text, "/")
	if text == "" {
		return "", false
	}
	// **`..` はここで弾かない。** 列挙の展開は後段で起きるため、`{a,..}` のように括弧の中へ
	// 隠されたものは、この時点では生のセグメント `{a,..}` にしか見えない。外へ出るかどうかは、
	// 展開し終えた候補に対して resolves が判定する。

	head, _, _ := strings.Cut(text, "/")
	if !roots[head] && !existsIn(filepath.Join(root, fromDir), head) {
		return "", false
	}
	// 拡張子を持たないファイル参照は、Go の import path や package path と区別できない。
	if !isDir && !strings.Contains(filepath.Base(text), ".") {
		return "", false
	}
	// `scripts/lib/xerrors.Wrap` —— 前半が実在するパスなら、これはシンボルの名指しである。
	if m := packageSymbol.FindStringSubmatch(text); m != nil && pathExists(root, fromDir, m[1]) {
		return "", false
	}
	return text, true
}

func existsIn(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

// pathExists は、候補がリポジトリのルートからでも、参照元の隣からでも解決するかを返します。
//
// `{a,b}` は列挙であり、**すべてが実在して初めて記述が正しい**。片方しか無い状態を通すと、
// 「3つを走査する」と書かれた手順が2つしか走査しない状態で緑になります。
func pathExists(root, fromDir, candidate string) bool {
	candidates, ok := expandBraces(candidate)
	if !ok {
		return false
	}
	for _, c := range candidates {
		if !resolves(root, fromDir, c) {
			return false
		}
	}
	return true
}

// maxBraceCandidates は `{a,b}` の展開を打ち切る上限です。
//
// 展開数は群の数に対して指数で増えます（`{a,b,c,d,e,f}` を9つ並べた117文字で1千万件）。
// 文書へ1行足すだけでゲートを潰せてしまうので、上限を超えたものは**検査できないもの**として
// 違反にします。黙って諦めると、そこだけ検査が消える。
const maxBraceCandidates = 64

// maxBraceGroups は、1つの候補が持てる `{` の総数の上限です。
//
// 候補数の上限だけでは足りません —— `{{{…a…}}}` は候補を1件しか生まないので上限に触れない
// 一方、1組剥がすたびに文字列全体を組み直すため、`{` の数に対して**二乗**の時間と記憶域を
// 使います。組み直しの費用は入れ子か並列かを区別しないので、数えるのは深さではなく総数です。
const maxBraceGroups = 32

// expandBraces は `{a,b}` の列挙を、それぞれの候補へ展開します。入れ子も展開します。
// 展開数が上限を超えた場合は false を返します。
func expandBraces(text string) ([]string, bool) {
	if strings.Count(text, "{") > maxBraceGroups {
		return nil, false
	}
	begin := strings.IndexByte(text, '{')
	if begin < 0 {
		return []string{text}, true
	}
	end := matchingBrace(text, begin)
	if end < 0 {
		return []string{text}, true
	}

	var out []string
	for _, alt := range splitAlternatives(text[begin+1 : end]) {
		if alt == "" {
			continue // 空の選択肢は候補を1つも増やさない
		}
		expanded, ok := expandBraces(text[:begin] + alt + text[end+1:])
		if !ok {
			return nil, false
		}
		out = append(out, expanded...)
		if len(out) > maxBraceCandidates {
			return nil, false
		}
	}
	return out, true
}

// splitAlternatives は列挙の中身を、**最も外側の**カンマで分けます。
//
// 素朴に分けると入れ子の中のカンマでも割れます —— `b,{c,d}` が `b` / `{c` / `d}` の3つになり、
// 括弧の片割れを抱えた候補が生まれます。
func splitAlternatives(inner string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, inner[start:i])
				start = i + 1
			}
		}
	}
	return append(out, inner[start:])
}

// matchingBrace は begin の `{` に対応する `}` の位置を返します。無ければ -1 を返します。
//
// 最初の `}` を採ると入れ子で壊れます —— `{a,{b,c}}` の外側が内側の閉じ括弧で切れ、
// `a}` のような候補が混ざり、実在する参照が「存在しない」と報告されます。
func matchingBrace(text string, begin int) int {
	depth := 0
	for i := begin; i < len(text); i++ {
		switch text[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// resolves は、候補1つが実在するかを返します。
//
// glob とプレースホルダを含むものは、実体ではなく形を指しています。展開して総当たりする代わりに、
// **ワイルドカードより前の実在するディレクトリ**を見ます。形が指す先がまだ無いことは許されるが、
// 形が置かれる場所が無いことは誤りである、という線引きです。
func resolves(root, fromDir, candidate string) bool {
	if wildcard.MatchString(candidate) {
		parent := literalParent(candidate)
		if parent == "" {
			return true // 先頭セグメントからワイルドカードなら、確かめられる部分が無い
		}
		candidate = parent
	}
	_, ok := locate(root, fromDir, candidate)
	return ok
}

// locate は、候補1つをリポジトリのルートから、次に参照元の隣から解決し、実在する方のパスを返します。
func locate(root, fromDir, candidate string) (string, bool) {
	for _, base := range []string{root, filepath.Join(root, fromDir)} {
		target := filepath.Join(base, filepath.FromSlash(candidate))
		// **リポジトリの外は見ない。** ここが最後の関門である —— `..` は列挙の中へ隠せるので、
		// 文字列を見て弾く門はすり抜けられる。Stat する直前に、解決した先が root の下へ
		// 収まっていることを確かめる。存在の有無だけでも、文書へ1行足せば外を覗けてしまう。
		if escapes(root, target) {
			continue
		}
		if _, err := os.Stat(target); err != nil {
			continue
		}
		// **字面が内側でも、実体は外側であり得る。** os.Stat は symlink を辿るのに対し
		// escapes は文字列しか見ないので、リポジトリの中から外を指す symlink は2つの間を
		// すり抜ける。辿った先に対してもう一度確かめる。
		if escapesReal(root, target) {
			continue
		}
		return target, true
	}
	return "", false
}

func escapes(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return true
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// escapesReal は、symlink を辿った実体が root の外にあるかを返します。
//
// root 自身も symlink の下に在り得る（macOS の `/var` は `/private/var` を指す）ので、
// 両側を同じ規則で解決してから比べます。解決できないものは外として扱います —— 判定が
// できないときに通す門は、門を置かないことと変わりません。
func escapesReal(root, target string) bool {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return true
	}
	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return true
	}
	return escapes(realRoot, realTarget)
}

// literalParent は、最初にワイルドカードを含むセグメントより前の部分を返します。
func literalParent(candidate string) string {
	segments := strings.Split(candidate, "/")
	for i, s := range segments {
		if wildcard.MatchString(s) {
			return strings.Join(segments[:i], "/")
		}
	}
	return candidate
}
