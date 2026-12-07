package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/lintreport"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	packageLine = regexp.MustCompile(`(?m)^package[ \t]+([A-Za-z0-9_.]+)`)
	// denyID は deny のメッセージの先頭に置く固定の ID です。英大文字2つは検査の木ごとの区分である。
	denyID = regexp.MustCompile(`"([A-Z]{2}\d{3}) `)
	// Conftest が規則として評価する名前。`deny[msg]` の書き方も同じ規則である。
	ruleHead = regexp.MustCompile(`(?m)^(?:deny|warn|violation)(?:_[A-Za-z0-9]+)*\s*(?:contains\b|\[|if\b|:?=|\{)`)
	testName = regexp.MustCompile(`(?m)^(test_[A-Za-z0-9_]+)\b`)
	pairName = regexp.MustCompile(`^test_([A-Z]{2}\d{3})_(deny|allow)_`)
	// forbiddenBuiltin は、判定を外界に依存させる組み込み関数です。字面で見るので、コメントや文字列の中の同じ並びにも
	// 当たる（誤検出の側に倒し、受け入れる）。
	forbiddenBuiltin = regexp.MustCompile(`\bhttp\.send\b|\bnet\.[a-z_]+\b|\bopa\.runtime\b`)
	// parseConfig は、HCL を Conftest のパーサで読む組み込み関数です。HCL の検査の入力は hcl-input の JSON
	// なので、テストの fixture も含めて使わない（ADR-0501 決定5）。
	parseConfig = regexp.MustCompile(`\bparse_(config(_file|_bytes)?|combined_config_files)\s*\(`)
)

// regoSuite は、Rego のソースから静的に読み取ったものです。
type regoSuite struct {
	ids      map[string]string // ID -> その ID を出す deny を持つファイル
	tests    map[string]string // data.<package>.<test> -> ファイル
	findings []lintreport.Finding
}

func runRegoTests(args []string, repo string, out io.Writer) error {
	fset := flag.NewFlagSet("rego-tests", flag.ContinueOnError)
	fset.SetOutput(out)
	policyDirs := fset.String("policy", "", "Rego の置き場所（, 区切り）。conftest verify の -p と同じもの")
	reportPath := fset.String("report", "", "`opa test -f json` の出力のパス")
	namespaces := fset.String("namespaces", "", "検出が評価する名前空間（, 区切り）。規則を持つ package はこのどれかでなければならない")
	repoFlag := fset.String("repo", repo, "Rego の置き場所を解くリポジトリの root")
	if err := fset.Parse(args); err != nil {
		return xerrors.Wrap(err, "引数の解釈")
	}
	repo = *repoFlag
	if *reportPath == "" || *namespaces == "" || *policyDirs == "" {
		return xerrors.Wrap(errUsage, "rego-tests -policy <dir,...> -report <path> -namespaces <ns,...>")
	}

	suite := &regoSuite{ids: map[string]string{}, tests: map[string]string{}}
	for _, dir := range strings.Split(*policyDirs, ",") {
		s, err := scanRego(filepath.Join(repo, dir), strings.Split(*namespaces, ","))
		if err != nil {
			return err
		}
		// ID もテストも無い置き場所は、渡し間違いか空の木で、何も検査しないまま数に入る。
		if len(s.ids) == 0 && len(s.tests) == 0 {
			suite.findings = append(suite.findings, lintreport.Finding{File: dir, Line: 1, Message: "Rego の置き場所に ID を持つ deny もテストも1件もありません"})
		}
		maps.Copy(suite.ids, s.ids)
		maps.Copy(suite.tests, s.tests)
		suite.findings = append(suite.findings, s.findings...)
	}
	if len(suite.ids) == 0 {
		return xerrors.Wrapf(errNoInput, "%s に ID を持つ deny が1つもありません", *policyDirs)
	}
	results, failed, err := readReport(*reportPath)
	if err != nil {
		return err
	}
	if len(results) == 0 {
		return xerrors.Wrapf(errNoInput, "%s: テストが1件も走っていません", *reportPath)
	}

	parseFindings, err := checkParseConfig(repo, strings.Split(*policyDirs, ","))
	if err != nil {
		return err
	}
	dataFindings, err := checkStrayData(repo, strings.Split(*policyDirs, ","))
	if err != nil {
		return err
	}
	findings := slices.Concat(suite.findings, parseFindings, dataFindings, checkPairs(suite), checkRan(suite, results))
	if len(findings) > 0 {
		printFailed(out, *reportPath, failed)
	}
	if err := report(out, "rego-tests", findings); err != nil {
		return err
	}
	fmt.Fprintf(out, "✅ infra-code-gate rego-tests: deny の ID %d 件のそれぞれに違反と非違反のテストがあり、テスト %d 件が走って通りました\n",
		len(suite.ids), len(results))
	return nil
}

// checkParseConfig は、policyDirs の Rego（テストを含む）が parse_config 系の組み込み関数で HCL を読んでいれば
// 違反を返します。
func checkParseConfig(repo string, policyDirs []string) ([]lintreport.Finding, error) {
	var findings []lintreport.Finding
	for _, dir := range policyDirs {
		got, err := scanParseConfig(filepath.Join(repo, dir), dir)
		if err != nil {
			return nil, err
		}
		findings = append(findings, got...)
	}
	return findings, nil
}

// scanParseConfig は、dir（報告では rel と書く）の下の Rego のうち parse_config 系を使うものを返します。
func scanParseConfig(dir, rel string) ([]lintreport.Finding, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s を開く", rel)
	}
	defer func() { _ = root.Close() }()
	var findings []lintreport.Finding
	err = fs.WalkDir(root.FS(), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rego") {
			return nil
		}
		raw, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		src := string(raw)
		if loc := parseConfig.FindStringIndex(src); loc != nil {
			findings = append(findings, lintreport.Finding{File: path.Join(filepath.ToSlash(rel), p), Line: strings.Count(src[:loc[0]], "\n") + 1,
				Message: "parse_config で HCL を読んでいます。入力とテストの fixture は hcl-input の JSON にする（ADR-0501 決定5）"})
		}
		return nil
	})
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の走査", rel)
	}
	return findings, nil
}

// declName は、検査の宣言のファイル名です。テストの起動は、この名前を data に読ませません（--ignore）。
const declName = "decl.json"

// checkStrayData は、policyDirs の下に、opa test が data に読むファイル（.json・.yaml・.yml）のうち宣言でないものが
// あれば違反を返します。検出の conftest test は置き場の下の data を読まないので、そこに置いた値は、テストの上でだけ
// 規則に見えます。
func checkStrayData(repo string, policyDirs []string) ([]lintreport.Finding, error) {
	var findings []lintreport.Finding
	for _, dir := range policyDirs {
		root, err := os.OpenRoot(filepath.Join(repo, dir))
		if err != nil {
			return nil, xerrors.Wrapf(err, "%s を開く", dir)
		}
		err = fs.WalkDir(root.FS(), ".", func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.IsDir() || e.Name() == declName {
				return nil
			}
			switch strings.ToLower(path.Ext(e.Name())) {
			case ".json", ".yaml", ".yml":
				findings = append(findings, lintreport.Finding{File: path.Join(filepath.ToSlash(dir), p), Line: 1,
					Message: "Rego のテストが data に読むファイルです。検出は読みません。テストの入力は fixture の txtar に、宣言は " + declName + " に置く"})
			}
			return nil
		})
		_ = root.Close()
		if err != nil {
			return nil, xerrors.Wrapf(err, "%s の走査", dir)
		}
	}
	return findings, nil
}

func scanRego(dir string, namespaces []string) (*regoSuite, error) {
	suite := &regoSuite{ids: map[string]string{}, tests: map[string]string{}}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s を開く", dir)
	}
	defer func() { _ = root.Close() }()
	err = fs.WalkDir(root.FS(), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rego") {
			return nil
		}
		raw, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		src := string(raw)
		rel := filepath.ToSlash(filepath.Join(dir, p))
		if loc := forbiddenBuiltin.FindStringIndex(src); loc != nil {
			line := strings.Count(src[:loc[0]], "\n") + 1
			suite.findings = append(suite.findings, lintreport.Finding{File: rel, Line: line,
				Message: fmt.Sprintf("判定を外界に依存させる組み込み関数 %s を使っています", src[loc[0]:loc[1]])})
		}
		pkg := packageLine.FindStringSubmatch(src)
		if pkg == nil {
			suite.findings = append(suite.findings, lintreport.Finding{File: rel, Line: 1, Message: "package 宣言がありません"})
			return nil
		}
		if !strings.HasSuffix(e.Name(), "_test.rego") {
			ids := denyID.FindAllStringSubmatch(src, -1)
			for _, m := range ids {
				suite.ids[m[1]] = rel
			}
			rules := len(ruleHead.FindAllStringIndex(src, -1))
			// ID を持たない規則は、違反と非違反のテストの対を要求されないまま通る。
			if rules != len(ids) {
				suite.findings = append(suite.findings, lintreport.Finding{File: rel, Line: 1,
					Message: fmt.Sprintf("規則 %d 個に対し、メッセージの先頭の ID が %d 個です。各規則のメッセージを ID で始める", rules, len(ids))})
			}
			// 検出が評価しない名前空間の規則は、テストが通っても検出では一度も評価されない。
			if rules > 0 && !slices.Contains(namespaces, pkg[1]) {
				suite.findings = append(suite.findings, lintreport.Finding{File: rel, Line: 1,
					Message: fmt.Sprintf("package %s の規則は、検出が評価する名前空間（%s）にありません", pkg[1], strings.Join(namespaces, ", "))})
			}
			return nil
		}
		for _, m := range testName.FindAllStringSubmatch(src, -1) {
			suite.tests["data."+pkg[1]+"."+m[1]] = rel
		}
		return nil
	})
	if err != nil {
		return nil, xerrors.Wrapf(err, "%s の走査", dir)
	}
	return suite, nil
}

// checkPairs は、deny の ID ごとに違反と非違反のテストが各1つ以上あることを検査します（ADR-0402 決定8）。
// ID を持たないテストの名前が ID を名乗るなら、その ID の deny が実在することも見ます。
func checkPairs(suite *regoSuite) []lintreport.Finding {
	have := map[string]map[string]bool{}
	var findings []lintreport.Finding
	for _, full := range sortedKeys(suite.tests) {
		name := full[strings.LastIndex(full, ".")+1:]
		m := pairName.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		if _, ok := suite.ids[m[1]]; !ok {
			findings = append(findings, lintreport.Finding{File: suite.tests[full], Line: 1, Message: fmt.Sprintf("テスト %s の ID %s を出す deny がありません", name, m[1])})
			continue
		}
		if have[m[1]] == nil {
			have[m[1]] = map[string]bool{}
		}
		have[m[1]][m[2]] = true
	}
	for _, id := range sortedKeys(suite.ids) {
		for _, kind := range []string{"deny", "allow"} {
			if !have[id][kind] {
				findings = append(findings, lintreport.Finding{File: suite.ids[id], Line: 1, Message: fmt.Sprintf("ID %s に test_%s_%s_* のテストがありません", id, id, kind)})
			}
		}
	}
	return findings
}

// testEntry は `opa test -f json` の1要素です。fail と skip は、readReport が真偽値であることを見てから入れます。
type testEntry struct {
	Package string          `json:"package"`
	Name    string          `json:"name"`
	Fail    bool            `json:"-"`
	Error   json.RawMessage `json:"error"`
	Skip    bool            `json:"-"`
}

// statusRank は、同じ名前の結果が複数あるときに残す順です。
var statusRank = map[string]int{"PASS": 1, "SKIP": 2, "FAIL": 3, "ERROR": 4}

// flagValue は、opa test の結果の真偽値の欄を読みます。欄が無ければ false です。null や文字列は、ゼロ値に読んで
// 通ったテストに数えないよう、読めないものとして返します。
func flagValue(raw json.RawMessage) (value, ok bool) {
	switch string(raw) {
	case "", "false":
		return false, true
	case "true":
		return true, true
	}
	return false, false
}

// status は、要素の結果と、通らなかったときの理由を返します。上限を越えたテストは error（eval_cancel_error）で表れます。
func (e testEntry) status() (string, string) {
	switch {
	case len(e.Error) > 0 && string(e.Error) != "null":
		var te struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(e.Error, &te) == nil && te.Code != "" {
			return "ERROR", te.Code + ": " + te.Message
		}
		return "ERROR", string(e.Error)
	case e.Fail:
		return "FAIL", ""
	case e.Skip:
		return "SKIP", ""
	}
	return "PASS", ""
}

// readReport は `opa test -f json` の出力から、テストごとの結果（PASS・FAIL・ERROR・SKIP）と、通らなかった
// テストの行（名前の順）を読みます。配列でない出力と、package か name を欠く要素は [errReport] にします ——
// 道具が何も書かずに終わった出力や、ゼロ値に読める要素を、通ったテストに数えないためです。
func readReport(p string) (map[string]string, []string, error) {
	raw, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return nil, nil, xerrors.Wrapf(err, "%s の読み取り", p)
	}
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) {
		return nil, nil, xerrors.Wrapf(errReport, "%s: JSON の配列ではありません", p)
	}
	var entries []struct {
		testEntry
		Fail json.RawMessage `json:"fail"`
		Skip json.RawMessage `json:"skip"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, nil, xerrors.Wrapf(errReport, "%s: %v", p, err)
	}
	results := map[string]string{}
	reasons := map[string]string{}
	for i, e := range entries {
		if !strings.HasPrefix(e.Package, "data.") || e.Name == "" {
			return nil, nil, xerrors.Wrapf(errReport, "%s: %d 番目の要素が package（data. で始まる）と name を持ちません", p, i+1)
		}
		fail, okFail := flagValue(e.Fail)
		skip, okSkip := flagValue(e.Skip)
		if !okFail || !okSkip {
			return nil, nil, xerrors.Wrapf(errReport, "%s: %d 番目の要素の fail か skip が真偽値ではありません", p, i+1)
		}
		e.testEntry.Fail, e.testEntry.Skip = fail, skip
		full := e.Package + "." + e.Name
		got, reason := e.status()
		// 同じ名前の結果は、重いもの（ERROR・FAIL・SKIP・PASS の順）を残す。同じ重さなら先のものを残す。
		if results[full] == "" || statusRank[got] > statusRank[results[full]] {
			results[full] = got
			reasons[full] = reason
		}
	}
	var failed []string
	for _, full := range sortedKeys(results) {
		if results[full] == "PASS" {
			continue
		}
		line := full + ": " + results[full]
		if reasons[full] != "" {
			line += ": " + reasons[full]
		}
		failed = append(failed, line)
	}
	return results, failed, nil
}

// printFailed は、通らなかったテストを out へ写します。理由（評価のエラーの種類と文）は結果にしか無いためです。
func printFailed(out io.Writer, p string, failed []string) {
	if len(failed) == 0 {
		return
	}
	fmt.Fprintf(out, "落ちた Rego のテスト（%s）:\n  %s\n", p, strings.Join(failed, "\n  "))
}

// checkRan は、ソースに在るテストがすべて走って通ったことを検査します。名前が在ることと、走って
// 通ったことは別です —— package を綴り違えたテストは、verify に拾われないまま緑を返します。
func checkRan(suite *regoSuite, results map[string]string) []lintreport.Finding {
	var findings []lintreport.Finding
	for _, full := range sortedKeys(suite.tests) {
		switch got := results[full]; got {
		case "PASS":
		case "":
			findings = append(findings, lintreport.Finding{File: suite.tests[full], Line: 1, Message: fmt.Sprintf("テスト %s が走っていません", full)})
		default:
			findings = append(findings, lintreport.Finding{File: suite.tests[full], Line: 1, Message: fmt.Sprintf("テスト %s が %s です", full, got)})
		}
	}
	for _, full := range sortedKeys(results) {
		if _, ok := suite.tests[full]; !ok && results[full] != "PASS" {
			findings = append(findings, lintreport.Finding{File: full, Line: 1, Message: fmt.Sprintf("テスト %s が %s です", full, results[full])})
		}
	}
	return findings
}
