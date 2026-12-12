package main

import (
	"encoding/json"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// analyzerFile は、組織の analyzer の module を呼ぶ usecase の root のファイル（-usecase からの相対パス）。
	analyzerFile = "access-analyzer.tf"
	// analyzerModule は、組織の analyzer を置く module の名前。analyzerResource をリージョンの集合の引数 analyzerRegionsVariable
	// に、名前を引数 analyzerNameVariable に置く。
	analyzerModule          = "access_analyzer"
	analyzerModuleMain      = "main.tf"
	analyzerResource        = "aws_accessanalyzer_analyzer"
	analyzerRegionsVariable = "regions"
	analyzerNameVariable    = "name"
	analyzerNameLocal       = "organization_analyzer_name"
	// analyzerRegionsOutput は、analyzerRegionsVariable が引く modules/default-regions の出力（使うリージョン）。
	analyzerRegionsOutput = "used_by_partition"
)

// 組織の外部アクセスの analyzer の type と状態の値（IAM Access Analyzer API Reference の AnalyzerSummary）。
const (
	analyzerTypeOrganization = "ORGANIZATION"
	analyzerStatusActive     = "ACTIVE"
)

// analyzerDecl は、security-tooling の Terraform から読む、組織の analyzer の名前と、置くリージョン（aws の partition。整列済み）。
type analyzerDecl struct {
	name    string
	regions []string
}

// readAnalyzerDecl は、-usecase の Terraform から、組織の analyzer の名前と置くリージョンを読む。module が count か for_each を
// 持つか、module の name が local の名前でないか、analyzer の for_each が var.regions でないか、region が each.key でないか、
// analyzer_name が var.name でないか、type が "ORGANIZATION" の literal でなければ errDeclShape（宣言と違うものを、読めた
// ものとして判定しない）。
func readAnalyzerDecl(o options) (analyzerDecl, error) {
	body, err := parseFile(o.readFile, path.Join(o.usecase, analyzerFile))
	if err != nil {
		return analyzerDecl{}, err
	}

	locals, _, err := evalLocals(body, []string{analyzerNameLocal}, map[string]string{"project": o.project})
	if err != nil {
		return analyzerDecl{}, err
	}

	module, err := singleModule(body, analyzerModule)
	if err != nil {
		return analyzerDecl{}, err
	}

	for _, meta := range []string{"count", "for_each"} {
		if _, ok := module.Body.Attributes[meta]; ok {
			return analyzerDecl{}, xerrors.Wrap(errDeclShape, "module "+analyzerModule+" が "+meta+" を持ちます")
		}
	}

	if !isLocalRef(module.Body.Attributes[analyzerNameVariable], analyzerNameLocal) {
		return analyzerDecl{}, xerrors.Wrap(errDeclShape, "module "+analyzerModule+" の "+analyzerNameVariable+" が local."+analyzerNameLocal+" ではありません")
	}

	source, err := literalString(module.Body.Attributes["source"])
	if err != nil {
		return analyzerDecl{}, err
	}

	main, err := parseFile(o.readFile, path.Join(o.usecase, source, analyzerModuleMain))
	if err != nil {
		return analyzerDecl{}, err
	}

	res, err := singleResource(main, analyzerResource)
	if err != nil {
		return analyzerDecl{}, err
	}

	if !isVariableRef(res.Body.Attributes["for_each"], analyzerRegionsVariable) || !isEachKey(res.Body.Attributes["region"]) {
		return analyzerDecl{}, xerrors.Wrap(errDeclShape, analyzerResource+" の for_each が var."+analyzerRegionsVariable+" でないか、region が each.key ではありません")
	}

	if !isVariableRef(res.Body.Attributes["analyzer_name"], analyzerNameVariable) {
		return analyzerDecl{}, xerrors.Wrap(errDeclShape, analyzerResource+" の analyzer_name が var."+analyzerNameVariable+" ではありません")
	}

	if typ, err := literalString(res.Body.Attributes["type"]); err != nil || typ != analyzerTypeOrganization {
		return analyzerDecl{}, xerrors.Wrap(errDeclShape, analyzerResource+" の type が \""+analyzerTypeOrganization+"\" の literal ではありません")
	}

	// 使うリージョンの外を読まない（security-tooling/ADR-0303 決定5）。同じ module の by_partition（既定で有効な全リージョン）を
	// 引く宣言は、読めたものとして進めない。
	if !refsUsedRegions(module.Body.Attributes[analyzerRegionsVariable]) {
		return analyzerDecl{}, xerrors.Wrap(errDeclShape, "module "+analyzerModule+" の "+analyzerRegionsVariable+" が module.<name>."+analyzerRegionsOutput+"[<partition>] ではありません")
	}

	regionsBody, err := parseFile(o.readFile, path.Join(o.usecase, sectoolRegionsFile))
	if err != nil {
		return analyzerDecl{}, err
	}

	regions, err := moduleRegions(o, regionsBody, module, analyzerRegionsVariable)
	if err != nil {
		return analyzerDecl{}, err
	}

	out := slices.Clone(regions["aws"])
	if len(out) == 0 {
		return analyzerDecl{}, xerrors.Wrap(errDeclShape, "module "+analyzerModule+" の "+analyzerRegionsVariable+" に aws の集合がありません")
	}

	slices.Sort(out)

	return analyzerDecl{name: locals[analyzerNameLocal], regions: out}, nil
}

// isLocalRef は、attr が local.<name> か。
func isLocalRef(attr *hclsyntax.Attribute, name string) bool {
	if attr == nil {
		return false
	}

	ref, ok := attr.Expr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(ref.Traversal) != 2 || ref.Traversal.RootName() != "local" {
		return false
	}

	a, ok := ref.Traversal[1].(hcl.TraverseAttr)

	return ok && a.Name == name
}

// refsUsedRegions は、attr が module.<name>.<output>[<添字>] の形で、output が analyzerRegionsOutput か。
func refsUsedRegions(attr *hclsyntax.Attribute) bool {
	if attr == nil {
		return false
	}

	index, ok := attr.Expr.(*hclsyntax.IndexExpr)
	if !ok {
		return false
	}

	coll, ok := index.Collection.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(coll.Traversal) != 3 || coll.Traversal.RootName() != "module" {
		return false
	}

	a, ok := coll.Traversal[2].(hcl.TraverseAttr)

	return ok && a.Name == analyzerRegionsOutput
}

// orgAnalyzer は、list-analyzers が返す analyzer の1つ。reason は statusReason の code（無ければ空）。
type orgAnalyzer struct {
	name   string
	typ    string
	status string
	reason string
}

// readOrgAnalyzers は、region の、type が ORGANIZATION の analyzer の一覧。欄は大文字小文字まで一致する名前だけを読む
// （encoding/json の構造体への照合は大文字小文字を区別しない）。analyzers が無いか配列でないか、要素の name・type・status が
// 無いか文字列でなければ errAWSResponse。
func readOrgAnalyzers(c *client, region string) ([]orgAnalyzer, error) {
	var res map[string]json.RawMessage

	if err := c.readIn(region, &res, "accessanalyzer", "list-analyzers", "--type", analyzerTypeOrganization); err != nil {
		return nil, err
	}

	where := "accessanalyzer list-analyzers（" + region + "）"

	raw, ok := res["analyzers"]
	if !ok {
		return nil, xerrors.Wrap(errAWSResponse, where+": analyzers がありません")
	}

	var items []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, xerrors.Join(errAWSResponse, xerrors.Wrap(err, where+": analyzers が object の配列ではありません"))
	}

	if items == nil {
		return nil, xerrors.Wrap(errAWSResponse, where+": analyzers が配列ではありません")
	}

	out := make([]orgAnalyzer, 0, len(items))

	for _, item := range items {
		var a orgAnalyzer

		for key, v := range map[string]*string{"name": &a.name, "type": &a.typ, "status": &a.status} {
			s, err := exactString(item, key)
			if err != nil {
				return nil, xerrors.Join(errAWSResponse, xerrors.Wrap(err, where))
			}

			*v = s
		}

		if r, ok := item["statusReason"]; ok {
			var reason map[string]json.RawMessage
			if err := json.Unmarshal(r, &reason); err == nil {
				a.reason, _ = exactString(reason, "code")
			}
		}

		out = append(out, a)
	}

	return out, nil
}

// exactString は、m の key（大文字小文字まで一致）の、空でない文字列。無いか空か文字列でなければ error。
func exactString(m map[string]json.RawMessage, key string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return "", xerrors.New(key + " がありません")
	}

	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", xerrors.Wrap(err, key+" が文字列ではありません")
	}

	if s == "" {
		return "", xerrors.New(key + " が空です")
	}

	return s, nil
}

// judgeOrgAnalyzers は、region の type が ORGANIZATION の analyzer が、宣言の名前の1つだけで、type が ORGANIZATION で ACTIVE
// であるかと、その行。名前は宣言の名前に一致するときだけ出す（宣言の外の名前は出さない）。
func judgeOrgAnalyzers(region, name string, got []orgAnalyzer) (bool, string) {
	what := region + ": 組織の外部アクセスの analyzer "

	if len(got) != 1 {
		return false, what + "が " + strconv.Itoa(len(got)) + " 件（宣言は " + name + " の1つ）"
	}

	a := got[0]

	if a.name != name {
		return false, what + "の名前が、宣言の " + name + " ではない"
	}

	line := what + name + " の type が " + shown(statusWord, a.typ) + " で、状態が " + shown(statusWord, a.status)
	if a.reason != "" {
		line += "（理由 " + shown(statusWord, a.reason) + "）"
	}

	return a.typ == analyzerTypeOrganization && a.status == analyzerStatusActive, line
}

// checkOrgAnalyzers は、使うリージョンの各リージョンで、type が ORGANIZATION の analyzer が宣言の名前の1つだけで、ACTIVE で
// あることを、読み取りだけで確かめる（security-tooling/ADR-0303）。使うリージョンの外は読まない。読めなければ ❌ にする。
func checkOrgAnalyzers(o options, c *client, w io.Writer) error {
	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	d, err := readAnalyzerDecl(o)
	if err != nil {
		return err
	}

	r := newReport(w, "IAM Access Analyzer の組織の外部アクセスの analyzer（security のアカウント、"+strings.Join(d.regions, "・")+"）")

	for _, region := range d.regions {
		got, err := readOrgAnalyzers(c, region)
		if err != nil {
			r.ng(region + ": 組織の analyzer の一覧を読めない（" + quietAWS("読み取り", err).Error() + "）")

			continue
		}

		r.check(judgeOrgAnalyzers(region, d.name, got))
	}

	return r.result()
}
