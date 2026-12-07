package main

import (
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// organization-baseline の手順書 3.7（policy を広げる前に PolicyStaging で試す）の入口。
const (
	policiesFile = "internal/organization/policies.tf"
	stagingOU    = "PolicyStaging"
	stagingEnv   = "sandbox"
)

// errNothingStaged は、PolicyStaging に付く SCP の文がどれも試さない理由を持つ（SCP が付かないときを含む）ので、試す要求が
// 無いこと。試したことにはしないので、成功として返さない。
var errNothingStaged = xerrors.New("PolicyStaging の SCP の拒否を試す要求はありません")

// stagingDenyCodes は、拒否として受ける error code。IAM の Query API は AccessDenied、JSON の API は
// AccessDeniedException を返す。
var stagingDenyCodes = []string{"AccessDenied", "AccessDeniedException"}

type stagingUntested struct {
	name, reason string
}

func untested(list []stagingUntested, name string) bool {
	return slices.ContainsFunc(list, func(u stagingUntested) bool { return u.name == name })
}

// stagingPlan は、staging-probe の閉じた一覧。PolicyStaging に付く SCP の文のそれぞれは、probes の試す要求と untestedSids の
// 試さない理由のちょうど一方を持ち、SCP でない policy は untestedPolicies に試さない理由を持つ（checkStagingCoverage）。
type stagingPlan struct {
	probes                         []stagingProbe
	untestedSids, untestedPolicies []stagingUntested
}

// stagingProbePlan は、staging-probe が使う一覧。
var stagingProbePlan = stagingPlan{
	untestedSids: []stagingUntested{
		{"DenyStateWriteExceptCi", "例外が break-glass の role を含み、試しの主体では拒否を見られない（広げるのは立ち上げの後。organization-baseline/ADR-0101 決定10）"},
	},
	untestedPolicies: []stagingUntested{
		{"ec2-defaults", "付ける前に account status report で影響を見る（organization-baseline/ADR-0101 決定7）"},
	},
}

// stagingStatement は、policies.tf の SCP の1つの文。resources は glob の形のまま持つ。
type stagingStatement struct {
	policy    string
	actions   []string
	resources []string
}

// stagingDecl は、organization-baseline の Terraform から読む、試しが前提にする宣言。
type stagingDecl struct {
	// staged は、PolicyStaging に付けて試している policy の key。
	staged []string
	// mirrored は、最終の付け先へ広げた policy のうち、Sandbox を含むので PolicyStaging にも付けたままにする policy の key
	// （organization-baseline/ADR-0101 決定4）。試す要求を持たない。
	mirrored []string
	// statements は、SCP の文を Sid で引く。
	statements map[string]stagingStatement
	// sids は、SCP の key ごとの文の Sid。
	sids map[string][]string

	breakGlassRole string
}

// readStagingDecl は、dir（usecases/organization-baseline）の main.tf と policies.tf を読む。
func readStagingDecl(readFile func(string) ([]byte, error), dir, project string) (stagingDecl, error) {
	usecase, err := parseFile(readFile, path.Join(dir, usecaseFile))
	if err != nil {
		return stagingDecl{}, err
	}

	roles, _, err := evalLocals(usecase, []string{"break_glass_path", "break_glass_role_name", "bootstrap_read_path", "bootstrap_read_role_name"},
		map[string]string{"project": project})
	if err != nil {
		return stagingDecl{}, err
	}

	policies, err := parseFile(readFile, path.Join(dir, policiesFile))
	if err != nil {
		return stagingDecl{}, err
	}

	vars := map[string]string{
		"project":                  project,
		"break_glass_role_path":    roles["break_glass_path"],
		"break_glass_role_name":    roles["break_glass_role_name"],
		"bootstrap_read_role_path": roles["bootstrap_read_path"],
		"bootstrap_read_role_name": roles["bootstrap_read_role_name"],
	}

	_, ctx, err := evalLocals(policies, []string{"break_glass_role_arn_pattern", "stacksets_exec_role_arn_pattern", "bootstrap_read_role_arn_pattern", "vault_prefix"}, vars)
	if err != nil {
		return stagingDecl{}, err
	}

	staged, err := readStagedPolicies(policies)
	if err != nil {
		return stagingDecl{}, err
	}

	mirrored, err := readSandboxMirror(policies)
	if err != nil {
		return stagingDecl{}, err
	}

	if both := slices.DeleteFunc(slices.Clone(staged), func(k string) bool { return !slices.Contains(mirrored, k) }); len(both) > 0 {
		return stagingDecl{}, xerrors.Wrap(errDeclShape, "PolicyStaging で試している policy が、最終の付け先にも広げてあります: "+strings.Join(both, "、"))
	}

	statements, sids, err := readSCPStatements(policies, ctx)
	if err != nil {
		return stagingDecl{}, err
	}

	return stagingDecl{
		staged: staged, mirrored: mirrored, statements: statements, sids: sids,
		breakGlassRole: roles["break_glass_role_name"],
	}, nil
}

// readStagedPolicies は、locals の attachments の、key が "<policy>/policy-staging" の for 式の policy の一覧。
// その for 式がただ1つ、attachments の式そのものか merge の引数の直下に在れば返す。試している policy が無いときも、for 式を
// 消さずに一覧を空（for k in []）にする。for 式が無ければ、key の書き損じと区別できないので errDeclShape。
func readStagedPolicies(body *hclsyntax.Body) ([]string, error) {
	attr, err := singleLocal(body, "attachments")
	if err != nil {
		return nil, err
	}

	top := []hclsyntax.Expression{attr.Expr}
	if call, ok := attr.Expr.(*hclsyntax.FunctionCallExpr); ok && call.Name == "merge" {
		top = call.Args
	}

	var found []*hclsyntax.ForExpr

	if d := hclsyntax.VisitAll(attr.Expr, func(n hclsyntax.Node) hcl.Diagnostics {
		if f, ok := n.(*hclsyntax.ForExpr); ok && f.KeyExpr != nil && keyEndsWith(f.KeyExpr, "/policy-staging") {
			found = append(found, f)
		}

		return nil
	}); d.HasErrors() {
		return nil, xerrors.Wrap(errDeclShape, "locals の attachments を読めません")
	}

	if len(found) != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "locals の attachments に、PolicyStaging へ付ける for 式が %d 件", len(found))
	}

	// 条件式などで包むと、for 式が付くかどうかを読めない。一覧の全件を付け先として読む前提が崩れる。
	if !slices.Contains(top, hclsyntax.Expression(found[0])) {
		return nil, xerrors.Wrap(errDeclShape, "PolicyStaging へ付ける for 式が、attachments の式そのものでも merge の引数の直下でもありません")
	}

	// if で絞ると、一覧の一部だけが付く。一覧の全件を付け先として読む前提が崩れる。
	if found[0].CondExpr != nil {
		return nil, xerrors.Wrap(errDeclShape, "PolicyStaging へ付ける for 式が if で一覧を絞っています")
	}

	staged, ok := literalStringTuple(found[0].CollExpr)
	if !ok {
		return nil, xerrors.Wrap(errDeclShape, "PolicyStaging へ付ける policy の一覧が、文字列の literal の並びではありません")
	}

	return staged, nil
}

// literalStringTuple は、e が文字列の literal だけを要素に持つ並びの字面（[] を含む）なら、その要素を返す。評価して同じ値に
// なる式（条件式・変数の参照・文字列単体）は受けない。
func literalStringTuple(e hclsyntax.Expression) ([]string, bool) {
	t, ok := e.(*hclsyntax.TupleConsExpr)
	if !ok {
		return nil, false
	}

	out := make([]string, 0, len(t.Exprs))

	for _, x := range t.Exprs {
		tmpl, ok := x.(*hclsyntax.TemplateExpr)
		if !ok || !tmpl.IsStringLiteral() {
			return nil, false
		}

		v, d := tmpl.Value(nil)
		if d.HasErrors() || v.Type() != cty.String || v.IsNull() {
			return nil, false
		}

		out = append(out, v.AsString())
	}

	return out, true
}

// readSandboxMirror は、locals の final_targets のうち、最終の付け先に Sandbox を含む policy の key を整列して返す。
// attachments に、final_targets から PolicyStaging へ付ける for 式（key が "<policy>/policy-staging-sandbox"）がただ1つ、
// merge の引数の直下に在ることも確かめる。
func readSandboxMirror(body *hclsyntax.Body) ([]string, error) {
	targets, err := singleLocal(body, "final_targets")
	if err != nil {
		return nil, err
	}

	v, d := targets.Expr.Value(nil)
	if d.HasErrors() || v.IsNull() || !v.Type().IsObjectType() {
		return nil, xerrors.Wrap(errDeclShape, "locals の final_targets が、policy から OU の名前の並びへの literal の object ではありません")
	}

	var mirrored []string

	for k, ous := range v.AsValueMap() {
		names, err := stringList(ous)
		if err != nil || len(names) == 0 {
			return nil, xerrors.Wrap(errDeclShape, "locals の final_targets の "+k+" が、空でない OU の名前の並びではありません")
		}

		if slices.Contains(names, "Sandbox") {
			mirrored = append(mirrored, k)
		}
	}

	slices.Sort(mirrored)

	attr, err := singleLocal(body, "attachments")
	if err != nil {
		return nil, err
	}

	call, ok := attr.Expr.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "merge" {
		return nil, xerrors.Wrap(errDeclShape, "locals の attachments が merge の式ではありません")
	}

	var found []*hclsyntax.ForExpr

	for _, a := range call.Args {
		if f, ok := a.(*hclsyntax.ForExpr); ok && f.KeyExpr != nil && keyEndsWith(f.KeyExpr, "/policy-staging-sandbox") {
			found = append(found, f)
		}
	}

	if len(found) != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "locals の attachments の merge の引数に、Sandbox を含む policy を PolicyStaging へ付ける for 式が %d 件", len(found))
	}

	if !traversesLocal(found[0].CollExpr, "final_targets") {
		return nil, xerrors.Wrap(errDeclShape, "Sandbox を含む policy を PolicyStaging へ付ける for 式が、local.final_targets を回していません")
	}

	// 読み手は「付け先に Sandbox を含む」を前提に写しを数えるので、for 式の条件がちょうどそれであることを確かめる。
	if !containsSandbox(found[0].CondExpr, found[0].ValVar) {
		return nil, xerrors.Wrap(errDeclShape, `Sandbox を含む policy を PolicyStaging へ付ける for 式の条件が、contains(<付け先>, "Sandbox") ではありません`)
	}

	return mirrored, nil
}

// containsSandbox は、e が contains(<v>, "Sandbox") そのものであるか。
func containsSandbox(e hclsyntax.Expression, v string) bool {
	call, ok := e.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "contains" || len(call.Args) != 2 {
		return false
	}

	list, ok := call.Args[0].(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(list.Traversal) != 1 || list.Traversal.RootName() != v {
		return false
	}

	val, d := call.Args[1].Value(nil)

	return !d.HasErrors() && val.Type() == cty.String && !val.IsNull() && val.AsString() == "Sandbox"
}

// traversesLocal は、e が local.<name> そのものであるか。
func traversesLocal(e hclsyntax.Expression, name string) bool {
	t, ok := e.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(t.Traversal) != 2 || t.Traversal.RootName() != "local" {
		return false
	}

	attr, ok := t.Traversal[1].(hcl.TraverseAttr)

	return ok && attr.Name == name
}

func keyEndsWith(e hclsyntax.Expression, suffix string) bool {
	t, ok := e.(*hclsyntax.TemplateExpr)
	if !ok || len(t.Parts) == 0 {
		return false
	}

	lit, ok := t.Parts[len(t.Parts)-1].(*hclsyntax.LiteralValueExpr)

	return ok && lit.Val.Type() == cty.String && lit.Val.AsString() == suffix
}

// readSCPStatements は、locals の service_control_policies の各 policy の statements の Sid・Action・Resource を読む。
// Action は literal、Resource は ctx（var と前の local）で評価する。
func readSCPStatements(body *hclsyntax.Body, ctx *hcl.EvalContext) (map[string]stagingStatement, map[string][]string, error) {
	attr, err := singleLocal(body, "service_control_policies")
	if err != nil {
		return nil, nil, err
	}

	obj, ok := attr.Expr.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return nil, nil, xerrors.Wrap(errDeclShape, "locals の service_control_policies が object の式ではありません")
	}

	statements := map[string]stagingStatement{}
	sids := map[string][]string{}

	for _, item := range obj.Items {
		k, d := item.KeyExpr.Value(nil)
		if d.HasErrors() || k.Type() != cty.String || k.IsNull() {
			return nil, nil, xerrors.Wrap(errDeclShape, "service_control_policies の key が文字列ではありません")
		}

		policy := k.AsString()

		list, err := objectItem(item.ValueExpr, "statements")
		if err != nil {
			return nil, nil, xerrors.Wrap(err, policy)
		}

		tuple, ok := list.(*hclsyntax.TupleConsExpr)
		if !ok || len(tuple.Exprs) == 0 {
			return nil, nil, xerrors.Wrap(errDeclShape, policy+" の statements が空でない並びではありません")
		}

		for _, e := range tuple.Exprs {
			sid, s, err := readStatement(e, ctx)
			if err != nil {
				return nil, nil, xerrors.Wrap(err, policy)
			}

			if _, dup := statements[sid]; dup {
				return nil, nil, xerrors.Wrap(errDeclShape, "Sid "+sid+" が2つ在ります")
			}

			s.policy = policy
			statements[sid] = s
			sids[policy] = append(sids[policy], sid)
		}
	}

	if len(statements) == 0 {
		return nil, nil, xerrors.Wrap(errDeclShape, "service_control_policies に文がありません")
	}

	return statements, sids, nil
}

func readStatement(e hclsyntax.Expression, ctx *hcl.EvalContext) (string, stagingStatement, error) {
	var s stagingStatement

	sid, err := objectItemStrings(e, "Sid", nil)
	if err != nil || len(sid) != 1 || sid[0] == "" {
		return "", s, xerrors.Wrap(errDeclShape, "文の Sid が空でない文字列の literal ではありません")
	}

	if s.actions, err = objectItemStrings(e, "Action", nil); err != nil || len(s.actions) == 0 {
		return "", s, xerrors.Wrap(errDeclShape, "Sid "+sid[0]+" の Action が文字列の literal ではありません")
	}

	if s.resources, err = objectItemStrings(e, "Resource", ctx); err != nil || len(s.resources) == 0 {
		return "", s, xerrors.Wrap(errDeclShape, "Sid "+sid[0]+" の Resource が var と local だけを使う文字列の式ではありません")
	}

	return sid[0], s, nil
}

// objectItem は、object の式 e の key の項目の式。ただ1つでなければ errDeclShape。
func objectItem(e hclsyntax.Expression, key string) (hclsyntax.Expression, error) {
	obj, ok := e.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return nil, xerrors.Wrap(errDeclShape, "object の式ではありません")
	}

	var found []hclsyntax.Expression

	for _, item := range obj.Items {
		k, d := item.KeyExpr.Value(nil)
		if !d.HasErrors() && k.Type() == cty.String && !k.IsNull() && k.AsString() == key {
			found = append(found, item.ValueExpr)
		}
	}

	if len(found) != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "%s が %d 件", key, len(found))
	}

	return found[0], nil
}

// objectItemStrings は、object の式 e の key の項目を ctx で評価した、文字列か文字列の並び。
func objectItemStrings(e hclsyntax.Expression, key string, ctx *hcl.EvalContext) ([]string, error) {
	item, err := objectItem(e, key)
	if err != nil {
		return nil, err
	}

	v, d := item.Value(ctx)
	if d.HasErrors() {
		return nil, xerrors.Wrap(errDeclShape, key+" を評価できません")
	}

	return stringList(v)
}

func stringList(v cty.Value) ([]string, error) {
	if !v.IsWhollyKnown() || v.IsNull() {
		return nil, errDeclShape
	}

	if v.Type() == cty.String {
		return []string{v.AsString()}, nil
	}

	if !v.Type().IsTupleType() && !v.Type().IsListType() {
		return nil, errDeclShape
	}

	var out []string

	for it := v.ElementIterator(); it.Next(); {
		_, e := it.Element()
		if e.Type() != cty.String || e.IsNull() {
			return nil, errDeclShape
		}

		out = append(out, e.AsString())
	}

	return out, nil
}

// stagingNames は、試しの要求が名指す名前を組むのに使う、資格情報と宣言の値。
type stagingNames struct {
	partition, region, project string
	decl                       stagingDecl
}

// stagingProbe は、1つの文を試す1つの要求。拒まれなかったときに何も変えない要求だけを置く（pre がその前提を読む）。
type stagingProbe struct {
	policy, sid string
	// action は、要求が当たる IAM の Action。operation は、aws の応答の operation の名前。
	action, operation string
	resource          func(n stagingNames) string
	args              func(n stagingNames) []string
	// pre は、要求が何も変えないことの前提を読む。空でない文字列は、試さない理由。
	pre func(c *client, n stagingNames) (string, error)
}

// stagingProbeWrites は、probes の書き込みの要求の操作（"<service> <operation>"）の重複の無い一覧。
func stagingProbeWrites(probes []stagingProbe, n stagingNames) []string {
	var out []string

	for _, p := range probes {
		if isRead(p.args(n)) {
			continue
		}

		if o := op(p.args(n)); !slices.Contains(out, o) {
			out = append(out, o)
		}
	}

	return out
}

// checkStagingCoverage は、試しの一覧が宣言と合うかを確かめる。PolicyStaging に付く SCP の文のそれぞれが試すか試さない
// 理由を持つこと、試す要求の Sid と Action と名前が宣言の文に当たること、試さない理由がどれも宣言の文か policy を
// 名指すこと。合わなければ errDeclShape。合っていて試す要求が0件なら errNothingStaged。
func checkStagingCoverage(d stagingDecl, plan stagingPlan, n stagingNames) error {
	var problems []string

	probed := map[string]bool{}

	for _, p := range plan.probes {
		s, ok := d.statements[p.sid]

		switch {
		case !ok:
			problems = append(problems, "試す文 "+p.sid+" が service_control_policies に無い")
		case s.policy != p.policy:
			problems = append(problems, "試す文 "+p.sid+" が "+p.policy+" ではなく "+s.policy+" に在る")
		case !slices.Contains(d.staged, p.policy):
			problems = append(problems, "試す文 "+p.sid+" の "+p.policy+" が PolicyStaging に付かない")
		case !slices.ContainsFunc(s.actions, func(a string) bool { return iamGlob(a, p.action, true) }):
			problems = append(problems, "試す文 "+p.sid+" の Action に "+p.action+" が当たらない")
		case !slices.ContainsFunc(s.resources, func(r string) bool { return iamGlob(r, p.resource(n), false) }):
			problems = append(problems, "試す文 "+p.sid+" の Resource に、試しの要求の名前が当たらない（"+p.action+"）")
		}

		probed[p.sid] = true
	}

	for _, policy := range d.staged {
		sids, isSCP := d.sids[policy]

		skipped := untested(plan.untestedPolicies, policy)

		switch {
		case isSCP && skipped:
			problems = append(problems, policy+" は SCP なので、試さない policy の一覧に置けない")
		case !isSCP && !skipped:
			problems = append(problems, policy+" は SCP でも、試さない理由を持つ policy でもない")
		}

		for _, sid := range sids {
			skip := untested(plan.untestedSids, sid)
			if probed[sid] == skip {
				problems = append(problems, policy+" の文 "+sid+" が、試す要求と試さない理由のちょうど一方を持たない")
			}
		}
	}

	for _, u := range plan.untestedSids {
		if s, ok := d.statements[u.name]; !ok || !slices.Contains(d.staged, s.policy) {
			problems = append(problems, "試さない文 "+u.name+" が PolicyStaging に付く SCP に無い")
		}

		if strings.TrimSpace(u.reason) == "" {
			problems = append(problems, "試さない文 "+u.name+" の理由が空")
		}
	}

	for _, u := range plan.untestedPolicies {
		if !slices.Contains(d.staged, u.name) {
			problems = append(problems, "試さない policy "+u.name+" が PolicyStaging に付かない")
		}

		if strings.TrimSpace(u.reason) == "" {
			problems = append(problems, "試さない policy "+u.name+" の理由が空")
		}
	}

	if len(problems) > 0 {
		return xerrors.Wrap(errDeclShape, "3.7 の試しの一覧が organization-baseline の宣言と合いません: "+strings.Join(problems, "、"))
	}

	if len(plan.probes) == 0 {
		return errNothingStaged
	}

	return nil
}

// requireProbes は、試す要求が無ければ checkStagingCoverage の判定（errNothingStaged か errDeclShape）を返す。その判定は
// 試しの名前を使わないので、資格情報を読む前に呼べる。
func requireProbes(d stagingDecl, plan stagingPlan) error {
	if len(plan.probes) > 0 {
		return nil
	}

	return checkStagingCoverage(d, plan, stagingNames{decl: d})
}

// iamGlob は、IAM の policy の pattern（* は任意の文字の並び、? は任意の1文字）が s に当たるか。foldCase は Action の
// 比較で大文字と小文字を区別しない。
func iamGlob(pattern, s string, foldCase bool) bool {
	var b strings.Builder

	if foldCase {
		b.WriteString("(?i)")
	}

	b.WriteString("^")

	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}

	b.WriteString("$")

	return regexp.MustCompile(b.String()).MatchString(s)
}

type probeVerdict struct {
	denied bool
	what   string
}

// classifyProbe は、試しの要求の結果を判定する。拒否として受けるのは、終了の失敗で、code が stagingDenyCodes に在り、
// operation が要求のものと一致し、応答が Action を載せるならそれも一致し、応答が policy の種類を載せるならそれが SCP の
// 明示の拒否であるときだけ。policy の種類を載せない拒否、成功、それ以外の失敗は拒否ではない。aws の起動の失敗は err で返す。
func classifyProbe(p stagingProbe, res awsResult, err error) (probeVerdict, error) {
	if err == nil {
		return probeVerdict{what: "拒まれなかった"}, nil
	}

	if !xerrors.Is(err, errAWSFailed) {
		return probeVerdict{}, err
	}

	fields, ok := publicdiag.CLI(res.stderr)
	if !ok {
		return probeVerdict{what: "拒否でない失敗（応答の code を読めない）"}, nil
	}

	got := map[string]string{}
	for _, f := range fields {
		got[f.Name] = f.Value
	}

	switch {
	case !slices.Contains(stagingDenyCodes, got["code"]) || got["operation"] != p.operation:
		return probeVerdict{what: "拒否でない失敗 " + got["code"] + "（" + got["operation"] + "）"}, nil
	case got["action"] != "" && !strings.EqualFold(got["action"], p.action):
		return probeVerdict{what: "拒まれた Action " + got["action"] + " が、試した " + p.action + " と違う"}, nil
	case got["reason"] == "explicit:scp":
		return probeVerdict{denied: true, what: "SCP の明示の拒否で拒まれた"}, nil
	case got["reason"] == "explicit:rcp":
		return probeVerdict{what: "RCP が拒んだので、SCP の文を確かめていない"}, nil
	case got["reason"] != "":
		return probeVerdict{what: "SCP でない policy（" + got["reason"] + "）が拒んだ"}, nil
	default:
		return probeVerdict{what: "拒まれたが、応答が policy の種類を載せないので、SCP の拒否と確かめられない"}, nil
	}
}

// requireSandboxBreakGlass は、資格情報が sandbox のアカウントの break-glass の role のセッションであることを確かめ、
// 書き込む先を出す。sandbox でなければ、試しの要求を1つも打たずに止める。試す要求が無ければ、前提の読み取りだけを起動し、
// 前提の行と試さないものを出して errNothingStaged で止める（reportNothingStaged）。
func requireSandboxBreakGlass(o options, plan stagingPlan, c *client, profile string, w io.Writer) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	nothing := requireProbes(decl, plan)
	if nothing != nil && !xerrors.Is(nothing, errNothingStaged) {
		return nothing
	}

	s, err := readSandboxSession(c, o.project, decl.breakGlassRole)
	if err != nil {
		return err
	}

	if nothing != nil {
		return reportNothingStaged(w, profile, decl, plan, s)
	}

	// 読めなかった失敗を、前提の不成立（終了コード 1）に化けさせない。
	if s.accountErr != nil {
		return s.accountErr
	}

	if !s.role {
		return xerrors.Wrap(errPrecondition, "profile "+profile+" の資格情報は break-glass の role "+decl.breakGlassRole+" のセッションではありません")
	}

	if !s.account {
		return xerrors.Wrap(errPrecondition, "profile "+profile+" のアカウントは ACTIVE の "+s.want+" ではありません")
	}

	fmt.Fprintf(w, "# 試す先: profile %s、region %s、role %s、アカウント %s\n", profile, c.region, decl.breakGlassRole, s.want)

	return nil
}

// sandboxSession は、資格情報が role の名前の break-glass のセッションか（role）と、そのアカウントが ACTIVE の want か
// （account）。accountErr は、account get-account-information を読めなかった失敗で、そのとき account は false。
type sandboxSession struct {
	role, account bool
	want          string
	accountErr    error
}

// readSandboxSession は、sts get-caller-identity と account get-account-information を読む。sts の失敗は err で、account
// の失敗は accountErr で返す。
func readSandboxSession(c *client, project, role string) (sandboxSession, error) {
	s := sandboxSession{want: accountName(project, stagingEnv)}

	var caller struct {
		Arn string `json:"Arn"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return s, quietAWS("sts get-caller-identity", err)
	}

	m := assumedRoleARN.FindStringSubmatch(caller.Arn)
	s.role = m != nil && m[1] == role

	var account struct {
		Name  string `json:"AccountName"`
		State string `json:"AccountState"`
	}

	if err := c.read(&account, "account", "get-account-information"); err != nil {
		s.accountErr = quietAWS("account get-account-information", err)

		return s, nil
	}

	s.account = account.Name == s.want && account.State == "ACTIVE"

	return s, nil
}

// reportNothingStaged は、試す要求が無いときの staging-probe の出力: 前提の行と試さないものを出し、errNothingStaged を返す。
// 前提が成り立たなければ、そのことを errNothingStaged に添える。どちらも errPrecondition を含めず 2 で終える。アカウントの
// 情報を読めなければ、その行を ❌ にし、読み取りの失敗をそのまま返す。
func reportNothingStaged(w io.Writer, profile string, decl stagingDecl, plan stagingPlan, s sandboxSession) error {
	r := newReport(w, "sandbox の break-glass の role のセッション（3.7 手順2 の前提）")
	r.check(s.role, "profile "+profile+" の資格情報が break-glass の role "+decl.breakGlassRole+" のセッションである")

	account := "profile " + profile + " のアカウントが ACTIVE の " + s.want + " である"
	if s.accountErr != nil {
		account += "（読めない: " + s.accountErr.Error() + "）"
	}

	r.check(s.account, account)

	printUntested(w, decl, plan)

	if s.accountErr != nil {
		return s.accountErr
	}

	if r.result() != nil {
		return xerrors.Wrap(errNothingStaged, "sandbox の break-glass の role のセッションの前提が成り立ちません")
	}

	return errNothingStaged
}

// printUntested は、試さない文と policy を、理由を添えて出す。
func printUntested(w io.Writer, decl stagingDecl, plan stagingPlan) {
	fmt.Fprintln(w, "# 試さないもの")

	for _, u := range plan.untestedSids {
		fmt.Fprintf(w, "  %s / %s: %s\n", decl.statements[u.name].policy, u.name, u.reason)
	}

	for _, u := range plan.untestedPolicies {
		fmt.Fprintf(w, "  %s: %s\n", u.name, u.reason)
	}
}

// probeStagingPolicies は、3.7 手順2: PolicyStaging に移した sandbox で、PolicyStaging の SCP の文が拒むべき要求を1つずつ
// 打ち、拒まれたかを出す。要求はどれも、拒まれなかったときに何も変えない形にし、その前提を読めない要求は打たない。
func probeStagingPolicies(o options, plan stagingPlan, c *client, t *terminal) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	if err := requireProbes(decl, plan); err != nil {
		return err
	}

	caller, err := readCaller(c)
	if err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	n := stagingNames{partition: caller.partition, region: c.region, project: o.project, decl: decl}

	if err := checkStagingCoverage(decl, plan, n); err != nil {
		return err
	}

	fmt.Fprintf(t.out, "PolicyStaging の SCP の文が拒むべき要求を %d 件打ちます。どれも、拒まれなければ何も変えない要求です\n", len(plan.probes))

	for _, p := range plan.probes {
		fmt.Fprintf(t.out, "  %s / %s: aws %s\n", p.policy, p.sid, op(p.args(n)))
	}

	if err := t.confirm(o.project); err != nil {
		return err
	}

	r := newReport(t.out, "PolicyStaging の SCP の試し（3.7 手順2）")

	for _, p := range plan.probes {
		if err := runStagingProbe(c, r, p, n); err != nil {
			return err
		}
	}

	printUntested(t.out, decl, plan)

	return r.result()
}

func runStagingProbe(c *client, r *report, p stagingProbe, n stagingNames) error {
	label := p.policy + " / " + p.sid + ": aws " + op(p.args(n))

	skip, err := p.pre(c, n)

	switch {
	case xerrors.Is(err, errAWSFailed):
		r.ng(label + " を試していない（前提を読めない: " + quietAWS("前提の読み取り", err).Error() + "）")

		return nil
	case err != nil:
		return err
	case skip != "":
		r.ng(label + " を試していない（" + skip + "）")

		return nil
	}

	res, err := c.call("", p.args(n)...)

	v, err := classifyProbe(p, res, err)
	if err != nil {
		return err
	}

	r.check(v.denied, label+": "+v.what)

	return nil
}

// checkStagingPlacement は、3.7 手順1 の後: 組織の管理アカウントの資格情報で、sandbox のアカウントの親が PolicyStaging で、
// PolicyStaging に直接付く policy（AWS の管理の policy を除く）が宣言の一覧とちょうど一致することを確かめる。
func checkStagingPlacement(o options, c *client, w io.Writer) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	accounts, err := listAccounts(c)
	if err != nil {
		return err
	}

	name := accountName(o.project, stagingEnv)

	sandbox, found, err := accountNamed(accounts, name)
	if err != nil {
		return err
	}

	r := newReport(w, "sandbox の PolicyStaging への配置（3.7 手順1 の後）")
	r.check(found && sandbox.State == "ACTIVE", "組織に ACTIVE の "+name+" のアカウントが在る")

	if !found || sandbox.State != "ACTIVE" {
		return r.result()
	}

	staging, err := resolveOU(c, []string{stagingOU})
	if err != nil {
		return err
	}

	var parents struct {
		Parents []struct {
			ID string `json:"Id"`
		} `json:"Parents"`
	}

	if err := c.read(&parents, "organizations", "list-parents", "--child-id", sandbox.ID); err != nil {
		return err
	}

	r.check(len(parents.Parents) == 1 && parents.Parents[0].ID == staging, name+" の親が "+stagingOU+" の OU である")

	var attached []string

	for _, kind := range []string{"SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY", "DECLARATIVE_POLICY_EC2"} {
		var resp struct {
			Policies *[]struct {
				Name       string `json:"Name"`
				AwsManaged bool   `json:"AwsManaged"`
			} `json:"Policies"`
		}

		if err := c.read(&resp, "organizations", "list-policies-for-target", "--target-id", staging, "--filter", kind); err != nil {
			return err
		}

		if resp.Policies == nil {
			return xerrors.Wrap(errAWSResponse, "organizations list-policies-for-target: Policies の並びがありません")
		}

		for _, p := range *resp.Policies {
			if p.Name == "" {
				return xerrors.Wrap(errAWSResponse, "organizations list-policies-for-target: Name が空の policy があります")
			}

			if !p.AwsManaged {
				attached = append(attached, p.Name)
			}
		}
	}

	want := make([]string, 0, len(decl.staged)+len(decl.mirrored))
	for _, k := range slices.Concat(decl.staged, decl.mirrored) {
		want = append(want, o.project+"-"+k)
	}

	missing, extra := setDiff(want, attached)
	r.check(len(missing) == 0 && len(extra) == 0, stagingOU+" に直接付く policy（AWS の管理の policy を除く）が、宣言の "+strconv.Itoa(len(want))+
		" 個（試している "+strconv.Itoa(len(decl.staged))+" 個と、最終の付け先に Sandbox を含む "+strconv.Itoa(len(decl.mirrored))+" 個）と一致する")

	for _, m := range missing {
		fmt.Fprintf(w, "  付いていない: %s\n", m)
	}

	for _, e := range extra {
		fmt.Fprintf(w, "  宣言に無い: %s\n", e)
	}

	return r.result()
}

// setDiff は、want に在って got に無いものと、got に在って want に無いものを、整列して返す。
func setDiff(want, got []string) ([]string, []string) {
	var missing, extra []string

	for _, w := range want {
		if !slices.Contains(got, w) {
			missing = append(missing, w)
		}
	}

	for _, g := range got {
		if !slices.Contains(want, g) && !slices.Contains(extra, g) {
			extra = append(extra, g)
		}
	}

	slices.Sort(missing)
	slices.Sort(extra)

	return missing, extra
}
