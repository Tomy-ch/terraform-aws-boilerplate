package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"terraform-aws-boilerplate/scripts/lib/publicdiag"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// organization-baseline の手順書 3.7（policy を広げる前に PolicyStaging で試す）の入口。
const (
	policiesFile = "internal/organization/policies.tf"
	stagingOU    = "PolicyStaging"
	stagingEnv   = "sandbox"
	// stagingSuffix は、試しの要求が名指す、存在しないはずの名前の末尾。
	stagingSuffix = "-staging-probe"
	// stagingDetectorID と stagingAggregatorID は、試しの要求が名指す、存在しないはずの GuardDuty の detector と Security Hub の
	// 集約の ID。
	stagingDetectorID   = "00000000000000000000000000000000"
	stagingAggregatorID = "00000000-0000-0000-0000-000000000000"
	// stagingFindingsFilterID は、試しの要求が名指す Macie の findings filter の ID。要求の直前に、同じ ID の filter が
	// 無いことを読む。公式の原文は ID の形を述べない。Macie が有効な sandbox で、UUID の形は ResourceNotFoundException、
	// hyphen の無い 32 桁の hex は ValidationException（Invalid filter id provided.）を返した（2026-12-12、ap-northeast-1）。
	stagingFindingsFilterID = "00000000-0000-0000-0000-000000000000"
	// configCLI は、Config の aws CLI のサービス名。IAM の Action の接頭辞（config:）とは綴りが違う。
	configCLI = "configservice"
	// securityHubNotEnabled は、Security Hub が有効でないアカウントで Security Hub の API が返す error code。
	securityHubNotEnabled = "InvalidAccessException"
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

// stagingStatement は、policies.tf の SCP の1つの文。actions と notActions、resources と notResources はそれぞれちょうど一方を
// 持つ。resources と notResources は glob の形のまま持つ。values は Resource・NotResource・Condition の値のすべて。
type stagingStatement struct {
	policy       string
	actions      []string
	notActions   []string
	resources    []string
	notResources []string
	values       []valueUnit
}

// appliesTo は、資源名が Resource のいずれかに一致するか、NotResource のどれにも一致しないかを判定する。値の sandbox の
// アカウントの記号は、p.resolve で ID に置き換えてから照らす（judge と同じ規則）。
func (s stagingStatement) appliesTo(resource string, p probeContext) bool {
	match := func(r string) bool { return iamGlob(p.resolve(r), resource, false) }

	if len(s.notResources) > 0 {
		return !slices.ContainsFunc(s.notResources, match)
	}

	return slices.ContainsFunc(s.resources, match)
}

// covers は、文が action を拒む Action に含むか。NotAction の文は、一覧に当たらない Action を拒む。
func (s stagingStatement) covers(action string) bool {
	if len(s.notActions) > 0 {
		return !slices.ContainsFunc(s.notActions, func(a string) bool { return iamGlob(a, action, true) })
	}

	return slices.ContainsFunc(s.actions, func(a string) bool { return iamGlob(a, action, true) })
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
	// root は Root に付く policy、member はメンバーアカウントごとに付く policy（bootstrapping の env には付かない）。
	root          []string
	member        string
	bootstrapping []string

	project                              string
	breakGlassPath, breakGlassRole       string
	bootstrapReadPath, bootstrapReadRole string
	// trailName は組織の trail の名前、detectionPrefix は trail の CloudWatch Logs への配送の構成物の名前の接頭辞、
	// guardDutyNotification は GuardDuty の通知の構成物の名前の接頭辞（security-tooling/ADR-0201）。
	trailName, detectionPrefix, guardDutyNotification string
}

// readStagingDecl は、dir（usecases/organization-baseline）から、SCP と付け先、値の評価に要る OU・アカウントの宣言を読む。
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

	detection, _, err := evalLocals(policies, []string{"organization_trail_name", "detection_prefix", "guardduty_notification"}, vars)
	if err != nil {
		return stagingDecl{}, err
	}

	ou, err := parseFile(readFile, path.Join(dir, ouFile))
	if err != nil {
		return stagingDecl{}, err
	}

	accounts, err := parseFile(readFile, path.Join(dir, accountsFile))
	if err != nil {
		return stagingDecl{}, err
	}

	scpVars := map[string]cty.Value{"used_regions": cty.ListVal([]cty.Value{cty.StringVal("${var.used_regions}")})}
	for k, v := range vars {
		scpVars[k] = cty.StringVal(v)
	}

	sc, err := newSCPContext(policies, ou, accounts, scpVars)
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

	statements, sids, err := readSCPStatements(policies, sc)
	if err != nil {
		return stagingDecl{}, err
	}

	scope, err := readAttachmentScope(policies)
	if err != nil {
		return stagingDecl{}, err
	}

	// 最終の付け先に Sandbox を含む policy が在るのに、それを OU へ付ける付けが無ければ、Sandbox に付くという読みが成り立たない。
	if len(mirrored) > 0 && !scope.final {
		return stagingDecl{}, xerrors.Wrap(errDeclShape, "local.final_targets に Sandbox を含む policy が在るのに、それを OU へ付ける attachments の付けがありません")
	}

	// SCP の文を読む local と、policy の種類の宣言（local.policies）とで、SCP の集合が同じであること。
	kinds, err := readPolicyKinds(readFile, dir)
	if err != nil {
		return stagingDecl{}, err
	}

	var scps []string

	for k, kind := range kinds {
		if kind == "SERVICE_CONTROL_POLICY" {
			scps = append(scps, k)
		}
	}

	if missing, extra := setDiff(slices.Collect(maps.Keys(sids)), scps); len(missing)+len(extra) > 0 {
		return stagingDecl{}, xerrors.Wrap(errDeclShape, "service_control_policies と、local.policies の SERVICE_CONTROL_POLICY が合いません: "+
			strings.Join(append(missing, extra...), "、"))
	}

	bootstrapping, err := readBootstrapping(readFile, dir)
	if err != nil {
		return stagingDecl{}, err
	}

	return stagingDecl{
		staged: staged, mirrored: mirrored, statements: statements, sids: sids, project: project,
		root: scope.root, member: scope.member, bootstrapping: bootstrapping,
		breakGlassPath: roles["break_glass_path"], breakGlassRole: roles["break_glass_role_name"],
		bootstrapReadPath: roles["bootstrap_read_path"], bootstrapReadRole: roles["bootstrap_read_role_name"],
		trailName: detection["organization_trail_name"], detectionPrefix: detection["detection_prefix"],
		guardDutyNotification: detection["guardduty_notification"],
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

func readSCPStatements(body *hclsyntax.Body, sc *scpContext) (map[string]stagingStatement, map[string][]string, error) {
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
			sid, s, err := readStatement(e, sc)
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

// statementKeys は、readStatement が読む文の key。ほかの key（Principal など）を持つ文は、読まない値で拒否の範囲が変わるので読まない。
var statementKeys = []string{"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}

// readStatement は、Resource・NotResource・Condition を sc で評価し、Sid・Action・NotAction・Effect は評価文脈なしで読む。
// Effect を書く場合は Deny に限る。
func readStatement(e hclsyntax.Expression, sc *scpContext) (string, stagingStatement, error) {
	var s stagingStatement

	sid, err := objectItemStrings(e, "Sid")
	if err != nil || len(sid) != 1 || sid[0] == "" {
		return "", s, xerrors.Wrap(errDeclShape, "文の Sid が空でない文字列の literal ではありません")
	}

	for _, item := range e.(*hclsyntax.ObjectConsExpr).Items {
		k, d := item.KeyExpr.Value(nil)
		if d.HasErrors() || k.Type() != cty.String || k.IsNull() || !slices.Contains(statementKeys, k.AsString()) {
			return "", s, xerrors.Wrap(errDeclShape, "Sid "+sid[0]+" が読まない key を持ちます")
		}
	}

	if objectItemCount(e, "Effect") > 0 {
		if effect, err := objectItemStrings(e, "Effect"); err != nil || len(effect) != 1 || effect[0] != "Deny" {
			return "", s, xerrors.Wrap(errDeclShape, "Sid "+sid[0]+" の Effect が Deny ではありません")
		}
	}

	actions, notActions := objectItemCount(e, "Action"), objectItemCount(e, "NotAction")

	switch {
	case actions+notActions != 1:
		return "", s, xerrors.Wrap(errDeclShape, "Sid "+sid[0]+" が Action か NotAction のちょうど一方を1つ持ちません")
	case notActions == 1:
		if s.notActions, err = objectItemStrings(e, "NotAction"); err != nil || len(s.notActions) == 0 || slices.Contains(s.notActions, "") {
			return "", s, xerrors.Wrap(errDeclShape, "Sid "+sid[0]+" の NotAction が文字列の literal ではありません")
		}
	default:
		if s.actions, err = objectItemStrings(e, "Action"); err != nil || len(s.actions) == 0 {
			return "", s, xerrors.Wrap(errDeclShape, "Sid "+sid[0]+" の Action が文字列の literal ではありません")
		}
	}

	if objectItemCount(e, "Resource")+objectItemCount(e, "NotResource") != 1 {
		return "", s, xerrors.Wrap(errDeclShape, "Sid "+sid[0]+" が Resource か NotResource のちょうど一方を1つ持ちません")
	}

	for _, el := range []struct {
		key  string
		dest *[]string
	}{{elemResource, &s.resources}, {elemNotResource, &s.notResources}} {
		if objectItemCount(e, el.key) == 0 {
			continue
		}

		item, _ := objectItem(e, el.key)

		v, err := sc.value(item)
		if err != nil {
			return "", s, xerrors.Wrap(err, "Sid "+sid[0]+" の "+el.key)
		}

		if *el.dest, err = stringList(v); err != nil || len(*el.dest) == 0 || slices.Contains(*el.dest, "") {
			return "", s, xerrors.Wrap(errDeclShape, "Sid "+sid[0]+" の "+el.key+" が、空でない文字列か、その並びではありません")
		}

		for _, r := range *el.dest {
			s.values = append(s.values, valueUnit{element: el.key, value: r})
		}
	}

	if objectItemCount(e, elemCondition) > 0 {
		item, err := objectItem(e, elemCondition)
		if err != nil {
			return "", s, xerrors.Wrap(err, "Sid "+sid[0])
		}

		v, err := sc.value(item)
		if err != nil {
			return "", s, xerrors.Wrap(err, "Sid "+sid[0]+" の Condition")
		}

		units, err := conditionUnits(v)
		if err != nil {
			return "", s, xerrors.Wrap(err, "Sid "+sid[0])
		}

		s.values = append(s.values, units...)
	}

	return sid[0], s, nil
}

// objectItemCount は、object の式 e が key の項目を持つ数。object の式でなければ 0。
func objectItemCount(e hclsyntax.Expression, key string) int {
	obj, ok := e.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return 0
	}

	count := 0

	for _, item := range obj.Items {
		k, d := item.KeyExpr.Value(nil)
		if !d.HasErrors() && k.Type() == cty.String && !k.IsNull() && k.AsString() == key {
			count++
		}
	}

	return count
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

// objectItemStrings は、key の項目を評価文脈なしで評価し、文字列か文字列の並びとして返す。
func objectItemStrings(e hclsyntax.Expression, key string) ([]string, error) {
	item, err := objectItem(e, key)
	if err != nil {
		return nil, err
	}

	v, d := item.Value(nil)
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
	partition, account, region, project string
	decl                                stagingDecl
	// suffix は、要求が名指す存在しないはずの名前の末尾（入口ごと）。空なら stagingSuffix。
	suffix string
	// baseline は、deny-baseline-stop の同じ値の put に使う account-baseline の宣言の値。
	baseline baselineValues
}

func (n stagingNames) arn(service, region, resource string) string {
	return "arn:" + n.partition + ":" + service + ":" + region + ":" + n.account + ":" + resource
}

// probeName は、試しの要求が名指す、存在しないはずの名前。
func (n stagingNames) probeName() string {
	return n.project + n.probeSuffix()
}

func (n stagingNames) probeSuffix() string {
	if n.suffix == "" {
		return stagingSuffix
	}

	return n.suffix
}

// probeContext は、試しの要求を打つ主体（sandbox のアカウントの break-glass の role）。
func (n stagingNames) probeContext() probeContext {
	return probeContext{principal: "arn:" + n.partition + ":iam::" + n.account + ":role" + n.decl.breakGlassPath + n.decl.breakGlassRole, account: n.account}
}

// detectionName は、trail の CloudWatch Logs への配送の構成物の名前の形をした、存在しないはずの名前。
func (n stagingNames) detectionName() string {
	return n.decl.detectionPrefix + n.probeSuffix()
}

// notificationName は、GuardDuty の通知の構成物の名前の形をした、存在しないはずの名前。
func (n stagingNames) notificationName() string {
	return n.decl.guardDutyNotification + n.probeSuffix()
}

// configRoleName は、security の Config の組織の集約が引き受ける role の名前（security-tooling/ADR-0302 決定2）。
func (n stagingNames) configRoleName() string {
	return n.project + "-security-sec-config-org"
}

// trailARN は、sandbox のアカウントの、組織の trail の名前を持つ trail の ARN。sandbox には無いはずである。
func (n stagingNames) trailARN() string {
	return n.arn("cloudtrail", n.region, "trail/"+n.decl.trailName)
}

// stagingProbe は、1つの文を試す1つの要求。拒まれなかったときに何も変えない要求だけを置く（pre がその前提を読む）。
type stagingProbe struct {
	policy, sid string
	// item は、要求が試す宣言の項目（iam:Delete* など）。空なら action と同じ。
	item string
	// action は、要求が当たる IAM の Action。operation は、aws の応答の operation の名前。
	action, operation string
	resource          func(n stagingNames) string
	args              func(n stagingNames) []string
	// pre は、要求が何も変えないことの前提を読む。空でない文字列は、試さない理由。
	pre func(c *client, n stagingNames) (string, error)
}

// deleteRolePolicyProbe は、role（path と名前）の、存在しない inline policy の削除。role が在って同じ名前の inline policy を持てば試さない。
func deleteRolePolicyProbe(policy, sid string, role func(n stagingNames) (string, string)) stagingProbe {
	name := func(n stagingNames) string {
		_, r := role(n)

		return r
	}

	return stagingProbe{
		policy: policy, sid: sid, action: "iam:DeleteRolePolicy", operation: "DeleteRolePolicy",
		resource: func(n stagingNames) string {
			p, r := role(n)

			return n.arn("iam", "", "role"+p+r)
		},
		args: func(n stagingNames) []string {
			return []string{"iam", "delete-role-policy", "--role-name", name(n), "--policy-name", n.probeName()}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			// 同じ role と policy の名前で読む。無いことは、失敗の error code と操作の名前がちょうど NoSuchEntity と GetRolePolicy の
			// ときだけ読む（role が無いときも同じ失敗になる）。一覧の読み取りのように、続きの頁の有無に頼らない。
			err := c.read(&struct{}{}, "iam", "get-role-policy", "--role-name", name(n), "--policy-name", n.probeName())

			switch {
			case err == nil:
				return "role " + name(n) + " が inline policy " + n.probeName() + " を持つ", nil
			case failedWithCode(err, noSuchEntity, "GetRolePolicy"):
				return "", nil
			default:
				return "", err
			}
		},
	}
}

// alarmProbe は、deny-detection-stop の文を試す、存在しない alarm の削除。その名前の alarm が在れば試さない。
func alarmProbe(sid string, name func(n stagingNames) string) stagingProbe {
	return stagingProbe{
		policy: "deny-detection-stop", sid: sid, action: "cloudwatch:DeleteAlarms", operation: "DeleteAlarms",
		resource: func(n stagingNames) string { return n.arn("cloudwatch", n.region, "alarm:"+name(n)) },
		args: func(n stagingNames) []string {
			return []string{"cloudwatch", "delete-alarms", "--alarm-names", name(n)}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			var resp struct {
				Metric    *[]struct{} `json:"MetricAlarms"`
				Composite *[]struct{} `json:"CompositeAlarms"`
				Log       *[]struct{} `json:"LogAlarms"`
			}

			// 種類を指定しない読み取りは metric alarm だけを返す。
			if err := c.read(&resp, "cloudwatch", "describe-alarms", "--alarm-names", name(n), "--alarm-types", "MetricAlarm", "CompositeAlarm", "LogAlarm"); err != nil {
				return "", err
			}

			count, read := 0, false

			for _, l := range []*[]struct{}{resp.Metric, resp.Composite, resp.Log} {
				if l != nil {
					count, read = count+len(*l), true
				}
			}

			// 空の種類の欄を省く応答は受け入れ、一覧の欄が1つも無い応答は、無いことの根拠にしない。
			if !read || count > 0 {
				return "alarm " + name(n) + " が在る", nil
			}

			return "", nil
		},
	}
}

// absentProbe は、pre が対象の無いことを、read の操作（operation）の失敗の error code が notFound とちょうど一致することで
// 読んでから打つ要求。read は前提の読み取りの引数。
func absentProbe(p stagingProbe, notFound, operation string, read func(n stagingNames) []string, what func(n stagingNames) string) stagingProbe {
	p.pre = func(c *client, n stagingNames) (string, error) {
		err := c.read(&struct{}{}, read(n)...)

		switch {
		case err == nil:
			return what(n) + " が在る", nil
		case failedWithCode(err, notFound, operation):
			return "", nil
		default:
			return "", err
		}
	}

	return p
}

// findingAggregatorPre は、DenySecurityHubChange の要求の前提: sandbox に Security Hub の集約 stagingAggregatorID が無いこと。
// 集約の読み取りが ResourceNotFoundException なら無い。InvalidAccessException なら describe-hub を読み、その失敗の行が
// sandbox のアカウントの未購読の文とちょうど一致する（Security Hub が有効でない）なら、集約は在りえないので無いと読む。
// describe-hub が成功すれば集約の読み取りの失敗を、未購読と確かめられない失敗なら describe-hub の失敗を返す。集約の読み取りの
// それ以外の失敗は、その失敗を返す。
func findingAggregatorPre(c *client, n stagingNames) (string, error) {
	err := c.read(&struct{}{}, "securityhub", "get-finding-aggregator", "--finding-aggregator-arn", findingAggregatorARN(n))

	switch {
	case err == nil:
		return "Security Hub の集約 " + stagingAggregatorID + " が在る", nil
	case failedWithCode(err, "ResourceNotFoundException", "GetFindingAggregator"):
		return "", nil
	case !failedWithCode(err, securityHubNotEnabled, "GetFindingAggregator"):
		return "", err
	}

	res, hubErr := c.call("", "securityhub", "describe-hub")

	switch {
	case hubErr == nil:
		return "", err
	case xerrors.Is(hubErr, errAWSFailed) && securityHubNotSubscribed(firstLine(res.stderr), n.account):
		return "", nil
	default:
		return "", hubErr
	}
}

// securityHubNotSubscribed は、describe-hub の失敗の行が、account が Security Hub に入っていないことを示す aws CLI の文と
// ちょうど一致するか。aws CLI が付ける前置き（aws: [ERROR]: ）の有無と、末尾の句点の有無だけを許す。
func securityHubNotSubscribed(line, account string) bool {
	want := "An error occurred (" + securityHubNotEnabled + ") when calling the DescribeHub operation: Account " + account +
		" is not subscribed to AWS Security Hub CSPM"

	line = strings.TrimSuffix(strings.TrimSpace(line), ".")

	return line == want || line == "aws: [ERROR]: "+want
}

// findingsFilterPre は、DenyMacieChange の要求の前提: sandbox に Macie の findings filter stagingFindingsFilterID が無いこと。
// 読み取りが ResourceNotFoundException なら無い。失敗の行が、Macie が有効でないアカウントの文とちょうど一致するなら、filter は
// 在りえないので無いと読む。それ以外の失敗（権限不足の AccessDeniedException を含む）は、その失敗を返す。
func findingsFilterPre(c *client, _ stagingNames) (string, error) {
	res, err := c.call("", "macie2", "get-findings-filter", "--id", stagingFindingsFilterID)

	switch {
	case err == nil:
		// 成功の応答は read と同じく JSON の object であることを求める（読めない応答を、在るとして先へ進めない）。
		var v map[string]json.RawMessage
		if b := bytes.TrimSpace(res.stdout); len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &v) != nil {
			return "", xerrors.Wrap(errAWSResponse, "aws macie2 get-findings-filter: JSON の object ではありません")
		}

		return "Macie の findings filter " + stagingFindingsFilterID + " が在る", nil
	case failedWithCode(err, "ResourceNotFoundException", "GetFindingsFilter"):
		return "", nil
	case xerrors.Is(err, errAWSFailed) && macieNotEnabled(firstLine(res.stderr)):
		return "", nil
	default:
		return "", err
	}
}

// macieNotEnabled は、get-findings-filter の失敗の行が、Macie が有効でないアカウントで返る aws CLI の文とちょうど一致するか。
// 文は、sandbox の 2 つのリージョンで実際に返ったもの（docs/setup/organization-baseline.md の 3.7 手順2）。aws CLI が付ける
// 前置き（aws: [ERROR]: ）の有無だけを許す。
func macieNotEnabled(line string) bool {
	const want = "An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: Macie is not enabled."

	line = strings.TrimSpace(line)

	return line == want || line == "aws: [ERROR]: "+want
}

// ruleProbe は、default の event bus にある同名の rule の不在を確かめてから削除を試す。
func ruleProbe(name func(n stagingNames) string) stagingProbe {
	return absentProbe(stagingProbe{
		policy: "deny-detection-stop", sid: "DenyGuardDutyNotificationChange", action: "events:DeleteRule", operation: "DeleteRule",
		resource: func(n stagingNames) string { return n.arn("events", n.region, "rule/"+name(n)) },
		args:     func(n stagingNames) []string { return []string{"events", "delete-rule", "--name", name(n)} },
	}, "ResourceNotFoundException", "DescribeRule", func(n stagingNames) []string {
		return []string{"events", "describe-rule", "--name", name(n)}
	}, func(n stagingNames) string { return "EventBridge の rule " + name(n) })
}

// inspectorFilterARN は、sandbox のアカウントの、存在しないはずの Inspector の filter の ARN。
func inspectorFilterARN(n stagingNames) string {
	return n.arn("inspector2", n.region, "owner/"+n.account+"/filter/"+n.probeName())
}

// findingAggregatorARN は、sandbox のアカウントの、存在しないはずの Security Hub の集約の ARN。
func findingAggregatorARN(n stagingNames) string {
	return n.arn("securityhub", n.region, "finding-aggregator/"+stagingAggregatorID)
}

// trailProbe は、sandbox のアカウントの、組織の trail の名前を持つ trail への要求。その trail が在れば試さない。
func trailProbe(sid, action, operation, command string, flags ...string) stagingProbe {
	return absentProbe(stagingProbe{
		policy: "deny-detection-stop", sid: sid, action: action, operation: operation,
		resource: func(n stagingNames) string { return n.trailARN() },
		args: func(n stagingNames) []string {
			return append([]string{"cloudtrail", command, "--name", n.trailARN()}, flags...)
		},
	}, "TrailNotFoundException", "GetTrail", func(n stagingNames) []string {
		return []string{"cloudtrail", "get-trail", "--name", n.trailARN()}
	}, func(n stagingNames) string { return "trail " + n.decl.trailName })
}

// stagingProbeWrites は、probes の書き込みの要求の操作（"<service> <operation>"）の重複の無い一覧。named は、要求を打つ client が
// 名指しした読み取り。
func stagingProbeWrites(named []string, probes []stagingProbe, n stagingNames) []string {
	var out []string

	for _, p := range probes {
		if isRead(named, p.args(n)) {
			continue
		}

		if o := op(p.args(n)); !slices.Contains(out, o) {
			out = append(out, o)
		}
	}

	return out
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

// sandboxSession は、資格情報が role の名前の break-glass のセッションか（role）、そのアカウントが ACTIVE の want か
// （account）、そのアカウントの ID が、管理アカウントが共有する parameter の sandbox の ID か（id）。accountErr と idErr は、
// それぞれを読めなかった失敗で、そのとき account・id は false。
type sandboxSession struct {
	role, account, id bool
	want              string
	accountErr, idErr error
	// accountID は、資格情報のアカウントの ID。管理アカウントで読む配置を、同じアカウントに結ぶ。
	accountID string
}

// require は、break-glass の role の、ACTIVE の sandbox のアカウントの、parameter の sandbox の ID のセッションであること。
// 読めなかった失敗は前提の不成立（errPrecondition）に化けさせず、そのまま返す。
func (s sandboxSession) require(profile, role string) error {
	switch {
	case !s.role:
		return xerrors.Wrap(errPrecondition, "profile "+profile+" の資格情報は break-glass の role "+role+" のセッションではありません")
	case s.accountErr != nil:
		return s.accountErr
	case s.idErr != nil:
		return s.idErr
	case !s.account:
		return xerrors.Wrap(errPrecondition, "profile "+profile+" のアカウントは ACTIVE の "+s.want+" ではありません")
	case !s.id:
		return xerrors.Wrap(errPrecondition, "profile "+profile+" のアカウントは、共有の parameter の "+stagingEnv+" のアカウントではありません")
	}

	return nil
}

// readSandboxSession は、sts get-caller-identity、account get-account-information、組織の管理アカウントの ID と、それが共有する
// メンバーアカウントの ID の parameter（管理アカウントの identity root のリージョン home に在る）を読む。アカウントの名前は組織をまたいで一意でないので、ID で照らす。sts の失敗は err
// で、アカウントの情報と ID の失敗は accountErr と idErr で返す。anyRole が false なら、role が違うと分かった時点で、ほかを
// 読まずに返す（account・id は false）。
func readSandboxSession(c *client, project, role, home string, anyRole bool) (sandboxSession, error) {
	s := sandboxSession{want: accountName(project, stagingEnv)}

	var caller struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return s, quietAWS("sts get-caller-identity", err)
	}

	s.accountID = caller.Account

	m := assumedRoleARN.FindStringSubmatch(caller.Arn)
	s.role = m != nil && m[1] == role

	if !s.role && !anyRole {
		return s, nil
	}

	var account struct {
		Name  string `json:"AccountName"`
		State string `json:"AccountState"`
	}

	if err := c.read(&account, "account", "get-account-information"); err != nil {
		s.accountErr = quietAWS("account get-account-information", err)
	} else {
		s.account = account.Name == s.want && account.State == "ACTIVE"
	}

	s.id, s.idErr = sandboxIDMatches(c, home, project, caller.Account, caller.Arn)

	return s, nil
}

// sandboxIDMatches は、資格情報のアカウント account が、組織の管理アカウントがリージョン home で共有する parameter の sandbox の
// ID であるか。parameter の ARN の partition は資格情報の ARN から取る。parameter に sandbox が無ければ、読めない応答として扱う。
func sandboxIDMatches(c *client, home, project, account, arn string) (bool, error) {
	m := callerARN.FindStringSubmatch(arn)
	if m == nil || !accountID.MatchString(account) || m[2] != account {
		return false, xerrors.Wrap(errAWSResponse, "sts get-caller-identity: アカウント ID か ARN を読めません")
	}

	org, err := readOrgIdentity(c)
	if err != nil {
		return false, err
	}

	ids, err := readAccountIDsParameter(c, home, m[1], project, org.management)
	if err != nil {
		return false, err
	}

	id, ok := ids[stagingEnv]
	if !ok {
		return false, xerrors.Wrap(errAWSResponse, "ssm get-parameter: メンバーアカウントの ID の parameter に "+stagingEnv+" がありません")
	}

	return id == account, nil
}

// unreadable は、行の文に、読めなかった失敗を添える。err が nil ならそのまま。
func unreadable(line string, err error) string {
	if err == nil {
		return line
	}

	return line + "（読めない: " + err.Error() + "）"
}

func probeLabel(p stagingProbe, n stagingNames) string {
	return p.policy + " / " + p.sid + ": aws " + op(p.args(n)) + " " + resourceName(p.resource(n), n.account)
}

// resourceName は、同じ文・同じ操作の要求を見分ける表示の名前を返し、その中のアカウント ID を伏せる。
func resourceName(arn, account string) string {
	name := arn[strings.LastIndexAny(arn, "/:")+1:]
	if account == "" {
		return name
	}

	return strings.ReplaceAll(name, account, "<account>")
}

// readPolicyTypes は、宣言の組織の resource の enabled_policy_types（literal の文字列のリスト）。
func readPolicyTypes(readFile func(string) ([]byte, error), dir string) ([]string, error) {
	body, err := parseFile(readFile, path.Join(dir, ouFile))
	if err != nil {
		return nil, err
	}

	org, err := singleResource(body, "aws_organizations_organization")
	if err != nil {
		return nil, err
	}

	return literalStrings(org.Body.Attributes["enabled_policy_types"])
}

// setDiff は、整列した不足分と余剰分を、この順で返す。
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

// checkStagingPlacement は、sandbox が PolicyStaging に在り、PolicyStaging に直接付く policy が宣言と一致することを、管理アカウントの
// 資格情報 c で確かめる（3.7 手順1）。
func checkStagingPlacement(o options, c *client, w io.Writer) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	return checkPlacement(o, c, w, decl, stagingOU, "")
}

const sandboxOU = "Sandbox"

// policiesFor は、keys（policy の key）を、直接の付けとして読む "<種類>/<project>-<key>" にする。
func policiesFor(o options, kinds map[string]string, keys []string) ([]string, error) {
	out := make([]string, 0, len(keys))

	for _, k := range keys {
		kind, ok := kinds[k]
		if !ok {
			return nil, xerrors.Wrap(errDeclShape, "locals の policies から、"+k+" の種類を読めません")
		}

		out = append(out, kind+"/"+o.project+"-"+k)
	}

	return out, nil
}

// attachedTo は、target に直接付く、types の種類の policy（AWS の管理の policy を除く）の "<種類>/<名前>"。
func attachedTo(c *client, target string, types []string) ([]string, error) {
	var attached []string

	for _, kind := range types {
		var resp struct {
			Policies *[]struct {
				Name       string `json:"Name"`
				AwsManaged bool   `json:"AwsManaged"`
			} `json:"Policies"`
		}

		if err := c.read(&resp, "organizations", "list-policies-for-target", "--target-id", target, "--filter", kind); err != nil {
			return nil, err
		}

		if resp.Policies == nil {
			return nil, xerrors.Wrap(errAWSResponse, "organizations list-policies-for-target: Policies の並びがありません")
		}

		for _, p := range *resp.Policies {
			if p.Name == "" {
				return nil, xerrors.Wrap(errAWSResponse, "organizations list-policies-for-target: Name が空の policy があります")
			}

			if !p.AwsManaged {
				attached = append(attached, kind+"/"+p.Name)
			}
		}
	}

	return attached, nil
}

func checkAttached(r *report, w io.Writer, want, attached []string, line string) {
	missing, extra := setDiff(want, attached)
	r.check(len(missing) == 0 && len(extra) == 0, line)

	for _, m := range missing {
		fmt.Fprintf(w, "  付いていない: %s\n", m)
	}

	for _, e := range extra {
		fmt.Fprintf(w, "  宣言に無い: %s\n", e)
	}
}

// checkPlacement は、管理アカウントの資格情報 c で、ACTIVE の sandbox（account が空でなければ、その ID のアカウント）の親が parent の
// OU で、Root で有効な policy の種類と、parent・Root・sandbox に直接付く policy が宣言と一致することを確かめる。parent に付くのは、
// PolicyStaging なら試している policy と写し（3.7 手順1）、Sandbox なら最終の付け先に Sandbox を含む policy。Root には Root の付け、
// sandbox には立ち上げ中でないときのメンバーごとの付けが付く。崩れていれば errNG。
func checkPlacement(o options, c *client, w io.Writer, decl stagingDecl, parent, account string) error {
	types, err := readPolicyTypes(o.readFile, o.usecase)
	if err != nil {
		return err
	}

	kinds, err := readPolicyKinds(o.readFile, o.usecase)
	if err != nil {
		return err
	}

	staging := parent == stagingOU

	keys := decl.mirrored
	title := "sandbox の Sandbox への配置（通常の配置）"

	if staging {
		keys = slices.Concat(decl.staged, decl.mirrored)
		title = "sandbox の PolicyStaging への配置（3.7 手順1 の後）"
	}

	want, err := policiesFor(o, kinds, keys)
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

	r := newReport(w, title)
	r.check(found && sandbox.State == "ACTIVE", "組織に ACTIVE の "+name+" のアカウントが在る")

	if !found || sandbox.State != "ACTIVE" {
		return r.result()
	}

	// 試しの資格情報のアカウントと、管理アカウントで読んだ sandbox が同じであること（別の組織の同じ名前のアカウントの配置で通さない）。
	if account != "" {
		r.check(sandbox.ID == account, "管理アカウントの組織の "+name+" が、試しの資格情報のアカウントである")

		if sandbox.ID != account {
			return r.result()
		}
	}

	ou, err := resolveOU(c, []string{parent})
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

	r.check(len(parents.Parents) == 1 && parents.Parents[0].ID == ou, name+" の親が "+parent+" の OU である")

	root, err := readRoot(c)
	if err != nil {
		return err
	}

	var enabled []string

	for _, p := range root.PolicyTypes {
		if p.Status == "ENABLED" {
			enabled = append(enabled, p.Type)
		}
	}

	r.check(sameSet(enabled, types), fmt.Sprintf("Root で ENABLED の policy の種類が、宣言の %s（今: %s）", joinOrNone(types), joinOrNone(enabled)))

	attached, err := attachedTo(c, ou, types)
	if err != nil {
		return err
	}

	if staging {
		checkAttached(r, w, want, attached, stagingOU+" に直接付く policy（AWS の管理の policy を除く）が、宣言の "+strconv.Itoa(len(want))+
			" 個（試している "+strconv.Itoa(len(decl.staged))+" 個と、最終の付け先に Sandbox を含む "+strconv.Itoa(len(decl.mirrored))+" 個）と一致する")
	} else {
		checkAttached(r, w, want, attached, sandboxOU+" に直接付く policy（AWS の管理の policy を除く）が、最終の付け先に Sandbox を含む宣言の "+
			strconv.Itoa(len(want))+" 個と一致する")
	}

	// Root と sandbox に直接付く policy も、どちらの配置でも sandbox に効き、拒否の出どころを左右する。

	direct := []struct {
		target, line string
		keys         []string
	}{
		{root.ID, "Root に直接付く policy（AWS の管理の policy を除く）が、宣言の Root の付けと一致する", decl.root},
		{sandbox.ID, name + " に直接付く policy（AWS の管理の policy を除く）が、宣言のメンバーごとの付けと一致する", alwaysOn(stagingDecl{member: decl.member, bootstrapping: decl.bootstrapping})},
	}

	for _, t := range direct {
		want, err := policiesFor(o, kinds, t.keys)
		if err != nil {
			return err
		}

		got, err := attachedTo(c, t.target, types)
		if err != nil {
			return err
		}

		checkAttached(r, w, want, got, t.line)
	}

	return r.result()
}
