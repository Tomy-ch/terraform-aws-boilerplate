package main

import (
	"bytes"
	"encoding/json"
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

// stagingPlan は、staging-probe の閉じた一覧。PolicyStaging に付く SCP の文のそれぞれは、probes の試す要求と untestedSids の
// 試さない理由のちょうど一方を持ち、SCP でない policy は untestedPolicies に試さない理由を持つ（checkStagingCoverage）。
type stagingPlan struct {
	probes                         []stagingProbe
	untestedSids, untestedPolicies []stagingUntested
	// values と exceptions の照合規則は valueProblems を参照。
	values     []valueReason
	exceptions []exceptionReason
}

// stagingProbePlan は、staging-probe が使う一覧。
var stagingProbePlan = stagingPlan{
	probes: stagingProbes,
	untestedSids: []stagingUntested{
		{"DenyTrailKeyChange", "kms:ResourceAliases の条件に当たる alias の付いた鍵が要り、仮の鍵を作る要求は何かを変える。広げた後も実環境では確かめず、PLAN-ORG-12 と Unit Test の文の完全一致だけが見る（security-tooling/ADR-0201）"},
		{"DenyTrailAliasChange", "kms:DeleteAlias と kms:UpdateAlias は alias と鍵の両方の resource を要し、存在しない alias への要求は鍵の ARN を持たない。広げた後も実環境では確かめず、PLAN-ORG-12 と Unit Test の文の完全一致だけが見る（security-tooling/ADR-0201）"},
		{"DenyGuardDutyNotificationKeyChange", "kms:ResourceAliases の条件に当たる alias の付いた鍵が要り、仮の鍵を作る要求は何かを変える。広げた後も実環境では確かめず、PLAN-ORG-12 と Unit Test の文の完全一致だけが見る（security-tooling/ADR-0201）"},
		{"DenyGuardDutyNotificationAliasChange", "kms:DeleteAlias と kms:UpdateAlias は alias と鍵の両方の resource を要し、存在しない alias への要求は鍵の ARN を持たない。広げた後も実環境では確かめず、PLAN-ORG-12 と Unit Test の文の完全一致だけが見る（security-tooling/ADR-0201）"},
		{"DenyGuardDutyNotificationQueueChange", "守る queue はまだ無く、存在しない queue への要求が SCP の評価まで届くことを確かめていない。届かなければ、拒否でない応答を拒否の欠落と読み違える。文の形は PLAN-ORG-12 と Unit Test の文の完全一致が、sts:AssumeRoot の回復の Action を root のセッションに拒まないことは PLAN-ORG-04 が見る（security-tooling/ADR-0201）"},
	},
	exceptions: []exceptionReason{{
		sids: []string{
			"DenyGuardDutyChange", "DenyInspectorChange", "DenyMacieChange", "DenySecurityHubChange", "DenyConfigAggregatorChange",
			"DenyOrganizationTrailChange", "DenyTrailLogChange", "DenyTrailAlarmChange", "DenyTrailRoleChange", "DenyGuardDutyNotificationChange",
		},
		operator: "ArnNotLike", value: "arn:aws:iam::${account:security}:role/" + projectMark + "-security-ci-apply",
		reason: "例外の主体（security の CI の apply の role。security-tooling/ADR-0201 決定2）の資格情報では打たないので、その主体が拒まれないことは試さない",
	}},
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

	project                        string
	breakGlassPath, breakGlassRole string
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

	return stagingDecl{
		staged: staged, mirrored: mirrored, statements: statements, sids: sids, project: project,
		breakGlassPath: roles["break_glass_path"], breakGlassRole: roles["break_glass_role_name"],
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
}

func (n stagingNames) arn(service, region, resource string) string {
	return "arn:" + n.partition + ":" + service + ":" + region + ":" + n.account + ":" + resource
}

// probeName は、試しの要求が名指す、存在しないはずの名前。
func (n stagingNames) probeName() string {
	return n.project + stagingSuffix
}

// probeContext は、試しの要求を打つ主体（sandbox のアカウントの break-glass の role）。
func (n stagingNames) probeContext() probeContext {
	return probeContext{principal: "arn:" + n.partition + ":iam::" + n.account + ":role" + n.decl.breakGlassPath + n.decl.breakGlassRole, account: n.account}
}

// detectionName は、trail の CloudWatch Logs への配送の構成物の名前の形をした、存在しないはずの名前。
func (n stagingNames) detectionName() string {
	return n.decl.detectionPrefix + stagingSuffix
}

// notificationName は、GuardDuty の通知の構成物の名前の形をした、存在しないはずの名前。
func (n stagingNames) notificationName() string {
	return n.decl.guardDutyNotification + stagingSuffix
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
	// action は、要求が当たる IAM の Action。operation は、aws の応答の operation の名前。
	action, operation string
	resource          func(n stagingNames) string
	args              func(n stagingNames) []string
	// pre は、要求が何も変えないことの前提を読む。空でない文字列は、試さない理由。
	pre func(c *client, n stagingNames) (string, error)
}

// deleteRolePolicyProbe は、role の、存在しない inline policy の削除。role が在って同じ名前の inline policy を持てば試さない。
func deleteRolePolicyProbe(policy, sid string, role func(n stagingNames) string) stagingProbe {
	return stagingProbe{
		policy: policy, sid: sid, action: "iam:DeleteRolePolicy", operation: "DeleteRolePolicy",
		resource: func(n stagingNames) string { return n.arn("iam", "", "role/"+role(n)) },
		args: func(n stagingNames) []string {
			return []string{"iam", "delete-role-policy", "--role-name", role(n), "--policy-name", n.probeName()}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			var resp struct {
				PolicyNames *[]string `json:"PolicyNames"`
			}

			// role が無いことは、失敗の error code と操作の名前がちょうど NoSuchEntity と ListRolePolicies のときだけ読む。
			err := c.read(&resp, "iam", "list-role-policies", "--role-name", role(n))

			switch {
			case err == nil:
			case failedWithCode(err, noSuchEntity, "ListRolePolicies"):
				return "", nil
			default:
				return "", err
			}

			// 一覧の欄の無い応答は、無いと確かめられないので持つとして扱う。
			if resp.PolicyNames == nil || slices.Contains(*resp.PolicyNames, n.probeName()) {
				return "role " + role(n) + " が inline policy " + n.probeName() + " を持つ", nil
			}

			return "", nil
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

// stagingProbes は、stagingProbePlan の試す要求。
var stagingProbes = []stagingProbe{
	// 前提の読み取りは、一覧の欄の無い応答を、無いと確かめられないので在るとして扱う。
	// 試しの間は写しの deny-guardduty-stop（DeleteDetector・UpdateDetector など）も付くので、それが拒まない Action で試す。
	{
		policy: "deny-detection-stop", sid: "DenyGuardDutyChange", action: "guardduty:UpdateFilter", operation: "UpdateFilter",
		resource: func(n stagingNames) string {
			return n.arn("guardduty", n.region, "detector/"+stagingDetectorID+"/filter/"+n.probeName())
		},
		args: func(n stagingNames) []string {
			return []string{"guardduty", "update-filter", "--detector-id", stagingDetectorID, "--filter-name", n.probeName()}
		},
		pre: func(c *client, _ stagingNames) (string, error) {
			var resp struct {
				DetectorIDs *[]string `json:"DetectorIds"`
			}

			if err := c.read(&resp, "guardduty", "list-detectors"); err != nil {
				return "", err
			}

			if resp.DetectorIDs == nil || slices.Contains(*resp.DetectorIDs, stagingDetectorID) {
				return "detector " + stagingDetectorID + " が在る", nil
			}

			return "", nil
		},
	},
	{
		policy: "deny-detection-stop", sid: "DenyInspectorChange", action: "inspector2:UpdateFilter", operation: "UpdateFilter",
		resource: inspectorFilterARN,
		args: func(n stagingNames) []string {
			return []string{"inspector2", "update-filter", "--filter-arn", inspectorFilterARN(n)}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			var resp struct {
				Filters *[]struct{} `json:"filters"`
			}

			if err := c.read(&resp, "inspector2", "list-filters", "--arns", inspectorFilterARN(n)); err != nil {
				return "", err
			}

			if resp.Filters == nil || len(*resp.Filters) > 0 {
				return "Inspector の filter " + n.probeName() + " が在る", nil
			}

			return "", nil
		},
	},
	{
		policy: "deny-detection-stop", sid: "DenyMacieChange", action: "macie2:UpdateFindingsFilter", operation: "UpdateFindingsFilter",
		resource: func(n stagingNames) string {
			return n.arn("macie2", n.region, "findings-filter/"+stagingFindingsFilterID)
		},
		args: func(stagingNames) []string {
			return []string{"macie2", "update-findings-filter", "--id", stagingFindingsFilterID}
		},
		pre: findingsFilterPre,
	},
	{
		policy: "deny-detection-stop", sid: "DenySecurityHubChange", action: "securityhub:DeleteFindingAggregator", operation: "DeleteFindingAggregator",
		resource: findingAggregatorARN,
		args: func(n stagingNames) []string {
			return []string{"securityhub", "delete-finding-aggregator", "--finding-aggregator-arn", findingAggregatorARN(n)}
		},
		pre: findingAggregatorPre,
	},
	absentProbe(stagingProbe{
		policy: "deny-detection-stop", sid: "DenyConfigAggregatorChange", action: "config:DeleteConfigurationAggregator", operation: "DeleteConfigurationAggregator",
		resource: func(n stagingNames) string { return n.arn("config", n.region, "config-aggregator/"+n.probeName()) },
		args: func(n stagingNames) []string {
			return []string{configCLI, "delete-configuration-aggregator", "--configuration-aggregator-name", n.probeName()}
		},
	}, "NoSuchConfigurationAggregatorException", "DescribeConfigurationAggregators", func(n stagingNames) []string {
		return []string{configCLI, "describe-configuration-aggregators", "--configuration-aggregator-names", n.probeName()}
	}, func(n stagingNames) string { return "Config の集約 " + n.probeName() }),
	trailProbe("DenyOrganizationTrailStop", "cloudtrail:StopLogging", "StopLogging", "stop-logging"),
	trailProbe("DenyOrganizationTrailChange", "cloudtrail:UpdateTrail", "UpdateTrail", "update-trail", "--include-global-service-events"),
	{
		policy: "deny-detection-stop", sid: "DenyTrailLogChange", action: "logs:DeleteRetentionPolicy", operation: "DeleteRetentionPolicy",
		resource: func(n stagingNames) string { return n.arn("logs", n.region, "log-group:"+n.detectionName()) },
		args: func(n stagingNames) []string {
			return []string{"logs", "delete-retention-policy", "--log-group-name", n.detectionName()}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			var resp struct {
				LogGroups *[]struct {
					Name string `json:"logGroupName"`
				} `json:"logGroups"`
			}

			if err := c.read(&resp, "logs", "describe-log-groups", "--log-group-name-prefix", n.detectionName()); err != nil {
				return "", err
			}

			if resp.LogGroups == nil {
				return "Log Group " + n.detectionName() + " が在る", nil
			}

			for _, g := range *resp.LogGroups {
				if g.Name == n.detectionName() {
					return "Log Group " + n.detectionName() + " が在る", nil
				}
			}

			return "", nil
		},
	},
	alarmProbe("DenyTrailAlarmChange", func(n stagingNames) string { return n.detectionName() }),
	deleteRolePolicyProbe("deny-detection-stop", "DenyTrailRoleChange", func(n stagingNames) string { return n.detectionName() }),
	deleteRolePolicyProbe("deny-detection-stop", "DenyTrailRoleChange", func(n stagingNames) string { return n.configRoleName() }),
	alarmProbe("DenyGuardDutyNotificationChange", func(n stagingNames) string { return n.notificationName() }),
	ruleProbe(func(n stagingNames) string { return n.decl.guardDutyNotification }),
	ruleProbe(func(n stagingNames) string { return n.notificationName() }),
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

// checkStagingCoverage は、試しの一覧が宣言と合うかを確かめる。PolicyStaging に付く SCP の文のそれぞれが試すか試さない
// 理由を持つこと、試す要求の Sid と Action と名前が宣言の文に当たること、試す文の値が試しの要求か理由で覆われること
// （valueProblems）、試さない理由がどれも宣言の文か policy を名指すこと。合わなければ errDeclShape。合っていて試す要求が0件なら errNothingStaged。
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
		case !s.covers(p.action):
			problems = append(problems, "試す文 "+p.sid+" の Action に "+p.action+" が当たらない")
		case !s.appliesTo(p.resource(n), n.probeContext()):
			problems = append(problems, "試す文 "+p.sid+" の Resource に、試しの要求の名前が当たらない（"+p.action+"）")
		}

		probed[p.sid] = true
	}

	var scope []string

	claims := make([]valueClaim, 0, len(plan.probes))
	for _, p := range plan.probes {
		claims = append(claims, valueClaim{sid: p.sid, label: p.action + "（" + p.resource(n) + "）", resource: p.resource(n)})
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

			if !skip {
				scope = append(scope, sid)
			}
		}
	}

	problems = append(problems, valueProblems(d.statements, scope, claims, plan.values, plan.exceptions, n.probeContext(), d.project)...)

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

	home, err := envProviderRegion(o, orgRootEnv)
	if err != nil {
		return err
	}

	// 試す要求が在るときは、role が違えばアカウントを読まない。試す要求が無いときは、前提の行をすべて出すので読む。
	s, err := readSandboxSession(c, o.project, decl.breakGlassRole, home, nothing != nil)
	if err != nil {
		return err
	}

	if nothing != nil {
		return reportNothingStaged(w, profile, decl, plan, s)
	}

	if err := s.require(profile, decl.breakGlassRole); err != nil {
		return err
	}

	fmt.Fprintf(w, "# 試す先: profile %s、region %s、role %s、アカウント %s\n", profile, c.region, decl.breakGlassRole, s.want)

	return nil
}

// sandboxSession は、資格情報が role の名前の break-glass のセッションか（role）、そのアカウントが ACTIVE の want か
// （account）、そのアカウントの ID が、管理アカウントが共有する parameter の sandbox の ID か（id）。accountErr と idErr は、
// それぞれを読めなかった失敗で、そのとき account・id は false。
type sandboxSession struct {
	role, account, id bool
	want              string
	accountErr, idErr error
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

// reportNothingStaged は、試す要求が無いときの staging-probe の出力: 前提の行と試さないものを出し、errNothingStaged を返す。
// 前提が成り立たなければ、そのことを errNothingStaged に添える。どちらも errPrecondition を含めず 2 で終える。アカウントの
// 情報か ID を読めなければ、その行を ❌ にし、読み取りの失敗をそのまま返す。
func reportNothingStaged(w io.Writer, profile string, decl stagingDecl, plan stagingPlan, s sandboxSession) error {
	r := newReport(w, "sandbox の break-glass の role のセッション（3.7 手順2 の前提）")
	r.check(s.role, "profile "+profile+" の資格情報が break-glass の role "+decl.breakGlassRole+" のセッションである")
	r.check(s.account, unreadable("profile "+profile+" のアカウントが ACTIVE の "+s.want+" である", s.accountErr))
	r.check(s.id, unreadable("profile "+profile+" のアカウントが、共有の parameter の "+stagingEnv+" のアカウントである", s.idErr))

	printUntested(w, decl, plan)

	if s.accountErr != nil {
		return s.accountErr
	}

	if s.idErr != nil {
		return s.idErr
	}

	if r.result() != nil {
		return xerrors.Wrap(errNothingStaged, "sandbox の break-glass の role のセッションの前提が成り立ちません")
	}

	return errNothingStaged
}

// unreadable は、行の文に、読めなかった失敗を添える。err が nil ならそのまま。
func unreadable(line string, err error) string {
	if err == nil {
		return line
	}

	return line + "（読めない: " + err.Error() + "）"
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

	n := stagingNames{partition: caller.partition, account: caller.account, region: c.region, project: o.project, decl: decl}

	if err := checkStagingCoverage(decl, plan, n); err != nil {
		return err
	}

	fmt.Fprintf(t.out, "PolicyStaging の SCP の文が拒むべき要求を %d 件打ちます。どれも、拒まれなければ何も変えない要求です\n", len(plan.probes))

	for _, p := range plan.probes {
		fmt.Fprintf(t.out, "  %s\n", probeLabel(p, n))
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

// probeLabel は、試しの要求の行の見出し。
func probeLabel(p stagingProbe, n stagingNames) string {
	return p.policy + " / " + p.sid + ": aws " + op(p.args(n)) + " " + resourceName(p.resource(n), n.account)
}

// resourceName は、ARN の最後の / か : の後ろ（資源の名前か ID）。同じ文・同じ操作の要求を見分けるために出す。名前に account の
// ID が含まれれば伏せる。
func resourceName(arn, account string) string {
	name := arn[strings.LastIndexAny(arn, "/:")+1:]
	if account == "" {
		return name
	}

	return strings.ReplaceAll(name, account, "<account>")
}

func runStagingProbe(c *client, r *report, p stagingProbe, n stagingNames) error {
	label := probeLabel(p, n)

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
// PolicyStaging に直接付く、組織で有効にした型の policy（AWS の管理の policy を除く）が宣言の一覧とちょうど一致することを確かめる。
// 数える型は宣言の enabled_policy_types で、Root で ENABLED の型と一致することも見る。
func checkStagingPlacement(o options, c *client, w io.Writer) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	types, err := readPolicyTypes(o.readFile, o.usecase)
	if err != nil {
		return err
	}

	kinds, err := readPolicyKinds(o.readFile, o.usecase)
	if err != nil {
		return err
	}

	want := make([]string, 0, len(decl.staged)+len(decl.mirrored))
	for _, k := range slices.Concat(decl.staged, decl.mirrored) {
		kind, ok := kinds[k]
		if !ok {
			return xerrors.Wrap(errDeclShape, "locals の policies から、PolicyStaging に付く "+k+" の種類を読めません")
		}

		want = append(want, kind+"/"+o.project+"-"+k)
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

	var attached []string

	for _, kind := range types {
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
				attached = append(attached, kind+"/"+p.Name)
			}
		}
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
