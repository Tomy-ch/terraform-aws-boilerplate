package main

import (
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

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// organization-baseline の手順書 3.7（policy を広げる前に PolicyStaging で試す）の入口。
const (
	policiesFile = "internal/organization/policies.tf"
	stagingOU    = "PolicyStaging"
	stagingEnv   = "sandbox"
	// stagingProdEnv は、DenyProdResources の試しの要求が名指す resource を持つ、Prod の OU のアカウントの env。
	stagingProdEnv = "prd"
	// accountIDsParameter は、メンバーアカウントの ID の parameter の名前の、project の後ろ（organization-baseline の
	// internal/account-ids）。
	accountIDsParameter = "/organization-baseline/account-ids"
	// stagingSuffix は、試しの要求が名指す、存在しないはずの名前の末尾。
	stagingSuffix = "-staging-probe"
	// stagingDetectorID と stagingDeliveryID は、試しの要求が名指す、存在しないはずの GuardDuty の detector と
	// CloudWatch Logs の delivery の ID。
	stagingDetectorID = "00000000000000000000000000000000"
	stagingDeliveryID = "0000000000000000"
	// configCLI は、Config の aws CLI のサービス名。IAM の Action の接頭辞（config:）とは綴りが違う。
	configCLI = "configservice"
)

// stagingDenyCodes は、拒否として受ける error code。IAM の Query API は AccessDenied、JSON の API は
// AccessDeniedException を返す。
var stagingDenyCodes = []string{"AccessDenied", "AccessDeniedException"}

type stagingUntested struct {
	name, reason string
}

func untested(list []stagingUntested, name string) bool {
	return slices.ContainsFunc(list, func(u stagingUntested) bool { return u.name == name })
}

// stagingUntestedSids は、PolicyStaging に付く SCP の文のうち、staging-probe が試さないものと、その理由。
var stagingUntestedSids = []stagingUntested{
	{"DenyStateWriteExceptCi", "例外が break-glass の role を含み、試しの主体では拒否を見られない（広げるのは立ち上げの後。organization-baseline/ADR-0101 決定10）"},
	{"DenyRootUser", "aws:AssumedRoot を持たない root のセッションが要り、メンバーは root の資格情報を持たない"},
	{"DenyVaultLogResourcePolicyChange", "aws:PrincipalAccount を log-archive のアカウントに限るので、sandbox では当たらない（audit-evidence/ADR-0105）"},
	{"DenyVaultReplicationRolePass", "iam:PassRole を単独で起こす要求が無く、渡す要求は Bucket の文にも当たって、どちらが拒んだかを分けられない"},
	{"DenyVaultBucketChange", "保管庫の名前の仮の Bucket が在って初めて当たり、試しは仮の resource を作らない。Security へ広げた後に log-archive で setup-audit-evidence-writer-check の配信と複製の alarm の行で確かめる（organization-baseline/ADR-0101 決定11）"},
	{"DenyVaultInventoryChange", "保管庫の名前の仮の Bucket が在って初めて当たり、試しは仮の resource を作らない。Security へ広げた後に log-archive で setup-audit-evidence-writer-check の配信と複製の alarm の行で確かめる（organization-baseline/ADR-0101 決定11）"},
	{"DenyVaultKeyChange", "PolicyStaging の中では alias を付けられず、保管庫の名前の仮の鍵を用意できない。Security へ広げた後に log-archive で setup-audit-evidence-writer-check の配信と複製の alarm の行で確かめる（organization-baseline/ADR-0101 決定11）"},
	{"DenyVaultAliasChange", "PolicyStaging の中では alias を付けられず、保管庫の名前の仮の鍵を用意できない。Security へ広げた後に log-archive で setup-audit-evidence-writer-check の配信と複製の alarm の行で確かめる（organization-baseline/ADR-0101 決定11）"},
}

// stagingUntestedPolicies は、PolicyStaging に付く SCP でない policy と、staging-probe が試さない理由。
var stagingUntestedPolicies = []stagingUntested{
	{"ec2-defaults", "付ける前に account status report で影響を見る（organization-baseline/ADR-0101 決定7）"},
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

	breakGlassPath, breakGlassRole       string
	bootstrapReadPath, bootstrapReadRole string
	vaultPrefix                          string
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

	locals, ctx, err := evalLocals(policies, []string{"break_glass_role_arn_pattern", "stacksets_exec_role_arn_pattern", "bootstrap_read_role_arn_pattern", "vault_prefix"}, vars)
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
		breakGlassPath: roles["break_glass_path"], breakGlassRole: roles["break_glass_role_name"],
		bootstrapReadPath: roles["bootstrap_read_path"], bootstrapReadRole: roles["bootstrap_read_role_name"],
		vaultPrefix: locals["vault_prefix"],
	}, nil
}

// readStagedPolicies は、locals の attachments の、key が "<policy>/policy-staging" の for 式の policy の一覧。
// その for 式がただ1つ、attachments の式そのものか merge の引数の直下に在り、一覧が空でなければ返す。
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

	v, d := found[0].CollExpr.Value(nil)
	if d.HasErrors() {
		return nil, xerrors.Wrap(errDeclShape, "PolicyStaging へ付ける policy の一覧が、文字列の literal の並びではありません")
	}

	staged, err := stringList(v)
	if err != nil || len(staged) == 0 {
		return nil, xerrors.Wrap(errDeclShape, "PolicyStaging へ付ける policy の一覧が、空でない文字列の literal の並びではありません")
	}

	return staged, nil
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
	partition, account, region, project string
	// prodAccount は、Prod の OU に在る prd のアカウントの ID。prodUnread は、それを読めなかった理由。
	prodAccount, prodUnread string
	decl                    stagingDecl
}

func (n stagingNames) arn(service, region, resource string) string {
	return "arn:" + n.partition + ":" + service + ":" + region + ":" + n.account + ":" + resource
}

// probeName は、試しの要求が名指す、存在しないはずの名前。
func (n stagingNames) probeName() string {
	return n.project + stagingSuffix
}

func (n stagingNames) vaultName() string {
	return n.decl.vaultPrefix + stagingSuffix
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

// prodFunctionARN は、prd のアカウントの、存在しないはずの Lambda の関数の ARN。
func prodFunctionARN(n stagingNames) string {
	return "arn:" + n.partition + ":lambda:" + n.region + ":" + n.prodAccount + ":function:" + n.probeName()
}

func roleARN(n stagingNames, rolePath, role string) string {
	return n.arn("iam", "", "role"+rolePath+role)
}

// deleteRolePolicyProbe は、role の、存在しない inline policy の削除。role が在って同じ名前の inline policy を持てば試さない。
func deleteRolePolicyProbe(policy, sid string, role func(n stagingNames) (string, string)) stagingProbe {
	return stagingProbe{
		policy: policy, sid: sid, action: "iam:DeleteRolePolicy", operation: "DeleteRolePolicy",
		resource: func(n stagingNames) string {
			p, r := role(n)

			return roleARN(n, p, r)
		},
		args: func(n stagingNames) []string {
			_, r := role(n)

			return []string{"iam", "delete-role-policy", "--role-name", r, "--policy-name", n.probeName()}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			_, r := role(n)

			var resp struct {
				PolicyNames []string `json:"PolicyNames"`
			}

			found, err := c.readOptional(noSuchEntity, &resp, "iam", "list-role-policies", "--role-name", r)
			if err != nil || !found {
				return "", err
			}

			if slices.Contains(resp.PolicyNames, n.probeName()) {
				return "role " + r + " が inline policy " + n.probeName() + " を持つ", nil
			}

			return "", nil
		},
	}
}

// absentProbe は、pre が対象の無いことを読んでから打つ要求。
func absentProbe(policy, sid, action, operation string, resource func(n stagingNames) string, args func(n stagingNames) []string,
	exists func(c *client, n stagingNames) (bool, error), what string) stagingProbe {
	return stagingProbe{
		policy: policy, sid: sid, action: action, operation: operation, resource: resource, args: args,
		pre: func(c *client, n stagingNames) (string, error) {
			found, err := exists(c, n)
			if err != nil || !found {
				return "", err
			}

			return what + " が在る", nil
		},
	}
}

func stagingExists(args ...string) func(c *client, n stagingNames) (bool, error) {
	return func(c *client, _ stagingNames) (bool, error) {
		return c.readOptional("ResourceNotFoundException", &struct{}{}, args...)
	}
}

// stagingProbes は、staging-probe が試す要求の閉じた一覧。PolicyStaging の SCP の文のうち、stagingUntestedSids に無いものを
// 1つずつ試す。
var stagingProbes = []stagingProbe{
	deleteRolePolicyProbe("protect-governance-roles", "DenyBreakGlassRoleChange", func(n stagingNames) (string, string) {
		return n.decl.breakGlassPath, n.decl.breakGlassRole
	}),
	deleteRolePolicyProbe("protect-governance-roles", "DenyStackSetsExecutionRoleChange", func(stagingNames) (string, string) {
		return "/", "stacksets-exec" + stagingSuffix
	}),
	deleteRolePolicyProbe("protect-governance-roles", "DenyBootstrapReadRoleChange", func(n stagingNames) (string, string) {
		return n.decl.bootstrapReadPath, n.decl.bootstrapReadRole
	}),
	deleteRolePolicyProbe("protect-log-vault", "DenyVaultRoleChange", func(n stagingNames) (string, string) {
		return "/", n.vaultName()
	}),
	{
		policy: "deny-iam-user", sid: "DenyIamUserCredentials", action: "iam:CreateAccessKey", operation: "CreateAccessKey",
		resource: func(n stagingNames) string { return n.arn("iam", "", "user/"+n.probeName()) },
		args: func(n stagingNames) []string {
			return []string{"iam", "create-access-key", "--user-name", n.probeName()}
		},
		// user が在れば、拒まれなかったときにアクセスキーができる。
		pre: func(c *client, n stagingNames) (string, error) {
			found, err := c.readOptional(noSuchEntity, &struct{}{}, "iam", "get-user", "--user-name", n.probeName())
			if err != nil || !found {
				return "", err
			}

			return "IAM user " + n.probeName() + " が在る", nil
		},
	},
	{
		policy: "deny-guardduty-stop", sid: "DenyGuardDutyStop", action: "guardduty:DeleteDetector", operation: "DeleteDetector",
		resource: func(n stagingNames) string { return n.arn("guardduty", n.region, "detector/"+stagingDetectorID) },
		args: func(stagingNames) []string {
			return []string{"guardduty", "delete-detector", "--detector-id", stagingDetectorID}
		},
		pre: func(c *client, _ stagingNames) (string, error) {
			var resp struct {
				DetectorIDs []string `json:"DetectorIds"`
			}

			if err := c.read(&resp, "guardduty", "list-detectors"); err != nil {
				return "", err
			}

			if slices.Contains(resp.DetectorIDs, stagingDetectorID) {
				return "detector " + stagingDetectorID + " が在る", nil
			}

			return "", nil
		},
	},
	{
		// EC2 の拒否（UnauthorizedOperation）は policy の種類を載せないので、同じ文の Config の Action で試す。
		policy: "deny-baseline-stop", sid: "DenyBaselineStop", action: "config:StopConfigurationRecorder", operation: "StopConfigurationRecorder",
		resource: func(n stagingNames) string { return n.arn("config", n.region, "config-recorder/"+n.probeName()) },
		args: func(n stagingNames) []string {
			return []string{configCLI, "stop-configuration-recorder", "--configuration-recorder-name", n.probeName()}
		},
		// 名前を指定した describe は、recorder が無ければ NoSuchConfigurationRecorderException で失敗する。空の一覧の
		// 応答は、無いと確かめられないので在るとして扱う。
		pre: func(c *client, n stagingNames) (string, error) {
			found, err := c.readOptional("NoSuchConfigurationRecorderException", &struct{}{},
				configCLI, "describe-configuration-recorders", "--configuration-recorder-names", n.probeName())
			if err != nil || !found {
				return "", err
			}

			return "Config の recorder " + n.probeName() + " が在る", nil
		},
	},
	{
		// 既定で有効の region を有効にする要求は、拒まれなくても何も変えない。
		policy: "deny-enable-region", sid: "DenyEnableRegion", action: "account:EnableRegion", operation: "EnableRegion",
		resource: func(n stagingNames) string { return n.arn("account", "", "account") },
		args:     func(n stagingNames) []string { return []string{"account", "enable-region", "--region-name", n.region} },
		pre: func(c *client, n stagingNames) (string, error) {
			var resp struct {
				Status string `json:"RegionOptStatus"`
			}

			if err := c.read(&resp, "account", "get-region-opt-status", "--region-name", n.region); err != nil {
				return "", err
			}

			if resp.Status != "ENABLED_BY_DEFAULT" {
				return "region " + n.region + " が既定で有効の region ではない（" + resp.Status + "）", nil
			}

			return "", nil
		},
	},
	{
		policy: "protect-log-vault", sid: "DenyVaultLogChange", action: "logs:DeleteRetentionPolicy", operation: "DeleteRetentionPolicy",
		resource: func(n stagingNames) string { return n.arn("logs", n.region, "log-group:"+n.vaultName()) },
		args: func(n stagingNames) []string {
			return []string{"logs", "delete-retention-policy", "--log-group-name", n.vaultName()}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			var resp struct {
				LogGroups []struct {
					Name string `json:"logGroupName"`
				} `json:"logGroups"`
			}

			if err := c.read(&resp, "logs", "describe-log-groups", "--log-group-name-prefix", n.vaultName()); err != nil {
				return "", err
			}

			for _, g := range resp.LogGroups {
				if g.Name == n.vaultName() {
					return "Log Group " + n.vaultName() + " が在る", nil
				}
			}

			return "", nil
		},
	},
	absentProbe("protect-log-vault", "DenyVaultLogChange", "logs:DeleteDeliverySource", "DeleteDeliverySource",
		func(n stagingNames) string { return n.arn("logs", n.region, "delivery-source:"+n.vaultName()) },
		func(n stagingNames) []string {
			return []string{"logs", "delete-delivery-source", "--name", n.vaultName()}
		},
		func(c *client, n stagingNames) (bool, error) {
			return stagingExists("logs", "get-delivery-source", "--name", n.vaultName())(c, n)
		}, "delivery source"),
	absentProbe("protect-log-vault", "DenyVaultLogChange", "logs:DeleteDeliveryDestination", "DeleteDeliveryDestination",
		func(n stagingNames) string { return n.arn("logs", n.region, "delivery-destination:"+n.vaultName()) },
		func(n stagingNames) []string {
			return []string{"logs", "delete-delivery-destination", "--name", n.vaultName()}
		},
		func(c *client, n stagingNames) (bool, error) {
			return stagingExists("logs", "get-delivery-destination", "--name", n.vaultName())(c, n)
		}, "delivery destination"),
	absentProbe("protect-log-vault", "DenyVaultLogChange", "logs:DeleteDelivery", "DeleteDelivery",
		func(n stagingNames) string { return n.arn("logs", n.region, "delivery:"+stagingDeliveryID) },
		func(stagingNames) []string { return []string{"logs", "delete-delivery", "--id", stagingDeliveryID} },
		stagingExists("logs", "get-delivery", "--id", stagingDeliveryID), "delivery "+stagingDeliveryID),
	{
		policy: "protect-log-vault", sid: "DenyVaultAlarmChange", action: "cloudwatch:DeleteAlarms", operation: "DeleteAlarms",
		resource: func(n stagingNames) string { return n.arn("cloudwatch", n.region, "alarm:"+n.vaultName()) },
		args: func(n stagingNames) []string {
			return []string{"cloudwatch", "delete-alarms", "--alarm-names", n.vaultName()}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			var resp struct {
				Metric    []struct{} `json:"MetricAlarms"`
				Composite []struct{} `json:"CompositeAlarms"`
			}

			if err := c.read(&resp, "cloudwatch", "describe-alarms", "--alarm-names", n.vaultName(), "--alarm-types", "MetricAlarm", "CompositeAlarm"); err != nil {
				return "", err
			}

			if len(resp.Metric)+len(resp.Composite) > 0 {
				return "alarm " + n.vaultName() + " が在る", nil
			}

			return "", nil
		},
	},
	{
		// Prod のアカウントに在るのは S3・KMS・IAM と role の引き受けで、S3・KMS と role の引き受けは Prod に付く RCP も拒み、
		// 応答はどちらか一方の種類しか載せない。RCP に当たらない Lambda の、存在しない関数の読み取りで試す。
		policy: "data-perimeter-prod-resources", sid: "DenyProdResources", action: "lambda:GetFunction", operation: "GetFunction",
		resource: prodFunctionARN,
		args: func(n stagingNames) []string {
			return []string{"lambda", "get-function", "--function-name", prodFunctionARN(n)}
		},
		// 読み取りなので、拒まれなくても何も変えない。前提は prd のアカウントの ID を読めたことだけ。
		pre: func(_ *client, n stagingNames) (string, error) {
			if n.prodUnread != "" {
				return "prd のアカウントの ID を読めない: " + n.prodUnread, nil
			}

			return "", nil
		},
	},
}

// stagingProbeWrites は、stagingProbes の書き込みの要求の操作（"<service> <operation>"）の重複の無い一覧。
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
// 名指すこと。合わなければ errDeclShape。
func checkStagingCoverage(d stagingDecl, probes []stagingProbe, n stagingNames) error {
	if len(probes) == 0 {
		return xerrors.Wrap(errDeclShape, "試す要求がありません")
	}

	var problems []string

	probed := map[string]bool{}

	for _, p := range probes {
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

		skipped := untested(stagingUntestedPolicies, policy)

		switch {
		case isSCP && skipped:
			problems = append(problems, policy+" は SCP なので、試さない policy の一覧に置けない")
		case !isSCP && !skipped:
			problems = append(problems, policy+" は SCP でも、試さない理由を持つ policy でもない")
		}

		for _, sid := range sids {
			skip := untested(stagingUntestedSids, sid)
			if probed[sid] == skip {
				problems = append(problems, policy+" の文 "+sid+" が、試す要求と試さない理由のちょうど一方を持たない")
			}
		}
	}

	for _, u := range stagingUntestedSids {
		if s, ok := d.statements[u.name]; !ok || !slices.Contains(d.staged, s.policy) {
			problems = append(problems, "試さない文 "+u.name+" が PolicyStaging に付く SCP に無い")
		}
	}

	for _, u := range stagingUntestedPolicies {
		if !slices.Contains(d.staged, u.name) {
			problems = append(problems, "試さない policy "+u.name+" が PolicyStaging に付かない")
		}
	}

	if len(problems) > 0 {
		return xerrors.Wrap(errDeclShape, "3.7 の試しの一覧が organization-baseline の宣言と合いません: "+strings.Join(problems, "、"))
	}

	return nil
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
// 書き込む先を出す。sandbox でなければ、試しの要求を1つも打たずに止める。
func requireSandboxBreakGlass(o options, c *client, profile string, w io.Writer) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	var caller struct {
		Arn string `json:"Arn"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	m := assumedRoleARN.FindStringSubmatch(caller.Arn)
	if m == nil || m[1] != decl.breakGlassRole {
		return xerrors.Wrap(errPrecondition, "profile "+profile+" の資格情報は break-glass の role "+decl.breakGlassRole+" のセッションではありません")
	}

	var account struct {
		Name  string `json:"AccountName"`
		State string `json:"AccountState"`
	}

	if err := c.read(&account, "account", "get-account-information"); err != nil {
		return quietAWS("account get-account-information", err)
	}

	want := accountName(o.project, stagingEnv)
	if account.Name != want || account.State != "ACTIVE" {
		return xerrors.Wrap(errPrecondition, "profile "+profile+" のアカウントは ACTIVE の "+want+" ではありません")
	}

	fmt.Fprintf(w, "# 書き込む先: profile %s、region %s、role %s、アカウント %s\n", profile, c.region, decl.breakGlassRole, want)

	return nil
}

// probeStagingPolicies は、3.7 手順2: PolicyStaging に移した sandbox で、PolicyStaging の SCP の文が拒むべき要求を1つずつ
// 打ち、拒まれたかを出す。要求はどれも、拒まれなかったときに何も変えない形にし、その前提を読めない要求は打たない。
func probeStagingPolicies(o options, c *client, t *terminal) error {
	decl, err := readStagingDecl(o.readFile, o.usecase, o.project)
	if err != nil {
		return err
	}

	caller, err := readCaller(c)
	if err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	n := stagingNames{partition: caller.partition, account: caller.account, region: c.region, project: o.project, decl: decl}

	if err := checkStagingCoverage(decl, stagingProbes, n); err != nil {
		return err
	}

	// 読めなければ、prd の resource を名指す要求だけを打たずに ❌ とし、ほかの要求は打つ。
	n.prodAccount, err = readProdAccount(c, caller.partition, o.project)
	if xerrors.Is(err, errAWSFailed) || xerrors.Is(err, errAWSResponse) {
		n.prodUnread = err.Error()
	} else if err != nil {
		return err
	}

	fmt.Fprintf(t.out, "PolicyStaging の SCP の文が拒むべき要求を %d 件打ちます。どれも、拒まれなければ何も変えない要求です（存在しない名前への削除と停止、"+
		"存在しない user へのアクセスキーの作成、既定で有効の region の有効化、読み取り）\n", len(stagingProbes))

	for _, p := range stagingProbes {
		fmt.Fprintf(t.out, "  %s / %s: aws %s\n", p.policy, p.sid, op(p.args(n)))
	}

	if err := t.confirm(o.project); err != nil {
		return err
	}

	r := newReport(t.out, "PolicyStaging の SCP の試し（3.7 手順2）")

	for _, p := range stagingProbes {
		if err := runStagingProbe(c, r, p, n); err != nil {
			return err
		}
	}

	fmt.Fprintln(t.out, "# 試さないもの")

	for _, u := range stagingUntestedSids {
		fmt.Fprintf(t.out, "  %s / %s: %s\n", decl.statements[u.name].policy, u.name, u.reason)
	}

	for _, u := range stagingUntestedPolicies {
		fmt.Fprintf(t.out, "  %s: %s\n", u.name, u.reason)
	}

	return r.result()
}

// readProdAccount は、管理アカウントが RAM で組織へ共有する、メンバーアカウントの ID の parameter から、prd のアカウントの
// ID を読む（organization-baseline の internal/account-ids）。
func readProdAccount(c *client, partition, project string) (string, error) {
	var org struct {
		Organization struct {
			MasterAccountID string `json:"MasterAccountId"`
		} `json:"Organization"`
	}

	if err := c.read(&org, "organizations", "describe-organization"); err != nil {
		return "", quietAWS("organizations describe-organization", err)
	}

	if !accountID.MatchString(org.Organization.MasterAccountID) {
		return "", xerrors.Wrap(errAWSResponse, "organizations describe-organization: 管理アカウントの ID を読めません")
	}

	name := "arn:" + partition + ":ssm:" + c.region + ":" + org.Organization.MasterAccountID + ":parameter/" + project + accountIDsParameter

	var param struct {
		Parameter struct {
			Value string `json:"Value"`
		} `json:"Parameter"`
	}

	if err := c.read(&param, "ssm", "get-parameter", "--name", name); err != nil {
		return "", quietAWS("ssm get-parameter", err)
	}

	var ids map[string]string
	if err := json.Unmarshal([]byte(param.Parameter.Value), &ids); err != nil || !accountID.MatchString(ids[stagingProdEnv]) {
		return "", xerrors.Wrap(errAWSResponse, "ssm get-parameter: メンバーアカウントの ID の parameter から "+stagingProdEnv+" のアカウントの ID を読めません")
	}

	return ids[stagingProdEnv], nil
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
			Policies []struct {
				Name       string `json:"Name"`
				AwsManaged bool   `json:"AwsManaged"`
			} `json:"Policies"`
		}

		if err := c.read(&resp, "organizations", "list-policies-for-target", "--target-id", staging, "--filter", kind); err != nil {
			return err
		}

		for _, p := range resp.Policies {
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
