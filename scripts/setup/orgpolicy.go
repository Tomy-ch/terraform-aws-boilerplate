package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// policyTypeStatus は、root での policyType の状態。型が一覧に無ければ「無い」。PolicyTypes の欠けた（null の）Root、Status の
// 欠けた型と、同じ型の重複は errAWSResponse（欠けを「無い」と読まない）。
func policyTypeStatus(root orgRoot, policyType string) (string, error) {
	if root.PolicyTypes == nil {
		return "", xerrors.Wrap(errAWSResponse, "organizations list-roots: Root に PolicyTypes がありません")
	}

	status := "無い"
	seen := false

	for _, p := range root.PolicyTypes {
		if p.Type != policyType {
			continue
		}

		if p.Status == "" || seen {
			return "", xerrors.Wrap(errAWSResponse, "organizations list-roots: "+policyType+" の Status が無いか、型が重複しています")
		}

		status, seen = p.Status, true
	}

	return status, nil
}

// hasServiceRole は、資格情報のアカウントに name の service-linked role が在るか。無いと読むのは、失敗の error code が
// NoSuchEntity のときだけで、RoleName の違う応答は errAWSResponse。
func hasServiceRole(c *client, name string) (bool, error) {
	var role struct {
		Role struct {
			RoleName string `json:"RoleName"`
		} `json:"Role"`
	}

	err := c.read(&role, "iam", "get-role", "--role-name", name)
	if err == nil {
		if role.Role.RoleName != name {
			return false, xerrors.Wrap(errAWSResponse, "iam get-role: "+name+" の RoleName がありません")
		}

		return true, nil
	}

	if failedWithCode(err, noSuchEntity, "GetRole") {
		return false, nil
	}

	return false, err
}

// readFinalTargets は、policies.tf の locals の final_targets から key の OU の名前を読む。literal でないか、key が無いか、
// 空でない文字列の並びでなければ errDeclShape。
func readFinalTargets(body *hclsyntax.Body, key string) ([]string, error) {
	attr, err := singleLocal(body, "final_targets")
	if err != nil {
		return nil, err
	}

	all, err := literal(attr)
	if err != nil {
		return nil, err
	}

	if !all.Type().IsObjectType() || !all.Type().HasAttribute(key) {
		return nil, xerrors.Wrap(errDeclShape, "locals の final_targets に "+key+" がありません")
	}

	// stringList は文字列単体も1つの並びとして読むが、Terraform の付け先の for 式は文字列を反復できない。
	v := all.GetAttr(key)
	if !v.Type().IsTupleType() && !v.Type().IsListType() {
		return nil, xerrors.Wrap(errDeclShape, "locals の final_targets の "+key+" が、空でない OU の名前の並びではありません")
	}

	targets, err := stringList(v)
	if err != nil || len(targets) == 0 {
		return nil, xerrors.Wrap(errDeclShape, "locals の final_targets の "+key+" が、空でない OU の名前の並びではありません")
	}

	return targets, nil
}

// readEffectivePolicy は、対象の policyType の実効の policy の PolicyContent。name は誤りの文言に出す対象の名前。無いと
// 読むのは、失敗の error code が effectivePolicyNotFound のときと、成功の PolicyContent が key を1つも持たない JSON の
// object（policy の当たらないアカウントで返る形）のときだけ。空の文字列と object でない JSON は errAWSResponse。
func readEffectivePolicy(c *client, policyType, target, name string) (string, bool, error) {
	what := "organizations describe-effective-policy（" + name + "）"

	var resp struct {
		EffectivePolicy struct {
			PolicyContent string `json:"PolicyContent"`
		} `json:"EffectivePolicy"`
	}

	err := c.read(&resp, "organizations", "describe-effective-policy", "--policy-type", policyType, "--target-id", target)
	if err != nil {
		if failedWithCode(err, effectivePolicyNotFound, "DescribeEffectivePolicy") {
			return "", false, nil
		}

		if !xerrors.Is(err, errAWSFailed) {
			return "", false, xerrors.Wrap(err, what)
		}

		return "", false, quietAWS(what, err)
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(resp.EffectivePolicy.PolicyContent), &top); err != nil || top == nil {
		return "", false, xerrors.Wrap(errAWSResponse, what+": PolicyContent が JSON の object ではありません")
	}

	if len(top) == 0 {
		return "", false, nil
	}

	return resp.EffectivePolicy.PolicyContent, true, nil
}

// orgMembers は、組織から読んだ ACTIVE のアカウント（管理アカウントを除く）と、その名前（env か、宣言に無いことの印を
// 付けたアカウントの名前）と、管理アカウントの ID。
type orgMembers struct {
	accounts   []orgAccount
	names      map[string]string
	management string
}

// readOrgMembers は、組織の管理アカウントの資格情報（orgc）で、組織の ACTIVE のアカウントと管理アカウントを読む。
// 管理アカウントのほかに ACTIVE のアカウントが無ければ errAWSResponse。
func readOrgMembers(orgc *client, project string, org organization) (orgMembers, error) {
	all, err := listAccounts(orgc)
	if err != nil {
		return orgMembers{}, quietAWS("organizations list-accounts", err)
	}

	management, err := managementAccountID(orgc)
	if err != nil {
		return orgMembers{}, quietAWS("organizations describe-organization", err)
	}

	m := orgMembers{names: map[string]string{}, management: management}

	for _, a := range all {
		if a.State != "ACTIVE" || a.ID == management {
			continue
		}

		// 宣言のメンバーに当たらないアカウントは、名前を env と取り違えないよう、印を付けて出す。
		m.accounts = append(m.accounts, a)
		m.names[a.ID] = "宣言に無いアカウント " + a.Name

		for _, d := range org.members {
			if a.Name == accountName(project, d.env) {
				m.names[a.ID] = d.env
			}
		}
	}

	if len(m.accounts) == 0 {
		return orgMembers{}, xerrors.Wrap(errAWSResponse, "organizations list-accounts: 管理アカウントのほかに ACTIVE のアカウントがありません")
	}

	return m, nil
}

func (m orgMembers) ids() []string {
	ids := make([]string, 0, len(m.accounts))
	for _, a := range m.accounts {
		ids = append(ids, a.ID)
	}

	return ids
}

// scopeWant は、宣言の OU の path に付け先を含むメンバーの env（期待の範囲）。
func scopeWant(targets []string, org organization) []string {
	var want []string

	for _, m := range org.members {
		for _, t := range targets {
			if slices.Contains(m.ouPath, t) && !slices.Contains(want, m.env) {
				want = append(want, m.env)
			}
		}
	}

	slices.Sort(want)

	return want
}

// targetOUPath は、付け先の OU の名前の Root からの path。メンバーの置き場の path から取り、無ければ Root の直下と読む。
func targetOUPath(t string, org organization) []string {
	for _, m := range org.members {
		if i := slices.Index(m.ouPath, t); i >= 0 {
			return m.ouPath[:i+1]
		}
	}

	return []string{t}
}

// scopeGot は、祖先に付け先の OU を持つアカウントの名前（実際の範囲）。親は organizations list-parents で
// 付け先か Root に着くまでたどり、親が1つに決まらない・同じ親が2回現れる・たどる上限を超えるなら errAWSResponse。
func scopeGot(orgc *client, m orgMembers, targetIDs []string) ([]string, error) {
	var got []string

	for _, a := range m.accounts {
		child, seen := a.ID, []string{}

		for {
			var resp struct {
				Parents []struct {
					ID   string `json:"Id"`
					Type string `json:"Type"`
				} `json:"Parents"`
			}

			if err := orgc.read(&resp, "organizations", "list-parents", "--child-id", child); err != nil {
				return nil, quietAWS("organizations list-parents", err)
			}

			if len(resp.Parents) != 1 || resp.Parents[0].ID == "" || slices.Contains(seen, resp.Parents[0].ID) || len(seen) > 8 {
				return nil, xerrors.Wrap(errAWSResponse, "organizations list-parents: "+m.names[a.ID]+" の祖先を Root までたどれません")
			}

			parent := resp.Parents[0]
			if slices.Contains(targetIDs, parent.ID) {
				got = append(got, m.names[a.ID])

				break
			}

			if parent.Type == "ROOT" {
				break
			}

			seen = append(seen, parent.ID)
			child = parent.ID
		}
	}

	slices.Sort(got)

	return got, nil
}

// policyTarget は、policy の付け先の1つ（organizations list-targets-for-policy の Targets）。
type policyTarget struct {
	ID   string `json:"TargetId"`
	Type string `json:"Type"`
	Name string `json:"Name"`
}

// policyTargets は、種類が policyType で名前が name の policy が付く先。policy がちょうど1つでないか、TargetId か Type の
// 欠けた付け先が在れば errAWSResponse。
func policyTargets(orgc *client, policyType, name string) ([]policyTarget, error) {
	var policies struct {
		Policies *[]struct {
			ID   string `json:"Id"`
			Name string `json:"Name"`
		} `json:"Policies"`
	}

	if err := orgc.read(&policies, "organizations", "list-policies", "--filter", policyType); err != nil {
		return nil, quietAWS("organizations list-policies", err)
	}

	if policies.Policies == nil {
		return nil, xerrors.Wrap(errAWSResponse, "organizations list-policies: Policies がありません")
	}

	var ids []string

	for _, p := range *policies.Policies {
		if p.Name == name {
			ids = append(ids, p.ID)
		}
	}

	if len(ids) != 1 || ids[0] == "" {
		return nil, xerrors.Wrapf(errAWSResponse, "organizations list-policies: %s の %s が %d 件", policyType, name, len(ids))
	}

	var targets struct {
		Targets *[]policyTarget `json:"Targets"`
	}

	if err := orgc.read(&targets, "organizations", "list-targets-for-policy", "--policy-id", ids[0]); err != nil {
		return nil, quietAWS("organizations list-targets-for-policy", err)
	}

	if targets.Targets == nil {
		return nil, xerrors.Wrap(errAWSResponse, "organizations list-targets-for-policy: Targets がありません")
	}

	for _, t := range *targets.Targets {
		if t.ID == "" || t.Type == "" {
			return nil, xerrors.Wrap(errAWSResponse, "organizations list-targets-for-policy: TargetId か Type の無い付け先が在ります")
		}
	}

	return *targets.Targets, nil
}

// checkPolicyTargets は、policy name の付け先が、宣言の付け先に withStaging を当てた OU のそれぞれ（宣言の OU の path で
// 解いた ID の OU）とちょうど一致することを1行で判定し、その OU の ID を返す（範囲の計算は、PolicyStaging に置いた
// アカウントも含め、この ID の集合で行う）。同じ名前の別の OU やアカウントへの付け先は、名前が合っても一致としない。
func checkPolicyTargets(orgc *client, r *report, org organization, policyType, name string, declared []string) ([]string, error) {
	got, err := policyTargets(orgc, policyType, name)
	if err != nil {
		return nil, err
	}

	want := withStaging(declared)
	ids := make([]string, 0, len(want))

	for _, t := range want {
		id, err := resolveOU(orgc, targetOUPath(t, org))
		if err != nil {
			return nil, err
		}

		ids = append(ids, id)
	}

	gotIDs := make([]string, 0, len(got))
	labels := make([]string, 0, len(got))

	for _, t := range got {
		gotIDs = append(gotIDs, t.ID)

		label := t.Name
		if t.Type != "ORGANIZATIONAL_UNIT" || !slices.Contains(ids, t.ID) {
			label += "（宣言の OU でない " + t.Type + "）"
		}

		labels = append(labels, label)
	}

	same := sameSet(gotIDs, ids) && !slices.ContainsFunc(got, func(t policyTarget) bool { return t.Type != "ORGANIZATIONAL_UNIT" })
	r.check(same, fmt.Sprintf("%s の付け先が、宣言の %s（今: %s）", name, joinOrNone(want), joinOrNone(labels)))

	return ids, nil
}

// withStaging は、最終の付け先 targets に、Sandbox を含むときだけ PolicyStaging を足した、policy が付くべき先
// （organization-baseline/ADR-0101 決定4）。
func withStaging(targets []string) []string {
	want := slices.Clone(targets)
	if slices.Contains(targets, "Sandbox") {
		want = append(want, stagingOU)
	}

	return want
}

// memberAccountPartition は、資格情報が ACTIVE の <project>-<env> のアカウントのもの（account get-account-information）で
// あることを確かめ、資格情報の partition を返す。そのアカウントでなければ errPrecondition。
func memberAccountPartition(o options, c *client) (string, error) {
	want := accountName(o.project, o.env)

	var caller struct {
		Arn string `json:"Arn"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return "", quietAWS("sts get-caller-identity", err)
	}

	p := strings.Split(caller.Arn, ":")
	if len(p) < 6 || p[0] != "arn" || p[1] == "" {
		return "", xerrors.Wrap(errAWSResponse, "sts get-caller-identity: ARN の partition を読めません")
	}

	var account struct {
		Name  string `json:"AccountName"`
		State string `json:"AccountState"`
	}

	if err := c.read(&account, "account", "get-account-information"); err != nil {
		return "", quietAWS("account get-account-information", err)
	}

	if account.Name != want || account.State != "ACTIVE" {
		return "", xerrors.Wrap(errPrecondition, "資格情報のアカウントは ACTIVE の "+want+" ではありません。そのアカウントの read-only の profile を渡してください")
	}

	return p[1], nil
}
