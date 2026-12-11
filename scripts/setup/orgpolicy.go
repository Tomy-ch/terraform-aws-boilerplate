package main

import (
	"encoding/json"
	"fmt"
	"regexp"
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

// orgAccountStates は、Organizations のアカウントの State が取りうる値（Account の State）。
var orgAccountStates = []string{"PENDING_ACTIVATION", "ACTIVE", "SUSPENDED", "PENDING_CLOSURE", "CLOSED"}

var (
	ouIDPattern   = regexp.MustCompile(`^ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}$`)
	rootIDPattern = regexp.MustCompile(`^r-[0-9a-z]{4,32}$`)
)

// validateAccounts は、組織のアカウントの一覧のどれもが、12桁の ID と知っている State を持ち、ID が重ならないことを
// 求める。そうでなければ errAWSResponse（範囲を狭める前に、読めない行を ACTIVE でないと読み違えない）。
func validateAccounts(all []orgAccount) error {
	seen := map[string]bool{}

	for _, a := range all {
		if !accountID.MatchString(a.ID) || !slices.Contains(orgAccountStates, a.State) {
			return xerrors.Wrap(errAWSResponse, "organizations list-accounts: 12桁でない Id か、知らない State のアカウントが在ります")
		}

		if seen[a.ID] {
			return xerrors.Wrap(errAWSResponse, "organizations list-accounts: 同じ ID のアカウントが2回在ります")
		}

		seen[a.ID] = true
	}

	return nil
}

// orgParent は、organizations list-parents の親。
type orgParent struct {
	ID   string `json:"Id"`
	Type string `json:"Type"`
}

// readParent は、child のただ1つの親。親が1つでないか、種類が ORGANIZATIONAL_UNIT か ROOT でないか、ID がその種類の形で
// なければ errAWSResponse。label は誤りの文言に出す子の名前。
func readParent(orgc *client, child, label string) (orgParent, error) {
	var resp struct {
		Parents []orgParent `json:"Parents"`
	}

	if err := orgc.read(&resp, "organizations", "list-parents", "--child-id", child); err != nil {
		return orgParent{}, quietAWS("organizations list-parents", err)
	}

	if len(resp.Parents) != 1 {
		return orgParent{}, xerrors.Wrap(errAWSResponse, "organizations list-parents: "+label+" の親が1つではありません")
	}

	p := resp.Parents[0]
	ouOK := p.Type == "ORGANIZATIONAL_UNIT" && ouIDPattern.MatchString(p.ID)
	rootOK := p.Type == "ROOT" && rootIDPattern.MatchString(p.ID)

	if !ouOK && !rootOK {
		return orgParent{}, xerrors.Wrap(errAWSResponse, "organizations list-parents: "+label+" の親の種類か ID の形が、OU か Root のものではありません")
	}

	return p, nil
}

// orgMembers は、組織から読んだ ACTIVE のアカウント（管理アカウントを除く）と、その名前（env か、宣言に無いことの印を
// 付けたアカウントの名前）と、管理アカウントの ID。
type orgMembers struct {
	accounts   []orgAccount
	names      map[string]string
	management string
}

// readOrgMembers は、組織の管理アカウントの資格情報（orgc）で、組織の ACTIVE のアカウントと管理アカウントを読む。
// 一覧が validateAccounts に通らないか、管理アカウントのほかに ACTIVE のアカウントが無ければ errAWSResponse。
func readOrgMembers(orgc *client, project string, org organization) (orgMembers, error) {
	all, err := listAccounts(orgc)
	if err != nil {
		return orgMembers{}, quietAWS("organizations list-accounts", err)
	}

	management, err := managementAccountID(orgc)
	if err != nil {
		return orgMembers{}, quietAWS("organizations describe-organization", err)
	}

	if err := validateAccounts(all); err != nil {
		return orgMembers{}, err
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

// scopeGot は、祖先に付け先の OU を持つアカウントの名前（実際の範囲）。親は readParent で付け先か Root に着くまで
// たどり、親が読めない・同じ親が2回現れる・たどる上限を超えるなら errAWSResponse。
func scopeGot(orgc *client, m orgMembers, targetIDs []string) ([]string, error) {
	var got []string

	for _, a := range m.accounts {
		child, seen := a.ID, []string{}

		for {
			parent, err := readParent(orgc, child, m.names[a.ID])
			if err != nil {
				return nil, err
			}

			if slices.Contains(seen, parent.ID) || len(seen) > 8 {
				return nil, xerrors.Wrap(errAWSResponse, "organizations list-parents: "+m.names[a.ID]+" の祖先を Root までたどれません")
			}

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
// 解いた ID の OU）と、accounts の直に付くアカウント（ID から表示の名前へ）とちょうど一致することを1行で判定し、その OU の
// ID を返す（範囲の計算は、PolicyStaging に置いたアカウントも含め、この OU の ID の集合で行う。直に付くアカウントは含めない）。
// 同じ名前の別の OU やアカウントへの付け先は、名前が合っても一致としない。OU は型 ORGANIZATIONAL_UNIT、直に付くアカウントは
// 型 ACCOUNT のときだけ一致と数える。
func checkPolicyTargets(orgc *client, r *report, org organization, policyType, name string, declared []string, accounts map[string]string) ([]string, bool, error) {
	got, err := policyTargets(orgc, policyType, name)
	if err != nil {
		return nil, false, err
	}

	want := withStaging(declared)
	ids := make([]string, 0, len(want))

	for _, t := range want {
		id, err := resolveOU(orgc, targetOUPath(t, org))
		if err != nil {
			return nil, false, err
		}

		ids = append(ids, id)
	}

	wantIDs := slices.Clone(ids)
	accountIDs := make([]string, 0, len(accounts))

	for id := range accounts {
		accountIDs = append(accountIDs, id)
	}

	slices.Sort(accountIDs)

	for _, id := range accountIDs {
		want = append(want, accounts[id])
		wantIDs = append(wantIDs, id)
	}

	expected := func(t policyTarget) bool {
		return (t.Type == "ORGANIZATIONAL_UNIT" && slices.Contains(ids, t.ID)) || (t.Type == "ACCOUNT" && slices.Contains(accountIDs, t.ID))
	}

	gotIDs := make([]string, 0, len(got))
	labels := make([]string, 0, len(got))

	for _, t := range got {
		gotIDs = append(gotIDs, t.ID)

		label := t.Name
		if !expected(t) {
			label += "（宣言の OU でない " + t.Type + "）"
		}

		labels = append(labels, label)
	}

	same := sameSet(gotIDs, wantIDs) && !slices.ContainsFunc(got, func(t policyTarget) bool { return !expected(t) })
	r.check(same, fmt.Sprintf("%s の付け先が、宣言の %s（今: %s）", name, joinOrNone(want), joinOrNone(labels)))

	return ids, same, nil
}

// checkMembersPlaced は、範囲（want）の宣言のメンバーのそれぞれが、宣言の OU（ouPath を resolveOU で解いた OU）の直下に
// 在ることを1行で判定する。範囲は PolicyStaging の写しの付け先も覆うので、PolicyStaging に置いたアカウントでも範囲と
// 実効の policy の行は通る。この行は、それを最終の付け先での受け入れと取り違えないためのもので、3.7 の試しの間は
// sandbox について ❌ になるのが期待の観測である。範囲の env に ACTIVE のアカウントが無ければ、それも直下に無いと数える。
func checkMembersPlaced(orgc *client, r *report, m orgMembers, org organization, want []string) error {
	var off []string

	for _, env := range want {
		var path []string

		for _, d := range org.members {
			if d.env == env {
				path = d.ouPath
			}
		}

		var id string

		for _, a := range m.accounts {
			if m.names[a.ID] == env {
				id = a.ID
			}
		}

		if id == "" {
			off = append(off, env+"（ACTIVE のアカウントが無い）")

			continue
		}

		ou, err := resolveOU(orgc, path)
		if err != nil {
			return err
		}

		parent, err := readParent(orgc, id, env)
		if err != nil {
			return err
		}

		if parent.ID != ou {
			off = append(off, env+"（宣言の OU "+strings.Join(path, "/")+" の直下に無い）")
		}
	}

	r.check(len(off) == 0, "範囲のメンバーのそれぞれが、宣言の OU の直下に在る"+map[bool]string{true: "", false: "（" + strings.Join(off, "・") + "）"}[len(off) == 0])

	return nil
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
