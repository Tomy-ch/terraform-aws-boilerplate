package main

import (
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// organization-baseline の手順書 3.9（Inspector を Organizations の policy で配る前提を読む）の入口。
const (
	inspectorPrincipal = "inspector2.amazonaws.com"
	// inspectorRole は、inspector2.amazonaws.com の service-linked role の名前。
	inspectorRole          = "AWSServiceRoleForAmazonInspector2"
	inspectorAdminResource = "aws_inspector2_delegated_admin_account"
	// inspectorRegionsVariable は、委任管理者の指定を置くリージョンの集合を受ける、internal/organization の variable。
	inspectorRegionsVariable = "delegated_admin_regions"
	organizationSource       = "./internal/organization"
	inspectorPolicyType      = "INSPECTOR_POLICY"
	// resourcePolicyNotFound は、組織に resource-based policy が無いときの error code。Organizations API Reference の
	// DescribeResourcePolicy の Errors の名前を、CLI がそのまま出すという仮説である。外れていれば、失敗として止まる。
	resourcePolicyNotFound = "ResourcePolicyNotFoundException"
)

// inspectorAdminStatuses は、Inspector の委任管理者の指定の status が取りうる値（inspector2 の DelegatedAdminAccount）。
var inspectorAdminStatuses = []string{"ENABLED", "DISABLE_IN_PROGRESS"}

// inspectorShape は、organization-baseline の Terraform から読む、Inspector の委任管理者の指定。env は委任先のアカウントの env、
// regions は partition ごとの、指定を置くリージョン。
type inspectorShape struct {
	env     string
	regions map[string][]string
}

// readInspectorShape は、-usecase の Terraform から、Inspector の委任管理者の指定の委任先の env と、指定を置くリージョンの集合を
// 読む。指定の for_each が var.delegated_admin_regions でないか、region が each.key でなければ errDeclShape（指定を置く
// リージョンが、読んだ集合と違う宣言を、読めたものとして進めない）。
func readInspectorShape(o options) (inspectorShape, error) {
	delegated, err := parseFile(o.readFile, path.Join(o.usecase, delegatedFile))
	if err != nil {
		return inspectorShape{}, err
	}

	res, err := singleResource(delegated, inspectorAdminResource)
	if err != nil {
		return inspectorShape{}, err
	}

	if !isVariableRef(res.Body.Attributes["for_each"], inspectorRegionsVariable) {
		return inspectorShape{}, xerrors.Wrap(errDeclShape, inspectorAdminResource+" の for_each が var."+inspectorRegionsVariable+" ではありません")
	}

	if !isEachKey(res.Body.Attributes["region"]) {
		return inspectorShape{}, xerrors.Wrap(errDeclShape, inspectorAdminResource+" の region が each.key ではありません")
	}

	env, err := accountRefEnv(res.Body.Attributes["account_id"])
	if err != nil {
		return inspectorShape{}, err
	}

	body, err := parseFile(o.readFile, path.Join(o.usecase, usecaseFile))
	if err != nil {
		return inspectorShape{}, err
	}

	module, err := moduleBySource(body, organizationSource)
	if err != nil {
		return inspectorShape{}, err
	}

	regions, err := moduleRegions(o, body, module, inspectorRegionsVariable)
	if err != nil {
		return inspectorShape{}, err
	}

	return inspectorShape{env: env, regions: regions}, nil
}

// isVariableRef は、attr が var.<name> か。
func isVariableRef(attr *hclsyntax.Attribute, name string) bool {
	if attr == nil {
		return false
	}

	ref, ok := attr.Expr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(ref.Traversal) != 2 || ref.Traversal.RootName() != "var" {
		return false
	}

	a, ok := ref.Traversal[1].(hcl.TraverseAttr)

	return ok && a.Name == name
}

// isEachKey は、attr が each.key か。
func isEachKey(attr *hclsyntax.Attribute) bool {
	if attr == nil {
		return false
	}

	ref, ok := attr.Expr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(ref.Traversal) != 2 || ref.Traversal.RootName() != "each" {
		return false
	}

	a, ok := ref.Traversal[1].(hcl.TraverseAttr)

	return ok && a.Name == "key"
}

// managementPartition は、資格情報のアカウントが組織の管理アカウントであることを確かめ、その partition を返す。
// 管理アカウントでなければ errPrecondition（メンバーアカウントの role を、管理アカウントの role として判定しない）。
func managementPartition(c *client) (string, error) {
	var caller struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return "", err
	}

	p := strings.Split(caller.Arn, ":")
	if caller.Account == "" || len(p) < 6 || p[0] != "arn" || p[1] == "" {
		return "", xerrors.Wrap(errAWSResponse, "sts get-caller-identity: Account か、ARN の partition を読めません")
	}

	master, err := managementAccountID(c)
	if err != nil {
		return "", err
	}

	if caller.Account != master {
		return "", xerrors.Wrap(errPrecondition, "資格情報は組織の管理アカウントのものではありません")
	}

	return p[1], nil
}

// hasOrgResourcePolicy は、組織に resource-based policy が在るか。無いと読むのは、失敗の error code が
// resourcePolicyNotFound のときだけで、policy の ID の無い応答は errAWSResponse。
func hasOrgResourcePolicy(c *client) (bool, error) {
	var resp struct {
		ResourcePolicy struct {
			ResourcePolicySummary struct {
				ID string `json:"Id"`
			} `json:"ResourcePolicySummary"`
		} `json:"ResourcePolicy"`
	}

	err := c.read(&resp, "organizations", "describe-resource-policy")
	if err == nil {
		if resp.ResourcePolicy.ResourcePolicySummary.ID == "" {
			return false, xerrors.Wrap(errAWSResponse, "organizations describe-resource-policy: policy の Id がありません")
		}

		return true, nil
	}

	if failedWithCode(err, resourcePolicyNotFound, "DescribeResourcePolicy") {
		return false, nil
	}

	return false, err
}

// failedWithCode は、err が aws の失敗で、aws CLI の失敗の文の最初の error code が code、操作の名前が operation か。
// 失敗の文の中に code の語が現れるだけでは true にしない。
func failedWithCode(err error, code, operation string) bool {
	fields, ok := publicdiag.CLI(err.Error())

	return ok && xerrors.Is(err, errAWSFailed) && fields[1].Value == code && fields[2].Value == operation
}

// hasInspectorRole は、資格情報のアカウントに Inspector の service-linked role が在るか。無いと読むのは、失敗の error code が
// NoSuchEntity のときだけで、RoleName の違う応答は errAWSResponse。
func hasInspectorRole(c *client) (bool, error) {
	var role struct {
		Role struct {
			RoleName string `json:"RoleName"`
		} `json:"Role"`
	}

	err := c.read(&role, "iam", "get-role", "--role-name", inspectorRole)
	if err == nil {
		if role.Role.RoleName != inspectorRole {
			return false, xerrors.Wrap(errAWSResponse, "iam get-role: "+inspectorRole+" の RoleName がありません")
		}

		return true, nil
	}

	if failedWithCode(err, noSuchEntity, "GetRole") {
		return false, nil
	}

	return false, err
}

// inspectorPolicyTypeStatus は、root での INSPECTOR_POLICY の状態。型が一覧に無ければ「無い」。Status の欠けた型と、
// 同じ型の重複は errAWSResponse。
func inspectorPolicyTypeStatus(root orgRoot) (string, error) {
	status := "無い"
	seen := false

	for _, p := range root.PolicyTypes {
		if p.Type != inspectorPolicyType {
			continue
		}

		if p.Status == "" || seen {
			return "", xerrors.Wrap(errAWSResponse, "organizations list-roots: "+inspectorPolicyType+" の Status が無いか、型が重複しています")
		}

		status, seen = p.Status, true
	}

	return status, nil
}

// inspectorAdmin は、Inspector の委任管理者の指定の1件。
type inspectorAdmin struct {
	AccountID string `json:"accountId"`
	Status    string `json:"status"`
}

// inspectorAdmins は、region の Inspector の委任管理者の指定の一覧。一覧の無い応答、accountId の欠けた指定、知らない status は
// errAWSResponse（指定が無いことと読み違えない）。
func inspectorAdmins(c *client, region string) ([]inspectorAdmin, error) {
	what := "inspector2 list-delegated-admin-accounts（" + region + "）"

	var resp struct {
		DelegatedAdminAccounts *[]inspectorAdmin `json:"delegatedAdminAccounts"`
	}

	if err := c.readIn(region, &resp, "inspector2", "list-delegated-admin-accounts"); err != nil {
		return nil, quietAWS(what, err)
	}

	if resp.DelegatedAdminAccounts == nil {
		return nil, xerrors.Wrap(errAWSResponse, what+": delegatedAdminAccounts がありません")
	}

	for _, a := range *resp.DelegatedAdminAccounts {
		if a.AccountID == "" || !slices.Contains(inspectorAdminStatuses, a.Status) {
			return nil, xerrors.Wrap(errAWSResponse, what+": accountId の欠けた指定か、知らない status があります")
		}
	}

	return *resp.DelegatedAdminAccounts, nil
}

// checkInspectorPreflight は、Inspector を Organizations の policy で配る前提の確かめ: 資格情報が組織の管理アカウントのもので
// あることを確かめてから、信頼アクセスが有効で、委任管理者が
// Organizations でも、宣言のリージョンのそれぞれの Inspector でも宣言の env のアカウントだけで、管理アカウントに
// service-linked role が在る。組織の resource-based policy の有無と、Root での INSPECTOR_POLICY の状態は、判定せずに出す。
func checkInspectorPreflight(o options, c *client, w io.Writer) error {
	shape, err := readInspectorShape(o)
	if err != nil {
		return err
	}

	partition, err := managementPartition(c)
	if err != nil {
		return err
	}

	accounts, err := listAccounts(c)
	if err != nil {
		return err
	}

	name := accountName(o.project, shape.env)

	admin, found, err := accountNamed(accounts, name)
	if err != nil {
		return err
	}

	r := newReport(w, "Inspector を Organizations の policy で配る前提（3.9）")

	regions, ok := shape.regions[partition]
	if !ok {
		r.ng("partition " + partition + " に、委任管理者の指定を置くリージョンの集合が在る")

		return r.result()
	}

	if !found || admin.State != "ACTIVE" {
		r.ng(fmt.Sprintf("委任先のアカウント %s が ACTIVE で在る（今: %s）", name, map[bool]string{true: admin.State, false: "無い"}[found]))

		return r.result()
	}

	enabled, err := serviceAccessEnabled(c)
	if err != nil {
		return err
	}

	r.check(slices.Contains(enabled, inspectorPrincipal), inspectorPrincipal+" の信頼アクセスが有効である")

	var delegated struct {
		DelegatedAdministrators *[]struct {
			ID string `json:"Id"`
		} `json:"DelegatedAdministrators"`
	}

	if err := c.read(&delegated, "organizations", "list-delegated-administrators", "--service-principal", inspectorPrincipal); err != nil {
		return err
	}

	if delegated.DelegatedAdministrators == nil {
		return xerrors.Wrap(errAWSResponse, "organizations list-delegated-administrators: DelegatedAdministrators がありません")
	}

	ids := make([]string, 0, len(*delegated.DelegatedAdministrators))
	for _, d := range *delegated.DelegatedAdministrators {
		ids = append(ids, d.ID)
	}

	r.check(len(ids) == 1 && ids[0] == admin.ID, fmt.Sprintf("Organizations の %s の委任管理者が %s（%s）だけ（今: %s）", inspectorPrincipal, name, admin.ID, joinOrNone(ids)))

	fmt.Fprintf(w, "# 委任管理者の指定を読むリージョン: %d（%s）\n", len(regions), strings.Join(regions, "・"))

	for _, region := range regions {
		admins, err := inspectorAdmins(c, region)
		if err != nil {
			return err
		}

		now := make([]string, 0, len(admins))
		for _, a := range admins {
			now = append(now, a.AccountID+" "+a.Status)
		}

		same := len(admins) == 1 && admins[0].AccountID == admin.ID && admins[0].Status == "ENABLED"
		r.check(same, fmt.Sprintf("%s の Inspector の委任管理者が %s（%s）だけで ENABLED（今: %s）", region, name, admin.ID, joinOrNone(now)))
	}

	hasRole, err := hasInspectorRole(c)
	if err != nil {
		return err
	}

	r.check(hasRole, "管理アカウントに "+inspectorRole+" が在る")

	hasPolicy, err := hasOrgResourcePolicy(c)
	if err != nil {
		return err
	}

	root, err := readRoot(c)
	if err != nil {
		return err
	}

	status, err := inspectorPolicyTypeStatus(root)
	if err != nil {
		return err
	}

	fmt.Fprintln(w, "# 判定しない項目")
	fmt.Fprintf(w, "  組織の resource-based policy: %s\n", map[bool]string{true: "在る", false: "無い"}[hasPolicy])
	fmt.Fprintf(w, "  Root での %s の状態: %s\n", inspectorPolicyType, status)

	return r.result()
}
