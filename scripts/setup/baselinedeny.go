package main

import (
	"encoding/json"
	"math/big"
	"path"
	"slices"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// deny-baseline-stop の確かめ（account-baseline/ADR-0201 の検証方法）が、同じ値の put に読む account-baseline の宣言。
const (
	baselineStopPolicy = "deny-baseline-stop"
	maxPort            = 65535
	// denyProbeSuffix は、確かめの要求が名指す、存在しないはずの名前の末尾。
	denyProbeSuffix = "-deny-probe"
	// accountBaselineFromOrgBaseline は、-usecase（usecases/organization-baseline）から account-baseline への道。
	accountBaselineFromOrgBaseline = "../account-baseline"
	regionalControlsFile           = "internal/regional-controls/main.tf"
	accountControlsFile            = "internal/account-controls/main.tf"
	registryScanningFile           = "internal/registry-scanning/main.tf"
	// sharingSettingID は、SSM document の公開共有の service setting。
	sharingSettingID = "/ssm/documents/console/public-sharing-permission"
	// orgRootEnv は、organization-baseline を呼び、SCP に使うリージョンを渡す root（env/admin/identity）。
	orgRootEnv = "admin/identity"
)

// pabConfig は、アカウントの S3 Public Access Block の4項目。
type pabConfig struct {
	BlockPublicAcls       bool `json:"BlockPublicAcls"`
	IgnorePublicAcls      bool `json:"IgnorePublicAcls"`
	BlockPublicPolicy     bool `json:"BlockPublicPolicy"`
	RestrictPublicBuckets bool `json:"RestrictPublicBuckets"`
}

// portRange は、EMR の block public access が公開を許す port の範囲。
type portRange struct {
	MinRange int `json:"MinRange"`
	MaxRange int `json:"MaxRange"`
}

// emrConfig は、EMR の block public access の設定。
type emrConfig struct {
	BlockPublicSecurityGroupRules          bool        `json:"BlockPublicSecurityGroupRules"`
	PermittedPublicSecurityGroupRuleRanges []portRange `json:"PermittedPublicSecurityGroupRuleRanges"`
}

// registryScanning は、ECR の読み取りの応答との照合と、書き込みの引数の生成で、同じ JSON の欄の名前を使う。
type registryScanFilter struct {
	Filter     string `json:"filter"`
	FilterType string `json:"filterType"`
}

type registryScanRule struct {
	ScanFrequency     string               `json:"scanFrequency"`
	RepositoryFilters []registryScanFilter `json:"repositoryFilters"`
}

type registryScanning struct {
	ScanType string             `json:"scanType"`
	Rules    []registryScanRule `json:"rules"`
}

// baselineValues は、deny-baseline-stop の同じ値の put が使う、account-baseline の設定の値。
type baselineValues struct {
	pab      pabConfig
	emr      emrConfig
	sharing  string
	scanning registryScanning
}

// U1〜U4 の出典の文（2026-12-10 に開いた頁の文のまま）。
const (
	ec2DeniedQuote = `EC2 の認可の失敗は AccessDenied でなく UnauthorizedOperation で、応答は encoded になりうるので、SCP の拒否と判定できない（Amazon EC2 API Reference「Error codes for the Amazon EC2 API」: "You are not authorized to perform this operation. Check your IAM policies, and ensure that you are using the correct credentials. ... If the returned message is encoded, you can decode it using the DecodeAuthorizationMessage action."）`
	analyzerQuote  = "存在しない analyzer への要求を、存在の確かめより先に認可することを、公式の文書で確かめられない（IAM Access Analyzer API Reference の UpdateArchiveRule・DeleteAnalyzer は AccessDeniedException と ResourceNotFoundException を並べるだけで、順を述べない）"
)

// namedAbsent は、Config の一覧の読み取り（list の欄の要素の key の名前）に、試す名前が無いことを読む前提。一覧の欄が無いか
// null の応答と、名前の欠けた要素は、無いと確かめられないので在るとして扱う。
func namedAbsent(command, list, key, what string) func(c *client, n stagingNames) (string, error) {
	return func(c *client, n stagingNames) (string, error) {
		var resp map[string]json.RawMessage

		if err := c.read(&resp, configCLI, command); err != nil {
			return "", err
		}

		items, readable := objectList(resp[list])
		if !readable || hasNextToken(resp) {
			return what + " の一覧を読めないか、続きの頁が在る", nil
		}

		for _, it := range items {
			name, ok := it[key].(string)
			if !ok || name == n.probeName() {
				return what + " " + n.probeName() + " が在るか、名前の無い " + what + " が在る", nil
			}
		}

		return "", nil
	}
}

// objectList は、raw が object の並びとして読めればそれを返す。欄が無い（raw が空）か null か、並びでなければ読めない（false）。
func objectList(raw json.RawMessage) ([]map[string]any, bool) {
	var items *[]map[string]any

	if len(raw) == 0 || json.Unmarshal(raw, &items) != nil || items == nil {
		return nil, false
	}

	return *items, true
}

// hasNextToken は、応答が空でない続きの token（NextToken）を持つか。読めない token も続きが在るとして扱う。
func hasNextToken(resp map[string]json.RawMessage) bool {
	raw, ok := resp["NextToken"]
	if !ok {
		return false
	}

	var token *string

	return json.Unmarshal(raw, &token) != nil || (token != nil && *token != "")
}

// pabSame は、アカウントの S3 Public Access Block が宣言の4項目とちょうど同じこと。
func pabSame(c *client, n stagingNames) (string, error) {
	var resp struct {
		Config *map[string]json.RawMessage `json:"PublicAccessBlockConfiguration"`
	}

	found, err := c.readOptional("NoSuchPublicAccessBlockConfiguration", &resp, "s3control", "get-public-access-block", "--account-id", n.account)
	if err != nil {
		return "", err
	}

	if !found || resp.Config == nil {
		return "アカウントの S3 Public Access Block が無い", nil
	}

	if !sameObject(*resp.Config, n.baseline.pab) {
		return "アカウントの S3 Public Access Block が宣言の値と違う", nil
	}

	return "", nil
}

// emrSame は、EMR の block public access の設定が宣言の値とちょうど同じこと。宣言に無い欄を持つ設定は、同じ値の put がその欄を
// 外すので、違うとして扱う。
func emrSame(c *client, n stagingNames) (string, error) {
	var resp struct {
		Config *map[string]json.RawMessage `json:"BlockPublicAccessConfiguration"`
	}

	if err := c.read(&resp, "emr", "get-block-public-access-configuration"); err != nil {
		return "", err
	}

	if resp.Config == nil || !sameObject(*resp.Config, n.baseline.emr) {
		return "EMR の block public access の設定が宣言の値と違う", nil
	}

	return "", nil
}

// registryScanningSame は、要求のリージョンの設定が宣言とちょうど同じときだけ、空の理由を返す。
func registryScanningSame(c *client, n stagingNames) (string, error) {
	var resp struct {
		Config *map[string]json.RawMessage `json:"scanningConfiguration"`
	}

	if err := c.read(&resp, "ecr", "get-registry-scanning-configuration"); err != nil {
		return "", err
	}

	if resp.Config == nil || !sameObject(*resp.Config, n.baseline.scanning) {
		return "ECR の registry のスキャンの設定が宣言の値と違う", nil
	}

	return "", nil
}

// sharingSame は、SSM document の公開共有の service setting が宣言の値であること。
func sharingSame(c *client, n stagingNames) (string, error) {
	var resp struct {
		Setting *struct {
			ID    string `json:"SettingId"`
			Value string `json:"SettingValue"`
		} `json:"ServiceSetting"`
	}

	if err := c.read(&resp, "ssm", "get-service-setting", "--setting-id", sharingSettingID); err != nil {
		return "", err
	}

	if resp.Setting == nil || (resp.Setting.ID != sharingSettingID && resp.Setting.ID != n.arn("ssm", n.region, "servicesetting"+sharingSettingID)) ||
		resp.Setting.Value != n.baseline.sharing {
		return "SSM の " + sharingSettingID + " が宣言の値と違う", nil
	}

	return "", nil
}

// aliasAbsent は、アカウントの alias に試す名前が無いこと。一覧の欄が無いか null の応答は、無いと確かめられないので在るとして扱う。
func aliasAbsent(c *client, n stagingNames) (string, error) {
	var resp struct {
		Aliases   *[]string `json:"AccountAliases"`
		Truncated bool      `json:"IsTruncated"`
	}

	if err := c.read(&resp, "iam", "list-account-aliases"); err != nil {
		return "", err
	}

	if resp.Aliases == nil || resp.Truncated || slices.Contains(*resp.Aliases, n.probeName()) {
		return "account alias " + n.probeName() + " が在るか、一覧を読めない", nil
	}

	return "", nil
}

// sameObject は、読んだ object の欄と want の JSON の欄が、欄の集合も値もちょうど同じか。
func sameObject(got map[string]json.RawMessage, want any) bool {
	g, err1 := json.Marshal(got)
	w, err2 := json.Marshal(want)

	return err1 == nil && err2 == nil && sameJSON(string(g), string(w))
}

// readBaselineValues は、organization-baseline の -usecase と同じ親に在る account-baseline の、同じ値の put に使う設定の値を読む。
func readBaselineValues(readFile func(string) ([]byte, error), orgUsecase string) (baselineValues, error) {
	dir := path.Join(orgUsecase, accountBaselineFromOrgBaseline)

	regional, err := parseFile(readFile, path.Join(dir, regionalControlsFile))
	if err != nil {
		return baselineValues{}, err
	}

	account, err := parseFile(readFile, path.Join(dir, accountControlsFile))
	if err != nil {
		return baselineValues{}, err
	}

	scanning, err := parseFile(readFile, path.Join(dir, registryScanningFile))
	if err != nil {
		return baselineValues{}, err
	}

	var v baselineValues

	if v.pab, err = readPAB(account); err != nil {
		return baselineValues{}, err
	}

	if v.emr, err = readEMR(regional); err != nil {
		return baselineValues{}, err
	}

	if v.sharing, err = readSharing(regional); err != nil {
		return baselineValues{}, err
	}

	if v.scanning, err = readRegistryScanning(scanning); err != nil {
		return baselineValues{}, err
	}

	return v, nil
}

// orgUsedRegions は、組織の使うリージョン（organization-baseline を呼ぶ env/admin/identity の provider のリージョンと us-east-1。
// repository-wide/ADR-0209 決定8）と、その provider のリージョン。
func orgUsedRegions(o options) ([]string, string, error) {
	home, err := envProviderRegion(o, orgRootEnv)
	if err != nil {
		return nil, "", err
	}

	used := []string{home}
	if home != "us-east-1" {
		used = append(used, "us-east-1")
	}

	return used, home, nil
}

// onlyArguments は、block が allowed のほかの argument と、nested の block の型 blocks のほかの block を持たないこと。count・
// for_each の違いや未知の argument で、宣言の値が実際に置かれる形が変わるのを、読み飛ばさない。
func onlyArguments(b *hclsyntax.Block, allowed []string, blocks ...string) error {
	for name := range b.Body.Attributes {
		if !slices.Contains(allowed, name) {
			return xerrors.Wrap(errDeclShape, b.Labels[0]+" が読まない argument "+name+" を持ちます")
		}
	}

	for _, nested := range b.Body.Blocks {
		if !slices.Contains(blocks, nested.Type) {
			return xerrors.Wrap(errDeclShape, b.Labels[0]+" が読まない block "+nested.Type+" を持ちます")
		}
	}

	return nil
}

// regionalArguments は、リージョンごとの設定の resource が、値のほかに持ってよい argument。
var regionalArguments = []string{"for_each", "region"}

func literalBool(attr *hclsyntax.Attribute, where string) (bool, error) {
	v, err := literal(attr)
	if err != nil {
		return false, xerrors.Wrap(err, where)
	}

	if v.Type() != cty.Bool {
		return false, xerrors.Wrap(errDeclShape, where+" の "+attr.Name+" が真偽の literal ではありません")
	}

	return v.True(), nil
}

func readPAB(body *hclsyntax.Body) (pabConfig, error) {
	b, err := singleResource(body, "aws_s3_account_public_access_block")
	if err != nil {
		return pabConfig{}, err
	}

	if err := onlyArguments(b, []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"}); err != nil {
		return pabConfig{}, err
	}

	var p pabConfig

	for name, dst := range map[string]*bool{
		"block_public_acls": &p.BlockPublicAcls, "ignore_public_acls": &p.IgnorePublicAcls,
		"block_public_policy": &p.BlockPublicPolicy, "restrict_public_buckets": &p.RestrictPublicBuckets,
	} {
		attr, ok := b.Body.Attributes[name]
		if !ok {
			return pabConfig{}, xerrors.Wrap(errDeclShape, "aws_s3_account_public_access_block の "+name+" がありません")
		}

		if *dst, err = literalBool(attr, "aws_s3_account_public_access_block"); err != nil {
			return pabConfig{}, err
		}
	}

	return p, nil
}

func readEMR(body *hclsyntax.Body) (emrConfig, error) {
	const typ = "aws_emr_block_public_access_configuration"

	b, err := singleResource(body, typ)
	if err != nil {
		return emrConfig{}, err
	}

	if err := onlyArguments(b, append([]string{"block_public_security_group_rules"}, regionalArguments...), "permitted_public_security_group_rule_range"); err != nil {
		return emrConfig{}, err
	}

	attr, ok := b.Body.Attributes["block_public_security_group_rules"]
	if !ok {
		return emrConfig{}, xerrors.Wrap(errDeclShape, typ+" の block_public_security_group_rules がありません")
	}

	var e emrConfig

	if e.BlockPublicSecurityGroupRules, err = literalBool(attr, typ); err != nil {
		return emrConfig{}, err
	}

	for _, r := range b.Body.Blocks {
		var pr portRange

		for name, dst := range map[string]*int{"min_range": &pr.MinRange, "max_range": &pr.MaxRange} {
			v, err := literal(r.Body.Attributes[name])
			if err != nil || v.Type() != cty.Number || !v.AsBigFloat().IsInt() {
				return emrConfig{}, xerrors.Wrap(errDeclShape, typ+" の "+name+" が整数の literal ではありません")
			}

			n, acc := v.AsBigFloat().Int64()
			if acc != big.Exact || n < 0 || n > maxPort {
				return emrConfig{}, xerrors.Wrap(errDeclShape, typ+" の "+name+" が port の範囲（0〜65535）の外です")
			}

			*dst = int(n)
		}

		if len(r.Body.Attributes) != 2 || len(r.Body.Blocks) != 0 || pr.MinRange > pr.MaxRange {
			return emrConfig{}, xerrors.Wrap(errDeclShape, typ+" の permitted_public_security_group_rule_range が min_range ≦ max_range の2つの argument ではありません")
		}

		e.PermittedPublicSecurityGroupRuleRanges = append(e.PermittedPublicSecurityGroupRuleRanges, pr)
	}

	return e, nil
}

// readSharing は、setting_id が sharingSettingID の aws_ssm_service_setting がちょうど1つ在り、その setting_value の literal。
func readSharing(body *hclsyntax.Body) (string, error) {
	var values []string

	for _, b := range body.Blocks {
		if b.Type != "resource" || len(b.Labels) != 2 || b.Labels[0] != "aws_ssm_service_setting" {
			continue
		}

		if err := onlyArguments(b, append([]string{"setting_id", "setting_value"}, regionalArguments...)); err != nil {
			return "", err
		}

		id, err := literalString(b.Body.Attributes["setting_id"])
		if err != nil {
			return "", xerrors.Wrap(err, "aws_ssm_service_setting."+b.Labels[1])
		}

		if id != sharingSettingID {
			continue
		}

		v, err := literalString(b.Body.Attributes["setting_value"])
		if err != nil {
			return "", xerrors.Wrap(err, "aws_ssm_service_setting."+b.Labels[1])
		}

		values = append(values, v)
	}

	if len(values) != 1 {
		return "", xerrors.Wrapf(errDeclShape, "setting_id %s の aws_ssm_service_setting が %d 件", sharingSettingID, len(values))
	}

	return values[0], nil
}

// readRegistryScanning は、使うリージョンのそれぞれに同じ設定を置く宣言から、registry のスキャンの設定を読む。読めない式や
// 知らない形は読み飛ばさず、errDeclShape にする。
func readRegistryScanning(body *hclsyntax.Body) (registryScanning, error) {
	const typ = "aws_ecr_registry_scanning_configuration"

	b, err := singleResource(body, typ)
	if err != nil {
		return registryScanning{}, err
	}

	if err := onlyArguments(b, append([]string{"scan_type"}, regionalArguments...), "rule"); err != nil {
		return registryScanning{}, err
	}

	for name, want := range map[string][2]string{"for_each": {"var", "regions"}, "region": {"each", "key"}} {
		if !isTraversal(b.Body.Attributes[name], want[0], want[1]) {
			return registryScanning{}, xerrors.Wrap(errDeclShape, typ+" の "+name+" が "+want[0]+"."+want[1]+" ではありません")
		}
	}

	var s registryScanning

	if s.ScanType, err = literalString(b.Body.Attributes["scan_type"]); err != nil {
		return registryScanning{}, xerrors.Wrap(err, typ)
	}

	for _, r := range b.Body.Blocks {
		if err := nestedOnly(r, typ, []string{"scan_frequency"}, "repository_filter"); err != nil {
			return registryScanning{}, err
		}

		var rule registryScanRule

		if rule.ScanFrequency, err = literalString(r.Body.Attributes["scan_frequency"]); err != nil {
			return registryScanning{}, xerrors.Wrap(err, typ+" の rule")
		}

		for _, f := range r.Body.Blocks {
			if err := nestedOnly(f, typ+" の rule", []string{"filter", "filter_type"}); err != nil {
				return registryScanning{}, err
			}

			var filter registryScanFilter

			if filter.Filter, err = literalString(f.Body.Attributes["filter"]); err != nil {
				return registryScanning{}, xerrors.Wrap(err, typ+" の repository_filter")
			}

			if filter.FilterType, err = literalString(f.Body.Attributes["filter_type"]); err != nil {
				return registryScanning{}, xerrors.Wrap(err, typ+" の repository_filter")
			}

			rule.RepositoryFilters = append(rule.RepositoryFilters, filter)
		}

		if len(rule.RepositoryFilters) == 0 {
			return registryScanning{}, xerrors.Wrap(errDeclShape, typ+" の rule が repository_filter を持ちません")
		}

		s.Rules = append(s.Rules, rule)
	}

	if len(s.Rules) == 0 {
		return registryScanning{}, xerrors.Wrap(errDeclShape, typ+" が rule を持ちません")
	}

	return s, nil
}

// isTraversal は、attr の式が root.name の参照そのものか。
func isTraversal(attr *hclsyntax.Attribute, root, name string) bool {
	if attr == nil {
		return false
	}

	st, ok := attr.Expr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(st.Traversal) != 2 || st.Traversal.RootName() != root {
		return false
	}

	a, ok := st.Traversal[1].(hcl.TraverseAttr)

	return ok && a.Name == name
}

func nestedOnly(b *hclsyntax.Block, where string, allowed []string, blocks ...string) error {
	if len(b.Labels) != 0 {
		return xerrors.Wrap(errDeclShape, where+" の "+b.Type+" がラベルを持ちます")
	}

	for name := range b.Body.Attributes {
		if !slices.Contains(allowed, name) {
			return xerrors.Wrap(errDeclShape, where+" の "+b.Type+" が読まない argument "+name+" を持ちます")
		}
	}

	for _, nested := range b.Body.Blocks {
		if !slices.Contains(blocks, nested.Type) {
			return xerrors.Wrap(errDeclShape, where+" の "+b.Type+" が読まない block "+nested.Type+" を持ちます")
		}
	}

	return nil
}

// requireAdminRole は、role が IAM では試す Action を許されていること: permissions boundary を持たず、付く managed policy が
// AWS の AdministratorAccess だけで、inline policy を持たない。読めないか崩れていれば errPrecondition か、読み取りの失敗。
func requireAdminRole(c *client, role, partition string) error {
	var got struct {
		Role *struct {
			Boundary *json.RawMessage `json:"PermissionsBoundary"`
		} `json:"Role"`
	}

	if err := c.read(&got, "iam", "get-role", "--role-name", role); err != nil {
		return quietAWS("iam get-role", err)
	}

	var attached struct {
		Policies *[]struct {
			ARN string `json:"PolicyArn"`
		} `json:"AttachedPolicies"`
		Truncated bool `json:"IsTruncated"`
	}

	if err := c.read(&attached, "iam", "list-attached-role-policies", "--role-name", role); err != nil {
		return quietAWS("iam list-attached-role-policies", err)
	}

	var inline struct {
		Names     *[]string `json:"PolicyNames"`
		Truncated bool      `json:"IsTruncated"`
	}

	if err := c.read(&inline, "iam", "list-role-policies", "--role-name", role); err != nil {
		return quietAWS("iam list-role-policies", err)
	}

	admin := "arn:" + partition + ":iam::aws:policy/AdministratorAccess"

	switch {
	case got.Role == nil, attached.Policies == nil, inline.Names == nil, attached.Truncated, inline.Truncated:
		return xerrors.Wrap(errAWSResponse, "role "+role+" の policy の一覧を読めない")
	case got.Role.Boundary != nil:
		return xerrors.Wrap(errPrecondition, "role "+role+" が permissions boundary を持つので、拒否が SCP によるものと読めない")
	case len(*attached.Policies) != 1 || (*attached.Policies)[0].ARN != admin:
		return xerrors.Wrap(errPrecondition, "role "+role+" に付く managed policy が AdministratorAccess だけではないので、IAM が試す Action を許すと読めない")
	case len(*inline.Names) != 0:
		return xerrors.Wrap(errPrecondition, "role "+role+" が inline policy を持つので、拒否が SCP によるものと読めない")
	}

	return nil
}
