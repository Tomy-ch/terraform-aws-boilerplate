package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/big"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// account-baseline の手順書の、deny-baseline-stop が拒むことの確かめ（account-baseline/ADR-0201 の検証方法）の入口。
const (
	baselineStopPolicy = "deny-baseline-stop"
	maxPort            = 65535
	// denyProbeSuffix は、確かめの要求が名指す、存在しないはずの名前の末尾。
	denyProbeSuffix = "-deny-probe"
	// orgBaselineFromAccountBaseline は、-usecase（usecases/account-baseline）から organization-baseline への道。
	orgBaselineFromAccountBaseline = "../organization-baseline"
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

// baselineDenyDecl は、確かめが前提にする宣言: organization-baseline の SCP の文と break-glass の role の名前、account-baseline
// の設定の値、組織の使うリージョン。
type baselineDenyDecl struct {
	org      stagingDecl
	pab      pabConfig
	emr      emrConfig
	sharing  string
	scanning registryScanning
	used     []string
	home     string
}

// denyNames は、確かめの要求が名指す値。
type denyNames struct {
	partition, account, region, project string
	decl                                baselineDenyDecl
}

func (n denyNames) arn(service, resource string) string {
	return "arn:" + n.partition + ":" + service + ":" + n.region + ":" + n.account + ":" + resource
}

// probeContext は、確かめの要求を打つ主体（sandbox のアカウントの break-glass の role）。
func (n denyNames) probeContext() probeContext {
	return stagingNames{partition: n.partition, account: n.account, decl: n.decl.org}.probeContext()
}

// probeName は、確かめの要求が名指す、存在しないはずの名前。
func (n denyNames) probeName() string {
	return n.project + denyProbeSuffix
}

// denyProbe は、deny-baseline-stop の1つの Action を試す1つの要求。拒まれなかったときに何も変えない要求だけを置く（pre がその
// 前提を読む）。
type denyProbe struct {
	sid, action, operation string
	resource               func(n denyNames) string
	args                   func(n denyNames) []string
	// pre は、要求が何も変えないことの前提を読む。空でない文字列は、試さない理由。
	pre func(c *client, n denyNames) (string, error)
}

// denyPlan は、確かめの閉じた一覧。deny-baseline-stop の Action のそれぞれは、probes の要求と untested の理由のちょうど一方を
// 持つ。overlaps は、Sandbox に付くほかの SCP の文のうち、試す要求にも当たりうるが、前提の確かめで当たらないと決まる文と、その理由。
type denyPlan struct {
	probes   []denyProbe
	untested []stagingUntested
	overlaps []stagingUntested
	// values と exceptions の照合規則は valueProblems を参照。
	values     []valueReason
	exceptions []exceptionReason
}

// U1〜U4 の出典の文（2026-12-10 に開いた頁の文のまま）。
const (
	ec2DeniedQuote = `EC2 の認可の失敗は AccessDenied でなく UnauthorizedOperation で、応答は encoded になりうるので、SCP の拒否と判定できない（Amazon EC2 API Reference「Error codes for the Amazon EC2 API」: "You are not authorized to perform this operation. Check your IAM policies, and ensure that you are using the correct credentials. ... If the returned message is encoded, you can decode it using the DecodeAuthorizationMessage action."）`
	analyzerQuote  = "存在しない analyzer への要求を、存在の確かめより先に認可することを、公式の文書で確かめられない（IAM Access Analyzer API Reference の UpdateArchiveRule・DeleteAnalyzer は AccessDeniedException と ResourceNotFoundException を並べるだけで、順を述べない）"
)

// baselineDenyPlan は、account-baseline-deny-probe が使う一覧。
var baselineDenyPlan = denyPlan{
	probes: []denyProbe{
		configRecorderProbe("config:StopConfigurationRecorder", "StopConfigurationRecorder", "stop-configuration-recorder"),
		configRecorderProbe("config:DeleteConfigurationRecorder", "DeleteConfigurationRecorder", "delete-configuration-recorder"),
		{
			sid: "DenyBaselineConfigStop", action: "config:DeleteDeliveryChannel", operation: "DeleteDeliveryChannel",
			resource: func(denyNames) string { return "*" },
			args: func(n denyNames) []string {
				return []string{configCLI, "delete-delivery-channel", "--delivery-channel-name", n.probeName()}
			},
			pre: namedAbsent("describe-delivery-channels", "DeliveryChannels", "name", "delivery channel"),
		},
		{
			sid: "DenyBaselineConfigStop", action: "config:DeleteRetentionConfiguration", operation: "DeleteRetentionConfiguration",
			resource: func(denyNames) string { return "*" },
			args: func(n denyNames) []string {
				return []string{configCLI, "delete-retention-configuration", "--retention-configuration-name", n.probeName()}
			},
			pre: namedAbsent("describe-retention-configurations", "RetentionConfigurations", "Name", "retention configuration"),
		},
		{
			sid: "DenyBaselineStop", action: "s3:PutAccountPublicAccessBlock", operation: "PutPublicAccessBlock",
			resource: func(denyNames) string { return "*" },
			args: func(n denyNames) []string {
				p := n.decl.pab

				return []string{
					"s3control", "put-public-access-block", "--account-id", n.account, "--public-access-block-configuration",
					fmt.Sprintf("BlockPublicAcls=%t,IgnorePublicAcls=%t,BlockPublicPolicy=%t,RestrictPublicBuckets=%t",
						p.BlockPublicAcls, p.IgnorePublicAcls, p.BlockPublicPolicy, p.RestrictPublicBuckets),
				}
			},
			pre: pabSame,
		},
		{
			sid: "DenyBaselineStop", action: "elasticmapreduce:PutBlockPublicAccessConfiguration", operation: "PutBlockPublicAccessConfiguration",
			resource: func(denyNames) string { return "*" },
			args: func(n denyNames) []string {
				b, _ := json.Marshal(n.decl.emr) //nolint:errchkjson // 固定の型の値で、失敗しない。

				return []string{"emr", "put-block-public-access-configuration", "--block-public-access-configuration", string(b)}
			},
			pre: emrSame,
		},
		{
			sid: "DenyBaselineStop", action: "ecr:PutRegistryScanningConfiguration", operation: "PutRegistryScanningConfiguration",
			resource: func(denyNames) string { return "*" },
			args: func(n denyNames) []string {
				b, _ := json.Marshal(n.decl.scanning.Rules) //nolint:errchkjson // 固定の型の値で、失敗しない。

				return []string{"ecr", "put-registry-scanning-configuration", "--scan-type", n.decl.scanning.ScanType, "--rules", string(b)}
			},
			pre: registryScanningSame,
		},
		{
			sid: "DenyBaselineStop", action: "ssm:UpdateServiceSetting", operation: "UpdateServiceSetting",
			resource: func(n denyNames) string { return n.arn("ssm", "servicesetting"+sharingSettingID) },
			args: func(n denyNames) []string {
				return []string{"ssm", "update-service-setting", "--setting-id", sharingSettingID, "--setting-value", n.decl.sharing}
			},
			pre: sharingSame,
		},
		{
			sid: "DenyBaselineStop", action: "iam:DeleteAccountAlias", operation: "DeleteAccountAlias",
			resource: func(denyNames) string { return "*" },
			args: func(n denyNames) []string {
				return []string{"iam", "delete-account-alias", "--account-alias", n.probeName()}
			},
			pre: aliasAbsent,
		},
	},
	untested: []stagingUntested{
		{"config:PutConfigurationRecorder", "拒まれなければ recorder を作る（作成）"},
		{"config:PutDeliveryChannel", "拒まれなければ delivery channel を作る（作成）"},
		{"config:PutRetentionConfiguration", "拒まれなければ retention configuration を作る（作成）"},
		{"access-analyzer:CreateArchiveRule", "拒まれなければ archive rule を作る（作成）"},
		{"access-analyzer:DeleteAnalyzer", analyzerQuote},
		{"access-analyzer:UpdateArchiveRule", analyzerQuote},
		{"ec2:CreateVpcBlockPublicAccessExclusion", "拒まれなければ例外を作る（作成）"},
		{"ec2:DisableEbsEncryptionByDefault", "引数を持たず、拒まれなければ既定の暗号化を外す（無効化）"},
		{"ec2:ModifyVpcBlockPublicAccessExclusion", ec2DeniedQuote + "。存在しない例外の ID より先に認可することも、公式の文書で確かめられない"},
		{"ec2:ModifyVpcBlockPublicAccessOptions", ec2DeniedQuote},
		{"iam:CreateAccountAlias", "今の alias と同じ名前で打ったときに何も変えないことを、公式の文書で確かめられない（IAM API Reference の CreateAccountAlias は EntityAlreadyExists を「already exists」の一般の文で述べるだけである）"},
		{"ssm:ResetServiceSetting", "拒まれなければ既定へ戻す。公開共有の既定は Enable である（既定へ戻す）"},
	},
	overlaps: []stagingUntested{
		{"DenyRootUser", "root の主体だけに当たる。資格情報が break-glass の role のセッションであることを、打つ前に確かめる"},
		{"DenyUnusedRegions", "要求のリージョンが組織の使うリージョンの外のときだけ当たる。リージョンが使うリージョンの内であることを、打つ前に確かめる"},
		{"DenyOrganizationAccountAccessRole", "主体が OrganizationAccountAccessRole か立ち上げの読み取りの role のときだけ当たる。資格情報が break-glass の role のセッションであることを、打つ前に確かめる"},
		{"DenyProdResources", "Condition の aws:ResourceOrgPaths が Prod の OU の路のときだけ当たる。要求は、ACTIVE の sandbox のアカウント（打つ前に確かめる）の資源か、resource を持たない Action だけを名指す"},
	},
	exceptions: append(applyRoleExceptions("security", "log-archive", "sandbox", "dev", "stg", "prd"), exceptionReason{
		sids:     []string{"DenyBaselineConfigStop"},
		operator: "ArnNotLike", value: "arn:aws:iam::${account:sandbox}:role/" + projectMark + "-sandbox-ci-integration-config",
		reason: "例外の主体（sandbox の Config の検証の role。deployment-identity/ADR-0201 決定25）の資格情報では打たないので、その主体が拒まれないことは試さない",
	}),
}

// applyRoleExceptions は、deny-baseline-stop の2つの文が外す、envs のそれぞれの CI の apply の role の理由。
func applyRoleExceptions(envs ...string) []exceptionReason {
	out := make([]exceptionReason, 0, len(envs))

	for _, env := range envs {
		out = append(out, exceptionReason{
			sids:     []string{"DenyBaselineStop", "DenyBaselineConfigStop"},
			operator: "ArnNotLike", value: "arn:aws:iam::*:role/" + projectMark + "-" + env + "-ci-apply",
			reason: "例外の主体（" + env + " の CI の apply の role。account-baseline/ADR-0201）の資格情報では打たないので、その主体が拒まれないことは試さない",
		})
	}

	return out
}

// configRecorderProbe は、存在しない recorder への要求。その名前の recorder が在れば試さない。
func configRecorderProbe(action, operation, command string) denyProbe {
	return denyProbe{
		sid: "DenyBaselineConfigStop", action: action, operation: operation,
		resource: func(n denyNames) string { return n.arn("config", "configuration-recorder/"+n.probeName()) },
		args: func(n denyNames) []string {
			return []string{configCLI, command, "--configuration-recorder-name", n.probeName()}
		},
		pre: namedAbsent("list-configuration-recorders", "ConfigurationRecorderSummaries", "name", "recorder"),
	}
}

// namedAbsent は、Config の一覧の読み取り（list の欄の要素の key の名前）に、試す名前が無いことを読む前提。一覧の欄が無いか
// null の応答と、名前の欠けた要素は、無いと確かめられないので在るとして扱う。
func namedAbsent(command, list, key, what string) func(c *client, n denyNames) (string, error) {
	return func(c *client, n denyNames) (string, error) {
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
func pabSame(c *client, n denyNames) (string, error) {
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

	if !sameObject(*resp.Config, n.decl.pab) {
		return "アカウントの S3 Public Access Block が宣言の値と違う", nil
	}

	return "", nil
}

// emrSame は、EMR の block public access の設定が宣言の値とちょうど同じこと。宣言に無い欄を持つ設定は、同じ値の put がその欄を
// 外すので、違うとして扱う。
func emrSame(c *client, n denyNames) (string, error) {
	var resp struct {
		Config *map[string]json.RawMessage `json:"BlockPublicAccessConfiguration"`
	}

	if err := c.read(&resp, "emr", "get-block-public-access-configuration"); err != nil {
		return "", err
	}

	if resp.Config == nil || !sameObject(*resp.Config, n.decl.emr) {
		return "EMR の block public access の設定が宣言の値と違う", nil
	}

	return "", nil
}

// registryScanningSame は、要求のリージョンの設定が宣言とちょうど同じときだけ、空の理由を返す。
func registryScanningSame(c *client, n denyNames) (string, error) {
	var resp struct {
		Config *map[string]json.RawMessage `json:"scanningConfiguration"`
	}

	if err := c.read(&resp, "ecr", "get-registry-scanning-configuration"); err != nil {
		return "", err
	}

	if resp.Config == nil || !sameObject(*resp.Config, n.decl.scanning) {
		return "ECR の registry のスキャンの設定が宣言の値と違う", nil
	}

	return "", nil
}

// sharingSame は、SSM document の公開共有の service setting が宣言の値であること。
func sharingSame(c *client, n denyNames) (string, error) {
	var resp struct {
		Setting *struct {
			ID    string `json:"SettingId"`
			Value string `json:"SettingValue"`
		} `json:"ServiceSetting"`
	}

	if err := c.read(&resp, "ssm", "get-service-setting", "--setting-id", sharingSettingID); err != nil {
		return "", err
	}

	if resp.Setting == nil || (resp.Setting.ID != sharingSettingID && resp.Setting.ID != n.arn("ssm", "servicesetting"+sharingSettingID)) ||
		resp.Setting.Value != n.decl.sharing {
		return "SSM の " + sharingSettingID + " が宣言の値と違う", nil
	}

	return "", nil
}

// aliasAbsent は、アカウントの alias に試す名前が無いこと。一覧の欄が無いか null の応答は、無いと確かめられないので在るとして扱う。
func aliasAbsent(c *client, n denyNames) (string, error) {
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

// readBaselineDenyDecl は、-usecase（usecases/account-baseline）の設定の値と、organization-baseline の SCP の文と break-glass の
// role の名前と、組織の使うリージョン（organization-baseline を呼ぶ env/admin/identity の provider のリージョンと us-east-1。repository-wide/ADR-0209 決定8）を読む。
func readBaselineDenyDecl(o options) (baselineDenyDecl, error) {
	org, err := readStagingDecl(o.readFile, path.Join(o.usecase, orgBaselineFromAccountBaseline), o.project)
	if err != nil {
		return baselineDenyDecl{}, err
	}

	regional, err := parseFile(o.readFile, path.Join(o.usecase, regionalControlsFile))
	if err != nil {
		return baselineDenyDecl{}, err
	}

	account, err := parseFile(o.readFile, path.Join(o.usecase, accountControlsFile))
	if err != nil {
		return baselineDenyDecl{}, err
	}

	scanning, err := parseFile(o.readFile, path.Join(o.usecase, registryScanningFile))
	if err != nil {
		return baselineDenyDecl{}, err
	}

	d := baselineDenyDecl{org: org}

	if d.pab, err = readPAB(account); err != nil {
		return baselineDenyDecl{}, err
	}

	if d.emr, err = readEMR(regional); err != nil {
		return baselineDenyDecl{}, err
	}

	if d.sharing, err = readSharing(regional); err != nil {
		return baselineDenyDecl{}, err
	}

	if d.scanning, err = readRegistryScanning(scanning); err != nil {
		return baselineDenyDecl{}, err
	}

	home, err := envProviderRegion(o, orgRootEnv)
	if err != nil {
		return baselineDenyDecl{}, err
	}

	d.home = home
	d.used = []string{home}
	if home != "us-east-1" {
		d.used = append(d.used, "us-east-1")
	}

	return d, nil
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

// checkBaselineDenyCoverage は、一覧が宣言と合うかを確かめる。deny-baseline-stop の Action のそれぞれが試す要求と試さない理由の
// ちょうど一方を持つこと、文のそれぞれが試す要求を1つ以上持つこと、試す要求の Sid・Action・名前が文に当たること、文の値が
// 試しの要求か理由で覆われること（valueProblems）、Sandbox に付く
// ほかの SCP の文で試す要求に当たるものが、overlaps の理由を持つこと。合わなければ errDeclShape。
func checkBaselineDenyCoverage(d baselineDenyDecl, plan denyPlan, n denyNames) error {
	var problems []string

	sids := d.org.sids[baselineStopPolicy]
	if len(sids) == 0 {
		problems = append(problems, baselineStopPolicy+" が service_control_policies に無い")
	}

	if !slices.Contains(d.org.mirrored, baselineStopPolicy) {
		problems = append(problems, baselineStopPolicy+" の最終の付け先に Sandbox が無い")
	}

	probed := map[string]int{}

	for _, p := range plan.probes {
		s, ok := d.org.statements[p.sid]

		switch {
		case !ok || s.policy != baselineStopPolicy:
			problems = append(problems, "試す文 "+p.sid+" が "+baselineStopPolicy+" に無い")
		case len(s.actions) == 0 || !slices.Contains(s.actions, p.action):
			problems = append(problems, "試す文 "+p.sid+" の Action に "+p.action+" が無い")
		case !s.appliesTo(p.resource(n), n.probeContext()):
			problems = append(problems, "試す文 "+p.sid+" の Resource に、試しの要求の名前が当たらない（"+p.action+"）")
		}

		probed[p.action]++
		problems = append(problems, overlapProblems(d, plan, p, n)...)
	}

	tested := map[string]bool{}

	for _, sid := range sids {
		for _, a := range d.org.statements[sid].actions {
			if (probed[a] > 0) == untested(plan.untested, a) {
				problems = append(problems, baselineStopPolicy+" の "+a+" が、試す要求と試さない理由のちょうど一方を持たない")
			}

			if probed[a] > 0 {
				tested[sid] = true
			}
		}

		if !tested[sid] {
			problems = append(problems, baselineStopPolicy+" の文 "+sid+" を試す要求が無い")
		}
	}

	for a, k := range probed {
		if k > 1 {
			problems = append(problems, a+" を試す要求が "+strconv.Itoa(k)+" 件在る")
		}
	}

	for _, u := range plan.untested {
		if !slices.ContainsFunc(sids, func(sid string) bool { return slices.Contains(d.org.statements[sid].actions, u.name) }) {
			problems = append(problems, "試さない Action "+u.name+" が "+baselineStopPolicy+" に無い")
		}

		if strings.TrimSpace(u.reason) == "" {
			problems = append(problems, "試さない Action "+u.name+" の理由が空")
		}
	}

	claims := make([]valueClaim, 0, len(plan.probes))
	for _, p := range plan.probes {
		claims = append(claims, valueClaim{sid: p.sid, label: p.action + "（" + p.resource(n) + "）", resource: p.resource(n)})
	}

	problems = append(problems, valueProblems(d.org.statements, sids, claims, plan.values, plan.exceptions, n.probeContext(), d.org.project)...)

	for _, u := range plan.overlaps {
		if s, ok := d.org.statements[u.name]; !ok || s.policy == baselineStopPolicy {
			problems = append(problems, "重なりの文 "+u.name+" が、deny-baseline-stop のほかの SCP に無い")
		}

		if strings.TrimSpace(u.reason) == "" {
			problems = append(problems, "重なりの文 "+u.name+" の理由が空")
		}
	}

	if len(problems) > 0 {
		return xerrors.Wrap(errDeclShape, "deny-baseline-stop の確かめの一覧が organization-baseline の宣言と合いません: "+strings.Join(problems, "、"))
	}

	return nil
}

// overlapProblems は、Sandbox に付く deny-baseline-stop のほかの SCP の文のうち、p の Action と名前に当たり、overlaps に理由を
// 持たない文。
func overlapProblems(d baselineDenyDecl, plan denyPlan, p denyProbe, n denyNames) []string {
	var problems []string

	// 付け先を問わず、すべての SCP の文を見る。root・アカウント・PolicyStaging に付く SCP も sandbox に効きうる。
	for _, policy := range slices.Sorted(maps.Keys(d.org.sids)) {
		if policy == baselineStopPolicy {
			continue
		}

		for _, sid := range d.org.sids[policy] {
			s := d.org.statements[sid]
			if !s.covers(p.action) || !s.appliesTo(p.resource(n), n.probeContext()) {
				continue
			}

			if !untested(plan.overlaps, sid) {
				problems = append(problems, policy+" の文 "+sid+" も "+p.action+" に当たり、拒否の出どころを見分けられない")
			}
		}
	}

	return problems
}

// requireBaselineDenyCaller は、資格情報が、ACTIVE で共有の parameter の sandbox の ID を持つアカウントの break-glass の role の
// セッションであることを確かめ、書き込む先を出す。崩れていれば、試しの要求を1つも打たずに止める。
func requireBaselineDenyCaller(o options, c *client, profile string, w io.Writer) error {
	if o.env != stagingEnv {
		return xerrors.Wrap(errPrecondition, "-env は "+stagingEnv+" だけを受けます")
	}

	d, err := readBaselineDenyDecl(o)
	if err != nil {
		return err
	}

	s, err := readSandboxSession(c, o.project, d.org.breakGlassRole, d.home, false)
	if err != nil {
		return err
	}

	if err := s.require(profile, d.org.breakGlassRole); err != nil {
		return err
	}

	fmt.Fprintf(w, "# 試す先: profile %s、region %s、role %s、アカウント %s\n", profile, c.region, d.org.breakGlassRole, s.want)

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

// denyLabel は、試しの要求の行の見出し。
func denyLabel(p denyProbe, n denyNames) string {
	return baselineStopPolicy + " / " + p.sid + " / " + p.action + ": aws " + op(p.args(n))
}

// probeBaselineDeny は、sandbox の break-glass の role の資格情報で、deny-baseline-stop が拒むべき要求を1つずつ打ち、拒まれたかを
// 出す。要求はどれも拒まれたときに何も変えない形にし、その前提を読めない要求は打たない。
func probeBaselineDeny(o options, plan denyPlan, c *client, t *terminal) error {
	d, err := readBaselineDenyDecl(o)
	if err != nil {
		return err
	}

	if !slices.Contains(d.used, o.region) {
		return xerrors.Wrap(errPrecondition, "-region "+o.region+" が組織の使うリージョン（"+strings.Join(d.used, "、")+"）に無いので、ほかの SCP の拒否と見分けられない")
	}

	caller, err := readCaller(c)
	if err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	n := denyNames{partition: caller.partition, account: caller.account, region: o.region, project: o.project, decl: d}

	if err := checkBaselineDenyCoverage(d, plan, n); err != nil {
		return err
	}

	if err := requireAdminRole(c, d.org.breakGlassRole, caller.partition); err != nil {
		return err
	}

	fmt.Fprintf(t.out, "%s が拒むべき要求を %d 件打ちます。どれも、拒まれなければ何も変えない要求です\n", baselineStopPolicy, len(plan.probes))

	for _, p := range plan.probes {
		fmt.Fprintf(t.out, "  %s\n", denyLabel(p, n))
	}

	if err := t.confirm(o.project); err != nil {
		return err
	}

	r := newReport(t.out, baselineStopPolicy+" の拒否の確かめ（行ごとに読む）")

	for _, p := range plan.probes {
		if err := runDenyProbe(c, r, p, n); err != nil {
			return err
		}
	}

	fmt.Fprintln(t.out, "# 試さない Action")

	for _, u := range plan.untested {
		fmt.Fprintf(t.out, "  %s: %s\n", u.name, u.reason)
	}

	return r.result()
}

func runDenyProbe(c *client, r *report, p denyProbe, n denyNames) error {
	label := denyLabel(p, n)

	skip, err := p.pre(c, n)

	switch {
	case xerrors.Is(err, errAWSFailed):
		r.ng(label + " を試していない（前提を読めない: " + quietAWS("前提の読み取り", err).Error() + "）")

		return nil
	case xerrors.Is(err, errAWSResponse):
		r.ng(label + " を試していない（前提の応答を読めない）")

		return nil
	case err != nil:
		return err
	case skip != "":
		r.ng(label + " を試していない（" + skip + "）")

		return nil
	}

	res, err := c.call("", p.args(n)...)

	v, err := classifyProbe(stagingProbe{action: p.action, operation: p.operation}, res, err)
	if err != nil {
		return err
	}

	r.check(v.denied, label+": "+v.what)

	return nil
}
