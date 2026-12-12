package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// macieFile は、Macie の module を呼ぶ usecase の root のファイル（-usecase からの相対パス）。
	macieFile = "macie.tf"
	// sectoolRegionsFile は、使うリージョンを組む module を呼ぶ usecase の root のファイル（-usecase からの相対パス）。
	sectoolRegionsFile = "regions.tf"
	// macieModule は、Macie の組織の設定を置く module の名前。macieResource をリージョンの集合の引数 macieRegionsVariable で置く。
	macieModule          = "macie"
	macieModuleMain      = "main.tf"
	macieResource        = "aws_macie2_organization_configuration"
	macieRegionsVariable = "regions"
)

// macieMembersHint は、メンバーが Enabled でない行に添える、メンバーを足す入口（docs/setup/security-tooling.md）。
const macieMembersHint = "。メンバーでなければ make setup-security-tooling-macie-members で足す"

// Macie の状態の値（Amazon Macie API Reference の GetMacieSession・GetMember・GetAutomatedDiscoveryConfiguration）。
const (
	macieSessionEnabled   = "ENABLED"
	macieMemberEnabled    = "Enabled"
	macieDiscoveryEnabled = "ENABLED"
	// macieDiscoveryAll は、既に在るメンバーと新しいメンバーのすべてで自動の機微データ検出を有効にする値。
	macieDiscoveryAll = "ALL"
)

// readMacieRegions は、-usecase の Terraform から、Macie の組織の設定を置くリージョンの集合（aws の partition）を、整列して
// 読む。組織の設定の for_each が var.regions でないか、region が each.key でなければ errDeclShape（置くリージョンが読んだ
// 集合と違う宣言を、読めたものとして進めない）。
func readMacieRegions(o options) ([]string, error) {
	body, err := parseFile(o.readFile, path.Join(o.usecase, macieFile))
	if err != nil {
		return nil, err
	}

	module, err := singleModule(body, macieModule)
	if err != nil {
		return nil, err
	}

	// count や for_each を持つ module は、置かれないことがあり、読んだ集合が組織の設定を置くリージョンと限らない。
	for _, meta := range []string{"count", "for_each"} {
		if _, ok := module.Body.Attributes[meta]; ok {
			return nil, xerrors.Wrap(errDeclShape, "module "+macieModule+" が "+meta+" を持ちます")
		}
	}

	source, err := literalString(module.Body.Attributes["source"])
	if err != nil {
		return nil, err
	}

	main, err := parseFile(o.readFile, path.Join(o.usecase, source, macieModuleMain))
	if err != nil {
		return nil, err
	}

	res, err := singleResource(main, macieResource)
	if err != nil {
		return nil, err
	}

	if !isVariableRef(res.Body.Attributes["for_each"], macieRegionsVariable) || !isEachKey(res.Body.Attributes["region"]) {
		return nil, xerrors.Wrap(errDeclShape, macieResource+" の for_each が var."+macieRegionsVariable+" でないか、region が each.key ではありません")
	}

	regionsBody, err := parseFile(o.readFile, path.Join(o.usecase, sectoolRegionsFile))
	if err != nil {
		return nil, err
	}

	regions, err := moduleRegions(o, regionsBody, module, macieRegionsVariable)
	if err != nil {
		return nil, err
	}

	out := slices.Clone(regions["aws"])
	if len(out) == 0 {
		return nil, xerrors.Wrap(errDeclShape, "module "+macieModule+" の "+macieRegionsVariable+" に aws の集合がありません")
	}

	slices.Sort(out)

	return out, nil
}

// macieMembers は、共有のアカウントの ID の一覧から、Macie のメンバーにするアカウント（security のほかのすべて）の env から
// ID への対応を返す。管理アカウントは一覧に無い（メンバーにしない。security-tooling/ADR-0403）。1つも無ければ errAWSResponse
// （確かめる対象の無い確認を通さない）。
func macieMembers(ids map[string]string) (map[string]string, error) {
	members := map[string]string{}

	for env, id := range ids {
		if env != securityEnv {
			members[env] = id
		}
	}

	if len(members) == 0 {
		return nil, xerrors.Wrap(errAWSResponse, "ssm get-parameter: メンバーアカウントの ID の parameter に security のほかのアカウントがありません")
	}

	return members, nil
}

// requireSecurityCaller は、資格情報のアカウントの ID caller が、共有のアカウントの ID の一覧の security（Macie の委任管理者）の
// ID と一致することを確かめ、その ID を返す。一覧に security が無ければ errAWSResponse、一致しなければ errPrecondition。
func requireSecurityCaller(caller string, ids map[string]string) (string, error) {
	security, ok := ids[securityEnv]
	if !ok {
		return "", xerrors.Wrap(errAWSResponse, "ssm get-parameter: メンバーアカウントの ID の parameter に "+securityEnv+" がありません")
	}

	if caller != security {
		return "", xerrors.Wrap(errPrecondition, "資格情報のアカウントが、アカウントの ID の一覧の "+securityEnv+" ではありません")
	}

	return security, nil
}

// readMacieSessionStatus は、region の、資格情報のアカウントの Macie の session の状態。応答に status が無ければ errAWSResponse。
func readMacieSessionStatus(c *client, region string) (string, error) {
	var res struct {
		Status *string `json:"status"`
	}

	if err := c.readIn(region, &res, "macie2", "get-macie-session"); err != nil {
		return "", err
	}

	if res.Status == nil {
		return "", xerrors.Wrap(errAWSResponse, "macie2 get-macie-session（"+region+"）: status がありません")
	}

	return *res.Status, nil
}

// readMacieAutoEnable は、region の、委任管理者の組織の設定の autoEnable。応答に autoEnable が無ければ errAWSResponse。
func readMacieAutoEnable(c *client, region string) (bool, error) {
	var res struct {
		AutoEnable *bool `json:"autoEnable"`
	}

	if err := c.readIn(region, &res, "macie2", "describe-organization-configuration"); err != nil {
		return false, err
	}

	if res.AutoEnable == nil {
		return false, xerrors.Wrap(errAWSResponse, "macie2 describe-organization-configuration（"+region+"）: autoEnable がありません")
	}

	return *res.AutoEnable, nil
}

// readMacieMemberStatus は、region の、委任管理者から見たメンバー id の関係の状態。応答に relationshipStatus が無ければ
// errAWSResponse。
func readMacieMemberStatus(c *client, region, id string) (string, error) {
	var res struct {
		RelationshipStatus *string `json:"relationshipStatus"`
	}

	if err := c.readIn(region, &res, "macie2", "get-member", "--id", id); err != nil {
		return "", err
	}

	if res.RelationshipStatus == nil {
		return "", xerrors.Wrap(errAWSResponse, "macie2 get-member（"+region+"）: relationshipStatus がありません")
	}

	return *res.RelationshipStatus, nil
}

// automatedDiscovery は、委任管理者の自動の機微データ検出の設定（GetAutomatedDiscoveryConfiguration）。
type automatedDiscovery struct {
	status     string
	autoEnable string
}

// readAutomatedDiscovery は、region の自動の機微データ検出の設定。欄は大文字小文字まで一致する名前だけを読む
// （encoding/json の構造体への照合は大文字小文字を区別しない）。status が無いか空か、欄が文字列でなければ errAWSResponse。
// autoEnableOrganizationMembers は、無ければ空で返す（ALL でないので、判定は通さない）。
func readAutomatedDiscovery(c *client, region string) (automatedDiscovery, error) {
	var res map[string]json.RawMessage

	if err := c.readIn(region, &res, "macie2", "get-automated-discovery-configuration"); err != nil {
		return automatedDiscovery{}, err
	}

	where := "macie2 get-automated-discovery-configuration（" + region + "）"

	var status, autoEnable *string

	for key, v := range map[string]**string{"status": &status, "autoEnableOrganizationMembers": &autoEnable} {
		raw, ok := res[key]
		if !ok {
			continue
		}

		if err := json.Unmarshal(raw, v); err != nil {
			return automatedDiscovery{}, xerrors.Join(errAWSResponse, xerrors.Wrap(err, where+": "+key+" が文字列ではありません"))
		}
	}

	if status == nil || *status == "" {
		return automatedDiscovery{}, xerrors.Wrap(errAWSResponse, where+": status がありません")
	}

	d := automatedDiscovery{status: *status}
	if autoEnable != nil {
		d.autoEnable = *autoEnable
	}

	return d, nil
}

// judgeAutomatedDiscovery は、自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が ALL であるかと、その行。
// ALL の間はメンバーごとの状態を変えられないので、ALL であることがメンバーまで有効であることを表す（security-tooling/ADR-0403 決定8）。
func judgeAutomatedDiscovery(region string, d automatedDiscovery) (bool, string) {
	ok := d.status == macieDiscoveryEnabled && d.autoEnable == macieDiscoveryAll

	return ok, fmt.Sprintf("%s: 自動の機微データ検出が %s で、メンバーへの自動の有効化が %s", region, shown(statusWord, d.status), shown(statusWord, d.autoEnable))
}

// checkMacie は、使うリージョンの各リージョンで、security の Macie の session が ENABLED で、委任管理者の組織の設定の
// autoEnable が true で、共有のアカウントの ID の一覧の security のほかのアカウントのそれぞれが Macie のメンバーとして
// Enabled で、自動の機微データ検出が ENABLED かつメンバーへの自動の有効化が ALL であることを、読み取りだけで確かめる
// （security-tooling/ADR-0403）。読めなければ ❌ にする。
func checkMacie(o options, c *client, w io.Writer) error {
	caller, err := readCaller(c)
	if err != nil {
		return err
	}

	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	org, err := readOrgIdentity(c)
	if err != nil {
		return err
	}

	ids, err := readAccountIDsParameter(c, c.region, "aws", o.project, org.management)
	if err != nil {
		return err
	}

	if _, err := requireSecurityCaller(caller.account, ids); err != nil {
		return err
	}

	members, err := macieMembers(ids)
	if err != nil {
		return err
	}

	regions, err := readMacieRegions(o)
	if err != nil {
		return err
	}

	envs := make([]string, 0, len(members))
	for env := range members {
		envs = append(envs, env)
	}

	slices.Sort(envs)

	r := newReport(w, "Amazon Macie（security のアカウント、"+strings.Join(regions, "・")+"）")

	for _, region := range regions {
		if st, err := readMacieSessionStatus(c, region); err != nil {
			r.ng(region + ": security の Macie の session を読めない（" + quietAWS("読み取り", err).Error() + "）")
		} else {
			r.check(st == macieSessionEnabled, region+": security の Macie の session が "+shown(statusWord, st))
		}

		if on, err := readMacieAutoEnable(c, region); err != nil {
			r.ng(region + ": 組織の設定を読めない（" + quietAWS("読み取り", err).Error() + "）")
		} else {
			r.check(on, fmt.Sprintf("%s: 組織の設定の autoEnable が %t", region, on))
		}

		for _, env := range envs {
			st, err := readMacieMemberStatus(c, region, members[env])
			if err != nil {
				r.ng(region + ": " + env + " のメンバーの状態を読めない（" + quietAWS("読み取り", err).Error() + "）" + macieMembersHint)

				continue
			}

			line := region + ": " + env + " のメンバーの状態が " + shown(statusWord, st)
			if st != macieMemberEnabled {
				line += macieMembersHint
			}

			r.check(st == macieMemberEnabled, line)
		}

		d, err := readAutomatedDiscovery(c, region)
		if err != nil {
			r.ng(region + ": 自動の機微データ検出の設定を読めない（" + quietAWS("読み取り", err).Error() + "）")

			continue
		}

		r.check(judgeAutomatedDiscovery(region, d))
	}

	return r.result()
}
