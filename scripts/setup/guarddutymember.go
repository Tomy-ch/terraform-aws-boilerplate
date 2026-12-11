package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// guardDutyRole は、guardduty.amazonaws.com の service-linked role の名前。
const guardDutyRole = "AWSServiceRoleForAmazonGuardDuty"

// guardDutyAPIFeatures は、policy の保護プランの key から、guardduty get-detector の Features の Name へ。GuardDuty の
// 文書はこの対応を述べておらず、名前の似かたから置いた仮説である。外れていれば、その保護プランの行が ❌ になり、
// 観測した Name の一覧が出る。
var guardDutyAPIFeatures = map[string][]string{
	"foundational":           {"CLOUD_TRAIL", "DNS_LOGS", "FLOW_LOGS"},
	"s3_data_events":         {"S3_DATA_EVENTS"},
	"eks_audit_logs":         {"EKS_AUDIT_LOGS"},
	"ebs_malware_protection": {"EBS_MALWARE_PROTECTION"},
	"rds_login_events":       {"RDS_LOGIN_EVENTS"},
	"lambda_network_logs":    {"LAMBDA_NETWORK_LOGS"},
	"ai_protection":          {"AI_PROTECTION"},
	guardDutyRuntime:         {"RUNTIME_MONITORING"},
}

// guardDutyAPIAgents は、policy の runtime_monitoring の agent の key から、RUNTIME_MONITORING の AdditionalConfiguration の
// Name へ。guardDutyAPIFeatures と同じく仮説である。
var guardDutyAPIAgents = map[string]string{
	"eks_addon_management":         "EKS_ADDON_MANAGEMENT",
	"ec2_agent_management":         "EC2_AGENT_MANAGEMENT",
	"ecs_fargate_agent_management": "ECS_FARGATE_AGENT_MANAGEMENT",
}

// guardDutyAPINames は、宣言の保護プラン（runtime_monitoring を含む）と agent の、get-detector の名前。対応表に無い key が
// 在れば errDeclShape。
func guardDutyAPINames(d guardDutyDecl) ([]string, []string, error) {
	var features, agents []string

	for _, f := range append(slices.Clone(d.features), guardDutyRuntime) {
		names, ok := guardDutyAPIFeatures[f]
		if !ok {
			return nil, nil, xerrors.Wrap(errDeclShape, "locals の guardduty_features に、get-detector の名前を知らない保護プラン "+f+" が在ります")
		}

		features = append(features, names...)
	}

	for _, a := range d.agents {
		name, ok := guardDutyAPIAgents[a]
		if !ok {
			return nil, nil, xerrors.Wrap(errDeclShape, "locals の guardduty_runtime_agents に、get-detector の名前を知らない agent "+a+" が在ります")
		}

		agents = append(agents, name)
	}

	return features, agents, nil
}

// guardDutyFeature は、get-detector の Features の1つ。
type guardDutyFeature struct {
	Name                    string                 `json:"Name"`
	Status                  string                 `json:"Status"`
	ManagedBy               string                 `json:"ManagedBy"`
	AdditionalConfiguration []guardDutyAgentConfig `json:"AdditionalConfiguration"`
}

type guardDutyAgentConfig struct {
	Name   string `json:"Name"`
	Status string `json:"Status"`
}

// guardDutyDetector は、1つのリージョンの detector の状態と保護プラン。
type guardDutyDetector struct {
	status   string
	features []guardDutyFeature
}

// readGuardDutyDetector は、region の detector をちょうど1つ読む。detector が1つでなければ、その数を返して get-detector を
// 呼ばない。一覧・Status・Features の欠けた応答、空の detector の ID、Name か Status の欠けた保護プランと追加の設定、同じ
// 名前の保護プランと、1つの保護プランの中の同じ名前の追加の設定の重複は errAWSResponse（欠けを無効と読まない）。
func readGuardDutyDetector(c *client, region string) (guardDutyDetector, int, error) {
	var list struct {
		DetectorIDs *[]string `json:"DetectorIds"`
	}

	if err := c.readIn(region, &list, "guardduty", "list-detectors"); err != nil {
		return guardDutyDetector{}, 0, quietAWS("guardduty list-detectors（"+region+"）", err)
	}

	if list.DetectorIDs == nil {
		return guardDutyDetector{}, 0, xerrors.Wrap(errAWSResponse, "guardduty list-detectors（"+region+"）: DetectorIds がありません")
	}

	if slices.Contains(*list.DetectorIDs, "") {
		return guardDutyDetector{}, 0, xerrors.Wrap(errAWSResponse, "guardduty list-detectors（"+region+"）: 空の detector の ID が在ります")
	}

	if n := len(*list.DetectorIDs); n != 1 {
		return guardDutyDetector{}, n, nil
	}

	what := "guardduty get-detector（" + region + "）"

	var resp struct {
		Status   string              `json:"Status"`
		Features *[]guardDutyFeature `json:"Features"`
	}

	if err := c.readIn(region, &resp, "guardduty", "get-detector", "--detector-id", (*list.DetectorIDs)[0]); err != nil {
		return guardDutyDetector{}, 1, quietAWS(what, err)
	}

	if resp.Status == "" || resp.Features == nil {
		return guardDutyDetector{}, 1, xerrors.Wrap(errAWSResponse, what+": Status か Features がありません")
	}

	var seen []string

	for _, f := range *resp.Features {
		if f.Name == "" || f.Status == "" || slices.Contains(seen, f.Name) {
			return guardDutyDetector{}, 1, xerrors.Wrap(errAWSResponse, what+": Name か Status の無い保護プランか、同じ名前の保護プランが在ります")
		}

		seen = append(seen, f.Name)

		var agents []string

		for _, a := range f.AdditionalConfiguration {
			if a.Name == "" || a.Status == "" || slices.Contains(agents, a.Name) {
				return guardDutyDetector{}, 1, xerrors.Wrap(errAWSResponse, what+": "+f.Name+" の追加の設定に、Name か Status の無いものか、同じ名前のものが在ります")
			}

			agents = append(agents, a.Name)
		}
	}

	return guardDutyDetector{status: resp.Status, features: *resp.Features}, 1, nil
}

// off は、names のうち、ENABLED でない保護プランを「名前=状態」で並べる（無いものは「名前=無い」）。
func (d guardDutyDetector) off(names []string) []string {
	var out []string

	for _, n := range names {
		st := "無い"

		for _, f := range d.features {
			if f.Name == n {
				st = f.Status
			}
		}

		if st != "ENABLED" {
			out = append(out, n+"="+st)
		}
	}

	return out
}

// agentsOff は、RUNTIME_MONITORING の追加の設定のうち、names の ENABLED でないものを「名前=状態」で並べる。
func (d guardDutyDetector) agentsOff(names []string) []string {
	var out []string

	for _, n := range names {
		st := "無い"

		for _, f := range d.features {
			if f.Name != guardDutyAPIFeatures[guardDutyRuntime][0] {
				continue
			}

			for _, a := range f.AdditionalConfiguration {
				if a.Name == n {
					st = a.Status
				}
			}
		}

		if st != "ENABLED" {
			out = append(out, n+"="+st)
		}
	}

	return out
}

// observedAgents は、RUNTIME_MONITORING の追加の設定を「名前=状態」で並べる。
func (d guardDutyDetector) observedAgents() []string {
	var out []string

	for _, f := range d.features {
		if f.Name != guardDutyAPIFeatures[guardDutyRuntime][0] {
			continue
		}

		for _, a := range f.AdditionalConfiguration {
			out = append(out, a.Name+"="+a.Status)
		}
	}

	return out
}

// observed は、判定しない観測: 保護プランごとの「名前 状態 ManagedBy」と、宣言の名前の外の保護プランの名前。
func (d guardDutyDetector) observed(declared []string) (string, []string) {
	parts := make([]string, 0, len(d.features))

	var extra []string

	for _, f := range d.features {
		managed := f.ManagedBy
		if managed == "" {
			managed = "欄が無い"
		}

		parts = append(parts, f.Name+" "+f.Status+" ManagedBy="+managed)

		if !slices.Contains(declared, f.Name) {
			extra = append(extra, f.Name)
		}
	}

	return joinOrNone(parts), extra
}

// requireGuardDutyMember は、-env が宣言のメンバーの env か管理アカウントの env（managementEnv）であり（違えば AWS を呼ばずに
// errDeclShape）、資格情報のアカウント（sts get-caller-identity の Account）が、メンバーでは管理アカウントが組織へ共有する
// アカウントの ID の対応表（readAccountIDs）の -env の ID と、管理アカウントの env では組織の管理アカウント（readOrgIdentity）と
// 同じで（管理アカウントの env でも対応表を読み、memberEnvsByID に通し、宣言のメンバーの env がすべて在ることを求める。この
// project の対応表を持たない組織の管理アカウントでは止まる）、ACTIVE であることを確かめ、資格情報の partition を返す。名前では確かめない（別のアカウントが同じ名前を持ちうる）。
// 対応表が memberEnvsByID に通らなければ errAWSResponse、対応表に -env が無いか、ID が違うか、ACTIVE でなければ
// errPrecondition。ID は出力にもエラーの文にも出さない。
func requireGuardDutyMember(o options, c *client, org organization) (string, error) {
	management := o.env == managementEnv
	if !management && !slices.ContainsFunc(org.members, func(d memberAccount) bool { return d.env == o.env }) {
		return "", xerrors.Wrap(errDeclShape, "-env "+o.env+" は、宣言のメンバーアカウントの env でも管理アカウントの env（"+managementEnv+"）でもありません")
	}

	caller, err := readCaller(c)
	if err != nil {
		return "", quietAWS("sts get-caller-identity", err)
	}

	ident, err := readOrgIdentity(c)
	if err != nil {
		return "", err
	}

	if management && caller.account != ident.management {
		return "", xerrors.Wrap(errPrecondition, "資格情報のアカウントは、組織の管理アカウントではありません。管理アカウントの read-only の profile を渡してください")
	}

	// 管理アカウントでも対応表を読む。対応表は organization-baseline がその組織の管理アカウントに置くので、読めることが、
	// 資格情報のアカウントがこの project の組織の管理アカウントであることの裏づけになる。
	ids, err := readAccountIDs(c, caller.partition, o.project, ident.management)
	if err != nil {
		return "", err
	}

	want := accountName(o.project, o.env)

	envOf, err := memberEnvsByID(ids, ident.management)
	if err != nil {
		return "", err
	}

	if management {
		var missing []string

		for _, m := range org.members {
			if _, ok := ids[m.env]; !ok {
				missing = append(missing, m.env)
			}
		}

		if len(missing) > 0 {
			return "", xerrors.Wrap(errPrecondition, "組織が共有するアカウントの ID の対応表に、宣言のメンバーの env "+strings.Join(missing, "・")+" がありません")
		}

		return caller.partition, requireActiveAccount(c, accountName(o.project, o.env))
	}

	if _, ok := ids[o.env]; !ok {
		return "", xerrors.Wrap(errPrecondition, "組織が共有するアカウントの ID の対応表に env "+o.env+" がありません")
	}

	if got := envOf[caller.account]; got != o.env {
		now := "対応表に無いアカウント"
		if got != "" {
			now = "対応表の " + accountName(o.project, got)
		}

		return "", xerrors.Wrap(errPrecondition, "資格情報のアカウントは、組織が共有する対応表の "+want+" の ID ではありません（今: "+now+"）。そのアカウントの read-only の profile を渡してください")
	}

	return caller.partition, requireActiveAccount(c, want)
}

// requireActiveAccount は、資格情報のアカウント（name は文言に出す名前）が ACTIVE であることを確かめる。読めなければその誤り、
// ACTIVE でなければ errPrecondition。
func requireActiveAccount(c *client, name string) error {
	var account struct {
		State string `json:"AccountState"`
	}

	if err := c.read(&account, "account", "get-account-information"); err != nil {
		return quietAWS("account get-account-information", err)
	}

	if account.State != "ACTIVE" {
		return xerrors.Wrap(errPrecondition, "資格情報のアカウント "+name+" が ACTIVE ではありません（今: "+account.State+"）")
	}

	return nil
}

// checkGuardDutyMember は、アカウント（メンバーと管理アカウント）の側の受け入れの確認: 資格情報が ACTIVE の <project>-<env> の
// アカウントのものであること（requireGuardDutyMember）を確かめてから、宣言のリージョン（資格情報の partition の集合）のそれぞれで、detector がちょうど1つ ENABLED で在り、宣言の
// 保護プランと Runtime Monitoring の agent の管理が ENABLED であることと、GuardDuty の service-linked role が在ることを見る。
// 保護プランごとの ManagedBy と、宣言の外の保護プランは判定せずに出す。ほかのリージョンは読まない（メンバーでは使うリージョンの
// 外への人の要求を SCP が拒む。管理アカウントでは宣言したリージョンだけを読む）。GuardDuty の有効化の policy を付ける前は、detector の行が ❌ になるのが期待の観測である。宣言の
// key が対応表に無ければ AWS を呼ばずに errDeclShape、読み取りの失敗と読めない応答では止まる。
func checkGuardDutyMember(o options, c *client, w io.Writer, org organization) error {
	d, err := readGuardDutyDecl(o)
	if err != nil {
		return err
	}

	features, agents, err := guardDutyAPINames(d)
	if err != nil {
		return err
	}

	partition, err := requireGuardDutyMember(o, c, org)
	if err != nil {
		return err
	}

	regions := d.shape.regions[partition]
	if len(regions) == 0 {
		return xerrors.Wrap(errDeclShape, "partition "+partition+" に、委任管理者の指定を置くリージョンの集合がありません")
	}

	r := newReport(w, accountName(o.project, o.env)+" の GuardDuty のメンバーの側の確認")
	why := "（使うリージョンの外では SCP が人の要求を拒む）"
	if o.env == managementEnv {
		why = "（宣言したリージョンだけを読む）"
	}

	fmt.Fprintf(w, "# 読むリージョン: %d（%s）。ほかのリージョンは読まない%s\n", len(regions), strings.Join(regions, "・"), why)

	for _, region := range regions {
		det, n, err := readGuardDutyDetector(c, region)
		if err != nil {
			return err
		}

		if n != 1 {
			r.ng(fmt.Sprintf("%s の detector がちょうど1つ在る（今: %d）", region, n))

			continue
		}

		r.check(det.status == "ENABLED", region+" の detector が ENABLED（今: "+det.status+"）")

		off := det.off(features)
		r.check(len(off) == 0, region+" の保護プラン "+strings.Join(features, "・")+" が ENABLED"+map[bool]string{true: "", false: "（有効でない: " + strings.Join(off, "・") + "）"}[len(off) == 0])

		agentsOff := det.agentsOff(agents)
		r.check(len(agentsOff) == 0, region+" の "+guardDutyAPIFeatures[guardDutyRuntime][0]+" の "+strings.Join(agents, "・")+" が ENABLED"+
			map[bool]string{true: "", false: "（有効でない: " + strings.Join(agentsOff, "・") + "。観測: " + joinOrNone(det.observedAgents()) + "）"}[len(agentsOff) == 0])

		all, extra := det.observed(features)
		fmt.Fprintf(w, "  判定しない: 保護プラン: %s\n", all)
		fmt.Fprintf(w, "  判定しない: 宣言の外の保護プラン: %s\n", joinOrNone(extra))
	}

	hasRole, err := hasServiceRole(c, guardDutyRole)
	if err != nil {
		return quietAWS("iam get-role", err)
	}

	r.check(hasRole, guardDutyRole+" が在る")

	return r.result()
}
