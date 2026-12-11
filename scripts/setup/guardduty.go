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
	guardDutyPolicyType = "GUARDDUTY_POLICY"
	guardDutyPolicyKey  = "guardduty-enablement"
	// guardDutyRuntime は、保護プランの一覧（guardduty_features）の外で、どのリージョンの block にも書く Runtime Monitoring の key。
	guardDutyRuntime    = "runtime_monitoring"
	guardDutyAdditional = "additional_configuration"
	// guardDutyFoundational は、detector の基本の検知（CloudTrail・DNS・Flow Logs）の key。どのリージョンの block にも要る。
	guardDutyFoundational = "foundational"
	guardDutyEnabled      = "enabled"
	// guardDutyManagement は、policy を直に付ける管理アカウントの表示の名前（organization-baseline/ADR-0101 決定14）。
	guardDutyManagement = "管理アカウント"
)

// guardDutyDecl は、organization-baseline の Terraform から literal として読む、GuardDuty の有効化の policy の宣言。
// features は guardduty_features、agents は guardduty_runtime_agents、targets は final_targets の guardduty-enablement。
type guardDutyDecl struct {
	features []string
	agents   []string
	targets  []string
	shape    inspectorShape
}

// readGuardDutyDecl は、policies.tf の guardduty_features・guardduty_runtime_agents・final_targets の guardduty-enablement と、
// 委任管理者の指定のリージョンの集合（policy の enablement の key と同じ var.delegated_admin_regions）を読む。Terraform を
// 起動せず、読めない宣言の形（空の文字列・重複を含む一覧、foundational の無い保護プラン、保護プランの中の
// runtime_monitoring を含む）は errDeclShape。
func readGuardDutyDecl(o options) (guardDutyDecl, error) {
	shape, err := readInspectorShape(o)
	if err != nil {
		return guardDutyDecl{}, err
	}

	body, err := parseFile(o.readFile, path.Join(o.usecase, policiesFile))
	if err != nil {
		return guardDutyDecl{}, err
	}

	var lists [2][]string

	for i, name := range []string{"guardduty_features", "guardduty_runtime_agents"} {
		attr, err := singleLocal(body, name)
		if err != nil {
			return guardDutyDecl{}, err
		}

		if lists[i], err = literalStrings(attr); err != nil {
			return guardDutyDecl{}, err
		}
	}

	if !slices.Contains(lists[0], guardDutyFoundational) {
		return guardDutyDecl{}, xerrors.Wrap(errDeclShape, "locals の guardduty_features に "+guardDutyFoundational+" がありません")
	}

	if slices.Contains(lists[0], guardDutyRuntime) {
		return guardDutyDecl{}, xerrors.Wrap(errDeclShape, "locals の guardduty_features に "+guardDutyRuntime+" が在ります（runtime_monitoring は guardduty_block が別に書く）")
	}

	targets, err := readFinalTargets(body, guardDutyPolicyKey)
	if err != nil {
		return guardDutyDecl{}, err
	}

	return guardDutyDecl{features: lists[0], agents: lists[1], targets: targets, shape: shape}, nil
}

// guardDutyEffective は、実効の GuardDuty の policy（演算子を除いた形）。regions は enablement の、リージョンの key から
// 保護プランの key ごとの block へ。extra は、宣言の policy が持たない、guardduty.enablement の外の key の違い。
type guardDutyEffective struct {
	regions map[string]map[string]json.RawMessage
	extra   []string
}

// readGuardDutyEffective は、対象の実効の GuardDuty の policy。name は誤りの文言に出す対象の名前。無いと読む形は
// readEffectivePolicy のとおり。最上位の key がちょうど guardduty で、その key がちょうど enablement であることを求め、
// ほかの key は違い（extra）として残す。guardduty・enablement が無いか object でないか、リージョンの値が object でなければ
// errAWSResponse。
func readGuardDutyEffective(c *client, target, name string) (guardDutyEffective, bool, error) {
	content, found, err := readEffectivePolicy(c, guardDutyPolicyType, target, name)
	if err != nil || !found {
		return guardDutyEffective{}, false, err
	}

	what := "organizations describe-effective-policy（" + name + "）: "

	var top, gd map[string]json.RawMessage

	var e guardDutyEffective

	if err := json.Unmarshal([]byte(content), &top); err != nil || top["guardduty"] == nil ||
		json.Unmarshal(top["guardduty"], &gd) != nil || gd == nil || gd["enablement"] == nil ||
		json.Unmarshal(gd["enablement"], &e.regions) != nil || e.regions == nil {
		return guardDutyEffective{}, false, xerrors.Wrap(errAWSResponse, what+"PolicyContent が guardduty.enablement を持つ JSON ではありません")
	}

	if extra := extraKeys(top, "guardduty"); len(extra) > 0 {
		e.extra = append(e.extra, "最上位に余分な key "+strings.Join(extra, "・"))
	}

	if extra := extraKeys(gd, "enablement"); len(extra) > 0 {
		e.extra = append(e.extra, "guardduty に余分な key "+strings.Join(extra, "・"))
	}

	return e, true, nil
}

// extraKeys は、m の key のうち want でないものを整列して返す。
func extraKeys(m map[string]json.RawMessage, want string) []string {
	var extra []string

	for k := range m {
		if k != want {
			extra = append(extra, k)
		}
	}

	slices.Sort(extra)

	return extra
}

// matches は、実効の policy が guardduty.enablement の外の key を持たず、リージョンの key が regions とちょうど同じで
// （default も余分に数える）、どのリージョンの
// block も宣言の保護プランと runtime_monitoring をちょうど持ち、どれも status が enabled で、runtime_monitoring の
// additional_configuration が宣言の agent をちょうど持ち、どれも enabled か。一致しなければ違いを1行で返す。
// block・status が object・文字列として読めなければ errAWSResponse。
func (e guardDutyEffective) matches(d guardDutyDecl, regions []string) (bool, string, error) {
	got := make([]string, 0, len(e.regions))
	for r := range e.regions {
		got = append(got, r)
	}

	diffs := slices.Clone(e.extra)

	if missing, extra := setDiff(regions, got); len(missing) > 0 || len(extra) > 0 {
		slices.Sort(extra)
		diffs = append(diffs, fmt.Sprintf("リージョンに不足 %s・余分 %s", joinOrNone(missing), joinOrNone(extra)))
	}

	wantPlans := append(slices.Clone(d.features), guardDutyRuntime)

	for _, region := range regions {
		block, ok := e.regions[region]
		if !ok {
			continue
		}

		plans := make([]string, 0, len(block))
		for k := range block {
			plans = append(plans, k)
		}

		if missing, extra := setDiff(wantPlans, plans); len(missing) > 0 || len(extra) > 0 {
			slices.Sort(extra)
			diffs = append(diffs, fmt.Sprintf("%s の保護プランに不足 %s・余分 %s", region, joinOrNone(missing), joinOrNone(extra)))
		}

		for _, plan := range wantPlans {
			raw, ok := block[plan]
			if !ok {
				continue
			}

			allowed := []string{"status"}
			if plan == guardDutyRuntime {
				allowed = append(allowed, guardDutyAdditional)
			}

			fields, diff, err := guardDutyPlanDiff(region+" の "+plan, raw, allowed)
			if err != nil {
				return false, "", err
			}

			diffs = append(diffs, diff...)

			if plan != guardDutyRuntime {
				continue
			}

			agentDiffs, err := guardDutyAgentDiff(region, fields[guardDutyAdditional], d.agents)
			if err != nil {
				return false, "", err
			}

			diffs = append(diffs, agentDiffs...)
		}
	}

	return len(diffs) == 0, strings.Join(diffs, "、"), nil
}

// guardDutyAgentDiff は、region の runtime_monitoring の additional_configuration（raw）が agents をちょうど持ち、どれも
// enabled であることからの違い。raw が無ければ、それを違いにする。
func guardDutyAgentDiff(region string, raw json.RawMessage, agents []string) ([]string, error) {
	where := region + " の " + guardDutyRuntime + " の " + guardDutyAdditional

	if raw == nil {
		return []string{where + " が無い"}, nil
	}

	var block map[string]json.RawMessage
	if err := json.Unmarshal(raw, &block); err != nil || block == nil {
		return nil, xerrors.Wrap(errAWSResponse, "実効の GuardDuty の policy の "+where+" が object ではありません")
	}

	got := make([]string, 0, len(block))
	for k := range block {
		got = append(got, k)
	}

	var diffs []string

	if missing, extra := setDiff(agents, got); len(missing) > 0 || len(extra) > 0 {
		slices.Sort(extra)
		diffs = append(diffs, fmt.Sprintf("%s に不足 %s・余分 %s", where, joinOrNone(missing), joinOrNone(extra)))
	}

	for _, agent := range agents {
		if a, ok := block[agent]; ok {
			_, diff, err := guardDutyPlanDiff(where+" の "+agent, a, []string{"status"})
			if err != nil {
				return nil, err
			}

			diffs = append(diffs, diff...)
		}
	}

	return diffs, nil
}

// guardDutyPlanDiff は、1つの block（raw）の欄と、その status が enabled で、allowed の外の key を持たないことからの違い。
// where は違いと誤りの文言に出す block の場所。raw が object でないか、status が文字列でなければ errAWSResponse。
func guardDutyPlanDiff(where string, raw json.RawMessage, allowed []string) (map[string]json.RawMessage, []string, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, nil, xerrors.Wrap(errAWSResponse, "実効の GuardDuty の policy の "+where+" が object ではありません")
	}

	var diffs []string

	status, ok := fields["status"]
	if !ok {
		diffs = append(diffs, where+" に status が無い")
	} else {
		var s string
		if err := json.Unmarshal(status, &s); err != nil {
			return nil, nil, xerrors.Wrap(errAWSResponse, "実効の GuardDuty の policy の "+where+" の status が文字列ではありません")
		}

		if s != guardDutyEnabled {
			diffs = append(diffs, where+" が "+s)
		}
	}

	var extra []string

	for k := range fields {
		if !slices.Contains(allowed, k) {
			extra = append(extra, k)
		}
	}

	if len(extra) > 0 {
		slices.Sort(extra)
		diffs = append(diffs, where+" に余分な key "+strings.Join(extra, "・"))
	}

	return fields, diffs, nil
}

// memberEnvsByID は、アカウントの ID の対応表（readAccountIDs）のメンバーの env（readAccountIDs が足す管理アカウントの env を
// 除く）を、ID から env へ引く表にする。2つの env が同じ ID に解けるか、メンバーの env が管理アカウントの ID に解ければ
// errAWSResponse。ID は文に出さない。
func memberEnvsByID(ids map[string]string, management string) (map[string]string, error) {
	envOf := map[string]string{}

	for env, id := range ids {
		if env == managementEnv {
			continue
		}

		if id == management {
			return nil, xerrors.Wrap(errAWSResponse, "ssm get-parameter: アカウントの ID の対応表で、env "+env+" が管理アカウントに解けます")
		}

		if other, dup := envOf[id]; dup {
			pair := []string{env, other}
			slices.Sort(pair)

			return nil, xerrors.Wrap(errAWSResponse, "ssm get-parameter: アカウントの ID の対応表で、env "+strings.Join(pair, " と ")+" が同じアカウントに解けます")
		}

		envOf[id] = env
	}

	return envOf, nil
}

// readGuardDutyMembers は、組織の管理アカウントの資格情報で、組織の ACTIVE のアカウント（管理アカウントを除く）を読み、
// 管理アカウントが組織へ共有するアカウントの ID の対応表（readAccountIDs）で、ID から env へ解く。名前は env を決めるのに
// 使わない（別のアカウントが同じ名前を持ちうる）。宣言のメンバーの env に解けないアカウントは、印を付けた名前で出す。
// 対応表が memberEnvsByID に、組織の一覧が validateAccounts に通らないか、管理アカウントのほかに ACTIVE の
// アカウントが無ければ errAWSResponse。
func readGuardDutyMembers(c *client, partition, project string, org organization) (orgMembers, error) {
	all, err := listAccounts(c)
	if err != nil {
		return orgMembers{}, quietAWS("organizations list-accounts", err)
	}

	ident, err := readOrgIdentity(c)
	if err != nil {
		return orgMembers{}, err
	}

	ids, err := readAccountIDs(c, partition, project, ident.management)
	if err != nil {
		return orgMembers{}, err
	}

	envOf, err := memberEnvsByID(ids, ident.management)
	if err != nil {
		return orgMembers{}, err
	}

	if err := validateAccounts(all); err != nil {
		return orgMembers{}, err
	}

	m := orgMembers{names: map[string]string{}, management: ident.management}

	for _, a := range all {
		if a.State != "ACTIVE" || a.ID == ident.management {
			continue
		}

		m.accounts = append(m.accounts, a)
		m.names[a.ID] = "宣言に無いアカウント " + a.Name

		if env, ok := envOf[a.ID]; ok && slices.ContainsFunc(org.members, func(d memberAccount) bool { return d.env == env }) {
			m.names[a.ID] = env
		}
	}

	if len(m.accounts) == 0 {
		return orgMembers{}, xerrors.Wrap(errAWSResponse, "organizations list-accounts: 管理アカウントのほかに ACTIVE のアカウントがありません")
	}

	return m, nil
}

// checkGuardDuty は、GuardDuty の有効化の policy を付けた後の受け入れの確認: 資格情報が組織の管理アカウントのもので
// あることを確かめてから、Root で GUARDDUTY_POLICY が有効で、policy の付け先（宣言の OU と、直に付く管理アカウント。
// organization-baseline/ADR-0101 決定14）と、OU の付けが覆うメンバー（実際の範囲）が宣言と一致し、範囲のメンバーと管理アカウントの
// 実効の policy が宣言と一致すること。範囲に無いメンバーには、実効の GuardDuty の policy が無いことだけを求める。アカウントは、組織が共有するアカウントの ID の対応表で ID から env へ解く。Organizations と
// その対応表だけを読み、判定できない応答では止まる。メンバーの側の detector は guardduty-member-check が見る。
func checkGuardDuty(o options, c *client, w io.Writer, org organization) error {
	d, err := readGuardDutyDecl(o)
	if err != nil {
		return err
	}

	want := scopeWant(d.targets, org)
	if len(want) == 0 {
		return xerrors.Wrap(errDeclShape, "宣言の付け先 "+strings.Join(d.targets, "・")+" の下に置くメンバーが無く、確かめる対象が 0 件です")
	}

	partition, err := managementPartition(c)
	if err != nil {
		return err
	}

	regions := d.shape.regions[partition]
	if len(regions) == 0 {
		return xerrors.Wrap(errDeclShape, "partition "+partition+" に、委任管理者の指定を置くリージョンの集合がありません")
	}

	members, err := readGuardDutyMembers(c, partition, o.project, org)
	if err != nil {
		return err
	}

	r := newReport(w, "GuardDuty の有効化の policy を付けた後の確認")

	root, err := readRoot(c)
	if err != nil {
		return quietAWS("organizations list-roots", err)
	}

	status, err := policyTypeStatus(root, guardDutyPolicyType)
	if err != nil {
		return err
	}

	r.check(status == "ENABLED", "Root で "+guardDutyPolicyType+" が ENABLED（今: "+status+"）")

	if status != "ENABLED" {
		return r.result()
	}

	name := o.project + "-" + guardDutyPolicyKey

	targetIDs, targetsOK, err := checkPolicyTargets(c, r, org, guardDutyPolicyType, name, d.targets, map[string]string{members.management: guardDutyManagement})
	if err != nil {
		return err
	}

	// 付け先が宣言と違えば、範囲と実効の policy の行は、宣言の付け先から組んだ範囲では実際の付け先の欠けを ✅ にしうるので、
	// 判定しない。
	if !targetsOK {
		return r.result()
	}

	got, err := scopeGot(c, members, targetIDs)
	if err != nil {
		return err
	}

	missing, extra := setDiff(want, got)
	scopeOK := len(missing) == 0 && len(extra) == 0
	r.check(scopeOK, fmt.Sprintf("policy が覆うアカウントが、宣言の %s（不足 %s、余分 %s）", strings.Join(want, "・"), joinOrNone(missing), joinOrNone(extra)))

	if err := checkMembersPlaced(c, r, members, org, want); err != nil {
		return err
	}

	fmt.Fprintf(w, "# 実効の policy と突き合わせるリージョン: %d（%s）\n", len(regions), strings.Join(regions, "・"))

	if err := checkGuardDutyEffective(c, r, d, members, want, regions, scopeOK); err != nil {
		return err
	}

	return r.result()
}

// checkGuardDutyEffective は、アカウントごとの実効の GuardDuty の policy を判定する。範囲（want）のメンバーと管理アカウントは
// 宣言との一致を、範囲の外のメンバーは実効の policy が無いことを見る。範囲が宣言と違えば（scopeOK でなければ）、範囲のアカウントの行は
// 見るべきアカウントを欠いたまま ✅ になりうるので判定しない。
func checkGuardDutyEffective(c *client, r *report, d guardDutyDecl, members orgMembers, want, regions []string, scopeOK bool) error {
	for _, a := range members.accounts {
		name := members.names[a.ID]
		inScope := slices.Contains(want, name)

		if !scopeOK && inScope {
			continue
		}

		e, found, err := readGuardDutyEffective(c, a.ID, name)
		if err != nil {
			return err
		}

		if !inScope {
			r.check(!found, name+"（範囲の外）に実効の GuardDuty の policy が無い")

			continue
		}

		if !found {
			r.ng(name + " の実効の GuardDuty の policy が宣言と一致する（今: 無い）")

			continue
		}

		same, diff, err := e.matches(d, regions)
		if err != nil {
			return xerrors.Wrap(err, name)
		}

		r.check(same, name+" の実効の GuardDuty の policy が宣言と一致する"+map[bool]string{true: "", false: "（" + diff + "）"}[same])
	}

	e, found, err := readGuardDutyEffective(c, members.management, guardDutyManagement)
	if err != nil {
		return err
	}

	if !found {
		r.ng(guardDutyManagement + "の実効の GuardDuty の policy が宣言と一致する（今: 無い）")

		return nil
	}

	same, diff, err := e.matches(d, regions)
	if err != nil {
		return xerrors.Wrap(err, guardDutyManagement)
	}

	r.check(same, guardDutyManagement+"の実効の GuardDuty の policy が宣言と一致する"+map[bool]string{true: "", false: "（" + diff + "）"}[same])

	return nil
}
