package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	inspectorPolicyKey = "inspector-scans"
	// inspectorStatusRead は、既定の読み取りの動詞に当たらないので、使う入口の namedReads に完全一致で名指す
	// （repository-wide/ADR-0702 決定26）。
	inspectorStatusRead = "inspector2 batch-get-account-status"
	// effectivePolicyNotFound は、対象に実効の policy が無いときの error code（Organizations API Reference の
	// DescribeEffectivePolicy の Errors の名前）。CLI がそのまま出すという仮説で、外れていれば失敗として止まる。
	effectivePolicyNotFound = "EffectivePolicyNotFoundException"
	codeScanKey             = "lambda_standard_scanning.lambda_code_scanning"
)

// inspectorScan は、policy の scan type の key と、batch-get-account-status の resourceState の欄と、その状態を評価する
// Security Hub のコントロールの名前。
type inspectorScan struct {
	key, field, control string
}

// inspectorScanKinds は、policy の最上位の scan type の key ごとの読み方。lambda_code_scanning は
// lambda_standard_scanning の中に書く（inspectorCodeScan）。
var inspectorScanKinds = map[string]inspectorScan{
	"ec2_scanning":             {key: "ec2_scanning", field: "ec2", control: "Inspector.1（EC2）"},
	"ecr_scanning":             {key: "ecr_scanning", field: "ecr", control: "Inspector.2（ECR）"},
	"lambda_standard_scanning": {key: "lambda_standard_scanning", field: "lambda", control: "Inspector.4（Lambda standard）"},
}

var inspectorCodeScan = inspectorScan{key: codeScanKey, field: "lambdaCode", control: "Inspector.3（Lambda code）"}

// inspectorStatuses は、Inspector の scan の状態が取りうる値（inspector2 の Status）。
var inspectorStatuses = []string{"ENABLING", "ENABLED", "DISABLING", "DISABLED", "SUSPENDING", "SUSPENDED"}

// inspectorDecl は、organization-baseline の Terraform から literal として読む、Inspector の有効化の policy の宣言。
type inspectorDecl struct {
	scans       []inspectorScan
	unavailable []string
	// targets は、final_targets の inspector-scans の OU の名前。
	targets []string
	shape   inspectorShape
}

// readInspectorDecl は、policies.tf の inspector_scan_types・inspector_code_unavailable_regions・final_targets の
// inspector-scans と、委任管理者の指定のリージョンの集合を読む。Terraform を起動せず、読めない宣言の形は errDeclShape。
func readInspectorDecl(o options) (inspectorDecl, error) {
	shape, err := readInspectorShape(o)
	if err != nil {
		return inspectorDecl{}, err
	}

	body, err := parseFile(o.readFile, path.Join(o.usecase, policiesFile))
	if err != nil {
		return inspectorDecl{}, err
	}

	typesAttr, err := singleLocal(body, "inspector_scan_types")
	if err != nil {
		return inspectorDecl{}, err
	}

	types, err := literalStrings(typesAttr)
	if err != nil {
		return inspectorDecl{}, err
	}

	var scans []inspectorScan

	for _, t := range types {
		s, ok := inspectorScanKinds[t]
		if !ok {
			return inspectorDecl{}, xerrors.Wrap(errDeclShape, "locals の inspector_scan_types に、読み方を知らない scan type "+t+" が在ります")
		}

		scans = append(scans, s)
	}

	if slices.Contains(types, "lambda_standard_scanning") {
		scans = append(scans, inspectorCodeScan)
	}

	unavailableAttr, err := singleLocal(body, "inspector_code_unavailable_regions")
	if err != nil {
		return inspectorDecl{}, err
	}

	v, err := literal(unavailableAttr)
	if err != nil {
		return inspectorDecl{}, err
	}

	unavailable, err := stringList(v)
	if err != nil {
		return inspectorDecl{}, xerrors.Wrap(errDeclShape, "locals の inspector_code_unavailable_regions が文字列の並びではありません")
	}

	targetsAttr, err := singleLocal(body, "final_targets")
	if err != nil {
		return inspectorDecl{}, err
	}

	all, err := literal(targetsAttr)
	if err != nil {
		return inspectorDecl{}, err
	}

	if !all.Type().IsObjectType() || !all.Type().HasAttribute(inspectorPolicyKey) {
		return inspectorDecl{}, xerrors.Wrap(errDeclShape, "locals の final_targets に "+inspectorPolicyKey+" がありません")
	}

	targets, err := stringList(all.GetAttr(inspectorPolicyKey))
	if err != nil || len(targets) == 0 {
		return inspectorDecl{}, xerrors.Wrap(errDeclShape, "locals の final_targets の "+inspectorPolicyKey+" が、空でない OU の名前の並びではありません")
	}

	return inspectorDecl{scans: scans, unavailable: unavailable, targets: targets, shape: shape}, nil
}

// scansIn は、region で状態が要る scan type（Lambda code は提供の在るリージョンだけ）。
func (d inspectorDecl) scansIn(region string, regions []string) []inspectorScan {
	return slices.DeleteFunc(slices.Clone(d.scans), func(s inspectorScan) bool { return !slices.Contains(d.wantRegions(s, regions), region) })
}

// wantRegions は、scan が有効であるべきリージョン（Lambda code は提供の無いリージョンを引く）。
func (d inspectorDecl) wantRegions(s inspectorScan, regions []string) []string {
	if s.key != codeScanKey {
		return regions
	}

	return slices.DeleteFunc(slices.Clone(regions), func(r string) bool { return slices.Contains(d.unavailable, r) })
}

// inspectorEffective は、実効の Inspector の policy の scan type ごとの enable_in_regions と disable_in_regions。
type inspectorEffective struct {
	enable, disable map[string][]string
}

// readInspectorEffective は、対象の実効の Inspector の policy。name は誤りの文言に出す対象の名前。無いと読むのは、
// 失敗の error code が effectivePolicyNotFound のときと、成功の PolicyContent が key を1つも持たない JSON の object
// （policy の当たらないアカウントで返る形）のときだけ。文書は演算子を除いた形（一覧は文字列の配列）で読み、空の文字列・
// object でない JSON・inspector.enablement を持たない object を含め、それ以外の形は errAWSResponse。
func readInspectorEffective(c *client, target, name string) (inspectorEffective, bool, error) {
	var resp struct {
		EffectivePolicy struct {
			PolicyContent string `json:"PolicyContent"`
		} `json:"EffectivePolicy"`
	}

	err := c.read(&resp, "organizations", "describe-effective-policy", "--policy-type", inspectorPolicyType, "--target-id", target)
	if err != nil {
		if failedWithCode(err, effectivePolicyNotFound, "DescribeEffectivePolicy") {
			return inspectorEffective{}, false, nil
		}

		if !xerrors.Is(err, errAWSFailed) {
			return inspectorEffective{}, false, xerrors.Wrap(err, "organizations describe-effective-policy（"+name+"）")
		}

		return inspectorEffective{}, false, quietAWS("organizations describe-effective-policy（"+name+"）", err)
	}

	what := "organizations describe-effective-policy（" + name + "）: "

	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(resp.EffectivePolicy.PolicyContent), &top); err != nil || top == nil {
		return inspectorEffective{}, false, xerrors.Wrap(errAWSResponse, what+"PolicyContent が JSON の object ではありません")
	}

	if len(top) == 0 {
		return inspectorEffective{}, false, nil
	}

	var doc struct {
		Inspector *struct {
			Enablement map[string]map[string]json.RawMessage `json:"enablement"`
		} `json:"inspector"`
	}

	if err := json.Unmarshal([]byte(resp.EffectivePolicy.PolicyContent), &doc); err != nil || doc.Inspector == nil || doc.Inspector.Enablement == nil {
		return inspectorEffective{}, false, xerrors.Wrap(errAWSResponse, what+"PolicyContent が inspector.enablement を持つ JSON ではありません")
	}

	e := inspectorEffective{enable: map[string][]string{}, disable: map[string][]string{}}

	for key, scan := range doc.Inspector.Enablement {
		if err := e.add(key, scan); err != nil {
			return inspectorEffective{}, false, xerrors.Wrap(err, what+key)
		}

		if code, ok := scan["lambda_code_scanning"]; ok {
			// lambda_standard_scanning の外の Lambda code を、宣言どおりと判定しない。
			codeKey := key + ".lambda_code_scanning"

			var inner map[string]json.RawMessage
			if err := json.Unmarshal(code, &inner); err != nil {
				return inspectorEffective{}, false, xerrors.Wrap(errAWSResponse, what+codeKey+" が object ではありません")
			}

			if err := e.add(codeKey, inner); err != nil {
				return inspectorEffective{}, false, xerrors.Wrap(err, what+codeKey)
			}
		}
	}

	return e, true, nil
}

func (e inspectorEffective) add(key string, scan map[string]json.RawMessage) error {
	for _, k := range []string{"enable_in_regions", "disable_in_regions"} {
		var regions []string
		if err := json.Unmarshal(scan[k], &regions); err != nil || regions == nil {
			return xerrors.Wrap(errAWSResponse, " の "+k+" が文字列の配列ではありません")
		}

		if k == "enable_in_regions" {
			e.enable[key] = regions
		} else {
			e.disable[key] = regions
		}
	}

	return nil
}

// matches は、実効の policy の scan type が宣言とちょうど同じで、有効のリージョンが宣言と集合として一致し、無効の一覧が空か。
// 一致しなければ、違いを1行で返す。
func (e inspectorEffective) matches(d inspectorDecl, regions []string) (bool, string) {
	keys := make([]string, 0, len(e.enable))
	wantKeys := make([]string, 0, len(d.scans))

	var diffs []string

	for k := range e.enable {
		keys = append(keys, k)
	}

	for _, s := range d.scans {
		wantKeys = append(wantKeys, s.key)
	}

	if !sameSet(keys, wantKeys) {
		slices.Sort(keys)

		return false, "scan type が " + joinOrNone(keys)
	}

	for _, s := range d.scans {
		missing, extra := setDiff(d.wantRegions(s, regions), e.enable[s.key])
		if len(missing) > 0 || len(extra) > 0 {
			diffs = append(diffs, fmt.Sprintf("%s の有効のリージョンに不足 %s・余分 %s", s.key, joinOrNone(missing), joinOrNone(extra)))
		}

		if len(e.disable[s.key]) > 0 {
			diffs = append(diffs, s.key+" の無効のリージョンに "+strings.Join(e.disable[s.key], "・"))
		}
	}

	return len(diffs) == 0, strings.Join(diffs, "、")
}

// inspectorAccountState は、1つのリージョンの1つのアカウントの scan type ごとの状態（欄の名前から状態へ）。failed は、
// 応答の failedAccounts に在ったときの errorCode。
type inspectorAccountState struct {
	status map[string]string
	failed string
}

// readInspectorStates は、region で、ids のアカウントの scan type ごとの状態を読む。応答が要求したアカウントを欠くか、
// 同じアカウントが2回現れるか、scans（そのリージョンで状態が要る scan type）の欄の状態が無いか、どの欄でも知らない値なら
// errAWSResponse（欠けを「無効」と読まない）。scans の外の欄は、在れば読む。
func readInspectorStates(c *client, region string, ids []string, scans []inspectorScan) (map[string]inspectorAccountState, error) {
	what := "inspector2 batch-get-account-status（" + region + "）: "

	var resp struct {
		Accounts *[]struct {
			AccountID     string `json:"accountId"`
			ResourceState map[string]struct {
				Status string `json:"status"`
			} `json:"resourceState"`
		} `json:"accounts"`
		FailedAccounts []struct {
			AccountID string `json:"accountId"`
			ErrorCode string `json:"errorCode"`
		} `json:"failedAccounts"`
	}

	args := append([]string{"inspector2", "batch-get-account-status", "--account-ids"}, ids...)
	if err := c.readIn(region, &resp, args...); err != nil {
		return nil, quietAWS("inspector2 batch-get-account-status（"+region+"）", err)
	}

	if resp.Accounts == nil {
		return nil, xerrors.Wrap(errAWSResponse, what+"accounts がありません")
	}

	out := map[string]inspectorAccountState{}

	for _, a := range *resp.Accounts {
		if _, dup := out[a.AccountID]; dup || !slices.Contains(ids, a.AccountID) {
			return nil, xerrors.Wrap(errAWSResponse, what+"要求していないアカウントか、同じアカウントが2回在ります")
		}

		s := inspectorAccountState{status: map[string]string{}}

		for _, scan := range scans {
			if _, ok := a.ResourceState[scan.field]; !ok {
				return nil, xerrors.Wrap(errAWSResponse, what+"resourceState に "+scan.field+" の状態がありません")
			}
		}

		for field, st := range a.ResourceState {
			if !slices.Contains(inspectorStatuses, st.Status) {
				return nil, xerrors.Wrap(errAWSResponse, what+"resourceState の "+field+" の状態が、知らない値です")
			}

			s.status[field] = st.Status
		}

		out[a.AccountID] = s
	}

	for _, f := range resp.FailedAccounts {
		if _, dup := out[f.AccountID]; dup || !slices.Contains(ids, f.AccountID) || f.ErrorCode == "" {
			return nil, xerrors.Wrap(errAWSResponse, what+"failedAccounts に、要求していないか重なったアカウントか、errorCode の無い行が在ります")
		}

		out[f.AccountID] = inspectorAccountState{failed: f.ErrorCode}
	}

	for _, id := range ids {
		if _, ok := out[id]; !ok {
			return nil, xerrors.Wrap(errAWSResponse, what+"要求したアカウントの状態がありません")
		}
	}

	return out, nil
}

// readInspectorMembers は、委任管理者が region で見るメンバーのアカウントの ID から関連づけの状態へ。
func readInspectorMembers(c *client, region string) (map[string]string, error) {
	var resp struct {
		Members *[]struct {
			AccountID          string `json:"accountId"`
			RelationshipStatus string `json:"relationshipStatus"`
		} `json:"members"`
	}

	if err := c.readIn(region, &resp, "inspector2", "list-members"); err != nil {
		return nil, quietAWS("inspector2 list-members（"+region+"）", err)
	}

	if resp.Members == nil {
		return nil, xerrors.Wrap(errAWSResponse, "inspector2 list-members（"+region+"）: members がありません")
	}

	out := map[string]string{}

	for _, m := range *resp.Members {
		if m.AccountID == "" || m.RelationshipStatus == "" {
			return nil, xerrors.Wrap(errAWSResponse, "inspector2 list-members（"+region+"）: accountId か relationshipStatus の無いメンバーが在ります")
		}

		out[m.AccountID] = m.RelationshipStatus
	}

	return out, nil
}

// inspectorOrg は、組織から読んだアカウント（管理アカウントを除く）と、その名前（env か、アカウントの名前）。
type inspectorOrg struct {
	accounts   []orgAccount
	names      map[string]string
	management string
	partition  string
	regions    []string
}

// readInspectorWorld は、管理アカウントの資格情報（o.orgAWS）で、組織の ACTIVE のアカウントと管理アカウントを読み、
// 委任管理者の資格情報（c）が ACTIVE の <project>-<env> のアカウントのものであることを確かめる。リージョンは、
// 資格情報の partition の宣言の集合。アカウントが 0 か、リージョンが空なら errAWSResponse か errDeclShape。
func readInspectorWorld(o options, c *client, d inspectorDecl, org organization) (inspectorOrg, error) {
	all, err := listAccounts(o.orgAWS)
	if err != nil {
		return inspectorOrg{}, quietAWS("organizations list-accounts", err)
	}

	management, err := managementAccountID(o.orgAWS)
	if err != nil {
		return inspectorOrg{}, quietAWS("organizations describe-organization", err)
	}

	w := inspectorOrg{names: map[string]string{}, management: management}

	for _, a := range all {
		if a.State != "ACTIVE" || a.ID == management {
			continue
		}

		// 宣言のメンバーに当たらないアカウントは、名前を env と取り違えないよう、印を付けて出す。
		w.accounts = append(w.accounts, a)
		w.names[a.ID] = "宣言に無いアカウント " + a.Name

		for _, m := range org.members {
			if a.Name == accountName(o.project, m.env) {
				w.names[a.ID] = m.env
			}
		}
	}

	if len(w.accounts) == 0 {
		return inspectorOrg{}, xerrors.Wrap(errAWSResponse, "organizations list-accounts: 管理アカウントのほかに ACTIVE のアカウントがありません")
	}

	var caller struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return inspectorOrg{}, quietAWS("sts get-caller-identity", err)
	}

	p := strings.Split(caller.Arn, ":")
	if caller.Account == "" || len(p) < 6 || p[0] != "arn" || p[1] == "" {
		return inspectorOrg{}, xerrors.Wrap(errAWSResponse, "sts get-caller-identity: Account か、ARN の partition を読めません")
	}

	if w.names[caller.Account] != d.shape.env {
		return inspectorOrg{}, xerrors.Wrap(errPrecondition, "資格情報のアカウントは、組織の ACTIVE の "+accountName(o.project, d.shape.env)+
			" ではありません。委任管理者のアカウントの read-only の profile を渡してください")
	}

	w.partition = p[1]
	w.regions = d.shape.regions[w.partition]

	if len(w.regions) == 0 {
		return inspectorOrg{}, xerrors.Wrap(errDeclShape, "partition "+w.partition+" に、委任管理者の指定を置くリージョンの集合がありません")
	}

	return w, nil
}

func (w inspectorOrg) ids() []string {
	ids := make([]string, 0, len(w.accounts))
	for _, a := range w.accounts {
		ids = append(ids, a.ID)
	}

	return ids
}

// inspectorScopeWant は、宣言の OU の path に付け先を含むメンバーの env（期待の範囲）。
func inspectorScopeWant(d inspectorDecl, org organization) []string {
	var want []string

	for _, m := range org.members {
		for _, t := range d.targets {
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

// inspectorScopeGot は、祖先に付け先の OU を持つアカウントの名前（実際の範囲）。親は organizations list-parents で
// 付け先か Root に着くまでたどり、親が1つに決まらない・同じ親が2回現れる・たどる上限を超えるなら errAWSResponse。
func inspectorScopeGot(org *client, w inspectorOrg, targetIDs []string) ([]string, error) {
	var got []string

	for _, a := range w.accounts {
		child, seen := a.ID, []string{}

		for {
			var resp struct {
				Parents []struct {
					ID   string `json:"Id"`
					Type string `json:"Type"`
				} `json:"Parents"`
			}

			if err := org.read(&resp, "organizations", "list-parents", "--child-id", child); err != nil {
				return nil, quietAWS("organizations list-parents", err)
			}

			if len(resp.Parents) != 1 || resp.Parents[0].ID == "" || slices.Contains(seen, resp.Parents[0].ID) || len(seen) > 8 {
				return nil, xerrors.Wrap(errAWSResponse, "organizations list-parents: "+w.names[a.ID]+" の祖先を Root までたどれません")
			}

			parent := resp.Parents[0]
			if slices.Contains(targetIDs, parent.ID) {
				got = append(got, w.names[a.ID])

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

// inspectorPolicyTargets は、名前が <project>-inspector-scans の Inspector の policy が付く先の名前。policy がちょうど1つで
// なければ errAWSResponse。
func inspectorPolicyTargets(org *client, project string) ([]string, error) {
	var policies struct {
		Policies *[]struct {
			ID   string `json:"Id"`
			Name string `json:"Name"`
		} `json:"Policies"`
	}

	if err := org.read(&policies, "organizations", "list-policies", "--filter", inspectorPolicyType); err != nil {
		return nil, quietAWS("organizations list-policies", err)
	}

	if policies.Policies == nil {
		return nil, xerrors.Wrap(errAWSResponse, "organizations list-policies: Policies がありません")
	}

	name := project + "-" + inspectorPolicyKey

	var ids []string

	for _, p := range *policies.Policies {
		if p.Name == name {
			ids = append(ids, p.ID)
		}
	}

	if len(ids) != 1 || ids[0] == "" {
		return nil, xerrors.Wrapf(errAWSResponse, "organizations list-policies: %s の %s が %d 件", inspectorPolicyType, name, len(ids))
	}

	var targets struct {
		Targets *[]struct {
			Name string `json:"Name"`
		} `json:"Targets"`
	}

	if err := org.read(&targets, "organizations", "list-targets-for-policy", "--policy-id", ids[0]); err != nil {
		return nil, quietAWS("organizations list-targets-for-policy", err)
	}

	if targets.Targets == nil {
		return nil, xerrors.Wrap(errAWSResponse, "organizations list-targets-for-policy: Targets がありません")
	}

	var names []string
	for _, t := range *targets.Targets {
		names = append(names, t.Name)
	}

	return names, nil
}

// checkInspector は、Inspector の有効化の policy を付けた後の受け入れの確認: Root で INSPECTOR_POLICY が有効で、policy の
// 付け先と、それが覆うアカウント（実際の範囲）が宣言と一致し、範囲のアカウントの実効の policy が宣言と一致し、
// 一般のメンバーが委任管理者に関連づき、scan type ごとの状態が実効の policy どおり有効であること。範囲に無いアカウントと
// 管理アカウントには、実効の Inspector の policy が無いことだけを求める。判定できない応答では止まる。
func checkInspector(o options, c *client, w io.Writer, org organization) error {
	d, err := readInspectorDecl(o)
	if err != nil {
		return err
	}

	want := inspectorScopeWant(d, org)
	if len(want) == 0 {
		return xerrors.Wrap(errDeclShape, "宣言の付け先 "+strings.Join(d.targets, "・")+" の下に置くメンバーが無く、確かめる対象が 0 件です")
	}

	world, err := readInspectorWorld(o, c, d, org)
	if err != nil {
		return err
	}

	r := newReport(w, "Inspector の有効化の policy を付けた後の確認")

	root, err := readRoot(o.orgAWS)
	if err != nil {
		return quietAWS("organizations list-roots", err)
	}

	status, err := inspectorPolicyTypeStatus(root)
	if err != nil {
		return err
	}

	r.check(status == "ENABLED", "Root で "+inspectorPolicyType+" が ENABLED（今: "+status+"）")

	if status != "ENABLED" {
		return r.result()
	}

	targets, err := inspectorPolicyTargets(o.orgAWS, o.project)
	if err != nil {
		return err
	}

	wantTargets := slices.Clone(d.targets)
	if slices.Contains(d.targets, "Sandbox") {
		wantTargets = append(wantTargets, stagingOU)
	}

	r.check(sameSet(targets, wantTargets), fmt.Sprintf("%s-%s の付け先が、宣言の %s（今: %s）", o.project, inspectorPolicyKey, joinOrNone(wantTargets), joinOrNone(targets)))

	var targetIDs []string

	for _, t := range d.targets {
		id, err := resolveOU(o.orgAWS, targetOUPath(t, org))
		if err != nil {
			return err
		}

		targetIDs = append(targetIDs, id)
	}

	got, err := inspectorScopeGot(o.orgAWS, world, targetIDs)
	if err != nil {
		return err
	}

	missing, extra := setDiff(want, got)
	r.check(len(missing) == 0 && len(extra) == 0, fmt.Sprintf("policy が覆うアカウントが、宣言の %s（不足 %s、余分 %s）", strings.Join(want, "・"), joinOrNone(missing), joinOrNone(extra)))

	// 範囲が宣言と違えば、範囲のアカウントの行は、見るべきアカウントを欠いたまま ✅ になりうるので、判定しない。
	// 範囲の外と管理アカウントに実効の policy が無いことは、範囲に依らずに見る。
	scopeOK := len(missing) == 0 && len(extra) == 0

	inScope := map[string]bool{}
	for _, a := range world.accounts {
		inScope[a.ID] = slices.Contains(want, world.names[a.ID])
	}

	for _, a := range world.accounts {
		if !scopeOK && inScope[a.ID] {
			continue
		}

		name := world.names[a.ID]

		e, found, err := readInspectorEffective(o.orgAWS, a.ID, name)
		if err != nil {
			return err
		}

		if !inScope[a.ID] {
			r.check(!found, name+"（範囲の外）に実効の Inspector の policy が無い")

			continue
		}

		if !found {
			r.ng(name + " の実効の Inspector の policy が宣言と一致する（今: 無い）")

			continue
		}

		same, diff := e.matches(d, world.regions)
		r.check(same, name+" の実効の Inspector の policy が宣言と一致する"+map[bool]string{true: "", false: "（" + diff + "）"}[same])
	}

	_, found, err := readInspectorEffective(o.orgAWS, world.management, "管理アカウント")
	if err != nil {
		return err
	}

	r.check(!found, "管理アカウントに実効の Inspector の policy が無い")

	if !scopeOK {
		return r.result()
	}

	associated, err := checkInspectorAssociation(o, c, r, d, world, inScope)
	if err != nil {
		return err
	}

	// 関連づいていないメンバーの状態は、委任管理者から読めない（ACCESS_DENIED）。付け先を広げた直後の反映の途中を、
	// 判定できずに止まる形にせず、上の ❌ の行で返す。
	if !associated {
		fmt.Fprintln(w, "# 範囲のアカウントの関連づけか委任管理者の指定が宣言どおりでないので、scan type の状態は読まない（宣言どおりでない行は上に在る）")

		return r.result()
	}

	return checkInspectorStates(c, w, r, d, world, inScope)
}

// checkInspectorAssociation は、範囲の一般のメンバーが宣言のリージョンのすべてで委任管理者に関連づくこと（ENABLED）と、
// 範囲に委任管理者本人が在れば、そのリージョンのすべてで委任管理者の指定が本人だけで ENABLED であることを見る。
// 範囲のアカウントのすべてが満たすときだけ true。
func checkInspectorAssociation(o options, c *client, r *report, d inspectorDecl, world inspectorOrg, inScope map[string]bool) (bool, error) {
	unassociated := map[string][]string{}

	var adminID string

	for _, a := range world.accounts {
		if world.names[a.ID] == d.shape.env {
			adminID = a.ID
		}
	}

	for _, region := range world.regions {
		members, err := readInspectorMembers(c, region)
		if err != nil {
			return false, err
		}

		for _, a := range world.accounts {
			if inScope[a.ID] && a.ID != adminID && members[a.ID] != "ENABLED" {
				unassociated[a.ID] = append(unassociated[a.ID], region)
			}
		}

		if inScope[adminID] {
			admins, err := inspectorAdmins(o.orgAWS, region)
			if err != nil {
				return false, err
			}

			if len(admins) != 1 || admins[0].AccountID != adminID || admins[0].Status != "ENABLED" {
				unassociated[adminID] = append(unassociated[adminID], region)
			}
		}
	}

	for _, a := range world.accounts {
		if !inScope[a.ID] {
			continue
		}

		what := world.names[a.ID] + " が、宣言のリージョン " + strconv.Itoa(len(world.regions)) + " のすべてで委任管理者に関連づく"
		if a.ID == adminID {
			what = world.names[a.ID] + " が、宣言のリージョン " + strconv.Itoa(len(world.regions)) + " のすべてで Inspector の委任管理者に指定されている（本人の関連づけは判定しない）"
		}

		r.check(len(unassociated[a.ID]) == 0, what+map[bool]string{true: "", false: "（欠け: " + strings.Join(unassociated[a.ID], "・") + "）"}[len(unassociated[a.ID]) == 0])
	}

	return len(unassociated) == 0, nil
}

// checkInspectorStates は、範囲のアカウントの scan type ごとの状態を、コントロールごとに1行で判定する。範囲のアカウントの
// アカウントごとの失敗は判定できずに止まる。範囲に無いアカウントの状態は判定せずに出す。
func checkInspectorStates(c *client, w io.Writer, r *report, d inspectorDecl, world inspectorOrg, inScope map[string]bool) error {
	states := map[string]map[string]inspectorAccountState{}

	for _, region := range world.regions {
		s, err := readInspectorStates(c, region, world.ids(), d.scansIn(region, world.regions))
		if err != nil {
			return err
		}

		for _, a := range world.accounts {
			if inScope[a.ID] && s[a.ID].failed != "" {
				return xerrors.Wrap(errAWSResponse, "inspector2 batch-get-account-status（"+region+"）: 範囲の "+world.names[a.ID]+" の状態を読めません（"+s[a.ID].failed+"）")
			}
		}

		states[region] = s
	}

	for _, scan := range d.scans {
		var lacks []string

		for _, a := range world.accounts {
			if !inScope[a.ID] {
				continue
			}

			var off []string

			for _, region := range d.wantRegions(scan, world.regions) {
				if states[region][a.ID].status[scan.field] != "ENABLED" {
					off = append(off, region+"="+states[region][a.ID].status[scan.field])
				}
			}

			if len(off) > 0 {
				lacks = append(lacks, world.names[a.ID]+": "+strings.Join(off, "・"))
			}
		}

		r.check(len(lacks) == 0, scan.control+": 範囲のアカウントのすべてが、宣言のリージョンのすべてで ENABLED")

		for _, l := range lacks {
			fmt.Fprintf(w, "  有効でない: %s\n", l)
		}
	}

	fmt.Fprintln(w, "# 判定しない項目")

	for _, region := range d.unavailable {
		if !slices.Contains(world.regions, region) {
			continue
		}

		for _, a := range world.accounts {
			if inScope[a.ID] {
				st := states[region][a.ID].status[inspectorCodeScan.field]
				if st == "" {
					st = "欄が無い"
				}

				fmt.Fprintf(w, "  %s の %s の %s（提供なし。リージョンの例外の記録）: %s\n", world.names[a.ID], region, inspectorCodeScan.field, st)
			}
		}
	}

	for _, a := range world.accounts {
		if inScope[a.ID] {
			continue
		}

		fmt.Fprintf(w, "  %s（範囲の外）: %s\n", world.names[a.ID], summarizeStates(d, world, states, a.ID))
	}

	return r.result()
}

// summarizeStates は、1つのアカウントの状態を、scan type ごとに、状態の値とそのリージョンの数で1行にまとめる。
func summarizeStates(d inspectorDecl, world inspectorOrg, states map[string]map[string]inspectorAccountState, id string) string {
	var parts []string

	failed := map[string]int{}

	for _, region := range world.regions {
		if f := states[region][id].failed; f != "" {
			failed[f]++
		}
	}

	for f, n := range failed {
		parts = append(parts, fmt.Sprintf("読めない（%s）%d", f, n))
	}

	for _, scan := range d.scans {
		count := map[string]int{}

		for _, region := range world.regions {
			if st := states[region][id].status[scan.field]; st != "" {
				count[st]++
			}
		}

		var cs []string
		for _, st := range inspectorStatuses {
			if count[st] > 0 {
				cs = append(cs, fmt.Sprintf("%s %d", st, count[st]))
			}
		}

		if len(cs) > 0 {
			parts = append(parts, scan.field+"="+strings.Join(cs, "・"))
		}
	}

	slices.Sort(parts)

	return joinOrNone(parts)
}
