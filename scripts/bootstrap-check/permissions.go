package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

const (
	allowed      = "allowed"
	implicitDeny = "implicitDeny"
	explicitDeny = "explicitDeny"

	// referenceRoot は、make tf-policy の reference の root のうち、出力の Bucket を持つもの。
	referenceRoot = "state-backend"
	// referenceAccount は、reference の plan のアカウント ID。実際の ID に置き換えて評価する。
	referenceAccount = "123456789012"
)

// simRow は、role の policy を resource に対して評価する simulate-principal-policy の1回。actions の判定が
// すべて want であれば ok。bucketPolicy なら、doc を resource の Bucket Policy として含めて評価する。
// docs を持てば、role に付いた policy ではなく docs の文書を simulate-custom-policy で評価する。bucketPolicy と docs を
// 併せ持つ行は評価しない（simCheck が NG にする）。unresolved が空でなければ、aws を呼ばずにそれを理由とする NG にする。
// contextDocs が nil でなければ、simulate-principal-policy が返した足りない context を、その文書の行に関わる文の
// キーに絞る（relevantMissing）。
type simRow struct {
	want         string
	role         string
	resource     string
	context      []string
	actions      []string
	bucketPolicy bool
	doc          string
	docs         []string
	contextDocs  []string
	unresolved   string
}

func ctxEntry(name, value, typ string) string {
	return "ContextKeyName=" + name + ",ContextKeyValues=" + value + ",ContextKeyType=" + typ
}

// ctxList は、値の一覧を受ける条件キーの --context-entries の1つ。値は AWS CLI の shorthand の一覧として `,` で区切る。
func ctxList(name, first string, rest ...string) string {
	return ctxEntry(name, strings.Join(append([]string{first}, rest...), ","), "stringList")
}

// ctxSummary は、ctxEntry の形の entry を `<key>=<values>` に縮めたもの。その形でなければ entry をそのまま返す。
func ctxSummary(entry string) string {
	rest, ok := strings.CutPrefix(entry, "ContextKeyName=")
	if !ok {
		return entry
	}

	name, rest, ok := strings.Cut(rest, ",ContextKeyValues=")
	if !ok {
		return entry
	}

	i := strings.LastIndex(rest, ",ContextKeyType=")
	if i < 0 {
		return entry
	}

	return name + "=" + rest[:i]
}

func sim(want, role, resource string, actions ...string) simRow {
	return simRow{want: want, role: role, resource: resource, actions: actions}
}

func simCtx(want, role, resource string, context []string, actions ...string) simRow {
	return simRow{want: want, role: role, resource: resource, context: context, actions: actions}
}

// desc は、行の説明。context を与える行は、同じ role と resource の行と区別できるように context を `[...]` で添える。
func (r simRow) desc() string {
	subject := r.role + " " + r.resource
	if r.bucketPolicy {
		subject += "（Bucket Policy を含む）"
	}

	if len(r.context) > 0 {
		parts := make([]string, 0, len(r.context))
		for _, c := range r.context {
			parts = append(parts, ctxSummary(c))
		}

		subject += " [" + strings.Join(parts, "; ") + "]"
	}

	return fmt.Sprintf("%s: %d 件が %s", subject, len(r.actions), r.want)
}

func (r simRow) args(n names) []string {
	if len(r.docs) > 0 {
		// --policy-input-list は、文書の文字列を要素とする JSON の配列を1つの引数で受ける（文書1つを裸で渡さない）。
		// 起動の入口（hostAWS）が、この値をファイルに置いて file:// で渡す。
		list, _ := json.Marshal(r.docs)
		args := []string{"iam", "simulate-custom-policy", "--policy-input-list", string(list), "--resource-arns", r.resource}

		if len(r.context) > 0 {
			args = append(append(args, "--context-entries"), r.context...)
		}

		return append(append(args, "--action-names"), r.actions...)
	}

	role := n.roleARN(r.role)
	args := []string{"iam", "simulate-principal-policy", "--policy-source-arn", role}

	if r.bucketPolicy {
		// Bucket Policy は aws:PrincipalArn で書き手を比べるので、その値を role の ARN にする。
		return append(append(args, "--caller-arn", role, "--resource-arns", r.resource, "--resource-policy", r.doc,
			"--resource-owner", n.account, "--context-entries",
			ctxEntry("aws:PrincipalArn", role, "string"), ctxEntry("aws:SecureTransport", "true", "boolean"),
			"--action-names"), r.actions...)
	}

	args = append(args, "--resource-arns", r.resource)
	if len(r.context) > 0 {
		args = append(append(args, "--context-entries"), r.context...)
	}

	return append(append(args, "--action-names"), r.actions...)
}

// simCheck は、行の評価の結果が、要求した actions と同じ action を同じ数だけ返し（多重集合として一致）、すべて want
// であれば ok とする確認。context を与えた行（context か Bucket Policy を持つ行）は、どの結果にも足りない context が
// 無いことも求める。与えない行は、足りない context を NG の理由に添えるだけで、判定には使わない。
func simCheck(r simRow, n names) check {
	return check{desc: r.desc(), eval: func(q *query) (verdict, error) {
		if r.unresolved != "" {
			return verdict{reason: r.unresolved}, nil
		}

		if r.bucketPolicy && len(r.docs) > 0 {
			return verdict{reason: "Bucket Policy を含む行は、plan の文書では評価しない"}, nil
		}

		v, reason, err := q.object(r.args(n)...)
		if err != nil || reason != "" {
			return verdict{reason: reason}, err
		}

		results, ok := items(get(v, "EvaluationResults"))
		if !ok {
			return verdict{reason: "応答を読めない"}, nil
		}

		var got, bad, missing []string

		for _, e := range results {
			action, ok1 := at(e, "EvalActionName").(string)
			decision, ok2 := at(e, "EvalDecision").(string)

			m, ok3 := get(e, "MissingContextValues")
			list, isArray := m.([]any)
			keys, ok4 := strs(list)

			if m != nil && !isArray {
				ok4 = false
			}

			if !ok1 || !ok2 || !ok3 || !ok4 {
				return verdict{reason: "応答を読めない"}, nil
			}

			// simulate-custom-policy と simulate-principal-policy は、評価した文書のすべての条件キーを足りないものとして
			// 返す。行に関わる文のキーだけを数える。
			switch {
			case len(r.docs) > 0:
				keys = relevantMissing(r.docs, action, r.resource, keys)
			case r.contextDocs != nil:
				keys = relevantMissing(r.contextDocs, action, r.resource, keys)
			}

			got = append(got, action)
			missing = append(missing, keys...)

			if decision != r.want {
				bad = append(bad, action+"="+decision)
			}
		}

		returned := strings.Join(got, " ")
		if returned == "" {
			returned = "なし"
		}

		givesContext := len(r.context) > 0 || r.bucketPolicy
		note := ""

		if !givesContext && len(missing) > 0 {
			note = "、足りない context: " + strings.Join(missing, " ")
		}

		switch {
		case givesContext && len(missing) > 0:
			return verdict{reason: "評価に足りない context: " + strings.Join(missing, " ")}, nil
		case !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(r.actions))):
			return verdict{reason: fmt.Sprintf("返った action が要求と一致しない（返った件数 %d / %d: %s）", len(got), len(r.actions), returned) + note}, nil
		case len(bad) > 0:
			return verdict{reason: "違う判定: " + strings.Join(bad, " ") + note}, nil
		}

		return verdict{ok: true}, nil
	}}
}

// gate は、条件つきの確認が前提とする managed policy の付き方。
type gate int

const (
	gateNone gate = iota
	gateGovernance
	gateDelegatedAdmin
	gateWorkload
	gateIdentityCenter
	gateEc2Report
)

type gateState int

const (
	gateAttached gateState = iota + 1
	gateAbsent
	// gateUnknown は、読めないか、想定しない付き方であること。NG として数える。
	gateUnknown
)

type gateResult struct {
	state gateState
	ng    check
}

// section は、permissions の出力の1区分。gated は gate の policy が付いているときだけ評価する。付いていなければ
// absentNote を出し、付き方を決められなければ、reportGate の区分では gate の NG を、それ以外では unknownNote を出す。
// absentOK の区分は、gate の policy が無い構成も正しいので、plan の文書の評価でも付いていないことを NG にしない。
// absentRows は、gate の policy が付いていないときだけ評価する行で、付いていれば attachedNote を注記として出し、
// 確かめていない区分には数えない。
type section struct {
	heading      string
	lead         []step
	rows         []simRow
	gate         gate
	gated        []simRow
	absentNote   string
	unknownNote  string
	reportGate   bool
	absentOK     bool
	absentRows   []simRow
	attachedNote string
}

// instanceRef は、IAM Identity Center のインスタンスの ARN。reason が空でなければ読めなかった理由。
type instanceRef struct {
	arn    string
	reason string
}

// unreadInstance は、Identity Center の区分を評価しないときに置くインスタンスの ARN。
var unreadInstance = instanceRef{arn: "arn:aws:sso:::instance/ssoins-0000000000000000"}

// identityCenterInstance は、region の IAM Identity Center のインスタンスの ARN。ちょうど1つでなければ、その理由を持つ。
func identityCenterInstance(q *query) (instanceRef, error) {
	v, reason, err := q.object("sso-admin", "list-instances")
	if err != nil {
		return instanceRef{}, err
	}

	if reason != "" {
		return instanceRef{arn: unreadInstance.arn, reason: reason}, nil
	}

	list, ok := items(get(v, "Instances"))
	if !ok {
		return instanceRef{arn: unreadInstance.arn, reason: "応答を読めない"}, nil
	}

	if len(list) != 1 {
		return instanceRef{arn: unreadInstance.arn, reason: fmt.Sprintf("インスタンスが %d 個", len(list))}, nil
	}

	arn, _ := at(list[0], "InstanceArn").(string)
	if !strings.HasPrefix(arn, "arn:aws:sso:::instance/") {
		return instanceRef{arn: unreadInstance.arn, reason: "応答を読めない"}, nil
	}

	return instanceRef{arn: arn}, nil
}

// attachedNames は、role に付く managed policy の名前（並べ替えたもの）。読めなければ理由を返す。
func attachedNames(q *query, roleName string) ([]string, string, error) {
	v, reason, err := q.object("iam", "list-attached-role-policies", "--role-name", roleName)
	if err != nil || reason != "" {
		return nil, reason, err
	}

	got, ok := policyNames(v, "AttachedPolicies")
	if !ok {
		return nil, "応答を読めない", nil
	}

	return got, "", nil
}

// liveRoleDocuments は、role に付く inline policy と managed policy（既定の版）の文書。読めなければ理由を返す。
// 文書が1つも無ければ、nil ではない空の一覧を返す。
func liveRoleDocuments(q *query, roleName string) ([]string, string, error) {
	docs := []string{}

	listed, reason, err := q.object("iam", "list-role-policies", "--role-name", roleName)
	if err != nil || reason != "" {
		return nil, reason, err
	}

	names, ok := items(get(listed, "PolicyNames"))
	inline, ok2 := strs(names)

	if !ok || !ok2 {
		return nil, "list-role-policies の応答を読めない", nil
	}

	for _, name := range inline {
		v, reason, err := q.object("iam", "get-role-policy", "--role-name", roleName, "--policy-name", name)
		if err != nil || reason != "" {
			return nil, reason, err
		}

		doc, ok := documentString(at(v, "PolicyDocument"))
		if !ok {
			return nil, "get-role-policy の応答を読めない", nil
		}

		docs = append(docs, doc)
	}

	attached, reason, err := q.object("iam", "list-attached-role-policies", "--role-name", roleName)
	if err != nil || reason != "" {
		return nil, reason, err
	}

	list, ok := items(get(attached, "AttachedPolicies"))
	if !ok {
		return nil, "list-attached-role-policies の応答を読めない", nil
	}

	for _, e := range list {
		arn, ok := at(e, "PolicyArn").(string)
		if !ok {
			return nil, "list-attached-role-policies の応答を読めない", nil
		}

		policy, reason, err := q.object("iam", "get-policy", "--policy-arn", arn)
		if err != nil || reason != "" {
			return nil, reason, err
		}

		version, ok := at(policy, "Policy", "DefaultVersionId").(string)
		if !ok {
			return nil, "get-policy の応答を読めない", nil
		}

		v, reason, err := q.object("iam", "get-policy-version", "--policy-arn", arn, "--version-id", version)
		if err != nil || reason != "" {
			return nil, reason, err
		}

		doc, ok := documentString(at(v, "PolicyVersion", "Document"))
		if !ok {
			return nil, "get-policy-version の応答を読めない", nil
		}

		docs = append(docs, doc)
	}

	return docs, "", nil
}

// documentString は、aws の応答の policy の文書（aws-cli が JSON の object に戻したもの）を文字列にしたもの。
func documentString(v any) (string, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return "", false
	}

	b, err := json.Marshal(m)
	if err != nil {
		return "", false
	}

	return string(b), true
}

// governanceGate は、apply-identity の role に統制の policy・メンバーの role の policy と、委任管理者の policy が付いているか。
// 1回の読み取りから2つを決める。読めなければどちらも unknown で、NG は統制の側だけが持つ。
func governanceGate(q *query, n names) (gateResult, gateResult, error) {
	got, reason, err := attachedNames(q, n.roleName(n.applyIdentity))
	if err != nil {
		return gateResult{}, gateResult{}, err
	}

	if reason != "" {
		unknown := gateResult{state: gateUnknown, ng: fixedCheck(n.applyIdentity+": list-attached-role-policies を読めないので、統制の policy とメンバーの role の policy が付いているかを決められない", verdict{reason: reason})}

		return unknown, gateResult{state: gateUnknown}, nil
	}

	governance, delegated := governanceGateOf(n, got)

	return governance, delegated, nil
}

// governanceGateOf は、apply-identity の role に付く managed policy の名前の一覧 got から、統制の側と委任管理者の側の
// 付き方を決める。
func governanceGateOf(n names, got []string) (gateResult, gateResult) {
	delegated := gateResult{state: gateAbsent}
	if slices.Contains(got, n.roleName(n.applyIdentity+"-governance-2")) {
		delegated = gateResult{state: gateAttached}
	}

	// StackSet の行は members の policy に、ほかの行は統制の policy に依る。片方だけなら、どちらの行も確かめられない。
	governance := slices.Contains(got, n.roleName(n.applyIdentity+"-governance"))
	members := slices.Contains(got, n.roleName(n.applyIdentity+"-members"))

	switch {
	case governance && members:
		return gateResult{state: gateAttached}, delegated
	case !governance && !members:
		return gateResult{state: gateAbsent}, delegated
	default:
		return gateResult{state: gateUnknown, ng: fixedCheck(n.applyIdentity+" に、統制の policy とメンバーの role の policy の片方だけが付いている", verdict{reason: strings.Join(got, "、")})}, delegated
	}
}

// identityCenterGate は、apply-identity の role に IAM Identity Center の書き込みと読み取りの policy（governance-3）が付いているか。
// 読み取りの governance-read-2 は plan の role にだけ付く（deployment-identity/ADR-0201 決定21）。
func identityCenterGate(q *query, n names) (gateResult, error) {
	got, reason, err := attachedNames(q, n.roleName(n.applyIdentity))
	if err != nil {
		return gateResult{}, err
	}

	if reason != "" {
		return gateResult{state: gateUnknown, ng: fixedCheck(n.applyIdentity+": list-attached-role-policies を読めないので、IAM Identity Center の policy が付いているかを決められない", verdict{reason: reason})}, nil
	}

	return identityCenterGateOf(n, got), nil
}

// identityCenterGateOf は、apply-identity の role に付く managed policy の名前の一覧 got から、Identity Center の側の付き方を
// 決める。governance-3 は Identity Center のインスタンスを受けたときだけ在り、governance-read-2 は apply-identity には付かない。
func identityCenterGateOf(n names, got []string) gateResult {
	write := slices.Contains(got, n.roleName(n.applyIdentity+"-governance-3"))
	read := slices.Contains(got, n.roleName("governance-read-2"))

	switch {
	case read:
		return gateResult{state: gateUnknown, ng: fixedCheck(n.applyIdentity+" に、plan の role にだけ付く IAM Identity Center の読み取りの policy が付いている", verdict{reason: strings.Join(got, "、")})}
	case write:
		return gateResult{state: gateAttached}
	default:
		return gateResult{state: gateAbsent}
	}
}

// ec2ReportGate は、apply-identity の role に account status report の policy（governance-4）が付いているか。
func ec2ReportGate(q *query, n names) (gateResult, error) {
	got, reason, err := attachedNames(q, n.roleName(n.applyIdentity))
	if err != nil {
		return gateResult{}, err
	}

	if reason != "" {
		return gateResult{state: gateUnknown, ng: fixedCheck(n.applyIdentity+": list-attached-role-policies を読めないので、account status report の policy が付いているかを決められない", verdict{reason: reason})}, nil
	}

	return ec2ReportGateOf(n, got), nil
}

// ec2ReportGateOf は、apply-identity の role に付く managed policy の名前の一覧 got から、governance-4 の付き方を決める。
func ec2ReportGateOf(n names, got []string) gateResult {
	if slices.Contains(got, n.roleName(n.applyIdentity+"-governance-4")) {
		return gateResult{state: gateAttached}
	}

	return gateResult{state: gateAbsent}
}

func workloadGate(q *query, n names) (gateResult, error) {
	got, reason, err := attachedNames(q, n.roleName(n.apply))
	if err != nil {
		return gateResult{}, err
	}

	if reason != "" {
		return gateResult{state: gateUnknown, ng: fixedCheck(n.apply+": list-attached-role-policies を読めないので、workload の5つの policy が付いているかを決められない", verdict{reason: reason})}, nil
	}

	return workloadGateOf(n, got), nil
}

// workloadGateOf は、apply の role に付く managed policy の名前（並べ替えたもの）got から、workload の側の付き方を決める。
func workloadGateOf(n names, got []string) gateResult {
	want := []string{n.roleName(n.apply + "-workload"), n.roleName(n.apply + "-workload-2"), n.roleName(n.apply + "-workload-3"), n.roleName(n.apply + "-workload-read"), n.roleName(n.apply + "-workload-read-2")}

	switch {
	case slices.Equal(got, want):
		return gateResult{state: gateAttached}
	case len(got) == 0:
		return gateResult{state: gateAbsent}
	default:
		return gateResult{state: gateUnknown, ng: fixedCheck("apply の role に付く managed policy が workload の5つの policy ではない", verdict{reason: strings.Join(got, "、")})}
	}
}

// permissionSections は、permissions の確認の表。sk は state の鍵の ARN で、skReason が空でなければ読めなかった理由。
// ic は IAM Identity Center のインスタンス（Identity Center の区分を評価するときだけ読む）。
func permissionSections(n names, sk, skReason string, ic instanceRef) []section {
	reads := []string{"s3:GetBucketAcl", "s3:GetBucketCORS", "s3:GetBucketWebsite", "s3:GetAccelerateConfiguration", "s3:GetBucketRequestPayment",
		"s3:GetBucketLogging", "s3:GetLifecycleConfiguration", "s3:GetReplicationConfiguration", "s3:GetBucketObjectLockConfiguration",
		"s3:GetBucketTagging", "s3:GetBucketPolicy", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration",
		"s3:GetBucketPublicAccessBlock", "s3:GetBucketOwnershipControls", "s3:ListTagsForResource"}
	with := func(a ...string) []string { return append(slices.Clone(reads), a...) }
	plus := func(head []string, a ...string) []string { return append(append(head, reads...), a...) }

	plan, apply, ai, ui, unlock := n.plan, n.apply, n.applyIdentity, n.unlockIdentity, n.unlock
	b := "arn:aws:s3:::" + n.bucket
	key := b + "/identity/terraform.tfstate"
	pb := "arn:aws:s3:::" + n.planBucket
	ab := "arn:aws:s3:::" + n.applyBucket
	iam := "arn:aws:iam::" + n.account
	other := "arn:aws:kms:" + n.region + ":" + n.account + ":key/00000000-0000-0000-0000-0000000000a0"
	// ARN の条件キーも string で与える。ContextKeyType の enum に arn は無く、simulate-custom-policy は ValidationError で拒む
	// （ArnEquals・ArnLike は string の値で評価される）。
	policyARN := func(arn string) []string { return []string{ctxEntry("iam:PolicyARN", arn, "string")} }
	bypass := []string{ctxEntry("kms:BypassPolicyLockoutSafetyCheck", "true", "boolean")}
	manage := []string{"iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions"}

	var lead []step
	if skReason != "" {
		lead = []step{checkStep(fixedCheck("state の鍵の ARN（"+n.keyAlias+"）を読めない", verdict{reason: skReason}))}
	}

	gp := n.policyARN(ai + "-governance")
	gp2 := n.policyARN(ai + "-governance-2")
	gp3 := n.policyARN(ai + "-governance-3")
	gp4 := n.policyARN(ai + "-governance-4")
	principals := "arn:aws:ssm:" + n.region + ":" + n.account + ":parameter/" + n.project + "/organization-baseline/identity-center-principals"
	orgAccount := "arn:aws:organizations::" + n.account + ":account/o-exampleorg1/111111111111"
	orgOU := "arn:aws:organizations::" + n.account + ":ou/o-exampleorg1/ou-ab12-exampl01"
	principal := func(svc string) []string { return []string{ctxEntry("organizations:ServicePrincipal", svc, "string")} }
	ctslr := iam + ":role/aws-service-role/cloudtrail.amazonaws.com/AWSServiceRoleForCloudTrail"
	ctslrByName := iam + ":role/AWSServiceRoleForCloudTrail"
	inslr := iam + ":role/aws-service-role/inspector2.amazonaws.com/AWSServiceRoleForAmazonInspector2"
	inAgentlessSlr := iam + ":role/aws-service-role/agentless.inspector2.amazonaws.com/AWSServiceRoleForAmazonInspector2Agentless"
	inAmiSlr := iam + ":role/aws-service-role/ami.inspector2.amazonaws.com/AWSServiceRoleForAmazonInspector2Ami"
	// 管理アカウントの GuardDuty の SLR（organization-baseline/ADR-0101 決定14）。名前で引く GetRole は、role が見えないと
	// path を持たない ARN で評価される。
	gdslr := iam + ":role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty"
	gdslrByName := iam + ":role/AWSServiceRoleForAmazonGuardDuty"
	// どの role にも与えない、GuardDuty の SLR の更新・tag・削除（deployment-identity/ADR-0201 決定3）。
	gdslrWrites := []string{"iam:UpdateRole", "iam:UpdateRoleDescription", "iam:TagRole", "iam:UntagRole", "iam:DeleteServiceLinkedRole", "iam:GetServiceLinkedRoleDeletionStatus"}
	delegatedRegional := []string{"guardduty:EnableOrganizationAdminAccount", "guardduty:DisableOrganizationAdminAccount", "inspector2:EnableDelegatedAdminAccount", "inspector2:DisableDelegatedAdminAccount", "macie2:EnableOrganizationAdminAccount", "macie2:DisableOrganizationAdminAccount"}
	delegatedLists := []string{"guardduty:ListOrganizationAdminAccounts", "inspector2:ListDelegatedAdminAccounts", "macie2:ListOrganizationAdminAccounts"}
	// 委任管理者の指定の読み取りは、plan と apply-identity の role が共有する governance-read-3 に置く（deployment-identity/ADR-0201 決定7・21）。
	gr3 := n.policyARN("governance-read-3")
	hub := func(r string) string { return "arn:aws:securityhub:" + r + ":" + n.account + ":hub/default" }
	mp := n.policyARN(ai + "-manage")
	mbp := n.policyARN(ai + "-members")
	// 管理アカウントの OrganizationAccountAccessRole の ARN。引き受けの Resource がアカウントの wildcard へ広がったことを見つける。
	// 立ち上げの中のメンバーの引き受けは、アカウントを入力に持たないので確かめない（Policy Test の PLAN-ASSUME-* が見る）。
	oaar := iam + ":role/OrganizationAccountAccessRole"
	bg := iam + ":role/break-glass/" + n.project + "-break-glass"
	admin := "arn:aws:iam::aws:policy/AdministratorAccess"
	slr := iam + ":role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot"
	serviceName := func(svc string) []string { return []string{ctxEntry("iam:AWSServiceName", svc, "string")} }
	ss, _, _ := stackSetARNs(n, n.project+"-break-glass")

	// IAM Identity Center（deployment-identity/ADR-0201 決定3・4・5・7・21）。permission set と管理アカウントの role の名前の
	// 末尾の ID は作るまで決まらないので、ダミーにする。
	gr2 := n.policyARN("governance-read-2")
	var icLead []step
	if ic.reason != "" {
		icLead = []step{checkStep(fixedCheck("IAM Identity Center のインスタンスの ARN を読めない", verdict{reason: ic.reason}))}
	}
	instanceID := ic.arn[strings.LastIndex(ic.arn, "/")+1:]
	permSet := "arn:aws:sso:::permissionSet/" + instanceID + "/ps-0123456789abcdef"
	ssoAccount := "arn:aws:sso:::account/" + n.account
	icPath := iam + ":role/aws-reserved/sso.amazonaws.com/"
	if n.region != "us-east-1" {
		icPath += n.region + "/"
	}
	icRole := icPath + "AWSReservedSSO_" + n.project + "-read-only_0123456789abcdef"
	icOtherRole := icPath + "AWSReservedSSO_other-read-only_0123456789abcdef"
	saml := iam + ":saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE"
	psReads := []string{"sso:DescribePermissionSet", "sso:GetInlinePolicyForPermissionSet", "sso:ListManagedPoliciesInPermissionSet", "sso:ListTagsForResource"}
	icGated := []simRow{
		sim(allowed, plan, permSet, psReads...),
		sim(allowed, plan, ssoAccount, "sso:ListAccountAssignments"),
		sim(implicitDeny, plan, permSet, "sso:CreatePermissionSet", "sso:PutInlinePolicyToPermissionSet"),
		sim(implicitDeny, plan, ssoAccount, "sso:CreateAccountAssignment"),
		sim(implicitDeny, plan, principals, "ssm:PutParameter"),
		sim(allowed, ai, permSet, psReads...),
		sim(allowed, ai, ssoAccount, "sso:ListAccountAssignments"),
		sim(implicitDeny, ai, principals, "ssm:PutParameter"),
		sim(allowed, ai, permSet, "sso:CreatePermissionSet", "sso:UpdatePermissionSet", "sso:AttachManagedPolicyToPermissionSet",
			"sso:DetachManagedPolicyFromPermissionSet", "sso:PutInlinePolicyToPermissionSet", "sso:DeleteInlinePolicyFromPermissionSet"),
		sim(implicitDeny, ai, permSet, "sso:DeletePermissionSet"),
		sim(allowed, ai, ssoAccount, "sso:CreateAccountAssignment", "sso:DeleteAccountAssignment", "sso:ProvisionPermissionSet"),
		sim(implicitDeny, ai, "arn:aws:sso:::account/000000000000", "sso:CreateAccountAssignment"),
		sim(allowed, ai, ic.arn, "sso:DescribeAccountAssignmentCreationStatus", "sso:DescribeAccountAssignmentDeletionStatus", "sso:DescribePermissionSetProvisioningStatus"),
		sim(allowed, ai, "*", "sso:PutPermissionsPolicy", "iam:ListRoles", "iam:ListPolicies"),
		sim(allowed, ai, icRole, "iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:GetRole", "iam:ListAttachedRolePolicies",
			"iam:ListRolePolicies", "iam:PutRolePolicy", "iam:UpdateRole", "iam:UpdateRoleDescription"),
		simCtx(allowed, ai, icRole, policyARN(admin), "iam:AttachRolePolicy", "iam:DetachRolePolicy"),
		simCtx(allowed, ai, icRole, policyARN("arn:aws:iam::aws:policy/ReadOnlyAccess"), "iam:AttachRolePolicy"),
		simCtx(implicitDeny, ai, icRole, policyARN("arn:aws:iam::aws:policy/IAMFullAccess"), "iam:AttachRolePolicy"),
		sim(implicitDeny, ai, icOtherRole, "iam:CreateRole", "iam:PutRolePolicy"),
		sim(allowed, ai, saml, "iam:CreateSAMLProvider", "iam:GetSAMLProvider", "iam:UpdateSAMLProvider"),
		sim(implicitDeny, ai, saml, "iam:DeleteSAMLProvider"),
	}
	for i := range icGated {
		if ic.reason != "" && strings.Contains(icGated[i].resource, instanceID) {
			icGated[i].unresolved = "IAM Identity Center のインスタンスの ARN を読めない"
		}
	}

	wp := n.policyARN(apply + "-workload")
	wrp := n.policyARN(apply + "-workload-read")
	w2p := n.policyARN(apply + "-workload-2")
	wr2p := n.policyARN(apply + "-workload-read-2")
	w3p := n.policyARN(apply + "-workload-3")
	contact := "arn:aws:ssm:" + n.region + ":" + n.account + ":parameter/" + n.project + "/account-baseline/security-contact"
	bp := n.policyARN("boundary-ops-notification")
	topic := "arn:aws:sns:" + n.region + ":" + n.account + ":" + n.prefix + "-ops-notification"
	rec := "arn:aws:config:" + n.region + ":" + n.account + ":configuration-recorder/" + n.prefix + "/abc"
	an := "arn:aws:access-analyzer:" + n.region + ":" + n.account + ":analyzer/" + n.prefix + "-external"
	cslr := iam + ":role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
	// リージョンごとの構成物は repository-wide/ADR-0209 の集合に限る。集合の外は opt-in の af-south-1 で見る。
	optIn := "af-south-1"
	recOut := "arn:aws:config:" + optIn + ":" + n.account + ":configuration-recorder/" + n.prefix + "/abc"
	inCtx := []string{ctxEntry("aws:RequestedRegion", n.region, "string")}
	outCtx := []string{ctxEntry("aws:RequestedRegion", optIn, "string")}
	ec2Ctx := func(r string) []string {
		return []string{ctxEntry("ec2:Region", r, "string"), ctxEntry("aws:RequestedRegion", r, "string")}
	}

	wk := "arn:aws:kms:" + n.region + ":" + n.account + ":key/00000000-0000-0000-0000-0000000000a1"
	keyCtx := func(spec, usage string) []string {
		return []string{
			ctxEntry("kms:KeySpec", spec, "string"), ctxEntry("kms:KeyUsage", usage, "string"),
			ctxEntry("kms:KeyOrigin", "AWS_KMS", "string"), ctxEntry("kms:MultiRegion", "false", "boolean"),
		}
	}
	// 鍵の作成と Key Policy の書き込みの要求には lockout の安全チェックの迂回の値も載る（Provider は偽でも送る。真は bypass）。
	// context を与える行でそれを欠くと、simulate-custom-policy はその Deny の文の条件キーを足りないと返し、行は NG になる。
	bypassOffCtx := func(spec, usage string) []string {
		return append(keyCtx(spec, usage), ctxEntry("kms:BypassPolicyLockoutSafetyCheck", "false", "boolean"))
	}
	or := iam + ":role/" + n.prefix + "-ops-heartbeat"
	rb := "arn:aws:s3:::" + n.project + "-ec2-report-" + n.account + "-" + n.region + "-an"
	rr := iam + ":role/ec2-report/" + n.project + "-ec2-report"
	// report の鍵は作るまで ID が決まらない。workload の鍵と同じダミーで、鍵の性質の条件だけを見る。
	rk := wk
	ra := "arn:aws:kms:" + n.region + ":" + n.account + ":alias/" + n.project + "-ec2-report"
	boundary := []string{ctxEntry("iam:PermissionsBoundary", bp, "string")}
	passed := func(svc string) []string { return []string{ctxEntry("iam:PassedToService", svc, "string")} }

	budget := "arn:aws:budgets::" + n.account + ":budget/" + n.prefix + "-x"
	monitor := "arn:aws:ce::" + n.account + ":anomalymonitor/x"
	subscription := "arn:aws:ce::" + n.account + ":anomalysubscription/x"
	bootstrapTag := []string{ctxEntry("aws:ResourceTag/"+n.project+":bootstrap", "true", "string")}

	lock := key + ".tflock"
	wkey := b + "/workload/terraform.tfstate"
	wlock := wkey + ".tflock"
	prefix := func(p string) []string { return []string{ctxEntry("s3:prefix", p, "string")} }

	return []section{
		{heading: "# S3 と IAM", rows: []simRow{
			sim(allowed, plan, b, reads...),
			sim(allowed, ai, b, with("s3:PutBucketPolicy", "s3:PutLifecycleConfiguration")...),
			sim(allowed, ai, key, "s3:PutObject"),
			sim(allowed, ai, n.roleARN(plan), "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"),
			sim(allowed, plan, pb, reads...),
			sim(allowed, plan, pb+"/pr/1/x", "s3:PutObject"),
			sim(allowed, ai, pb, with("s3:PutLifecycleConfiguration")...),
			sim(allowed, ai, pb+"/apply/1/x", "s3:PutObject"),
			sim(allowed, plan, ab, plus([]string{"s3:ListBucket"})...),
			sim(allowed, ai, ab, plus([]string{"s3:CreateBucket", "s3:ListBucket"}, "s3:PutBucketPolicy", "s3:PutLifecycleConfiguration")...),
			sim(implicitDeny, ai, ab, "s3:DeleteBucket"),
			sim(implicitDeny, plan, ab, "s3:CreateBucket", "s3:PutBucketPolicy"),
			sim(allowed, apply, b, "s3:ListBucket", "s3:GetEncryptionConfiguration"),
			sim(implicitDeny, plan, key, "s3:PutObject"),
			sim(implicitDeny, plan, n.roleARN(plan), "iam:PutRolePolicy"),
			// CI の plan の job が plan の文書を評価する（plan-permissions）。
			sim(allowed, plan, "*", "iam:SimulateCustomPolicy"),
			sim(implicitDeny, plan, pb+"/pr/1/x", "s3:DeleteObject", "s3:DeleteObjectVersion"),
			sim(implicitDeny, plan, pb+"/x", "s3:PutObject"),
			sim(implicitDeny, ai, pb+"/pr/1/x", "s3:PutObject", "s3:DeleteObject"),
			sim(implicitDeny, ai, pb+"/apply/1/x", "s3:DeleteObject", "s3:DeleteObjectVersion"),
			sim(explicitDeny, apply, n.roleARN(ai), "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy", "sts:AssumeRole"),
			sim(explicitDeny, apply, b, "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutLifecycleConfiguration", "s3:PutBucketTagging", "s3:TagResource"),
			sim(explicitDeny, apply, key, "s3:PutObject", "s3:DeleteObject"),
			sim(explicitDeny, apply, pb, "s3:PutBucketPolicy", "s3:PutLifecycleConfiguration", "s3:GetBucketPolicy"),
			sim(explicitDeny, apply, pb+"/pr/1/x", "s3:PutObject", "s3:DeleteObjectVersion"),
			sim(allowed, apply, ab+"/x", "s3:PutObject"),
			sim(explicitDeny, apply, ab+"/x", "s3:GetObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectAcl"),
			sim(explicitDeny, apply, ab, "s3:ListBucket", "s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:PutLifecycleConfiguration", "s3:DeleteBucket"),
		}},
		{heading: "# state の鍵", lead: lead, rows: []simRow{
			sim(allowed, ai, sk, "kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags", "kms:EnableKeyRotation", "kms:PutKeyPolicy"),
			sim(allowed, ai, "*", "kms:ListAliases"),
			sim(allowed, plan, sk, "kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags"),
			sim(allowed, plan, "*", "kms:ListAliases"),
			sim(allowed, apply, "*", "kms:ListAliases"),
			sim(implicitDeny, ai, "*", "kms:CreateKey"),
			sim(implicitDeny, ai, "arn:aws:kms:"+n.region+":"+n.account+":"+n.outputKeyAlias, "kms:CreateAlias"),
			sim(implicitDeny, ai, "arn:aws:kms:"+n.region+":"+n.account+":alias/"+n.prefix+"-x", "kms:CreateAlias"),
			sim(implicitDeny, ai, sk, "kms:CreateAlias", "kms:ScheduleKeyDeletion", "kms:DisableKey", "kms:DisableKeyRotation", "kms:EnableKey", "kms:UpdateKeyDescription", "kms:TagResource", "kms:Decrypt"),
			sim(implicitDeny, ai, other, "kms:DescribeKey", "kms:PutKeyPolicy"),
			// 鍵の性質の条件を満たすほかの鍵でも、読み取り・alias・rotation・Key Policy の設定を許さない（鍵の性質の条件で
			// 限った Allow が残っていれば、条件を与えない行では見分けられない）。
			sim(implicitDeny, plan, sk, "kms:PutKeyPolicy", "kms:Decrypt", "kms:GenerateDataKey"),
			sim(implicitDeny, plan, other, "kms:DescribeKey"),
			sim(implicitDeny, apply, sk, "kms:Decrypt", "kms:GenerateDataKey"),
			sim(explicitDeny, apply, sk, keyAdministrationActions...),
			simCtx(explicitDeny, ai, "*", bypass, "kms:CreateKey", "kms:PutKeyPolicy"),
		}},
		{
			heading: "# 統制の構成物と " + ai + " の policy（deployment-identity/ADR-0201 決定3・5・7・22）",
			rows: []simRow{
				sim(allowed, ai, gp, manage...),
				sim(implicitDeny, ai, iam+":policy/other", "iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:GetPolicy"),
				simCtx(allowed, ai, n.roleARN(ai), policyARN(gp), "iam:AttachRolePolicy"),
				simCtx(implicitDeny, ai, n.roleARN(ai), policyARN(admin), "iam:AttachRolePolicy"),
				sim(allowed, ai, mp, manage...),
				simCtx(allowed, ai, n.roleARN(ai), policyARN(mp), "iam:AttachRolePolicy"),
				simCtx(implicitDeny, ai, n.roleARN(apply), policyARN(mp), "iam:AttachRolePolicy"),
				sim(allowed, plan, mp, "iam:GetPolicy", "iam:GetPolicyVersion"),
				sim(explicitDeny, apply, mp, "iam:CreatePolicyVersion"),
				sim(allowed, ai, mbp, manage...),
				simCtx(allowed, ai, n.roleARN(ai), policyARN(mbp), "iam:AttachRolePolicy"),
				sim(allowed, plan, mbp, "iam:GetPolicy", "iam:GetPolicyVersion"),
				sim(explicitDeny, apply, mbp, "iam:CreatePolicyVersion"),
				// plan の role は立ち上げの読み取りの role だけを引き受ける。apply の role は引き受けない（deployment-identity/ADR-0201 決定22）。
				sim(implicitDeny, plan, oaar, "sts:AssumeRole"),
				sim(implicitDeny, apply, oaar, "sts:AssumeRole"),
				sim(allowed, plan, "*", "organizations:DescribeOrganization", "organizations:ListRoots", "organizations:ListAccounts", "iam:ListOrganizationsFeatures", "iam:GetAccountPasswordPolicy", "sso:ListInstances"),
				sim(allowed, ai, "*", "sso:ListInstances"),
				sim(allowed, plan, gp, "iam:GetPolicy", "iam:GetPolicyVersion"),
				sim(implicitDeny, plan, "*", "organizations:CreateOrganization", "iam:UpdateAccountPasswordPolicy"),
				sim(explicitDeny, apply, "*", "organizations:CreateOrganization", "organizations:AttachPolicy", "organizations:LeaveOrganization", "account:CloseAccount",
					"iam:EnableOrganizationsRootSessions", "iam:UpdateAccountPasswordPolicy", "sso:CreatePermissionSet", "sso:AttachManagedPolicyToPermissionSet",
					"sso:DeleteAccountAssignment", "sso:PutPermissionsPolicy", "sts:AssumeRoot"),
				sim(implicitDeny, apply, "*", "sso:DescribePermissionSet", "sso:GetPermissionSet", "sso:ListAccountAssignments", "sso:ListInstances"),
				simCtx(allowed, ai, n.roleARN(ai), policyARN(gp3), "iam:AttachRolePolicy"),
				// account status report の policy（deployment-identity/ADR-0201 決定7）。
				sim(allowed, ai, gp4, manage...),
				simCtx(allowed, ai, n.roleARN(ai), policyARN(gp4), "iam:AttachRolePolicy"),
				simCtx(implicitDeny, ai, n.roleARN(plan), policyARN(gp4), "iam:AttachRolePolicy"),
				sim(explicitDeny, apply, gp4, "iam:CreatePolicyVersion"),
				sim(explicitDeny, apply, bg, "iam:UpdateAssumeRolePolicy", "iam:AttachRolePolicy"),
				// EC2 の account status report の Bucket と role（deployment-identity/ADR-0201 決定5）。
				sim(explicitDeny, apply, rb, "s3:PutBucketPolicy"),
				sim(explicitDeny, apply, rr, "iam:UpdateAssumeRolePolicy"),
				sim(allowed, plan, principals, "ssm:GetParameter"),
				sim(allowed, ai, principals, "ssm:GetParameter"),
				sim(explicitDeny, apply, principals, "ssm:PutParameter", "ssm:DeleteParameter"),
				sim(explicitDeny, apply, gp, "iam:CreatePolicyVersion"),
				sim(explicitDeny, apply, ss, "cloudformation:CreateStackInstances", "cloudformation:UpdateStackInstances", "cloudformation:DeleteStackInstances"),
			},
			gate: gateGovernance,
			gated: append([]simRow{
				sim(allowed, ai, "*", "organizations:CreateOrganization", "organizations:DescribeOrganization", "iam:UpdateAccountPasswordPolicy"),
				simCtx(allowed, ai, bg, policyARN(admin), "iam:AttachRolePolicy"),
				sim(implicitDeny, ai, "*", "organizations:DeleteOrganization"),
				sim(implicitDeny, ai, bg, "iam:DeleteRole"),
				// EC2 の account status report の Bucket・鍵・role の作成と設定（deployment-identity/ADR-0201 決定3・4）。削除は与えない。
				sim(allowed, ai, rb, "s3:CreateBucket", "s3:PutBucketPolicy", "s3:PutLifecycleConfiguration"),
				sim(implicitDeny, ai, rb, "s3:DeleteBucket"),
				sim(allowed, ai, rr, "iam:CreateRole", "iam:PutRolePolicy"),
				sim(implicitDeny, ai, rr, "iam:DeleteRole"),
				simCtx(allowed, ai, rk, bypassOffCtx("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"), "kms:PutKeyPolicy"),
				simCtx(allowed, ai, rk, keyCtx("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"), "kms:EnableKeyRotation", "kms:CreateAlias"),
				sim(implicitDeny, ai, rk, "kms:ScheduleKeyDeletion"),
				sim(allowed, ai, ra, "kms:CreateAlias"),
			}, stackInstanceRows(n, otherRegion(n))...),
			absentNote: "  統制の policy とメンバーの role の policy がまだ付いていないので、作成と設定の権限は確かめない（2つの policy を作って付ける apply の後にもう一度走らせる）",
			reportGate: true,
		},
		{
			heading: "# 委任管理者の指定（deployment-identity/ADR-0201 決定7・21、repository-wide/ADR-0209 決定4）",
			rows: []simRow{
				sim(allowed, ai, gp2, manage...),
				simCtx(allowed, ai, n.roleARN(ai), policyARN(gp2), "iam:AttachRolePolicy"),
				sim(allowed, ai, gr3, manage...),
				simCtx(allowed, ai, n.roleARN(ai), policyARN(gr3), "iam:AttachRolePolicy"),
				simCtx(allowed, ai, n.roleARN(plan), policyARN(gr3), "iam:AttachRolePolicy"),
				sim(allowed, plan, "*", "organizations:ListDelegatedAdministrators"),
				// GuardDuty・Inspector・Security Hub・Macie の指定が呼び手の権限で読むアカウントと OU。inline policy の読み取りが覆う。
				sim(allowed, ai, orgAccount, "organizations:DescribeAccount"),
				sim(allowed, ai, orgOU, "organizations:DescribeOrganizationalUnit"),
				simCtx(allowed, plan, "*", inCtx, delegatedLists...),
				simCtx(explicitDeny, plan, "*", outCtx, delegatedLists...),
				simCtx(allowed, plan, hub(n.region), inCtx, "securityhub:ListOrganizationAdminAccounts"),
				simCtx(explicitDeny, plan, hub(optIn), outCtx, "securityhub:ListOrganizationAdminAccounts"),
				simCtx(allowed, ai, "*", inCtx, "macie2:ListOrganizationAdminAccounts"),
				simCtx(explicitDeny, ai, "*", outCtx, "macie2:ListOrganizationAdminAccounts"),
				simCtx(implicitDeny, plan, "*", inCtx, "guardduty:EnableOrganizationAdminAccount", "inspector2:EnableDelegatedAdminAccount", "macie2:EnableOrganizationAdminAccount"),
				sim(explicitDeny, apply, orgAccount, "organizations:RegisterDelegatedAdministrator", "organizations:DeregisterDelegatedAdministrator"),
				sim(explicitDeny, apply, gp2, "iam:CreatePolicyVersion"),
				sim(explicitDeny, apply, gr3, "iam:CreatePolicyVersion"),
				sim(allowed, plan, gdslr, "iam:GetRole"),
				sim(allowed, ai, gdslr, "iam:GetRole"),
				simCtx(implicitDeny, plan, gdslr, serviceName("guardduty.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				sim(allowed, plan, gdslrByName, "iam:GetRole"),
				sim(allowed, ai, gdslrByName, "iam:GetRole"),
				simCtx(implicitDeny, apply, gdslr, serviceName("guardduty.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				sim(implicitDeny, ai, gdslr, gdslrWrites...),
				sim(implicitDeny, plan, gdslr, gdslrWrites...),
				sim(implicitDeny, apply, gdslr, gdslrWrites...),
			},
			gate: gateDelegatedAdmin,
			gated: []simRow{
				simCtx(allowed, ai, orgAccount, principal("guardduty.amazonaws.com"), "organizations:RegisterDelegatedAdministrator", "organizations:DeregisterDelegatedAdministrator"),
				simCtx(allowed, ai, orgAccount, principal("config.amazonaws.com"), "organizations:RegisterDelegatedAdministrator"),
				simCtx(implicitDeny, ai, orgAccount, principal("sso.amazonaws.com"), "organizations:RegisterDelegatedAdministrator"),
				simCtx(allowed, ai, "*", principal("inspector2.amazonaws.com"), "organizations:EnableAWSServiceAccess"),
				simCtx(implicitDeny, ai, "*", principal("config.amazonaws.com"), "organizations:EnableAWSServiceAccess", "organizations:DisableAWSServiceAccess"),
				simCtx(allowed, ai, "*", inCtx, delegatedRegional...),
				simCtx(explicitDeny, ai, "*", outCtx, delegatedRegional...),
				simCtx(allowed, ai, hub(n.region), inCtx, "securityhub:EnableOrganizationAdminAccount", "securityhub:DisableOrganizationAdminAccount"),
				simCtx(explicitDeny, ai, hub(optIn), outCtx, "securityhub:EnableOrganizationAdminAccount"),
				simCtx(allowed, ai, "*", principal("securityhub.amazonaws.com"), "organizations:EnableAWSServiceAccess"),
				simCtx(allowed, ai, "*", principal("macie.amazonaws.com"), "organizations:EnableAWSServiceAccess"),
				simCtx(allowed, ai, orgAccount, principal("macie.amazonaws.com"), "organizations:RegisterDelegatedAdministrator"),
				simCtx(implicitDeny, ai, orgAccount, principal("macie.amazonaws.com"), "organizations:DeregisterDelegatedAdministrator"),
				sim(allowed, ai, "*", "cloudtrail:RegisterOrganizationDelegatedAdmin", "cloudtrail:DeregisterOrganizationDelegatedAdmin"),
				simCtx(allowed, ai, ctslr, serviceName("cloudtrail.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				simCtx(implicitDeny, ai, ctslr, serviceName("guardduty.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				sim(allowed, ai, ctslrByName, "iam:GetRole"),
				simCtx(allowed, ai, inslr, serviceName("inspector2.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				simCtx(implicitDeny, ai, inslr, serviceName("guardduty.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				simCtx(allowed, ai, inAgentlessSlr, serviceName("agentless.inspector2.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				simCtx(allowed, ai, inAmiSlr, serviceName("ami.inspector2.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				simCtx(allowed, ai, gdslr, serviceName("guardduty.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				simCtx(implicitDeny, ai, gdslr, serviceName("inspector2.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				sim(implicitDeny, ai, gdslr, "iam:CreateServiceLinkedRole"),
			},
			absentNote:  "  委任管理者の policy がまだ付いていないので、指定と解除の権限は確かめない（委任管理者の policy を作って付ける apply の後にもう一度走らせる）",
			unknownNote: "  apply-identity の role の managed policy を確かめられないので（上の NG）、委任管理者の指定と解除の権限は確かめない",
		},
		{
			heading: "# IAM Identity Center の permission set と割当（deployment-identity/ADR-0201 決定3・4・5・7・21）",
			lead:    icLead,
			rows: []simRow{
				sim(allowed, ai, gp3, manage...),
				sim(allowed, ai, gr2, manage...),
				simCtx(allowed, ai, n.roleARN(ai), policyARN(gr2), "iam:AttachRolePolicy"),
				simCtx(allowed, ai, n.roleARN(plan), policyARN(gr2), "iam:AttachRolePolicy"),
				simCtx(implicitDeny, ai, n.roleARN(plan), policyARN(gp3), "iam:AttachRolePolicy"),
				sim(explicitDeny, apply, gp3, "iam:CreatePolicyVersion"),
				sim(explicitDeny, apply, gr2, "iam:CreatePolicyVersion"),
				sim(explicitDeny, apply, icRole, "iam:CreateRole", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:DeleteRole"),
				sim(explicitDeny, apply, saml, "iam:UpdateSAMLProvider", "iam:DeleteSAMLProvider"),
			},
			gate:       gateIdentityCenter,
			gated:      icGated,
			absentNote: "  IAM Identity Center の2つの policy が付いていないので（identity_center が null か、その policy を作る apply の前）、permission set と割当の権限は確かめない",
			reportGate: true,
			absentOK:   true,
		},
		{heading: "# Chatbot の service-linked role（deployment-identity/ADR-0201 決定3）", rows: []simRow{
			simCtx(allowed, ai, slr, serviceName("management.chatbot.amazonaws.com"), "iam:CreateServiceLinkedRole"),
			simCtx(implicitDeny, ai, slr, serviceName("config.amazonaws.com"), "iam:CreateServiceLinkedRole"),
			sim(allowed, ai, slr, "iam:GetRole", "iam:UpdateRole"),
			sim(implicitDeny, ai, slr, "iam:DeleteServiceLinkedRole", "iam:TagRole", "iam:UntagRole", "iam:UpdateRoleDescription", "iam:ListRoleTags"),
			sim(allowed, plan, slr, "iam:GetRole"),
			sim(implicitDeny, plan, slr, "iam:UpdateRole", "iam:CreateServiceLinkedRole"),
		}},
		{
			heading: "# workload の権限の policy と permissions boundary（deployment-identity/ADR-0201 決定5・13-17）",
			rows: []simRow{
				sim(allowed, ai, wp, manage...),
				sim(allowed, ai, wrp, manage...),
				sim(allowed, ai, w2p, manage...),
				sim(allowed, ai, wr2p, manage...),
				sim(allowed, ai, w3p, manage...),
				sim(allowed, ai, bp, manage...),
				simCtx(allowed, ai, n.roleARN(apply), policyARN(wp), "iam:AttachRolePolicy"),
				simCtx(allowed, ai, n.roleARN(apply), policyARN(wrp), "iam:AttachRolePolicy"),
				simCtx(allowed, ai, n.roleARN(apply), policyARN(w2p), "iam:AttachRolePolicy"),
				simCtx(allowed, ai, n.roleARN(apply), policyARN(wr2p), "iam:AttachRolePolicy"),
				simCtx(allowed, ai, n.roleARN(apply), policyARN(w3p), "iam:AttachRolePolicy"),
				simCtx(implicitDeny, ai, n.roleARN(apply), policyARN(bp), "iam:AttachRolePolicy"),
				// plan の role に付けてよいのは読み取りの policy だけ。
				simCtx(allowed, ai, n.roleARN(plan), policyARN(wrp), "iam:AttachRolePolicy"),
				simCtx(allowed, ai, n.roleARN(plan), policyARN(wr2p), "iam:AttachRolePolicy"),
				simCtx(implicitDeny, ai, n.roleARN(plan), policyARN(wp), "iam:AttachRolePolicy"),
				simCtx(implicitDeny, ai, n.roleARN(plan), policyARN(w2p), "iam:AttachRolePolicy"),
				simCtx(implicitDeny, ai, n.roleARN(plan), policyARN(w3p), "iam:AttachRolePolicy"),
				sim(allowed, plan, wp, "iam:GetPolicy", "iam:GetPolicyVersion"),
				sim(allowed, plan, wrp, "iam:GetPolicy", "iam:GetPolicyVersion"),
				sim(allowed, plan, wr2p, "iam:GetPolicy", "iam:GetPolicyVersion"),
				sim(allowed, plan, w3p, "iam:GetPolicy", "iam:GetPolicyVersion"),
				sim(allowed, plan, "arn:aws:sns:us-east-1:"+n.account+":"+n.prefix+"-ops-notification-us-east-1", "sns:GetTopicAttributes", "sns:ListTagsForResource"),
				sim(implicitDeny, plan, "arn:aws:sns:"+otherRegion(n)+":"+n.account+":"+n.prefix+"-ops-notification", "sns:GetTopicAttributes"),
				sim(allowed, plan, topic, "sns:GetTopicAttributes", "sns:ListTagsForResource"),
				sim(implicitDeny, plan, topic, "sns:SetTopicAttributes"),
				simCtx(allowed, plan, wk, keyCtx("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"), "kms:DescribeKey"),
				simCtx(implicitDeny, plan, wk, keyCtx("RSA_2048", "SIGN_VERIFY"), "kms:DescribeKey"),
				sim(explicitDeny, apply, wp, "iam:CreatePolicyVersion", "iam:DeletePolicy"),
				sim(explicitDeny, apply, wrp, "iam:CreatePolicyVersion", "iam:DeletePolicy"),
				sim(explicitDeny, apply, wr2p, "iam:CreatePolicyVersion", "iam:DeletePolicy"),
				sim(explicitDeny, apply, w3p, "iam:CreatePolicyVersion", "iam:DeletePolicy"),
				sim(explicitDeny, apply, bp, "iam:CreatePolicyVersion", "iam:DeletePolicy"),
				sim(explicitDeny, apply, n.roleARN("other"), "iam:CreateRole", "iam:PassRole"),
				sim(explicitDeny, apply, "*", "iam:DeleteRolePermissionsBoundary"),
				simCtx(explicitDeny, apply, "*", bypass, "kms:CreateKey", "kms:PutKeyPolicy"),
			},
			gate: gateWorkload,
			gated: []simRow{
				// env の root が account-baseline へ渡す値の読み取り（deployment-identity/ADR-0201 決定17）。
				sim(allowed, plan, contact, "ssm:GetParameter"),
				sim(allowed, apply, contact, "ssm:GetParameter"),
				simCtx(allowed, apply, or, boundary, "iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRole"),
				sim(implicitDeny, apply, or, "iam:CreateRole", "iam:PutRolePolicy"),
				simCtx(implicitDeny, apply, iam+":role/"+n.prefix+"-OPS-heartbeat", boundary, "iam:CreateRole"),
				simCtx(allowed, apply, or, passed("scheduler.amazonaws.com"), "iam:PassRole"),
				simCtx(implicitDeny, apply, or, passed("lambda.amazonaws.com"), "iam:PassRole"),
				sim(allowed, apply, topic, "sns:CreateTopic", "sns:SetTopicAttributes"),
				sim(implicitDeny, apply, topic, "sns:DeleteTopic", "sns:Subscribe"),
				sim(implicitDeny, apply, wk, "kms:ScheduleKeyDeletion"),
				sim(allowed, apply, slr, "iam:GetRole"),
				// account-baseline の構成物（決定13・17）。削除と停止は与えない。
				simCtx(allowed, apply, rec, inCtx, "config:PutConfigurationRecorder", "config:StartConfigurationRecorder", "config:DescribeConfigurationRecorders"),
				simCtx(explicitDeny, apply, recOut, outCtx, "config:PutConfigurationRecorder", "config:DescribeConfigurationRecorders"),
				simCtx(implicitDeny, apply, rec, inCtx, "config:DeleteConfigurationRecorder", "config:StopConfigurationRecorder"),
				simCtx(allowed, apply, an, inCtx, "access-analyzer:CreateAnalyzer", "access-analyzer:GetAnalyzer"),
				simCtx(implicitDeny, apply, an, inCtx, "access-analyzer:DeleteAnalyzer"),
				simCtx(allowed, apply, cslr, passed("config.amazonaws.com"), "iam:PassRole"),
				simCtx(allowed, apply, cslr, serviceName("config.amazonaws.com"), "iam:CreateServiceLinkedRole"),
				sim(implicitDeny, apply, cslr, "iam:DeleteServiceLinkedRole"),
				simCtx(allowed, apply, "*", ec2Ctx(n.region), "ec2:EnableEbsEncryptionByDefault", "ec2:ModifyVpcBlockPublicAccessOptions"),
				simCtx(implicitDeny, apply, "*", ec2Ctx(n.region), "ec2:DisableEbsEncryptionByDefault"),
				simCtx(explicitDeny, apply, "*", ec2Ctx(optIn), "ec2:EnableEbsEncryptionByDefault"),
				simCtx(allowed, apply, "*", inCtx, "config:PutDeliveryChannel", "config:PutRetentionConfiguration", "elasticmapreduce:PutBlockPublicAccessConfiguration"),
				simCtx(explicitDeny, apply, "*", outCtx, "config:PutDeliveryChannel", "elasticmapreduce:PutBlockPublicAccessConfiguration"),
				sim(allowed, apply, "*", "s3:PutAccountPublicAccessBlock"),
				simCtx(implicitDeny, apply, "*", inCtx, "config:DeleteDeliveryChannel", "config:DeleteRetentionConfiguration"),
				simCtx(allowed, plan, rec, inCtx, "config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus"),
				simCtx(explicitDeny, plan, recOut, outCtx, "config:DescribeConfigurationRecorders"),
				simCtx(allowed, plan, an, inCtx, "access-analyzer:GetAnalyzer"),
				simCtx(implicitDeny, plan, an, inCtx, "access-analyzer:CreateAnalyzer"),
			},
			absentNote: "  workload の5つの policy がまだ付いていないので、apply の role の workload の権限は確かめない（5つの policy を作って付ける apply の後にもう一度走らせる）",
			reportGate: true,
		},
		{
			heading: "# budgets と Cost Anomaly Detection（deployment-identity/ADR-0201 決定13）",
			rows: []simRow{
				sim(allowed, plan, budget, "budgets:ViewBudget", "budgets:ListTagsForResource"),
				sim(allowed, plan, monitor, "ce:GetAnomalyMonitors", "ce:ListTagsForResource"),
				sim(allowed, plan, subscription, "ce:GetAnomalySubscriptions", "ce:ListTagsForResource"),
				sim(implicitDeny, plan, budget, "budgets:ModifyBudget"),
				sim(implicitDeny, plan, "*", "ce:CreateAnomalyMonitor", "ce:CreateAnomalySubscription"),
				sim(implicitDeny, plan, monitor, "ce:UpdateAnomalyMonitor", "ce:DeleteAnomalyMonitor"),
				sim(implicitDeny, plan, subscription, "ce:UpdateAnomalySubscription", "ce:DeleteAnomalySubscription"),
				// 人が tag を付けた、bootstrap の前提の異常検知は apply の role から変えられない。
				simCtx(explicitDeny, apply, monitor, bootstrapTag, "ce:UpdateAnomalyMonitor", "ce:DeleteAnomalyMonitor", "ce:UntagResource"),
				simCtx(explicitDeny, apply, subscription, bootstrapTag, "ce:UpdateAnomalySubscription", "ce:DeleteAnomalySubscription", "ce:UntagResource"),
			},
			gate: gateWorkload,
			gated: []simRow{
				sim(allowed, apply, budget, "budgets:ModifyBudget"),
				sim(allowed, apply, "*", "ce:CreateAnomalyMonitor", "ce:CreateAnomalySubscription"),
				sim(allowed, apply, monitor, "ce:UpdateAnomalyMonitor", "ce:DeleteAnomalyMonitor"),
				sim(allowed, apply, subscription, "ce:UpdateAnomalySubscription", "ce:DeleteAnomalySubscription"),
			},
			absentNote:  "  workload の5つの policy がまだ付いていないので、apply の role の budgets と Cost Anomaly Detection の作成と変更の権限は確かめない（5つの policy を作って付ける apply の後にもう一度走らせる）",
			unknownNote: "  apply の role の managed policy を確かめられないので（上の NG）、apply の role の budgets と Cost Anomaly Detection の作成と変更の権限は確かめない",
		},
		{heading: "# " + ui + " の role", rows: []simRow{
			simCtx(allowed, ui, b, prefix("identity/terraform.tfstate.tflock"), "s3:ListBucket"),
			sim(allowed, ui, lock, "s3:GetObject", "s3:DeleteObject"),
			simCtx(implicitDeny, ui, b, prefix("identity/terraform.tfstate"), "s3:ListBucket"),
			sim(implicitDeny, ui, lock, "s3:PutObject", "s3:DeleteObjectVersion"),
			sim(implicitDeny, ui, key, "s3:GetObject", "s3:PutObject", "s3:DeleteObject"),
			sim(implicitDeny, ui, sk, "kms:Decrypt"),
		}},
		{heading: "# " + unlock + " の role", rows: []simRow{
			simCtx(allowed, unlock, b, prefix("workload/terraform.tfstate.tflock"), "s3:ListBucket"),
			sim(allowed, unlock, wlock, "s3:GetObject", "s3:DeleteObject"),
			simCtx(implicitDeny, unlock, b, prefix("identity/terraform.tfstate.tflock"), "s3:ListBucket"),
			sim(implicitDeny, unlock, wlock, "s3:PutObject", "s3:DeleteObjectVersion"),
			sim(implicitDeny, unlock, lock, "s3:GetObject", "s3:DeleteObject"),
			sim(implicitDeny, unlock, wkey, "s3:GetObject", "s3:PutObject", "s3:DeleteObject"),
			sim(implicitDeny, unlock, sk, "kms:Decrypt"),
		}},
		// 管理アカウントの apply-identity の role は、account status report の policy（governance-4）で鍵の性質の条件に合う
		// 鍵の作成と設定を持つ。付いていれば作成が対称暗号の鍵でだけ通ることを、無い構成ではそれらを許さないことを見る。
		{
			heading: "# 鍵の性質の条件で限った作成と設定（deployment-identity/ADR-0201 決定3・4）",
			gate:    gateEc2Report,
			gated: []simRow{
				simCtx(allowed, ai, "*", bypassOffCtx("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"), "kms:CreateKey"),
				simCtx(implicitDeny, ai, "*", bypassOffCtx("RSA_2048", "SIGN_VERIFY"), "kms:CreateKey"),
			},
			absentRows: []simRow{
				simCtx(implicitDeny, ai, "*", bypassOffCtx("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"), "kms:CreateKey"),
				// 鍵の性質の条件を満たすほかの鍵でも、読み取り・alias・rotation・Key Policy の設定を許さない。
				simCtx(implicitDeny, ai, other, bypassOffCtx("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"), "kms:DescribeKey", "kms:CreateAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy"),
			},
			absentOK:     true,
			attachedNote: "  account status report の policy が付いているので、鍵の性質の条件で限った作成とほかの鍵の設定を許さないことは確かめない（report の鍵の設定は統制の区分の条件つきの行が見る）",
			unknownNote:  "  apply-identity の role の managed policy を確かめられないので（上の NG）、鍵の性質の条件で限った作成と設定を確かめない",
		},
	}
}

// otherRegion は、workload の権限が及ばない region。権限は provider の region と us-east-1 に及ぶ（ADR-0208 決定4）。
func otherRegion(n names) string {
	if n.region == "us-west-2" {
		return "eu-west-1"
	}

	return "us-west-2"
}

// stackSetARNs は、name の StackSet の stack instance の操作が当たる3つの resource（stackset・stackset-target・type）の
// ARN。stackset-target は region を持たず、type は region が `*` でアカウントを持たない（deployment-identity/ADR-0201 決定4）。
// 末尾の ID は作るまで決まらないので、ダミーにする。
func stackSetARNs(n names, name string) (string, string, string) {
	id := name + ":00000000-0000-0000-0000-0000000000b0"

	return "arn:aws:cloudformation:" + n.region + ":" + n.account + ":stackset/" + id,
		"arn:aws:cloudformation::" + n.account + ":stackset-target/" + id + "/r-abcd",
		"arn:aws:cloudformation:*::type/resource/AWS-IAM-Role"
}

// stackInstanceRows は、apply-identity が break-glass と立ち上げの読み取りの stack instance を provider の region にだけ作り・更新でき、削除
// できず、別の名前の StackSet には及ばないことの行（名前の prefix を共有する名前は、Resource を名前の prefix へ広げた policy を
// 見つける）。1つの要求が3つの resource に当たり、simCheck は返った action を数えるので、resource ごとに行を分ける。
func stackInstanceRows(n names, other string) []simRow {
	ss, st, ty := stackSetARNs(n, n.project+"-break-glass")
	// policy の type の Resource はアカウントが `*` で StackSet の名前を含まないので、type には別の名前の行を持たない。
	xss, xst, _ := stackSetARNs(n, n.project+"-other")
	yss, yst, _ := stackSetARNs(n, n.project+"-break-glass-x")
	// 立ち上げの読み取りの role の StackSet も、同じ文で作り・更新でき、削除できない（organization-baseline/ADR-0203）。
	rss, rst, _ := stackSetARNs(n, n.project+"-bootstrap-read")
	zss, zst, _ := stackSetARNs(n, n.project+"-bootstrap-read-x")
	ai := n.applyIdentity
	inst := []string{"cloudformation:CreateStackInstances", "cloudformation:UpdateStackInstances"}
	// TargetRegion は type の評価にだけ付く（deployment-identity/ADR-0201 決定4）。付かないキーを context に与える行は、IAM が見ないものを確かめる。
	// type の条件は一覧を受けるキー（ArrayOfString）を provider の region に限る（deployment-identity/ADR-0201 決定4）。
	// provider の region だけの一覧は、条件が StringEquals なら implicitDeny になるので、StringEquals で書いた条件を見つける。
	// 同じ region を2つ並べた一覧は、`,` を含む1つの値として渡ったときに allowed にならない。
	tr := func(first string, rest ...string) []string {
		return []string{ctxList("cloudformation:TargetRegion", first, rest...)}
	}

	upd := "cloudformation:UpdateStackSet"

	return []simRow{
		// キーの無い stackset と stackset-target の行は、条件がこの2つへ戻ったときに implicitDeny になる。
		sim(allowed, ai, ss, inst...),
		sim(allowed, ai, st, inst...),
		simCtx(allowed, ai, ty, tr(n.region), inst...),
		simCtx(allowed, ai, ty, tr(n.region, n.region), inst...),
		simCtx(implicitDeny, ai, ty, tr(n.region, other), inst...),
		simCtx(implicitDeny, ai, ty, tr(other), inst...),
		sim(implicitDeny, ai, ty, inst...),
		sim(allowed, ai, ss, upd),
		sim(allowed, ai, st, upd),
		sim(allowed, ai, ty, upd),
		sim(implicitDeny, ai, ss, "cloudformation:DeleteStackInstances"),
		sim(implicitDeny, ai, xss, inst...),
		sim(implicitDeny, ai, xst, inst...),
		sim(implicitDeny, ai, yss, inst...),
		sim(implicitDeny, ai, yst, inst...),
		sim(implicitDeny, ai, xss, upd),
		sim(implicitDeny, ai, xst, upd),
		sim(implicitDeny, ai, yss, upd),
		sim(implicitDeny, ai, yst, upd),
		sim(allowed, ai, rss, inst...),
		sim(allowed, ai, rst, inst...),
		sim(allowed, ai, rss, upd),
		sim(implicitDeny, ai, rss, "cloudformation:DeleteStackInstances"),
		sim(implicitDeny, ai, zss, inst...),
		sim(implicitDeny, ai, zst, inst...),
		sim(implicitDeny, ai, zss, upd),
		sim(implicitDeny, ai, zst, upd),
	}
}

// permissionsSteps は、CI の role の権限を simulate-principal-policy で評価する確認の表。state の鍵の ARN を読めなければ、
// それを NG として数え、その鍵に対する行は aws を呼ばずに NG にする。
func permissionsSteps(q *query, n names) ([]step, error) {
	sk, skReason, err := keyARN(q, n.keyAlias)
	if err != nil {
		return nil, err
	}

	if skReason != "" {
		sk = "arn:aws:kms:" + n.region + ":" + n.account + ":key/unknown"
	}

	gates := map[gate]gateResult{gateNone: {state: gateAttached}}

	if gates[gateGovernance], gates[gateDelegatedAdmin], err = governanceGate(q, n); err != nil {
		return nil, err
	}

	if gates[gateWorkload], err = workloadGate(q, n); err != nil {
		return nil, err
	}

	if gates[gateIdentityCenter], err = identityCenterGate(q, n); err != nil {
		return nil, err
	}

	if gates[gateEc2Report], err = ec2ReportGate(q, n); err != nil {
		return nil, err
	}

	ic := unreadInstance
	if gates[gateIdentityCenter].state == gateAttached {
		if ic, err = identityCenterInstance(q); err != nil {
			return nil, err
		}
	}

	var steps []step

	// role の文書を読めなければ、その role の行は足りない context を絞らずに数え、読めないことを NG として数える。
	contextDocs := map[string][]string{}

	for _, role := range n.ciRoles() {
		docs, reason, err := liveRoleDocuments(q, n.roleName(role))
		if err != nil {
			return nil, err
		}

		if reason != "" {
			steps = append(steps, checkStep(fixedCheck(role+": policy の文書を読めないので、足りない context を行に関わる文に絞れない", verdict{reason: reason})))

			continue
		}

		contextDocs[role] = docs
	}

	rowSteps := func(rows []simRow) {
		for _, r := range rows {
			if skReason != "" && r.resource == sk {
				r.unresolved = "state の鍵の ARN を読めない"
			}

			if docs, ok := contextDocs[r.role]; ok {
				r.contextDocs = docs
			}

			steps = append(steps, checkStep(simCheck(r, n)))
		}
	}

	for _, s := range permissionSections(n, sk, skReason, ic) {
		steps = append(append(steps, noteStep(s.heading)), s.lead...)
		rowSteps(s.rows)

		switch g := gates[s.gate]; {
		case s.gate == gateNone:
		case g.state == gateAttached:
			rowSteps(s.gated)

			if s.attachedNote != "" {
				steps = append(steps, noteStep(s.attachedNote))
			}
		case g.state == gateAbsent && len(s.absentRows) > 0:
			rowSteps(s.absentRows)
		case g.state == gateAbsent:
			steps = append(steps, skipStep(s.absentNote))
		case s.reportGate:
			steps = append(steps, checkStep(g.ng))
		default:
			steps = append(steps, skipStep(s.unknownNote))
		}
	}

	return steps, nil
}

// referencePolicy は、make tf-policy が dir に書いた reference の plan の、module の出力の Bucket の Bucket Policy の
// 文書。アカウント ID を account に置き換える。読めなければ理由を返す。
// dir の plans.txt に referenceRoot の plan が無ければ、inputs に残っているのは今回の出力ではないので読まない。
func referencePolicy(readFile func(string) ([]byte, error), dir, module, account string) (string, string) {
	list := filepath.Join(dir, "plans.txt")

	lines, err := readFile(list)
	if err != nil {
		return "", list + " を読めない（make tf-policy を走らせてください）: " + err.Error()
	}

	if !slices.ContainsFunc(strings.Split(string(lines), "\n"), func(l string) bool {
		return filepath.Base(strings.TrimSpace(l)) == referenceRoot+".jsonl"
	}) {
		return "", list + " に " + referenceRoot + " の plan が無い（make tf-policy で " + referenceRoot + " の plan が落ちた）"
	}

	referencePlan := filepath.Join(dir, "inputs", referenceRoot+".json")

	b, err := readFile(referencePlan)
	if err != nil {
		return "", referencePlan + " を読めない: " + err.Error()
	}

	var plan map[string]any
	if json.Unmarshal(b, &plan) != nil || plan == nil {
		return "", referencePlan + " を JSON の object として読めない"
	}

	changes, ok := items(get(plan, "resource_changes"))
	if !ok {
		return "", referencePlan + " に resource_changes の配列が無い"
	}

	address := "module.state_backend.module." + module + ".aws_s3_bucket_policy.this"

	var docs []string

	for _, c := range changes {
		if at(c, "address") == address {
			doc, _ := at(c, "change", "after", "policy").(string)
			docs = append(docs, doc)
		}
	}

	if len(docs) != 1 || docs[0] == "" {
		return "", fmt.Sprintf("%s に %s の policy が1つではない（%d 個）", referencePlan, address, len(docs))
	}

	return strings.ReplaceAll(docs[0], referenceAccount, account), ""
}

// outputDocument は、出力の Bucket の Bucket Policy の文書。source が live ならいま Bucket に付いているもの、reference
// なら reference の plan のもの。JSON の object として読めなければ理由を返す。
func outputDocument(e verifyEnv, bucket, module string) (string, string, error) {
	var doc string

	if e.source == sourceReference {
		var reason string
		if doc, reason = referencePolicy(e.readFile, e.referenceDir, module, e.n.account); reason != "" {
			return "", reason, nil
		}
	} else {
		v, reason, err := e.q.object(e.n.s3("get-bucket-policy", bucket)...)
		if err != nil || reason != "" {
			return "", reason, err
		}

		doc, _ = v["Policy"].(string)
	}

	if _, ok := decodeObject([]byte(doc)); !ok {
		return "", "文書を JSON の object として読めない", nil
	}

	return doc, "", nil
}

// outputPolicySteps は、出力の2つの Bucket の Bucket Policy が書き手を拒まず、書き手の外と削除を拒むことの確認
// （state-backend/ADR-0201 決定8）。
func outputPolicySteps(e verifyEnv) ([]step, error) {
	n := e.n

	pdoc, preason, err := outputDocument(e, n.planBucket, "plan_output")
	if err != nil {
		return nil, err
	}

	adoc, areason, err := outputDocument(e, n.applyBucket, "apply_output")
	if err != nil {
		return nil, err
	}

	readable := func(desc, doc, reason string) step {
		if reason != "" {
			return checkStep(fixedCheck(desc, verdict{reason: reason}))
		}

		v, _ := decodeObject([]byte(doc))

		return checkStep(fixedCheck(desc, verdict{ok: hasStatements(v)}))
	}
	rows := func(doc, reason string, rs []simRow) []step {
		out := make([]step, 0, len(rs))

		for _, r := range rs {
			r.bucketPolicy, r.doc = true, doc
			if reason != "" {
				r.unresolved = "Bucket Policy の文書を読めない"
			}

			out = append(out, checkStep(simCheck(r, n)))
		}

		return out
	}
	planRows, applyRows := outputPolicyRows(n)

	steps := []step{
		noteStep("# 文書の出所: " + e.source),
		readable("plan の出力の Bucket の Bucket Policy の文書を読めた", pdoc, preason),
		readable("apply の出力の Bucket の Bucket Policy の文書を読めた", adoc, areason),
		noteStep("# plan の出力の Bucket"),
	}
	steps = append(steps, rows(pdoc, preason, planRows)...)
	steps = append(steps, noteStep("# apply の出力の Bucket"))

	return append(steps, rows(adoc, areason, applyRows)...), nil
}

func outputPolicyRows(n names) ([]simRow, []simRow) {
	pb := "arn:aws:s3:::" + n.planBucket
	ab := "arn:aws:s3:::" + n.applyBucket
	plan, apply, ai := n.plan, n.apply, n.applyIdentity

	return []simRow{
		sim(allowed, plan, pb+"/pr/1/x", "s3:PutObject"),
		sim(allowed, plan, pb+"/branch/1/x", "s3:PutObject"),
		sim(allowed, ai, pb+"/apply/1/x", "s3:PutObject"),
		sim(explicitDeny, plan, pb+"/apply/1/x", "s3:PutObject"),
		sim(explicitDeny, ai, pb+"/pr/1/x", "s3:PutObject"),
		sim(explicitDeny, apply, pb+"/pr/1/x", "s3:PutObject"),
		sim(explicitDeny, plan, pb+"/pr/1/x", "s3:DeleteObject", "s3:DeleteObjectVersion"),
		sim(explicitDeny, ai, pb+"/apply/1/x", "s3:DeleteObject", "s3:DeleteObjectVersion"),
	}, []simRow{
		sim(allowed, apply, ab+"/x", "s3:PutObject"),
		sim(explicitDeny, ai, ab+"/x", "s3:PutObject"),
		sim(explicitDeny, apply, ab+"/x", "s3:DeleteObject", "s3:DeleteObjectVersion"),
	}
}
