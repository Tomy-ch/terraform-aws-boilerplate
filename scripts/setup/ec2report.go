package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// organization-baseline の手順書 3.15（EC2 の declarative policy を付ける前に account status report を見る）の入口。
const (
	// ec2Principal は、account status report が要る Organizations の信頼アクセスのサービスの主体（3.9）。
	ec2Principal = "ec2.amazonaws.com"
	// ec2PolicyLocal は、policies.tf の、ec2-defaults の中身の local。
	ec2PolicyLocal = "ec2_declarative_policy"
	// ec2NoPreference は、表に無い項目が取ってよい唯一の値（その項目に値を課さない）。
	ec2NoPreference = "no_preference"
	// ec2PollInterval は、running の report を読み直す間隔。
	ec2PollInterval = 60 * time.Second
	// ec2WaitLimit は、running の report を待つ上限。report は数時間かかりうる（EC2 API Reference
	// 「StartDeclarativePoliciesReport」）ので、その数倍に置き、止まらない report を待ち続けない。
	ec2WaitLimit = 24 * time.Hour
	ec2Running   = "running"
	ec2Complete  = "complete"
)

// ec2Item は、policy の1つの項目が要約に出る場所。attribute は要約の AttributeName（policy の最上位の属性の名前）、key は
// MostFrequentValue（JSON の object）の key、values は policy の値から、その key に出る JSON の値（JSON の文字列表現）への対応。
// unset は、その項目に値を課さないことを表す policy の値で、空ならその項目は値を課さない値を持たない。unsetValue は、unset に
// 当たる、アカウントの既定を持たないことを表す EC2 API の値（JSON の文字列表現。EC2 API Reference
// 「ModifyInstanceMetadataDefaults」の no-preference と -1）。
type ec2Item struct {
	attribute, key string
	values         map[string]string
	unset          string
	unsetValue     string
	// unreported は、アカウントに値が在っても、report の要約がこの key を返さないことが在る項目か（実測。2026-12-08 の、
	// ec2-defaults を付けた後の report）。要約に key が無ければ判定しない。key が在れば、ほかの項目と同じに判定する。
	unreported bool
}

// ec2Items は、policy の path（<属性>.<項目>）から、要約の中の場所への対応。MostFrequentValue の key と値は、その設定を読む EC2 API
// （GetSerialConsoleAccessStatus・GetImageBlockPublicAccessState・GetSnapshotBlockPublicAccessState・GetInstanceMetadataDefaults
// の AccountLevel）の応答の field を、CLI が出す PascalCase の名前で持つという、実測と API Reference（IMDS は
// InstanceMetadataDefaultsResponse）から立てた仮説で、公式文書は述べない（organization-baseline/ADR-0102）。外れていれば、
// -check が出す要約の生の名前と値でここを直す。values と unset は policy が取りうる値だけを持ち、その値の集合は
// Organizations User Guide（orgs_manage_policies_declarative_syntax.html）による。
var ec2Items = map[string]ec2Item{
	"serial_console_access.status": {
		attribute: "serial_console_access", key: "SerialConsoleAccessEnabled",
		values: map[string]string{"disabled": "false", "enabled": "true"},
	},
	"image_block_public_access.state": {
		attribute: "image_block_public_access", key: "ImageBlockPublicAccessState",
		values: map[string]string{"block_new_sharing": `"block-new-sharing"`, "unblocked": `"unblocked"`},
	},
	"snapshot_block_public_access.state": {
		attribute: "snapshot_block_public_access", key: "State",
		values: map[string]string{"block_all_sharing": `"block-all-sharing"`, "block_new_sharing": `"block-new-sharing"`, "unblocked": `"unblocked"`},
	},
	"instance_metadata_defaults.http_tokens": {
		attribute: "instance_metadata_defaults", key: "HttpTokens",
		values: map[string]string{"required": `"required"`, "optional": `"optional"`}, unset: ec2NoPreference, unsetValue: `"no-preference"`,
	},
	"instance_metadata_defaults.http_put_response_hop_limit": {
		attribute: "instance_metadata_defaults", key: "HttpPutResponseHopLimit",
		values: ec2IntValues(1, 64), unset: "-1", unsetValue: "-1",
	},
	"instance_metadata_defaults.http_tokens_enforced": {
		attribute: "instance_metadata_defaults", key: "HttpTokensEnforced",
		values: map[string]string{"enabled": `"enabled"`, "disabled": `"disabled"`}, unset: ec2NoPreference, unsetValue: `"no-preference"`,
		unreported: true,
	},
}

// ec2IntValues は、lo から hi までの整数の10進の文字列から、同じ値の JSON の数への対応。
func ec2IntValues(lo, hi int) map[string]string {
	out := map[string]string{}
	for n := lo; n <= hi; n++ {
		out[strconv.Itoa(n)] = strconv.Itoa(n)
	}

	return out
}

// ec2Expectation は、policy の1つの項目について、要約に期待するもの。value は key に期待する JSON の値。
type ec2Expectation struct {
	attribute, key, value string
	// unreported は、ec2Item の unreported。
	unreported bool
}

// ec2ExpiredCodes は、資格情報の失効を表す error code。
var ec2ExpiredCodes = []string{"ExpiredToken", "RequestExpired"}

// ec2ReportBucket は、report の出力の Bucket の名前（organization-baseline の internal/ec2-report）。
func ec2ReportBucket(project, account, region string) string {
	return project + "-ec2-report-" + account + "-" + region + "-an"
}

// ec2ReportRole は、report を始める role の名前（organization-baseline の internal/ec2-report）。
func ec2ReportRole(project string) string {
	return project + "-ec2-report"
}

// readEc2Expectations は、dir（usecases/organization-baseline）の policies.tf の local.ec2_declarative_policy の期待値
// （ec2ExpectationsOf）。
func readEc2Expectations(readFile func(string) ([]byte, error), dir string) (map[string]ec2Expectation, error) {
	flat, err := readEc2Policy(readFile, dir)
	if err != nil {
		return nil, err
	}

	return ec2ExpectationsOf(flat)
}

// ec2ExpectationsOf は、readEc2Policy の対応 flat を、path から期待値への対応にする。値を課さない項目（表の項目はその unset、
// 表に無い項目は no_preference）は外す。表の path が policy に無いか、外さない項目の path が表に無いか、表の項目の値が values と
// unset のどちらにも無ければ errDeclShape（policy と対応の表のずれを、AWS を呼ぶ前に止める）。
func ec2ExpectationsOf(flat map[string]string) (map[string]ec2Expectation, error) {
	values := map[string]string{}

	for p, val := range flat {
		item, inTable := ec2Items[p]
		if inTable && item.unset != "" && val == item.unset || !inTable && val == ec2NoPreference {
			continue
		}

		values[p] = val
	}

	missing, _ := setDiff(keysOf(ec2Items), keysOf(flat))
	_, extra := setDiff(keysOf(ec2Items), keysOf(values))
	if len(missing) > 0 || len(extra) > 0 {
		return nil, xerrors.Wrapf(errDeclShape, "ec2-defaults の項目と、report の属性の対応の表が一致しません（policy に無い: %s、表に無い: %s）",
			joinOrNone(missing), joinOrNone(extra))
	}

	want := map[string]ec2Expectation{}

	for _, p := range keysOf(values) {
		item := ec2Items[p]

		v, ok := item.values[values[p]]
		if !ok {
			return nil, xerrors.Wrapf(errDeclShape, "ec2-defaults の %s の値 %s は、report の値への対応の表に在りません", p, values[p])
		}

		want[p] = ec2Expectation{attribute: item.attribute, key: item.key, value: v, unreported: item.unreported}
	}

	return want, nil
}

// readEc2Policy は、dir（usecases/organization-baseline）の policies.tf の local.ec2_declarative_policy を、path（<属性>.<項目>）
// から policy の値への対応に平らにする。値を課さない項目も含む。
func readEc2Policy(readFile func(string) ([]byte, error), dir string) (map[string]string, error) {
	body, err := parseFile(readFile, path.Join(dir, policiesFile))
	if err != nil {
		return nil, err
	}

	attr, err := singleLocal(body, ec2PolicyLocal)
	if err != nil {
		return nil, err
	}

	v, err := literal(attr)
	if err != nil {
		return nil, err
	}

	return flattenEc2Policy(v)
}

// flattenEc2Policy は、{ ec2_attributes = { <属性> = { <項目> = { "@@assign" = <文字列> } } } } の形の値を、
// "<属性>.<項目>" から値への対応にする。形が違うか、項目が1つも無ければ errDeclShape。
func flattenEc2Policy(v cty.Value) (map[string]string, error) {
	shape := xerrors.Wrap(errDeclShape, "locals の "+ec2PolicyLocal+" が { ec2_attributes = { <属性> = { <項目> = { \"@@assign\" = <文字列> } } } } の形ではありません")

	if !v.Type().IsObjectType() || len(v.AsValueMap()) != 1 {
		return nil, shape
	}

	attrs, ok := v.AsValueMap()["ec2_attributes"]
	if !ok || attrs.IsNull() || !attrs.Type().IsObjectType() {
		return nil, shape
	}

	out := map[string]string{}

	for name, items := range attrs.AsValueMap() {
		if items.IsNull() || !items.Type().IsObjectType() || len(items.AsValueMap()) == 0 {
			return nil, shape
		}

		for item, op := range items.AsValueMap() {
			if op.IsNull() || !op.Type().IsObjectType() || len(op.AsValueMap()) != 1 {
				return nil, shape
			}

			val, ok := op.AsValueMap()["@@assign"]
			if !ok || val.IsNull() || val.Type() != cty.String || val.AsString() == "" {
				return nil, shape
			}

			out[name+"."+item] = val.AsString()
		}
	}

	if len(out) == 0 {
		return nil, shape
	}

	return out, nil
}

// keysOf は、m の key を整列して返す。
func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}

	slices.Sort(out)

	return out
}

// requireEc2ReportRole は、資格情報が組織の管理アカウントの report の role（<project>-ec2-report）のセッションであることを
// 確かめ、読み書きする先を出す。-usecase を受けた入口では、policy と対応の表のずれを先に確かめ、AWS を1つも呼ばずに止める。
func requireEc2ReportRole(o options, c *client, profile string, w io.Writer) error {
	if o.usecase != "" {
		if _, err := readEc2Expectations(o.readFile, o.usecase); err != nil {
			return err
		}
	}

	var caller struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	role := ec2ReportRole(o.project)

	m := assumedRoleARN.FindStringSubmatch(caller.Arn)
	if m == nil || m[1] != role || !strings.Contains(caller.Arn, ":"+caller.Account+":") {
		return xerrors.Wrap(errPrecondition, "profile "+profile+" の資格情報は role "+role+" のセッションではありません")
	}

	var org struct {
		Organization struct {
			MasterAccountID string `json:"MasterAccountId"`
		} `json:"Organization"`
	}

	if err := c.read(&org, "organizations", "describe-organization"); err != nil {
		return quietAWS("organizations describe-organization", err)
	}

	if org.Organization.MasterAccountID == "" {
		return xerrors.Wrap(errAWSResponse, "organizations describe-organization: 管理アカウントの ID を読めません")
	}

	if caller.Account != org.Organization.MasterAccountID {
		return xerrors.Wrap(errPrecondition, "profile "+profile+" の資格情報は組織の管理アカウントのものではありません")
	}

	fmt.Fprintf(w, "# 読み書きする先: profile %s、region %s、role %s、組織の管理アカウント\n", profile, c.region, role)

	return nil
}

// ec2Target は、report の対象。expected は、対象の中の ACTIVE のアカウントの数。
type ec2Target struct {
	id, label string
	expected  int
}

// resolveEc2Target は、-env か -ou の対象を組織で解く。env は対応表に在り ACTIVE のアカウント、OU は Root の直下の
// OU で、その下（入れ子の OU を含む）に ACTIVE のアカウントが1つ以上在ることを求める。
func resolveEc2Target(o options, c *client, org organization) (ec2Target, error) {
	if o.env != "" {
		if !slices.Contains(envs(org.members), o.env) {
			return ec2Target{}, xerrors.Wrap(errPrecondition, "env "+o.env+" は対応表に在りません")
		}

		accounts, err := listAccounts(c)
		if err != nil {
			return ec2Target{}, err
		}

		name := accountName(o.project, o.env)

		a, found, err := accountNamed(accounts, name)
		if err != nil {
			return ec2Target{}, err
		}

		if !found || a.State != "ACTIVE" {
			return ec2Target{}, xerrors.Wrap(errPrecondition, name+" が ACTIVE で在りません")
		}

		return ec2Target{id: a.ID, label: "アカウント " + name, expected: 1}, nil
	}

	if strings.Contains(o.ou, "/") {
		return ec2Target{}, xerrors.Wrap(errPrecondition, "OU は Root の直下の OU の名前で渡してください: "+o.ou)
	}

	id, err := resolveOU(c, []string{o.ou})
	if err != nil {
		return ec2Target{}, err
	}

	n, err := countActiveAccounts(c, id)
	if err != nil {
		return ec2Target{}, err
	}

	if n == 0 {
		return ec2Target{}, xerrors.Wrap(errPrecondition, "OU "+o.ou+" の下に ACTIVE のアカウントがありません")
	}

	return ec2Target{id: id, label: "OU " + o.ou, expected: n}, nil
}

// countActiveAccounts は、parent の下（入れ子の OU を含む）の ACTIVE のアカウントの数。
func countActiveAccounts(c *client, parent string) (int, error) {
	accounts, err := listAccountsForParent(c, parent)
	if err != nil {
		return 0, err
	}

	n := 0

	for _, a := range accounts {
		if a.State == "ACTIVE" {
			n++
		}
	}

	var ous struct {
		OrganizationalUnits *[]struct {
			ID string `json:"Id"`
		} `json:"OrganizationalUnits"`
	}

	if err := c.read(&ous, "organizations", "list-organizational-units-for-parent", "--parent-id", parent); err != nil {
		return 0, err
	}

	if ous.OrganizationalUnits == nil {
		return 0, xerrors.Wrap(errAWSResponse, "organizations list-organizational-units-for-parent: OrganizationalUnits がありません")
	}

	for _, ou := range *ous.OrganizationalUnits {
		if ou.ID == "" {
			return 0, xerrors.Wrap(errAWSResponse, "organizations list-organizational-units-for-parent: Id が空です")
		}

		child, err := countActiveAccounts(c, ou.ID)
		if err != nil {
			return 0, err
		}

		n += child
	}

	return n, nil
}

// ec2Report は、describe-declarative-policies-reports の1件。
type ec2Report struct {
	ReportID  string `json:"ReportId"`
	S3Bucket  string `json:"S3Bucket"`
	S3Prefix  string `json:"S3Prefix"`
	TargetID  string `json:"TargetId"`
	StartTime string `json:"StartTime"`
	EndTime   string `json:"EndTime"`
	Status    string `json:"Status"`
}

// describeEc2Reports は、ids の report（空なら管理アカウントのすべての report）。応答が続き（NextToken）を残せば、一覧が
// 欠けたまま判定しないよう errAWSResponse。status が4つのどれでもない report も読めない応答とする。
func describeEc2Reports(c *client, ids ...string) ([]ec2Report, error) {
	var resp struct {
		Reports   *[]ec2Report `json:"Reports"`
		NextToken string       `json:"NextToken"`
	}

	args := []string{"ec2", "describe-declarative-policies-reports"}
	if len(ids) > 0 {
		args = append(append(args, "--report-ids"), ids...)
	}

	if err := c.read(&resp, args...); err != nil {
		return nil, err
	}

	if resp.Reports == nil {
		return nil, xerrors.Wrap(errAWSResponse, "ec2 describe-declarative-policies-reports: Reports がありません")
	}

	if resp.NextToken != "" {
		return nil, xerrors.Wrap(errAWSResponse, "ec2 describe-declarative-policies-reports: 一覧が続き（NextToken）を残しました")
	}

	for _, r := range *resp.Reports {
		if r.ReportID == "" || !slices.Contains([]string{ec2Running, "cancelled", ec2Complete, "error"}, r.Status) {
			return nil, xerrors.Wrap(errAWSResponse, "ec2 describe-declarative-policies-reports: ReportId が空か、Status が running・cancelled・complete・error のどれでもない report があります")
		}
	}

	return *resp.Reports, nil
}

// runningEc2Reports は、reports のうち running のもの。
func runningEc2Reports(reports []ec2Report) []ec2Report {
	return slices.DeleteFunc(slices.Clone(reports), func(r ec2Report) bool { return r.Status != ec2Running })
}

// isExpiredCredentials は、err が資格情報の失効による aws の失敗か。
func isExpiredCredentials(err error) bool {
	return xerrors.Is(err, errAWSFailed) && slices.ContainsFunc(ec2ExpiredCodes, func(code string) bool {
		return strings.Contains(err.Error(), code)
	})
}

// startEc2Report は、3.15 手順1: 信頼アクセスが有効で、走っている report が無いことを確かめ、対象と出力先を示し、
// project の名前の打ち込みを受けてから account status report を始め、その ReportId を出す。
func startEc2Report(o options, c *client, t *terminal, org organization) error {
	caller, err := readCaller(c)
	if err != nil {
		return quietAWS("sts get-caller-identity", err)
	}

	enabled, err := serviceAccessEnabled(c)
	if err != nil {
		return err
	}

	if !slices.Contains(enabled, ec2Principal) {
		return xerrors.Wrap(errPrecondition, ec2Principal+" の信頼アクセスが有効ではありません。先に make setup-organization-baseline-service-access で有効にしてください（3.9）")
	}

	reports, err := describeEc2Reports(c)
	if err != nil {
		return err
	}

	if running := runningEc2Reports(reports); len(running) > 0 {
		return xerrors.Wrap(errPrecondition, "走っている report（"+running[0].ReportID+"）が在ります。組織で同時に1つしか走らせられません。終わるのを待つか、make setup-organization-baseline-ec2-report-cancel で止めてください")
	}

	target, err := resolveEc2Target(o, c, org)
	if err != nil {
		return err
	}

	bucket := ec2ReportBucket(o.project, caller.account, c.region)

	fmt.Fprintln(t.out, "# 書き込む差分")
	fmt.Fprintf(t.out, "  + account status report を始める: 対象 %s（%s、ACTIVE のアカウント %d）、出力 s3://%s/\n", target.label, target.id, target.expected, bucket)

	if err := t.confirm(o.project); err != nil {
		return err
	}

	res, err := c.call("", "ec2", "start-declarative-policies-report", "--s3-bucket", bucket, "--target-id", target.id)
	if err != nil {
		return quietAWS("ec2 start-declarative-policies-report", err)
	}

	var started struct {
		ReportID string `json:"ReportId"`
	}

	if err := json.Unmarshal(res.stdout, &started); err != nil || started.ReportID == "" {
		return xerrors.Wrap(errAWSResponse, "ec2 start-declarative-policies-report: ReportId を読めません。report が始まったかは make setup-organization-baseline-ec2-report-cancel で確かめてください")
	}

	fmt.Fprintf(t.out, "ReportId: %s\n", started.ReportID)

	if accountPattern.MatchString(started.ReportID) && !o.showIDs {
		fmt.Fprintln(t.out, "  ReportId が12桁の数字を含み、伏せて出しました。IDS=1 を付けて make setup-organization-baseline-ec2-report-cancel を打つと、走っている report の ID を伏せずに出します（確認の入力で project の名前と違うものを打てば止めません）")
	}

	fmt.Fprintln(t.out, "終わるまで数時間かかりえます。完了と要約は、この ReportId を REPORT_ID に渡して make setup-organization-baseline-ec2-report-check で確かめます")

	r := newReport(t.out, "account status report の開始")

	got, err := describeEc2Reports(c, started.ReportID)
	if err != nil {
		return err
	}

	r.check(len(got) == 1 && got[0].ReportID == started.ReportID && got[0].S3Bucket == bucket && got[0].TargetID == target.id, "report "+started.ReportID+" が在り、出力先と対象が示したとおりである")

	return r.result()
}

// checkEc2Report は、3.15 手順2: -report-id の report が、示した出力先と対象のものであることを確かめ、running の間は
// 読み直して待ち、終わったら要約を ec2-defaults と突き合わせる。資格情報が切れたら ❌ とし、取り直して打ち直させる。
func checkEc2Report(o options, c *client, w io.Writer, org organization) error {
	want, err := readEc2Expectations(o.readFile, o.usecase)
	if err != nil {
		return err
	}

	r := newReport(w, "EC2 の account status report（3.15）")

	expired := func(err error) error {
		if !isExpiredCredentials(err) {
			return err
		}

		r.ng("資格情報が切れました。資格情報を取り直して、同じ REPORT_ID で make setup-organization-baseline-ec2-report-check を打ち直してください")

		return r.result()
	}

	caller, err := readCaller(c)
	if err != nil {
		return expired(err)
	}

	target, err := resolveEc2Target(o, c, org)
	if err != nil {
		return expired(err)
	}

	bucket := ec2ReportBucket(o.project, caller.account, c.region)

	report, err := waitEc2Report(o, c, w, r, bucket, target)
	if err != nil {
		return expired(err)
	}

	if report == nil {
		return r.result()
	}

	fmt.Fprintf(w, "# report %s: 開始 %s、終了 %s、状態 %s\n", report.ReportID, report.StartTime, report.EndTime, report.Status)

	r.check(report.Status == ec2Complete, "report の状態が complete である（"+report.Status+"）")

	if report.Status != ec2Complete {
		return r.result()
	}

	var summary ec2Summary

	if err := c.read(&summary, "ec2", "get-declarative-policies-report-summary", "--report-id", report.ReportID); err != nil {
		return expired(err)
	}

	fmt.Fprintln(w, "# 要約の属性（生の AttributeName = MostFrequentValue）")

	for _, a := range summary.AttributeSummaries {
		fmt.Fprintf(w, "  %s = %s\n", a.AttributeName, a.MostFrequentValue)
	}

	judgeEc2Summary(r, w, summary, want, target.expected)

	found, err := ec2ReportObjectExists(c, bucket, report.TargetID, report.ReportID)
	if err != nil {
		return expired(err)
	}

	r.check(found, "Bucket "+bucket+" に ec2_"+report.TargetID+"_"+report.ReportID+"_ で始まる report の object が在る")

	return r.result()
}

// waitEc2Report は、o.reportID の report を読み、出力先と対象が bucket と target のものであることを確かめ、running の間は
// ec2PollInterval ごとに ec2WaitLimit まで読み直す。見つからないか出力先と対象が違うか、上限を過ぎても running なら ❌ を出して
// nil を返す。
func waitEc2Report(o options, c *client, w io.Writer, r *report, bucket string, target ec2Target) (*ec2Report, error) {
	for polls := 0; ; polls++ {
		reports, err := describeEc2Reports(c, o.reportID)
		if err != nil {
			return nil, err
		}

		if len(reports) != 1 || reports[0].ReportID != o.reportID {
			r.ng("report " + o.reportID + " が見つからない。make setup-organization-baseline-ec2-report が出した ReportId を渡してください")

			return nil, nil
		}

		got := reports[0]

		if got.S3Bucket != bucket || got.TargetID != target.id {
			r.ng(fmt.Sprintf("report %s の出力先と対象が、Bucket %s と %s（%s）ではない（Bucket %s、対象 %s）", got.ReportID, bucket, target.label, target.id, got.S3Bucket, got.TargetID))

			return nil, nil
		}

		if got.Status != ec2Running {
			return &got, nil
		}

		if time.Duration(polls)*ec2PollInterval >= ec2WaitLimit {
			r.ng(fmt.Sprintf("report %s が %s を過ぎても running のまま。make setup-organization-baseline-ec2-report-cancel で止めて、始め直してください", got.ReportID, ec2WaitLimit))

			return nil, nil
		}

		fmt.Fprintf(w, "  running（開始 %s）。%s 後に読み直します\n", got.StartTime, ec2PollInterval)
		o.sleep(ec2PollInterval)
	}
}

// ec2Summary は、get-declarative-policies-report-summary の応答。数は欠けたことを見分けるためにポインタで持つ。
type ec2Summary struct {
	NumberOfAccounts       *int                  `json:"NumberOfAccounts"`
	NumberOfFailedAccounts *int                  `json:"NumberOfFailedAccounts"`
	AttributeSummaries     []ec2AttributeSummary `json:"AttributeSummaries"`
	NextToken              string                `json:"NextToken"`
}

type ec2AttributeSummary struct {
	AttributeName             string             `json:"AttributeName"`
	MostFrequentValue         string             `json:"MostFrequentValue"`
	NumberOfMatchedAccounts   *int               `json:"NumberOfMatchedAccounts"`
	NumberOfUnmatchedAccounts *int               `json:"NumberOfUnmatchedAccounts"`
	RegionalSummaries         []ec2RegionSummary `json:"RegionalSummaries"`
}

type ec2RegionSummary struct {
	RegionName                string `json:"RegionName"`
	NumberOfMatchedAccounts   *int   `json:"NumberOfMatchedAccounts"`
	NumberOfUnmatchedAccounts *int   `json:"NumberOfUnmatchedAccounts"`
}

// zeroCount は、n が在って 0 か。
func zeroCount(n *int) bool {
	return n != nil && *n == 0
}

// judgeEc2Summary は、要約を期待値と突き合わせる。✅ は「付けてもこの項目は変わらない」。値の揃いは要約の属性ごとに数えられるので、
// 同じ属性の項目のそれぞれに当てる。期待値を1つも持たない属性は「判定しない」と出し、❌ にしない。期待値が無いか、要約が続きを
// 残すか、属性が1つも無ければ ❌（ADR-0702 決定13）。
func judgeEc2Summary(r *report, w io.Writer, s ec2Summary, want map[string]ec2Expectation, expectedAccounts int) {
	if len(want) == 0 {
		r.ng("ec2-defaults の期待値が1つも無い")
	}

	r.check(s.NextToken == "", "要約が続き（NextToken）を残さない")

	accounts := -1
	if s.NumberOfAccounts != nil {
		accounts = *s.NumberOfAccounts
	}

	r.check(accounts >= 1 && accounts == expectedAccounts, fmt.Sprintf("report のアカウントの数が %d である（%d）", expectedAccounts, accounts))
	r.check(zeroCount(s.NumberOfFailedAccounts), "属性を取れなかったアカウントが無い（NumberOfFailedAccounts）")

	if len(s.AttributeSummaries) == 0 {
		r.ng("要約に属性が1つも無い")
	}

	byName := map[string][]ec2AttributeSummary{}
	for _, a := range s.AttributeSummaries {
		byName[a.AttributeName] = append(byName[a.AttributeName], a)
	}

	known := map[string]bool{}

	for _, p := range keysOf(want) {
		e := want[p]
		known[e.attribute] = true
		got := byName[e.attribute]

		switch {
		case len(got) == 0:
			r.ng(p + "（" + e.attribute + "）が要約に見つからない")

			continue
		case len(got) > 1:
			r.ng(p + "（" + e.attribute + "）が要約に2つ以上在る")

			continue
		}

		a := got[0]
		regionsOK := len(a.RegionalSummaries) > 0 && !slices.ContainsFunc(a.RegionalSummaries, func(g ec2RegionSummary) bool {
			return g.RegionName == "" || !zeroCount(g.NumberOfUnmatchedAccounts) || g.NumberOfMatchedAccounts == nil || *g.NumberOfMatchedAccounts != accounts
		})
		matchedAll := a.NumberOfMatchedAccounts != nil && *a.NumberOfMatchedAccounts == accounts

		if e.unreported && ec2KeyAbsent(e, a.MostFrequentValue) {
			fmt.Fprintf(w, "  判定しない（report の要約が %s の %s を返さない。アカウントの値は ec2-impact と ec2-defaults-check が直に読む）: %s\n", e.attribute, e.key, p)
		} else {
			r.check(judgeEc2Value(p, e, a.MostFrequentValue))
		}

		r.check(zeroCount(a.NumberOfUnmatchedAccounts) && matchedAll && regionsOK, p+" の値が、どのアカウントとリージョンでも最も多い値と揃っている")
	}

	for _, a := range s.AttributeSummaries {
		if !known[a.AttributeName] {
			fmt.Fprintf(w, "  判定しない（ec2-defaults が値を課さない属性）: %s = %s\n", a.AttributeName, a.MostFrequentValue)
		}
	}
}

// ec2KeyAbsent は、要約の属性の最も多い値 raw が JSON の object として読め、e.key を持たないか。object として読めなければ false
// （読めない値を、key が無いことと読まない）。
func ec2KeyAbsent(e ec2Expectation, raw string) bool {
	var obj map[string]json.RawMessage

	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") || json.Unmarshal([]byte(trimmed), &obj) != nil || obj == nil {
		return false
	}

	_, ok := obj[e.key]

	return !ok
}

// judgeEc2Value は、要約の属性の最も多い値 raw（JSON の object）の e.key の値が、e.value と JSON の値として（型を含めて）等しいか
// と、その行。数は書かれた文字列のまま比べ、2 と 2.0・2e0 を等しくしない。object として読めないことと、key が無いこと
// （アカウントの既定が無く、付けると値が置かれる）は、値の違いと別の行にする。
func judgeEc2Value(p string, e ec2Expectation, raw string) (bool, string) {
	var obj map[string]json.RawMessage

	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") || json.Unmarshal([]byte(trimmed), &obj) != nil {
		return false, fmt.Sprintf("%s（%s）の最も多い値を JSON の object として読めない（%s）", p, e.attribute, raw)
	}

	got, ok := obj[e.key]
	if !ok {
		return false, fmt.Sprintf("%s の最も多い値の %s に %s が無い（アカウントの既定が無い。付けると値が置かれる）", p, e.attribute, e.key)
	}

	return ec2SameJSON([]byte(e.value), got), fmt.Sprintf("%s の最も多い値が %s である（%s）", p, e.value, got)
}

// ec2SameJSON は、a と b が JSON の値として（型を含めて）等しいか。数は書かれた文字列のまま比べ、2 と "2"、2 と 2.0・2e0 を
// 等しくしない。どちらかを、ただ1つの JSON の値として読めなければ（値の後ろに続きが在るときを含む）等しくない。
func ec2SameJSON(a, b []byte) bool {
	decode := func(raw []byte) (any, error) {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()

		var v any

		if err := d.Decode(&v); err != nil {
			return nil, err
		}

		if _, err := d.Token(); !xerrors.Is(err, io.EOF) {
			return nil, errAWSResponse
		}

		return v, nil
	}

	x, xerr := decode(a)
	y, yerr := decode(b)

	return xerr == nil && yerr == nil && reflect.DeepEqual(x, y)
}

// s3Object は、list-objects-v2 の Contents の1件。
type s3Object struct {
	Key  string `json:"Key"`
	Size int64  `json:"Size"`
}

// ec2ReportObjectExists は、bucket に、名前が ec2_<target>_<reportID>_ で始まり .csv で終わる、空でない object が在るか。key の前の接頭辞の形は
// 文書が定めないので、Bucket のすべての key の最後の段で見る。空の Bucket では CLI が何も出さないことがあるので、空の応答は
// object が無いと読む。一覧が続き（IsTruncated）を残せば、見ていない key があるので errAWSResponse。
func ec2ReportObjectExists(c *client, bucket, target, reportID string) (bool, error) {
	res, err := c.call("", "s3api", "list-objects-v2", "--bucket", bucket)
	if err != nil {
		return false, quietAWS("s3api list-objects-v2", err)
	}

	b := bytes.TrimSpace(res.stdout)
	if len(b) == 0 {
		return false, nil
	}

	var resp struct {
		Contents    []s3Object `json:"Contents"`
		IsTruncated bool       `json:"IsTruncated"`
	}

	if b[0] != '{' {
		return false, xerrors.Wrap(errAWSResponse, "aws s3api list-objects-v2: JSON の object ではありません")
	}

	if err := json.Unmarshal(b, &resp); err != nil {
		return false, xerrors.Join(errAWSResponse, xerrors.Wrap(err, "aws s3api list-objects-v2"))
	}

	if resp.IsTruncated {
		return false, xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: 一覧が続き（IsTruncated）を残しました")
	}

	name := "ec2_" + target + "_" + reportID + "_"

	return slices.ContainsFunc(resp.Contents, func(o s3Object) bool {
		base := path.Base(o.Key)

		return !strings.HasSuffix(o.Key, "/") && strings.HasPrefix(base, name) && strings.HasSuffix(base, ".csv") && o.Size > 0
	}), nil
}

// cancelEc2Report は、走っている report を示し、project の名前の打ち込みを受けてから止め、読み直して running でないことを
// 確かめる。組織で同時に1つしか走らないので、止まらない report が次の report を塞ぐのを外す。
func cancelEc2Report(o options, c *client, t *terminal) error {
	reports, err := describeEc2Reports(c)
	if err != nil {
		return err
	}

	running := runningEc2Reports(reports)
	if len(running) == 0 {
		fmt.Fprintln(t.out, "✅ 走っている report はありません。書き込みません")

		return nil
	}

	fmt.Fprintln(t.out, "# 書き込む差分")

	for _, rep := range running {
		fmt.Fprintf(t.out, "  - report %s を止める（開始 %s、対象 %s、出力 s3://%s/）\n", rep.ReportID, rep.StartTime, rep.TargetID, rep.S3Bucket)
	}

	if err := t.confirm(o.project); err != nil {
		return err
	}

	ids := make([]string, 0, len(running))

	for _, rep := range running {
		if err := c.write("ec2", "cancel-declarative-policies-report", "--report-id", rep.ReportID); err != nil {
			return quietAWS("ec2 cancel-declarative-policies-report", err)
		}

		ids = append(ids, rep.ReportID)
	}

	r := newReport(t.out, "account status report の停止")

	after, err := describeEc2Reports(c, ids...)
	if err != nil {
		return err
	}

	for _, id := range ids {
		i := slices.IndexFunc(after, func(rep ec2Report) bool { return rep.ReportID == id })
		r.check(i >= 0 && after[i].Status != ec2Running, "report "+id+" が running でない")
	}

	return r.result()
}
