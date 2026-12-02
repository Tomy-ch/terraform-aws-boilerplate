package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// auditEnv は保管庫を置く env。
	auditEnv = "log-archive"
	// auditRetentionMode は、log-archive の既定の保持の mode（audit-evidence/ADR-0101 決定2）。
	auditRetentionMode = "COMPLIANCE"
	// auditRootFile は、-usecase（保管庫を呼ぶ workload root。env/log-archive）の中で module "audit_evidence" を持つファイル。
	auditRootFile = "main.tf"
	auditModule   = "audit_evidence"
	// auditPolicyFile は、module の source の中で Bucket Policy の文を持つファイル。
	auditPolicyFile = "internal/archive-bucket/policy.tf"
	// auditConfigDelivery は、Config の配信元のアカウントごとの文の Sid の接頭辞（Sid は接頭辞にアカウント ID を続ける）。
	auditConfigDelivery = "AWSConfigBucketDelivery"
)

var (
	auditConfigSid = regexp.MustCompile(`^AWSConfigBucketDelivery[0-9]{12}$`)
	auditPlainSid  = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	callerARN      = regexp.MustCompile(`^arn:([a-z-]+):[a-z]+::([0-9]{12}):(.+)$`)
)

type auditCaller struct {
	account   string
	partition string
}

// auditVault は、保管庫の構成物の名前。usecases/audit-evidence と ops-notification の公開の名前の規則で組む。
type auditVault struct {
	bucket       string
	alarm        string
	topicARN     string
	source       string
	destARN      string
	aliasARN     string
	keyARNPrefix string
}

func readCaller(c *client) (auditCaller, error) {
	var resp struct {
		Account string `json:"Account"`
		Arn     string `json:"Arn"`
	}

	if err := c.read(&resp, "sts", "get-caller-identity"); err != nil {
		return auditCaller{}, err
	}

	m := callerARN.FindStringSubmatch(resp.Arn)
	if m == nil || !accountID.MatchString(resp.Account) || m[2] != resp.Account {
		return auditCaller{}, xerrors.Wrap(errAWSResponse, "sts get-caller-identity: アカウント ID か ARN を読めません")
	}

	return auditCaller{account: resp.Account, partition: m[1]}, nil
}

// auditDecl は、Terraform の宣言から読む、保管庫が持つべき形。always は Config の配信元の有無によらない文、config は
// 配信元が1つ以上のときだけ在る文（Sid と Effect）。configSources は配信元の env の数で、配信の文はその数だけ在る。
type auditDecl struct {
	days          int
	configSources int
	always        map[string]string
	config        map[string]string
}

// readAuditDecl は、-usecase の workload root の module "audit_evidence" の retention_days と local.config_source_envs の
// 字面、module の source の Bucket Policy の文の Sid と Effect を読む。project の字面が -project と違えば、別の宣言を
// 読んでいるので errDeclShape。
func readAuditDecl(o options) (auditDecl, error) {
	body, err := parseFile(o.readFile, path.Join(o.usecase, auditRootFile))
	if err != nil {
		return auditDecl{}, err
	}

	var found []int

	for i, b := range body.Blocks {
		if b.Type == "module" && len(b.Labels) == 1 && b.Labels[0] == auditModule {
			found = append(found, i)
		}
	}

	if len(found) != 1 {
		return auditDecl{}, xerrors.Wrapf(errDeclShape, "module %q が %d 件", auditModule, len(found))
	}

	attrs := body.Blocks[found[0]].Body.Attributes

	project, err := literalString(attrs["project"])
	if err != nil {
		return auditDecl{}, err
	}

	if project != o.project {
		return auditDecl{}, xerrors.Wrap(errDeclShape, "module "+auditModule+" の project が -project と違います")
	}

	days, err := literal(attrs["retention_days"])
	if err != nil {
		return auditDecl{}, err
	}

	if days.Type() != cty.Number {
		return auditDecl{}, xerrors.Wrap(errDeclShape, "retention_days が数ではありません")
	}

	n, acc := days.AsBigFloat().Int64()
	if acc != 0 || n < 1 || n > 36500 {
		return auditDecl{}, xerrors.Wrap(errDeclShape, "retention_days が1以上 36500 以下の整数ではありません")
	}

	sources, err := configSourceCount(body)
	if err != nil {
		return auditDecl{}, err
	}

	source, err := literalString(attrs["source"])
	if err != nil {
		return auditDecl{}, err
	}

	policy, err := parseFile(o.readFile, path.Join(o.usecase, source, auditPolicyFile))
	if err != nil {
		return auditDecl{}, err
	}

	d := auditDecl{days: int(n), configSources: sources}
	if d.always, d.config, err = readPolicySids(policy); err != nil {
		return auditDecl{}, err
	}

	return d, nil
}

// configSourceCount は、locals の config_source_envs の字面（重複の無い空でない文字列の list。空の list でもよい）の要素の数。
func configSourceCount(body *hclsyntax.Body) (int, error) {
	attr, err := singleLocal(body, "config_source_envs")
	if err != nil {
		return 0, err
	}

	v, err := literal(attr)
	if err != nil {
		return 0, err
	}

	if !v.Type().IsTupleType() {
		return 0, xerrors.Wrap(errDeclShape, "config_source_envs が list ではありません")
	}

	var seen []string

	for it := v.ElementIterator(); it.Next(); {
		_, e := it.Element()
		if e.Type() != cty.String || e.IsNull() || e.AsString() == "" || slices.Contains(seen, e.AsString()) {
			return 0, xerrors.Wrap(errDeclShape, "config_source_envs が、重複の無い空でない文字列の list ではありません")
		}

		seen = append(seen, e.AsString())
	}

	return len(seen), nil
}

// readPolicySids は、Bucket Policy の locals の deny_statements・cloudtrail_statements（always）と config_statements
// （config）の文の Sid と Effect を読む。文は Sid か Effect を持つ object で、入れ子の object（Principal・Condition）は
// どちらも持たない。config_statements は、Sid が auditConfigDelivery に補間を続ける配信元ごとの文をただ1つ持たなければ
// ならない。固定の文か Config の文が0件か、Sid か Effect が字面でないか、Sid が重なれば errDeclShape。
func readPolicySids(body *hclsyntax.Body) (map[string]string, map[string]string, error) {
	always, config := map[string]string{}, map[string]string{}
	perAccount := 0

	for _, name := range []string{"deny_statements", "cloudtrail_statements", "config_statements"} {
		attr, err := singleLocal(body, name)
		if err != nil {
			return nil, nil, err
		}

		into := always
		if name == "config_statements" {
			into = config
		}

		var objs []*hclsyntax.ObjectConsExpr

		_ = hclsyntax.VisitAll(attr.Expr, func(n hclsyntax.Node) hcl.Diagnostics {
			if obj, ok := n.(*hclsyntax.ObjectConsExpr); ok {
				objs = append(objs, obj)
			}

			return nil
		})

		for _, obj := range objs {
			st := statementSid(obj)

			switch {
			case !st.found:
			case st.effect == "" || st.perAccount == (st.sid != "") || st.perAccount && name != "config_statements":
				return nil, nil, xerrors.Wrap(errDeclShape, "Bucket Policy の "+name+" の文の Sid か Effect が字面ではありません")
			case st.perAccount:
				perAccount++
			case always[st.sid] != "" || config[st.sid] != "":
				return nil, nil, xerrors.Wrap(errDeclShape, "Bucket Policy の文の Sid "+st.sid+" が重なります")
			default:
				into[st.sid] = st.effect
			}
		}
	}

	if len(always) == 0 || len(config) == 0 || perAccount != 1 {
		return nil, nil, xerrors.Wrapf(errDeclShape, "Bucket Policy の文を読めません（固定 %d・Config %d・配信元ごと %d）", len(always), len(config), perAccount)
	}

	return always, config, nil
}

// policyStatement は、Bucket Policy の文の object から読んだ Sid と Effect。字面でないものは空。perAccount は、Sid が
// auditConfigDelivery に補間をただ1つ続ける形であること（そのとき sid は空）。found は、object が文（Sid か Effect を
// 持つ）であること。
type policyStatement struct {
	sid        string
	effect     string
	perAccount bool
	found      bool
}

// statementSid は、object を Bucket Policy の文として読む。キーは識別子でも引用符付きでもよい。
func statementSid(obj *hclsyntax.ObjectConsExpr) policyStatement {
	var sidExpr, effectExpr hclsyntax.Expression

	for _, item := range obj.Items {
		switch objectKey(item.KeyExpr) {
		case "Sid":
			sidExpr = item.ValueExpr
		case "Effect":
			effectExpr = item.ValueExpr
		}
	}

	st := policyStatement{found: sidExpr != nil || effectExpr != nil}
	st.effect = literalText(effectExpr)
	st.sid = literalText(sidExpr)

	// 字面でない Sid のうち、"<auditConfigDelivery>${...}" の形だけを配信元ごとの文として受ける。
	if t, ok := sidExpr.(*hclsyntax.TemplateExpr); ok && st.sid == "" && len(t.Parts) == 2 {
		lit, ok := t.Parts[0].(*hclsyntax.LiteralValueExpr)
		st.perAccount = ok && lit.Val.Type() == cty.String && lit.Val.AsString() == auditConfigDelivery
	}

	return st
}

// objectKey は、object の key の名前。識別子と、引用符付きの字面の文字列を読む。
func objectKey(expr hclsyntax.Expression) string {
	if k, ok := expr.(*hclsyntax.ObjectConsKeyExpr); ok {
		if kw := hcl.ExprAsKeyword(k.Wrapped); kw != "" {
			return kw
		}

		expr = k.Wrapped
	}

	return literalText(expr)
}

// literalText は、変数も関数も使わない式の、空でない文字列の値。そうでなければ空。
func literalText(expr hclsyntax.Expression) string {
	if expr == nil {
		return ""
	}

	v, diags := expr.Value(nil)
	if diags.HasErrors() || !v.IsWhollyKnown() || v.IsNull() || v.Type() != cty.String {
		return ""
	}

	return v.AsString()
}

// auditNames は、log-archive のアカウント la の保管庫の名前を組む。
func auditNames(project, region string, la auditCaller) auditVault {
	base := project + "-" + auditEnv + "-audit"
	bucket := base + "-" + la.account + "-" + region + "-an"
	source := base + "-access-log"
	prefix := func(service string) string {
		return "arn:" + la.partition + ":" + service + ":" + region + ":" + la.account + ":"
	}

	return auditVault{
		bucket:       bucket,
		alarm:        bucket + "-delivery-stalled",
		topicARN:     prefix("sns") + project + "-" + auditEnv + "-ops-notification",
		source:       source,
		destARN:      prefix("logs") + "delivery-destination:" + source,
		aliasARN:     prefix("kms") + "alias/" + base,
		keyARNPrefix: prefix("kms") + "key/",
	}
}

// checkAuditVault は、log-archive のアカウントの資格情報で、保管庫が書き手の配信の前の形で在ることを確かめる
// （docs/setup/audit-evidence.md「書き手の前の確認」）。読めない応答と aws の失敗は確認に通さず errAWSFailed か
// errAWSResponse で返す。
func checkAuditVault(o options, c *client, w io.Writer) error {
	d, err := readAuditDecl(o)
	if err != nil {
		return err
	}

	la, err := readCaller(c)
	if err != nil {
		return err
	}

	v := auditNames(o.project, o.region, la)
	r := newReport(w, "log-archive の証跡の保管庫（書き手の前の確認）")

	steps := []func() error{
		func() error { return checkAuditObjectLock(c, r, v, d.days) },
		func() error { return checkAuditBucketPolicy(c, r, v, d) },
		func() error { return checkAuditAlarm(c, r, v) },
		func() error { return checkAuditDelivery(c, r, v) },
	}

	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}

	return r.result()
}

func checkAuditObjectLock(c *client, r *report, v auditVault, days int) error {
	var resp struct {
		Config *struct {
			Enabled string `json:"ObjectLockEnabled"`
			Rule    *struct {
				Retention *struct {
					Mode  string `json:"Mode"`
					Days  *int   `json:"Days"`
					Years *int   `json:"Years"`
				} `json:"DefaultRetention"`
			} `json:"Rule"`
		} `json:"ObjectLockConfiguration"`
	}

	if err := c.read(&resp, "s3api", "get-object-lock-configuration", "--bucket", v.bucket); err != nil {
		return err
	}

	cfg := resp.Config
	enabled := cfg != nil && cfg.Enabled == "Enabled" && cfg.Rule != nil && cfg.Rule.Retention != nil
	r.check(enabled, "Object Lock が有効で、既定の保持が在る")

	if !enabled {
		return nil
	}

	ret := cfg.Rule.Retention
	r.check(ret.Mode == auditRetentionMode, "既定の保持の mode が "+auditRetentionMode)
	r.check(ret.Years == nil && ret.Days != nil && *ret.Days == days, fmt.Sprintf("既定の保持が %d 日（env の root の retention_days）", days))

	return nil
}

// checkAuditBucketPolicy は、Bucket Policy の文の Sid と Effect が宣言の文と一致することを確かめる。文の Action・
// Principal・Condition は見ない（plan の Policy Test の PLAN-AUDIT-03 が見る）。
func checkAuditBucketPolicy(c *client, r *report, v auditVault, d auditDecl) error {
	var resp struct {
		Policy string `json:"Policy"`
	}

	if err := c.read(&resp, "s3api", "get-bucket-policy", "--bucket", v.bucket); err != nil {
		return err
	}

	var doc struct {
		Statement []struct {
			Sid    string `json:"Sid"`
			Effect string `json:"Effect"`
		} `json:"Statement"`
	}

	if err := json.Unmarshal([]byte(resp.Policy), &doc); err != nil || len(doc.Statement) == 0 {
		return xerrors.Wrap(errAWSResponse, "s3api get-bucket-policy: Statement の配列を読めません")
	}

	effects := map[string]string{}
	unique := true

	for _, s := range doc.Statement {
		if _, dup := effects[s.Sid]; dup || s.Sid == "" {
			unique = false
		}

		effects[s.Sid] = s.Effect
	}

	r.check(unique, "Bucket Policy の文の Sid が空でなく重ならない")

	want := maps.Clone(d.always)
	if d.configSources > 0 {
		maps.Copy(want, d.config)
	}

	var missing, extra []string

	for sid, effect := range want {
		if effects[sid] != effect {
			missing = append(missing, sid)
		}
	}

	configs := 0

	for sid, effect := range effects {
		switch {
		case want[sid] != "":
		case auditConfigSid.MatchString(sid) && effect == "Allow":
			configs++
		default:
			extra = append(extra, auditPublicSid(sid))
		}
	}

	slices.Sort(missing)
	slices.Sort(extra)
	r.check(len(missing) == 0, "Bucket Policy に宣言の文が、宣言の Effect でそろう（Sid と Effect）"+listed(missing))
	r.check(configs == d.configSources, fmt.Sprintf("Bucket Policy の Config の配信元ごとの文が、宣言の配信元の数だけ在る（%d 件、宣言 %d）", configs, d.configSources))
	r.check(len(extra) == 0, "Bucket Policy に宣言に無い文が無い"+listed(extra))

	return nil
}

func listed(names []string) string {
	if len(names) == 0 {
		return ""
	}

	return "（" + strings.Join(names, "・") + "）"
}

// auditPublicSid は、出力に載せる Sid。英数字でない Sid は伏せる（12桁の数字は出力の側でも伏せる）。
func auditPublicSid(sid string) string {
	if !auditPlainSid.MatchString(sid) {
		return "<形の違う Sid>"
	}

	return sid
}

func checkAuditAlarm(c *client, r *report, v auditVault) error {
	var resp struct {
		Alarms *[]struct {
			Name         string   `json:"AlarmName"`
			State        string   `json:"StateValue"`
			Enabled      bool     `json:"ActionsEnabled"`
			Actions      []string `json:"AlarmActions"`
			OKActions    []string `json:"OKActions"`
			InsufActions []string `json:"InsufficientDataActions"`
		} `json:"MetricAlarms"`
	}

	if err := c.read(&resp, "cloudwatch", "describe-alarms", "--alarm-names", v.alarm, "--alarm-types", "MetricAlarm"); err != nil {
		return err
	}

	if resp.Alarms == nil {
		return xerrors.Wrap(errAWSResponse, "cloudwatch describe-alarms: MetricAlarms がありません")
	}

	alarms := *resp.Alarms
	r.check(len(alarms) == 1 && alarms[0].Name == v.alarm, fmt.Sprintf("配信の途絶の alarm がただ1つ在る（%d 件）", len(alarms)))

	if len(alarms) != 1 || alarms[0].Name != v.alarm {
		return nil
	}

	a := alarms[0]
	r.check(a.State == "ALARM", "alarm の状態が ALARM（書き手の配信の前）")
	topic := []string{v.topicARN}
	r.check(a.Enabled && slices.Equal(a.Actions, topic) && slices.Equal(a.OKActions, topic) && slices.Equal(a.InsufActions, topic),
		"alarm の action が有効で、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも ops-notification の Topic だけ")

	return nil
}

func checkAuditDelivery(c *client, r *report, v auditVault) error {
	var resp struct {
		Deliveries *[]struct {
			Source   string `json:"deliverySourceName"`
			DestARN  string `json:"deliveryDestinationArn"`
			DestType string `json:"deliveryDestinationType"`
		} `json:"deliveries"`
	}

	if err := c.read(&resp, "logs", "describe-deliveries"); err != nil {
		return err
	}

	if resp.Deliveries == nil {
		return xerrors.Wrap(errAWSResponse, "logs describe-deliveries: deliveries がありません")
	}

	var matched, toLogGroup int

	for _, d := range *resp.Deliveries {
		if d.Source != v.source {
			continue
		}

		matched++

		if d.DestARN == v.destARN && d.DestType == "CWL" {
			toLogGroup++
		}
	}

	r.check(matched == 1, fmt.Sprintf("Bucket の delivery source の delivery がただ1つ在る（%d 件）", matched))
	r.check(matched == 1 && toLogGroup == 1, "delivery の送り先がアクセスログの Log Group の delivery destination")

	return nil
}

// checkAuditDescribeKey は、管理アカウントの資格情報で、log-archive の鍵の DescribeKey が alias の ARN では通り、
// key の ARN では拒まれることを確かめる（audit-evidence/ADR-0201 決定5、Key Policy の kms:RequestAlias）。
// 拒否でない失敗は、拒まれたことの証拠にしない。
func checkAuditDescribeKey(o options, c *client, w io.Writer) error {
	admin, err := readCaller(c)
	if err != nil {
		return err
	}

	var org struct {
		Organization struct {
			MasterAccountID string `json:"MasterAccountId"`
		} `json:"Organization"`
	}

	if err := c.read(&org, "organizations", "describe-organization"); err != nil {
		return err
	}

	if org.Organization.MasterAccountID == "" {
		return xerrors.Wrap(errAWSResponse, "organizations describe-organization: MasterAccountId がありません")
	}

	if org.Organization.MasterAccountID != admin.account {
		return xerrors.Wrap(errPrecondition, "資格情報が組織の管理アカウントのものではありません")
	}

	accounts, err := listAccounts(c)
	if err != nil {
		return err
	}

	la, found, err := accountNamed(accounts, accountName(o.project, auditEnv))
	if err != nil {
		return err
	}

	r := newReport(w, "管理アカウントからの log-archive の証跡の鍵の DescribeKey（書き手の前の確認）")
	r.check(found && la.State == "ACTIVE" && la.ID != admin.account, "組織に ACTIVE の "+accountName(o.project, auditEnv)+" のアカウントが在る")

	if !found || la.State != "ACTIVE" || la.ID == admin.account {
		return r.result()
	}

	v := auditNames(o.project, o.region, auditCaller{account: la.ID, partition: admin.partition})

	var resp struct {
		Key *struct {
			Arn   string `json:"Arn"`
			State string `json:"KeyState"`
		} `json:"KeyMetadata"`
	}

	if err := c.read(&resp, "kms", "describe-key", "--key-id", v.aliasARN); err != nil {
		return err
	}

	if resp.Key == nil {
		return xerrors.Wrap(errAWSResponse, "kms describe-key: KeyMetadata がありません")
	}

	keyOK := strings.HasPrefix(resp.Key.Arn, v.keyARNPrefix) && len(resp.Key.Arn) > len(v.keyARNPrefix)
	r.check(keyOK && resp.Key.State == "Enabled", "alias の ARN の DescribeKey が通り、log-archive の Enabled の鍵を返す")

	if !keyOK {
		r.ng("key の ARN の DescribeKey が拒まれる（alias から鍵の ARN を引けないので確かめていません）")

		return r.result()
	}

	res, err := c.call("", "kms", "describe-key", "--key-id", resp.Key.Arn)

	var denied bool

	switch {
	case err == nil:
	case xerrors.Is(err, errAWSFailed):
		fields, ok := publicdiag.CLI(res.stderr)
		denied = ok && slices.Contains(fields, publicdiag.Field{Name: "code", Value: "AccessDeniedException"}) &&
			slices.Contains(fields, publicdiag.Field{Name: "operation", Value: "DescribeKey"})
	default:
		return err
	}

	r.check(denied, "key の ARN の DescribeKey が AccessDeniedException で拒まれる（Key Policy と IAM の拒否は区別しない）")

	return r.result()
}
