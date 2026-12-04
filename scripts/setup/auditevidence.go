package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	auditEnv = "log-archive"
	// auditRetentionMode は、log-archive の既定の保持の mode（audit-evidence/ADR-0101 決定2）。
	auditRetentionMode = "COMPLIANCE"
	// auditRootFile は、-usecase（保管庫を呼ぶ workload root。env/log-archive）の中で module "audit_evidence" を持つファイル。
	auditRootFile = "main.tf"
	auditModule   = "audit_evidence"
	// auditPolicyFile と auditLandingPolicyFile は、module の source の中で、保管庫と Config の受けの Bucket の
	// Bucket Policy の文を持つファイル。
	auditPolicyFile        = "internal/archive-bucket/policy.tf"
	auditLandingPolicyFile = "internal/config-landing/policy.tf"
	// auditReplicationRule は、受けの Bucket から保管庫への複製のルールの ID（audit-evidence/ADR-0106 決定3）。
	auditReplicationRule = "config-to-vault"
	// auditRetryDescription は、複製に失敗した版を運ぶ job の Description。確認はこれで job を見分ける。
	auditRetryDescription = auditReplicationRule + " FAILED retry"
	// auditConfigDelivery は、Config の配信元のアカウントごとの文の Sid の接頭辞（Sid は接頭辞にアカウント ID を続ける）。
	auditConfigDelivery = "AWSConfigBucketDelivery"
)

var (
	auditConfigSid = regexp.MustCompile(`^AWSConfigBucketDelivery[0-9]{12}$`)
	auditPlainSid  = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	callerARN      = regexp.MustCompile(`^arn:([a-z-]+):[a-z]+::([0-9]{12}):(.+)$`)
	// organizationID は組織の ID の形（writers.cloudtrail_organization_trail.organization_id の validation と同じ）。
	organizationID = regexp.MustCompile(`^o-[a-z0-9]{10,32}$`)
)

type auditCaller struct {
	account   string
	partition string
}

// auditVault は、保管庫と Config の受けの Bucket の構成物の名前。usecases/audit-evidence と ops-notification の
// 公開の名前の規則で組む。
type auditVault struct {
	bucket       string
	bucketARN    string
	alarm        string
	topicARN     string
	source       string
	destARN      string
	aliasARN     string
	keyARNPrefix string

	landing           string
	landingARN        string
	replicationAlarms []string
	batchRoleARN      string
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

// auditDecl は、Terraform の宣言から読む、保管庫と受けの Bucket が持つべき形。vault と landing は、保管庫と受けの
// Bucket の Bucket Policy の、配信元ごとでない文の Sid と Effect。configSources は配信元の env の数で、受けの Bucket は
// 1つ以上のときだけ在り、その Bucket Policy の配信の文は配信元の数だけ在る。
type auditDecl struct {
	days          int
	configSources int
	vault         map[string]string
	landing       map[string]string
}

// readAuditDecl は、-usecase の workload root の module "audit_evidence" の retention_days と local.config_source_envs の
// 字面、module の source の2つの Bucket Policy の文の Sid と Effect を読む。project の字面が -project と違えば、別の宣言を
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

	vault, err := parseFile(o.readFile, path.Join(o.usecase, source, auditPolicyFile))
	if err != nil {
		return auditDecl{}, err
	}

	landing, err := parseFile(o.readFile, path.Join(o.usecase, source, auditLandingPolicyFile))
	if err != nil {
		return auditDecl{}, err
	}

	d := auditDecl{days: int(n), configSources: sources}
	if d.vault, err = readPolicySids(vault, "", "deny_statements", "cloudtrail_statements"); err != nil {
		return auditDecl{}, err
	}

	if d.landing, err = readPolicySids(landing, "config_statements", "deny_statements", "config_statements"); err != nil {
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

// readPolicySids は、Bucket Policy の locals の names の文の、配信元ごとでない文の Sid と Effect を読む。文は Sid か
// Effect を持つ object で、入れ子の object（Principal・Condition）はどちらも持たない。perAccountIn が空でなければ、その
// local は Sid が auditConfigDelivery に補間を続ける配信元ごとの文をただ1つ持たなければならず、ほかの local は持てない。
// 文を持たない local が在るか、Sid か Effect が字面でないか、Sid が重なれば errDeclShape。
func readPolicySids(body *hclsyntax.Body, perAccountIn string, names ...string) (map[string]string, error) {
	sids := map[string]string{}
	perAccount := 0

	for _, name := range names {
		attr, err := singleLocal(body, name)
		if err != nil {
			return nil, err
		}

		var objs []*hclsyntax.ObjectConsExpr

		_ = hclsyntax.VisitAll(attr.Expr, func(n hclsyntax.Node) hcl.Diagnostics {
			if obj, ok := n.(*hclsyntax.ObjectConsExpr); ok {
				objs = append(objs, obj)
			}

			return nil
		})

		statements := 0

		for _, obj := range objs {
			st := statementSid(obj)

			switch {
			case !st.found:
				continue
			case st.effect == "" || st.perAccount == (st.sid != "") || st.perAccount && name != perAccountIn:
				return nil, xerrors.Wrap(errDeclShape, "Bucket Policy の "+name+" の文の Sid か Effect が字面ではありません")
			case st.perAccount:
				perAccount++
			case sids[st.sid] != "":
				return nil, xerrors.Wrap(errDeclShape, "Bucket Policy の文の Sid "+st.sid+" が重なります")
			default:
				sids[st.sid] = st.effect
			}

			statements++
		}

		if statements == 0 {
			return nil, xerrors.Wrap(errDeclShape, "Bucket Policy の "+name+" に文がありません")
		}
	}

	if perAccountIn != "" && perAccount != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "Bucket Policy の %s の配信元ごとの文が %d 件です", perAccountIn, perAccount)
	}

	return sids, nil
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
	landing := base + "-cfg"
	suffix := "-" + la.account + "-" + region + "-an"
	bucket := base + suffix
	source := base + "-access-log"
	prefix := func(service string) string {
		return "arn:" + la.partition + ":" + service + ":" + region + ":" + la.account + ":"
	}
	s3ARN := "arn:" + la.partition + ":s3:::"

	return auditVault{
		bucket:       bucket,
		bucketARN:    s3ARN + bucket,
		alarm:        bucket + "-delivery-stalled",
		topicARN:     prefix("sns") + project + "-" + auditEnv + "-ops-notification",
		source:       source,
		destARN:      prefix("logs") + "delivery-destination:" + source,
		aliasARN:     prefix("kms") + "alias/" + base,
		keyARNPrefix: prefix("kms") + "key/",

		landing:           landing + suffix,
		landingARN:        s3ARN + landing + suffix,
		replicationAlarms: []string{landing + "-replication-failed", landing + "-replication-delayed"},
		batchRoleARN:      "arn:" + la.partition + ":iam::" + la.account + ":role/" + landing + "-batch-replication",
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
		func() error { return checkAuditBucketPolicy(c, r, v.bucket, "保管庫の Bucket Policy ", d.vault, 0) },
		func() error { return checkAuditAlarm(c, r, v, "ALARM", "書き手の配信の前") },
		func() error { return checkAuditDelivery(c, r, v) },
	}

	// 受けの Bucket は、Config の配信元が在るときだけ在る（audit-evidence/ADR-0106 決定1）。
	if d.configSources > 0 {
		steps = append(steps,
			func() error { return checkLandingObjectLock(c, r, v) },
			func() error {
				return checkAuditBucketPolicy(c, r, v.landing, "受けの Bucket の Bucket Policy ", d.landing, d.configSources)
			},
			func() error { return checkLandingReplication(c, r, v) },
			func() error { return checkReplicationAlarms(c, r, v) },
		)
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

// checkAuditBucketPolicy は、bucket の Bucket Policy の文の Sid と Effect が、宣言の配信元ごとでない文 want と、
// configSources 件の Config の配信元ごとの文（Allow）に一致することを確かめる。文の Action・Principal・Condition は
// 見ない（plan の Policy Test の PLAN-AUDIT-03 が見る）。
func checkAuditBucketPolicy(c *client, r *report, bucket, label string, want map[string]string, configSources int) error {
	var resp struct {
		Policy string `json:"Policy"`
	}

	if err := c.read(&resp, "s3api", "get-bucket-policy", "--bucket", bucket); err != nil {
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

	r.check(unique, label+"の文の Sid が空でなく重ならない")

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
		case configSources > 0 && auditConfigSid.MatchString(sid) && effect == "Allow":
			configs++
		default:
			extra = append(extra, auditPublicSid(sid))
		}
	}

	slices.Sort(missing)
	slices.Sort(extra)
	r.check(len(missing) == 0, label+"に宣言の文が、宣言の Effect でそろう（Sid と Effect）"+listed(missing))

	if configSources > 0 {
		r.check(configs == configSources, fmt.Sprintf("%sの Config の配信元ごとの文が、宣言の配信元の数だけ在る（%d 件、宣言 %d）", label, configs, configSources))
	}

	r.check(len(extra) == 0, label+"に宣言に無い文が無い"+listed(extra))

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

// metricAlarm は、describe-alarms の MetricAlarms の1つ。
type metricAlarm struct {
	Name         string   `json:"AlarmName"`
	State        string   `json:"StateValue"`
	Enabled      bool     `json:"ActionsEnabled"`
	Actions      []string `json:"AlarmActions"`
	OKActions    []string `json:"OKActions"`
	InsufActions []string `json:"InsufficientDataActions"`
}

// notifiesOnly は、alarm の action が有効で、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも topic だけであること。
func (a metricAlarm) notifiesOnly(topic string) bool {
	want := []string{topic}

	return a.Enabled && slices.Equal(a.Actions, want) && slices.Equal(a.OKActions, want) && slices.Equal(a.InsufActions, want)
}

func readMetricAlarms(c *client, names ...string) ([]metricAlarm, error) {
	var resp struct {
		Alarms *[]metricAlarm `json:"MetricAlarms"`
	}

	args := append(append([]string{"cloudwatch", "describe-alarms", "--alarm-names"}, names...), "--alarm-types", "MetricAlarm")
	if err := c.read(&resp, args...); err != nil {
		return nil, err
	}

	if resp.Alarms == nil {
		return nil, xerrors.Wrap(errAWSResponse, "cloudwatch describe-alarms: MetricAlarms がありません")
	}

	return *resp.Alarms, nil
}

func checkAuditAlarm(c *client, r *report, v auditVault, state, when string) error {
	alarms, err := readMetricAlarms(c, v.alarm)
	if err != nil {
		return err
	}

	r.check(len(alarms) == 1 && alarms[0].Name == v.alarm, fmt.Sprintf("配信の途絶の alarm がただ1つ在る（%d 件）", len(alarms)))

	if len(alarms) != 1 || alarms[0].Name != v.alarm {
		return nil
	}

	a := alarms[0]
	r.check(a.State == state, "alarm の状態が "+state+"（"+when+"）")
	r.check(a.notifiesOnly(v.topicARN), "alarm の action が有効で、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも ops-notification の Topic だけ")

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

// checkLandingObjectLock は、受けの Bucket が Object Lock を持たないことを確かめる。Config は Object Lock の既定の
// 保持を持つ Bucket へ配信できない（audit-evidence/ADR-0106）。
func checkLandingObjectLock(c *client, r *report, v auditVault) error {
	var resp struct {
		Config *struct {
			Enabled string `json:"ObjectLockEnabled"`
		} `json:"ObjectLockConfiguration"`
	}

	found, err := c.readOptional("ObjectLockConfigurationNotFoundError", &resp, "s3api", "get-object-lock-configuration", "--bucket", v.landing)
	if err != nil {
		return err
	}

	r.check(!found || resp.Config == nil || resp.Config.Enabled != "Enabled", "受けの Bucket の Object Lock が有効でない")

	return nil
}

// replicationRule は、get-bucket-replication の Rules の1つ。
type replicationRule struct {
	ID          string `json:"ID"`
	Status      string `json:"Status"`
	Destination struct {
		Bucket string `json:"Bucket"`
	} `json:"Destination"`
}

// readLandingReplication は、受けの Bucket の複製のルール。複製の設定が無ければ空。受けの Bucket が無ければ
// errAWSFailed（NoSuchBucket）。
func readLandingReplication(c *client, v auditVault) ([]replicationRule, error) {
	var resp struct {
		Config *struct {
			Rules []replicationRule `json:"Rules"`
		} `json:"ReplicationConfiguration"`
	}

	found, err := c.readOptional("ReplicationConfigurationNotFoundError", &resp, "s3api", "get-bucket-replication", "--bucket", v.landing)
	if err != nil || !found {
		return nil, err
	}

	if resp.Config == nil {
		return nil, xerrors.Wrap(errAWSResponse, "s3api get-bucket-replication: ReplicationConfiguration がありません")
	}

	return resp.Config.Rules, nil
}

// replicatesToVault は、複製のルールがただ1つの auditReplicationRule で、Enabled で保管庫へ送ること。
func replicatesToVault(rules []replicationRule, v auditVault) bool {
	return len(rules) == 1 && rules[0].ID == auditReplicationRule && rules[0].Status == "Enabled" && rules[0].Destination.Bucket == v.bucketARN
}

func checkLandingReplication(c *client, r *report, v auditVault) error {
	rules, err := readLandingReplication(c, v)
	if err != nil {
		return err
	}

	one := len(rules) == 1 && rules[0].ID == auditReplicationRule
	r.check(one, fmt.Sprintf("受けの Bucket の複製のルールがただ1つの %s（%d 件）", auditReplicationRule, len(rules)))

	if one {
		r.check(replicatesToVault(rules, v), "複製のルールが Enabled で、送り先が保管庫")
	}

	return nil
}

// checkReplicationAlarms は、複製の失敗と滞りの alarm がそれぞれただ1つ在り、通知先がどれも ops-notification の
// Topic だけであることを確かめる。状態は見ない（複製の metrics は複製が無い間は出ず、欠落を ignore で読む）。書き手の後の
// 確認では checkReplicationAlarmStates が状態を見る。
func checkReplicationAlarms(c *client, r *report, v auditVault) error {
	return eachReplicationAlarm(c, r, v, func(label string, a metricAlarm) {
		r.check(a.notifiesOnly(v.topicARN), label+"の alarm の action が有効で、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも ops-notification の Topic だけ")
	})
}

// checkReplicationAlarmStates は、複製の失敗と滞りの alarm がそれぞれただ1つ在り、状態が ALARM でないことを確かめる。
// 複製が無い間は metrics が出ないので、INSUFFICIENT_DATA も受ける。ほかの値は読めない状態として NG にする。
func checkReplicationAlarmStates(c *client, r *report, v auditVault) error {
	return eachReplicationAlarm(c, r, v, func(label string, a metricAlarm) {
		r.check(a.State == "OK" || a.State == "INSUFFICIENT_DATA", label+"の alarm の状態が ALARM でない（OK か INSUFFICIENT_DATA）")
	})
}

// eachReplicationAlarm は、複製の失敗と滞りの alarm を1回で読み、それぞれがただ1つ在ることを行に出し、ただ1つのときだけ
// each に渡す。
func eachReplicationAlarm(c *client, r *report, v auditVault, each func(label string, a metricAlarm)) error {
	alarms, err := readMetricAlarms(c, v.replicationAlarms...)
	if err != nil {
		return err
	}

	labels := []string{"複製の失敗", "複製の滞り"}

	for i, name := range v.replicationAlarms {
		var got []metricAlarm

		for _, a := range alarms {
			if a.Name == name {
				got = append(got, a)
			}
		}

		r.check(len(got) == 1, fmt.Sprintf("%sの alarm がただ1つ在る（%d 件）", labels[i], len(got)))

		if len(got) == 1 {
			each(labels[i], got[0])
		}
	}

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

// retryConfigReplication は、log-archive のアカウントの資格情報で、受けの Bucket の複製の状態が FAILED の版を保管庫へ
// 運ぶ S3 Batch Replication の job を作る（audit-evidence/ADR-0106 決定8）。manifest は S3 が生成し、manifest と
// 完了の report を保存しない。名前は資格情報のアカウントから組むので、受けの Bucket（アカウント ID を名前に持つ）と
// 保管庫への複製のルールが読めることを、資格情報が log-archive のアカウントであることの確かめにする。FAILED の版が
// 在るかは読まないので、確認を受ければ毎回 job を作る。
func retryConfigReplication(o options, c *client, t *terminal) error {
	la, err := readCaller(c)
	if err != nil {
		return err
	}

	v := auditNames(o.project, o.region, la)

	rules, err := readLandingReplication(c, v)
	if xerrors.Is(err, errAWSFailed) && strings.Contains(err.Error(), "NoSuchBucket") {
		return xerrors.Wrap(errPrecondition, "受けの Bucket "+v.landing+" がありません。資格情報が log-archive のアカウントのものか、env/log-archive の config_source_envs が空でないかを確かめてください")
	}

	if err != nil {
		return err
	}

	if !replicatesToVault(rules, v) {
		return xerrors.Wrap(errPrecondition, "受けの Bucket "+v.landing+" に、保管庫へ送る Enabled の複製のルール "+auditReplicationRule+" がただ1つ在る形ではありません。apply の状態を確かめてください")
	}

	role := v.batchRoleARN[strings.LastIndex(v.batchRoleARN, "/")+1:]

	found, err := c.readOptional("NoSuchEntity", &struct{}{}, "iam", "get-role", "--role-name", role)
	if err != nil {
		return err
	}

	if !found {
		return xerrors.Wrap(errPrecondition, "Batch Replication の role "+role+" がありません")
	}

	fmt.Fprintf(t.out, "受けの Bucket %s の、複製の状態が FAILED の版を保管庫へ運ぶ S3 Batch Replication の job を作ります（role %s、"+
		"manifest は S3 が生成して保存せず、完了の report も保存しません。job は確認を待たずに始まります）\n", v.landing, role)

	if err := t.confirm(o.project); err != nil {
		return err
	}

	id, err := createReplicationJob(o, c, v, la)
	if err != nil {
		return err
	}

	var status string

	if err := reread(o, func() (bool, error) {
		var resp struct {
			Job *struct {
				JobID  string `json:"JobId"`
				Status string `json:"Status"`
			} `json:"Job"`
		}

		if err := c.read(&resp, "s3control", "describe-job", "--account-id", la.account, "--job-id", id); err != nil {
			return false, err
		}

		if resp.Job == nil || resp.Job.JobID != id {
			return false, nil
		}

		status = resp.Job.Status

		return true, nil
	}); err != nil {
		return xerrors.Wrap(err, "作った job "+id+" を読めません")
	}

	fmt.Fprintf(t.out, "✅ job %s を作りました（状態 %s）\n", id, status)

	return nil
}

// createReplicationJob は、create-job を起動して job の ID を返す。ClientRequestToken は起動の時刻から組み、
// 起動ごとに別の job にする。
func createReplicationJob(o options, c *client, v auditVault, la auditCaller) (string, error) {
	generator, err := json.Marshal(map[string]any{"S3JobManifestGenerator": map[string]any{
		"ExpectedBucketOwner":  la.account,
		"SourceBucket":         v.landingARN,
		"EnableManifestOutput": false,
		"Filter": map[string]any{
			"EligibleForReplication":    true,
			"ObjectReplicationStatuses": []string{"FAILED"},
		},
	}})
	if err != nil {
		return "", err
	}

	token := "config-replication-retry-" + o.now().UTC().Format("20060102T150405.000000000Z")

	res, err := c.call("", "s3control", "create-job", "--account-id", la.account, "--no-confirmation-required",
		"--operation", `{"S3ReplicateObject":{}}`, "--report", `{"Enabled":false}`, "--manifest-generator", string(generator),
		"--priority", "10", "--role-arn", v.batchRoleARN, "--client-request-token", token,
		"--description", auditRetryDescription)
	if err != nil {
		return "", err
	}

	var resp struct {
		JobID string `json:"JobId"`
	}

	if err := json.Unmarshal(res.stdout, &resp); err != nil || resp.JobID == "" {
		return "", xerrors.Wrap(errAWSResponse, "s3control create-job: JobId を読めません。job が作られたかは aws s3control list-jobs で確かめてください")
	}

	return resp.JobID, nil
}

// checkConfigReplicationRetry は、log-archive のアカウントの資格情報で、retryConfigReplication が作った job のうち
// 最も新しいもの（list-jobs が返す90日以内）が Complete で、失敗した task が無いことを確かめる。job は完了の report を
// 保存しないので、版ごとの失敗の理由は読めない（audit-evidence/ADR-0106 の保証範囲）。
func checkConfigReplicationRetry(c *client, w io.Writer) error {
	la, err := readCaller(c)
	if err != nil {
		return err
	}

	var resp struct {
		Jobs []struct {
			JobID       string `json:"JobId"`
			Description string `json:"Description"`
			Operation   string `json:"Operation"`
			Status      string `json:"Status"`
			Created     string `json:"CreationTime"`
			Progress    *struct {
				Total     int64 `json:"TotalNumberOfTasks"`
				Succeeded int64 `json:"NumberOfTasksSucceeded"`
				Failed    int64 `json:"NumberOfTasksFailed"`
			} `json:"ProgressSummary"`
		} `json:"Jobs"`
	}

	if err := c.read(&resp, "s3control", "list-jobs", "--account-id", la.account); err != nil {
		return err
	}

	r := newReport(w, "Config の複製に失敗した版を運ぶ job")

	latest := -1

	var latestAt time.Time

	for i, j := range resp.Jobs {
		if j.Description != auditRetryDescription || j.Operation != "S3ReplicateObject" {
			continue
		}

		at, err := time.Parse(time.RFC3339Nano, j.Created)
		if err != nil {
			return xerrors.Wrap(errAWSResponse, "s3control list-jobs: CreationTime を読めません")
		}

		if latest < 0 || at.After(latestAt) {
			latest, latestAt = i, at
		}
	}

	r.check(latest >= 0, "この入口が作った job が90日以内に在る")

	if latest < 0 {
		return r.result()
	}

	j := resp.Jobs[latest]
	if j.Progress == nil {
		return xerrors.Wrap(errAWSResponse, "s3control list-jobs: ProgressSummary がありません")
	}

	fmt.Fprintf(w, "  最新の job %s（作成 %s）: task 全 %d・成功 %d・失敗 %d\n", j.JobID, latestAt.UTC().Format(time.RFC3339), j.Progress.Total, j.Progress.Succeeded, j.Progress.Failed)
	r.check(j.Status == "Complete", "最新の job の状態が Complete（"+j.Status+"）")
	r.check(j.Progress.Failed == 0, fmt.Sprintf("最新の job の失敗した task が無い（%d 件）", j.Progress.Failed))

	return r.result()
}

// auditTrailPrefix は、組織の trail が組織の ID の下に配信する object の key の接頭辞（CloudTrail の組織の trail の
// 配信先の形。Bucket Policy の AWSCloudTrailOrganizationWrite の文の Resource と同じ）。
func auditTrailPrefix(orgID string) string {
	return "AWSLogs/" + orgID + "/"
}

// auditRetentionSlack は、object の保持の期限と、作成の時刻に既定の保持の日数を足した時刻の、許す差。
const auditRetentionSlack = time.Hour

// checkAuditWriter は、log-archive のアカウントの資格情報で、書き手が配信を始めた後の保管庫を確かめる
// （docs/setup/audit-evidence.md「書き手の後の確認」）。配信された object が無ければ NG にする（書き手がまだ配信して
// いないことを確認に通さない）。
func checkAuditWriter(o options, c *client, w io.Writer) error {
	d, err := readAuditDecl(o)
	if err != nil {
		return err
	}

	la, err := readCaller(c)
	if err != nil {
		return err
	}

	var org struct {
		Organization struct {
			ID string `json:"Id"`
		} `json:"Organization"`
	}

	if err := c.read(&org, "organizations", "describe-organization"); err != nil {
		return err
	}

	if !organizationID.MatchString(org.Organization.ID) {
		return xerrors.Wrap(errAWSResponse, "organizations describe-organization: 組織の ID を読めません")
	}

	v := auditNames(o.project, o.region, la)
	r := newReport(w, "log-archive の証跡の保管庫（書き手の後の確認）")

	if err := checkAuditObjectRetention(c, r, v, auditTrailPrefix(org.Organization.ID), d.days); err != nil {
		return err
	}

	// 受けの Bucket は、Config の配信元が在るときだけ在る（audit-evidence/ADR-0106 決定1）。
	if d.configSources > 0 {
		if err := checkConfigReplica(c, r, w, v, d.days); err != nil {
			return err
		}

		if err := checkReplicationAlarmStates(c, r, v); err != nil {
			return err
		}
	}

	if err := checkAuditAlarm(c, r, v, "OK", "書き手の配信の後"); err != nil {
		return err
	}

	return r.result()
}

// checkAuditObjectRetention は、prefix の下の key の辞書順で最初の object を読み、その保持が既定の保持（COMPLIANCE・days
// 日）であることを確かめる。object の key と組織の ID は出力に載せない（aws の失敗の文も、code と操作の名前だけにする）。
func checkAuditObjectRetention(c *client, r *report, v auditVault, prefix string, days int) error {
	var list struct {
		KeyCount *int `json:"KeyCount"`
		Contents []struct {
			Key          string `json:"Key"`
			LastModified string `json:"LastModified"`
		} `json:"Contents"`
	}

	if err := c.read(&list, "s3api", "list-objects-v2", "--bucket", v.bucket, "--prefix", prefix, "--max-keys", "1", "--no-paginate"); err != nil {
		return quietAWS("s3api list-objects-v2", err)
	}

	if list.KeyCount == nil || *list.KeyCount != len(list.Contents) || *list.KeyCount > 1 {
		return xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: KeyCount と Contents を読めません")
	}

	r.check(len(list.Contents) == 1, "組織の trail が配信した object が在る（AWSLogs/<組織の ID>/ の下）")

	if len(list.Contents) == 0 {
		return nil
	}

	obj := list.Contents[0]

	created, err := time.Parse(time.RFC3339Nano, obj.LastModified)
	if err != nil || !strings.HasPrefix(obj.Key, prefix) || obj.Key == prefix {
		return xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: object の key か LastModified を読めません")
	}

	var ret struct {
		Retention *struct {
			Mode  string `json:"Mode"`
			Until string `json:"RetainUntilDate"`
		} `json:"Retention"`
	}

	found, err := c.readOptional("NoSuchObjectLockConfiguration", &ret, "s3api", "get-object-retention", "--bucket", v.bucket, "--key", obj.Key)
	if err != nil {
		return quietAWS("s3api get-object-retention", err)
	}

	if found && ret.Retention == nil {
		return xerrors.Wrap(errAWSResponse, "s3api get-object-retention: Retention がありません")
	}

	r.check(found, "object に保持が付く")

	if !found {
		return nil
	}

	until, err := time.Parse(time.RFC3339Nano, ret.Retention.Until)
	if err != nil {
		return xerrors.Wrap(errAWSResponse, "s3api get-object-retention: RetainUntilDate を読めません")
	}

	want := created.AddDate(0, 0, days)
	r.check(ret.Retention.Mode == auditRetentionMode, "object の保持の mode が "+auditRetentionMode)
	r.check(until.Sub(want).Abs() < auditRetentionSlack, fmt.Sprintf("object の保持の期限が、作成から %d 日（env の root の retention_days）", days))

	return nil
}

// auditLandingPrefix は、受けの Bucket の複製のルールが保管庫へ送る key の接頭辞。
const auditLandingPrefix = "AWSLogs/"

// checkConfigReplica は、受けの Bucket の auditLandingPrefix の下の key の辞書順で最初の object を読み、保管庫の同じ key に
// replica が在り、COMPLIANCE の保持が、受けの Bucket での作成から days 日以上付くことを確かめる。
// 保持の起点は保証しないので（audit-evidence/ADR-0106 の検証方法）、受けの Bucket での作成からの差を確認にせず出す。
// key とアカウント ID は出力に載せない。
func checkConfigReplica(c *client, r *report, w io.Writer, v auditVault, days int) error {
	var list struct {
		KeyCount *int `json:"KeyCount"`
		Contents []struct {
			Key          string `json:"Key"`
			LastModified string `json:"LastModified"`
		} `json:"Contents"`
	}

	if err := c.read(&list, "s3api", "list-objects-v2", "--bucket", v.landing, "--prefix", auditLandingPrefix, "--max-keys", "1", "--no-paginate"); err != nil {
		return quietAWS("s3api list-objects-v2", err)
	}

	if list.KeyCount == nil || *list.KeyCount != len(list.Contents) || *list.KeyCount > 1 {
		return xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: KeyCount と Contents を読めません")
	}

	r.check(len(list.Contents) == 1, "Config が受けの Bucket に配信した object が在る（"+auditLandingPrefix+" の下）")

	if len(list.Contents) == 0 {
		return nil
	}

	obj := list.Contents[0]

	created, err := time.Parse(time.RFC3339Nano, obj.LastModified)
	if err != nil || !strings.HasPrefix(obj.Key, auditLandingPrefix) || obj.Key == auditLandingPrefix {
		return xerrors.Wrap(errAWSResponse, "s3api list-objects-v2: object の key か LastModified を読めません")
	}

	var ret struct {
		Retention *struct {
			Mode  string `json:"Mode"`
			Until string `json:"RetainUntilDate"`
		} `json:"Retention"`
	}

	// replica が無ければ NoSuchKey、在って保持が無ければ NoSuchObjectLockConfiguration で失敗する。
	err = c.read(&ret, "s3api", "get-object-retention", "--bucket", v.bucket, "--key", obj.Key)
	absent := xerrors.Is(err, errAWSFailed) && strings.Contains(err.Error(), "NoSuchKey")
	unlocked := xerrors.Is(err, errAWSFailed) && strings.Contains(err.Error(), "NoSuchObjectLockConfiguration")

	if err != nil && !absent && !unlocked {
		return quietAWS("s3api get-object-retention", err)
	}

	r.check(!absent, "保管庫の同じ key に replica が在る")

	if absent {
		return nil
	}

	found := err == nil
	if found && ret.Retention == nil {
		return xerrors.Wrap(errAWSResponse, "s3api get-object-retention: Retention がありません")
	}

	r.check(found, "保管庫の同じ key の replica に保持が付く")

	if !found {
		return nil
	}

	until, err := time.Parse(time.RFC3339Nano, ret.Retention.Until)
	if err != nil {
		return xerrors.Wrap(errAWSResponse, "s3api get-object-retention: RetainUntilDate を読めません")
	}

	origin := until.AddDate(0, 0, -days).Sub(created)
	r.check(ret.Retention.Mode == auditRetentionMode, "replica の保持の mode が "+auditRetentionMode)
	r.check(origin > -auditRetentionSlack, fmt.Sprintf("replica の保持の期限が、受けの Bucket での作成から %d 日以上（env の root の retention_days）", days))
	fmt.Fprintf(w, "  replica の保持の起点: 受けの Bucket での作成から %s\n", origin.Round(time.Second))

	return nil
}
