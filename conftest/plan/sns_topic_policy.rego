# SNS の Topic Policy が、同じアカウントの AWS のサービスの publish だけを許し、TLS でない publish を拒むこと
# （ADR-0301 決定1・18、modules/sns）。Security の道具は aws_sns_topic_policy の文書の Principal と条件を見ないので、
# Policy が持つ（ADR-0402 決定4）。宣言に依らず、入力のすべての Topic と Topic Policy に掛かる。
package plan.sns_topic_policy

import data.plan.lib

topic_policies contains r if {
	some r in lib.readable
	r.document.type == "aws_sns_topic_policy"
}

# 管理からの除外（forget）と削除は after を持たない。
topics contains c if {
	some c in lib.changes
	c.rc.type == "aws_sns_topic"
	is_object(c.rc.change.after)
}

raw_arn(r) := r.document.change.after.arn if is_string(r.document.change.after.arn)

# 形の崩れた ARN はアカウントを読めず、04 が黙る。00 で落とす。
topic_arn(r) := raw_arn(r) if regex.match(`^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}$`, raw_arn(r))

account_of(arn) := split(arn, ":")[4]

publish_only(s) if lib.lower_all(s.Action) == ["sns:publish"]

deny contains msg if {
	some d in lib.documents
	d.type == "aws_sns_topic_policy"
	not d.change.actions == ["forget"]
	not lib.parsed(d)
	msg := sprintf("[PLAN-SNS-00] %s: %s の %s が plan で決まらないか、JSON の文書として読めません", [d.path, d.address, d.attr])
}

deny contains msg if {
	some r in topic_policies
	arn := raw_arn(r)
	not topic_arn(r)
	msg := sprintf("[PLAN-SNS-00] %s: %s の arn %s が SNS の Topic の ARN の形ではありません", [r.document.path, r.document.address, arn])
}

deny contains msg if {
	some r in topic_policies
	not raw_arn(r)
	msg := sprintf("[PLAN-SNS-00] %s: %s の arn が plan で決まりません。Topic の ARN を tests/policy-input.tftest.hcl の override_resource で与えてください", [r.document.path, r.document.address])
}

# TLS でない publish を、すべての主体について拒む文（Amazon SNS security best practices）。
tls_deny(s, arn) if {
	s.Effect == "Deny"
	any_principal(s.Principal)
	"sns:publish" in lib.lower_all(s.Action)
	lib.as_array(s.Resource) == [arn]
	s.Condition == {"Bool": {"aws:SecureTransport": "false"}}
}

any_principal("*")

any_principal({"AWS": "*"})

deny contains msg if {
	some r in topic_policies
	arn := topic_arn(r)
	count([s | some s in lib.statements(r.body); tls_deny(s, arn)]) == 0
	msg := sprintf("[PLAN-SNS-01] %s: %s が、TLS でない sns:Publish を Principal \"*\" に拒む文（Bool aws:SecureTransport = \"false\"）を持ちません", [r.document.path, r.document.address])
}

allows(body) := [s | some s in lib.statements(body); s.Effect == "Allow"]

service_principal(p) if {
	is_object(p)
	object.keys(p) == {"Service"}
	every v in lib.as_array(p.Service) {
		is_string(v)
		regex.match(`^[a-z0-9-]+\.amazonaws\.com$`, v)
	}
}

deny contains msg if {
	some r in topic_policies
	some s in allows(r.body)
	not service_principal(object.get(s, "Principal", null))
	msg := sprintf("[PLAN-SNS-02] %s: %s の Allow の Principal が、AWS のサービス principal（Service だけの object）ではありません", [r.document.path, r.document.address])
}

deny contains msg if {
	some r in topic_policies
	some s in allows(r.body)
	not publish_only(s)
	msg := sprintf("[PLAN-SNS-03] %s: %s の Allow の Action が sns:Publish だけではありません", [r.document.path, r.document.address])
}

deny contains msg if {
	some r in topic_policies
	arn := topic_arn(r)
	some s in allows(r.body)
	not lib.as_array(object.get(s, "Resource", [])) == [arn]
	msg := sprintf("[PLAN-SNS-03] %s: %s の Allow の Resource が Topic の ARN %s だけではありません", [r.document.path, r.document.address, arn])
}

# 条件は、Topic のアカウントの固定値の aws:SourceAccount だけ（Security Hub SNS.4 が非公開とみなす形）。
own_account_only(s, arn) if {
	is_object(s.Condition)
	is_object(s.Condition.StringEquals)
	object.keys(s.Condition) == {"StringEquals"}
	object.keys(s.Condition.StringEquals) == {"aws:SourceAccount"}
	lib.as_array(s.Condition.StringEquals["aws:SourceAccount"]) == [account_of(arn)]
}

deny contains msg if {
	some r in topic_policies
	arn := topic_arn(r)
	some s in allows(r.body)
	not own_account_only(s, arn)
	msg := sprintf("[PLAN-SNS-04] %s: %s の Allow の Condition が、Topic のアカウント %s の StringEquals aws:SourceAccount だけではありません", [r.document.path, r.document.address, account_of(arn)])
}

policies_on(arn) := {r.document.address | some r in topic_policies; topic_arn(r) == arn}

deny contains msg if {
	some c in topics
	arn := c.rc.change.after.arn
	is_string(arn)
	count(policies_on(arn)) != 1
	msg := sprintf("[PLAN-SNS-05] %s: Topic %s を指す Topic Policy が %d 件です（1件を期待）", [c.path, c.rc.address, count(policies_on(arn))])
}

deny contains msg if {
	some c in topics
	not is_string(object.get(c.rc.change.after, "arn", null))
	msg := sprintf("[PLAN-SNS-05] %s: Topic %s の arn が plan で決まらないので、Topic Policy が1つであるかを確かめられません", [c.path, c.rc.address])
}

topic_arns := {c.rc.change.after.arn | some c in topics; is_string(c.rc.change.after.arn)}

deny contains msg if {
	some r in topic_policies
	arn := topic_arn(r)
	not arn in topic_arns
	msg := sprintf("[PLAN-SNS-05] %s: %s が、入力に無い Topic %s を指します", [r.document.path, r.document.address, arn])
}

# CloudWatch の Allow を持つ Topic Policy は、名前が Topic の project の接頭辞で始まらない alarm からの publish を拒む Deny を
# ちょうど1つ持つ（modules/sns、#956）。Allow は固定値のまま（SNS.4）、名前の限定は Deny が持つ。ARN の partition・リージョン・
# アカウントは Topic と同じにする。
cloudwatch_allowed(body) if {
	some s in allows(body)
	"cloudwatch.amazonaws.com" in lib.as_array(object.get(object.get(s, "Principal", {}), "Service", []))
}

alarm_arn_head(arn) := sprintf("arn:%s:cloudwatch:%s:%s:alarm:", [split(arn, ":")[1], split(arn, ":")[3], account_of(arn)])

# Topic の名前の先頭の要素（`<project>-<env>-<purpose>` の project。project は - を含まない）に - を続けたもの。
topic_prefix(arn) := sprintf("%s-", [split(split(arn, ":")[5], "-")[0]])

alarm_deny(s, arn) if {
	s.Effect == "Deny"
	s.Principal == {"Service": "cloudwatch.amazonaws.com"}
	publish_only(s)
	lib.as_array(s.Resource) == [arn]
	object.keys(s.Condition) == {"ArnNotLike"}
	object.keys(s.Condition.ArnNotLike) == {"aws:SourceArn"}
	v := s.Condition.ArnNotLike["aws:SourceArn"]
	is_string(v)
	head := alarm_arn_head(arn)
	startswith(v, head)
	substring(v, count(head), -1) == sprintf("%s*", [topic_prefix(arn)])
}

# CloudWatch の主体に掛かる Deny（TLS の Deny を除く）。正しい形の1つのほかに別の Deny が在ると、それが正しい通知まで拒みうる。
cloudwatch_denies(body) := [s |
	some s in lib.statements(body)
	s.Effect == "Deny"
	reaches_cloudwatch(object.get(s, "Principal", null))
	some a in lib.lower_all(object.get(s, "Action", []))
	lib.iam_match(a, "sns:publish")
	not tls_deny_any(s)
]

reaches_cloudwatch(p) if any_principal(p)

reaches_cloudwatch(p) if "cloudwatch.amazonaws.com" in lib.as_array(object.get(p, "Service", []))

# TLS の Deny は、付け先の ARN を問わずに形だけで除く（PLAN-SNS-01 が付け先を見る）。
tls_deny_any(s) if {
	any_principal(s.Principal)
	s.Condition == {"Bool": {"aws:SecureTransport": "false"}}
}

deny contains msg if {
	some r in topic_policies
	arn := topic_arn(r)
	cloudwatch_allowed(r.body)
	count([s | some s in lib.statements(r.body); alarm_deny(s, arn)]) == 0
	msg := sprintf("[PLAN-SNS-06] %s: %s が CloudWatch の publish を許すのに、名前が Topic の project の接頭辞で始まらない alarm を拒む Deny（ArnNotLike aws:SourceArn = %s%s*）を持ちません", [r.document.path, r.document.address, alarm_arn_head(arn), topic_prefix(arn)])
}

deny contains msg if {
	some r in topic_policies
	arn := topic_arn(r)
	denies := cloudwatch_denies(r.body)
	some s in denies
	not alarm_deny(s, arn)
	msg := sprintf("[PLAN-SNS-06] %s: %s が、CloudWatch の主体に、名前の接頭辞で限る1文のほかの Deny を持ちます（%v）", [r.document.path, r.document.address, object.get(s, "Sid", "Sid なし")])
}

deny contains msg if {
	some r in topic_policies
	arn := topic_arn(r)
	count([s | some s in cloudwatch_denies(r.body); alarm_deny(s, arn)]) > 1
	msg := sprintf("[PLAN-SNS-06] %s: %s が、CloudWatch の主体の名前の接頭辞の Deny を2つ以上持ちます", [r.document.path, r.document.address])
}

# alarm の action が指す Topic の、CloudWatch の Deny の接頭辞（metric_alarm_actions の PLAN-ALARM-02 が読む）。付け先の ARN が
# 決まらない作成の plan では、文書の文の Resource で Topic を見分ける。CloudWatch の主体の Deny が名前の接頭辞の1文だけの
# ときに限る。
alarm_prefix_of(arn) := p if {
	some r in topic_policies
	policy_for(r, arn)
	denies := cloudwatch_denies(r.body)
	count(denies) == 1
	alarm_deny(denies[0], arn)
	p := topic_prefix(arn)
}

policy_for(r, arn) if topic_arn(r) == arn

# 付け先の arn が決まらないときは、同じ module の中の、名前が ARN の末尾と同じ Topic に付く Policy とみなす
# （modules/sns と us-east-1 の Topic は、Topic と Topic Policy を同じ module に1つずつ持つ）。
policy_for(r, arn) if {
	not raw_arn(r)
	some c in lib.changes
	c.rc.type == "aws_sns_topic"
	module_of(c.rc.address) == module_of(r.document.address)
	object.get(object.get(c.rc.change, "after", {}), "name", null) == split(arn, ":")[5]
}

module_of(address) := regex.replace(address, `\.?aws_sns_topic(_policy)?\.[^.]+$`, "")

