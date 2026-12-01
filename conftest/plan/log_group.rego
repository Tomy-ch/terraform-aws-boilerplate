# CloudWatch Logs の Log Group の保持の明示（docs/v1.0-plan/scope.md 第9.3節）と、Log Group に付ける resource policy を
# 配送するサービスと同じアカウントの送り手に限ること（ADR-0301 決定1・18・20）を、型で全件を見る。
# 保持の 0 を見る Security の道具が無いので Policy が持つ（ADR-0402 決定4。道具ごとの内訳は conftest/plan/README.md）。
package plan.log_group

import data.plan.lib

decl := object.get(data.policy_plan, "log_group", {})

declared(key) := [a | some a in object.get(decl, key, []); is_string(a); a != ""]

well_formed(key) if {
	is_array(object.get(decl, key, null))
	count(decl[key]) > 0
	count(declared(key)) == count(decl[key])
}

deny contains msg if {
	some key in ["log_groups", "resource_policies"]
	not well_formed(key)
	msg := sprintf("[PLAN-LOGS-00] 宣言 log_group.%s が、空でない文字列の空でない配列ではありません", [key])
}

# lib.changes は forget を除かないので使わない。削除と管理からの除外だけの変更は、変更後の resource を持たない。
kept(type) := {{"path": f.path, "rc": rc} |
	some f in input
	some rc in f.contents.resource_changes
	object.get(rc, "mode", "managed") == "managed"
	rc.type == type
	some a in rc.change.actions
	not a in {"delete", "forget"}
}

log_groups := kept("aws_cloudwatch_log_group")

after(c) := c.rc.change.after if is_object(c.rc.change.after)

after(c) := {} if not is_object(c.rc.change.after)

unknown(c, attr) if lib.unknown_value(object.get(object.get(c.rc.change, "after_unknown", {}), attr, false))

# resource_arn を持つ policy はその Log Group だけに付く。policy_name だけの policy はアカウント単位で、使う usecase の
# Policy が見る（dns-zone の query log は PLAN-DNS-02）。
scoped_policies contains c if {
	some c in kept("aws_cloudwatch_log_resource_policy")
	unknown(c, "resource_arn")
}

scoped_policies contains c if {
	some c in kept("aws_cloudwatch_log_resource_policy")
	is_string(object.get(after(c), "resource_arn", null))
}

present(addresses, address) if {
	some c in addresses
	lib.strip_index(c.rc.address) == address
}

deny contains msg if {
	some address in declared("log_groups")
	not present(log_groups, address)
	msg := sprintf("[PLAN-LOGS-00] 宣言した Log Group %s が入力にありません", [address])
}

deny contains msg if {
	some address in declared("resource_policies")
	not present(scoped_policies, address)
	msg := sprintf("[PLAN-LOGS-00] 宣言した resource_arn を持つ resource policy %s が入力にありません", [address])
}

retention(c) := object.get(after(c), "retention_in_days", null)

deny contains msg if {
	some c in log_groups
	not unknown(c, "retention_in_days")
	not retained(retention(c))
	msg := sprintf("[PLAN-LOGS-01] %s: %s の retention_in_days が %v です。1 以上の日数を書いてください（0 は無期限）", [c.path, c.rc.address, retention(c)])
}

retained(n) if {
	is_number(n)
	n > 0
}

deny contains msg if {
	some c in log_groups
	unknown(c, "retention_in_days")
	msg := sprintf("[PLAN-LOGS-04] %s: %s の retention_in_days が plan で決まりません", [c.path, c.rc.address])
}

deny contains msg if {
	some c in scoped_policies
	unknown(c, "resource_arn")
	msg := sprintf("[PLAN-LOGS-04] %s: %s の resource_arn が plan で決まりません", [c.path, c.rc.address])
}

# arn:<partition>:logs:<region>:<account>:log-group:<name>（末尾の :* は付けても付けなくてもよい）
log_group_arn(c) := arn if {
	raw := object.get(after(c), "resource_arn", null)
	is_string(raw)
	arn := trim_suffix(raw, ":*")
	parts := split(arn, ":")
	count(parts) == 7
	parts[0] == "arn"
	parts[2] == "logs"
	parts[5] == "log-group"
	parts[6] != ""
	lib.fixed_value(arn)
}

arn_part(arn, i) := split(arn, ":")[i]

# plan.input と別に掛けても、文を読めない policy を 02・03 が 0 文として通さない。
readable_policy(c) if {
	some d in lib.readable
	d.document.address == c.rc.address
	d.document.path == c.path
	is_object(d.body)
	"Statement" in object.keys(d.body)
	every s in lib.statements(d.body) { well_formed_statement(s) }
}

well_formed_statement(s) if {
	is_object(s)
	s.Effect in {"Allow", "Deny"}
	some k in {"Action", "NotAction"}
	k in object.keys(s)
}

deny contains msg if {
	some c in scoped_policies
	not unknown(c, "resource_arn")
	not readable_policy(c)
	msg := sprintf("[PLAN-LOGS-04] %s: %s の policy_document が plan で決まらないか、JSON として読めません", [c.path, c.rc.address])
}

allows contains {"c": c, "s": s} if {
	some c in scoped_policies
	not unknown(c, "resource_arn")
	some d in lib.readable
	d.document.address == c.rc.address
	d.document.path == c.path
	some s in lib.statements(d.body)
	s.Effect == "Allow"
}

where(a) := sprintf("%s: %s の文 %v", [a.c.path, a.c.rc.address, object.get(a.s, "Sid", "(Sid なし)")])

deny contains msg if {
	some c in scoped_policies
	not unknown(c, "resource_arn")
	not log_group_arn(c)
	msg := sprintf("[PLAN-LOGS-02] %s: %s の resource_arn %v が Log Group の ARN ではありません", [c.path, c.rc.address, object.get(after(c), "resource_arn", null)])
}

services(s) := [v | some v in lib.as_array(object.get(object.get(s, "Principal", {}), "Service", []))] if is_object(object.get(s, "Principal", null))

service_principal(s) if {
	p := object.get(s, "Principal", null)
	is_object(p)
	object.keys(p) == {"Service"}
	count(services(s)) > 0
	every v in services(s) {
		is_string(v)
		endswith(v, ".amazonaws.com")
		not lib.iam_wildcard(v)
	}
}

deny contains msg if {
	some a in allows
	not service_principal(a.s)
	msg := sprintf("[PLAN-LOGS-02] %s の Principal が AWS のサービスだけではありません", [where(a)])
}

allowed_operators := {"aws:sourceaccount": {"stringequals"}, "aws:sourcearn": {"arnlike", "arnequals"}}

deny contains msg if {
	some a in allows
	some op, kv in object.get(a.s, "Condition", {})
	some k, _ in kv
	not lower(op) in object.get(allowed_operators, lower(k), set())
	msg := sprintf("[PLAN-LOGS-02] %s の Condition が %s の %s を持ちます。aws:SourceAccount は StringEquals、aws:SourceArn は ArnLike か ArnEquals だけで限ってください", [where(a), op, k])
}

condition_values(s, key) := [v |
	some op, kv in object.get(s, "Condition", {})
	some k, vs in kv
	lower(k) == key
	some v in lib.as_array(vs)
]

deny contains msg if {
	some a in allows
	arn := log_group_arn(a.c)
	values := condition_values(a.s, "aws:sourceaccount")
	not same_account(values, arn_part(arn, 4))
	msg := sprintf("[PLAN-LOGS-02] %s の aws:SourceAccount %v が、Log Group のアカウント %s だけではありません", [where(a), values, arn_part(arn, 4)])
}

same_account(values, account) if {
	count(values) > 0
	every v in values { v == account }
}

deny contains msg if {
	some a in allows
	count(condition_values(a.s, "aws:sourcearn")) == 0
	msg := sprintf("[PLAN-LOGS-02] %s が aws:SourceArn で送り手を限っていません", [where(a)])
}

deny contains msg if {
	some a in allows
	arn := log_group_arn(a.c)
	some v in condition_values(a.s, "aws:sourcearn")
	not source_arn_ok(a.s, v, arn)
	msg := sprintf("[PLAN-LOGS-02] %s の aws:SourceArn %v が、Log Group と同じ partition・region・アカウントの1つの送り手を指していません", [where(a), v])
}

source_arn_ok(s, v, arn) if {
	lib.fixed_value(v)
	parts := split(v, ":")
	count(parts) >= 6
	parts[0] == "arn"
	parts[1] == arn_part(arn, 1)
	parts[3] == arn_part(arn, 3)
	parts[4] == arn_part(arn, 4)
	delivery_source_ok(s, parts)
}

delivery_source_ok(s, _) if not "delivery.logs.amazonaws.com" in services(s)

delivery_source_ok(s, parts) if {
	"delivery.logs.amazonaws.com" in services(s)
	parts[2] == "logs"
	parts[5] == "delivery-source"
	count(parts) == 7
	parts[6] != ""
}

write_actions := {"logs:createlogstream", "logs:putlogevents"}

deny contains msg if {
	some a in allows
	some action in lib.lower_all(object.get(a.s, "Action", []))
	not action in write_actions
	msg := sprintf("[PLAN-LOGS-03] %s が Action %q を許可しています。logs:CreateLogStream と logs:PutLogEvents だけにしてください", [where(a), action])
}

deny contains msg if {
	some a in allows
	some k in {"NotAction", "NotResource", "NotPrincipal"}
	k in object.keys(a.s)
	msg := sprintf("[PLAN-LOGS-03] %s が %s を持ちます", [where(a), k])
}

deny contains msg if {
	some a in allows
	arn := log_group_arn(a.c)
	resources := lib.as_array(object.get(a.s, "Resource", []))
	not only_streams(resources, arn)
	msg := sprintf("[PLAN-LOGS-03] %s の Resource %v が、%s:log-stream:* だけではありません", [where(a), resources, arn])
}

only_streams(resources, arn) if {
	count(resources) > 0
	every r in resources { r == concat("", [arn, ":log-stream:*"]) }
}
