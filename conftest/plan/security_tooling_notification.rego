# GuardDuty の finding の通知の rule・target・dead-letter queue・alarm の不変条件（security-tooling/ADR-0103 決定1-5・8）。
# 期待の partition・リージョン・アカウントと project は、通知の module の外の値（CloudTrail が引き受ける role の inline policy の
# Resource と、Log Group の名前。security_tooling.rego）から取る。通知の module が組んだ値を、同じ module の値と比べない。
# alarm の3つの action が1件ずつで同じ Topic であることは、plan.metric_alarm_actions（PLAN-ALARM-01）も見る。
package plan.security_tooling_notification

import data.plan.lib
import data.plan.security_tooling as st

decl := object.get(object.get(data.policy_plan, "security_tooling", {}), "notification", null)

single_keys := ["rule", "target", "queue", "queue_policy", "key_alias"]

alarm_kinds := ["failed", "dlq-sent", "dlq-failed", "success-rate"]

nonempty_string(v) if {
	is_string(v)
	v != ""
}

deny contains msg if {
	not is_object(decl)
	msg := "[PLAN-SECTOOL-08] 宣言 security_tooling.notification が無いか、オブジェクトではありません"
}

deny contains msg if {
	is_object(decl)
	some k in single_keys
	not nonempty_string(object.get(decl, k, null))
	msg := sprintf("[PLAN-SECTOOL-08] 宣言 security_tooling.notification.%s が無いか、空でない文字列ではありません", [k])
}

deny contains msg if {
	is_object(decl)
	not nonempty_string(object.get(decl, "module", null))
	msg := "[PLAN-SECTOOL-08] 宣言 security_tooling.notification.module が無いか、空でない文字列ではありません"
}

deny contains msg if {
	is_object(decl)
	not is_object(object.get(decl, "alarms", null))
	msg := "[PLAN-SECTOOL-08] 宣言 security_tooling.notification.alarms が無いか、オブジェクトではありません"
}

deny contains msg if {
	is_object(decl)
	alarms := object.get(decl, "alarms", null)
	is_object(alarms)
	not object.keys(alarms) == {k | some k in alarm_kinds}
	msg := sprintf("[PLAN-SECTOOL-08] 宣言 security_tooling.notification.alarms の種類が、%v ではありません", [alarm_kinds])
}

deny contains msg if {
	is_object(decl)
	alarms := object.get(decl, "alarms", null)
	is_object(alarms)
	some kind, v in alarms
	not nonempty_string(v)
	msg := sprintf("[PLAN-SECTOOL-08] 宣言 security_tooling.notification.alarms.%s が、空でない文字列ではありません", [kind])
}

declared contains [k, decl[k]] if {
	is_object(decl)
	some k in single_keys
	nonempty_string(object.get(decl, k, null))
}

declared contains [sprintf("alarms.%s", [kind]), v] if {
	is_object(decl)
	some kind, v in object.get(decl, "alarms", {})
	nonempty_string(v)
}

# 2つの鍵が同じ address を指すと、1つの resource で2つを見たことになる。
deny contains msg if {
	some addr in {d[1] | some d in declared}
	dup := sort([d[0] | some d in declared; d[1] == addr])
	count(dup) > 1
	msg := sprintf("[PLAN-SECTOOL-08] 宣言 security_tooling.notification の %v が、同じ address %s を指しています", [dup, addr])
}

change_of(address) := c.rc.change if {
	some c in lib.changes
	c.rc.address == address
	is_object(c.rc.change.after)
}

after_of(address) := change_of(address).after

unknown(address, attr) if lib.unknown_value(object.get(object.get(change_of(address), "after_unknown", {}), attr, false))

deny contains msg if {
	some d in declared
	not after_of(d[1])
	msg := sprintf("[PLAN-SECTOOL-08] 宣言した %s の %s が入力にありません", [d[0], d[1]])
}

# 期待の値の基準。role の inline policy の Resource は arn:<partition>:logs:<region>:<account>:log-group:<name>:log-stream:* の形。
bases := {[p[1], p[3], p[4]] |
	some s in lib.statements(st.role_policy)
	some r in lib.as_array(s.Resource)
	is_string(r)
	p := split(r, ":")
	count(p) >= 6
	p[2] == "logs"
	regex.match(`^aws[a-z-]*$`, p[1])
	regex.match(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`, p[3])
	regex.match(`^[0-9]{12}$`, p[4])
}

base := b if {
	count(bases) == 1
	some b in bases
}

log_group_suffix := "-security-sec-cloudtrail-logs"

project := trim_suffix(st.log_group_name, log_group_suffix) if {
	endswith(st.log_group_name, log_group_suffix)
	st.log_group_name != log_group_suffix
}

deny contains msg if {
	is_object(decl)
	not base
	msg := sprintf("[PLAN-SECTOOL-08] 期待の partition・リージョン・アカウントを、%s の Resource から1つに決められません", [object.get(st.decl, "role_policy", "（宣言なし）")])
}

deny contains msg if {
	is_object(decl)
	not project
	msg := sprintf("[PLAN-SECTOOL-08] 期待の project を、%s の名前から決められません", [object.get(st.decl, "log_group", "（宣言なし）")])
}

name := sprintf("%s-security-sec-guardduty", [project])

queue_name := sprintf("%s-dlq", [name])

alias_name := sprintf("alias/%s", [queue_name])

arn(service, resource) := sprintf("arn:%s:%s:%s:%s:%s", [base[0], service, base[1], base[2], resource])

topic_arn := arn("sns", sprintf("%s-security-ops-notification", [project]))

rule_arn := arn("events", sprintf("rule/%s", [name]))

queue_arn := arn("sqs", queue_name)

queue_url := sprintf("https://sqs.%s.amazonaws.com/%s/%s", [base[1], base[2], queue_name])

# 値が plan で決まらないことは、期待と違うことと別に知らせる。
checked := {
	"rule": ["name", "event_bus_name", "event_pattern", "state", "schedule_expression", "role_arn"],
	"target": ["rule", "arn", "event_bus_name", "role_arn", "input", "input_path", "input_transformer", "dead_letter_config", "retry_policy"],
	"queue": ["name", "fifo_queue", "message_retention_seconds", "visibility_timeout_seconds", "kms_master_key_id", "kms_data_key_reuse_period_seconds"],
	"queue_policy": ["policy"],
	"key_alias": ["name"],
}

alarm_checked := ["alarm_name", "namespace", "metric_name", "dimensions", "statistic", "extended_statistic", "unit", "period", "evaluation_periods", "datapoints_to_alarm", "threshold", "comparison_operator", "treat_missing_data", "actions_enabled", "metric_query", "alarm_actions", "ok_actions", "insufficient_data_actions"]

deny contains msg if {
	some k, attrs in checked
	some attr in attrs
	unknown(decl[k], attr)
	msg := sprintf("[PLAN-SECTOOL-08] %s の %s が plan で決まりません", [decl[k], attr])
}

deny contains msg if {
	some _, addr in object.get(decl, "alarms", {})
	some attr in alarm_checked
	unknown(addr, attr)
	msg := sprintf("[PLAN-SECTOOL-08] %s の %s が plan で決まりません", [addr, attr])
}

# 書かない欄は、plan の種類で形が違う。mock の plan は null、実の Provider の作成の plan は、metric_query の要素の文字列の欄を
# 空の文字列で出す。在る資源の plan（state から読み戻した値）は、文字列の欄を空の文字列、alarm の period を 0、dimensions を
# 空の map で出す。どれも「書いていない」として比べる。空の文字列は ARN・式・名前にならず、0 は CloudWatch の周期にならず、
# 空の map は dimension を1つも持たない。読み替えるのは、下で名指した欄だけである。
unset(v) := null if v == ""

unset(v) := v if v != ""

unset_number(v) := null if v == 0

unset_number(v) := v if v != 0

unset_map(v) := null if v == {}

unset_map(v) := v if v != {}

# rule（決定1）。event_bus_name を書かない rule は default の event bus に置かれる。
default_bus(a) if object.get(a, "event_bus_name", null) == null

default_bus(a) if a.event_bus_name == "default"

event_pattern := {"source": ["aws.guardduty"], "detail-type": ["GuardDuty Finding"]}

pattern_ok(a) if {
	is_string(object.get(a, "event_pattern", null))
	json.is_valid(a.event_pattern)
	json.unmarshal(a.event_pattern) == event_pattern
}

deny contains msg if {
	a := after_of(decl.rule)
	not object.get(a, "name", null) == name
	msg := sprintf("[PLAN-SECTOOL-09] %s の name %v が、%s ではありません", [decl.rule, object.get(a, "name", null), name])
}

deny contains msg if {
	a := after_of(decl.rule)
	not default_bus(a)
	msg := sprintf("[PLAN-SECTOOL-09] %s が、default の event bus に置かれていません", [decl.rule])
}

deny contains msg if {
	a := after_of(decl.rule)
	not object.get(a, "state", null) == "ENABLED"
	msg := sprintf("[PLAN-SECTOOL-09] %s の state が ENABLED ではありません", [decl.rule])
}

deny contains msg if {
	a := after_of(decl.rule)
	some attr in ["schedule_expression", "role_arn"]
	not unset(object.get(a, attr, null)) == null
	msg := sprintf("[PLAN-SECTOOL-09] %s が %s を持っています", [decl.rule, attr])
}

deny contains msg if {
	a := after_of(decl.rule)
	not pattern_ok(a)
	msg := sprintf("[PLAN-SECTOOL-09] %s の event_pattern が、GuardDuty の finding のすべて（source と detail-type だけ）ではありません", [decl.rule])
}

# target（決定2）。
deny contains msg if {
	a := after_of(decl.target)
	not object.get(a, "rule", null) == name
	msg := sprintf("[PLAN-SECTOOL-10] %s が、rule %s の target ではありません", [decl.target, name])
}

deny contains msg if {
	a := after_of(decl.target)
	not default_bus(a)
	msg := sprintf("[PLAN-SECTOOL-10] %s が、default の event bus の rule の target ではありません", [decl.target])
}

deny contains msg if {
	a := after_of(decl.target)
	not object.get(a, "arn", null) == topic_arn
	msg := sprintf("[PLAN-SECTOOL-10] %s の arn %v が、Topic %s ではありません", [decl.target, object.get(a, "arn", null), topic_arn])
}

deny contains msg if {
	a := after_of(decl.target)
	some attr in ["role_arn", "input", "input_path"]
	not unset(object.get(a, attr, null)) == null
	msg := sprintf("[PLAN-SECTOOL-10] %s が %s を持っています", [decl.target, attr])
}

deny contains msg if {
	a := after_of(decl.target)
	not object.get(a, "input_transformer", []) == []
	msg := sprintf("[PLAN-SECTOOL-10] %s が input_transformer を持っています", [decl.target])
}

deny contains msg if {
	a := after_of(decl.target)
	not object.get(a, "dead_letter_config", null) == [{"arn": queue_arn}]
	msg := sprintf("[PLAN-SECTOOL-10] %s の dead-letter queue が、%s の1つではありません", [decl.target, queue_arn])
}

deny contains msg if {
	a := after_of(decl.target)
	not object.get(a, "retry_policy", null) == [{"maximum_event_age_in_seconds": 86400, "maximum_retry_attempts": 185}]
	msg := sprintf("[PLAN-SECTOOL-10] %s の再試行が、86400 秒・185 回の明示ではありません", [decl.target])
}

# rule の target は宣言した1つだけにする。別の target は、別の宛先へ finding を運ぶ。rule の名前が plan で決まらない target は、
# この rule に付きうるので同じに扱う。
may_be_on_rule(c) if {
	object.get(c.rc.change.after, "rule", null) == name
	not other_bus(c)
}

may_be_on_rule(c) if lib.unknown_value(object.get(object.get(c.rc.change, "after_unknown", {}), "rule", false))

# event bus が plan で決まらない target は、default の event bus に付きうる。
other_bus(c) if {
	bus := object.get(c.rc.change.after, "event_bus_name", null)
	is_string(bus)
	bus != "default"
}

deny contains msg if {
	is_object(decl)
	some c in lib.changes
	c.rc.type == "aws_cloudwatch_event_target"
	is_object(c.rc.change.after)
	may_be_on_rule(c)
	not c.rc.address == object.get(decl, "target", null)
	msg := sprintf("[PLAN-SECTOOL-10] rule %s の target %s が、宣言 security_tooling.notification.target ではありません", [name, c.rc.address])
}

# dead-letter queue と、その鍵（決定3・4）。
queue_values := {
	"name": queue_name,
	"fifo_queue": false,
	"message_retention_seconds": 1209600,
	"visibility_timeout_seconds": 30,
	"kms_master_key_id": alias_name,
	"kms_data_key_reuse_period_seconds": 300,
}

deny contains msg if {
	a := after_of(decl.queue)
	some attr, want in queue_values
	not object.get(a, attr, null) == want
	msg := sprintf("[PLAN-SECTOOL-11] %s の %s %v が、%v ではありません", [decl.queue, attr, object.get(a, attr, null), want])
}

deny contains msg if {
	a := after_of(decl.key_alias)
	not object.get(a, "name", null) == alias_name
	msg := sprintf("[PLAN-SECTOOL-11] %s の name %v が、%s ではありません", [decl.key_alias, object.get(a, "name", null), alias_name])
}

queue_policy := json.unmarshal(after_of(decl.queue_policy).policy) if {
	is_string(object.get(after_of(decl.queue_policy), "policy", null))
	json.is_valid(after_of(decl.queue_policy).policy)
}

deny contains msg if {
	after_of(decl.queue_policy)
	not queue_policy
	msg := sprintf("[PLAN-SECTOOL-11] %s の policy が plan で決まらないか、JSON として読めません", [decl.queue_policy])
}

sender_statement := {
	"Effect": "Allow",
	"Principal": {"Service": "events.amazonaws.com"},
	"Action": "sqs:SendMessage",
	"Resource": queue_arn,
	"Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
}

transport_statement := {
	"Effect": "Deny",
	"Principal": "*",
	"Action": "sqs:*",
	"Resource": queue_arn,
	"Condition": {"Bool": {"aws:SecureTransport": "false"}},
}

unsid(s) := object.remove(s, ["Sid"])

# 文の形を見る規則は、Statement の配列を前提にする。
deny contains msg if {
	is_object(queue_policy)
	not is_array(object.get(queue_policy, "Statement", null))
	msg := sprintf("[PLAN-SECTOOL-11] %s の policy が、Statement の配列を持ちません", [decl.queue_policy])
}

deny contains msg if {
	json.is_valid(after_of(decl.queue_policy).policy)
	not is_object(queue_policy)
	msg := sprintf("[PLAN-SECTOOL-11] %s の policy が、オブジェクトではありません", [decl.queue_policy])
}

queue_statements := queue_policy.Statement if {
	is_object(queue_policy)
	is_array(object.get(queue_policy, "Statement", null))
}

deny contains msg if {
	stmts := queue_statements
	not [unsid(s) | some s in stmts; is_object(s); object.get(s, "Effect", null) == "Allow"] == [sender_statement]
	msg := sprintf("[PLAN-SECTOOL-11] %s の Allow が、rule %s を要求元とする EventBridge の sqs:SendMessage の1つではありません", [decl.queue_policy, rule_arn])
}

deny contains msg if {
	stmts := queue_statements
	not [unsid(s) | some s in stmts; is_object(s); object.get(s, "Effect", null) != "Allow"] == [transport_statement]
	msg := sprintf("[PLAN-SECTOOL-11] %s の Allow のほかの文が、TLS でない要求の Deny の1つではありません", [decl.queue_policy])
}

deny contains msg if {
	stmts := queue_statements
	some s in stmts
	not is_object(s)
	msg := sprintf("[PLAN-SECTOOL-11] %s の文が、オブジェクトではありません", [decl.queue_policy])
}

# dead-letter queue の鍵の Key Policy（決定4）。文の形は plan.kms_key_policy が reference の plan で見るが、security の workload の
# 実 plan には掛からない。root が読み手の名前を渡し忘れると、読み手の文が消える。ここでは、宣言した読み手の文が1つ在ることと、
# EventBridge の要求元の文が、この rule と queue の ARN だけを名指すことを、実 plan でも見る。
st_decl := object.get(data.policy_plan, "security_tooling", {})

key_policy_address := v if {
	v := object.get(st_decl, "dlq_key_policy", null)
	nonempty_string(v)
}

reader_name := v if {
	v := object.get(st_decl, "dlq_reader_permission_set", null)
	is_string(v)
	regex.match(`^[A-Za-z0-9+=,.@_-]{1,32}$`, v)
}

deny contains msg if {
	is_object(decl)
	not key_policy_address
	msg := "[PLAN-SECTOOL-14] 宣言 security_tooling.dlq_key_policy が無いか、空でない文字列ではありません"
}

deny contains msg if {
	is_object(decl)
	not reader_name
	msg := "[PLAN-SECTOOL-14] 宣言 security_tooling.dlq_reader_permission_set が無いか、permission set の名前ではありません"
}

deny contains msg if {
	not after_of(key_policy_address)
	msg := sprintf("[PLAN-SECTOOL-14] 宣言した dlq_key_policy の %s が入力にありません", [key_policy_address])
}

key_statements := body.Statement if {
	raw := object.get(after_of(key_policy_address), "policy", null)
	is_string(raw)
	json.is_valid(raw)
	body := json.unmarshal(raw)
	is_object(body)
	is_array(object.get(body, "Statement", null))
}

deny contains msg if {
	after_of(key_policy_address)
	not key_statements
	msg := sprintf("[PLAN-SECTOOL-14] %s の policy が plan で決まらないか、Statement の配列を持つ JSON として読めません", [key_policy_address])
}

# us-east-1 の IAM Identity Center の role は、path にリージョンを持たない（modules/kms）。
reader_role_path := "aws-reserved/sso.amazonaws.com" if base[1] == "us-east-1"

reader_role_path := sprintf("aws-reserved/sso.amazonaws.com/%s", [base[1]]) if base[1] != "us-east-1"

key_reader_statement := {
	"Effect": "Allow",
	"Principal": {"AWS": "*"},
	"Action": "kms:Decrypt",
	"Resource": "*",
	"Condition": {
		"StringEquals": {"kms:CallerAccount": base[2], "kms:ViaService": sprintf("sqs.%s.amazonaws.com", [base[1]])},
		"ArnLike": {"aws:PrincipalArn": sprintf("arn:%s:iam::%s:role/%s/AWSReservedSSO_%s_*", [base[0], base[2], reader_role_path, reader_name])},
	},
}

key_sender_statement(condition) := {
	"Effect": "Allow",
	"Principal": {"Service": "events.amazonaws.com"},
	"Action": ["kms:Decrypt", "kms:GenerateDataKey"],
	"Resource": "*",
	"Condition": condition,
}

key_user_statements := {
	key_reader_statement,
	key_sender_statement({"StringEquals": {"aws:SourceAccount": base[2]}}),
	key_sender_statement({"ArnEquals": {"aws:SourceArn": sort([rule_arn, queue_arn])}}),
}

account_root := sprintf("arn:%s:iam::%s:root", [base[0], base[2]])

delegation(s) if {
	is_object(s)
	object.get(s, "Principal", null) == {"AWS": account_root}
}

# アカウントへの委任のほかの文は、読み手の文と、EventBridge の2つの文の3つだけにする。
deny contains msg if {
	key_statements
	users := [unsid(s) | some s in key_statements; is_object(s); not delegation(s)]
	not users_match(users)
	msg := sprintf("[PLAN-SECTOOL-14] %s の、アカウントへの委任のほかの文（%d 件）が、permission set %s の読み手の文と、EventBridge をアカウントで限る文と、rule と queue の ARN で限る文の3つではありません。root が dlq_reader_permission_set_name を渡していないと、読み手の文が消えます", [key_policy_address, count(users), reader_name])
}

users_match(users) if {
	count(users) == 3
	{u | some u in users} == key_user_statements
}

# 委任は1つで、暗号操作を持たない（repository-wide/ADR-0301 決定12）。
delegations := [s | some s in key_statements; delegation(s)]

delegation_ok(s) if {
	object.keys(s) - {"Sid"} == {"Effect", "Principal", "Action", "Resource"}
	s.Effect == "Allow"
	s.Resource == "*"
	actions := lib.as_array(s.Action)
	count(actions) > 0
	every a in actions { is_string(a) }
	every a in lib.lower_all(actions) {
		startswith(a, "kms:")
		not lib.iam_wildcard(a)
		not a in {lower(c) | some c in lib.crypto_actions}
		a != "kms:creategrant"
	}
}

deny contains msg if {
	some s in key_statements
	not is_object(s)
	msg := sprintf("[PLAN-SECTOOL-14] %s の文が、オブジェクトではありません", [key_policy_address])
}

deny contains msg if {
	key_statements
	not delegations_ok
	msg := sprintf("[PLAN-SECTOOL-14] %s の、アカウントへの委任の文が、暗号操作と wildcard を持たない Allow の1つではありません", [key_policy_address])
}

delegations_ok if {
	count(delegations) == 1
	delegation_ok(delegations[0])
}

# queue policy の親。queue の URL は作成の plan で決まらないので、そのときは configuration の queue_url が、同じ module の
# 宣言した queue の参照であることを見る（repository-wide/ADR-0402 決定11 のただし書き）。参照の一覧は式の形を持たないので、
# 関数や文字列の結合で変形した式は、素の参照と見分けられない。
module_of(address) := regex.replace(address, `\.?[a-z0-9_]+\.[A-Za-z0-9_-]+(\[[^\]]*\])?$`, "")

local_address(address) := trim_prefix(trim_prefix(address, module_of(address)), ".")

module_names(maddr) := [p | some i, p in split(maddr, "."); i % 2 == 1] if maddr != ""

module_names("") := []

config_module(c) := object.get(c.contents, array.concat(["configuration", "root_module"], [s | some n in module_names(module_of(decl.queue_policy)); some s in ["module_calls", n, "module"]]), null)

queue_policy_file := f if {
	some f in input
	some rc in f.contents.resource_changes
	rc.address == decl.queue_policy
}

parent_refs := refs if {
	some r in object.get(config_module(queue_policy_file), "resources", [])
	r.address == local_address(decl.queue_policy)
	refs := object.get(r, ["expressions", "queue_url", "references"], null)
	is_array(refs)
}

queue_policy_parent_ok if object.get(after_of(decl.queue_policy), "queue_url", null) == queue_url

queue_policy_parent_ok if {
	unknown(decl.queue_policy, "queue_url")
	module_of(decl.queue_policy) == module_of(decl.queue)
	q := local_address(decl.queue)
	{r | some r in parent_refs} == {q, concat(".", [q, "url"])}
}

deny contains msg if {
	after_of(decl.queue_policy)
	after_of(decl.queue)
	not queue_policy_parent_ok
	msg := sprintf("[PLAN-SECTOOL-11] %s が、%s の queue policy であることを、queue_url の値（%s）でも configuration の参照でも確かめられません", [decl.queue_policy, decl.queue, queue_url])
}

# alarm（決定5）。
count_metrics := {
	"failed": "FailedInvocations",
	"dlq-sent": "InvocationsSentToDlq",
	"dlq-failed": "InvocationsFailedToBeSentToDlq",
}

common_alarm_values := {
	"evaluation_periods": 1,
	"datapoints_to_alarm": 1,
	"treat_missing_data": "notBreaching",
	"actions_enabled": true,
	"alarm_actions": [topic_arn],
	"ok_actions": [topic_arn],
	"insufficient_data_actions": [topic_arn],
}

count_alarm_values(kind) := object.union(common_alarm_values, {
	"alarm_name": sprintf("%s-%s", [name, kind]),
	"namespace": "AWS/Events",
	"metric_name": count_metrics[kind],
	"dimensions": {"RuleName": name},
	"statistic": "Sum",
	"period": 300,
	"threshold": 1,
	"comparison_operator": "GreaterThanOrEqualToThreshold",
	"metric_query": [],
	"unit": null,
	"extended_statistic": null,
})

rate_alarm_values := object.union(common_alarm_values, {
	"alarm_name": sprintf("%s-success-rate", [name]),
	"namespace": null,
	"metric_name": null,
	"statistic": null,
	"period": null,
	"threshold": 100,
	"comparison_operator": "LessThanThreshold",
	"dimensions": null,
	"unit": null,
	"extended_statistic": null,
})

alarm_values(kind) := count_alarm_values(kind) if count_metrics[kind]

alarm_values("success-rate") := rate_alarm_values

alarm_string_attrs := {"namespace", "metric_name", "statistic", "extended_statistic", "unit"}

alarm_value(a, attr) := unset(object.get(a, attr, null)) if attr in alarm_string_attrs

alarm_value(a, "period") := unset_number(object.get(a, "period", null))

alarm_value(a, "dimensions") := unset_map(object.get(a, "dimensions", null))

alarm_value(a, attr) := object.get(a, attr, null) if {
	not attr in alarm_string_attrs
	not attr in {"period", "dimensions"}
}

deny contains msg if {
	some kind, addr in object.get(decl, "alarms", {})
	a := after_of(addr)
	some attr, want in alarm_values(kind)
	not alarm_value(a, attr) == want
	msg := sprintf("[PLAN-SECTOOL-12] %s の %s %v が、%v ではありません", [addr, attr, object.get(a, attr, null), want])
}

rate_metric(metric_name) := [{"namespace": "AWS/Events", "metric_name": metric_name, "dimensions": {"RuleName": name}, "stat": "Sum", "period": 300, "unit": null}]

rate_queries := {
	"rate": {"expression": "100 * succeeded / attempts", "return_data": true, "account_id": null, "period": null, "metric": []},
	"succeeded": {"expression": null, "return_data": false, "account_id": null, "period": null, "metric": rate_metric("SuccessfulInvocationAttempts")},
	"attempts": {"expression": null, "return_data": false, "account_id": null, "period": null, "metric": rate_metric("InvocationAttempts")},
}

metric_shape(m) := object.union({k: object.get(m, k, null) | some k in ["namespace", "metric_name", "dimensions", "stat", "period"]}, {"unit": unset(object.get(m, "unit", null))})

query_shape(q) := {
	"expression": unset(object.get(q, "expression", null)),
	"return_data": object.get(q, "return_data", null),
	"account_id": unset(object.get(q, "account_id", null)),
	"period": unset_number(object.get(q, "period", null)),
	"metric": [metric_shape(m) | some m in object.get(q, "metric", [])],
}

rate_queries_ok(a) if {
	qs := object.get(a, "metric_query", null)
	is_array(qs)
	count(qs) == count(rate_queries)
	{q.id: query_shape(q) | some q in qs} == rate_queries
}

deny contains msg if {
	addr := decl.alarms["success-rate"]
	a := after_of(addr)
	not rate_queries_ok(a)
	msg := sprintf("[PLAN-SECTOOL-12] %s の式が、rule %s の SuccessfulInvocationAttempts と InvocationAttempts の 300 秒の合計の百分率ではありません", [addr, name])
}

# 宣言した module の下の rule・target・queue・queue policy・alarm は、宣言と同じ集合にする。queue の redrive の設定は、
# 置かない（dead-letter queue は消費者を持たない）ので、宣言に無く、在れば落ちる。SCP deny-detection-stop が守る名前
# （security-tooling/ADR-0201 決定1）は、宣言した resource の名前の完全一致で見ている。宣言の外の resource は、その外に出うる。
module_types := {"aws_cloudwatch_event_rule", "aws_cloudwatch_event_target", "aws_sqs_queue", "aws_sqs_queue_policy", "aws_sqs_queue_redrive_policy", "aws_sqs_queue_redrive_allow_policy", "aws_cloudwatch_metric_alarm", "aws_cloudwatch_composite_alarm"}

deny contains msg if {
	is_object(decl)
	prefix := object.get(decl, "module", null)
	nonempty_string(prefix)
	some c in lib.changes
	startswith(c.rc.address, prefix)
	c.rc.type in module_types
	not c.rc.address in {d[1] | some d in declared}
	msg := sprintf("[PLAN-SECTOOL-13] %s の下の %s が、宣言 security_tooling.notification にありません", [prefix, c.rc.address])
}

deny contains msg if {
	is_object(decl)
	prefix := object.get(decl, "module", null)
	nonempty_string(prefix)
	some d in declared
	d[0] != "key_alias"
	not startswith(d[1], prefix)
	msg := sprintf("[PLAN-SECTOOL-13] 宣言した %s の %s が、%s の下にありません", [d[0], d[1], prefix])
}
