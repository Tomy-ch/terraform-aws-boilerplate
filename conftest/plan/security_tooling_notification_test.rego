package plan.security_tooling_test

import data.plan.fixture
import data.plan.security_tooling_notification as notif

ndecl := d.notification

n_topic := "arn:aws:sns:ap-northeast-1:123456789012:tabp-security-ops-notification"

n_queue_arn := "arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-sec-guardduty-dlq"

n_rule_arn := "arn:aws:events:ap-northeast-1:123456789012:rule/tabp-security-sec-guardduty"

n_queue_url := "https://sqs.ap-northeast-1.amazonaws.com/123456789012/tabp-security-sec-guardduty-dlq"

# usecases/security-tooling/reference の plan と同じ値。
n_rule := rc(ndecl.rule, "aws_cloudwatch_event_rule", {
	"name": "tabp-security-sec-guardduty",
	"event_bus_name": null,
	"event_pattern": "{\"detail-type\":[\"GuardDuty Finding\"],\"source\":[\"aws.guardduty\"]}",
	"state": "ENABLED",
	"schedule_expression": null,
	"role_arn": null,
})

n_target := rc(ndecl.target, "aws_cloudwatch_event_target", {
	"rule": "tabp-security-sec-guardduty",
	"target_id": "ops-notification",
	"arn": n_topic,
	"event_bus_name": null,
	"role_arn": null,
	"input": null,
	"input_path": null,
	"input_transformer": [],
	"dead_letter_config": [{"arn": n_queue_arn}],
	"retry_policy": [{"maximum_event_age_in_seconds": 86400, "maximum_retry_attempts": 185}],
})

n_queue := rc(ndecl.queue, "aws_sqs_queue", {
	"name": "tabp-security-sec-guardduty-dlq",
	"fifo_queue": false,
	"message_retention_seconds": 1209600,
	"visibility_timeout_seconds": 30,
	"kms_master_key_id": "alias/tabp-security-sec-guardduty-dlq",
	"kms_data_key_reuse_period_seconds": 300,
})

n_sender := {
	"Sid": "EventBridgeDeadLetter",
	"Effect": "Allow",
	"Principal": {"Service": "events.amazonaws.com"},
	"Action": "sqs:SendMessage",
	"Resource": n_queue_arn,
	"Condition": {"ArnEquals": {"aws:SourceArn": n_rule_arn}},
}

n_transport := {
	"Sid": "DenyInsecureTransport",
	"Effect": "Deny",
	"Principal": "*",
	"Action": "sqs:*",
	"Resource": n_queue_arn,
	"Condition": {"Bool": {"aws:SecureTransport": "false"}},
}

n_queue_policy_with(statements) := rc(ndecl.queue_policy, "aws_sqs_queue_policy", {
	"queue_url": n_queue_url,
	"policy": json.marshal({"Version": "2012-10-17", "Statement": statements}),
})

n_queue_policy := n_queue_policy_with([n_sender, n_transport])

n_reader := {
	"Sid": "PermissionSetsViaSqsRead0",
	"Effect": "Allow",
	"Principal": {"AWS": "*"},
	"Action": "kms:Decrypt",
	"Resource": "*",
	"Condition": {
		"StringEquals": {"kms:CallerAccount": "123456789012", "kms:ViaService": "sqs.ap-northeast-1.amazonaws.com"},
		"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan_*"},
	},
}

n_key_sender := {"Sid": "SqsSenderEvents", "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*", "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}}}

n_key_by_source := {"Sid": "SqsSenderEventsBySource", "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*", "Condition": {"ArnEquals": {"aws:SourceArn": [n_rule_arn, n_queue_arn]}}}

n_key_admin := {"Sid": "AccountKeyAdministration", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": ["kms:DescribeKey"], "Resource": "*"}

n_key_policy_with(statements) := rc(d.dlq_key_policy, "aws_kms_key_policy", {"policy": json.marshal({"Version": "2012-10-17", "Statement": statements})})

n_key_policy := n_key_policy_with([n_key_admin, n_reader, n_key_sender, n_key_by_source])

n_alias := rc(ndecl.key_alias, "aws_kms_alias", {"name": "alias/tabp-security-sec-guardduty-dlq"})

n_count_metrics := {"failed": "FailedInvocations", "dlq-sent": "InvocationsSentToDlq", "dlq-failed": "InvocationsFailedToBeSentToDlq"}

n_common := {
	"evaluation_periods": 1,
	"datapoints_to_alarm": 1,
	"treat_missing_data": "notBreaching",
	"actions_enabled": true,
	"alarm_actions": [n_topic],
	"ok_actions": [n_topic],
	"insufficient_data_actions": [n_topic],
}

n_count_alarm(kind) := rc(ndecl.alarms[kind], "aws_cloudwatch_metric_alarm", object.union(n_common, {
	"alarm_name": sprintf("tabp-security-sec-guardduty-%s", [kind]),
	"namespace": "AWS/Events",
	"metric_name": n_count_metrics[kind],
	"dimensions": {"RuleName": "tabp-security-sec-guardduty"},
	"statistic": "Sum",
	"period": 300,
	"threshold": 1,
	"comparison_operator": "GreaterThanOrEqualToThreshold",
	"metric_query": [],
	"unit": null,
	"extended_statistic": null,
}))

n_metric(metric_name) := [{"dimensions": {"RuleName": "tabp-security-sec-guardduty"}, "metric_name": metric_name, "namespace": "AWS/Events", "period": 300, "stat": "Sum", "unit": null}]

n_queries := [
	{"account_id": null, "expression": "100 * succeeded / attempts", "id": "rate", "label": "成功した試行の割合", "metric": [], "period": null, "return_data": true},
	{"account_id": null, "expression": null, "id": "attempts", "label": null, "metric": n_metric("InvocationAttempts"), "period": null, "return_data": false},
	{"account_id": null, "expression": null, "id": "succeeded", "label": null, "metric": n_metric("SuccessfulInvocationAttempts"), "period": null, "return_data": false},
]

n_rate_alarm := rc(ndecl.alarms["success-rate"], "aws_cloudwatch_metric_alarm", object.union(n_common, {
	"alarm_name": "tabp-security-sec-guardduty-success-rate",
	"namespace": null,
	"metric_name": null,
	"dimensions": null,
	"statistic": null,
	"period": null,
	"threshold": 100,
	"comparison_operator": "LessThanThreshold",
	"metric_query": n_queries,
	"unit": null,
	"extended_statistic": null,
}))

n_parts := {
	"rule": n_rule,
	"target": n_target,
	"queue": n_queue,
	"queue_policy": n_queue_policy,
	"key_alias": n_alias,
	"key_policy": n_key_policy,
	"failed": n_count_alarm("failed"),
	"dlq-sent": n_count_alarm("dlq-sent"),
	"dlq-failed": n_count_alarm("dlq-failed"),
	"success-rate": n_rate_alarm,
}

n_order := ["rule", "target", "queue", "queue_policy", "key_alias", "key_policy", "failed", "dlq-sent", "dlq-failed", "success-rate"]

n_with(overrides) := array.concat(valid, [object.get(overrides, k, n_parts[k]) | some k in n_order])

n_without(key) := array.concat(valid, [n_parts[k] | some k in n_order; k != key])

n_valid := n_with({})

n_msgs(rcs) := got if {
	got := notif.deny with input as fixture.plan(rcs)
}

n_ids(rcs) := {regex.find_n(`^\[PLAN-SECTOOL-[0-9]+\]`, m, 1)[0] | some m in n_msgs(rcs)}

n_declaring(x) := declaration(object.union(object.remove(d, ["notification"]), x))

n_decl_msgs(x) := got if {
	got := notif.deny with input as fixture.plan(n_valid) with data.policy_plan as n_declaring(x)
}

n_only(key, attr, value, id) if {
	got := n_msgs(n_with({key: with_after(n_parts[key], attr, value)}))
	count(got) == 1
	every m in got { startswith(m, id) }
}

test_declared_alarm_kinds if {
	object.keys(ndecl.alarms) == {"failed", "dlq-sent", "dlq-failed", "success-rate"}
}

test_pass_notification_reference_shape if {
	count(n_msgs(n_valid)) == 0
}

test_violation_notification_declaration_absent if {
	n_decl_msgs({}) == {"[PLAN-SECTOOL-08] 宣言 security_tooling.notification が無いか、オブジェクトではありません"}
	n_decl_msgs({"notification": []}) == {"[PLAN-SECTOOL-08] 宣言 security_tooling.notification が無いか、オブジェクトではありません"}
}

test_violation_notification_declaration_malformed if {
	got := n_decl_msgs({"notification": {"rule": "", "target": 1, "queue": null}})
	want := {sprintf("[PLAN-SECTOOL-08] 宣言 security_tooling.notification.%s が無いか、空でない文字列ではありません", [k]) | some k in ["rule", "target", "queue", "queue_policy", "key_alias", "module"]}
	{m | some m in got; startswith(m, "[PLAN-SECTOOL-08]")} == want | {"[PLAN-SECTOOL-08] 宣言 security_tooling.notification.alarms が無いか、オブジェクトではありません"}
}

test_violation_notification_declaration_alarm_kinds if {
	got := n_decl_msgs({"notification": json.patch(ndecl, [{"op": "remove", "path": "/alarms/success-rate"}])})
	"[PLAN-SECTOOL-08] 宣言 security_tooling.notification.alarms の種類が、[\"failed\", \"dlq-sent\", \"dlq-failed\", \"success-rate\"] ではありません" in got
}

test_violation_notification_declaration_alarm_not_string if {
	got := n_decl_msgs({"notification": json.patch(ndecl, [{"op": "replace", "path": "/alarms/failed", "value": ""}])})
	"[PLAN-SECTOOL-08] 宣言 security_tooling.notification.alarms.failed が、空でない文字列ではありません" in got
}

test_violation_notification_declaration_duplicate_address if {
	got := n_decl_msgs({"notification": json.patch(ndecl, [{"op": "replace", "path": "/alarms/dlq-sent", "value": ndecl.alarms.failed}])})
	sprintf("[PLAN-SECTOOL-08] 宣言 security_tooling.notification の [\"alarms.dlq-sent\", \"alarms.failed\"] が、同じ address %s を指しています", [ndecl.alarms.failed]) in got
}

test_violation_notification_absent if {
	got := n_msgs(valid)
	count({m | some m in got; startswith(m, "[PLAN-SECTOOL-08] 宣言した ")}) == 9
	got - {m | some m in got; startswith(m, "[PLAN-SECTOOL-08] 宣言した ")} == {sprintf("[PLAN-SECTOOL-14] 宣言した dlq_key_policy の %s が入力にありません", [d.dlq_key_policy])}
}

test_violation_notification_one_missing if {
	every k in n_order {
		some m in n_msgs(n_without(k))
		endswith(m, " が入力にありません")
	}
}

n_key_msgs(statements) := n_msgs(n_with({"key_policy": n_key_policy_with(statements)}))

n_users_msg(n) := sprintf("[PLAN-SECTOOL-14] %s の、アカウントへの委任のほかの文（%d 件）が、permission set tabp-terraform-plan の読み手の文と、EventBridge をアカウントで限る文と、rule と queue の ARN で限る文の3つではありません。root が dlq_reader_permission_set_name を渡していないと、読み手の文が消えます", [d.dlq_key_policy, n])

n_delegation_msg := sprintf("[PLAN-SECTOOL-14] %s の、アカウントへの委任の文が、暗号操作と wildcard を持たない Allow の1つではありません", [d.dlq_key_policy])

n_reader_with(ops) := json.patch(n_reader, ops)

n_reader_as(arn) := n_reader_with([{"op": "replace", "path": "/Condition/ArnLike/aws:PrincipalArn", "value": arn}])

# root が読み手の名前を渡し忘れた形（読み手の文が無い）を落とす。
test_violation_notification_key_policy_reader if {
	n_key_msgs([n_key_admin, n_key_sender, n_key_by_source]) == {n_users_msg(2)}
	n_key_msgs([n_key_admin, n_reader, n_reader, n_key_sender, n_key_by_source]) == {n_users_msg(4)}
	every arn in [
		"arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-read-only_*",
		"arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan2_*",
		"arn:aws:iam::210987654321:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan_*",
		"arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_tabp-terraform-plan_*",
		"arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_tabp-terraform-plan_*",
		["arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan_*", "arn:aws:iam::123456789012:role/other"],
		"arn:aws:iam::123456789012:role/*",
		"*",
	] {
		n_key_msgs([n_key_admin, n_reader_as(arn), n_key_sender, n_key_by_source]) == {n_users_msg(3)}
	}
}

# 読み手の ARN が現れるだけの文（Deny、否定の演算子、広い Action、条件の欠け）を、読み手の文に数えない。
test_violation_notification_key_policy_reader_shape if {
	every ops in [
		[{"op": "replace", "path": "/Effect", "value": "Deny"}],
		[{"op": "replace", "path": "/Action", "value": ["kms:Decrypt", "kms:GenerateDataKey"]}],
		[{"op": "replace", "path": "/Action", "value": "kms:*"}],
		[{"op": "remove", "path": "/Condition/StringEquals/kms:ViaService"}],
		[{"op": "replace", "path": "/Condition/StringEquals/kms:ViaService", "value": "s3.ap-northeast-1.amazonaws.com"}],
		[{"op": "replace", "path": "/Condition/StringEquals/kms:CallerAccount", "value": "210987654321"}],
		[{"op": "replace", "path": "/Principal", "value": {"AWS": "arn:aws:iam::123456789012:role/x"}}],
		[{"op": "replace", "path": "/Resource", "value": "arn:aws:kms:ap-northeast-1:123456789012:key/x"}],
		[{"op": "move", "from": "/Action", "path": "/NotAction"}],
		[{"op": "remove", "path": "/Condition/StringEquals/kms:CallerAccount"}],
		[{"op": "move", "from": "/Condition/ArnLike", "path": "/Condition/ArnNotLike"}],
		[{"op": "add", "path": "/Condition/StringLike", "value": {"aws:PrincipalArn": "*"}}],
		[{"op": "add", "path": "/NotResource", "value": "x"}],
	] {
		n_key_msgs([n_key_admin, n_reader_with(ops), n_key_sender, n_key_by_source]) == {n_users_msg(3)}
	}
}

# 宣言の読み手の名前を、期待の文に使っていること。
test_pass_notification_key_policy_reader_follows_declaration if {
	arn := "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_other-readers_*"
	rcs := n_with({"key_policy": n_key_policy_with([n_key_admin, n_reader_as(arn), n_key_sender, n_key_by_source])})
	got := notif.deny with input as fixture.plan(rcs) with data.policy_plan as declaration(object.union(d, {"dlq_reader_permission_set": "other-readers"}))
	count(got) == 0
}

test_violation_notification_key_policy_senders if {
	n_key_msgs([n_key_admin, n_reader, n_key_sender]) == {n_users_msg(2)}
	n_key_msgs([n_key_admin, n_reader, n_key_by_source]) == {n_users_msg(2)}
	every arns in [[n_rule_arn], [n_queue_arn, n_rule_arn], [n_rule_arn, n_queue_arn, "arn:aws:events:ap-northeast-1:123456789012:rule/other"], ["arn:aws:events:ap-northeast-1:123456789012:rule/*", n_queue_arn], "*"] {
		s := json.patch(n_key_by_source, [{"op": "replace", "path": "/Condition/ArnEquals/aws:SourceArn", "value": arns}])
		n_key_msgs([n_key_admin, n_reader, n_key_sender, s]) == {n_users_msg(3)}
	}
	like := json.patch(n_key_by_source, [{"op": "move", "from": "/Condition/ArnEquals", "path": "/Condition/ArnLike"}])
	n_key_msgs([n_key_admin, n_reader, n_key_sender, like]) == {n_users_msg(3)}
	extra := json.patch(n_key_by_source, [{"op": "replace", "path": "/Condition", "value": {"ArnLike": {"aws:SourceArn": "arn:aws:events:*:123456789012:rule/*"}}}])
	n_key_msgs([n_key_admin, n_reader, n_key_sender, n_key_by_source, extra]) == {n_users_msg(4)}
	every s in [
		object.union(n_key_sender, {"Effect": "Deny"}),
		object.remove(n_key_sender, ["Condition"]),
		object.union(n_key_sender, {"Condition": {"StringEquals": {"aws:SourceAccount": "210987654321"}}}),
		object.union(n_key_sender, {"Principal": {"Service": ["events.amazonaws.com", "sns.amazonaws.com"]}}),
		object.union(n_key_sender, {"Action": "kms:*"}),
	] {
		n_key_msgs([n_key_admin, n_reader, s, n_key_by_source]) == {n_users_msg(3)}
	}
}

test_violation_notification_key_policy_delegation if {
	n_key_msgs([n_reader, n_key_sender, n_key_by_source]) == {n_delegation_msg}
	n_key_msgs([n_key_admin, n_key_admin, n_reader, n_key_sender, n_key_by_source]) == {n_delegation_msg}
	every action in [["kms:DescribeKey", "kms:Decrypt"], "kms:*", ["kms:CreateGrant"], "kms:Describe*", "kms:ListKey?", "s3:GetObject", [], [null]] {
		n_key_msgs([object.union(n_key_admin, {"Action": action}), n_reader, n_key_sender, n_key_by_source]) == {n_delegation_msg}
	}
	n_key_msgs([object.union(n_key_admin, {"Effect": "Deny"}), n_reader, n_key_sender, n_key_by_source]) == {n_delegation_msg}
	n_key_msgs([object.union(n_key_admin, {"Condition": {}}), n_reader, n_key_sender, n_key_by_source]) == {n_delegation_msg}
	n_key_msgs([object.union(n_key_admin, {"Resource": null}), n_reader, n_key_sender, n_key_by_source]) == {n_delegation_msg}
	n_key_msgs([object.union(object.remove(n_key_admin, ["Action"]), {"NotAction": "kms:Decrypt"}), n_reader, n_key_sender, n_key_by_source]) == {n_delegation_msg}
}

# root を配列で持つ文は委任に数えず、3つの文の外の文として落ちる。委任は無くなる。
test_violation_notification_key_policy_delegation_principal_shape if {
	s := object.union(n_key_admin, {"Principal": {"AWS": ["arn:aws:iam::123456789012:root"]}})
	n_key_msgs([s, n_reader, n_key_sender, n_key_by_source]) == {n_delegation_msg, n_users_msg(4)}
}

test_violation_notification_key_policy_statement_not_object if {
	sprintf("[PLAN-SECTOOL-14] %s の文が、オブジェクトではありません", [d.dlq_key_policy]) in n_key_msgs([n_key_admin, n_reader, n_key_sender, n_key_by_source, null])
}

test_pass_notification_key_policy_without_sids_in_any_order if {
	count(n_key_msgs([object.remove(n_key_by_source, ["Sid"]), object.remove(n_reader, ["Sid"]), n_key_admin, n_key_sender])) == 0
}

# us-east-1 の読み手の role は、path にリージョンを持たない。
test_pass_notification_key_policy_reader_in_us_east_1 if {
	count(n_us_east_1_msgs("arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_tabp-terraform-plan_*")) == 0
}

test_violation_notification_key_policy_reader_in_us_east_1_with_region_path if {
	got := n_us_east_1_msgs("arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/us-east-1/AWSReservedSSO_tabp-terraform-plan_*")
	count(got) == 1
	every m in got { startswith(m, "[PLAN-SECTOOL-14] ") }
}

n_use1(x) := strings.replace_n({"ap-northeast-1": "us-east-1"}, x)

# 通知の一式と、期待の基準（role の policy の Resource）を us-east-1 に置いた入力。読み手の ARN だけを引数で受ける。
n_us_east_1_msgs(reader_arn) := got if {
	reader := json.patch(json.unmarshal(n_use1(json.marshal(n_reader))), [{"op": "replace", "path": "/Condition/ArnLike/aws:PrincipalArn", "value": reader_arn}])
	key := n_key_policy_with([n_key_admin, reader, json.unmarshal(n_use1(json.marshal(n_key_sender))), json.unmarshal(n_use1(json.marshal(n_key_by_source)))])
	moved := json.unmarshal(n_use1(json.marshal(n_with({"key_policy": key}))))
	rcs := [x | some i, x0 in moved; x := n_keep_key(i, x0, key)]
	got := notif.deny with input as fixture.plan(rcs)
}

# 鍵の Key Policy だけは、リージョンの置き換えの前の文書（読み手の ARN を引数どおりに持つ）を使う。
n_keep_key(_, x, key) := key if x.address == d.dlq_key_policy

n_keep_key(_, x, _) := x if x.address != d.dlq_key_policy

# 別のアカウントの root への文は、委任ではなく、3つの文の外の文として落ちる。
test_violation_notification_key_policy_foreign_root if {
	foreign := object.union(n_key_admin, {"Principal": {"AWS": "arn:aws:iam::210987654321:root"}})
	n_key_msgs([n_key_admin, foreign, n_reader, n_key_sender, n_key_by_source]) == {n_users_msg(4)}
}

test_violation_notification_key_policy_unreadable if {
	every v in ["not json", "{}", "[]", null] {
		n_msgs(n_with({"key_policy": with_after(n_key_policy, "policy", v)})) == {sprintf("[PLAN-SECTOOL-14] %s の policy が plan で決まらないか、Statement の配列を持つ JSON として読めません", [d.dlq_key_policy])}
	}
}

test_violation_notification_key_policy_declaration if {
	got := notif.deny with input as fixture.plan(n_valid) with data.policy_plan as declaration(object.remove(d, ["dlq_key_policy", "dlq_reader_permission_set"]))
	got == {
		"[PLAN-SECTOOL-14] 宣言 security_tooling.dlq_key_policy が無いか、空でない文字列ではありません",
		"[PLAN-SECTOOL-14] 宣言 security_tooling.dlq_reader_permission_set が無いか、permission set の名前ではありません",
	}
}

test_violation_notification_base_undetermined if {
	other := {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": "arn:aws:logs:us-east-1:123456789012:log-group:tabp-security-sec-cloudtrail-logs:log-stream:*"}
	rcs := replace(n_valid, 2, role_policy_with([deliver, other]))
	sprintf("[PLAN-SECTOOL-08] 期待の partition・リージョン・アカウントを、%s の Resource から1つに決められません", [d.role_policy]) in n_msgs(rcs)
}

test_violation_notification_project_undetermined if {
	rcs := replace(n_valid, 0, with_after(log_group, "name", "tabp-security-sec-other"))
	sprintf("[PLAN-SECTOOL-08] 期待の project を、%s の名前から決められません", [d.log_group]) in n_msgs(rcs)
}

test_violation_notification_unknown_values if {
	every pair in [["rule", "event_pattern"], ["target", "arn"], ["target", "dead_letter_config"], ["queue", "kms_master_key_id"], ["queue_policy", "policy"], ["key_alias", "name"], ["failed", "metric_name"], ["success-rate", "metric_query"]] {
		got := n_msgs(n_with({pair[0]: unknown_after(n_parts[pair[0]], pair[1])}))
		some m in got
		startswith(m, "[PLAN-SECTOOL-08] ")
		endswith(m, sprintf(" の %s が plan で決まりません", [pair[1]]))
	}
}

test_violation_notification_unknown_in_block if {
	t := patch(n_target, [{"op": "add", "path": "/change/after_unknown/dead_letter_config", "value": [{"arn": true}]}])
	sprintf("[PLAN-SECTOOL-08] %s の dead_letter_config が plan で決まりません", [ndecl.target]) in n_msgs(n_with({"target": t}))
}

test_violation_notification_rule if {
	n_only("rule", "name", "tabp-security-sec-guardduty2", "[PLAN-SECTOOL-09]")
	n_only("rule", "state", "DISABLED", "[PLAN-SECTOOL-09]")
	n_only("rule", "event_bus_name", "custom", "[PLAN-SECTOOL-09]")
	n_only("rule", "schedule_expression", "rate(5 minutes)", "[PLAN-SECTOOL-09]")
	n_only("rule", "role_arn", "arn:aws:iam::123456789012:role/x", "[PLAN-SECTOOL-09]")
}

test_violation_notification_rule_name if {
	sprintf("[PLAN-SECTOOL-09] %s の name tabp-security-sec-guardduty2 が、tabp-security-sec-guardduty ではありません", [ndecl.rule]) in n_msgs(n_with({"rule": with_after(n_rule, "name", "tabp-security-sec-guardduty2")}))
}

test_violation_notification_rule_pattern if {
	every pattern in [
		"{\"detail-type\":[\"GuardDuty Finding\"],\"source\":[\"aws.guardduty\"],\"detail\":{\"severity\":[{\"numeric\":[\">=\",7]}]}}",
		"{\"source\":[\"aws.guardduty\"]}",
		"{\"detail-type\":[\"GuardDuty Finding\"],\"source\":[\"aws.guardduty\",\"aws.securityhub\"]}",
		"not json",
	] {
		n_only("rule", "event_pattern", pattern, "[PLAN-SECTOOL-09]")
	}
}

test_pass_notification_rule_default_bus_by_name if {
	count(n_msgs(n_with({"rule": with_after(n_rule, "event_bus_name", "default"), "target": with_after(n_target, "event_bus_name", "default")}))) == 0
}

test_violation_notification_target if {
	n_only("target", "arn", "arn:aws:sns:us-east-1:123456789012:tabp-security-ops-notification-us-east-1", "[PLAN-SECTOOL-10]")
	n_only("target", "arn", "arn:aws:sns:ap-northeast-1:210987654321:tabp-security-ops-notification", "[PLAN-SECTOOL-10]")
	n_only("target", "arn", "arn:aws:events:ap-northeast-1:123456789012:event-bus/other", "[PLAN-SECTOOL-10]")
	n_only("target", "event_bus_name", "custom", "[PLAN-SECTOOL-10]")
	n_only("target", "role_arn", "arn:aws:iam::123456789012:role/x", "[PLAN-SECTOOL-10]")
	n_only("target", "input", "{}", "[PLAN-SECTOOL-10]")
	n_only("target", "input_path", "$.detail", "[PLAN-SECTOOL-10]")
	n_only("target", "input_transformer", [{"input_template": "\"x\""}], "[PLAN-SECTOOL-10]")
	n_only("target", "dead_letter_config", [], "[PLAN-SECTOOL-10]")
	n_only("target", "dead_letter_config", [{"arn": "arn:aws:sqs:us-east-1:123456789012:tabp-security-sec-guardduty-dlq"}], "[PLAN-SECTOOL-10]")
	n_only("target", "dead_letter_config", [{"arn": "arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-sec-guardduty2-dlq"}], "[PLAN-SECTOOL-10]")
	n_only("target", "retry_policy", [], "[PLAN-SECTOOL-10]")
	n_only("target", "retry_policy", [{"maximum_event_age_in_seconds": 60, "maximum_retry_attempts": 185}], "[PLAN-SECTOOL-10]")
	n_only("target", "retry_policy", [{"maximum_event_age_in_seconds": 86400, "maximum_retry_attempts": 0}], "[PLAN-SECTOOL-10]")
}

test_violation_notification_target_of_other_rule if {
	sprintf("[PLAN-SECTOOL-10] %s が、rule tabp-security-sec-guardduty の target ではありません", [ndecl.target]) in n_msgs(n_with({"target": with_after(n_target, "rule", "other")}))
}

test_violation_notification_second_target if {
	second := rc("aws_cloudwatch_event_target.extra", "aws_cloudwatch_event_target", {"rule": "tabp-security-sec-guardduty", "arn": "arn:aws:sns:ap-northeast-1:123456789012:other"})
	n_msgs(array.concat(n_valid, [second])) == {"[PLAN-SECTOOL-10] rule tabp-security-sec-guardduty の target aws_cloudwatch_event_target.extra が、宣言 security_tooling.notification.target ではありません"}
	unknown_rule := unknown_after(second, "rule")
	n_msgs(array.concat(n_valid, [unknown_rule])) == {"[PLAN-SECTOOL-10] rule tabp-security-sec-guardduty の target aws_cloudwatch_event_target.extra が、宣言 security_tooling.notification.target ではありません"}
}

test_pass_notification_target_of_unrelated_rule if {
	other := rc("aws_cloudwatch_event_target.extra", "aws_cloudwatch_event_target", {"rule": "other", "arn": "arn:aws:sns:ap-northeast-1:123456789012:other"})
	count(n_msgs(array.concat(n_valid, [other]))) == 0
	same_name_other_bus := rc("aws_cloudwatch_event_target.extra", "aws_cloudwatch_event_target", {"rule": "tabp-security-sec-guardduty", "event_bus_name": "custom", "arn": "arn:aws:sns:ap-northeast-1:123456789012:other"})
	count(n_msgs(array.concat(n_valid, [same_name_other_bus]))) == 0
}

test_violation_notification_queue if {
	n_only("queue", "fifo_queue", true, "[PLAN-SECTOOL-11]")
	n_only("queue", "message_retention_seconds", 345600, "[PLAN-SECTOOL-11]")
	n_only("queue", "visibility_timeout_seconds", 0, "[PLAN-SECTOOL-11]")
	n_only("queue", "kms_master_key_id", null, "[PLAN-SECTOOL-11]")
	n_only("queue", "kms_master_key_id", "alias/aws/sqs", "[PLAN-SECTOOL-11]")
	n_only("queue", "kms_data_key_reuse_period_seconds", 86400, "[PLAN-SECTOOL-11]")
	n_only("key_alias", "name", "alias/tabp-security-sec-guardduty2-dlq", "[PLAN-SECTOOL-11]")
}

test_violation_notification_queue_name if {
	sprintf("[PLAN-SECTOOL-11] %s の name tabp-security-sec-guardduty2-dlq が、tabp-security-sec-guardduty-dlq ではありません", [ndecl.queue]) in n_msgs(n_with({"queue": with_after(n_queue, "name", "tabp-security-sec-guardduty2-dlq")}))
}

n_policy_msgs(statements) := n_msgs(n_with({"queue_policy": n_queue_policy_with(statements)}))

n_allow_msg := sprintf("[PLAN-SECTOOL-11] %s の Allow が、rule %s を要求元とする EventBridge の sqs:SendMessage の1つではありません", [ndecl.queue_policy, n_rule_arn])

n_other_msg := sprintf("[PLAN-SECTOOL-11] %s の Allow のほかの文が、TLS でない要求の Deny の1つではありません", [ndecl.queue_policy])

test_violation_notification_queue_policy_allow if {
	every s in [
		object.remove(n_sender, ["Condition"]),
		object.union(n_sender, {"Condition": {"ArnEquals": {"aws:SourceArn": "arn:aws:events:*:123456789012:rule/tabp-security-sec-guardduty"}}}),
		object.union(n_sender, {"Condition": {"ArnEquals": {"aws:SourceArn": "arn:aws:events:us-east-1:123456789012:rule/tabp-security-sec-guardduty"}}}),
		object.union(n_sender, {"Principal": "*"}),
		object.union(n_sender, {"Principal": {"Service": ["events.amazonaws.com", "sns.amazonaws.com"]}}),
		object.union(n_sender, {"Action": ["sqs:SendMessage", "sqs:ReceiveMessage"]}),
		object.union(n_sender, {"Resource": "*"}),
		object.union(n_sender, {"NotResource": "arn:aws:sqs:ap-northeast-1:123456789012:other"}),
	] {
		n_policy_msgs([s, n_transport]) == {n_allow_msg}
	}
}

test_violation_notification_queue_policy_extra_allow if {
	reader := {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "sqs:ReceiveMessage", "Resource": n_queue_arn}
	n_policy_msgs([n_sender, reader, n_transport]) == {n_allow_msg}
	n_policy_msgs([n_transport]) == {n_allow_msg}
}

test_violation_notification_queue_policy_transport if {
	n_policy_msgs([n_sender]) == {n_other_msg}
	n_policy_msgs([n_sender, object.union(n_transport, {"Action": "sqs:SendMessage"})]) == {n_other_msg}
	n_policy_msgs([n_sender, object.union(n_transport, {"Condition": {"Bool": {"aws:SecureTransport": "true"}}})]) == {n_other_msg}
	n_policy_msgs([n_sender, n_transport, object.union(object.remove(n_transport, ["Condition"]), {"Principal": {"Service": "events.amazonaws.com"}, "Condition": {}})]) == {n_other_msg}
}

test_violation_notification_queue_policy_unreadable if {
	every v in ["not json", null] {
		got := n_msgs(n_with({"queue_policy": with_after(n_queue_policy, "policy", v)}))
		got == {sprintf("[PLAN-SECTOOL-11] %s の policy が plan で決まらないか、JSON として読めません", [ndecl.queue_policy])}
	}
}

test_violation_notification_queue_policy_without_statements if {
	n_msgs(n_with({"queue_policy": with_after(n_queue_policy, "policy", "{}")})) == {sprintf("[PLAN-SECTOOL-11] %s の policy が、Statement の配列を持ちません", [ndecl.queue_policy])}
	n_msgs(n_with({"queue_policy": with_after(n_queue_policy, "policy", "{\"Statement\":{}}")})) == {sprintf("[PLAN-SECTOOL-11] %s の policy が、Statement の配列を持ちません", [ndecl.queue_policy])}
	every v in ["[]", "null", "1"] {
		n_msgs(n_with({"queue_policy": with_after(n_queue_policy, "policy", v)})) == {sprintf("[PLAN-SECTOOL-11] %s の policy が、オブジェクトではありません", [ndecl.queue_policy])}
	}
	n_policy_msgs([]) == {n_allow_msg, n_other_msg}
	n_policy_msgs([n_sender, n_transport, {}]) == {n_other_msg}
	n_policy_msgs([n_sender, n_transport, {"Principal": "*", "Action": "sqs:*", "Resource": "*"}]) == {n_other_msg}
}

test_violation_notification_queue_policy_statement_not_object if {
	sprintf("[PLAN-SECTOOL-11] %s の文が、オブジェクトではありません", [ndecl.queue_policy]) in n_policy_msgs([n_sender, n_transport, "x"])
}

n_parent_msg := sprintf("[PLAN-SECTOOL-11] %s が、%s の queue policy であることを、queue_url の値（%s）でも configuration の参照でも確かめられません", [ndecl.queue_policy, ndecl.queue, n_queue_url])

# 作成の plan。queue の URL は決まらず、configuration の参照で親を見る。
n_config(refs) := {"root_module": {"module_calls": {"security_tooling": {"module": {"module_calls": {"finding_notification": {"module": {"resources": [
	{"address": "aws_sqs_queue.dlq", "expressions": {}},
	{"address": "aws_sqs_queue_policy.dlq", "expressions": {"queue_url": {"references": refs}}},
]}}}}}}}}

n_creating := n_with({"queue_policy": unknown_after(n_queue_policy, "queue_url")})

n_creating_msgs(contents) := got if {
	got := notif.deny with input as [{"path": "p.json", "contents": object.union({"plan_format_version": "1.2", "resource_changes": n_creating}, contents)}]
}

test_pass_notification_queue_policy_parent_by_configuration if {
	count(n_creating_msgs({"configuration": n_config(["aws_sqs_queue.dlq.url", "aws_sqs_queue.dlq"])})) == 0
}

test_violation_notification_queue_policy_parent if {
	n_msgs(n_with({"queue_policy": with_after(n_queue_policy, "queue_url", "https://sqs.ap-northeast-1.amazonaws.com/123456789012/other")})) == {n_parent_msg}
	n_msgs(n_with({"queue_policy": with_after(n_queue_policy, "queue_url", "https://sqs.us-east-1.amazonaws.com/123456789012/tabp-security-sec-guardduty-dlq")})) == {n_parent_msg}
}

test_violation_notification_queue_policy_parent_unknown if {
	n_parent_msg in n_creating_msgs({})
	n_parent_msg in n_creating_msgs({"configuration": n_config(["aws_sqs_queue.other.url", "aws_sqs_queue.other"])})
	n_parent_msg in n_creating_msgs({"configuration": n_config([])})
	n_parent_msg in n_creating_msgs({"configuration": n_config(["aws_sqs_queue.dlq.url", "aws_sqs_queue.dlq", "aws_sqs_queue.other.url", "aws_sqs_queue.other"])})
	n_parent_msg in n_creating_msgs({"configuration": n_config(["aws_sqs_queue.dlq.arn", "aws_sqs_queue.dlq"])})
	n_parent_msg in n_creating_msgs({"configuration": n_config(["aws_sqs_queue.dlq"])})
}

test_violation_notification_count_alarms if {
	every kind in ["failed", "dlq-sent", "dlq-failed"] {
		n_only(kind, "metric_name", "Invocations", "[PLAN-SECTOOL-12]")
		n_only(kind, "namespace", "AWS/SQS", "[PLAN-SECTOOL-12]")
		n_only(kind, "dimensions", {}, "[PLAN-SECTOOL-12]")
		n_only(kind, "dimensions", {"RuleName": "other"}, "[PLAN-SECTOOL-12]")
		n_only(kind, "statistic", "Average", "[PLAN-SECTOOL-12]")
		n_only(kind, "period", 3600, "[PLAN-SECTOOL-12]")
		n_only(kind, "threshold", 2, "[PLAN-SECTOOL-12]")
		n_only(kind, "comparison_operator", "GreaterThanThreshold", "[PLAN-SECTOOL-12]")
		n_only(kind, "treat_missing_data", "missing", "[PLAN-SECTOOL-12]")
		n_only(kind, "actions_enabled", false, "[PLAN-SECTOOL-12]")
		n_only(kind, "evaluation_periods", 3, "[PLAN-SECTOOL-12]")
		n_only(kind, "alarm_actions", [], "[PLAN-SECTOOL-12]")
		n_only(kind, "ok_actions", ["arn:aws:sns:us-east-1:123456789012:tabp-security-ops-notification-us-east-1"], "[PLAN-SECTOOL-12]")
		n_only(kind, "insufficient_data_actions", [n_topic, "arn:aws:sns:ap-northeast-1:123456789012:other"], "[PLAN-SECTOOL-12]")
		n_only(kind, "alarm_name", "tabp-security-sec-guardduty2-x", "[PLAN-SECTOOL-12]")
		n_only(kind, "unit", "Bytes", "[PLAN-SECTOOL-12]")
		n_only(kind, "extended_statistic", "p99", "[PLAN-SECTOOL-12]")
		n_only(kind, "datapoints_to_alarm", 2, "[PLAN-SECTOOL-12]")
		n_only(kind, "metric_query", n_queries, "[PLAN-SECTOOL-12]")
	}
}

test_violation_notification_alarms_same_metric if {
	got := n_msgs(n_with({"dlq-sent": with_after(n_count_alarm("dlq-sent"), "metric_name", "FailedInvocations")}))
	got == {sprintf("[PLAN-SECTOOL-12] %s の metric_name FailedInvocations が、InvocationsSentToDlq ではありません", [ndecl.alarms["dlq-sent"]])}
}

test_violation_notification_rate_alarm if {
	n_only("success-rate", "threshold", 90, "[PLAN-SECTOOL-12]")
	n_only("success-rate", "comparison_operator", "LessThanOrEqualToThreshold", "[PLAN-SECTOOL-12]")
	n_only("success-rate", "treat_missing_data", "breaching", "[PLAN-SECTOOL-12]")
	n_only("success-rate", "metric_name", "FailedInvocations", "[PLAN-SECTOOL-12]")
	n_only("success-rate", "alarm_actions", [], "[PLAN-SECTOOL-12]")
	n_only("success-rate", "namespace", "AWS/Events", "[PLAN-SECTOOL-12]")
	n_only("success-rate", "statistic", "Sum", "[PLAN-SECTOOL-12]")
	n_only("success-rate", "period", 300, "[PLAN-SECTOOL-12]")
	n_only("success-rate", "dimensions", {"RuleName": "tabp-security-sec-guardduty"}, "[PLAN-SECTOOL-12]")
	n_only("success-rate", "unit", "Percent", "[PLAN-SECTOOL-12]")
}

# 実の Provider の plan は、metric_query の要素の、書かない文字列の欄を空の文字列で出す（reference の mock の plan は null）。
n_queries_real := [
	{"account_id": "", "expression": "", "id": "attempts", "label": "", "metric": [object.union(n_metric("InvocationAttempts")[0], {"unit": ""})], "period": null, "return_data": false},
	{"account_id": "", "expression": "", "id": "succeeded", "label": "", "metric": [object.union(n_metric("SuccessfulInvocationAttempts")[0], {"unit": ""})], "period": null, "return_data": false},
	{"account_id": "", "expression": "100 * succeeded / attempts", "id": "rate", "label": "成功した試行の割合", "metric": [], "period": null, "return_data": true},
]

test_pass_notification_rate_queries_in_real_provider_shape if {
	count(n_msgs(n_with({"success-rate": with_after(n_rate_alarm, "metric_query", n_queries_real)}))) == 0
}

# 空の文字列を「書いていない」と読むのは、その欄だけである。値の在る欄と、文字列でない欄は、実の形でも落ちる。
test_violation_notification_rate_queries_in_real_provider_shape if {
	every qs in [
		json.patch(n_queries_real, [{"op": "replace", "path": "/0/account_id", "value": "210987654321"}]),
		json.patch(n_queries_real, [{"op": "replace", "path": "/0/expression", "value": "attempts"}]),
		json.patch(n_queries_real, [{"op": "replace", "path": "/1/metric/0/unit", "value": "Bytes"}]),
		json.patch(n_queries_real, [{"op": "replace", "path": "/2/expression", "value": ""}]),
		json.patch(n_queries_real, [{"op": "replace", "path": "/0/period", "value": 60}]),
		json.patch(n_queries_real, [{"op": "replace", "path": "/0/metric/0/period", "value": 0}]),
		json.patch(n_queries_real, [{"op": "replace", "path": "/1/metric/0/stat", "value": ""}]),
	] {
		n_msgs(n_with({"success-rate": with_after(n_rate_alarm, "metric_query", qs)})) == {n_rate_msg}
	}
}

n_rate_msg := sprintf("[PLAN-SECTOOL-12] %s の式が、rule tabp-security-sec-guardduty の SuccessfulInvocationAttempts と InvocationAttempts の 300 秒の合計の百分率ではありません", [ndecl.alarms["success-rate"]])

test_violation_notification_rate_queries if {
	every qs in [
		[],
		array.slice(n_queries, 0, 2),
		json.patch(n_queries, [{"op": "replace", "path": "/0/expression", "value": "succeeded / attempts"}]),
		json.patch(n_queries, [{"op": "replace", "path": "/0/return_data", "value": false}]),
		json.patch(n_queries, [{"op": "replace", "path": "/1/metric/0/metric_name", "value": "Invocations"}]),
		json.patch(n_queries, [{"op": "replace", "path": "/2/metric/0/dimensions", "value": {}}]),
		json.patch(n_queries, [{"op": "replace", "path": "/2/metric/0/period", "value": 60}]),
		json.patch(n_queries, [{"op": "replace", "path": "/1/metric/0/stat", "value": "Average"}]),
		json.patch(n_queries, [{"op": "replace", "path": "/1/return_data", "value": true}]),
		json.patch(n_queries, [{"op": "replace", "path": "/1/account_id", "value": "210987654321"}]),
		json.patch(n_queries, [{"op": "replace", "path": "/0/period", "value": 60}]),
		json.patch(n_queries, [{"op": "replace", "path": "/2/metric/0/unit", "value": "Bytes"}]),
		array.concat(n_queries, [{"id": "extra", "expression": "attempts", "return_data": false, "metric": []}]),
	] {
		n_msgs(n_with({"success-rate": with_after(n_rate_alarm, "metric_query", qs)})) == {n_rate_msg}
	}
}

test_violation_notification_undeclared_in_module if {
	every x in [
		rc(concat("", [ndecl.module, "aws_cloudwatch_event_rule.extra"]), "aws_cloudwatch_event_rule", {"name": "tabp-security-sec-guardduty2"}),
		rc(concat("", [ndecl.module, "aws_sqs_queue.extra"]), "aws_sqs_queue", {"name": "tabp-security-sec-guardduty2-dlq"}),
		rc(concat("", [ndecl.module, "aws_cloudwatch_metric_alarm.extra"]), "aws_cloudwatch_metric_alarm", {"alarm_name": "outside"}),
		rc(concat("", [ndecl.module, "aws_sqs_queue_policy.extra"]), "aws_sqs_queue_policy", {"policy": "{}"}),
		rc(concat("", [ndecl.module, "aws_cloudwatch_event_target.extra"]), "aws_cloudwatch_event_target", {"rule": "other", "arn": "arn:aws:sns:ap-northeast-1:123456789012:other"}),
		rc(concat("", [ndecl.module, "aws_sqs_queue_redrive_policy.extra"]), "aws_sqs_queue_redrive_policy", {"redrive_policy": "{}"}),
		rc(concat("", [ndecl.module, "aws_sqs_queue_redrive_allow_policy.extra"]), "aws_sqs_queue_redrive_allow_policy", {"redrive_allow_policy": "{}"}),
		rc(concat("", [ndecl.module, "aws_cloudwatch_composite_alarm.extra"]), "aws_cloudwatch_composite_alarm", {"alarm_name": "x"}),
	] {
		n_msgs(array.concat(n_valid, [x])) == {sprintf("[PLAN-SECTOOL-13] %s の下の %s が、宣言 security_tooling.notification にありません", [ndecl.module, x.address])}
	}
}

test_violation_notification_declared_outside_module if {
	got := n_decl_msgs({"notification": object.union(ndecl, {"module": "module.other."})})
	count({m | some m in got; startswith(m, "[PLAN-SECTOOL-13] 宣言した ")}) == 8
}

test_pass_notification_other_types_in_module if {
	x := rc(concat("", [ndecl.module, "aws_cloudwatch_log_group.extra"]), "aws_cloudwatch_log_group", {"name": "x"})
	count(n_msgs(array.concat(n_valid, [x]))) == 0
}

# 在る資源の plan（変更の無い plan）は、state から読み戻した値を after に持つ。実の Provider は、書かない文字列の欄を空の文字列、
# alarm の period を 0、dimensions を空の map で読み戻す。
n_read(rc_value, overrides) := json.patch(rc_value, array.concat(
	[{"op": "replace", "path": "/change/actions", "value": ["no-op"]}],
	[{"op": "add", "path": sprintf("/change/after/%s", [k]), "value": v} | some k, v in overrides],
))

n_rule_read := n_read(n_rule, {"event_bus_name": "default", "schedule_expression": "", "role_arn": ""})

n_target_read := n_read(n_target, {"event_bus_name": "default", "role_arn": "", "input": "", "input_path": ""})

n_count_alarm_read(kind) := n_read(n_count_alarm(kind), {"unit": "", "extended_statistic": ""})

n_queries_read := [json.patch(q, [{"op": "replace", "path": "/period", "value": 0}]) | some q in n_queries_real]

n_rate_alarm_read := n_read(n_rate_alarm, {"namespace": "", "metric_name": "", "statistic": "", "unit": "", "extended_statistic": "", "period": 0, "dimensions": {}, "metric_query": n_queries_read})

n_read_parts := {
	"rule": n_rule_read,
	"target": n_target_read,
	"failed": n_count_alarm_read("failed"),
	"dlq-sent": n_count_alarm_read("dlq-sent"),
	"dlq-failed": n_count_alarm_read("dlq-failed"),
	"success-rate": n_rate_alarm_read,
}

test_pass_notification_existing_resources_shape if {
	count(n_msgs(n_with(n_read_parts))) == 0
}

# object.union は object の値を再帰で合わせるので、1つの鍵を丸ごと差し替える形で組む。
n_read_with(key, x) := object.union(object.remove(n_read_parts, [key]), {key: x})

n_read_only(key, attr, value, id) if {
	got := n_msgs(n_with(n_read_with(key, with_after(n_read_parts[key], attr, value))))
	count(got) == 1
	every m in got { startswith(m, id) }
}

# 読み替えるのは、書かない欄の空の値だけである。値の在る欄は、在る資源の形でも落ちる。
test_violation_notification_existing_rule if {
	n_read_only("rule", "schedule_expression", "rate(5 minutes)", "[PLAN-SECTOOL-09]")
	n_read_only("rule", "role_arn", "arn:aws:iam::123456789012:role/x", "[PLAN-SECTOOL-09]")
	n_read_only("rule", "name", "", "[PLAN-SECTOOL-09]")
	n_read_only("rule", "state", "", "[PLAN-SECTOOL-09]")
	n_read_only("rule", "event_bus_name", "", "[PLAN-SECTOOL-09]")
	n_read_only("rule", "event_pattern", "", "[PLAN-SECTOOL-09]")
}

test_violation_notification_existing_target if {
	n_read_only("target", "role_arn", "arn:aws:iam::123456789012:role/x", "[PLAN-SECTOOL-10]")
	n_read_only("target", "input", "{}", "[PLAN-SECTOOL-10]")
	n_read_only("target", "input_path", "$.detail", "[PLAN-SECTOOL-10]")
	n_read_only("target", "arn", "", "[PLAN-SECTOOL-10]")
	n_read_only("target", "dead_letter_config", [{"arn": ""}], "[PLAN-SECTOOL-10]")
	n_read_only("target", "retry_policy", [{"maximum_event_age_in_seconds": 0, "maximum_retry_attempts": 0}], "[PLAN-SECTOOL-10]")
}

test_violation_notification_existing_count_alarms if {
	every kind in ["failed", "dlq-sent", "dlq-failed"] {
		n_read_only(kind, "unit", "Bytes", "[PLAN-SECTOOL-12]")
		n_read_only(kind, "extended_statistic", "p99", "[PLAN-SECTOOL-12]")
		n_read_only(kind, "namespace", "", "[PLAN-SECTOOL-12]")
		n_read_only(kind, "metric_name", "", "[PLAN-SECTOOL-12]")
		n_read_only(kind, "statistic", "", "[PLAN-SECTOOL-12]")
		n_read_only(kind, "period", 0, "[PLAN-SECTOOL-12]")
		n_read_only(kind, "dimensions", {}, "[PLAN-SECTOOL-12]")
		n_read_only(kind, "period", "0", "[PLAN-SECTOOL-12]")
		n_read_only(kind, "dimensions", [], "[PLAN-SECTOOL-12]")
		n_read_only(kind, "threshold", 0, "[PLAN-SECTOOL-12]")
		n_read_only(kind, "alarm_name", "", "[PLAN-SECTOOL-12]")
	}
}

test_violation_notification_existing_rate_alarm if {
	n_read_only("success-rate", "namespace", "AWS/Events", "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "metric_name", "FailedInvocations", "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "statistic", "Sum", "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "unit", "Percent", "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "extended_statistic", "p99", "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "period", 300, "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "dimensions", {"RuleName": "tabp-security-sec-guardduty"}, "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "period", "0", "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "dimensions", [], "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "namespace", 0, "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "threshold", 0, "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "treat_missing_data", "", "[PLAN-SECTOOL-12]")
	n_read_only("success-rate", "metric_query", [], "[PLAN-SECTOOL-12]")
}

test_violation_notification_existing_rate_queries if {
	every qs in [
		json.patch(n_queries_read, [{"op": "replace", "path": "/0/period", "value": 60}]),
		json.patch(n_queries_read, [{"op": "replace", "path": "/0/metric/0/period", "value": 0}]),
		json.patch(n_queries_read, [{"op": "replace", "path": "/1/metric/0/dimensions", "value": {}}]),
		json.patch(n_queries_read, [{"op": "replace", "path": "/1/metric/0/namespace", "value": ""}]),
		json.patch(n_queries_read, [{"op": "replace", "path": "/1/metric/0/metric_name", "value": ""}]),
		json.patch(n_queries_read, [{"op": "replace", "path": "/0/period", "value": "0"}]),
		json.patch(n_queries_read, [{"op": "replace", "path": "/2/expression", "value": ""}]),
		json.patch(n_queries_read, [{"op": "replace", "path": "/2/return_data", "value": false}]),
	] {
		n_msgs(n_with(n_read_with("success-rate", with_after(n_rate_alarm_read, "metric_query", qs)))) == {n_rate_msg}
	}
}
