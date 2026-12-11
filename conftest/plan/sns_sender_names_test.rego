package plan.sns_sender_names_test

import data.plan.fixture
import data.plan.sns_sender_names as p

topic := "arn:aws:sns:ap-northeast-1:123456789012:tabp-sandbox-ops-notification"

statement(sid, effect, service, condition) := {"Sid": sid, "Effect": effect, "Principal": {"Service": service}, "Action": "sns:Publish", "Resource": topic, "Condition": condition}

allow(service) := statement(sprintf("Allow%s", [service]), "Allow", service, {"StringEquals": {"aws:SourceAccount": "123456789012"}})

policy_doc(statements) := {
	"address": "module.ops_notification.module.sns.aws_sns_topic_policy.this",
	"type": "aws_sns_topic_policy",
	"change": {
		"actions": ["create"], "after": {"arn": topic, "policy": json.marshal({"Version": "2012-10-17", "Statement": array.concat(
			[{"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "sns:Publish", "Resource": topic, "Condition": {"Bool": {"aws:SecureTransport": "false"}}}],
			statements,
		)})},
		"after_unknown": {},
	},
}

budget_deny := statement("DenyBudgetsPublishFromOtherBudgets", "Deny", "budgets.amazonaws.com", {"ArnNotLike": {"aws:SourceArn": "arn:aws:budgets::123456789012:budget/tabp-*"}})

rule_deny := statement("DenyEventsPublishFromOtherRules", "Deny", "events.amazonaws.com", {"ArnNotLike": {"aws:SourceArn": "arn:aws:events:ap-northeast-1:123456789012:rule/tabp-*"}})

good_policy := policy_doc([budget_deny, rule_deny, allow("budgets.amazonaws.com"), allow("events.amazonaws.com")])

topic_rc := {"address": "module.ops_notification.module.sns.aws_sns_topic.this", "type": "aws_sns_topic", "change": {"actions": ["update"], "after": {"arn": topic, "policy": null}, "after_unknown": {}}}

budget(name, topics) := {
	"address": "module.finops.module.budget.aws_budgets_budget.this",
	"type": "aws_budgets_budget",
	"change": {
		"actions": ["create"], "after": {"name": name, "notification": [
			{"notification_type": "ACTUAL", "subscriber_sns_topic_arns": topics},
			{"notification_type": "FORECASTED", "subscriber_sns_topic_arns": topics},
		]},
		"after_unknown": {},
	},
}

target(rule, arn) := {
	"address": "module.notification.aws_cloudwatch_event_target.this",
	"type": "aws_cloudwatch_event_target",
	"change": {"actions": ["create"], "after": {"rule": rule, "arn": arn}, "after_unknown": {}},
}

budget01 := "[PLAN-SNSNAME-01] p.json: module.finops.module.budget.aws_budgets_budget.this"

rule02 := "[PLAN-SNSNAME-02] p.json: module.notification.aws_cloudwatch_event_target.this"

test_pass_names_within_topic_prefix if {
	count(p.deny) == 0 with input as fixture.plan([topic_rc, good_policy, budget("tabp-sandbox-monthly-cost", [topic]), target("tabp-security-sec-guardduty", topic)])
}

test_pass_no_budget_or_target if {
	count(p.deny) == 0 with input as fixture.plan([topic_rc, good_policy])
}

test_pass_sender_to_topic_outside_plan if {
	other := "arn:aws:sns:ap-northeast-1:123456789012:other-topic"
	count(p.deny) == 0 with input as fixture.plan([topic_rc, good_policy, budget("itae1-x", [other]), target("itae1-x", other)])
}

test_violation_budget_name_outside_topic_prefix if {
	msgs := p.deny with input as fixture.plan([topic_rc, good_policy, budget("itae1-sandbox-monthly-cost", [topic])])
	fixture.has(sprintf("%s の名前 itae1-sandbox-monthly-cost が、%s の Topic Policy の Deny の接頭辞 tabp- で始まらないので、通知が拒まれます", [budget01, topic]), msgs)
}

test_violation_rule_name_outside_topic_prefix if {
	msgs := p.deny with input as fixture.plan([topic_rc, good_policy, target("itae1-security-sec-guardduty", topic)])
	fixture.has(sprintf("%s の rule itae1-security-sec-guardduty が、%s の Topic Policy の Deny の接頭辞 tabp- で始まらないので、通知が拒まれます", [rule02, topic]), msgs)
}

test_violation_name_prefix_is_not_substring if {
	every name in ["xtabp-sandbox", "tabp", ""] {
		budget_msg := sprintf("%s の名前 %v が、%s の Topic Policy の Deny の接頭辞 tabp- で始まらないので、通知が拒まれます", [budget01, name, topic])
		budget_msg in p.deny with input as fixture.plan([topic_rc, good_policy, budget(name, [topic])])
		rule_msg := sprintf("%s の rule %v が、%s の Topic Policy の Deny の接頭辞 tabp- で始まらないので、通知が拒まれます", [rule02, name, topic])
		rule_msg in p.deny with input as fixture.plan([topic_rc, good_policy, target(name, topic)])
	}
}

test_violation_unknown_nested_budget_subscriber if {
	rc := json.patch(budget("tabp-x", []), [{"op": "replace", "path": "/change/after_unknown", "value": {"notification": [{"subscriber_sns_topic_arns": [true]}]}}])
	msg := sprintf("%s の notification が plan で決まらないので、通知先の Topic の Deny の接頭辞と名前を照らせません", [budget01])
	msg in p.deny with input as fixture.plan([topic_rc, good_policy, rc])
}

test_violation_budget_name_checked_against_later_notification if {
	other := "arn:aws:sns:ap-northeast-1:123456789012:other-topic"
	rc := json.patch(budget("itae1-x", [other]), [{"op": "replace", "path": "/change/after/notification/1/subscriber_sns_topic_arns", "value": [topic]}])
	msg := sprintf("%s の名前 itae1-x が、%s の Topic Policy の Deny の接頭辞 tabp- で始まらないので、通知が拒まれます", [budget01, topic])
	msg in p.deny with input as fixture.plan([topic_rc, good_policy, rc])
}

# 同じ plan に Topic Policy が在っても、文書が読めない（JSON でない・決まらない）と、送り手の Deny の接頭辞を読めない。
test_violation_unreadable_policy_in_plan if {
	bad_json := json.patch(good_policy, [{"op": "replace", "path": "/change/after/policy", "value": "{not json"}])
	unknown := json.patch(good_policy, [{"op": "remove", "path": "/change/after/policy"}, {"op": "replace", "path": "/change/after_unknown", "value": {"policy": true}}])
	every doc in [bad_json, unknown] {
		msgs := p.deny with input as fixture.plan([topic_rc, doc, budget("tabp-x", [topic]), target("tabp-x", topic)])
		sprintf("%s の宛先 %s の Topic Policy から、Budgets の Deny の接頭辞を同じ plan で読めないので、名前が接頭辞で始まるかを確かめられません", [budget01, topic]) in msgs
		sprintf("%s の宛先 %s の Topic Policy から、EventBridge の Deny の接頭辞を同じ plan で読めないので、rule の名前が接頭辞で始まるかを確かめられません", [rule02, topic]) in msgs
	}
}

test_violation_unknown_budget_attributes if {
	every attr in ["name", "notification"] {
		rc := json.patch(budget("tabp-x", [topic]), [{"op": "replace", "path": "/change/after_unknown", "value": {attr: true}}])
		fixture.has(sprintf("%s の %s が plan で決まらない", [budget01, attr]), p.deny) with input as fixture.plan([topic_rc, good_policy, rc])
	}
}

test_violation_unknown_target_attributes if {
	every attr in ["arn", "rule", "event_bus_name"] {
		rc := json.patch(target("tabp-x", topic), [{"op": "replace", "path": "/change/after_unknown", "value": {attr: true}}])
		fixture.has(sprintf("%s の %s が plan で決まらない", [rule02, attr]), p.deny) with input as fixture.plan([topic_rc, good_policy, rc])
	}
}

# 宛先の Topic が同じ plan に在るのに、送り手の Deny を読めない（Policy が無い・その送り手の Deny が無い・接頭辞が違う）と、名前の
# 検査が黙る。
test_violation_topic_in_plan_without_readable_sender_deny if {
	every policies in [
		[],
		[policy_doc([allow("budgets.amazonaws.com"), allow("events.amazonaws.com")])],
		[policy_doc([
			json.patch(budget_deny, [{"op": "replace", "path": "/Condition/ArnNotLike/aws:SourceArn", "value": "arn:aws:budgets::123456789012:budget/other-*"}]),
			json.patch(rule_deny, [{"op": "replace", "path": "/Condition/ArnNotLike/aws:SourceArn", "value": "arn:aws:events:ap-northeast-1:123456789012:rule/other-*"}]),
		])],
	] {
		msgs := p.deny with input as fixture.plan(array.concat(array.concat([topic_rc], policies), [budget("tabp-x", [topic]), target("tabp-x", topic)]))
		fixture.has(sprintf("%s の宛先 %s の Topic Policy から、Budgets の Deny の接頭辞を同じ plan で読めない", [budget01, topic]), msgs)
		fixture.has(sprintf("%s の宛先 %s の Topic Policy から、EventBridge の Deny の接頭辞を同じ plan で読めない", [rule02, topic]), msgs)
	}
}

test_violation_only_cloudwatch_deny_does_not_cover_other_senders if {
	only_alarm := policy_doc([statement("DenyCloudWatchPublishFromOtherAlarms", "Deny", "cloudwatch.amazonaws.com", {"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-*"}})])
	msgs := p.deny with input as fixture.plan([topic_rc, only_alarm, budget("tabp-x", [topic]), target("tabp-x", topic)])
	msgs == {
		sprintf("%s の宛先 %s の Topic Policy から、Budgets の Deny の接頭辞を同じ plan で読めないので、名前が接頭辞で始まるかを確かめられません", [budget01, topic]),
		sprintf("%s の宛先 %s の Topic Policy から、EventBridge の Deny の接頭辞を同じ plan で読めないので、rule の名前が接頭辞で始まるかを確かめられません", [rule02, topic]),
	}
}

test_pass_sender_in_other_file_than_topic if {
	files := [
		{"path": "p.json", "contents": {"plan_format_version": "1.2", "resource_changes": [topic_rc, good_policy]}},
		{"path": "q.json", "contents": {"plan_format_version": "1.2", "resource_changes": [budget("itae1-x", [topic]), target("itae1-x", topic)]}},
	]
	count(p.deny) == 0 with input as files
}

test_violation_target_on_custom_bus if {
	rc := json.patch(target("tabp-x", topic), [{"op": "add", "path": "/change/after/event_bus_name", "value": "tabp-bus"}])
	fixture.has(sprintf("%s の event_bus_name tabp-bus が default でない", [rule02]), p.deny) with input as fixture.plan([topic_rc, good_policy, rc])
}

test_pass_target_on_default_bus if {
	rc := json.patch(target("tabp-x", topic), [{"op": "add", "path": "/change/after/event_bus_name", "value": "default"}])
	count(p.deny) == 0 with input as fixture.plan([topic_rc, good_policy, rc])
}

test_pass_unknown_bus_on_target_to_other_destination if {
	rc := json.patch(target("x", "arn:aws:sqs:ap-northeast-1:123456789012:q"), [{"op": "replace", "path": "/change/after_unknown", "value": {"event_bus_name": true, "rule": true}}])
	count(p.deny) == 0 with input as fixture.plan([topic_rc, good_policy, rc])
}
