package plan.sns_topic_policy_test

import data.plan.fixture
import data.plan.sns_topic_policy as gate

arn := "arn:aws:sns:ap-northeast-1:123456789012:tabp-sandbox-ops-notification"

topic_address := "module.x.module.sns.aws_sns_topic.this"

policy_address := "module.x.module.sns.aws_sns_topic_policy.this"

tls_statement := {
	"Sid": "DenyInsecureTransport",
	"Effect": "Deny",
	"Principal": "*",
	"Action": "sns:Publish",
	"Resource": arn,
	"Condition": {"Bool": {"aws:SecureTransport": "false"}},
}

allow(service) := {
	"Effect": "Allow",
	"Principal": {"Service": sprintf("%s.amazonaws.com", [service])},
	"Action": "sns:Publish",
	"Resource": arn,
	"Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}},
}

alarm_deny := {
	"Sid": "DenyCloudWatchPublishFromOtherAlarms",
	"Effect": "Deny",
	"Principal": {"Service": "cloudwatch.amazonaws.com"},
	"Action": "sns:Publish",
	"Resource": arn,
	"Condition": {"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-*"}},
}

rule_deny := {
	"Sid": "DenyEventsPublishFromOtherRules",
	"Effect": "Deny",
	"Principal": {"Service": "events.amazonaws.com"},
	"Action": "sns:Publish",
	"Resource": arn,
	"Condition": {"ArnNotLike": {"aws:SourceArn": "arn:aws:events:ap-northeast-1:123456789012:rule/tabp-*"}},
}

budget_deny := {
	"Sid": "DenyBudgetsPublishFromOtherBudgets",
	"Effect": "Deny",
	"Principal": {"Service": "budgets.amazonaws.com"},
	"Action": "sns:Publish",
	"Resource": arn,
	"Condition": {"ArnNotLike": {"aws:SourceArn": "arn:aws:budgets::123456789012:budget/tabp-*"}},
}

good := [tls_statement, budget_deny, alarm_deny, rule_deny, allow("budgets"), allow("cloudwatch"), allow("costalerts"), allow("events")]

topic := {"address": topic_address, "type": "aws_sns_topic", "change": {"actions": ["create"], "after": {"arn": arn, "policy": null}, "after_unknown": {}}}

policy(address, statements) := {
	"address": address,
	"type": "aws_sns_topic_policy",
	"change": {"actions": ["create"], "after": {"arn": arn, "policy": json.marshal({"Version": "2012-10-17", "Statement": statements})}, "after_unknown": {}},
}

messages(rcs) := msgs if {
	msgs := gate.deny with input as fixture.plan(rcs)
}

with_statements(statements) := messages([topic, policy(policy_address, statements)])

test_pass_service_publishers_and_tls_deny if {
	count(with_statements(good)) == 0
}

test_pass_tls_deny_only if {
	count(with_statements([tls_statement])) == 0
}

test_pass_aws_star_principal_in_deny if {
	count(with_statements([object.union(tls_statement, {"Principal": {"AWS": "*"}})])) == 0
}

test_violation_unreadable_policy if {
	rc := {"address": policy_address, "type": "aws_sns_topic_policy", "change": {"actions": ["create"], "after": {"arn": arn}, "after_unknown": {"policy": true}}}
	fixture.has("[PLAN-SNS-00] p.json: module.x.module.sns.aws_sns_topic_policy.this の policy が plan で決まらない", messages([topic, rc]))
}

test_violation_unknown_policy_arn if {
	rc := json.patch(policy(policy_address, good), [{"op": "remove", "path": "/change/after/arn"}])
	fixture.has("[PLAN-SNS-00] p.json: module.x.module.sns.aws_sns_topic_policy.this の arn が plan で決まりません", messages([topic, rc]))
}

test_violation_missing_tls_deny if {
	every statements in [
		[allow("cloudwatch")],
		[object.union(tls_statement, {"Condition": {"Bool": {"aws:SecureTransport": "true"}}})],
		[object.union(tls_statement, {"Principal": {"Service": "events.amazonaws.com"}})],
		[object.union(tls_statement, {"Action": "sns:Subscribe"})],
		[object.union(tls_statement, {"Resource": "*"})],
		[object.union(tls_statement, {"Effect": "Allow"})],
	] {
		fixture.has("[PLAN-SNS-01] p.json: module.x.module.sns.aws_sns_topic_policy.this が、TLS でない sns:Publish", with_statements(statements))
	}
}

test_violation_non_service_principal if {
	every p in ["*", {"AWS": "*"}, {"AWS": "arn:aws:iam::123456789012:root"}, {"Service": "events.amazonaws.com", "AWS": "*"}, {"Service": "*"}] {
		fixture.has("[PLAN-SNS-02] p.json: module.x.module.sns.aws_sns_topic_policy.this の Allow の Principal", with_statements([tls_statement, object.union(allow("events"), {"Principal": p})]))
	}
}

test_violation_not_principal if {
	s := object.union(object.remove(allow("events"), ["Principal"]), {"NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"}})
	fixture.has("[PLAN-SNS-02] p.json: module.x.module.sns.aws_sns_topic_policy.this の Allow の Principal", with_statements([tls_statement, s]))
}

test_violation_action_beyond_publish if {
	every a in ["sns:*", ["sns:Publish", "sns:Subscribe"], "SNS:Subscribe", "*"] {
		fixture.has("[PLAN-SNS-03] p.json: module.x.module.sns.aws_sns_topic_policy.this の Allow の Action が sns:Publish だけではありません", with_statements([tls_statement, object.union(allow("events"), {"Action": a})]))
	}
	s := object.union(object.remove(allow("events"), ["Action"]), {"NotAction": "sns:Subscribe"})
	fixture.has("[PLAN-SNS-03] p.json: module.x.module.sns.aws_sns_topic_policy.this の Allow の Action が sns:Publish だけではありません", with_statements([tls_statement, s]))
}

test_pass_action_case_insensitive if {
	count(with_statements([tls_statement, rule_deny, object.union(allow("events"), {"Action": ["SNS:Publish"]})])) == 0
}

test_violation_resource_beyond_topic if {
	every res in ["*", "arn:aws:sns:ap-northeast-1:123456789012:*", [arn, "arn:aws:sns:ap-northeast-1:123456789012:other"]] {
		fixture.has("[PLAN-SNS-03] p.json: module.x.module.sns.aws_sns_topic_policy.this の Allow の Resource が Topic の ARN", with_statements([tls_statement, object.union(allow("events"), {"Resource": res})]))
	}
}

test_violation_condition_not_fixed_own_account if {
	every c in [
		null,
		{},
		{"StringEquals": {"aws:SourceAccount": "210987654321"}},
		{"StringEquals": {"aws:SourceAccount": ["123456789012", "210987654321"]}},
		{"StringLike": {"aws:SourceAccount": "123456789012"}},
		{"StringEquals": {"aws:SourceAccount": "123456789012"}, "ArnLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:*"}},
		{"StringEquals": {"aws:SourceAccount": "123456789012", "aws:SourceOrgID": "o-abc"}},
		{"StringEquals": {"aws:SourceOwner": "123456789012"}},
	] {
		s := object.union(object.remove(allow("events"), ["Condition"]), {"Condition": c})
		fixture.has("[PLAN-SNS-04] p.json: module.x.module.sns.aws_sns_topic_policy.this の Allow の Condition が、Topic のアカウント 123456789012", with_statements([tls_statement, s]))
	}
	s := object.remove(allow("events"), ["Condition"])
	fixture.has("[PLAN-SNS-04] p.json: module.x.module.sns.aws_sns_topic_policy.this の Allow の Condition", with_statements([tls_statement, s]))
}

test_violation_topic_without_policy if {
	fixture.has("[PLAN-SNS-05] p.json: Topic module.x.module.sns.aws_sns_topic.this を指す Topic Policy が 0 件です", messages([topic]))
}

test_violation_second_policy_on_topic if {
	fixture.has(
		"[PLAN-SNS-05] p.json: Topic module.x.module.sns.aws_sns_topic.this を指す Topic Policy が 2 件です",
		messages([topic, policy(policy_address, good), policy("module.evil.aws_sns_topic_policy.x", [tls_statement])]),
	)
}

test_violation_unknown_topic_arn if {
	t := {"address": topic_address, "type": "aws_sns_topic", "change": {"actions": ["create"], "after": {}, "after_unknown": {"arn": true}}}
	fixture.has("[PLAN-SNS-05] p.json: Topic module.x.module.sns.aws_sns_topic.this の arn が plan で決まらない", messages([t, policy(policy_address, good)]))
}

test_violation_policy_on_topic_outside_input if {
	fixture.has("[PLAN-SNS-05] p.json: module.x.module.sns.aws_sns_topic_policy.this が、入力に無い Topic", messages([policy(policy_address, good)]))
}

test_pass_removed_topic_is_not_checked if {
	t := {"address": topic_address, "type": "aws_sns_topic", "change": {"actions": ["delete"], "before": {"arn": arn}, "after": null}}
	count(messages([t])) == 0
}

test_violation_malformed_policy_arn if {
	every bad in ["arn:aws:sns", "tabp-sandbox-ops-notification", "arn:aws:sns:ap-northeast-1:12345:t"] {
		rc := json.patch(policy(policy_address, good), [{"op": "replace", "path": "/change/after/arn", "value": bad}])
		fixture.has(sprintf("[PLAN-SNS-00] p.json: module.x.module.sns.aws_sns_topic_policy.this の arn %s が SNS の Topic の ARN の形ではありません", [bad]), messages([topic, rc]))
	}
}

test_violation_empty_statement if {
	fixture.has("[PLAN-SNS-01] p.json: module.x.module.sns.aws_sns_topic_policy.this が、TLS でない sns:Publish", with_statements([]))
}

test_pass_forgotten_policy_is_not_read if {
	rc := {"address": policy_address, "type": "aws_sns_topic_policy", "change": {"actions": ["forget"], "before": {"arn": arn}, "after": null}}
	msgs := messages([topic, policy("module.x.module.sns.aws_sns_topic_policy.next", good), rc])
	count(msgs) == 0
}

sns06 := "[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が CloudWatch の publish を許すのに"

test_pass_no_alarm_deny_without_cloudwatch if {
	count(with_statements([tls_statement, budget_deny, rule_deny, allow("budgets"), allow("events")])) == 0
}

test_pass_no_name_deny_for_costalerts if {
	count(with_statements([tls_statement, allow("costalerts")])) == 0
}

test_violation_events_without_rule_deny if {
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が EventBridge の publish を許すのに、名前が Topic の project の接頭辞で始まらない rule を拒む Deny（ArnNotLike aws:SourceArn = arn:aws:events:ap-northeast-1:123456789012:rule/tabp-*）を持ちません", with_statements([tls_statement, allow("events")]))
}

test_violation_budgets_without_budget_deny if {
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が Budgets の publish を許すのに、名前が Topic の project の接頭辞で始まらない budget を拒む Deny（ArnNotLike aws:SourceArn = arn:aws:budgets::123456789012:budget/tabp-*）を持ちません", with_statements([tls_statement, allow("budgets")]))
}

sns06_events := "[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が EventBridge の publish を許すのに"

sns06_budgets := "[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が Budgets の publish を許すのに"

test_violation_malformed_rule_deny if {
	every v in [
		"arn:aws:events:ap-northeast-1:123456789012:rule/*",
		"arn:aws:events:ap-northeast-1:123456789012:rule/tabp-",
		"arn:aws:events:us-east-1:123456789012:rule/tabp-*",
		"arn:aws:events:ap-northeast-1:210987654321:rule/tabp-*",
		"arn:aws:events:ap-northeast-1:123456789012:rule/other-*",
		"arn:aws:events:ap-northeast-1:123456789012:rule:tabp-*",
		"arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-*",
	] {
		fixture.has(sns06_events, with_statements([tls_statement, object.union(rule_deny, {"Condition": {"ArnNotLike": {"aws:SourceArn": v}}}), allow("events")]))
	}
}

test_violation_malformed_budget_deny if {
	every v in [
		"arn:aws:budgets::123456789012:budget/*",
		"arn:aws:budgets::123456789012:budget/tabp-",
		"arn:aws:budgets:ap-northeast-1:123456789012:budget/tabp-*",
		"arn:aws:budgets::210987654321:budget/tabp-*",
		"arn:aws:budgets::123456789012:budget/other-*",
		"arn:aws:budgets::123456789012:*",
	] {
		fixture.has(sns06_budgets, with_statements([tls_statement, object.union(budget_deny, {"Condition": {"ArnNotLike": {"aws:SourceArn": v}}}), allow("budgets")]))
	}
}

test_violation_rule_deny_on_other_principal if {
	fixture.has(sns06_events, with_statements([tls_statement, object.union(rule_deny, {"Principal": {"Service": "budgets.amazonaws.com"}}), allow("events")]))
}

test_violation_extra_events_deny_beside_correct_one if {
	extra := object.union(rule_deny, {"Sid": "Extra", "Condition": {"ArnNotLike": {"aws:SourceArn": "arn:aws:events:ap-northeast-1:123456789012:rule/other-*"}}})
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、EventBridge の主体に、名前の接頭辞で限る1文のほかの Deny を持ちます（Extra）", with_statements(array.concat(good, [extra])))
}

test_violation_two_budget_denies if {
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、Budgets の主体の名前の接頭辞の Deny を2つ以上持ちます", with_statements(array.concat(good, [object.union(budget_deny, {"Sid": "Twice"})])))
}

test_prefix_of_reads_topic_project_for_each_sender if {
	every svc in ["budgets", "cloudwatch", "events"] {
		gate.prefix_at("p.json", arn, svc) == "tabp-" with input as fixture.plan([topic, policy(policy_address, good)])
	}
}

test_prefix_of_undefined_without_that_senders_deny if {
	statements := [tls_statement, alarm_deny, allow("cloudwatch"), allow("events"), allow("budgets")]
	gate.prefix_at("p.json", arn, "cloudwatch") == "tabp-" with input as fixture.plan([topic, policy(policy_address, statements)])
	not gate.prefix_at("p.json", arn, "events") with input as fixture.plan([topic, policy(policy_address, statements)])
	not gate.prefix_at("p.json", arn, "budgets") with input as fixture.plan([topic, policy(policy_address, statements)])
}

test_violation_cloudwatch_without_alarm_deny if {
	fixture.has(sns06, with_statements([tls_statement, allow("cloudwatch")]))
}

test_violation_cloudwatch_in_service_list_without_alarm_deny if {
	s := object.union(allow("events"), {"Principal": {"Service": ["events.amazonaws.com", "cloudwatch.amazonaws.com"]}})
	fixture.has(sns06, with_statements([tls_statement, s]))
}

test_violation_malformed_alarm_deny if {
	every c in [
		{"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:*"}},
		{"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp*"}},
		{"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:ta*bp-*"}},
		{"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-"}},
		{"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:us-east-1:123456789012:alarm:tabp-*"}},
		{"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:210987654321:alarm:tabp-*"}},
		{"ArnNotLike": {"aws:SourceArn": "arn:aws-us-gov:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-*"}},
		{"ArnNotLike": {"aws:SourceArn": ["arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-*"]}},
		{"StringNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-*"}},
		{"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-*"}, "Null": {"aws:SourceArn": "false"}},
	] {
		fixture.has(sns06, with_statements([tls_statement, object.union(alarm_deny, {"Condition": c}), allow("cloudwatch")]))
	}
}

test_violation_alarm_deny_wrong_shape if {
	every patch in [
		{"Effect": "Allow"},
		{"Principal": "*"},
		{"Principal": {"Service": "events.amazonaws.com"}},
		{"Action": ["sns:Publish", "sns:Subscribe"]},
		{"Resource": "*"},
	] {
		fixture.has(sns06, with_statements([tls_statement, object.union(alarm_deny, patch), allow("cloudwatch")]))
	}
}

test_violation_alarm_deny_other_project_prefix if {
	c := {"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:itpaab-*"}}
	fixture.has(sns06, with_statements([tls_statement, object.union(alarm_deny, {"Condition": c}), allow("cloudwatch")]))
}

test_violation_extra_cloudwatch_deny_beside_correct_one if {
	extra := object.union(alarm_deny, {"Sid": "Extra", "Condition": {"ArnNotLike": {"aws:SourceArn": ["arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:other-*"]}}})
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、CloudWatch の主体に、名前の接頭辞で限る1文のほかの Deny を持ちます（Extra）", with_statements(array.concat(good, [extra])))
}

test_violation_extra_cloudwatch_deny_in_service_list if {
	extra := object.union(alarm_deny, {"Sid": "Extra", "Principal": {"Service": ["events.amazonaws.com", "cloudwatch.amazonaws.com"]}})
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、CloudWatch の主体に、名前の接頭辞で限る1文のほかの Deny を持ちます（Extra）", with_statements(array.concat(good, [extra])))
}

test_violation_two_alarm_denies if {
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、CloudWatch の主体の名前の接頭辞の Deny を2つ以上持ちます", with_statements(array.concat(good, [object.union(alarm_deny, {"Sid": "Twice"})])))
}

test_alarm_prefix_of_reads_topic_project if {
	gate.alarm_prefix_at("p.json", arn) == "tabp-" with input as fixture.plan([topic, policy(policy_address, good)])
}

test_alarm_prefix_of_undefined_without_alarm_deny if {
	not gate.alarm_prefix_at("p.json", arn) with input as fixture.plan([topic, policy(policy_address, [tls_statement, allow("events")])])
}

test_alarm_prefix_of_needs_policy_attached_to_that_topic if {
	other := "arn:aws:sns:ap-northeast-1:123456789012:tabp-sandbox-other"
	attached_elsewhere := json.patch(policy(policy_address, good), [{"op": "replace", "path": "/change/after/arn", "value": other}])
	other_topic := json.patch(topic, [{"op": "replace", "path": "/change/after/arn", "value": other}])
	not gate.alarm_prefix_at("p.json", arn) with input as fixture.plan([topic, other_topic, attached_elsewhere])
}

test_violation_extra_star_deny_on_publish if {
	extra := {"Sid": "DenyAll", "Effect": "Deny", "Principal": "*", "Action": "sns:Publish", "Resource": arn}
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、CloudWatch の主体に、名前の接頭辞で限る1文のほかの Deny を持ちます（DenyAll）", with_statements(array.concat(good, [extra])))
}

test_pass_tls_deny_with_aws_star_is_not_extra if {
	count(with_statements([object.union(tls_statement, {"Principal": {"AWS": "*"}}), alarm_deny, allow("cloudwatch")])) == 0
}

test_alarm_prefix_of_reads_policy_with_unknown_attachment if {
	unknown := json.patch(policy(policy_address, good), [{"op": "remove", "path": "/change/after/arn"}])
	named_topic := object.union(topic, {"change": {"after": {"name": "tabp-sandbox-ops-notification"}}})
	gate.alarm_prefix_at("p.json", arn) == "tabp-" with input as fixture.plan([named_topic, unknown])
}

test_violation_extra_wildcard_action_deny if {
	every action in ["sns:*", "*", "SNS:Pub*"] {
		extra := object.union(alarm_deny, {"Sid": "Wild", "Action": action, "Condition": {"Bool": {"aws:ViaAWSService": "true"}}})
		fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、CloudWatch の主体に、名前の接頭辞で限る1文のほかの Deny を持ちます（Wild）", with_statements(array.concat(good, [extra])))
	}
}

test_pass_deny_on_other_action_is_not_counted if {
	count(with_statements(array.concat(good, [object.union(alarm_deny, {"Sid": "Sub", "Action": "sns:Subscribe", "Condition": {"Bool": {"aws:ViaAWSService": "true"}}})]))) == 0
}

test_alarm_prefix_of_unknown_attachment_needs_topic_in_same_module if {
	unknown := json.patch(policy(policy_address, good), [{"op": "remove", "path": "/change/after/arn"}])
	other_module_topic := object.union(json.patch(topic, [{"op": "replace", "path": "/address", "value": "module.z.module.sns.aws_sns_topic.this"}]), {"change": {"after": {"name": "tabp-sandbox-ops-notification"}}})
	not gate.alarm_prefix_at("p.json", arn) with input as fixture.plan([other_module_topic, unknown])
}

test_alarm_prefix_of_unknown_attachment_needs_topic_name_match if {
	unknown := json.patch(policy(policy_address, good), [{"op": "remove", "path": "/change/after/arn"}])
	renamed_topic := object.union(topic, {"change": {"after": {"name": "tabp-sandbox-other"}}})
	not gate.alarm_prefix_at("p.json", arn) with input as fixture.plan([renamed_topic, unknown])
}

test_violation_not_action_deny_reaching_publish if {
	extra := {"Sid": "NotSub", "Effect": "Deny", "Principal": {"Service": "events.amazonaws.com"}, "NotAction": "sns:Subscribe", "Resource": arn}
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、EventBridge の主体に、名前の接頭辞で限る1文のほかの Deny を持ちます（NotSub）", with_statements(array.concat(good, [extra])))
}

test_pass_not_action_deny_excluding_publish if {
	extra := {"Sid": "NotPub", "Effect": "Deny", "Principal": {"Service": "events.amazonaws.com"}, "NotAction": ["sns:Publish"], "Resource": arn, "Condition": {"Bool": {"aws:ViaAWSService": "true"}}}
	count(with_statements(array.concat(good, [extra]))) == 0
}

test_violation_not_principal_deny if {
	extra := {"Sid": "NotP", "Effect": "Deny", "NotPrincipal": {"Service": "cloudwatch.amazonaws.com"}, "Action": "sns:Publish", "Resource": arn}
	msgs := with_statements(array.concat(good, [extra]))
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、Budgets の主体に、名前の接頭辞で限る1文のほかの Deny を持ちます（NotP）", msgs)
	fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、EventBridge の主体に、名前の接頭辞で限る1文のほかの Deny を持ちます（NotP）", msgs)
	not fixture.has("[PLAN-SNS-06] p.json: module.x.module.sns.aws_sns_topic_policy.this が、CloudWatch の主体に", msgs)
}

test_prefix_at_reads_only_same_path if {
	files := [
		{"path": "p.json", "contents": {"plan_format_version": "1.2", "resource_changes": [topic, policy(policy_address, good)]}},
		{"path": "q.json", "contents": {"plan_format_version": "1.2", "resource_changes": []}},
	]
	gate.prefix_at("p.json", arn, "events") == "tabp-" with input as files
	not gate.prefix_at("q.json", arn, "events") with input as files
	gate.in_plan_at("p.json", arn) with input as files
	not gate.in_plan_at("q.json", arn) with input as files
}

# 付け先の arn が決まらない Policy は、同じ plan のファイルの、同じ module・同じ名前の Topic にだけ結ぶ。
test_prefix_at_unknown_attachment_needs_topic_in_same_path if {
	unknown := json.patch(policy(policy_address, good), [{"op": "remove", "path": "/change/after/arn"}])
	named_topic := json.patch(topic, [{"op": "replace", "path": "/change/after", "value": {"name": "tabp-sandbox-ops-notification", "policy": null}}])
	split_files := [
		{"path": "p.json", "contents": {"plan_format_version": "1.2", "resource_changes": [unknown]}},
		{"path": "q.json", "contents": {"plan_format_version": "1.2", "resource_changes": [named_topic]}},
	]
	not gate.prefix_at("p.json", arn, "events") with input as split_files
	not gate.in_plan_at("p.json", arn) with input as split_files
	gate.in_plan_at("q.json", arn) with input as split_files
	same_file := [{"path": "p.json", "contents": {"plan_format_version": "1.2", "resource_changes": [unknown, named_topic]}}]
	gate.prefix_at("p.json", arn, "events") == "tabp-" with input as same_file
	gate.in_plan_at("p.json", arn) with input as same_file
}

test_prefix_at_undefined_with_more_than_one_sender_deny if {
	twice := array.concat(good, [object.union(rule_deny, {"Sid": "Twice"})])
	not gate.prefix_at("p.json", arn, "events") with input as fixture.plan([topic, policy(policy_address, twice)])
	extra := array.concat(good, [{"Sid": "NotSub", "Effect": "Deny", "Principal": {"Service": "events.amazonaws.com"}, "NotAction": "sns:Subscribe", "Resource": arn}])
	not gate.prefix_at("p.json", arn, "events") with input as fixture.plan([topic, policy(policy_address, extra)])
	gate.prefix_at("p.json", arn, "budgets") == "tabp-" with input as fixture.plan([topic, policy(policy_address, extra)])
}

gov_arn := "arn:aws-us-gov:sns:us-gov-west-1:123456789012:tabp-sandbox-ops-notification"

gov_policy(statements) := {
	"address": policy_address,
	"type": "aws_sns_topic_policy",
	"change": {"actions": ["create"], "after": {"arn": gov_arn, "policy": json.marshal({"Version": "2012-10-17", "Statement": statements})}, "after_unknown": {}},
}

gov_deny(service, source) := {"Sid": "D", "Effect": "Deny", "Principal": {"Service": service}, "Action": "sns:Publish", "Resource": gov_arn, "Condition": {"ArnNotLike": {"aws:SourceArn": source}}}

test_prefix_at_follows_topic_partition if {
	gov_topic := json.patch(topic, [{"op": "replace", "path": "/change/after/arn", "value": gov_arn}])
	ok := [
		gov_deny("events.amazonaws.com", "arn:aws-us-gov:events:us-gov-west-1:123456789012:rule/tabp-*"),
		gov_deny("budgets.amazonaws.com", "arn:aws-us-gov:budgets::123456789012:budget/tabp-*"),
	]
	gate.prefix_at("p.json", gov_arn, "events") == "tabp-" with input as fixture.plan([gov_topic, gov_policy(ok)])
	gate.prefix_at("p.json", gov_arn, "budgets") == "tabp-" with input as fixture.plan([gov_topic, gov_policy(ok)])
	wrong := [
		gov_deny("events.amazonaws.com", "arn:aws:events:us-gov-west-1:123456789012:rule/tabp-*"),
		gov_deny("budgets.amazonaws.com", "arn:aws:budgets::123456789012:budget/tabp-*"),
	]
	not gate.prefix_at("p.json", gov_arn, "events") with input as fixture.plan([gov_topic, gov_policy(wrong)])
	not gate.prefix_at("p.json", gov_arn, "budgets") with input as fixture.plan([gov_topic, gov_policy(wrong)])
}
