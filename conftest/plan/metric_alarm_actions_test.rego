package plan.metric_alarm_actions_test

import data.plan.fixture
import data.plan.metric_alarm_actions as p

topic := "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-ops-notification"

alarm(after, unknown) := {
	"address": "module.x.aws_cloudwatch_metric_alarm.this",
	"type": "aws_cloudwatch_metric_alarm",
	"change": {"actions": ["create"], "after": after, "after_unknown": unknown},
}

actions(a, o, i) := {"alarm_actions": a, "ok_actions": o, "insufficient_data_actions": i}

ids(rcs) := found if {
	found := {substring(m, 0, 15) | some m in p.deny} with input as fixture.plan(rcs)
}

test_pass_single_topic if {
	count(p.deny) == 0 with input as fixture.plan([alarm(actions([topic], [topic], [topic]), {})])
}

test_pass_no_alarm if {
	count(p.deny) == 0 with input as fixture.plan([fixture.doc("aws_iam_role_policy", "module.x.aws_iam_role_policy.this", "policy", {"Statement": []})])
}

test_violation_action_missing_or_extra if {
	other := "arn:aws:sns:ap-northeast-1:123456789012:other"
	every after in [
		actions([], [topic], [topic]),
		actions([topic], [], [topic]),
		actions([topic], [topic], []),
		{"alarm_actions": [topic], "ok_actions": [topic]},
		actions([topic, other], [topic], [topic]),
		actions([topic], [other], [topic]),
		actions([topic], [topic], ["arn:aws:autoscaling:ap-northeast-1:123456789012:scalingPolicy:x"]),
		actions(["arn:aws:sns:ap-northeast-1:123456789012:t.fifo"], ["arn:aws:sns:ap-northeast-1:123456789012:t.fifo"], ["arn:aws:sns:ap-northeast-1:123456789012:t.fifo"]),
	] {
		"[PLAN-ALARM-01]" in ids([alarm(after, {})])
	}
}

test_violation_action_unknown if {
	"[PLAN-ALARM-01]" in ids([alarm(actions([topic], [topic], []), {"insufficient_data_actions": true})])
}

test_violation_each_action_unknown if {
	every attr in ["alarm_actions", "ok_actions", "insufficient_data_actions"] {
		every unknown in [true, [true]] {
			found := p.deny with input as fixture.plan([alarm(object.union(actions([topic], [topic], [topic]), {attr: []}), {attr: unknown})])
			some m in found
			contains(m, sprintf("の %s が plan で決まらない", [attr]))
		}
	}
}

test_violation_action_not_sns_arn if {
	every bad in ["", "arn:aws:sns:ap-northeast-1:1234:t", "arn:aws-cn:sns:cn-north-1:123456789012:t.fifo"] {
		found := p.deny with input as fixture.plan([alarm(actions([bad], [bad], [bad]), {})])
		some m in found
		contains(m, "SNS の Topic の ARN ではありません")
	}
}

# 作成の plan の形。Topic と alarm を同じ plan で作っても、modules/sns の topic_arn は名前から組むので action は決まる。
created_topic := {
	"address": "module.ops_notification.module.sns.aws_sns_topic.this",
	"type": "aws_sns_topic",
	"change": {"actions": ["create"], "after": {"name": "tabp-log-archive-ops-notification"}, "after_unknown": {"arn": true, "id": true}},
}

created_topic_arn := "arn:aws:sns:ap-northeast-1:111111111111:tabp-log-archive-ops-notification"

# 作成の plan では、Topic Policy の付け先の arn も決まらない。文書の Resource は名前から組むので決まる。
created_policy := {
	"address": "module.ops_notification.module.sns.aws_sns_topic_policy.this",
	"type": "aws_sns_topic_policy",
	"change": {
		"actions": ["create"], "after": {"policy": json.marshal({"Version": "2012-10-17", "Statement": [
			{"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "sns:Publish", "Resource": created_topic_arn, "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
			{"Sid": "DenyCloudWatchPublishFromOtherAlarms", "Effect": "Deny", "Principal": {"Service": "cloudwatch.amazonaws.com"}, "Action": "sns:Publish", "Resource": created_topic_arn, "Condition": {"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:tabp-*"}}},
			{"Sid": "AllowCloudWatchPublish", "Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"}, "Action": "sns:Publish", "Resource": created_topic_arn, "Condition": {"StringEquals": {"aws:SourceAccount": "111111111111"}}},
		]})},
		"after_unknown": {"arn": true, "id": true},
	},
}

test_pass_created_with_topic_arn_from_name if {
	rc := object.union(alarm(actions([created_topic_arn], [created_topic_arn], [created_topic_arn]), {"arn": true, "id": true, "tags_all": true}), {"change": {"after": {"alarm_name": "tabp-log-archive-audit"}}})
	count(p.deny) == 0 with input as fixture.plan([created_topic, created_policy, rc])
}

test_violation_created_alarm_name_outside_prefix if {
	rc := object.union(alarm(actions([created_topic_arn], [created_topic_arn], [created_topic_arn]), {"arn": true, "id": true, "tags_all": true}), {"change": {"after": {"alarm_name": "itae1-log-archive-audit"}}})
	fixture.has(sprintf("[PLAN-ALARM-02] p.json: module.x.aws_cloudwatch_metric_alarm.this の名前 itae1-log-archive-audit が、%s の Topic Policy の Deny の接頭辞 tabp- で始まらない", [created_topic_arn]), p.deny) with input as fixture.plan([created_topic, created_policy, rc])
}

test_violation_created_topic_without_policy if {
	rc := alarm(actions([created_topic_arn], [created_topic_arn], [created_topic_arn]), {"arn": true, "id": true, "tags_all": true})
	fixture.has(sprintf("[PLAN-ALARM-02] p.json: module.x.aws_cloudwatch_metric_alarm.this の宛先 %s の Topic Policy から、CloudWatch の Deny の接頭辞を同じ plan で読めない", [created_topic_arn]), p.deny) with input as fixture.plan([created_topic, rc])
}

# Topic の arn を action に渡すと、作成の plan で3つとも決まらない。
test_violation_created_with_topic_arn_attribute if {
	rc := alarm({}, {"alarm_actions": true, "ok_actions": true, "insufficient_data_actions": true, "arn": true, "id": true})
	found := p.deny with input as fixture.plan([created_topic, rc])
	count(found) == 3
	every m in found { startswith(m, "[PLAN-ALARM-01] p.json: module.x.aws_cloudwatch_metric_alarm.this の ") }
}

topic_policy_with_alarm_deny := {
	"address": "module.ops_notification.module.sns.aws_sns_topic_policy.this",
	"type": "aws_sns_topic_policy",
	"change": {
		"actions": ["create"], "after": {"arn": topic, "policy": json.marshal({"Version": "2012-10-17", "Statement": [
			{"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "sns:Publish", "Resource": topic, "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
			{"Sid": "DenyCloudWatchPublishFromOtherAlarms", "Effect": "Deny", "Principal": {"Service": "cloudwatch.amazonaws.com"}, "Action": "sns:Publish", "Resource": topic, "Condition": {"ArnNotLike": {"aws:SourceArn": "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-*"}}},
			{"Sid": "AllowCloudWatchPublish", "Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"}, "Action": "sns:Publish", "Resource": topic, "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}}},
		]})},
		"after_unknown": {},
	},
}

named(name) := object.union(actions([topic], [topic], [topic]), {"alarm_name": name})

alarm02 := "[PLAN-ALARM-02] p.json: module.x.aws_cloudwatch_metric_alarm.this の名前"

test_pass_alarm_name_with_topic_prefix if {
	count(p.deny) == 0 with input as fixture.plan([topic_policy_with_alarm_deny, alarm(named("tabp-log-archive-audit-delivery"), {})])
}

test_pass_alarm_without_topic_policy_in_plan if {
	count(p.deny) == 0 with input as fixture.plan([alarm(named("itae1-sandbox-audit"), {})])
}

test_violation_alarm_name_outside_topic_prefix if {
	msgs := p.deny with input as fixture.plan([topic_policy_with_alarm_deny, alarm(named("itae1-log-archive-audit"), {})])
	fixture.has(sprintf("%s itae1-log-archive-audit が、%s の Topic Policy の Deny の接頭辞 tabp- で始まらないので、alarm_actions の通知が拒まれます", [alarm02, topic]), msgs)
	count([m | some m in msgs; startswith(m, alarm02)]) == 3
}

test_violation_alarm_name_prefix_is_not_substring if {
	every name in ["xtabp-log-archive", "tabp", ""] {
		msgs := p.deny with input as fixture.plan([topic_policy_with_alarm_deny, alarm(named(name), {})])
		fixture.has(alarm02, msgs)
	}
}

topic_rc := {"address": "module.ops_notification.module.sns.aws_sns_topic.this", "type": "aws_sns_topic", "change": {"actions": ["update"], "after": {"arn": topic, "policy": null}, "after_unknown": {}}}

unreadable := "[PLAN-ALARM-02] p.json: module.x.aws_cloudwatch_metric_alarm.this の宛先"

test_pass_topic_and_readable_policy_in_plan if {
	count(p.deny) == 0 with input as fixture.plan([topic_rc, topic_policy_with_alarm_deny, alarm(named("tabp-log-archive-audit"), {})])
}

test_violation_topic_in_plan_without_readable_policy if {
	unknown_doc := json.patch(topic_policy_with_alarm_deny, [{"op": "remove", "path": "/change/after/policy"}, {"op": "add", "path": "/change/after_unknown", "value": {"policy": true}}])
	other_arn := json.patch(topic_policy_with_alarm_deny, [{"op": "replace", "path": "/change/after/arn", "value": "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-other"}])
	every rcs in [
		[topic_rc, alarm(named("itae1-x"), {})],
		[topic_rc, unknown_doc, alarm(named("itae1-x"), {})],
		[topic_rc, other_arn, alarm(named("itae1-x"), {})],
	] {
		msgs := p.deny with input as fixture.plan(rcs)
		fixture.has(sprintf("%s %s の Topic Policy から、CloudWatch の Deny の接頭辞を同じ plan で読めない", [unreadable, topic]), msgs)
	}
}

noop(rc) := json.patch(rc, [{"op": "replace", "path": "/change/actions", "value": ["no-op"]}])

test_pass_noop_topic_and_policy_with_changed_alarm if {
	count(p.deny) == 0 with input as fixture.plan([noop(topic_rc), noop(topic_policy_with_alarm_deny), alarm(named("tabp-log-archive-audit"), {})])
}

test_violation_noop_topic_and_policy_with_alarm_outside_prefix if {
	fixture.has(alarm02, p.deny) with input as fixture.plan([noop(topic_rc), noop(topic_policy_with_alarm_deny), alarm(named("itae1-log-archive-audit"), {})])
}

test_violation_readable_policy_with_wrong_prefix_deny if {
	wrong := json.patch(topic_policy_with_alarm_deny, [{"op": "replace", "path": "/change/after/policy", "value": replace(topic_policy_with_alarm_deny.change.after.policy, "alarm:tabp-*", "alarm:other-*")}])
	fixture.has(sprintf("%s %s の Topic Policy から、CloudWatch の Deny の接頭辞を同じ plan で読めない", [unreadable, topic]), p.deny) with input as fixture.plan([topic_rc, wrong, alarm(named("tabp-log-archive-audit"), {})])
}

test_violation_noop_topic_without_policy if {
	fixture.has(sprintf("%s %s の Topic Policy から、CloudWatch の Deny の接頭辞を同じ plan で読めない", [unreadable, topic]), p.deny) with input as fixture.plan([noop(topic_rc), alarm(named("tabp-log-archive-audit"), {})])
}

test_pass_known_topic_with_same_name_in_other_region if {
	other_region := json.patch(topic_rc, [{"op": "replace", "path": "/change/after/arn", "value": "arn:aws:sns:us-east-1:123456789012:tabp-log-archive-ops-notification"}])
	named_other := object.union(other_region, {"change": {"after": {"name": "tabp-log-archive-ops-notification"}}})
	count(p.deny) == 0 with input as fixture.plan([named_other, alarm(named("tabp-log-archive-audit"), {})])
}
