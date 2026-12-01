package plan.log_group_test

import data.plan.fixture
import data.plan.log_group as p

group_address := "module.audit_evidence.module.access_log.aws_cloudwatch_log_group.this"

policy_address := "module.audit_evidence.module.access_log.aws_cloudwatch_log_resource_policy.this"

arn := "arn:aws:logs:ap-northeast-1:111111111111:log-group:tabp-x-access-log"

source := "arn:aws:logs:ap-northeast-1:111111111111:delivery-source:tabp-x-access-log"

group(actions, after, unknown) := {
	"address": group_address,
	"mode": "managed",
	"type": "aws_cloudwatch_log_group",
	"change": {"actions": actions, "before": null, "after": after, "after_unknown": unknown},
}

statement := {
	"Sid": "AWSLogDeliveryWrite",
	"Effect": "Allow",
	"Principal": {"Service": "delivery.logs.amazonaws.com"},
	"Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
	"Resource": concat("", [arn, ":log-stream:*"]),
	"Condition": {
		"StringEquals": {"aws:SourceAccount": "111111111111"},
		"ArnLike": {"aws:SourceArn": [source]},
	},
}

# object.union は入れ子の object を併せるので、差し替える要素は先に外す。
with_element(key, value) := object.union(object.remove(statement, [key]), {key: value})

policy_with(after, unknown) := {
	"address": policy_address,
	"mode": "managed",
	"type": "aws_cloudwatch_log_resource_policy",
	"change": {"actions": ["create"], "before": null, "after": after, "after_unknown": unknown},
}

policy(s) := policy_with({"resource_arn": arn, "policy_document": json.marshal({"Version": "2012-10-17", "Statement": [s]})}, {})

retained := {"retention_in_days": 365}

clean := [group(["create"], retained, {}), policy(statement)]

messages(rcs) := msgs if {
	msgs := p.deny with input as fixture.plan(rcs)
}

only(rcs, prefix) if {
	msgs := messages(rcs)
	count(msgs) > 0
	every m in msgs { startswith(m, prefix) }
}

test_pass_vended_log_group if {
	count(messages(clean)) == 0
}

test_pass_retention_kept_actions if {
	every actions in [["update"], ["no-op"], ["delete", "create"], ["create", "delete"]] {
		count(messages([group(actions, {"retention_in_days": 1}, {}), policy(statement)])) == 0
	}
}

test_pass_delete_and_forget_are_not_checked if {
	every actions in [["delete"], ["forget"]] {
		rc := object.union(group(actions, null, {}), {"address": "module.y.aws_cloudwatch_log_group.this"})
		count(messages(array.concat(clean, [rc]))) == 0
	}
}

test_pass_account_scoped_policy_is_not_checked if {
	account := policy_with({"policy_name": "route53-query-logging", "policy_document": json.marshal({"Statement": [{"Effect": "Allow", "Principal": {"Service": "route53.amazonaws.com"}, "Action": "logs:*", "Resource": "*"}]})}, {})
	count(messages(array.concat(clean, [object.union(account, {"address": "module.dns.aws_cloudwatch_log_resource_policy.this"})]))) == 0
}

test_pass_case_insensitive_condition_keys if {
	s := with_element("Condition", {"StringEquals": {"AWS:SourceAccount": "111111111111"}, "ArnEquals": {"aws:sourcearn": source}})
	count(messages([group(["create"], retained, {}), policy(s)])) == 0
}

test_violation_declaration_missing if {
	msgs := p.deny with input as fixture.plan(clean) with data.policy_plan.log_group as {"log_groups": [], "resource_policies": [""]}
	fixture.has("[PLAN-LOGS-00] 宣言 log_group.log_groups", msgs)
	fixture.has("[PLAN-LOGS-00] 宣言 log_group.resource_policies", msgs)
}

test_violation_declared_resource_absent if {
	fixture.has("[PLAN-LOGS-00] 宣言した Log Group", messages([policy(statement)]))
	fixture.has("[PLAN-LOGS-00] 宣言した resource_arn を持つ resource policy", messages([group(["create"], retained, {})]))
}

test_violation_declared_policy_without_resource_arn if {
	unscoped := policy_with({"policy_name": "x", "policy_document": "{}"}, {})
	fixture.has("[PLAN-LOGS-00] 宣言した resource_arn を持つ resource policy", messages([group(["create"], retained, {}), unscoped]))
}

test_violation_retention_not_positive if {
	every after in [{}, {"retention_in_days": null}, {"retention_in_days": 0}, {"retention_in_days": "365"}, {"retention_in_days": -1}] {
		only([group(["create"], after, {}), policy(statement)], "[PLAN-LOGS-01]")
	}
}

test_violation_retention_unknown if {
	only([group(["create"], {}, {"retention_in_days": true}), policy(statement)], "[PLAN-LOGS-04]")
}

test_violation_resource_arn_unknown if {
	rc := policy_with({"policy_document": json.marshal({"Statement": [statement]})}, {"resource_arn": true})
	only([group(["create"], retained, {}), rc], "[PLAN-LOGS-04]")
}

test_violation_resource_arn_not_log_group if {
	rc := policy_with({"resource_arn": "arn:aws:s3:::b", "policy_document": json.marshal({"Statement": [statement]})}, {})
	fixture.has("[PLAN-LOGS-02]", messages([group(["create"], retained, {}), rc]))
}

test_violation_principal_not_service if {
	every principal in ["*", {"AWS": "arn:aws:iam::111111111111:root"}, {"Service": "*"}, {"Service": ["delivery.logs.amazonaws.com"], "AWS": "*"}] {
		only([group(["create"], retained, {}), policy(with_element("Principal", principal))], "[PLAN-LOGS-02]")
	}
}

test_violation_condition_operator if {
	every condition in [
		{"StringEqualsIfExists": {"aws:SourceAccount": "111111111111"}, "ArnLike": {"aws:SourceArn": source}},
		{"StringEquals": {"aws:SourceAccount": "111111111111"}, "StringLike": {"aws:SourceArn": source}},
		{"StringEquals": {"aws:SourceAccount": "111111111111"}, "ArnLike": {"aws:SourceArn": source}, "Null": {"aws:SourceArn": "false"}},
		{"StringEquals": {"aws:SourceAccount": "111111111111"}, "ForAnyValue:ArnLike": {"aws:SourceArn": source}},
	] {
		fixture.has("[PLAN-LOGS-02]", messages([group(["create"], retained, {}), policy(with_element("Condition", condition))]))
	}
}

test_violation_source_account if {
	every account in [[], "222222222222", ["111111111111", "222222222222"]] {
		s := with_element("Condition", {"StringEquals": {"aws:SourceAccount": account}, "ArnLike": {"aws:SourceArn": source}})
		only([group(["create"], retained, {}), policy(s)], "[PLAN-LOGS-02]")
	}
	s := with_element("Condition", {"ArnLike": {"aws:SourceArn": source}})
	only([group(["create"], retained, {}), policy(s)], "[PLAN-LOGS-02]")
}

test_violation_source_arn if {
	every v in [
		"arn:aws:logs:ap-northeast-1:111111111111:delivery-source:*",
		"arn:aws:logs:ap-northeast-1:111111111111:delivery-source:tabp-?",
		"arn:aws:logs:ap-northeast-1:${aws:PrincipalAccount}:delivery-source:x",
		"arn:aws:logs:ap-northeast-1:222222222222:delivery-source:x",
		"arn:aws:logs:us-east-1:111111111111:delivery-source:x",
		"arn:aws-cn:logs:ap-northeast-1:111111111111:delivery-source:x",
		"arn:aws:logs:ap-northeast-1:111111111111:log-group:x",
		"arn:aws:s3:::b",
		"arn:aws:logs:ap-northeast-1:111111111111:delivery-source:",
	] {
		s := with_element("Condition", {"StringEquals": {"aws:SourceAccount": "111111111111"}, "ArnLike": {"aws:SourceArn": v}})
		only([group(["create"], retained, {}), policy(s)], "[PLAN-LOGS-02]")
	}
	s := with_element("Condition", {"StringEquals": {"aws:SourceAccount": "111111111111"}})
	only([group(["create"], retained, {}), policy(s)], "[PLAN-LOGS-02]")
}

test_violation_action if {
	every action in ["logs:*", ["logs:PutLogEvents", "logs:DeleteLogGroup"], "*"] {
		only([group(["create"], retained, {}), policy(with_element("Action", action))], "[PLAN-LOGS-03]")
	}
}

test_violation_not_elements if {
	s := object.union(statement, {"NotResource": "arn:aws:logs:ap-northeast-1:111111111111:log-group:other"})
	fixture.has("[PLAN-LOGS-03]", messages([group(["create"], retained, {}), policy(s)]))
}

test_violation_resource if {
	every resource in [
		"*",
		concat("", [arn, ":*"]),
		[concat("", [arn, ":log-stream:*"]), "arn:aws:logs:ap-northeast-1:111111111111:log-group:other:log-stream:*"],
		[],
	] {
		only([group(["create"], retained, {}), policy(with_element("Resource", resource))], "[PLAN-LOGS-03]")
	}
}
