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
	# with は object を既存の宣言へ併せるので、キーの欠落は policy_plan ごと差し替えて作る。
	absent := p.deny with input as fixture.plan(clean) with data.policy_plan as object.remove(data.policy_plan, ["log_group"])
	fixture.has("[PLAN-LOGS-00] 宣言 log_group.log_groups", absent)
	fixture.has("[PLAN-LOGS-00] 宣言 log_group.resource_policies", absent)
	every decl in [
		{"log_groups": [], "resource_policies": [""]},
		{"log_groups": "x", "resource_policies": [1]},
		{"log_groups": [group_address, ""], "resource_policies": null},
	] {
		msgs := p.deny with input as fixture.plan(clean) with data.policy_plan.log_group as decl
		fixture.has("[PLAN-LOGS-00] 宣言 log_group.log_groups", msgs)
		fixture.has("[PLAN-LOGS-00] 宣言 log_group.resource_policies", msgs)
	}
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
	every v in [
		"arn:aws:s3:::b",
		"arn:aws:logs:ap-northeast-1:111111111111:log-group",
		"arn:aws:sns:ap-northeast-1:111111111111:log-group:x",
		"arn:aws:logs:ap-northeast-1:111111111111:destination:x",
		"arn:aws:logs:ap-northeast-1:111111111111:log-group:x:log-stream:y",
		"xrn:aws:logs:ap-northeast-1:111111111111:log-group:x",
	] {
		rc := policy_with({"resource_arn": v, "policy_document": json.marshal({"Statement": [statement]})}, {})
		fixture.has(concat("", ["[PLAN-LOGS-02] p.json: ", policy_address, " の resource_arn ", v, " が Log Group の ARN ではありません"]), messages([group(["create"], retained, {}), rc]))
	}
}

test_violation_principal_not_service if {
	every principal in [
		"*",
		{"AWS": "arn:aws:iam::111111111111:root"},
		{"Service": "*"},
		{"Service": "evil.example.com"},
		{"Service": "*.amazonaws.com"},
		{"Service": "logs?.amazonaws.com"},
		{"Service": []},
		{"Service": ["delivery.logs.amazonaws.com"], "AWS": "*"},
	] {
		fixture.has("[PLAN-LOGS-02] p.json: module.audit_evidence.module.access_log.aws_cloudwatch_log_resource_policy.this の文 AWSLogDeliveryWrite の Principal", messages([group(["create"], retained, {}), policy(with_element("Principal", principal))]))
	}
}

test_violation_condition_operator if {
	every condition in [
		{"StringEqualsIfExists": {"aws:SourceAccount": "111111111111"}, "ArnLike": {"aws:SourceArn": source}},
		{"StringEquals": {"aws:SourceAccount": "111111111111"}, "StringLike": {"aws:SourceArn": source}},
		{"StringEquals": {"aws:SourceAccount": "111111111111"}, "ArnLike": {"aws:SourceArn": source}, "Null": {"aws:SourceArn": source}},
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
	every k in ["NotAction", "NotResource", "NotPrincipal"] {
		s := object.union(statement, {k: "x"})
		fixture.has(sprintf("[PLAN-LOGS-03] p.json: %s の文 AWSLogDeliveryWrite が %s を持ちます", [policy_address, k]), messages([group(["create"], retained, {}), policy(s)]))
	}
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

test_violation_policy_document_unreadable if {
	every rc in [
		policy_with({"resource_arn": arn, "policy_document": "not json"}, {}),
		policy_with({"resource_arn": arn}, {"policy_document": true}),
		policy_with({"resource_arn": arn}, {}),
	] {
		fixture.has("[PLAN-LOGS-04] p.json: module.audit_evidence.module.access_log.aws_cloudwatch_log_resource_policy.this の policy_document", messages([group(["create"], retained, {}), rc]))
	}
}

test_violation_resource_arn_wildcard_name if {
	every v in [
		"arn:aws:logs:ap-northeast-1:111111111111:log-group:tabp-*",
		"arn:aws:logs:ap-northeast-1:111111111111:log-group:tabp-?",
		"arn:aws:logs:ap-northeast-1:111111111111:log-group:*",
		"arn:aws:logs:ap-northeast-1:111111111111:log-group:",
	] {
		s := with_element("Resource", concat("", [v, ":log-stream:*"]))
		rc := policy_with({"resource_arn": v, "policy_document": json.marshal({"Statement": [s]})}, {})
		fixture.has("[PLAN-LOGS-02]", messages([group(["create"], retained, {}), rc]))
	}
}

test_pass_resource_arn_with_trailing_wildcard_suffix if {
	rc := policy_with({"resource_arn": concat("", [arn, ":*"]), "policy_document": json.marshal({"Statement": [statement]})}, {})
	count(messages([group(["create"], retained, {}), rc])) == 0
}

test_pass_other_service_principal if {
	s := object.union(with_element("Principal", {"Service": "es.amazonaws.com"}), {"Condition": {"StringEquals": {"aws:SourceAccount": "111111111111"}, "ArnLike": {"aws:SourceArn": "arn:aws:es:ap-northeast-1:111111111111:domain/x"}}})
	count(messages([group(["create"], retained, {}), policy(s)])) == 0
}

test_violation_delivery_principal_needs_delivery_source if {
	other := "arn:aws:es:ap-northeast-1:111111111111:domain/x"
	every principal in [{"Service": "delivery.logs.amazonaws.com"}, {"Service": ["es.amazonaws.com", "delivery.logs.amazonaws.com"]}] {
		s := object.union(with_element("Principal", principal), {"Condition": {"StringEquals": {"aws:SourceAccount": "111111111111"}, "ArnLike": {"aws:SourceArn": other}}})
		only([group(["create"], retained, {}), policy(s)], "[PLAN-LOGS-02]")
	}
}

test_pass_data_source if {
	rc := {"address": "data.aws_cloudwatch_log_group.this", "mode": "data", "type": "aws_cloudwatch_log_group", "change": {"actions": ["read"], "before": null, "after": {}, "after_unknown": {}}}
	count(messages(array.concat(clean, [rc]))) == 0
}

test_pass_deny_statement_is_not_checked if {
	deny := {"Effect": "Deny", "Principal": "*", "Action": "logs:*", "Resource": "*"}
	rc := policy_with({"resource_arn": arn, "policy_document": json.marshal({"Statement": [statement, deny]})}, {})
	count(messages([group(["create"], retained, {}), rc])) == 0
}

test_violation_names_offending_statement if {
	bad := object.union(with_element("Action", "logs:*"), {"Sid": "Bad"})
	rc := policy_with({"resource_arn": arn, "policy_document": json.marshal({"Statement": [statement, bad]})}, {})
	msgs := messages([group(["create"], retained, {}), rc])
	fixture.has(sprintf("[PLAN-LOGS-03] p.json: %s の文 Bad が Action", [policy_address]), msgs)
	count(msgs) == 1
}

test_pass_indexed_address_matches_declaration if {
	g := object.union(group(["create"], retained, {}), {"address": concat("", [group_address, "[0]"])})
	count(messages([g, policy(statement)])) == 0
}

test_violation_retention_per_log_group if {
	other := object.union(group(["create"], {"retention_in_days": 0}, {}), {"address": "module.y.aws_cloudwatch_log_group.this"})
	msgs := messages(array.concat(clean, [other]))
	fixture.has("[PLAN-LOGS-01] p.json: module.y.aws_cloudwatch_log_group.this", msgs)
	count(msgs) == 1
}

test_pass_operator_case_insensitive if {
	s := with_element("Condition", {"STRINGEQUALS": {"aws:SourceAccount": "111111111111"}, "arnlike": {"aws:SourceArn": source}})
	count(messages([group(["create"], retained, {}), policy(s)])) == 0
}

test_violation_policy_document_statement_shape if {
	every body in [
		{},
		[],
		"x",
		{"Statement": "x"},
		{"Statement": [1]},
		{"Statement": [object.remove(statement, ["Effect"])]},
		{"Statement": [object.union(statement, {"Effect": "allow"})]},
		{"Statement": [object.remove(statement, ["Action"])]},
	] {
		rc := policy_with({"resource_arn": arn, "policy_document": json.marshal(body)}, {})
		fixture.has(sprintf("[PLAN-LOGS-04] p.json: %s の policy_document", [policy_address]), messages([group(["create"], retained, {}), rc]))
	}
}

test_pass_empty_statement_list if {
	rc := policy_with({"resource_arn": arn, "policy_document": json.marshal({"Statement": []})}, {})
	count(messages([group(["create"], retained, {}), rc])) == 0
}

test_violation_condition_unknown_key if {
	s := with_element("Condition", {"StringEquals": {"aws:SourceAccount": "111111111111", "aws:PrincipalOrgID": "o-x"}, "ArnLike": {"aws:SourceArn": source}})
	fixture.has(sprintf("[PLAN-LOGS-02] p.json: %s の文 AWSLogDeliveryWrite の Condition が StringEquals の aws:PrincipalOrgID", [policy_address]), messages([group(["create"], retained, {}), policy(s)]))
}

test_violation_delivery_source_shape if {
	every v in [
		"arn:aws:s3:ap-northeast-1:111111111111:delivery-source:x",
		"arn:aws:logs:ap-northeast-1:111111111111:delivery-source:x:y",
		"xxx:aws:logs:ap-northeast-1:111111111111:delivery-source:x",
		"arn:aws:logs:ap-northeast-1:111111111111",
	] {
		s := with_element("Condition", {"StringEquals": {"aws:SourceAccount": "111111111111"}, "ArnLike": {"aws:SourceArn": v}})
		only([group(["create"], retained, {}), policy(s)], "[PLAN-LOGS-02]")
	}
}

test_violation_non_delivery_service_other_account if {
	s := object.union(with_element("Principal", {"Service": "es.amazonaws.com"}), {"Condition": {"StringEquals": {"aws:SourceAccount": "111111111111"}, "ArnLike": {"aws:SourceArn": "arn:aws:es:ap-northeast-1:222222222222:domain/x"}}})
	only([group(["create"], retained, {}), policy(s)], "[PLAN-LOGS-02]")
}

test_violation_declaration_not_array if {
	msgs := p.deny with input as fixture.plan(clean) with data.policy_plan as object.union(object.remove(data.policy_plan, ["log_group"]), {"log_group": {"log_groups": {"a": group_address}, "resource_policies": [policy_address]}})
	fixture.has("[PLAN-LOGS-00] 宣言 log_group.log_groups", msgs)
}

test_violation_after_null if {
	only([group(["create"], null, {}), policy(statement)], "[PLAN-LOGS-01]")
}

test_violation_names_each_policy if {
	other := "module.y.aws_cloudwatch_log_resource_policy.this"
	unreadable := object.union(policy_with({"resource_arn": arn, "policy_document": "not json"}, {}), {"address": other})
	msgs := messages(array.concat(clean, [unreadable]))
	fixture.has(sprintf("[PLAN-LOGS-04] p.json: %s の policy_document", [other]), msgs)
	count(msgs) == 1
	bad := object.union(policy(with_element("Action", "logs:*")), {"address": other})
	msgs2 := messages(array.concat(clean, [bad]))
	fixture.has(sprintf("[PLAN-LOGS-03] p.json: %s の文", [other]), msgs2)
	count(msgs2) == 1
}

test_violation_resource_absent if {
	only([group(["create"], retained, {}), policy(object.remove(statement, ["Resource"]))], "[PLAN-LOGS-03]")
}

# 作成の plan: resource_arn は未定で、configuration と plan の前に読んだ data から組む。
module_address := "module.audit_evidence.module.access_log"

created_group := object.union(group(["create"], {"retention_in_days": 365, "name": "tabp-x-access-log"}, {"arn": true}), {"module_address": module_address})

created_policy(s) := object.union(policy_with({"policy_document": json.marshal({"Version": "2012-10-17", "Statement": [s]})}, {"resource_arn": true}), {"module_address": module_address})

parent_refs := ["aws_cloudwatch_log_group.this.arn", "aws_cloudwatch_log_group.this"]

data_source(type, values) := {"address": concat("", [module_address, ".data.", type, ".current"]), "mode": "data", "type": type, "values": values}

known_data := [
	data_source("aws_partition", {"partition": "aws"}),
	data_source("aws_region", {"region": "ap-northeast-1"}),
	data_source("aws_caller_identity", {"account_id": "111111111111"}),
]

config_data(type, key) := {"address": concat("", ["data.", type, ".current"]), "mode": "data", "type": type, "name": "current", "provider_config_key": key}

config_resources(refs, group_key) := [
	{"address": "aws_cloudwatch_log_group.this", "mode": "managed", "type": "aws_cloudwatch_log_group", "name": "this", "provider_config_key": group_key},
	{"address": "aws_cloudwatch_log_resource_policy.this", "mode": "managed", "type": "aws_cloudwatch_log_resource_policy", "name": "this", "provider_config_key": group_key, "expressions": {"resource_arn": {"references": refs}}},
	config_data("aws_partition", "aws"),
	config_data("aws_region", "aws"),
	config_data("aws_caller_identity", "aws"),
]

created_contents(rcs, resources, prior_modules) := {
	"plan_format_version": "1.2",
	"resource_changes": rcs,
	"configuration": {"root_module": {"module_calls": {"audit_evidence": {"module": {"module_calls": {"access_log": {"module": {"resources": resources}}}}}}}},
	"prior_state": {"values": {"root_module": {"child_modules": [{"address": "module.audit_evidence", "child_modules": prior_modules}]}}},
}

created_plan(rcs, refs, data_sources) := [{"path": "p.json", "contents": created_contents(rcs, config_resources(refs, "aws"), [{"address": module_address, "resources": data_sources}])}]

created_messages(s, refs, data_sources) := msgs if {
	msgs := p.deny with input as created_plan([created_group, created_policy(s)], refs, data_sources)
}

custom_messages(rcs, resources, prior_modules) := msgs if {
	msgs := p.deny with input as [{"path": "p.json", "contents": created_contents(rcs, resources, prior_modules)}]
}

test_pass_unknown_resource_arn_built_from_the_parent if {
	count(created_messages(statement, parent_refs, known_data)) == 0
}

test_violation_unknown_resource_arn_with_other_reference if {
	every refs in [
		["aws_s3_bucket.this.arn", "aws_s3_bucket.this"],
		["aws_cloudwatch_log_group.other.arn", "aws_cloudwatch_log_group.other"],
		["aws_cloudwatch_log_group.this.arn", "aws_cloudwatch_log_group.this", "var.name"],
		["aws_cloudwatch_log_group.this.arn", "aws_cloudwatch_log_group.this", "aws_cloudwatch_log_group.other.arn"],
		["aws_cloudwatch_log_group.this.name", "aws_cloudwatch_log_group.this"],
	] {
		msgs := created_messages(statement, refs, known_data)
		fixture.has("[PLAN-LOGS-04]", msgs)
		every m in msgs { startswith(m, "[PLAN-LOGS-04]") }
	}
}

test_violation_unknown_resource_arn_without_reference if {
	every refs in [[], null] {
		fixture.has("[PLAN-LOGS-04]", created_messages(statement, refs, known_data))
	}
	no_config := p.deny with input as fixture.plan([created_group, created_policy(statement)])
	fixture.has("[PLAN-LOGS-04]", no_config)
}

test_violation_unknown_resource_arn_without_known_data if {
	every data_sources in [
		[],
		[known_data[0], known_data[1]],
		array.concat(known_data, [data_source("aws_caller_identity", {"account_id": "222222222222"})]),
		[known_data[0], known_data[1], data_source("aws_caller_identity", {"account_id": null})],
		[known_data[0], data_source("aws_region", {"name": "ap-northeast-1"}), known_data[2]],
	] {
		fixture.has("[PLAN-LOGS-04]", created_messages(statement, parent_refs, data_sources))
	}
}

test_violation_unknown_resource_arn_checks_the_built_arn if {
	other := with_element("Resource", "arn:aws:logs:ap-northeast-1:111111111111:log-group:tabp-y-access-log:log-stream:*")
	fixture.has("[PLAN-LOGS-03]", created_messages(other, parent_refs, known_data))
	account := with_element("Condition", {"StringEquals": {"aws:SourceAccount": "222222222222"}, "ArnLike": {"aws:SourceArn": [source]}})
	fixture.has("[PLAN-LOGS-02]", created_messages(account, parent_refs, known_data))
}

test_pass_known_resource_arn_ignores_the_configuration if {
	msgs := p.deny with input as created_plan([group(["create"], retained, {}), policy(statement)], ["aws_s3_bucket.this.arn"], [])
	count(msgs) == 0
}

test_violation_known_resource_arn_is_still_checked if {
	rc := policy_with({"resource_arn": "arn:aws:s3:::b", "policy_document": json.marshal({"Statement": [statement]})}, {})
	msgs := p.deny with input as created_plan([group(["create"], retained, {}), rc], parent_refs, known_data)
	fixture.has("[PLAN-LOGS-02] p.json: ", msgs)
}

test_violation_unknown_resource_arn_without_one_parent if {
	absent := p.deny with input as created_plan([created_policy(statement)], parent_refs, known_data)
	fixture.has("[PLAN-LOGS-04]", absent)
	twice := object.union(created_group, {"address": concat("", [group_address, "[\"b\"]"])})
	msgs := p.deny with input as created_plan([object.union(created_group, {"address": concat("", [group_address, "[\"a\"]"])}), twice, created_policy(statement)], parent_refs, known_data)
	fixture.has("[PLAN-LOGS-04]", msgs)
}

test_violation_unknown_resource_arn_without_a_fixed_name if {
	every g in [
		object.union(group(["create"], {"retention_in_days": 365}, {"name": true}), {"module_address": module_address}),
		object.union(group(["create"], {"retention_in_days": 365, "name": ""}, {}), {"module_address": module_address}),
		object.union(group(["create"], {"retention_in_days": 365, "name": "tabp-*"}, {}), {"module_address": module_address}),
	] {
		msgs := p.deny with input as created_plan([g, created_policy(statement)], parent_refs, known_data)
		fixture.has("[PLAN-LOGS-04]", msgs)
	}
}

test_violation_unknown_resource_arn_with_malformed_data if {
	every data_sources in [
		[data_source("aws_partition", {"partition": "gcp"}), known_data[1], known_data[2]],
		[known_data[0], data_source("aws_region", {"region": "x"}), known_data[2]],
		[known_data[0], known_data[1], data_source("aws_caller_identity", {"account_id": "abc"})],
	] {
		fixture.has("[PLAN-LOGS-04]", created_messages(statement, parent_refs, data_sources))
	}
}

test_violation_unknown_resource_arn_with_data_of_another_module if {
	other := [{"address": "module.audit_evidence.module.other", "resources": known_data}]
	msgs := custom_messages([created_group, created_policy(statement)], config_resources(parent_refs, "aws"), other)
	fixture.has("[PLAN-LOGS-04]", msgs)
}

test_violation_unknown_resource_arn_with_module_instances if {
	instances := [{"address": concat("", [module_address, "[0]"]), "resources": known_data}, {"address": concat("", [module_address, "[1]"]), "resources": known_data}]
	msgs := custom_messages([created_group, created_policy(statement)], config_resources(parent_refs, "aws"), instances)
	fixture.has("[PLAN-LOGS-04]", msgs)
}

test_violation_unknown_resource_arn_with_data_of_another_provider if {
	resources := [
		config_resources(parent_refs, "module.audit_evidence.module.access_log:aws.other")[0],
		config_resources(parent_refs, "module.audit_evidence.module.access_log:aws.other")[1],
		config_data("aws_partition", "aws"),
		config_data("aws_region", "aws"),
		config_data("aws_caller_identity", "aws"),
	]
	msgs := custom_messages([created_group, created_policy(statement)], resources, [{"address": module_address, "resources": known_data}])
	fixture.has("[PLAN-LOGS-04]", msgs)
}

test_violation_unknown_resource_arn_does_not_read_values_as_modules if {
	nested := [data_source("aws_partition", {"partition": "aws", "child_modules": [{"address": module_address, "resources": known_data}]})]
	msgs := custom_messages([created_group, created_policy(statement)], config_resources(parent_refs, "aws"), [{"address": "module.audit_evidence.module.unrelated", "resources": nested}])
	fixture.has("[PLAN-LOGS-04]", msgs)
}

test_pass_unknown_resource_arn_at_the_root if {
	root_group := group(["create"], {"retention_in_days": 365, "name": "tabp-x-access-log"}, {"arn": true})
	root_policy := policy_with({"policy_document": json.marshal({"Version": "2012-10-17", "Statement": [statement]})}, {"resource_arn": true})
	rcs := [object.union(root_group, {"address": "aws_cloudwatch_log_group.this"}), object.union(root_policy, {"address": "aws_cloudwatch_log_resource_policy.this"})]
	root_data := [object.union(d, {"address": concat("", ["data.", d.type, ".current"])}) | some d in known_data]
	contents := {
		"plan_format_version": "1.2",
		"resource_changes": rcs,
		"configuration": {"root_module": {"resources": config_resources(parent_refs, "aws")}},
		"prior_state": {"values": {"root_module": {"resources": root_data}}},
	}
	msgs := p.deny with input as [{"path": "p.json", "contents": contents}] with data.policy_plan.log_group as {"log_groups": ["aws_cloudwatch_log_group.this"], "resource_policies": ["aws_cloudwatch_log_resource_policy.this"]}
	count(msgs) == 0
}

test_violation_unknown_resource_arn_with_one_indexed_instance if {
	indexed := [object.union(d, {"address": concat("", [module_address, "[0].data.", d.type, ".current"])}) | some d in known_data]
	msgs := custom_messages([created_group, created_policy(statement)], config_resources(parent_refs, "aws"), [{"address": concat("", [module_address, "[0]"]), "resources": indexed}])
	fixture.has("[PLAN-LOGS-04]", msgs)
}

test_violation_unknown_resource_arn_with_two_data_of_a_type if {
	second := object.union(config_data("aws_region", "aws"), {"address": "data.aws_region.second", "name": "second"})
	msgs := custom_messages([created_group, created_policy(statement)], array.concat(config_resources(parent_refs, "aws"), [second]), [{"address": module_address, "resources": known_data}])
	fixture.has("[PLAN-LOGS-04]", msgs)
}

test_violation_unknown_resource_arn_without_provider_of_the_group if {
	resources := array.concat([object.remove(config_resources(parent_refs, "aws")[0], ["provider_config_key"])], array.slice(config_resources(parent_refs, "aws"), 1, 5))
	msgs := custom_messages([created_group, created_policy(statement)], resources, [{"address": module_address, "resources": known_data}])
	fixture.has("[PLAN-LOGS-04]", msgs)
}
