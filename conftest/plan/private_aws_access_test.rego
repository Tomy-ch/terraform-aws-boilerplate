package plan.private_aws_access_test

import data.plan.fixture
import data.plan.private_aws_access as p

account := "123456789012"

layer_arn := "arn:aws:s3:::prod-ap-northeast-1-starport-layer-bucket/*"

sg_pull := "module.a.module.interface_endpoints.aws_security_group.this[\"image_pull\"]"

sg_logs := "module.a.module.interface_endpoints.aws_security_group.this[\"log_write\"]"

ep_ecr := "module.a.module.interface_endpoints.aws_vpc_endpoint.this[\"ecr.api\"]"

ep_logs := "module.a.module.interface_endpoints.aws_vpc_endpoint.this[\"logs\"]"

ep_s3 := "module.a.module.gateway_endpoint[0].aws_vpc_endpoint.s3"

alarm_address := "module.a.module.interface_endpoints.aws_cloudwatch_metric_alarm.packets_dropped"

paa := {
	"module_prefix": "module.a.",
	"allowed_types": ["aws_cloudwatch_metric_alarm", "aws_security_group", "aws_vpc_endpoint", "aws_vpc_security_group_ingress_rule"],
	"account": account,
	"region": "ap-northeast-1",
	"security_groups": {
		sg_pull: ["sg-0a00000000000000a", "sg-0b00000000000000b"],
		sg_logs: ["sg-0a00000000000000a"],
	},
	"interface_endpoints": {
		ep_ecr: {"service": "ecr.api", "security_groups": [sg_pull], "actions": ["ecr:BatchGetImage", "ecr:GetAuthorizationToken"]},
		ep_logs: {"service": "logs", "security_groups": [sg_logs], "actions": ["logs:PutLogEvents"]},
	},
	"gateway_endpoint": {"address": ep_s3, "route_table_ids": ["rtb-1", "rtb-2"], "layer_objects_arn": layer_arn},
	"alarms": alarm_address,
	"subnet_ids": ["subnet-1", "subnet-2"],
	"principal_only_actions": [],
}

rc(type, address, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

allow(actions) := {
	"Sid": "AllowThisAccount",
	"Effect": "Allow",
	"Principal": "*",
	"Action": actions,
	"Resource": "*",
	"Condition": {"StringEquals": {"aws:PrincipalAccount": account, "aws:ResourceAccount": account}},
}

layer := {"Sid": "AllowEcrLayerDownload", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": layer_arn}

doc(statements) := json.marshal({"Version": "2012-10-17", "Statement": statements})

interface(address, service, sgs, statements) := rc("aws_vpc_endpoint", address, {
	"vpc_endpoint_type": "Interface",
	"service_name": sprintf("com.amazonaws.ap-northeast-1.%s", [service]),
	"private_dns_enabled": true,
	"subnet_ids": ["subnet-1", "subnet-2"],
	"security_group_ids": sgs,
	"policy": doc(statements),
})

gateway(statements) := rc("aws_vpc_endpoint", ep_s3, {
	"vpc_endpoint_type": "Gateway",
	"service_name": "com.amazonaws.ap-northeast-1.s3",
	"route_table_ids": ["rtb-1", "rtb-2"],
	"policy": doc(statements),
})

rule(key, sg, from) := rc("aws_vpc_security_group_ingress_rule", sprintf("module.a.module.interface_endpoints.aws_vpc_security_group_ingress_rule.this[\"%s\"]", [key]), {
	"security_group_id": sg,
	"referenced_security_group_id": from,
	"ip_protocol": "tcp",
	"from_port": 443,
	"to_port": 443,
	"cidr_ipv4": null,
	"cidr_ipv6": null,
	"prefix_list_id": null,
})

alarm(service) := rc("aws_cloudwatch_metric_alarm", sprintf("%s[\"%s\"]", [alarm_address, service]), {
	"namespace": "AWS/PrivateLinkEndpoints",
	"metric_name": "PacketsDropped",
	"statistic": "Sum",
	"comparison_operator": "GreaterThanThreshold",
	"threshold": 0,
	"actions_enabled": true,
	"dimensions": {"Endpoint Type": "Interface", "Service Name": sprintf("com.amazonaws.ap-northeast-1.%s", [service]), "VPC Id": "vpc-1", "VPC Endpoint Id": "vpce-1"},
})

ecr_actions := ["ecr:BatchGetImage", "ecr:GetAuthorizationToken"]

base := {
	"sg_pull": rc("aws_security_group", sg_pull, {"id": "sg-0e00000000000001", "name": "x-vpce-image-pull"}),
	"sg_logs": rc("aws_security_group", sg_logs, {"id": "sg-0e00000000000002", "name": "x-vpce-log-write"}),
	"ecr": interface(ep_ecr, "ecr.api", ["sg-0e00000000000001"], [allow(ecr_actions)]),
	"logs": interface(ep_logs, "logs", ["sg-0e00000000000002"], [allow(["logs:PutLogEvents"])]),
	"s3": gateway([layer]),
	"r1": rule("app/image_pull", "sg-0e00000000000001", "sg-0a00000000000000a"),
	"r2": rule("batch/image_pull", "sg-0e00000000000001", "sg-0b00000000000000b"),
	"r3": rule("app/log_write", "sg-0e00000000000002", "sg-0a00000000000000a"),
	"a1": alarm("ecr.api"),
	"a2": alarm("logs"),
}

input_of(m) := fixture.plan([r | some r in m])

denies(m) := msgs if {
	msgs := p.deny with input as input_of(m) with data.policy_plan as {"private_aws_access": paa}
}

denies_with(m, d) := msgs if {
	msgs := p.deny with input as input_of(m) with data.policy_plan as {"private_aws_access": d}
}

# object.union は入れ子の object を合わせるので、キーを除いてから置き換える。
put(m, k, v) := object.union(object.remove(m, [k]), {k: v})

ecr_with(statements) := put(base, "ecr", interface(ep_ecr, "ecr.api", ["sg-0e00000000000001"], statements))

s3_with(statements) := put(base, "s3", gateway(statements))

after_with(key, attr, v) := put(base, key, put(base[key], "change", put(base[key].change, "after", put(base[key].change.after, attr, v))))

only(id, msgs) if {
	count(msgs) >= 1
	every m in msgs {
		startswith(m, id)
	}
}

test_pass_reference_shape if {
	count(denies(base)) == 0
}

test_pass_other_module_may_hold_other_types if {
	count(denies(put(base, "nat", rc("aws_nat_gateway", "module.e.aws_nat_gateway.this", {})))) == 0
}

test_pass_other_module_may_hold_endpoints_and_security_groups if {
	other := {
		"oe": rc("aws_vpc_endpoint", "module.o.aws_vpc_endpoint.this", {"policy": null}),
		"os": rc("aws_security_group", "aws_security_group.consumer[\"app\"]", {"id": "sg-0a00000000000000a", "ingress": [], "egress": []}),
	}
	count(denies(object.union(base, other))) == 0
}

test_pass_deny_statement_is_not_examined if {
	deny_all := {"Sid": "DenyDelete", "Effect": "Deny", "Principal": "*", "Action": "ecr:*", "Resource": "*"}
	count(denies(ecr_with([allow(ecr_actions), deny_all]))) == 0
}

test_pass_actions_compare_case_insensitively if {
	count(denies(ecr_with([allow(["ECR:batchgetimage", "ecr:GetAuthorizationToken"])]))) == 0
}

test_pass_actions_split_over_two_statements if {
	count(denies(ecr_with([allow(["ecr:BatchGetImage"]), allow("ecr:GetAuthorizationToken")]))) == 0
}

principal_side(actions) := object.union(object.remove(allow(actions), ["Condition"]), {"Condition": {"StringEquals": {"aws:PrincipalAccount": account}}})

test_pass_declared_principal_only_action if {
	d := put(paa, "principal_only_actions", ["ecr:GetAuthorizationToken"])
	count(denies_with(ecr_with([allow(["ecr:BatchGetImage"]), principal_side(["ecr:GetAuthorizationToken"])]), d)) == 0
}

test_violation_missing_declaration if {
	msgs := p.deny with input as input_of(base) with data.policy_plan as {}
	only("[PLAN-PAA-00]", msgs)
}

test_violation_each_declaration_key_missing if {
	every k in object.keys(paa) {
		only("[PLAN-PAA-00]", denies_with(base, object.remove(paa, [k])))
	}
}

test_violation_malformed_declaration_values if {
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "module_prefix", "module.a")))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "allowed_types", [])))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "account", "12345678901")))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "account", "*")))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "region", "")))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "security_groups", {})))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "security_groups", {sg_pull: [], sg_logs: ["sg-0a00000000000000a"]})))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "security_groups", {"module.o.aws_security_group.this": ["sg-1"]})))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "interface_endpoints", {})))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "interface_endpoints", {ep_ecr: {"service": "ecr.api", "security_groups": [sg_pull], "actions": []}})))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "interface_endpoints", {ep_ecr: {"service": "ecr.api", "security_groups": ["module.a.undeclared"], "actions": ["ecr:BatchGetImage"]}})))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "gateway_endpoint", {"address": ep_s3, "route_table_ids": [], "layer_objects_arn": layer_arn})))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "gateway_endpoint", {"address": ep_s3, "route_table_ids": ["rtb-1"], "layer_objects_arn": "*"})))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "alarms", "module.o.aws_cloudwatch_metric_alarm.x")))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "principal_only_actions", null)))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "subnet_ids", [])))
}

test_violation_empty_input if {
	msgs := p.deny with input as fixture.plan([]) with data.policy_plan as {"private_aws_access": paa}
	fixture.has("[PLAN-PAA-00]", msgs)
}

test_violation_each_declared_resource_absent if {
	every k in ["sg_pull", "sg_logs", "ecr", "logs", "s3"] {
		fixture.has("[PLAN-PAA-00]", denies(object.remove(base, [k])))
	}
}

test_violation_whole_capability_removed if {
	fixture.has("[PLAN-PAA-00]", denies(object.remove(base, ["sg_logs", "logs", "r3", "a2"])))
}

test_violation_undeclared_endpoint if {
	extra := interface("module.a.module.interface_endpoints.aws_vpc_endpoint.this[\"ssm\"]", "ssm", ["sg-0e00000000000001"], [allow(["ssm:GetParameters"])])
	fixture.has("[PLAN-PAA-00]", denies(put(base, "ssm", extra)))
}

test_violation_undeclared_security_group if {
	extra := rc("aws_security_group", "module.a.module.interface_endpoints.aws_security_group.this[\"session\"]", {"id": "sg-0e00000000000009"})
	fixture.has("[PLAN-PAA-00]", denies(put(base, "sg_x", extra)))
}

# 別の root の同じ address の resource が、この root の欠落を埋めない。
test_violation_use_case_split_over_two_roots if {
	one := [{"path": "a.json", "contents": {"plan_format_version": "1.2", "resource_changes": [r | some k, r in base; k != "s3"]}}]
	two := [{"path": "b.json", "contents": {"plan_format_version": "1.2", "resource_changes": [base.s3]}}]
	msgs := p.deny with input as array.concat(one, two) with data.policy_plan as {"private_aws_access": paa}
	only("[PLAN-PAA-00]", msgs)
}

test_violation_principal_only_action_declared_but_unused_or_not_string if {
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "principal_only_actions", ["ecr:GetAuthorizationToken"])))
	only("[PLAN-PAA-00]", denies_with(base, put(paa, "principal_only_actions", [1])))
}

test_violation_undeclared_alarm if {
	extra := rc("aws_cloudwatch_metric_alarm", "module.a.module.interface_endpoints.aws_cloudwatch_metric_alarm.other", {})
	only("[PLAN-PAA-00]", denies(put(base, "ax", extra)))
}

test_violation_policy_statement_not_object_or_without_effect if {
	only("[PLAN-PAA-01]", denies(after_with("ecr", "policy", json.marshal({"Statement": ["x"]}))))
	only("[PLAN-PAA-01]", denies(ecr_with([object.remove(allow(ecr_actions), ["Effect"])])))
}

test_violation_policy_absent_unknown_or_unreadable if {
	fixture.has("[PLAN-PAA-01]", denies(after_with("ecr", "policy", null)))
	fixture.has("[PLAN-PAA-01]", denies(after_with("ecr", "policy", "{")))
	fixture.has("[PLAN-PAA-01]", denies(after_with("ecr", "policy", doc([]))))
	fixture.has("[PLAN-PAA-01]", denies(after_with("s3", "policy", json.marshal({"Version": "2012-10-17"}))))
	fixture.has("[PLAN-PAA-01]", denies(ecr_with([put(allow(ecr_actions), "Effect", "allow")])))
	unknown := put(base, "ecr", put(base.ecr, "change", {"actions": ["create"], "after": object.remove(base.ecr.change.after, ["policy"]), "after_unknown": {"policy": true}}))
	fixture.has("[PLAN-PAA-01]", denies(unknown))
}

full_access := {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}

test_violation_default_full_access_policy if {
	fixture.has("[PLAN-PAA-02]", denies(ecr_with([full_access])))
	fixture.has("[PLAN-PAA-02]", denies(s3_with([full_access])))
}

condition(c) := put(allow(ecr_actions), "Condition", c)

test_violation_condition_that_does_not_pin_both_sides_to_the_account if {
	every c in [
		{"StringEquals": {"aws:PrincipalAccount": account}},
		{"StringEquals": {"aws:ResourceAccount": account}},
		{"StringEquals": {"aws:PrincipalAccount": "210987654321", "aws:ResourceAccount": "210987654321"}},
		{"StringEquals": {"aws:PrincipalAccount": account, "aws:ResourceAccount": "210987654321"}},
		{"StringEquals": {"aws:PrincipalAccount": "*", "aws:ResourceAccount": "*"}},
		{"StringEquals": {"aws:PrincipalAccount": [account, "210987654321"], "aws:ResourceAccount": account}},
		{"StringEqualsIfExists": {"aws:PrincipalAccount": account, "aws:ResourceAccount": account}},
		{"StringLike": {"aws:PrincipalAccount": account, "aws:ResourceAccount": account}},
		{"ForAnyValue:StringEquals": {"aws:PrincipalAccount": account, "aws:ResourceAccount": account}},
		{"StringEquals": {"aws:PrincipalAccount": account, "aws:ResourceAccount": account, "aws:PrincipalOrgID": "o-1"}},
		{"StringEquals": {"aws:PrincipalAccount": account, "aws:ResourceAccount": account}, "Bool": {"aws:SecureTransport": "true"}},
		{"StringEquals": {"aws:PrincipalOrgID": "o-1", "aws:ResourceOrgID": "o-1"}},
	] {
		fixture.has("[PLAN-PAA-02]", denies(ecr_with([condition(c)])))
	}
}

test_violation_statement_without_condition if {
	fixture.has("[PLAN-PAA-02]", denies(ecr_with([object.remove(allow(ecr_actions), ["Condition"])])))
}

test_violation_inverted_or_narrowed_elements if {
	fixture.has("[PLAN-PAA-02]", denies(ecr_with([object.union(object.remove(allow(ecr_actions), ["Action"]), {"NotAction": "iam:*"})])))
	fixture.has("[PLAN-PAA-02]", denies(ecr_with([object.union(object.remove(allow(ecr_actions), ["Resource"]), {"NotResource": "arn:aws:ecr:::x"})])))
	fixture.has("[PLAN-PAA-02]", denies(ecr_with([put(allow(ecr_actions), "Resource", "arn:aws:ecr:ap-northeast-1:210987654321:repository/*")])))
}

# Action と Resource を残したまま、範囲を反転するキーか未知のキーを足す。
test_violation_statement_with_key_outside_the_allowed_set if {
	only("[PLAN-PAA-02]", denies(ecr_with([object.union(allow(ecr_actions), {"NotAction": "iam:*"})])))
	only("[PLAN-PAA-02]", denies(ecr_with([object.union(allow(ecr_actions), {"NotResource": "arn:aws:ecr:::x"})])))
	only("[PLAN-PAA-02]", denies(ecr_with([object.union(allow(ecr_actions), {"Foo": 1})])))
	only("[PLAN-PAA-02]", denies(s3_with([object.union(layer, {"NotResource": "arn:aws:s3:::x"})])))
}

# 正しい layer の文を1つ残すので、文の件数の検査は通る。余分なキーを持つ文そのものを落とす。
test_violation_gateway_extra_statement_with_key_outside_the_allowed_set if {
	some m in denies(s3_with([layer, object.union(layer, {"NotResource": "arn:aws:s3:::x"})]))
	startswith(m, "[PLAN-PAA-02] S3 の gateway 型の VPC Endpoint（module.a.module.gateway_endpoint[0].aws_vpc_endpoint.s3）の Allow の文 1 が")
}

test_violation_principal_only_statement_for_undeclared_action if {
	fixture.has("[PLAN-PAA-02]", denies(ecr_with([allow(["ecr:BatchGetImage"]), principal_side(["ecr:GetAuthorizationToken"])])))
	d := put(paa, "principal_only_actions", ["ecr:GetAuthorizationToken"])
	fixture.has("[PLAN-PAA-02]", denies_with(ecr_with([principal_side(ecr_actions)]), d))
}

test_violation_layer_statement_on_interface_endpoint if {
	fixture.has("[PLAN-PAA-02]", denies(ecr_with([allow(ecr_actions), layer])))
}

test_violation_gateway_statement_outside_the_layer_bucket if {
	fixture.has("[PLAN-PAA-02]", denies(s3_with([put(layer, "Resource", "arn:aws:s3:::other-bucket/*")])))
	fixture.has("[PLAN-PAA-02]", denies(s3_with([put(layer, "Resource", "*")])))
	fixture.has("[PLAN-PAA-02]", denies(s3_with([put(layer, "Resource", [layer_arn, "arn:aws:s3:::other-bucket/*"])])))
	fixture.has("[PLAN-PAA-02]", denies(s3_with([put(layer, "Action", "s3:*")])))
	fixture.has("[PLAN-PAA-02]", denies(s3_with([put(layer, "Action", ["s3:GetObject", "s3:PutObject"])])))
	fixture.has("[PLAN-PAA-02]", denies(s3_with([object.union(layer, {"Condition": {"StringEquals": {"aws:PrincipalAccount": account}}})])))
	fixture.has("[PLAN-PAA-02]", denies(s3_with([layer, allow(["s3:GetObject"])])))
}

test_violation_gateway_without_or_with_two_layer_statements if {
	deny_only := {"Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"}
	fixture.has("[PLAN-PAA-02]", denies(s3_with([deny_only])))
	fixture.has("[PLAN-PAA-02]", denies(s3_with([layer, layer])))
}

test_violation_principal_not_star if {
	fixture.has("[PLAN-PAA-03]", denies(ecr_with([put(allow(ecr_actions), "Principal", {"AWS": account})])))
	fixture.has("[PLAN-PAA-03]", denies(ecr_with([put(allow(ecr_actions), "Principal", {"AWS": "*"})])))
	fixture.has("[PLAN-PAA-03]", denies(ecr_with([object.remove(allow(ecr_actions), ["Principal"])])))
	fixture.has("[PLAN-PAA-03]", denies(s3_with([put(layer, "Principal", {"AWS": "arn:aws:iam::123456789012:root"})])))
	fixture.has("[PLAN-PAA-03]", denies(ecr_with([object.union(object.remove(allow(ecr_actions), ["Principal"]), {"NotPrincipal": {"AWS": "210987654321"}})])))
}

# gateway 型は、Deny の文でも "*" のほかの Principal を受けない。
test_violation_deny_statement_with_principal_not_star if {
	deny_delete := {"Effect": "Deny", "Principal": {"AWS": account}, "Action": "ecr:DeleteRepository", "Resource": "*"}
	only("[PLAN-PAA-03]", denies(ecr_with([allow(ecr_actions), deny_delete])))
	only("[PLAN-PAA-03]", denies(s3_with([layer, {"Effect": "Deny", "Principal": {"AWS": account}, "Action": "s3:DeleteObject", "Resource": "*"}])))
}

test_violation_type_outside_the_declaration if {
	every t in ["aws_vpc_endpoint_policy", "aws_vpc_endpoint_route_table_association", "aws_vpc_endpoint_security_group_association", "aws_vpc_endpoint_subnet_association", "aws_security_group_rule", "aws_vpc_security_group_egress_rule"] {
		fixture.has("[PLAN-PAA-04]", denies(put(base, "x", rc(t, sprintf("module.a.module.interface_endpoints.%s.this", [t]), {}))))
	}
}

test_violation_interface_endpoint_shape if {
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "private_dns_enabled", false)))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "private_dns_enabled", null)))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "vpc_endpoint_type", "Gateway")))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "service_name", "com.amazonaws.ap-northeast-1.s3")))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "service_name", "com.amazonaws.us-east-1.ecr.api")))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "subnet_ids", [])))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "subnet_ids", null)))
	only("[PLAN-PAA-05]", denies(after_with("ecr", "subnet_ids", ["subnet-1"])))
	only("[PLAN-PAA-05]", denies(after_with("ecr", "subnet_ids", ["subnet-1", "subnet-2", "subnet-3"])))
	only("[PLAN-PAA-05]", denies(after_with("ecr", "subnet_ids", ["subnet-1", null])))
	only("[PLAN-PAA-05]", denies(after_with("ecr", "security_group_ids", ["sg-0e00000000000001", 1])))
}

test_violation_interface_endpoint_security_groups if {
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "security_group_ids", [])))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "security_group_ids", null)))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "security_group_ids", ["sg-0e00000000000002"])))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "security_group_ids", ["sg-0e00000000000001", "sg-0e00000000000002"])))
	fixture.has("[PLAN-PAA-05]", denies(after_with("ecr", "security_group_ids", ["sg-0default000000000"])))
	fixture.has("[PLAN-PAA-05]", denies(after_with("sg_pull", "id", null)))
}

test_violation_gateway_endpoint_shape if {
	fixture.has("[PLAN-PAA-05]", denies(after_with("s3", "vpc_endpoint_type", "Interface")))
	fixture.has("[PLAN-PAA-05]", denies(after_with("s3", "service_name", "com.amazonaws.ap-northeast-1.dynamodb")))
	fixture.has("[PLAN-PAA-05]", denies(after_with("s3", "route_table_ids", ["rtb-1"])))
	fixture.has("[PLAN-PAA-05]", denies(after_with("s3", "route_table_ids", ["rtb-1", "rtb-2", "rtb-3"])))
	fixture.has("[PLAN-PAA-05]", denies(after_with("s3", "route_table_ids", [])))
	fixture.has("[PLAN-PAA-05]", denies(after_with("s3", "route_table_ids", null)))
}

test_violation_rule_shape if {
	fixture.has("[PLAN-PAA-06]", denies(after_with("r1", "cidr_ipv4", "10.0.0.0/16")))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r1", "cidr_ipv6", "::/0")))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r1", "prefix_list_id", "pl-1")))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r1", "referenced_security_group_id", null)))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r1", "ip_protocol", "-1")))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r1", "from_port", 0)))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r1", "to_port", 65535)))
}

extra_rule(after) := put(base, "r4", rc("aws_vpc_security_group_ingress_rule", "module.a.module.interface_endpoints.aws_vpc_security_group_ingress_rule.this[\"x/image_pull\"]", after))

rule_denied(m) if {
	some msg in denies(m)
	startswith(msg, "[PLAN-PAA-06] ingress の規則（")
}

# 宣言した規則はそのままに、規則を1つ足す。組の集合の突き合わせは、形の合う規則だけから組を作るので、これを拾わない。
test_violation_extra_rule_outside_the_shape if {
	shape := base.r1.change.after
	every after in [
		put(put(shape, "referenced_security_group_id", null), "cidr_ipv4", "0.0.0.0/0"),
		put(put(shape, "from_port", 22), "to_port", 22),
		put(shape, "ip_protocol", "-1"),
		put(shape, "cidr_ipv6", "::/0"),
		put(shape, "prefix_list_id", "pl-1"),
		put(shape, "security_group_id", null),
	] {
		rule_denied(extra_rule(after))
	}
}

# 送信元が plan で決まらない規則を、Security Group の参照だけの規則として通さない。
test_violation_rule_attribute_not_known if {
	every attr in ["prefix_list_id", "cidr_ipv4", "cidr_ipv6", "referenced_security_group_id", "security_group_id", "from_port"] {
		unknown := put(base, "r1", put(base.r1, "change", {"actions": ["create"], "after": object.remove(base.r1.change.after, [attr]), "after_unknown": {attr: true}}))
		rule_denied(unknown)
	}
}

test_violation_duplicate_rule if {
	dup := put(base, "r4", rule("app2/image_pull", "sg-0e00000000000001", "sg-0a00000000000000a"))
	only("[PLAN-PAA-06]", denies(dup))
}

test_violation_rule_set_differs_from_declared_consumers if {
	fixture.has("[PLAN-PAA-06]", denies(object.remove(base, ["r2"])))
	fixture.has("[PLAN-PAA-06]", denies(put(base, "r4", rule("batch/log_write", "sg-0e00000000000002", "sg-0b00000000000000b"))))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r3", "referenced_security_group_id", "sg-0c00000000000000c")))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r3", "security_group_id", "sg-0e00000000000001")))
	fixture.has("[PLAN-PAA-06]", denies(object.remove(base, ["r1", "r2", "r3"])))
}

test_violation_security_group_with_inline_rules if {
	every key in ["sg_pull", "sg_logs"] {
		only("[PLAN-PAA-06]", denies(after_with(key, "ingress", [{"cidr_blocks": ["0.0.0.0/0"]}])))
		only("[PLAN-PAA-06]", denies(after_with(key, "egress", [{"cidr_blocks": ["0.0.0.0/0"]}])))
	}
}

# Security Group の ID が plan で決まらないと、宣言の組を作れない。黙って組を落とさない。
test_violation_inline_rules_not_known if {
	every dir in ["ingress", "egress"] {
		unknown := put(base, "sg_pull", put(base.sg_pull, "change", {"actions": ["create"], "after": base.sg_pull.change.after, "after_unknown": {dir: true}}))
		only("[PLAN-PAA-06]", denies(unknown))
	}
}

test_violation_security_group_id_not_known if {
	unknown := put(base, "sg_logs", put(base.sg_logs, "change", {"actions": ["create"], "after": {"name": "x"}, "after_unknown": {"id": true}}))
	msgs := denies(unknown)
	fixture.has("[PLAN-PAA-05]", msgs)
	fixture.has("[PLAN-PAA-06] ingress の規則の集合", msgs)

	# その Security Group の規則も無いと、残った組の集合は一致する。宣言の件数との突き合わせだけが落とす。
	fixture.has("[PLAN-PAA-06] ingress の規則の集合", denies(object.remove(unknown, ["r3"])))
}

test_violation_actions_differ_from_declaration if {
	fixture.has("[PLAN-PAA-07]", denies(ecr_with([allow(["ecr:BatchGetImage"])])))
	fixture.has("[PLAN-PAA-07]", denies(ecr_with([allow(["ecr:BatchGetImage", "ecr:GetAuthorizationToken", "ecr:PutImage"])])))
	fixture.has("[PLAN-PAA-07]", denies(ecr_with([allow("ecr:*")])))
	fixture.has("[PLAN-PAA-07]", denies(ecr_with([{"Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"}])))
}

test_violation_alarms_do_not_cover_endpoints if {
	fixture.has("[PLAN-PAA-08]", denies(object.remove(base, ["a2"])))
	fixture.has("[PLAN-PAA-08]", denies(object.remove(base, ["a1", "a2"])))
	fixture.has("[PLAN-PAA-08]", denies(put(base, "a2", alarm("ecr.api.x"))))
	fixture.has("[PLAN-PAA-08]", denies(after_with("a1", "metric_name", "BytesProcessed")))
	fixture.has("[PLAN-PAA-08]", denies(after_with("a1", "namespace", "AWS/EC2")))
	fixture.has("[PLAN-PAA-08]", denies(after_with("a1", "dimensions", {"Endpoint Type": "Interface"})))
	only("[PLAN-PAA-08]", denies(put(base, "a3", rc("aws_cloudwatch_metric_alarm", sprintf("%s[\"logs2\"]", [alarm_address]), base.a2.change.after))))
	only("[PLAN-PAA-08]", denies(after_with("a1", "dimensions", put(base.a1.change.after.dimensions, "Endpoint Type", "GatewayLoadBalancer"))))
	only("[PLAN-PAA-08]", denies(after_with("a1", "dimensions", put(base.a1.change.after.dimensions, "Service Name", 1))))
	only("[PLAN-PAA-08]", denies(after_with("a1", "dimensions", object.remove(base.a1.change.after.dimensions, ["VPC Endpoint Id"]))))
	only("[PLAN-PAA-08]", denies(after_with("a1", "dimensions", object.remove(base.a1.change.after.dimensions, ["VPC Id"]))))
	only("[PLAN-PAA-08]", denies(after_with("a1", "dimensions", object.union(base.a1.change.after.dimensions, {"Subnet Id": "subnet-1"}))))
	only("[PLAN-PAA-08]", denies(after_with("a1", "dimensions", put(base.a1.change.after.dimensions, "VPC Id", 1))))
	only("[PLAN-PAA-08]", denies(after_with("a1", "dimensions", put(base.a1.change.after.dimensions, "VPC Endpoint Id", null))))
	only("[PLAN-PAA-08]", denies(after_with("a1", "dimensions", put(base.a1.change.after.dimensions, "VPC Endpoint Id", 1))))
}

# 次元のキーが after に無く、plan も未知と告げていないなら、監視する endpoint が欠けている。
test_violation_alarm_endpoint_id_absent_and_not_unknown if {
	a := base.a1.change.after
	without := put(a, "dimensions", object.remove(a.dimensions, ["VPC Endpoint Id"]))
	every unknown in [{"dimensions": {"VPC Endpoint Id": false}}, {"dimensions": {}}, {"dimensions": true}, {}] {
		only("[PLAN-PAA-08]", denies(put(base, "a1", put(base.a1, "change", {"actions": ["create"], "after": without, "after_unknown": unknown}))))
	}

	# after に null のキーが在るなら、plan が未知と告げていても、決まっていない値として扱わない。
	null_key := put(a, "dimensions", put(a.dimensions, "VPC Endpoint Id", null))
	only("[PLAN-PAA-08]", denies(put(base, "a1", put(base.a1, "change", {"actions": ["create"], "after": null_key, "after_unknown": {"dimensions": {"VPC Endpoint Id": true}}}))))
}

# endpoint の ID は作成まで決まらない。次元のキーが plan で決まらない値として在ればよい。
test_pass_alarm_endpoint_id_not_known_yet if {
	a := base.a1.change.after
	pending := put(base, "a1", put(base.a1, "change", {"actions": ["create"], "after": put(a, "dimensions", object.remove(a.dimensions, ["VPC Endpoint Id"])), "after_unknown": {"dimensions": {"VPC Endpoint Id": true}}}))
	count(denies(pending)) == 0
}

test_violation_alarm_that_cannot_fire_or_notify if {
	only("[PLAN-PAA-08]", denies(after_with("a1", "threshold", 1000000000)))
	only("[PLAN-PAA-08]", denies(after_with("a1", "comparison_operator", "LessThanThreshold")))
	only("[PLAN-PAA-08]", denies(after_with("a1", "statistic", "Minimum")))
	only("[PLAN-PAA-08]", denies(after_with("a1", "actions_enabled", false)))
}
