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
	"dimensions": {"Endpoint Type": "Interface", "Service Name": sprintf("com.amazonaws.ap-northeast-1.%s", [service]), "VPC Id": "vpc-1"},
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

test_violation_rule_set_differs_from_declared_consumers if {
	fixture.has("[PLAN-PAA-06]", denies(object.remove(base, ["r2"])))
	fixture.has("[PLAN-PAA-06]", denies(put(base, "r4", rule("batch/log_write", "sg-0e00000000000002", "sg-0b00000000000000b"))))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r3", "referenced_security_group_id", "sg-0c00000000000000c")))
	fixture.has("[PLAN-PAA-06]", denies(after_with("r3", "security_group_id", "sg-0e00000000000001")))
	fixture.has("[PLAN-PAA-06]", denies(object.remove(base, ["r1", "r2", "r3"])))
}

test_violation_security_group_with_inline_rules if {
	fixture.has("[PLAN-PAA-06]", denies(after_with("sg_pull", "ingress", [{"cidr_blocks": ["0.0.0.0/0"]}])))
	fixture.has("[PLAN-PAA-06]", denies(after_with("sg_pull", "egress", [{"cidr_blocks": ["0.0.0.0/0"]}])))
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
}
