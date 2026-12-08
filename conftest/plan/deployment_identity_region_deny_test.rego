package plan.deployment_identity_region_deny_test

import data.plan.deployment_identity_region_deny as p
import data.plan.fixture

plan_address := "module.x.aws_iam_role_policy.this[\"plan\"]"

apply_address := "module.x.aws_iam_role_policy.this[\"apply\"]"

read_address := "module.x.aws_iam_policy.workload_read"

manage_address := "module.x.aws_iam_policy.workload_2"

read_2_address := "module.x.aws_iam_policy.workload_read_2"

manage_3_address := "module.x.aws_iam_policy.workload_3"

di := {
	"plan_role": {"policy": plan_address, "managed_policies": [read_address, read_2_address]},
	"apply_role": {"policy": apply_address},
	"workload": {"policy": "module.x.aws_iam_policy.workload", "read_policy": read_address, "read_policy_2": read_2_address, "policy_2": manage_address, "policy_3": manage_3_address},
}

regions := ["ap-northeast-1", "us-east-1"]

recorder := "arn:aws:config:*:123456789012:configuration-recorder/tabp-admin/*"

read_allow := {"Effect": "Allow", "Action": "config:DescribeConfigurationRecorders", "Resource": recorder}

manage_allow := {"Effect": "Allow", "Action": "config:PutConfigurationRecorder", "Resource": recorder}

region_deny(actions, rs) := {"Sid": "DenyBaselineOutsideRegions", "Effect": "Deny", "Action": actions, "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": rs}}}

world(plan_statements, apply_statements) := [
	fixture.doc("aws_iam_role_policy", plan_address, "policy", {"Statement": plan_statements}),
	fixture.doc("aws_iam_role_policy", apply_address, "policy", {"Statement": apply_statements}),
	fixture.doc("aws_iam_policy", read_address, "policy", {"Statement": [read_allow]}),
	fixture.doc("aws_iam_policy", manage_address, "policy", {"Statement": [manage_allow]}),
	fixture.doc("aws_iam_policy", read_2_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": "arn:aws:ssm:ap-northeast-1:123456789012:parameter/tabp/account-baseline/security-contact"}]}),
	fixture.doc("aws_iam_policy", "module.x.aws_iam_policy.workload", "policy", {"Statement": [{"Effect": "Allow", "Action": "sns:GetTopicAttributes", "Resource": "arn:aws:sns:ap-northeast-1:123456789012:t"}]}),
	fixture.doc("aws_iam_policy", manage_3_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "logs:PutResourcePolicy", "Resource": "*"}]}),
]

valid_world := world(
	[region_deny(["config:DescribeConfigurationRecorders"], regions)],
	[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)],
)

messages_for(rcs, d, rs) := msgs if {
	msgs := p.deny with input as fixture.plan(rcs) with data.policy_plan.deployment_identity as d with data.policy_plan.default_regions as {"aws": rs}
}

# --- PLAN-REGION-00 ---

test_pass_regions_declared if {
	count(messages_for(valid_world, di, regions)) == 0
}

test_violation_regions_malformed if {
	every bad in [null, [], "us-east-1", [1], ["global"]] {
		fixture.has("[PLAN-REGION-00]", p.deny) with input as fixture.plan(valid_world) with data.policy_plan.deployment_identity as di with data.policy_plan.default_regions as {"aws": bad}
	}
}

# --- PLAN-REGION-01 ---

test_pass_region_named_arn_needs_no_deny if {
	named := {"Effect": "Allow", "Action": "config:PutConfigurationRecorder", "Resource": "arn:aws:config:us-east-1:123456789012:configuration-recorder/tabp-admin/*"}
	rcs := [
		fixture.doc("aws_iam_role_policy", plan_address, "policy", {"Statement": []}),
		fixture.doc("aws_iam_role_policy", apply_address, "policy", {"Statement": []}),
		fixture.doc("aws_iam_policy", manage_address, "policy", {"Statement": [named]}),
	]
	count({m | some m in messages_for(rcs, di, regions); startswith(m, "[PLAN-REGION-01]")}) == 0
}

test_violation_apply_deny_missing if {
	msgs := messages_for(world([region_deny(["config:DescribeConfigurationRecorders"], regions)], []), di, regions)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして config:putconfigurationrecorder", [manage_address]), msgs)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして config:describeconfigurationrecorders", [read_address]), msgs)
}

# 読み取りの policy は plan と apply の両方に付くので、plan の role の Deny も要る。
test_violation_plan_deny_missing if {
	msgs := messages_for(world([], [region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)]), di, regions)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして config:describeconfigurationrecorders を許していますが、plan の role", [read_address]), msgs)
}

test_violation_deny_lacks_action if {
	msgs := messages_for(world([region_deny(["config:DescribeConfigurationRecorders"], regions)], [region_deny(["config:DescribeConfigurationRecorders"], regions)]), di, regions)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして config:putconfigurationrecorder", [manage_address]), msgs)
}

# 条件の形が違う Deny は、集合の外を拒む Deny と数えない。
test_violation_deny_shape_not_counted if {
	every bad in [
		object.union(region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions), {"Resource": recorder}),
		{"Effect": "Deny", "Action": ["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": regions}}},
		{"Effect": "Deny", "Action": ["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": regions, "aws:PrincipalAccount": "1"}}},
		{"Effect": "Deny", "NotAction": ["s3:GetObject"], "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": regions}}},
		object.union(region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions), {"Effect": "Allow"}),
		object.remove(region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions), ["Resource"]),
	] {
		msgs := messages_for(world([region_deny(["config:DescribeConfigurationRecorders"], regions)], [bad]), di, regions)
		fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が", [manage_address]), msgs)
	}
}

# 宣言の集合と違う Deny は、覆いと数えない。
test_violation_deny_with_other_regions_does_not_cover if {
	msgs := messages_for(world([region_deny(["config:DescribeConfigurationRecorders"], regions)], [region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], ["us-east-1"])]), di, regions)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして config:putconfigurationrecorder", [manage_address]), msgs)
}

# --- PLAN-REGION-02 ---

test_pass_deny_regions_match_in_any_order if {
	count(messages_for(world([region_deny(["config:DescribeConfigurationRecorders"], ["us-east-1", "ap-northeast-1"])], [region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)]), di, regions)) == 0
}

test_violation_deny_regions_differ if {
	msgs := messages_for(world([region_deny(["config:DescribeConfigurationRecorders"], ["us-east-1", "eu-west-1"])], [region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)]), di, regions)
	fixture.has(sprintf("[PLAN-REGION-02] p.json: plan の role の aws:RequestedRegion の Deny のリージョンが、宣言の集合と違います（足りない %v、余る %v）", [["ap-northeast-1"], ["eu-west-1"]]), msgs)
}

# --- PLAN-REGION-03 ---

test_violation_inline_policy_missing if {
	rcs := [d | some d in valid_world; d.address != apply_address]
	some m in messages_for(rcs, di, regions)
	startswith(m, "[PLAN-REGION-03] apply の role の policy \"module.x.aws_iam_role_policy.this[\\\"apply\\\"]\"")
}

test_violation_managed_policy_missing if {
	rcs := [d | some d in valid_world; d.address != read_address]
	msgs := {m | some m in messages_for(rcs, di, regions); startswith(m, "[PLAN-REGION-03]")}
	count(msgs) == 2
}

test_pass_all_policies_present if {
	msgs := {m | some m in messages_for(valid_world, di, regions); startswith(m, "[PLAN-REGION-03]")}
	count(msgs) == 0
}

test_violation_default_regions_null if {
	msgs := p.deny with input as fixture.plan(valid_world) with data.policy_plan.deployment_identity as di with data.policy_plan.default_regions as null
	fixture.has("[PLAN-REGION-00]", msgs)
}

test_violation_default_regions_string if {
	msgs := p.deny with input as fixture.plan(valid_world) with data.policy_plan.deployment_identity as di with data.policy_plan.default_regions as "x"
	fixture.has("[PLAN-REGION-00]", msgs)
}

test_violation_default_regions_empty_array if {
	msgs := p.deny with input as fixture.plan(valid_world) with data.policy_plan.deployment_identity as di with data.policy_plan.default_regions as []
	fixture.has("[PLAN-REGION-00]", msgs)
}

test_violation_default_regions_aws_null if {
	msgs := p.deny with input as fixture.plan(valid_world) with data.policy_plan.deployment_identity as di with data.policy_plan.default_regions as {"aws": null}
	fixture.has("[PLAN-REGION-00]", msgs)
}

test_violation_default_regions_aws_not_array if {
	msgs := p.deny with input as fixture.plan(valid_world) with data.policy_plan.deployment_identity as di with data.policy_plan.default_regions as {"aws": "ap-northeast-1"}
	fixture.has("[PLAN-REGION-00]", msgs)
}

# 宣言そのもの（decl.json）を読む。写しの形が崩れれば、plan を見る前に落ちる。
test_decl_default_regions_well_formed if {
	p.well_formed_regions
	count(data.policy_plan.default_regions.aws) == 17
}

# region の部分が * を含めば、partition と service の形を問わず覆いを要る。
test_violation_wildcard_region_forms if {
	every arn in ["arn:aws-us-gov:config:*:1:x", "arn:aws-cn:ssm:*:1:x", "arn:*:config:*:1:x", "arn:aws:config:us-*:1:x", "arn:aws:config:eu-?-1:1:x"] {
		allow := {"Effect": "Allow", "Action": "config:PutConfigurationRecorder", "Resource": arn}
		rcs := [
			fixture.doc("aws_iam_role_policy", plan_address, "policy", {"Statement": []}),
			fixture.doc("aws_iam_role_policy", apply_address, "policy", {"Statement": []}),
			fixture.doc("aws_iam_policy", read_address, "policy", {"Statement": []}),
			fixture.doc("aws_iam_policy", manage_address, "policy", {"Statement": [allow]}),
			fixture.doc("aws_iam_policy", "module.x.aws_iam_policy.workload", "policy", {"Statement": []}),
		]
		fixture.has("[PLAN-REGION-01]", messages_for(rcs, di, regions))
	}
}

# Deny の Action が文字列、大文字小文字の違い、region が文字列でも覆いと数える。
test_pass_deny_normalized_forms if {
	one := ["ap-northeast-1"]
	rcs := [
		fixture.doc("aws_iam_role_policy", plan_address, "policy", {"Statement": [{"Effect": "Deny", "Action": "CONFIG:describeconfigurationrecorders", "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}]}),
		fixture.doc("aws_iam_role_policy", apply_address, "policy", {"Statement": [region_deny(["config:describeconfigurationrecorders", "Config:PutConfigurationRecorder"], one)]}),
		fixture.doc("aws_iam_policy", read_address, "policy", {"Statement": [read_allow]}),
		fixture.doc("aws_iam_policy", manage_address, "policy", {"Statement": [manage_allow]}),
		fixture.doc("aws_iam_policy", read_2_address, "policy", {"Statement": []}),
		fixture.doc("aws_iam_policy", manage_3_address, "policy", {"Statement": []}),
		fixture.doc("aws_iam_policy", "module.x.aws_iam_policy.workload", "policy", {"Statement": []}),
	]
	count(messages_for(rcs, di, one)) == 0
}

# --- env を限った policy（deployment_identity.env_only_policies）---

security_tooling_address := "module.x.aws_iam_policy.security_tooling[0]"

security_read_address := "module.x.aws_iam_policy.security_tooling_read[0]"

security_di := json.patch(di, [
	{"op": "add", "path": "/plan_role/managed_policies/-", "value": security_read_address},
	{"op": "add", "path": "/workload/security_tooling", "value": security_tooling_address},
	{"op": "add", "path": "/workload/security_tooling_read", "value": security_read_address},
	{"op": "add", "path": "/env_only_policies", "value": {"security": [security_tooling_address, security_read_address]}},
])

trail := "arn:aws:cloudtrail:*:*:trail/tabp-organization"

security_world(apply_actions) := array.concat(
	world(
		[region_deny(["config:DescribeConfigurationRecorders", "cloudtrail:GetTrailStatus"], regions)],
		[region_deny(array.concat(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder", "cloudtrail:GetTrailStatus"], apply_actions), regions)],
	),
	[
		fixture.doc("aws_iam_policy", security_tooling_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "cloudtrail:UpdateTrail", "Resource": trail}]}),
		fixture.doc("aws_iam_policy", security_read_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "cloudtrail:GetTrailStatus", "Resource": trail}]}),
	],
)

test_pass_env_limited_policies if {
	count(messages_for(security_world(["cloudtrail:UpdateTrail"]), security_di, regions)) == 0 with data.plan.lib.instance_env as "security"
	count(messages_for(valid_world, security_di, regions)) == 0
}

# env security の instance では、security-tooling の policy の region の * も apply の role の Deny で覆う。
test_violation_env_limited_policy_not_covered if {
	msgs := messages_for(security_world([]), security_di, regions) with data.plan.lib.instance_env as "security"
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして cloudtrail:updatetrail を許していますが、apply の role", [security_tooling_address]), msgs)
}

test_violation_env_limited_policy_absent_in_its_env if {
	msgs := messages_for(valid_world, security_di, regions) with data.plan.lib.instance_env as "security"
	fixture.has(sprintf("[PLAN-REGION-03] plan の role の policy %q が入力に無いか", [security_read_address]), msgs)
	fixture.has(sprintf("[PLAN-REGION-03] apply の role の policy %q が入力に無いか", [security_tooling_address]), msgs)
}

audit_evidence_address := "module.x.aws_iam_policy.audit_evidence[0]"

audit_di := json.patch(di, [
	{"op": "add", "path": "/workload/audit_evidence", "value": audit_evidence_address},
	{"op": "add", "path": "/env_only_policies", "value": {"log-archive": [audit_evidence_address]}},
])

audit_world(apply_actions) := array.concat(
	world(
		[region_deny(["config:DescribeConfigurationRecorders"], regions)],
		[region_deny(array.concat(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], apply_actions), regions)],
	),
	[fixture.doc("aws_iam_policy", audit_evidence_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": "arn:aws:logs:*:*:log-group:tabp-log-archive-audit*"}]})],
)

test_pass_audit_evidence_policy if {
	count(messages_for(audit_world(["logs:CreateLogGroup"]), audit_di, regions)) == 0 with data.plan.lib.instance_env as "log-archive"
	count(messages_for(valid_world, audit_di, regions)) == 0
}

# env log-archive の instance では、audit-evidence の policy の region の * も apply の role の Deny で覆う。
test_violation_audit_evidence_policy_not_covered if {
	msgs := messages_for(audit_world([]), audit_di, regions) with data.plan.lib.instance_env as "log-archive"
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして logs:createloggroup を許していますが、apply の role", [audit_evidence_address]), msgs)
}

test_violation_audit_evidence_policy_absent_in_its_env if {
	msgs := messages_for(valid_world, audit_di, regions) with data.plan.lib.instance_env as "log-archive"
	fixture.has(sprintf("[PLAN-REGION-03] apply の role の policy %q が入力に無いか", [audit_evidence_address]), msgs)
}

image_registry_address := "module.x.aws_iam_policy.image_registry[0]"

image_registry_read_address := "module.x.aws_iam_policy.image_registry_read[0]"

image_registry_envs := ["dev", "stg", "prd", "sandbox"]

image_di := json.patch(di, [
	{"op": "add", "path": "/plan_role/managed_policies/-", "value": image_registry_read_address},
	{"op": "add", "path": "/workload/image_registry", "value": image_registry_address},
	{"op": "add", "path": "/workload/image_registry_read", "value": image_registry_read_address},
	{"op": "add", "path": "/env_only_policies", "value": {env: [image_registry_address, image_registry_read_address] | some env in image_registry_envs}},
])

repositories := "arn:aws:ecr:*:*:repository/tabp-dev/*"

image_world(apply_actions) := array.concat(
	world(
		[region_deny(["config:DescribeConfigurationRecorders", "ecr:DescribeRepositories"], regions)],
		[region_deny(array.concat(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder", "ecr:DescribeRepositories"], apply_actions), regions)],
	),
	[
		fixture.doc("aws_iam_policy", image_registry_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "ecr:CreateRepository", "Resource": repositories}]}),
		fixture.doc("aws_iam_policy", image_registry_read_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "ecr:DescribeRepositories", "Resource": repositories}]}),
	],
)

test_pass_image_registry_policies if {
	every env in image_registry_envs {
		msgs := messages_for(image_world(["ecr:CreateRepository"]), image_di, regions) with data.plan.lib.instance_env as env
		count(msgs) == 0
	}
	count(messages_for(valid_world, image_di, regions)) == 0
}

# env dev・stg・prd・sandbox の instance では、image-registry の policy の region の * も apply の role の Deny で覆う。
test_violation_image_registry_policy_not_covered if {
	every env in image_registry_envs {
		msgs := messages_for(image_world([]), image_di, regions) with data.plan.lib.instance_env as env
		fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして ecr:createrepository を許していますが、apply の role", [image_registry_address]), msgs)
	}
}

test_violation_image_registry_policy_absent_in_its_env if {
	every env in image_registry_envs {
		msgs := messages_for(valid_world, image_di, regions) with data.plan.lib.instance_env as env
		fixture.has(sprintf("[PLAN-REGION-03] plan の role の policy %q が入力に無いか", [image_registry_read_address]), msgs)
		fixture.has(sprintf("[PLAN-REGION-03] apply の role の policy %q が入力に無いか", [image_registry_address]), msgs)
		fixture.has(sprintf("[PLAN-REGION-03] apply の role の policy %q が入力に無いか", [image_registry_read_address]), msgs)
	}
}
