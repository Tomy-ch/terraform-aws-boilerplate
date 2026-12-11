package plan.deployment_identity_region_deny_test

import data.plan.deployment_identity_region_deny as p
import data.plan.fixture

plan_address := "module.x.aws_iam_role_policy.this[\"plan\"]"

apply_address := "module.x.aws_iam_role_policy.this[\"apply\"]"

read_address := "module.x.aws_iam_policy.workload_read"

manage_address := "module.x.aws_iam_policy.workload_2"

read_2_address := "module.x.aws_iam_policy.workload_read_2"

manage_3_address := "module.x.aws_iam_policy.workload_3"

apply_identity_address := "module.x.aws_iam_role_policy.apply_identity"

governance_address := "module.x.aws_iam_policy.governance_2[0]"

oa_decl := {
	"name_suffix": "-organization-external",
	"policy_suffix": "-security-ci-apply-security-tooling",
	"statements": {
		"security_tooling": {"sid": "CreateOrganizationAnalyzers", "action": "access-analyzer:CreateAnalyzer"},
		"security_tooling_read": {"sid": "ReadOrganizationAnalyzers", "action": "access-analyzer:GetAnalyzer"},
	},
}

di := {
	"organization_analyzer": oa_decl,
	"used_region_services": ["config", "ecr", "guardduty", "inspector2", "macie2", "securityhub"],
	"plan_role": {"policy": plan_address, "managed_policies": [read_address, read_2_address]},
	"apply_role": {"policy": apply_address},
	"apply_identity_role": {"policy": apply_identity_address, "managed_policies": [governance_address]},
	"workload": {"policy": "module.x.aws_iam_policy.workload", "read_policy": read_address, "read_policy_2": read_2_address, "policy_2": manage_address, "policy_3": manage_3_address},
}

# 使うリージョン。config の Action はこれに限る。
regions := ["ap-northeast-1", "us-east-1"]

# 既定で有効な集合。使うリージョンに限る service の外の Action はこれに限る。
all_regions := ["ap-northeast-1", "ap-northeast-2", "us-east-1"]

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
	fixture.doc("aws_iam_role_policy", apply_identity_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::b"}]}),
	fixture.doc("aws_iam_policy", governance_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "organizations:ListAccounts", "Resource": "*"}]}),
]

valid_world := world(
	[region_deny(["config:DescribeConfigurationRecorders"], regions)],
	[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)],
)

# rs は使うリージョンの宣言。既定で有効な集合は all_regions。
messages_for(rcs, d, rs) := msgs if {
	msgs := p.deny with input as fixture.plan(rcs) with data.policy_plan.deployment_identity as d with data.policy_plan.default_regions as {"aws": all_regions} with data.policy_plan.organization_baseline as {"unused_regions": {"used_regions": rs}}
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
	fixture.has(sprintf("[PLAN-REGION-02] p.json: plan の role の aws:RequestedRegion の Deny %v のリージョンが、宣言のリージョンと違います（足りない %v、余る %v）", [["config:describeconfigurationrecorders"], ["ap-northeast-1"], ["eu-west-1"]]), msgs)
}

# 費用の掛かる検知と記録の service の Action は使うリージョンに、ほかの Action は既定で有効な集合に限る。
analyzer := "arn:aws:access-analyzer:*:123456789012:analyzer/tabp-admin-external"

two_set_world(config_regions, other_regions) := array.concat(
	[d |
		some d in world(
			[region_deny(["config:DescribeConfigurationRecorders"], config_regions), region_deny(["access-analyzer:GetAnalyzer"], other_regions)],
			[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], config_regions), region_deny(["access-analyzer:CreateAnalyzer", "access-analyzer:GetAnalyzer"], other_regions)],
		)
		d.address != manage_3_address
	],
	[fixture.doc("aws_iam_policy", "module.x.aws_iam_policy.workload_3", "policy", {"Statement": [{"Effect": "Allow", "Action": "access-analyzer:CreateAnalyzer", "Resource": analyzer}]})],
)

# workload_3 の文書を、Access Analyzer の Allow の1つに置き換える（1つの address に1つの文書）。
two_set_di := di

test_pass_two_sets if {
	count(messages_for(two_set_world(regions, all_regions), two_set_di, regions)) == 0
}

test_violation_used_service_deny_on_default_regions if {
	msgs := messages_for(two_set_world(all_regions, all_regions), two_set_di, regions)
	fixture.has(sprintf("[PLAN-REGION-02] p.json: apply の role の aws:RequestedRegion の Deny %v のリージョンが、宣言のリージョンと違います（足りない %v、余る %v）", [["config:describeconfigurationrecorders", "config:putconfigurationrecorder"], [], ["ap-northeast-2"]]), msgs)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして config:putconfigurationrecorder", [manage_address]), msgs)
}

test_violation_other_deny_on_used_regions if {
	msgs := messages_for(two_set_world(regions, regions), two_set_di, regions)
	fixture.has(sprintf("[PLAN-REGION-02] p.json: apply の role の aws:RequestedRegion の Deny %v のリージョンが、宣言のリージョンと違います（足りない %v、余る %v）", [["access-analyzer:createanalyzer", "access-analyzer:getanalyzer"], ["ap-northeast-2"], []]), msgs)
	fixture.has("[PLAN-REGION-01] p.json: module.x.aws_iam_policy.workload_3 の Allow が、ARN の region を * にして access-analyzer:createanalyzer", msgs)
}

# 委任管理者の service（guardduty・inspector2・macie2・securityhub）も使うリージョンに限る。
test_delegated_admin_services_follow_used_regions if {
	hub := "arn:aws:securityhub:*:123456789012:hub/default"
	actions := ["guardduty:ListOrganizationAdminAccounts", "inspector2:ListDelegatedAdminAccounts", "macie2:ListOrganizationAdminAccounts", "securityhub:ListOrganizationAdminAccounts"]
	ok := world(
		[region_deny(["config:DescribeConfigurationRecorders"], regions), region_deny(actions, regions), {"Effect": "Allow", "Action": "securityhub:ListOrganizationAdminAccounts", "Resource": hub}],
		[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)],
	)
	count(messages_for(ok, di, regions)) == 0
	wide := world(
		[region_deny(["config:DescribeConfigurationRecorders"], regions), region_deny(actions, all_regions), {"Effect": "Allow", "Action": "securityhub:ListOrganizationAdminAccounts", "Resource": hub}],
		[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)],
	)
	msgs := messages_for(wide, di, regions)
	fixture.has(sprintf("[PLAN-REGION-02] p.json: plan の role の aws:RequestedRegion の Deny %v のリージョンが、宣言のリージョンと違います（足りない %v、余る %v）", [["guardduty:listorganizationadminaccounts", "inspector2:listdelegatedadminaccounts", "macie2:listorganizationadminaccounts", "securityhub:listorganizationadminaccounts"], [], ["ap-northeast-2"]]), msgs)
	fixture.has("[PLAN-REGION-01] p.json: module.x.aws_iam_role_policy.this[\"plan\"] の Allow が、ARN の region を * にして securityhub:listorganizationadminaccounts", msgs)
}

# --- PLAN-REGION-04 ---

test_violation_mixed_deny if {
	mixed := world(
		[region_deny(["access-analyzer:GetAnalyzer", "config:DescribeConfigurationRecorders"], regions)],
		[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)],
	)
	msgs := messages_for(mixed, di, regions)
	fixture.has(sprintf("[PLAN-REGION-04] p.json: plan の role の aws:RequestedRegion の Deny %v が、使うリージョンに限る service", [["access-analyzer:getanalyzer", "config:describeconfigurationrecorders"]]), msgs)
	count({m | some m in msgs; startswith(m, "[PLAN-REGION-02]")}) == 0
}

# --- PLAN-REGION-07 ---

# 正しい2つの Deny に、service を wildcard にした Deny を足しても、01・02・04 は通る。07 が落とす。
test_violation_wildcard_service_in_region_deny if {
	every bad in [["*"], ["*:Get*"], ["con*:DescribeConfigurationRecorders"], ["Config?:Put*"]] {
		w := two_set_world(regions, all_regions)
		extra := fixture.doc("aws_iam_role_policy", apply_address, "policy", {"Statement": [
			region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions),
			region_deny(["access-analyzer:CreateAnalyzer", "access-analyzer:GetAnalyzer"], all_regions),
			region_deny(bad, all_regions),
		]})
		msgs := messages_for(array.concat([d | some d in w; d.address != apply_address], [extra]), two_set_di, regions)
		fixture.has("[PLAN-REGION-07] p.json: apply の role の aws:RequestedRegion の Deny の Action", msgs)
		count({m | some m in msgs; not startswith(m, "[PLAN-REGION-07]")}) == 0
	}
}

# --- PLAN-REGION-05・06 ---

test_violation_used_regions_malformed if {
	every bad in [null, [], "us-east-1", [1], ["eu-west-3"], ["us-east-1", "us-east-1"]] {
		msgs := messages_for(valid_world, di, bad)
		fixture.has("[PLAN-REGION-05]", msgs)
		count({m | some m in msgs; startswith(m, "[PLAN-REGION-02]")}) == 0
	}
}

test_violation_used_regions_object_missing if {
	every ob in [null, [], {"unused_regions": null}, {"unused_regions": []}] {
		msgs := p.deny with input as fixture.plan(valid_world) with data.policy_plan.deployment_identity as di with data.policy_plan.default_regions as {"aws": all_regions} with data.policy_plan.organization_baseline as ob
		fixture.has("[PLAN-REGION-05]", msgs)
	}
}

test_violation_used_services_malformed if {
	every bad in [null, [], "config", [1], ["Config"], ["config", "config"], ["config:*"]] {
		msgs := messages_for(valid_world, json.patch(di, [{"op": "replace", "path": "/used_region_services", "value": bad}]), regions)
		fixture.has("[PLAN-REGION-06]", msgs)
		count({m | some m in msgs; startswith(m, "[PLAN-REGION-02]")}) == 0
	}
}

# 宣言の一覧は、ADR-0209 決定1 の費用の掛かる検知と記録の service と、その委任管理者の service。ecr を数えるのは、registry の
# ENHANCED のスキャンが Inspector の検知だから。
test_declared_used_region_services if {
	data.policy_plan.deployment_identity.used_region_services == ["config", "ecr", "guardduty", "inspector2", "macie2", "securityhub"]
}

# Config と registry のスキャンの設定の Action を1つの Deny にまとめても、使うリージョンに限る service どうしなので混ぜたことにならない。
test_pass_config_and_registry_scanning_in_one_used_region_deny if {
	w := world(
		[region_deny(["config:DescribeConfigurationRecorders", "ecr:GetRegistryScanningConfiguration"], regions)],
		[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder", "ecr:GetRegistryScanningConfiguration", "ecr:PutRegistryScanningConfiguration"], regions)],
	)
	count(messages_for(w, di, regions)) == 0
}

# --- customer managed policy の Deny（repository-wide/ADR-0209 決定4）---

hub := "arn:aws:securityhub:*:123456789012:hub/default"

delegated_actions := ["securityhub:DisableOrganizationAdminAccount", "securityhub:EnableOrganizationAdminAccount"]

# apply-identity の委任管理者の Allow と Deny を、同じ customer managed policy に置く形。
governance_world(deny_regions) := array.concat(
	[d | some d in valid_world; d.address != governance_address],
	[fixture.doc("aws_iam_policy", governance_address, "policy", {"Statement": array.concat(
		[{"Effect": "Allow", "Action": delegated_actions, "Resource": hub}],
		[region_deny(delegated_actions, rs) | some rs in deny_regions],
	)})],
)

test_pass_deny_in_managed_policy if {
	count(messages_for(governance_world([regions]), di, regions)) == 0
}

test_violation_managed_deny_on_default_regions if {
	msgs := messages_for(governance_world([all_regions]), di, regions)
	fixture.has(sprintf("[PLAN-REGION-02] p.json: apply_identity の role の aws:RequestedRegion の Deny %v のリージョンが、宣言のリージョンと違います（足りない %v、余る %v）", [["securityhub:disableorganizationadminaccount", "securityhub:enableorganizationadminaccount"], [], ["ap-northeast-2"]]), msgs)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして securityhub:enableorganizationadminaccount を許していますが、apply_identity の role", [governance_address]), msgs)
}

test_violation_apply_identity_deny_missing if {
	msgs := messages_for(governance_world([]), di, regions)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして securityhub:disableorganizationadminaccount を許していますが、apply_identity の role", [governance_address]), msgs)
}

# apply-identity の、使うリージョンに限る service の外の region が `*` の Allow（StackSet の type の ARN）は、Deny を求めない。
test_pass_apply_identity_other_service_wildcard_not_checked if {
	type_arn := "arn:aws:cloudformation:*:*:type/resource/AWS-IAM-Role"
	rcs := array.concat(
		[d | some d in governance_world([regions]); d.address != apply_identity_address],
		[fixture.doc("aws_iam_role_policy", apply_identity_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "cloudformation:CreateStackInstances", "Resource": type_arn}]})],
	)
	count(messages_for(rcs, di, regions)) == 0
}

# 別の customer managed policy の Allow も、同じ role に付く policy の Deny が覆う。Allow は read_gov にだけ、Deny は
# governance_address にだけ置く。
read_gov := "module.x.aws_iam_policy.governance_read[0]"

read_gov_world(deny) := array.concat(
	[d | some d in valid_world; d.address != governance_address],
	[
		fixture.doc("aws_iam_policy", governance_address, "policy", {"Statement": [region_deny(delegated_actions, regions) | deny]}),
		fixture.doc("aws_iam_policy", read_gov, "policy", {"Statement": [{"Effect": "Allow", "Action": "securityhub:EnableOrganizationAdminAccount", "Resource": hub}]}),
	],
)

read_gov_di := json.patch(di, [{"op": "add", "path": "/apply_identity_role/managed_policies/-", "value": read_gov}])

test_pass_deny_in_other_managed_policy_of_same_role if {
	count(messages_for(read_gov_world(true), read_gov_di, regions)) == 0
}

test_violation_allow_in_other_managed_policy_without_deny if {
	msgs := messages_for(read_gov_world(false), read_gov_di, regions)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして securityhub:enableorganizationadminaccount を許していますが、apply_identity の role", [read_gov]), msgs)
}

# 委任管理者の指定の読み取りの policy（-ci-governance-read-3）は、自分の Allow を覆う Deny を中に持つ。apply-identity の role では、
# その Deny も使うリージョンと突き合わせる。
read_3 := "module.x.aws_iam_policy.governance_read_3[0]"

read_3_actions := ["macie2:ListOrganizationAdminAccounts", "securityhub:ListOrganizationAdminAccounts"]

read_3_world(deny_regions) := array.concat(
	[d | some d in valid_world; d.address != governance_address],
	[
		fixture.doc("aws_iam_policy", governance_address, "policy", {"Statement": []}),
		fixture.doc("aws_iam_policy", read_3, "policy", {"Statement": [
			{"Effect": "Allow", "Action": "macie2:ListOrganizationAdminAccounts", "Resource": "*"},
			{"Effect": "Allow", "Action": "securityhub:ListOrganizationAdminAccounts", "Resource": hub},
			region_deny(read_3_actions, deny_regions),
		]}),
	],
)

read_3_di := json.patch(di, [{"op": "add", "path": "/apply_identity_role/managed_policies/-", "value": read_3}])

test_pass_deny_in_read_3 if {
	count(messages_for(read_3_world(regions), read_3_di, regions)) == 0
}

test_violation_read_3_deny_widened if {
	msgs := messages_for(read_3_world(all_regions), read_3_di, regions)
	fixture.has(sprintf("[PLAN-REGION-02] p.json: apply_identity の role の aws:RequestedRegion の Deny %v のリージョンが、宣言のリージョンと違います（足りない %v、余る %v）", [["macie2:listorganizationadminaccounts", "securityhub:listorganizationadminaccounts"], [], ["ap-northeast-2"]]), msgs)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして securityhub:listorganizationadminaccounts を許していますが、apply_identity の role", [read_3]), msgs)
}

test_violation_read_3_missing if {
	msgs := messages_for([d | some d in read_3_world(regions); d.address != read_3], read_3_di, regions)
	fixture.has(sprintf("[PLAN-REGION-03] apply_identity の role の policy %q が入力に無いか", [read_3]), msgs)
}

# ほかの role の inline policy の Deny は、覆いと数えない。ほかの role の managed policy の Deny が候補に入らないことは、
# plan と apply の role の Deny を inline policy からだけ拾う下のテストが見る。
test_violation_deny_on_other_role_does_not_cover if {
	rcs := array.concat(
		[d | some d in governance_world([]); d.address != apply_address],
		[fixture.doc("aws_iam_role_policy", apply_address, "policy", {"Statement": [
			region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions),
			region_deny(delegated_actions, regions),
		]})],
	)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして securityhub:enableorganizationadminaccount を許していますが、apply_identity の role", [governance_address]), messages_for(rcs, di, regions))
}

# plan と apply の role の Deny は inline policy に置く（deployment-identity/ADR-0201 決定13）。managed policy にだけ在る Deny は
# 覆いと数えない。
test_violation_plan_apply_deny_only_in_managed if {
	rcs := array.concat(
		[d | some d in valid_world; not d.address in {apply_address, manage_address}],
		[
			fixture.doc("aws_iam_role_policy", apply_address, "policy", {"Statement": []}),
			fixture.doc("aws_iam_policy", manage_address, "policy", {"Statement": [manage_allow, region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)]}),
		],
	)
	msgs := messages_for(rcs, di, regions)
	fixture.has(sprintf("[PLAN-REGION-01] p.json: %s の Allow が、ARN の region を * にして config:putconfigurationrecorder を許していますが、apply の role", [manage_address]), msgs)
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
		fixture.doc("aws_iam_role_policy", apply_identity_address, "policy", {"Statement": []}),
		fixture.doc("aws_iam_policy", governance_address, "policy", {"Statement": []}),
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
		[region_deny(["config:DescribeConfigurationRecorders"], regions), region_deny(["cloudtrail:GetTrailStatus"], all_regions)],
		[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions), region_deny(array.concat(["cloudtrail:GetTrailStatus"], apply_actions), all_regions)],
	),
	[
		fixture.doc("aws_iam_policy", security_tooling_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "cloudtrail:UpdateTrail", "Resource": trail}]}),
		fixture.doc("aws_iam_policy", security_read_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "cloudtrail:GetTrailStatus", "Resource": trail}]}),
	],
)

test_pass_env_limited_policies if {
	# security_tooling の policy の名前と workload の ARN を持たない入力なので、PLAN-REGION-09 は読めないことを報告する。
	messages_for(security_world(["cloudtrail:UpdateTrail"]), security_di, regions) == {oa_unreadable_msg} with data.plan.lib.instance_env as "security"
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
		[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions), region_deny(apply_actions, all_regions)],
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

image_world(apply_actions) := image_world_in(apply_actions, regions)

# ecr は使うリージョンに限る service なので、ECR の Action の Deny は使うリージョン（rs）に置く。
image_world_in(apply_actions, rs) := array.concat(
	world(
		[region_deny(["config:DescribeConfigurationRecorders"], regions), region_deny(["ecr:DescribeRepositories"], rs)],
		[region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions), region_deny(array.concat(["ecr:DescribeRepositories"], apply_actions), rs)],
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

# ECR の Action の Deny を既定で有効な集合に置くと、使うリージョンと食い違う。
test_violation_image_registry_deny_on_default_regions if {
	every env in image_registry_envs {
		msgs := messages_for(image_world_in(["ecr:CreateRepository"], all_regions), image_di, regions) with data.plan.lib.instance_env as env
		fixture.has("[PLAN-REGION-02]", msgs)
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

# --- PLAN-REGION-08 ---

org_analyzer(region) := sprintf("arn:aws:access-analyzer:%s:123456789012:analyzer/tabp-organization-external", [region])

named_world(statement) := array.concat(valid_world, [fixture.doc("aws_iam_policy", "module.x.aws_iam_policy.security_tooling[0]", "policy", {"Statement": [statement]})])

di_security := object.union(di, {"workload": object.union(di.workload, {"security_tooling": "module.x.aws_iam_policy.security_tooling[0]"})})

test_pass_named_regions_within_used_regions if {
	allow := {"Effect": "Allow", "Action": "access-analyzer:CreateAnalyzer", "Resource": [org_analyzer("ap-northeast-1"), org_analyzer("us-east-1")]}

	# security_tooling の policy の名前と workload の ARN を持たない入力なので、PLAN-REGION-09 は読めないことを報告する。
	messages_for(named_world(allow), di_security, regions) == {oa_unreadable_msg}
}

test_violation_named_region_outside_used_regions if {
	allow := {"Effect": "Allow", "Action": "access-analyzer:CreateAnalyzer", "Resource": [org_analyzer("ap-northeast-1"), org_analyzer("ap-northeast-2")]}
	msgs := messages_for(named_world(allow), di_security, regions)
	fixture.has(sprintf("[PLAN-REGION-08] p.json: apply の role の module.x.aws_iam_policy.security_tooling[0] の Allow の Resource %s が、使うリージョン %v の外のリージョン ap-northeast-2 を名指しています", [org_analyzer("ap-northeast-2"), regions]), msgs)
	count({m | some m in msgs; startswith(m, "[PLAN-REGION-08]")}) == 1
}

# 既定で有効な集合の中でも、使うリージョンの外は拒む。Resource が文字列1つでも見る。
test_violation_named_region_string_resource if {
	allow := {"Effect": "Allow", "Action": "sns:GetTopicAttributes", "Resource": "arn:aws:sns:ap-northeast-2:123456789012:t"}
	fixture.has("[PLAN-REGION-08] p.json: apply の role の module.x.aws_iam_policy.security_tooling[0] の Allow の Resource arn:aws:sns:ap-northeast-2:123456789012:t", messages_for(named_world(allow), di_security, regions))
}

# plan の role に付く policy と、inline policy も見る。
test_violation_named_region_in_plan_inline if {
	rcs := world([{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:kms:eu-west-1:123456789012:key/*"}, region_deny(["config:DescribeConfigurationRecorders"], regions)], [region_deny(["config:DescribeConfigurationRecorders", "config:PutConfigurationRecorder"], regions)])
	fixture.has(sprintf("[PLAN-REGION-08] p.json: plan の role の %s の Allow の Resource arn:aws:kms:eu-west-1:123456789012:key/*", [plan_address]), messages_for(rcs, di, regions))
}

# region を持たない ARN、region が * か ? を含む ARN、"*"、Deny の文は見ない。
test_pass_named_region_ignores_unnamed if {
	every res in ["arn:aws:iam::123456789012:role/r", "arn:aws:access-analyzer:*:123456789012:analyzer/a", "arn:aws:sns:ap-northeast-?:123456789012:t", "*"] {
		allow := {"Effect": "Allow", "Action": "iam:GetRole", "Resource": res}
		count({m | some m in messages_for(named_world(allow), di_security, regions); startswith(m, "[PLAN-REGION-08]")}) == 0
	}
	deny := {"Effect": "Deny", "Action": "sns:Publish", "Resource": "arn:aws:sns:eu-west-1:123456789012:t"}
	count({m | some m in messages_for(named_world(deny), di_security, regions); startswith(m, "[PLAN-REGION-08]")}) == 0
}

# 使うリージョンの宣言が壊れていれば、PLAN-REGION-05 が落とし、08 は照らさない。
test_named_region_skipped_without_used_regions if {
	allow := {"Effect": "Allow", "Action": "access-analyzer:CreateAnalyzer", "Resource": org_analyzer("ap-northeast-2")}
	msgs := messages_for(named_world(allow), di_security, ["eu-west-1"])
	count({m | some m in msgs; startswith(m, "[PLAN-REGION-08]")}) == 0
	fixture.has("[PLAN-REGION-05]", msgs)
}

# --- PLAN-REGION-09・10 ---

st_address := "module.x.aws_iam_policy.security_tooling[0]"

st_read_address := "module.x.aws_iam_policy.security_tooling_read[0]"

di_oa := object.union(di, {
	"plan_role": object.union(di.plan_role, {"managed_policies": array.concat(di.plan_role.managed_policies, [st_read_address])}),
	"workload": object.union(di.workload, {"security_tooling": st_address, "security_tooling_read": st_read_address}),
})

named_policy(address, name, statements) := object.union(fixture.doc("aws_iam_policy", address, "policy", {"Statement": statements}), {"change": {"actions": ["create"], "after": {"name": name, "policy": json.marshal({"Statement": statements})}, "after_unknown": {}}})

oa_arns(rs) := [org_analyzer(r) | some r in rs]

create_st(resources) := {"Sid": "CreateOrganizationAnalyzers", "Effect": "Allow", "Action": "access-analyzer:CreateAnalyzer", "Resource": resources}

read_st(resources) := {"Sid": "ReadOrganizationAnalyzers", "Effect": "Allow", "Action": "access-analyzer:GetAnalyzer", "Resource": resources}

workload_address := "module.x.aws_iam_policy.workload"

# 組織の analyzer の partition とアカウントは、その instance の workload の policy の ARN から読む。
workload_with_arn(arn) := {
	"address": workload_address,
	"type": "aws_iam_policy",
	"change": {"actions": ["create"], "after": {"arn": arn, "name": "tabp-security-ci-apply-workload", "policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "sns:GetTopicAttributes", "Resource": "arn:aws:sns:ap-northeast-1:123456789012:t"}]})}, "after_unknown": {}},
}

oa_world_named(create, read, st_name, workload_arn) := array.concat([r | some r in valid_world; r.address != workload_address], [
	workload_with_arn(workload_arn),
	named_policy(st_address, st_name, create),
	named_policy(st_read_address, "tabp-security-ci-apply-security-tooling-read", read),
])

oa_world(create, read) := oa_world_named(create, read, "tabp-security-ci-apply-security-tooling", "arn:aws:iam::123456789012:policy/tabp-security-ci-apply-workload")

oa_msgs(create, read) := messages_for(oa_world(create, read), di_oa, regions)

oa_only(msgs) := {m | some m in msgs; startswith(m, "[PLAN-REGION-09]")}

test_pass_organization_analyzer_statements if {
	count(oa_msgs([create_st(oa_arns(regions))], [read_st(oa_arns(["us-east-1", "ap-northeast-1"]))])) == 0
}

test_violation_organization_analyzer_statement_missing if {
	msgs := oa_msgs([], [read_st(oa_arns(regions))])
	fixture.has(sprintf("[PLAN-REGION-09] p.json: %s に、Sid CreateOrganizationAnalyzers の Allow がちょうど1つ在り", [st_address]), msgs)
}

test_violation_organization_analyzer_region_missing if {
	msgs := oa_msgs([create_st(oa_arns(["ap-northeast-1"]))], [read_st(oa_arns(regions))])
	fixture.has(sprintf("[PLAN-REGION-09] p.json: %s に、Sid CreateOrganizationAnalyzers", [st_address]), msgs)
}

# region に ? を含む ARN は 08 が見ない。09 が、作成の文の形と、この名前に当たる Allow の両方で落とす。
test_violation_organization_analyzer_question_region if {
	msgs := oa_msgs([create_st(["arn:aws:access-analyzer:ap-northeast-1:123456789012:analyzer/tabp-organization-external", "arn:aws:access-analyzer:us-east-?:123456789012:analyzer/tabp-organization-external"])], [read_st(oa_arns(regions))])
	fixture.has(sprintf("[PLAN-REGION-09] p.json: %s に、Sid CreateOrganizationAnalyzers", [st_address]), msgs)
	fixture.has(sprintf("[PLAN-REGION-09] p.json: apply の role の %s の Allow CreateOrganizationAnalyzers が、組織の analyzer tabp-organization-external の作成か読み取りを", [st_address]), msgs)
	count({m | some m in msgs; startswith(m, "[PLAN-REGION-08]")}) == 0
}

# 別の文の Resource "*" や、wildcard の Action と名前の Allow も、この名前の analyzer に当たれば落とす。
test_violation_organization_analyzer_extra_grant if {
	every extra in [
		{"Sid": "Wide", "Effect": "Allow", "Action": "access-analyzer:CreateAnalyzer", "Resource": "*"},
		{"Sid": "Wide", "Effect": "Allow", "Action": "access-analyzer:*", "Resource": "arn:aws:access-analyzer:us-east-2:123456789012:analyzer/tabp-organization-*"},
		{"Sid": "Wide", "Effect": "Allow", "Action": "access-analyzer:Get*", "Resource": "arn:aws:access-analyzer:*:123456789012:analyzer/*"},
	] {
		msgs := oa_msgs([create_st(oa_arns(regions)), extra], [read_st(oa_arns(regions))])
		fixture.has(sprintf("[PLAN-REGION-09] p.json: apply の role の %s の Allow Wide が", [st_address]), msgs)
	}
}

# Action が増えた作成の文と、2つ目の同じ Sid の文は、ちょうど1つの形ではない。
test_violation_organization_analyzer_statement_shape if {
	every create in [
		[object.union(create_st(oa_arns(regions)), {"Action": ["access-analyzer:CreateAnalyzer", "access-analyzer:DeleteAnalyzer"]})],
		[create_st(oa_arns(regions)), create_st(oa_arns(regions))],
		[create_st(array.concat(oa_arns(regions), ["arn:aws:access-analyzer:us-east-1:210987654321:analyzer/tabp-organization-external"]))],
	] {
		fixture.has(sprintf("[PLAN-REGION-09] p.json: %s に、Sid CreateOrganizationAnalyzers", [st_address]), oa_msgs(create, [read_st(oa_arns(regions))]))
	}
}

# 名前の違う analyzer（account-baseline の analyzer）の Allow は 09 の対象の外。
test_pass_account_analyzer_grant_not_organization if {
	other := {"Sid": "CreateAnalyzers", "Effect": "Allow", "Action": "access-analyzer:CreateAnalyzer", "Resource": analyzer}
	count(oa_only(oa_msgs([create_st(oa_arns(regions)), other], [read_st(oa_arns(regions))]))) == 0
}

# security_tooling の policy が env で除かれる instance（security でない env）では、09 は何も求めない。
test_pass_organization_analyzer_not_required_without_policy if {
	count(oa_only(messages_for(valid_world, di, regions))) == 0
}

# 宣言の decl.json は opa test の data にも載り、with の object はそれと重なって合わさるので、壊れた形は値の置き換えで作る。
test_violation_organization_analyzer_decl_malformed if {
	every bad in [
		null,
		"x",
		object.union(object.remove(oa_decl, ["name_suffix"]), {"name_suffix": "organization"}),
		object.union(object.remove(oa_decl, ["policy_suffix"]), {"policy_suffix": 1}),
		object.union(object.remove(oa_decl, ["statements"]), {"statements": "x"}),
	] {
		fixture.has("[PLAN-REGION-10]", messages_for(valid_world, object.union(object.remove(di, ["organization_analyzer"]), {"organization_analyzer": bad}), regions))
	}
}

# --- PLAN-REGION-08（診断の完全一致）---

msg08(role, address, res, region) := sprintf("[PLAN-REGION-08] p.json: %s の role の %s の Allow の Resource %s が、使うリージョン %v の外のリージョン %s を名指しています（CI の role の Allow が名指すリージョンは使うリージョンに限る。repository-wide/ADR-0208 決定4、ADR-0209 決定4）", [role, address, res, regions, region])

only08(msgs) := {m | some m in msgs; startswith(m, "[PLAN-REGION-08]")}

messages_env(rcs, d, env) := msgs if {
	msgs := p.deny with input as fixture.plan(rcs) with data.policy_plan.deployment_identity as d with data.policy_plan.default_regions as {"aws": all_regions} with data.policy_plan.organization_baseline as {"unused_regions": {"used_regions": regions}} with data.plan.lib.instance_env as env
}

# 同じ Resource の配列の外の2つを、それぞれ報告する。
test_violation_named_region_each_resource_reported if {
	allow := {"Effect": "Allow", "Action": "access-analyzer:CreateAnalyzer", "Resource": [org_analyzer("ap-northeast-1"), org_analyzer("ap-northeast-2"), org_analyzer("eu-west-1")]}
	only08(messages_for(named_world(allow), di_security, regions)) == {
		msg08("apply", "module.x.aws_iam_policy.security_tooling[0]", org_analyzer("ap-northeast-2"), "ap-northeast-2"),
		msg08("apply", "module.x.aws_iam_policy.security_tooling[0]", org_analyzer("eu-west-1"), "eu-west-1"),
	}
}

# apply-identity の inline policy と、その role に付く customer managed policy も見る。
test_violation_named_region_apply_identity if {
	bad := "arn:aws:ssm:eu-west-1:123456789012:parameter/x"
	rcs := [r |
		some r in valid_world
		not r.address in {apply_identity_address, governance_address}
	]
	world := array.concat(rcs, [
		fixture.doc("aws_iam_role_policy", apply_identity_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": bad}]}),
		fixture.doc("aws_iam_policy", governance_address, "policy", {"Statement": [{"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": bad}]}),
	])
	only08(messages_for(world, di, regions)) == {
		msg08("apply_identity", apply_identity_address, bad, "eu-west-1"),
		msg08("apply_identity", governance_address, bad, "eu-west-1"),
	}
}

# security に限った policy は、security の instance では見て、dev の instance では除く。dev でも、env を限らない policy は見る。
di_env := object.union(di_security, {"env_only_policies": {"security": ["module.x.aws_iam_policy.security_tooling[0]"]}})

env_world := array.concat(
	[r | some r in valid_world; r.address != manage_address],
	[
		fixture.doc("aws_iam_policy", manage_address, "policy", {"Statement": [manage_allow, {"Effect": "Allow", "Action": "sns:Publish", "Resource": "arn:aws:sns:eu-west-1:123456789012:t"}]}),
		fixture.doc("aws_iam_policy", "module.x.aws_iam_policy.security_tooling[0]", "policy", {"Statement": [{"Effect": "Allow", "Action": "access-analyzer:CreateAnalyzer", "Resource": org_analyzer("eu-west-1")}]}),
	],
)

test_named_region_env_limited_policy if {
	own := msg08("apply", manage_address, "arn:aws:sns:eu-west-1:123456789012:t", "eu-west-1")
	only08(messages_env(env_world, di_env, "dev")) == {own}
	only08(messages_env(env_world, di_env, "security")) == {own, msg08("apply", "module.x.aws_iam_policy.security_tooling[0]", org_analyzer("eu-west-1"), "eu-west-1")}
}

# NotResource の ARN は 08 の対象の外で、NotResource の Allow そのものは PLAN-IAM-05 が落とす。
test_named_region_not_resource_left_to_iam_05 if {
	allow := {"Effect": "Allow", "Action": "sns:Publish", "NotResource": "arn:aws:sns:eu-west-1:123456789012:t"}
	only08(messages_for(named_world(allow), di_security, regions)) == set()
	msgs := data.plan.iam_action_wildcard.deny with input as fixture.plan(named_world(allow))
	fixture.has("[PLAN-IAM-05] p.json: module.x.aws_iam_policy.security_tooling[0] の policy が NotResource で許可しています", msgs)
}

# --- PLAN-REGION-09（診断の完全一致）---

oa_shape_msg(address, sid, action) := sprintf("[PLAN-REGION-09] p.json: %s に、Sid %s の Allow がちょうど1つ在り、Condition を持たず、Action が %s だけで、Resource が使うリージョン %v の analyzer tabp-organization-external の ARN のちょうどの集合である形になっていません（security-tooling/ADR-0303 決定3、repository-wide/ADR-0209 決定4）", [address, sid, action, regions])

oa_extra_msg(role, address, sid) := sprintf("[PLAN-REGION-09] p.json: %s の role の %s の Allow %v が、組織の analyzer tabp-organization-external の作成か読み取りを、使うリージョン %v の、この名前の ARN の外まで許しています（security-tooling/ADR-0303 決定3、repository-wide/ADR-0209 決定4）", [role, address, sid, regions])

create_shape := oa_shape_msg(st_address, "CreateOrganizationAnalyzers", "access-analyzer:CreateAnalyzer")

read_shape := oa_shape_msg(st_read_address, "ReadOrganizationAnalyzers", "access-analyzer:GetAnalyzer")

# 読み取りの文が無いか、Deny だけなら落ちる。
test_violation_organization_analyzer_read_missing if {
	every read in [[], [object.union(read_st(oa_arns(regions)), {"Effect": "Deny"})]] {
		oa_only(oa_msgs([create_st(oa_arns(regions))], read)) == {read_shape}
	}
}

# 個数が合っても、同じリージョンの ARN が2つならリージョンの集合が違う。
test_violation_organization_analyzer_duplicate_region if {
	dup := [org_analyzer("ap-northeast-1"), org_analyzer("ap-northeast-1")]
	oa_only(oa_msgs([create_st(dup)], [read_st(oa_arns(regions))])) == {create_shape}
	oa_only(oa_msgs([create_st(oa_arns(regions))], [read_st(dup)])) == {read_shape}
}

# 個数とリージョンが合っても、アカウントか partition が混ざれば、文の形とこの名前の Allow の両方で落ちる。読み取りの policy は
# plan と apply の role に付くので、両方の role で報告する。
test_violation_organization_analyzer_mixed_account_or_partition if {
	every mixed in [
		[org_analyzer("ap-northeast-1"), "arn:aws:access-analyzer:us-east-1:210987654321:analyzer/tabp-organization-external"],
		[org_analyzer("ap-northeast-1"), "arn:aws-us-gov:access-analyzer:us-east-1:123456789012:analyzer/tabp-organization-external"],
	] {
		oa_only(oa_msgs([create_st(mixed)], [read_st(oa_arns(regions))])) == {create_shape, oa_extra_msg("apply", st_address, "CreateOrganizationAnalyzers")}
		oa_only(oa_msgs([create_st(oa_arns(regions))], [read_st(mixed)])) == {read_shape, oa_extra_msg("plan", st_read_address, "ReadOrganizationAnalyzers"), oa_extra_msg("apply", st_read_address, "ReadOrganizationAnalyzers")}
	}
}

# --- PLAN-REGION-09（project・partition・アカウント、policy 変数、Condition）---

oa_unreadable_msg := sprintf("[PLAN-REGION-09] p.json: %s の名前（接尾辞 -security-ci-apply-security-tooling）か、%s の ARN から、組織の analyzer の project・partition・アカウントを読めません（security-tooling/ADR-0303 決定3）", [st_address, workload_address])

# 管理の policy の名前が宣言の接尾辞で終わらなければ、文の有無を見ずに通さない。
test_violation_organization_analyzer_project_unreadable if {
	oa_only(messages_for(oa_world_named([], [], "tabp-security-ci-apply-security-toolingx", "arn:aws:iam::123456789012:policy/tabp-security-ci-apply-workload"), di_oa, regions)) == {oa_unreadable_msg}
}

# workload の policy の ARN が IAM の policy の ARN でなければ、アカウントを読めない。
test_violation_organization_analyzer_account_unreadable if {
	oa_only(messages_for(oa_world_named([create_st(oa_arns(regions))], [read_st(oa_arns(regions))], "tabp-security-ci-apply-security-tooling", "x"), di_oa, regions)) == {oa_unreadable_msg}
}

# 作成と読み取りの ARN が、そろって別のアカウントを指せば落ちる。
test_violation_organization_analyzer_other_account if {
	other := [sprintf("arn:aws:access-analyzer:%s:210987654321:analyzer/tabp-organization-external", [r]) | some r in regions]
	oa_only(oa_msgs([create_st(other)], [read_st(other)])) == {
		create_shape, read_shape,
		oa_extra_msg("apply", st_address, "CreateOrganizationAnalyzers"),
		oa_extra_msg("plan", st_read_address, "ReadOrganizationAnalyzers"),
		oa_extra_msg("apply", st_read_address, "ReadOrganizationAnalyzers"),
	}
}

# policy 変数は任意の文字列と読む。region が * でこの名前に当たりうる Allow は落ちる。
test_violation_organization_analyzer_policy_variable if {
	extra := {"Sid": "Var", "Effect": "Allow", "Action": "access-analyzer:GetAnalyzer", "Resource": "arn:aws:access-analyzer:*:123456789012:analyzer/${aws:PrincipalTag/AnalyzerName}"}
	oa_only(oa_msgs([create_st(oa_arns(regions)), extra], [read_st(oa_arns(regions))])) == {oa_extra_msg("apply", st_address, "Var")}
}

# 宣言の Sid の文の Condition は、使うリージョンを外しうるので持たせない。
test_violation_organization_analyzer_condition if {
	cond := object.union(create_st(oa_arns(regions)), {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}})
	oa_only(oa_msgs([cond], [read_st(oa_arns(regions))])) == {create_shape}
}

oa_unsupported_msg(role, address, sid) := sprintf("[PLAN-REGION-09] p.json: %s の role の %s で、使うリージョンの集合を持たない partition aws-cn に、組織の analyzer tabp-organization-external の宣言した Sid の文 %v が残っています（Terraform はこの partition で文を置かない。security-tooling/ADR-0303 決定2・3）", [role, address, sid])

oa_unsupported_grant_msg(role, address, sid) := sprintf("[PLAN-REGION-09] p.json: %s の role の %s の Allow %v が、使うリージョンの集合を持たない partition aws-cn で、組織の analyzer tabp-organization-external の作成か読み取りを許しています（Terraform はこの partition で文を置かない。security-tooling/ADR-0303 決定2・3）", [role, address, sid])

cn_workload := "arn:aws-cn:iam::123456789012:policy/tabp-security-ci-apply-workload"

# 使うリージョンの集合を持たない partition では、2つの文が無いことを求める。
test_pass_organization_analyzer_absent_without_region_set if {
	oa_only(messages_for(oa_world_named([], [], "tabp-security-ci-apply-security-tooling", cn_workload), di_oa, regions)) == set()
}

test_violation_organization_analyzer_present_without_region_set if {
	cn := [sprintf("arn:aws-cn:access-analyzer:%s:123456789012:analyzer/tabp-organization-external", [r]) | some r in ["cn-north-1", "cn-northwest-1"]]
	oa_only(messages_for(oa_world_named([create_st(cn)], [read_st(cn)], "tabp-security-ci-apply-security-tooling", cn_workload), di_oa, regions)) == {
		oa_unsupported_msg("apply", st_address, "CreateOrganizationAnalyzers"),
		oa_unsupported_msg("plan", st_read_address, "ReadOrganizationAnalyzers"),
		oa_unsupported_msg("apply", st_read_address, "ReadOrganizationAnalyzers"),
	}
}

# 別のアカウントの同名 analyzer を名指す Allow も、この名前の analyzer の作成か読み取りに当たる。
test_violation_organization_analyzer_other_accounts_extra_grant if {
	extra := {"Sid": "Other", "Effect": "Allow", "Action": "access-analyzer:GetAnalyzer", "Resource": [
		"arn:aws:access-analyzer:us-east-1:210987654321:analyzer/tabp-organization-external",
		"arn:aws:access-analyzer:us-east-1:109876543210:analyzer/tabp-organization-external",
	]}
	oa_only(oa_msgs([create_st(oa_arns(regions)), extra], [read_st(oa_arns(regions))])) == {oa_extra_msg("apply", st_address, "Other")}
}

# 集合の無い partition では、宣言の Sid の文は Effect を問わず残さない。
test_violation_organization_analyzer_deny_sid_without_region_set if {
	deny_st := object.union(create_st(["arn:aws-cn:access-analyzer:cn-north-1:123456789012:analyzer/tabp-organization-external"]), {"Effect": "Deny"})
	oa_only(messages_for(oa_world_named([deny_st], [], "tabp-security-ci-apply-security-tooling", cn_workload), di_oa, regions)) == {oa_unsupported_msg("apply", st_address, "CreateOrganizationAnalyzers")}
}

# アカウントの欄は、12桁の数字に当たりうるときだけ候補にする。? 1文字は当たらず、2??????????? は当たる。
test_pass_organization_analyzer_single_question_account if {
	extra := {"Sid": "Q", "Effect": "Allow", "Action": "access-analyzer:GetAnalyzer", "Resource": "arn:aws:access-analyzer:us-east-1:?:analyzer/tabp-organization-external"}
	oa_only(oa_msgs([create_st(oa_arns(regions)), extra], [read_st(oa_arns(regions))])) == set()
}

test_violation_organization_analyzer_question_account_pattern if {
	extra := {"Sid": "Q", "Effect": "Allow", "Action": "access-analyzer:GetAnalyzer", "Resource": "arn:aws:access-analyzer:us-east-1:2???????????:analyzer/tabp-organization-external"}
	oa_only(oa_msgs([create_st(oa_arns(regions)), extra], [read_st(oa_arns(regions))])) == {oa_extra_msg("apply", st_address, "Q")}
}

# 別の partition の同名 analyzer だけを名指す Allow も、この名前の analyzer の作成か読み取りに当たる。
test_violation_organization_analyzer_other_partition_only if {
	extra := {"Sid": "Gov", "Effect": "Allow", "Action": "access-analyzer:GetAnalyzer", "Resource": "arn:aws-us-gov:access-analyzer:us-east-1:123456789012:analyzer/tabp-organization-external"}
	oa_only(oa_msgs([create_st(oa_arns(regions)), extra], [read_st(oa_arns(regions))])) == {oa_extra_msg("apply", st_address, "Gov")}
}

# 集合の無い partition で、宣言の Sid でない Allow が同名 analyzer に当たれば、作成か読み取りを許すと報告する。
test_violation_organization_analyzer_grant_without_region_set if {
	extra := {"Sid": "Wide", "Effect": "Allow", "Action": "access-analyzer:GetAnalyzer", "Resource": "*"}
	oa_only(messages_for(oa_world_named([extra], [], "tabp-security-ci-apply-security-tooling", cn_workload), di_oa, regions)) == {oa_unsupported_grant_msg("apply", st_address, "Wide")}
}
