package plan.organization_baseline_scp_test

import data.plan.fixture
import data.plan.lib
import data.plan.organization_baseline_scp as p

m := "module.o."

decl := {
	"organization": "module.o.aws_organizations_organization.this",
	"organizational_units": {
		"Security": "module.o.aws_organizations_organizational_unit.top[\"Security\"]",
		"Workloads": "module.o.aws_organizations_organizational_unit.top[\"Workloads\"]",
		"Sandbox": "module.o.aws_organizations_organizational_unit.top[\"Sandbox\"]",
		"PolicyStaging": "module.o.aws_organizations_organizational_unit.top[\"PolicyStaging\"]",
		"Prod": "module.o.aws_organizations_organizational_unit.workloads[\"Prod\"]",
		"NonProd": "module.o.aws_organizations_organizational_unit.workloads[\"NonProd\"]",
	},
	"accounts": {
		"log-archive": {"address": "module.o.aws_organizations_account.this[\"log-archive\"]", "ou": "PolicyStaging"},
		"security": {"address": security_account, "ou": "Security"},
		"sandbox": {"address": sandbox_address, "ou": "Sandbox"},
		"dev": {"address": "module.o.aws_organizations_account.this[\"dev\"]", "ou": "NonProd"},
		"stg": {"address": "module.o.aws_organizations_account.this[\"stg\"]", "ou": "NonProd"},
		"prd": {"address": "module.o.aws_organizations_account.this[\"prd\"]", "ou": "Prod"},
	},
	"policies": {k: sprintf("module.o.aws_organizations_policy.this[%q]", [k]) | some k in policy_keys},
	"attachments": {
		"deny-leave-and-close": ["Root"],
		"deny-root-user": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"deny-state-write": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"protect-governance-roles": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"deny-guardduty-stop": ["Sandbox", "PolicyStaging"],
		"deny-baseline-stop": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"deny-enable-region": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"protect-log-vault": ["Security"],
		"data-perimeter-prod-resources": ["NonProd", "Sandbox", "PolicyStaging"],
		"data-perimeter-org-principals": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"data-perimeter-prod-principals": ["Prod"],
		"ec2-defaults": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"deny-detection-stop": ["PolicyStaging"],
		"inspector-scans": ["Sandbox", "PolicyStaging"],
		"guardduty-enablement": ["Security", "Workloads", "Sandbox", "PolicyStaging", "Management"],
	},
	"guardduty": {"features": guardduty_features, "runtime_agents": guardduty_agents},
	"inspector": {"scan_types": ["ec2_scanning", "ecr_scanning", "lambda_standard_scanning"], "lambda_code_unavailable_regions": ["us-west-1"]},
	"unused_regions": {"used_regions": ["ap-northeast-1", "us-east-1"], "not_actions": unused_not_actions},
	"assume_root_task_actions": ["s3:DeleteBucketPolicy", "s3:PutBucketPolicy", "sqs:SetQueueAttributes"],
	"break_glass": {"role": "module.b.aws_iam_role.this"},
}

policy_keys := [
	"deny-leave-and-close", "deny-root-user", "deny-state-write", "protect-governance-roles", "deny-guardduty-stop",
	"deny-baseline-stop", "deny-enable-region", "protect-log-vault",
	"data-perimeter-prod-resources", "data-perimeter-org-principals", "data-perimeter-prod-principals", "ec2-defaults",
	"deny-detection-stop", "inspector-scans", "guardduty-enablement",
]

# Lambda code の除外を見るため、テストのリージョンの集合に提供の無い us-west-1 を混ぜる。
default_regions := {"aws": ["ap-northeast-1", "us-east-1", "us-west-1"]}

pp(d) := {"organization_baseline": d, "default_regions": default_regions}

inspector_address := "module.o.aws_organizations_policy.this[\"inspector-scans\"]"

inspector_scan(regions) := {"enable_in_regions": {"@@assign": regions}, "disable_in_regions": {"@@assign": []}}

# Inspector の scan は使うリージョン（宣言の unused_regions.used_regions）で有効にする。
used_regions := decl.unused_regions.used_regions

valid_inspector_doc := {"inspector": {"enablement": {
	"ec2_scanning": inspector_scan(used_regions),
	"ecr_scanning": inspector_scan(used_regions),
	"lambda_standard_scanning": object.union(inspector_scan(used_regions), {"lambda_code_scanning": inspector_scan(used_regions)}),
}}}

inspector_policy(address, doc) := change(address, "aws_organizations_policy", {
	"id": "p-inspector-scans",
	"name": "tabp-inspector-scans",
	"type": "INSPECTOR_POLICY",
	"content": json.marshal(doc),
})

guardduty_address := "module.o.aws_organizations_policy.this[\"guardduty-enablement\"]"

guardduty_features := ["foundational", "s3_data_events", "eks_audit_logs", "ebs_malware_protection", "rds_login_events", "lambda_network_logs", "ai_protection"]

guardduty_agents := ["eks_addon_management", "ec2_agent_management", "ecs_fargate_agent_management"]

on := {"status": {"@@assign": "enabled"}}

guardduty_block := object.union(
	{f: on | some f in guardduty_features},
	{"runtime_monitoring": object.union(on, {"additional_configuration": {a: on | some a in guardduty_agents}})},
)

# GuardDuty の policy は使うリージョン（宣言の unused_regions.used_regions）のブロックだけを持つ。
valid_guardduty_doc := {"guardduty": {"enablement": {r: guardduty_block | some r in used_regions}}}

guardduty_policy(address, doc) := change(address, "aws_organizations_policy", {
	"id": "p-guardduty-enablement",
	"name": "tabp-guardduty-enablement",
	"type": "GUARDDUTY_POLICY",
	"content": json.marshal(doc),
})

unused_not_actions := ["iam:*", "organizations:*", "sts:*"]

unused_account_ids := {
	"security": "123456789012", "log-archive": "222222222222", "sandbox": "444444444444",
	"dev": "818181818181", "stg": "828282828282", "prd": "838383838383",
}

unused_ci_exceptions := [sprintf("arn:aws:iam::%s:role/tabp-%s-ci-%s", [unused_account_ids[env], env, suffix]) |
	some env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"]
	some suffix in ["plan", "apply"]
]

# CI の role のほかの例外。v1.0.0 で但し書きの行を消すと空に戻る。
default unused_break_glass_exceptions := []

# メンバーの env の break-glass の role（organization-baseline/ADR-0101 決定9 の但し書き）。 v1.0.0 で削除: #141
unused_break_glass_exceptions := [sprintf("arn:aws:iam::%s:role/break-glass/tabp-break-glass", [unused_account_ids[env]]) | some env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"]] # v1.0.0 で削除: #141

unused_exceptions := array.concat(unused_ci_exceptions, unused_break_glass_exceptions)

enable_region_statement := {"Effect": "Deny", "Action": "account:EnableRegion", "Resource": "*"}

unused_statement := {
	"Sid": "DenyUnusedRegions", "Effect": "Deny", "NotAction": unused_not_actions, "Resource": "*",
	"Condition": {
		"StringNotEquals": {"aws:RequestedRegion": ["ap-northeast-1", "us-east-1"]},
		"ArnNotLike": {"aws:PrincipalArn": unused_exceptions},
		"Null": {"aws:AssumedRoot": "true"},
	},
}

vault_exception := {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/tabp-log-archive-ci-apply"}}

vault_bucket_actions := [
	"s3:AllowVendedLogDeliveryForResource", "s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:DeleteBucketWebsite",
	"s3:PutAccelerateConfiguration", "s3:PutAnalyticsConfiguration", "s3:PutBucketAcl", "s3:PutBucketCORS",
	"s3:PutBucketLogging", "s3:PutBucketNotification", "s3:PutBucketObjectLockConfiguration",
	"s3:PutBucketOwnershipControls", "s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock", "s3:PutBucketVersioning",
	"s3:PutBucketWebsite", "s3:PutEncryptionConfiguration", "s3:PutIntelligentTieringConfiguration",
	"s3:PutLifecycleConfiguration", "s3:PutMetricsConfiguration", "s3:PutReplicationConfiguration",
]

vault_log_actions := [
	"logs:AssociateKmsKey", "logs:CreateDelivery", "logs:DeleteDataProtectionPolicy", "logs:DeleteDelivery", "logs:DeleteDeliveryDestination",
	"logs:DeleteDeliveryDestinationPolicy", "logs:DeleteDeliverySource", "logs:DeleteLogGroup", "logs:DeleteLogStream",
	"logs:DeleteRetentionPolicy", "logs:DisassociateKmsKey", "logs:PutDeliveryDestination",
	"logs:PutDeliveryDestinationPolicy", "logs:PutDataProtectionPolicy", "logs:PutDeliverySource", "logs:PutLogGroupDeletionProtection", "logs:PutRetentionPolicy", "logs:PutSubscriptionFilter", "logs:PutTransformer",
	"logs:UpdateDeliveryConfiguration",
]

vault_log_resources := [
	"arn:aws:logs:*:*:delivery-destination:tabp-log-archive-audit*",
	"arn:aws:logs:*:*:delivery-source:tabp-log-archive-audit*",
	"arn:aws:logs:*:*:delivery:*",
	"arn:aws:logs:*:*:log-group:tabp-log-archive-audit*",
]

vault_role_actions := [
	"iam:AttachRolePolicy", "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DeleteRolePolicy",
	"iam:DetachRolePolicy", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy",
	"iam:UpdateRole", "iam:UpdateRoleDescription",
]

vault_batch_replication := "arn:aws:iam::*:role/tabp-log-archive-audit-cfg-batch-replication"

vault_gd_batch_replication := "arn:aws:iam::*:role/tabp-log-archive-audit-gd-batch-replication"

# policies.tf の9つの文と同じ形。
vault_statements := [
	{"Sid": "Bucket", "Effect": "Deny", "Action": vault_bucket_actions, "Resource": "arn:aws:s3:::tabp-log-archive-audit-*", "Condition": object.union(vault_exception, {"Null": {"aws:AssumedRoot": "true"}})},
	{"Sid": "Key", "Effect": "Deny", "Action": ["kms:CreateGrant", "kms:DisableKey", "kms:DisableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"], "Resource": "arn:aws:kms:*:*:key/*", "Condition": object.union(vault_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-log-archive-audit*"}})},
	{"Sid": "Alias", "Effect": "Deny", "Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"], "Resource": "arn:aws:kms:*:*:alias/tabp-log-archive-audit*", "Condition": vault_exception},
	{"Sid": "Log", "Effect": "Deny", "Action": vault_log_actions, "Resource": vault_log_resources, "Condition": vault_exception},
	{"Sid": "ResourcePolicy", "Effect": "Deny", "Action": ["logs:DeleteResourcePolicy", "logs:PutResourcePolicy"], "Resource": "*", "Condition": object.union(vault_exception, {"StringEquals": {"aws:PrincipalAccount": "222222222222"}})},
	{"Sid": "Alarm", "Effect": "Deny", "Action": ["cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutAlarmMuteRule", "cloudwatch:PutLogAlarm", "cloudwatch:PutMetricAlarm", "cloudwatch:SetAlarmState"], "Resource": "arn:aws:cloudwatch:*:*:alarm:tabp-log-archive-audit*", "Condition": vault_exception},
	{"Sid": "Inventory", "Effect": "Deny", "Action": "s3:PutInventoryConfiguration", "Resource": "arn:aws:s3:::tabp-log-archive-audit-*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-log-archive-ci-apply", vault_batch_replication, vault_gd_batch_replication]}}},
	{"Sid": "Role", "Effect": "Deny", "Action": vault_role_actions, "Resource": "arn:aws:iam::*:role/tabp-log-archive-audit-*", "Condition": vault_exception},
	{"Sid": "ReplicationRolePass", "Effect": "Deny", "Action": "iam:PassRole", "Resource": ["arn:aws:iam::*:role/tabp-log-archive-audit-cfg-replication", "arn:aws:iam::*:role/tabp-log-archive-audit-gd-replication"], "Condition": vault_exception},
]

sandbox_address := "module.o.aws_organizations_account.this[\"sandbox\"]"

baseline_address := "module.o.aws_organizations_policy.this[\"deny-baseline-stop\"]"

baseline_config_actions := [
	"config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel", "config:DeleteRetentionConfiguration",
	"config:PutConfigurationRecorder", "config:PutDeliveryChannel", "config:PutRetentionConfiguration",
	"config:StopConfigurationRecorder",
]

baseline_other_actions := [
	"access-analyzer:CreateArchiveRule", "access-analyzer:DeleteAnalyzer", "access-analyzer:UpdateArchiveRule",
	"ec2:CreateVpcBlockPublicAccessExclusion", "ec2:DisableEbsEncryptionByDefault",
	"ec2:ModifyVpcBlockPublicAccessExclusion", "ec2:ModifyVpcBlockPublicAccessOptions",
	"ecr:PutRegistryScanningConfiguration",
	"elasticmapreduce:PutBlockPublicAccessConfiguration", "iam:CreateAccountAlias", "iam:DeleteAccountAlias",
	"s3:PutAccountPublicAccessBlock",
	"ssm:ResetServiceSetting", "ssm:UpdateServiceSetting",
]

baseline_actions := array.concat(baseline_other_actions, baseline_config_actions)

apply_roles(project) := [sprintf("arn:aws:iam::*:role/%s-%s-ci-apply", [project, env]) | some env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"]]

config_role := "arn:aws:iam::444444444444:role/tabp-sandbox-ci-integration-config"

baseline_statement(sid, actions, exceptions) := {"Sid": sid, "Effect": "Deny", "Action": actions, "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": exceptions}}}

# policies.tf と同じ順。Statement[0] がそのほかの Action、Statement[1] が Config の Action。
other_statement := baseline_statement("DenyBaselineStop", baseline_other_actions, apply_roles("tabp"))

config_statement := baseline_statement("DenyBaselineConfigStop", baseline_config_actions, array.concat(apply_roles("tabp"), [config_role]))

change(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

bg_pattern := "arn:aws:iam::*:role/break-glass/tabp-break-glass"

prod_path := "o-exampleorg1/r-exam/ou-exam-workload/ou-exam-prodprod/"

valid_docs := {
	"deny-leave-and-close": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": ["account:CloseAccount", "organizations:LeaveOrganization"], "Resource": "*"}]},
	"deny-root-user": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:root"}, "Null": {"aws:AssumedRoot": "true"}}}]},
	"deny-state-write": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "arn:aws:s3:::tabp-*-tfstate-*/*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-dev-ci-apply", bg_pattern]}}}]},
	"protect-governance-roles": {"Type": "SERVICE_CONTROL_POLICY", "Statement": array.concat([governance_roles_base], identity_center_statements)},
	"deny-guardduty-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": ["guardduty:DeleteDetector"], "Resource": "*"}]},
	"deny-baseline-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [other_statement, config_statement]},
	"deny-enable-region": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [enable_region_statement, unused_statement]},
	"protect-log-vault": {"Type": "SERVICE_CONTROL_POLICY", "Statement": vault_statements},
	"data-perimeter-prod-resources": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}}}]},
	"data-perimeter-org-principals": {"Type": "RESOURCE_CONTROL_POLICY", "Statement": [{"Sid": "Org", "Effect": "Deny", "Principal": "*", "Action": ["s3:*", "sts:AssumeRole"], "Resource": "*", "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-exampleorg1"}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}}]},
	"deny-detection-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": detection_statements},
	"data-perimeter-prod-principals": {"Type": "RESOURCE_CONTROL_POLICY", "Statement": [{"Sid": "Prod", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*", "Condition": {"ForAllValues:StringNotLike": {"aws:PrincipalOrgPaths": concat("", [prod_path, "*"])}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}}]},
}

ou(name, key, id) := change(sprintf("module.o.aws_organizations_organizational_unit.%s[%q]", [key, name]), "aws_organizations_organizational_unit", {"id": id, "name": name})

base := [
	change("module.o.aws_organizations_organization.this", "aws_organizations_organization", {"id": "o-exampleorg1", "master_account_id": management_id, "roots": [{"id": "r-exam"}], "enabled_policy_types": enabled_types}),
	ou("Security", "top", "ou-exam-security"),
	ou("Workloads", "top", "ou-exam-workload"),
	ou("Sandbox", "top", "ou-exam-sandboxx"),
	ou("PolicyStaging", "top", "ou-exam-staginga"),
	ou("Prod", "workloads", "ou-exam-prodprod"),
	ou("NonProd", "workloads", "ou-exam-nonprodx"),
	change("module.b.aws_iam_role.this", "aws_iam_role", {"name": "tabp-break-glass", "path": "/break-glass/"}),
	change("module.o.aws_organizations_account.this[\"log-archive\"]", "aws_organizations_account", {"id": "222222222222", "parent_id": "ou-exam-staginga"}),
	change(security_account, "aws_organizations_account", {"id": "123456789012", "parent_id": "ou-exam-security"}),
	change(sandbox_address, "aws_organizations_account", {"id": "444444444444", "parent_id": "ou-exam-sandboxx"}),
	change("module.o.aws_organizations_account.this[\"dev\"]", "aws_organizations_account", {"id": "818181818181", "parent_id": "ou-exam-nonprodx"}),
	change("module.o.aws_organizations_account.this[\"stg\"]", "aws_organizations_account", {"id": "828282828282", "parent_id": "ou-exam-nonprodx"}),
	change("module.o.aws_organizations_account.this[\"prd\"]", "aws_organizations_account", {"id": "838383838383", "parent_id": "ou-exam-prodprod"}),
	# declarative policy と Inspector・GuardDuty の policy の文書は Statement を持たないので、valid_docs に置かない。
	inspector_policy(inspector_address, valid_inspector_doc),
	guardduty_policy(guardduty_address, valid_guardduty_doc),
	change("module.o.aws_organizations_policy.this[\"ec2-defaults\"]", "aws_organizations_policy", {
		"id": "p-ec2-defaults",
		"type": "DECLARATIVE_POLICY_EC2",
		"content": json.marshal({"ec2_attributes": {"serial_console_access": {"status": {"@@assign": "disabled"}}}}),
	}),
]

enabled_types := ["DECLARATIVE_POLICY_EC2", "GUARDDUTY_POLICY", "INSPECTOR_POLICY", "RESOURCE_CONTROL_POLICY", "SERVICE_CONTROL_POLICY"]

# security のアカウントを自分で置く plan の土台。
base_without_security := [c | some c in base; c.address != security_account]

policy(key, doc) := change(sprintf("module.o.aws_organizations_policy.this[%q]", [key]), "aws_organizations_policy", {
	"id": sprintf("p-%s", [key]),
	"name": sprintf("tabp-%s", [key]),
	"type": doc.Type,
	"content": json.marshal({"Version": "2012-10-17", "Statement": doc.Statement}),
})

# address は policies.tf と同じく「<policy>/<付け先>」にし、付け先が複数の policy で address が重ならないようにする。
attachment(key, target) := change(sprintf("module.o.aws_organizations_policy_attachment.this[\"%s/%s\"]", [key, target]), "aws_organizations_policy_attachment", {"policy_id": sprintf("p-%s", [key]), "target_id": target})

# 管理アカウントの ID。メンバーのアカウントの ID と重ならない値にする。
management_id := "management-account"

target_ids := {
	"Management": management_id, "Root": "r-exam", "Security": "ou-exam-security", "Workloads": "ou-exam-workload", "Sandbox": "ou-exam-sandboxx",
	"PolicyStaging": "ou-exam-staginga", "Prod": "ou-exam-prodprod", "NonProd": "ou-exam-nonprodx",
}

valid_attachments := [attachment(k, target_ids[n]) |
	some k, names in decl.attachments
	some n in names
]

plan_with(docs, attachments) := fixture.plan(array.concat(array.concat(base, [policy(k, d) | some k, d in docs]), attachments))

valid := plan_with(valid_docs, valid_attachments)

with_doc(key, statement) := object.union(valid_docs, {key: {"Type": valid_docs[key].Type, "Statement": [statement]}})

test_pass_reference_shape if {
	count(p.deny) == 0 with input as valid with data.policy_plan as pp(decl)
}

test_violation_missing_declaration if {
	fixture.has("[PLAN-ORG-00]", p.deny) with input as valid with data.policy_plan as {}
}

test_violation_declared_policy_missing if {
	inp := plan_with(object.remove(valid_docs, ["deny-root-user"]), valid_attachments)
	fixture.has("[PLAN-ORG-00]", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_extra_attachment_target if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("deny-root-user", target_ids.Prod)]))
	fixture.has("[PLAN-ORG-01]", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_missing_attachment if {
	inp := plan_with(valid_docs, [a | some a in valid_attachments; a.change.after.policy_id != "p-deny-root-user"])
	fixture.has("[PLAN-ORG-01]", p.deny) with input as inp with data.policy_plan as pp(decl)
}

# 最終の付け先に Sandbox を含まない SCP は、広げた後に PolicyStaging に残さない。
test_violation_scp_without_sandbox_left_on_policy_staging if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("protect-log-vault", target_ids.PolicyStaging)]))
	fixture.has("[PLAN-ORG-01] policy protect-log-vault の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_scp_missing_one_target if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-deny-root-user", "target_id": target_ids.Sandbox}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy deny-root-user の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_state_write_missing_one_ou if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-deny-state-write", "target_id": target_ids.Workloads}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy deny-state-write の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_ec2_defaults_missing_one_ou if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-ec2-defaults", "target_id": target_ids.Security}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy ec2-defaults の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

# 最終の付け先へ広げた declarative policy を、PolicyStaging の写しから外せば落とす。
test_violation_ec2_defaults_missing_policy_staging if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-ec2-defaults", "target_id": target_ids.PolicyStaging}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy ec2-defaults の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

# 付け先が複数の RCP でも、付け先の集合が宣言と一致しなければ落とす（足す・残す・取り違える）。
test_violation_rcp_prod_principals_on_nonprod if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("data-perimeter-prod-principals", target_ids.NonProd)]))
	fixture.has("[PLAN-ORG-01] policy data-perimeter-prod-principals の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

# 最終の付け先に Sandbox を含まない RCP は、PolicyStaging に残さない。
test_violation_rcp_without_sandbox_left_on_policy_staging if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("data-perimeter-prod-principals", target_ids.PolicyStaging)]))
	fixture.has("[PLAN-ORG-01] policy data-perimeter-prod-principals の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

# 最終の付け先に Sandbox を含む RCP は、PolicyStaging からも外さない（organization-baseline/ADR-0101 決定4）。
test_violation_sandbox_rcp_missing_from_policy_staging if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-data-perimeter-org-principals", "target_id": target_ids.PolicyStaging}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy data-perimeter-org-principals の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_rcp_target_swapped if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-data-perimeter-org-principals", "target_id": target_ids.Sandbox}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, array.concat(kept, [attachment("data-perimeter-org-principals", target_ids.NonProd)]))
	fixture.has("[PLAN-ORG-01] policy data-perimeter-org-principals の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_other_policy_on_root if {
	d := object.union(decl, {"attachments": object.union(decl.attachments, {"deny-root-user": ["PolicyStaging", "Root"]})})
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("deny-root-user", "r-exam")]))
	fixture.has("[PLAN-ORG-02]", p.deny) with input as inp with data.policy_plan as pp(d)
}

test_violation_leave_and_close_with_condition if {
	docs := with_doc("deny-leave-and-close", {"Effect": "Deny", "Action": ["account:CloseAccount", "organizations:LeaveOrganization"], "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalAccount": "1"}}})
	fixture.has("[PLAN-ORG-02]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_root_user_blocks_assume_root if {
	docs := with_doc("deny-root-user", {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:root"}}})
	fixture.has("[PLAN-ORG-03]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_scp_blocks_bucket_policy_unlock if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector", "s3:*BucketPolicy"], "Resource": "*"})
	fixture.has("[PLAN-ORG-04]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_empty_task_actions if {
	fixture.has("[PLAN-ORG-04]", p.deny) with input as valid with data.policy_plan as pp(object.union(decl, {"assume_root_task_actions": []}))
}

test_violation_state_write_extra_exception if {
	docs := with_doc("deny-state-write", {"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/admin", bg_pattern]}}})
	fixture.has("[PLAN-ORG-05]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_state_write_without_break_glass if {
	docs := with_doc("deny-state-write", {"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-dev-ci-apply"]}}})
	fixture.has("[PLAN-ORG-05]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_break_glass_exempt_from_detection if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": bg_pattern}}})
	fixture.has("[PLAN-ORG-05]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

exec_pattern := "arn:aws:iam::*:role/stacksets-exec-*"

bg_with_exception := {"Effect": "Deny", "Action": ["iam:Put*"], "Resource": bg_pattern, "Condition": {"ArnNotLike": {"aws:PrincipalArn": exec_pattern}}}

exec_protection := {"Effect": "Deny", "Action": ["iam:Attach*", "iam:Create*", "iam:PassRole", "iam:Put*", "iam:Update*"], "Resource": exec_pattern}

with_statements(key, statements) := object.union(valid_docs, {key: {"Type": valid_docs[key].Type, "Statement": statements}})

governance_roles_messages(statements) := msgs if {
	msgs := p.deny with input as plan_with(with_statements("protect-governance-roles", statements), valid_attachments) with data.policy_plan as pp(decl)
}

test_pass_governance_roles_stacksets_exception if {
	not fixture.has("[PLAN-ORG-06]", governance_roles_messages([bg_with_exception, exec_protection]))
}

test_violation_governance_roles_exception_without_exec_protection if {
	fixture.has("[PLAN-ORG-06]", governance_roles_messages([bg_with_exception]))
}

test_violation_governance_roles_exec_protection_with_condition if {
	conditioned := object.union(exec_protection, {"Condition": {"ArnNotLike": {"aws:PrincipalArn": exec_pattern}}})
	fixture.has("[PLAN-ORG-06]", governance_roles_messages([bg_with_exception, conditioned]))
}

test_violation_governance_roles_exec_protection_allows_create if {
	no_create := object.union(exec_protection, {"Action": ["iam:Attach*", "iam:PassRole", "iam:Put*", "iam:Update*"]})
	fixture.has("[PLAN-ORG-06]", governance_roles_messages([bg_with_exception, no_create]))
}

test_violation_governance_roles_exec_protection_other_resource if {
	other := object.union(exec_protection, {"Resource": "arn:aws:iam::*:role/other-*"})
	fixture.has("[PLAN-ORG-06]", governance_roles_messages([bg_with_exception, other]))
}

test_violation_governance_roles_wider_exception if {
	wider := object.union(bg_with_exception, {"Condition": {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/*"}}})
	fixture.has("[PLAN-ORG-06]", governance_roles_messages([wider, exec_protection]))
}

test_violation_governance_roles_extra_condition if {
	extra := object.union(bg_with_exception, {"Condition": {"ArnNotLike": {"aws:PrincipalArn": exec_pattern}, "StringEquals": {"aws:RequestedRegion": "us-east-1"}}})
	fixture.has("[PLAN-ORG-06]", governance_roles_messages([extra, exec_protection]))
}

identity_center_role_statement := {
	"Sid": "DenyIdentityCenterRoleChange", "Effect": "Deny",
	"Action": ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"],
	"Resource": "arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*",
}

identity_center_saml_statement := object.union(identity_center_role_statement, {"Sid": "DenyIdentityCenterSamlProviderChange", "Resource": "arn:aws:iam::*:saml-provider/AWSSSO_*"})

identity_center_statements := [identity_center_role_statement, identity_center_saml_statement]

governance_roles_base := {"Effect": "Deny", "Action": ["iam:Put*"], "Resource": bg_pattern}

identity_center_messages(statements) := msgs if {
	docs := with_statements("protect-governance-roles", array.concat([governance_roles_base], statements))
	msgs := p.deny with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_pass_identity_center_in_governance_roles if {
	not fixture.has("[PLAN-ORG-16]", identity_center_messages(identity_center_statements))
}

test_violation_identity_center_role_missing if {
	msgs := identity_center_messages([identity_center_saml_statement])
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", msgs)
	not fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", msgs)
}

test_violation_identity_center_saml_missing if {
	msgs := identity_center_messages([identity_center_role_statement])
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", msgs)
	not fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", msgs)
}

# 実構成と同じ、StackSet の実行の role を例外にする文と、その role を守る文を持つ文書でも、片方の欠落を落とす。
test_violation_identity_center_missing_with_stacksets_exception if {
	role_missing := governance_roles_messages([bg_with_exception, exec_protection, identity_center_saml_statement])
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", role_missing)
	not fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", role_missing)
	not fixture.has("[PLAN-ORG-06]", role_missing)
	saml_missing := governance_roles_messages([bg_with_exception, exec_protection, identity_center_role_statement])
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", saml_missing)
	not fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", saml_missing)
	not fixture.has("[PLAN-ORG-06]", saml_missing)
}

# 文が protect-governance-roles の外（別の SCP）に在っても、最終の付け先の policy が拒まない。
trial_decl := object.union(decl, {
	"policies": {"protect-identity-center-roles": "module.o.aws_organizations_policy.this[\"protect-identity-center-roles\"]"},
	"attachments": {"protect-identity-center-roles": ["PolicyStaging"]},
})

test_violation_identity_center_in_other_policy if {
	docs := object.union(with_statements("protect-governance-roles", [governance_roles_base]), {"protect-identity-center-roles": {"Type": "SERVICE_CONTROL_POLICY", "Statement": identity_center_statements}})
	attachments := array.concat(valid_attachments, [attachment("protect-identity-center-roles", target_ids.PolicyStaging)])
	msgs := p.deny with input as plan_with(docs, attachments) with data.policy_plan as pp(trial_decl)
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", msgs)
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", msgs)
}

test_violation_identity_center_extra_action if {
	extra := object.union(identity_center_role_statement, {"Action": array.concat(identity_center_role_statement.Action, ["sts:AssumeRole"])})
	msgs := identity_center_messages([extra, identity_center_saml_statement])
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", msgs)
	not fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", msgs)
}

test_violation_identity_center_narrower_role_resource if {
	narrow := object.union(identity_center_role_statement, {"Resource": "arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-*"})
	msgs := identity_center_messages([narrow, identity_center_saml_statement])
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", msgs)
	not fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", msgs)
}

test_violation_identity_center_statements_missing if {
	msgs := identity_center_messages([])
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", msgs)
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", msgs)
}

test_violation_identity_center_narrower_actions if {
	narrow := object.union(identity_center_role_statement, {"Action": ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*"]})
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", identity_center_messages([narrow, identity_center_saml_statement]))
}

test_violation_identity_center_wildcard_action if {
	wild := object.union(identity_center_saml_statement, {"Action": "*"})
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", identity_center_messages([identity_center_role_statement, wild]))
}

test_violation_identity_center_condition if {
	conditioned := object.union(identity_center_role_statement, {"Condition": {"ArnNotLike": {"aws:PrincipalArn": bg_pattern}}})
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", identity_center_messages([conditioned, identity_center_saml_statement]))
}

test_violation_identity_center_allow if {
	allowed := object.union(identity_center_saml_statement, {"Effect": "Allow"})
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:saml-provider/AWSSSO_*", identity_center_messages([identity_center_role_statement, allowed]))
}

test_violation_identity_center_not_action if {
	not_action := object.union(json.remove(identity_center_role_statement, ["Action"]), {"NotAction": ["sts:AssumeRoleWithSAML"]})
	fixture.has("[PLAN-ORG-16] protect-governance-roles に、arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*", identity_center_messages([not_action, identity_center_saml_statement]))
}

test_violation_prod_resources_wrong_path if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": "o-exampleorg1/*"}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_prod_resources_narrowed_resource if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "arn:aws:s3:::example", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_prod_resources_extra_condition if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}, "StringEquals": {"aws:RequestedRegion": "us-east-1"}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_prod_resources_not_resource_with_resource if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "*", "NotResource": "arn:aws:s3:::example", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_prod_resources_wrong_operator if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAllValues:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_prod_resources_statement_split if {
	docs := object.union(valid_docs, {"data-perimeter-prod-resources": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [
		{"Effect": "Deny", "Action": "*", "Resource": "*"},
		{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}, "StringEquals": {"aws:RequestedRegion": "us-east-1"}}},
	]}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_rcp_blocks_web_identity if {
	docs := with_doc("data-perimeter-org-principals", {"Sid": "Org", "Effect": "Deny", "Principal": "*", "Action": ["sts:*"], "Resource": "*", "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-exampleorg1"}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}})
	fixture.has("[PLAN-ORG-07]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_guardduty_scp_denies_config if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector", "config:StopConfigurationRecorder"], "Resource": "*"})
	fixture.has("[PLAN-ORG-08]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_required_policy_missing_from_declaration if {
	d := object.union(object.remove(decl, ["policies"]), {"policies": object.remove(decl.policies, ["deny-root-user"])})
	fixture.has("[PLAN-ORG-00] 宣言の policies に deny-root-user", p.deny) with input as valid with data.policy_plan as pp(d)
}

test_violation_required_ou_missing_from_declaration if {
	d := object.union(object.remove(decl, ["organizational_units"]), {"organizational_units": object.remove(decl.organizational_units, ["Prod"])})
	fixture.has("[PLAN-ORG-00] 宣言の organizational_units に Prod", p.deny) with input as valid with data.policy_plan as pp(d)
}

test_violation_duplicate_attachment if {
	dup := change("module.o.aws_organizations_policy_attachment.this[\"deny-root-user/y\"]", "aws_organizations_policy_attachment", {"policy_id": "p-deny-root-user", "target_id": "ou-exam-staginga"})
	inp := plan_with(valid_docs, array.concat(valid_attachments, [dup]))
	fixture.has("[PLAN-ORG-01] policy deny-root-user が同じ付け先に2回", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_attachment_target_unknown if {
	unknown := {"address": "module.o.aws_organizations_policy_attachment.this[\"x\"]", "type": "aws_organizations_policy_attachment", "change": {"actions": ["create"], "after": {"policy_id": "p-deny-root-user"}, "after_unknown": {"target_id": true}}}
	inp := plan_with(valid_docs, array.concat(valid_attachments, [unknown]))
	fixture.has("[PLAN-ORG-01] module.o.aws_organizations_policy_attachment.this[\"x\"] の target_id", p.deny) with input as inp with data.policy_plan as pp(decl)
}

# NotAction を使えるのは Resource "*" の Deny だけ。Allow、Resource を限る Deny、Action と並べる文は落とす。
test_violation_not_action_outside_star_deny if {
	statements := {
		"Allow": {"Sid": "X", "Effect": "Allow", "NotAction": ["iam:Get*"], "Resource": "*"},
		"Resource を限る Deny": {"Sid": "X", "Effect": "Deny", "NotAction": ["iam:Get*"], "Resource": "arn:aws:s3:::x"},
		"Action と並べる Deny": {"Sid": "X", "Effect": "Deny", "Action": ["s3:*"], "NotAction": ["iam:Get*"], "Resource": "*"},
	}
	every _, st in statements {
		fixture.has("[PLAN-ORG-04] policy deny-enable-region の文 X が NotAction を使っています", p.deny) with input as plan_with(with_doc("deny-enable-region", st), valid_attachments) with data.policy_plan as pp(decl)
	}
}

# NotAction の形の退化（null の Action・NotResource の併記・空の並び・文字列でない要素）も落とす。
test_violation_not_action_degenerate_shape if {
	statements := {
		"Action が null": {"Sid": "X", "Effect": "Deny", "Action": null, "NotAction": ["iam:*"], "Resource": "*"},
		"NotResource の併記": {"Sid": "X", "Effect": "Deny", "NotAction": ["iam:*"], "Resource": "*", "NotResource": "arn:aws:s3:::x"},
		"空の NotAction": {"Sid": "X", "Effect": "Deny", "NotAction": [], "Resource": "*"},
		"文字列の NotAction": {"Sid": "X", "Effect": "Deny", "NotAction": "iam:*", "Resource": "*"},
		"文字列でない要素": {"Sid": "X", "Effect": "Deny", "NotAction": ["iam:*", 1], "Resource": "*"},
	}
	every _, st in statements {
		fixture.has("[PLAN-ORG-04] policy deny-enable-region の文 X が NotAction を使っています", p.deny) with input as plan_with(with_doc("deny-enable-region", st), valid_attachments) with data.policy_plan as pp(decl)
	}
}

# 形を専用の規則が閉じない policy は、元の文を残して NotAction の文を足しても落とす（拒む範囲が黙って広がる）。
test_violation_not_action_added_to_other_policy if {
	extra := {"Sid": "X", "Effect": "Deny", "NotAction": ["iam:*", "s3:*", "sqs:*"], "Resource": "*"}
	cases := {"deny-guardduty-stop", "deny-detection-stop", "deny-baseline-stop", "data-perimeter-org-principals"}
	every key in cases {
		docs := object.union(valid_docs, {key: {"Type": valid_docs[key].Type, "Statement": array.concat(valid_docs[key].Statement, [extra])}})
		fixture.has(sprintf("[PLAN-ORG-04] policy %s の文 X が NotAction を使っています", [key]), p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
	}
}

test_pass_unused_regions_not_action_is_not_04 if {
	not fixture.has("[PLAN-ORG-04]", p.deny) with input as valid with data.policy_plan as pp(decl)
}

# NotAction の Deny は、一覧に当たらない回復の Action を root のセッションに拒む（root のセッションを外す条件が無ければ）。
test_violation_not_action_denies_root_task_action if {
	docs := unused_with([{"op": "remove", "path": "/Condition/Null"}])
	fixture.has("[PLAN-ORG-04] SCP deny-enable-region が、sts:AssumeRoot の回復の Action s3:", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_pass_not_action_spares_listed_task_action if {
	docs := unused_with([{"op": "remove", "path": "/Condition/Null"}, {"op": "replace", "path": "/NotAction", "value": ["s3:*", "sqs:*"]}])
	not fixture.has("[PLAN-ORG-04] SCP deny-enable-region が、sts:AssumeRoot", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

unused_with(patch) := object.union(valid_docs, {"deny-enable-region": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [enable_region_statement, json.patch(unused_statement, patch)]}})

test_violation_unused_regions_shape if {
	cases := {
		"[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の文が、Sid・Effect": [{"op": "add", "path": "/Principal", "value": "*"}],
		"[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の NotAction が宣言の一覧と違います": [{"op": "replace", "path": "/NotAction", "value": ["iam:*", "sts:*"]}],
		"[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の条件の演算子": [{"op": "add", "path": "/Condition/StringLike", "value": {"aws:PrincipalArn": "x"}}],
		"[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の条件が、aws:RequestedRegion": [{"op": "replace", "path": "/Condition/StringNotEquals/aws:RequestedRegion", "value": ["ap-northeast-1"]}],
		"[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否が、条件 Null aws:AssumedRoot": [{"op": "replace", "path": "/Condition/Null", "value": {"aws:AssumedRoot": "false"}}],
		"[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の例外が": [{"op": "add", "path": "/Condition/ArnNotLike/aws:PrincipalArn/-", "value": bg_pattern}],
	}
	every want, patch in cases {
		fixture.has(want, p.deny) with input as plan_with(unused_with(patch), valid_attachments) with data.policy_plan as pp(decl)
	}
}

test_violation_unused_regions_exceptions if {
	cases := {
		"1つ欠ける": array.concat(array.slice(unused_ci_exceptions, 1, 12), unused_break_glass_exceptions),
		"同じ role の重複で12": array.concat(array.concat(array.slice(unused_ci_exceptions, 1, 12), [unused_ci_exceptions[1]]), unused_break_glass_exceptions),
		"project が2つ": array.concat(array.concat(array.slice(unused_ci_exceptions, 1, 12), ["arn:aws:iam::123456789012:role/other-security-ci-plan"]), unused_break_glass_exceptions),
		"identity の role": array.concat(array.concat(array.slice(unused_ci_exceptions, 1, 12), ["arn:aws:iam::123456789012:role/tabp-security-ci-apply-identity"]), unused_break_glass_exceptions),
		"アカウントが *": array.concat(array.concat(array.slice(unused_ci_exceptions, 1, 12), ["arn:aws:iam::*:role/tabp-security-ci-plan"]), unused_break_glass_exceptions),
	}
	every _, v in cases {
		fixture.has("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の例外が", p.deny) with input as plan_with(unused_with([{"op": "replace", "path": "/Condition/ArnNotLike/aws:PrincipalArn", "value": v}]), valid_attachments) with data.policy_plan as pp(decl)
	}
}

# v1.0.0 までの break-glass の role の例外は、env ごとの宣言のアカウントの ID と、plan の break-glass の role の path と名前で組む。 v1.0.0 で削除: #141
test_violation_unused_regions_break_glass_exceptions if { # v1.0.0 で削除: #141
	cases := { # v1.0.0 で削除: #141
		"break-glass の role が無い": unused_ci_exceptions, # v1.0.0 で削除: #141
		"1つ欠ける": array.concat(unused_ci_exceptions, array.slice(unused_break_glass_exceptions, 1, 6)), # v1.0.0 で削除: #141
		"アカウントが別の env": array.concat(unused_ci_exceptions, array.concat(array.slice(unused_break_glass_exceptions, 1, 6), ["arn:aws:iam::999999999999:role/break-glass/tabp-break-glass"])), # v1.0.0 で削除: #141
		"path が違う": array.concat(unused_ci_exceptions, array.concat(array.slice(unused_break_glass_exceptions, 1, 6), ["arn:aws:iam::123456789012:role/tabp-break-glass"])), # v1.0.0 で削除: #141
		"アカウントが *": array.concat(unused_ci_exceptions, array.concat(array.slice(unused_break_glass_exceptions, 1, 6), ["arn:aws:iam::*:role/break-glass/tabp-break-glass"])), # v1.0.0 で削除: #141
	} # v1.0.0 で削除: #141
	every _, v in cases { # v1.0.0 で削除: #141
		fixture.has("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の例外が", p.deny) with input as plan_with(unused_with([{"op": "replace", "path": "/Condition/ArnNotLike/aws:PrincipalArn", "value": v}]), valid_attachments) with data.policy_plan as pp(decl) # v1.0.0 で削除: #141
	} # v1.0.0 で削除: #141
} # v1.0.0 で削除: #141

# break-glass の role の path が plan で決まらなければ、6つを組めないので、CI の role の 12 だけの文でも落とす。 v1.0.0 で削除: #141
test_violation_unused_regions_break_glass_unknown if { # v1.0.0 で削除: #141
	bg := "module.b.aws_iam_role.this" # v1.0.0 で削除: #141
	unknown := {"address": bg, "type": "aws_iam_role", "change": {"actions": ["create"], "after": {"name": "tabp-break-glass"}, "after_unknown": {"path": true}}} # v1.0.0 で削除: #141
	docs := unused_with([{"op": "replace", "path": "/Condition/ArnNotLike/aws:PrincipalArn", "value": unused_ci_exceptions}]) # v1.0.0 で削除: #141
	inp := fixture.plan(array.concat(array.concat([c | some c in base; c.address != bg], [unknown]), array.concat([policy(k, d) | some k, d in docs], valid_attachments))) # v1.0.0 で削除: #141
	fixture.has("[PLAN-ORG-15] v1.0.0 までの break-glass の role の例外の6つを", p.deny) with input as inp with data.policy_plan as pp(decl) # v1.0.0 で削除: #141
} # v1.0.0 で削除: #141

# 12個すべてを別の project に揃えても、policy の名前の project と違えば落とす。
test_violation_unused_regions_exceptions_other_project if {
	others := [replace(v, "role/tabp-", "role/other-") | some v in unused_exceptions]
	docs := unused_with([{"op": "replace", "path": "/Condition/ArnNotLike/aws:PrincipalArn", "value": others}])
	fixture.has("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の例外の role の project other が、policy の名前の project tabp と違います", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

# 例外の ARN のアカウントが、その env のアカウントでなければ落とす（dev の role を sandbox のアカウントで名指す）。
test_violation_unused_regions_exception_other_account if {
	swapped := [replace(v, "818181818181:role/tabp-dev", "444444444444:role/tabp-dev") | some v in unused_exceptions]
	docs := unused_with([{"op": "replace", "path": "/Condition/ArnNotLike/aws:PrincipalArn", "value": swapped}])
	every suffix in ["plan", "apply"] {
		fixture.has(sprintf("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の例外 arn:aws:iam::444444444444:role/tabp-dev-ci-%s のアカウントが、宣言の dev のアカウントの ID ではない", [suffix]), p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
	}
}

# 宣言のアカウントの ID が plan で決まらなければ、例外の ARN を照らせないので落とす（黙って通さない）。
test_violation_unused_regions_exception_account_unknown if {
	dev := "module.o.aws_organizations_account.this[\"dev\"]"
	unknown := {"address": dev, "type": "aws_organizations_account", "change": {"actions": ["create"], "after": {"parent_id": "ou-exam-nonprodx"}, "after_unknown": {"id": true}}}
	inp := fixture.plan(array.concat(array.concat([c | some c in base; c.address != dev], [unknown]), array.concat([policy(k, d) | some k, d in valid_docs], valid_attachments)))
	fixture.has("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の例外 arn:aws:iam::818181818181:role/tabp-dev-ci-plan のアカウントが、宣言の dev のアカウントの ID ではないか、その ID が plan で決まりません", p.deny) with input as inp with data.policy_plan as pp(decl)
}

# 宣言と文の両方に同じ重複を入れても、件数と集合の要素数の違いで落とす。
test_violation_unused_regions_not_action_duplicate_both if {
	docs := unused_with([{"op": "add", "path": "/NotAction/-", "value": "iam:*"}])
	d := json.patch(decl, [{"op": "add", "path": "/unused_regions/not_actions/-", "value": "iam:*"}])
	fixture.has("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の NotAction が宣言の一覧と違います", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(d)
}

enable_region_with(statements) := object.union(valid_docs, {"deny-enable-region": {"Type": "SERVICE_CONTROL_POLICY", "Statement": statements}})

unused_count_message := "[PLAN-ORG-15] deny-enable-region の、使うリージョンの外への要求の拒否の文（NotAction の文）が1つではありません"

statement_count_message := "[PLAN-ORG-15] deny-enable-region の文が、opt-in のリージョンの有効化の拒否と、使うリージョンの外への要求の拒否の2つではありません"

test_violation_unused_regions_two_statements if {
	docs := enable_region_with([enable_region_statement, unused_statement, object.union(unused_statement, {"Sid": "Y"})])
	fixture.has(unused_count_message, p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
	fixture.has(statement_count_message, p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

# 使うリージョンの外への要求の拒否の文が無い deny-enable-region（opt-in の有効化の拒否だけ）は落とす。
test_violation_unused_regions_statement_missing if {
	docs := enable_region_with([enable_region_statement])
	fixture.has(unused_count_message, p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
	fixture.has(statement_count_message, p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

# NotAction でない文を3つ目に足しても落とす。
test_violation_enable_region_third_statement if {
	docs := enable_region_with([enable_region_statement, unused_statement, {"Sid": "Z", "Effect": "Deny", "Action": "s3:*", "Resource": "*"}])
	fixture.has(statement_count_message, p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
	not fixture.has(unused_count_message, p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_pass_enable_region_two_statements if {
	not fixture.has("[PLAN-ORG-15]", p.deny) with input as valid with data.policy_plan as pp(decl)
	not fixture.has("[PLAN-ORG-09]", p.deny) with input as valid with data.policy_plan as pp(decl)
}

test_violation_unused_regions_declaration if {
	cases := {
		"[PLAN-ORG-15] 宣言 unused_regions.used_regions が空です": {"used_regions": [], "not_actions": unused_not_actions},
		"[PLAN-ORG-15] 宣言 unused_regions.not_actions が空です": {"used_regions": ["ap-northeast-1", "us-east-1"], "not_actions": []},
		"[PLAN-ORG-15] 宣言 unused_regions.used_regions に us-east-1 がありません": {"used_regions": ["ap-northeast-1"], "not_actions": unused_not_actions},
		"[PLAN-ORG-15] 宣言 unused_regions.used_regions が、重複の無い文字列の並びで": {"used_regions": ["ap-northeast-1", "us-east-1", "us-east-1"], "not_actions": unused_not_actions},
	}
	every want, u in cases {
		fixture.has(want, p.deny) with input as valid with data.policy_plan as pp(json.patch(decl, [{"op": "replace", "path": "/unused_regions", "value": u}]))
	}
}

test_violation_unused_regions_not_object if {
	every v in [null, [], "x"] {
		fixture.has("[PLAN-ORG-15] 宣言 unused_regions がオブジェクトではありません", p.deny) with input as valid with data.policy_plan as pp(json.patch(decl, [{"op": "replace", "path": "/unused_regions", "value": v}]))
	}
}

test_violation_unused_regions_declaration_shape if {
	every v in ["us-east-1", ["eu-west-1", "us-east-1"], ["us-east-1", 1]] {
		fixture.has("[PLAN-ORG-15] 宣言 unused_regions.used_regions が、重複の無い文字列の並びで", p.deny) with input as valid with data.policy_plan as pp(json.patch(decl, [{"op": "replace", "path": "/unused_regions/used_regions", "value": v}]))
	}
}

# 集合が同じでも、重複した要素で件数が宣言と違えば落とす。
test_violation_unused_regions_not_action_duplicate if {
	docs := unused_with([{"op": "add", "path": "/NotAction/-", "value": "iam:*"}])
	fixture.has("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の NotAction が宣言の一覧と違います", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

# 宣言だけに重複を入れても落とす（宣言の並びの件数と集合の要素数を比べる）。
test_violation_unused_regions_not_action_duplicate_declaration if {
	d := json.patch(decl, [{"op": "add", "path": "/unused_regions/not_actions/-", "value": "iam:*"}])
	fixture.has("[PLAN-ORG-15] deny-enable-region の使うリージョンの外への要求の拒否の NotAction が宣言の一覧と違います", p.deny) with input as valid with data.policy_plan as pp(d)
}

test_violation_unused_regions_undeclared if {
	d := json.patch(decl, [{"op": "remove", "path": "/policies/deny-enable-region"}])
	fixture.has("[PLAN-ORG-00] 宣言の policies に deny-enable-region がありません", p.deny) with input as valid with data.policy_plan as pp(d)
}

test_violation_unused_regions_policy_missing if {
	inp := plan_with(object.remove(valid_docs, ["deny-enable-region"]), valid_attachments)
	fixture.has("[PLAN-ORG-00]", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_resource_paths_outside_prod_do_not_spare_root_session if {
	d := object.union(decl, {"policies": object.union(decl.policies, {"deny-iam-user-like": "module.o.aws_organizations_policy.this[\"deny-iam-user-like\"]"}), "attachments": object.union(decl.attachments, {"deny-iam-user-like": []})})
	wide := object.union(valid_docs, {"deny-iam-user-like": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": "o-exampleorg1/*"}}}]}})
	fixture.has("[PLAN-ORG-04] SCP deny-iam-user-like", p.deny) with input as plan_with(wide, valid_attachments) with data.policy_plan as pp(d)
}

test_violation_empty_principal_list_does_not_spare_root_session if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["s3:PutBucketPolicy"], "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": []}}})
	fixture.has("[PLAN-ORG-04] SCP deny-guardduty-stop", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_state_write_exception_with_wildcard_env if {
	docs := with_doc("deny-state-write", {"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-*-ci-apply", bg_pattern]}}})
	fixture.has("[PLAN-ORG-05] deny-state-write の例外 arn:aws:iam::*:role/tabp-*-ci-apply", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_prod_principals_without_condition if {
	docs := with_doc("data-perimeter-prod-principals", {"Sid": "Prod", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*"})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-principals の文", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_prod_principals_other_operator if {
	docs := with_doc("data-perimeter-prod-principals", {"Sid": "Prod", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*", "Condition": {"StringNotLike": {"aws:PrincipalOrgPaths": concat("", [prod_path, "*"])}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-principals の文", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_org_principals_without_condition if {
	docs := with_doc("data-perimeter-org-principals", {"Sid": "Org", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*"})
	fixture.has("[PLAN-ORG-07] data-perimeter-org-principals の文", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_rcp_without_service_exception if {
	docs := with_doc("data-perimeter-org-principals", {"Sid": "Org", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*", "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-exampleorg1"}}})
	fixture.has("[PLAN-ORG-07] RCP data-perimeter-org-principals の文", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_declared_organization_missing if {
	inp := fixture.plan(array.concat(
		[r | some r in base; r.type != "aws_organizations_organization"],
		array.concat([policy(k, d) | some k, d in valid_docs], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] 宣言した module.o.aws_organizations_organization.this が入力に", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_root_id_undetermined if {
	org := change("module.o.aws_organizations_organization.this", "aws_organizations_organization", {"id": "o-exampleorg1", "roots": []})
	inp := fixture.plan(array.concat(
		array.concat([org], [r | some r in base; r.type != "aws_organizations_organization"]),
		array.concat([policy(k, d) | some k, d in valid_docs], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] 組織の Root の ID が plan で決まりません", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_policy_content_not_json if {
	broken := change("module.o.aws_organizations_policy.this[\"deny-root-user\"]", "aws_organizations_policy", {"id": "p-deny-root-user", "type": "SERVICE_CONTROL_POLICY", "content": "{"})
	inp := fixture.plan(array.concat(
		array.concat(base, [policy(k, d) | some k, d in valid_docs; k != "deny-root-user"]),
		array.concat([broken], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] policy deny-root-user の文書が plan で決まらないか", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_required_policy_without_statement_key if {
	empty := change("module.o.aws_organizations_policy.this[\"deny-guardduty-stop\"]", "aws_organizations_policy", {"id": "p-deny-guardduty-stop", "type": "SERVICE_CONTROL_POLICY", "content": "{}"})
	inp := fixture.plan(array.concat(
		array.concat(base, [policy(k, d) | some k, d in valid_docs; k != "deny-guardduty-stop"]),
		array.concat([empty], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] policy deny-guardduty-stop が文を持ちません", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_policy_type_missing if {
	typeless := change("module.o.aws_organizations_policy.this[\"deny-root-user\"]", "aws_organizations_policy", {"id": "p-deny-root-user", "content": json.marshal({"Statement": valid_docs["deny-root-user"].Statement})})
	inp := fixture.plan(array.concat(
		array.concat(base, [policy(k, d) | some k, d in valid_docs; k != "deny-root-user"]),
		array.concat([typeless], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] policy module.o.aws_organizations_policy.this[\"deny-root-user\"] の種類が", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_attachments_declaration_missing if {
	d := object.remove(decl, ["attachments"])
	fixture.has("[PLAN-ORG-00] 宣言の attachments に deny-root-user", p.deny) with input as plan_with(valid_docs, []) with data.policy_plan as pp(d)
}

test_violation_attachment_of_undeclared_policy if {
	stray := change("module.o.aws_organizations_policy_attachment.this[\"stray\"]", "aws_organizations_policy_attachment", {"policy_id": "p-other", "target_id": "ou-exam-staginga"})
	inp := plan_with(valid_docs, array.concat(valid_attachments, [stray]))
	fixture.has("[PLAN-ORG-01] module.o.aws_organizations_policy_attachment.this[\"stray\"] が宣言の外の policy", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_attachment_policy_id_missing if {
	missing := change("module.o.aws_organizations_policy_attachment.this[\"m\"]", "aws_organizations_policy_attachment", {"target_id": "ou-exam-staginga"})
	inp := plan_with(valid_docs, array.concat(valid_attachments, [missing]))
	fixture.has("[PLAN-ORG-01] module.o.aws_organizations_policy_attachment.this[\"m\"] の policy_id", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_pass_role_only_condition_spares_root_session if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector", "s3:PutBucketPolicy"], "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/x"]}}})
	not fixture.has("[PLAN-ORG-04]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_role_and_root_condition_does_not_spare_root_session if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector", "s3:PutBucketPolicy"], "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/x", "arn:aws:iam::*:root"]}}})
	fixture.has("[PLAN-ORG-04] SCP deny-guardduty-stop が、sts:AssumeRoot の回復の Action s3:putbucketpolicy", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

state_write_with(exception) := with_doc("deny-state-write", {"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": [exception, bg_pattern]}}})

test_violation_state_write_extra_operator if {
	docs := with_doc("deny-state-write", {"Sid": "S", "Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": [bg_pattern]}, "StringNotLike": {"aws:PrincipalArn": "*"}}})
	fixture.has("[PLAN-ORG-05] deny-state-write の文 S が、条件が ArnNotLike の aws:PrincipalArn だけの Deny ではありません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_state_write_extra_key if {
	docs := with_doc("deny-state-write", {"Sid": "S", "Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": [bg_pattern], "aws:SourceArn": "*"}}})
	fixture.has("[PLAN-ORG-05] deny-state-write の文 S が、条件が ArnNotLike の aws:PrincipalArn だけの Deny ではありません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_state_write_no_condition if {
	docs := with_doc("deny-state-write", {"Sid": "S", "Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*"})
	fixture.has("[PLAN-ORG-05] deny-state-write の文 S が、条件が ArnNotLike の aws:PrincipalArn だけの Deny ではありません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_state_write_allow if {
	docs := with_doc("deny-state-write", {"Sid": "S", "Effect": "Allow", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": [bg_pattern]}}})
	fixture.has("[PLAN-ORG-05] deny-state-write の文 S が、条件が ArnNotLike の aws:PrincipalArn だけの Deny ではありません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_state_write_exception_unknown_env if {
	fixture.has("[PLAN-ORG-05] deny-state-write の例外 arn:aws:iam::*:role/tabp-prod-ci-apply", p.deny) with input as plan_with(state_write_with("arn:aws:iam::*:role/tabp-prod-ci-apply"), valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_state_write_exception_plan_role if {
	fixture.has("[PLAN-ORG-05] deny-state-write の例外 arn:aws:iam::*:role/tabp-dev-ci-plan", p.deny) with input as plan_with(state_write_with("arn:aws:iam::*:role/tabp-dev-ci-plan"), valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_state_write_exception_suffix_appended if {
	fixture.has("[PLAN-ORG-05] deny-state-write の例外 arn:aws:iam::*:role/tabp-dev-ci-applyx", p.deny) with input as plan_with(state_write_with("arn:aws:iam::*:role/tabp-dev-ci-applyx"), valid_attachments) with data.policy_plan as pp(decl)
}

test_pass_state_write_exception_unlock_identity if {
	not fixture.has("[PLAN-ORG-05]", p.deny) with input as plan_with(state_write_with("arn:aws:iam::*:role/tabp-log-archive-ci-unlock-identity"), valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_guardduty_policy_without_actions if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": [], "Resource": "*"})
	fixture.has("[PLAN-ORG-08] deny-guardduty-stop が guardduty:DeleteDetector を拒んでいません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_enable_region_with_condition if {
	docs := with_doc("deny-enable-region", {"Effect": "Deny", "Action": "account:EnableRegion", "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": bg_pattern}}})
	fixture.has("[PLAN-ORG-09] deny-enable-region", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_enable_region_other_action if {
	docs := with_doc("deny-enable-region", {"Effect": "Deny", "Action": "account:DisableRegion", "Resource": "*"})
	fixture.has("[PLAN-ORG-09] deny-enable-region", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

# deny-baseline-stop の負例は、正しい2文の1箇所だけを変え、PLAN-ORG-09 の deny-baseline-stop の違反の集合を完全一致で見る。
valid_statements := [other_statement, config_statement]

baseline_docs(statements) := object.union(valid_docs, {"deny-baseline-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": statements}})

baseline_rcs(statements) := array.concat(array.concat(base, [policy(k, d) | some k, d in baseline_docs(statements)]), valid_attachments)

# object.union は入れ子の object を合わせるので、key を消してから置く。
set_key(s, k, v) := object.union(object.remove(s, [k]), {k: v})

with_actions(s, actions) := set_key(s, "Action", actions)

with_exceptions(s, values) := set_key(s, "Condition", {"ArnNotLike": {"aws:PrincipalArn": values}})

swap(i, statement) := [x | some j, s in valid_statements; x := {true: statement, false: s}[i == j]]

replace_rc(rcs, rc) := [x | some old in rcs; x := {true: rc, false: old}[old.address == rc.address]]

baseline_after(statements) := {
	"id": "p-deny-baseline-stop",
	"name": "tabp-deny-baseline-stop",
	"type": "SERVICE_CONTROL_POLICY",
	"content": json.marshal({"Version": "2012-10-17", "Statement": statements}),
}

sandbox_account(after) := change(sandbox_address, "aws_organizations_account", after)

baseline_msgs(rcs, d) := {m | some m in all; startswith(m, "[PLAN-ORG-09] deny-baseline-stop")} if {
	all := p.deny with input as fixture.plan(rcs) with data.policy_plan as pp(d)
}

baseline_violations(statements) := baseline_msgs(baseline_rcs(statements), decl)

baseline_clean(rcs) if {
	count(p.deny) == 0 with input as fixture.plan(rcs) with data.policy_plan as pp(decl)
}

lower_set(xs) := {lower(x) | some x in xs}

kind_labels := ["そのほか", "Config"]

exception_wants := ["メンバーの env の CI の apply の role", "メンバーの env の CI の apply の role と sandbox の Config の検証の role"]

expected_exceptions := [{v | some v in apply_roles("tabp")}, ({v | some v in apply_roles("tabp")} | {config_role})]

r1(n) := sprintf("[PLAN-ORG-09] deny-baseline-stop の文が %d つです。Config の Action の文と、そのほかの Action の文の2つだけにしてください", [n])

r2(i) := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の key が Sid・Effect・Action・Resource・Condition の5つではありません", [i])

r3(i) := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] が Effect Deny・Resource \"*\" ではありません", [i])

r4(i) := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の Action に、文字列でない要素か、同じ Action の重複が在ります", [i])

r5(i) := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の Action が、Config の Action とそのほかの Action に跨るか、どちらも含みません", [i])

r6(i, extra, missing) := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d]（%s の Action）の Action が、account-baseline/ADR-0201 決定1 の一覧と一致しません（余分 %v、不足 %v）", [i, kind_labels[i], extra, missing])

r7(a) := sprintf("[PLAN-ORG-09] deny-baseline-stop が %s を拒んでいません", [a])

r8(a) := sprintf("[PLAN-ORG-09] deny-baseline-stop の Action %s が2つ以上の文に在ります", [a])

r9(i) := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の条件が、ArnNotLike の aws:PrincipalArn だけではありません", [i])

r10(i) := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d] の例外に、文字列でない要素か、同じ値の重複が在ります", [i])

# kind は文の種類（0 がそのほか、1 が Config）。3つ目の文のように、文の位置と種類が違う入力のために分けて受ける。
r_exception(i, kind, extra, missing) := sprintf("[PLAN-ORG-09] deny-baseline-stop の Statement[%d]（%s の Action）の例外が、%s の集合と一致しません（余分 %v、不足 %v）", [i, kind_labels[kind], exception_wants[kind], extra, missing])

# 正しい2文の i 番目の例外を got にしたときの違反。
r_exceptions(i, got) := r_exception(i, i, got - expected_exceptions[i], expected_exceptions[i] - got)

r13 := "[PLAN-ORG-09] deny-baseline-stop の Config の文の例外に要る sandbox のアカウントの ID が、宣言の accounts と plan から12桁に決まりません"

r14 := "[PLAN-ORG-09] deny-baseline-stop の policy の name から project が決まりません（<project>-deny-baseline-stop の形ではありません）"

test_pass_baseline_stop_statement_order if {
	baseline_clean(baseline_rcs([config_statement, other_statement]))
}

test_pass_baseline_stop_action_case if {
	baseline_clean(baseline_rcs([
		with_actions(other_statement, [upper(a) | some a in baseline_other_actions]),
		with_actions(config_statement, [lower(a) | some a in baseline_config_actions]),
	]))
}

test_pass_baseline_stop_exception_order if {
	baseline_clean(baseline_rcs([
		with_exceptions(other_statement, array.reverse(apply_roles("tabp"))),
		with_exceptions(config_statement, array.concat([config_role], array.reverse(apply_roles("tabp")))),
	]))
}

test_pass_baseline_stop_follows_sandbox_id if {
	statements := swap(1, with_exceptions(config_statement, array.concat(apply_roles("tabp"), ["arn:aws:iam::555555555555:role/tabp-sandbox-ci-integration-config"])))

	# deny-enable-region の使うリージョンの外への要求の拒否の例外も sandbox のアカウントの ID で名指すので、同じ ID に揃える。
	unused := json.patch(unused_statement, [{"op": "replace", "path": "/Condition/ArnNotLike/aws:PrincipalArn", "value": [replace(v, "444444444444:", "555555555555:") | some v in unused_exceptions]}])
	rcs := replace_rc(replace_rc(baseline_rcs(statements), sandbox_account({"id": "555555555555", "parent_id": "ou-exam-sandboxx"})), policy("deny-enable-region", {"Type": "SERVICE_CONTROL_POLICY", "Statement": [enable_region_statement, unused]}))
	baseline_clean(rcs)
}

test_pass_baseline_stop_follows_project if {
	statements := [
		with_exceptions(other_statement, apply_roles("other")),
		with_exceptions(config_statement, array.concat(apply_roles("other"), ["arn:aws:iam::444444444444:role/other-sandbox-ci-integration-config"])),
	]
	after := set_key(baseline_after(statements), "name", "other-deny-baseline-stop")
	baseline_clean(replace_rc(baseline_rcs(statements), change(baseline_address, "aws_organizations_policy", after)))
}

# 文 i から Action を1つずつ欠くと、その Action についての 09 の2つ（文の Action の一覧との不一致と、全体での拒否の欠け）だけになる。
baseline_stop_missing_action(i) if {
	s := valid_statements[i]
	every a in s.Action {
		got := baseline_violations(swap(i, with_actions(s, [x | some x in s.Action; x != a])))
		got == {r6(i, set(), {lower(a)}), r7(lower(a))}
	}
}

test_violation_baseline_stop_missing_action if {
	count(valid_statements) == 2
	valid_statements[0].Sid == "DenyBaselineStop"
	baseline_stop_missing_action(0)
}

test_violation_baseline_config_stop_missing_action if {
	valid_statements[1].Sid == "DenyBaselineConfigStop"
	baseline_stop_missing_action(1)
}

test_violation_baseline_stop_config_action_in_both if {
	got := baseline_violations(swap(0, with_actions(other_statement, array.concat(baseline_other_actions, ["config:StopConfigurationRecorder"]))))
	got == {r5(0), r8("config:stopconfigurationrecorder")}
}

test_violation_baseline_stop_other_action_in_both if {
	got := baseline_violations(swap(1, with_actions(config_statement, array.concat(baseline_config_actions, ["ec2:DisableEbsEncryptionByDefault"]))))
	got == {r5(1), r8("ec2:disableebsencryptionbydefault")}
}

# 検証の role が Config の外の Action で例外になる形。
test_violation_baseline_stop_other_action_moved_to_config if {
	moved := "ec2:DisableEbsEncryptionByDefault"
	got := baseline_violations([
		with_actions(other_statement, [a | some a in baseline_other_actions; a != moved]),
		with_actions(config_statement, array.concat(baseline_config_actions, [moved])),
	])
	got == {r5(1), r6(0, set(), {lower(moved)})}
}

test_violation_baseline_stop_extra_action if {
	got := baseline_violations(swap(1, with_actions(config_statement, array.concat(baseline_config_actions, ["config:StartConfigurationRecorder"]))))
	got == {r6(1, {"config:startconfigurationrecorder"}, set())}
}

test_violation_baseline_stop_config_role_on_other_statement if {
	got := baseline_violations(swap(0, with_exceptions(other_statement, array.concat(apply_roles("tabp"), [config_role]))))
	got == {r_exceptions(0, expected_exceptions[1])}
}

test_violation_baseline_stop_config_role_account if {
	every account in ["*", "222222222222", "999999999999", "4444*"] {
		v := sprintf("arn:aws:iam::%s:role/tabp-sandbox-ci-integration-config", [account])
		got := baseline_violations(swap(1, with_exceptions(config_statement, array.concat(apply_roles("tabp"), [v]))))
		got == {r_exceptions(1, expected_exceptions[0] | {v})}
	}
}

test_violation_baseline_stop_config_role_name if {
	names := [
		"role/tabp-sandbox-ci-integration", "role/tabp-sandbox-ci-cleanup", "role/tabp-sandbox-ci-integration-config*",
		"role/tabp-dev-ci-integration-config", "role/other-sandbox-ci-integration-config",
		"role/x/tabp-sandbox-ci-integration-config",
	]
	every name in names {
		v := sprintf("arn:aws:iam::444444444444:%s", [name])
		got := baseline_violations(swap(1, with_exceptions(config_statement, array.concat(apply_roles("tabp"), [v]))))
		got == {r_exceptions(1, expected_exceptions[0] | {v})}
	}
}

test_violation_baseline_stop_config_role_missing if {
	got := baseline_violations(swap(1, with_exceptions(config_statement, apply_roles("tabp"))))
	got == {r_exceptions(1, expected_exceptions[0])}
}

# sandbox の ID だけが変わり、文書の ARN が古いまま。
test_violation_baseline_stop_config_role_stale_account if {
	rcs := replace_rc(baseline_rcs(valid_statements), sandbox_account({"id": "555555555555", "parent_id": "ou-exam-sandboxx"}))
	got := baseline_msgs(rcs, decl)
	got == {r_exception(1, 1, {config_role}, {"arn:aws:iam::555555555555:role/tabp-sandbox-ci-integration-config"})}
}

test_violation_baseline_stop_apply_role_missing if {
	prd := "arn:aws:iam::*:role/tabp-prd-ci-apply"
	every i, s in valid_statements {
		values := [v | some v in s.Condition.ArnNotLike["aws:PrincipalArn"]; v != prd]
		got := baseline_violations(swap(i, with_exceptions(s, values)))
		got == {r_exceptions(i, expected_exceptions[i] - {prd})}
	}
}

test_violation_baseline_stop_extra_exception if {
	extras := ["arn:aws:iam::*:role/*", bg_pattern, "arn:aws:iam::*:role/tabp-dev-ci-apply-identity", "arn:aws:iam::*:role/tabp-*-ci-apply", "arn:aws:iam::*:role/tabp-qa-ci-apply"]
	every i, s in valid_statements {
		every v in extras {
			got := baseline_violations(swap(i, with_exceptions(s, array.concat(s.Condition.ArnNotLike["aws:PrincipalArn"], [v]))))
			got == {r_exceptions(i, expected_exceptions[i] | {v})}
		}
	}
}

test_violation_baseline_stop_without_condition if {
	every i, s in valid_statements {
		got := baseline_violations(swap(i, object.remove(s, ["Condition"])))
		got == {r2(i), r9(i), r_exceptions(i, set())}
	}
}

test_violation_baseline_stop_empty_operator if {
	every i, s in valid_statements {
		got := baseline_violations(swap(i, set_key(s, "Condition", {"ArnNotLike": {}})))
		got == {r9(i), r_exceptions(i, set())}
	}
}

test_violation_baseline_stop_other_operator if {
	every i, s in valid_statements {
		condition := {"ArnNotLike": s.Condition.ArnNotLike, "StringNotEquals": {"aws:PrincipalAccount": "111111111111"}}
		got := baseline_violations(swap(i, set_key(s, "Condition", condition)))
		got == {r9(i)}
	}
}

test_violation_baseline_stop_other_condition_key if {
	every i, s in valid_statements {
		condition := {"ArnNotLike": {"aws:PrincipalArn": s.Condition.ArnNotLike["aws:PrincipalArn"], "aws:SourceArn": "arn:aws:iam::*:role/x"}}
		got := baseline_violations(swap(i, set_key(s, "Condition", condition)))
		got == {r9(i)}
	}
}

test_violation_baseline_stop_replaced_operator if {
	every i, s in valid_statements {
		got := baseline_violations(swap(i, set_key(s, "Condition", {"ArnNotEquals": s.Condition.ArnNotLike})))
		got == {r9(i), r_exceptions(i, set())}
	}
}

test_violation_baseline_stop_effect_or_resource if {
	changes := [["Effect", "Allow"], ["Resource", "arn:aws:config:*:*:config-recorder/*"], ["Resource", ["*"]]]
	every i, s in valid_statements {
		every c in changes {
			got := baseline_violations(swap(i, set_key(s, c[0], c[1])))
			got == {r3(i)}
		}
	}
}

test_violation_baseline_stop_missing_effect_or_resource if {
	every i, s in valid_statements {
		every k in ["Effect", "Resource"] {
			got := baseline_violations(swap(i, object.remove(s, [k])))
			got == {r2(i), r3(i)}
		}
	}
}

test_violation_baseline_stop_statement_keys if {
	every i, s in valid_statements {
		baseline_violations(swap(i, object.union(s, {"Principal": "*"}))) == {r2(i)}
		baseline_violations(swap(i, object.union(s, {"NotResource": "arn:aws:s3:::b"}))) == {r2(i)}
		baseline_violations(swap(i, object.remove(s, ["Sid"]))) == {r2(i)}
	}
}

test_violation_baseline_stop_action_elements if {
	every i, s in valid_statements {
		baseline_violations(swap(i, with_actions(s, array.concat(s.Action, [1])))) == {r4(i)}
		baseline_violations(swap(i, with_actions(s, array.concat(s.Action, [s.Action[0]])))) == {r4(i)}
		baseline_violations(swap(i, with_actions(s, array.concat(s.Action, [upper(s.Action[0])])))) == {r4(i)}
	}
}

test_violation_baseline_stop_exception_elements if {
	every i, s in valid_statements {
		values := s.Condition.ArnNotLike["aws:PrincipalArn"]
		baseline_violations(swap(i, with_exceptions(s, array.concat(values, [1])))) == {r10(i)}
		baseline_violations(swap(i, with_exceptions(s, array.concat(values, [values[0]])))) == {r10(i)}
	}
}

test_violation_baseline_stop_third_statement if {
	third := baseline_statement("DenyBaselineConfigStopAgain", baseline_config_actions, apply_roles("tabp"))
	got := baseline_violations([other_statement, config_statement, third])
	got == {r1(3), r_exception(2, 1, set(), {config_role})} | {r8(a) | some a in lower_set(baseline_config_actions)}
}

test_violation_baseline_stop_single_statement if {
	got := baseline_violations([baseline_statement("DenyBaselineStop", baseline_actions, apply_roles("tabp"))])
	got == {r1(1), r5(0)}
}

test_violation_baseline_stop_sandbox_not_declared if {
	d := object.union(object.remove(decl, ["accounts"]), {"accounts": object.remove(decl.accounts, ["sandbox"])})
	baseline_msgs(baseline_rcs(valid_statements), d) == {r13}
}

test_violation_baseline_stop_sandbox_id_not_twelve_digits if {
	every id in [null, "44444444444", "4444444444444", "44444444444a", 444444444444] {
		rcs := replace_rc(baseline_rcs(valid_statements), sandbox_account({"id": id, "parent_id": "ou-exam-sandboxx"}))
		baseline_msgs(rcs, decl) == {r13}
	}
}

test_violation_baseline_stop_sandbox_id_unknown if {
	rc := {"address": sandbox_address, "type": "aws_organizations_account", "change": {"actions": ["create"], "after": {"parent_id": "ou-exam-sandboxx"}, "after_unknown": {"id": true}}}
	baseline_msgs(replace_rc(baseline_rcs(valid_statements), rc), decl) == {r13}
}

test_violation_baseline_stop_policy_name if {
	afters := [
		set_key(baseline_after(valid_statements), "name", "tabp-deny-baseline-stopx"),
		set_key(baseline_after(valid_statements), "name", "tabp-deny-baseline"),
		set_key(baseline_after(valid_statements), "name", "-deny-baseline-stop"),
		set_key(baseline_after(valid_statements), "name", null),
		object.remove(baseline_after(valid_statements), ["name"]),
	]
	every after in afters {
		rcs := replace_rc(baseline_rcs(valid_statements), change(baseline_address, "aws_organizations_policy", after))
		baseline_msgs(rcs, decl) == {r14}
	}
}

baseline_deny(rcs, d) := all if {
	all := p.deny with input as fixture.plan(rcs) with data.policy_plan as pp(d)
}

baseline_subset(msgs) := {m | some m in msgs; startswith(m, "[PLAN-ORG-09] deny-baseline-stop")}

baseline_content_rcs(content) := replace_rc(
	baseline_rcs(valid_statements),
	change(baseline_address, "aws_organizations_policy", set_key(baseline_after(valid_statements), "content", content)),
)

baseline_unreadable := "[PLAN-ORG-00] policy deny-baseline-stop の文書が plan で決まらないか、JSON として読めません"

test_violation_baseline_stop_no_statements if {
	every content in [json.marshal({"Version": "2012-10-17", "Statement": []}), json.marshal({"Version": "2012-10-17"})] {
		got := baseline_deny(baseline_content_rcs(content), decl)
		"[PLAN-ORG-00] policy deny-baseline-stop が文を持ちません" in got
		baseline_subset(got) == {r1(0)} | {r7(a) | some a in lower_set(baseline_actions)}
	}
}

test_violation_baseline_stop_policy_absent if {
	got := baseline_deny([rc | some rc in baseline_rcs(valid_statements); rc.address != baseline_address], decl)
	sprintf("[PLAN-ORG-00] 宣言した %s が入力にありません", [baseline_address]) in got
	baseline_subset(got) == set()
}

test_violation_baseline_stop_content_unknown if {
	rc := {"address": baseline_address, "type": "aws_organizations_policy", "change": {"actions": ["create"], "after": object.remove(baseline_after(valid_statements), ["content"]), "after_unknown": {"content": true}}}
	got := baseline_deny(replace_rc(baseline_rcs(valid_statements), rc), decl)
	baseline_unreadable in got
	baseline_subset(got) == set()
}

test_violation_baseline_stop_content_not_json if {
	got := baseline_deny(baseline_content_rcs("{"), decl)
	baseline_unreadable in got
	baseline_subset(got) == set()
}

test_violation_baseline_stop_missing_from_declaration if {
	d := object.union(object.remove(decl, ["policies"]), {"policies": object.remove(decl.policies, ["deny-baseline-stop"])})
	got := baseline_deny(baseline_rcs(valid_statements), d)
	"[PLAN-ORG-00] 宣言の policies に deny-baseline-stop がありません" in got
	baseline_subset(got) == set()
}

test_violation_baseline_stop_apply_roles_other_project_in_document if {
	got := baseline_violations([
		with_exceptions(other_statement, apply_roles("other")),
		with_exceptions(config_statement, array.concat(apply_roles("other"), [config_role])),
	])
	got == {
		r_exceptions(0, {v | some v in apply_roles("other")}),
		r_exceptions(1, {v | some v in apply_roles("other")} | {config_role}),
	}
}

test_violation_baseline_stop_exceptions_swapped if {
	got := baseline_violations([
		with_exceptions(other_statement, array.concat(apply_roles("tabp"), [config_role])),
		with_exceptions(config_statement, apply_roles("tabp")),
	])
	got == {r_exceptions(0, expected_exceptions[1]), r_exceptions(1, expected_exceptions[0])}
}

test_violation_baseline_stop_action_empty if {
	got := baseline_violations(swap(0, with_actions(other_statement, [])))
	got == {r5(0)} | {r7(a) | some a in lower_set(baseline_other_actions)}
}

test_violation_baseline_stop_action_unknown_only if {
	got := baseline_violations(swap(0, with_actions(other_statement, ["ec2:StartInstances"])))
	got == {r5(0)} | {r7(a) | some a in lower_set(baseline_other_actions)}
}

test_violation_baseline_stop_other_extra_action if {
	got := baseline_violations(swap(0, with_actions(other_statement, array.concat(baseline_other_actions, ["ec2:StartInstances"]))))
	got == {r6(0, {"ec2:startinstances"}, set())}
}

test_violation_baseline_stop_action_in_both_case if {
	got := baseline_violations(swap(0, with_actions(other_statement, array.concat(baseline_other_actions, ["CONFIG:STOPCONFIGURATIONRECORDER"]))))
	got == {r5(0), r8("config:stopconfigurationrecorder")}
}

test_violation_baseline_stop_config_role_case if {
	v := "arn:aws:iam::444444444444:role/Tabp-sandbox-ci-integration-config"
	got := baseline_violations(swap(1, with_exceptions(config_statement, array.concat(apply_roles("tabp"), [v]))))
	got == {r_exceptions(1, expected_exceptions[0] | {v})}
}

test_violation_baseline_stop_policy_name_prefixed if {
	after := set_key(baseline_after(valid_statements), "name", "x-tabp-deny-baseline-stop")
	rcs := replace_rc(baseline_rcs(valid_statements), change(baseline_address, "aws_organizations_policy", after))
	baseline_msgs(rcs, decl) == {r14}
}

test_violation_baseline_stop_not_action if {
	every i, s in valid_statements {
		got := baseline_violations(swap(i, object.union(object.remove(s, ["Action"]), {"NotAction": s.Action})))
		got == {r2(i), r5(i)} | {r7(a) | some a in lower_set(s.Action)}
	}
}

test_violation_baseline_stop_wildcard_action if {
	got := baseline_violations(swap(1, with_actions(config_statement, array.concat(baseline_config_actions, ["config:*"]))))
	got == {r6(1, {"config:*"}, set())}
	every i, s in valid_statements {
		baseline_violations(swap(i, with_actions(s, ["*"]))) == {r5(i)} | {r7(a) | some a in lower_set(s.Action)}
	}
}

test_violation_baseline_stop_sandbox_absent_from_plan if {
	rcs := [rc | some rc in baseline_rcs(valid_statements); rc.address != sandbox_address]
	baseline_msgs(rcs, decl) == {r13}
}

test_violation_baseline_stop_condition_not_object if {
	every i, s in valid_statements {
		every condition in ["x", ["x"]] {
			got := baseline_violations(swap(i, set_key(s, "Condition", condition)))
			got == {r9(i), r_exceptions(i, set())}
		}
	}
}

account_decl := object.union(decl, {
	"accounts": object.union(decl.accounts, {"security": {"address": "module.o.aws_organizations_account.this[\"security\"]", "ou": "Security"}}),
	"policies": object.union(decl.policies, {"deny-bootstrap-role": "module.o.aws_organizations_policy.this[\"deny-bootstrap-role\"]"}),
	"attachments": object.union(decl.attachments, {"deny-bootstrap-role": ["security"]}),
})

account_plan(parent) := fixture.plan(array.concat(
	array.concat(base_without_security, [policy(k, d) | some k, d in object.union(valid_docs, {"deny-bootstrap-role": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/OrganizationAccountAccessRole"}}}]}})]),
	array.concat(valid_attachments, [
		change("module.o.aws_organizations_account.this[\"security\"]", "aws_organizations_account", {"id": "123456789012", "parent_id": parent}),
		attachment("deny-bootstrap-role", "123456789012"),
	]),
))

test_pass_account_target_named_by_env if {
	count(p.deny) == 0 with input as account_plan("ou-exam-security") with data.policy_plan as pp(account_decl)
}

test_violation_account_target_not_declared if {
	d := object.union(account_decl, {"attachments": object.union(decl.attachments, {"deny-bootstrap-role": []})})
	fixture.has("[PLAN-ORG-01] policy deny-bootstrap-role の付け先", p.deny) with input as account_plan("ou-exam-security") with data.policy_plan as pp(d)
}

test_violation_account_in_other_ou if {
	fixture.has("[PLAN-ORG-10] アカウント security が宣言した OU Security に置かれていない", p.deny) with input as account_plan("ou-exam-workload") with data.policy_plan as pp(account_decl)
}

test_violation_account_parent_unknown if {
	inp := account_plan(null)
	fixture.has("[PLAN-ORG-10] アカウント security", p.deny) with input as inp with data.policy_plan as pp(account_decl)
}

test_violation_account_ou_not_declared if {
	d := object.union(account_decl, {"accounts": {"security": {"address": "module.o.aws_organizations_account.this[\"security\"]", "ou": "Infrastructure"}}})
	fixture.has("[PLAN-ORG-10] アカウント security の OU", p.deny) with input as account_plan("ou-exam-security") with data.policy_plan as pp(d)
}

test_violation_declared_account_missing if {
	inp := fixture.plan(array.concat(array.concat(base_without_security, [policy(k, d) | some k, d in valid_docs]), valid_attachments))
	fixture.has("[PLAN-ORG-00] 宣言した module.o.aws_organizations_account.this[\"security\"]", p.deny) with input as inp with data.policy_plan as pp(account_decl)
}

vault_with(i, statement) := object.union(valid_docs, {"protect-log-vault": {
	"Type": "SERVICE_CONTROL_POLICY",
	"Statement": [x | some j, s in vault_statements; x := {true: statement, false: s}[i == j]],
}})

# object.union は入れ子を混ぜるので、置き換えはこれで行う。
with_key(o, k, v) := object.union(object.remove(o, [k]), {k: v})

vault_has(docs, text) if {
	fixture.has(text, p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
}

test_violation_vault_missing_action if {
	docs := object.union(valid_docs, {"protect-log-vault": {
		"Type": "SERVICE_CONTROL_POLICY",
		"Statement": [with_key(s, "Action", []) | some s in vault_statements],
	}})
	msgs := p.deny with input as plan_with(docs, valid_attachments) with data.policy_plan as pp(decl)
	every s in vault_statements {
		every a in lib.as_array(s.Action) {
			some m in msgs
			startswith(m, sprintf("[PLAN-ORG-11] protect-log-vault が %s を", [lower(a)]))
		}
	}
}

test_violation_vault_allow if {
	vault_has(vault_with(2, object.union(vault_statements[2], {"Effect": "Allow"})), "[PLAN-ORG-11] protect-log-vault が kms:deletealias を alias について")
}

test_violation_vault_narrow_resource if {
	every i, r in {
		0: "arn:aws:s3:::tabp-log-archive-audit-111111111111-ap-northeast-1-an",
		2: "arn:aws:kms:*:*:alias/tabp-log-archive-audit",
		5: "arn:aws:cloudwatch:*:*:alarm:tabp-log-archive-audit-111111111111-ap-northeast-1-an-delivery-stalled",
	} {
		vault_has(vault_with(i, object.union(vault_statements[i], {"Resource": r})), "[PLAN-ORG-11] protect-log-vault が")
	}
	vault_has(vault_with(3, object.union(vault_statements[3], {"Resource": [r | some r in vault_log_resources; r != "arn:aws:logs:*:*:delivery:*"]})), "[PLAN-ORG-11] protect-log-vault が logs:deletedelivery を delivery について")
}

test_violation_vault_narrow_role_resource if {
	vault_has(vault_with(7, with_key(vault_statements[7], "Resource", "arn:aws:iam::*:role/tabp-log-archive-audit-cfg-*")), "[PLAN-ORG-11] protect-log-vault が iam:deleterole を role について")
	vault_has(vault_with(8, with_key(vault_statements[8], "Resource", "arn:aws:iam::*:role/tabp-log-archive-audit-cfg-batch-replication")), "[PLAN-ORG-11] protect-log-vault が iam:passrole を replication-role について")
	vault_has(vault_with(8, with_key(vault_statements[8], "Resource", "arn:aws:iam::*:role/tabp-log-archive-audit-cfg-replication")), "[PLAN-ORG-11] protect-log-vault が iam:passrole を guardduty-replication-role について")
	vault_has(vault_with(8, with_key(vault_statements[8], "Resource", "arn:aws:iam::*:role/tabp-log-archive-audit-gd-replication")), "[PLAN-ORG-11] protect-log-vault が iam:passrole を replication-role について")
	vault_has(vault_with(6, with_key(vault_statements[6], "Resource", "arn:aws:s3:::tabp-log-archive-audit-cfg-*")), "[PLAN-ORG-11] protect-log-vault が s3:putinventoryconfiguration を inventory について")
}

test_violation_vault_batch_replication_exception_outside_inventory if {
	every i, a in {0: "s3:deletebucket", 7: "iam:deleterole", 8: "iam:passrole"} {
		s := vault_statements[i]
		c := with_key(s.Condition, "ArnNotLike", {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-log-archive-ci-apply", vault_batch_replication]})
		vault_has(vault_with(i, with_key(s, "Condition", c)), sprintf("[PLAN-ORG-11] protect-log-vault が %s を", [a]))
	}
}

test_violation_vault_inventory_other_exception if {
	every v in [
		"arn:aws:iam::*:role/tabp-log-archive-audit-cfg-replication",
		"arn:aws:iam::*:role/zzz-log-archive-audit-cfg-batch-replication",
		"arn:aws:iam::*:role/tabp-log-archive-audit-gd-replication",
		"arn:aws:iam::*:role/tabp-log-archive-audit-*",
	] {
		vault_has(vault_with(6, with_key(vault_statements[6], "Condition", {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-log-archive-ci-apply", v]}})), "[PLAN-ORG-11] protect-log-vault の条件 ArnNotLike")
	}
}

test_violation_vault_other_project_prefix if {
	vault_has(vault_with(0, object.union(vault_statements[0], {"Resource": "arn:aws:s3:::tabp-security-audit-*"})), "[PLAN-ORG-11] protect-log-vault が s3:deletebucket を bucket について")
}

test_violation_vault_exception if {
	every v in [
		bg_pattern, "arn:aws:iam::*:role/*", "arn:aws:iam::*:role/tabp-*-ci-apply",
		"arn:aws:iam::*:role/tabp-security-ci-apply", "arn:aws:iam::*:role/tabp-log-archive-ci-apply-identity",
	] {
		vault_has(vault_with(5, object.union(vault_statements[5], {"Condition": {"ArnNotLike": {"aws:PrincipalArn": [v]}}})), "[PLAN-ORG-11] protect-log-vault の条件 ArnNotLike")
	}
}

test_violation_vault_key_without_alias_condition if {
	vault_has(vault_with(1, with_key(vault_statements[1], "Condition", vault_exception)), "[PLAN-ORG-11] protect-log-vault が kms:putkeypolicy を key について")
}

test_violation_vault_key_other_alias if {
	c := object.union(vault_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-*"}})
	vault_has(vault_with(1, object.union(vault_statements[1], {"Condition": c})), "[PLAN-ORG-11] protect-log-vault の条件 ForAnyValue:StringLike")
}

test_violation_vault_resource_policy_other_account if {
	every c in [
		object.union(vault_exception, {"StringEquals": {"aws:PrincipalAccount": "111111111111"}}),
		object.union(vault_exception, {"StringEquals": {"aws:ResourceAccount": "222222222222"}}),
	] {
		vault_has(vault_with(4, object.union(vault_statements[4], {"Condition": c})), "[PLAN-ORG-11] protect-log-vault の条件 StringEquals")
	}
}

test_violation_vault_resource_policy_without_account if {
	vault_has(vault_with(4, with_key(vault_statements[4], "Condition", vault_exception)), "[PLAN-ORG-11] protect-log-vault が logs:putresourcepolicy を resource-policy について")
}

test_violation_vault_log_archive_account_unknown if {
	d := with_key(decl, "accounts", {})
	fixture.has("[PLAN-ORG-11] protect-log-vault の条件 StringEquals", p.deny) with input as valid with data.policy_plan as pp(d)
}

test_violation_vault_condition_narrows_statement if {
	c := object.union(vault_statements[0].Condition, {"StringEquals": {"aws:PrincipalAccount": "222222222222"}})
	vault_has(vault_with(0, object.union(vault_statements[0], {"Condition": c})), "[PLAN-ORG-11] protect-log-vault が s3:putbucketpolicy を bucket について")
}

test_violation_vault_null_other_key if {
	c := object.union(vault_exception, {"Null": {"aws:MultiFactorAuthAge": "true"}})
	vault_has(vault_with(0, object.union(vault_statements[0], {"Condition": c})), "[PLAN-ORG-11] protect-log-vault の条件 Null")
}

test_violation_vault_bucket_blocks_assume_root if {
	vault_has(vault_with(0, with_key(vault_statements[0], "Condition", vault_exception)), "[PLAN-ORG-04] SCP protect-log-vault が、sts:AssumeRoot の回復の Action s3:putbucketpolicy")
}

test_violation_vault_not_declared if {
	d := with_key(decl, "policies", object.remove(decl.policies, ["protect-log-vault"]))
	fixture.has("[PLAN-ORG-00] 宣言の policies に protect-log-vault がありません", p.deny) with input as valid with data.policy_plan as pp(d)
}

test_violation_vault_without_exception if {
	every i, s in vault_statements {
		c := object.remove(s.Condition, ["ArnNotLike"])
		vault_has(vault_with(i, with_key(s, "Condition", c)), "[PLAN-ORG-11] protect-log-vault が")
	}
}

test_violation_vault_empty_condition_values if {
	vault_has(vault_with(1, with_key(vault_statements[1], "Condition", object.union(vault_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": []}}))), "[PLAN-ORG-11] protect-log-vault の条件 ForAnyValue:StringLike")
	vault_has(vault_with(5, with_key(vault_statements[5], "Condition", {"ArnNotLike": {"aws:PrincipalArn": []}})), "[PLAN-ORG-11] protect-log-vault の条件 ArnNotLike")
}

test_violation_vault_new_statements_absent if {
	docs := object.union(valid_docs, {"protect-log-vault": {
		"Type": "SERVICE_CONTROL_POLICY",
		"Statement": [s | some i, s in vault_statements; not i in {6, 7, 8}],
	}})
	vault_has(docs, "[PLAN-ORG-11] protect-log-vault が s3:putinventoryconfiguration を inventory について拒んでいません")
	vault_has(docs, "[PLAN-ORG-11] protect-log-vault が iam:deleterole を role について拒んでいません")
	vault_has(docs, "[PLAN-ORG-11] protect-log-vault が iam:passrole を replication-role について拒んでいません")
}

# 空の例外の一覧は、例外の集合に収まる検査を素通りするので、条件の形で落とす。
test_violation_vault_exception_empty_list if {
	every i in [6, 7, 8] {
		s := vault_statements[i]
		vault_has(vault_with(i, with_key(s, "Condition", {"ArnNotLike": {"aws:PrincipalArn": []}})), "[PLAN-ORG-11] protect-log-vault の条件 ArnNotLike が、log-archive の CI の apply の role か Batch Replication の role を外す形")
	}
}

test_violation_vault_project_mismatch if {
	vault_has(vault_with(0, with_key(vault_statements[0], "Resource", "arn:aws:s3:::a-log-archive-audit-*")), "[PLAN-ORG-11] protect-log-vault が s3:deletebucket を bucket について")
	vault_has(vault_with(1, with_key(vault_statements[1], "Condition", object.union(vault_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/zzz-log-archive-audit*"}}))), "[PLAN-ORG-11] protect-log-vault の条件 ForAnyValue:StringLike")
	vault_has(vault_with(5, with_key(vault_statements[5], "Condition", {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/zzz-log-archive-ci-apply"}})), "[PLAN-ORG-11] protect-log-vault の例外の role から project が1つに決まりません")
}

test_violation_vault_extra_operator_narrows if {
	every i in [1, 2, 3, 4, 5, 6, 7, 8] {
		s := vault_statements[i]
		c := object.union(s.Condition, {"Null": {"aws:AssumedRoot": "true"}})
		vault_has(vault_with(i, with_key(s, "Condition", c)), "[PLAN-ORG-11] protect-log-vault が")
	}
	every i in [2, 3, 5, 6, 7, 8] {
		s := vault_statements[i]
		c := object.union(s.Condition, {"StringEquals": {"aws:PrincipalAccount": "222222222222"}})
		vault_has(vault_with(i, with_key(s, "Condition", c)), "[PLAN-ORG-11] protect-log-vault が")
	}
}

test_violation_vault_condition_shapes if {
	vault_has(vault_with(0, with_key(vault_statements[0], "Condition", object.union(vault_exception, {"Null": {"aws:AssumedRoot": "false"}}))), "[PLAN-ORG-11] protect-log-vault の条件 Null")
	vault_has(vault_with(5, with_key(vault_statements[5], "Condition", {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/tabp-log-archive-ci-apply", "aws:SourceIp": "192.0.2.0/24"}})), "[PLAN-ORG-11] protect-log-vault の条件 ArnNotLike")
	vault_has(vault_with(1, with_key(vault_statements[1], "Condition", object.union(vault_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-log-archive-audit*", "aws:TagKeys": "x"}}))), "[PLAN-ORG-11] protect-log-vault の条件 ForAnyValue:StringLike")
	vault_has(vault_with(4, with_key(vault_statements[4], "Condition", object.union(vault_exception, {"StringEquals": {"aws:PrincipalAccount": ["222222222222", "111111111111"]}}))), "[PLAN-ORG-11] protect-log-vault の条件 StringEquals")
}

test_violation_vault_log_archive_id_not_known if {
	account := "module.o.aws_organizations_account.this[\"log-archive\"]"
	changes := array.concat([c | some c in base; c.address != account], [change(account, "aws_organizations_account", {"id": null, "parent_id": "ou-exam-staginga"})])
	inp := fixture.plan(array.concat(array.concat(changes, [policy(k, d) | some k, d in valid_docs]), valid_attachments))
	fixture.has("[PLAN-ORG-11] protect-log-vault の条件 StringEquals", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_vault_empty_statement if {
	vault_has(with_key(valid_docs, "protect-log-vault", {"Type": "SERVICE_CONTROL_POLICY", "Statement": []}), "[PLAN-ORG-11] protect-log-vault が s3:deletebucket を bucket について")
}

# policies.tf の deny-detection-stop と同じ形。
detection_exception := {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/tabp-security-ci-apply"}}

detection_prefix := "tabp-security-sec-cloudtrail-logs"

detection_statements := [
	{
		"Sid": "GuardDuty", "Effect": "Deny", "Action": [
			"guardduty:CreateDetector", "guardduty:CreateFilter", "guardduty:CreateIPSet", "guardduty:CreateTrustedEntitySet",
			"guardduty:DeleteDetector", "guardduty:DeleteMembers", "guardduty:DisassociateFromAdministratorAccount",
			"guardduty:DisassociateFromMasterAccount", "guardduty:DisassociateMembers", "guardduty:StopMonitoringMembers",
			"guardduty:UpdateDetector", "guardduty:UpdateFilter", "guardduty:UpdateIPSet", "guardduty:UpdateMalwareScanSettings",
			"guardduty:UpdateMemberDetectors", "guardduty:UpdateOrganizationConfiguration", "guardduty:UpdateTrustedEntitySet",
		],
		"Resource": "*", "Condition": detection_exception,
	},
	{
		"Sid": "Inspector", "Effect": "Deny", "Action": [
			"inspector2:CreateFilter", "inspector2:Disable", "inspector2:DisassociateMember", "inspector2:Enable",
			"inspector2:UpdateConfiguration", "inspector2:UpdateEc2DeepInspectionConfiguration", "inspector2:UpdateFilter",
			"inspector2:UpdateOrgEc2DeepInspectionConfiguration", "inspector2:UpdateOrganizationConfiguration",
		],
		"Resource": "*", "Condition": detection_exception,
	},
	{
		"Sid": "SecurityHub", "Effect": "Deny", "Action": [
			"securityhub:BatchDisableStandards", "securityhub:BatchUpdateAutomationRules",
			"securityhub:BatchUpdateStandardsControlAssociations", "securityhub:CreateAutomationRule",
			"securityhub:CreateFindingAggregator", "securityhub:DeleteConfigurationPolicy", "securityhub:DeleteFindingAggregator",
			"securityhub:DeleteMembers", "securityhub:DisableImportFindingsForProduct", "securityhub:DisableSecurityHub",
			"securityhub:DisassociateFromAdministratorAccount", "securityhub:DisassociateFromMasterAccount",
			"securityhub:DisassociateMembers", "securityhub:EnableSecurityHub", "securityhub:StartConfigurationPolicyDisassociation",
			"securityhub:UpdateConfigurationPolicy", "securityhub:UpdateFindingAggregator",
			"securityhub:UpdateOrganizationConfiguration", "securityhub:UpdateSecurityControl",
			"securityhub:UpdateSecurityHubConfiguration", "securityhub:UpdateStandardsControl",
		],
		"Resource": "*", "Condition": detection_exception,
	},
	{"Sid": "ConfigAggregator", "Effect": "Deny", "Action": ["config:DeleteConfigurationAggregator", "config:PutConfigurationAggregator"], "Resource": "*", "Condition": detection_exception},
	{"Sid": "TrailStop", "Effect": "Deny", "Action": ["cloudtrail:DeleteTrail", "cloudtrail:StopLogging"], "Resource": "arn:aws:cloudtrail:*:*:trail/tabp-organization"},
	{"Sid": "TrailChange", "Effect": "Deny", "Action": ["cloudtrail:PutEventSelectors", "cloudtrail:PutInsightSelectors", "cloudtrail:UpdateTrail"], "Resource": "arn:aws:cloudtrail:*:*:trail/tabp-organization", "Condition": detection_exception},
	{
		"Sid": "Log", "Effect": "Deny", "Action": [
			"logs:AssociateKmsKey", "logs:DeleteDataProtectionPolicy", "logs:DeleteLogGroup", "logs:DeleteLogStream",
			"logs:DeleteMetricFilter", "logs:DeleteRetentionPolicy", "logs:DisassociateKmsKey", "logs:PutDataProtectionPolicy",
			"logs:PutLogGroupDeletionProtection", "logs:PutMetricFilter", "logs:PutRetentionPolicy", "logs:PutTransformer",
		],
		"Resource": sprintf("arn:aws:logs:*:*:log-group:%s*", [detection_prefix]), "Condition": detection_exception,
	},
	{"Sid": "Alarm", "Effect": "Deny", "Action": ["cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutAlarmMuteRule", "cloudwatch:PutMetricAlarm"], "Resource": sprintf("arn:aws:cloudwatch:*:*:alarm:%s*", [detection_prefix]), "Condition": detection_exception},
	{"Sid": "Key", "Effect": "Deny", "Action": ["kms:DisableKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"], "Resource": "arn:aws:kms:*:*:key/*", "Condition": object.union(detection_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": sprintf("alias/%s*", [detection_prefix])}})},
	{"Sid": "Alias", "Effect": "Deny", "Action": ["kms:DeleteAlias", "kms:UpdateAlias"], "Resource": sprintf("arn:aws:kms:*:*:alias/%s*", [detection_prefix]), "Condition": detection_exception},
	{
		"Sid": "Role", "Effect": "Deny", "Action": [
			"iam:AttachRolePolicy", "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DeleteRolePolicy",
			"iam:DetachRolePolicy", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy",
		],
		"Resource": [sprintf("arn:aws:iam::*:role/%s*", [detection_prefix]), "arn:aws:iam::*:role/tabp-security-sec-config-org"], "Condition": detection_exception,
	},
	{
		"Sid": "Notification", "Effect": "Deny", "Action": [
			"cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutAlarmMuteRule", "cloudwatch:PutMetricAlarm",
			"events:DeleteRule", "events:DisableRule", "events:PutRule", "events:PutTargets", "events:RemoveTargets",
		],
		"Resource": [
			"arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-guardduty-*",
			"arn:aws:events:*:*:rule/tabp-security-sec-guardduty",
			"arn:aws:events:*:*:rule/tabp-security-sec-guardduty-*",
		],
		"Condition": detection_exception,
	},
	{
		"Sid": "NotificationQueue", "Effect": "Deny",
		"Action": [
			"sqs:AddPermission", "sqs:DeleteMessage", "sqs:DeleteQueue", "sqs:PurgeQueue", "sqs:RemovePermission",
			"sqs:SetQueueAttributes", "sqs:StartMessageMoveTask",
		],
		"Resource": "arn:aws:sqs:*:*:tabp-security-sec-guardduty-*",
		"Condition": queue_exception,
	},
	{
		"Sid": "NotificationKey", "Effect": "Deny", "Action": ["kms:DisableKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"],
		"Resource": "arn:aws:kms:*:*:key/*", "Condition": notification_key_condition,
	},
	{
		"Sid": "NotificationAlias", "Effect": "Deny", "Action": ["kms:DeleteAlias", "kms:UpdateAlias"],
		"Resource": notification_alias, "Condition": detection_exception,
	},
	{
		"Sid": "Macie", "Effect": "Deny", "Action": [
			"macie2:BatchUpdateAutomatedDiscoveryAccounts", "macie2:CreateAllowList", "macie2:CreateFindingsFilter",
			"macie2:DeleteMember", "macie2:DisableMacie", "macie2:DisassociateFromAdministratorAccount",
			"macie2:DisassociateFromMasterAccount", "macie2:DisassociateMember", "macie2:EnableMacie",
			"macie2:PutClassificationExportConfiguration", "macie2:PutFindingsPublicationConfiguration",
			"macie2:UpdateAllowList", "macie2:UpdateAutomatedDiscoveryConfiguration", "macie2:UpdateClassificationScope",
			"macie2:UpdateFindingsFilter", "macie2:UpdateMacieSession", "macie2:UpdateMemberSession",
			"macie2:UpdateOrganizationConfiguration", "macie2:UpdateResourceProfile",
			"macie2:UpdateResourceProfileDetections", "macie2:UpdateSensitivityInspectionTemplate",
		],
		"Resource": "*", "Condition": detection_exception,
	},
]

notification_key_alias := "alias/tabp-security-sec-guardduty-*"

notification_key_condition := object.union(detection_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": notification_key_alias}})

notification_alias := "arn:aws:kms:*:*:alias/tabp-security-sec-guardduty-*"

queue_exception := object.union(detection_exception, {"Null": {"aws:AssumedRoot": "true"}})

detection_address := "module.o.aws_organizations_policy.this[\"deny-detection-stop\"]"

detection_decl := object.union(account_decl, {"policies": object.union(account_decl.policies, {"deny-detection-stop": detection_address})})

security_account := "module.o.aws_organizations_account.this[\"security\"]"

detection_plan_with(stmts, security_id) := fixture.plan(array.concat(
	array.concat(base_without_security, [policy(k, d) | some k, d in object.union(valid_docs, {
		"deny-bootstrap-role": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/OrganizationAccountAccessRole"}}}]},
		"deny-detection-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": stmts},
	})]),
	array.concat(valid_attachments, [
		change(security_account, "aws_organizations_account", {"id": security_id, "parent_id": "ou-exam-security"}),
		attachment("deny-bootstrap-role", "123456789012"),
	]),
))

detection_with(i, statement) := [x | some j, s in detection_statements; x := {true: statement, false: s}[i == j]]

detection_has(stmts, text) if {
	fixture.has(text, p.deny) with input as detection_plan_with(stmts, "123456789012") with data.policy_plan as pp(detection_decl)
}

test_pass_detection_shape if {
	count(p.deny) == 0 with input as detection_plan_with(detection_statements, "123456789012") with data.policy_plan as pp(detection_decl)
}

test_violation_detection_missing_action if {
	stmts := [with_key(s, "Action", []) | some s in detection_statements]
	msgs := p.deny with input as detection_plan_with(stmts, "123456789012") with data.policy_plan as pp(detection_decl)
	every s in detection_statements {
		every a in lib.as_array(s.Action) {
			some m in msgs
			startswith(m, sprintf("[PLAN-ORG-12] deny-detection-stop が %s を", [lower(a)]))
		}
	}
}

detection_role_resources := detection_statements[10].Resource

# Config が引き受ける role の ARN だけを外すと、role を変える8つの Action のすべてが、その role について拒まれていないと落ちる。
test_violation_detection_config_role_missing if {
	detection_role_resources[1] == "arn:aws:iam::*:role/tabp-security-sec-config-org"
	stmts := detection_with(10, with_key(detection_statements[10], "Resource", detection_role_resources[0]))
	count(detection_statements[10].Action) == 8
	every a in detection_statements[10].Action {
		detection_has(stmts, sprintf("[PLAN-ORG-12] deny-detection-stop が %s を config-role について拒んでいません", [lower(a)]))
	}
	not detection_has(stmts, "[PLAN-ORG-12] deny-detection-stop が iam:deleterole を role について拒んでいません")
}

# Config の role は、wildcard を付けない完全な名前で名指す。
test_violation_detection_config_role_wildcard if {
	every r in ["arn:aws:iam::*:role/tabp-security-sec-config-org*", "arn:aws:iam::*:role/tabp-security-sec-config-org-2", "arn:aws:iam::*:role/zzz-security-sec-config-org"] {
		stmts := detection_with(10, with_key(detection_statements[10], "Resource", [detection_role_resources[0], r]))
		detection_has(stmts, "[PLAN-ORG-12] deny-detection-stop が iam:deleterole を config-role について拒んでいません")
		detection_has(stmts, sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %s が、決定の Resource のどれでもありません", [r]))
	}
}

test_violation_detection_trail_stop_with_exception if {
	detection_has(detection_with(4, object.union(detection_statements[4], {"Condition": detection_exception})), "[PLAN-ORG-12] deny-detection-stop が cloudtrail:stoplogging を trail について条件なしに拒んでいません")
}

test_violation_detection_allow if {
	detection_has(detection_with(5, object.union(detection_statements[5], {"Effect": "Allow"})), "[PLAN-ORG-12] deny-detection-stop が cloudtrail:updatetrail を trail について拒んでいません")
}

test_violation_detection_exception_other_principal if {
	every v in [
		"arn:aws:iam::999999999999:role/tabp-security-ci-apply",
		"arn:aws:iam::*:role/tabp-security-ci-apply",
		"arn:aws:iam::123456789012:role/tabp-security-ci-apply-identity",
		"arn:aws:iam::123456789012:role/*",
	] {
		detection_has(detection_with(0, with_key(detection_statements[0], "Condition", {"ArnNotLike": {"aws:PrincipalArn": v}})), "[PLAN-ORG-12] deny-detection-stop の条件 ArnNotLike")
	}
}

test_violation_detection_break_glass_exception if {
	c := {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::123456789012:role/tabp-security-ci-apply", bg_pattern]}}
	detection_has(detection_with(6, with_key(detection_statements[6], "Condition", c)), "[PLAN-ORG-12] deny-detection-stop の条件 ArnNotLike")
	detection_has(detection_with(6, with_key(detection_statements[6], "Condition", c)), "[PLAN-ORG-05] SCP deny-detection-stop が break-glass の role を例外にしています")
}

test_violation_detection_empty_exception if {
	detection_has(detection_with(7, with_key(detection_statements[7], "Condition", {"ArnNotLike": {"aws:PrincipalArn": []}})), "[PLAN-ORG-12] deny-detection-stop の条件 ArnNotLike")
}

test_violation_detection_key_without_alias_condition if {
	detection_has(detection_with(8, with_key(detection_statements[8], "Condition", detection_exception)), "[PLAN-ORG-12] deny-detection-stop が kms:putkeypolicy を key について")
}

test_violation_detection_key_other_alias if {
	c := object.union(detection_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-*"}})
	detection_has(detection_with(8, with_key(detection_statements[8], "Condition", c)), "[PLAN-ORG-12] deny-detection-stop の条件 ForAnyValue:StringLike")
}

test_violation_detection_extra_operator_narrows if {
	every i in [0, 5, 6, 8, 11] {
		s := detection_statements[i]
		c := object.union(s.Condition, {"Null": {"aws:AssumedRoot": "true"}})
		detection_has(detection_with(i, with_key(s, "Condition", c)), "[PLAN-ORG-12] deny-detection-stop が")
	}
}

macie_index := count(detection_statements) - 1

# Macie の Action を1つずつ外し、外した Action だけが名指されることを見る（1つでも残れば黙る回帰を落とす）。
# Macie の文の Action のうち、添字が from 以上 to 未満のものを1つずつ欠くと、その Action を名指す 12 になる。
detection_macie_action_missing(from, to) if {
	s := detection_statements[macie_index]
	s.Sid == "Macie"
	part := array.slice(s.Action, from, to)
	count(part) > 0
	every a in part {
		stmts := detection_with(macie_index, with_key(s, "Action", [x | some x in s.Action; x != a]))
		detection_has(stmts, sprintf("[PLAN-ORG-12] deny-detection-stop が %s を any について拒んでいません", [lower(a)]))
	}
}

macie_half := floor(count(detection_statements[macie_index].Action) / 2)

test_violation_detection_macie_action_missing_first_half if {
	detection_macie_action_missing(0, macie_half)
}

test_violation_detection_macie_action_missing_second_half if {
	detection_macie_action_missing(macie_half, count(detection_statements[macie_index].Action))
}

test_violation_detection_wildcard_outside_detection_services_in_macie if {
	s := detection_statements[macie_index]
	detection_has(detection_with(macie_index, with_key(s, "Action", array.concat(s.Action, ["s3:DeleteBucket"]))), "[PLAN-ORG-12] deny-detection-stop の Resource \"*\" の文が、検知のサービスの外の Action s3:deletebucket を拒みます")
}

test_violation_detection_wildcard_outside_detection_services if {
	s := detection_statements[0]
	detection_has(detection_with(0, with_key(s, "Action", array.concat(s.Action, ["s3:DeleteBucket"]))), "[PLAN-ORG-12] deny-detection-stop の Resource \"*\" の文が、検知のサービスの外の Action s3:deletebucket を拒みます")
}

test_violation_detection_narrow_resource if {
	detection_has(detection_with(4, with_key(detection_statements[4], "Resource", "arn:aws:cloudtrail:*:*:trail/tabp-organization-x")), "[PLAN-ORG-12] deny-detection-stop が cloudtrail:deletetrail を trail について条件なしに拒んでいません")
	detection_has(detection_with(6, with_key(detection_statements[6], "Resource", "arn:aws:logs:*:*:log-group:tabp-security-sec-cloudtrail-logs")), "[PLAN-ORG-12] deny-detection-stop が logs:deleteloggroup を log-group について")
	detection_has(detection_with(11, with_key(detection_statements[11], "Resource", "arn:aws:events:*:*:rule/tabp-security-sec-guardduty")), "[PLAN-ORG-12] deny-detection-stop が events:putrule を notification-rule-prefix について")
	detection_has(detection_with(11, with_key(detection_statements[11], "Resource", "arn:aws:events:*:*:rule/tabp-security-sec-guardduty")), "[PLAN-ORG-12] deny-detection-stop が cloudwatch:deletealarms を notification-alarm について")
	detection_has(detection_with(7, with_key(detection_statements[7], "Resource", "arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-guardduty-*")), "[PLAN-ORG-12] deny-detection-stop が cloudwatch:deletealarms を alarm について")
}

notification_resources(alarm, rules) := array.concat([alarm], rules)

notification_queue := "arn:aws:sqs:*:*:tabp-security-sec-guardduty-*"

notification_with(alarm, rules) := detection_with(11, with_key(detection_statements[11], "Resource", notification_resources(alarm, rules)))

notification_alarm := "arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-guardduty-*"

notification_rule := "arn:aws:events:*:*:rule/tabp-security-sec-guardduty"

notification_rule_prefix := "arn:aws:events:*:*:rule/tabp-security-sec-guardduty-*"

# 通知の rule と alarm は、接頭辞の名前を足しても文が変わらないよう、接頭辞で拒む。rule は、接尾辞の無い名前の完全一致と、
# `-` で区切った接頭辞の2つである。
notification_rule_actions := {"events:deleterule", "events:disablerule", "events:putrule", "events:puttargets", "events:removetargets"}

test_violation_detection_notification_rule_prefix_missing if {
	every a in notification_rule_actions {
		detection_has(notification_with(notification_alarm, [notification_rule]), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-rule-prefix について拒んでいません", [a]))
		not detection_has(notification_with(notification_alarm, [notification_rule]), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-rule について", [a]))
	}
}

test_violation_detection_notification_rule_exact_missing if {
	every a in notification_rule_actions {
		detection_has(notification_with(notification_alarm, [notification_rule_prefix]), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-rule について拒んでいません", [a]))
		not detection_has(notification_with(notification_alarm, [notification_rule_prefix]), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-rule-prefix について", [a]))
	}
}

# 正しい文を残したまま、接頭辞の rule を条件なしに拒む文を足すと、例外の主体（security の CI の apply）も拒める。
test_violation_detection_notification_rule_prefix_without_condition if {
	extra := {"Sid": "X", "Effect": "Deny", "Action": ["events:PutRule"], "Resource": [notification_rule_prefix]}
	detection_has(array.concat(detection_statements, [extra]), "[PLAN-ORG-12] deny-detection-stop の文が events:putrule を notification-rule-prefix について、決定の条件の演算子")
	not detection_has(array.concat(detection_statements, [extra]), "[PLAN-ORG-12] deny-detection-stop の文が events:putrule を notification-rule について、決定の条件の演算子")
	alarm := {"Sid": "Y", "Effect": "Deny", "Action": ["cloudwatch:DeleteAlarms"], "Resource": [notification_alarm]}
	detection_has(array.concat(detection_statements, [alarm]), "[PLAN-ORG-12] deny-detection-stop の文が cloudwatch:deletealarms を notification-alarm について、決定の条件の演算子")
}

# `-` で区切らない接頭辞は、ほかの名前（…-guardduty2 など）にも当たる。
test_violation_detection_notification_rule_too_broad if {
	broad := "arn:aws:events:*:*:rule/tabp-security-sec-guardduty*"
	detection_has(notification_with(notification_alarm, [broad]), sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [broad]))
	detection_has(notification_with(notification_alarm, [notification_rule, notification_rule_prefix, broad]), sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [broad]))
}

test_violation_detection_notification_alarm_not_prefix if {
	exact := "arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-guardduty-failed"
	detection_has(notification_with(exact, [notification_rule, notification_rule_prefix]), "[PLAN-ORG-12] deny-detection-stop が cloudwatch:deletealarms を notification-alarm について拒んでいません")
	broad := "arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-guardduty*"
	detection_has(notification_with(broad, [notification_rule, notification_rule_prefix]), sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [broad]))
}

notification_queue_actions := {
	"sqs:addpermission", "sqs:deletemessage", "sqs:deletequeue", "sqs:purgequeue", "sqs:removepermission",
	"sqs:setqueueattributes", "sqs:startmessagemovetask",
}

queue_with(resource) := detection_with(12, with_key(detection_statements[12], "Resource", resource))

# queue の名前は、接頭辞と `-` で区切る。区切りの無い接頭辞は、通知の経路でない queue にも当たる。完全一致の名前は、
# 接頭辞の下に足した queue を守らない。
test_violation_detection_notification_queue_resource if {
	every a in notification_queue_actions {
		detection_has(queue_with("arn:aws:sqs:*:*:tabp-security-sec-guardduty-dlq"), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-queue について拒んでいません", [a]))
	}
	every broad in {"arn:aws:sqs:*:*:tabp-security-sec-guardduty*", "arn:aws:sqs:*:*:*"} {
		detection_has(queue_with(broad), sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [broad]))
		detection_has(queue_with([notification_queue, broad]), sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [broad]))
	}
}

# queue の属性の変更は sts:AssumeRoot の回復の Action である。root のセッションを外さない文は、回復を拒む。
test_violation_detection_notification_queue_denies_root_session if {
	s := with_key(detection_statements[12], "Condition", detection_exception)
	detection_has(detection_with(12, s), "[PLAN-ORG-04] SCP deny-detection-stop が、sts:AssumeRoot の回復の Action sqs:setqueueattributes を root のセッションに拒みます")
	every a in notification_queue_actions {
		detection_has(detection_with(12, s), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-queue について拒んでいません", [a]))
	}
	merged := with_key(detection_statements[11], "Action", array.concat(detection_statements[11].Action, detection_statements[12].Action))
	stmts := detection_with(11, with_key(merged, "Resource", array.concat(detection_statements[11].Resource, [notification_queue])))
	detection_has(stmts, "[PLAN-ORG-04] SCP deny-detection-stop が、sts:AssumeRoot の回復の Action sqs:setqueueattributes を root のセッションに拒みます")
}

test_violation_detection_root_session_spared_elsewhere if {
	detection_has(detection_with(11, with_key(detection_statements[11], "Condition", queue_exception)), "[PLAN-ORG-12] deny-detection-stop が events:putrule を notification-rule について拒んでいません")
	detection_has(detection_with(6, with_key(detection_statements[6], "Condition", queue_exception)), "[PLAN-ORG-12] deny-detection-stop が logs:deleteloggroup を log-group について拒んでいません")
}

# 必要な Action と Resource の組がそろっているかだけを見ても、正しい文に紛れた、条件の違う文は見逃す。
test_violation_detection_extra_statement_with_root_session_condition if {
	rule := {"Sid": "X", "Effect": "Deny", "Action": ["events:PutRule"], "Resource": [notification_rule], "Condition": queue_exception}
	detection_has(array.concat(detection_statements, [rule]), "[PLAN-ORG-12] deny-detection-stop の文が events:putrule を notification-rule について、決定の条件の演算子")
	every a in ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"] {
		every c in [{"Null": {"aws:AssumedRoot": "true"}}, detection_exception, queue_exception, {}, null] {
			stop := {"Sid": "Y", "Effect": "Deny", "Action": [a], "Resource": detection_statements[4].Resource, "Condition": c}
			detection_has(array.concat(detection_statements, [stop]), sprintf("[PLAN-ORG-12] deny-detection-stop の文が %s を trail について、条件つきで拒みます", [lower(a)]))
		}
	}
	value := {"Sid": "Z", "Effect": "Deny", "Action": ["sqs:DeleteQueue"], "Resource": [notification_queue], "Condition": object.union(detection_exception, {"Null": {"aws:AssumedRoot": "false"}})}
	detection_has(array.concat(detection_statements, [value]), "[PLAN-ORG-12] deny-detection-stop の条件 Null")
}

test_violation_detection_notification_queue_condition_value if {
	every c in [
		object.union(detection_exception, {"Null": {"aws:AssumedRoot": "false"}}),
		object.union(detection_exception, {"Null": {"aws:AssumedRoot": "true", "aws:PrincipalTag/x": "true"}}),
		object.union(detection_exception, {"Null": {"aws:PrincipalArn": "true"}}),
	] {
		detection_has(detection_with(12, with_key(detection_statements[12], "Condition", c)), "[PLAN-ORG-12] deny-detection-stop の条件 Null")
	}
}

# queue への送信を拒むと、EventBridge が DLQ へ書けない。
test_violation_detection_notification_undecided_action if {
	every i, extra in {11: {"events:*", "events:PutEvents"}, 12: {"sqs:SendMessage", "sqs:*"}, 13: {"kms:CreateGrant", "kms:*"}, 14: {"kms:CreateAlias"}} {
		every a in extra {
			s := detection_statements[i]
			detection_has(detection_with(i, with_key(s, "Action", array.concat(s.Action, [a]))), sprintf("[PLAN-ORG-12] deny-detection-stop が、その文の Resource について決定に無い Action %s を拒みます", [lower(a)]))
		}
	}
}

test_violation_detection_notification_queue_without_condition if {
	every c in [{}, detection_exception, {"Null": {"aws:AssumedRoot": "true"}}] {
		queue := {"Sid": "X", "Effect": "Deny", "Action": ["sqs:DeleteQueue"], "Resource": [notification_queue], "Condition": c}
		detection_has(array.concat(detection_statements, [queue]), "[PLAN-ORG-12] deny-detection-stop の文が sqs:deletequeue を notification-queue について、決定の条件の演算子")
	}
}

# 必要な拒否が揃っていても、転送の role や Scheduler の構成物を対象に足した、決定の外の拒否は見逃さない。
test_violation_detection_notification_resources_outside_decision if {
	every r in {
		"arn:aws:iam::*:role/tabp-security-sec-guardduty-fwd",
		"arn:aws:iam::*:role/tabp-security-sec-guardduty-hb",
		"arn:aws:scheduler:*:*:schedule-group/tabp-security-sec-guardduty-*",
		"arn:aws:scheduler:*:*:schedule/tabp-security-sec-guardduty-*/*",
	} {
		stmts := notification_with(notification_alarm, [notification_rule, notification_rule_prefix, r])
		detection_has(stmts, sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [r]))
	}
	s := detection_statements[11]
	every a in {
		"iam:AttachRolePolicy", "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DeleteRolePolicy", "iam:DetachRolePolicy",
		"iam:PutRolePermissionsBoundary", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy",
		"scheduler:DeleteSchedule", "scheduler:DeleteScheduleGroup", "scheduler:UpdateSchedule",
	} {
		detection_has(detection_with(11, with_key(s, "Action", array.concat(s.Action, [a]))), sprintf("[PLAN-ORG-12] deny-detection-stop が、その文の Resource について決定に無い Action %s を拒みます", [lower(a)]))
	}
}

notification_key_actions := {"kms:disablekey", "kms:putkeypolicy", "kms:schedulekeydeletion"}

notification_alias_actions := {"kms:deletealias", "kms:updatealias"}

trail_key_alias := "alias/tabp-security-sec-cloudtrail-logs*"

key_with(i, alias) := detection_with(i, with_key(detection_statements[i], "Condition", object.union(detection_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": alias}})))

# 2つの鍵の文は Resource が同じ（key/*）で、alias の条件だけで分かれる。条件を取り替えると、片方の鍵を2回拒み、
# もう片方を拒まない。
test_violation_detection_key_alias_swapped if {
	every a in notification_key_actions {
		detection_has(key_with(13, trail_key_alias), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-key について拒んでいません", [a]))
		not detection_has(key_with(13, trail_key_alias), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を key について", [a]))
		detection_has(key_with(8, notification_key_alias), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を key について拒んでいません", [a]))
		not detection_has(key_with(8, notification_key_alias), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-key について", [a]))
	}
}

# 正しい鍵の文が揃っていると、必要な組の欠落の検査だけでは、足された混在の文を見逃す。
test_violation_detection_key_alias_mixed if {
	mixed := [trail_key_alias, notification_key_alias]
	detection_has(key_with(13, mixed), "[PLAN-ORG-12] deny-detection-stop の鍵の文の kms:ResourceAliases が、組織の trail の鍵か通知の鍵のどちらか1つを名指していません")
	detection_has(key_with(13, mixed), "[PLAN-ORG-12] deny-detection-stop が kms:disablekey を notification-key について拒んでいません")
	extra := {"Sid": "X", "Effect": "Deny", "Action": ["kms:DisableKey"], "Resource": "arn:aws:kms:*:*:key/*", "Condition": object.union(detection_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": mixed}})}
	detection_has(array.concat(detection_statements, [extra]), "[PLAN-ORG-12] deny-detection-stop の鍵の文の kms:ResourceAliases が、組織の trail の鍵か通知の鍵のどちらか1つを名指していません")
}

# 区切りを省くと対象の外の鍵も拒み、dead-letter queue の alias の完全一致に狭めると、同じ接頭辞の別の通知の鍵を見逃す。
test_violation_detection_notification_key_alias_value if {
	every v in {"alias/tabp-security-sec-guardduty*", "alias/*", "alias/zzz-security-sec-guardduty-*", "alias/tabp-security-sec-guardduty-dlq"} {
		detection_has(key_with(13, v), "[PLAN-ORG-12] deny-detection-stop の条件 ForAnyValue:StringLike")
		detection_has(key_with(13, v), "[PLAN-ORG-12] deny-detection-stop が kms:disablekey を notification-key について拒んでいません")
	}
}

# alias の条件を欠いた鍵の文は、アカウントのすべての鍵に当たる。正しい文に並べて足した形も落とす。
test_violation_detection_notification_key_without_alias_condition if {
	detection_has(detection_with(13, with_key(detection_statements[13], "Condition", detection_exception)), "[PLAN-ORG-12] deny-detection-stop の文が kms:disablekey を notification-key について、決定の条件の演算子")
	every c in [{}, detection_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": notification_key_alias}}] {
		extra := {"Sid": "X", "Effect": "Deny", "Action": ["kms:ScheduleKeyDeletion"], "Resource": "arn:aws:kms:*:*:key/*", "Condition": c}
		detection_has(array.concat(detection_statements, [extra]), "[PLAN-ORG-12] deny-detection-stop の文が kms:schedulekeydeletion を notification-key について、決定の条件の演算子")
	}
}

# 演算子は在るが kms:ResourceAliases のキーが無い鍵の文は、演算子の集合の検査を通る。どちらの鍵の文でもないことで落とす。
test_violation_detection_key_alias_key_missing if {
	extra := {"Sid": "X", "Effect": "Deny", "Action": ["kms:DisableKey"], "Resource": "arn:aws:kms:*:*:key/*", "Condition": object.union(detection_exception, {"ForAnyValue:StringLike": {}})}
	stmts := array.concat(detection_statements, [extra])
	detection_has(stmts, "[PLAN-ORG-12] deny-detection-stop の鍵の文の kms:ResourceAliases が、組織の trail の鍵か通知の鍵のどちらか1つを名指していません")
	detection_has(stmts, "[PLAN-ORG-12] deny-detection-stop の条件 ForAnyValue:StringLike")
}

test_pass_detection_key_alias_as_array if {
	trail := detection_with(8, key_alias_as_array(detection_statements[8]))
	stmts := [x | some j, s in trail; x := {true: key_alias_as_array(detection_statements[13]), false: s}[j == 13]]
	count(p.deny) == 0 with input as detection_plan_with(stmts, "123456789012") with data.policy_plan as pp(detection_decl)
}

key_alias_as_array(s) := with_key(s, "Condition", object.union(s.Condition, {"ForAnyValue:StringLike": {"kms:ResourceAliases": [s.Condition["ForAnyValue:StringLike"]["kms:ResourceAliases"]]}}))

alias_with(resource) := detection_with(14, with_key(detection_statements[14], "Resource", resource))

test_violation_detection_notification_alias_resource if {
	every a in notification_alias_actions {
		detection_has(alias_with("arn:aws:kms:*:*:alias/tabp-security-sec-guardduty-dlq"), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-alias について拒んでいません", [a]))
		detection_has(alias_with("arn:aws:kms:*:*:alias/tabp-security-sec-cloudtrail-logs*"), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を notification-alias について拒んでいません", [a]))
		not detection_has(alias_with("arn:aws:kms:*:*:alias/tabp-security-sec-cloudtrail-logs*"), sprintf("[PLAN-ORG-12] deny-detection-stop が %s を alias について", [a]))
	}
	every broad in {"arn:aws:kms:*:*:alias/tabp-security-sec-guardduty*", "arn:aws:kms:*:*:alias/*"} {
		detection_has(alias_with(broad), sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [broad]))
		detection_has(alias_with([notification_alias, broad]), sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [broad]))
	}
	narrow := "arn:aws:kms:*:*:alias/tabp-security-sec-guardduty-dlq"
	detection_has(alias_with([notification_alias, narrow]), sprintf("[PLAN-ORG-12] deny-detection-stop の Resource %v が、決定の Resource のどれでもありません", [narrow]))
	extra := {"Sid": "X", "Effect": "Deny", "Action": ["kms:DeleteAlias"], "Resource": notification_alias}
	detection_has(array.concat(detection_statements, [extra]), "[PLAN-ORG-12] deny-detection-stop の文が kms:deletealias を notification-alias について、決定の条件の演算子")
}

# 鍵と alias の文は sts:AssumeRoot の回復の Action を含まないので、root のセッションを外さない。
test_violation_detection_notification_key_spares_root_session if {
	c := object.union(notification_key_condition, {"Null": {"aws:AssumedRoot": "true"}})
	detection_has(detection_with(13, with_key(detection_statements[13], "Condition", c)), "[PLAN-ORG-12] deny-detection-stop が kms:disablekey を notification-key について拒んでいません")
	detection_has(detection_with(14, with_key(detection_statements[14], "Condition", queue_exception)), "[PLAN-ORG-12] deny-detection-stop が kms:deletealias を notification-alias について拒んでいません")
}

test_pass_detection_notification_helper_shape if {
	count(p.deny) == 0 with input as detection_plan_with(notification_with(notification_alarm, [notification_rule, notification_rule_prefix]), "123456789012") with data.policy_plan as pp(detection_decl)
}

test_violation_detection_project_mismatch if {
	detection_has(detection_with(6, with_key(detection_statements[6], "Resource", "arn:aws:logs:*:*:log-group:zzz-security-sec-cloudtrail-logs*")), "[PLAN-ORG-12] deny-detection-stop が logs:deleteloggroup を log-group について")
	c := object.union(detection_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/zzz-security-sec-cloudtrail-logs*"}})
	detection_has(detection_with(8, with_key(detection_statements[8], "Condition", c)), "[PLAN-ORG-12] deny-detection-stop の条件 ForAnyValue:StringLike")
	detection_has(detection_with(0, with_key(detection_statements[0], "Condition", {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/zzz-security-ci-apply"}})), "[PLAN-ORG-12] deny-detection-stop の例外の role から project が1つに決まりません")
}

# 例外を欠く文は security の CI の apply も拒むので、決定の形ではない。
test_violation_detection_statement_without_exception if {
	detection_has(detection_with(6, object.remove(detection_statements[6], ["Condition"])), "[PLAN-ORG-12] deny-detection-stop が logs:deleteloggroup を log-group について拒んでいません")
	other := with_key(detection_statements[6], "Condition", {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/x"}})
	detection_has(detection_with(6, other), "[PLAN-ORG-12] deny-detection-stop が logs:deleteloggroup を log-group について拒んでいません")
}

test_violation_detection_no_exception_at_all if {
	stmts := [object.remove(s, ["Condition"]) | some s in detection_statements]
	detection_has(stmts, "[PLAN-ORG-12] deny-detection-stop の例外の role から project が1つに決まりません")
}

# 宣言に在って plan に無いと、PLAN-ORG-12 は読む文書が無く黙る。
test_violation_detection_missing_from_plan if {
	inp := plan_with(object.remove(valid_docs, ["deny-detection-stop"]), valid_attachments)
	fixture.has(sprintf("[PLAN-ORG-00] 宣言した %s が入力にありません", [detection_address]), p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_detection_wildcard_in_resource_list if {
	s := detection_statements[0]
	stmt := object.union(s, {"Resource": ["*", "arn:aws:s3:::x"], "Action": array.concat(s.Action, ["s3:DeleteBucket"])})
	detection_has(detection_with(0, stmt), "[PLAN-ORG-12] deny-detection-stop の Resource \"*\" の文が、検知のサービスの外の Action s3:deletebucket を拒みます")
}

# 同じ Action を2つの Resource の種類に求める組は、片方の文から落とすと、その種類の名前で落ちる。
detection_without_delete_alarms(i) := detection_with(i, with_key(detection_statements[i], "Action", [a |
	some a in detection_statements[i].Action
	a != "cloudwatch:DeleteAlarms"
]))

test_violation_detection_action_missing_for_one_kind if {
	detection_has(detection_without_delete_alarms(7), "[PLAN-ORG-12] deny-detection-stop が cloudwatch:deletealarms を alarm について拒んでいません")
	not detection_has(detection_without_delete_alarms(7), "[PLAN-ORG-12] deny-detection-stop が cloudwatch:deletealarms を notification-alarm について")
	detection_has(detection_without_delete_alarms(11), "[PLAN-ORG-12] deny-detection-stop が cloudwatch:deletealarms を notification-alarm について拒んでいません")
	not detection_has(detection_without_delete_alarms(11), "[PLAN-ORG-12] deny-detection-stop が cloudwatch:deletealarms を alarm について")
}

# 文書の中の project をそろえて書き換えると、例外も守る名前も別の project のものになる。
test_violation_detection_project_replaced_everywhere if {
	stmts := json.unmarshal(replace(json.marshal(detection_statements), "tabp", "zzzz"))
	detection_has(stmts, "[PLAN-ORG-12] deny-detection-stop の例外の role の project zzzz が、policy の名前の project tabp と違います")
}

test_violation_detection_policy_name_unknown if {
	inp := fixture.plan(array.concat(
		array.concat(base, [policy(k, d) | some k, d in valid_docs; k != "deny-detection-stop"]),
		array.concat(valid_attachments, [change(detection_address, "aws_organizations_policy", {
			"id": "p-deny-detection-stop", "type": "SERVICE_CONTROL_POLICY",
			"content": json.marshal({"Version": "2012-10-17", "Statement": detection_statements}),
		})]),
	))
	fixture.has("[PLAN-ORG-12] deny-detection-stop の名前が plan で決まらないか", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_detection_extra_broad_resource if {
	s := detection_statements[6]
	stmt := with_key(s, "Resource", [s.Resource, "arn:aws:logs:*:*:log-group:*"])
	detection_has(detection_with(6, stmt), "[PLAN-ORG-12] deny-detection-stop の Resource arn:aws:logs:*:*:log-group:* が、決定の Resource のどれでもありません")
}

# alias の文に鍵の ARN を並べると、alias の条件を持たないまま、どの鍵の alias の変更も拒む。
test_violation_detection_resource_of_another_statement if {
	s := detection_statements[9]
	stmt := with_key(s, "Resource", [s.Resource, "arn:aws:kms:*:*:key/*"])
	detection_has(detection_with(9, stmt), "[PLAN-ORG-12] deny-detection-stop が kms:updatealias を、決定がその Action に組にしていない Resource arn:aws:kms:*:*:key/* について拒みます")
}

test_violation_detection_action_outside_decision if {
	s := detection_statements[6]
	every extra in ["*", "s3:*", "logs:CreateLogStream"] {
		stmt := with_key(s, "Action", array.concat(s.Action, [extra]))
		detection_has(detection_with(6, stmt), sprintf("[PLAN-ORG-12] deny-detection-stop が、その文の Resource について決定に無い Action %s を拒みます", [lower(extra)]))
	}
}

# 正しい文を残したまま足した文は、必要な組の検査を通る。足した文そのものの条件を見る。
test_violation_detection_extra_statement_without_condition if {
	extra := {"Sid": "Extra", "Effect": "Deny", "Action": ["kms:PutKeyPolicy"], "Resource": "arn:aws:kms:*:*:key/*"}
	detection_has(array.concat(detection_statements, [extra]), "[PLAN-ORG-12] deny-detection-stop の文が kms:putkeypolicy を key について、決定の条件の演算子")
	no_alias := object.union(extra, {"Condition": detection_exception})
	detection_has(array.concat(detection_statements, [no_alias]), "[PLAN-ORG-12] deny-detection-stop の文が kms:putkeypolicy を key について、決定の条件の演算子")
}

test_violation_detection_read_action_on_wildcard if {
	s := detection_statements[0]
	stmt := with_key(s, "Action", array.concat(s.Action, ["guardduty:GetFindings"]))
	detection_has(detection_with(0, stmt), "[PLAN-ORG-12] deny-detection-stop が、その文の Resource について決定に無い Action guardduty:getfindings を拒みます")
}

test_violation_detection_action_of_another_service_on_role if {
	s := detection_statements[10]
	stmt := with_key(s, "Action", array.concat(s.Action, ["sts:AssumeRole"]))
	detection_has(detection_with(10, stmt), "[PLAN-ORG-12] deny-detection-stop が、その文の Resource について決定に無い Action sts:assumerole を拒みます")
}

test_violation_detection_not_resource if {
	extra := {"Sid": "Extra", "Effect": "Deny", "Action": ["logs:DeleteLogGroup"], "NotResource": "arn:aws:logs:*:*:log-group:x", "Condition": detection_exception}
	detection_has(array.concat(detection_statements, [extra]), "[PLAN-ORG-12] deny-detection-stop の文が NotResource を使っています")
}

# 宣言から消えると PLAN-ORG-12 が黙るので、宣言に在ることを 00 が見る。
test_violation_detection_not_declared if {
	d := with_key(decl, "policies", object.remove(decl.policies, ["deny-detection-stop"]))
	fixture.has("[PLAN-ORG-00] 宣言の policies に deny-detection-stop がありません", p.deny) with input as valid with data.policy_plan as pp(d)
}

test_violation_detection_attachments_not_declared if {
	d := with_key(decl, "attachments", object.remove(decl.attachments, ["deny-detection-stop"]))
	fixture.has("[PLAN-ORG-00] 宣言の attachments に deny-detection-stop の付け先の空でない並びがありません", p.deny) with input as valid with data.policy_plan as pp(d)
}

test_violation_detection_attached_outside_declaration if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("deny-detection-stop", target_ids.Security)]))
	fixture.has("[PLAN-ORG-01] policy deny-detection-stop の付け先", p.deny) with input as inp with data.policy_plan as pp(decl)
}

test_violation_detection_security_account_unknown if {
	fixture.has("[PLAN-ORG-12] deny-detection-stop の例外に使う security のアカウントの ID が plan で決まりません", p.deny) with input as detection_plan_with(detection_statements, null) with data.policy_plan as pp(detection_decl)
	d := with_key(detection_decl, "accounts", object.remove(decl.accounts, ["security"]))
	fixture.has("[PLAN-ORG-12] deny-detection-stop の例外に使う security のアカウントの ID が plan で決まりません", p.deny) with input as detection_plan_with(detection_statements, "123456789012") with data.policy_plan as pp(d)
}

test_violation_detection_empty_statement if {
	detection_has([], "[PLAN-ORG-12] deny-detection-stop が guardduty:deletedetector を any について拒んでいません")
}

# Inspector の有効化の policy（PLAN-ORG-13 と、Inspector の policy に掛かる PLAN-ORG-00・-01・-02）。
base_without_inspector := [c | some c in base; c.address != inspector_address]

inspector_rcs(doc) := array.concat(
	array.concat(base_without_inspector, [inspector_policy(inspector_address, doc)]),
	array.concat([policy(k, d) | some k, d in valid_docs], valid_attachments),
)

inspector_input(doc) := fixture.plan(inspector_rcs(doc))

inspector_msgs(inp, d) := msgs if {
	msgs := p.deny with input as inp with data.policy_plan as pp(d)
}

only(msgs, id) if {
	count(msgs) > 0
	every m in msgs {
		startswith(m, id)
	}
}

# object.union は object を再帰的に重ねるので、差し替える key を先に外す。
with_enablement(k, v) := {"inspector": {"enablement": with_key(valid_inspector_doc.inspector.enablement, k, v)}}

without_enablement(k) := {"inspector": {"enablement": object.remove(valid_inspector_doc.inspector.enablement, [k])}}

with_code(v) := with_enablement("lambda_standard_scanning", with_key(valid_inspector_doc.inspector.enablement.lambda_standard_scanning, "lambda_code_scanning", v))

org_with(types) := change("module.o.aws_organizations_organization.this", "aws_organizations_organization", {"id": "o-exampleorg1", "master_account_id": management_id, "roots": [{"id": "r-exam"}], "enabled_policy_types": types})

replace_org(rcs, org) := [x | some c in rcs; x := {true: org, false: c}[c.address == "module.o.aws_organizations_organization.this"]]

test_pass_inspector_shape if {
	count(inspector_msgs(inspector_input(valid_inspector_doc), decl)) == 0
}

test_violation_inspector_not_declared if {
	d := object.union(object.remove(decl, ["policies"]), {"policies": object.remove(decl.policies, ["inspector-scans"])})
	fixture.has("[PLAN-ORG-00] 宣言の policies に inspector-scans がありません", inspector_msgs(inspector_input(valid_inspector_doc), d))
}

test_violation_inspector_attachments_not_declared if {
	d := with_key(decl, "attachments", object.remove(decl.attachments, ["inspector-scans"]))
	fixture.has("[PLAN-ORG-00] 宣言の attachments に inspector-scans の付け先の空でない並びがありません", inspector_msgs(inspector_input(valid_inspector_doc), d))
}

test_violation_inspector_attachments_empty if {
	d := with_key(decl, "attachments", object.union(decl.attachments, {"inspector-scans": []}))
	fixture.has("[PLAN-ORG-00] 宣言の attachments に inspector-scans の付け先の空でない並びがありません", inspector_msgs(inspector_input(valid_inspector_doc), d))
}

test_violation_inspector_missing_from_plan if {
	inp := fixture.plan(array.concat(base_without_inspector, array.concat([policy(k, d) | some k, d in valid_docs], [a | some a in valid_attachments; a.change.after.policy_id != "p-inspector-scans"])))
	fixture.has(sprintf("[PLAN-ORG-00] 宣言した %s が入力にありません", [inspector_address]), inspector_msgs(inp, decl))
}

test_violation_inspector_content_unreadable if {
	rc := change(inspector_address, "aws_organizations_policy", {"id": "p-inspector-scans", "type": "INSPECTOR_POLICY", "content": "{not json"})
	inp := fixture.plan(array.concat(array.concat(base_without_inspector, [rc]), array.concat([policy(k, d) | some k, d in valid_docs], valid_attachments)))
	fixture.has("[PLAN-ORG-00] policy inspector-scans の文書が plan で決まらないか、JSON として読めません", inspector_msgs(inp, decl))
}

test_violation_inspector_declaration_shape if {
	every d in [
		object.remove(decl, ["inspector"]),
		with_key(decl, "inspector", {"scan_types": [], "lambda_code_unavailable_regions": ["us-west-1"]}),
		with_key(decl, "inspector", {"scan_types": ["ec2_scanning"]}),
		with_key(decl, "inspector", {"scan_types": "ec2_scanning", "lambda_code_unavailable_regions": []}),
	] {
		fixture.has("[PLAN-ORG-00] 宣言 organization_baseline.inspector", inspector_msgs(inspector_input(valid_inspector_doc), d))
	}
}

test_violation_default_regions_missing if {
	every pp_value in [{"organization_baseline": decl}, {"organization_baseline": decl, "default_regions": {"aws": []}}] {
		fixture.has("[PLAN-ORG-00] 宣言 default_regions.aws", p.deny) with input as inspector_input(valid_inspector_doc) with data.policy_plan as pp_value
	}
}

# 付けずに作った2個目を数える理由は organization_baseline_scp.rego の PLAN-ORG-13 が持つ。
test_violation_second_inspector_policy if {
	other := inspector_policy("module.o.aws_organizations_policy.this[\"inspector-extra\"]", valid_inspector_doc)
	inp := fixture.plan(array.concat(inspector_rcs(valid_inspector_doc), [object.union(other, {"change": object.union(other.change, {"after": object.union(other.change.after, {"id": "p-inspector-extra"})})})]))
	only(inspector_msgs(inp, decl), "[PLAN-ORG-13] Inspector の policy module.o.aws_organizations_policy.this[\"inspector-extra\"]")
}

test_violation_inspector_in_two_inputs if {
	inp := array.concat(inspector_input(valid_inspector_doc), [{"path": "q.json", "contents": {"resource_changes": [inspector_policy(inspector_address, valid_inspector_doc)]}}])
	fixture.has("[PLAN-ORG-13] 宣言の inspector-scans が、種類 INSPECTOR_POLICY の policy として入力にちょうど1つありません", inspector_msgs(inp, decl))
}

test_violation_inspector_type_not_enabled if {
	rcs := replace_org(inspector_rcs(valid_inspector_doc), org_with(["DECLARATIVE_POLICY_EC2", "GUARDDUTY_POLICY", "RESOURCE_CONTROL_POLICY", "SERVICE_CONTROL_POLICY"]))
	only(inspector_msgs(fixture.plan(rcs), decl), sprintf("[PLAN-ORG-13] policy %s の種類 INSPECTOR_POLICY が", [inspector_address]))
}

test_violation_enabled_policy_types_unknown if {
	org := change("module.o.aws_organizations_organization.this", "aws_organizations_organization", {"id": "o-exampleorg1", "master_account_id": management_id, "roots": [{"id": "r-exam"}]})
	only(inspector_msgs(fixture.plan(replace_org(inspector_rcs(valid_inspector_doc), org)), decl), "[PLAN-ORG-13] 組織の enabled_policy_types が plan で決まらないか")
}

test_violation_undeclared_policy_type_unknown if {
	rc := change("module.o.aws_organizations_policy.this[\"extra\"]", "aws_organizations_policy", {"id": "p-extra", "content": json.marshal(valid_inspector_doc)})
	fixture.has("[PLAN-ORG-00] policy module.o.aws_organizations_policy.this[\"extra\"] の種類が", inspector_msgs(fixture.plan(array.concat(inspector_rcs(valid_inspector_doc), [rc])), decl))
}

test_violation_inspector_document_shape if {
	every doc in [
		{},
		object.union(valid_inspector_doc, {"other": {}}),
		{"inspector": object.union(valid_inspector_doc.inspector, {"delegated_admin": {}})},
		{"inspector": {"enablement": "all"}},
	] {
		only(inspector_msgs(inspector_input(doc), decl), "[PLAN-ORG-13]")
	}
}

# 空の文書でも、enablement の形の誤りを名指す（enablement が未定義のまま not で黙らない）。
test_violation_inspector_empty_document if {
	fixture.has("[PLAN-ORG-13] inspector-scans の文書の enablement が object ではありません", inspector_msgs(inspector_input({}), decl))
}

test_violation_inspector_scan_types if {
	every doc in [
		without_enablement("ecr_scanning"),
		with_enablement("ami_scanning", inspector_scan(default_regions.aws)),
		with_enablement("lambda_code_scanning", inspector_scan(["ap-northeast-1", "us-east-1"])),
		with_enablement("lambda_standard_scanning", inspector_scan(default_regions.aws)),
		with_enablement("ec2_scanning", object.union(inspector_scan(default_regions.aws), {"lambda_code_scanning": inspector_scan(["us-east-1"])})),
	] {
		only(inspector_msgs(inspector_input(doc), decl), "[PLAN-ORG-13]")
	}
}

test_violation_inspector_region_lists if {
	every v in [
		{"enable_in_regions": {"@@assign": used_regions}},
		{"enable_in_regions": {"@@assign": "ap-northeast-1"}, "disable_in_regions": {"@@assign": []}},
		{"enable_in_regions": {"@@append": used_regions}, "disable_in_regions": {"@@assign": []}},
		{"enable_in_regions": {"@@assign": used_regions, "@@operators_allowed_for_child_policies": ["@@none"]}, "disable_in_regions": {"@@assign": []}},
		{"enable_in_regions": {"@@assign": used_regions}, "disable_in_regions": {"@@assign": ["us-west-1"]}},
		inspector_scan(["ALL_SUPPORTED"]),
		inspector_scan(["af-south-1", "ap-northeast-1", "us-east-1", "us-west-1"]),
		inspector_scan(["ap-northeast-1"]),
		inspector_scan(default_regions.aws),
		inspector_scan(["ap-northeast-1", "us-east-1", "us-east-1"]),
	] {
		only(inspector_msgs(inspector_input(with_enablement("ec2_scanning", v)), decl), "[PLAN-ORG-13] inspector-scans の ec2_scanning")
	}
}

test_violation_inspector_code_regions if {
	every v in [
		inspector_scan(default_regions.aws),
		inspector_scan(["ap-northeast-1"]),
		{"enable_in_regions": {"@@assign": ["ap-northeast-1", "us-east-1"]}, "disable_in_regions": {"@@assign": ["us-west-1"]}},
	] {
		only(inspector_msgs(inspector_input(with_code(v)), decl), "[PLAN-ORG-13] inspector-scans の lambda_standard_scanning.lambda_code_scanning")
	}
}

# enable_in_regions が正しいときに、disable_in_regions が空でないことだけで落ちる。
test_violation_inspector_disable_regions_alone if {
	v := {"enable_in_regions": {"@@assign": used_regions}, "disable_in_regions": {"@@assign": ["us-west-1"]}}
	msgs := inspector_msgs(inspector_input(with_enablement("ec2_scanning", v)), decl)
	only(msgs, "[PLAN-ORG-13] inspector-scans の ec2_scanning の disable_in_regions が空ではありません")
}

# 期待は宣言の used_regions を読む。東京の写しを直書きした実装を、別の使うリージョンの宣言で落とす。us-west-1 は
# テストの宣言で Lambda code の提供の無いリージョンなので、code は us-east-1 だけになる。
west_decl := json.patch(decl, [{"op": "replace", "path": "/unused_regions/used_regions", "value": ["us-east-1", "us-west-1"]}])

west_inspector_doc := {"inspector": {"enablement": {
	"ec2_scanning": inspector_scan(["us-east-1", "us-west-1"]),
	"ecr_scanning": inspector_scan(["us-east-1", "us-west-1"]),
	"lambda_standard_scanning": object.union(inspector_scan(["us-east-1", "us-west-1"]), {"lambda_code_scanning": inspector_scan(["us-east-1"])}),
}}}

org13(msgs) := {m | some m in msgs; startswith(m, "[PLAN-ORG-13]")}

test_pass_inspector_follows_declared_used_regions if {
	count(org13(inspector_msgs(inspector_input(west_inspector_doc), west_decl))) == 0
}

# 正しい文書から scan type ごとに enable_in_regions だけを壊し、その scan type の不一致だけが出ることを見る。
west_enablement := west_inspector_doc.inspector.enablement

with_enable(entry, regions) := object.union(entry, {"enable_in_regions": {"@@assign": regions}})

# 足りないだけ（us-west-1 を除く）と、余るだけ（ap-northeast-1 を足す）を別々に壊す。
test_violation_inspector_each_scan_type_follows_declared_used_regions if {
	every regions in [["us-east-1"], ["ap-northeast-1", "us-east-1", "us-west-1"]] {
		every name, doc in {
			"ec2_scanning": {"inspector": {"enablement": object.union(west_enablement, {"ec2_scanning": with_enable(west_enablement.ec2_scanning, regions)})}},
			"ecr_scanning": {"inspector": {"enablement": object.union(west_enablement, {"ecr_scanning": with_enable(west_enablement.ecr_scanning, regions)})}},
			"lambda_standard_scanning": {"inspector": {"enablement": object.union(west_enablement, {"lambda_standard_scanning": with_enable(west_enablement.lambda_standard_scanning, regions)})}},
		} {
			msgs := org13(inspector_msgs(inspector_input(doc), west_decl))
			count(msgs) == 1
			some m in msgs
			startswith(m, sprintf("[PLAN-ORG-13] inspector-scans の %s の enable_in_regions が", [name]))
		}
	}
	every code in [[], ["us-east-1", "us-west-1"]] {
		doc := {"inspector": {"enablement": object.union(west_enablement, {"lambda_standard_scanning": object.union(west_enablement.lambda_standard_scanning, {"lambda_code_scanning": inspector_scan(code)})})}}
		msgs := org13(inspector_msgs(inspector_input(doc), west_decl))
		count(msgs) == 1
		some m in msgs
		startswith(m, "[PLAN-ORG-13] inspector-scans の lambda_standard_scanning.lambda_code_scanning の enable_in_regions が")
	}
}

# 使うリージョンが Lambda code scanning の提供の無いリージョンを含めば、code の scan だけがそれを外す。
test_pass_inspector_code_excludes_unavailable_used_region if {
	d := with_key(decl, "inspector", {"scan_types": decl.inspector.scan_types, "lambda_code_unavailable_regions": ["ap-northeast-1", "us-west-1"]})
	count(inspector_msgs(inspector_input(with_code(inspector_scan(["us-east-1"]))), d)) == 0
	only(inspector_msgs(inspector_input(valid_inspector_doc), d), "[PLAN-ORG-13] inspector-scans の lambda_standard_scanning.lambda_code_scanning")
}

test_violation_inspector_code_missing if {
	doc := with_enablement("lambda_standard_scanning", inspector_scan(default_regions.aws))
	fixture.has("[PLAN-ORG-13] inspector-scans に lambda_standard_scanning.lambda_code_scanning がありません", inspector_msgs(inspector_input(doc), decl))
}

test_violation_code_unavailable_outside_regions if {
	d := with_key(decl, "inspector", {"scan_types": decl.inspector.scan_types, "lambda_code_unavailable_regions": ["us-west-1", "af-south-1"]})
	fixture.has("[PLAN-ORG-13] 宣言の lambda_code_unavailable_regions に default_regions.aws の外のリージョン", inspector_msgs(inspector_input(valid_inspector_doc), d))
}

test_violation_inspector_attached_to_undeclared_target if {
	inp := fixture.plan(array.concat(inspector_rcs(valid_inspector_doc), [attachment("inspector-scans", target_ids.Security)]))
	only(inspector_msgs(inp, decl), "[PLAN-ORG-01] policy inspector-scans の付け先")
}

test_violation_inspector_attached_twice if {
	inp := fixture.plan(array.concat(inspector_rcs(valid_inspector_doc), [change("module.o.aws_organizations_policy_attachment.this[\"inspector-scans/again\"]", "aws_organizations_policy_attachment", {"policy_id": "p-inspector-scans", "target_id": target_ids.Sandbox})]))
	fixture.has("[PLAN-ORG-01] policy inspector-scans が同じ付け先に2回付いています", inspector_msgs(inp, decl))
}

test_violation_inspector_attached_to_root if {
	d := with_key(decl, "attachments", object.union(decl.attachments, {"inspector-scans": ["Sandbox", "PolicyStaging", "Root"]}))
	inp := fixture.plan(array.concat(inspector_rcs(valid_inspector_doc), [attachment("inspector-scans", target_ids.Root)]))
	only(inspector_msgs(inp, d), "[PLAN-ORG-02] Root に inspector-scans が付いています")
}

# GuardDuty の有効化の policy（PLAN-ORG-14 と、GuardDuty の policy に掛かる PLAN-ORG-00・-01）。
base_without_guardduty := [c | some c in base; c.address != guardduty_address]

guardduty_rcs(doc) := array.concat(
	array.concat(base_without_guardduty, [guardduty_policy(guardduty_address, doc)]),
	array.concat([policy(k, d) | some k, d in valid_docs], valid_attachments),
)

guardduty_input(doc) := fixture.plan(guardduty_rcs(doc))

with_region(r, block) := {"guardduty": {"enablement": with_key(valid_guardduty_doc.guardduty.enablement, r, block)}}

org14(msgs) := {m | some m in msgs; startswith(m, "[PLAN-ORG-14]")}

test_pass_guardduty_shape if {
	count(inspector_msgs(guardduty_input(valid_guardduty_doc), decl)) == 0
}

test_violation_guardduty_not_declared if {
	d := with_key(decl, "policies", object.remove(decl.policies, ["guardduty-enablement"]))
	fixture.has("[PLAN-ORG-00] 宣言の policies に guardduty-enablement がありません", inspector_msgs(guardduty_input(valid_guardduty_doc), d))
}

test_violation_guardduty_attachments_not_declared if {
	d := with_key(decl, "attachments", object.remove(decl.attachments, ["guardduty-enablement"]))
	fixture.has("[PLAN-ORG-00] 宣言の attachments に guardduty-enablement の付け先の空でない並びがありません", inspector_msgs(guardduty_input(valid_guardduty_doc), d))
}

test_violation_guardduty_declaration_shape if {
	every d in [
		object.remove(decl, ["guardduty"]),
		with_key(decl, "guardduty", {"features": [], "runtime_agents": guardduty_agents}),
		with_key(decl, "guardduty", {"features": guardduty_features}),
		with_key(decl, "guardduty", {"features": "foundational", "runtime_agents": guardduty_agents}),
		with_key(decl, "guardduty", {"features": [f | some f in guardduty_features; f != "foundational"], "runtime_agents": guardduty_agents}),
		with_key(decl, "guardduty", {"features": array.concat(guardduty_features, ["runtime_monitoring"]), "runtime_agents": guardduty_agents}),
		with_key(decl, "guardduty", {"features": array.concat(guardduty_features, ["foundational"]), "runtime_agents": guardduty_agents}),
		with_key(decl, "guardduty", {"features": array.concat(guardduty_features, [""]), "runtime_agents": guardduty_agents}),
		with_key(decl, "guardduty", {"features": guardduty_features, "runtime_agents": array.concat(guardduty_agents, ["ec2_agent_management"])}),
		with_key(decl, "guardduty", {"features": guardduty_features, "runtime_agents": []}),
	] {
		fixture.has("[PLAN-ORG-00] 宣言 organization_baseline.guardduty", inspector_msgs(guardduty_input(valid_guardduty_doc), d))
	}
}

test_violation_guardduty_missing_from_plan if {
	inp := fixture.plan(array.concat(base_without_guardduty, array.concat([policy(k, d) | some k, d in valid_docs], [a | some a in valid_attachments; a.change.after.policy_id != "p-guardduty-enablement"])))
	fixture.has(sprintf("[PLAN-ORG-00] 宣言した %s が入力にありません", [guardduty_address]), inspector_msgs(inp, decl))
}

test_violation_second_guardduty_policy if {
	other := guardduty_policy("module.o.aws_organizations_policy.this[\"guardduty-extra\"]", valid_guardduty_doc)
	inp := fixture.plan(array.concat(guardduty_rcs(valid_guardduty_doc), [object.union(other, {"change": object.union(other.change, {"after": object.union(other.change.after, {"id": "p-guardduty-extra"})})})]))
	only(inspector_msgs(inp, decl), "[PLAN-ORG-14] GuardDuty の policy module.o.aws_organizations_policy.this[\"guardduty-extra\"]")
}

test_violation_guardduty_in_two_inputs if {
	inp := array.concat(guardduty_input(valid_guardduty_doc), [{"path": "q.json", "contents": {"resource_changes": [guardduty_policy(guardduty_address, valid_guardduty_doc)]}}])
	fixture.has("[PLAN-ORG-14] 宣言の guardduty-enablement が、種類 GUARDDUTY_POLICY の policy として入力にちょうど1つありません", inspector_msgs(inp, decl))
}

# 宣言の address に別の型の policy が1つだけ在る形を、件数の規則が落とす。
test_violation_guardduty_declared_address_other_type if {
	other := change(guardduty_address, "aws_organizations_policy", {"id": "p-guardduty-enablement", "name": "tabp-guardduty-enablement", "type": "DECLARATIVE_POLICY_EC2", "content": json.marshal(valid_guardduty_doc)})
	inp := fixture.plan(array.concat(array.concat(base_without_guardduty, [other]), array.concat([policy(k, d) | some k, d in valid_docs], valid_attachments)))
	fixture.has("[PLAN-ORG-14] 宣言の guardduty-enablement が、種類 GUARDDUTY_POLICY の policy として入力にちょうど1つありません", inspector_msgs(inp, decl))
}

test_violation_guardduty_type_not_enabled if {
	rcs := replace_org(guardduty_rcs(valid_guardduty_doc), org_with(["DECLARATIVE_POLICY_EC2", "INSPECTOR_POLICY", "RESOURCE_CONTROL_POLICY", "SERVICE_CONTROL_POLICY"]))
	only(inspector_msgs(fixture.plan(rcs), decl), sprintf("[PLAN-ORG-13] policy %s の種類 GUARDDUTY_POLICY が", [guardduty_address]))
}

test_violation_guardduty_document_shape if {
	every doc, want in {
		json.marshal(object.union(valid_guardduty_doc, {"other": {}})): "[PLAN-ORG-14] guardduty-enablement の文書の最上位が guardduty だけではありません",
		json.marshal({"guardduty": object.union(valid_guardduty_doc.guardduty, {"auto_enable": {}})}): "[PLAN-ORG-14] guardduty-enablement の文書の guardduty が enablement だけを持ちません",
		json.marshal({"guardduty": {"enablement": "all"}}): "[PLAN-ORG-14] guardduty-enablement の文書の enablement が object ではありません",
	} {
		msgs := org14(inspector_msgs(guardduty_input(json.unmarshal(doc)), decl))
		count(msgs) == 1
		some m in msgs
		startswith(m, want)
	}
	empty := org14(inspector_msgs(guardduty_input({}), decl))
	every want in [
		"[PLAN-ORG-14] guardduty-enablement の文書の最上位が guardduty だけではありません",
		"[PLAN-ORG-14] guardduty-enablement の文書の guardduty が enablement だけを持ちません",
		"[PLAN-ORG-14] guardduty-enablement の文書の enablement が object ではありません",
	] {
		some m in empty
		startswith(m, want)
	}
}

# 中身はリージョンごとに見る。東京のブロックだけを壊す。
test_violation_guardduty_block_in_each_region if {
	block := with_key(guardduty_block, "ebs_malware_protection", {"status": {"@@assign": "disabled"}})
	only(inspector_msgs(guardduty_input(with_region("ap-northeast-1", block)), decl), "[PLAN-ORG-14] guardduty-enablement の ap-northeast-1 のブロックが")
}

# 期待のブロックは宣言から組む。保護プランを1つ減らした宣言では、元の文書を落とし、減らした文書を通す。
test_guardduty_block_follows_declaration if {
	fewer := [f | some f in guardduty_features; f != "ai_protection"]
	d := with_key(decl, "guardduty", {"features": fewer, "runtime_agents": guardduty_agents})
	fixture.has("[PLAN-ORG-14] guardduty-enablement の us-east-1 のブロックが", inspector_msgs(guardduty_input(valid_guardduty_doc), d))
	smaller := object.remove(guardduty_block, ["ai_protection"])
	count(org14(inspector_msgs(guardduty_input({"guardduty": {"enablement": {r: smaller | some r in used_regions}}}), d))) == 0
}

# default は集合の外と将来のリージョンに当たる。使うリージョンの過不足も落とす。
test_violation_guardduty_region_blocks if {
	enablement := valid_guardduty_doc.guardduty.enablement
	every doc in [
		{"guardduty": {"enablement": object.union(enablement, {"default": guardduty_block})}},
		{"guardduty": {"enablement": {"default": guardduty_block}}},
		{"guardduty": {"enablement": object.remove(enablement, ["us-east-1"])}},
		{"guardduty": {"enablement": object.union(enablement, {"us-west-1": guardduty_block})}},
	] {
		msgs := org14(inspector_msgs(guardduty_input(doc), decl))
		count(msgs) > 0
		every m in msgs {
			startswith(m, "[PLAN-ORG-14] guardduty-enablement のブロック")
		}
	}
}

# 期待は宣言の used_regions を読む。東京の写しを直書きした実装を、別の使うリージョンの宣言で落とす。
test_pass_guardduty_follows_declared_used_regions if {
	doc := {"guardduty": {"enablement": {r: guardduty_block | some r in ["us-east-1", "us-west-1"]}}}
	count(org14(inspector_msgs(guardduty_input(doc), west_decl))) == 0
	fixture.has("[PLAN-ORG-14] guardduty-enablement のブロック", inspector_msgs(guardduty_input(valid_guardduty_doc), west_decl))
}

test_violation_guardduty_block_contents if {
	runtime := guardduty_block.runtime_monitoring
	every block in [
		object.remove(guardduty_block, ["ai_protection"]),
		object.remove(guardduty_block, ["runtime_monitoring"]),
		with_key(guardduty_block, "s3_data_events", {"status": {"@@assign": "disabled"}}),
		with_key(guardduty_block, "foundational", {"status": "enabled"}),
		with_key(guardduty_block, "foundational", {"status": {"@@assign": "enabled", "@@operators_allowed_for_child_policies": ["@@none"]}}),
		with_key(guardduty_block, "rds_data_risk", on),
		with_key(guardduty_block, "runtime_monitoring", object.remove(runtime, ["additional_configuration"])),
		with_key(guardduty_block, "runtime_monitoring", with_key(runtime, "additional_configuration", object.remove(runtime.additional_configuration, ["ecs_fargate_agent_management"]))),
		with_key(guardduty_block, "runtime_monitoring", with_key(runtime, "additional_configuration", with_key(runtime.additional_configuration, "ec2_agent_management", {"status": {"@@assign": "disabled"}}))),
	] {
		only(inspector_msgs(guardduty_input(with_region("us-east-1", block)), decl), "[PLAN-ORG-14] guardduty-enablement の us-east-1 のブロックが")
	}
}

test_violation_guardduty_attached_to_undeclared_target if {
	inp := fixture.plan(array.concat(guardduty_rcs(valid_guardduty_doc), [attachment("guardduty-enablement", target_ids.Prod)]))
	only(inspector_msgs(inp, decl), "[PLAN-ORG-01] policy guardduty-enablement の付け先")
}

test_violation_guardduty_attached_to_root if {
	d := with_key(decl, "attachments", object.union(decl.attachments, {"guardduty-enablement": ["Security", "Workloads", "Sandbox", "PolicyStaging", "Management", "Root"]}))
	inp := fixture.plan(array.concat(guardduty_rcs(valid_guardduty_doc), [attachment("guardduty-enablement", target_ids.Root)]))
	only(inspector_msgs(inp, d), "[PLAN-ORG-02] Root に guardduty-enablement が付いています")
}

# 宣言を保ったまま、実際の付けから1つを落とす（organization-baseline/ADR-0101 決定14）。
guardduty_without(target) := fixture.plan(array.concat(
	array.concat(base_without_guardduty, [guardduty_policy(guardduty_address, valid_guardduty_doc)]),
	array.concat([policy(k, d) | some k, d in valid_docs], [a | some a in valid_attachments; not dropped_attachment(a, target)]),
))

dropped_attachment(a, target) if {
	a.change.after.policy_id == "p-guardduty-enablement"
	a.change.after.target_id == target_ids[target]
}

test_valid_guardduty_attached_to_management if {
	some a in valid_attachments
	a.change.after.policy_id == "p-guardduty-enablement"
	a.change.after.target_id == management_id
	count(inspector_msgs(valid, decl)) == 0
}

test_violation_guardduty_attachment_dropped if {
	every target in ["Security", "Workloads", "Management"] {
		only(inspector_msgs(guardduty_without(target), decl), "[PLAN-ORG-01] policy guardduty-enablement の付け先")
	}
}

test_violation_other_policy_attached_to_management if {
	inp := fixture.plan(array.concat(guardduty_rcs(valid_guardduty_doc), [attachment("deny-root-user", management_id)]))
	only(inspector_msgs(inp, decl), "[PLAN-ORG-01] policy deny-root-user の付け先")
}

sandbox_id := [c.change.after.id | some c in base; c.address == sandbox_address][0]

test_violation_management_id_is_member if {
	rcs := [x |
		some c in guardduty_rcs(valid_guardduty_doc)
		x := {true: with_key(c, "change", with_key(c.change, "after", with_key(c.change.after, "master_account_id", sandbox_id))), false: c}[c.address == "module.o.aws_organizations_organization.this"]
	]
	fixture.has("[PLAN-ORG-00] 組織の管理アカウントの ID が、宣言のメンバーアカウントの ID と同じです", inspector_msgs(fixture.plan(rcs), decl))
}

# plan の付け先の ID が宣言の名前と同じ文字列でも、管理アカウントへの付けとは読まない。
test_violation_management_name_as_target_id if {
	inp := fixture.plan(array.concat(
		array.concat(base_without_guardduty, [guardduty_policy(guardduty_address, valid_guardduty_doc)]),
		array.concat([policy(k, d) | some k, d in valid_docs], array.concat([a | some a in valid_attachments; not dropped_attachment(a, "Management")], [attachment("guardduty-enablement", "Management")])),
	))
	only(inspector_msgs(inp, decl), "[PLAN-ORG-01] policy guardduty-enablement の付け先")
}

# policy の本体と宣言を残し、GuardDuty の付けだけを全部消すと、実際の付け先を空の集合として報告する。
test_violation_guardduty_all_attachments_dropped if {
	inp := fixture.plan(array.concat(
		array.concat(base_without_guardduty, [guardduty_policy(guardduty_address, valid_guardduty_doc)]),
		array.concat([policy(k, d) | some k, d in valid_docs], [a | some a in valid_attachments; a.change.after.policy_id != "p-guardduty-enablement"]),
	))
	msgs := inspector_msgs(inp, decl)
	only(msgs, "[PLAN-ORG-01] policy guardduty-enablement の付け先 set() が宣言")
}

# 正しい直の付けを残したまま、宣言の名前と同じ文字列の付け先 ID を足すと、印を付けた付け先が集合に残る。
test_violation_extra_raw_name_target_kept_with_mark if {
	every name in ["Management", "Security"] {
		inp := fixture.plan(array.concat(guardduty_rcs(valid_guardduty_doc), [attachment("guardduty-enablement", name)]))
		msgs := inspector_msgs(inp, decl)
		only(msgs, "[PLAN-ORG-01] policy guardduty-enablement の付け先")
		some m in msgs
		contains(m, sprintf("%s（付け先の ID として解けない）", [name]))
	}
}
