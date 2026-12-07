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
	},
	"accounts": {
		"log-archive": {"address": "module.o.aws_organizations_account.this[\"log-archive\"]", "ou": "PolicyStaging"},
		"security": {"address": security_account, "ou": "Security"},
	},
	"policies": {k: sprintf("module.o.aws_organizations_policy.this[%q]", [k]) | some k in policy_keys},
	"attachments": {
		"deny-leave-and-close": ["Root"],
		"deny-root-user": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"deny-state-write": ["PolicyStaging"],
		"protect-governance-roles": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"deny-guardduty-stop": ["Sandbox", "PolicyStaging"],
		"deny-baseline-stop": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"deny-enable-region": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"protect-log-vault": ["Security"],
		"data-perimeter-prod-resources": ["PolicyStaging"],
		"data-perimeter-org-principals": ["Security", "Workloads", "Sandbox", "PolicyStaging"],
		"data-perimeter-prod-principals": ["Prod"],
		"deny-detection-stop": ["PolicyStaging"],
	},
	"assume_root_task_actions": ["s3:DeleteBucketPolicy", "s3:PutBucketPolicy", "sqs:SetQueueAttributes"],
	"break_glass": {"role": "module.b.aws_iam_role.this"},
}

policy_keys := [
	"deny-leave-and-close", "deny-root-user", "deny-state-write", "protect-governance-roles", "deny-guardduty-stop",
	"deny-baseline-stop", "deny-enable-region", "protect-log-vault",
	"data-perimeter-prod-resources", "data-perimeter-org-principals", "data-perimeter-prod-principals",
	"deny-detection-stop",
]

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

# policies.tf の9つの文と同じ形。
vault_statements := [
	{"Sid": "Bucket", "Effect": "Deny", "Action": vault_bucket_actions, "Resource": "arn:aws:s3:::tabp-log-archive-audit-*", "Condition": object.union(vault_exception, {"Null": {"aws:AssumedRoot": "true"}})},
	{"Sid": "Key", "Effect": "Deny", "Action": ["kms:CreateGrant", "kms:DisableKey", "kms:DisableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"], "Resource": "arn:aws:kms:*:*:key/*", "Condition": object.union(vault_exception, {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-log-archive-audit*"}})},
	{"Sid": "Alias", "Effect": "Deny", "Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"], "Resource": "arn:aws:kms:*:*:alias/tabp-log-archive-audit*", "Condition": vault_exception},
	{"Sid": "Log", "Effect": "Deny", "Action": vault_log_actions, "Resource": vault_log_resources, "Condition": vault_exception},
	{"Sid": "ResourcePolicy", "Effect": "Deny", "Action": ["logs:DeleteResourcePolicy", "logs:PutResourcePolicy"], "Resource": "*", "Condition": object.union(vault_exception, {"StringEquals": {"aws:PrincipalAccount": "222222222222"}})},
	{"Sid": "Alarm", "Effect": "Deny", "Action": ["cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutAlarmMuteRule", "cloudwatch:PutLogAlarm", "cloudwatch:PutMetricAlarm", "cloudwatch:SetAlarmState"], "Resource": "arn:aws:cloudwatch:*:*:alarm:tabp-log-archive-audit*", "Condition": vault_exception},
	{"Sid": "Inventory", "Effect": "Deny", "Action": "s3:PutInventoryConfiguration", "Resource": "arn:aws:s3:::tabp-log-archive-audit-*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-log-archive-ci-apply", vault_batch_replication]}}},
	{"Sid": "Role", "Effect": "Deny", "Action": vault_role_actions, "Resource": "arn:aws:iam::*:role/tabp-log-archive-audit-*", "Condition": vault_exception},
	{"Sid": "ReplicationRolePass", "Effect": "Deny", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/tabp-log-archive-audit-cfg-replication", "Condition": vault_exception},
]

baseline_actions := [
	"access-analyzer:CreateArchiveRule", "access-analyzer:DeleteAnalyzer", "access-analyzer:UpdateArchiveRule",
	"config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel", "config:DeleteRetentionConfiguration",
	"config:PutConfigurationRecorder", "config:PutDeliveryChannel", "config:PutRetentionConfiguration",
	"config:StopConfigurationRecorder", "ec2:CreateVpcBlockPublicAccessExclusion", "ec2:DisableEbsEncryptionByDefault",
	"ec2:ModifyVpcBlockPublicAccessExclusion", "ec2:ModifyVpcBlockPublicAccessOptions",
	"elasticmapreduce:PutBlockPublicAccessConfiguration", "iam:CreateAccountAlias", "iam:DeleteAccountAlias",
	"s3:PutAccountPublicAccessBlock",
	"ssm:ResetServiceSetting", "ssm:UpdateServiceSetting",
]

change(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

bg_pattern := "arn:aws:iam::*:role/break-glass/tabp-break-glass"

prod_path := "o-exampleorg1/r-exam/ou-exam-workload/ou-exam-prodprod/"

valid_docs := {
	"deny-leave-and-close": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": ["account:CloseAccount", "organizations:LeaveOrganization"], "Resource": "*"}]},
	"deny-root-user": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:root"}, "Null": {"aws:AssumedRoot": "true"}}}]},
	"deny-state-write": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "arn:aws:s3:::tabp-*-tfstate-*/*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-dev-ci-apply", bg_pattern]}}}]},
	"protect-governance-roles": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": ["iam:Put*"], "Resource": bg_pattern}]},
	"deny-guardduty-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": ["guardduty:DeleteDetector"], "Resource": "*"}]},
	"deny-baseline-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": baseline_actions, "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-dev-ci-apply"]}}}]},
	"deny-enable-region": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "account:EnableRegion", "Resource": "*"}]},
	"protect-log-vault": {"Type": "SERVICE_CONTROL_POLICY", "Statement": vault_statements},
	"data-perimeter-prod-resources": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}}}]},
	"data-perimeter-org-principals": {"Type": "RESOURCE_CONTROL_POLICY", "Statement": [{"Sid": "Org", "Effect": "Deny", "Principal": "*", "Action": ["s3:*", "sts:AssumeRole"], "Resource": "*", "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-exampleorg1"}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}}]},
	"deny-detection-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": detection_statements},
	"data-perimeter-prod-principals": {"Type": "RESOURCE_CONTROL_POLICY", "Statement": [{"Sid": "Prod", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*", "Condition": {"ForAllValues:StringNotLike": {"aws:PrincipalOrgPaths": concat("", [prod_path, "*"])}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}}]},
}

ou(name, key, id) := change(sprintf("module.o.aws_organizations_organizational_unit.%s[%q]", [key, name]), "aws_organizations_organizational_unit", {"id": id, "name": name})

base := [
	change("module.o.aws_organizations_organization.this", "aws_organizations_organization", {"id": "o-exampleorg1", "roots": [{"id": "r-exam"}]}),
	ou("Security", "top", "ou-exam-security"),
	ou("Workloads", "top", "ou-exam-workload"),
	ou("Sandbox", "top", "ou-exam-sandboxx"),
	ou("PolicyStaging", "top", "ou-exam-staginga"),
	ou("Prod", "workloads", "ou-exam-prodprod"),
	change("module.b.aws_iam_role.this", "aws_iam_role", {"name": "tabp-break-glass", "path": "/break-glass/"}),
	change("module.o.aws_organizations_account.this[\"log-archive\"]", "aws_organizations_account", {"id": "222222222222", "parent_id": "ou-exam-staginga"}),
	change(security_account, "aws_organizations_account", {"id": "123456789012", "parent_id": "ou-exam-security"}),
]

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

target_ids := {
	"Root": "r-exam", "Security": "ou-exam-security", "Workloads": "ou-exam-workload", "Sandbox": "ou-exam-sandboxx",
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
	count(p.deny) == 0 with input as valid with data.policy_plan as {"organization_baseline": decl}
}

test_violation_missing_declaration if {
	fixture.has("[PLAN-ORG-00]", p.deny) with input as valid with data.policy_plan as {}
}

test_violation_declared_policy_missing if {
	inp := plan_with(object.remove(valid_docs, ["deny-root-user"]), valid_attachments)
	fixture.has("[PLAN-ORG-00]", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_extra_attachment_target if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("deny-root-user", target_ids.Prod)]))
	fixture.has("[PLAN-ORG-01]", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_missing_attachment if {
	inp := plan_with(valid_docs, [a | some a in valid_attachments; a.change.after.policy_id != "p-deny-root-user"])
	fixture.has("[PLAN-ORG-01]", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

# 最終の付け先に Sandbox を含まない SCP は、広げた後に PolicyStaging に残さない。
test_violation_scp_without_sandbox_left_on_policy_staging if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("protect-log-vault", target_ids.PolicyStaging)]))
	fixture.has("[PLAN-ORG-01] policy protect-log-vault の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_scp_missing_one_target if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-deny-root-user", "target_id": target_ids.Sandbox}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy deny-root-user の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

# 付け先が複数の RCP でも、付け先の集合が宣言と一致しなければ落とす（足す・残す・取り違える）。
test_violation_rcp_prod_principals_on_nonprod if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("data-perimeter-prod-principals", target_ids.NonProd)]))
	fixture.has("[PLAN-ORG-01] policy data-perimeter-prod-principals の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

# 最終の付け先に Sandbox を含まない RCP は、PolicyStaging に残さない。
test_violation_rcp_without_sandbox_left_on_policy_staging if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("data-perimeter-prod-principals", target_ids.PolicyStaging)]))
	fixture.has("[PLAN-ORG-01] policy data-perimeter-prod-principals の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

# 最終の付け先に Sandbox を含む RCP は、PolicyStaging からも外さない（organization-baseline/ADR-0101 決定4）。
test_violation_sandbox_rcp_missing_from_policy_staging if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-data-perimeter-org-principals", "target_id": target_ids.PolicyStaging}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy data-perimeter-org-principals の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_rcp_target_swapped if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-data-perimeter-org-principals", "target_id": target_ids.Sandbox}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, array.concat(kept, [attachment("data-perimeter-org-principals", target_ids.NonProd)]))
	fixture.has("[PLAN-ORG-01] policy data-perimeter-org-principals の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_other_policy_on_root if {
	d := object.union(decl, {"attachments": object.union(decl.attachments, {"deny-root-user": ["PolicyStaging", "Root"]})})
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("deny-root-user", "r-exam")]))
	fixture.has("[PLAN-ORG-02]", p.deny) with input as inp with data.policy_plan as {"organization_baseline": d}
}

test_violation_leave_and_close_with_condition if {
	docs := with_doc("deny-leave-and-close", {"Effect": "Deny", "Action": ["account:CloseAccount", "organizations:LeaveOrganization"], "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalAccount": "1"}}})
	fixture.has("[PLAN-ORG-02]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_root_user_blocks_assume_root if {
	docs := with_doc("deny-root-user", {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:root"}}})
	fixture.has("[PLAN-ORG-03]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_scp_blocks_bucket_policy_unlock if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector", "s3:*BucketPolicy"], "Resource": "*"})
	fixture.has("[PLAN-ORG-04]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_empty_task_actions if {
	fixture.has("[PLAN-ORG-04]", p.deny) with input as valid with data.policy_plan as {"organization_baseline": object.union(decl, {"assume_root_task_actions": []})}
}

test_violation_state_write_extra_exception if {
	docs := with_doc("deny-state-write", {"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/admin", bg_pattern]}}})
	fixture.has("[PLAN-ORG-05]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_state_write_without_break_glass if {
	docs := with_doc("deny-state-write", {"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-dev-ci-apply"]}}})
	fixture.has("[PLAN-ORG-05]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_break_glass_exempt_from_detection if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": bg_pattern}}})
	fixture.has("[PLAN-ORG-05]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

exec_pattern := "arn:aws:iam::*:role/stacksets-exec-*"

bg_with_exception := {"Effect": "Deny", "Action": ["iam:Put*"], "Resource": bg_pattern, "Condition": {"ArnNotLike": {"aws:PrincipalArn": exec_pattern}}}

exec_protection := {"Effect": "Deny", "Action": ["iam:Attach*", "iam:Create*", "iam:PassRole", "iam:Put*", "iam:Update*"], "Resource": exec_pattern}

with_statements(key, statements) := object.union(valid_docs, {key: {"Type": valid_docs[key].Type, "Statement": statements}})

governance_roles_messages(statements) := msgs if {
	msgs := p.deny with input as plan_with(with_statements("protect-governance-roles", statements), valid_attachments) with data.policy_plan as {"organization_baseline": decl}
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

test_violation_prod_resources_wrong_path if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": "o-exampleorg1/*"}}})
	fixture.has("[PLAN-ORG-07]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_rcp_blocks_web_identity if {
	docs := with_doc("data-perimeter-org-principals", {"Sid": "Org", "Effect": "Deny", "Principal": "*", "Action": ["sts:*"], "Resource": "*", "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-exampleorg1"}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}})
	fixture.has("[PLAN-ORG-07]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_guardduty_scp_denies_config if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector", "config:StopConfigurationRecorder"], "Resource": "*"})
	fixture.has("[PLAN-ORG-08]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_required_policy_missing_from_declaration if {
	d := object.union(object.remove(decl, ["policies"]), {"policies": object.remove(decl.policies, ["deny-root-user"])})
	fixture.has("[PLAN-ORG-00] 宣言の policies に deny-root-user", p.deny) with input as valid with data.policy_plan as {"organization_baseline": d}
}

test_violation_required_ou_missing_from_declaration if {
	d := object.union(object.remove(decl, ["organizational_units"]), {"organizational_units": object.remove(decl.organizational_units, ["Prod"])})
	fixture.has("[PLAN-ORG-00] 宣言の organizational_units に Prod", p.deny) with input as valid with data.policy_plan as {"organization_baseline": d}
}

test_violation_duplicate_attachment if {
	dup := change("module.o.aws_organizations_policy_attachment.this[\"deny-root-user/y\"]", "aws_organizations_policy_attachment", {"policy_id": "p-deny-root-user", "target_id": "ou-exam-staginga"})
	inp := plan_with(valid_docs, array.concat(valid_attachments, [dup]))
	fixture.has("[PLAN-ORG-01] policy deny-root-user が同じ付け先に2回", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_attachment_target_unknown if {
	unknown := {"address": "module.o.aws_organizations_policy_attachment.this[\"x\"]", "type": "aws_organizations_policy_attachment", "change": {"actions": ["create"], "after": {"policy_id": "p-deny-root-user"}, "after_unknown": {"target_id": true}}}
	inp := plan_with(valid_docs, array.concat(valid_attachments, [unknown]))
	fixture.has("[PLAN-ORG-01] module.o.aws_organizations_policy_attachment.this[\"x\"] の target_id", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_not_action_deny if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "NotAction": ["iam:Get*"], "Resource": "*"})
	fixture.has("[PLAN-ORG-04] policy deny-guardduty-stop の Deny が NotAction", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_resource_paths_outside_prod_do_not_spare_root_session if {
	d := object.union(decl, {"policies": object.union(decl.policies, {"deny-iam-user-like": "module.o.aws_organizations_policy.this[\"deny-iam-user-like\"]"}), "attachments": object.union(decl.attachments, {"deny-iam-user-like": []})})
	wide := object.union(valid_docs, {"deny-iam-user-like": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": "o-exampleorg1/*"}}}]}})
	fixture.has("[PLAN-ORG-04] SCP deny-iam-user-like", p.deny) with input as plan_with(wide, valid_attachments) with data.policy_plan as {"organization_baseline": d}
}

test_violation_empty_principal_list_does_not_spare_root_session if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["s3:PutBucketPolicy"], "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": []}}})
	fixture.has("[PLAN-ORG-04] SCP deny-guardduty-stop", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_state_write_exception_with_wildcard_env if {
	docs := with_doc("deny-state-write", {"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-*-ci-apply", bg_pattern]}}})
	fixture.has("[PLAN-ORG-05] deny-state-write の例外 arn:aws:iam::*:role/tabp-*-ci-apply", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_prod_principals_without_condition if {
	docs := with_doc("data-perimeter-prod-principals", {"Sid": "Prod", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*"})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-principals の文", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_prod_principals_other_operator if {
	docs := with_doc("data-perimeter-prod-principals", {"Sid": "Prod", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*", "Condition": {"StringNotLike": {"aws:PrincipalOrgPaths": concat("", [prod_path, "*"])}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-principals の文", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_org_principals_without_condition if {
	docs := with_doc("data-perimeter-org-principals", {"Sid": "Org", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*"})
	fixture.has("[PLAN-ORG-07] data-perimeter-org-principals の文", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_rcp_without_service_exception if {
	docs := with_doc("data-perimeter-org-principals", {"Sid": "Org", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": "*", "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-exampleorg1"}}})
	fixture.has("[PLAN-ORG-07] RCP data-perimeter-org-principals の文", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_declared_organization_missing if {
	inp := fixture.plan(array.concat(
		[r | some r in base; r.type != "aws_organizations_organization"],
		array.concat([policy(k, d) | some k, d in valid_docs], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] 宣言した module.o.aws_organizations_organization.this が入力に", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_root_id_undetermined if {
	org := change("module.o.aws_organizations_organization.this", "aws_organizations_organization", {"id": "o-exampleorg1", "roots": []})
	inp := fixture.plan(array.concat(
		array.concat([org], [r | some r in base; r.type != "aws_organizations_organization"]),
		array.concat([policy(k, d) | some k, d in valid_docs], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] 組織の Root の ID が plan で決まりません", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_policy_content_not_json if {
	broken := change("module.o.aws_organizations_policy.this[\"deny-root-user\"]", "aws_organizations_policy", {"id": "p-deny-root-user", "type": "SERVICE_CONTROL_POLICY", "content": "{"})
	inp := fixture.plan(array.concat(
		array.concat(base, [policy(k, d) | some k, d in valid_docs; k != "deny-root-user"]),
		array.concat([broken], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] policy deny-root-user の文書が plan で決まらないか", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_required_policy_without_statement_key if {
	empty := change("module.o.aws_organizations_policy.this[\"deny-guardduty-stop\"]", "aws_organizations_policy", {"id": "p-deny-guardduty-stop", "type": "SERVICE_CONTROL_POLICY", "content": "{}"})
	inp := fixture.plan(array.concat(
		array.concat(base, [policy(k, d) | some k, d in valid_docs; k != "deny-guardduty-stop"]),
		array.concat([empty], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] policy deny-guardduty-stop が文を持ちません", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_policy_type_missing if {
	typeless := change("module.o.aws_organizations_policy.this[\"deny-root-user\"]", "aws_organizations_policy", {"id": "p-deny-root-user", "content": json.marshal({"Statement": valid_docs["deny-root-user"].Statement})})
	inp := fixture.plan(array.concat(
		array.concat(base, [policy(k, d) | some k, d in valid_docs; k != "deny-root-user"]),
		array.concat([typeless], valid_attachments),
	))
	fixture.has("[PLAN-ORG-00] policy deny-root-user の種類が", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_attachments_declaration_missing if {
	d := object.remove(decl, ["attachments"])
	fixture.has("[PLAN-ORG-00] 宣言の attachments に deny-root-user", p.deny) with input as plan_with(valid_docs, []) with data.policy_plan as {"organization_baseline": d}
}

test_violation_attachment_of_undeclared_policy if {
	stray := change("module.o.aws_organizations_policy_attachment.this[\"stray\"]", "aws_organizations_policy_attachment", {"policy_id": "p-other", "target_id": "ou-exam-staginga"})
	inp := plan_with(valid_docs, array.concat(valid_attachments, [stray]))
	fixture.has("[PLAN-ORG-01] module.o.aws_organizations_policy_attachment.this[\"stray\"] が宣言の外の policy", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_attachment_policy_id_missing if {
	missing := change("module.o.aws_organizations_policy_attachment.this[\"m\"]", "aws_organizations_policy_attachment", {"target_id": "ou-exam-staginga"})
	inp := plan_with(valid_docs, array.concat(valid_attachments, [missing]))
	fixture.has("[PLAN-ORG-01] module.o.aws_organizations_policy_attachment.this[\"m\"] の policy_id", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_pass_role_only_condition_spares_root_session if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector", "s3:PutBucketPolicy"], "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/x"]}}})
	not fixture.has("[PLAN-ORG-04]", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_role_and_root_condition_does_not_spare_root_session if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": ["guardduty:DeleteDetector", "s3:PutBucketPolicy"], "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/x", "arn:aws:iam::*:root"]}}})
	fixture.has("[PLAN-ORG-04] SCP deny-guardduty-stop が、sts:AssumeRoot の回復の Action s3:putbucketpolicy", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

state_write_with(exception) := with_doc("deny-state-write", {"Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": [exception, bg_pattern]}}})

test_violation_state_write_exception_unknown_env if {
	fixture.has("[PLAN-ORG-05] deny-state-write の例外 arn:aws:iam::*:role/tabp-prod-ci-apply", p.deny) with input as plan_with(state_write_with("arn:aws:iam::*:role/tabp-prod-ci-apply"), valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_state_write_exception_plan_role if {
	fixture.has("[PLAN-ORG-05] deny-state-write の例外 arn:aws:iam::*:role/tabp-dev-ci-plan", p.deny) with input as plan_with(state_write_with("arn:aws:iam::*:role/tabp-dev-ci-plan"), valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_state_write_exception_suffix_appended if {
	fixture.has("[PLAN-ORG-05] deny-state-write の例外 arn:aws:iam::*:role/tabp-dev-ci-applyx", p.deny) with input as plan_with(state_write_with("arn:aws:iam::*:role/tabp-dev-ci-applyx"), valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_pass_state_write_exception_unlock_identity if {
	not fixture.has("[PLAN-ORG-05]", p.deny) with input as plan_with(state_write_with("arn:aws:iam::*:role/tabp-log-archive-ci-unlock-identity"), valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_guardduty_policy_without_actions if {
	docs := with_doc("deny-guardduty-stop", {"Effect": "Deny", "Action": [], "Resource": "*"})
	fixture.has("[PLAN-ORG-08] deny-guardduty-stop が guardduty:DeleteDetector を拒んでいません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_baseline_stop_missing_action if {
	every a in baseline_actions {
		docs := with_doc("deny-baseline-stop", {"Effect": "Deny", "Action": [x | some x in baseline_actions; x != a], "Resource": "*"})
		fixture.has("[PLAN-ORG-09] deny-baseline-stop", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
	}
}

test_violation_enable_region_with_condition if {
	docs := with_doc("deny-enable-region", {"Effect": "Deny", "Action": "account:EnableRegion", "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": bg_pattern}}})
	fixture.has("[PLAN-ORG-09] deny-enable-region", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_enable_region_other_action if {
	docs := with_doc("deny-enable-region", {"Effect": "Deny", "Action": "account:DisableRegion", "Resource": "*"})
	fixture.has("[PLAN-ORG-09] deny-enable-region", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

baseline_with(resource, condition) := with_doc("deny-baseline-stop", {"Effect": "Deny", "Action": baseline_actions, "Resource": resource, "Condition": condition})

apply_exception := {"ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/tabp-dev-ci-apply"]}}

test_violation_baseline_stop_narrow_resource if {
	docs := baseline_with("arn:aws:config:*:*:config-recorder/*", apply_exception)
	fixture.has("[PLAN-ORG-09] deny-baseline-stop が", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_baseline_stop_exception if {
	every v in ["arn:aws:iam::*:role/*", bg_pattern, "arn:aws:iam::*:role/tabp-dev-ci-apply-identity", "arn:aws:iam::*:role/tabp-*-ci-apply", "arn:aws:iam::*:role/tabp-qa-ci-apply"] {
		docs := baseline_with("*", {"ArnNotLike": {"aws:PrincipalArn": [v]}})
		fixture.has("[PLAN-ORG-09] deny-baseline-stop の条件 ArnNotLike", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
	}
}

test_violation_baseline_stop_other_condition if {
	docs := baseline_with("*", object.union(apply_exception, {"StringNotEquals": {"aws:PrincipalAccount": "111111111111"}}))
	fixture.has("[PLAN-ORG-09] deny-baseline-stop の条件 StringNotEquals", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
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
	count(p.deny) == 0 with input as account_plan("ou-exam-security") with data.policy_plan as {"organization_baseline": account_decl}
}

test_violation_account_target_not_declared if {
	d := object.union(account_decl, {"attachments": object.union(decl.attachments, {"deny-bootstrap-role": []})})
	fixture.has("[PLAN-ORG-01] policy deny-bootstrap-role の付け先", p.deny) with input as account_plan("ou-exam-security") with data.policy_plan as {"organization_baseline": d}
}

test_violation_account_in_other_ou if {
	fixture.has("[PLAN-ORG-10] アカウント security が宣言した OU Security に置かれていない", p.deny) with input as account_plan("ou-exam-workload") with data.policy_plan as {"organization_baseline": account_decl}
}

test_violation_account_parent_unknown if {
	inp := account_plan(null)
	fixture.has("[PLAN-ORG-10] アカウント security", p.deny) with input as inp with data.policy_plan as {"organization_baseline": account_decl}
}

test_violation_account_ou_not_declared if {
	d := object.union(account_decl, {"accounts": {"security": {"address": "module.o.aws_organizations_account.this[\"security\"]", "ou": "Infrastructure"}}})
	fixture.has("[PLAN-ORG-10] アカウント security の OU", p.deny) with input as account_plan("ou-exam-security") with data.policy_plan as {"organization_baseline": d}
}

test_violation_declared_account_missing if {
	inp := fixture.plan(array.concat(array.concat(base_without_security, [policy(k, d) | some k, d in valid_docs]), valid_attachments))
	fixture.has("[PLAN-ORG-00] 宣言した module.o.aws_organizations_account.this[\"security\"]", p.deny) with input as inp with data.policy_plan as {"organization_baseline": account_decl}
}

vault_with(i, statement) := object.union(valid_docs, {"protect-log-vault": {
	"Type": "SERVICE_CONTROL_POLICY",
	"Statement": [x | some j, s in vault_statements; x := {true: statement, false: s}[i == j]],
}})

# object.union は入れ子を混ぜるので、置き換えはこれで行う。
with_key(o, k, v) := object.union(object.remove(o, [k]), {k: v})

vault_has(docs, text) if {
	fixture.has(text, p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_vault_missing_action if {
	docs := object.union(valid_docs, {"protect-log-vault": {
		"Type": "SERVICE_CONTROL_POLICY",
		"Statement": [with_key(s, "Action", []) | some s in vault_statements],
	}})
	msgs := p.deny with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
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
	fixture.has("[PLAN-ORG-11] protect-log-vault の条件 StringEquals", p.deny) with input as valid with data.policy_plan as {"organization_baseline": d}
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
	fixture.has("[PLAN-ORG-00] 宣言の policies に protect-log-vault がありません", p.deny) with input as valid with data.policy_plan as {"organization_baseline": d}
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
	fixture.has("[PLAN-ORG-11] protect-log-vault の条件 StringEquals", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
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
		"Resource": sprintf("arn:aws:iam::*:role/%s*", [detection_prefix]), "Condition": detection_exception,
	},
	{
		"Sid": "Notification", "Effect": "Deny", "Action": [
			"cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutAlarmMuteRule", "cloudwatch:PutMetricAlarm",
			"events:DeleteRule", "events:DisableRule", "events:PutRule", "events:PutTargets", "events:RemoveTargets",
			"iam:AttachRolePolicy", "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DeleteRolePolicy", "iam:DetachRolePolicy",
			"iam:PutRolePermissionsBoundary", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy",
		],
		"Resource": [
			"arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-guardduty-*",
			"arn:aws:events:*:*:rule/tabp-security-sec-guardduty",
			"arn:aws:events:*:*:rule/tabp-security-sec-guardduty-*",
			"arn:aws:iam::*:role/tabp-security-sec-guardduty-fwd",
		],
		"Condition": detection_exception,
	},
]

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
	fixture.has(text, p.deny) with input as detection_plan_with(stmts, "123456789012") with data.policy_plan as {"organization_baseline": detection_decl}
}

test_pass_detection_shape if {
	count(p.deny) == 0 with input as detection_plan_with(detection_statements, "123456789012") with data.policy_plan as {"organization_baseline": detection_decl}
}

test_violation_detection_missing_action if {
	stmts := [with_key(s, "Action", []) | some s in detection_statements]
	msgs := p.deny with input as detection_plan_with(stmts, "123456789012") with data.policy_plan as {"organization_baseline": detection_decl}
	every s in detection_statements {
		every a in lib.as_array(s.Action) {
			some m in msgs
			startswith(m, sprintf("[PLAN-ORG-12] deny-detection-stop が %s を", [lower(a)]))
		}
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

test_violation_detection_wildcard_outside_detection_services if {
	s := detection_statements[0]
	detection_has(detection_with(0, with_key(s, "Action", array.concat(s.Action, ["s3:DeleteBucket"]))), "[PLAN-ORG-12] deny-detection-stop の Resource \"*\" の文が、検知のサービスの外の Action s3:deletebucket を拒みます")
}

test_violation_detection_narrow_resource if {
	detection_has(detection_with(4, with_key(detection_statements[4], "Resource", "arn:aws:cloudtrail:*:*:trail/tabp-organization-x")), "[PLAN-ORG-12] deny-detection-stop が cloudtrail:deletetrail を trail について条件なしに拒んでいません")
	detection_has(detection_with(6, with_key(detection_statements[6], "Resource", "arn:aws:logs:*:*:log-group:tabp-security-sec-cloudtrail-logs")), "[PLAN-ORG-12] deny-detection-stop が logs:deleteloggroup を log-group について")
	detection_has(detection_with(11, with_key(detection_statements[11], "Resource", "arn:aws:events:*:*:rule/tabp-security-sec-guardduty")), "[PLAN-ORG-12] deny-detection-stop が iam:deleterole を notification-role について")
	detection_has(detection_with(11, with_key(detection_statements[11], "Resource", "arn:aws:events:*:*:rule/tabp-security-sec-guardduty")), "[PLAN-ORG-12] deny-detection-stop が cloudwatch:deletealarms を notification-alarm について")
	detection_has(detection_with(7, with_key(detection_statements[7], "Resource", "arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-guardduty-*")), "[PLAN-ORG-12] deny-detection-stop が cloudwatch:deletealarms を alarm について")
}

notification_resources(alarm, rules) := array.concat(array.concat([alarm], rules), ["arn:aws:iam::*:role/tabp-security-sec-guardduty-fwd"])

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

test_pass_detection_notification_helper_shape if {
	count(p.deny) == 0 with input as detection_plan_with(notification_with(notification_alarm, [notification_rule, notification_rule_prefix]), "123456789012") with data.policy_plan as {"organization_baseline": detection_decl}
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
	fixture.has(sprintf("[PLAN-ORG-00] 宣言した %s が入力にありません", [detection_address]), p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_detection_wildcard_in_resource_list if {
	s := detection_statements[0]
	stmt := object.union(s, {"Resource": ["*", "arn:aws:s3:::x"], "Action": array.concat(s.Action, ["s3:DeleteBucket"])})
	detection_has(detection_with(0, stmt), "[PLAN-ORG-12] deny-detection-stop の Resource \"*\" の文が、検知のサービスの外の Action s3:deletebucket を拒みます")
}

# 同じ Action を2つの Resource の種類に求める組は、片方の文から落とすと、その種類の名前で落ちる。
detection_without_delete_role_policy(i) := detection_with(i, with_key(detection_statements[i], "Action", [a |
	some a in detection_statements[i].Action
	a != "iam:DeleteRolePolicy"
]))

test_violation_detection_action_missing_for_one_kind if {
	detection_has(detection_without_delete_role_policy(10), "[PLAN-ORG-12] deny-detection-stop が iam:deleterolepolicy を role について拒んでいません")
	not detection_has(detection_without_delete_role_policy(10), "[PLAN-ORG-12] deny-detection-stop が iam:deleterolepolicy を notification-role について")
	detection_has(detection_without_delete_role_policy(11), "[PLAN-ORG-12] deny-detection-stop が iam:deleterolepolicy を notification-role について拒んでいません")
	not detection_has(detection_without_delete_role_policy(11), "[PLAN-ORG-12] deny-detection-stop が iam:deleterolepolicy を role について")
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
	fixture.has("[PLAN-ORG-12] deny-detection-stop の名前が plan で決まらないか", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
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
	fixture.has("[PLAN-ORG-00] 宣言の policies に deny-detection-stop がありません", p.deny) with input as valid with data.policy_plan as {"organization_baseline": d}
}

test_violation_detection_attachments_not_declared if {
	d := with_key(decl, "attachments", object.remove(decl.attachments, ["deny-detection-stop"]))
	fixture.has("[PLAN-ORG-00] 宣言の attachments に deny-detection-stop の付け先の並びがありません", p.deny) with input as valid with data.policy_plan as {"organization_baseline": d}
}

test_violation_detection_attached_outside_declaration if {
	inp := plan_with(valid_docs, array.concat(valid_attachments, [attachment("deny-detection-stop", target_ids.Security)]))
	fixture.has("[PLAN-ORG-01] policy deny-detection-stop の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_detection_security_account_unknown if {
	fixture.has("[PLAN-ORG-12] deny-detection-stop の例外に使う security のアカウントの ID が plan で決まりません", p.deny) with input as detection_plan_with(detection_statements, null) with data.policy_plan as {"organization_baseline": detection_decl}
	d := with_key(detection_decl, "accounts", object.remove(decl.accounts, ["security"]))
	fixture.has("[PLAN-ORG-12] deny-detection-stop の例外に使う security のアカウントの ID が plan で決まりません", p.deny) with input as detection_plan_with(detection_statements, "123456789012") with data.policy_plan as {"organization_baseline": d}
}

test_violation_detection_empty_statement if {
	detection_has([], "[PLAN-ORG-12] deny-detection-stop が guardduty:deletedetector を any について拒んでいません")
}
