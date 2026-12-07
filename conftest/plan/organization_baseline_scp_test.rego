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
		"sandbox": {"address": sandbox_address, "ou": "Sandbox"},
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
	},
	"assume_root_task_actions": ["s3:DeleteBucketPolicy", "s3:PutBucketPolicy", "sqs:SetQueueAttributes"],
	"break_glass": {"role": "module.b.aws_iam_role.this"},
}

policy_keys := [
	"deny-leave-and-close", "deny-root-user", "deny-state-write", "protect-governance-roles", "deny-guardduty-stop",
	"deny-baseline-stop", "deny-enable-region", "protect-log-vault",
	"data-perimeter-prod-resources", "data-perimeter-org-principals", "data-perimeter-prod-principals", "ec2-defaults",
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
	"protect-governance-roles": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": ["iam:Put*"], "Resource": bg_pattern}]},
	"deny-guardduty-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": ["guardduty:DeleteDetector"], "Resource": "*"}]},
	"deny-baseline-stop": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [other_statement, config_statement]},
	"deny-enable-region": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "account:EnableRegion", "Resource": "*"}]},
	"protect-log-vault": {"Type": "SERVICE_CONTROL_POLICY", "Statement": vault_statements},
	"data-perimeter-prod-resources": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}}}]},
	"data-perimeter-org-principals": {"Type": "RESOURCE_CONTROL_POLICY", "Statement": [{"Sid": "Org", "Effect": "Deny", "Principal": "*", "Action": ["s3:*", "sts:AssumeRole"], "Resource": "*", "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-exampleorg1"}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}}]},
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
	ou("NonProd", "workloads", "ou-exam-nonprodx"),
	change("module.b.aws_iam_role.this", "aws_iam_role", {"name": "tabp-break-glass", "path": "/break-glass/"}),
	change("module.o.aws_organizations_account.this[\"log-archive\"]", "aws_organizations_account", {"id": "222222222222", "parent_id": "ou-exam-staginga"}),
	change(sandbox_address, "aws_organizations_account", {"id": "444444444444", "parent_id": "ou-exam-sandboxx"}),
	# declarative policy の文書は Statement を持たないので、valid_docs に置かない。
	change("module.o.aws_organizations_policy.this[\"ec2-defaults\"]", "aws_organizations_policy", {
		"id": "p-ec2-defaults",
		"type": "DECLARATIVE_POLICY_EC2",
		"content": json.marshal({"ec2_attributes": {"serial_console_access": {"status": {"@@assign": "disabled"}}}}),
	}),
]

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

test_violation_state_write_missing_one_ou if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-deny-state-write", "target_id": target_ids.Workloads}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy deny-state-write の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

test_violation_ec2_defaults_missing_one_ou if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-ec2-defaults", "target_id": target_ids.Security}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy ec2-defaults の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
}

# 最終の付け先へ広げた declarative policy を、PolicyStaging の写しから外せば落とす。
test_violation_ec2_defaults_missing_policy_staging if {
	kept := [a | some a in valid_attachments; a.change.after != {"policy_id": "p-ec2-defaults", "target_id": target_ids.PolicyStaging}]
	count(kept) == count(valid_attachments) - 1
	inp := plan_with(valid_docs, kept)
	fixture.has("[PLAN-ORG-01] policy ec2-defaults の付け先", p.deny) with input as inp with data.policy_plan as {"organization_baseline": decl}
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
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_prod_resources_narrowed_resource if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "arn:aws:s3:::example", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_prod_resources_extra_condition if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}, "StringEquals": {"aws:RequestedRegion": "us-east-1"}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_prod_resources_not_resource_with_resource if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "*", "NotResource": "arn:aws:s3:::example", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_prod_resources_wrong_operator if {
	docs := with_doc("data-perimeter-prod-resources", {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAllValues:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_prod_resources_statement_split if {
	docs := object.union(valid_docs, {"data-perimeter-prod-resources": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [
		{"Effect": "Deny", "Action": "*", "Resource": "*"},
		{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ForAnyValue:StringLike": {"aws:ResourceOrgPaths": concat("", [prod_path, "*"])}, "StringEquals": {"aws:RequestedRegion": "us-east-1"}}},
	]}})
	fixture.has("[PLAN-ORG-07] data-perimeter-prod-resources", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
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

test_violation_state_write_extra_operator if {
	docs := with_doc("deny-state-write", {"Sid": "S", "Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": [bg_pattern]}, "StringNotLike": {"aws:PrincipalArn": "*"}}})
	fixture.has("[PLAN-ORG-05] deny-state-write の文 S が、条件が ArnNotLike の aws:PrincipalArn だけの Deny ではありません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_state_write_extra_key if {
	docs := with_doc("deny-state-write", {"Sid": "S", "Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": [bg_pattern], "aws:SourceArn": "*"}}})
	fixture.has("[PLAN-ORG-05] deny-state-write の文 S が、条件が ArnNotLike の aws:PrincipalArn だけの Deny ではありません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_state_write_no_condition if {
	docs := with_doc("deny-state-write", {"Sid": "S", "Effect": "Deny", "Action": ["s3:PutObject*"], "Resource": "*"})
	fixture.has("[PLAN-ORG-05] deny-state-write の文 S が、条件が ArnNotLike の aws:PrincipalArn だけの Deny ではありません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_state_write_allow if {
	docs := with_doc("deny-state-write", {"Sid": "S", "Effect": "Allow", "Action": ["s3:PutObject*"], "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": [bg_pattern]}}})
	fixture.has("[PLAN-ORG-05] deny-state-write の文 S が、条件が ArnNotLike の aws:PrincipalArn だけの Deny ではありません", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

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

test_violation_enable_region_with_condition if {
	docs := with_doc("deny-enable-region", {"Effect": "Deny", "Action": "account:EnableRegion", "Resource": "*", "Condition": {"ArnNotLike": {"aws:PrincipalArn": bg_pattern}}})
	fixture.has("[PLAN-ORG-09] deny-enable-region", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
}

test_violation_enable_region_other_action if {
	docs := with_doc("deny-enable-region", {"Effect": "Deny", "Action": "account:DisableRegion", "Resource": "*"})
	fixture.has("[PLAN-ORG-09] deny-enable-region", p.deny) with input as plan_with(docs, valid_attachments) with data.policy_plan as {"organization_baseline": decl}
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
	all := p.deny with input as fixture.plan(rcs) with data.policy_plan as {"organization_baseline": d}
}

baseline_violations(statements) := baseline_msgs(baseline_rcs(statements), decl)

baseline_clean(rcs) if {
	count(p.deny) == 0 with input as fixture.plan(rcs) with data.policy_plan as {"organization_baseline": decl}
}

lower_set(xs) := {lower(x) | some x in xs}

kind_labels := ["そのほか", "Config"]

exception_wants := ["メンバーの env の CI の apply の role", "メンバーの env の CI の apply の role と sandbox の Config の検証の role"]

expected_exceptions := [{v | some v in apply_roles("tabp")}, {v | some v in apply_roles("tabp")} | {config_role}]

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
	baseline_clean(replace_rc(baseline_rcs(statements), sandbox_account({"id": "555555555555", "parent_id": "ou-exam-sandboxx"})))
}

test_pass_baseline_stop_follows_project if {
	statements := [
		with_exceptions(other_statement, apply_roles("other")),
		with_exceptions(config_statement, array.concat(apply_roles("other"), ["arn:aws:iam::444444444444:role/other-sandbox-ci-integration-config"])),
	]
	after := set_key(baseline_after(statements), "name", "other-deny-baseline-stop")
	baseline_clean(replace_rc(baseline_rcs(statements), change(baseline_address, "aws_organizations_policy", after)))
}

test_violation_baseline_stop_missing_action if {
	every i, s in valid_statements {
		every a in s.Action {
			got := baseline_violations(swap(i, with_actions(s, [x | some x in s.Action; x != a])))
			got == {r6(i, set(), {lower(a)}), r7(lower(a))}
		}
	}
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
	got == ({r1(3), r_exception(2, 1, set(), {config_role})} | {r8(a) | some a in lower_set(baseline_config_actions)})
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
	all := p.deny with input as fixture.plan(rcs) with data.policy_plan as {"organization_baseline": d}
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
	array.concat(base, [policy(k, d) | some k, d in object.union(valid_docs, {"deny-bootstrap-role": {"Type": "SERVICE_CONTROL_POLICY", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/OrganizationAccountAccessRole"}}}]}})]),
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
	fixture.has("[PLAN-ORG-00] 宣言した module.o.aws_organizations_account.this[\"security\"]", p.deny) with input as valid with data.policy_plan as {"organization_baseline": account_decl}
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
