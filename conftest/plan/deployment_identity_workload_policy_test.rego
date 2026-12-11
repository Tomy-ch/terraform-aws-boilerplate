package plan.deployment_identity_workload_policy_test

import data.plan.deployment_identity_workload_policy as p
import data.plan.fixture

g := "module.deployment_identity.module.github_oidc."

iam := "arn:aws:iam::123456789012"

boundary_arn := sprintf("%s:policy/tabp-admin-ci-boundary-ops-notification", [iam])

ops_roles := sprintf("%s:role/tabp-admin-ops-*", [iam])

ops_policies := sprintf("%s:policy/tabp-admin-ops-*", [iam])

workload_address := sprintf("%saws_iam_policy.workload", [g])

read_address := sprintf("%saws_iam_policy.workload_read", [g])

policy_2_address := sprintf("%saws_iam_policy.workload_2", [g])

read_2_address := sprintf("%saws_iam_policy.workload_read_2", [g])

policy_3_address := sprintf("%saws_iam_policy.workload_3", [g])

boundary_address := sprintf("%saws_iam_policy.boundary[\"ops-notification\"]", [g])

security_tooling_address := sprintf("%saws_iam_policy.security_tooling[0]", [g])

security_tooling_read_address := sprintf("%saws_iam_policy.security_tooling_read[0]", [g])

sec_boundary_address := sprintf("%saws_iam_policy.boundary[\"security-tooling\"]", [g])

audit_evidence_address := sprintf("%saws_iam_policy.audit_evidence[0]", [g])

audit_boundary_address := sprintf("%saws_iam_policy.boundary[\"audit-evidence\"]", [g])

image_registry_address := sprintf("%saws_iam_policy.image_registry[0]", [g])

image_registry_read_address := sprintf("%saws_iam_policy.image_registry_read[0]", [g])

ecr_boundary_address := sprintf("%saws_iam_policy.boundary[\"image-registry\"]", [g])

apply_address := sprintf("%saws_iam_role_policy.this[\"apply\"]", [g])

pb := {"StringEquals": {"iam:PermissionsBoundary": [boundary_arn]}}

slr := sprintf("%s:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot", [iam])

slr_condition := {"StringEquals": {"iam:AWSServiceName": "management.chatbot.amazonaws.com"}}

valid_workload := [
	{"Effect": "Allow", "Action": ["iam:GetRole", "iam:ListRolePolicies"], "Resource": sprintf("%s:role/tabp-admin-*", [iam])},
	{"Effect": "Allow", "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRole"], "Resource": [ops_roles], "Condition": pb},
	{"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": [ops_roles], "Condition": object.union(pb, {"ArnLike": {"iam:PolicyARN": [ops_policies]}})},
	{"Effect": "Allow", "Action": ["iam:CreatePolicy", "iam:ListPolicyVersions"], "Resource": [ops_policies]},
	{"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ops_roles], "Condition": {"StringEquals": {"iam:PassedToService": ["scheduler.amazonaws.com"]}}},
	{"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": slr, "Condition": slr_condition},
	{"Effect": "Allow", "Action": "sns:CreateTopic", "Resource": "arn:aws:sns:ap-northeast-1:123456789012:tabp-admin-*"},
]

config_slr := sprintf("%s:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig", [iam])

valid_policy_2 := [
	{"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": config_slr, "Condition": {"StringEquals": {"iam:AWSServiceName": "config.amazonaws.com"}}},
	{"Effect": "Allow", "Action": "iam:PassRole", "Resource": config_slr, "Condition": {"StringEquals": {"iam:PassedToService": "config.amazonaws.com"}}},
	{"Effect": "Allow", "Action": "iam:UpdateAccountPasswordPolicy", "Resource": "*"},
	{"Effect": "Allow", "Action": "config:PutDeliveryChannel", "Resource": "*"},
]

valid_policy_3 := [
	{"Effect": "Allow", "Action": "s3:CreateBucket", "Resource": "arn:aws:s3:::tabp-admin-*", "Condition": {"StringEquals": {"s3:x-amz-bucket-namespace": "account-regional"}}},
	{"Effect": "Allow", "Action": "logs:PutResourcePolicy", "Resource": "*"},
]

valid_read_2 := [{"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": "arn:aws:ssm:ap-northeast-1:123456789012:parameter/tabp/account-baseline/security-contact"}]

valid_read := [{"Effect": "Allow", "Action": ["sns:GetTopicAttributes"], "Resource": ["arn:aws:sns:ap-northeast-1:123456789012:tabp-admin-*", "arn:aws:sns:us-east-1:123456789012:tabp-admin-*"]}]

bootstrap_denies := [
	{"Sid": "DenyIdentityChange", "Effect": "Deny", "Action": "*", "Resource": [sprintf("%s:role/tabp-admin-ci-*", [iam])]},
	{"Sid": "DenyBreakGlassChange", "Effect": "Deny", "Action": "*", "Resource": [sprintf("%s:role/break-glass/b", [iam])]},
]

apply_only := [{"Sid": "DenyBoundaryRemoval", "Effect": "Deny", "Action": "iam:DeleteRolePermissionsBoundary", "Resource": "*"}]

boundary_allow := [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "arn:aws:sns:ap-northeast-1:123456789012:tabp-admin-ops-*"}]

res(type, address, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

workload_rc(workload) := res("aws_iam_policy", workload_address, {"name": "tabp-admin-ci-apply-workload", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload", [iam]), "policy": json.marshal({"Statement": workload})})

read_rc(read) := res("aws_iam_policy", read_address, {"name": "tabp-admin-ci-apply-workload-read", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-read", [iam]), "policy": json.marshal({"Statement": read})})

read_2_rc(read) := res("aws_iam_policy", read_2_address, {"name": "tabp-admin-ci-apply-workload-read-2", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-read-2", [iam]), "policy": json.marshal({"Statement": read})})

policy_2_rc(statements) := res("aws_iam_policy", policy_2_address, {"name": "tabp-admin-ci-apply-workload-2", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-2", [iam]), "policy": json.marshal({"Statement": statements})})

policy_3_rc(statements) := res("aws_iam_policy", policy_3_address, {"name": "tabp-admin-ci-apply-workload-3", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-3", [iam]), "policy": json.marshal({"Statement": statements})})

boundary_rc(boundary) := res("aws_iam_policy", boundary_address, {"name": "tabp-admin-ci-boundary-ops-notification", "arn": boundary_arn, "policy": json.marshal({"Statement": boundary})})

apply_rc(apply) := res("aws_iam_role_policy", apply_address, {"name": "apply", "role": "tabp-admin-ci-apply", "policy": json.marshal({"Statement": apply})})

world(workload, boundary, apply) := [workload_rc(workload), read_rc(valid_read), read_2_rc(valid_read_2), policy_2_rc(valid_policy_2), policy_3_rc(valid_policy_3), boundary_rc(boundary), apply_rc(apply)]

valid_boundary := array.concat(boundary_allow, bootstrap_denies)

valid_apply := array.concat(bootstrap_denies, apply_only)

valid_world := world(valid_workload, valid_boundary, valid_apply)

# env security の instance だけに在る security-tooling の policy と boundary（decl の env_only_policies）。
sec_boundary_arn := sprintf("%s:policy/tabp-admin-ci-boundary-security-tooling", [iam])

sec_pb := {"StringEquals": {"iam:PermissionsBoundary": [sec_boundary_arn]}}

sec_roles := sprintf("%s:role/tabp-admin-sec-*", [iam])

sec_policies := sprintf("%s:policy/tabp-admin-sec-*", [iam])

to_cloudtrail := {"StringEquals": {"iam:PassedToService": ["cloudtrail.amazonaws.com"]}}

to_config := {"StringEquals": {"iam:PassedToService": ["config.amazonaws.com"]}}

config_role := sprintf("%s:role/tabp-admin-sec-config-org", [iam])

valid_security_tooling := [
	{"Effect": "Allow", "Action": ["cloudtrail:CreateTrail", "cloudtrail:UpdateTrail"], "Resource": "arn:aws:cloudtrail:ap-northeast-1:*:trail/tabp-organization"},
	{"Effect": "Allow", "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRole"], "Resource": [sec_roles], "Condition": sec_pb},
	{"Effect": "Allow", "Action": "iam:PassRole", "Resource": [sec_roles], "Condition": to_cloudtrail},
	{"Effect": "Allow", "Action": "iam:PassRole", "Resource": config_role, "Condition": to_config},
]

valid_security_tooling_read := [{"Effect": "Allow", "Action": "cloudtrail:DescribeTrails", "Resource": "*"}]

sec_boundary_allow := [{"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-admin-sec-*:log-stream:*"}]

security_tooling_rc(statements) := res("aws_iam_policy", security_tooling_address, {"name": "tabp-admin-ci-apply-security-tooling", "arn": sprintf("%s:policy/tabp-admin-ci-apply-security-tooling", [iam]), "policy": json.marshal({"Statement": statements})})

security_tooling_read_rc(statements) := res("aws_iam_policy", security_tooling_read_address, {"name": "tabp-admin-ci-apply-security-tooling-read", "arn": sprintf("%s:policy/tabp-admin-ci-apply-security-tooling-read", [iam]), "policy": json.marshal({"Statement": statements})})

sec_boundary_rc(boundary) := res("aws_iam_policy", sec_boundary_address, {"name": "tabp-admin-ci-boundary-security-tooling", "arn": sec_boundary_arn, "policy": json.marshal({"Statement": boundary})})

security_world(security_tooling) := array.concat(valid_world, [security_tooling_rc(security_tooling), security_tooling_read_rc(valid_security_tooling_read), sec_boundary_rc(array.concat(sec_boundary_allow, bootstrap_denies))])

valid_security_world := security_world(valid_security_tooling)

# env log-archive の instance だけに在る audit-evidence の policy と boundary（decl の env_only_policies）。
audit_boundary_arn := sprintf("%s:policy/tabp-admin-ci-boundary-audit-evidence", [iam])

audit_pb := {"StringEquals": {"iam:PermissionsBoundary": [audit_boundary_arn]}}

audit_roles := sprintf("%s:role/tabp-admin-audit-*", [iam])

replication_role := sprintf("%s:role/tabp-admin-audit-cfg-replication", [iam])

to_s3 := {"StringEquals": {"iam:PassedToService": ["s3.amazonaws.com"]}}

valid_audit_evidence := [
	{"Effect": "Allow", "Action": "s3:PutReplicationConfiguration", "Resource": "arn:aws:s3:::tabp-admin-audit-cfg-*"},
	{"Effect": "Allow", "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRole"], "Resource": [audit_roles], "Condition": audit_pb},
	{"Effect": "Allow", "Action": "iam:PassRole", "Resource": [replication_role], "Condition": to_s3},
]

audit_boundary_allow := [{"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateTags"], "Resource": "arn:aws:s3:::tabp-admin-audit-123456789012-*/AWSLogs/*/Config/*"}]

audit_evidence_rc(statements) := res("aws_iam_policy", audit_evidence_address, {"name": "tabp-admin-ci-apply-audit-evidence", "arn": sprintf("%s:policy/tabp-admin-ci-apply-audit-evidence", [iam]), "policy": json.marshal({"Statement": statements})})

audit_boundary_rc(boundary) := res("aws_iam_policy", audit_boundary_address, {"name": "tabp-admin-ci-boundary-audit-evidence", "arn": audit_boundary_arn, "policy": json.marshal({"Statement": boundary})})

audit_world(audit_evidence) := array.concat(valid_world, [audit_evidence_rc(audit_evidence), audit_boundary_rc(array.concat(audit_boundary_allow, bootstrap_denies))])

valid_audit_world := audit_world(valid_audit_evidence)

# env dev・stg・prd・sandbox の instance だけに在る image-registry の policy と boundary（decl の env_only_policies）。role を
# どのサービスにも渡さない。
ecr_boundary_arn := sprintf("%s:policy/tabp-admin-ci-boundary-image-registry", [iam])

ecr_pb := {"StringEquals": {"iam:PermissionsBoundary": [ecr_boundary_arn]}}

ecr_roles := sprintf("%s:role/tabp-admin-ecr-*", [iam])

ecr_repositories := "arn:aws:ecr:ap-northeast-1:123456789012:repository/tabp-admin/*"

valid_image_registry := [
	{"Effect": "Allow", "Action": ["ecr:CreateRepository", "ecr:PutLifecyclePolicy"], "Resource": ecr_repositories},
	{"Effect": "Allow", "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRole"], "Resource": [ecr_roles], "Condition": ecr_pb},
]

valid_image_registry_read := [{"Effect": "Allow", "Action": ["ecr:DescribeRepositories", "ecr:GetLifecyclePolicy"], "Resource": ecr_repositories}]

ecr_boundary_allow := [{"Effect": "Allow", "Action": ["ecr:PutImage", "ecr:UploadLayerPart"], "Resource": ecr_repositories}]

image_registry_rc(statements) := res("aws_iam_policy", image_registry_address, {"name": "tabp-admin-ci-apply-image-registry", "arn": sprintf("%s:policy/tabp-admin-ci-apply-image-registry", [iam]), "policy": json.marshal({"Statement": statements})})

image_registry_read_rc(statements) := res("aws_iam_policy", image_registry_read_address, {"name": "tabp-admin-ci-apply-image-registry-read", "arn": sprintf("%s:policy/tabp-admin-ci-apply-image-registry-read", [iam]), "policy": json.marshal({"Statement": statements})})

ecr_boundary_rc(boundary) := res("aws_iam_policy", ecr_boundary_address, {"name": "tabp-admin-ci-boundary-image-registry", "arn": ecr_boundary_arn, "policy": json.marshal({"Statement": boundary})})

image_world(image_registry) := array.concat(valid_world, [image_registry_rc(image_registry), image_registry_read_rc(valid_image_registry_read), ecr_boundary_rc(array.concat(ecr_boundary_allow, bootstrap_denies))])

valid_image_world := image_world(valid_image_registry)

image_registry_envs := ["dev", "stg", "prd", "sandbox"]

decl := {
	"apply_role": {"policy": apply_address},
	"workload": {
		"policy": workload_address,
		"read_policy": read_address,
		"read_policy_2": read_2_address,
		"policy_2": policy_2_address,
		"policy_3": policy_3_address,
		"security_tooling": security_tooling_address,
		"security_tooling_read": security_tooling_read_address,
		"audit_evidence": audit_evidence_address,
		"image_registry": image_registry_address,
		"image_registry_read": image_registry_read_address,
		"boundaries": {"ops-notification": boundary_address, "security-tooling": sec_boundary_address, "audit-evidence": audit_boundary_address, "image-registry": ecr_boundary_address},
		"usecases": {
			"ops-notification": {"prefix": "ops-", "passed_to_services": ["chatbot.amazonaws.com", "scheduler.amazonaws.com"]},
			"security-tooling": {"prefix": "sec-", "passed_to_services": ["cloudtrail.amazonaws.com", "config.amazonaws.com"], "passed_roles": {"config.amazonaws.com": ["config-org"]}},
			"audit-evidence": {"prefix": "audit-", "passed_to_services": ["s3.amazonaws.com"]},
			"image-registry": {"prefix": "ecr-", "passed_to_services": []},
		},
		"service_linked_roles": ["config.amazonaws.com", "management.chatbot.amazonaws.com"],
		"account_iam_writes": ["iam:UpdateAccountPasswordPolicy"],
		"sandbox_account_iam_writes": ["iam:CreateAccountAlias", "iam:DeleteAccountAlias"],
		"apply_only_denies": ["DenyBoundaryRemoval"],
		"env_only_apply_denies": {},
		"regional_denies": [],
	},
	"env_only_policies": {
		"security": [sec_boundary_address, security_tooling_address, security_tooling_read_address],
		"log-archive": [audit_boundary_address, audit_evidence_address],
		"dev": [ecr_boundary_address, image_registry_address, image_registry_read_address],
		"stg": [ecr_boundary_address, image_registry_address, image_registry_read_address],
		"prd": [ecr_boundary_address, image_registry_address, image_registry_read_address],
		"sandbox": [ecr_boundary_address, image_registry_address, image_registry_read_address],
	},
}

messages_for(rcs, d) := msgs if {
	msgs := p.deny with input as fixture.plan(rcs) with data.policy_plan as object.union(object.remove(data.policy_plan, ["deployment_identity"]), {"deployment_identity": d})
}

messages(workload) := messages_for(world(workload, valid_boundary, valid_apply), decl)

# env security の instance の評価（plan.deployment_identity_instances が lib.instance_env を与える）。
security_messages_for(rcs, d) := msgs if {
	msgs := messages_for(rcs, d) with data.plan.lib.instance_env as "security"
}

security_messages(security_tooling) := security_messages_for(security_world(security_tooling), decl)

# env log-archive の instance の評価。
audit_messages_for(rcs, d) := msgs if {
	msgs := messages_for(rcs, d) with data.plan.lib.instance_env as "log-archive"
}

audit_messages(audit_evidence) := audit_messages_for(audit_world(audit_evidence), decl)

image_messages_for(rcs, d) := msgs if {
	msgs := messages_for(rcs, d) with data.plan.lib.instance_env as "dev"
}

image_messages(image_registry) := image_messages_for(image_world(image_registry), decl)

replace(xs, i, x) := array.concat(array.concat(array.slice(xs, 0, i), [x]), array.slice(xs, i + 1, count(xs)))

without(rcs, address) := [x | some x in rcs; x.address != address]

malformed := "[PLAN-AWP-00] data.policy_plan.deployment_identity.workload が無いか"

# --- 通る入力 ---

test_pass_valid if {
	count(messages_for(valid_world, decl)) == 0
}

# --- PLAN-AWP-00 ---

test_violation_declaration_missing if {
	fixture.has(malformed, messages_for(valid_world, {"apply_role": {"policy": apply_address}}))
}

test_violation_declaration_malformed if {
	every patch in [
		[{"op": "replace", "path": "/workload/usecases/ops-notification/prefix", "value": "Ops-"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/prefix", "value": "ci-"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/prefix", "value": "ops"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/prefix", "value": "ops-X"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/prefix", "value": "ops-/x"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/prefix", "value": "-ops-"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/prefix", "value": "-"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/prefix", "value": "ops-\n"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/prefix", "value": ["ops-"]}],
		[{"op": "remove", "path": "/workload/usecases/ops-notification/prefix"}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/prefix", "value": "ops-"}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/prefix", "value": "ops-x-"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/passed_to_services", "value": "chatbot.amazonaws.com"}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification/passed_to_services", "value": [""]}],
		[{"op": "remove", "path": "/workload/usecases/ops-notification/passed_to_services"}],
		[{"op": "add", "path": "/workload/usecases/ops-notification/boundary", "value": boundary_address}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": {}}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": ["config-org"]}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": null}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": {"config.amazonaws.com": []}}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": {"config.amazonaws.com": "config-org"}}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": {"config.amazonaws.com": {"x": "config-org"}}}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": {"config.amazonaws.com": ["config-*"]}}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": {"config.amazonaws.com": [""]}}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": {"config.amazonaws.com": ["Config-Org"]}}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": {"config.amazonaws.com": [1]}}],
		[{"op": "replace", "path": "/workload/usecases/security-tooling/passed_roles", "value": {"s3.amazonaws.com": ["config-org"]}}],
		[{"op": "replace", "path": "/workload/usecases/ops-notification", "value": "ops-"}],
		[{"op": "remove", "path": "/workload/usecases/security-tooling"}],
		[{"op": "add", "path": "/workload/usecases/other", "value": {"prefix": "oth-", "passed_to_services": ["x.amazonaws.com"]}}],
		[{"op": "replace", "path": "/workload/usecases", "value": {}}],
		[{"op": "replace", "path": "/workload/usecases", "value": [{"prefix": "ops-", "passed_to_services": ["x.amazonaws.com"]}]}],
		[{"op": "remove", "path": "/workload/usecases"}],
		[{"op": "add", "path": "/workload/usecase_iam_prefixes", "value": ["ops-"]}],
		[{"op": "add", "path": "/workload/passed_to_services", "value": ["chatbot.amazonaws.com"]}],
		[{"op": "replace", "path": "/workload/boundaries", "value": {}}],
		[{"op": "replace", "path": "/workload/boundaries", "value": {"ops-notification": boundary_address, "security-tooling": sec_boundary_address, "other": boundary_address}}],
		[{"op": "remove", "path": "/workload/security_tooling"}],
		[{"op": "replace", "path": "/workload/security_tooling", "value": ""}],
		[{"op": "replace", "path": "/workload/security_tooling", "value": security_tooling_read_address}],
		[{"op": "remove", "path": "/workload/security_tooling_read"}],
		[{"op": "replace", "path": "/workload/security_tooling_read", "value": workload_address}],
		[{"op": "remove", "path": "/workload/audit_evidence"}],
		[{"op": "replace", "path": "/workload/audit_evidence", "value": ""}],
		[{"op": "replace", "path": "/workload/audit_evidence", "value": security_tooling_address}],
		[{"op": "replace", "path": "/workload/usecases/audit-evidence/prefix", "value": "audit"}],
		[{"op": "remove", "path": "/workload/usecases/audit-evidence"}],
		[{"op": "remove", "path": "/workload/image_registry"}],
		[{"op": "replace", "path": "/workload/image_registry", "value": ""}],
		[{"op": "replace", "path": "/workload/image_registry", "value": image_registry_read_address}],
		[{"op": "remove", "path": "/workload/image_registry_read"}],
		[{"op": "replace", "path": "/workload/image_registry_read", "value": read_address}],
		[{"op": "remove", "path": "/workload/usecases/image-registry"}],
		[{"op": "remove", "path": "/workload/usecases/image-registry/passed_to_services"}],
		[{"op": "replace", "path": "/workload/usecases/image-registry/passed_to_services", "value": null}],
		[{"op": "replace", "path": "/workload/usecases/image-registry/passed_to_services", "value": [""]}],
		[{"op": "replace", "path": "/workload/usecases/image-registry/prefix", "value": "ops-ecr-"}],
		[{"op": "remove", "path": "/workload/apply_only_denies"}],
		[{"op": "replace", "path": "/workload/apply_only_denies", "value": [1]}],
		[{"op": "remove", "path": "/workload/env_only_apply_denies"}],
		[{"op": "replace", "path": "/workload/env_only_apply_denies", "value": []}],
		[{"op": "replace", "path": "/workload/env_only_apply_denies", "value": {"security": []}}],
		[{"op": "replace", "path": "/workload/env_only_apply_denies", "value": {"security": [""]}}],
		[{"op": "replace", "path": "/workload/env_only_apply_denies", "value": {"": ["DenyRegion"]}}],
		[{"op": "replace", "path": "/workload/env_only_apply_denies", "value": {"security": ["DenyBoundaryRemoval"]}}],
		[{"op": "remove", "path": "/workload/regional_denies"}],
		[{"op": "replace", "path": "/workload/regional_denies", "value": {}}],
		[{"op": "replace", "path": "/workload/regional_denies", "value": [""]}],
		[{"op": "replace", "path": "/workload/regional_denies", "value": ["DenyUndeclared"]}],
		[{"op": "replace", "path": "/workload/service_linked_roles", "value": "x"}],
		[{"op": "replace", "path": "/workload/service_linked_roles", "value": [""]}],
		[{"op": "replace", "path": "/workload/service_linked_roles", "value": []}],
		[{"op": "add", "path": "/workload/extra", "value": 1}],
		[{"op": "remove", "path": "/workload/policy_2"}],
		[{"op": "replace", "path": "/workload/policy_2", "value": ""}],
		[{"op": "replace", "path": "/workload/policy_2", "value": workload_address}],
		[{"op": "replace", "path": "/workload/policy_2", "value": read_address}],
		[{"op": "remove", "path": "/workload/read_policy_2"}],
		[{"op": "replace", "path": "/workload/read_policy_2", "value": ""}],
		[{"op": "replace", "path": "/workload/read_policy_2", "value": read_address}],
		[{"op": "replace", "path": "/workload/read_policy_2", "value": policy_2_address}],
		[{"op": "remove", "path": "/workload/policy_3"}],
		[{"op": "replace", "path": "/workload/policy_3", "value": ""}],
		[{"op": "replace", "path": "/workload/policy_3", "value": workload_address}],
		[{"op": "replace", "path": "/workload/policy_3", "value": policy_2_address}],
		[{"op": "remove", "path": "/workload/account_iam_writes"}],
		[{"op": "replace", "path": "/workload/account_iam_writes", "value": "iam:UpdateAccountPasswordPolicy"}],
		[{"op": "replace", "path": "/workload/account_iam_writes", "value": ["iam:*"]}],
		[{"op": "replace", "path": "/workload/account_iam_writes", "value": ["iam:Update*"]}],
		[{"op": "replace", "path": "/workload/account_iam_writes", "value": ["s3:PutAccountPublicAccessBlock"]}],
		[{"op": "replace", "path": "/workload/account_iam_writes", "value": ["iam:PutRolePolicy"]}],
		[{"op": "replace", "path": "/workload/account_iam_writes", "value": ["iam:CreateUser"]}],
		[{"op": "replace", "path": "/workload/account_iam_writes", "value": ["iam:GetAccountPasswordPolicy"]}],
		[{"op": "replace", "path": "/workload/account_iam_writes", "value": [1]}],
		[{"op": "replace", "path": "/workload/account_iam_writes", "value": ["iam:CreateAccountAlias"]}],
		[{"op": "remove", "path": "/workload/sandbox_account_iam_writes"}],
		[{"op": "replace", "path": "/workload/sandbox_account_iam_writes", "value": ["iam:UpdateAccountPasswordPolicy"]}],
		[{"op": "replace", "path": "/workload/sandbox_account_iam_writes", "value": ["iam:*"]}],
		[{"op": "replace", "path": "/workload/sandbox_account_iam_writes", "value": "iam:CreateAccountAlias"}],
		[{"op": "remove", "path": "/apply_role"}],
	] {
		fixture.has(malformed, messages_for(valid_world, json.patch(decl, patch)))
	}
}

test_violation_input_missing if {
	every address in [workload_address, read_address, read_2_address, policy_2_address, policy_3_address, boundary_address, apply_address] {
		fixture.has(sprintf("[PLAN-AWP-00] %s が入力にありません", [address]), messages_for(without(valid_world, address), decl))
	}
	every address in [workload_address, security_tooling_address, security_tooling_read_address, sec_boundary_address, boundary_address] {
		fixture.has(sprintf("[PLAN-AWP-00] %s が入力にありません", [address]), security_messages_for(without(valid_security_world, address), decl))
	}
	every address in [workload_address, audit_evidence_address, audit_boundary_address, boundary_address] {
		fixture.has(sprintf("[PLAN-AWP-00] %s が入力にありません", [address]), audit_messages_for(without(valid_audit_world, address), decl))
	}
	every address in [workload_address, image_registry_address, image_registry_read_address, ecr_boundary_address, boundary_address] {
		fixture.has(sprintf("[PLAN-AWP-00] %s が入力にありません", [address]), image_messages_for(without(valid_image_world, address), decl))
	}
}

test_violation_policy_name if {
	bad := res("aws_iam_policy", workload_address, {"name": "tabp-admin-workload", "arn": sprintf("%s:policy/tabp-admin-workload", [iam]), "policy": json.marshal({"Statement": valid_workload})})
	fixture.has(sprintf("[PLAN-AWP-00] %s の名前", [workload_address]), messages_for(array.concat(without(valid_world, workload_address), [bad]), decl))
}

test_violation_read_policy_name if {
	bad := res("aws_iam_policy", read_address, {"name": "tabp-admin-ci-apply-workload-2", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-2", [iam]), "policy": json.marshal({"Statement": valid_read})})
	fixture.has(sprintf("[PLAN-AWP-00] %s の名前", [read_address]), messages_for(array.concat(without(valid_world, read_address), [bad]), decl))
}

test_violation_iam_write_in_read_policy if {
	every c in [
		["PLAN-AWP-01", {"Effect": "Allow", "Action": "iam:CreateRole", "Resource": sprintf("%s:role/tabp-admin-*", [iam]), "Condition": pb}],
		["PLAN-AWP-02", {"Effect": "Allow", "Action": "iam:CreateRole", "Resource": [ops_roles]}],
		["PLAN-AWP-03", {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ops_roles]}],
		["PLAN-AWP-04", {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": [ops_roles], "Condition": pb}],
	] {
		bad := read_rc(array.concat(valid_read, [c[1]]))
		fixture.has(sprintf("[%s] p.json: %s の Allow が", [c[0], read_address]), messages_for(array.concat(without(valid_world, read_address), [bad]), decl))
	}
}

test_violation_read_policy_2_name if {
	bad := res("aws_iam_policy", read_2_address, {"name": "tabp-admin-ci-apply-workload-read", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-read", [iam]), "policy": json.marshal({"Statement": valid_read_2})})
	fixture.has(sprintf("[PLAN-AWP-00] %s の名前", [read_2_address]), messages_for(array.concat(without(valid_world, read_2_address), [bad]), decl))
}

test_violation_iam_write_in_read_policy_2 if {
	bad := read_2_rc(array.concat(valid_read_2, [{"Effect": "Allow", "Action": "iam:CreateRole", "Resource": sprintf("%s:role/tabp-admin-*", [iam]), "Condition": pb}]))
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が", [read_2_address]), messages_for(array.concat(without(valid_world, read_2_address), [bad]), decl))
}

test_violation_read_policy_2_unknown_arn if {
	bad := json.patch(read_2_rc(valid_read_2), [{"op": "remove", "path": "/change/after/arn"}])
	fixture.has(sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていません", [read_2_address]), messages_for(array.concat(without(valid_world, read_2_address), [bad]), decl))
}

test_violation_policy_3_name if {
	bad := res("aws_iam_policy", policy_3_address, {"name": "tabp-admin-ci-apply-workload-2", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-2", [iam]), "policy": json.marshal({"Statement": valid_policy_3})})
	fixture.has(sprintf("[PLAN-AWP-00] %s の名前", [policy_3_address]), messages_for(array.concat(without(valid_world, policy_3_address), [bad]), decl))
}

test_violation_iam_write_in_policy_3 if {
	bad := policy_3_rc(array.concat(valid_policy_3, [{"Effect": "Allow", "Action": "iam:CreateRole", "Resource": sprintf("%s:role/tabp-admin-*", [iam]), "Condition": pb}]))
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が", [policy_3_address]), messages_for(array.concat(without(valid_world, policy_3_address), [bad]), decl))
}

test_violation_policy_3_unknown_arn if {
	bad := json.patch(policy_3_rc(valid_policy_3), [{"op": "remove", "path": "/change/after/arn"}])
	fixture.has(sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていません", [policy_3_address]), messages_for(array.concat(without(valid_world, policy_3_address), [bad]), decl))
}

test_violation_read_policy_unknown_arn if {
	bad := json.patch(read_rc(valid_read), [{"op": "remove", "path": "/change/after/arn"}])
	fixture.has(sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていません", [read_address]), messages_for(array.concat(without(valid_world, read_address), [bad]), decl))
}

test_violation_read_policy_same_as_policy if {
	d := json.patch(decl, [{"op": "replace", "path": "/workload/read_policy", "value": workload_address}])
	fixture.has(malformed, messages_for(valid_world, d))
}

test_violation_read_policy_malformed_declaration if {
	every v in ["", 1, [read_address], null, {}] {
		d := json.patch(decl, [{"op": "replace", "path": "/workload/read_policy", "value": v}])
		fixture.has("[PLAN-AWP-00] data.policy_plan.deployment_identity.workload が無いか", messages_for(valid_world, d))
	}
}

test_violation_read_policy_undeclared if {
	d := json.patch(decl, [{"op": "remove", "path": "/workload/read_policy"}])
	fixture.has("[PLAN-AWP-00] data.policy_plan.deployment_identity.workload が無いか", messages_for(valid_world, d))
}

test_violation_unknown_arns if {
	bad_workload := json.patch(workload_rc(valid_workload), [{"op": "remove", "path": "/change/after/arn"}])
	fixture.has(sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていないか", [workload_address]), messages_for(array.concat(without(valid_world, workload_address), [bad_workload]), decl))
	bad_boundary := json.patch(boundary_rc(valid_boundary), [{"op": "remove", "path": "/change/after/arn"}])
	fixture.has(sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていません", [boundary_address]), messages_for(array.concat(without(valid_world, boundary_address), [bad_boundary]), decl))
}

test_violation_boundary_instance_count if {
	extra := res("aws_iam_policy", sprintf("%saws_iam_policy.boundary[\"other\"]", [g]), {"name": "tabp-admin-ci-boundary-other", "arn": sprintf("%s:policy/tabp-admin-ci-boundary-other", [iam]), "policy": json.marshal({"Statement": valid_boundary})})
	fixture.has("[PLAN-AWP-00] plan の boundary の instance", messages_for(array.concat(valid_world, [extra]), decl))
}

# --- PLAN-AWP-01: IAM の書き込みの Resource ---

awp01(r) := sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:putrolepolicy を %s に許しています", [workload_address, r])

test_violation_iam_write_resource if {
	every r in [
		sprintf("%s:role/tabp-admin-*", [iam]),
		sprintf("%s:role/tabp-admin-ci-*", [iam]),
		sprintf("%s:role/tabp-admin-OPS-*", [iam]),
		sprintf("%s:role/tabp-admin-ops-Foo", [iam]),
		sprintf("%s:role/tabp-admin-ops-", [iam]),
		sprintf("%s:role/", [iam]),
		sprintf("%s:role/tabp-admin-ops-/x", [iam]),
		sprintf("%s:role/tabp-admin-ops-a/*", [iam]),
		"arn:aws:iam::210987654321:role/tabp-admin-ops-*",
		sprintf("%s:user/tabp-admin-ops-x", [iam]),
		sprintf("%s:role/*tabp-admin-ops-x", [iam]),
		sprintf("%s:role/x-tabp-admin-ops-x", [iam]),
		sprintf("%s:policy/*tabp-admin-ops-x", [iam]),
		sprintf("%s:policy/x-tabp-admin-ops-x", [iam]),
		sprintf("x%s", [ops_roles]),
		"*",
	] {
		fixture.has(awp01(r), messages(replace(valid_workload, 1, {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": r, "Condition": pb})))
	}
}

test_violation_iam_write_wildcard_action if {
	every a in ["iam:Create*", "*:CreateRole", "?am:CreateRole", "*:CreatePolicy", "*", "i*:*"] {
		s := {"Effect": "Allow", "Action": a, "Resource": sprintf("%s:role/tabp-admin-*", [iam])}
		fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が %s を", [workload_address, lower(a)]), messages(array.concat(valid_workload, [s])))
	}
}

test_pass_iam_reads_outside_usecase if {
	s := {"Effect": "Allow", "Action": ["iam:GenerateCredentialReport", "iam:SimulatePrincipalPolicy", "iam:GetRole"], "Resource": sprintf("%s:role/other", [iam])}
	count(messages(array.concat(valid_workload, [s]))) == 0
}

# 名前の wildcard は書き込みに当たりうるので、読み取りの動詞で始まっても書き込みとする。
test_violation_iam_read_wildcard_outside_usecase if {
	s := {"Effect": "Allow", "Action": "iam:Get*", "Resource": sprintf("%s:role/other", [iam])}
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:get* を", [workload_address]), messages(array.concat(valid_workload, [s])))
}

test_pass_deny_statements_ignored if {
	s := {"Effect": "Deny", "Action": ["iam:PassRole", "iam:CreateRole", "iam:AttachRolePolicy"], "Resource": "*"}
	count(messages(array.concat(valid_workload, [s]))) == 0
}

test_violation_second_element if {
	other_role := sprintf("%s:role/tabp-admin-*", [iam])
	other_policy := sprintf("%s:policy/tabp-admin-ci-*", [iam])
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:putrolepolicy を %s に", [workload_address, other_role]), messages(replace(valid_workload, 1, {"Effect": "Allow", "Action": ["iam:CreateRole", "iam:PutRolePolicy"], "Resource": [ops_roles, other_role], "Condition": pb})))
	fixture.has(sprintf("[PLAN-AWP-02] p.json: %s の Allow が iam:createrole を", [workload_address]), messages(replace(valid_workload, 1, {"Effect": "Allow", "Action": ["iam:GetRole", "iam:CreateRole"], "Resource": [ops_roles]})))
	fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の Allow が iam:PassRole", [workload_address]), messages(replace(valid_workload, 4, {"Effect": "Allow", "Action": ["iam:GetRole", "iam:PassRole"], "Resource": [ops_roles], "Condition": {"StringEquals": {"iam:PassedToService": ["scheduler.amazonaws.com", "ec2.amazonaws.com"]}}})))
	fixture.has(sprintf("[PLAN-AWP-04] p.json: %s の Allow が iam:AttachRolePolicy", [workload_address]), messages(replace(valid_workload, 2, {"Effect": "Allow", "Action": ["iam:CreateRole", "iam:AttachRolePolicy"], "Resource": [ops_roles], "Condition": object.union(pb, {"ArnLike": {"iam:PolicyARN": [ops_policies, other_policy]}})})))
}

test_pass_other_service_wildcard if {
	count(messages(array.concat(valid_workload, [{"Effect": "Allow", "Action": "s?s:CreateTopic", "Resource": "arn:aws:sns:ap-northeast-1:123456789012:tabp-admin-*"}]))) == 0
}

test_violation_service_linked_role_outside_declaration if {
	every s in [
		{"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": slr},
		{"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": slr, "Condition": {"StringEquals": {"iam:AWSServiceName": "other.amazonaws.com"}}},
		{"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": sprintf("%s:role/aws-service-role/other.amazonaws.com/X", [iam]), "Condition": {"StringEquals": {"iam:AWSServiceName": "other.amazonaws.com"}}},
		{"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": sprintf("%s/*", [slr]), "Condition": slr_condition},
		{"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": sprintf("%s:role/aws-service-role/management.chatbot.amazonaws.com/*", [iam]), "Condition": slr_condition},
		{"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": "arn:aws:iam::210987654321:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot", "Condition": slr_condition},
		{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": slr, "Condition": slr_condition},
		{"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": slr, "Condition": {"StringEquals": {"iam:AWSServiceName": ["management.chatbot.amazonaws.com", "other.amazonaws.com"]}}},
	] {
		fixture.has("[PLAN-AWP-01] ", messages(replace(valid_workload, 5, s)))
	}
}

# --- PLAN-AWP-02: role の書き込みの boundary の条件 ---

test_role_writes_pinned if {
	count(p.role_writes) == 10
}

test_pass_every_role_write_with_boundary if {
	s := {"Effect": "Allow", "Action": [a | some a in p.role_writes], "Resource": [ops_roles], "Condition": object.union(pb, {"ArnLike": {"iam:PolicyARN": [ops_policies]}})}
	count(messages(replace(valid_workload, 1, s))) == 0
}

test_violation_role_write_without_boundary if {
	every a in array.concat([a | some a in p.role_writes], ["iam:*", "iam:Create*"]) {
		every c in [
			{},
			{"StringEquals": {"iam:PermissionsBoundary": []}},
			{"StringEquals": {"iam:PermissionsBoundary": [sprintf("%s:policy/other", [iam])]}},
			{"StringEquals": {"iam:PermissionsBoundary": [boundary_arn, sprintf("%s:policy/other", [iam])]}},
			{"StringEqualsIfExists": {"iam:PermissionsBoundary": [boundary_arn]}},
			{"StringLike": {"iam:PermissionsBoundary": [boundary_arn]}},
		] {
			s := {"Effect": "Allow", "Action": a, "Resource": [ops_roles], "Condition": c}
			fixture.has(sprintf("[PLAN-AWP-02] p.json: %s の Allow が %s を", [workload_address, lower(a)]), messages(replace(valid_workload, 1, s)))
		}
	}
}

test_pass_boundary_as_string if {
	s := {"Effect": "Allow", "Action": "iam:CreateRole", "Resource": [ops_roles], "Condition": {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}}
	count(messages(replace(valid_workload, 1, s))) == 0
}

# --- PLAN-AWP-03: PassRole ---

test_violation_pass_role_service if {
	every c in [
		{},
		{"StringEquals": {"iam:PassedToService": []}},
		{"StringLike": {"iam:PassedToService": "*"}},
		{"StringEquals": {"iam:PassedToService": ["ec2.amazonaws.com"]}},
		{"StringEquals": {"iam:PassedToService": ["scheduler.amazonaws.com", "ec2.amazonaws.com"]}},
	] {
		s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ops_roles], "Condition": c}
		fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の Allow が iam:PassRole", [workload_address]), messages(replace(valid_workload, 4, s)))
	}
}

test_violation_pass_role_wildcard_action if {
	every a in ["iam:Pass*", "iam:*", "*:PassRole"] {
		s := {"Effect": "Allow", "Action": a, "Resource": [ops_roles]}
		fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の Allow が iam:PassRole", [workload_address]), messages(replace(valid_workload, 4, s)))
	}
}

test_pass_pass_role_declared_services if {
	s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ops_roles], "Condition": {"StringEquals": {"iam:PassedToService": ["chatbot.amazonaws.com", "scheduler.amazonaws.com"]}}}
	count(messages(replace(valid_workload, 4, s))) == 0
}

# --- PLAN-AWP-04: AttachRolePolicy の iam:PolicyARN ---

test_violation_attach_policy_arn if {
	every c in [
		pb,
		object.union(pb, {"ArnLike": {"iam:PolicyARN": []}}),
		object.union(pb, {"ArnLike": {"iam:PolicyARN": ["arn:aws:iam::aws:policy/*"]}}),
		object.union(pb, {"ArnLike": {"iam:PolicyARN": [sprintf("%s:policy/tabp-admin-ci-*", [iam])]}}),
		object.union(pb, {"ArnLike": {"iam:PolicyARN": [ops_roles]}}),
		object.union(pb, {"ArnEquals": {"iam:PolicyARN": [sprintf("%s:policy/tabp-admin-ci-apply-workload", [iam])]}}),
		object.union(pb, {"ArnNotLike": {"iam:PolicyARN": [sprintf("%s:policy/tabp-admin-ci-*", [iam])]}}),
	] {
		s := {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": [ops_roles], "Condition": c}
		fixture.has(sprintf("[PLAN-AWP-04] p.json: %s の Allow が iam:AttachRolePolicy", [workload_address]), messages(replace(valid_workload, 2, s)))
	}
}

test_violation_attach_wildcard_action if {
	every a in ["iam:Attach*", "iam:*", "*:AttachRolePolicy"] {
		s := {"Effect": "Allow", "Action": a, "Resource": [ops_roles], "Condition": pb}
		fixture.has(sprintf("[PLAN-AWP-04] p.json: %s の Allow が iam:AttachRolePolicy", [workload_address]), messages(replace(valid_workload, 2, s)))
	}
}

test_pass_attach_policy_arn_equals if {
	s := {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": [ops_roles], "Condition": object.union(pb, {"ArnEquals": {"iam:PolicyARN": [sprintf("%s:policy/tabp-admin-ops-chat-read", [iam])]}})}
	count(messages(replace(valid_workload, 2, s))) == 0
}

# --- PLAN-AWP-05: boundary の Deny と apply の role の Deny ---

awp05 := sprintf("[PLAN-AWP-05] p.json: %s の Deny が、apply の role %s の Deny", [boundary_address, apply_address])

test_violation_boundary_deny_missing if {
	fixture.has(awp05, messages_for(world(valid_workload, array.concat(boundary_allow, [bootstrap_denies[0]]), valid_apply), decl))
}

test_violation_boundary_deny_extra if {
	extra := {"Sid": "DenyOther", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:s3:::x"}
	fixture.has(awp05, messages_for(world(valid_workload, array.concat(valid_boundary, [extra]), valid_apply), decl))
}

test_violation_boundary_deny_differs if {
	changed := json.patch(bootstrap_denies[1], [{"op": "replace", "path": "/Resource", "value": ["arn:aws:iam::123456789012:role/other"]}])
	fixture.has(awp05, messages_for(world(valid_workload, array.concat(boundary_allow, [bootstrap_denies[0], changed]), valid_apply), decl))
}

test_violation_apply_only_deny_in_boundary if {
	fixture.has(awp05, messages_for(world(valid_workload, array.concat(valid_boundary, apply_only), valid_apply), decl))
}

# boundary と apply の role の両方に Deny が無ければ一致してしまうので、apply の role の共有の Deny が無いことを落とす。
test_violation_no_shared_deny if {
	msgs := messages_for(world(valid_workload, boundary_allow, apply_only), decl)
	fixture.has(sprintf("[PLAN-AWP-05] apply の role の %s に、boundary と共有する Deny", [apply_address]), msgs)
}

test_violation_apply_only_deny_missing if {
	msgs := messages_for(world(valid_workload, valid_boundary, bootstrap_denies), decl)
	fixture.has(sprintf("[PLAN-AWP-05] apply の role の %s に、宣言した apply の role だけの Deny DenyBoundaryRemoval がありません", [apply_address]), msgs)
	fixture.has(sprintf("[PLAN-AWP-05] apply の role の %s が、iam:DeleteRolePermissionsBoundary を", [apply_address]), msgs)
}

# env を限った apply の role だけの Deny（env_only_apply_denies）。env security に限って宣言する。
env_deny := {"Sid": "DenyRegion", "Effect": "Deny", "Action": "guardduty:ListDetectors", "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["ap-northeast-1"]}}}

env_decl := json.patch(decl, [{"op": "replace", "path": "/workload/env_only_apply_denies", "value": {"security": ["DenyRegion"]}}])

env_deny_missing := sprintf("[PLAN-AWP-05] apply の role の %s に、宣言した apply の role だけの Deny DenyRegion がありません", [apply_address])

env_deny_present := sprintf("[PLAN-AWP-05] apply の role の %s に、env [\"security\"] に限った Deny DenyRegion が在ります", [apply_address])

with_env_deny(rcs) := array.concat(without(rcs, apply_address), [apply_rc(array.concat(valid_apply, [env_deny]))])

# security の instance では在ることを求め、boundary と比べる集合から除く（boundary に無くても AWP-05 の一致の違反にならない）。
test_pass_env_apply_deny_in_its_env if {
	msgs := messages_for(with_env_deny(valid_security_world), env_decl) with data.plan.lib.instance_env as "security"
	count([m | some m in msgs; contains(m, "PLAN-AWP-05")]) == 0
}

test_violation_env_apply_deny_missing_in_its_env if {
	msgs := messages_for(valid_security_world, env_decl) with data.plan.lib.instance_env as "security"
	fixture.has(env_deny_missing, msgs)
}

# ほかの env の instance では、在れば落とし、無ければ求めない。
test_violation_env_apply_deny_in_other_env if {
	msgs := messages_for(with_env_deny(valid_image_world), env_decl) with data.plan.lib.instance_env as "dev"
	fixture.has(env_deny_present, msgs)
}

test_pass_env_apply_deny_absent_in_other_env if {
	msgs := messages_for(valid_image_world, env_decl) with data.plan.lib.instance_env as "dev"
	count([m | some m in msgs; contains(m, "PLAN-AWP-05")]) == 0
}

# env を持たない正規の instance（reference の管理アカウントの形）では、どの env の分もほかの env の分として読む
# （lib.env_excluded と同じ）。在ることを求めず、在れば落とす。
test_violation_env_apply_deny_in_canonical if {
	msgs := messages_for(with_env_deny(valid_world), env_decl)
	fixture.has(env_deny_present, msgs)
	not fixture.has(env_deny_missing, msgs)
}

test_pass_env_apply_deny_absent_in_canonical if {
	msgs := messages_for(valid_world, env_decl)
	count([m | some m in msgs; contains(m, "PLAN-AWP-05")]) == 0
}

# リージョンを限る Deny（regional_denies）は、apply の role の partition がリージョンの集合を持つときだけ求める。
regional_decl := json.patch(env_decl, [{"op": "replace", "path": "/workload/regional_denies", "value": ["DenyRegion"]}])

# apply の role の inline policy の ARN だけを替える。ほかの文書は aws のまま。
in_partition(statements, partition) := [json.unmarshal(strings.replace_n({"arn:aws:": sprintf("arn:%s:", [partition])}, json.marshal(st))) | some st in statements]

apply_world(statements) := array.concat(without(valid_security_world, apply_address), [apply_rc(statements)])

security_msgs(statements, d) := msgs if {
	msgs := messages_for(apply_world(statements), d) with data.plan.lib.instance_env as "security"
}

# 宣言 default_regions を差し替えて評価する。
security_msgs_regions(statements, d, regions) := msgs if {
	msgs := p.deny with input as fixture.plan(apply_world(statements)) with data.policy_plan as object.union(object.remove(data.policy_plan, ["deployment_identity", "default_regions"]), {"deployment_identity": d, "default_regions": regions}) with data.plan.lib.instance_env as "security"
}

test_violation_regional_deny_missing_in_region_set_partition if {
	fixture.has(env_deny_missing, security_msgs(valid_apply, regional_decl))
}

test_pass_regional_deny_absent_without_region_set if {
	every partition in ["aws-us-gov", "aws-cn"] {
		not fixture.has(env_deny_missing, security_msgs(in_partition(valid_apply, partition), regional_decl))
	}
}

# 宣言 regional_denies に無い Deny は、集合を持たない partition でも求める。
test_violation_env_deny_missing_without_region_set if {
	fixture.has(env_deny_missing, security_msgs(in_partition(valid_apply, "aws-us-gov"), env_decl))
}

# partition を1つに決められなければ（ARN の partition が混ざる、ARN が無い）、求める。
test_violation_regional_deny_missing_when_partition_undecided if {
	mixed := array.concat(in_partition([bootstrap_denies[0]], "aws-us-gov"), array.concat([bootstrap_denies[1]], apply_only))
	fixture.has(env_deny_missing, security_msgs(mixed, regional_decl))
	fixture.has(env_deny_missing, security_msgs(apply_only, regional_decl))
}

# 宣言 default_regions に key が在れば、集合が空でも、その partition は集合を持つものとして求める（repository-wide/ADR-0209
# 決定4 は key の無い partition を外す）。
test_violation_regional_deny_missing_when_partition_key_empty if {
	regions := object.union(data.policy_plan.default_regions, {"aws-us-gov": []})
	fixture.has(env_deny_missing, security_msgs_regions(in_partition(valid_apply, "aws-us-gov"), regional_decl, regions))
}

# NotResource にだけ在る ARN の partition でも決める。
test_pass_regional_deny_absent_with_not_resource_partition if {
	not_resource := [{"Sid": "DenyOthers", "Effect": "Deny", "Action": "iam:PassRole", "NotResource": "arn:aws-us-gov:iam::123456789012:role/x"}]
	not fixture.has(env_deny_missing, security_msgs(array.concat(apply_only, not_resource), regional_decl))
}

# 実の宣言の regional_denies の4つ（apply_only_denies の2つと、env security の2つ）。
real_regional := data.policy_plan.deployment_identity.workload.regional_denies

real_regional_decl := json.patch(decl, [
	{"op": "replace", "path": "/workload/apply_only_denies", "value": ["DenyBoundaryRemoval", "DenyBaselineOutsideRegions", "DenyBaselineOutsideUsedRegions"]},
	{"op": "replace", "path": "/workload/env_only_apply_denies", "value": {"security": ["DenyFindingExportOutsideUsedRegions", "DenyMacieOutsideUsedRegions"]}},
	{"op": "replace", "path": "/workload/regional_denies", "value": real_regional},
])

regional_deny_statement(sid) := {"Sid": sid, "Effect": "Deny", "Action": "macie2:GetMember", "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["ap-northeast-1"]}}}

regional_statements := [regional_deny_statement(sid) | some sid in real_regional]

missing_msg(sid) := sprintf("[PLAN-AWP-05] apply の role の %s に、宣言した apply の role だけの Deny %s がありません", [apply_address, sid])

test_real_regional_denies_declared if {
	sort(real_regional) == ["DenyBaselineOutsideRegions", "DenyBaselineOutsideUsedRegions", "DenyFindingExportOutsideUsedRegions", "DenyMacieOutsideUsedRegions"]
}

test_pass_real_regional_denies_present if {
	count(security_msgs(array.concat(valid_apply, regional_statements), real_regional_decl)) == 0
}

test_violation_real_regional_deny_missing if {
	every sid in real_regional {
		msgs := security_msgs(array.concat(valid_apply, [st | some st in regional_statements; st.Sid != sid]), real_regional_decl)
		fixture.has(missing_msg(sid), msgs)
	}
}

# 集合を持たない partition では4つだけを外し、宣言のほかの apply の role だけの Deny は求める。
test_real_regional_denies_exempt_without_region_set if {
	msgs := security_msgs(in_partition(bootstrap_denies, "aws-cn"), real_regional_decl)
	every sid in real_regional {
		not fixture.has(missing_msg(sid), msgs)
	}
	fixture.has(missing_msg("DenyBoundaryRemoval"), msgs)
}

test_violation_boundary_removal_deny_shape if {
	every s in [
		{"Sid": "DenyBoundaryRemoval", "Effect": "Deny", "Action": "iam:DeleteRolePermissionsBoundary", "Resource": ops_roles},
		{"Sid": "DenyBoundaryRemoval", "Effect": "Deny", "Action": "iam:DeleteRolePolicy", "Resource": "*"},
		{"Sid": "DenyBoundaryRemoval", "Effect": "Deny", "Action": "iam:DeleteRolePermissionsBoundary", "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "true"}}},
		{"Sid": "DenyBoundaryRemoval", "Effect": "Deny", "Action": "iam:DeleteRolePermissionsBoundary", "NotResource": "arn:aws:iam::123456789012:role/x"},
	] {
		msgs := messages_for(world(valid_workload, valid_boundary, array.concat(bootstrap_denies, [s])), decl)
		fixture.has(sprintf("[PLAN-AWP-05] apply の role の %s が、iam:DeleteRolePermissionsBoundary を", [apply_address]), msgs)
	}
}

test_pass_boundary_removal_deny_forms if {
	s := {"Sid": "DenyBoundaryRemoval", "Effect": "Deny", "Action": ["IAM:DeleteRolePermissionsBoundary"], "Resource": ["*"]}
	count(messages_for(world(valid_workload, valid_boundary, array.concat(bootstrap_denies, [s])), decl)) == 0
}

# --- 3つ目の policy（account-baseline の管理。deployment-identity/ADR-0201 決定17・21）---

messages_2(statements) := messages_for(array.concat(without(valid_world, policy_2_address), [policy_2_rc(statements)]), decl)

test_violation_policy_2_name if {
	bad := res("aws_iam_policy", policy_2_address, {"name": "tabp-admin-ci-apply-workload-3", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-3", [iam]), "policy": json.marshal({"Statement": valid_policy_2})})
	fixture.has(sprintf("[PLAN-AWP-00] %s の名前", [policy_2_address]), messages_for(array.concat(without(valid_world, policy_2_address), [bad]), decl))
}

test_violation_policy_2_unknown_arn if {
	bad := json.patch(policy_2_rc(valid_policy_2), [{"op": "remove", "path": "/change/after/arn"}])
	fixture.has(sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていません", [policy_2_address]), messages_for(array.concat(without(valid_world, policy_2_address), [bad]), decl))
}

# 3つ目の policy の文が workload_allows に入らないと、IAM の書き込みの検査は付いた policy を見ずに緑になる。
test_violation_iam_write_in_policy_2 if {
	s := {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": sprintf("%s:role/tabp-admin-ci-apply", [iam])}
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:putrolepolicy", [policy_2_address]), messages_2(array.concat(valid_policy_2, [s])))
}

test_violation_account_iam_write_outside_declaration if {
	every s in [
		{"Effect": "Allow", "Action": "iam:DeleteAccountPasswordPolicy", "Resource": "*"},
		{"Effect": "Allow", "Action": "iam:EnableOrganizationsRootSessions", "Resource": "*"},
		{"Effect": "Allow", "Action": "iam:UpdateAccountPasswordPolicy", "Resource": sprintf("%s:role/tabp-admin-ci-apply", [iam])},
	] {
		fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が", [policy_2_address]), messages_2(array.concat(valid_policy_2, [s])))
	}
	d := json.patch(decl, [{"op": "replace", "path": "/workload/account_iam_writes", "value": []}])
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:updateaccountpasswordpolicy を * に許しています", [policy_2_address]), messages_for(valid_world, d))
}

test_violation_pass_service_linked_role_outside_declaration if {
	every s in [
		{"Effect": "Allow", "Action": "iam:PassRole", "Resource": config_slr},
		{"Effect": "Allow", "Action": "iam:PassRole", "Resource": config_slr, "Condition": {"StringEquals": {"iam:PassedToService": "scheduler.amazonaws.com"}}},
		{"Effect": "Allow", "Action": "iam:PassRole", "Resource": config_slr, "Condition": {"StringEquals": {"iam:AWSServiceName": "config.amazonaws.com"}}},
		{"Effect": "Allow", "Action": "iam:PassRole", "Resource": sprintf("%s:role/aws-service-role/config.amazonaws.com/*", [iam]), "Condition": {"StringEquals": {"iam:PassedToService": "config.amazonaws.com"}}},
	] {
		fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:passrole", [policy_2_address]), messages_2(replace(valid_policy_2, 1, s)))
	}
	d := json.patch(decl, [{"op": "replace", "path": "/workload/service_linked_roles", "value": ["management.chatbot.amazonaws.com"]}])
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:passrole", [policy_2_address]), messages_for(valid_world, d))
}

# service-linked role を渡す文の免除が、usecase の role を同じサービスへ渡す文に及ばないこと。
test_violation_pass_usecase_role_to_slr_service if {
	every s in [
		{"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ops_roles], "Condition": {"StringEquals": {"iam:PassedToService": "config.amazonaws.com"}}},
		{"Effect": "Allow", "Action": "iam:PassRole", "Resource": [config_slr, ops_roles], "Condition": {"StringEquals": {"iam:PassedToService": "config.amazonaws.com"}}},
	] {
		fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の Allow が iam:PassRole", [policy_2_address]), messages_2(array.concat(valid_policy_2, [s])))
	}
}

# Resource の無い文は免除の every を空で満たす。免除が count で外れることを固定する。
test_violation_pass_role_without_resource_not_exempt if {
	s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [], "Condition": {"StringEquals": {"iam:PassedToService": "config.amazonaws.com"}}}
	fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の Allow が iam:PassRole", [policy_2_address]), messages_2(array.concat(valid_policy_2, [s])))
}

# --- usecase ごとの組と env を限った policy（deployment-identity/ADR-0201 決定13・14・17）---

test_pass_security_instance if {
	count(security_messages(valid_security_tooling)) == 0
}

# 正規の instance（管理アカウントの形）と env の違う instance には、env security に限った boundary が無い。
test_violation_security_boundary_outside_security if {
	msgs := messages_for(valid_security_world, decl)
	fixture.has("[PLAN-AWP-00] plan の boundary の instance", msgs)
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:createrole を %s に許しています", [security_tooling_address, sec_roles]), msgs)
}

# env security でなければ、security-tooling の接頭辞は宣言した usecase の接頭辞に入らない。
test_violation_security_prefix_write_outside_security if {
	s := {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": [sec_roles], "Condition": sec_pb}
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:putrolepolicy を %s に許しています", [workload_address, sec_roles]), messages(array.concat(valid_workload, [s])))
}

test_violation_security_policy_name if {
	bad := res("aws_iam_policy", security_tooling_address, {"name": "tabp-admin-ci-apply-workload-4", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-4", [iam]), "policy": json.marshal({"Statement": valid_security_tooling})})
	fixture.has(sprintf("[PLAN-AWP-00] %s の名前", [security_tooling_address]), security_messages_for(array.concat(without(valid_security_world, security_tooling_address), [bad]), decl))
}

test_violation_security_policy_unknown_arn if {
	bad := json.patch(security_tooling_read_rc(valid_security_tooling_read), [{"op": "remove", "path": "/change/after/arn"}])
	fixture.has(sprintf("[PLAN-AWP-00] %s の ARN が plan で決まっていません", [security_tooling_read_address]), security_messages_for(array.concat(without(valid_security_world, security_tooling_read_address), [bad]), decl))
}

awp02_usecase(address, k, r) := sprintf("[PLAN-AWP-02] p.json: %s の Allow が usecase %s の role %s への", [address, k, r])

# ほかの usecase の boundary で role を作れない。
test_violation_role_write_with_other_usecase_boundary if {
	every c in [
		[security_tooling_address, "security-tooling", sec_roles, pb],
		[security_tooling_address, "security-tooling", sec_roles, {"StringEquals": {"iam:PermissionsBoundary": [sec_boundary_arn, boundary_arn]}}],
	] {
		s := {"Effect": "Allow", "Action": "iam:CreateRole", "Resource": [c[2]], "Condition": c[3]}
		fixture.has(awp02_usecase(c[0], c[1], c[2]), security_messages(replace(valid_security_tooling, 1, s)))
	}
	s := {"Effect": "Allow", "Action": "iam:CreateRole", "Resource": [ops_roles], "Condition": sec_pb}
	msgs := security_messages_for(array.concat(without(valid_security_world, workload_address), [workload_rc(replace(valid_workload, 1, s))]), decl)
	fixture.has(awp02_usecase(workload_address, "ops-notification", ops_roles), msgs)
}

test_violation_role_write_across_usecases_in_one_statement if {
	s := {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": [ops_roles, sec_roles], "Condition": sec_pb}
	fixture.has(awp02_usecase(security_tooling_address, "ops-notification", ops_roles), security_messages(replace(valid_security_tooling, 1, s)))
}

awp03_usecase(address, k, r) := sprintf("[PLAN-AWP-03] p.json: %s の Allow が usecase %s の role %s を、その usecase の渡し先", [address, k, r])

# usecase の role は、その usecase の渡し先にだけ渡せる。
test_violation_pass_role_to_other_usecase_service if {
	every svc in ["chatbot.amazonaws.com", "scheduler.amazonaws.com"] {
		s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [sec_roles], "Condition": {"StringEquals": {"iam:PassedToService": [svc]}}}
		fixture.has(awp03_usecase(security_tooling_address, "security-tooling", sec_roles), security_messages(replace(valid_security_tooling, 2, s)))
	}
	s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ops_roles], "Condition": to_cloudtrail}
	msgs := security_messages_for(array.concat(without(valid_security_world, workload_address), [workload_rc(replace(valid_workload, 4, s))]), decl)
	fixture.has(awp03_usecase(workload_address, "ops-notification", ops_roles), msgs)
}

awp03_named(address, k, r, svc) := sprintf("[PLAN-AWP-03] p.json: %s の Allow が usecase %s の role %s を %s へ渡すことを許しています。", [address, k, r, svc])

# 渡してよい role を名指したサービスへは、その role の wildcard の無い ARN だけを渡せる。
test_violation_pass_other_role_to_named_service if {
	every r in [
		sec_roles,
		sprintf("%s:role/tabp-admin-sec-other", [iam]),
		sprintf("%s:role/tabp-admin-sec-config-org-2", [iam]),
		sprintf("%s:role/tabp-admin-sec-config-*", [iam]),
		sprintf("%s:role/tabp-admin-sec-config-or?", [iam]),
		"arn:aws-us-gov:iam::123456789012:role/tabp-admin-sec-config-org",
	] {
		s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [config_role, r], "Condition": to_config}
		fixture.has(awp03_named(security_tooling_address, "security-tooling", r, "config.amazonaws.com"), security_messages(replace(valid_security_tooling, 3, s)))
	}
}

# 正しい文を残したまま足した文も、Resource が文字列でも、Action の大文字と wildcard でも落とす。
test_violation_pass_other_role_to_named_service_in_added_statement if {
	every s in [
		{"Effect": "Allow", "Action": "IAM:PASSROLE", "Resource": sec_roles, "Condition": to_config},
		{"Effect": "Allow", "Action": "iam:Pass*", "Resource": sec_roles, "Condition": to_config},
		{"Effect": "Allow", "Action": ["iam:GetRole", "iam:PassRole"], "Resource": sec_roles, "Condition": to_config},
	] {
		fixture.has(awp03_named(security_tooling_address, "security-tooling", sec_roles, "config.amazonaws.com"), security_messages(array.concat(valid_security_tooling, [s])))
	}
}

# Resource が空か無い PassRole の Allow は、渡す role を見られないので落とす。
test_violation_pass_role_without_resource if {
	every s in [
		{"Effect": "Allow", "Action": "iam:PassRole", "Resource": [], "Condition": to_config},
		{"Effect": "Allow", "Action": "iam:PassRole", "Condition": to_config},
	] {
		fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の iam:PassRole の Allow が Resource を持ちません", [security_tooling_address]), security_messages(array.concat(valid_security_tooling, [s])))
	}
	not fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の iam:PassRole の Allow が Resource を持ちません", [security_tooling_address]), security_messages(valid_security_tooling))
}

# 名指したサービスとほかの渡し先を1つの文に並べると、接頭辞の role が名指したサービスへも渡る。
test_violation_pass_prefix_roles_to_named_and_other_service if {
	s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [sec_roles], "Condition": {"StringEquals": {"iam:PassedToService": ["cloudtrail.amazonaws.com", "config.amazonaws.com"]}}}
	fixture.has(awp03_named(security_tooling_address, "security-tooling", sec_roles, "config.amazonaws.com"), security_messages(replace(valid_security_tooling, 2, s)))
}

# 名指した role を、名指していない渡し先へ渡す文は、usecase の渡し先の規則のまま通る。名指しは、ほかのサービスを狭めない。
test_pass_named_role_and_prefix_roles if {
	count(security_messages(valid_security_tooling)) == 0
	s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [config_role], "Condition": to_cloudtrail}
	not fixture.has("[PLAN-AWP-03]", security_messages(array.concat(valid_security_tooling, [s])))
}

# 名指しを宣言から外すと、接頭辞のどの role も Config へ渡せる形が通る。名指しが効いていることの対照。
test_pass_prefix_roles_without_named_declaration if {
	d := json.patch(decl, [{"op": "remove", "path": "/workload/usecases/security-tooling/passed_roles"}])
	s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [sec_roles], "Condition": to_config}
	count(security_messages_for(security_world(replace(valid_security_tooling, 3, s)), d)) == 0
}

# 名指した role と渡し先の組を使う Allow が無ければ落とす。宣言だけが残って、検査が何も見ない状態を作らない。
test_violation_named_role_unused if {
	unused := sprintf("[PLAN-AWP-03] 宣言 deployment_identity.workload.usecases.security-tooling.passed_roles の %s を config.amazonaws.com へ渡す iam:PassRole の Allow が、入力にありません。", [config_role])
	without_pass := array.slice(valid_security_tooling, 0, 3)
	fixture.has(unused, security_messages(without_pass))
	to_other := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": config_role, "Condition": to_cloudtrail}
	fixture.has(unused, security_messages(replace(valid_security_tooling, 3, to_other)))
	denied := {"Effect": "Deny", "Action": "iam:PassRole", "Resource": config_role, "Condition": to_config}
	fixture.has(unused, security_messages(replace(valid_security_tooling, 3, denied)))
	read_only := {"Effect": "Allow", "Action": "iam:GetRole", "Resource": config_role, "Condition": to_config}
	fixture.has(unused, security_messages(replace(valid_security_tooling, 3, read_only)))
	d := json.patch(decl, [{"op": "add", "path": "/workload/usecases/security-tooling/passed_roles/config.amazonaws.com/1", "value": "unused-role"}])
	fixture.has("[PLAN-AWP-03] 宣言 deployment_identity.workload.usecases.security-tooling.passed_roles の arn:aws:iam::123456789012:role/tabp-admin-sec-unused-role を", security_messages_for(valid_security_world, d))
	not fixture.has("[PLAN-AWP-03] 宣言 deployment_identity.workload.usecases.security-tooling.passed_roles", security_messages(valid_security_tooling))
}

# env security でない instance には security-tooling の boundary が無く、名指しの組も求めない。
test_pass_named_role_not_required_outside_security if {
	not fixture.has("[PLAN-AWP-03] 宣言 deployment_identity.workload.usecases.security-tooling.passed_roles", messages_for(valid_world, decl))
}

# 実の宣言で、Config へ渡してよい role が1つに名指されている。
test_real_declaration_passed_roles if {
	us := data.policy_plan.deployment_identity.workload.usecases
	{k: u.passed_roles | some k, u in us; "passed_roles" in object.keys(u)} == {"security-tooling": {"config.amazonaws.com": ["config-org"]}}
}

# env security でない instance では、security-tooling の渡し先は宣言した渡し先に入らない。
test_violation_pass_role_to_cloudtrail_outside_security if {
	s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ops_roles], "Condition": to_cloudtrail}
	fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の Allow が iam:PassRole を、条件 StringEquals の iam:PassedToService を宣言したサービス [\"chatbot.amazonaws.com\", \"scheduler.amazonaws.com\"] に限らずに", [workload_address]), messages(replace(valid_workload, 4, s)))
}

test_violation_attach_other_usecase_policy if {
	every c in [
		[ops_roles, sec_policies, "ops-notification", pb],
		[sec_roles, ops_policies, "security-tooling", sec_pb],
	] {
		s := {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": [c[0]], "Condition": object.union(c[3], {"ArnLike": {"iam:PolicyARN": [c[1]]}})}
		msgs := security_messages_for(array.concat(without(valid_security_world, policy_3_address), [policy_3_rc(array.concat(valid_policy_3, [s]))]), decl)
		fixture.has(sprintf("[PLAN-AWP-04] p.json: %s の Allow が usecase %s の role %s に、ほかの usecase の policy %s を", [policy_3_address, c[2], c[0], c[1]]), msgs)
	}
}

# env を限った policy が無い env の instance では、正規の instance と同じに評価する。
test_pass_member_instance_of_other_env if {
	count(messages_for(valid_world, decl)) == 0 with data.plan.lib.instance_env as "other"
	fixture.has("[PLAN-AWP-00] plan の boundary の instance", messages_for(valid_security_world, decl)) with data.plan.lib.instance_env as "other"
}

# env_only_policies が無いか空なら、どの policy と boundary も正規の instance に在ることを求める（fail-closed）。
test_violation_env_only_policies_absent_requires_everything if {
	every d in [object.remove(decl, ["env_only_policies"]), object.union(object.remove(decl, ["env_only_policies"]), {"env_only_policies": {}})] {
		msgs := messages_for(valid_world, d)
		every address in [security_tooling_address, security_tooling_read_address, sec_boundary_address, audit_evidence_address, audit_boundary_address] {
			fixture.has(sprintf("[PLAN-AWP-00] %s が入力にありません", [address]), msgs)
		}
	}
}

sec_awp05 := sprintf("[PLAN-AWP-05] p.json: %s の Deny が、apply の role %s の Deny", [sec_boundary_address, apply_address])

security_boundary_messages(boundary) := security_messages_for(array.concat(without(valid_security_world, sec_boundary_address), [sec_boundary_rc(boundary)]), decl)

test_violation_security_boundary_deny_differs if {
	extra := {"Sid": "DenyOther", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:s3:::x"}
	changed := json.patch(bootstrap_denies[1], [{"op": "replace", "path": "/Resource", "value": ["arn:aws:iam::123456789012:role/other"]}])
	every boundary in [
		array.concat(sec_boundary_allow, [bootstrap_denies[0]]),
		array.concat(array.concat(sec_boundary_allow, bootstrap_denies), [extra]),
		array.concat(sec_boundary_allow, [bootstrap_denies[0], changed]),
		array.concat(array.concat(sec_boundary_allow, bootstrap_denies), apply_only),
	] {
		fixture.has(sec_awp05, security_boundary_messages(boundary))
	}
	not fixture.has(sec_awp05, security_boundary_messages(array.concat(sec_boundary_allow, bootstrap_denies)))
}

# --- audit-evidence（log-archive。deployment-identity/ADR-0201 決定13-17）---

test_pass_log_archive_instance if {
	count(audit_messages(valid_audit_evidence)) == 0
}

# 正規の instance と env の違う instance には、env log-archive に限った boundary が無く、audit-evidence の接頭辞へ書けない。
test_violation_audit_evidence_outside_log_archive if {
	msgs := messages_for(valid_audit_world, decl)
	fixture.has("[PLAN-AWP-00] plan の boundary の instance", msgs)
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:createrole を %s に許しています", [audit_evidence_address, audit_roles]), msgs)
	fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の Allow が iam:PassRole を、条件 StringEquals の iam:PassedToService を宣言したサービス", [audit_evidence_address]), security_messages_for(valid_audit_world, decl))
}

test_violation_audit_evidence_policy_name if {
	bad := res("aws_iam_policy", audit_evidence_address, {"name": "tabp-admin-ci-apply-workload-4", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-4", [iam]), "policy": json.marshal({"Statement": valid_audit_evidence})})
	fixture.has(sprintf("[PLAN-AWP-00] %s の名前", [audit_evidence_address]), audit_messages_for(array.concat(without(valid_audit_world, audit_evidence_address), [bad]), decl))
}

test_violation_audit_evidence_role_write_with_other_boundary if {
	s := {"Effect": "Allow", "Action": "iam:CreateRole", "Resource": [audit_roles], "Condition": pb}
	fixture.has(awp02_usecase(audit_evidence_address, "audit-evidence", audit_roles), audit_messages(replace(valid_audit_evidence, 1, s)))
}

test_violation_audit_evidence_pass_role_to_other_service if {
	every svc in ["batchoperations.s3.amazonaws.com", "scheduler.amazonaws.com"] {
		s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [replication_role], "Condition": {"StringEquals": {"iam:PassedToService": [svc]}}}
		fixture.has(awp03_usecase(audit_evidence_address, "audit-evidence", replication_role), audit_messages(replace(valid_audit_evidence, 2, s)))
	}
}

audit_awp05 := sprintf("[PLAN-AWP-05] p.json: %s の Deny が、apply の role %s の Deny", [audit_boundary_address, apply_address])

test_violation_audit_boundary_deny_differs if {
	msgs := audit_messages_for(array.concat(without(valid_audit_world, audit_boundary_address), [audit_boundary_rc(array.concat(audit_boundary_allow, [bootstrap_denies[0]]))]), decl)
	fixture.has(audit_awp05, msgs)
}

# account alias の書き込みは、宣言に在っても env が sandbox の instance でなければ通さない（account-baseline/ADR-0104）。
alias_writes := [
	{"Effect": "Allow", "Action": "iam:CreateAccountAlias", "Resource": "*"},
	{"Effect": "Allow", "Action": "iam:DeleteAccountAlias", "Resource": "*"},
]

test_violation_alias_write_outside_sandbox if {
	every env in [null, "dev", "security"] {
		msgs := messages_2(array.concat(valid_policy_2, alias_writes)) with data.plan.lib.instance_env as env
		fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:createaccountalias を * に許しています", [policy_2_address]), msgs)
		fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:deleteaccountalias を * に許しています", [policy_2_address]), msgs)
	}
}

test_pass_alias_write_in_sandbox if {
	msgs := messages_2(array.concat(valid_policy_2, alias_writes)) with data.plan.lib.instance_env as "sandbox"
	count({m | some m in msgs; contains(m, "[PLAN-AWP-01]")}) == 0
}

test_violation_alias_write_in_sandbox_outside_declaration if {
	d := json.patch(decl, [{"op": "replace", "path": "/workload/sandbox_account_iam_writes", "value": []}])
	msgs := messages_for(array.concat(without(valid_world, policy_2_address), [policy_2_rc(array.concat(valid_policy_2, alias_writes))]), d) with data.plan.lib.instance_env as "sandbox"
	fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:createaccountalias を * に許しています", [policy_2_address]), msgs)
}

# --- image-registry（env dev・stg・prd・sandbox の instance。role を渡さない usecase） ---

test_pass_image_registry_instances if {
	every env in image_registry_envs {
		msgs := messages_for(valid_image_world, decl) with data.plan.lib.instance_env as env
		count(msgs) == 0
	}
}

# 正規の instance と env の違う instance には、image-registry の boundary が無く、その接頭辞へ書けない。
test_violation_image_registry_outside_its_envs if {
	fixture.has("[PLAN-AWP-00] plan の boundary の instance", messages_for(valid_image_world, decl))
	every env in [null, "security", "log-archive", "other"] {
		msgs := messages_for(valid_image_world, decl) with data.plan.lib.instance_env as env
		fixture.has(sprintf("[PLAN-AWP-01] p.json: %s の Allow が iam:createrole を %s に許しています", [image_registry_address, ecr_roles]), msgs)
	}
}

test_violation_image_registry_policy_name if {
	bad := res("aws_iam_policy", image_registry_address, {"name": "tabp-admin-ci-apply-workload-4", "arn": sprintf("%s:policy/tabp-admin-ci-apply-workload-4", [iam]), "policy": json.marshal({"Statement": valid_image_registry})})
	fixture.has(sprintf("[PLAN-AWP-00] %s の名前", [image_registry_address]), image_messages_for(array.concat(without(valid_image_world, image_registry_address), [bad]), decl))
	bad_read := res("aws_iam_policy", image_registry_read_address, {"name": "tabp-admin-ci-apply-image-registry", "arn": sprintf("%s:policy/tabp-admin-ci-apply-image-registry", [iam]), "policy": json.marshal({"Statement": valid_image_registry_read})})
	fixture.has(sprintf("[PLAN-AWP-00] %s の名前", [image_registry_read_address]), image_messages_for(array.concat(without(valid_image_world, image_registry_read_address), [bad_read]), decl))
}

test_violation_image_registry_role_write_with_other_boundary if {
	s := {"Effect": "Allow", "Action": "iam:CreateRole", "Resource": [ecr_roles], "Condition": pb}
	fixture.has(awp02_usecase(image_registry_address, "image-registry", ecr_roles), image_messages(replace(valid_image_registry, 1, s)))
}

test_violation_image_registry_role_write_without_boundary if {
	s := {"Effect": "Allow", "Action": "iam:CreateRole", "Resource": [ecr_roles]}
	fixture.has(sprintf("[PLAN-AWP-02] p.json: %s の Allow が iam:createrole を、条件 StringEquals の iam:PermissionsBoundary を宣言した boundary", [image_registry_address]), image_messages(replace(valid_image_registry, 1, s)))
}

# 渡し先が空の usecase の role は、ほかの usecase の渡し先へも、条件なしでも渡せない。
test_violation_image_registry_pass_role if {
	every svc in ["chatbot.amazonaws.com", "scheduler.amazonaws.com", "ecs-tasks.amazonaws.com"] {
		s := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ecr_roles], "Condition": {"StringEquals": {"iam:PassedToService": [svc]}}}
		fixture.has(awp03_usecase(image_registry_address, "image-registry", ecr_roles), image_messages(array.concat(valid_image_registry, [s])))
	}
	bare := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ecr_roles]}
	fixture.has(sprintf("[PLAN-AWP-03] p.json: %s の Allow が iam:PassRole を、条件 StringEquals の iam:PassedToService を宣言したサービス", [image_registry_address]), image_messages(array.concat(valid_image_registry, [bare])))
	shared := {"Effect": "Allow", "Action": "iam:PassRole", "Resource": [ecr_roles], "Condition": {"StringEquals": {"iam:PassedToService": ["scheduler.amazonaws.com"]}}}
	msgs := image_messages_for(array.concat(without(valid_image_world, workload_address), [workload_rc(array.concat(valid_workload, [shared]))]), decl)
	fixture.has(awp03_usecase(workload_address, "image-registry", ecr_roles), msgs)
}

# 渡し先を空にした usecase は、既に在る PassRole の文が落ちる。空を受けても、渡し先の保証は外れない。
test_violation_emptied_passed_to_services if {
	d := json.patch(decl, [{"op": "replace", "path": "/workload/usecases/ops-notification/passed_to_services", "value": []}])
	fixture.has(awp03_usecase(workload_address, "ops-notification", ops_roles), messages_for(valid_world, d))
}

# 実の宣言で、role を渡す usecase の渡し先が空になっていない。
test_real_declaration_passed_to_services if {
	us := data.policy_plan.deployment_identity.workload.usecases
	{k | some k, u in us; count(u.passed_to_services) == 0} == {"image-registry"}
	object.keys(us) == {"ops-notification", "security-tooling", "audit-evidence", "image-registry"}
}

test_violation_image_registry_attach_policy if {
	attach := {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": [ecr_roles], "Condition": ecr_pb}
	fixture.has(sprintf("[PLAN-AWP-04] p.json: %s の Allow が iam:AttachRolePolicy を", [image_registry_address]), image_messages(array.concat(valid_image_registry, [attach])))
	other := object.union(attach, {"Condition": object.union(ecr_pb, {"ArnLike": {"iam:PolicyARN": [ops_policies]}})})
	fixture.has(sprintf("[PLAN-AWP-04] p.json: %s の Allow が usecase image-registry の role %s に、ほかの usecase の policy %s を", [image_registry_address, ecr_roles, ops_policies]), image_messages(array.concat(valid_image_registry, [other])))
}

ecr_awp05 := sprintf("[PLAN-AWP-05] p.json: %s の Deny が、apply の role %s の Deny", [ecr_boundary_address, apply_address])

test_violation_image_registry_boundary_deny_differs if {
	msgs := image_messages_for(array.concat(without(valid_image_world, ecr_boundary_address), [ecr_boundary_rc(array.concat(ecr_boundary_allow, [bootstrap_denies[0]]))]), decl)
	fixture.has(ecr_awp05, msgs)
}
