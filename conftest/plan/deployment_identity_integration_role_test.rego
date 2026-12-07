package plan.deployment_identity_integration_role_test

import data.plan.deployment_identity_integration_role as p
import data.plan.fixture

decl := {
	"module": "module.deployment_identity.",
	"integration_role": {
		"env": "sandbox",
		"role": "module.deployment_identity.module.github_oidc.aws_iam_role.this[\"integration\"]",
		"policy": "module.deployment_identity.module.github_oidc.aws_iam_role_policy.this[\"integration\"]",
		"boundary": "module.deployment_identity.module.github_oidc.aws_iam_policy.integration_boundary[0]",
	},
	"plan_role": {
		"role": "module.deployment_identity.module.github_oidc.aws_iam_role.this[\"plan\"]",
		"policy": "module.deployment_identity.module.github_oidc.aws_iam_role_policy.this[\"plan\"]",
	},
	"replica_usecases": {"state-backend": {"prefix": "itsb"}},
}

prefix := "module.deployment_identity.module.github_oidc."

boundary_arn := "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary"

replica_buckets := ["arn:aws:s3:::itsb*-sandbox-tfstate-111111111111-ap-northeast-1-an", "arn:aws:s3:::itsb*-sandbox-tfplan-111111111111-ap-northeast-1-an", "arn:aws:s3:::itsb*-sandbox-tfapply-111111111111-ap-northeast-1-an"]

replica_key := "arn:aws:kms:ap-northeast-1:111111111111:key/*"

replica_role := "arn:aws:iam::111111111111:role/itsb*-sandbox-ci-*"

create_buckets := {"Sid": "CreateReplicaBuckets", "Effect": "Allow", "Action": "s3:CreateBucket", "Resource": replica_buckets, "Condition": {"StringEquals": {"s3:x-amz-bucket-namespace": "account-regional"}}}

s3_allow := {"Sid": "ManageReplicaBuckets", "Effect": "Allow", "Action": ["s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:GetAccelerateConfiguration", "s3:GetBucketAcl", "s3:GetBucketCORS", "s3:GetBucketLogging", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketOwnershipControls", "s3:GetBucketPolicy", "s3:GetBucketPublicAccessBlock", "s3:GetBucketRequestPayment", "s3:GetBucketTagging", "s3:GetBucketVersioning", "s3:GetBucketWebsite", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration", "s3:GetReplicationConfiguration", "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:ListBucketVersions", "s3:ListTagsForResource", "s3:PutBucketOwnershipControls", "s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock", "s3:PutBucketTagging", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutLifecycleConfiguration", "s3:TagResource"], "Resource": replica_buckets}

objects_allow := {"Sid": "ManageReplicaObjects", "Effect": "Allow", "Action": ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"], "Resource": [sprintf("%s/*", [b]) | some b in replica_buckets]}

list_buckets := {"Sid": "ListAllMyBuckets", "Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}

create_keys := {
	"Sid": "CreateReplicaKeys",
	"Effect": "Allow",
	"Action": "kms:CreateKey",
	"Resource": "*",
	"Condition": {
		"StringEquals": {"kms:KeySpec": "SYMMETRIC_DEFAULT", "kms:KeyUsage": "ENCRYPT_DECRYPT"},
		"StringEqualsIfExists": {"kms:KeyOrigin": "AWS_KMS"},
		"BoolIfExists": {"kms:MultiRegion": "false"},
	},
}

key_allow := {"Sid": "ManageReplicaKeys", "Effect": "Allow", "Action": ["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"], "Resource": replica_key}

alias_allow := {"Sid": "ManageReplicaKeyAliases", "Effect": "Allow", "Action": ["kms:CreateAlias", "kms:DeleteAlias"], "Resource": ["arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfstate", "arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfoutput", replica_key]}

read_keys := {"Sid": "ReadKeys", "Effect": "Allow", "Action": ["kms:DescribeKey", "kms:ListResourceTags"], "Resource": replica_key}

list_keys := {"Sid": "ListKeys", "Effect": "Allow", "Action": "kms:ListKeys", "Resource": "*"}

list_aliases := {"Sid": "ListKeyAliases", "Effect": "Allow", "Action": "kms:ListAliases", "Resource": "*"}

create_role := {"Sid": "CreateReplicaRoles", "Effect": "Allow", "Action": "iam:CreateRole", "Resource": replica_role, "Condition": {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}}

manage_roles := {"Sid": "ManageReplicaRoles", "Effect": "Allow", "Action": ["iam:DeleteRole", "iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"], "Resource": replica_role}

list_roles := {"Sid": "IamListRoles", "Effect": "Allow", "Action": "iam:ListRoles", "Resource": "*"}

s3_denial := {"Sid": "DenyResidentBuckets", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:s3:::tabp-*", "arn:aws:s3:::tabp-*/*"]}

iam_denial := {"Sid": "DenyResidentIam", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:iam::111111111111:role/tabp-*", "arn:aws:iam::111111111111:policy/tabp-*"]}

d1 := {
	"Sid": "DenyResidentKeyChange",
	"Effect": "Deny",
	"Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"],
	"Resource": "arn:aws:kms:*:111111111111:key/*",
	"Condition": {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-*"}},
}

d2 := {"Sid": "DenyResidentAliasChange", "Effect": "Deny", "Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"], "Resource": "arn:aws:kms:*:111111111111:alias/tabp-*"}

valid := [create_buckets, s3_allow, objects_allow, list_buckets, s3_denial, create_keys, key_allow, alias_allow, read_keys, list_keys, list_aliases, d1, d2, create_role, manage_roles, list_roles, iam_denial]

blanket_denial := {"Sid": "DenyAll", "Effect": "Deny", "Action": "*", "Resource": "*"}

change(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

role := change(concat("", [prefix, "aws_iam_role.this[\"integration\"]"]), "aws_iam_role", {"name": "tabp-sandbox-ci-integration", "arn": "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"})

policy(statements) := change(concat("", [prefix, "aws_iam_role_policy.this[\"integration\"]"]), "aws_iam_role_policy", {"name": "integration", "policy": json.marshal({"Statement": statements})})

boundary(statements) := change(concat("", [prefix, "aws_iam_policy.integration_boundary[0]"]), "aws_iam_policy", {"name": "tabp-sandbox-ci-integration-boundary", "arn": boundary_arn, "policy": json.marshal({"Statement": statements})})

plan_policy_with(resources) := change(decl.plan_role.policy, "aws_iam_role_policy", {"name": "plan", "policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": resources}]})})

plan_policy := plan_policy_with(["arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an", "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"])

input_with(statements) := fixture.plan([role, policy(statements), boundary([blanket_denial]), plan_policy])

without(statements, sid) := [s | some s in statements; s.Sid != sid]

replaced(statements, sid, x) := array.concat(without(statements, sid), [x])

# 宣言は丸ごと差し替える（理由は lib/fixture.rego の inline_declaration）。
with_decl(d) := object.union(object.remove(data.policy_plan, ["deployment_identity"]), {"deployment_identity": d})

policy_address := policy(valid).address

boundary_address := boundary([blanket_denial]).address

declaration_message := "[PLAN-INTEG-00] data.policy_plan.deployment_identity.integration_role が"

missing_message(a) := sprintf("[PLAN-INTEG-00] env sandbox の instance に、検証の role の宣言の %s がありません", [a])

resource_message(r) := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が", [policy_address, r])

create_role_message := sprintf("[PLAN-INTEG-05] %s: 検証の role の iam:CreateRole の Allow が", [policy_address])

boundary_message := sprintf("[PLAN-INTEG-05] %s: 複製の role の boundary が", [boundary_address])

messages_for(inp) := msgs if {
	msgs := p.deny with input as inp with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as "sandbox"
}

messages_with_decl(inp, d) := msgs if {
	msgs := p.deny with input as inp with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox"
}

resident_message(kind) := sprintf("[PLAN-INTEG-01] %s: 検証の role が、常駐の %s の名前", [policy_address, kind])

# 欠けた Deny の種類だけを名指す。
only_resident_missing(msgs, kind) if {
	fixture.has(resident_message(kind), msgs)
	every other in {"S3", "IAM"} - {kind} {
		not fixture.has(resident_message(other), msgs)
	}
	not fixture.has("[PLAN-INTEG-02]", msgs)
	not fixture.has("[PLAN-INTEG-03]", msgs)
}

test_pass_reference_shape if {
	count(messages_for(input_with(valid))) == 0
}

# 宣言の env でない instance（正規の instance を含む）は、検証の role を持たないことだけを見る。
test_pass_absent_outside_its_env if {
	plan_policy := change("module.deployment_identity.module.github_oidc.aws_iam_role_policy.this[\"plan\"]", "aws_iam_role_policy", {"policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::tabp-*"}]})})
	every env in [null, "log-archive"] {
		count(p.deny) == 0 with input as fixture.plan([plan_policy]) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as env
	}
}

test_violation_present_outside_its_env if {
	every c in [[null, "正規の instance（管理アカウントの形）"], ["log-archive", "env log-archive の instance"]] {
		msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as c[0]
		every a in [role.address, policy_address, boundary_address] {
			sprintf("[PLAN-INTEG-06] %s は env sandbox にだけ置く検証の role の構成物です。%sには置かないでください", [a, c[1]]) in msgs
		}
		not fixture.has("[PLAN-INTEG-01]", msgs)
	}
}

test_violation_declaration_missing if {
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl({"module": "module.deployment_identity."}) with data.plan.lib.instance_env as "sandbox"
	fixture.has(declaration_message, msgs)
}

test_violation_declaration_outside_module if {
	d := object.union(decl, {"integration_role": object.union(decl.integration_role, {"role": "module.other.aws_iam_role.this[\"integration\"]"})})
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox"
	fixture.has(declaration_message, msgs)
}

test_violation_declaration_extra_key if {
	d := object.union(decl, {"integration_role": object.union(decl.integration_role, {"extra": "x"})})
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox"
	fixture.has(declaration_message, msgs)
}

test_violation_declaration_env_malformed if {
	every env in ["Sandbox", "-sandbox", 1] {
		d := object.union(decl, {"integration_role": object.union(decl.integration_role, {"env": env})})
		msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox"
		fixture.has(declaration_message, msgs)
	}
}

test_violation_role_missing if {
	missing_message(role.address) in messages_for(fixture.plan([policy(valid), boundary([blanket_denial])]))
}

test_violation_policy_missing if {
	missing_message(policy_address) in messages_for(fixture.plan([role, boundary([blanket_denial])]))
}

test_violation_boundary_missing if {
	missing_message(boundary_address) in messages_for(fixture.plan([role, policy(valid)]))
}

test_violation_role_arn_unknown if {
	r := change(role.address, "aws_iam_role", {"name": "tabp-sandbox-ci-integration"})
	fixture.has(sprintf("[PLAN-INTEG-00] %s の arn が plan で決まっていません", [role.address]), messages_for(fixture.plan([r, policy(valid), boundary([blanket_denial])])))
}

test_violation_role_arn_malformed if {
	every arn in ["tabp-sandbox-ci-integration", "arn:aws:iam::1111:role/tabp-sandbox-ci-integration", "arn:aws:s3:::tabp-sandbox-ci-integration"] {
		r := change(role.address, "aws_iam_role", {"name": "tabp-sandbox-ci-integration", "arn": arn})
		fixture.has(sprintf("[PLAN-INTEG-00] %s の arn が IAM の role の ARN の形ではありません", [role.address]), messages_for(fixture.plan([r, policy(valid), boundary([blanket_denial])])))
	}
}

test_violation_role_name_unknown if {
	r := change(role.address, "aws_iam_role", {"arn": "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"})
	fixture.has(sprintf("[PLAN-INTEG-00] %s の name が plan で文字列に決まっていません", [role.address]), messages_for(fixture.plan([r, policy(valid), boundary([blanket_denial])])))
}

test_violation_role_name_not_string if {
	r := change(role.address, "aws_iam_role", {"name": 1, "arn": "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"})
	fixture.has(sprintf("[PLAN-INTEG-00] %s の name が plan で文字列に決まっていません", [role.address]), messages_for(fixture.plan([r, policy(valid), boundary([blanket_denial])])))
}

test_violation_policy_document_empty if {
	sprintf("[PLAN-INTEG-00] %s の文書が読めないか、文を持ちません", [policy_address]) in messages_for(fixture.plan([role, policy([]), boundary([blanket_denial])]))
}

test_violation_policy_document_unparsable if {
	broken := change(policy_address, "aws_iam_role_policy", {"name": "integration", "policy": "{\"Statement\": ["})
	sprintf("[PLAN-INTEG-00] %s の文書が読めないか、文を持ちません", [policy_address]) in messages_for(fixture.plan([role, broken, boundary([blanket_denial])]))
}

test_violation_s3_deny_missing if {
	only_resident_missing(messages_for(input_with(without(valid, "DenyResidentBuckets"))), "S3")
}

test_violation_s3_deny_conditioned if {
	x := object.union(s3_denial, {"Condition": {"Bool": {"aws:SecureTransport": "false"}}})
	only_resident_missing(messages_for(input_with(replaced(valid, "DenyResidentBuckets", x))), "S3")
}

test_violation_s3_deny_without_objects if {
	x := object.union(s3_denial, {"Resource": ["arn:aws:s3:::tabp-*"]})
	only_resident_missing(messages_for(input_with(replaced(valid, "DenyResidentBuckets", x))), "S3")
}

test_violation_iam_deny_limited_actions if {
	x := object.union(iam_denial, {"Action": "iam:*"})
	only_resident_missing(messages_for(input_with(replaced(valid, "DenyResidentIam", x))), "IAM")
}

test_violation_iam_deny_without_policies if {
	x := object.union(iam_denial, {"Resource": ["arn:aws:iam::111111111111:role/tabp-*"]})
	only_resident_missing(messages_for(input_with(replaced(valid, "DenyResidentIam", x))), "IAM")
}

test_violation_alias_deny_missing if {
	fixture.has("[PLAN-INTEG-02]", messages_for(input_with(without(valid, "DenyResidentAliasChange"))))
}

test_violation_alias_deny_without_update if {
	x := object.union(d2, {"Action": ["kms:CreateAlias", "kms:DeleteAlias"]})
	fixture.has("[PLAN-INTEG-02]", messages_for(input_with(replaced(valid, "DenyResidentAliasChange", x))))
}

test_violation_alias_deny_conditioned if {
	x := object.union(d2, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}})
	fixture.has("[PLAN-INTEG-02]", messages_for(input_with(replaced(valid, "DenyResidentAliasChange", x))))
}

test_violation_alias_deny_in_one_region if {
	x := object.union(d2, {"Resource": "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-*"})
	fixture.has("[PLAN-INTEG-02]", messages_for(input_with(replaced(valid, "DenyResidentAliasChange", x))))
}

test_violation_key_deny_missing if {
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(without(valid, "DenyResidentKeyChange"))))
}

test_violation_key_deny_without_untag if {
	x := object.union(d1, {"Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource"]})
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(replaced(valid, "DenyResidentKeyChange", x))))
}

test_violation_key_deny_for_all_values if {
	x := object.union(d1, {"Condition": {"ForAllValues:StringLike": {"kms:ResourceAliases": "alias/tabp-*"}}})
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(replaced(valid, "DenyResidentKeyChange", x))))
}

test_violation_key_deny_other_alias if {
	x := object.union(d1, {"Condition": {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-sandbox-tfstate"}}})
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(replaced(valid, "DenyResidentKeyChange", x))))
}

test_violation_key_deny_without_condition if {
	x := object.remove(d1, ["Condition"])
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(replaced(valid, "DenyResidentKeyChange", x))))
}

test_violation_allow_reaches_resident_bucket if {
	x := object.union(s3_allow, {"Resource": ["arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"]})
	fixture.has(resource_message("arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"), messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x))))
}

test_violation_allow_wildcard_reaches_resident_bucket if {
	x := object.union(s3_allow, {"Resource": ["arn:aws:s3:::*-sandbox-tfstate-*"]})
	fixture.has(resource_message("arn:aws:s3:::*-sandbox-tfstate-*"), messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x))))
}

test_violation_allow_reaches_resident_alias if {
	x := object.union(alias_allow, {"Resource": ["arn:aws:kms:*:111111111111:alias/*"]})
	fixture.has(resource_message("arn:aws:kms:*:111111111111:alias/*"), messages_for(input_with(replaced(valid, "ManageReplicaKeyAliases", x))))
}

test_violation_allow_reaches_resident_role if {
	x := object.union(create_role, {"Resource": "arn:aws:iam::111111111111:role/t*"})
	fixture.has(resource_message("arn:aws:iam::111111111111:role/t*"), messages_for(input_with(replaced(valid, "CreateReplicaRoles", x))))
}

test_violation_allow_not_arn if {
	x := object.union(s3_allow, {"Resource": "tabp-*"})
	fixture.has(resource_message("tabp-*"), messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x))))
}

test_violation_allow_not_resource if {
	x := {"Sid": "ManageReplicaBuckets", "Effect": "Allow", "Action": "s3:ListBucket", "NotResource": "arn:aws:s3:::tabp-*"}
	sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow が NotResource を使っています。届く範囲を Resource の pattern で読めません", [policy_address]) in messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x)))
}

test_violation_allow_not_action if {
	x := {"Sid": "ManageReplicaBuckets", "Effect": "Allow", "NotAction": "iam:*", "Resource": replica_buckets}
	sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow が NotAction を使っています。届く範囲を Resource の pattern で読めません", [policy_address]) in messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x)))
}

test_violation_allow_reaches_resident_policy if {
	x := {"Sid": "ManageReplicaPolicies", "Effect": "Allow", "Action": "iam:DeletePolicy", "Resource": "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-boundary"}
	fixture.has(resource_message("arn:aws:iam::111111111111:policy/tabp-sandbox-ci-boundary"), messages_for(input_with(array.concat(valid, [x]))))
}

# ? は * と違って1文字だけに当たるので、* を持たない pattern の側（may_start_with の2つめ）で読む。
test_violation_allow_question_mark_reaches_resident_bucket if {
	x := object.union(s3_allow, {"Resource": ["arn:aws:s3:::t?bp-sandbox-tfstate-111111111111-ap-northeast-1-an"]})
	fixture.has(resource_message("arn:aws:s3:::t?bp-sandbox-tfstate-111111111111-ap-northeast-1-an"), messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x))))
}

test_violation_boundary_allows if {
	inp := fixture.plan([role, policy(valid), boundary([{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}])])
	fixture.has(boundary_message, messages_for(inp))
}

test_violation_boundary_allow_mixed_with_blanket_deny if {
	inp := fixture.plan([role, policy(valid), boundary([blanket_denial, {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}])])
	fixture.has(boundary_message, messages_for(inp))
}

test_violation_boundary_empty_statements if {
	fixture.has(boundary_message, messages_for(fixture.plan([role, policy(valid), boundary([])])))
}

test_violation_boundary_conditioned if {
	inp := fixture.plan([role, policy(valid), boundary([object.union(blanket_denial, {"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}})])])
	fixture.has(boundary_message, messages_for(inp))
}

test_violation_create_role_unbounded if {
	x := object.remove(create_role, ["Condition"])
	fixture.has(create_role_message, messages_for(input_with(replaced(valid, "CreateReplicaRoles", x))))
}

# boundary の ARN が plan で決まらなければ、iam:CreateRole の Allow を限る値を確かめられない。
test_violation_create_role_boundary_arn_unknown if {
	b := change(boundary_address, "aws_iam_policy", {"name": "tabp-sandbox-ci-integration-boundary", "policy": json.marshal({"Statement": [blanket_denial]})})
	fixture.has(create_role_message, messages_for(fixture.plan([role, policy(valid), b])))
}

test_violation_create_role_other_boundary if {
	x := object.union(create_role, {"Condition": {"StringEquals": {"iam:PermissionsBoundary": "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-boundary-ops-notification"}}})
	msgs := messages_for(input_with(replaced(valid, "CreateReplicaRoles", x)))
	fixture.has(create_role_message, msgs)
	fixture.has(sprintf("[PLAN-INTEG-07] %s: 検証の role の Allow の文（Sid CreateReplicaRoles）が", [policy_address]), msgs)
}

# --- 07・08 ---

listed_message(sid) := sprintf("[PLAN-INTEG-07] %s: 検証の role の Allow の文（Sid %s）が", [policy_address, sid])

missing_message_08 := sprintf("[PLAN-INTEG-08] %s: 検証の role の文書に、決定23 の文", [policy_address])

narrowed(s, key, values) := object.union(object.remove(s, [key]), {key: values})

# 一覧に無い文（Action を足す、Resource を広げる、条件を外す、一覧に無い service）は 07 で落ちる。同じ Sid の一覧の文は
# 文書から消えるので、08 でも落ちる。
test_violation_statement_outside_list if {
	every c in [
		["ManageReplicaRoles", narrowed(manage_roles, "Action", array.concat(manage_roles.Action, ["iam:PutRolePolicy"]))],
		["ManageReplicaRoles", narrowed(manage_roles, "Action", array.concat(manage_roles.Action, ["iam:PassRole"]))],
		["ManageReplicaObjects", narrowed(objects_allow, "Resource", array.concat(objects_allow.Resource, ["arn:aws:s3:::itsb*-sandbox-other-111111111111-ap-northeast-1-an/*"]))],
		["CreateReplicaBuckets", object.remove(create_buckets, ["Condition"])],
		["ManageReplicaKeyAliases", narrowed(alias_allow, "Resource", ["arn:aws:kms:us-east-1:111111111111:alias/itsb*-sandbox-tfstate", "arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfoutput", replica_key])],
		["ManageReplicaBuckets", narrowed(s3_allow, "Resource", ["arn:aws:s3:::itae*-sandbox-tfstate-111111111111-ap-northeast-1-an"])],
	] {
		msgs := messages_for(input_with(replaced(valid, c[0], c[1])))
		fixture.has(listed_message(c[0]), msgs)
		fixture.has(missing_message_08, msgs)
	}
}

test_violation_extra_statement if {
	every x in [
		{"Sid": "ReadRepositories", "Effect": "Allow", "Action": "ecr:DescribeRepositories", "Resource": "arn:aws:ecr:ap-northeast-1:111111111111:repository/*"},
		{"Sid": "DescribeRegions", "Effect": "Allow", "Action": "ec2:DescribeRegions", "Resource": "*"},
		{"Sid": "ManageLogGroups", "Effect": "Allow", "Action": "logs:DeleteLogGroup", "Resource": "arn:aws:logs:ap-northeast-1:111111111111:log-group:itsb*"},
	] {
		msgs := messages_for(input_with(array.concat(valid, [x])))
		fixture.has(listed_message(x.Sid), msgs)
		not fixture.has(missing_message_08, msgs)
	}
}

test_violation_listed_statement_missing if {
	allow_sids := [s.Sid | some s in valid; s.Effect == "Allow"]
	count(allow_sids) == 13
	every sid in allow_sids {
		msgs := messages_for(input_with(without(valid, sid)))
		fixture.has(missing_message_08, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
	}
	every c in [
		["ManageReplicaObjects", narrowed(objects_allow, "Action", ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts"])],
		["CreateReplicaBuckets", narrowed(create_buckets, "Resource", array.slice(replica_buckets, 0, 2))],
		["ReadKeys", narrowed(read_keys, "Action", ["kms:DescribeKey", "kms:GetKeyPolicy"])],
	] {
		fixture.has(missing_message_08, messages_for(input_with(replaced(valid, c[0], c[1]))))
	}
}

test_pass_order_and_sid_ignored if {
	renamed := [object.union(s, {"Sid": sprintf("X%d", [i])}) | some i, s in valid]
	count(messages_for(input_with(array.reverse(renamed)))) == 0
	lowered := replaced(valid, "ReadKeys", narrowed(read_keys, "Action", ["kms:describekey", "KMS:ListResourceTags"]))
	count(messages_for(input_with(lowered))) == 0
}

test_violation_prefix_follows_declaration if {
	msgs := messages_with_decl(input_with(valid), with_usecases({"state-backend": {"prefix": "itzz"}}))
	fixture.has(listed_message("ManageReplicaBuckets"), msgs)
	fixture.has(missing_message_08, msgs)
}

expected_message := sprintf("[PLAN-INTEG-00] %s: 検証の role の文の一覧を組めません", [policy_address])

# 一覧を組めない入力（region が決まらない、boundary の ARN が決まらない、宣言の usecase が一覧と違う）は、07・08 を黙って
# 飛ばさずに 00 で落ちる。
test_violation_expected_unknown if {
	no_region := fixture.plan([role, policy(valid), boundary([blanket_denial])])
	two_regions := fixture.plan([role, policy(valid), boundary([blanket_denial]), plan_policy_with(["arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab", "arn:aws:kms:us-east-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"])])
	no_boundary_arn := fixture.plan([role, policy(valid), change(boundary_address, "aws_iam_policy", {"name": "tabp-sandbox-ci-integration-boundary", "policy": json.marshal({"Statement": [blanket_denial]})}), plan_policy])
	boundary_arn_not_string := fixture.plan([role, policy(valid), change(boundary_address, "aws_iam_policy", {"name": "tabp-sandbox-ci-integration-boundary", "arn": 1, "policy": json.marshal({"Statement": [blanket_denial]})}), plan_policy])
	every inp in [no_region, two_regions, no_boundary_arn, boundary_arn_not_string] {
		msgs := messages_for(inp)
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
		not fixture.has("[PLAN-INTEG-08]", msgs)
	}
	every u in [null, {}, {"other": {"prefix": "itsb"}}, {"state-backend": {"prefix": "itsb"}, "other": {"prefix": "itzz"}}, {"state-backend": "itsb"}, {"state-backend": {}}, {"state-backend": {"prefix": 1}}] {
		msgs := messages_with_decl(input_with(valid), with_usecases(u))
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
		not fixture.has("[PLAN-INTEG-08]", msgs)
	}
}

with_usecases(u) := object.union(object.remove(decl, ["replica_usecases"]), {"replica_usecases": u})

state_bucket := "arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"

state_key := "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"

to_region(x, r) := json.unmarshal(replace(json.marshal(x), "ap-northeast-1", r))

in_partition(x, partition) := json.unmarshal(replace(json.marshal(x), "arn:aws:", sprintf("arn:%s:", [partition])))

input_with_plan_policy(pp) := fixture.plan([role, policy(valid), boundary([blanket_denial]), pp])

test_pass_region_from_either_state_arn if {
	every resources in [[state_bucket], [state_key]] {
		count(messages_for(input_with_plan_policy(plan_policy_with(resources)))) == 0
	}
}

test_violation_region_unknown if {
	every resources in [
		# state の鍵と Bucket を名指さない。
		["arn:aws:kms:ap-northeast-1:111111111111:key/*", "arn:aws:s3:::other-sandbox-tfstate-111111111111-ap-northeast-1-an"],
		# state の鍵と Bucket の region が違う。
		[to_region(state_bucket, "us-east-1"), state_key],
		# 別のアカウントの鍵と Bucket は数えない。
		[replace(state_bucket, "111111111111", "222222222222"), replace(state_key, "111111111111", "222222222222")],
		# ほかの env の state の Bucket は数えない。
		[replace(state_bucket, "-sandbox-", "-log-archive-")],
	] {
		msgs := messages_for(input_with_plan_policy(plan_policy_with(resources)))
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
		not fixture.has("[PLAN-INTEG-08]", msgs)
	}
}

test_violation_region_unknown_without_plan_role_decl if {
	msgs := messages_with_decl(input_with(valid), object.remove(decl, ["plan_role"]))
	fixture.has(expected_message, msgs)
	not fixture.has("[PLAN-INTEG-07]", msgs)
}

test_pass_instance_in_other_region if {
	count(messages_for(fixture.plan([role, policy(to_region(valid, "us-east-1")), boundary([blanket_denial]), to_region(plan_policy, "us-east-1")]))) == 0
}

# 文書の region が揃ってほかの region を指しても、state の region と違えば一覧の文と違う。
test_violation_policy_in_other_region_than_state if {
	msgs := messages_for(input_with(to_region(valid, "us-east-1")))
	fixture.has(listed_message("ManageReplicaBuckets"), msgs)
	fixture.has(missing_message_08, msgs)
}

test_pass_other_partition if {
	every partition in ["aws-cn", "aws-us-gov"] {
		count(messages_for(in_partition(input_with(valid), partition))) == 0
	}
}

usecase_message(u) := sprintf("[PLAN-INTEG-00] %s: usecase %s の、決定23 の文の一覧がありません", [policy_address, u])

# usecase の表に足した usecase が文の一覧を持たなければ、08 が黙る代わりに 00 で落ちる。
test_violation_listed_usecase_without_statements if {
	d := with_usecases({"state-backend": {"prefix": "itsb"}, "other": {"prefix": "itzz"}})
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox" with p.listed_usecases as {"state-backend", "other"}
	fixture.has(usecase_message("other"), msgs)
	not fixture.has(usecase_message("state-backend"), msgs)
	not fixture.has(expected_message, msgs)
}

# 検証の role と掃除の role の usecase の表は、同じ集合を持つ。
test_pass_usecase_tables_agree if {
	p.listed_usecases == object.keys(data.plan.deployment_identity_cleanup_role.usecase_names)
}
