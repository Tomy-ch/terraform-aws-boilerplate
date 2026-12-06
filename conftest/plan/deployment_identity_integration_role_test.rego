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
}

prefix := "module.deployment_identity.module.github_oidc."

boundary_arn := "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary"

replica_buckets := ["arn:aws:s3:::itsb*-sandbox-tfstate-111111111111-ap-northeast-1-an", "arn:aws:s3:::itsb*-sandbox-tfplan-111111111111-ap-northeast-1-an"]

s3_allow := {"Sid": "ManageReplicaBuckets", "Effect": "Allow", "Action": ["s3:DeleteBucket", "s3:ListBucket"], "Resource": replica_buckets}

list_buckets := {"Sid": "ListAllMyBuckets", "Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}

key_allow := {"Sid": "ManageReplicaKeys", "Effect": "Allow", "Action": ["kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"], "Resource": "arn:aws:kms:ap-northeast-1:111111111111:key/*"}

alias_allow := {"Sid": "ManageReplicaKeyAliases", "Effect": "Allow", "Action": ["kms:CreateAlias", "kms:DeleteAlias"], "Resource": ["arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfstate", "arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfoutput", "arn:aws:kms:ap-northeast-1:111111111111:key/*"]}

create_role := {"Sid": "CreateReplicaRoles", "Effect": "Allow", "Action": "iam:CreateRole", "Resource": "arn:aws:iam::111111111111:role/itsb*-sandbox-ci-*", "Condition": {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}}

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

valid := [s3_allow, list_buckets, s3_denial, key_allow, alias_allow, d1, d2, create_role, iam_denial]

blanket_denial := {"Sid": "DenyAll", "Effect": "Deny", "Action": "*", "Resource": "*"}

change(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

role := change(concat("", [prefix, "aws_iam_role.this[\"integration\"]"]), "aws_iam_role", {"name": "tabp-sandbox-ci-integration", "arn": "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"})

policy(statements) := change(concat("", [prefix, "aws_iam_role_policy.this[\"integration\"]"]), "aws_iam_role_policy", {"name": "integration", "policy": json.marshal({"Statement": statements})})

boundary(statements) := change(concat("", [prefix, "aws_iam_policy.integration_boundary[0]"]), "aws_iam_policy", {"name": "tabp-sandbox-ci-integration-boundary", "arn": boundary_arn, "policy": json.marshal({"Statement": statements})})

input_with(statements) := fixture.plan([role, policy(statements), boundary([blanket_denial])])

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
	fixture.has("[PLAN-INTEG-01]", messages_for(input_with(without(valid, "DenyResidentBuckets"))))
}

test_violation_s3_deny_conditioned if {
	x := object.union(s3_denial, {"Condition": {"Bool": {"aws:SecureTransport": "false"}}})
	fixture.has("[PLAN-INTEG-01]", messages_for(input_with(replaced(valid, "DenyResidentBuckets", x))))
}

test_violation_s3_deny_without_objects if {
	x := object.union(s3_denial, {"Resource": ["arn:aws:s3:::tabp-*"]})
	fixture.has("[PLAN-INTEG-01]", messages_for(input_with(replaced(valid, "DenyResidentBuckets", x))))
}

test_violation_iam_deny_limited_actions if {
	x := object.union(iam_denial, {"Action": "iam:*"})
	fixture.has("[PLAN-INTEG-01]", messages_for(input_with(replaced(valid, "DenyResidentIam", x))))
}

test_violation_iam_deny_without_policies if {
	x := object.union(iam_denial, {"Resource": ["arn:aws:iam::111111111111:role/tabp-*"]})
	fixture.has("[PLAN-INTEG-01]", messages_for(input_with(replaced(valid, "DenyResidentIam", x))))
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
	fixture.has(create_role_message, messages_for(input_with(replaced(valid, "CreateReplicaRoles", x))))
}
