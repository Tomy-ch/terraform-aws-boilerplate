package plan.deployment_identity_integration_config_role_test

import data.plan.deployment_identity_integration_config_role as p
import data.plan.fixture
import data.plan.iam_action_wildcard as wildcard

prefix := "module.deployment_identity.module.github_oidc."

decl := {
	"module": "module.deployment_identity.",
	"plan_role": {
		"role": concat("", [prefix, "aws_iam_role.this[\"plan\"]"]),
		"policy": concat("", [prefix, "aws_iam_role_policy.this[\"plan\"]"]),
	},
	"integration_config_role": {
		"env": "sandbox",
		"environment": "sandbox-integration-config",
		"role": concat("", [prefix, "aws_iam_role.this[\"integration_config\"]"]),
		"policy": concat("", [prefix, "aws_iam_role_policy.this[\"integration_config\"]"]),
	},
	"replica_tags": {"run": "tabp:run", "usecase": "tabp:usecase"},
	"replica_usecases": {
		"state-backend": {"prefix": "itsb"},
		"audit-evidence": {"prefix": "itae"},
		"account-baseline": {"prefix": "itab"},
	},
}

regions := ["ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-southeast-1", "ap-southeast-2", "ca-central-1", "eu-central-1", "eu-north-1", "eu-west-1", "eu-west-2", "eu-west-3", "sa-east-1", "us-east-1", "us-east-2", "us-west-1", "us-west-2"]

bucket := "arn:aws:s3:::itab*-sandbox-config-111111111111-ap-northeast-1-an"

key := "arn:aws:kms:ap-northeast-1:111111111111:key/*"

slr := "arn:aws:iam::111111111111:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"

recorder := "arn:aws:config:*:111111111111:configuration-recorder/itab*-sandbox/*"

config_actions := ["config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel", "config:DeleteRetentionConfiguration", "config:DescribeConfigurationRecorderStatus", "config:DescribeConfigurationRecorders", "config:DescribeDeliveryChannels", "config:DescribeRetentionConfigurations", "config:ListConfigurationRecorders", "config:PutConfigurationRecorder", "config:PutDeliveryChannel", "config:PutRetentionConfiguration", "config:StartConfigurationRecorder", "config:StopConfigurationRecorder"]

# 使うリージョン（instance の region と us-east-1）。Config の Action はこれの外で拒む。
used_regions := ["ap-northeast-1", "us-east-1"]

region_denial := {"Sid": "DenyConfigOutsideRegions", "Effect": "Deny", "Action": config_actions, "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": used_regions}}}

s3_denial := {"Sid": "DenyResidentBuckets", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:s3:::tabp-*", "arn:aws:s3:::tabp-*/*"]}

iam_denial := {"Sid": "DenyResidentIam", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:iam::111111111111:role/tabp-*", "arn:aws:iam::111111111111:policy/tabp-*"]}

key_denial := {
	"Sid": "DenyResidentKeyChange",
	"Effect": "Deny",
	"Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"],
	"Resource": "arn:aws:kms:*:111111111111:key/*",
	"Condition": {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-*"}},
}

other_key_denial := object.union(object.remove(key_denial, ["Condition"]), {"Sid": "DenyOtherKeyChange", "Condition": {"ForAnyValue:StringNotLike": {"kms:ResourceAliases": "alias/itab*-sandbox-config"}}})

key_create_denial := {"Sid": "DenyKeyCreateOutsideRegion", "Effect": "Deny", "Action": "kms:CreateKey", "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}

alias_denial := {"Sid": "DenyResidentAliasChange", "Effect": "Deny", "Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"], "Resource": "arn:aws:kms:*:111111111111:alias/tabp-*"}

bucket_actions := ["s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:GetAccelerateConfiguration", "s3:GetBucketAcl", "s3:GetBucketCORS", "s3:GetBucketLogging", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketOwnershipControls", "s3:GetBucketPolicy", "s3:GetBucketPublicAccessBlock", "s3:GetBucketRequestPayment", "s3:GetBucketTagging", "s3:GetBucketVersioning", "s3:GetBucketWebsite", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration", "s3:GetReplicationConfiguration", "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:ListBucketVersions", "s3:ListTagsForResource", "s3:PutBucketOwnershipControls", "s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock", "s3:PutBucketTagging", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutLifecycleConfiguration", "s3:TagResource"]

wildcard_actions := {
	"ListConfigRecorders": "config:ListConfigurationRecorders",
	"ReadDeliveryChannels": "config:DescribeDeliveryChannels",
	"PutDeliveryChannels": "config:PutDeliveryChannel",
	"DeleteDeliveryChannels": "config:DeleteDeliveryChannel",
	"ReadRetentionConfigurations": "config:DescribeRetentionConfigurations",
	"PutRetentionConfigurations": "config:PutRetentionConfiguration",
	"DeleteRetentionConfigurations": "config:DeleteRetentionConfiguration",
}

valid := array.concat(
	[
		s3_denial,
		key_denial,
		alias_denial,
		iam_denial,
		{"Sid": "ListAllMyBuckets", "Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"},
		{
			"Sid": "CreateReplicaKeys",
			"Effect": "Allow",
			"Action": "kms:CreateKey",
			"Resource": "*",
			"Condition": {
				"StringEquals": {"kms:KeySpec": "SYMMETRIC_DEFAULT", "kms:KeyUsage": "ENCRYPT_DECRYPT"},
				"StringEqualsIfExists": {"kms:KeyOrigin": "AWS_KMS"},
				"BoolIfExists": {"kms:MultiRegion": "false"},
			},
		},
		{"Sid": "ManageReplicaKeys", "Effect": "Allow", "Action": ["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"], "Resource": key},
		{"Sid": "ReadKeys", "Effect": "Allow", "Action": ["kms:DescribeKey", "kms:ListResourceTags"], "Resource": key},
		{"Sid": "ListKeys", "Effect": "Allow", "Action": "kms:ListKeys", "Resource": "*"},
		{"Sid": "ListKeyAliases", "Effect": "Allow", "Action": "kms:ListAliases", "Resource": "*"},
		{"Sid": "DenyLockoutSafetyBypass", "Effect": "Deny", "Action": ["kms:CreateKey", "kms:PutKeyPolicy"], "Resource": "*", "Condition": {"Bool": {"kms:BypassPolicyLockoutSafetyCheck": "true"}}},
		{"Sid": "CreateReplicaBuckets", "Effect": "Allow", "Action": "s3:CreateBucket", "Resource": bucket, "Condition": {"StringEquals": {"s3:x-amz-bucket-namespace": "account-regional"}}},
		{"Sid": "ManageReplicaBuckets", "Effect": "Allow", "Action": bucket_actions, "Resource": bucket},
		{"Sid": "ManageReplicaObjects", "Effect": "Allow", "Action": ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"], "Resource": sprintf("%s/*", [bucket]), "Condition": {"StringEquals": {"s3:ResourceAccount": "111111111111"}}},
		{"Sid": "ManageReplicaKeyAliases", "Effect": "Allow", "Action": ["kms:CreateAlias", "kms:DeleteAlias"], "Resource": ["arn:aws:kms:ap-northeast-1:111111111111:alias/itab*-sandbox-config", key]},
		{"Sid": "CreateConfigServiceLinkedRole", "Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": slr, "Condition": {"StringEquals": {"iam:AWSServiceName": "config.amazonaws.com"}}},
		{"Sid": "ReadConfigServiceLinkedRole", "Effect": "Allow", "Action": ["iam:GetRole", "iam:GetServiceLinkedRoleDeletionStatus"], "Resource": slr},
		{"Sid": "TagConfigServiceLinkedRole", "Effect": "Allow", "Action": "iam:TagRole", "Resource": slr, "Condition": {"StringLike": {"aws:RequestTag/tabp:run": "itab*"}, "StringEquals": {"aws:RequestTag/tabp:usecase": "account-baseline"}, "ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}, "StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itab*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "account-baseline"}}},
		{"Sid": "DeleteConfigServiceLinkedRole", "Effect": "Allow", "Action": "iam:DeleteServiceLinkedRole", "Resource": slr, "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itab*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "account-baseline"}}},
		{"Sid": "PassConfigServiceLinkedRole", "Effect": "Allow", "Action": "iam:PassRole", "Resource": slr, "Condition": {"StringEquals": {"iam:PassedToService": "config.amazonaws.com"}}},
		other_key_denial,
		key_create_denial,
		{"Sid": "ReadConfigRecorders", "Effect": "Allow", "Action": ["config:DescribeConfigurationRecorderStatus", "config:DescribeConfigurationRecorders"], "Resource": recorder},
		{"Sid": "ManageConfigRecorders", "Effect": "Allow", "Action": ["config:DeleteConfigurationRecorder", "config:PutConfigurationRecorder", "config:StartConfigurationRecorder", "config:StopConfigurationRecorder"], "Resource": recorder},
	],
	array.concat([{"Sid": sid, "Effect": "Allow", "Action": a, "Resource": "*"} | some sid, a in wildcard_actions], [region_denial]),
)

change(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

trust(environment) := trust_with({"StringEquals": {
	"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
	"token.actions.githubusercontent.com:sub": sprintf("repo:o@1/r@2:environment:%s", [environment]),
	"token.actions.githubusercontent.com:repository_id": "2",
	"token.actions.githubusercontent.com:repository_owner_id": "1",
}})

trust_with(cond) := json.marshal({"Statement": [{
	"Effect": "Allow",
	"Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},
	"Action": "sts:AssumeRoleWithWebIdentity",
	"Condition": cond,
}]})

role_name := "tabp-sandbox-ci-integration-config"

role_after := {"name": role_name, "arn": sprintf("arn:aws:iam::111111111111:role/%s", [role_name]), "assume_role_policy": trust("sandbox-integration-config")}

role_with(after) := change(decl.integration_config_role.role, "aws_iam_role", after)

role := role_with(role_after)

policy(statements) := change(decl.integration_config_role.policy, "aws_iam_role_policy", {"name": "integration_config", "role": role_name, "policy": json.marshal({"Statement": statements})})

plan_policy_with(resources) := change(decl.plan_role.policy, "aws_iam_role_policy", {"name": "plan", "policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": resources}]})})

plan_policy := plan_policy_with(["arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an", "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"])

exclusive(name, arns) := change(sprintf("%saws_iam_role_policy_attachments_exclusive.this[\"%s\"]", [prefix, name]), "aws_iam_role_policy_attachments_exclusive", {"role_name": name, "policy_arns": arns})

inline_exclusive := change(sprintf("%saws_iam_role_policies_exclusive.this[\"integration_config\"]", [prefix]), "aws_iam_role_policies_exclusive", {"role_name": role_name, "policy_names": ["integration_config"]})

input_with(statements) := fixture.plan([role, policy(statements), plan_policy, exclusive(role_name, []), inline_exclusive])

without(statements, sid) := [s | some s in statements; s.Sid != sid]

replaced(statements, sid, x) := array.concat(without(statements, sid), [x])

# object.union は object を再帰で合わせるので、差し替える key は取り除いてから置く。
swapped(s, c) := object.union(object.remove(s, object.keys(c)), c)

statement(sid) := s if {
	some s in valid
	s.Sid == sid
}

# 宣言は丸ごと差し替える（理由は lib/fixture.rego の inline_declaration）。
with_decl(d) := object.union(object.remove(data.policy_plan, ["deployment_identity"]), {"deployment_identity": d})

policy_address := policy(valid).address

messages_with_decl(inp, d) := msgs if {
	msgs := p.deny with input as inp with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox"
}

messages_for(inp) := messages_with_decl(inp, decl)

expected_message := sprintf("[PLAN-INTCFG-00] %s: Config の検証の role の文の一覧を組めません", [policy_address])

outside_message(sid) := sprintf("[PLAN-INTCFG-07] %s: Config の検証の role の Allow の文（Sid %s）が、決定25 の文の一覧にありません", [policy_address, sid])

test_pass_reference_shape if {
	count(messages_for(input_with(valid))) == 0
}

# Resource "*" の Action が、実物の宣言（conftest/plan/decl.json の resource_wildcard_actions）に在ること。
test_pass_wildcard_actions_are_declared if {
	msgs := wildcard.deny with input as input_with(valid)
	not fixture.has("[PLAN-IAM-03]", msgs)

	# Config の Action を宣言から1つずつ外すと、その Action を名指して落ちる。
	every _, a in wildcard_actions {
		declared := [x | some x in data.policy_plan.resource_wildcard_actions; lower(x) != lower(a)]
		count(declared) == count(data.policy_plan.resource_wildcard_actions) - 1
		undeclared := wildcard.deny with input as input_with(valid) with data.policy_plan.resource_wildcard_actions as declared
		sprintf("[PLAN-IAM-03] p.json: %s の policy が Resource \"*\" で %s を許可しています。resource-level 権限を持たない Action は data.policy_plan.resource_wildcard_actions に宣言してください", [policy_address, lower(a)]) in undeclared
	}
	count(wildcard_actions) == 7
}

# 文の並びと Sid は見ない。
test_pass_order_and_sid_ignored if {
	reordered := [object.union(valid[(count(valid) - 1) - i], {"Sid": sprintf("S%d", [i])}) | some i, _ in valid]
	count(messages_for(input_with(reordered))) == 0
}

# --- 00 ---

test_violation_declaration_missing if {
	msgs := messages_with_decl(input_with(valid), object.remove(decl, ["integration_config_role"]))
	fixture.has("[PLAN-INTCFG-00] data.policy_plan.deployment_identity.integration_config_role が", msgs)
}

test_violation_declaration_malformed if {
	c := decl.integration_config_role
	every bad in [
		object.remove(c, ["env"]),
		object.remove(c, ["environment"]),
		object.union(c, {"extra": 1}),
		object.union(c, {"env": "Sandbox"}),
		object.union(c, {"environment": 1}),
		object.union(c, {"role": "module.other.aws_iam_role.this"}),
		object.union(c, {"policy": 1}),
	] {
		msgs := messages_with_decl(input_with(valid), object.union(object.remove(decl, ["integration_config_role"]), {"integration_config_role": bad}))
		fixture.has("[PLAN-INTCFG-00] data.policy_plan.deployment_identity.integration_config_role が", msgs)
	}
}

test_violation_role_or_policy_missing if {
	fixture.has(sprintf("[PLAN-INTCFG-00] env sandbox の instance に、Config の検証の role の宣言の %s がありません", [role.address]), messages_for(fixture.plan([policy(valid), plan_policy])))
	fixture.has(sprintf("[PLAN-INTCFG-00] env sandbox の instance に、Config の検証の role の宣言の %s がありません", [policy_address]), messages_for(fixture.plan([role, plan_policy])))
}

test_violation_role_name_or_arn_unknown if {
	fixture.has(sprintf("[PLAN-INTCFG-00] %s の name が plan で文字列に決まっていません", [role.address]), messages_for(fixture.plan([role_with(object.remove(role_after, ["name"])), policy(valid), plan_policy])))
	fixture.has(sprintf("[PLAN-INTCFG-00] %s の arn が plan で決まっていません", [role.address]), messages_for(fixture.plan([role_with(object.remove(role_after, ["arn"])), policy(valid), plan_policy])))
	fixture.has(sprintf("[PLAN-INTCFG-00] %s の arn が IAM の role の ARN の形ではありません", [role.address]), messages_for(fixture.plan([role_with(object.union(role_after, {"arn": "tabp-sandbox-ci-integration-config"})), policy(valid), plan_policy])))
}

test_violation_policy_document_empty_or_unparsable if {
	every doc in [json.marshal({"Statement": []}), "{"] {
		inp := fixture.plan([role, change(policy_address, "aws_iam_role_policy", {"name": "integration_config", "role": role_name, "policy": doc}), plan_policy, exclusive(role_name, []), inline_exclusive])
		fixture.has(sprintf("[PLAN-INTCFG-00] %s の文書が読めないか、文を持ちません", [policy_address]), messages_for(inp))
	}
}

# object.union は object を再帰で合わせるので、usecase の値は取り除いてから置く。
with_account_baseline(c) := object.union(object.remove(decl.replica_usecases, ["account-baseline"]), {"account-baseline": c})

# 文の一覧を組めない入力は、07・08 を黙らせる代わりに 00 で落とす。
test_violation_expected_unknown if {
	no_region := fixture.plan([role, policy(valid), exclusive(role_name, []), inline_exclusive])
	two_regions := fixture.plan([role, policy(valid), exclusive(role_name, []), inline_exclusive, plan_policy_with(["arn:aws:kms:ap-northeast-1:111111111111:key/a", "arn:aws:kms:us-east-1:111111111111:key/b"])])
	every inp in [no_region, two_regions] {
		msgs := messages_for(inp)
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTCFG-07]", msgs)
	}
	every u in [null, {}, object.remove(decl.replica_usecases, ["account-baseline"]), with_account_baseline({}), with_account_baseline("itab"), with_account_baseline({"prefix": 1}), with_account_baseline({"prefix": "ITAB"}), with_account_baseline({"prefix": "itabitabx"})] {
		msgs := messages_with_decl(input_with(valid), object.union(object.remove(decl, ["replica_usecases"]), {"replica_usecases": u}))
		fixture.has(expected_message, msgs)
	}
	every tg in [null, {}, {"run": "tabp:run"}, {"run": 1, "usecase": "tabp:usecase"}] {
		msgs := messages_with_decl(input_with(valid), object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": tg}))
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTCFG-07]", msgs)
		not fixture.has("[PLAN-INTCFG-12]", msgs)
	}
	every r in [null, [], "ap-northeast-1", [1]] {
		msgs := p.deny with input as input_with(valid) with data.policy_plan as object.union(object.remove(with_decl(decl), ["default_regions"]), {"default_regions": {"aws": r}}) with data.plan.lib.instance_env as "sandbox"
		fixture.has(expected_message, msgs)
	}
}

# --- 01-03 ---

test_violation_resident_deny_missing if {
	fixture.has(sprintf("[PLAN-INTCFG-01] %s: Config の検証の role が、常駐の S3 の名前", [policy_address]), messages_for(input_with(without(valid, "DenyResidentBuckets"))))
	fixture.has(sprintf("[PLAN-INTCFG-01] %s: Config の検証の role が、常駐の IAM の名前", [policy_address]), messages_for(input_with(without(valid, "DenyResidentIam"))))
	fixture.has("[PLAN-INTCFG-02]", messages_for(input_with(without(valid, "DenyResidentAliasChange"))))
	fixture.has("[PLAN-INTCFG-03]", messages_for(input_with(without(valid, "DenyResidentKeyChange"))))
}

test_violation_resident_deny_weakened if {
	every c in [
		["[PLAN-INTCFG-01]", "DenyResidentBuckets", {"Condition": {"Bool": {"aws:SecureTransport": "false"}}}],
		["[PLAN-INTCFG-01]", "DenyResidentBuckets", {"Action": "s3:*Object"}],
		["[PLAN-INTCFG-01]", "DenyResidentBuckets", {"Resource": ["arn:aws:s3:::tabp-*"]}],
		["[PLAN-INTCFG-01]", "DenyResidentIam", {"Resource": ["arn:aws:iam::111111111111:role/tabp-*"]}],
		["[PLAN-INTCFG-01]", "DenyResidentIam", {"Resource": ["arn:aws:iam::111111111111:role/other-*", "arn:aws:iam::111111111111:policy/other-*"]}],
		["[PLAN-INTCFG-02]", "DenyResidentAliasChange", {"Action": ["kms:CreateAlias", "kms:DeleteAlias"]}],
		["[PLAN-INTCFG-02]", "DenyResidentAliasChange", {"Resource": "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-*"}],
		["[PLAN-INTCFG-02]", "DenyResidentAliasChange", {"Condition": {"Bool": {"aws:SecureTransport": "false"}}}],
		["[PLAN-INTCFG-03]", "DenyResidentKeyChange", {"Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource"]}],
		["[PLAN-INTCFG-03]", "DenyResidentKeyChange", {"Resource": "arn:aws:kms:ap-northeast-1:111111111111:key/*"}],
		["[PLAN-INTCFG-03]", "DenyResidentKeyChange", {"Condition": {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/other-*"}}}],
		["[PLAN-INTCFG-03]", "DenyResidentKeyChange", {"Condition": {"ForAllValues:StringLike": {"kms:ResourceAliases": "alias/tabp-*"}}}],
	] {
		fixture.has(c[0], messages_for(input_with(replaced(valid, c[1], swapped(statement(c[1]), c[2])))))
	}
}

# --- 04 ---

test_violation_allow_reaches_resident if {
	every c in [
		["ManageReplicaBuckets", "arn:aws:s3:::*-sandbox-config-111111111111-ap-northeast-1-an"],
		["ManageReplicaBuckets", "arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"],
		["ManageReplicaObjects", "arn:aws:s3:::t*/*"],
		["ManageReplicaKeyAliases", "arn:aws:kms:ap-northeast-1:111111111111:alias/*"],
		["ReadConfigServiceLinkedRole", "arn:aws:iam::111111111111:role/*"],
		["ManageConfigRecorders", "arn:aws:config:*:111111111111:configuration-recorder/*/*"],
		["ManageConfigRecorders", "arn:aws:config:*:111111111111:configuration-recorder/tabp-sandbox/*"],
		["ReadConfigRecorders", "arn:aws:config:*:111111111111:configuration-recorder/t*"],
		["ManageReplicaBuckets", "itab-bucket"],
	] {
		msgs := messages_for(input_with(replaced(valid, c[0], object.union(statement(c[0]), {"Resource": c[1]}))))
		fixture.has(sprintf("[PLAN-INTCFG-04] %s: Config の検証の role の Allow の Resource %s が", [policy_address, c[1]]), msgs)
	}
}

test_violation_allow_not_action_or_not_resource if {
	every k in ["NotAction", "NotResource"] {
		s := object.union(object.remove(statement("ListKeys"), [{"NotAction": "Action", "NotResource": "Resource"}[k]]), {k: "*"})
		fixture.has(sprintf("[PLAN-INTCFG-04] %s: Config の検証の role の Allow が %s を使っています", [policy_address, k]), messages_for(input_with(replaced(valid, "ListKeys", s))))
	}
}

# --- 05 ---

trust_message := sprintf("[PLAN-INTCFG-05] %s の信頼条件の sub が、environment sandbox-integration-config を名指していません", [role.address])

test_violation_trust_other_environment if {
	every environment in ["sandbox-integration", "sandbox-integration-config-x", "sandbox-cleanup", "sandbox"] {
		r := role_with(object.union(role_after, {"assume_role_policy": trust(environment)}))
		trust_message in messages_for(fixture.plan([r, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive]))
	}
}

test_violation_trust_sub_not_single_literal if {
	sub_key := "token.actions.githubusercontent.com:sub"
	ok_sub := "repo:o@1/r@2:environment:sandbox-integration-config"
	every cond in [
		{"StringLike": {sub_key: ok_sub}},
		{"StringEquals": {sub_key: [ok_sub]}},
		{"StringEquals": {sub_key: "repo:*:environment:sandbox-integration-config"}},
		{"StringEquals": {sub_key: "environment:sandbox-integration-config"}},
	] {
		r := role_with(object.union(role_after, {"assume_role_policy": trust_with(cond)}))
		trust_message in messages_for(fixture.plan([r, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive]))
	}
}

test_violation_trust_one_of_two_statements if {
	good := json.unmarshal(trust("sandbox-integration-config")).Statement[0]
	bad := json.unmarshal(trust("sandbox-integration")).Statement[0]
	r := role_with(object.union(role_after, {"assume_role_policy": json.marshal({"Statement": [good, bad]})}))
	trust_message in messages_for(fixture.plan([r, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive]))
}

test_violation_trust_unreadable if {
	every after in [object.remove(role_after, ["assume_role_policy"]), object.union(role_after, {"assume_role_policy": "{"})] {
		sprintf("[PLAN-INTCFG-05] %s の信頼条件が読めないか、文を持ちません", [role.address]) in messages_for(fixture.plan([role_with(after), policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive]))
	}
}

# --- 06 ---

# 宣言の env でない instance（正規の instance を含む）は、この role を持たないことだけを見る。
test_pass_absent_outside_its_env if {
	every env in [null, "log-archive"] {
		count(p.deny) == 0 with input as fixture.plan([plan_policy]) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as env
	}
}

test_violation_present_outside_its_env if {
	every c in [[null, "正規の instance（管理アカウントの形）"], ["log-archive", "env log-archive の instance"]] {
		msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as c[0]
		every a in [role.address, policy_address] {
			sprintf("[PLAN-INTCFG-06] %s は env sandbox にだけ置く Config の検証の role の構成物です。%sには置かないでください", [a, c[1]]) in msgs
		}
	}
}

# --- 07・08 ---

test_violation_statement_outside_list if {
	every c in [
		["ManageConfigRecorders", {"Action": ["config:DeleteConfigurationRecorder", "config:PutConfigurationRecorder", "config:StartConfigurationRecorder", "config:StopConfigurationRecorder", "config:PutConfigRule"]}],
		["ManageConfigRecorders", {"Resource": "arn:aws:config:*:111111111111:configuration-recorder/itab*/*"}],
		["ManageConfigRecorders", {"Resource": "arn:aws:config:*:111111111111:configuration-recorder/itsb*-sandbox/*"}],
		["ReadConfigServiceLinkedRole", {"Action": ["iam:GetRole", "iam:GetServiceLinkedRoleDeletionStatus", "iam:ListRoleTags"]}],
		["ReadConfigServiceLinkedRole", {"Resource": "arn:aws:iam::111111111111:role/aws-service-role/*"}],
		["TagConfigServiceLinkedRole", {"Action": ["iam:TagRole", "iam:UntagRole"]}],
		["TagConfigServiceLinkedRole", {"Condition": {"StringLike": {"aws:RequestTag/tabp:run": "*"}, "StringEquals": {"aws:RequestTag/tabp:usecase": "account-baseline"}, "ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}}}],
		["TagConfigServiceLinkedRole", {"Condition": {"StringLike": {"aws:RequestTag/tabp:run": "itab*"}, "StringEquals": {"aws:RequestTag/tabp:usecase": "state-backend"}, "ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}}}],
		["TagConfigServiceLinkedRole", {"Condition": {"StringLike": {"aws:RequestTag/tabp:run": "itab*"}, "StringEquals": {"aws:RequestTag/tabp:usecase": "account-baseline"}}}],
		["TagConfigServiceLinkedRole", {"Condition": {"StringLike": {"aws:RequestTag/tabp:run": "itab*"}, "StringEquals": {"aws:RequestTag/tabp:usecase": "account-baseline"}, "ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase", "other"]}}}],
		["DeleteConfigServiceLinkedRole", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itsb*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "account-baseline"}}}],
		["DeleteConfigServiceLinkedRole", {"Condition": {"StringLike": {"aws:RequestTag/tabp:run": "itab*"}, "StringEquals": {"aws:RequestTag/tabp:usecase": "account-baseline"}}}],
		["DeleteConfigServiceLinkedRole", {"Action": ["iam:DeleteServiceLinkedRole", "iam:DeleteRole"]}],
		["CreateConfigServiceLinkedRole", {"Condition": {"StringEquals": {"iam:AWSServiceName": "guardduty.amazonaws.com"}}}],
		["PassConfigServiceLinkedRole", {"Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}}],
		["ManageReplicaObjects", {"Condition": {"StringEquals": {"s3:ResourceAccount": "222222222222"}}}],
		["CreateReplicaBuckets", {"Resource": "arn:aws:s3:::itab*-sandbox-config-111111111111-us-east-1-an"}],
		["ManageReplicaKeys", {"Resource": "arn:aws:kms:*:111111111111:key/*"}],
		["PutDeliveryChannels", {"Action": ["config:PutDeliveryChannel", "config:PutRetentionConfiguration"]}],
		["PutDeliveryChannels", {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}],
	] {
		msgs := messages_for(input_with(replaced(valid, c[0], swapped(statement(c[0]), c[1]))))
		fixture.has(outside_message(c[0]), msgs)
	}
}

# 条件を外した文は、一覧の文と違う。
test_violation_condition_dropped if {
	every sid in ["CreateConfigServiceLinkedRole", "PassConfigServiceLinkedRole", "TagConfigServiceLinkedRole", "DeleteConfigServiceLinkedRole", "CreateReplicaBuckets", "ManageReplicaObjects", "CreateReplicaKeys"] {
		msgs := messages_for(input_with(replaced(valid, sid, object.remove(statement(sid), ["Condition"]))))
		fixture.has(outside_message(sid), msgs)
	}
}

test_violation_extra_statement if {
	every s in [
		{"Sid": "Extra", "Effect": "Allow", "Action": "iam:ListRoles", "Resource": "*"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "config:PutConfigRule", "Resource": "arn:aws:config:*:111111111111:config-rule/*"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "iam:CreateRole", "Resource": "arn:aws:iam::111111111111:role/itab*-sandbox-ci-*"},
	] {
		fixture.has(outside_message("Extra"), messages_for(input_with(array.concat(valid, [s]))))
	}
}

test_violation_listed_statement_missing if {
	listed := [s | some s in valid; s.Effect == "Allow"]
	count(listed) == 24
	every s in listed {
		msgs := messages_for(input_with(without(valid, s.Sid)))
		missing_message("[PLAN-INTCFG-08] %s: Config の検証の role の文書に、決定25 の文（Action %v、Resource %v）がありません", s) in msgs
	}
}

# 欠けた文を、その Action と Resource で名指す。
missing_message(format, s) := sprintf(format, [policy_address, sort([lower(a) | some a in as_list(s.Action)]), sort(as_list(s.Resource))])

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

# Resource の接頭辞・env・region は、宣言と plan の role の policy から組む。
test_violation_prefix_and_region_follow_inputs if {
	other_prefix := messages_with_decl(input_with(valid), object.union(object.remove(decl, ["replica_usecases"]), {"replica_usecases": with_account_baseline({"prefix": "zzab"})}))
	fixture.has(outside_message("ManageConfigRecorders"), other_prefix)
	fixture.has(outside_message("CreateReplicaBuckets"), other_prefix)

	other_region := messages_for(fixture.plan([role, policy(valid), exclusive(role_name, []), inline_exclusive, plan_policy_with(["arn:aws:kms:us-west-2:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"])]))
	fixture.has(outside_message("CreateReplicaBuckets"), other_region)
	fixture.has(outside_message("ManageReplicaKeys"), other_region)
	not fixture.has(outside_message("ManageConfigRecorders"), other_region)
}

# Config の Deny の使うリージョンは、instance の region と us-east-1 から組む。
test_region_deny_follows_instance_region if {
	west_plan := plan_policy_with(["arn:aws:kms:us-west-2:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"])
	tokyo := messages_for(fixture.plan([role, policy(valid), exclusive(role_name, []), inline_exclusive, west_plan]))
	fixture.has(region_message("config:PutDeliveryChannel"), tokyo)
	fixture.has(sprintf("[PLAN-INTCFG-12] %s: Config の検証の role の Deny の文（Sid DenyConfigOutsideRegions）が、決定25 の文の一覧にありません", [policy_address]), tokyo)

	west_deny := object.union(region_denial, {"Condition": {"StringNotEquals": {"aws:RequestedRegion": ["us-east-1", "us-west-2"]}}})
	west := messages_for(fixture.plan([role, policy(array.concat([s | some s in valid; s.Sid != "DenyConfigOutsideRegions"], [west_deny])), exclusive(role_name, []), inline_exclusive, west_plan]))
	count({m | some m in west; startswith(m, sprintf("[PLAN-INTCFG-09] %s", [policy_address]))}) == 0
	not fixture.has(sprintf("[PLAN-INTCFG-12] %s: Config の検証の role の Deny の文（Sid DenyConfigOutsideRegions）", [policy_address]), west)
}

# opt-in のリージョンの instance では、使うリージョンは us-east-1 だけになる。
test_region_deny_excludes_opt_in_instance_region if {
	opt_in_plan := plan_policy_with(["arn:aws:kms:ap-southeast-5:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"])
	with_opt_in := object.union(region_denial, {"Condition": {"StringNotEquals": {"aws:RequestedRegion": ["ap-southeast-5", "us-east-1"]}}})
	wide := messages_for(fixture.plan([role, policy(array.concat([s | some s in valid; s.Sid != "DenyConfigOutsideRegions"], [with_opt_in])), exclusive(role_name, []), inline_exclusive, opt_in_plan]))
	fixture.has(region_message("config:PutDeliveryChannel"), wide)

	east_only := object.union(region_denial, {"Condition": {"StringNotEquals": {"aws:RequestedRegion": ["us-east-1"]}}})
	narrow := messages_for(fixture.plan([role, policy(array.concat([s | some s in valid; s.Sid != "DenyConfigOutsideRegions"], [east_only])), exclusive(role_name, []), inline_exclusive, opt_in_plan]))
	count({m | some m in narrow; startswith(m, sprintf("[PLAN-INTCFG-09] %s", [policy_address]))}) == 0
	not fixture.has(sprintf("[PLAN-INTCFG-12] %s: Config の検証の role の Deny の文（Sid DenyConfigOutsideRegions）", [policy_address]), narrow)
}

in_partition(x, partition) := json.unmarshal(replace(json.marshal(x), "arn:aws:", sprintf("arn:%s:", [partition])))

regional_sids := {"ReadConfigRecorders", "ManageConfigRecorders", "DenyConfigOutsideRegions"} | object.keys(wildcard_actions)

# 集合を持たない partition では、リージョンごとの文と Deny が無い形が通り、在る形は一覧の外になる。
test_pass_partition_without_region_set if {
	inp := in_partition(input_with([s | some s in valid; not s.Sid in regional_sids]), "aws-cn")
	count(messages_for(inp)) == 0
}

test_violation_regional_statements_in_partition_without_region_set if {
	msgs := messages_for(in_partition(input_with(valid), "aws-cn"))
	fixture.has(outside_message("ManageConfigRecorders"), msgs)
	fixture.has(outside_message("PutDeliveryChannels"), msgs)
	fixture.has(denial_outside_message("DenyConfigOutsideRegions"), msgs)
}

# 集合を持つ partition で、リージョンごとの文を落とすと欠けになる。
test_violation_regional_statements_missing if {
	msgs := messages_for(input_with([s | some s in valid; not s.Sid in regional_sids]))
	missing_message("[PLAN-INTCFG-08] %s: Config の検証の role の文書に、決定25 の文（Action %v、Resource %v）がありません", statement("ManageConfigRecorders")) in msgs
	missing_message("[PLAN-INTCFG-12] %s: Config の検証の role の文書に、決定25 の Deny（Action %v、Resource %v）がありません", region_denial) in msgs
}

# --- 09 ---

region_message(a) := sprintf("[PLAN-INTCFG-09] %s: Config の検証の role の %s の Allow を", [policy_address, a])

test_violation_region_deny_missing if {
	msgs := messages_for(input_with(without(valid, "DenyConfigOutsideRegions")))
	every a in config_actions {
		fixture.has(region_message(a), msgs)
	}
}

test_violation_region_deny_weakened if {
	every c in [
		{"Action": [a | some a in config_actions; a != "config:PutDeliveryChannel"]},
		{"Resource": "arn:aws:config:*:111111111111:configuration-recorder/*"},
		{"Resource": ["*", "arn:aws:config:*:111111111111:configuration-recorder/*"]},
		{"Condition": {"StringNotEquals": {"aws:RequestedRegion": array.concat(used_regions, ["ap-east-1"])}}},
		# 既定で有効な集合のすべては、使うリージョンより広い。
		{"Condition": {"StringNotEquals": {"aws:RequestedRegion": regions}}},
		{"Condition": {"StringNotEquals": {"aws:RequestedRegion": array.slice(used_regions, 1, count(used_regions))}}},
		{"Condition": {"StringNotEqualsIfExists": {"aws:RequestedRegion": used_regions}}},
		{"Condition": {"StringNotEquals": {"aws:RequestedRegion": used_regions}, "Bool": {"aws:ViaAWSService": "false"}}},
		{"Condition": {"StringNotEquals": {"aws:RequestedRegion": used_regions, "aws:PrincipalTag/x": "y"}}},
		{"Effect": "Allow"},
	] {
		msgs := messages_for(input_with(replaced(valid, "DenyConfigOutsideRegions", swapped(region_denial, c))))
		fixture.has(region_message("config:PutDeliveryChannel"), msgs)
	}
}

test_pass_region_deny_action_case_insensitive if {
	d := object.union(region_denial, {"Action": [upper(a) | some a in config_actions]})
	not fixture.has("[PLAN-INTCFG-09]", messages_for(input_with(replaced(valid, "DenyConfigOutsideRegions", d))))
}

# --- 10 ---

managed_arn := "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-audit-evidence"

test_violation_managed_policy_attached if {
	a := change(sprintf("%saws_iam_role_policy_attachment.x", [prefix]), "aws_iam_role_policy_attachment", {"role": role_name, "policy_arn": managed_arn})
	msgs := messages_for(fixture.plan([role, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive, a]))
	fixture.has(sprintf("[PLAN-INTCFG-10] %s が、Config の検証の role", [a.address]), msgs)

	upper_case := change(a.address, "aws_iam_role_policy_attachment", {"role": upper(role_name), "policy_arn": managed_arn})
	fixture.has(sprintf("[PLAN-INTCFG-10] %s が、Config の検証の role", [a.address]), messages_for(fixture.plan([role, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive, upper_case])))
}

exclusive_message := sprintf("[PLAN-INTCFG-10] Config の検証の role（%s）の aws_iam_role_policy_attachments_exclusive が", [role_name])

test_violation_exclusive_missing_or_not_empty if {
	fixture.has(exclusive_message, messages_for(fixture.plan([role, policy(valid), plan_policy])))
	fixture.has(exclusive_message, messages_for(fixture.plan([role, policy(valid), plan_policy, exclusive(role_name, [managed_arn])])))
	fixture.has(exclusive_message, messages_for(fixture.plan([role, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive, change(sprintf("%saws_iam_role_policy_attachments_exclusive.other", [prefix]), "aws_iam_role_policy_attachments_exclusive", {"role_name": role_name, "policy_arns": []})])))
	fixture.has(exclusive_message, messages_for(fixture.plan([role, policy(valid), plan_policy, change(sprintf("%saws_iam_role_policy_attachments_exclusive.this[\"integration_config\"]", [prefix]), "aws_iam_role_policy_attachments_exclusive", {"role_name": role_name})])))
}

test_pass_other_roles_attachments if {
	a := change(sprintf("%saws_iam_role_policy_attachment.x", [prefix]), "aws_iam_role_policy_attachment", {"role": "tabp-sandbox-ci-integration", "policy_arn": managed_arn})
	e := exclusive("tabp-sandbox-ci-integration", [managed_arn])
	not fixture.has("[PLAN-INTCFG-10]", messages_for(fixture.plan([role, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive, a, e])))
}

test_violation_policy_attachment_roles_name_config_role if {
	a := change("module.x.aws_iam_policy_attachment.this", "aws_iam_policy_attachment", {"roles": ["other", role_name], "policy_arn": managed_arn})
	fixture.has(sprintf("[PLAN-INTCFG-10] %s が、roles で Config の検証の role", [a.address]), messages_for(fixture.plan([role, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive, a])))
}

# tag の key は宣言から組む。
test_violation_tag_keys_follow_declaration if {
	msgs := messages_with_decl(input_with(valid), object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": {"run": "other:run", "usecase": "other:usecase"}}))
	fixture.has(outside_message("TagConfigServiceLinkedRole"), msgs)
	fixture.has(outside_message("DeleteConfigServiceLinkedRole"), msgs)
	not fixture.has(outside_message("ReadConfigServiceLinkedRole"), msgs)
}

# --- 11 ---

test_violation_policy_on_other_role if {
	every after in [
		{"name": "integration_config", "role": "tabp-sandbox-ci-integration", "policy": json.marshal({"Statement": valid})},
		{"name": "integration_config", "policy": json.marshal({"Statement": valid})},
		{"name": "integration_config", "role": 1, "policy": json.marshal({"Statement": valid})},
	] {
		inp := fixture.plan([role, change(policy_address, "aws_iam_role_policy", after), plan_policy, exclusive(role_name, []), inline_exclusive])
		fixture.has(sprintf("[PLAN-INTCFG-11] %s の role が、Config の検証の role", [policy_address]), messages_for(inp))
	}
}

test_violation_second_inline_policy if {
	extra := change(sprintf("%saws_iam_role_policy.extra", [prefix]), "aws_iam_role_policy", {"name": "extra", "role": upper(role_name), "policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "config:PutConfigRule", "Resource": "*"}]})})
	msgs := messages_for(fixture.plan([role, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive, extra]))
	fixture.has(sprintf("[PLAN-INTCFG-11] %s が、Config の検証の role", [extra.address]), msgs)

	other := change(extra.address, "aws_iam_role_policy", {"name": "extra", "role": "tabp-sandbox-ci-integration", "policy": "{}"})
	not fixture.has("[PLAN-INTCFG-11]", messages_for(fixture.plan([role, policy(valid), plan_policy, exclusive(role_name, []), inline_exclusive, other])))
}

inline_exclusive_message := sprintf("[PLAN-INTCFG-11] Config の検証の role（%s）の aws_iam_role_policies_exclusive が", [role_name])

test_violation_inline_exclusive_missing_or_wider if {
	base := [role, policy(valid), plan_policy, exclusive(role_name, [])]
	address := inline_exclusive.address
	fixture.has(inline_exclusive_message, messages_for(fixture.plan(base)))
	every after in [
		{"role_name": role_name, "policy_names": ["integration_config", "extra"]},
		{"role_name": role_name, "policy_names": []},
		{"role_name": role_name, "policy_names": ["other"]},
		{"role_name": role_name},
		{"role_name": "tabp-sandbox-ci-integration", "policy_names": ["integration_config"]},
	] {
		fixture.has(inline_exclusive_message, messages_for(fixture.plan(array.concat(base, [change(address, "aws_iam_role_policies_exclusive", after)]))))
	}
	two := array.concat(base, [inline_exclusive, change(sprintf("%saws_iam_role_policies_exclusive.other", [prefix]), "aws_iam_role_policies_exclusive", {"role_name": role_name, "policy_names": ["integration_config"]})])
	fixture.has(inline_exclusive_message, messages_for(fixture.plan(two)))
}

# --- 12 ---

denial_outside_message(sid) := sprintf("[PLAN-INTCFG-12] %s: Config の検証の role の Deny の文（Sid %s）が、決定25 の文の一覧にありません", [policy_address, sid])

denial_missing_message := sprintf("[PLAN-INTCFG-12] %s: Config の検証の role の文書に、決定25 の Deny", [policy_address])

test_violation_denial_missing if {
	listed := [s | some s in valid; s.Effect == "Deny"]
	count(listed) == 8
	every s in listed {
		msgs := messages_for(input_with(without(valid, s.Sid)))
		missing_message("[PLAN-INTCFG-12] %s: Config の検証の role の文書に、決定25 の Deny（Action %v、Resource %v）がありません", s) in msgs
	}
}

# 作って消すのに要る Action を塞ぐ Deny と、条件を変えた Deny は、一覧に無い。
test_violation_denial_outside_list if {
	every s in [
		{"Sid": "Extra", "Effect": "Deny", "Action": "config:StartConfigurationRecorder", "Resource": "*"},
		{"Sid": "Extra", "Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
		object.union(statement("DenyLockoutSafetyBypass"), {"Sid": "Extra", "Condition": {"Bool": {"kms:BypassPolicyLockoutSafetyCheck": "false"}}}),
	] {
		fixture.has(denial_outside_message("Extra"), messages_for(input_with(array.concat(valid, [s]))))
	}

	# リージョンの Deny の Action は、Allow の config: の Action とちょうど同じ。
	wider := object.union(region_denial, {"Action": array.concat(config_actions, ["config:PutConfigRule"])})
	fixture.has(denial_outside_message("DenyConfigOutsideRegions"), messages_for(input_with(replaced(valid, "DenyConfigOutsideRegions", wider))))
}

# 鍵の2つの Deny は、この role の複製の alias と、instance の region に従う。条件を緩めた形は一覧の外で、要る Deny は欠けになる。
test_violation_key_denials_weakened if {
	every c in [
		{"ForAnyValue:StringNotLike": {"kms:ResourceAliases": "alias/itab*"}},
		{"ForAnyValue:StringNotLike": {"kms:ResourceAliases": "alias/itsb*-sandbox-config"}},
		{"ForAllValues:StringNotLike": {"kms:ResourceAliases": "alias/itab*-sandbox-config"}},
		{"ForAnyValue:StringNotLike": {"kms:ResourceAliases": "alias/itab*-sandbox-config"}, "Bool": {"aws:ViaAWSService": "false"}},
	] {
		msgs := messages_for(input_with(replaced(valid, "DenyOtherKeyChange", swapped(other_key_denial, {"Condition": c}))))
		fixture.has(denial_outside_message("DenyOtherKeyChange"), msgs)
		fixture.has(denial_missing_message, msgs)
	}

	narrower := swapped(other_key_denial, {"Resource": key})
	fixture.has(denial_outside_message("DenyOtherKeyChange"), messages_for(input_with(replaced(valid, "DenyOtherKeyChange", narrower))))

	every c in [
		{"StringNotEquals": {"aws:RequestedRegion": "us-west-2"}},
		{"StringNotEquals": {"aws:RequestedRegion": ["ap-northeast-1", "us-west-2"]}},
		{"StringNotEqualsIfExists": {"aws:RequestedRegion": "ap-northeast-1"}},
	] {
		msgs := messages_for(input_with(replaced(valid, "DenyKeyCreateOutsideRegion", swapped(key_create_denial, {"Condition": c}))))
		fixture.has(denial_outside_message("DenyKeyCreateOutsideRegion"), msgs)
		fixture.has(denial_missing_message, msgs)
	}
}

# tag の書き込みは、2つの tag のそれぞれが無いか複製の値を持つ role に限る。既に在る tag の条件を落とした形は一覧の外。
test_violation_tag_role_without_resource_tag_condition if {
	s := statement("TagConfigServiceLinkedRole")
	every c in [
		object.remove(s.Condition, ["StringLikeIfExists"]),
		object.remove(s.Condition, ["StringEqualsIfExists"]),
		swapped(s.Condition, {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "*"}}),
	] {
		fixture.has(outside_message("TagConfigServiceLinkedRole"), messages_for(input_with(replaced(valid, "TagConfigServiceLinkedRole", swapped(s, {"Condition": c})))))
	}
}

test_violation_effect_neither_allow_nor_deny if {
	every e in ["allow", "Permit", 1] {
		s := object.union(statement("ListKeys"), {"Effect": e})
		fixture.has(sprintf("[PLAN-INTCFG-12] %s: Config の検証の role の文（Sid ListKeys）の Effect が", [policy_address]), messages_for(input_with(replaced(valid, "ListKeys", s))))
	}
}
