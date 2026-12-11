package plan.deployment_identity_cleanup_role_test

import data.plan.deployment_identity_cleanup_role as p
import data.plan.fixture

prefix := "module.deployment_identity.module.github_oidc."

decl := {
	"module": "module.deployment_identity.",
	"plan_role": {
		"role": concat("", [prefix, "aws_iam_role.this[\"plan\"]"]),
		"policy": concat("", [prefix, "aws_iam_role_policy.this[\"plan\"]"]),
	},
	"integration_role": {
		"env": "sandbox",
		"role": concat("", [prefix, "aws_iam_role.this[\"integration\"]"]),
		"policy": concat("", [prefix, "aws_iam_role_policy.this[\"integration\"]"]),
		"boundary": concat("", [prefix, "aws_iam_policy.integration_boundary[0]"]),
	},
	"cleanup_role": {
		"env": "sandbox",
		"environment": "sandbox-cleanup",
		"role": concat("", [prefix, "aws_iam_role.this[\"cleanup\"]"]),
		"policy": concat("", [prefix, "aws_iam_role_policy.this[\"cleanup\"]"]),
	},
	"replica_tags": {"run": "tabp:run", "usecase": "tabp:usecase"},
	"replica_usecases": {
		"state-backend": {"prefix": "itsb"},
		"audit-evidence": {"prefix": "itae", "integration_policies": [concat("", [prefix, "aws_iam_policy.replica[\"integration-audit-evidence\"]"])]},
		"account-baseline": {"prefix": "itab"},
		"private-aws-access": {"prefix": "itpa", "integration_policies": [concat("", [prefix, "aws_iam_policy.replica[\"integration-private-aws-access\"]"])]},
		"image-registry": {"prefix": "itir", "integration_policies": [concat("", [prefix, "aws_iam_policy.replica[\"integration-image-registry\"]"])]},
		"ops-notification": {"prefix": "iton"},
		"security-tooling": {"prefix": "itst"},
	},
}

management := "123456789012"

replica_buckets := [
	"arn:aws:s3:::itsb*-sandbox-tfstate-111111111111-ap-northeast-1-an",
	"arn:aws:s3:::itsb*-sandbox-tfplan-111111111111-ap-northeast-1-an",
	"arn:aws:s3:::itsb*-sandbox-tfapply-111111111111-ap-northeast-1-an",
]

replica_key := "arn:aws:kms:ap-northeast-1:111111111111:key/*"

tag_condition := {"StringLike": {"aws:ResourceTag/tabp:run": "itsb*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "state-backend"}}

read_buckets := {"Sid": "ReadReplicaBuckets", "Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketTagging", "s3:ListBucket", "s3:ListBucketVersions"], "Resource": replica_buckets}

remove_buckets := {"Sid": "RemoveReplicaBuckets", "Effect": "Allow", "Action": ["s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:PutBucketLogging"], "Resource": replica_buckets}

remove_objects := {"Sid": "RemoveReplicaObjects", "Effect": "Allow", "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"], "Resource": [sprintf("%s/*", [b]) | some b in replica_buckets]}

schedule := {"Sid": "ScheduleReplicaKeyDeletion", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": tag_condition}

delete_alias := {"Sid": "DeleteReplicaAliases", "Effect": "Allow", "Action": "kms:DeleteAlias", "Resource": ["arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfstate", "arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfoutput"]}

delete_alias_of_keys := {"Sid": "DeleteReplicaAliasesOfKeys", "Effect": "Allow", "Action": "kms:DeleteAlias", "Resource": replica_key, "Condition": tag_condition}

remove_roles := {"Sid": "RemoveReplicaRoles", "Effect": "Allow", "Action": ["iam:DeleteRole", "iam:GetRole"], "Resource": "arn:aws:iam::111111111111:role/itsb*-sandbox-ci-*"}

read_parameter := {"Sid": "ReadAccountIdsParameter", "Effect": "Allow", "Action": "ssm:GetParameter", "Resource": "arn:aws:ssm:ap-northeast-1:123456789012:parameter/tabp/organization-baseline/account-ids"}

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

logs_denial := {"Sid": "DenyResidentLogs", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:logs:*:111111111111:log-group:tabp-*", "arn:aws:logs:*:111111111111:delivery-source:tabp-*", "arn:aws:logs:*:111111111111:delivery-destination:tabp-*"]}

alarm_denial := {"Sid": "DenyResidentAlarms", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:cloudwatch:*:111111111111:alarm:tabp-*"}

trail_denial := {"Sid": "DenyResidentTrails", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:cloudtrail:*:111111111111:trail/tabp-*"}

ecr_denial := {"Sid": "DenyResidentRepositories", "Effect": "Deny", "NotAction": "ecr:DescribeRepositories", "Resource": "arn:aws:ecr:*:111111111111:repository/tabp-*"}

topic_denial := {"Sid": "DenyResidentTopics", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:sns:*:111111111111:tabp-*"}

ec2_denial := {
	"Sid": "DenyForeignEc2Change",
	"Effect": "Deny",
	"Action": ["ec2:AssociateRouteTable", "ec2:AuthorizeSecurityGroupIngress", "ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet", "ec2:DeleteVpc", "ec2:DeleteVpcEndpoints", "ec2:DisassociateRouteTable", "ec2:ModifyVpcAttribute", "ec2:ModifyVpcEndpoint", "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress"],
	"Resource": ["arn:aws:ec2:*:111111111111:vpc/*", "arn:aws:ec2:*:111111111111:subnet/*", "arn:aws:ec2:*:111111111111:route-table/*", "arn:aws:ec2:*:111111111111:security-group/*", "arn:aws:ec2:*:111111111111:vpc-endpoint/*"],
	"Condition": {"StringNotEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}},
}

schedule_denial := {"Sid": "DenyResidentSchedules", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:scheduler:*:111111111111:schedule-group/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/*/tabp-*"]}

chat_denial := {"Sid": "DenyResidentChatConfigurations", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:chatbot:*:111111111111:chat-configuration/slack-channel/tabp-*"}

events_denial := {"Sid": "DenyResidentEventRules", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:events:*:111111111111:rule/tabp-*"}

sqs_denial := {"Sid": "DenyResidentQueues", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:sqs:*:111111111111:tabp-*"}

resident_denials := [s3_denial, iam_denial, d1, d2, logs_denial, alarm_denial, trail_denial, topic_denial, ec2_denial, ecr_denial, schedule_denial, chat_denial, events_denial, sqs_denial]

# resource type を持たない Action は Resource "*" の文で許す。
unscoped := [{"Sid": sprintf("Unscoped%d", [i]), "Effect": "Allow", "Action": a, "Resource": "*"} |
	some i, a in ["s3:ListAllMyBuckets", "kms:ListKeys", "kms:ListAliases", "iam:ListRoles", "ec2:DescribeRegions", "iam:ListAccountAliases", "organizations:DescribeOrganization"]
]

read_keys := {"Sid": "ReadKeys", "Effect": "Allow", "Action": ["kms:DescribeKey", "kms:ListResourceTags"], "Resource": replica_key}

valid := array.concat(
	[read_buckets, remove_buckets, remove_objects, read_keys, schedule, delete_alias, delete_alias_of_keys, remove_roles, read_parameter],
	array.concat(unscoped, resident_denials),
)

change(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

trust(environment) := json.marshal({"Statement": [{
	"Effect": "Allow",
	"Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},
	"Action": "sts:AssumeRoleWithWebIdentity",
	"Condition": {"StringEquals": {
		"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
		"token.actions.githubusercontent.com:sub": sprintf("repo:o@1/r@2:environment:%s", [environment]),
		"token.actions.githubusercontent.com:repository_id": "2",
		"token.actions.githubusercontent.com:repository_owner_id": "1",
	}},
}]})

role_after := {"name": "tabp-sandbox-ci-cleanup", "arn": "arn:aws:iam::111111111111:role/tabp-sandbox-ci-cleanup", "assume_role_policy": trust("sandbox-cleanup")}

role := change(decl.cleanup_role.role, "aws_iam_role", role_after)

role_with(after) := change(decl.cleanup_role.role, "aws_iam_role", after)

policy(statements) := change(decl.cleanup_role.policy, "aws_iam_role_policy", {"name": "cleanup", "policy": json.marshal({"Statement": statements})})

# 掃除の role の Deny と突き合わせる、同じ instance の検証の role の Deny。
integration_policy(statements) := change(decl.integration_role.policy, "aws_iam_role_policy", {"name": "integration", "policy": json.marshal({"Statement": statements})})

integration := integration_policy(array.concat(resident_denials, [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]))

# 同じ instance の plan の role の policy。instance の region は、ここの state の鍵の ARN と state の Bucket の名前から取る。
state_bucket := "arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"

state_key := "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"

plan_policy_with(resources) := change(decl.plan_role.policy, "aws_iam_role_policy", {"name": "plan", "policy": json.marshal({"Statement": [
	{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": [r | some r in resources; startswith(r, "arn:aws:s3:")]},
	{"Effect": "Allow", "Action": "kms:Decrypt", "Resource": [r | some r in resources; not startswith(r, "arn:aws:s3:")]},
]})})

plan_policy := plan_policy_with([state_bucket, state_key])

cleanup_name := "tabp-sandbox-ci-cleanup"

exclusive(arns) := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.this[\"cleanup\"]"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": cleanup_name, "policy_arns": arns})

input_with(statements) := fixture.plan([role, policy(statements), integration, plan_policy, exclusive([])])

without(statements, sid) := [s | some s in statements; s.Sid != sid]

replaced(statements, sid, x) := array.concat(without(statements, sid), [x])

with_decl(d) := object.union(object.remove(data.policy_plan, ["deployment_identity"]), {"deployment_identity": d})

policy_address := decl.cleanup_role.policy

messages_for(inp) := msgs if {
	msgs := p.deny with input as inp with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as "sandbox" with data.plan.lib.instance_management_account as management
}

messages_with_decl(inp, d) := msgs if {
	msgs := p.deny with input as inp with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox" with data.plan.lib.instance_management_account as management
}

with_cleanup_decl(c) := object.union(object.remove(decl, ["cleanup_role"]), {"cleanup_role": c})

declaration_message := "[PLAN-CLEAN-00] data.policy_plan.deployment_identity.cleanup_role が"

missing_message(a) := sprintf("[PLAN-CLEAN-00] env sandbox の instance に、掃除の role の宣言の %s がありません", [a])

action_message(a) := sprintf("[PLAN-CLEAN-02] %s: 掃除の role の Allow の Action %s が", [policy_address, a])

resource_message(a, r) := sprintf("[PLAN-CLEAN-03] %s: 掃除の role の Allow の %s の Resource %s が", [policy_address, a, r])

condition_message(a) := sprintf("[PLAN-CLEAN-04] %s: 掃除の role の %s の鍵", [policy_address, a])

test_pass_reference_shape if {
	count(messages_for(input_with(valid))) == 0
}

# Action の名前は大文字と小文字を区別せずに一覧と比べる。
test_pass_action_case_insensitive if {
	x := object.union(remove_buckets, {"Action": ["S3:DeleteBucket", "s3:deletebucketpolicy", "s3:PutBucketLogging"]})
	count(messages_for(input_with(replaced(valid, "RemoveReplicaBuckets", x)))) == 0
}

# --- 06 ---

test_pass_absent_outside_its_env if {
	plan_policy := change(concat("", [prefix, "aws_iam_role_policy.this[\"plan\"]"]), "aws_iam_role_policy", {"policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::tabp-*"}]})})
	every env in [null, "log-archive"] {
		count(p.deny) == 0 with input as fixture.plan([plan_policy]) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as env with data.plan.lib.instance_management_account as management
	}
}

test_violation_present_outside_its_env if {
	every c in [[null, "正規の instance（管理アカウントの形）"], ["log-archive", "env log-archive の instance"]] {
		msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as c[0] with data.plan.lib.instance_management_account as management
		every a in [role.address, policy_address] {
			sprintf("[PLAN-CLEAN-06] %s は env sandbox にだけ置く掃除の role の構成物です。%sには置かないでください", [a, c[1]]) in msgs
		}
		not fixture.has("[PLAN-CLEAN-01]", msgs)
	}
}

# --- 00 ---

test_violation_declaration_missing if {
	msgs := messages_with_decl(input_with(valid), object.remove(decl, ["cleanup_role"]))
	fixture.has(declaration_message, msgs)
}

test_violation_declaration_malformed if {
	every c in [
		object.union(decl.cleanup_role, {"role": "module.other.aws_iam_role.this[\"cleanup\"]"}),
		object.union(decl.cleanup_role, {"policy": 1}),
		object.union(decl.cleanup_role, {"extra": "x"}),
		object.remove(decl.cleanup_role, ["environment"]),
		object.union(decl.cleanup_role, {"env": "Sandbox"}),
		object.union(decl.cleanup_role, {"environment": "-sandbox-cleanup"}),
		object.union(decl.cleanup_role, {"environment": 1}),
		object.union(decl.cleanup_role, {"run_tag": "tabp:run"}),
	] {
		fixture.has(declaration_message, messages_with_decl(input_with(valid), with_cleanup_decl(c)))
	}
}

tags_message := "[PLAN-CLEAN-00] data.policy_plan.deployment_identity.replica_tags が"

# tag の key を組めない宣言は、04 と 07 の条件を組めずに黙るので、00 で落とす。
test_violation_replica_tags_malformed if {
	fixture.has(tags_message, messages_with_decl(input_with(valid), object.remove(decl, ["replica_tags"])))
	every t in [
		{"run": "tabp:run"},
		{"run": "aws:ResourceTag/tabp:run", "usecase": "tabp:usecase"},
		{"run": "tabp:run", "usecase": "tabp"},
		{"run": "tabp:run", "usecase": "tabp:run"},
		{"run": "tabp:run", "usecase": "tabp:usecase", "extra": "tabp:x"},
		["tabp:run", "tabp:usecase"],
	] {
		msgs := messages_with_decl(input_with(valid), object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": t}))
		fixture.has(tags_message, msgs)
	}
}

usecases_message := "[PLAN-CLEAN-00] data.policy_plan.deployment_identity.replica_usecases が"

# 見たい違いのほかで、表の key の集合を揃える。
with_usecases(u) := object.union(object.remove(decl, ["replica_usecases"]), {"replica_usecases": with_image_registry(u)})

with_image_registry(u) := object.union({"image-registry": {"prefix": "zzir"}}, u) if {
	is_object(u)
	count(u) > 0
} else := u

test_violation_replica_usecases_malformed if {
	fixture.has(usecases_message, messages_with_decl(input_with(valid), object.remove(decl, ["replica_usecases"])))
	every u in [
		{},
		[],
		{"state-backend": {"prefix": "it"}, "audit-evidence": {"prefix": "aeit"}, "other": {"prefix": "itzz"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"other": {"prefix": "itsb"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb"}, "audit-evidence": {"prefix": "aeit"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb"}, "audit-evidence": {"prefix": "itsbx"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb"}, "audit-evidence": {"prefix": "aeit", "cleanup_policies": ["module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"cleanup-audit-evidence\"]"]}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "ITSB"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "i"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb1"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsbitsbx"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb", "extra": 1}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": "itsb", "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": 1}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb"}},
		{"state-backend": {"prefix": "itsb"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "aeitx"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws", "cleanup_policies": ["module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"cleanup-private-aws-access\"]"]}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "security-tooling": {"prefix": "zzst"}},
		{"state-backend": {"prefix": "itsb"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}},
	] {
		msgs := messages_with_decl(input_with(valid), with_usecases(u))
		fixture.has(usecases_message, msgs)
		not fixture.has("[PLAN-CLEAN-03]", msgs)
		not fixture.has("[PLAN-CLEAN-04]", msgs)
	}
}

# 宣言の接頭辞が変われば、複製の名前の形も tag の条件も、その接頭辞で読む（字面の itsb を持たない）。
test_violation_prefix_follows_declaration if {
	msgs := messages_with_decl(input_with(valid), with_usecases({"state-backend": {"prefix": "itzz"}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}}))
	not fixture.has(usecases_message, msgs)
	fixture.has("[PLAN-CLEAN-03]", msgs)
	fixture.has(condition_message("kms:ScheduleKeyDeletion"), msgs)
	fixture.has(required_message, msgs)
}

# 接頭辞の長さの境界（2文字と8文字）は受ける。
test_pass_prefix_length_bounds if {
	every prefix in ["it", "itsbitsb"] {
		not fixture.has(usecases_message, messages_with_decl(input_with(valid), with_usecases({"state-backend": {"prefix": prefix}, "audit-evidence": {"prefix": "aeit"}, "account-baseline": {"prefix": "zzab"}, "private-aws-access": {"prefix": "paws"}, "ops-notification": {"prefix": "zzon"}, "security-tooling": {"prefix": "zzst"}})))
	}
}

# disjoint は片方向（前の接頭辞が後ろの接頭辞で始まらない）だけを見る。00 は usecase の対を両方の順で渡す。
test_pass_disjoint_prefixes if {
	p.disjoint("a", "itsb", "a", "itsb")
	p.disjoint("a", "itsb", "b", "itae")
	p.disjoint("a", "itsb", "b", "itsbx")
	not p.disjoint("a", "itsb", "b", "itsb")
	not p.disjoint("a", "itsbx", "b", "itsb")
}

two_usecase_names := {
	"state-backend": {"bucket": `tf(state|plan|apply)`, "role": `ci-\*`, "alias": `(tfstate|tfoutput)`},
	"other": {"bucket": `other`, "role": `other-\*`, "alias": `other`},
}

messages_with_two_usecases(u) := msgs if {
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(object.union(object.remove(decl, ["replica_usecases"]), {"replica_usecases": u})) with data.plan.lib.instance_env as "sandbox" with data.plan.lib.instance_management_account as management with p.usecase_names as two_usecase_names
}

# 2つの usecase の接頭辞は、宣言のどちらの順でも、互いの前方一致を受けない。
test_violation_overlapping_prefixes if {
	every u in [
		{"state-backend": {"prefix": "itsb"}, "other": {"prefix": "itsbx"}},
		{"state-backend": {"prefix": "itsbx"}, "other": {"prefix": "itsb"}},
		{"state-backend": {"prefix": "itsb"}, "other": {"prefix": "itsb"}},
	] {
		fixture.has(usecases_message, messages_with_two_usecases(u))
	}
}

usecase_message(u) := sprintf("[PLAN-CLEAN-00] %s: usecase %s の、決定24 の文の一覧がありません", [policy_address, u])

# usecase の表に足した usecase が文の一覧を持たなければ、07 が黙る代わりに 00 で落ちる。
test_violation_listed_usecase_without_statements if {
	msgs := messages_with_two_usecases({"state-backend": {"prefix": "itsb"}, "other": {"prefix": "itae"}})
	not fixture.has(usecases_message, msgs)
	fixture.has(usecase_message("other"), msgs)
	not fixture.has(usecase_message("state-backend"), msgs)
}

test_violation_management_account_unknown if {
	every m in [null, "1234", 123456789012] {
		msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as "sandbox" with data.plan.lib.instance_management_account as m
		fixture.has("[PLAN-CLEAN-00] 管理アカウントの ID を、正規の instance（管理アカウントの形）の apply-identity の role の ARN から1つに決められません", msgs)
		not fixture.has("[PLAN-CLEAN-03]", msgs)
	}
}

region_message := sprintf("[PLAN-CLEAN-00] %s: 同じ instance の plan の role の policy（%s）の、state の鍵の ARN と state の Bucket の名前", [policy_address, decl.plan_role.policy])

to_region(x, r) := json.unmarshal(replace(json.marshal(x), "ap-northeast-1", r))

test_violation_region_unknown if {
	every inp in [
		# plan の role の policy が無い。
		fixture.plan([role, policy(valid), integration]),
		# state の鍵と Bucket を名指さない。
		fixture.plan([role, policy(valid), integration, plan_policy_with(["arn:aws:kms:ap-northeast-1:111111111111:key/*", "arn:aws:s3:::other-sandbox-tfstate-111111111111-ap-northeast-1-an"])]),
		# state の鍵と Bucket の region が違う。
		fixture.plan([role, policy(valid), integration, plan_policy_with([to_region(state_bucket, "us-east-1"), state_key])]),
		# 別のアカウントの鍵と Bucket は数えない。
		fixture.plan([role, policy(valid), integration, plan_policy_with([replace(state_bucket, "111111111111", "222222222222"), replace(state_key, "111111111111", "222222222222")])]),
	] {
		msgs := messages_for(inp)
		fixture.has(region_message, msgs)
		not fixture.has("[PLAN-CLEAN-03]", msgs)
	}
}

test_violation_region_unknown_without_plan_role_decl if {
	msgs := messages_with_decl(input_with(valid), object.remove(decl, ["plan_role"]))
	fixture.has(sprintf("[PLAN-CLEAN-00] %s: 同じ instance の plan の role の policy（null）の", [policy_address]), msgs)
	not fixture.has("[PLAN-CLEAN-03]", msgs)
}

# region は state の鍵か Bucket の片方からでも決まる。掃除の role の policy の ARN からは取らない。
test_pass_region_from_either_state_arn if {
	every resources in [[state_bucket], [state_key]] {
		count(messages_for(fixture.plan([role, policy(valid), integration, plan_policy_with(resources), exclusive([])]))) == 0
	}
	msgs := messages_for(input_with(without(without(without(valid, "ReadReplicaBuckets"), "RemoveReplicaBuckets"), "RemoveReplicaObjects")))
	not fixture.has("[PLAN-CLEAN-00]", msgs)
	not fixture.has("[PLAN-CLEAN-03]", msgs)
}

test_pass_instance_in_other_region if {
	count(messages_for(fixture.plan([role, policy(to_region(valid, "us-east-1")), integration, to_region(plan_policy, "us-east-1"), exclusive([])]))) == 0
}

# 掃除の role の policy のすべての region の欄が揃ってほかの region を指しても、state の region と違えば落とす。
test_violation_policy_consistently_in_other_region if {
	other := to_region(valid, "us-east-1")
	msgs := messages_for(input_with(other))
	not fixture.has(region_message, msgs)
	regional := {[a, r] |
		some s in other
		s.Effect == "Allow"
		some a in p.actions(s)
		some r in p.resources(s)
		contains(r, "us-east-1")
	}
	count(regional) > 0
	every x in regional {
		fixture.has(resource_message(x[0], x[1]), msgs)
	}
}

test_violation_role_missing if {
	missing_message(role.address) in messages_for(fixture.plan([policy(valid), integration]))
}

test_violation_policy_missing if {
	missing_message(policy_address) in messages_for(fixture.plan([role, integration]))
}

test_violation_role_name_unknown if {
	every after in [object.remove(role_after, ["name"]), object.union(role_after, {"name": 1})] {
		fixture.has(sprintf("[PLAN-CLEAN-00] %s の name が plan で文字列に決まっていません", [role.address]), messages_for(fixture.plan([role_with(after), policy(valid), integration])))
	}
}

test_violation_role_arn_unknown if {
	fixture.has(sprintf("[PLAN-CLEAN-00] %s の arn が plan で決まっていません", [role.address]), messages_for(fixture.plan([role_with(object.remove(role_after, ["arn"])), policy(valid), integration])))
}

test_violation_role_arn_malformed if {
	every arn in ["tabp-sandbox-ci-cleanup", "arn:aws:iam::1111:role/tabp-sandbox-ci-cleanup", "arn:aws:s3:::tabp-sandbox-ci-cleanup"] {
		fixture.has(sprintf("[PLAN-CLEAN-00] %s の arn が IAM の role の ARN の形ではありません", [role.address]), messages_for(fixture.plan([role_with(object.union(role_after, {"arn": arn})), policy(valid), integration])))
	}
}

test_violation_policy_document_empty if {
	sprintf("[PLAN-CLEAN-00] %s の文書が読めないか、文を持ちません", [policy_address]) in messages_for(fixture.plan([role, policy([]), integration]))
}

test_violation_policy_document_unparsable if {
	broken := change(policy_address, "aws_iam_role_policy", {"name": "cleanup", "policy": "{\"Statement\": ["})
	sprintf("[PLAN-CLEAN-00] %s の文書が読めないか、文を持ちません", [policy_address]) in messages_for(fixture.plan([role, broken, integration]))
}

# --- 01 ---

resident_message(kind) := sprintf("[PLAN-CLEAN-01] %s: 掃除の role が、常駐の %s を守る Deny（", [policy_address, kind])

# 欠けた Deny の種類だけを名指す。
only_resident_missing(msgs, kind) if {
	fixture.has(resident_message(kind), msgs)
	every other in {"S3", "IAM", "alias", "key"} - {kind} {
		not fixture.has(resident_message(other), msgs)
	}
}

test_violation_resident_deny_missing if {
	every c in [["DenyResidentBuckets", "S3"], ["DenyResidentIam", "IAM"], ["DenyResidentKeyChange", "key"], ["DenyResidentAliasChange", "alias"]] {
		only_resident_missing(messages_for(input_with(without(valid, c[0]))), c[1])
	}
}

# Deny の Action を1つ落とせば、その種類の Deny が無いと読む。
test_violation_resident_deny_action_dropped if {
	every c in [
		["DenyResidentKeyChange", object.union(d1, {"Action": [a | some a in d1.Action; a != "kms:ScheduleKeyDeletion"]}), "key"],
		["DenyResidentAliasChange", object.union(d2, {"Action": [a | some a in d2.Action; a != "kms:UpdateAlias"]}), "alias"],
	] {
		only_resident_missing(messages_for(input_with(replaced(valid, c[0], c[1]))), c[2])
	}
}

test_violation_resident_deny_weakened if {
	every c in [
		["DenyResidentBuckets", object.union(s3_denial, {"Resource": ["arn:aws:s3:::tabp-*"]}), "S3"],
		["DenyResidentBuckets", object.union(s3_denial, {"Condition": {"Bool": {"aws:SecureTransport": "false"}}}), "S3"],
		["DenyResidentIam", object.union(iam_denial, {"Action": "iam:*"}), "IAM"],
		["DenyResidentKeyChange", conditioned(d1, {"ForAllValues:StringLike": {"kms:ResourceAliases": "alias/tabp-*"}}), "key"],
		["DenyResidentKeyChange", conditioned(d1, {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-sandbox-tfstate"}}), "key"],
		["DenyResidentKeyChange", object.remove(d1, ["Condition"]), "key"],
		["DenyResidentAliasChange", object.union(d2, {"Resource": "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-*"}), "alias"],
	] {
		only_resident_missing(messages_for(input_with(replaced(valid, c[0], c[1]))), c[2])
	}
}

# Deny の形が同じでも、検証の role の文と違えば落とす。
test_violation_deny_differs_from_integration if {
	x := object.union(s3_denial, {"Sid": "DenyResidentBucketsForCleanup"})
	msgs := messages_for(input_with(replaced(valid, "DenyResidentBuckets", x)))
	fixture.has(sprintf("[PLAN-CLEAN-01] %s: 掃除の role の Deny %s が、検証の role の Deny のどれとも同じ文ではありません", [policy_address, json.marshal(x)]), msgs)
	not fixture.has(sprintf("[PLAN-CLEAN-01] %s: 掃除の role が、常駐の", [policy_address]), msgs)
}

test_violation_integration_denials_absent if {
	msgs := messages_for(fixture.plan([role, policy(valid)]))
	fixture.has(sprintf("[PLAN-CLEAN-01] %s: 掃除の role の Deny", [policy_address]), msgs)
}

# --- 02 ---

test_violation_action_outside_list if {
	every a in ["kms:CreateKey", "kms:PutKeyPolicy", "kms:TagResource", "kms:UntagResource", "kms:CreateAlias", "kms:UpdateAlias", "s3:CreateBucket", "s3:PutObject", "s3:BypassGovernanceRetention", "s3:PutObjectLegalHold", "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:PassRole", "iam:CreateRole", "s3:Delete*", "*"] {
		x := object.union(remove_roles, {"Action": a})
		fixture.has(action_message(a), messages_for(input_with(replaced(valid, "RemoveReplicaRoles", x))))
	}
}

test_violation_allow_not_action if {
	x := {"Sid": "RemoveReplicaRoles", "Effect": "Allow", "NotAction": "iam:PassRole", "Resource": "arn:aws:iam::111111111111:role/itsb*-sandbox-ci-*"}
	sprintf("[PLAN-CLEAN-02] %s: 掃除の role の Allow が NotAction を使っています。許す範囲を一覧と Resource の形で読めません", [policy_address]) in messages_for(input_with(replaced(valid, "RemoveReplicaRoles", x)))
}

test_violation_allow_not_resource if {
	x := {"Sid": "RemoveReplicaRoles", "Effect": "Allow", "Action": "iam:DeleteRole", "NotResource": "arn:aws:iam::111111111111:role/tabp-*"}
	sprintf("[PLAN-CLEAN-02] %s: 掃除の role の Allow が NotResource を使っています。許す範囲を一覧と Resource の形で読めません", [policy_address]) in messages_for(input_with(replaced(valid, "RemoveReplicaRoles", x)))
}

# --- 03 ---

test_violation_resource_outside_form if {
	every c in [
		["RemoveReplicaBuckets", remove_buckets, "arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"],
		["RemoveReplicaBuckets", remove_buckets, "*"],
		["RemoveReplicaBuckets", remove_buckets, "arn:aws:s3:::itsb*-sandbox-tfstate-222222222222-ap-northeast-1-an"],
		["RemoveReplicaBuckets", remove_buckets, "arn:aws:s3:::itsb*-sandbox-tfstate-111111111111-ap-northeast-1-an/*"],
		["RemoveReplicaObjects", remove_objects, "arn:aws:s3:::itsb*-sandbox-tfstate-111111111111-ap-northeast-1-an"],
		["RemoveReplicaObjects", remove_objects, "arn:aws:s3:::*/*"],
		["RemoveReplicaRoles", remove_roles, "arn:aws:iam::111111111111:role/*"],
		["RemoveReplicaRoles", remove_roles, "arn:aws:iam::111111111111:role/itsb*-log-archive-ci-*"],
		["ReadKeys", read_keys, "arn:aws:kms:*:111111111111:key/*"],
		["ReadKeys", read_keys, "*"],
		["DeleteReplicaAliases", delete_alias, "arn:aws:kms:ap-northeast-1:111111111111:alias/*"],
		["DeleteReplicaAliases", delete_alias, "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-sandbox-tfstate"],
		["DeleteReplicaAliases", delete_alias, "arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfplan"],
		["ReadAccountIdsParameter", read_parameter, "arn:aws:ssm:ap-northeast-1:123456789012:parameter/*"],
		["ReadKeys", read_keys, "arn:aws:kms:us-east-1:111111111111:key/*"],
		["ScheduleReplicaKeyDeletion", schedule, "arn:aws:kms:us-east-1:111111111111:key/*"],
		["DeleteReplicaAliasesOfKeys", delete_alias_of_keys, "arn:aws:kms:us-east-1:111111111111:key/*"],
		["DeleteReplicaAliases", delete_alias, "arn:aws:kms:us-east-1:111111111111:alias/itsb*-sandbox-tfstate"],
		["DeleteReplicaAliases", delete_alias, "arn:aws:kms:*:111111111111:alias/itsb*-sandbox-tfstate"],
		["ReadAccountIdsParameter", read_parameter, "arn:aws:ssm:ap-northeast-1:999999999999:parameter/tabp/organization-baseline/account-ids"],
		["ReadAccountIdsParameter", read_parameter, "arn:aws:ssm:ap-northeast-1:111111111111:parameter/tabp/organization-baseline/account-ids"],
		["ReadAccountIdsParameter", read_parameter, "arn:aws:ssm:us-east-1:123456789012:parameter/tabp/organization-baseline/account-ids"],
	] {
		x := object.union(c[1], {"Resource": c[2]})
		msgs := messages_for(input_with(replaced(valid, c[0], x)))
		named := [a | some a in array.concat([a | is_string(c[1].Action); a := c[1].Action], [a | is_array(c[1].Action); some a in c[1].Action])]
		count(named) > 0
		every a in named {
			fixture.has(resource_message(a, c[2]), msgs)
		}
	}
}

# Resource "*" は resource type を持たない Action だけに受ける。
test_violation_wildcard_resource_for_typed_action if {
	x := {"Sid": "Unscoped0", "Effect": "Allow", "Action": ["s3:ListAllMyBuckets", "iam:GetRole"], "Resource": "*"}
	msgs := messages_for(input_with(replaced(valid, "Unscoped0", x)))
	fixture.has(resource_message("iam:GetRole", "*"), msgs)
	not fixture.has(resource_message("s3:ListAllMyBuckets", "*"), msgs)
}

# --- 04 ---

# object.union は入れ子を合わせるので、条件は外してから置き換える。
conditioned(s, c) := object.union(object.remove(s, ["Condition"]), {"Condition": c})

test_violation_key_deletion_without_tag_condition if {
	every c in [
		["ScheduleReplicaKeyDeletion", object.remove(schedule, ["Condition"]), "kms:ScheduleKeyDeletion"],
		["ScheduleReplicaKeyDeletion", conditioned(schedule, {"StringLike": {"aws:ResourceTag/tabp:run": "*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "state-backend"}}), "kms:ScheduleKeyDeletion"],
		["ScheduleReplicaKeyDeletion", conditioned(schedule, {"StringLike": {"aws:ResourceTag/tabp:run": "itsb*"}}), "kms:ScheduleKeyDeletion"],
		# usecase の tag が在ることだけを見る条件（値を見ない）と、ほかの usecase の値と、値の wildcard は受けない。
		["ScheduleReplicaKeyDeletion", conditioned(schedule, {"StringLike": {"aws:ResourceTag/tabp:run": "itsb*"}, "Null": {"aws:ResourceTag/tabp:usecase": "false"}}), "kms:ScheduleKeyDeletion"],
		["ScheduleReplicaKeyDeletion", conditioned(schedule, {"StringLike": {"aws:ResourceTag/tabp:run": "itsb*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}), "kms:ScheduleKeyDeletion"],
		["ScheduleReplicaKeyDeletion", conditioned(schedule, {"StringLike": {"aws:ResourceTag/tabp:run": "itsb*", "aws:ResourceTag/tabp:usecase": "*"}}), "kms:ScheduleKeyDeletion"],
		["ScheduleReplicaKeyDeletion", conditioned(schedule, {"StringLike": {"aws:ResourceTag/other:run": "itsb*"}, "StringEquals": {"aws:ResourceTag/other:usecase": "state-backend"}}), "kms:ScheduleKeyDeletion"],
		["DeleteReplicaAliasesOfKeys", object.remove(delete_alias_of_keys, ["Condition"]), "kms:DeleteAlias"],
		["DeleteReplicaAliasesOfKeys", conditioned(delete_alias_of_keys, {"StringEquals": {"aws:ResourceTag/tabp:usecase": "state-backend"}}), "kms:DeleteAlias"],
		# 正しい条件に operator を足した文も、条件が違う文と読む。
		["ScheduleReplicaKeyDeletion", conditioned(schedule, object.union(tag_condition, {"Null": {"aws:ResourceTag/tabp:usecase": "false"}})), "kms:ScheduleKeyDeletion"],
	] {
		fixture.has(condition_message(c[2]), messages_for(input_with(replaced(valid, c[0], c[1]))))
	}
}

# tag の key は宣言の字面で、project（role の名前の接頭辞）から組まない。
test_violation_tag_condition_keyed_by_project if {
	other := object.union(role_after, {"name": "other-sandbox-ci-cleanup", "arn": "arn:aws:iam::111111111111:role/other-sandbox-ci-cleanup"})
	other_denials := json.unmarshal(replace(json.marshal(resident_denials), "tabp-", "other-"))
	other_valid := array.concat(
		[read_buckets, remove_buckets, remove_objects, read_keys, schedule, delete_alias, delete_alias_of_keys, remove_roles, object.union(read_parameter, {"Resource": "arn:aws:ssm:ap-northeast-1:123456789012:parameter/other/organization-baseline/account-ids"})],
		array.concat(unscoped, other_denials),
	)
	other_exclusive := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.this[\"cleanup\"]"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": "other-sandbox-ci-cleanup", "policy_arns": []})
	count(messages_for(fixture.plan([role_with(other), policy(other_valid), integration_policy(other_denials), plan_policy, other_exclusive]))) == 0

	project_keyed := {"StringLike": {"aws:ResourceTag/other:run": "itsb*"}, "StringEquals": {"aws:ResourceTag/other:usecase": "state-backend"}}
	msgs := messages_for(fixture.plan([role_with(other), policy(replaced(other_valid, "ScheduleReplicaKeyDeletion", conditioned(schedule, project_keyed))), integration_policy(other_denials), plan_policy]))
	fixture.has(condition_message("kms:ScheduleKeyDeletion"), msgs)
}

# alias の ARN への削除は名前の形で限るので、tag の条件を求めない。
test_pass_alias_deletion_without_tag_condition if {
	msgs := messages_for(input_with(valid))
	not "Condition" in object.keys(delete_alias)
	not fixture.has("[PLAN-CLEAN-04]", msgs)
}

# --- 05 ---

test_violation_trust_other_environment if {
	every environment in ["sandbox-integration", "sandbox-cleanup-x", "sandbox"] {
		r := role_with(object.union(role_after, {"assume_role_policy": trust(environment)}))
		sprintf("[PLAN-CLEAN-05] %s の信頼条件の sub が、environment sandbox-cleanup を名指していません", [role.address]) in messages_for(fixture.plan([r, policy(valid), integration]))
	}
}

trust_with(eq) := json.marshal({"Statement": [{
	"Effect": "Allow",
	"Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},
	"Action": "sts:AssumeRoleWithWebIdentity",
	"Condition": eq,
}]})

trust_message := sprintf("[PLAN-CLEAN-05] %s の信頼条件の sub が、environment sandbox-cleanup を名指していません", [role.address])

test_violation_trust_sub_not_single_literal if {
	sub_key := "token.actions.githubusercontent.com:sub"
	ok_sub := "repo:o@1/r@2:environment:sandbox-cleanup"
	every cond in [
		{"StringLike": {sub_key: ok_sub}},
		{"StringEquals": {sub_key: [ok_sub]}},
		{"StringEquals": {sub_key: "repo:*:environment:sandbox-cleanup"}},
		{"StringEquals": {sub_key: "repo:o@1/r@2:environment:sandbox-clean?p"}},
		{"StringEquals": {sub_key: "environment:sandbox-cleanup"}},
	] {
		r := role_with(object.union(role_after, {"assume_role_policy": trust_with(cond)}))
		trust_message in messages_for(fixture.plan([r, policy(valid), integration]))
	}
}

test_violation_trust_one_of_two_statements if {
	good := json.unmarshal(trust("sandbox-cleanup")).Statement[0]
	bad := json.unmarshal(trust("sandbox-integration")).Statement[0]
	r := role_with(object.union(role_after, {"assume_role_policy": json.marshal({"Statement": [good, bad]})}))
	trust_message in messages_for(fixture.plan([r, policy(valid), integration]))
}

test_violation_trust_unreadable if {
	every after in [object.remove(role_after, ["assume_role_policy"]), object.union(role_after, {"assume_role_policy": "{"})] {
		sprintf("[PLAN-CLEAN-05] %s の信頼条件が読めないか、文を持ちません", [role.address]) in messages_for(fixture.plan([role_with(after), policy(valid), integration]))
	}
}

# --- partition ---

in_partition(x, partition) := json.unmarshal(replace(json.marshal(x), "arn:aws:", sprintf("arn:%s:", [partition])))

test_pass_other_partition if {
	every partition in ["aws-cn", "aws-us-gov"] {
		r := role_with(in_partition(role_after, partition))
		count(messages_for(fixture.plan([r, policy(in_partition(valid, partition)), integration_policy(in_partition(array.concat(resident_denials, [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]), partition)), in_partition(plan_policy, partition), exclusive([])]))) == 0
	}
}

# partition は role の ARN のものに限り、ほかの partition の Resource は形の外。
test_violation_partition_differs_from_role if {
	r := role_with(in_partition(role_after, "aws-cn"))
	msgs := messages_for(fixture.plan([r, policy(valid), integration, in_partition(plan_policy, "aws-cn")]))
	fixture.has(resident_message("S3"), msgs)
	fixture.has(resource_message("s3:DeleteBucket", replica_buckets[0]), msgs)
}

# --- 07 ---

required_message := sprintf("[PLAN-CLEAN-07] %s: 掃除の role の文書に、決定24 の文", [policy_address])

narrowed(s, key, values) := object.union(object.remove(s, [key]), {key: values})

# 残りは 02〜04 の一覧の内に在るので、07 だけが落とす。
test_violation_required_statement_missing if {
	allow_sids := [s.Sid | some s in valid; s.Effect == "Allow"]
	count(allow_sids) == 16
	every sid in allow_sids {
		fixture.has(required_message, messages_for(input_with(without(valid, sid))))
	}
	every c in [
		["RemoveReplicaObjects", narrowed(remove_objects, "Action", ["s3:DeleteObject"])],
		["ReadReplicaBuckets", narrowed(read_buckets, "Resource", array.slice(replica_buckets, 0, 2))],
		["RemoveReplicaRoles", narrowed(remove_roles, "Action", ["iam:GetRole"])],
	] {
		msgs := messages_for(input_with(replaced(valid, c[0], c[1])))
		fixture.has(required_message, msgs)
		not fixture.has("[PLAN-CLEAN-02]", msgs)
		not fixture.has("[PLAN-CLEAN-03]", msgs)
	}
}

# 共有の parameter の文のアカウントは、渡された管理アカウントの ID で読む。
test_pass_parameter_follows_management_account if {
	other := replaced(valid, "ReadAccountIdsParameter", object.union(read_parameter, {"Resource": "arn:aws:ssm:ap-northeast-1:333333333333:parameter/tabp/organization-baseline/account-ids"}))
	count(p.deny) == 0 with input as input_with(other) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as "sandbox" with data.plan.lib.instance_management_account as "333333333333"
	fixture.has(required_message, messages_for(input_with(other)))
}

# 一覧の文がすべて在る文書は、07 を出さない（違反の側の対照）。
test_pass_required_statements_present if {
	count(messages_for(input_with(valid))) == 0
}

# --- 08 ---

extra_message := sprintf("[PLAN-CLEAN-08] %s: 掃除の role の Allow の文", [policy_address])

test_violation_statement_outside_list if {
	every x in [
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:DeleteAlias", "Resource": "arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfstate"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "s3:DeleteBucket", "Resource": replica_buckets[0]},
		{"Sid": "Extra", "Effect": "Allow", "Action": "iam:DeleteRole", "Resource": "arn:aws:iam::111111111111:role/itsb*-sandbox-ci-*"},
	] {
		msgs := messages_for(input_with(array.concat(valid, [x])))
		fixture.has(extra_message, msgs)
		not fixture.has("[PLAN-CLEAN-02]", msgs)
		not fixture.has("[PLAN-CLEAN-03]", msgs)
		not fixture.has("[PLAN-CLEAN-04]", msgs)
		not fixture.has(required_message, msgs)
	}
}

# --- 09 ---

uncleaned_message := sprintf("[PLAN-CLEAN-09] %s: 掃除の role の Allow の文", [policy_address])

test_violation_allow_on_uncleaned_usecase if {
	every x in [
		{"Sid": "Extra", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "iam:GetRole", "Resource": "arn:aws:iam::111111111111:role/itae*-sandbox-audit-cfg-replication"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:DeleteAlias", "Resource": replica_key, "Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": ["audit-evidence"]}}},
	] {
		fixture.has(uncleaned_message, messages_for(input_with(array.concat(valid, [x]))))
	}
}

# account-baseline の複製（Config）は専用の role が作り消す（決定25）。掃除の role は、その名前と tag を名指す Allow を持たない。
test_violation_allow_on_account_baseline_replica if {
	named := sprintf("[PLAN-CLEAN-09] %s: 掃除の role の Allow の文（Sid Extra）が、usecase account-baseline の複製の名前（itab*）か tag の値を名指しています", [policy_address])
	every x in [
		{"Sid": "Extra", "Effect": "Allow", "Action": "s3:DeleteBucket", "Resource": "arn:aws:s3:::itab*-sandbox-config-111111111111-ap-northeast-1-an"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "config:DeleteConfigurationRecorder", "Resource": "arn:aws:config:*:111111111111:configuration-recorder/itab*-sandbox/*"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itab*"}}},
		{"Sid": "Extra", "Effect": "Allow", "Action": "iam:DeleteServiceLinkedRole", "Resource": "arn:aws:iam::111111111111:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig", "Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": "account-baseline"}}},
	] {
		fixture.has(named, messages_for(input_with(array.concat(valid, [x]))))

		# region が決まらない入力でも黙らない。
		fixture.has(named, messages_for(fixture.plan([role, policy(array.concat(valid, [x])), integration])))
	}
}

# 文の一覧を組めない入力（plan の role の policy が無く、region が決まらない）でも、09 は黙らない。
test_violation_allow_on_uncleaned_usecase_without_region if {
	x := {"Sid": "Extra", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an"}
	msgs := messages_for(fixture.plan([role, policy(array.concat(valid, [x])), integration]))
	fixture.has(uncleaned_message, msgs)
	not fixture.has(extra_message, msgs)
}

test_violation_uncleaned_tag_condition_for_key_deletion if {
	c := {"StringLike": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}
	msgs := messages_for(input_with(replaced(valid, "ScheduleReplicaKeyDeletion", object.union(schedule, {"Condition": c}))))
	fixture.has(condition_message("kms:ScheduleKeyDeletion"), msgs)
}

# 両方から消すと、01 の部分集合の検査は通る。
test_violation_new_resident_denials_absent_in_both_roles if {
	every c in [["DenyResidentLogs", "Logs"], ["DenyResidentAlarms", "alarm"], ["DenyResidentTrails", "trail"], ["DenyResidentRepositories", "ECR"]] {
		kept := [s | some s in resident_denials; s.Sid != c[0]]
		both := fixture.plan([role, policy(without(valid, c[0])), integration_policy(array.concat(kept, [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}])), plan_policy])
		msgs := messages_for(both)
		fixture.has(resident_message(c[1]), msgs)
	}
}

test_violation_new_resident_denials_weakened if {
	every x in [
		object.union(logs_denial, {"Resource": ["arn:aws:logs:*:111111111111:log-group:tabp-*", "arn:aws:logs:*:111111111111:delivery-source:tabp-*"]}),
		object.union(logs_denial, {"Resource": ["arn:aws:logs:ap-northeast-1:111111111111:log-group:tabp-*", "arn:aws:logs:ap-northeast-1:111111111111:delivery-source:tabp-*", "arn:aws:logs:ap-northeast-1:111111111111:delivery-destination:tabp-*"]}),
		object.union(logs_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}),
		object.union(logs_denial, {"Action": ["logs:DeleteLogGroup"]}),
	] {
		fixture.has(resident_message("Logs"), messages_for(input_with(replaced(valid, "DenyResidentLogs", x))))
	}
}

# --- 10 ---

managed_message := sprintf("[PLAN-CLEAN-10] %saws_iam_role_policy_attachment.x が、掃除の role（%s）に managed policy", [prefix, cleanup_name])

exclusive_message := sprintf("[PLAN-CLEAN-10] 掃除の role（%s）の aws_iam_role_policy_attachments_exclusive が1つではないか", [cleanup_name])

with_extra(extra) := fixture.plan(array.concat([role, policy(valid), integration, plan_policy], extra))

# 08・09 は inline policy の文だけを読むので、managed policy の付与は 10 だけが落とす。
test_violation_managed_policy_attached_to_cleanup_role if {
	every after in [
		{"role": cleanup_name, "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"},
		{"role": cleanup_name, "policy_arn": "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-audit-evidence"},
		{"role": cleanup_name},
	] {
		x := change(concat("", [prefix, "aws_iam_role_policy_attachment.x"]), "aws_iam_role_policy_attachment", after)
		msgs := messages_for(with_extra([exclusive([]), x]))
		fixture.has(managed_message, msgs)
		count(msgs) == 1
	}
}

# 排他の付与が無い・2つ在る・空でない・plan で決まらない。
test_violation_cleanup_exclusive_not_empty if {
	address := concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.this[\"cleanup\"]"])
	every extra in [
		[],
		[exclusive([]), change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.second"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": cleanup_name, "policy_arns": []})],
		[exclusive(["arn:aws:iam::aws:policy/AdministratorAccess"])],
		[change(address, "aws_iam_role_policy_attachments_exclusive", {"role_name": cleanup_name})],
		[change(address, "aws_iam_role_policy_attachments_exclusive", {"policy_arns": []})],
	] {
		msgs := messages_for(with_extra(extra))
		fixture.has(exclusive_message, msgs)
		count(msgs) == 1
	}
}

# ほかの role への付与と、ほかの role の排他の付与は、掃除の role の 10 を出さない。
test_pass_other_roles_attachments if {
	x := change(concat("", [prefix, "aws_iam_role_policy_attachment.x"]), "aws_iam_role_policy_attachment", {"role": "tabp-sandbox-ci-apply", "policy_arn": "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-apply-workload"})
	y := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.this[\"apply\"]"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": "tabp-sandbox-ci-apply", "policy_arns": ["arn:aws:iam::111111111111:policy/tabp-sandbox-ci-apply-workload"]})
	count(messages_for(with_extra([exclusive([]), x, y]))) == 0
}

# role の名前は大文字と小文字を区別しない。
test_violation_cleanup_role_name_in_other_case if {
	upper_name := upper(cleanup_name)
	x := change(concat("", [prefix, "aws_iam_role_policy_attachment.x"]), "aws_iam_role_policy_attachment", {"role": upper_name, "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"})
	fixture.has(managed_message, messages_for(with_extra([exclusive([]), x])))

	second := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.second"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": upper_name, "policy_arns": ["arn:aws:iam::aws:policy/AdministratorAccess"]})
	fixture.has(exclusive_message, messages_for(with_extra([exclusive([]), second])))
}

# aws_iam_policy_attachment の roles で掃除の role に付けるものも、10 が落とす。
test_violation_policy_attachment_roles_name_cleanup_role if {
	every roles in [[cleanup_name], ["tabp-sandbox-ci-apply", upper(cleanup_name)], cleanup_name] {
		x := change(concat("", [prefix, "aws_iam_policy_attachment.x"]), "aws_iam_policy_attachment", {"name": "x", "roles": roles, "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"})
		msgs := messages_for(with_extra([exclusive([]), x]))
		fixture.has(sprintf("[PLAN-CLEAN-10] %saws_iam_policy_attachment.x が、roles で掃除の role（", [prefix]), msgs)
		count(msgs) == 1
	}
	y := change(concat("", [prefix, "aws_iam_policy_attachment.y"]), "aws_iam_policy_attachment", {"name": "y", "roles": ["tabp-sandbox-ci-apply"], "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"})
	count(messages_for(with_extra([exclusive([]), y]))) == 0
}

# 一覧の文に条件を足した文は、一覧の文と違う。鍵の文のほかは 04 が見ないので、08 だけが落とす。
test_violation_listed_statement_with_extra_condition if {
	x := object.union(read_buckets, {"Sid": "Extra", "Condition": {"Bool": {"aws:SecureTransport": "true"}}})
	msgs := messages_for(input_with(array.concat(valid, [x])))
	fixture.has(extra_message, msgs)
	count(msgs) == 1
}

# --- image-registry の複製（決定24 の image-registry の項） ---

# 検証の role の Deny も同じ文に揃えて、部分集合の検査（同じ文であること）でなく形の検査で落ちることを見る。
test_violation_ecr_deny_weakened if {
	every x in [
		object.union(object.remove(ecr_denial, ["NotAction"]), {"Action": "ecr:*"}),
		object.union(object.remove(ecr_denial, ["NotAction"]), {"Action": "*"}),
		object.union(ecr_denial, {"NotAction": []}),
		object.union(ecr_denial, {"NotAction": ["ecr:DescribeRepositories", "ecr:ListTagsForResource"]}),
		object.union(ecr_denial, {"NotAction": ["ecr:DescribeRepositories", null]}),
		object.union(ecr_denial, {"NotAction": ["ecr:DescribeRepositories", "ecr:DescribeRepositories"]}),
		object.union(ecr_denial, {"NotAction": "ecr:Describe*"}),
		object.union(ecr_denial, {"Action": "ecr:DeleteRepository"}),
		object.union(ecr_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}),
		object.union(ecr_denial, {"Resource": "arn:aws:ecr:ap-northeast-1:111111111111:repository/tabp-*"}),
		object.union(ecr_denial, {"Resource": ["arn:aws:ecr:*:111111111111:repository/tabp-*", "arn:aws:ecr:*:111111111111:repository/other-*"]}),
		object.union(ecr_denial, {"NotResource": "arn:aws:ecr:*:111111111111:repository/itir*"}),
		object.union(object.remove(ecr_denial, ["Resource"]), {"NotResource": "arn:aws:ecr:*:111111111111:repository/itir*"}),
	] {
		kept := array.concat([s | some s in resident_denials; s.Sid != "DenyResidentRepositories"], [x])
		both := fixture.plan([role, policy(replaced(valid, "DenyResidentRepositories", x)), integration_policy(array.concat(kept, [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}])), plan_policy, exclusive([])])
		fixture.has(resident_message("ECR"), messages_for(both))
	}
}

# 2つの role の Deny を同じ表記に揃えて、1要素の配列と大文字小文字の違いを受けることを見る。
test_pass_ecr_deny_case_and_array if {
	every spared in [["ecr:DescribeRepositories"], "ECR:describeREPOSITORIES", ["ECR:DESCRIBEREPOSITORIES"]] {
		x := object.union(ecr_denial, {"NotAction": spared})
		kept := array.concat([s | some s in resident_denials; s.Sid != "DenyResidentRepositories"], [x])
		both := fixture.plan([role, policy(replaced(valid, "DenyResidentRepositories", x)), integration_policy(array.concat(kept, [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}])), plan_policy, exclusive([])])
		count(messages_for(both)) == 0
	}
}

test_violation_ecr_deny_missing_in_cleanup_only if {
	only_resident_missing(messages_for(input_with(without(valid, "DenyResidentRepositories"))), "ECR")
}

test_violation_ecr_allow_on_cleanup_role if {
	every a in ["ecr:DescribeRepositories", "ecr:ListTagsForResource", "ecr:DeleteRepository", "ecr:BatchDeleteImage"] {
		x := {"Sid": "Extra", "Effect": "Allow", "Action": a, "Resource": "arn:aws:ecr:ap-northeast-1:111111111111:repository/*"}
		fixture.has(action_message(a), messages_for(input_with(array.concat(valid, [x]))))
	}
}

test_violation_allow_on_image_registry_replica if {
	count(messages_for(input_with(valid))) == 0
	every x in [
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itir*"}}},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": "image-registry"}}},
		{"Sid": "Extra", "Effect": "Allow", "Action": "ecr:DescribeRepositories", "Resource": "arn:aws:ecr:ap-northeast-1:111111111111:repository/itir*-sandbox/*"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "iam:DeleteRole", "Resource": "arn:aws:iam::111111111111:role/itir*-sandbox-ecr-publish-*"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:DeleteAlias", "Resource": "arn:aws:kms:ap-northeast-1:111111111111:alias/itir*-sandbox-ecr"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itir*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "image-registry"}}},
	] {
		fixture.has(uncleaned_message, messages_for(input_with(array.concat(valid, [x]))))
	}
}

test_pass_image_registry_is_uncleaned if {
	"image-registry" in p.uncleaned
	p.usecase_names["image-registry"] == {}
}

# --- private-aws-access（01 の Topic と EC2 の Deny、09） ---

# 掃除は private-aws-access の複製を消さない。複製の名前の接頭辞か tag の値を名指す Allow は、usecase を名指して落ちる。
test_violation_allow_on_private_aws_access_replica if {
	every x in [
		{"Sid": "Extra", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:sns:ap-northeast-1:111111111111:itpa*-sandbox-vpce-notify"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itpa*-sandbox-vpce-logs-packets-dropped"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": "arn:aws:ec2:ap-northeast-1:111111111111:vpc/*", "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:DeleteAlias", "Resource": replica_key, "Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": ["private-aws-access"]}}},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:DeleteAlias", "Resource": replica_key, "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}}},
	] {
		msgs := messages_for(input_with(array.concat(valid, [x])))
		fixture.has(sprintf("[PLAN-CLEAN-09] %s: 掃除の role の Allow の文（Sid Extra）が、usecase private-aws-access の複製の名前（itpa*）", [policy_address]), msgs)
		not fixture.has(sprintf("[PLAN-CLEAN-09] %s: 掃除の role の Allow の文（Sid Extra）が、usecase audit-evidence の", [policy_address]), msgs)
	}
}

# EC2 の Action は、決定24 の一覧に無い（掃除の role は EC2 の複製に Allow を持たない）。
test_violation_ec2_change_action_outside_list if {
	x := {"Sid": "Extra", "Effect": "Allow", "Action": "ec2:DeleteVpc", "Resource": "arn:aws:ec2:ap-northeast-1:111111111111:vpc/*", "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}
	msgs := messages_for(input_with(array.concat(valid, [x])))
	fixture.has(action_message("ec2:DeleteVpc"), msgs)
	fixture.has(extra_message, msgs)
}

with_both(cleanup_statements, integration_denials) := fixture.plan([role, policy(cleanup_statements), integration_policy(array.concat(integration_denials, [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}])), plan_policy, exclusive([])])

differs_message := sprintf("[PLAN-CLEAN-01] %s: 掃除の role の Deny", [policy_address])

# 2つの role から揃って消しても（検証の role の文と同じ、の検査は通る）、Deny の欠けとして落ちる。
test_violation_topic_and_ec2_denials_absent_in_both_roles if {
	every c in [["DenyResidentTopics", "topic"], ["DenyForeignEc2Change", "EC2"]] {
		msgs := messages_for(with_both(without(valid, c[0]), [s | some s in resident_denials; s.Sid != c[0]]))
		fixture.has(resident_message(c[1]), msgs)
		not fixture.has(differs_message, msgs)
		every other in {"topic", "EC2", "alarm"} - {c[1]} {
			not fixture.has(resident_message(other), msgs)
		}
	}
}

# 2つの role で揃って弱めた Deny は、形の検査が落とす。
test_violation_topic_and_ec2_denials_weakened_in_both_roles if {
	every c in [
		["topic", object.union(topic_denial, {"Resource": "arn:aws:sns:ap-northeast-1:111111111111:tabp-*"})],
		["topic", object.union(topic_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}})],
		["topic", object.union(topic_denial, {"Action": "sns:Delete*"})],
		["EC2", with_condition(ec2_denial, {"Null": {"aws:ResourceTag/tabp:usecase": "true"}})],
		["EC2", with_condition(ec2_denial, {"StringNotEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}})],
		["EC2", with_condition(ec2_denial, {"StringNotEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}})],
		["EC2", with_condition(ec2_denial, {"StringNotLike": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}})],
		["EC2", with_condition(ec2_denial, {"StringNotEquals": {"aws:RequestTag/tabp:usecase": "private-aws-access"}})],
		["EC2", object.remove(ec2_denial, ["Condition"])],
		["EC2", object.union(object.remove(ec2_denial, ["Action"]), {"Action": [a | some a in ec2_denial.Action; a != "ec2:ModifyVpcEndpoint"]})],
		["EC2", object.union(object.remove(ec2_denial, ["Resource"]), {"Resource": [r | some r in ec2_denial.Resource; not endswith(r, ":security-group/*")]})],
		["EC2", object.union(object.remove(ec2_denial, ["Resource"]), {"Resource": [replace(r, ":ec2:*:", ":ec2:ap-northeast-1:") | some r in ec2_denial.Resource]})],
	] {
		weakened := replaced(resident_denials, c[1].Sid, c[1])
		msgs := messages_for(with_both(replaced(valid, c[1].Sid, c[1]), weakened))
		fixture.has(resident_message(c[0]), msgs)
		not fixture.has(differs_message, msgs)
		every other in {"topic", "EC2"} - {c[0]} {
			not fixture.has(resident_message(other), msgs)
		}
	}
}

with_condition(s, c) := object.union(object.remove(s, ["Condition"]), {"Condition": c})

# 掃除の role の Topic と EC2 の Deny は、形が同じでも、検証の role の文と違えば落ちる。
test_violation_topic_and_ec2_denials_differ_from_integration if {
	every x in [
		object.union(topic_denial, {"Sid": "DenyResidentTopicsForCleanup"}),
		object.union(ec2_denial, {"Sid": "DenyForeignEc2ChangeForCleanup"}),
		with_condition(ec2_denial, {"StringNotEquals": {"aws:ResourceTag/tabp:usecase": ["private-aws-access"]}}),
	] {
		sid := [topic_denial.Sid, ec2_denial.Sid][to_number(startswith(x.Sid, "DenyForeign"))]
		msgs := messages_for(input_with(replaced(valid, sid, x)))
		fixture.has(sprintf("[PLAN-CLEAN-01] %s: 掃除の role の Deny %s が、検証の role の Deny のどれとも同じ文ではありません", [policy_address, json.marshal(x)]), msgs)
		not fixture.has(sprintf("[PLAN-CLEAN-01] %s: 掃除の role が、常駐の", [policy_address]), msgs)
	}
}

# EC2 の Deny の tag の key は宣言から読む。
test_violation_ec2_denial_follows_declared_tag_key if {
	renamed := object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": {"run": "other:run", "usecase": "other:usecase"}})
	fixture.has(resident_message("EC2"), messages_with_decl(input_with(valid), renamed))
	fixture.has(resident_message("EC2"), messages_with_decl(input_with(valid), object.remove(decl, ["replica_tags"])))

	# 変えた key に合わせた Deny（2つの role に同じ文）は受ける。
	x := with_condition(ec2_denial, {"StringNotEquals": {"aws:ResourceTag/other:usecase": "private-aws-access"}})
	matched := messages_with_decl(with_both(replaced(valid, ec2_denial.Sid, x), replaced(resident_denials, ec2_denial.Sid, x)), renamed)
	not fixture.has(resident_message("EC2"), matched)
	not fixture.has(differs_message, matched)
}

with_actions(s, a) := object.union(object.remove(s, ["Action"]), {"Action": a})

with_resources(s, r) := object.union(object.remove(s, ["Resource"]), {"Resource": r})

ec2_weakened_in_both_roles(x) if {
	msgs := messages_for(with_both(replaced(valid, ec2_denial.Sid, x), replaced(resident_denials, ec2_denial.Sid, x)))
	fixture.has(resident_message("EC2"), msgs)
	not fixture.has(differs_message, msgs)
	not fixture.has(resident_message("topic"), msgs)
}

# Resource の並びは見ない（集合で比べる）。2つの role に同じ並びを置く。
test_pass_ec2_denial_resources_reordered_in_both_roles if {
	x := with_resources(ec2_denial, array.reverse(ec2_denial.Resource))
	x.Resource != ec2_denial.Resource
	count(messages_for(with_both(replaced(valid, ec2_denial.Sid, x), replaced(resident_denials, ec2_denial.Sid, x)))) == 0
}

# EC2 の Deny の 12 の Action のどれを、2つの role から揃って欠いても落ちる。
test_violation_ec2_denial_action_dropped_in_both_roles if {
	count(ec2_denial.Action) == 12
	every a in ec2_denial.Action {
		ec2_weakened_in_both_roles(with_actions(ec2_denial, [b | some b in ec2_denial.Action; b != a]))
	}
}

# 5つの型のどれを欠いても落ちる。
test_violation_ec2_denial_resource_dropped_in_both_roles if {
	count(ec2_denial.Resource) == 5
	every r in ec2_denial.Resource {
		ec2_weakened_in_both_roles(with_resources(ec2_denial, [q | some q in ec2_denial.Resource; q != r]))
	}
}

# Resource は5つの型とちょうど同じ集合。規則の型まで入ると、新しい規則（資源の tag をまだ持たない）に当たる。
test_violation_ec2_denial_resources_widened_in_both_roles if {
	every r in [
		"arn:aws:ec2:*:111111111111:security-group-rule/*",
		"arn:aws:ec2:*:111111111111:network-interface/*",
		"*",
		"arn:aws:ec2:*:222222222222:vpc/*",
	] {
		ec2_weakened_in_both_roles(with_resources(ec2_denial, array.concat(ec2_denial.Resource, [r])))
	}
}

# Action は表とちょうど同じ集合。広げた Deny は、新しい資源が資源の tag を持たないので、作成まで拒む。
test_violation_ec2_denial_actions_widened_in_both_roles if {
	every a in ["ec2:*", "*", array.concat(ec2_denial.Action, ["ec2:CreateSubnet"]), array.concat(ec2_denial.Action, ["ec2:CreateTags"])] {
		ec2_weakened_in_both_roles(with_actions(ec2_denial, a))
	}
}

reported(prefix, msgs) if fixture.has(prefix, msgs)

else := false

# 宣言の接頭辞を変えると、09 は新しい接頭辞を名指す文を落とし、古い接頭辞（itpa*）の文は 09 では落とさない。
test_violation_allow_on_private_aws_access_replica_follows_declared_prefix if {
	d := with_usecases(object.union(object.remove(decl.replica_usecases, ["private-aws-access"]), {"private-aws-access": {"prefix": "zzpa"}}))
	message := sprintf("[PLAN-CLEAN-09] %s: 掃除の role の Allow の文（Sid Extra）が、usecase private-aws-access の複製の名前（zzpa*）", [policy_address])
	every c in [["zzpa", true], ["itpa", false]] {
		every x in [
			{"Sid": "Extra", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": sprintf("arn:aws:sns:ap-northeast-1:111111111111:%s*-sandbox-vpce-notify", [c[0]])},
			{"Sid": "Extra", "Effect": "Allow", "Action": "kms:DeleteAlias", "Resource": replica_key, "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": sprintf("%s*", [c[0]])}}},
		] {
			msgs := messages_with_decl(input_with(array.concat(valid, [x])), d)
			reported(message, msgs) == c[1]
			reported("[PLAN-CLEAN-09]", msgs) == c[1]
		}
	}
}

# --- ops-notification の複製（常駐を守る Deny と、掃除が消さない usecase） ---

ops_resident := {"DenyResidentTopics": "topic", "DenyResidentSchedules": "schedule", "DenyResidentChatConfigurations": "chat"}

only_ops_resident_missing(msgs, kind) if {
	fixture.has(resident_message(kind), msgs)
	every other in {"topic", "schedule", "chat", "rule", "queue", "Logs", "alarm", "trail", "S3", "IAM", "alias", "key"} - {kind} {
		not fixture.has(resident_message(other), msgs)
	}
}

test_violation_ops_resident_deny_missing if {
	every sid, kind in ops_resident {
		only_ops_resident_missing(messages_for(input_with(without(valid, sid))), kind)
	}
}

test_violation_ops_resident_deny_weakened if {
	every c in [
		["DenyResidentTopics", object.union(topic_denial, {"Resource": "arn:aws:sns:ap-northeast-1:111111111111:tabp-*"}), "topic"],
		["DenyResidentTopics", object.union(topic_denial, {"Action": "sns:DeleteTopic"}), "topic"],
		["DenyResidentTopics", object.union(topic_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}), "topic"],
		["DenyResidentSchedules", object.union(schedule_denial, {"Resource": ["arn:aws:scheduler:*:111111111111:schedule-group/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/tabp-*"]}), "schedule"],
		["DenyResidentSchedules", object.union(schedule_denial, {"Resource": ["arn:aws:scheduler:*:111111111111:schedule/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/*/tabp-*"]}), "schedule"],
		["DenyResidentSchedules", object.union(schedule_denial, {"Action": "scheduler:Delete*"}), "schedule"],
		["DenyResidentChatConfigurations", object.union(chat_denial, {"Resource": "arn:aws:chatbot:*:111111111111:chat-configuration/slack-channel/tabp-sandbox-ops-chat"}), "chat"],
		["DenyResidentChatConfigurations", object.union(chat_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-west-2"}}}), "chat"],
	] {
		only_ops_resident_missing(messages_for(input_with(replaced(valid, c[0], c[1]))), c[2])
	}
}

# ops-notification の複製は掃除が消さない（決定24）。掃除の role は、その名前と tag を名指す Allow を持たない。
test_violation_allow_on_ops_notification_replica if {
	named := sprintf("[PLAN-CLEAN-09] %s: 掃除の role の Allow の文（Sid Extra）が、usecase ops-notification の複製の名前（iton*）か tag の値を名指しています", [policy_address])
	every x in [
		{"Sid": "Extra", "Effect": "Allow", "Action": "sns:DeleteTopic", "Resource": "arn:aws:sns:us-east-1:111111111111:iton*-sandbox-ops-notification-us-east-1"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "scheduler:DeleteScheduleGroup", "Resource": "arn:aws:scheduler:ap-northeast-1:111111111111:schedule-group/iton*-sandbox-ops-heartbeat"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "iam:DeleteRole", "Resource": "arn:aws:iam::111111111111:role/iton*-sandbox-ops-chat"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "chatbot:DeleteSlackChannelConfiguration", "Resource": "arn:aws:chatbot::111111111111:chat-configuration/slack-channel/iton*-sandbox-ops-chat"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "iton*"}}},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": "ops-notification"}}},
	] {
		fixture.has(named, messages_for(input_with(array.concat(valid, [x]))))

		# region が決まらない入力でも黙らない。
		fixture.has(named, messages_for(fixture.plan([role, policy(array.concat(valid, [x])), integration])))
	}
}

# 必須の usecase は、1つずつ欠けても落とす（2つ同時の欠けで代えない）。
test_violation_single_usecase_missing if {
	every u in object.keys(decl.replica_usecases) {
		# with_usecases は image-registry を補うので、宣言を直接組む。
		d := object.union(object.remove(decl, ["replica_usecases"]), {"replica_usecases": object.remove(decl.replica_usecases, [u])})
		fixture.has(usecases_message, messages_with_decl(input_with(valid), d))
	}
}

# 常駐の schedule を守る Deny は、3つの形を全部持つ（1つずつ欠かせない）。
test_violation_ops_schedule_denial_form_dropped if {
	every dropped in schedule_denial.Resource {
		x := object.union(schedule_denial, {"Resource": [r | some r in schedule_denial.Resource; r != dropped]})
		only_ops_resident_missing(messages_for(input_with(replaced(valid, "DenyResidentSchedules", x))), "schedule")
	}
}

# --- security-tooling の複製（常駐を守る Deny と、掃除が消さない usecase） ---

st_resident := {"DenyResidentEventRules": "rule", "DenyResidentQueues": "queue"}

test_violation_security_tooling_resident_deny_missing if {
	every sid, kind in st_resident {
		only_ops_resident_missing(messages_for(input_with(without(valid, sid))), kind)
	}
}

test_violation_security_tooling_resident_deny_weakened if {
	every c in [
		["DenyResidentEventRules", object.union(events_denial, {"Resource": "arn:aws:events:ap-northeast-1:111111111111:rule/tabp-*"}), "rule"],
		["DenyResidentEventRules", object.union(events_denial, {"Resource": "arn:aws:events:*:111111111111:rule/tabp-security-sec-guardduty"}), "rule"],
		["DenyResidentEventRules", object.union(events_denial, {"Action": ["events:DeleteRule", "events:PutRule"]}), "rule"],
		["DenyResidentEventRules", object.union(events_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}), "rule"],
		["DenyResidentQueues", object.union(sqs_denial, {"Resource": "arn:aws:sqs:ap-northeast-1:111111111111:tabp-*"}), "queue"],
		["DenyResidentQueues", object.union(sqs_denial, {"Action": "sqs:DeleteQueue"}), "queue"],
		["DenyResidentQueues", object.union(sqs_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}), "queue"],
	] {
		only_ops_resident_missing(messages_for(input_with(replaced(valid, c[0], c[1]))), c[2])
	}
}

test_violation_allow_on_security_tooling_replica if {
	named := sprintf("[PLAN-CLEAN-09] %s: 掃除の role の Allow の文（Sid Extra）が、usecase security-tooling の複製の名前（itst*）か tag の値を名指しています", [policy_address])
	every x in [
		{"Sid": "Extra", "Effect": "Allow", "Action": ["events:DeleteRule", "events:RemoveTargets"], "Resource": "arn:aws:events:ap-northeast-1:111111111111:rule/itst*-security-sec-guardduty"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "sqs:DeleteQueue", "Resource": "arn:aws:sqs:ap-northeast-1:111111111111:itst*-security-sec-guardduty-dlq"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "sns:DeleteTopic", "Resource": "arn:aws:sns:ap-northeast-1:111111111111:itst*-security-ops-notification"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "cloudwatch:DeleteAlarms", "Resource": "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itst*-security-sec-guardduty-failed"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:DeleteAlias", "Resource": "arn:aws:kms:ap-northeast-1:111111111111:alias/itst*-security-sec-guardduty-dlq"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itst*"}}},
		{"Sid": "Extra", "Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": replica_key, "Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}},
	] {
		fixture.has(named, messages_for(input_with(array.concat(valid, [x]))))

		# region が決まらない入力でも黙らない。
		fixture.has(named, messages_for(fixture.plan([role, policy(array.concat(valid, [x])), integration])))
	}
}

cleanup_closed_set_message(label) := sprintf("[PLAN-CLEAN-01] %s: 掃除の role で、inline policy の Deny（%s）が、決定24 の Deny の一覧のどの文とも", [policy_address, label])

# 常駐 ARN の有無だけを検査すると、同じ Deny に複製 ARN を足しても通る。両 role に同じ文を置き、両 role の一致の検査と切り分ける。
test_violation_cleanup_denial_widened_to_replica if {
	every c in [
		[events_denial, "arn:aws:events:ap-northeast-1:111111111111:rule/itst*-security-sec-guardduty"],
		[sqs_denial, "arn:aws:sqs:ap-northeast-1:111111111111:itst*-security-sec-guardduty-dlq"],
		[topic_denial, "arn:aws:sqs:ap-northeast-1:111111111111:itst*-security-sec-guardduty-dlq"],
	] {
		x := object.union(c[0], {"Resource": [c[0].Resource, c[1]]})
		msgs := messages_for(with_both(replaced(valid, c[0].Sid, x), replaced(resident_denials, c[0].Sid, x)))
		fixture.has(cleanup_closed_set_message(sprintf("Sid %s", [c[0].Sid])), msgs)
		not fixture.has(differs_message_exact(x), msgs)
	}
}

differs_message_exact(x) := sprintf("[PLAN-CLEAN-01] %s: 掃除の role の Deny %s が", [policy_address, json.marshal(x)])

custom_bus_denial := {"Sid": "DenyCustomBusRules", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:events:*:111111111111:rule/*/*"}

integration_with_custom_bus := integration_policy(array.concat(resident_denials, [custom_bus_denial, {"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]))

custom_bus_input(statements) := fixture.plan([role, policy(statements), integration_with_custom_bus, plan_policy, exclusive([])])

test_pass_custom_bus_denial_only_in_integration if {
	count(messages_for(custom_bus_input(valid))) == 0
}

# 検証の role にだけ置く Deny は、Sid と Resource の綴りに依らず、掃除の role に置けない。両 role に同じ文を置いても落ちる。
test_violation_custom_bus_denial_copied_to_cleanup if {
	every x in [
		custom_bus_denial,
		object.union(custom_bus_denial, {"Sid": "Other"}),
		object.union(custom_bus_denial, {"Resource": "arn:aws:events:*:111111111111:rule/?*/*"}),
		object.remove(custom_bus_denial, ["Sid"]),
	] {
		msgs := messages_for(with_both(array.concat(valid, [x]), array.concat(resident_denials, [x])))
		fixture.has(sprintf("[PLAN-CLEAN-01] %s: 掃除の role で、inline policy の Deny（", [policy_address]), msgs)
	}
	fixture.has(cleanup_closed_set_message("Sid Other"), messages_for(custom_bus_input(array.concat(valid, [object.union(custom_bus_denial, {"Sid": "Other"})]))))
}

# Action の "?" は "*" の1文字に当たるが、すべての Action ではない。
test_violation_cleanup_resident_denial_action_not_all if {
	every c in [[events_denial, "rule"], [sqs_denial, "queue"]] {
		fixture.has(resident_message(c[1]), messages_for(input_with(replaced(valid, c[0].Sid, object.union(c[0], {"Action": "?"})))))
	}
}

# 検証の role にだけ置く鍵の lockout の迂回の Deny を、両 role に同じ形で置くと、掃除の role の一覧の外として落ちる。
test_violation_lockout_denial_in_cleanup if {
	x := {"Sid": "DenyLockoutSafetyBypass", "Effect": "Deny", "Action": ["kms:CreateKey", "kms:PutKeyPolicy"], "Resource": "*", "Condition": {"Bool": {"kms:BypassPolicyLockoutSafetyCheck": "true"}}}
	msgs := messages_for(with_both(array.concat(valid, [x]), array.concat(resident_denials, [x])))
	fixture.has(cleanup_closed_set_message("Sid DenyLockoutSafetyBypass"), msgs)
	not fixture.has(differs_message_exact(x), msgs)
}

test_violation_cleanup_denial_missing if {
	fixture.has(sprintf("[PLAN-CLEAN-01] %s: 掃除の role で、inline policy に、決定24 の Deny（Action [\"*\"]、NotAction []、Resource [\"arn:aws:sqs:*:111111111111:tabp-*\"]", [policy_address]), messages_for(input_with(without(valid, "DenyResidentQueues"))))
}
