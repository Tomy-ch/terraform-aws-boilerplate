# deployment-identity の Config の検証の role の権限（ADR-0602 決定13、deployment-identity/ADR-0201 決定25。conftest/plan/README.md の
# plan.deployment_identity_integration_config_role）。この role は宣言の env（sandbox）にだけ在る。plan.deployment_identity_instances が
# その env の instance を正規の接頭辞へ付け替えて評価し直すので、address は正規の instance の形のまま見る。
package plan.deployment_identity_integration_config_role

import data.plan.lib

di := object.get(data.policy_plan, "deployment_identity", {})

cfg := object.get(di, "integration_config_role", null)

# 形は plan.deployment_identity_cleanup_role の 00 が見る。
usecases := object.get(di, "replica_usecases", null)

# 複製の tag の key（形は plan.deployment_identity_cleanup_role の 00 が見る）。
tags := object.get(di, "replica_tags", null)

# この role が複製を作る usecase。
usecase := "account-baseline"

in_module(a) if {
	is_string(a)
	startswith(a, lib.di_module)
}

token(v) if {
	is_string(v)
	regex.match(`^[a-z][a-z0-9-]*$`, v)
}

well_formed if {
	is_object(cfg)
	object.keys(cfg) == {"env", "environment", "role", "policy"}
	token(cfg.env)
	token(cfg.environment)
	in_module(cfg.role)
	in_module(cfg.policy)
}

active if {
	well_formed
	lib.instance_env == cfg.env
}

after(a) := c.rc.change.after if {
	well_formed
	some c in lib.changes
	c.rc.address == a
}

role_name := after(cfg.role).name

role_arn := after(cfg.role).arn

# 常駐の名前の接頭辞。role の名前 <project>-<env>-ci-integration-config の最初の - の前（project は英小文字と数字だけ）。
project := split(role_name, "-")[0] if {
	active
	is_string(role_name)
}

role_name_known if is_string(role_name)

role_arn_known if is_string(role_arn)

role_arn_shaped if regex.match(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/`, role_arn)

arn_parts := split(role_arn, ":") if role_arn_known

partition := arn_parts[1]

account := arn_parts[4]

docs(a, type, attr) := [r |
	active
	some r in lib.readable
	r.document.type == type
	r.document.attr == attr
	r.document.address == a
]

statements := [s | some r in docs(cfg.policy, "aws_iam_role_policy", "policy"); some s in lib.statements(r.body)]

denials := [s | some s in statements; s.Effect == "Deny"]

allows := [s | some s in statements; s.Effect == "Allow"]

actions(s) := lib.as_array(object.get(s, "Action", []))

resources(s) := lib.as_array(object.get(s, "Resource", []))

covers(s, action) if {
	some pattern in actions(s)
	lib.iam_match(lower(pattern), lower(action))
}

covers_all(s, required) if {
	every a in required {
		covers(s, a)
	}
}

has_resources(s, required) if {
	every r in required {
		r in resources(s)
	}
}

unconditioned(s) if not "Condition" in object.keys(s)

# --- 00: 宣言と入力 ---

deny contains msg if {
	not well_formed
	msg := "[PLAN-INTCFG-00] data.policy_plan.deployment_identity.integration_config_role が、置く env（env）と信頼条件の environment（environment）と、deployment_identity.module の下の role・policy の address だけを持つ object ではありません"
}

deny contains msg if {
	active
	some a in [cfg.role, cfg.policy]
	not after(a)
	msg := sprintf("[PLAN-INTCFG-00] env %s の instance に、Config の検証の role の宣言の %s がありません", [cfg.env, a])
}

# 常駐の名前の接頭辞は role の名前から組むので、名前が文字列でなければ 01-04 が何も見ずに通る。
deny contains msg if {
	active
	after(cfg.role)
	not role_name_known
	msg := sprintf("[PLAN-INTCFG-00] %s の name が plan で文字列に決まっていません。常駐の名前の接頭辞を組めません", [cfg.role])
}

deny contains msg if {
	active
	after(cfg.role)
	not role_arn_known
	msg := sprintf("[PLAN-INTCFG-00] %s の arn が plan で決まっていません。tests/policy-input.tftest.hcl の override_resource で与えてください", [cfg.role])
}

# partition と account は role の ARN から取るので、ARN の形でなければ 01-03 の常駐の名前を組めず、何も見ずに通る。
deny contains msg if {
	active
	role_arn_known
	not role_arn_shaped
	msg := sprintf("[PLAN-INTCFG-00] %s の arn が IAM の role の ARN の形ではありません。常駐の名前の ARN を組めません", [cfg.role])
}

deny contains msg if {
	active
	after(cfg.policy)
	count(statements) == 0
	msg := sprintf("[PLAN-INTCFG-00] %s の文書が読めないか、文を持ちません", [cfg.policy])
}

# --- 01: S3 と IAM の常駐の名前への、条件の無い Action "*" の Deny ---

s3_resident := [sprintf("arn:%s:s3:::%s-*", [partition, project]), sprintf("arn:%s:s3:::%s-*/*", [partition, project])]

iam_resident := [sprintf("arn:%s:iam::%s:role/%s-*", [partition, account, project]), sprintf("arn:%s:iam::%s:policy/%s-*", [partition, account, project])]

everything_denied_on(required) if {
	some s in denials
	unconditioned(s)
	covers(s, "*")
	has_resources(s, required)
}

deny contains msg if {
	is_string(project)
	some kind, required in {"S3": s3_resident, "IAM": iam_resident}
	not everything_denied_on(required)
	msg := sprintf("[PLAN-INTCFG-01] %s: Config の検証の role が、常駐の %s の名前（%v）へのすべての Action を、条件の無い Deny で拒んでいません", [cfg.policy, kind, required])
}

# --- 02: 常駐の alias の作成・削除・付け替えの、条件の無い Deny（D2） ---

alias_actions := ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"]

alias_change_denied if {
	some s in denials
	unconditioned(s)
	covers_all(s, alias_actions)
	has_resources(s, [sprintf("arn:%s:kms:*:%s:alias/%s-*", [partition, account, project])])
}

deny contains msg if {
	is_string(project)
	not alias_change_denied
	msg := sprintf("[PLAN-INTCFG-02] %s: Config の検証の role が、常駐の alias（alias/%s-*）の %v を、すべての region で条件の無い Deny で拒んでいません", [cfg.policy, project, alias_actions])
}

# --- 03: 常駐の alias を持つ鍵の管理の、kms:ResourceAliases の条件の Deny（D1） ---

key_actions := ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"]

resident_key_change_denied if {
	some s in denials
	covers_all(s, key_actions)
	has_resources(s, [sprintf("arn:%s:kms:*:%s:key/*", [partition, account])])
	s.Condition == {"ForAnyValue:StringLike": {"kms:ResourceAliases": sprintf("alias/%s-*", [project])}}
}

deny contains msg if {
	is_string(project)
	not resident_key_change_denied
	msg := sprintf("[PLAN-INTCFG-03] %s: Config の検証の role が、alias/%s-* を持つ鍵の %v を、すべての region の鍵について ForAnyValue:StringLike の kms:ResourceAliases だけを条件にした Deny で拒んでいません", [cfg.policy, project, key_actions])
}

# --- 04: Allow が常駐の名前に届かないこと ---

# 常駐の recorder の名前は <project>-<env>（usecases/account-baseline）。
resident_kinds := {
	"s3": ["%s-"],
	"iam": ["role/%s-", "policy/%s-"],
	"kms": ["alias/%s-"],
	"config": ["configuration-recorder/%s-"],
}

# Resource の pattern の resource の部分が、常駐の名前で始まる文字列のどれかに当たりうるか。* と ? は IAM と同じく任意の文字と読む。
may_start_with(pattern, prefix) if {
	head := regex.replace(pattern, `\*.*$`, "")
	contains(pattern, "*")
	k := min([count(head), count(prefix)])
	regex.match(sprintf("^%s", [lib.iam_regex(substring(head, 0, k))]), substring(prefix, 0, k))
}

may_start_with(pattern, prefix) if {
	not contains(pattern, "*")
	count(pattern) >= count(prefix)
	regex.match(sprintf("^%s", [lib.iam_regex(substring(pattern, 0, count(prefix)))]), prefix)
}

reaches_resident(r) if {
	f := split(r, ":")
	arn_shaped(f)
	some service, forms in resident_kinds
	lib.iam_match(f[2], service)
	some form in forms
	may_start_with(concat(":", array.slice(f, 5, count(f))), sprintf(form, [project]))
}

# ARN の形でない Resource（"*" を除く）は、どこへ届くかを読めないので届くと読む。"*" は resource 型を持たない Action に
# 限られる（plan.iam_action_wildcard）。
reaches_resident(r) if {
	r != "*"
	f := split(r, ":")
	not arn_shaped(f)
}

arn_shaped(f) if {
	count(f) >= 6
	f[0] == "arn"
}

deny contains msg if {
	is_string(project)
	some s in allows
	some r in resources(s)
	reaches_resident(r)
	msg := sprintf("[PLAN-INTCFG-04] %s: Config の検証の role の Allow の Resource %s が、常駐の名前（%s-）に届きます", [cfg.policy, r, project])
}

deny contains msg if {
	some s in allows
	some k in ["NotAction", "NotResource"]
	k in object.keys(s)
	msg := sprintf("[PLAN-INTCFG-04] %s: Config の検証の role の Allow が %s を使っています。届く範囲を Resource の pattern で読めません", [cfg.policy, k])
}

# --- 05: 信頼条件の environment ---

trust_statements := [s | some r in docs(cfg.role, "aws_iam_role", "assume_role_policy"); some s in lib.statements(r.body)]

# sub は StringEquals の1つの字面（wildcard を持たない）で、不変形式の environment が宣言の environment であること。
trusted_environment(s) if {
	sub := lib.github_string_equals(s)[sprintf("%s:sub", [lib.github_issuer])]
	lib.github_single_literal(sub)
	regex.match(lib.github_sub_pattern, sub)
	endswith(sub, sprintf(":environment:%s", [cfg.environment]))
}

deny contains msg if {
	active
	after(cfg.role)
	count(trust_statements) == 0
	msg := sprintf("[PLAN-INTCFG-05] %s の信頼条件が読めないか、文を持ちません", [cfg.role])
}

deny contains msg if {
	some s in trust_statements
	not trusted_environment(s)
	msg := sprintf("[PLAN-INTCFG-05] %s の信頼条件の sub が、environment %s を名指していません", [cfg.role, cfg.environment])
}

# --- 06: 宣言の env でない instance に置かないこと ---

# 宣言の env でない instance（正規の instance を含む）にこの role が在れば、Config を常駐させるアカウントで Config を止められる role になる。
deny contains msg if {
	well_formed
	not active
	some a in [cfg.role, cfg.policy]
	after(a)
	msg := sprintf("[PLAN-INTCFG-06] %s は env %s にだけ置く Config の検証の role の構成物です。%sには置かないでください", [a, cfg.env, instance_label])
}

instance_label := "正規の instance（管理アカウントの形）" if lib.instance_env == null

else := sprintf("env %s の instance", [lib.instance_env])

# --- 07・08: Allow の文が、決定25 の文の一覧とちょうど同じであること ---

# instance の region。plan に region を持つ resource が無いので、同じ instance の plan の role の policy が名指す state の鍵の ARN
# と state の Bucket の名前から取る（plan.deployment_identity_integration_role と同じ出どころ）。1つに決まらなければ 00。
plan_policy := object.get(di, ["plan_role", "policy"], null)

plan_statements := [s | in_module(plan_policy); some r in docs(plan_policy, "aws_iam_role_policy", "policy"); some s in lib.statements(r.body)]

region_pattern := `([a-z]{2}(?:-[a-z]+)+-[0-9]+)`

state_regions := {m[1] |
	is_string(project)
	some s in plan_statements
	some r in resources(s)
	is_string(r)
	some pattern in [
		sprintf(`^arn:%s:kms:%s:%s:key/[^*?/]+$`, [partition, region_pattern, account]),
		sprintf(`^arn:%s:s3:::%s-%s-tfstate-%s-%s-an$`, [partition, project, cfg.env, account, region_pattern]),
	]
	some m in regex.find_all_string_submatch_n(pattern, r, 1)
}

region := r if {
	count(state_regions) == 1
	some r in state_regions
}

prefix := p if {
	is_object(usecases)
	p := object.get(object.get(usecases, usecase, {}), "prefix", null)
	is_string(p)
	regex.match(`^[a-z]{2,8}$`, p)
}

region_sets := object.get(data.policy_plan, "default_regions", null)

default region_list := null

# 集合は role の partition で引く。集合を持たない partition では、Terraform はリージョンごとの文と Deny を置かない。
region_list := object.get(region_sets, partition, null) if is_object(region_sets)

regional if {
	is_object(region_sets)
	partition in object.keys(region_sets)
}

regions_settled if {
	is_object(region_sets)
	not partition in object.keys(region_sets)
}

regions_settled if count(declared_regions) > 0

# 形は plan.deployment_identity_region_deny の 00 が見る。
declared_regions := {r | some r in region_list} if {
	is_array(region_list)
	count(region_list) > 0
	every r in region_list {
		is_string(r)
	}
}

# Config の Action を限る使うリージョン（repository-wide/ADR-0209 決定8）: instance の region と us-east-1 のうち、宣言の集合の
# 内のもの。集合を持つ partition は aws だけで、us-east-1 はその partition の region である。opt-in のリージョン（同 意図的に
# 捨てるもの）は、instance の region でも許さない。
used_regions := {region, "us-east-1"} & declared_regions if is_string(region)

used_region_list := sort([r | some r in used_regions])

expected_known if {
	is_string(project)
	is_string(region)
	is_string(prefix)
	regions_settled
	is_object(tags)
	is_string(object.get(tags, "run", null))
	is_string(object.get(tags, "usecase", null))
}

deny contains msg if {
	active
	count(statements) > 0
	not expected_known
	msg := sprintf("[PLAN-INTCFG-00] %s: Config の検証の role の文の一覧を組めません。instance の region（同じ instance の plan の role の policy の state の鍵と Bucket の ARN から1つに決める）、宣言の replica_usecases の %s の接頭辞、宣言の replica_tags、宣言の default_regions（role の partition の集合）のどれかが決まっていません", [cfg.policy, usecase])
}

# 文を、Action の集合（小文字）・Resource の集合・Condition に正規化する。Sid と並びは見ない。
normalized(s) := {
	"actions": {lower(a) | some a in actions(s)},
	"resources": {r | some r in resources(s)},
	"condition": object.get(s, "Condition", {}),
}

statement(action_names, resource_names, c) := {"actions": {lower(a) | some a in action_names}, "resources": {r | some r in resource_names}, "condition": c}

bucket_actions := [
	"s3:DeleteBucket",
	"s3:DeleteBucketPolicy",
	"s3:GetAccelerateConfiguration",
	"s3:GetBucketAcl",
	"s3:GetBucketCORS",
	"s3:GetBucketLogging",
	"s3:GetBucketObjectLockConfiguration",
	"s3:GetBucketOwnershipControls",
	"s3:GetBucketPolicy",
	"s3:GetBucketPublicAccessBlock",
	"s3:GetBucketRequestPayment",
	"s3:GetBucketTagging",
	"s3:GetBucketVersioning",
	"s3:GetBucketWebsite",
	"s3:GetEncryptionConfiguration",
	"s3:GetLifecycleConfiguration",
	"s3:GetReplicationConfiguration",
	"s3:ListBucket",
	"s3:ListBucketMultipartUploads",
	"s3:ListBucketVersions",
	"s3:ListTagsForResource",
	"s3:PutBucketOwnershipControls",
	"s3:PutBucketPolicy",
	"s3:PutBucketPublicAccessBlock",
	"s3:PutBucketTagging",
	"s3:PutBucketVersioning",
	"s3:PutEncryptionConfiguration",
	"s3:PutLifecycleConfiguration",
	"s3:TagResource",
]

# resource type を持たない Config の Action（Service Authorization Reference）。1つの Action を1つの文にする（決定1）。
config_wildcard_actions := [
	"config:ListConfigurationRecorders",
	"config:DescribeDeliveryChannels",
	"config:PutDeliveryChannel",
	"config:DeleteDeliveryChannel",
	"config:DescribeRetentionConfigurations",
	"config:PutRetentionConfiguration",
	"config:DeleteRetentionConfiguration",
]

recorder_actions := {
	"read": ["config:DescribeConfigurationRecorderStatus", "config:DescribeConfigurationRecorders"],
	"manage": ["config:DeleteConfigurationRecorder", "config:PutConfigurationRecorder", "config:StartConfigurationRecorder", "config:StopConfigurationRecorder"],
}

expected := {
	statement(["s3:ListAllMyBuckets"], ["*"], {}),
	statement(["kms:CreateKey"], ["*"], {
		"StringEquals": {"kms:KeySpec": "SYMMETRIC_DEFAULT", "kms:KeyUsage": "ENCRYPT_DECRYPT"},
		"StringEqualsIfExists": {"kms:KeyOrigin": "AWS_KMS"},
		"BoolIfExists": {"kms:MultiRegion": "false"},
	}),
	statement(["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"], [key_arn], {}),
	statement(["kms:DescribeKey", "kms:ListResourceTags"], [key_arn], {}),
	statement(["kms:ListKeys"], ["*"], {}),
	statement(["kms:ListAliases"], ["*"], {}),
	statement(["s3:CreateBucket"], [bucket], {"StringEquals": {"s3:x-amz-bucket-namespace": "account-regional"}}),
	statement(bucket_actions, [bucket], {}),
	statement(["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"], [sprintf("%s/*", [bucket])], {"StringEquals": {"s3:ResourceAccount": account}}),
	statement(["kms:CreateAlias", "kms:DeleteAlias"], [sprintf("arn:%s:kms:%s:%s:alias/%s-config", [partition, region, account, name]), key_arn], {}),
	statement(["iam:CreateServiceLinkedRole"], [slr], {"StringEquals": {"iam:AWSServiceName": "config.amazonaws.com"}}),
	statement(["iam:GetRole", "iam:GetServiceLinkedRoleDeletionStatus"], [slr], {}),
	# service-linked role が無いとき名前で引く GetRole は、path を持たない ARN で評価される。
	statement(["iam:GetRole"], [sprintf("arn:%s:iam::%s:role/AWSServiceRoleForConfig", [partition, account])], {}),
	statement(["iam:TagRole"], [slr], {
		"StringLike": {sprintf("aws:RequestTag/%s", [tags.run]): sprintf("%s*", [prefix])},
		"StringEquals": {sprintf("aws:RequestTag/%s", [tags.usecase]): usecase},
		"ForAllValues:StringEquals": {"aws:TagKeys": [tags.run, tags.usecase]},
		"StringLikeIfExists": {sprintf("aws:ResourceTag/%s", [tags.run]): sprintf("%s*", [prefix])},
		"StringEqualsIfExists": {sprintf("aws:ResourceTag/%s", [tags.usecase]): usecase},
	}),
	statement(["iam:DeleteServiceLinkedRole"], [slr], {
		"StringLike": {sprintf("aws:ResourceTag/%s", [tags.run]): sprintf("%s*", [prefix])},
		"StringEquals": {sprintf("aws:ResourceTag/%s", [tags.usecase]): usecase},
	}),
	statement(["iam:PassRole"], [slr], {"StringEquals": {"iam:PassedToService": "config.amazonaws.com"}}),
} | regional_allows if {
	expected_known
	key_arn := sprintf("arn:%s:kms:%s:%s:key/*", [partition, region, account])
	bucket := sprintf("arn:%s:s3:::%s-config-%s-%s-an", [partition, name, account, region])
	slr := sprintf("arn:%s:iam::%s:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig", [partition, account])
}

name := sprintf("%s*-%s", [prefix, cfg.env])

regional_allows := {s |
	regional
	recorder := sprintf("arn:%s:config:*:%s:configuration-recorder/%s/*", [partition, account, name])
	some s in ({statement(recorder_actions.read, [recorder], {}), statement(recorder_actions.manage, [recorder], {})} | {statement([a], ["*"], {}) | some a in config_wildcard_actions})
}

present := {normalized(s) | some s in allows}

deny contains msg if {
	expected_known
	some s in allows
	not normalized(s) in expected
	msg := sprintf("[PLAN-INTCFG-07] %s: Config の検証の role の Allow の文（Sid %v）が、決定25 の文の一覧にありません。Action・Resource・Condition のどれかが一覧の文と違います", [cfg.policy, object.get(s, "Sid", "")])
}

# 08: 一覧に在って、文書に無い文（Action を1つ、Resource を1つ消した文も、一覧の文と違うので欠けと読む）。
deny contains msg if {
	expected_known
	some e in expected
	not e in present
	msg := sprintf("[PLAN-INTCFG-08] %s: Config の検証の role の文書に、決定25 の文（Action %v、Resource %v）がありません", [cfg.policy, sort([a | some a in e.actions]), sort([r | some r in e.resources])])
}

# --- 12: Deny の文が、決定25 の文の一覧とちょうど同じであること ---

# 01-03・09 は要る Deny が在ることを見る。ここは、要る Deny の欠け（決定1 の鍵の締め出しの Deny を含む）と、一覧に無い Deny
# （作って消すのに要る Action を塞ぐもの）を見る。リージョンの Deny の Action は、Allow の config: の Action とちょうど同じ。
# 鍵の Allow は provider の region の key/* なので、この role の複製の alias のほかの alias を持つ鍵の変更と、provider の region の
# 外の鍵の作成を拒む文も要る。
expected_denials := {
	statement(["*"], s3_resident, {}),
	statement(["*"], iam_resident, {}),
	statement(alias_actions, [sprintf("arn:%s:kms:*:%s:alias/%s-*", [partition, account, project])], {}),
	statement(key_actions, [sprintf("arn:%s:kms:*:%s:key/*", [partition, account])], {"ForAnyValue:StringLike": {"kms:ResourceAliases": sprintf("alias/%s-*", [project])}}),
	statement(["kms:CreateKey", "kms:PutKeyPolicy"], ["*"], {"Bool": {"kms:BypassPolicyLockoutSafetyCheck": "true"}}),
	statement(key_actions, [sprintf("arn:%s:kms:*:%s:key/*", [partition, account])], {"ForAnyValue:StringNotLike": {"kms:ResourceAliases": sprintf("alias/%s-config", [name])}}),
	statement(["kms:CreateKey"], ["*"], {"StringNotEquals": {"aws:RequestedRegion": region}}),
} | regional_denials if expected_known

regional_denials := {s |
	regional
	s := statement(array.concat(array.concat(config_wildcard_actions, recorder_actions.read), recorder_actions.manage), ["*"], {"StringNotEquals": {"aws:RequestedRegion": used_region_list}})
}

deny contains msg if {
	expected_known
	some s in denials
	not normalized(s) in expected_denials
	msg := sprintf("[PLAN-INTCFG-12] %s: Config の検証の role の Deny の文（Sid %v）が、決定25 の文の一覧にありません", [cfg.policy, object.get(s, "Sid", "")])
}

deny contains msg if {
	expected_known
	some e in expected_denials
	not e in {normalized(s) | some s in denials}
	msg := sprintf("[PLAN-INTCFG-12] %s: Config の検証の role の文書に、決定25 の Deny（Action %v、Resource %v）がありません", [cfg.policy, sort([a | some a in e.actions]), sort([r | some r in e.resources])])
}

deny contains msg if {
	some s in statements
	not object.get(s, "Effect", null) in {"Allow", "Deny"}
	msg := sprintf("[PLAN-INTCFG-12] %s: Config の検証の role の文（Sid %v）の Effect が Allow でも Deny でもありません", [cfg.policy, object.get(s, "Sid", "")])
}

# --- 09: Config の Action を、使うリージョンの外で拒むこと ---

# delivery channel と retention configuration の Action は Resource "*" で、recorder の ARN は region を * にする。どちらも
# aws:RequestedRegion の Deny だけが使うリージョンに限る（repository-wide/ADR-0209 決定4・8）。
region_denied(action) if {
	some s in denials
	resources(s) == ["*"]
	object.keys(object.get(s, "Condition", {})) == {"StringNotEquals"}
	object.keys(s.Condition.StringNotEquals) == {"aws:RequestedRegion"}
	{v | some v in lib.as_array(s.Condition.StringNotEquals["aws:RequestedRegion"])} == used_regions
	covers(s, action)
}

deny contains msg if {
	expected_known
	some s in allows
	some a in actions(s)
	startswith(lower(a), "config:")
	not region_denied(a)
	msg := sprintf("[PLAN-INTCFG-09] %s: Config の検証の role の %s の Allow を、aws:RequestedRegion が使うリージョン（instance の region と us-east-1）の外のとき拒む、Resource \"*\" の Deny がありません", [cfg.policy, a])
}

# --- 11: 見た inline policy が、この role のただ1つの inline policy であること ---

inline_policies := [c.rc | some c in lib.changes; c.rc.type == "aws_iam_role_policy"]

inline_exclusives := [c.rc | some c in lib.changes; c.rc.type == "aws_iam_role_policies_exclusive"]

deny contains msg if {
	is_string(project)
	after(cfg.policy)
	not same_role(object.get(after(cfg.policy), "role", null))
	msg := sprintf("[PLAN-INTCFG-11] %s の role が、Config の検証の role（%s）ではないか、plan で決まっていません。見た文書が、この role の権限ではありません", [cfg.policy, role_name])
}

deny contains msg if {
	is_string(project)
	some p in inline_policies
	p.address != cfg.policy
	same_role(attribute(p, "role"))
	msg := sprintf("[PLAN-INTCFG-11] %s が、Config の検証の role（%s）に、宣言のほかの inline policy を付けています", [p.address, role_name])
}

inline_exclusive_matches if {
	own := [e | some e in inline_exclusives; same_role(attribute(e, "role_name"))]
	count(own) == 1
	attribute(own[0], "policy_names") == [object.get(after(cfg.policy), "name", null)]
}

deny contains msg if {
	is_string(project)
	after(cfg.role)
	after(cfg.policy)
	not inline_exclusive_matches
	msg := sprintf("[PLAN-INTCFG-11] Config の検証の role（%s）の aws_iam_role_policies_exclusive が1つではないか、その policy_names が宣言の inline policy の名前だけではありません", [role_name])
}

# --- 10: managed policy を付けないこと ---

# 文は inline policy にだけ置く（決定25）。付いた policy の文は 04・07・09 が見ない。
attachments := [c.rc | some c in lib.changes; c.rc.type == "aws_iam_role_policy_attachment"]

exclusives := [c.rc | some c in lib.changes; c.rc.type == "aws_iam_role_policy_attachments_exclusive"]

# plan で決まらない値は after に載らない。載らない値を直に引くと規則ごと未定義になって黙るので、null として読み、違反の側に倒す。
attribute(rc, k) := object.get(rc.change.after, k, null)

# IAM の role の名前は大文字と小文字を区別しない。
same_role(x) if {
	is_string(x)
	lower(x) == lower(role_name)
}

deny contains msg if {
	is_string(project)
	some a in attachments
	same_role(attribute(a, "role"))
	msg := sprintf("[PLAN-INTCFG-10] %s が、Config の検証の role（%s）に managed policy（%v）を付けています。この role の文は inline policy にだけ置きます", [a.address, role_name, attribute(a, "policy_arn")])
}

exclusive_empty if {
	own := [e | some e in exclusives; same_role(attribute(e, "role_name"))]
	count(own) == 1
	attribute(own[0], "policy_arns") == []
}

deny contains msg if {
	is_string(project)
	after(cfg.role)
	not exclusive_empty
	msg := sprintf("[PLAN-INTCFG-10] Config の検証の role（%s）の aws_iam_role_policy_attachments_exclusive が1つではないか、その policy_arns が空ではありません", [role_name])
}

deny contains msg if {
	is_string(project)
	some c in lib.changes
	c.rc.type == "aws_iam_policy_attachment"
	some r in lib.as_array(attribute(c.rc, "roles"))
	same_role(r)
	msg := sprintf("[PLAN-INTCFG-10] %s が、roles で Config の検証の role（%s）に managed policy を付けています", [c.rc.address, role_name])
}
