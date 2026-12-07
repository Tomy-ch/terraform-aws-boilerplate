# deployment-identity の検証の role の権限（ADR-0602 決定13、deployment-identity/ADR-0201 決定23。conftest/plan/README.md の
# plan.deployment_identity_integration_role）。検証の role は宣言の env（sandbox）にだけ在る。plan.deployment_identity_instances が
# その env の instance を正規の接頭辞へ付け替えて評価し直すので、address は正規の instance の形のまま見る。
package plan.deployment_identity_integration_role

import data.plan.lib

di := object.get(data.policy_plan, "deployment_identity", {})

cfg := object.get(di, "integration_role", null)

# 形は plan.deployment_identity_cleanup_role の 00 が見る。
usecases := object.get(di, "replica_usecases", null)

in_module(a) if {
	is_string(a)
	startswith(a, lib.di_module)
}

well_formed if {
	is_object(cfg)
	object.keys(cfg) == {"env", "role", "policy", "boundary"}
	is_string(cfg.env)
	regex.match(`^[a-z][a-z0-9-]*$`, cfg.env)
	in_module(cfg.role)
	in_module(cfg.policy)
	in_module(cfg.boundary)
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

# 常駐の名前の接頭辞。role の名前 <project>-<env>-ci-integration の最初の - の前（project は英小文字と数字だけ）。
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

docs(a, type) := [r |
	active
	some r in lib.readable
	r.document.type == type
	r.document.attr == "policy"
	r.document.address == a
]

statements := [s | some r in docs(cfg.policy, "aws_iam_role_policy"); some s in lib.statements(r.body)]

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
	msg := "[PLAN-INTEG-00] data.policy_plan.deployment_identity.integration_role が、置く env（env）と、deployment_identity.module の下の role・policy・boundary の address だけを持つ object ではありません"
}

deny contains msg if {
	active
	some a in [cfg.role, cfg.policy, cfg.boundary]
	not after(a)
	msg := sprintf("[PLAN-INTEG-00] env %s の instance に、検証の role の宣言の %s がありません", [cfg.env, a])
}

# 宣言の env でない instance（正規の instance を含む）に検証の role が在れば、ほかの env で常駐の名前を守る文の無い role になる。
deny contains msg if {
	well_formed
	not active
	some a in [cfg.role, cfg.policy, cfg.boundary]
	after(a)
	msg := sprintf("[PLAN-INTEG-06] %s は env %s にだけ置く検証の role の構成物です。%sには置かないでください", [a, cfg.env, instance_label])
}

instance_label := "正規の instance（管理アカウントの形）" if lib.instance_env == null

else := sprintf("env %s の instance", [lib.instance_env])

# 常駐の名前の接頭辞は role の名前から組むので、名前が文字列でなければ 01-04 が何も見ずに通る。
deny contains msg if {
	active
	after(cfg.role)
	not role_name_known
	msg := sprintf("[PLAN-INTEG-00] %s の name が plan で文字列に決まっていません。常駐の名前の接頭辞を組めません", [cfg.role])
}

deny contains msg if {
	active
	after(cfg.role)
	not role_arn_known
	msg := sprintf("[PLAN-INTEG-00] %s の arn が plan で決まっていません。tests/policy-input.tftest.hcl の override_resource で与えてください", [cfg.role])
}

# partition と account は role の ARN から取るので、ARN の形でなければ 01-03 の常駐の名前を組めず、何も見ずに通る。
deny contains msg if {
	active
	role_arn_known
	not role_arn_shaped
	msg := sprintf("[PLAN-INTEG-00] %s の arn が IAM の role の ARN の形ではありません。常駐の名前の ARN を組めません", [cfg.role])
}

deny contains msg if {
	active
	after(cfg.policy)
	count(statements) == 0
	msg := sprintf("[PLAN-INTEG-00] %s の文書が読めないか、文を持ちません", [cfg.policy])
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
	msg := sprintf("[PLAN-INTEG-01] %s: 検証の role が、常駐の %s の名前（%v）へのすべての Action を、条件の無い Deny で拒んでいません", [cfg.policy, kind, required])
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
	msg := sprintf("[PLAN-INTEG-02] %s: 検証の role が、常駐の alias（alias/%s-*）の %v を、すべての region で条件の無い Deny で拒んでいません", [cfg.policy, project, alias_actions])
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
	msg := sprintf("[PLAN-INTEG-03] %s: 検証の role が、alias/%s-* を持つ鍵の %v を、すべての region の鍵について ForAnyValue:StringLike の kms:ResourceAliases だけを条件にした Deny で拒んでいません", [cfg.policy, project, key_actions])
}

# --- 04: Allow が常駐の名前に届かないこと ---

resident_kinds := {"s3": ["%s-"], "iam": ["role/%s-", "policy/%s-"], "kms": ["alias/%s-"]}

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
	msg := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が、常駐の名前（%s-）に届きます", [cfg.policy, r, project])
}

deny contains msg if {
	some s in allows
	some k in ["NotAction", "NotResource"]
	k in object.keys(s)
	msg := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow が %s を使っています。届く範囲を Resource の pattern で読めません", [cfg.policy, k])
}

# --- 05: 複製の role の boundary が全拒否で、検証の role の role の作成がその boundary に限られること ---

boundary_statements := [s | some r in docs(cfg.boundary, "aws_iam_policy"); some s in lib.statements(r.body)]

blanket_denial(s) if {
	s.Effect == "Deny"
	covers(s, "*")
	"*" in resources(s)
	unconditioned(s)
}

deny contains msg if {
	active
	after(cfg.boundary)
	not every_boundary_statement_denies_all
	msg := sprintf("[PLAN-INTEG-05] %s: 複製の role の boundary が、条件の無い Action \"*\"・Resource \"*\" の Deny だけを持つ文書ではありません", [cfg.boundary])
}

every_boundary_statement_denies_all if {
	count(boundary_statements) > 0
	every s in boundary_statements {
		blanket_denial(s)
	}
}

boundary_arn := after(cfg.boundary).arn

deny contains msg if {
	some s in allows
	covers(s, "iam:CreateRole")
	not bounded(s)
	msg := sprintf("[PLAN-INTEG-05] %s: 検証の role の iam:CreateRole の Allow が、条件 StringEquals の iam:PermissionsBoundary を boundary（%s）だけに限っていません", [cfg.policy, cfg.boundary])
}

# boundary の ARN を引数で渡すと、ARN が plan で決まらないときに呼び出しごと未定義になり、not が評価されずに通る。
bounded(s) if {
	is_string(boundary_arn)
	s.Condition == {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}
}

# --- 07・08: Allow の文が、決定23 の文の一覧とちょうど同じであること ---

# instance の region。plan に region を持つ resource が無いので、同じ instance の plan の role の policy が名指す state の鍵の ARN
# と state の Bucket の名前から取る（plan.deployment_identity_cleanup_role の 03 と同じ出どころ）。1つに決まらなければ 00。
plan_policy := object.get(di, ["plan_role", "policy"], null)

plan_statements := [s | in_module(plan_policy); some r in docs(plan_policy, "aws_iam_role_policy"); some s in lib.statements(r.body)]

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

listed_usecases := {"state-backend"}

expected_known if {
	is_string(project)
	is_string(region)
	is_string(boundary_arn)
	is_object(usecases)
	object.keys(usecases) == listed_usecases
	every _, c in usecases {
		is_string(object.get(c, "prefix", null))
	}
}

deny contains msg if {
	active
	count(statements) > 0
	not expected_known
	msg := sprintf("[PLAN-INTEG-00] %s: 検証の role の文の一覧を組めません。instance の region（同じ instance の plan の role の policy の state の鍵と Bucket の ARN から1つに決める）、boundary の ARN、宣言の replica_usecases（usecase は %v）のどれかが決まっていません", [cfg.policy, sort([u | some u in listed_usecases])])
}

key_arn := sprintf("arn:%s:kms:%s:%s:key/*", [partition, region, account])

# 文を、Action の集合（小文字）・Resource の集合・Condition に正規化する。Sid と並びは見ない。
normalized(s) := {
	"actions": {lower(a) | some a in actions(s)},
	"resources": {r | some r in resources(s)},
	"condition": object.get(s, "Condition", {}),
}

statement(action_names, resource_names, c) := {"actions": {lower(a) | some a in action_names}, "resources": {r | some r in resource_names}, "condition": c}

# usecase に依らない文（決定23 の KMS の項と、resource type を持たない一覧の Action）。
common_expected := {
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
	statement(["iam:ListRoles"], ["*"], {}),
} if expected_known

state_backend_bucket_actions := [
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

# state-backend の複製の文（決定23 の S3・KMS の alias・IAM の項）。
usecase_expected("state-backend", prefix) := {
	statement(["s3:CreateBucket"], buckets, {"StringEquals": {"s3:x-amz-bucket-namespace": "account-regional"}}),
	statement(state_backend_bucket_actions, buckets, {}),
	statement(["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"], [sprintf("%s/*", [b]) | some b in buckets], {}),
	statement(["kms:CreateAlias", "kms:DeleteAlias"], array.concat([sprintf("arn:%s:kms:%s:%s:alias/%s*-%s-%s", [partition, region, account, prefix, cfg.env, n]) | some n in ["tfstate", "tfoutput"]], [key_arn]), {}),
	statement(["iam:CreateRole"], [role_resource], {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}),
	statement(["iam:DeleteRole", "iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"], [role_resource], {}),
} if {
	buckets := [sprintf("arn:%s:s3:::%s*-%s-%s-%s-%s-an", [partition, prefix, cfg.env, n, account, region]) | some n in ["tfstate", "tfplan", "tfapply"]]
	role_resource := sprintf("arn:%s:iam::%s:role/%s*-%s-ci-*", [partition, account, prefix, cfg.env])
}

expected := common_expected | {s | some u, c in usecases; some s in usecase_expected(u, c.prefix)}

# not の中に関数の呼び出しを直に書くと、呼び出しが未定義のときに規則ごと未定義になる。
has_expected(u, prefix) if count(usecase_expected(u, prefix)) > 0

# usecase の表（listed_usecases）に在って文の一覧（usecase_expected）を持たない usecase は、その複製の文を 07 が一覧の外と
# 読むだけで、08 が欠けを見ない。
deny contains msg if {
	expected_known
	some u, c in usecases
	not has_expected(u, c.prefix)
	msg := sprintf("[PLAN-INTEG-00] %s: usecase %s の、決定23 の文の一覧がありません。その usecase の文の欠けを見られません", [cfg.policy, u])
}

present := {normalized(s) | some s in allows}

deny contains msg if {
	expected_known
	some s in allows
	not normalized(s) in expected
	msg := sprintf("[PLAN-INTEG-07] %s: 検証の role の Allow の文（Sid %v）が、決定23 の文の一覧にありません。Action・Resource・Condition のどれかが一覧の文と違います", [cfg.policy, object.get(s, "Sid", "")])
}

# 08: 一覧に在って、文書に無い文（Action を1つ、Resource を1つ消した文も、一覧の文と違うので欠けと読む）。
deny contains msg if {
	expected_known
	some e in expected
	not e in present
	msg := sprintf("[PLAN-INTEG-08] %s: 検証の role の文書に、決定23 の文（Action %v、Resource %v）がありません", [cfg.policy, sort([a | some a in e.actions]), sort([r | some r in e.resources])])
}
