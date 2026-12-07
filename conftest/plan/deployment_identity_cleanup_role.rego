# deployment-identity の掃除の role の権限（ADR-0602 決定13、deployment-identity/ADR-0201 決定24。conftest/plan/README.md の
# plan.deployment_identity_cleanup_role）。掃除の role は宣言の env（sandbox）にだけ在る。plan.deployment_identity_instances が
# その env の instance を正規の接頭辞へ付け替えて評価し直すので、address は正規の instance の形のまま見る。管理アカウントの
# ID は、付け替える前の正規の instance から plan.deployment_identity_instances が lib.instance_management_account で渡す。
package plan.deployment_identity_cleanup_role

import data.plan.lib

di := object.get(data.policy_plan, "deployment_identity", {})

cfg := object.get(di, "cleanup_role", null)

usecases := object.get(di, "replica_usecases", null)

# usecase ごとの、複製の名前の後ろの形（決定24 の列挙）。
usecase_names := {"state-backend": {
	"bucket": `tf(state|plan|apply)`,
	"role": `ci-\*`,
	"alias": `(tfstate|tfoutput)`,
}}

in_module(a) if {
	is_string(a)
	startswith(a, lib.di_module)
}

token(v) if {
	is_string(v)
	regex.match(`^[a-z][a-z0-9-]*$`, v)
}

# 複製の tag の key（fixture の default_tags の key と同じ字面。<名前空間>:<名前>）。
tag_key(v) if {
	is_string(v)
	regex.match(`^[a-z0-9]+:[a-z]+$`, v)
}

prefix_shaped(v) if {
	is_string(v)
	regex.match(`^[a-z]{2,8}$`, v)
}

# 接頭辞は互いの前方一致にしない（同じ値も受けない）。
disjoint(u1, _, u2, _) if u1 == u2

disjoint(u1, p1, u2, p2) if {
	u1 != u2
	not startswith(p1, p2)
}

usecases_well_formed if {
	is_object(usecases)
	count(usecases) > 0
	object.keys(usecases) == object.keys(usecase_names)
	every u, c in usecases {
		token(u)
		is_object(c)
		object.keys(c) == {"prefix"}
		prefix_shaped(c.prefix)
	}
	every u1, c1 in usecases {
		every u2, c2 in usecases {
			disjoint(u1, c1.prefix, u2, c2.prefix)
		}
	}
}

well_formed if {
	is_object(cfg)
	object.keys(cfg) == {"env", "environment", "role", "policy", "run_tag", "usecase_tag"}
	token(cfg.env)
	token(cfg.environment)
	in_module(cfg.role)
	in_module(cfg.policy)
	tag_key(cfg.run_tag)
	tag_key(cfg.usecase_tag)
	cfg.run_tag != cfg.usecase_tag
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

# 常駐の名前の接頭辞。role の名前 <project>-<env>-ci-cleanup の最初の - の前（project は英小文字と数字だけ）。
project := split(role_name, "-")[0] if {
	active
	is_string(role_name)
}

role_name_known if is_string(role_name)

role_arn_known if is_string(role_arn)

role_arn_shaped if regex.match(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/`, role_arn)

arn_parts := split(role_arn, ":") if role_arn_shaped

partition := arn_parts[1]

account := arn_parts[4]

# 01-04 は常駐の名前と複製の名前の形を role の名前と ARN から組むので、組めるときだけ見る（組めなければ 00）。
names_known if {
	is_string(project)
	is_string(partition)
	is_string(account)
}

# 管理アカウントの ID（共有の parameter の ARN のアカウント）。
management := lib.instance_management_account

# lib の既定は null なので、型の検査のために文字列へ通してから形を見る。
management_known if {
	is_string(management)
	regex.match(`^[0-9]{12}$`, sprintf("%s", [management]))
}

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
	not usecases_well_formed
	msg := sprintf("[PLAN-CLEAN-00] data.policy_plan.deployment_identity.replica_usecases が、複製を作る usecase（%v）ごとに接頭辞（prefix。英小文字2〜8文字で、互いの前方一致でない）だけを持つ object ではありません", [sort([u | some u, _ in usecase_names])])
}

deny contains msg if {
	not well_formed
	msg := "[PLAN-CLEAN-00] data.policy_plan.deployment_identity.cleanup_role が、置く env（env）と信頼条件の environment（environment）と、deployment_identity.module の下の role・policy の address だけを持つ object ではありません"
}

deny contains msg if {
	active
	some a in [cfg.role, cfg.policy]
	not after(a)
	msg := sprintf("[PLAN-CLEAN-00] env %s の instance に、掃除の role の宣言の %s がありません", [cfg.env, a])
}

deny contains msg if {
	active
	after(cfg.role)
	not role_name_known
	msg := sprintf("[PLAN-CLEAN-00] %s の name が plan で文字列に決まっていません。常駐の名前の接頭辞を組めません", [cfg.role])
}

deny contains msg if {
	active
	after(cfg.role)
	not role_arn_known
	msg := sprintf("[PLAN-CLEAN-00] %s の arn が plan で決まっていません。tests/policy-input.tftest.hcl の override_resource で与えてください", [cfg.role])
}

deny contains msg if {
	active
	role_arn_known
	not role_arn_shaped
	msg := sprintf("[PLAN-CLEAN-00] %s の arn が IAM の role の ARN の形ではありません。複製と常駐の名前の ARN を組めません", [cfg.role])
}

deny contains msg if {
	active
	after(cfg.policy)
	count(statements) == 0
	msg := sprintf("[PLAN-CLEAN-00] %s の文書が読めないか、文を持ちません", [cfg.policy])
}

deny contains msg if {
	active
	after(cfg.policy)
	not management_known
	msg := sprintf("[PLAN-CLEAN-00] 管理アカウントの ID を、正規の instance（管理アカウントの形）の apply-identity の role の ARN から1つに決められません。%s の共有の parameter の ARN を確かめられません", [cfg.policy])
}

deny contains msg if {
	names_known
	count(statements) > 0
	not region_known
	msg := sprintf("[PLAN-CLEAN-00] %s: 同じ instance の plan の role の policy（%v）の、state の鍵の ARN と state の Bucket の名前（<project>-<env>-tfstate-<アカウント>-<region>-an）から instance の region を1つに決められません（%v）。複製の Bucket・鍵・alias・共有の parameter の ARN の region を確かめられません", [cfg.policy, plan_policy, sort([r | some r in state_regions])])
}

# 宣言の env でない instance（正規の instance を含む）に掃除の role が在れば、ほかの env で常駐の名前を守る文の無い role になる。
deny contains msg if {
	well_formed
	not active
	some a in [cfg.role, cfg.policy]
	after(a)
	msg := sprintf("[PLAN-CLEAN-06] %s は env %s にだけ置く掃除の role の構成物です。%sには置かないでください", [a, cfg.env, instance_label])
}

instance_label := "正規の instance（管理アカウントの形）" if lib.instance_env == null

else := sprintf("env %s の instance", [lib.instance_env])

# --- 01: 常駐の名前を守る Deny が、検証の role（決定23）と同じ文で在ること ---

s3_resident := [sprintf("arn:%s:s3:::%s-*", [partition, project]), sprintf("arn:%s:s3:::%s-*/*", [partition, project])]

iam_resident := [sprintf("arn:%s:iam::%s:role/%s-*", [partition, account, project]), sprintf("arn:%s:iam::%s:policy/%s-*", [partition, account, project])]

alias_actions := ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"]

key_actions := ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"]

resident_denied("S3") if {
	some s in denials
	unconditioned(s)
	covers(s, "*")
	has_resources(s, s3_resident)
}

resident_denied("IAM") if {
	some s in denials
	unconditioned(s)
	covers(s, "*")
	has_resources(s, iam_resident)
}

resident_denied("alias") if {
	some s in denials
	unconditioned(s)
	covers_all(s, alias_actions)
	has_resources(s, [sprintf("arn:%s:kms:*:%s:alias/%s-*", [partition, account, project])])
}

resident_denied("key") if {
	some s in denials
	covers_all(s, key_actions)
	has_resources(s, [sprintf("arn:%s:kms:*:%s:key/*", [partition, account])])
	s.Condition == {"ForAnyValue:StringLike": {"kms:ResourceAliases": sprintf("alias/%s-*", [project])}}
}

resident_shapes := {
	"S3": sprintf("常駐の Bucket とその object（%v）へのすべての Action の、条件の無い Deny", [s3_resident]),
	"IAM": sprintf("常駐の role と policy（%v）へのすべての Action の、条件の無い Deny", [iam_resident]),
	"alias": sprintf("常駐の alias（alias/%s-*）の %v の、すべての region での条件の無い Deny", [project, alias_actions]),
	"key": sprintf("alias/%s-* を持つすべての region の鍵の %v の、ForAnyValue:StringLike の kms:ResourceAliases だけを条件にした Deny", [project, key_actions]),
}

deny contains msg if {
	names_known
	some kind, shape in resident_shapes
	not resident_denied(kind)
	msg := sprintf("[PLAN-CLEAN-01] %s: 掃除の role が、常駐の %s を守る Deny（%s）を持ちません", [cfg.policy, kind, shape])
}

# 掃除の role の Deny は、同じ instance の検証の role の Deny のどれかと同じ文である（決定24 の Deny）。
integration_denials := data.plan.deployment_identity_integration_role.denials

deny contains msg if {
	names_known
	some s in denials
	not s in integration_denials
	msg := sprintf("[PLAN-CLEAN-01] %s: 掃除の role の Deny %s が、検証の role の Deny のどれとも同じ文ではありません", [cfg.policy, json.marshal(s)])
}

# --- 02: Allow の Action が決定24 の閉じた一覧に在ること ---

# Action（小文字）から、Resource に置いてよい形へ。作成、鍵の管理（削除の予約と alias の削除を除く）、IAM の付け外しと
# iam:PassRole は一覧に無い。
permitted := {
	"s3:getbuckettagging": {"bucket"},
	"s3:getbucketlocation": {"bucket"},
	"s3:getbucketobjectlockconfiguration": {"bucket"},
	"s3:listbucket": {"bucket"},
	"s3:listbucketversions": {"bucket"},
	"s3:deletebucketpolicy": {"bucket"},
	"s3:putbucketlogging": {"bucket"},
	"s3:deletebucket": {"bucket"},
	"s3:deleteobject": {"object"},
	"s3:deleteobjectversion": {"object"},
	"s3:listallmybuckets": {"any"},
	"iam:getrole": {"role"},
	"iam:deleterole": {"role"},
	"iam:listroles": {"any"},
	"kms:describekey": {"key"},
	"kms:listresourcetags": {"key"},
	"kms:schedulekeydeletion": {"key"},
	"kms:deletealias": {"alias", "key"},
	"kms:listkeys": {"any"},
	"kms:listaliases": {"any"},
	"ec2:describeregions": {"any"},
	"iam:listaccountaliases": {"any"},
	"organizations:describeorganization": {"any"},
	"ssm:getparameter": {"parameter"},
}

deny contains msg if {
	some s in allows
	some a in actions(s)
	not lower(a) in object.keys(permitted)
	msg := sprintf("[PLAN-CLEAN-02] %s: 掃除の role の Allow の Action %v が、決定24 の一覧にありません（wildcard を含む名前も受けません）", [cfg.policy, a])
}

deny contains msg if {
	some s in allows
	some k in ["NotAction", "NotResource"]
	k in object.keys(s)
	msg := sprintf("[PLAN-CLEAN-02] %s: 掃除の role の Allow が %s を使っています。許す範囲を一覧と Resource の形で読めません", [cfg.policy, k])
}

# --- 03: Allow の Resource が、Action ごとに決まった複製の名前の形に在ること ---

# instance の region。plan に region を持つ resource が無く、掃除の role の policy 自身の ARN から取ると、すべての ARN が揃って
# ほかの region を指す policy を通してしまう。同じ instance の plan の role の policy が名指す state の鍵の ARN（module の
# precondition が provider の region の ARN に限る）と、state の Bucket の名前（-<アカウント>-<region>-an。state-backend が
# 同じ region で組む）の region から取る。両方を合わせて1つでなければ決めない（00）。
plan_policy := object.get(di, ["plan_role", "policy"], null)

plan_statements := [s | in_module(plan_policy); some r in docs(plan_policy, "aws_iam_role_policy", "policy"); some s in lib.statements(r.body)]

region_pattern := `([a-z]{2}(?:-[a-z]+)+-[0-9]+)`

state_regions := {m[1] |
	names_known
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

region_known if is_string(region)

forms_known if {
	usecases_well_formed
	names_known
	region_known
	management_known
}

# region は instance の region に限るので * もほかの region も受けない。共有の parameter は管理アカウントのもの。
form_regexes := {
	"bucket": [sprintf(`^arn:%s:s3:::%s\*-%s-%s-%s-%s-an$`, [partition, c.prefix, cfg.env, usecase_names[u].bucket, account, region]) | some u, c in usecases],
	"object": [sprintf(`^arn:%s:s3:::%s\*-%s-%s-%s-%s-an/\*$`, [partition, c.prefix, cfg.env, usecase_names[u].bucket, account, region]) | some u, c in usecases],
	"role": [sprintf(`^arn:%s:iam::%s:role/%s\*-%s-%s$`, [partition, account, c.prefix, cfg.env, usecase_names[u].role]) | some u, c in usecases],
	"key": [sprintf(`^arn:%s:kms:%s:%s:key/\*$`, [partition, region, account])],
	"alias": [sprintf(`^arn:%s:kms:%s:%s:alias/%s\*-%s-%s$`, [partition, region, account, c.prefix, cfg.env, usecase_names[u].alias]) | some u, c in usecases],
	"parameter": [sprintf(`^arn:%s:ssm:%s:%s:parameter/%s/organization-baseline/account-ids$`, [partition, region, management, project])],
	"any": [`^\*$`],
} if forms_known

in_form(r, f) if {
	is_string(r)
	some pattern in form_regexes[f]
	regex.match(pattern, r)
}

deny contains msg if {
	forms_known
	some s in allows
	some a in actions(s)
	forms := permitted[lower(a)]
	some r in resources(s)
	not some_form(r, forms)
	msg := sprintf("[PLAN-CLEAN-03] %s: 掃除の role の Allow の %s の Resource %v が、決定24 の形（%v）にありません", [cfg.policy, a, r, sort([f | some f in forms])])
}

some_form(r, forms) if {
	some f in forms
	in_form(r, f)
}

# --- 04: 鍵の削除の予約と鍵の側の alias の削除が、usecase ごとの run と usecase の tag の条件に限られること ---

# tag の key は宣言（cleanup_role の run_tag・usecase_tag）の字面で、project から組まない。run の接頭辞と usecase の値は、
# 同じ usecase の対でだけ受ける。
tag_conditions := {c |
	some u, uc in usecases
	c := {
		"StringLike": {sprintf("aws:ResourceTag/%s", [cfg.run_tag]): sprintf("%s*", [uc.prefix])},
		"StringEquals": {sprintf("aws:ResourceTag/%s", [cfg.usecase_tag]): u},
	}
}

deny contains msg if {
	forms_known
	some s in allows
	some a in actions(s)
	lower(a) in {"kms:schedulekeydeletion", "kms:deletealias"}
	some r in resources(s)
	in_form(r, "key")
	not object.get(s, "Condition", null) in tag_conditions
	msg := sprintf("[PLAN-CLEAN-04] %s: 掃除の role の %s の鍵（%s）への Allow が、usecase ごとの条件（%s）のどれか1つだけに限られていません", [cfg.policy, a, r, json.marshal(sort([c | some c in tag_conditions]))])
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
	msg := sprintf("[PLAN-CLEAN-05] %s の信頼条件が読めないか、文を持ちません", [cfg.role])
}

deny contains msg if {
	some s in trust_statements
	not trusted_environment(s)
	msg := sprintf("[PLAN-CLEAN-05] %s の信頼条件の sub が、environment %s を名指していません", [cfg.role, cfg.environment])
}

# --- 07: 決定24 の文が、文書にすべて在ること ---

# 02〜04 は一覧の外を拒む。文から Action か Resource を1つ消しても、残りは一覧の内に在るので、欠けは別に見る。
key_arn := sprintf("arn:%s:kms:%s:%s:key/*", [partition, region, account])

normalized(s) := {
	"actions": {lower(a) | some a in actions(s)},
	"resources": {r | some r in resources(s)},
	"condition": object.get(s, "Condition", {}),
}

statement(action_names, resource_names, c) := {"actions": {lower(a) | some a in action_names}, "resources": {r | some r in resource_names}, "condition": c}

# 共有の account の ID の parameter の読み取りは、掃除の driver の guard がアカウントの取り違えの確かめに使う。
common_required := {
	statement(["s3:ListAllMyBuckets"], ["*"], {}),
	statement(["kms:DescribeKey", "kms:ListResourceTags"], [key_arn], {}),
	statement(["kms:ListKeys"], ["*"], {}),
	statement(["kms:ListAliases"], ["*"], {}),
	statement(["iam:ListRoles"], ["*"], {}),
	statement(["ec2:DescribeRegions"], ["*"], {}),
	statement(["iam:ListAccountAliases"], ["*"], {}),
	statement(["organizations:DescribeOrganization"], ["*"], {}),
	statement(["ssm:GetParameter"], [sprintf("arn:%s:ssm:%s:%s:parameter/%s/organization-baseline/account-ids", [partition, region, management, project])], {}),
} if forms_known

usecase_tag_condition(u, prefix) := {
	"StringLike": {sprintf("aws:ResourceTag/%s", [cfg.run_tag]): sprintf("%s*", [prefix])},
	"StringEquals": {sprintf("aws:ResourceTag/%s", [cfg.usecase_tag]): u},
}

usecase_required("state-backend", prefix) := {
	statement(["s3:GetBucketLocation", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketTagging", "s3:ListBucket", "s3:ListBucketVersions"], buckets, {}),
	statement(["s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:PutBucketLogging"], buckets, {}),
	statement(["s3:DeleteObject", "s3:DeleteObjectVersion"], [sprintf("%s/*", [b]) | some b in buckets], {}),
	statement(["kms:ScheduleKeyDeletion"], [key_arn], usecase_tag_condition("state-backend", prefix)),
	statement(["kms:DeleteAlias"], [sprintf("arn:%s:kms:%s:%s:alias/%s*-%s-%s", [partition, region, account, prefix, cfg.env, n]) | some n in ["tfstate", "tfoutput"]], {}),
	statement(["kms:DeleteAlias"], [key_arn], usecase_tag_condition("state-backend", prefix)),
	statement(["iam:DeleteRole", "iam:GetRole"], [sprintf("arn:%s:iam::%s:role/%s*-%s-ci-*", [partition, account, prefix, cfg.env])], {}),
} if {
	buckets := [sprintf("arn:%s:s3:::%s*-%s-%s-%s-%s-an", [partition, prefix, cfg.env, n, account, region]) | some n in ["tfstate", "tfplan", "tfapply"]]
}

required := common_required | {s | some u, c in usecases; some s in usecase_required(u, c.prefix)}

# not の中に関数の呼び出しを直に書くと、呼び出しが未定義のときに規則ごと未定義になる。
has_required(u, prefix) if count(usecase_required(u, prefix)) > 0

# usecase の表（usecase_names）に在って文の一覧（usecase_required）を持たない usecase は、07 が何も求めないまま通る。
deny contains msg if {
	forms_known
	some u, c in usecases
	not has_required(u, c.prefix)
	msg := sprintf("[PLAN-CLEAN-00] %s: usecase %s の、決定24 の文の一覧がありません。その usecase の文の欠けを見られません", [cfg.policy, u])
}

present := {normalized(s) | some s in allows}

deny contains msg if {
	forms_known
	some e in required
	not e in present
	msg := sprintf("[PLAN-CLEAN-07] %s: 掃除の role の文書に、決定24 の文（Action %v、Resource %v）がありません", [cfg.policy, sort([a | some a in e.actions]), sort([r | some r in e.resources])])
}
