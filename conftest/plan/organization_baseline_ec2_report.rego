# EC2 の account status report を始める role と、その書き込み先（organization-baseline/ADR-0102。conftest/plan/README.md の
# plan.organization_baseline_ec2_report）。
package plan.organization_baseline_ec2_report

import data.plan.lib

decl := object.get(object.get(data.policy_plan, "organization_baseline", {}), "ec2_report", {})

after(key) := c.rc.change.after if {
	some c in lib.changes
	c.rc.address == object.get(decl, key, "")
}

path_of(key) := c.path if {
	some c in lib.changes
	c.rc.address == object.get(decl, key, "")
}

body(key, attr) := json.unmarshal(after(key)[attr]) if {
	is_string(after(key)[attr])
	json.is_valid(after(key)[attr])
}

declared_module := m if {
	m := object.get(decl, "module", null)
	is_string(m)
	m != ""
}

module_in_input if {
	some c in lib.changes
	startswith(c.rc.address, declared_module)
}

deny contains msg if {
	not declared_module
	msg := "[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.module が、空でない文字列ではありません"
}

# organization-baseline は report の構成物を identity_center の有無によらず作る。usecase が入力に在るのに宣言の module の下が
# 無ければ、module の address が変わったとみなす（黙ると 02-04 が何も見ない）。
deny contains msg if {
	declared_module
	not module_in_input
	some c in lib.changes
	startswith(c.rc.address, "module.organization_baseline.")
	msg := sprintf("[PLAN-EC2R-00] %s: organization-baseline の resource が入力に在るのに、宣言の module（%s）の下の resource がありません。address が変わったなら宣言を直してください", [c.path, declared_module])
}

# 鍵の管理の Action（modules/kms の administration_actions と同じ集合。決定3）。
declared_admin_actions := object.get(decl, "key_administration_actions", null)

well_formed_admin_actions if {
	is_array(declared_admin_actions)
	every a in declared_admin_actions {
		is_string(a)
		regex.match(`^kms:[A-Za-z]+$`, a)
	}
	count({lower(a) | some a in declared_admin_actions}) == count(declared_admin_actions)
	"kms:schedulekeydeletion" in {lower(a) | some a in declared_admin_actions}
}

admin_actions := {lower(a) | some a in declared_admin_actions} if well_formed_admin_actions

deny contains msg if {
	not well_formed_admin_actions
	msg := "[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.key_administration_actions が、kms:ScheduleKeyDeletion を含み、重複と wildcard の無い kms: の Action の名前の配列ではありません"
}

deny contains msg if {
	module_in_input
	some key in ["role", "role_policy", "bucket_policy", "key_policy", "key", "bucket"]
	not after(key)
	msg := sprintf("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.%s の %v が入力にありません", [key, object.get(decl, key, null)])
}

# 05 は鍵と Bucket の ARN を plan の値で比べる。この package は ARN を与えた reference の mock の plan にだけ掛かるので、
# 決まらない ARN は入力の誤りとして落とす（黙ると 05 が何も見ない）。
deny contains msg if {
	module_in_input
	after("bucket_policy")
	some key in ["key", "bucket"]
	after(key)
	not is_string(object.get(after(key), "arn", null))
	msg := sprintf("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.%s の %v の ARN が plan で決まっていません。tests/policy-input.tftest.hcl の override_resource で与えてください", [key, decl[key]])
}

# 管理アカウントの organization_admin の permission set の role だけが引き受ける（決定4）。
trust_statements := lib.statements(body("role", "assume_role_policy"))

root_principal := trust_statements[0].Principal.AWS

account_prefix := trim_suffix(root_principal, ":root") if endswith(root_principal, ":root")

good_trust if {
	count(trust_statements) == 1
	s := trust_statements[0]
	object.keys(s) - {"Sid"} == {"Effect", "Principal", "Action", "Condition"}
	s.Effect == "Allow"
	object.keys(s.Principal) == {"AWS"}
	is_string(account_prefix)
	s.Action == "sts:AssumeRole"
	object.keys(s.Condition) == {"ArnLike"}
	object.keys(s.Condition.ArnLike) == {"aws:PrincipalArn"}
	pattern := s.Condition.ArnLike["aws:PrincipalArn"]
	is_string(pattern)
	startswith(pattern, sprintf("%s:role/aws-reserved/sso.amazonaws.com/", [account_prefix]))
	endswith(pattern, "-organization-admin_*")
	regex.match(`^[^*?]*_\*$`, pattern)
}

deny contains msg if {
	after("role")
	not good_trust
	msg := sprintf("[PLAN-EC2R-02] %s: %s の信頼が、同じアカウントの root を Principal にし aws:PrincipalArn を organization_admin の permission set の role の pattern に ArnLike で限る1つの文ではありません", [path_of("role"), decl.role])
}

# role の書き込み先、Bucket Policy が書き手の外を拒む範囲、Key Policy が S3 経由で許す範囲が同じであること（決定1・3）。
role_arn := sprintf("%s:role%s%s", [account_prefix, after("role").path, after("role").name])

role_writes := {r |
	some s in lib.statements(body("role_policy", "policy"))
	s.Effect == "Allow"
	"s3:putobject" in lib.lower_all(s.Action)
	some r in lib.as_array(s.Resource)
}

bucket_writer_statements := [s |
	some s in lib.statements(body("bucket_policy", "policy"))
	s.Effect == "Deny"
	"s3:putobject" in lib.lower_all(s.Action)
	object.get(s, ["Condition", "ArnNotEquals", "aws:PrincipalArn"], null) != null
]

bucket_writes := {r | some s in bucket_writer_statements; some r in lib.as_array(s.Resource)}

bucket_writers := {w | some s in bucket_writer_statements; some w in lib.as_array(s.Condition.ArnNotEquals["aws:PrincipalArn"])}

key_writes := {r |
	some s in lib.statements(body("key_policy", "policy"))
	s.Effect == "Allow"
	role_arn in lib.as_array(object.get(s, ["Principal", "AWS"], []))
	"kms:generatedatakey" in lib.lower_all(s.Action)
	regex.match(`^s3\.[a-z0-9-]+\.amazonaws\.com$`, object.get(s, ["Condition", "StringEquals", "kms:ViaService"], ""))
	some r in lib.as_array(object.get(s, ["Condition", "StringLike", "kms:EncryptionContext:aws:s3:arn"], []))
}

consistent if {
	count(role_writes) > 0
	role_writes == bucket_writes
	role_writes == key_writes
	bucket_writers == {role_arn}
}

deny contains msg if {
	after("role")
	after("role_policy")
	not consistent
	msg := sprintf("[PLAN-EC2R-03] %s: report の role の s3:PutObject の Resource %v・Bucket Policy が書き手（%v）の外を拒む Resource %v・Key Policy が role に S3 経由で許す object %v が、同じ空でない集合ではありません", [path_of("role_policy"), role_writes, bucket_writers, bucket_writes, key_writes])
}

# Key Policy はアカウントの root を名指さず、鍵の削除を含む管理の Action のすべてを break-glass の role に、鍵の削除だけを除く管理を別の1つの role に、
# 読み取りをさらに別の1つの role に、暗号操作を report の role に名指す4つの文を持つ（決定3）。管理の文の Action の形と
# root の不在は PLAN-KMS-02・04 が見る。
break_glass_decl := object.get(object.get(object.get(data.policy_plan, "organization_baseline", {}), "break_glass", {}), "role", "")

default break_glass_arn := ""

break_glass_arn := sprintf("%s:role%s%s", [account_prefix, c.rc.change.after.path, c.rc.change.after.name]) if {
	some c in lib.changes
	c.rc.address == break_glass_decl
}

all_key_statements := lib.statements(body("key_policy", "policy"))

# 新しいアカウントの bootstrap の段4 の実行者の文（決定3）。宣言の Sid の文だけを、同じアカウントの path の無い IAM user に
# 宣言の管理の Action のすべてを許す形で受ける。数と user は、reference が organization-baseline に渡す入力の宣言
# （bootstrap_executor_user_arn。null なら文を持たない）に縛る。plan の入力（test_plan）は module の入力の値を持たない。
bootstrap_sid := object.get(decl, "key_bootstrap_statement_sid", null)

bootstrap_statements := [s | some s in all_key_statements; is_string(bootstrap_sid); object.get(s, "Sid", null) == bootstrap_sid]

key_statements := [s | some s in all_key_statements; not s in bootstrap_statements]

good_bootstrap_statement(s) if {
	object.keys(s) == {"Sid", "Effect", "Principal", "Action", "Resource"}
	s.Effect == "Allow"
	object.keys(s.Principal) == {"AWS"}
	principals := key_principals(s)
	count(principals) == 1
	every p in principals {
		regex.match(sprintf(`^%s:user/[A-Za-z0-9+=,.@_-]+$`, [account_prefix]), p)
	}
	key_actions(s) == admin_actions
	s.Resource == "*"
	key_principals(s) == {bootstrap_user_arn}
}

bootstrap_user_arn := object.get(decl, "bootstrap_executor_user_arn", "")

# break-glass の管理の文の Sid。PLAN-SBW-12 は、この Sid の文の Principal にだけ break-glass の role を受ける。
break_glass_sid := object.get(decl, "key_break_glass_statement_sid", null)

bootstrap_count_ok if {
	bootstrap_user_arn == null
	count(bootstrap_statements) == 0
}

bootstrap_count_ok if {
	is_string(bootstrap_user_arn)
	bootstrap_user_arn != ""
	count(bootstrap_statements) == 1
}

# 削除を除く管理は apply-identity の role に、読み取りは plan の role に名指す（決定3）。role の ARN は、reference が
# organization-baseline に渡す入力の宣言（apply_identity_role_arn・plan_role_arn）と完全に一致させる。
role_named(arn, key) if {
	want := object.get(decl, key, null)
	is_string(want)
	want != ""
	arn == want
}

key_principals(s) := {a | some a in lib.as_array(object.get(s, ["Principal", "AWS"], []))}

key_actions(s) := {a | some a in lib.lower_all(object.get(s, "Action", []))}

key_read_actions := {"kms:describekey", "kms:getkeypolicy", "kms:getkeyrotationstatus", "kms:listresourcetags"}

admin_statements := [s | some s in key_statements; "kms:putkeypolicy" in key_actions(s)]

deleting_admins := [s | some s in admin_statements; "kms:schedulekeydeletion" in key_actions(s)]

other_admins := [s | some s in admin_statements; not "kms:schedulekeydeletion" in key_actions(s)]

read_statements := [s | some s in key_statements; key_actions(s) == key_read_actions]

crypto_statements := [s | some s in key_statements; "kms:generatedatakey" in key_actions(s)]

good_key_policy if {
	bootstrap_count_ok
	every s in bootstrap_statements {
		good_bootstrap_statement(s)
	}
	count(key_statements) == 4
	every s in key_statements {
		s.Effect == "Allow"
		object.keys(s.Principal) == {"AWS"}
	}
	count(deleting_admins) == 1
	count(other_admins) == 1
	count(read_statements) == 1
	count(crypto_statements) == 1
	key_actions(deleting_admins[0]) == admin_actions
	key_actions(other_admins[0]) == admin_actions - {"kms:schedulekeydeletion"}
	key_principals(deleting_admins[0]) == {break_glass_arn}
	is_string(break_glass_sid)
	object.get(deleting_admins[0], "Sid", null) == break_glass_sid
	admins := key_principals(other_admins[0])
	readers := key_principals(read_statements[0])
	count(admins) == 1
	count(readers) == 1
	count((admins | readers) & {break_glass_arn, role_arn}) == 0
	count(admins & readers) == 0
	every a in admins {
		role_named(a, "apply_identity_role_arn")
	}
	every r in readers {
		role_named(r, "plan_role_arn")
	}
	key_principals(crypto_statements[0]) == {role_arn}
}

deny contains msg if {
	after("role")
	after("key_policy")
	not good_key_policy
	msg := sprintf("[PLAN-EC2R-04] %s: %s が、宣言の管理の Action のすべてを break-glass の role（%v）だけに、そこから kms:ScheduleKeyDeletion だけを除いた管理を別の1つの role に、読み取り（%v）をさらに別の1つの role に、暗号操作を report の role に名指す4つの Allow の文（と、宣言の Sid の段4 の実行者の文）だけではないか、break-glass の文の Sid が宣言の key_break_glass_statement_sid でないか、管理と読み取りの role・段4 の実行者が宣言の ARN と一致しません", [path_of("key_policy"), decl.key_policy, break_glass_arn, sort(key_read_actions)])
}

# report の書き込みの暗号化を aws:kms と report の鍵に限る3つの Deny（決定1）。header の無い書き込みを通すため、Null で
# header が在ることを確かめてから StringNotEquals で比べる形に限る（IfExists はキーの無い要求で真になる）。鍵の ARN と
# Bucket の ARN は plan の値で比べる。
encryption_denies := {
	"s3:x-amz-server-side-encryption": "aws:kms",
	"s3:x-amz-server-side-encryption-aws-kms-key-id": after("key").arn,
}

# aws:kms を名指して鍵を名指さない書き込み（AWS 管理の鍵で暗号化される）を拒む文。
managed_key_deny if {
	some s in lib.statements(body("bucket_policy", "policy"))
	object.keys(s) - {"Sid"} == {"Effect", "Principal", "Action", "Resource", "Condition"}
	s.Effect == "Deny"
	s.Principal == "*"
	lib.lower_all(s.Action) == ["s3:putobject"]
	lib.as_array(s.Resource) == [sprintf("%s/*", [after("bucket").arn])]
	s.Condition == {"StringEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}, "Null": {"s3:x-amz-server-side-encryption-aws-kms-key-id": "true"}}
}

encryption_deny(key, value) if {
	some s in lib.statements(body("bucket_policy", "policy"))
	object.keys(s) - {"Sid"} == {"Effect", "Principal", "Action", "Resource", "Condition"}
	s.Effect == "Deny"
	s.Principal == "*"
	lib.lower_all(s.Action) == ["s3:putobject"]
	lib.as_array(s.Resource) == [sprintf("%s/*", [after("bucket").arn])]
	s.Condition == {"Null": {key: "false"}, "StringNotEquals": {key: value}}
}

deny contains msg if {
	after("bucket_policy")
	is_string(after("key").arn)
	is_string(after("bucket").arn)
	some key, value in encryption_denies
	not encryption_deny(key, value)
	msg := sprintf("[PLAN-EC2R-05] %s: %s が、Bucket の object への s3:PutObject を、header の %s が在って %s でなければ拒む（Null と StringNotEquals の）1つの Deny を持ちません", [path_of("bucket_policy"), decl.bucket_policy, key, value])
}

deny contains msg if {
	after("bucket_policy")
	is_string(after("key").arn)
	is_string(after("bucket").arn)
	not managed_key_deny
	msg := sprintf("[PLAN-EC2R-05] %s: %s が、Bucket の object への s3:PutObject を、header の s3:x-amz-server-side-encryption が aws:kms で鍵の指定が無ければ拒む（StringEquals と Null の）1つの Deny を持ちません", [path_of("bucket_policy"), decl.bucket_policy])
}
