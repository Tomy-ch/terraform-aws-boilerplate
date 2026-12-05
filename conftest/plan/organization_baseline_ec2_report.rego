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

module_in_input if {
	some c in lib.changes
	startswith(c.rc.address, object.get(decl, "module", "\u0000"))
}

deny contains msg if {
	module_in_input
	some key in ["role", "role_policy", "bucket_policy", "key_policy"]
	not after(key)
	msg := sprintf("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.%s の %v が入力にありません", [key, object.get(decl, key, null)])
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
