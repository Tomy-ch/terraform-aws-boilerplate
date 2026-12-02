# security-tooling の Log Group と、CloudTrail が引き受ける role の不変条件（security-tooling/ADR-0101 決定5）。
package plan.security_tooling

import data.plan.lib

decl := object.get(data.policy_plan, "security_tooling", {})

declared_keys := ["log_group", "role", "role_policy", "key_policy"]

address(key) := decl[key] if {
	is_string(object.get(decl, key, null))
	decl[key] != ""
}

deny contains msg if {
	some key in declared_keys
	not address(key)
	msg := sprintf("[PLAN-SECTOOL-00] 宣言 security_tooling.%s が無いか、空でない文字列ではありません", [key])
}

change(key) := c.rc.change if {
	some c in lib.changes
	c.rc.address == address(key)
	is_object(c.rc.change.after)
}

after(key) := change(key).after

deny contains msg if {
	some key in declared_keys
	address(key)
	not after(key)
	msg := sprintf("[PLAN-SECTOOL-00] 宣言した %s が入力にありません", [address(key)])
}

unknown(key, attr) if lib.unknown_value(object.get(object.get(change(key), "after_unknown", {}), attr, false))

known_string(key, attr) := v if {
	v := object.get(after(key), attr, null)
	is_string(v)
	v != ""
}

log_group_arn := known_string("log_group", "arn")

role_name := known_string("role", "name")

deny contains msg if {
	after("role_policy")
	not role_policy
	msg := sprintf("[PLAN-SECTOOL-05] %s の policy が plan で決まらないか、JSON として読めません", [address("role_policy")])
}

role_policy := json.unmarshal(after("role_policy").policy) if {
	is_string(object.get(after("role_policy"), "policy", null))
	json.is_valid(after("role_policy").policy)
}

deny contains msg if {
	after("role_policy")
	not after("role_policy").role == role_name
	msg := sprintf("[PLAN-SECTOOL-05] %s が role %s に付いていないか、role の名前が plan で決まりません", [address("role_policy"), address("role")])
}

deny contains msg if {
	role_policy
	after("log_group")
	not log_group_arn
	msg := sprintf("[PLAN-SECTOOL-05] %s の arn が plan で決まらないので、%s の Resource を確かめられません", [address("log_group"), address("role_policy")])
}

deny contains msg if {
	role_policy
	count(lib.statements(role_policy)) == 0
	msg := sprintf("[PLAN-SECTOOL-05] %s が文を持ちません", [address("role_policy")])
}

write_actions := {"logs:createlogstream", "logs:putlogevents"}

# 文ごとに、Allow で、Action が書き込みの2つの部分集合で、Resource がこの Log Group の log stream だけであること。
deliver_statement(s) if {
	s.Effect == "Allow"
	count({"NotAction", "NotResource", "Condition"} & {k | some k, _ in s}) == 0
	actions := lib.lower_all(object.get(s, "Action", []))
	count(actions) > 0
	every a in actions { a in write_actions }
	lib.as_array(object.get(s, "Resource", [])) == [concat("", [log_group_arn, ":log-stream:*"])]
}

deny contains msg if {
	log_group_arn
	some s in lib.statements(role_policy)
	not deliver_statement(s)
	msg := sprintf("[PLAN-SECTOOL-05] %s の文 %v が、%s:log-stream:* への logs:CreateLogStream・logs:PutLogEvents の Allow だけではありません（NotAction・NotResource・Condition を持たない）", [address("role_policy"), object.get(s, "Sid", "(Sid なし)"), log_group_arn])
}

minimum_retention := 365

deny contains msg if {
	after("log_group")
	unknown("log_group", "retention_in_days")
	msg := sprintf("[PLAN-SECTOOL-06] %s の retention_in_days が plan で決まりません", [address("log_group")])
}

deny contains msg if {
	a := after("log_group")
	not unknown("log_group", "retention_in_days")
	not retained(object.get(a, "retention_in_days", null))
	msg := sprintf("[PLAN-SECTOOL-06] %s の retention_in_days %v が %d 日以上ではありません", [address("log_group"), object.get(a, "retention_in_days", null), minimum_retention])
}

retained(n) if {
	is_number(n)
	n >= minimum_retention
}

# 作成の plan では鍵の ARN が決まらない。決まらないことは、鍵を書いていることとして通す。
deny contains msg if {
	after("log_group")
	not unknown("log_group", "kms_key_id")
	not known_string("log_group", "kms_key_id")
	msg := sprintf("[PLAN-SECTOOL-06] %s が kms_key_id を持ちません", [address("log_group")])
}

deny contains msg if {
	a := after("log_group")
	not object.get(a, "deletion_protection_enabled", null) == true
	msg := sprintf("[PLAN-SECTOOL-06] %s の deletion_protection_enabled が true ではありません", [address("log_group")])
}
