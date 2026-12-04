# break-glass・root・sts:AssumeRoot の使用の metric filter と alarm が、組織の trail の Log Group に在り、その metric を見る
# こと（security-tooling/ADR-0102 決定1・2、repository-wide/ADR-0301 決定19）。宣言した Log Group の読み方は
# security_tooling.rego のものを使う。宛先は plan.metric_alarm_actions（PLAN-ALARM-01）が、値は Unit Test が見る。
package plan.security_tooling_alarms

import data.plan.lib
import data.plan.security_tooling as st

decl := object.get(object.get(data.policy_plan, "security_tooling", {}), "usage_alarms", null)

pair_keys := ["metric_filter", "metric_alarm"]

well_formed_pair(v) if {
	is_object(v)
	every k in pair_keys {
		is_string(object.get(v, k, null))
		v[k] != ""
	}
}

deny contains msg if {
	not is_object(decl)
	msg := "[PLAN-SECTOOL-07] 宣言 security_tooling.usage_alarms が無いか、オブジェクトではありません"
}

deny contains msg if {
	is_object(decl)
	count(decl) == 0
	msg := "[PLAN-SECTOOL-07] 宣言 security_tooling.usage_alarms が空です"
}

deny contains msg if {
	is_object(decl)
	some kind, v in decl
	not well_formed_pair(v)
	msg := sprintf("[PLAN-SECTOOL-07] 宣言 security_tooling.usage_alarms.%s が、metric_filter と metric_alarm の空でない文字列を持ちません", [kind])
}

# 2つの事象が同じ address を指すと、1組の filter と alarm で2つの事象を見たことになる。
deny contains msg if {
	is_object(decl)
	some k in pair_keys
	some addr in {a | some _, v in decl; is_object(v); a := object.get(v, k, null); is_string(a)}
	dup := sort([kind | some kind, v in decl; is_object(v); object.get(v, k, null) == addr])
	count(dup) > 1
	msg := sprintf("[PLAN-SECTOOL-07] 宣言 security_tooling.usage_alarms の %v が、同じ %s %s を指しています", [dup, k, addr])
}

after_of(address) := c.rc.change.after if {
	some c in lib.changes
	c.rc.address == address
	is_object(c.rc.change.after)
}

unknown(address, attr) if {
	some c in lib.changes
	c.rc.address == address
	lib.unknown_value(object.get(object.get(c.rc.change, "after_unknown", {}), attr, false))
}

deny contains msg if {
	is_object(decl)
	some kind, v in decl
	well_formed_pair(v)
	some k in pair_keys
	not after_of(v[k])
	msg := sprintf("[PLAN-SECTOOL-07] 宣言した %s の %s %s が入力にありません", [kind, k, v[k]])
}

log_group_name_shown := st.log_group_name

default log_group_name_shown := "（plan で決まらない）"

deny contains msg if {
	some kind, v in decl
	well_formed_pair(v)
	f := after_of(v.metric_filter)
	not object.get(f, "log_group_name", null) == st.log_group_name
	msg := sprintf("[PLAN-SECTOOL-07] %s の log_group_name %v が、宣言した Log Group の名前 %v ではありません", [v.metric_filter, object.get(f, "log_group_name", null), log_group_name_shown])
}

metric(f) := [m.namespace, m.name] if {
	ms := object.get(f, "metric_transformation", [])
	is_array(ms)
	count(ms) == 1
	m := ms[0]
	is_string(object.get(m, "namespace", null))
	is_string(object.get(m, "name", null))
}

deny contains msg if {
	some kind, v in decl
	well_formed_pair(v)
	f := after_of(v.metric_filter)
	not metric(f)
	msg := sprintf("[PLAN-SECTOOL-07] %s の metric_transformation が1つでないか、namespace と name が plan で決まりません", [v.metric_filter])
}

deny contains msg if {
	some kind, v in decl
	well_formed_pair(v)
	f := after_of(v.metric_filter)
	a := after_of(v.metric_alarm)
	not [object.get(a, "namespace", null), object.get(a, "metric_name", null)] == metric(f)
	msg := sprintf("[PLAN-SECTOOL-07] %s が、%s の metric を見ていません", [v.metric_alarm, v.metric_filter])
}

deny contains msg if {
	some kind, v in decl
	well_formed_pair(v)
	a := after_of(v.metric_alarm)
	not object.get(a, "actions_enabled", null) == true
	msg := sprintf("[PLAN-SECTOOL-07] %s の actions_enabled が true ではありません", [v.metric_alarm])
}

deny contains msg if {
	some kind, v in decl
	well_formed_pair(v)
	some k in pair_keys
	some attr in ["log_group_name", "metric_transformation", "namespace", "metric_name", "actions_enabled"]
	unknown(v[k], attr)
	msg := sprintf("[PLAN-SECTOOL-07] %s の %s が plan で決まりません", [v[k], attr])
}

declared_filters := {v.metric_filter | some _, v in decl; well_formed_pair(v)}

# 宣言した Log Group の filter は宣言と同じ集合にする。module と宣言の両方から事象を落とす変更を、宣言の外に残る filter で捕まえる
# ことはできないが、module にだけ事象を足して宣言を直さない変更はここで落ちる。置き場所が plan で決まらない filter は、
# 宣言した Log Group に置かれうるので同じに扱う。
may_be_on_declared_log_group(c) if object.get(c.rc.change.after, "log_group_name", null) == st.log_group_name

may_be_on_declared_log_group(c) if lib.unknown_value(object.get(object.get(c.rc.change, "after_unknown", {}), "log_group_name", false))

deny contains msg if {
	is_object(decl)
	count(decl) > 0
	some c in lib.changes
	c.rc.type == "aws_cloudwatch_log_metric_filter"
	is_object(c.rc.change.after)
	may_be_on_declared_log_group(c)
	not c.rc.address in declared_filters
	msg := sprintf("[PLAN-SECTOOL-07] 宣言した Log Group の metric filter %s が、宣言 security_tooling.usage_alarms にありません", [c.rc.address])
}
