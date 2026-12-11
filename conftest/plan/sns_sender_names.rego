# 同じ plan の Topic へ通知する budget と EventBridge の rule は、その Topic の送り手ごとの Deny の接頭辞で始まる名前を持つ。
# 外れる送り手の通知は、Deny に黙って拒まれる（modules/sns、#956）。alarm は metric_alarm_actions の PLAN-ALARM-02 が見る。
package plan.sns_sender_names

import data.plan.lib
import data.plan.sns_topic_policy

unknown_attr(c, attr) if lib.unknown_value(object.get(object.get(c.rc.change, "after_unknown", {}), attr, false))

budgets contains c if {
	some c in lib.changes
	c.rc.type == "aws_budgets_budget"
	is_object(c.rc.change.after)
}

budget_topics(c) := {t |
	some n in lib.as_array(object.get(c.rc.change.after, "notification", []))
	some t in lib.as_array(object.get(n, "subscriber_sns_topic_arns", []))
}

deny contains msg if {
	some c in budgets
	some attr in ["name", "notification"]
	unknown_attr(c, attr)
	msg := sprintf("[PLAN-SNSNAME-01] %s: %s の %s が plan で決まらないので、通知先の Topic の Deny の接頭辞と名前を照らせません", [c.path, c.rc.address, attr])
}

deny contains msg if {
	some c in budgets
	some t in budget_topics(c)
	p := sns_topic_policy.prefix_at(c.path, t, "budgets")
	name := object.get(c.rc.change.after, "name", "")
	not startswith(name, p)
	msg := sprintf("[PLAN-SNSNAME-01] %s: %s の名前 %v が、%s の Topic Policy の Deny の接頭辞 %s で始まらないので、通知が拒まれます", [c.path, c.rc.address, name, t, p])
}

# 同じ plan に宛先の Topic が在るのに、その Topic Policy から Budgets の Deny の接頭辞を読めないと、上の検査は黙る。そこで止める。
deny contains msg if {
	some c in budgets
	some t in budget_topics(c)
	sns_topic_policy.in_plan_at(c.path, t)
	not sns_topic_policy.prefix_at(c.path, t, "budgets")
	msg := sprintf("[PLAN-SNSNAME-01] %s: %s の宛先 %s の Topic Policy から、Budgets の Deny の接頭辞を同じ plan で読めないので、名前が接頭辞で始まるかを確かめられません", [c.path, c.rc.address, t])
}

event_targets contains c if {
	some c in lib.changes
	c.rc.type == "aws_cloudwatch_event_target"
	is_object(c.rc.change.after)
}

deny contains msg if {
	some c in event_targets
	unknown_attr(c, "arn")
	msg := sprintf("[PLAN-SNSNAME-02] %s: %s の arn が plan で決まらないので、宛先の Topic の Deny の接頭辞と rule の名前を照らせません", [c.path, c.rc.address])
}

# rule と bus は、宛先が同じ plan の Topic の target でだけ求める（SQS などへ送る target は見ない）。
deny contains msg if {
	some c in event_targets
	sns_topic_policy.in_plan_at(c.path, object.get(c.rc.change.after, "arn", ""))
	some attr in ["rule", "event_bus_name"]
	unknown_attr(c, attr)
	msg := sprintf("[PLAN-SNSNAME-02] %s: %s の %s が plan で決まらないので、宛先の Topic の Deny の接頭辞と rule の名前を照らせません", [c.path, c.rc.address, attr])
}

deny contains msg if {
	some c in event_targets
	t := object.get(c.rc.change.after, "arn", "")
	p := sns_topic_policy.prefix_at(c.path, t, "events")
	rule := object.get(c.rc.change.after, "rule", "")
	not startswith(rule, p)
	msg := sprintf("[PLAN-SNSNAME-02] %s: %s の rule %v が、%s の Topic Policy の Deny の接頭辞 %s で始まらないので、通知が拒まれます", [c.path, c.rc.address, rule, t, p])
}

# 同じ plan に宛先の Topic が在るのに、その Topic Policy から EventBridge の Deny の接頭辞を読めないと、上の検査は黙る。
deny contains msg if {
	some c in event_targets
	t := object.get(c.rc.change.after, "arn", "")
	sns_topic_policy.in_plan_at(c.path, t)
	not sns_topic_policy.prefix_at(c.path, t, "events")
	msg := sprintf("[PLAN-SNSNAME-02] %s: %s の宛先 %s の Topic Policy から、EventBridge の Deny の接頭辞を同じ plan で読めないので、rule の名前が接頭辞で始まるかを確かめられません", [c.path, c.rc.address, t])
}

# Deny が当たるのは default の event bus の rule の ARN（rule/<name>）だけで、別の bus の rule は rule/<bus>/<name> になる。宛先の
# Topic が同じ plan に在る target は、default の bus の rule に限る。
deny contains msg if {
	some c in event_targets
	t := object.get(c.rc.change.after, "arn", "")
	sns_topic_policy.in_plan_at(c.path, t)
	bus := object.get(c.rc.change.after, "event_bus_name", null)
	not bus in {null, "default"}
	msg := sprintf("[PLAN-SNSNAME-02] %s: %s の event_bus_name %v が default でないので、rule の ARN が %s の Topic Policy の Deny の形（rule/<name>）に当たりません", [c.path, c.rc.address, bus, t])
}
