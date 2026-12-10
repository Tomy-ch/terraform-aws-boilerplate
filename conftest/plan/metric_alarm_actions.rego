# metric alarm の通知は、同じアカウントの通知の Topic 1つだけへ送る（docs/v1.0-plan/scope.md 第9.3節「アラームの置き場」）。ここで見るのは SNS の Topic 1つであることまでで、同じアカウントであることは alarm を持つ module の precondition が見る。
# 3つの action のどれかが空か別の宛先なら、状態の変化のどれかが通知されないか、Topic の外へ出る。
package plan.metric_alarm_actions

import data.plan.lib
import data.plan.sns_topic_policy

action_attrs := ["alarm_actions", "ok_actions", "insufficient_data_actions"]

alarms contains c if {
	some c in lib.changes
	c.rc.type == "aws_cloudwatch_metric_alarm"
	is_object(c.rc.change.after)
}

unknown_attr(c, attr) if lib.unknown_value(object.get(object.get(c.rc.change, "after_unknown", {}), attr, false))

deny contains msg if {
	some c in alarms
	some attr in action_attrs
	unknown_attr(c, attr)
	msg := sprintf("[PLAN-ALARM-01] %s: %s の %s が plan で決まらないので、宛先を確かめられません", [c.path, c.rc.address, attr])
}

targets(c) := {t |
	some attr in action_attrs
	some t in lib.as_array(object.get(c.rc.change.after, attr, []))
}

deny contains msg if {
	some c in alarms
	every attr in action_attrs { not unknown_attr(c, attr) }
	some attr in action_attrs
	actions := lib.as_array(object.get(c.rc.change.after, attr, []))
	count(actions) != 1
	msg := sprintf("[PLAN-ALARM-01] %s: %s の %s が %d 件です（通知の Topic 1件を期待）", [c.path, c.rc.address, attr, count(actions)])
}

deny contains msg if {
	some c in alarms
	every attr in action_attrs { not unknown_attr(c, attr) }
	count(targets(c)) > 1
	msg := sprintf("[PLAN-ALARM-01] %s: %s の3つの action が同じ宛先を指していません（%v）", [c.path, c.rc.address, targets(c)])
}

deny contains msg if {
	some c in alarms
	some t in targets(c)
	not regex.match(`^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}$`, t)
	msg := sprintf("[PLAN-ALARM-01] %s: %s の action %v が SNS の Topic の ARN ではありません", [c.path, c.rc.address, t])
}

# 同じ plan の Topic へ通知する alarm は、その Topic の CloudWatch の Deny の接頭辞で始まる名前を持つ。外れる alarm の通知は、
# Deny に黙って拒まれる（modules/sns、#956）。workload root の実 plan に掛かる名前空間なので、ここに置く。
deny contains msg if {
	some c in alarms
	some attr in action_attrs
	some t in lib.as_array(object.get(c.rc.change.after, attr, []))
	p := sns_topic_policy.alarm_prefix_of(t)
	name := object.get(c.rc.change.after, "alarm_name", "")
	not startswith(name, p)
	msg := sprintf("[PLAN-ALARM-02] %s: %s の名前 %v が、%s の Topic Policy の Deny の接頭辞 %s で始まらないので、%s の通知が拒まれます", [c.path, c.rc.address, name, t, p, attr])
}

# 同じ plan に宛先の Topic が在るのに、その Topic Policy から CloudWatch の Deny の接頭辞を読めない（Policy が無い・文書が
# 決まらない・付け先が別・Deny が崩れている）と、PLAN-ALARM-02 は黙る。そこで止める。作成の plan では Topic の ARN が
# 決まらないので、名前で見分ける。
plan_topics contains arn if {
	some c in lib.changes
	c.rc.type == "aws_sns_topic"
	arn := object.get(object.get(c.rc.change, "after", {}), "arn", null)
	is_string(arn)
}

# 作成の plan で ARN が決まらない Topic だけを、名前で見分ける。ARN が決まる Topic は ARN だけで比べる。
plan_topic_names contains name if {
	some c in lib.changes
	c.rc.type == "aws_sns_topic"
	after := object.get(c.rc.change, "after", {})
	not is_string(object.get(after, "arn", null))
	name := object.get(after, "name", null)
	is_string(name)
}

in_plan(t) if t in plan_topics

in_plan(t) if split(t, ":")[5] in plan_topic_names

deny contains msg if {
	some c in alarms
	some t in targets(c)
	in_plan(t)
	not sns_topic_policy.alarm_prefix_of(t)
	msg := sprintf("[PLAN-ALARM-02] %s: %s の宛先 %s の Topic Policy から、CloudWatch の Deny の接頭辞を同じ plan で読めないので、名前が接頭辞で始まるかを確かめられません", [c.path, c.rc.address, t])
}
