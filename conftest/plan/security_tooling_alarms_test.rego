package plan.security_tooling_test

import data.plan.fixture
import data.plan.security_tooling_alarms as pa

ua := d.usage_alarms

metric_name(kind) := sprintf("tabp-security-sec-cloudtrail-logs-%s", [kind])

# usecases/security-tooling/reference の plan と同じ値。
metric_filter(kind) := rc(ua[kind].metric_filter, "aws_cloudwatch_log_metric_filter", {
	"name": metric_name(kind),
	"log_group_name": "tabp-security-sec-cloudtrail-logs",
	"metric_transformation": [{"name": metric_name(kind), "namespace": "LogMetrics", "value": "1", "default_value": "0"}],
})

metric_alarm(kind) := rc(ua[kind].metric_alarm, "aws_cloudwatch_metric_alarm", {
	"alarm_name": metric_name(kind),
	"namespace": "LogMetrics",
	"metric_name": metric_name(kind),
	"actions_enabled": true,
})

kinds := [k | some k, _ in ua]

usage := array.concat([metric_filter(k) | some k in kinds], [metric_alarm(k) | some k in kinds])

with_usage := array.concat(valid, usage)

alarm_msgs(rcs) := got if {
	got := pa.deny with input as fixture.plan(rcs)
}

# 入力の何番目を差し替えるか。valid の後ろに filter、その後ろに alarm が kinds の順で並ぶ。
filter_index(kind) := count(valid) + i if {
	some i, k in kinds
	k == kind
}

alarm_index(kind) := (count(valid) + count(kinds)) + i if {
	some i, k in kinds
	k == kind
}

test_declared_kinds if {
	{k | some k in kinds} == {"root-usage", "break-glass-sign-in", "break-glass-assume-role", "break-glass-switch-role", "assume-root"}
}

test_pass_reference_shape_with_usage_alarms if {
	count(alarm_msgs(with_usage)) == 0
}

test_violation_usage_alarms_absent if {
	got := alarm_msgs(valid)
	count(got) == 2 * count(kinds)
	every m in got { startswith(m, "[PLAN-SECTOOL-07] 宣言した ") }
}

test_violation_usage_alarms_one_missing if {
	every kind in kinds {
		every pair in [[filter_index(kind), "metric_filter"], [alarm_index(kind), "metric_alarm"]] {
			rcs := array.concat(array.slice(with_usage, 0, pair[0]), array.slice(with_usage, pair[0] + 1, count(with_usage)))
			got := alarm_msgs(rcs)
			sprintf("[PLAN-SECTOOL-07] 宣言した %s の %s %s が入力にありません", [kind, pair[1], ua[kind][pair[1]]]) in got
		}
	}
}

test_violation_usage_alarm_deleted if {
	deleted := patch(metric_alarm("root-usage"), [
		{"op": "replace", "path": "/change/actions", "value": ["delete"]},
		{"op": "replace", "path": "/change/after", "value": null},
	])
	got := alarm_msgs(replace(with_usage, alarm_index("root-usage"), deleted))
	got == {sprintf("[PLAN-SECTOOL-07] 宣言した root-usage の metric_alarm %s が入力にありません", [ua["root-usage"].metric_alarm])}
}

# object.union は入れ子を混ぜるので、宣言を置き換えるときは先に外す。
with_usage_alarms(v) := object.union(object.remove(d, ["usage_alarms"]), {"usage_alarms": v})

test_violation_usage_declaration_malformed if {
	every x in [
		object.remove(d, ["usage_alarms"]),
		object.union(d, {"usage_alarms": []}),
		object.union(d, {"usage_alarms": "x"}),
	] {
		got := pa.deny with input as fixture.plan(with_usage) with data.policy_plan as declaration(x)
		got == {"[PLAN-SECTOOL-07] 宣言 security_tooling.usage_alarms が無いか、オブジェクトではありません"}
	}
	got_empty := pa.deny with input as fixture.plan(with_usage) with data.policy_plan as declaration(with_usage_alarms({}))
	got_empty == {"[PLAN-SECTOOL-07] 宣言 security_tooling.usage_alarms が空です"}
	every v in [{}, {"metric_filter": ua["root-usage"].metric_filter}, {"metric_filter": "", "metric_alarm": ua["root-usage"].metric_alarm}, {"metric_filter": 1, "metric_alarm": ua["root-usage"].metric_alarm}] {
		x := with_usage_alarms(object.union(object.remove(ua, ["root-usage"]), {"root-usage": v}))
		got := pa.deny with input as fixture.plan(with_usage) with data.policy_plan as declaration(x)
		"[PLAN-SECTOOL-07] 宣言 security_tooling.usage_alarms.root-usage が、metric_filter と metric_alarm の空でない文字列を持ちません" in got
	}
}

test_violation_filter_on_another_log_group if {
	every v in ["other", null] {
		f := with_after(metric_filter("assume-root"), "log_group_name", v)
		alarm_msgs(replace(with_usage, filter_index("assume-root"), f)) == {sprintf("[PLAN-SECTOOL-07] %s の log_group_name %v が、宣言した Log Group の名前 tabp-security-sec-cloudtrail-logs ではありません", [ua["assume-root"].metric_filter, v])}
	}
}

test_violation_filter_when_log_group_name_unknown if {
	lg := unknown_after(log_group, "name")
	rcs := replace(with_usage, 0, lg)
	got := alarm_msgs(rcs)
	count(got) == count(kinds)
	every m in got { contains(m, "が、宣言した Log Group の名前 （plan で決まらない） ではありません") }
}

test_violation_filter_metric_malformed if {
	every v in [[], [{"name": "x"}], [{"name": "a", "namespace": "n"}, {"name": "b", "namespace": "n"}], null] {
		f := with_after(metric_filter("root-usage"), "metric_transformation", v)
		got := alarm_msgs(replace(with_usage, filter_index("root-usage"), f))
		sprintf("[PLAN-SECTOOL-07] %s の metric_transformation が1つでないか、namespace と name が plan で決まりません", [ua["root-usage"].metric_filter]) in got
	}
}

test_violation_alarm_watches_another_metric if {
	every a in [
		with_after(metric_alarm("break-glass-sign-in"), "metric_name", metric_name("root-usage")),
		with_after(metric_alarm("break-glass-sign-in"), "namespace", "Other"),
		without_after(metric_alarm("break-glass-sign-in"), "metric_name"),
	] {
		alarm_msgs(replace(with_usage, alarm_index("break-glass-sign-in"), a)) == {sprintf("[PLAN-SECTOOL-07] %s が、%s の metric を見ていません", [ua["break-glass-sign-in"].metric_alarm, ua["break-glass-sign-in"].metric_filter])}
	}
}

test_violation_alarm_actions_disabled if {
	every a in [with_after(metric_alarm("break-glass-switch-role"), "actions_enabled", false), without_after(metric_alarm("break-glass-switch-role"), "actions_enabled")] {
		alarm_msgs(replace(with_usage, alarm_index("break-glass-switch-role"), a)) == {sprintf("[PLAN-SECTOOL-07] %s の actions_enabled が true ではありません", [ua["break-glass-switch-role"].metric_alarm])}
	}
}

test_violation_usage_unknown if {
	every pair in [[filter_index("assume-root"), metric_filter("assume-root"), "metric_transformation"], [alarm_index("assume-root"), metric_alarm("assume-root"), "metric_name"], [alarm_index("assume-root"), metric_alarm("assume-root"), "actions_enabled"]] {
		got := alarm_msgs(replace(with_usage, pair[0], unknown_after(pair[1], pair[2])))
		sprintf("[PLAN-SECTOOL-07] %s の %s が plan で決まりません", [pair[1].address, pair[2]]) in got
	}
}

test_pass_usage_imported_shape if {
	noop := [patch(x, [{"op": "replace", "path": "/change/actions", "value": ["no-op"]}]) | some x in usage]
	count(alarm_msgs(array.concat(valid, noop))) == 0
}

test_violation_usage_declaration_duplicated if {
	every k in ["metric_filter", "metric_alarm"] {
		v := object.union(ua["assume-root"], {k: ua["root-usage"][k]})
		x := with_usage_alarms(object.union(object.remove(ua, ["assume-root"]), {"assume-root": v}))
		got := pa.deny with input as fixture.plan(with_usage) with data.policy_plan as declaration(x)
		sprintf("[PLAN-SECTOOL-07] 宣言 security_tooling.usage_alarms の %v が、同じ %s %s を指しています", [["assume-root", "root-usage"], k, ua["root-usage"][k]]) in got
	}
}

undeclared_filter(log_group_name) := rc("module.security_tooling.module.log_group.aws_cloudwatch_log_metric_filter.this[\"extra\"]", "aws_cloudwatch_log_metric_filter", {
	"name": metric_name("extra"),
	"log_group_name": log_group_name,
	"metric_transformation": [{"name": metric_name("extra"), "namespace": "LogMetrics", "value": "1", "default_value": "0"}],
})

test_violation_undeclared_filter_on_the_log_group if {
	got := alarm_msgs(array.concat(with_usage, [undeclared_filter("tabp-security-sec-cloudtrail-logs")]))
	got == {"[PLAN-SECTOOL-07] 宣言した Log Group の metric filter module.security_tooling.module.log_group.aws_cloudwatch_log_metric_filter.this[\"extra\"] が、宣言 security_tooling.usage_alarms にありません"}
}

test_pass_undeclared_filter_on_another_log_group if {
	count(alarm_msgs(array.concat(with_usage, [undeclared_filter("other")]))) == 0
}

test_violation_undeclared_filter_on_an_unknown_log_group if {
	f := unknown_after(undeclared_filter("tabp-security-sec-cloudtrail-logs"), "log_group_name")
	got := alarm_msgs(array.concat(with_usage, [f]))
	got == {"[PLAN-SECTOOL-07] 宣言した Log Group の metric filter module.security_tooling.module.log_group.aws_cloudwatch_log_metric_filter.this[\"extra\"] が、宣言 security_tooling.usage_alarms にありません"}
}

# 宣言した Log Group の名前が plan で決まらないときは、宣言した filter が1つずつ落ちる。宣言の外の filter は数え足さない。
test_violation_undeclared_filter_when_log_group_name_unknown if {
	rcs := array.concat(replace(with_usage, 0, unknown_after(log_group, "name")), [undeclared_filter("tabp-security-sec-cloudtrail-logs")])
	got := alarm_msgs(rcs)
	count(got) == count(kinds)
	every m in got { contains(m, "が、宣言した Log Group の名前 （plan で決まらない） ではありません") }
}
