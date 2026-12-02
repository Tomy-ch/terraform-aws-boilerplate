package plan.security_tooling_test

import data.plan.fixture
import data.plan.security_tooling as p

d := data.policy_plan.security_tooling

log_group_arn := "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-security-sec-cloudtrail-logs"

role_arn := "arn:aws:iam::123456789012:role/tabp-security-sec-cloudtrail-logs"

rc(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

# usecases/security-tooling/reference の plan と同じ値。
log_group := rc(d.log_group, "aws_cloudwatch_log_group", {
	"arn": log_group_arn,
	"name": "tabp-security-sec-cloudtrail-logs",
	"retention_in_days": 365,
	"kms_key_id": "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
	"deletion_protection_enabled": true,
})

role := rc(d.role, "aws_iam_role", {"arn": role_arn, "name": "tabp-security-sec-cloudtrail-logs"})

deliver := {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": concat("", [log_group_arn, ":log-stream:*"])}

role_policy_with(statements) := rc(d.role_policy, "aws_iam_role_policy", {
	"role": "tabp-security-sec-cloudtrail-logs",
	"policy": json.marshal({"Version": "2012-10-17", "Statement": statements}),
})

key_policy := rc(d.key_policy, "aws_kms_key_policy", {"policy": "{}"})

valid := [log_group, role, role_policy_with([deliver]), key_policy]

patch(x, ops) := json.patch(x, ops)

with_after(x, k, v) := patch(x, [{"op": "add", "path": sprintf("/change/after/%s", [k]), "value": v}])

without_after(x, k) := patch(x, [{"op": "remove", "path": sprintf("/change/after/%s", [k])}])

unknown_after(x, k) := patch(without_after(x, k), [{"op": "add", "path": sprintf("/change/after_unknown/%s", [k]), "value": true}])

replace(rcs, i, x) := array.concat(array.concat(array.slice(rcs, 0, i), [x]), array.slice(rcs, i + 1, count(rcs)))

# Log Group と role の規則（00・05・06）の ID だけを数える。
own_ids := {"[PLAN-SECTOOL-00]", "[PLAN-SECTOOL-05]", "[PLAN-SECTOOL-06]"}

ids(rcs) := {id |
	some m in p.deny with input as fixture.plan(rcs)
	id := regex.find_n(`^\[PLAN-SECTOOL-[0-9]+\]`, m, 1)[0]
	id in own_ids
}

msgs(rcs) := {m |
	some m in p.deny with input as fixture.plan(rcs)
	some id in own_ids
	startswith(m, id)
}

declaration(x) := object.union(object.remove(data.policy_plan, ["security_tooling"]), {"security_tooling": x})

test_pass_reference_shape if {
	count(ids(valid)) == 0
}

test_violation_declaration_malformed if {
	every x in [{}, {"log_group": null, "role": 1, "role_policy": "", "key_policy": ["x"]}] {
		got := {m | some m in p.deny with input as fixture.plan(valid) with data.policy_plan as declaration(x); startswith(m, "[PLAN-SECTOOL-00]")}
		got == {sprintf("[PLAN-SECTOOL-00] 宣言 security_tooling.%s が無いか、空でない文字列ではありません", [k]) | some k in ["log_group", "role", "role_policy", "key_policy"]}
	}
}

test_violation_declared_absent if {
	msgs([fixture.role_policy([fixture.allow("s3:GetObject")])]) == {sprintf("[PLAN-SECTOOL-00] 宣言した %s が入力にありません", [a]) | some a in [d.log_group, d.role, d.role_policy, d.key_policy]}
}

# role が無ければ、付け先の名前も決まらないので 05 も落ちる。
test_violation_one_declared_absent if {
	every i, want in [{"[PLAN-SECTOOL-00]"}, {"[PLAN-SECTOOL-00]", "[PLAN-SECTOOL-05]"}, {"[PLAN-SECTOOL-00]"}, {"[PLAN-SECTOOL-00]"}] {
		rcs := array.concat(array.slice(valid, 0, i), array.slice(valid, i + 1, count(valid)))
		ids(rcs) == want
	}
}

test_violation_deleted_is_absent if {
	deleted := patch(log_group, [{"op": "replace", "path": "/change/actions", "value": ["delete"]}])
	"[PLAN-SECTOOL-00]" in ids(replace(valid, 0, deleted))
}

test_violation_role_policy_unreadable if {
	every x in [unknown_after(role_policy_with([deliver]), "policy"), with_after(role_policy_with([deliver]), "policy", "{")] {
		msgs(replace(valid, 2, x)) == {sprintf("[PLAN-SECTOOL-05] %s の policy が plan で決まらないか、JSON として読めません", [d.role_policy])}
	}
}

test_violation_role_policy_on_other_role if {
	every x in [with_after(role_policy_with([deliver]), "role", "other"), without_after(role_policy_with([deliver]), "role")] {
		ids(replace(valid, 2, x)) == {"[PLAN-SECTOOL-05]"}
	}
	ids(replace(valid, 1, unknown_after(role, "name"))) == {"[PLAN-SECTOOL-05]"}
}

# 作成の plan では Log Group の arn が決まらない。名前で突き合わせて通す。
test_pass_log_group_arn_unknown_on_create if {
	count(msgs(replace(valid, 0, unknown_after(log_group, "arn")))) == 0
}

test_violation_log_group_arn_and_name_unknown if {
	msgs(replace(valid, 0, unknown_after(unknown_after(log_group, "arn"), "name"))) == {sprintf("[PLAN-SECTOOL-05] %s の arn と name が plan で決まらないので、%s の Resource を確かめられません", [d.log_group, d.role_policy])}
}

test_violation_resource_names_another_log_group_on_create if {
	created := replace(valid, 0, unknown_after(log_group, "arn"))
	every r in [
		"arn:aws:logs:ap-northeast-1:123456789012:log-group:other:log-stream:*",
		"arn:aws:logs:ap-northeast-1:123456789012:log-group:x-tabp-security-sec-cloudtrail-logs:log-stream:*",
		"arn:aws:logs:*:123456789012:log-group:tabp-security-sec-cloudtrail-logs:log-stream:*",
		"arn:aws:logs:ap-northeast-1:*:log-group:tabp-security-sec-cloudtrail-logs:log-stream:*",
		"arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-security-sec-cloudtrail-logs:*",
	] {
		bad := role_policy_with([json.patch(deliver, [{"op": "replace", "path": "/Resource", "value": r}])])
		ids(replace(created, 2, bad)) == {"[PLAN-SECTOOL-05]"}
	}
}

test_violation_role_policy_empty if {
	ids(replace(valid, 2, role_policy_with([]))) == {"[PLAN-SECTOOL-05]"}
}

test_pass_role_policy_shapes if {
	every x in [
		role_policy_with([json.patch(deliver, [{"op": "replace", "path": "/Action", "value": "logs:PutLogEvents"}])]),
		role_policy_with([json.patch(deliver, [{"op": "replace", "path": "/Action", "value": ["LOGS:CREATELOGSTREAM"]}])]),
		role_policy_with([json.patch(deliver, [{"op": "replace", "path": "/Resource", "value": [concat("", [log_group_arn, ":log-stream:*"])]}])]),
		rc(d.role_policy, "aws_iam_role_policy", {"role": "tabp-security-sec-cloudtrail-logs", "policy": json.marshal({"Statement": deliver})}),
		role_policy_with([deliver, json.patch(deliver, [{"op": "add", "path": "/Sid", "value": "Second"}])]),
	] {
		count(ids(replace(valid, 2, x))) == 0
	}
}

test_violation_role_policy_beyond_delivery if {
	every s in [
		json.patch(deliver, [{"op": "replace", "path": "/Action", "value": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DeleteLogGroup"]}]),
		json.patch(deliver, [{"op": "replace", "path": "/Action", "value": ["logs:*"]}]),
		json.patch(deliver, [{"op": "replace", "path": "/Action", "value": []}]),
		json.patch(deliver, [{"op": "remove", "path": "/Action"}, {"op": "add", "path": "/NotAction", "value": ["logs:DeleteLogGroup"]}]),
		json.patch(deliver, [{"op": "replace", "path": "/Resource", "value": "*"}]),
		json.patch(deliver, [{"op": "replace", "path": "/Resource", "value": concat("", [log_group_arn, ":*"])}]),
		json.patch(deliver, [{"op": "replace", "path": "/Resource", "value": "arn:aws:logs:ap-northeast-1:123456789012:log-group:other:log-stream:*"}]),
		json.patch(deliver, [{"op": "replace", "path": "/Resource", "value": [concat("", [log_group_arn, ":log-stream:*"]), "arn:aws:logs:ap-northeast-1:123456789012:log-group:other:log-stream:*"]}]),
		json.patch(deliver, [{"op": "remove", "path": "/Resource"}, {"op": "add", "path": "/NotResource", "value": "x"}]),
		json.patch(deliver, [{"op": "add", "path": "/Condition", "value": {"StringEquals": {"aws:SourceAccount": "123456789012"}}}]),
		json.patch(deliver, [{"op": "replace", "path": "/Effect", "value": "Deny"}]),
	] {
		ids(replace(valid, 2, role_policy_with([deliver, s]))) == {"[PLAN-SECTOOL-05]"}
	}
}

test_violation_retention_short_or_unset if {
	every v in [364, 30, 0, null, "365"] {
		msgs(replace(valid, 0, with_after(log_group, "retention_in_days", v))) == {sprintf("[PLAN-SECTOOL-06] %s の retention_in_days %v が 365 日以上ではありません", [d.log_group, v])}
	}
	ids(replace(valid, 0, without_after(log_group, "retention_in_days"))) == {"[PLAN-SECTOOL-06]"}
}

test_violation_retention_unknown if {
	msgs(replace(valid, 0, unknown_after(log_group, "retention_in_days"))) == {sprintf("[PLAN-SECTOOL-06] %s の retention_in_days が plan で決まりません", [d.log_group])}
}

test_pass_retention_longer if {
	count(ids(replace(valid, 0, with_after(log_group, "retention_in_days", 3653)))) == 0
}

test_violation_without_key if {
	every x in [without_after(log_group, "kms_key_id"), with_after(log_group, "kms_key_id", null), with_after(log_group, "kms_key_id", "")] {
		msgs(replace(valid, 0, x)) == {sprintf("[PLAN-SECTOOL-06] %s が kms_key_id を持ちません", [d.log_group])}
	}
}

test_pass_key_unknown_on_create if {
	count(ids(replace(valid, 0, unknown_after(log_group, "kms_key_id")))) == 0
}

test_violation_without_deletion_protection if {
	every x in [with_after(log_group, "deletion_protection_enabled", false), with_after(log_group, "deletion_protection_enabled", null), without_after(log_group, "deletion_protection_enabled")] {
		msgs(replace(valid, 0, x)) == {sprintf("[PLAN-SECTOOL-06] %s の deletion_protection_enabled が true ではありません", [d.log_group])}
	}
}
