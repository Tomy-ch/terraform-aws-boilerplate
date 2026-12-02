package plan.security_tooling_test

import data.plan.fixture
import data.plan.security_tooling_trail as p

# usecases/security-tooling/reference の plan と同じ値。
trail := rc(d.trail, "aws_cloudtrail", {
	"name": "tabp-organization",
	"s3_bucket_name": "tabp-log-archive-audit-222222222222-ap-northeast-1-an",
	"kms_key_id": "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789",
	"is_organization_trail": true,
	"is_multi_region_trail": true,
	"include_global_service_events": true,
	"enable_log_file_validation": true,
	"cloud_watch_logs_group_arn": concat("", [log_group_arn, ":*"]),
	"cloud_watch_logs_role_arn": role_arn,
	"event_selector": [],
	"advanced_event_selector": [],
	"insight_selector": [],
	"sns_topic_name": null,
	"enable_logging": null,
	"tags": null,
})

with_trail := array.concat(valid, [trail])

trail_ids(t) := {id |
	some m in p.deny with input as fixture.plan(array.concat(valid, [t]))
	id := regex.find_n(`^\[PLAN-SECTOOL-[0-9]+\]`, m, 1)[0]
}

trail_msgs(t) := got if {
	got := p.deny with input as fixture.plan(array.concat(valid, [t]))
}

test_pass_reference_shape_with_trail if {
	count(p.deny) == 0 with input as fixture.plan(with_trail)
}

test_violation_trail_declaration_malformed if {
	every x in [object.remove(d, ["trail"]), object.union(d, {"trail": ""}), object.union(d, {"trail": 1})] {
		got := p.deny with input as fixture.plan(with_trail) with data.policy_plan as declaration(x)
		got == {"[PLAN-SECTOOL-01] 宣言 security_tooling.trail が無いか、空でない文字列ではありません"}
	}
}

test_violation_trail_absent if {
	p.deny == {sprintf("[PLAN-SECTOOL-01] 宣言した trail %s が入力にありません", [d.trail])} with input as fixture.plan(valid)
	got := p.deny with input as fixture.plan([fixture.role_policy([fixture.allow("s3:GetObject")])])
	sprintf("[PLAN-SECTOOL-01] 宣言した trail %s が入力にありません", [d.trail]) in got
}

test_violation_trail_flag_off if {
	every flag in ["is_organization_trail", "is_multi_region_trail", "include_global_service_events", "enable_log_file_validation"] {
		every t in [with_after(trail, flag, false), with_after(trail, flag, null), without_after(trail, flag)] {
			trail_msgs(t) == {sprintf("[PLAN-SECTOOL-02] %s の %s が true ではありません", [d.trail, flag])}
		}
	}
}

test_violation_trail_selectors if {
	every t in [
		with_after(trail, "event_selector", [{"read_write_type": "All"}]),
		with_after(trail, "advanced_event_selector", [{"name": "x"}]),
		with_after(trail, "insight_selector", [{"insight_type": "ApiCallRateInsight"}]),
		with_after(trail, "sns_topic_name", "t"),
		with_after(trail, "sns_topic_name", " "),
		with_after(trail, "sns_topic_name", "arn:aws:sns:ap-northeast-1:222222222222:t"),
		with_after(trail, "sns_topic_name", false),
		with_after(trail, "sns_topic_name", {}),
		with_after(trail, "enable_logging", false),
		with_after(trail, "tags", {"k": "v"}),
		with_after(trail, "event_selector", true),
	] {
		trail_ids(t) == {"[PLAN-SECTOOL-03]"}
	}
}

test_violation_trail_selector_unknown if {
	every k in ["event_selector", "advanced_event_selector", "insight_selector", "sns_topic_name", "enable_logging", "tags"] {
		trail_msgs(unknown_after(trail, k)) == {sprintf("[PLAN-SECTOOL-03] %s の %s が plan で決まりません", [d.trail, k])}
	}
}

test_pass_trail_unwritten_shapes if {
	every t in [
		with_after(trail, "enable_logging", true),
		with_after(trail, "tags", {}),
		without_after(trail, "event_selector"),
		without_after(trail, "sns_topic_name"),
		with_after(trail, "sns_topic_name", ""),
		without_after(trail, "tags"),
	] {
		count(trail_ids(t)) == 0
	}
}

# AWS から読んだ state の形（import の plan）。provider は書いていない sns_topic_name を空文字列で、tags を空の map で、
# enable_logging を読んだ値で持つ。
imported_trail := patch(trail, [
	{"op": "replace", "path": "/change/actions", "value": ["no-op"]},
	{"op": "add", "path": "/change/importing", "value": {"id": "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-organization"}},
	{"op": "replace", "path": "/change/after/sns_topic_name", "value": ""},
	{"op": "replace", "path": "/change/after/tags", "value": {}},
	{"op": "replace", "path": "/change/after/enable_logging", "value": true},
])

test_pass_trail_imported_shape if {
	count(trail_ids(imported_trail)) == 0
}

test_violation_trail_imported_shape_written if {
	every t in [
		with_after(imported_trail, "sns_topic_name", "t"),
		with_after(imported_trail, "enable_logging", false),
		with_after(imported_trail, "tags", {"k": "v"}),
		with_after(imported_trail, "event_selector", [{"read_write_type": "All"}]),
	] {
		trail_ids(t) == {"[PLAN-SECTOOL-03]"}
	}
	trail_msgs(unknown_after(imported_trail, "sns_topic_name")) == {sprintf("[PLAN-SECTOOL-03] %s の sns_topic_name が plan で決まりません", [d.trail])}
}

test_violation_trail_key_not_arn if {
	every v in [
		"arn:aws:kms:ap-northeast-1:222222222222:alias/tabp-log-archive-audit",
		"abcdef01-2345-6789-abcd-ef0123456789",
		"arn:aws:kms:ap-northeast-1:222222222222:key/*",
		null,
	] {
		trail_msgs(with_after(trail, "kms_key_id", v)) == {sprintf("[PLAN-SECTOOL-04] %s の kms_key_id %v が鍵の ARN（arn:<partition>:kms:<region>:<account>:key/<id>）ではありません", [d.trail, v])}
	}
	trail_ids(unknown_after(trail, "kms_key_id")) == {"[PLAN-SECTOOL-04]"}
}

test_violation_trail_without_bucket if {
	every t in [without_after(trail, "s3_bucket_name"), with_after(trail, "s3_bucket_name", ""), unknown_after(trail, "s3_bucket_name")] {
		trail_msgs(t) == {sprintf("[PLAN-SECTOOL-04] %s が s3_bucket_name を持たないか、plan で決まりません", [d.trail])}
	}
}

test_violation_trail_without_logs if {
	every attr in ["cloud_watch_logs_group_arn", "cloud_watch_logs_role_arn"] {
		every t in [without_after(trail, attr), with_after(trail, attr, ""), with_after(trail, attr, null)] {
			trail_msgs(t) == {sprintf("[PLAN-SECTOOL-04] %s が %s を持ちません", [d.trail, attr])}
		}
	}
}

test_pass_trail_logs_unknown_on_create if {
	every attr in ["cloud_watch_logs_group_arn", "cloud_watch_logs_role_arn"] {
		count(trail_ids(unknown_after(trail, attr))) == 0
	}
}

test_violation_trail_logs_elsewhere if {
	trail_msgs(with_after(trail, "cloud_watch_logs_group_arn", log_group_arn)) == {sprintf("[PLAN-SECTOOL-04] %s の cloud_watch_logs_group_arn %s が、宣言した Log Group の %s:* ではありません", [d.trail, log_group_arn, log_group_arn])}
	other := "arn:aws:iam::123456789012:role/other"
	trail_msgs(with_after(trail, "cloud_watch_logs_role_arn", other)) == {sprintf("[PLAN-SECTOOL-04] %s の cloud_watch_logs_role_arn %s が、宣言した role の %s ではありません", [d.trail, other, role_arn])}
}

# 宣言した Log Group と role の ARN が作成の plan で決まらないとき、trail の側の決まった値は名前で突き合わせる。
created_valid := replace(replace(valid, 0, unknown_after(log_group, "arn")), 1, unknown_after(role, "arn"))

created_trail_ids(t) := {id |
	some m in p.deny with input as fixture.plan(array.concat(created_valid, [t]))
	id := regex.find_n(`^\[PLAN-SECTOOL-[0-9]+\]`, m, 1)[0]
}

test_pass_trail_logs_named_on_create if {
	count(created_trail_ids(trail)) == 0
}

test_violation_trail_logs_named_elsewhere_on_create if {
	every t in [
		with_after(trail, "cloud_watch_logs_group_arn", "arn:aws:logs:ap-northeast-1:123456789012:log-group:other:*"),
		with_after(trail, "cloud_watch_logs_group_arn", "arn:aws:logs:*:123456789012:log-group:tabp-security-sec-cloudtrail-logs:*"),
		with_after(trail, "cloud_watch_logs_role_arn", "arn:aws:iam::123456789012:role/other"),
		with_after(trail, "cloud_watch_logs_role_arn", "arn:aws:iam::*:role/tabp-security-sec-cloudtrail-logs"),
	] {
		created_trail_ids(t) == {"[PLAN-SECTOOL-04]"}
	}
}
