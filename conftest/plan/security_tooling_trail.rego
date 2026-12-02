# security-tooling の組織の trail の不変条件（security-tooling/ADR-0101 決定1-4、deployment-identity/ADR-0201 決定18）。
# 宣言と address の読み方は security_tooling.rego のものを使う。CI の実 plan の規則の数は名前空間の rego ファイルで数えるので、
# package を分ける。
package plan.security_tooling_trail

import data.plan.security_tooling as st

address(key) := st.address(key)

after(key) := st.after(key)

known_string(key, attr) := st.known_string(key, attr)

unknown(key, attr) := st.unknown(key, attr)

log_group_arn := st.log_group_arn

deny contains msg if {
	not address("trail")
	msg := "[PLAN-SECTOOL-01] 宣言 security_tooling.trail が無いか、空でない文字列ではありません"
}

deny contains msg if {
	address("trail")
	not after("trail")
	msg := sprintf("[PLAN-SECTOOL-01] 宣言した trail %s が入力にありません", [address("trail")])
}

enabled_flags := ["is_organization_trail", "is_multi_region_trail", "include_global_service_events", "enable_log_file_validation"]

deny contains msg if {
	a := after("trail")
	some flag in enabled_flags
	not object.get(a, flag, null) == true
	msg := sprintf("[PLAN-SECTOOL-02] %s の %s が true ではありません", [address("trail"), flag])
}

# 書くと、security の apply の role が持たない Action を呼ぶ（deployment-identity/ADR-0201 決定18）。
selectors := ["event_selector", "advanced_event_selector", "insight_selector"]

deny contains msg if {
	a := after("trail")
	some k in selectors
	not empty(object.get(a, k, null))
	msg := sprintf("[PLAN-SECTOOL-03] %s が %s を書いています", [address("trail"), k])
}

deny contains msg if {
	after("trail")
	some k in array.concat(selectors, ["sns_topic_name", "enable_logging", "tags"])
	unknown("trail", k)
	msg := sprintf("[PLAN-SECTOOL-03] %s の %s が plan で決まりません", [address("trail"), k])
}

# provider は書いていない sns_topic_name を、AWS から読んだ state で空文字列にする（import と作成の後の plan）。
deny contains msg if {
	a := after("trail")
	not object.get(a, "sns_topic_name", null) in {null, ""}
	msg := sprintf("[PLAN-SECTOOL-03] %s が sns_topic_name を書いています", [address("trail")])
}

deny contains msg if {
	a := after("trail")
	object.get(a, "enable_logging", null) == false
	msg := sprintf("[PLAN-SECTOOL-03] %s の enable_logging が false です", [address("trail")])
}

deny contains msg if {
	a := after("trail")
	not empty(object.get(a, "tags", null))
	msg := sprintf("[PLAN-SECTOOL-03] %s が tags を書いています", [address("trail")])
}

empty(x) if x == null

empty(x) if count(x) == 0

# alias の ARN や鍵 ID は CloudTrail が受けるが、Bucket の鍵と同じ鍵かを ARN で読めなくなる。
deny contains msg if {
	after("trail")
	not key_arn(object.get(after("trail"), "kms_key_id", null))
	msg := sprintf("[PLAN-SECTOOL-04] %s の kms_key_id %v が鍵の ARN（arn:<partition>:kms:<region>:<account>:key/<id>）ではありません", [address("trail"), object.get(after("trail"), "kms_key_id", null)])
}

key_arn(v) if {
	is_string(v)
	regex.match(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$`, v)
}

deny contains msg if {
	after("trail")
	not known_string("trail", "s3_bucket_name")
	msg := sprintf("[PLAN-SECTOOL-04] %s が s3_bucket_name を持たないか、plan で決まりません", [address("trail")])
}

# 作成の plan では Log Group と role の ARN が決まらない。決まらないことは、書いていることとして通す。
deny contains msg if {
	after("trail")
	some attr in ["cloud_watch_logs_group_arn", "cloud_watch_logs_role_arn"]
	not unknown("trail", attr)
	not known_string("trail", attr)
	msg := sprintf("[PLAN-SECTOOL-04] %s が %s を持ちません", [address("trail"), attr])
}

deny contains msg if {
	v := known_string("trail", "cloud_watch_logs_group_arn")
	log_group_arn
	v != concat("", [log_group_arn, ":*"])
	msg := sprintf("[PLAN-SECTOOL-04] %s の cloud_watch_logs_group_arn %s が、宣言した Log Group の %s:* ではありません", [address("trail"), v, log_group_arn])
}

deny contains msg if {
	v := known_string("trail", "cloud_watch_logs_role_arn")
	r := known_string("role", "arn")
	v != r
	msg := sprintf("[PLAN-SECTOOL-04] %s の cloud_watch_logs_role_arn %s が、宣言した role の %s ではありません", [address("trail"), v, r])
}

# 宣言した Log Group と role の ARN が作成の plan で決まらないときは、名前で突き合わせる。trail の側が決まった値を持つのに
# 別の Log Group や role を指していれば落とす。
deny contains msg if {
	v := known_string("trail", "cloud_watch_logs_group_arn")
	not log_group_arn
	name := known_string("log_group", "name")
	not named_arn(v, "logs", concat("", [":log-group:", name, ":*"]))
	msg := sprintf("[PLAN-SECTOOL-04] %s の cloud_watch_logs_group_arn %s が、宣言した Log Group %s を指していません", [address("trail"), v, name])
}

deny contains msg if {
	v := known_string("trail", "cloud_watch_logs_role_arn")
	not known_string("role", "arn")
	name := known_string("role", "name")
	not named_arn(v, "iam", concat("", [":role/", name]))
	msg := sprintf("[PLAN-SECTOOL-04] %s の cloud_watch_logs_role_arn %s が、宣言した role %s を指していません", [address("trail"), v, name])
}

named_arn(v, "logs", suffix) if {
	endswith(v, suffix)
	regex.match(`^arn:aws[a-z-]*:logs:[a-z0-9-]+:[0-9]{12}$`, trim_suffix(v, suffix))
}

named_arn(v, "iam", suffix) if {
	endswith(v, suffix)
	regex.match(`^arn:aws[a-z-]*:iam::[0-9]{12}$`, trim_suffix(v, suffix))
}
