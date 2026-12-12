package plan.audit_evidence_test

import data.plan.audit_evidence as p
import data.plan.fixture

bucket_arn := "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"

landing_arn := "arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"

guardduty_arn := "arn:aws:s3:::tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an"

trail := "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org"

decl := {
	"bucket": "module.a.module.archive.aws_s3_bucket.this",
	"bucket_policy": "module.a.module.archive.aws_s3_bucket_policy.this",
	"object_lock_configuration": "module.a.module.archive.aws_s3_bucket_object_lock_configuration.this",
	"lifecycle_configuration": "module.a.module.archive.aws_s3_bucket_lifecycle_configuration.this",
	"key_policy": "module.a.module.archive_key.aws_kms_key_policy.this",
	"metric_alarm": "module.a.module.archive.aws_cloudwatch_metric_alarm.this",
	"landing_bucket": "module.a.module.config_landing[0].aws_s3_bucket.this",
	"landing_bucket_policy": "module.a.module.config_landing[0].aws_s3_bucket_policy.this",
	"replication_configuration": "module.a.module.config_landing[0].aws_s3_bucket_replication_configuration.this",
	"guardduty_landing_bucket": "module.a.module.guardduty_landing[0].aws_s3_bucket.this",
	"guardduty_landing_bucket_policy": "module.a.module.guardduty_landing[0].aws_s3_bucket_policy.this",
	"guardduty_replication_configuration": "module.a.module.guardduty_landing[0].aws_s3_bucket_replication_configuration.this",
	"guardduty_lifecycle_configuration": "module.a.module.guardduty_landing[0].aws_s3_bucket_lifecycle_configuration.this",
}

blocking(sid, actions, condition) := object.union(
	{"Sid": sid, "Effect": "Deny", "Principal": "*", "Action": actions, "Resource": sprintf("%s/*", [bucket_arn])},
	{"Condition": condition},
)

denies := [
	{"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [bucket_arn, sprintf("%s/*", [bucket_arn])], "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
	blocking("DenyObjectWriteByNonService", "s3:PutObject", {"Bool": {"aws:PrincipalIsAWSService": "false"}}),
	{"Sid": "DenyObjectDeletion", "Effect": "Deny", "Principal": "*", "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"], "Resource": sprintf("%s/*", [bucket_arn])},
	blocking("DenyRetentionBeyondDefault", ["s3:PutObject", "s3:PutObjectRetention"], {"NumericGreaterThan": {"s3:object-lock-remaining-retention-days": "731"}}),
	blocking("DenyOtherLockMode", ["s3:PutObject", "s3:PutObjectRetention"], {"Null": {"s3:object-lock-mode": "false"}, "StringNotEquals": {"s3:object-lock-mode": "COMPLIANCE"}}),
	{"Sid": "DenyLegalHold", "Effect": "Deny", "Principal": "*", "Action": "s3:PutObjectLegalHold", "Resource": sprintf("%s/*", [bucket_arn])},
	blocking("DenyLegalHoldOnWrite", "s3:PutObject", {"Null": {"s3:object-lock-legal-hold": "false"}}),
	blocking("DenyEventHold", ["s3:PutObject", "s3:PutObjectRetention", "s3:ReplicateObject"], {"Null": {"s3:object-lock-event-hold": "false"}}),
]

replication_deny(accounts) := {
	"Sid": "DenyReplicationOutsideLandings",
	"Effect": "Deny",
	"Principal": "*",
	"Action": ["s3:ReplicateDelete", "s3:ReplicateObject", "s3:ReplicateTags"],
	"NotResource": [sprintf("%s/AWSLogs/%s/Config/*", [bucket_arn, a]) | some a in accounts],
}

trail_write := {
	"Sid": "AWSCloudTrailOrganizationWrite",
	"Effect": "Allow",
	"Principal": {"Service": "cloudtrail.amazonaws.com"},
	"Action": "s3:PutObject",
	"Resource": sprintf("%s/AWSLogs/o-abcdefghij/*", [bucket_arn]),
	"Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceArn": trail}},
}

# internal/landing の policy.tf の形。
config_write(account) := {
	"Sid": sprintf("AWSConfigBucketDelivery%s", [account]),
	"Effect": "Allow",
	"Principal": {"Service": "config.amazonaws.com"},
	"Action": "s3:PutObject",
	"Resource": sprintf("%s/AWSLogs/%s/Config/*", [landing_arn, account]),
	"Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceAccount": account}},
}

config_check(sid, action, accounts) := {
	"Sid": sid,
	"Effect": "Allow",
	"Principal": {"Service": "config.amazonaws.com"},
	"Action": action,
	"Resource": landing_arn,
	"Condition": {"StringEquals": {"aws:SourceAccount": accounts}},
}

landing_tls := {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [landing_arn, sprintf("%s/*", [landing_arn])], "Condition": {"Bool": {"aws:SecureTransport": "false"}}}

landing_statements(accounts) := array.concat(
	[landing_tls, config_check("AWSConfigBucketPermissionsCheck", "s3:GetBucketAcl", accounts), config_check("AWSConfigBucketExistenceCheck", "s3:ListBucket", accounts)],
	[config_write(a) | some a in accounts],
)

key_trail := {
	"Sid": "CloudTrailEncrypt",
	"Effect": "Allow",
	"Principal": {"Service": "cloudtrail.amazonaws.com"},
	"Action": "kms:GenerateDataKey*",
	"Resource": "*",
	"Condition": {"StringEquals": {"aws:SourceArn": [trail], "kms:EncryptionContext:aws:cloudtrail:arn": [trail]}},
}

key_config := {
	"Sid": "ConfigService",
	"Effect": "Allow",
	"Principal": {"Service": "config.amazonaws.com"},
	"Action": ["kms:Decrypt", "kms:GenerateDataKey"],
	"Resource": "*",
	"Condition": {"StringEquals": {"aws:SourceAccount": ["222222222222"]}},
}

# modules/kms の AccountKeyAdministration と CrossAccountDescribeKey の形。
key_admin := {
	"Sid": "AccountKeyAdministration",
	"Effect": "Allow",
	"Principal": {"AWS": "arn:aws:iam::111111111111:root"},
	"Action": ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:PutKeyPolicy"],
	"Resource": "*",
}

describe_key(accounts) := {
	"Sid": "CrossAccountDescribeKey",
	"Effect": "Allow",
	"Principal": {"AWS": [sprintf("arn:aws:iam::%s:root", [a]) | some a in accounts]},
	"Action": "kms:DescribeKey",
	"Resource": "*",
	"Condition": {"StringEquals": {"kms:RequestAlias": "alias/tabp-log-archive-audit"}},
}

change(address, after) := {"address": address, "type": "t", "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

lock(mode, days) := change(decl.object_lock_configuration, {"rule": [{"default_retention": [{"mode": mode, "days": days, "years": null}]}]})

lifecycle(days) := change(decl.lifecycle_configuration, {"rule": [
	{"id": "expire-after-retention", "status": "Enabled", "filter": [{"and": [], "tag": []}], "expiration": [{"days": days, "expired_object_delete_marker": false}]},
	{"id": "expire-delete-markers", "status": "Enabled", "expiration": [{"days": 0, "expired_object_delete_marker": true}]},
]})

bucket(enabled) := change(decl.bucket, {"object_lock_enabled": enabled, "arn": bucket_arn})

bucket_policy(statements) := change(decl.bucket_policy, {"policy": json.marshal({"Version": "2012-10-17", "Statement": statements})})

# Config のアカウント 222222222222 を受ける保管庫の policy。allows は Deny の後ろに足す文。
vault_policy(allows) := bucket_policy(array.concat(denies, array.concat([replication_deny(["222222222222"])], allows)))

landing_bucket(enabled) := change(decl.landing_bucket, {"object_lock_enabled": enabled, "arn": landing_arn})

landing_policy(statements) := change(decl.landing_bucket_policy, {"policy": json.marshal({"Version": "2012-10-17", "Statement": statements})})

# 受けの Bucket と、保管庫の複製の Deny を、同じ Config のアカウントで揃える。
landing_for(rcs, accounts) := replace(
	replace(rcs, landing_policy(landing_statements(accounts))),
	bucket_policy(array.concat(denies, [replication_deny(accounts), trail_write])),
)

# provider の plan の JSON は入れ子の block を列で持つ。
replication_rule := {
	"id": "config-to-vault",
	"status": "Enabled",
	"priority": 0,
	"prefix": "",
	"filter": [{"and": [], "prefix": "AWSLogs/", "tag": []}],
	"delete_marker_replication": [{"status": "Disabled"}],
	"existing_object_replication": [],
	"source_selection_criteria": [{"replica_modifications": [], "sse_kms_encrypted_objects": [{"status": "Enabled"}]}],
	"destination": [{
		"access_control_translation": [],
		"account": "",
		"bucket": bucket_arn,
		"encryption_configuration": [{"replica_kms_key_id": "arn:aws:kms:ap-northeast-1:111111111111:key/k"}],
		"metrics": [{"event_threshold": [], "status": "Enabled"}],
		"replication_time": [],
		"storage_class": "",
	}],
}

replication(rules) := change(decl.replication_configuration, {"role": "arn:aws:iam::111111111111:role/r", "rule": rules})

key_policy(statements) := change(decl.key_policy, {"key_id": "k", "policy": json.marshal({"Version": "2012-10-17", "Statement": statements})})

valid := [
	bucket(true),
	lock("COMPLIANCE", 731),
	lifecycle(731),
	vault_policy([trail_write]),
	key_policy([key_admin, key_trail, key_config, describe_key(["222222222222"])]),
	change(decl.metric_alarm, {"alarm_name": "a"}),
	landing_bucket(false),
	landing_policy(landing_statements(["222222222222"])),
	replication([replication_rule]),
]

replace(rcs, rc) := array.concat([x | some x in rcs; x.address != rc.address], [rc])

reader_decl := {"fixed": {"p": "222222222222"}, "shared": {"address": "data.aws_ssm_parameter.account_ids", "key": "security", "roots": ["log-archive-workload"]}, "optional_roots": ["p", "log-archive-workload"]}

msgs(rcs) := found if {
	found := p.deny with input as fixture.plan(rcs) with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": reader_decl}
}

ids(rcs) := {substring(m, 0, 16) | some m in msgs(rcs)}

# 同じ ID を持つ別の規則で通らないよう、規則に固有の文言で見る。
said(rcs, fragment) if {
	some m in msgs(rcs)
	contains(m, fragment)
}

test_pass_valid if {
	count(msgs(valid)) == 0
}

test_violation_declaration_missing if {
	found := p.deny with input as fixture.plan(valid) with data.policy_plan as {"audit_evidence": object.remove(decl, ["key_policy"])}
	some m in found
	contains(m, "宣言 audit_evidence.key_policy が無いか")
}

test_violation_declared_address_absent if {
	"[PLAN-AUDIT-00] " in ids([x | some x in valid; x.address != decl.lifecycle_configuration])
}

test_violation_lock_without_default_retention if {
	every rc in [
		change(decl.object_lock_configuration, {"rule": []}),
		change(decl.object_lock_configuration, {"rule": [{"default_retention": []}]}),
		lock("NONE", 731),
		lock("COMPLIANCE", 0),
	] {
		"[PLAN-AUDIT-01] " in ids(replace(valid, rc))
	}
}

test_violation_expiration_differs_from_retention if {
	every rc in [lifecycle(730), lifecycle(732)] {
		"[PLAN-AUDIT-01] " in ids(replace(valid, rc))
	}
}

test_violation_object_lock_disabled if {
	"[PLAN-AUDIT-04] " in ids(replace(valid, bucket(false)))
}

test_violation_allow_not_service_only if {
	every s in [
		json.patch(trail_write, [{"op": "replace", "path": "/Principal", "value": {"AWS": "arn:aws:iam::123456789012:role/r"}}]),
		json.patch(trail_write, [{"op": "replace", "path": "/Principal", "value": "*"}]),
		json.patch(trail_write, [{"op": "replace", "path": "/Principal", "value": {"Service": "cloudtrail.amazonaws.com", "AWS": "arn:aws:iam::123456789012:role/r"}}]),
	] {
		"[PLAN-AUDIT-02] " in ids(replace(valid, vault_policy([s])))
	}
}

test_violation_allow_source_not_limited if {
	every c in [
		{"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}},
		{"StringLike": {"aws:SourceArn": "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/*"}},
		{"StringEquals": {"aws:SourceAccount": "*"}},
		{"StringNotEquals": {"aws:SourceArn": trail}},
	] {
		s := json.patch(trail_write, [{"op": "replace", "path": "/Condition", "value": c}])
		"[PLAN-AUDIT-02] " in ids(replace(valid, vault_policy([s])))
	}
}

test_violation_required_deny_missing if {
	every i in numbers.range(0, count(denies) - 1) {
		rest := [d | some j, d in denies; j != i]
		"[PLAN-AUDIT-03] " in ids(replace(valid, bucket_policy(array.concat(rest, [replication_deny(["222222222222"]), trail_write]))))
	}
}

test_violation_deny_with_principal_exception if {
	every k in ["aws:PrincipalArn", "aws:userid", "AWS:PrincipalAccount", "aws:PrincipalOrgID"] {
		extra := {"Sid": "DenyExtra", "Effect": "Deny", "Principal": "*", "Action": "s3:GetObject", "Resource": sprintf("%s/*", [bucket_arn]), "Condition": {"StringNotEquals": {k: "x"}}}
		said(replace(valid, vault_policy([extra, trail_write])), "主体による例外")
	}
}

test_violation_deny_not_unconditional_shape if {
	every patch in [
		[{"op": "replace", "path": "/Principal", "value": {"AWS": "arn:aws:iam::123456789012:root"}}],
		[{"op": "replace", "path": "/Effect", "value": "Allow"}],
	] {
		s := json.patch(denies[2], patch)
		rest := [d | some j, d in denies; j != 2]
		"[PLAN-AUDIT-03] " in ids(replace(valid, bucket_policy(array.concat(rest, [s, replication_deny(["222222222222"]), trail_write]))))
	}
}

test_violation_deny_values_differ_from_retention if {
	every rc in [lock("GOVERNANCE", 731), lock("COMPLIANCE", 365)] {
		"[PLAN-AUDIT-03] " in ids(replace(replace(valid, rc), lifecycle(rc.change.after.rule[0].default_retention[0].days)))
	}
}

test_violation_trail_mismatch if {
	other := json.patch(key_trail, [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceArn", "value": ["arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/other"]}])
	"[PLAN-AUDIT-05] " in ids(replace(valid, key_policy([other, key_config])))
}

test_pass_trail_match_across_statements if {
	describe := {
		"Sid": "CloudTrailDescribeKey",
		"Effect": "Allow",
		"Principal": {"Service": "cloudtrail.amazonaws.com"},
		"Action": "kms:DescribeKey",
		"Resource": "*",
		"Condition": {"StringEquals": {"aws:SourceArn": [trail]}},
	}
	count(msgs(replace(valid, key_policy([key_admin, key_trail, describe, key_config, describe_key(["222222222222"])])))) == 0
}

test_violation_expiration_not_whole_bucket if {
	rc := change(decl.lifecycle_configuration, {"rule": [{"id": "x", "status": "Enabled", "filter": [{"and": [], "prefix": "AWSLogs/", "tag": []}], "expiration": [{"days": 731}]}]})
	"[PLAN-AUDIT-01] " in ids(replace(valid, rc))
}

test_violation_metric_alarm_absent if {
	"[PLAN-AUDIT-00] " in ids([x | some x in valid; x.address != decl.metric_alarm])
}

# 条件の演算子やキーが欠けた Deny、Action・Resource・Condition をすり替えた Deny は、Sid が在っても落ちる。
test_violation_deny_shape_altered if {
	every pair in [
		[0, [{"op": "replace", "path": "/Condition/Bool/aws:SecureTransport", "value": "true"}]],
		[0, [{"op": "replace", "path": "/Condition", "value": {}}]],
		[0, [{"op": "replace", "path": "/Resource", "value": sprintf("%s/*", [bucket_arn])}]],
		[2, [{"op": "replace", "path": "/Action", "value": "s3:GetObject"}]],
		[3, [{"op": "replace", "path": "/Condition", "value": {"NumericLessThan": {"s3:object-lock-remaining-retention-days": "731"}}}]],
		[3, [{"op": "remove", "path": "/Condition"}]],
		[4, [{"op": "replace", "path": "/Condition", "value": {"Null": {"s3:object-lock-mode": "false"}}}]],
		[6, [{"op": "replace", "path": "/Condition/Null/s3:object-lock-legal-hold", "value": "true"}]],
	] {
		i := pair[0]
		altered := json.patch(denies[i], pair[1])
		rest := [d | some j, d in denies; j != i]
		"[PLAN-AUDIT-03] " in ids(replace(valid, bucket_policy(array.concat(rest, [altered, replication_deny(["222222222222"]), trail_write]))))
	}
}

test_violation_policy_unreadable if {
	"[PLAN-AUDIT-03] " in ids(replace(valid, change(decl.bucket_policy, {"policy": "not json"})))
	"[PLAN-AUDIT-05] " in ids(replace(valid, change(decl.key_policy, {"policy": "not json"})))
}

test_violation_bucket_arn_unknown if {
	"[PLAN-AUDIT-03] " in ids(replace(valid, change(decl.bucket, {"object_lock_enabled": true})))
}

test_violation_no_trail_on_either_side if {
	"[PLAN-AUDIT-05] " in ids(replace(replace(valid, vault_policy([])), key_policy([key_config])))
}

test_violation_config_accounts_differ if {
	other := json.patch(key_config, [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": ["333333333333"]}])
	"[PLAN-AUDIT-05] " in ids(replace(valid, key_policy([key_trail, other])))
}

test_violation_each_declaration_missing_or_not_string if {
	every key, _ in decl {
		every bad in [null, 1, "", ["x"]] {
			found := p.deny with input as fixture.plan(valid) with data.policy_plan as {"audit_evidence": object.union(decl, {key: bad})}
			some m in found
			contains(m, sprintf("宣言 audit_evidence.%s が無いか", [key]))
		}
		found_missing := p.deny with input as fixture.plan(valid) with data.policy_plan as {"audit_evidence": object.remove(decl, [key])}
		some m2 in found_missing
		contains(m2, sprintf("宣言 audit_evidence.%s が無いか", [key]))
	}
}

test_violation_whole_declaration_absent if {
	found := p.deny with input as fixture.plan(valid) with data.policy_plan as {}
	count({m | some m in found; startswith(m, "[PLAN-AUDIT-00] 宣言 audit_evidence.")}) == count(decl)
}

test_violation_each_declared_address_absent if {
	every _, address in decl {
		said([x | some x in valid_full; x.address != address], sprintf("宣言した %s が入力にありません", [address]))
	}
}

test_violation_declared_address_without_after if {
	gone := {"address": decl.bucket_policy, "type": "t", "change": {"actions": ["create"], "after": null, "after_unknown": {}}}
	said(replace(valid, gone), sprintf("宣言した %s が入力にありません", [decl.bucket_policy]))
}

test_violation_retention_degenerate_shapes if {
	every rule in [
		[{"default_retention": [{"mode": "COMPLIANCE", "days": 731}]}, {"default_retention": [{"mode": "COMPLIANCE", "days": 731}]}],
		[{"default_retention": [{"mode": "COMPLIANCE", "days": 731}, {"mode": "COMPLIANCE", "days": 731}]}],
		[{"default_retention": [{"mode": "COMPLIANCE", "days": null, "years": 2}]}],
		[{"default_retention": [{"mode": "COMPLIANCE", "days": "731"}]}],
	] {
		said(replace(valid, change(decl.object_lock_configuration, {"rule": rule})), "既定の保持を1つ持ちません")
	}
}

test_pass_governance_one_day if {
	rcs := replace(replace(valid, lock("GOVERNANCE", 1)), lifecycle(1))
	altered := [d | some d in denies; not d.Sid in {"DenyRetentionBeyondDefault", "DenyOtherLockMode"}]
	retention := json.patch(denies[3], [{"op": "replace", "path": "/Condition/NumericGreaterThan/s3:object-lock-remaining-retention-days", "value": "1"}])
	mode := json.patch(denies[4], [{"op": "replace", "path": "/Condition/StringNotEquals/s3:object-lock-mode", "value": "GOVERNANCE"}])
	count(msgs(replace(rcs, bucket_policy(array.concat(altered, [retention, mode, replication_deny(["222222222222"]), trail_write]))))) == 0
}

test_violation_no_effective_expiration if {
	disabled := change(decl.lifecycle_configuration, {"rule": [{"id": "x", "status": "Disabled", "filter": [{"and": [], "tag": []}], "expiration": [{"days": 731}]}]})
	two := change(decl.lifecycle_configuration, {"rule": [
		{"id": "a", "status": "Enabled", "filter": [{"and": [], "tag": []}], "expiration": [{"days": 731}]},
		{"id": "b", "status": "Enabled", "filter": [{"and": [], "tag": []}], "expiration": [{"days": 800}]},
	]})
	none := change(decl.lifecycle_configuration, {"rule": []})
	every rc in [disabled, two, none] {
		said(replace(valid, rc), "現行版の失効の日数")
	}
}

test_violation_expiration_filter_shapes if {
	every f in [
		[{"and": [], "prefix": "AWSLogs/", "tag": []}],
		[{"and": [], "tag": [{"key": "k", "value": "v"}]}],
		[{"and": [{"prefix": "x"}], "tag": []}],
		[],
		[{"and": [], "tag": []}, {"and": [], "tag": []}],
	] {
		rc := change(decl.lifecycle_configuration, {"rule": [{"id": "x", "status": "Enabled", "filter": f, "expiration": [{"days": 731}]}]})
		said(replace(valid, rc), "Bucket 全体に掛かりません")
	}
}

test_pass_expiration_filter_empty_values if {
	rc := change(decl.lifecycle_configuration, {"rule": [{"id": "x", "status": "Enabled", "filter": [{"and": [], "prefix": "", "object_size_greater_than": null, "tag": []}], "expiration": [{"days": 731}]}]})
	count(msgs(replace(valid, rc))) == 0
}

test_violation_object_lock_flag_missing if {
	every after in [{"arn": bucket_arn}, {"arn": bucket_arn, "object_lock_enabled": null}] {
		said(replace(valid, change(decl.bucket, after)), "Object Lock を有効にしていません")
	}
}

test_violation_source_partly_wildcard if {
	c := {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceArn": [trail, "*"]}}
	s := json.patch(trail_write, [{"op": "replace", "path": "/Condition", "value": c}])
	said(replace(valid, vault_policy([s])), "wildcard と policy 変数の無い値に限っていません")
}

test_violation_allow_with_not_principal if {
	s := json.patch(trail_write, [{"op": "add", "path": "/NotPrincipal", "value": {"AWS": "arn:aws:iam::123456789012:root"}}])
	said(replace(valid, vault_policy([s])), "サービス principal だけを名指す文でも、調査用の role の読み取りの文でもありません")
}

test_violation_each_deny_altered if {
	every i, d in denies {
		every patch in [
			[{"op": "replace", "path": "/Action", "value": "s3:GetObject"}],
			[{"op": "replace", "path": "/Resource", "value": bucket_arn}],
			[{"op": "add", "path": "/Condition", "value": {"Bool": {"aws:SecureTransport": "true"}}}],
			[{"op": "add", "path": "/NotAction", "value": "s3:GetObject"}],
			[{"op": "add", "path": "/NotResource", "value": bucket_arn}],
		] {
			altered := json.patch(d, patch)
			rest := [x | some j, x in denies; j != i]
			said(replace(valid, bucket_policy(array.concat(rest, [altered, replication_deny(["222222222222"]), trail_write]))), sprintf("の Deny %s が、Principal", [d.Sid]))
		}
	}
}

test_violation_policy_missing if {
	said(replace(valid, change(decl.bucket_policy, {})), "policy が plan で決まらないか")
	said(replace(valid, change(decl.bucket_policy, {"policy": 1})), "policy が plan で決まらないか")
	said(replace(valid, change(decl.key_policy, {})), "policy が plan で決まらないか")
}

test_violation_trail_only_on_bucket_side if {
	said(replace(valid, key_policy([key_config])), "trail")
	said(replace(valid, key_policy([key_config])), "一致しません")
}

test_violation_config_only_on_one_side if {
	said(replace(valid, key_policy([key_trail])), "Config のアカウント")
	said(replace(valid, landing_policy([landing_tls])), "Config のアカウント")
}

# 受けの Bucket と鍵の両方が Config を持たなければ 05 は一致と読むので、06 が落とす。
test_violation_landing_without_config_allow if {
	rcs := replace(landing_for(valid, []), key_policy([key_admin, key_trail]))
	ids(rcs) == {"[PLAN-AUDIT-06] "}
	said(rcs, "が、Config に書き込みを許していません")
}

# 形を見る Deny の一覧と、欠落を見る Sid の一覧が食い違うと、片方にだけある Deny は黙って検査の外に出る。
test_pass_expected_denies_match_required_sids if {
	sids := {sid | some sid, _ in p.expected_denies} with input as fixture.plan(valid) with data.policy_plan as {"audit_evidence": decl}
	sids == p.required_denies
	count(sids) == 8
}

# 同じ変数を Bucket Policy と Key Policy の両方に置くと 05 は一致と読むので、02 だけが落とす。
test_violation_source_policy_variable if {
	v := "arn:aws:cloudtrail:ap-northeast-1:${aws:SourceAccount}:trail/tabp-org"
	s := json.patch(trail_write, [{"op": "replace", "path": "/Condition", "value": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceArn": v}}}])
	k := json.patch(key_trail, [{"op": "replace", "path": "/Condition", "value": {"StringEquals": {"aws:SourceArn": [v], "kms:EncryptionContext:aws:cloudtrail:arn": [v]}}}])
	both := replace(replace(valid, vault_policy([s])), key_policy([key_admin, k, key_config, describe_key(["222222222222"])]))
	ids(both) == {"[PLAN-AUDIT-02] "}
	said(both, "wildcard と policy 変数の無い値に限っていません")

	c := json.patch(trail_write, [{"op": "replace", "path": "/Condition", "value": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceArn": [trail, "${aws:SourceArn}"]}}}])
	mixed := replace(valid, vault_policy([c]))
	"[PLAN-AUDIT-02] " in ids(mixed)
	said(mixed, "wildcard と policy 変数の無い値に限っていません")
}

test_violation_source_question_wildcard if {
	c := {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceArn": [trail, "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-or?"]}}
	s := json.patch(trail_write, [{"op": "replace", "path": "/Condition", "value": c}])
	said(replace(valid, vault_policy([s])), "wildcard と policy 変数の無い値に限っていません")
}

test_violation_source_not_string if {
	c := json.patch(trail_write, [{"op": "replace", "path": "/Condition", "value": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceArn": 1}}}])
	said(replace(valid, vault_policy([c])), "wildcard と policy 変数の無い値に限っていません")
}

# 作成の plan の形（Bucket の arn・id が plan で決まらない）。
created(address, after, unknown) := {"address": address, "type": "t", "change": {"actions": ["create"], "after": after, "after_unknown": unknown}}

created_bucket := created(decl.bucket, {"object_lock_enabled": true, "bucket": "tabp-log-archive-audit-123456789012-ap-northeast-1-an"}, {"arn": true, "id": true})

test_pass_bucket_arn_from_name_on_create if {
	count(msgs(replace(valid, created_bucket))) == 0
}

test_violation_bucket_arn_from_name_differs_on_create if {
	other := created(decl.bucket, {"object_lock_enabled": true, "bucket": "tabp-other-123456789012-ap-northeast-1-an"}, {"arn": true, "id": true})
	said(replace(valid, other), "Deny DenyInsecureTransport が")
}

# 名前を組む partition は、鍵のアカウントへの委任から1つに決まらなければ組まない。
test_violation_bucket_arn_partition_undetermined_on_create if {
	every ks in [
		[key_trail, key_config, describe_key(["222222222222"])],
		[key_admin, json.patch(key_admin, [{"op": "replace", "path": "/Principal/AWS", "value": "arn:aws-cn:iam::111111111111:root"}]), key_trail, key_config, describe_key(["222222222222"])],
	] {
		said(replace(replace(valid, created_bucket), key_policy(ks)), "の ARN が plan で決まらないので")
	}
}

test_violation_bucket_name_unknown_on_create if {
	rc := created(decl.bucket, {"object_lock_enabled": true}, {"arn": true, "id": true, "bucket": true})
	said(replace(valid, rc), "の ARN が plan で決まらないので")
}

# Config の配信元のうち鍵の外のアカウントは、すべて DescribeKey を受ける。
test_violation_describe_key_misses_config_account if {
	every ks in [
		[key_admin, key_trail, key_config],
		[key_admin, key_trail, key_config, describe_key(["333333333333"])],
	] {
		said(replace(valid, key_policy(ks)), "に、module.a.module.archive_key.aws_kms_key_policy.this が kms:DescribeKey を許していません")
	}
}

# Config の外は、組織の trail を作るアカウントの1つまで。どのアカウントかは Unit Test が入力から固定する。
test_pass_describe_key_with_zero_or_one_outside_config if {
	every ks in [
		[key_admin, key_trail, key_config, describe_key(["222222222222"])],
		[key_admin, key_trail, key_config, describe_key(["222222222222", "333333333333"])],
	] {
		count(msgs(replace(valid, key_policy(ks)))) == 0
	}
}

# Config が鍵のアカウントからだけ配信するとき、DescribeKey の文は trail を作るアカウントだけを持つ。
test_pass_describe_key_only_trail_creator_with_own_config if {
	kc := json.patch(key_config, [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": ["111111111111"]}])
	rcs := replace(landing_for(valid, ["111111111111"]), key_policy([key_admin, key_trail, kc, describe_key(["333333333333"])]))
	count(msgs(rcs)) == 0
}

test_violation_describe_key_with_two_outside_config if {
	said(replace(valid, key_policy([key_admin, key_trail, key_config, describe_key(["222222222222", "333333333333", "444444444444"])])), "Config の外のアカウント")
}

two_config_accounts := ["111111111111", "222222222222"]

key_config_two := json.patch(key_config, [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": two_config_accounts}])

test_pass_describe_key_accounts_match_config_on_create if {
	rcs := replace(landing_for(replace(valid, created_bucket), two_config_accounts), key_policy([key_admin, key_trail, key_config_two, describe_key(["222222222222"])]))
	count(msgs(rcs)) == 0
}

# 鍵のアカウント自身の Config の配信は、DescribeKey の文に数えない（root への委任が持つ）。
test_violation_describe_key_accounts_with_own_config if {
	every ks in [
		[key_admin, key_trail, key_config_two, describe_key(two_config_accounts)],
		[key_admin, key_trail, key_config_two, describe_key(["111111111111"])],
	] {
		said(replace(landing_for(valid, two_config_accounts), key_policy(ks)), "[PLAN-AUDIT-05]")
	}
}

# 05 の Config のアカウントは、保管庫ではなく受けの Bucket の policy から読む。
test_violation_landing_config_accounts_differ_from_key if {
	said(landing_for(valid, ["333333333333"]), sprintf("[PLAN-AUDIT-05] %s が書き込みを許す Config のアカウント {\"333333333333\"} と", [decl.landing_bucket_policy]))
}

said06(rcs, fragment) if {
	some m in msgs(rcs)
	startswith(m, "[PLAN-AUDIT-06] ")
	contains(m, fragment)
}

test_violation_vault_allows_config if {
	vault_config := json.patch(config_write("222222222222"), [{"op": "replace", "path": "/Resource", "value": sprintf("%s/AWSLogs/222222222222/Config/*", [bucket_arn])}])
	rcs := replace(valid, vault_policy([trail_write, vault_config]))
	ids(rcs) == {"[PLAN-AUDIT-06] "}
	said06(rcs, "の Allow AWSConfigBucketDelivery222222222222 が Config に書き込みを許しています")
}

# Config は Object Lock の既定の保持を持つ Bucket へ配信できない。
test_violation_landing_object_lock_not_disabled if {
	every after in [
		{"object_lock_enabled": true, "arn": landing_arn},
		{"object_lock_enabled": null, "arn": landing_arn},
		{"arn": landing_arn},
	] {
		said06(replace(valid, change(decl.landing_bucket, after)), "が Object Lock を無効にしていません")
	}
}

test_violation_landing_allow_not_service_only if {
	every patch in [
		[{"op": "replace", "path": "/Principal", "value": {"AWS": "arn:aws:iam::123456789012:role/r"}}],
		[{"op": "replace", "path": "/Principal", "value": "*"}],
		[{"op": "replace", "path": "/Principal", "value": {"Service": "config.amazonaws.com", "AWS": "arn:aws:iam::123456789012:role/r"}}],
		[{"op": "add", "path": "/NotPrincipal", "value": {"AWS": "arn:aws:iam::123456789012:root"}}],
	] {
		s := json.patch(config_write("222222222222"), patch)
		said06(replace(valid, landing_policy(array.concat(landing_statements(["222222222222"]), [s]))), "サービス principal だけを名指していません")
	}
}

test_violation_landing_allow_source_not_limited if {
	every c in [
		{"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}},
		{"StringEquals": {"aws:SourceAccount": "*"}},
		{"StringLike": {"aws:SourceAccount": "22222222222?"}},
		{"StringEquals": {"aws:SourceAccount": ["222222222222", "${aws:PrincipalAccount}"]}},
		{"StringEquals": {"aws:SourceAccount": 222222222222}},
		{"StringNotEquals": {"aws:SourceAccount": "222222222222"}},
	] {
		s := json.patch(config_write("222222222222"), [{"op": "replace", "path": "/Condition", "value": c}])
		said06(replace(valid, landing_policy([landing_tls, s])), "wildcard と policy 変数の無い値に限っていません")
	}
}

test_violation_landing_policy_unreadable if {
	every after in [{}, {"policy": 1}, {"policy": "not json"}] {
		said06(replace(valid, change(decl.landing_bucket_policy, after)), "policy が plan で決まらないか")
	}
}

replication_deny_said(rcs) if said06(rcs, "の Deny DenyReplicationOutsideLandings が")

test_violation_replication_deny_missing_or_altered if {
	d := replication_deny(["222222222222"])
	every s in [
		[],
		[replication_deny(["333333333333"])],
		[replication_deny(two_config_accounts)],
		[replication_deny([])],
		[json.patch(d, [{"op": "add", "path": "/Condition", "value": {"Bool": {"aws:PrincipalIsAWSService": "false"}}}])],
		[json.patch(d, [{"op": "remove", "path": "/NotResource"}, {"op": "add", "path": "/Resource", "value": sprintf("%s/*", [bucket_arn])}])],
		[json.patch(d, [{"op": "add", "path": "/Resource", "value": sprintf("%s/*", [bucket_arn])}])],
		[json.patch(d, [{"op": "replace", "path": "/Action", "value": ["s3:ReplicateObject", "s3:ReplicateTags"]}])],
		[json.patch(d, [{"op": "replace", "path": "/Principal", "value": {"AWS": "arn:aws:iam::111111111111:root"}}])],
		[json.patch(d, [{"op": "replace", "path": "/Effect", "value": "Allow"}])],
		[json.patch(d, [{"op": "add", "path": "/NotPrincipal", "value": {"AWS": "arn:aws:iam::111111111111:root"}}])],
		[json.patch(d, [{"op": "add", "path": "/NotAction", "value": "s3:GetObject"}])],
	] {
		replication_deny_said(replace(valid, bucket_policy(array.concat(denies, array.concat(s, [trail_write])))))
	}
}

# 複製で届く object の保留は、書き込みと同じ Deny が拒む。
test_violation_event_hold_without_replicate_object if {
	i := 7
	denies[i].Sid == "DenyEventHold"
	altered := json.patch(denies[i], [{"op": "replace", "path": "/Action", "value": ["s3:PutObject", "s3:PutObjectRetention"]}])
	rest := [d | some j, d in denies; j != i]
	said(replace(valid, bucket_policy(array.concat(rest, [altered, replication_deny(["222222222222"]), trail_write]))), "[PLAN-AUDIT-03] module.a.module.archive.aws_s3_bucket_policy.this の Deny DenyEventHold が")
}

replication_rule_said(rcs) if said06(rcs, "の SSE-KMS の object を保管庫")

test_violation_replication_rule_altered if {
	every patch in [
		[{"op": "replace", "path": "/status", "value": "Disabled"}],
		[{"op": "replace", "path": "/filter/0/prefix", "value": ""}],
		[{"op": "replace", "path": "/filter/0/prefix", "value": "AWSLogs/222222222222/"}],
		[{"op": "replace", "path": "/filter", "value": []}],
		[{"op": "replace", "path": "/delete_marker_replication/0/status", "value": "Enabled"}],
		[{"op": "replace", "path": "/delete_marker_replication", "value": []}],
		[{"op": "replace", "path": "/source_selection_criteria/0/sse_kms_encrypted_objects/0/status", "value": "Disabled"}],
		[{"op": "replace", "path": "/source_selection_criteria", "value": []}],
		[{"op": "replace", "path": "/destination/0/bucket", "value": landing_arn}],
		[{"op": "replace", "path": "/destination/0/replication_time", "value": [{"status": "Enabled", "time": [{"minutes": 15}]}]}],
		[{"op": "replace", "path": "/destination/0/metrics/0/status", "value": "Disabled"}],
		[{"op": "replace", "path": "/destination/0/metrics", "value": []}],
		[{"op": "replace", "path": "/destination/0/encryption_configuration", "value": []}],
		[{"op": "add", "path": "/destination/-", "value": replication_rule.destination[0]}],
	] {
		replication_rule_said(replace(valid, replication([json.patch(replication_rule, patch)])))
	}
}

test_violation_replication_rule_count if {
	every rules in [[], [replication_rule, json.patch(replication_rule, [{"op": "replace", "path": "/id", "value": "other"}])]] {
		replication_rule_said(replace(valid, replication(rules)))
	}
}

# Config の配信元が無い instance: 受けの Bucket の3つが無く、保管庫はすべての複製を拒み、鍵は Config に許さない。
replication_denied_for_all := {
	"Sid": "DenyReplicationOutsideLandings",
	"Effect": "Deny",
	"Principal": "*",
	"Action": ["s3:ReplicateDelete", "s3:ReplicateObject", "s3:ReplicateTags"],
	"Resource": sprintf("%s/*", [bucket_arn]),
}

without_landing := [x |
	some x in replace(replace(valid, bucket_policy(array.concat(denies, [replication_denied_for_all, trail_write]))), key_policy([key_admin, key_trail, describe_key(["333333333333"])]))
	not x.address in {decl.landing_bucket, decl.landing_bucket_policy, decl.replication_configuration}
]

test_pass_without_landing if {
	count(msgs(without_landing)) == 0
}

test_violation_without_landing_replication_not_denied_for_all if {
	every s in [
		replication_deny(["222222222222"]),
		json.patch(replication_denied_for_all, [{"op": "add", "path": "/Condition", "value": {"Bool": {"aws:SecureTransport": "true"}}}]),
		json.patch(replication_denied_for_all, [{"op": "replace", "path": "/Action", "value": ["s3:ReplicateObject"]}]),
	] {
		rcs := replace(without_landing, bucket_policy(array.concat(denies, [s, trail_write])))
		said(rcs, "受けの Bucket が無いのに")
	}
	said(replace(without_landing, bucket_policy(array.concat(denies, [trail_write]))), "受けの Bucket が無いのに")
}

test_violation_landing_partially_absent if {
	every key in ["landing_bucket", "landing_bucket_policy", "replication_configuration"] {
		said([x | some x in valid; x.address != decl[key]], "受けの Bucket のほかの構成物は在ります")
	}
}

test_violation_without_landing_key_open_to_config if {
	rcs := replace(without_landing, key_policy([key_admin, key_trail, key_config, describe_key(["333333333333"])]))
	said(rcs, "が暗号化を許すアカウント")
}

test_violation_without_landing_extra_describe_key if {
	rcs := replace(without_landing, key_policy([key_admin, key_trail, describe_key(["222222222222", "333333333333"])]))
	said(rcs, "組織の trail を作る鍵の外の1つのアカウントに限られていません")
}

detector := "arn:aws:guardduty:ap-northeast-1:444444444444:detector/aaaa"

guardduty_write(detectors) := {
	"Sid": "AWSGuardDutyWrite",
	"Effect": "Allow",
	"Principal": {"Service": "guardduty.amazonaws.com"},
	"Action": "s3:PutObject",
	"Resource": sprintf("%s/*", [guardduty_arn]),
	"Condition": {"StringEquals": {"aws:SourceAccount": "444444444444", "aws:SourceArn": detectors}},
}

key_guardduty(detectors) := {
	"Sid": "GuardDutyEncrypt",
	"Effect": "Allow",
	"Principal": {"Service": "guardduty.amazonaws.com"},
	"Action": "kms:GenerateDataKey",
	"Resource": "*",
	"Condition": {"StringEquals": {"aws:SourceAccount": ["444444444444"], "aws:SourceArn": detectors}},
}

guardduty_location(detectors) := json.patch(guardduty_write(detectors), [
	{"op": "replace", "path": "/Sid", "value": "AWSGuardDutyGetBucketLocation"},
	{"op": "replace", "path": "/Action", "value": "s3:GetBucketLocation"},
	{"op": "replace", "path": "/Resource", "value": guardduty_arn},
])

guardduty_list(detectors) := json.patch(guardduty_location(detectors), [
	{"op": "replace", "path": "/Sid", "value": "AWSGuardDutyListBucket"},
	{"op": "replace", "path": "/Action", "value": "s3:ListBucket"},
])

vault_key := "arn:aws:kms:ap-northeast-1:123456789012:key/k"

guardduty_deny(sid, key, value) := {
	"Sid": sid,
	"Effect": "Deny",
	"Principal": {"Service": "guardduty.amazonaws.com"},
	"Action": "s3:PutObject",
	"Resource": sprintf("%s/*", [guardduty_arn]),
	"Condition": {"StringNotEquals": {key: value}},
}

guardduty_denies := [
	guardduty_deny("DenyGuardDutyUnencryptedObjectUploads", "s3:x-amz-server-side-encryption", "aws:kms"),
	guardduty_deny("DenyGuardDutyIncorrectEncryptionHeader", "s3:x-amz-server-side-encryption-aws-kms-key-id", vault_key),
]

# internal/landing の policy.tf の、GuardDuty の受けの Bucket の形。folder は書き込みを許す detector のリージョンから組む。
folder_writer := "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"

guardduty_regions(statements) := {split(d, ":")[3] |
	some st in statements
	st.Sid == "AWSGuardDutyWrite"
	some d in object.get(object.get(st.Condition, "StringEquals", {}), "aws:SourceArn", [])
}

folder_deny(regions) := {
	"Sid": "DenyFolderWriterOutsideFolders",
	"Effect": "Deny",
	"Principal": "*",
	"Action": "s3:PutObject",
	"NotResource": sort([sprintf("%s/AWSLogs/444444444444/GuardDuty/%s/", [guardduty_arn, r]) | some r in regions]),
	"Condition": {"ArnEquals": {"aws:PrincipalArn": folder_writer}},
}

guardduty_base(regions) := [
	{"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [guardduty_arn, sprintf("%s/*", [guardduty_arn])], "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
	{"Sid": "DenyObjectWriteByNonService", "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject", "Resource": sprintf("%s/*", [guardduty_arn]), "Condition": {"Bool": {"aws:PrincipalIsAWSService": "false"}, "ArnNotEquals": {"aws:PrincipalArn": folder_writer}}},
	{"Sid": "DenyObjectDeletion", "Effect": "Deny", "Principal": "*", "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"], "Resource": sprintf("%s/*", [guardduty_arn])},
	folder_deny(regions),
]

guardduty_landing_policy_raw(statements) := change(decl.guardduty_landing_bucket_policy, {"policy": json.marshal({"Version": "2012-10-17", "Statement": statements})})

guardduty_landing_policy(statements) := guardduty_landing_policy_raw(array.concat(guardduty_base(guardduty_regions(statements)), statements))

guardduty_landing_bucket(enabled) := change(decl.guardduty_landing_bucket, {"object_lock_enabled": enabled, "bucket": "tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an", "arn": guardduty_arn})

guardduty_replication(rules) := change(decl.guardduty_replication_configuration, {"role": "arn:aws:iam::111111111111:role/g", "rule": rules})

guardduty_replication_rule := json.patch(replication_rule, [
	{"op": "replace", "path": "/id", "value": "guardduty-to-vault"},
	{"op": "replace", "path": "/filter/0/prefix", "value": "AWSLogs/444444444444/GuardDuty/"},
])

vault_replication_deny_both := json.patch(replication_deny(["222222222222"]), [{"op": "add", "path": "/NotResource/-", "value": sprintf("%s/AWSLogs/444444444444/GuardDuty/*", [bucket_arn])}])

# Config と GuardDuty の受けの Bucket を持つ instance。GuardDuty の受けの Bucket Policy は、各テストが足す。
valid_gd := array.concat(
	replace(valid, bucket_policy(array.concat(denies, [vault_replication_deny_both, trail_write]))),
	[guardduty_landing_bucket(false), guardduty_replication([guardduty_replication_rule]), guardduty_lifecycle(0)],
)

# provider の plan の JSON の、GuardDuty の受けの Bucket の lifecycle（internal/landing の main.tf）。size は失効の filter の大きさ。
guardduty_lifecycle(size) := change(decl.guardduty_lifecycle_configuration, {"rule": [
	{"id": "expire-after-replication", "status": "Enabled", "filter": [{"and": [], "object_size_greater_than": size, "object_size_less_than": null, "prefix": "", "tag": []}], "expiration": [{"days": 1, "expired_object_delete_marker": false}]},
	{"id": "expire-delete-markers", "status": "Enabled", "filter": [{"and": [], "object_size_greater_than": null, "object_size_less_than": null, "prefix": "", "tag": []}], "expiration": [{"days": 0, "expired_object_delete_marker": true}]},
	{"id": "abort-incomplete-multipart-upload", "status": "Enabled", "filter": [{"and": [], "object_size_greater_than": null, "object_size_less_than": null, "prefix": "", "tag": []}], "abort_incomplete_multipart_upload": [{"days_after_initiation": 1}], "expiration": []},
]})

guardduty_bucket(location, write) := guardduty_landing_policy(array.concat(guardduty_denies, [guardduty_location(location), guardduty_write(write)]))

with_guardduty_parts(location, write, key_detectors) := replace(
	replace(valid_gd, guardduty_bucket(location, write)),
	key_policy([key_admin, key_trail, key_config, key_guardduty(key_detectors), describe_key(["222222222222"])]),
)

with_guardduty(bucket_detectors, key_detectors) := with_guardduty_parts(bucket_detectors, bucket_detectors, key_detectors)

test_pass_guardduty_match if {
	count(msgs(with_guardduty([detector], [detector]))) == 0
}

test_violation_guardduty_bucket_without_key if {
	said(replace(valid_gd, guardduty_bucket([detector], [detector])), "が書き込みを許す GuardDuty の detector")
}

other_detector := "arn:aws:guardduty:us-east-1:444444444444:detector/bbbb"

test_violation_guardduty_location_wider_than_write if {
	said(with_guardduty_parts([detector, other_detector], [detector], [detector, other_detector]), "が書き込みを許す GuardDuty の detector")
}

test_violation_guardduty_write_wider_than_location if {
	said(with_guardduty_parts([detector], [detector, other_detector], [detector, other_detector]), "Bucket の位置の読み取りを許す GuardDuty の detector")
}

no_arn(st) := json.patch(st, [{"op": "remove", "path": "/Condition/StringEquals/aws:SourceArn"}])

test_violation_guardduty_without_source_arn if {
	rcs := replace(
		replace(valid_gd, guardduty_landing_policy(array.concat(guardduty_denies, [no_arn(guardduty_location([detector])), no_arn(guardduty_write([detector]))]))),
		key_policy([key_admin, key_trail, key_config, no_arn(key_guardduty([detector])), describe_key(["222222222222"])]),
	)
	said(rcs, "が、aws:SourceArn で detector を名指していません")
}

test_violation_guardduty_without_encryption_denies if {
	every sid in ["DenyGuardDutyUnencryptedObjectUploads", "DenyGuardDutyIncorrectEncryptionHeader"] {
		rcs := replace(
			replace(valid_gd, guardduty_landing_policy(array.concat([d | some d in guardduty_denies; d.Sid != sid], [guardduty_location([detector]), guardduty_write([detector])]))),
			key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])]),
		)
		said(rcs, sprintf("の Deny %s が", [sid]))
	}
}

test_violation_guardduty_encryption_deny_widened if {
	widened := json.patch(guardduty_denies[1], [{"op": "replace", "path": "/Condition/StringNotEquals/s3:x-amz-server-side-encryption-aws-kms-key-id", "value": "*"}])
	rcs := replace(
		replace(valid_gd, guardduty_landing_policy([guardduty_denies[0], widened, guardduty_location([detector]), guardduty_write([detector])])),
		key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])]),
	)
	said(rcs, "の Deny DenyGuardDutyIncorrectEncryptionHeader が")
}

test_violation_guardduty_key_without_bucket if {
	said(replace(valid, key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])])), "が書き込みを許す GuardDuty の detector")
}

test_violation_guardduty_mismatch if {
	said(with_guardduty([detector], ["arn:aws:guardduty:us-east-1:444444444444:detector/bbbb"]), "が書き込みを許す GuardDuty の detector")
}

guardduty_with_denies(denies) := replace(
	replace(valid_gd, guardduty_landing_policy(array.concat(denies, [guardduty_location([detector]), guardduty_write([detector])]))),
	key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])]),
)

test_violation_guardduty_deny_shape if {
	every patch in [
		[{"op": "replace", "path": "/Principal", "value": "*"}],
		[{"op": "replace", "path": "/Resource", "value": sprintf("%s/AWSLogs/444444444444/GuardDuty/*", [bucket_arn])}],
		[{"op": "replace", "path": "/Action", "value": ["s3:PutObject", "s3:PutObjectRetention"]}],
		[{"op": "replace", "path": "/Effect", "value": "Allow"}],
	] {
		every k in [0, 1] {
			broken := json.patch(guardduty_denies[k], patch)
			rest := [d | some j, d in guardduty_denies; j != k]
			said(guardduty_with_denies(array.concat(rest, [broken])), sprintf("の Deny %s が", [guardduty_denies[k].Sid]))
		}
	}
}

test_violation_guardduty_deny_condition if {
	every cond in [
		{"StringNotEquals": {"s3:x-amz-server-side-encryption": "AES256"}},
		{"StringNotEqualsIfExists": {"s3:x-amz-server-side-encryption": "aws:kms"}},
		{"StringNotEquals": {"s3:x-amz-server-side-encryption": "aws:kms", "s3:x-amz-server-side-encryption-aws-kms-key-id": vault_key}},
	] {
		broken := json.patch(guardduty_denies[0], [{"op": "replace", "path": "/Condition", "value": cond}])
		said(guardduty_with_denies([broken, guardduty_denies[1]]), "の Deny DenyGuardDutyUnencryptedObjectUploads が")
	}
	every cond in [
		{"StringNotEquals": {"s3:x-amz-server-side-encryption-aws-kms-key-id": "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-log-archive-audit"}},
		{"StringNotEqualsIfExists": {"s3:x-amz-server-side-encryption-aws-kms-key-id": vault_key}},
		{"StringNotEquals": {"s3:x-amz-server-side-encryption-aws-kms-key-id": [vault_key]}},
		{"StringNotEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}},
		{"StringNotEquals": {"s3:x-amz-server-side-encryption-aws-kms-key-id": vault_key}, "StringLike": {"aws:SourceArn": "*"}},
	] {
		broken := json.patch(guardduty_denies[1], [{"op": "replace", "path": "/Condition", "value": cond}])
		said(guardduty_with_denies([guardduty_denies[0], broken]), "の Deny DenyGuardDutyIncorrectEncryptionHeader が")
	}
}

test_violation_guardduty_location_wider_than_write_alone if {
	said(with_guardduty_parts([detector, other_detector], [detector], [detector]), "Bucket の位置の読み取りを許す GuardDuty の detector")
}

test_violation_guardduty_location_missing if {
	rcs := replace(
		replace(valid_gd, guardduty_landing_policy(array.concat(guardduty_denies, [guardduty_write([detector])]))),
		key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])]),
	)
	said(rcs, "Bucket の位置の読み取りを許す GuardDuty の detector")
}

guardduty_with_allows(allows) := replace(
	replace(valid_gd, guardduty_landing_policy(array.concat(guardduty_denies, allows))),
	key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])]),
)

test_violation_guardduty_list_bucket if {
	said(guardduty_with_allows([guardduty_location([detector]), guardduty_list([detector]), guardduty_write([detector])]), sprintf("%s の GuardDuty の Allow AWSGuardDutyListBucket の Action", [decl.guardduty_landing_bucket_policy]))
}

test_violation_guardduty_allow_resource if {
	every make in ["location", "write"] {
		resources := {
			"location": [sprintf("%s/*", [guardduty_arn]), bucket_arn, [guardduty_arn, bucket_arn]],
			"write": [sprintf("%s/AWSLogs/444444444444/GuardDuty/*", [guardduty_arn]), guardduty_arn, sprintf("%s/*", [bucket_arn]), [sprintf("%s/*", [guardduty_arn]), sprintf("%s/*", [bucket_arn])]],
		}[make]
		every resource in resources {
			st := {"location": guardduty_location([detector]), "write": guardduty_write([detector])}[make]
			broken := json.patch(st, [{"op": "replace", "path": "/Resource", "value": resource}])
			allows := [x | some y in [guardduty_location([detector]), guardduty_write([detector])]; x := object.get({st.Sid: broken}, y.Sid, y)]
			said07(guardduty_with_allows(allows), sprintf("%s の GuardDuty の Allow %s の Resource が", [decl.guardduty_landing_bucket_policy, st.Sid]))
		}
	}
}

test_guardduty_allow_resource_absent_or_array if {
	every make in ["location", "write"] {
		st := {"location": guardduty_location([detector]), "write": guardduty_write([detector])}[make]
		fragment := sprintf("%s の GuardDuty の Allow %s の Resource が", [decl.guardduty_landing_bucket_policy, st.Sid])
		every patch in [[{"op": "remove", "path": "/Resource"}], [{"op": "replace", "path": "/Resource", "value": []}]] {
			broken := json.patch(st, patch)
			allows := [x | some y in [guardduty_location([detector]), guardduty_write([detector])]; x := object.get({st.Sid: broken}, y.Sid, y)]
			said07(guardduty_with_allows(allows), fragment)
		}
		one := json.patch(st, [{"op": "replace", "path": "/Resource", "value": [st.Resource]}])
		allows := [x | some y in [guardduty_location([detector]), guardduty_write([detector])]; x := object.get({st.Sid: one}, y.Sid, y)]
		count(msgs(guardduty_with_allows(allows))) == 0
	}
}

test_violation_guardduty_allow_principal_with_other_service if {
	every make in ["location", "write"] {
		st := {"location": guardduty_location([detector]), "write": guardduty_write([detector])}[make]
		broken := json.patch(st, [{"op": "replace", "path": "/Principal/Service", "value": ["guardduty.amazonaws.com", "s3.amazonaws.com"]}])
		allows := [x | some y in [guardduty_location([detector]), guardduty_write([detector])]; x := object.get({st.Sid: broken}, y.Sid, y)]
		said07(guardduty_with_allows(allows), sprintf("%s の Allow %s の Principal が、guardduty.amazonaws.com だけではありません", [decl.guardduty_landing_bucket_policy, st.Sid]))
	}
}

test_violation_guardduty_allow_split_into_two_statements if {
	both := [detector, other_detector]
	every make in ["location", "write"] {
		one := {"location": guardduty_location([detector]), "write": guardduty_write([detector])}[make]
		two := json.patch({"location": guardduty_location([other_detector]), "write": guardduty_write([other_detector])}[make], [{"op": "replace", "path": "/Sid", "value": "Second"}])
		rest := [x | some x in [guardduty_location(both), guardduty_write(both)]; x.Sid != one.Sid]
		action := {"location": "s3:getbucketlocation", "write": "s3:putobject"}[make]
		said07(guardduty_with_allows(array.concat(rest, [one, two])), sprintf("%s の GuardDuty の Allow のうち %s を持つ文が 2 件です", [decl.guardduty_landing_bucket_policy, action]))
	}
}

test_violation_guardduty_landing_allows_other_service if {
	other := {"Sid": "OtherService", "Effect": "Allow", "Principal": {"Service": "logging.s3.amazonaws.com"}, "Action": "s3:PutObject", "Resource": sprintf("%s/*", [guardduty_arn]), "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}}}
	said07(guardduty_with_allows([guardduty_location([detector]), guardduty_write([detector]), other]), sprintf("%s の Allow OtherService の Principal が、guardduty.amazonaws.com だけではありません", [decl.guardduty_landing_bucket_policy]))
}

test_violation_guardduty_one_statement_without_source_arn if {
	bucket_cases := [
		[no_arn(guardduty_location([detector])), guardduty_write([detector])],
		[guardduty_location([detector]), no_arn(guardduty_write([detector]))],
	]
	every i, allows in bucket_cases {
		rcs := replace(
			replace(valid_gd, guardduty_landing_policy(array.concat(guardduty_denies, allows))),
			key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])]),
		)
		said(rcs, sprintf("%s の GuardDuty の Allow %s が、aws:SourceArn", [decl.guardduty_landing_bucket_policy, allows[i].Sid]))
	}
	key_only := replace(
		replace(valid_gd, guardduty_bucket([detector], [detector])),
		key_policy([key_admin, key_trail, key_config, no_arn(key_guardduty([detector])), describe_key(["222222222222"])]),
	)
	said(key_only, sprintf("%s の GuardDuty の Allow GuardDutyEncrypt が、aws:SourceArn", [decl.key_policy]))
}

test_violation_guardduty_denies_with_two_detectors if {
	rcs := replace(
		replace(valid_gd, guardduty_landing_policy([guardduty_denies[1], guardduty_location([detector, other_detector]), guardduty_write([detector, other_detector])])),
		key_policy([key_admin, key_trail, key_config, key_guardduty([detector, other_detector]), describe_key(["222222222222"])]),
	)
	said(rcs, "の Deny DenyGuardDutyUnencryptedObjectUploads が")
}

test_pass_guardduty_two_detectors if {
	count(msgs(with_guardduty([detector, other_detector], [detector, other_detector]))) == 0
}

test_violation_guardduty_allow_with_wildcard_action if {
	extra := json.patch(guardduty_write([other_detector]), [
		{"op": "replace", "path": "/Sid", "value": "Extra"},
		{"op": "replace", "path": "/Action", "value": "s3:Put*"},
	])
	rcs := replace(
		replace(valid_gd, guardduty_landing_policy(array.concat(guardduty_denies, [guardduty_location([detector]), guardduty_write([detector]), extra]))),
		key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])]),
	)
	said(rcs, sprintf("%s の GuardDuty の Allow Extra の Action", [decl.guardduty_landing_bucket_policy]))
}

test_violation_guardduty_key_allow_with_other_action if {
	widened := json.patch(key_guardduty([detector]), [{"op": "replace", "path": "/Action", "value": ["kms:GenerateDataKey", "kms:Decrypt"]}])
	rcs := replace(
		replace(valid_gd, guardduty_bucket([detector], [detector])),
		key_policy([key_admin, key_trail, key_config, widened, describe_key(["222222222222"])]),
	)
	said(rcs, sprintf("%s の GuardDuty の Allow GuardDutyEncrypt の Action", [decl.key_policy]))
}

test_violation_guardduty_deny_names_other_key if {
	broken := json.patch(guardduty_denies[1], [{"op": "replace", "path": "/Condition/StringNotEquals/s3:x-amz-server-side-encryption-aws-kms-key-id", "value": "arn:aws:kms:ap-northeast-1:111111111111:key/other"}])
	said(guardduty_with_denies([guardduty_denies[0], broken]), "の Deny DenyGuardDutyIncorrectEncryptionHeader が")
}

test_violation_guardduty_deny_names_key_in_other_region if {
	broken := json.patch(guardduty_denies[1], [{"op": "replace", "path": "/Condition/StringNotEquals/s3:x-amz-server-side-encryption-aws-kms-key-id", "value": "arn:aws:kms:us-east-1:123456789012:key/k"}])
	said(guardduty_with_denies([guardduty_denies[0], broken]), "の Deny DenyGuardDutyIncorrectEncryptionHeader が")
}

test_violation_guardduty_allow_with_non_string_action if {
	odd := json.patch(guardduty_write([detector]), [{"op": "replace", "path": "/Action", "value": ["s3:PutObject", 42]}])
	rcs := replace(
		replace(valid_gd, guardduty_landing_policy(array.concat(guardduty_denies, [guardduty_location([detector]), odd]))),
		key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])]),
	)
	said(rcs, sprintf("%s の GuardDuty の Allow AWSGuardDutyWrite の Action", [decl.guardduty_landing_bucket_policy]))
}

# Config と GuardDuty の受けの Bucket をどちらも持つ instance（log-archive の配線の形）。
valid_full := replace(
	replace(valid_gd, guardduty_bucket([detector], [detector])),
	key_policy([key_admin, key_trail, key_config, key_guardduty([detector]), describe_key(["222222222222"])]),
)

test_pass_valid_full if {
	count(msgs(valid_full)) == 0
}

test_pass_guardduty_without_config if {
	rcs := [
		bucket(true),
		lock("COMPLIANCE", 731),
		lifecycle(731),
		bucket_policy(array.concat(denies, [json.patch(replication_deny([]), [{"op": "replace", "path": "/NotResource", "value": [sprintf("%s/AWSLogs/444444444444/GuardDuty/*", [bucket_arn])]}]), trail_write])),
		key_policy([key_admin, key_trail, key_guardduty([detector])]),
		change(decl.metric_alarm, {"alarm_name": "a"}),
		guardduty_landing_bucket(false),
		guardduty_bucket([detector], [detector]),
		guardduty_replication([guardduty_replication_rule]),
		guardduty_lifecycle(0),
	]
	count(msgs(rcs)) == 0
}

said07(rcs, fragment) if said(rcs, sprintf("[PLAN-AUDIT-07] %s", [fragment]))

test_violation_vault_allows_guardduty if {
	rcs := replace(valid_full, bucket_policy(array.concat(denies, [vault_replication_deny_both, trail_write, json.patch(guardduty_write([detector]), [{"op": "replace", "path": "/Resource", "value": sprintf("%s/AWSLogs/444444444444/GuardDuty/*", [bucket_arn])}])])))
	said07(rcs, sprintf("%s の Allow AWSGuardDutyWrite が GuardDuty に許しています", [decl.bucket_policy]))
}

test_violation_guardduty_landing_object_lock if {
	every enabled in [true, null] {
		said07(replace(valid_full, guardduty_landing_bucket(enabled)), sprintf("%s が Object Lock を無効にしていません", [decl.guardduty_landing_bucket]))
	}
}

test_violation_guardduty_landing_policy_unreadable if {
	rcs := replace(valid_full, change(decl.guardduty_landing_bucket_policy, {"policy": "{"}))
	said07(rcs, sprintf("%s の policy が plan で決まらないか", [decl.guardduty_landing_bucket_policy]))
}

test_violation_guardduty_landing_without_write if {
	rcs := replace(valid_full, guardduty_landing_policy_raw(array.concat(guardduty_base({"ap-northeast-1"}), guardduty_denies)))
	said07(rcs, sprintf("%s が、GuardDuty に書き込みを許していません", [decl.guardduty_landing_bucket_policy]))
}

test_violation_guardduty_landing_allow_not_service_only if {
	broken := json.patch(guardduty_write([detector]), [{"op": "replace", "path": "/Principal", "value": {"AWS": folder_writer}}])
	rcs := replace(valid_full, guardduty_landing_policy(array.concat(guardduty_denies, [guardduty_location([detector]), guardduty_write([detector]), json.patch(broken, [{"op": "replace", "path": "/Sid", "value": "Writer"}])])))
	said07(rcs, sprintf("%s の Allow Writer が、サービス principal だけを名指していません", [decl.guardduty_landing_bucket_policy]))
	count([m | some m in msgs(rcs); contains(m, "の Allow Writer の Principal が")]) == 0
}

folder_said(rcs) if said07(rcs, sprintf("%s が、サービスでない主体の書き込みの Deny から", [decl.guardduty_landing_bucket_policy]))

guardduty_with_base(base) := replace(valid_full, guardduty_landing_policy_raw(array.concat(base, array.concat(guardduty_denies, [guardduty_location([detector]), guardduty_write([detector])]))))

test_violation_folder_exception_shape if {
	base := guardduty_base({"ap-northeast-1"})
	other := "arn:aws:iam::123456789012:role/tabp-log-archive-ci-plan"
	every b in [
		# 例外の対の片方が無い。
		[x | some x in base; x.Sid != "DenyFolderWriterOutsideFolders"],
		[base[0], json.patch(base[1], [{"op": "remove", "path": "/Condition/ArnNotEquals"}]), base[2]],
		# folder が足りないか、多い。
		[base[0], base[1], base[2], folder_deny(set())],
		[base[0], base[1], base[2], folder_deny({"ap-northeast-1", "us-east-1"})],
		# 外す role が CI の apply の role でないか、別のアカウントか、2つの文で違う。
		[base[0], json.patch(base[1], [{"op": "replace", "path": "/Condition/ArnNotEquals/aws:PrincipalArn", "value": other}]), base[2], json.patch(base[3], [{"op": "replace", "path": "/Condition/ArnEquals/aws:PrincipalArn", "value": other}])],
		[base[0], json.patch(base[1], [{"op": "replace", "path": "/Condition/ArnNotEquals/aws:PrincipalArn", "value": "arn:aws:iam::999999999999:role/tabp-log-archive-ci-apply"}]), base[2], json.patch(base[3], [{"op": "replace", "path": "/Condition/ArnEquals/aws:PrincipalArn", "value": "arn:aws:iam::999999999999:role/tabp-log-archive-ci-apply"}])],
		[base[0], json.patch(base[1], [{"op": "replace", "path": "/Condition/ArnNotEquals/aws:PrincipalArn", "value": other}]), base[2], base[3]],
		# 例外が wildcard の role か、folder の Deny が Resource を持つ。
		[base[0], json.patch(base[1], [{"op": "replace", "path": "/Condition/ArnNotEquals/aws:PrincipalArn", "value": "arn:aws:iam::123456789012:role/*-ci-apply"}]), base[2], json.patch(base[3], [{"op": "replace", "path": "/Condition/ArnEquals/aws:PrincipalArn", "value": "arn:aws:iam::123456789012:role/*-ci-apply"}])],
		[base[0], base[1], base[2], json.patch(base[3], [{"op": "add", "path": "/Resource", "value": sprintf("%s/*", [guardduty_arn])}])],
	] {
		folder_said(guardduty_with_base(b))
	}
}

test_violation_guardduty_landing_other_principal_exception if {
	base := guardduty_base({"ap-northeast-1"})
	broken := json.patch(base[2], [{"op": "add", "path": "/Condition", "value": {"ArnNotEquals": {"aws:PrincipalArn": folder_writer}}}])
	said07(guardduty_with_base([base[0], base[1], broken, base[3]]), sprintf("%s の Deny DenyObjectDeletion が、主体による例外", [decl.guardduty_landing_bucket_policy]))
}

test_violation_guardduty_replication_rule if {
	every rules in [
		[],
		[guardduty_replication_rule, guardduty_replication_rule],
		[json.patch(guardduty_replication_rule, [{"op": "replace", "path": "/destination/0/bucket", "value": landing_arn}])],
		[json.patch(guardduty_replication_rule, [{"op": "replace", "path": "/filter/0/prefix", "value": "AWSLogs/444444444444/"}])],
		[json.patch(guardduty_replication_rule, [{"op": "replace", "path": "/filter/0/prefix", "value": "AWSLogs/"}])],
		[json.patch(guardduty_replication_rule, [{"op": "replace", "path": "/filter/0/prefix", "value": "AWSLogs/555555555555/GuardDuty/"}])],
	] {
		said07(replace(valid_full, guardduty_replication(rules)), sprintf("%s が、AWSLogs/444444444444/GuardDuty/ の SSE-KMS の object を保管庫", [decl.guardduty_replication_configuration]))
	}
}

# 委任管理者が1つに決まらなければ、GuardDuty の複製のルールの prefix を確かめずに落とす。
replication_msgs(rcs) := [m | some m in msgs(rcs); contains(m, decl.guardduty_replication_configuration)]

test_violation_guardduty_replication_without_single_account if {
	other := "arn:aws:guardduty:us-east-1:555555555555:detector/cccc"
	two := replace(
		replace(valid_gd, guardduty_landing_policy(array.concat(guardduty_denies, [guardduty_location([detector, other]), guardduty_write([detector, other])]))),
		key_policy([key_admin, key_trail, key_config, key_guardduty([detector, other]), describe_key(["222222222222"])]),
	)
	none := replace(valid_full, guardduty_landing_policy(array.concat(guardduty_denies, [guardduty_location([detector])])))
	said07(none, sprintf("%s が、GuardDuty に書き込みを許していません", [decl.guardduty_landing_bucket_policy]))
	broken := json.patch(guardduty_replication_rule, [{"op": "replace", "path": "/destination/0/bucket", "value": landing_arn}])
	placeholder := json.patch(guardduty_replication_rule, [{"op": "replace", "path": "/filter/0/prefix", "value": "AWSLogs/<委任管理者>/GuardDuty/"}])
	every rcs in [two, none, replace(two, guardduty_replication([broken])), replace(none, guardduty_replication([broken])), replace(two, guardduty_replication([placeholder]))] {
		ms := replication_msgs(rcs)
		count(ms) == 1
		some m in ms
		contains(m, sprintf("[PLAN-AUDIT-07] %s の prefix を決める委任管理者のアカウントが", [decl.guardduty_replication_configuration]))
	}
}

# 複製のルールの prefix は、書き込みを許す detector のアカウントに追従する。
test_guardduty_replication_prefix_follows_admin if {
	other := "arn:aws:guardduty:ap-northeast-1:555555555555:detector/cccc"
	location := json.patch(guardduty_location([other]), [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": "555555555555"}])
	write := json.patch(guardduty_write([other]), [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": "555555555555"}])
	base := replace(
		replace(valid_gd, guardduty_landing_policy(array.concat(guardduty_denies, [location, write]))),
		key_policy([key_admin, key_trail, key_config, key_guardduty([other]), describe_key(["222222222222"])]),
	)
	follows := json.patch(guardduty_replication_rule, [{"op": "replace", "path": "/filter/0/prefix", "value": "AWSLogs/555555555555/GuardDuty/"}])
	count(replication_msgs(replace(base, guardduty_replication([follows])))) == 0
	stale := replication_msgs(replace(base, guardduty_replication([guardduty_replication_rule])))
	count(stale) == 1
	some m in stale
	contains(m, sprintf("[PLAN-AUDIT-07] %s が、AWSLogs/555555555555/GuardDuty/ の SSE-KMS の object を保管庫", [decl.guardduty_replication_configuration]))
}

test_violation_vault_replication_deny_without_guardduty_prefix if {
	replication_deny_said(replace(valid_full, bucket_policy(array.concat(denies, [replication_deny(["222222222222"]), trail_write]))))
}

test_violation_guardduty_landing_partial if {
	every key in ["guardduty_landing_bucket", "guardduty_landing_bucket_policy", "guardduty_replication_configuration", "guardduty_lifecycle_configuration"] {
		said([x | some x in valid_full; x.address != decl[key]], sprintf("宣言した %s が入力にありません（GuardDuty の受けの Bucket のほかの構成物は在ります）", [decl[key]]))
	}
}

test_violation_guardduty_expiration_without_size_filter if {
	every size in [null, 1] {
		said07(replace(valid_full, guardduty_lifecycle(size)), sprintf("%s の規則 expire-after-replication の失効が、0 byte を超える object に限られていません", [decl.guardduty_lifecycle_configuration]))
	}
}

test_violation_guardduty_lifecycle_without_expiration if {
	every rules in [[], [{"id": "x", "status": "Disabled", "expiration": [{"days": 1}]}]] {
		said07(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": rules})), sprintf("%s が、日数か日付で失効させる有効な規則を持ちません", [decl.guardduty_lifecycle_configuration]))
	}
}

test_violation_guardduty_landing_name_unknown if {
	rcs := replace(valid_full, change(decl.guardduty_landing_bucket, {"object_lock_enabled": false}))
	said07(rcs, sprintf("%s の名前が plan で決まらないので", [decl.guardduty_landing_bucket]))
}

test_violation_folder_writer_other_ci_apply_role if {
	base := guardduty_base({"ap-northeast-1"})
	other := "arn:aws:iam::123456789012:role/tabp-sandbox-ci-apply"
	b := [
		base[0],
		json.patch(base[1], [{"op": "replace", "path": "/Condition/ArnNotEquals/aws:PrincipalArn", "value": other}]),
		base[2],
		json.patch(base[3], [{"op": "replace", "path": "/Condition/ArnEquals/aws:PrincipalArn", "value": other}]),
	]
	folder_said(guardduty_with_base(b))
}

test_violation_guardduty_expiration_by_date if {
	dated := {"id": "by-date", "status": "Enabled", "filter": [{"and": [], "object_size_greater_than": null, "object_size_less_than": null, "prefix": "", "tag": []}], "expiration": [{"days": 0, "date": "2030-01-01T00:00:00Z", "expired_object_delete_marker": false}]}
	rules := array.concat(guardduty_lifecycle(0).change.after.rule, [dated])
	said07(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": rules})), sprintf("%s の規則 by-date の失効が、0 byte を超える object に限られていません", [decl.guardduty_lifecycle_configuration]))
}

test_violation_guardduty_landing_base_deny_missing if {
	base := guardduty_base({"ap-northeast-1"})
	every k in [0, 2] {
		rest := [x | some i, x in base; i != k]
		said07(guardduty_with_base(rest), sprintf("%s の Deny %s が、Principal", [decl.guardduty_landing_bucket_policy, base[k].Sid]))
	}
	narrowed := json.patch(base[2], [{"op": "replace", "path": "/Principal", "value": {"AWS": folder_writer}}])
	said07(guardduty_with_base([base[0], base[1], narrowed, base[3]]), sprintf("%s の Deny DenyObjectDeletion が、Principal", [decl.guardduty_landing_bucket_policy]))
}

test_violation_folder_for_account_without_detector if {
	location := json.patch(guardduty_location([detector]), [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": ["444444444444", "555555555555"]}])
	extra := json.patch(folder_deny({"ap-northeast-1"}), [{"op": "add", "path": "/NotResource/-", "value": sprintf("%s/AWSLogs/555555555555/GuardDuty/ap-northeast-1/", [guardduty_arn])}])
	base := guardduty_base({"ap-northeast-1"})
	rcs := replace(valid_full, guardduty_landing_policy_raw(array.concat([base[0], base[1], base[2], extra], array.concat(guardduty_denies, [location, guardduty_write([detector])]))))
	folder_said(rcs)
}

test_violation_guardduty_landing_allow_source_not_limited if {
	every c in [
		{},
		{"StringEquals": {"aws:SourceAccount": "*", "aws:SourceArn": [detector]}},
		{"StringLike": {"aws:SourceAccount": "444444444444", "aws:SourceArn": "arn:aws:guardduty:*:444444444444:detector/*"}},
	] {
		broken := json.patch(guardduty_location([detector]), [{"op": "replace", "path": "/Condition", "value": c}])
		said07(replace(valid_full, guardduty_landing_policy(array.concat(guardduty_denies, [broken, guardduty_write([detector])]))), sprintf("%s の Allow AWSGuardDutyGetBucketLocation が、aws:SourceArn か aws:SourceAccount で要求元を", [decl.guardduty_landing_bucket_policy]))
	}
}

test_violation_guardduty_landing_policy_not_string if {
	every after in [{}, {"policy": null}, {"policy": 42}] {
		said07(replace(valid_full, change(decl.guardduty_landing_bucket_policy, after)), sprintf("%s の policy が plan で決まらないか", [decl.guardduty_landing_bucket_policy]))
	}
}

test_violation_vault_replication_deny_without_config_prefix_with_both if {
	gd_only := json.patch(replication_deny([]), [{"op": "replace", "path": "/NotResource", "value": [sprintf("%s/AWSLogs/444444444444/GuardDuty/*", [bucket_arn])]}])
	replication_deny_said(replace(valid_full, bucket_policy(array.concat(denies, [gd_only, trail_write]))))
}

test_pass_guardduty_expiration_size_in_and_block if {
	rule := {"id": "and", "status": "Enabled", "filter": [{"and": [{"object_size_greater_than": 0, "prefix": "AWSLogs/"}], "object_size_greater_than": null, "prefix": "", "tag": []}], "expiration": [{"days": 0, "date": "2030-01-01T00:00:00Z", "expired_object_delete_marker": false}]}
	rules := array.concat(guardduty_lifecycle(0).change.after.rule, [rule])
	count(msgs(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": rules})))) == 0
}

test_violation_guardduty_source_account_differs_from_detector if {
	other := "arn:aws:guardduty:ap-northeast-1:555555555555:detector/cccc"
	location := json.patch(guardduty_location([other]), [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": "444444444444"}])
	write := json.patch(guardduty_write([other]), [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": "444444444444"}])
	said07(replace(valid_full, guardduty_landing_policy(array.concat(guardduty_denies, [location, write]))), sprintf("%s の GuardDuty の Allow AWSGuardDutyWrite の aws:SourceAccount", [decl.guardduty_landing_bucket_policy]))
}

test_pass_guardduty_expiration_by_date_only if {
	rule := {"id": "by-date", "status": "Enabled", "filter": [{"and": [], "object_size_greater_than": 0, "object_size_less_than": null, "prefix": "", "tag": []}], "expiration": [{"days": 0, "date": "2030-01-01T00:00:00Z", "expired_object_delete_marker": false}]}
	marker := guardduty_lifecycle(0).change.after.rule[1]
	count(msgs(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [rule, marker]})))) == 0
}

test_violation_guardduty_expiration_and_block_without_size if {
	every size in [null, 1] {
		rule := {"id": "and", "status": "Enabled", "filter": [{"and": [{"object_size_greater_than": size, "prefix": "AWSLogs/"}], "object_size_greater_than": null, "prefix": "", "tag": []}], "expiration": [{"days": 1, "expired_object_delete_marker": false}]}
		said07(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [rule]})), sprintf("%s の規則 and の失効が", [decl.guardduty_lifecycle_configuration]))
	}
}

# apply で S3 が InvalidRequest を返した形: 大きさの filter を持つ失効の規則が、中断した upload の中止を持つ。
test_violation_guardduty_expiration_with_abort_multipart if {
	rules := guardduty_lifecycle(0).change.after.rule
	merged := object.union(rules[0], {"abort_incomplete_multipart_upload": [{"days_after_initiation": 1}]})
	rcs := replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [merged, rules[1]]}))
	said07(rcs, sprintf("%s の失効の規則 expire-after-replication が、中断した multipart upload の中止を持ちます", [decl.guardduty_lifecycle_configuration]))
	said07(rcs, sprintf("%s の規則 expire-after-replication が、中断した multipart upload の中止と大きさの filter を併せて持ちます", [decl.guardduty_lifecycle_configuration]))
}

# and の中の 0 は、失効の側では大きさの filter として読み、中止の側では数えない。失効の規則の中止は失効の側だけが落とす。
test_violation_guardduty_expiration_with_abort_multipart_and_filter if {
	rule := {"id": "and", "status": "Enabled", "filter": [{"and": [{"object_size_greater_than": 0, "prefix": "AWSLogs/"}], "object_size_greater_than": null, "prefix": "", "tag": []}], "expiration": [{"days": 0, "date": "2030-01-01T00:00:00Z", "expired_object_delete_marker": false}], "abort_incomplete_multipart_upload": [{"days_after_initiation": 1}]}
	rcs := replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [rule]}))
	said07(rcs, sprintf("%s の失効の規則 and が、中断した multipart upload の中止を持ちます", [decl.guardduty_lifecycle_configuration]))
	not said07(rcs, "中断した multipart upload の中止と大きさの filter を併せて持ちます")
}

# 分けた中止の規則が大きさの filter を持つ形。top-level の 0 は書いた値で、and の中は 0 を超える値を数える。
test_violation_guardduty_abort_multipart_with_size_filter if {
	rules := guardduty_lifecycle(0).change.after.rule
	every f in [
		[object.union(rules[2].filter[0], {"object_size_greater_than": 0})],
		[object.union(rules[2].filter[0], {"object_size_less_than": 1024})],
		[object.union(rules[2].filter[0], {"and": [{"object_size_greater_than": 1, "object_size_less_than": 0, "prefix": "AWSLogs/"}]})],
		[object.union(rules[2].filter[0], {"and": [{"object_size_greater_than": 0, "object_size_less_than": 1024, "prefix": "AWSLogs/"}]})],
	] {
		abort := object.union(rules[2], {"filter": f})
		said07(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [rules[0], rules[1], abort]})), sprintf("%s の規則 abort-incomplete-multipart-upload が、中断した multipart upload の中止と大きさの filter を併せて持ちます", [decl.guardduty_lifecycle_configuration]))
	}
}

# 大きさの filter を持たない規則の中止は通す。読み戻しの空の filter（null の list）、and の中の書かない大きさの 0 も同じ。
test_guardduty_abort_multipart_without_size_filter if {
	rules := guardduty_lifecycle(0).change.after.rule
	every f in [null, [], [object.union(rules[2].filter[0], {"and": [{"object_size_greater_than": 0, "object_size_less_than": 0, "prefix": "AWSLogs/"}]})]] {
		abort := object.union(rules[2], {"filter": f})
		count(msgs(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [rules[0], rules[1], abort]})))) == 0
	}
}

test_guardduty_abort_multipart_in_separate_rule if {
	count(msgs(replace(valid_full, guardduty_lifecycle(0)))) == 0
	rules := guardduty_lifecycle(0).change.after.rule
	empty_abort := object.union(rules[0], {"abort_incomplete_multipart_upload": []})
	count(msgs(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [empty_abort, rules[1], rules[2]]})))) == 0
}

# 中止だけの規則は、現行の版の失効の代わりにならない。
test_violation_guardduty_lifecycle_only_abort_multipart if {
	abort := guardduty_lifecycle(0).change.after.rule[2]
	said07(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [abort]})), sprintf("%s が、日数か日付で失効させる有効な規則を持ちません", [decl.guardduty_lifecycle_configuration]))
}

test_violation_guardduty_lifecycle_only_delete_markers if {
	marker := guardduty_lifecycle(0).change.after.rule[1]
	said07(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [marker]})), sprintf("%s が、日数か日付で失効させる有効な規則を持ちません", [decl.guardduty_lifecycle_configuration]))
}

test_violation_guardduty_location_source_account_differs if {
	other := "arn:aws:guardduty:ap-northeast-1:555555555555:detector/cccc"
	location := json.patch(guardduty_location([other]), [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": "444444444444"}])
	rcs := replace(valid_full, guardduty_landing_policy(array.concat(guardduty_denies, [location, guardduty_write([detector])])))
	said07(rcs, sprintf("%s の GuardDuty の Allow AWSGuardDutyGetBucketLocation の aws:SourceAccount", [decl.guardduty_landing_bucket_policy]))
}

test_violation_guardduty_landing_base_deny_shape if {
	base := guardduty_base({"ap-northeast-1"})
	every pair in [
		[0, [{"op": "replace", "path": "/Action", "value": "s3:GetObject"}]],
		[0, [{"op": "replace", "path": "/Resource", "value": guardduty_arn}]],
		[0, [{"op": "replace", "path": "/Condition", "value": {"Bool": {"aws:SecureTransport": "true"}}}]],
		[2, [{"op": "replace", "path": "/Action", "value": "s3:DeleteObject"}]],
		[2, [{"op": "replace", "path": "/Resource", "value": sprintf("%s/AWSLogs/*", [guardduty_arn])}]],
	] {
		broken := json.patch(base[pair[0]], pair[1])
		b := [x | some i, x in base; i != pair[0]]
		said07(guardduty_with_base(array.concat(b, [broken])), sprintf("%s の Deny %s が、Principal", [decl.guardduty_landing_bucket_policy, base[pair[0]].Sid]))
	}
}

# 保管庫の複製の例外は、書き込みを許す detector のアカウントから組む（Allow の要求元のアカウントからではない）。
test_violation_vault_replication_prefix_from_source_account if {
	other := "arn:aws:guardduty:ap-northeast-1:555555555555:detector/cccc"
	location := json.patch(guardduty_location([other]), [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": "444444444444"}])
	write := json.patch(guardduty_write([other]), [{"op": "replace", "path": "/Condition/StringEquals/aws:SourceAccount", "value": "444444444444"}])
	rcs := replace(valid_full, guardduty_landing_policy(array.concat(guardduty_denies, [location, write])))
	replication_deny_said(rcs)
}

test_violation_guardduty_allow_condition_shape if {
	every c in [
		{"StringEquals": {"aws:SourceAccount": "444444444444", "aws:SourceArn": [detector]}, "StringLike": {"aws:SourceAccount": "555555555555"}},
		{"StringEquals": {"aws:SourceAccount": "444444444444", "aws:SourceArn": [detector, "invalid"]}},
		{"StringEquals": {"aws:SourceArn": [detector]}},
		{"StringEquals": {"aws:SourceAccount": "444444444444", "aws:SourceArn": [detector], "aws:SourceOrgID": "o-x"}},
	] {
		broken := json.patch(guardduty_write([detector]), [{"op": "replace", "path": "/Condition", "value": c}])
		said07(replace(valid_full, guardduty_landing_policy(array.concat(guardduty_denies, [guardduty_location([detector]), broken]))), sprintf("%s の GuardDuty の Allow AWSGuardDutyWrite の条件が", [decl.guardduty_landing_bucket_policy]))
	}
}

test_violation_guardduty_expiration_size_in_and_and_outer if {
	rule := {"id": "both", "status": "Enabled", "filter": [{"and": [{"object_size_greater_than": 0, "prefix": "AWSLogs/"}], "object_size_greater_than": 1, "prefix": "", "tag": []}], "expiration": [{"days": 1, "expired_object_delete_marker": false}]}
	said07(replace(valid_full, change(decl.guardduty_lifecycle_configuration, {"rule": [rule]})), sprintf("%s の規則 both の失効が", [decl.guardduty_lifecycle_configuration]))
}

# 証跡を読む security の調査用の role（audit-evidence/ADR-0102 決定2・ADR-0201 決定6）。保管庫は 123456789012 の namespace なので、
# 読み手は別のアカウントの 222222222222 に置く。
reader := "arn:aws:iam::222222222222:role/tabp-security-sec-audit-reader"

reader_list := {"Sid": "AuditReaderListBucket", "Effect": "Allow", "Principal": {"AWS": reader}, "Action": ["s3:ListBucket", "s3:ListBucketVersions"], "Resource": bucket_arn}

reader_get := {"Sid": "AuditReaderGetObjects", "Effect": "Allow", "Principal": {"AWS": reader}, "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": sprintf("%s/AWSLogs/*", [bucket_arn])}

key_reader(arn) := {
	"Sid": "CrossAccountRolesViaS3Read0",
	"Effect": "Allow",
	"Principal": {"AWS": [arn]},
	"Action": "kms:Decrypt",
	"Resource": "*",
	"Condition": {"StringEquals": {"kms:ViaService": "s3.ap-northeast-1.amazonaws.com"}, "StringLike": {"kms:EncryptionContext:aws:s3:arn": [sprintf("%s/AWSLogs/*", [bucket_arn])]}},
}

with_reader(allows, key_arns) := replace(
	replace(valid, vault_policy(array.concat([trail_write], allows))),
	key_policy(array.concat([key_admin, key_trail, key_config, describe_key(["222222222222"])], [key_reader(a) | some a in key_arns])),
)

test_pass_reader if {
	count(msgs(with_reader([reader_list, reader_get], [reader]))) == 0
}

test_violation_reader_statements_not_paired if {
	said(with_reader([reader_list], [reader]), "一覧と読み取りの2文が揃っていません")
	said(with_reader([reader_get], [reader]), "一覧と読み取りの2文が揃っていません")
}

test_violation_reader_statements_name_different_roles if {
	other := "arn:aws:iam::222222222222:role/t4bp-security-sec-audit-reader"
	said(with_reader([reader_list, object.union(reader_get, {"Principal": {"AWS": other}})], [reader]), "別々の role")
}

test_violation_reader_differs_from_key_policy if {
	said(with_reader([reader_list, reader_get], []), "が復号を許す別のアカウントの role")
	said(with_reader([], [reader]), "が復号を許す別のアカウントの role")
	said(with_reader([reader_list, reader_get], ["arn:aws:iam::222222222222:role/t4bp-security-sec-audit-reader"]), "が復号を許す別のアカウントの role")
}

test_violation_reader_statement_outside_its_shape if {
	every s in [
		object.union(reader_get, {"Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"]}),
		object.union(reader_get, {"Action": ["s3:GetObject"]}),
		object.union(reader_get, {"Action": "s3:*"}),
		object.union(reader_get, {"Resource": sprintf("%s/*", [bucket_arn])}),
		object.union(reader_get, {"Resource": [sprintf("%s/AWSLogs/*", [bucket_arn]), bucket_arn]}),
		object.union(reader_list, {"Resource": sprintf("%s/*", [bucket_arn])}),
		object.union(reader_get, {"Condition": {"StringEquals": {"aws:PrincipalAccount": "222222222222"}}}),
		object.union(reader_get, {"Principal": {"AWS": "arn:aws:iam::222222222222:role/other"}}),
		object.union(reader_get, {"Principal": {"AWS": "arn:aws:iam::123456789012:role/tabp-security-sec-audit-reader"}}),
		object.union(reader_get, {"Principal": {"AWS": "arn:aws:iam::222222222222:root"}}),
		object.union(reader_get, {"Principal": {"AWS": [reader, reader]}}),
		object.union(reader_get, {"Principal": "*"}),
		object.union(reader_get, {"Sid": "Other"}),
	] {
		said(with_reader([reader_list, s], [reader]), "サービス principal だけを名指す文でも、調査用の role の読み取りの文でもありません")
	}
}

# Codex の推奨（#925 PR-2）: 期待の読み手を、Bucket の名前の project と region と、DescribeKey を許す組織のアカウントから組む。
test_violation_reader_account_outside_organization if {
	outsider := "arn:aws:iam::111111111111:role/tabp-security-sec-audit-reader"
	rcs := with_reader([object.union(reader_list, {"Principal": {"AWS": outsider}}), object.union(reader_get, {"Principal": {"AWS": outsider}})], [outsider])
	said(rcs, "期待の読み手の role ではありません")
	said(rcs, "の別のアカウントの role の文")
}

test_violation_reader_other_project if {
	other := "arn:aws:iam::222222222222:role/t4bp-security-sec-audit-reader"
	rcs := with_reader([object.union(reader_list, {"Principal": {"AWS": other}}), object.union(reader_get, {"Principal": {"AWS": other}})], [other])
	said(rcs, "期待の読み手の role ではありません")
	said(rcs, "の別のアカウントの role の文")
}

key_reader_with(fields) := object.union(key_reader(reader), fields)

with_key_reader_statements(ks) := replace(
	replace(valid, vault_policy([trail_write, reader_list, reader_get])),
	key_policy(array.concat([key_admin, key_trail, key_config, describe_key(["222222222222"])], ks)),
)

test_violation_key_reader_outside_its_shape if {
	every k in [
		key_reader_with({"Condition": {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}}),
		key_reader_with({"Condition": {"StringLike": {"kms:EncryptionContext:aws:s3:arn": [sprintf("%s/*", [bucket_arn])]}}}),
		key_reader_with({"Condition": {"StringLike": {"kms:EncryptionContext:aws:s3:arn": ["arn:aws:s3:::tabp-other-123456789012-ap-northeast-1-an/AWSLogs/*"]}}}),
		key_reader_with({"Condition": {"StringLike": {"kms:EncryptionContext:aws:s3:arn": [sprintf("%s/AWSLogs/*", [bucket_arn]), sprintf("%s/x/*", [bucket_arn])]}}}),
		key_reader_with({"Action": ["kms:Decrypt", "kms:Encrypt"]}),
		key_reader_with({"Resource": "arn:aws:kms:ap-northeast-1:123456789012:key/k"}),
		key_reader_with({"Condition": {"StringEquals": {"kms:CallerAccount": "222222222222"}}}),
		object.remove(key_reader(reader), ["Condition"]),
	] {
		said(with_key_reader_statements([k]), "の別のアカウントの role の文")
	}
}

test_violation_key_reader_duplicated if {
	said(with_key_reader_statements([key_reader(reader), object.union(key_reader(reader), {"Sid": "CrossAccountRolesViaS3Read1"})]), "の別のアカウントの role の文が 2 件です")
}

# 区別のための対: Sid だけを変えた文も、形で拾われて照合を通る。
test_pass_key_reader_with_other_sid if {
	count(msgs(with_key_reader_statements([object.union(key_reader(reader), {"Sid": "Other"})]))) == 0
}

# Sid を変えても、形の崩れた文は照合から外れない。
test_violation_key_reader_with_other_sid_outside_shape if {
	said(with_key_reader_statements([object.union(key_reader(reader), {"Sid": "Other", "Action": ["kms:Decrypt", "kms:Encrypt"]})]), "の別のアカウントの role の文")
}

# env の root は、同じ root の plan が読んだ共有のアカウントの一覧から期待の読み手のアカウントを取る（Codex の推奨。#925）。
shared_plan(rcs, ids) := [{"path": "env/log-archive-workload.json", "contents": {
	"plan_format_version": "1.2",
	"resource_changes": rcs,
	"prior_state": {"values": {"root_module": {"resources": [{"address": "data.aws_ssm_parameter.account_ids", "mode": "data", "values": {"insecure_value": ids}}]}}},
}}]

shared_msgs(input_value) := found if {
	found := p.deny with input as input_value with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": reader_decl}
}

test_pass_reader_from_shared_account_ids if {
	count(shared_msgs(shared_plan(with_reader([reader_list, reader_get], [reader]), json.marshal({"security": "222222222222", "log-archive": "123456789012"})))) == 0
}

test_violation_reader_without_expectation if {
	every ids in [
		json.marshal({"log-archive": "123456789012"}),
		json.marshal({"security": "123456789012"}),
		json.marshal({"security": "2222"}),
		"{",
	] {
		some m in shared_msgs(shared_plan(with_reader([reader_list, reader_get], [reader]), ids))
		contains(m, "期待の読み手のアカウント")
	}

	# data source が無い root
	some m in p.deny with input as [{"path": "env/log-archive-workload.json", "contents": {"plan_format_version": "1.2", "resource_changes": with_reader([reader_list, reader_get], [reader])}}] with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": reader_decl}
	contains(m, "期待の読み手のアカウント")
}

# 区別のための対: 共有の一覧の security と違うアカウントの role は、3文を揃えても落ちる。
test_violation_reader_differs_from_shared_account_ids if {
	some m in shared_msgs(shared_plan(with_reader([reader_list, reader_get], [reader]), json.marshal({"security": "111111111111"})))
	contains(m, "期待の読み手の role ではありません")
}

# 読み手が無い plan は、期待を読めなくても落ちない。
test_pass_no_reader_without_expectation if {
	count(p.deny) == 0 with input as [{"path": "env/log-archive-workload.json", "contents": {"plan_format_version": "1.2", "resource_changes": valid}}] with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": reader_decl}
}

test_violation_malformed_reader_declaration if {
	every d in [
		{},
		{"fixed": {"p": "2222"}, "shared": reader_decl.shared, "optional_roots": ["p"]},
		{"fixed": reader_decl.fixed, "shared": {"address": "data.aws_ssm_parameter.account_ids", "key": "security"}, "optional_roots": ["p"]},
		{"fixed": reader_decl.fixed, "shared": reader_decl.shared, "optional_roots": ["p"], "x": 1},
		{"fixed": reader_decl.fixed, "shared": reader_decl.shared},
		{"fixed": reader_decl.fixed, "shared": reader_decl.shared, "optional_roots": "p"},
		"x",
	] {
		some m in p.deny with input as fixture.plan(valid) with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": d}
		contains(m, "宣言 audit_evidence_reader が")
	}
}

# 宣言の shared.roots の外の root は、共有の一覧を読まない（ADR-0402 決定11 の例外を宣言した root に限る）。
test_violation_shared_outside_declared_roots if {
	d := object.union(reader_decl, {"shared": object.union(reader_decl.shared, {"roots": ["other-workload"]})})
	some m in p.deny with input as shared_plan(with_reader([reader_list, reader_get], [reader]), json.marshal({"security": "222222222222"})) with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": d}
	contains(m, "期待の読み手のアカウント")
}

shared_plan_records(rcs, records) := [{"path": "env/log-archive-workload.json", "contents": {
	"plan_format_version": "1.2",
	"resource_changes": rcs,
	"prior_state": {"values": {"root_module": {"resources": records}}},
}}]

shared_record(mode, ids) := {"address": "data.aws_ssm_parameter.account_ids", "mode": mode, "values": {"insecure_value": ids}}

test_violation_shared_record_not_single_data if {
	ids := json.marshal({"security": "222222222222"})
	every records in [
		[shared_record("data", ids), shared_record("data", ids)],
		[shared_record("managed", ids)],
		[],
	] {
		some m in shared_msgs(shared_plan_records(with_reader([reader_list, reader_get], [reader]), records))
		contains(m, "期待の読み手のアカウント")
	}
}

# 別の plan のファイルの値へは寄らない。
test_violation_shared_from_other_plan_file if {
	ids := json.marshal({"security": "222222222222"})
	files := [
		{"path": "env/log-archive-workload.json", "contents": {"plan_format_version": "1.2", "resource_changes": with_reader([reader_list, reader_get], [reader])}},
		{"path": "env/other-workload.json", "contents": {"plan_format_version": "1.2", "resource_changes": [], "prior_state": {"values": {"root_module": {"resources": [shared_record("data", ids)]}}}}},
	]
	some m in shared_msgs(files)
	contains(m, "期待の読み手のアカウント")
}

# 保管庫を持つ root は optional_roots に無ければ読み手を必ず置く。区別のための対: 同じ読み手なしの plan が、optional_roots に
# その root が在れば通り、その root を含まない空でない一覧では落ちる。
test_violation_required_root_without_readers if {
	every opt in [[], ["q"]] {
		d := object.union(reader_decl, {"optional_roots": opt})
		some m in p.deny with input as fixture.plan(valid) with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": d}
		contains(m, "読み手を必ず置く root")
	}
	count(msgs(valid)) == 0
}

test_pass_required_root_with_readers if {
	d := object.union(reader_decl, {"optional_roots": []})
	count(p.deny) == 0 with input as fixture.plan(with_reader([reader_list, reader_get], [reader])) with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": d}
}

test_violation_reader_declaration_absent if {
	some m in p.deny with input as fixture.plan(valid) with data.policy_plan as {"audit_evidence": decl}
	contains(m, "宣言 audit_evidence_reader が無いか")
}

test_violation_bucket_reader_statement_duplicated if {
	said(with_reader([reader_list, reader_get, reader_get], [reader]), "AuditReaderGetObjects が 2 件です")
	said(with_reader([reader_list, reader_list, reader_get], [reader]), "AuditReaderListBucket が 2 件です")
}

# 同じ basename の別のパスのファイルの値へは寄らない（照らす policy と同じファイルだけを読む）。
test_violation_shared_from_same_basename_other_path if {
	ids := json.marshal({"security": "222222222222"})
	files := [
		{"path": "a/log-archive-workload.json", "contents": {"plan_format_version": "1.2", "resource_changes": with_reader([reader_list, reader_get], [reader])}},
		{"path": "b/log-archive-workload.json", "contents": {"plan_format_version": "1.2", "resource_changes": [], "prior_state": {"values": {"root_module": {"resources": [shared_record("data", ids)]}}}}},
	]
	some m in shared_msgs(files)
	contains(m, "期待の読み手のアカウント")
}

# 区別のための対: 同じファイルの値は読み、別のパスに同じ basename の data が在っても2件と数えない。
test_pass_shared_ignores_same_basename_other_path if {
	ids := json.marshal({"security": "222222222222"})
	files := [
		{"path": "a/log-archive-workload.json", "contents": {"plan_format_version": "1.2", "resource_changes": with_reader([reader_list, reader_get], [reader]), "prior_state": {"values": {"root_module": {"resources": [shared_record("data", ids)]}}}}},
		{"path": "b/log-archive-workload.json", "contents": {"plan_format_version": "1.2", "resource_changes": [], "prior_state": {"values": {"root_module": {"resources": [shared_record("data", ids)]}}}}},
	]
	count(shared_msgs(files)) == 0
}

# 共有の一覧を使う root でも、optional_roots に無ければ読み手を必ず置く（fixed の root だけに限らない）。
test_required_shared_root_pair if {
	ids := json.marshal({"security": "222222222222"})
	files := shared_plan(valid, ids)
	count(p.deny) == 0 with input as files with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": reader_decl}
	d := object.union(reader_decl, {"optional_roots": ["p"]})
	some m in p.deny with input as files with data.policy_plan as {"audit_evidence": decl, "audit_evidence_reader": d}
	contains(m, "読み手を必ず置く root")
}
