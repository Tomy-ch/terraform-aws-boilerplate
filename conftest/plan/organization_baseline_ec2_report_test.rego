package plan.organization_baseline_ec2_report_test

import data.plan.fixture
import data.plan.organization_baseline_ec2_report as gate

bucket_arn := "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an"

role_arn := "arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report"

sso_pattern := "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-organization-admin_*"

rc(type, address, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

trust(statements) := rc("aws_iam_role", "module.organization_baseline.module.ec2_report.aws_iam_role.this", {
	"name": "tabp-ec2-report",
	"path": "/ec2-report/",
	"assume_role_policy": json.marshal({"Version": "2012-10-17", "Statement": statements}),
})

good_trust := [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Action": "sts:AssumeRole", "Condition": {"ArnLike": {"aws:PrincipalArn": sso_pattern}}}]

role_policy(write) := rc("aws_iam_role_policy", "module.organization_baseline.module.ec2_report.aws_iam_role_policy.this", {"policy": json.marshal({"Statement": [
	{"Effect": "Allow", "Action": "s3:PutObject", "Resource": write},
	{"Effect": "Allow", "Action": "s3:GetObject", "Resource": sprintf("%s/*", [bucket_arn])},
]})})

# 暗号化の2つの Deny（PLAN-EC2R-05）。鍵と Bucket の ARN は plan の値で比べる。
report_key_arn := "arn:aws:kms:ap-northeast-1:111111111111:key/00000000-0000-0000-0000-0000000000e1"

key_rc := rc("aws_kms_key", "module.organization_baseline.module.ec2_report.aws_kms_key.this", {"arn": report_key_arn})

bucket_rc := rc("aws_s3_bucket", "module.organization_baseline.module.ec2_report.aws_s3_bucket.this", {"arn": bucket_arn})

encryption_deny(key, value) := {"Sid": "E", "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject", "Resource": sprintf("%s/*", [bucket_arn]), "Condition": {"Null": {key: "false"}, "StringNotEquals": {key: value}}}

managed_key_deny := {"Sid": "M", "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject", "Resource": sprintf("%s/*", [bucket_arn]), "Condition": {"StringEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}, "Null": {"s3:x-amz-server-side-encryption-aws-kms-key-id": "true"}}}

good_encryption := [
	encryption_deny("s3:x-amz-server-side-encryption", "aws:kms"),
	encryption_deny("s3:x-amz-server-side-encryption-aws-kms-key-id", report_key_arn),
	managed_key_deny,
]

writer_deny := {"Sid": "DenyObjectWriteByOthers", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject", "s3:ReplicateObject"], "Resource": sprintf("%s/*", [bucket_arn]), "Condition": {"ArnNotEquals": {"aws:PrincipalArn": role_arn}}}

bucket_policy(write, writer) := rc("aws_s3_bucket_policy", "module.organization_baseline.module.ec2_report.aws_s3_bucket_policy.this", {"policy": json.marshal({"Statement": array.concat(
	[{
		"Sid": "DenyObjectWriteByOthers", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject", "s3:ReplicateObject"], "Resource": write,
		"Condition": {"ArnNotEquals": {"aws:PrincipalArn": writer}},
	}],
	good_encryption,
)})})

break_glass_arn := "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"

apply_identity_arn := "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"

plan_arn := "arn:aws:iam::111111111111:role/tabp-admin-ci-plan"

break_glass_role := rc("aws_iam_role", "module.organization_baseline.module.break_glass.aws_iam_role.this", {"name": "tabp-break-glass", "path": "/break-glass/"})

# internal/ec2-report/tests/encryption.tftest.hcl の期待値と同じ形の4つの文。
admin_actions := data.policy_plan.organization_baseline.ec2_report.key_administration_actions

key_admin_with(principals, actions) := {"Sid": "ApplyIdentityKeyAdministration", "Effect": "Allow", "Principal": {"AWS": principals}, "Action": actions, "Resource": "*"}

key_admin(principals) := key_admin_with(principals, [a | some a in admin_actions; a != "kms:ScheduleKeyDeletion"])

key_deleter_with(principals, actions) := {"Sid": "BreakGlassKeyAdministration", "Effect": "Allow", "Principal": {"AWS": principals}, "Action": actions, "Resource": "*"}

key_deleter(principals) := key_deleter_with(principals, admin_actions)

key_read(principals) := {"Sid": "PlanRoleRead", "Effect": "Allow", "Principal": {"AWS": principals}, "Action": ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags"], "Resource": "*"}

key_crypto(principals, write) := {
	"Sid": "ReportRoleViaS3", "Effect": "Allow", "Principal": {"AWS": principals}, "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
	"Condition": {"StringEquals": {"kms:ViaService": "s3.ap-northeast-1.amazonaws.com"}, "StringLike": {"kms:EncryptionContext:aws:s3:arn": write}},
}

key_policy_of(statements) := rc("aws_kms_key_policy", "module.organization_baseline.module.ec2_report.aws_kms_key_policy.this", {"policy": json.marshal({"Statement": statements})})

good_key_statements(write) := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]

key_policy(write) := key_policy_of(good_key_statements(write))

# 鍵と Bucket は、05 が ARN を比べるために入力に置く。
all_good := [trust(good_trust), role_policy(sprintf("%s/*", [bucket_arn])), bucket_policy(sprintf("%s/*", [bucket_arn]), role_arn), key_policy([sprintf("%s/*", [bucket_arn])]), break_glass_role, key_rc, bucket_rc]

with_key_statements(statements) := array.concat(array.slice(all_good, 0, 3), [key_policy_of(statements), break_glass_role, key_rc, bucket_rc])

ids(rcs) := {substring(m, 0, 14) | some m in messages(rcs)}

messages(rcs) := msgs if {
	msgs := gate.deny with input as fixture.plan(rcs)
}

test_pass_report_role_and_writers if {
	count(messages(all_good)) == 0
}

test_pass_module_absent if {
	count(messages([])) == 0
}

test_violation_trust_without_condition if {
	t := [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Action": "sts:AssumeRole"}]
	fixture.has("[PLAN-EC2R-02] p.json: ", messages(array.concat([trust(t)], array.slice(all_good, 1, 4))))
}

test_violation_trust_of_other_permission_set if {
	t := [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Action": "sts:AssumeRole", "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-read-only_*"}}}]
	fixture.has("[PLAN-EC2R-02] p.json: ", messages(array.concat([trust(t)], array.slice(all_good, 1, 4))))
}

test_violation_trust_of_other_account if {
	t := [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:root"}, "Action": "sts:AssumeRole", "Condition": {"ArnLike": {"aws:PrincipalArn": sso_pattern}}}]
	fixture.has("[PLAN-EC2R-02] p.json: ", messages(array.concat([trust(t)], array.slice(all_good, 1, 4))))
}

test_violation_second_trust_statement if {
	t := array.concat(good_trust, [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}])
	fixture.has("[PLAN-EC2R-02] p.json: ", messages(array.concat([trust(t)], array.slice(all_good, 1, 4))))
}

test_violation_role_writes_outside_bucket_policy_writer if {
	rcs := [all_good[0], role_policy("arn:aws:s3:::other/*"), all_good[2], all_good[3], break_glass_role]
	fixture.has("[PLAN-EC2R-03] ", messages(rcs))
}

test_violation_key_policy_prefix_differs if {
	rcs := [all_good[0], all_good[1], all_good[2], key_policy([sprintf("%s/x/*", [bucket_arn])]), break_glass_role]
	fixture.has("[PLAN-EC2R-03] ", messages(rcs))
}

test_violation_bucket_policy_writer_is_not_the_role if {
	rcs := [all_good[0], all_good[1], bucket_policy(sprintf("%s/*", [bucket_arn]), "arn:aws:iam::111111111111:role/other"), all_good[3], break_glass_role]
	fixture.has("[PLAN-EC2R-03] ", messages(rcs))
}

test_violation_role_policy_absent if {
	rcs := [all_good[0], all_good[2], all_good[3], break_glass_role]
	fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.role_policy の ", messages(rcs))
}

write := [sprintf("%s/*", [bucket_arn])]

test_violation_key_deleter_is_not_break_glass if {
	s := [key_admin([apply_identity_arn]), key_deleter(["arn:aws:iam::111111111111:role/other"]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

# PLAN-SBW-12 は宣言の Sid の文の Principal にだけ break-glass の role を受けるので、その Sid を実物と一致させる。
test_violation_key_deleter_sid_differs if {
	s := [key_admin([apply_identity_arn]), json.patch(key_deleter([break_glass_arn]), [{"op": "replace", "path": "/Sid", "value": "Admin"}]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

# 宣言が無く、文にも Sid が無くても通さない。
test_violation_key_deleter_without_sid_and_undeclared if {
	s := [key_admin([apply_identity_arn]), object.remove(key_deleter([break_glass_arn]), ["Sid"]), key_read([plan_arn]), key_crypto([role_arn], write)]
	found := gate.deny with input as fixture.plan(with_key_statements(s)) with data.policy_plan.organization_baseline.ec2_report.key_break_glass_statement_sid as null
	{m | some m in found; startswith(m, "[PLAN-EC2R-04]")} != set()
}

test_violation_key_deleter_sid_undeclared if {
	found := gate.deny with input as fixture.plan(all_good) with data.policy_plan.organization_baseline.ec2_report.key_break_glass_statement_sid as null
	{m | some m in found; startswith(m, "[PLAN-EC2R-04]")} != set()
}

test_violation_apply_identity_can_delete_key if {
	s := [key_deleter([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_deleter_second_role if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn, apply_identity_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_admin_second_role if {
	s := [key_admin([apply_identity_arn, "arn:aws:iam::111111111111:role/other"]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_admin_is_report_role if {
	s := [key_admin([role_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_admin_absent if {
	s := [key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_reader_is_admin if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([apply_identity_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_reader_is_break_glass if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([break_glass_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_reader_two_roles if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn, "arn:aws:iam::111111111111:role/other"]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_read_absent if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_crypto_to_other_role if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn, plan_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_extra_statement if {
	extra := {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Action": "kms:DescribeKey", "Resource": "*"}
	s := array.concat(good_key_statements(write), [extra])
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_break_glass_role_absent if {
	ids(array.concat(array.slice(all_good, 0, 4), [key_rc, bucket_rc])) == {"[PLAN-EC2R-04]"}
}

test_violation_apply_identity_admin_with_extra_action if {
	s := [key_admin_with([apply_identity_arn], array.concat([a | some a in admin_actions; a != "kms:ScheduleKeyDeletion"], ["kms:ReplicateKey"])), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_break_glass_admin_missing_one_action if {
	s := [key_admin([apply_identity_arn]), key_deleter_with([break_glass_arn], [a | some a in admin_actions; a != "kms:UpdateAlias"]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_no_admin_can_delete_key if {
	s := [key_admin([apply_identity_arn]), key_admin_with([break_glass_arn], [a | some a in admin_actions; a != "kms:ScheduleKeyDeletion"]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_deleter_absent if {
	s := [key_admin([apply_identity_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

# 鍵の生成を許す文が無ければ、03 の Key Policy の object も空になる。
test_violation_key_crypto_absent if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn])]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-03]", "[PLAN-EC2R-04]"}
}

test_violation_key_policy_without_statements if {
	ids(with_key_statements([])) == {"[PLAN-EC2R-03]", "[PLAN-EC2R-04]"}
}

test_violation_key_deny_statement if {
	deny := json.patch(key_read([plan_arn]), [{"op": "replace", "path": "/Effect", "value": "Deny"}])
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), deny, key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_reader_wildcard_principal if {
	star := json.patch(key_read([plan_arn]), [{"op": "replace", "path": "/Principal", "value": "*"}])
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), star, key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_reader_service_principal if {
	svc := json.patch(key_read([plan_arn]), [{"op": "replace", "path": "/Principal", "value": {"Service": "s3.amazonaws.com"}}])
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), svc, key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

# 4つの文の形では、鍵の生成を許す文の数だけを崩す入力は作れない。管理の文に足すと Action の一致も、文を足すと文の数も崩れる。
test_violation_key_admin_also_grants_crypto if {
	both := key_admin_with([apply_identity_arn], array.concat([a | some a in admin_actions; a != "kms:ScheduleKeyDeletion"], ["kms:GenerateDataKey"]))
	s := [both, key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_second_crypto_statement if {
	s := array.concat(good_key_statements(write), [key_crypto([role_arn], write)])
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_deleter_is_account_root if {
	s := [key_admin([apply_identity_arn]), key_deleter(["arn:aws:iam::111111111111:root"]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_key_read_with_extra_action if {
	extra := json.patch(key_read([plan_arn]), [{"op": "add", "path": "/Action/-", "value": "kms:ListGrants"}])
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), extra, key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

unreadable(r) := json.patch(r, [{"op": "replace", "path": "/change/after/policy", "value": "{"}])

unknown(r, attr) := json.patch(r, [{"op": "remove", "path": sprintf("/change/after/%s", [attr])}, {"op": "replace", "path": "/change/after_unknown", "value": {attr: true}}])

test_violation_key_policy_unreadable if {
	# 読めない Key Policy では、03 も鍵の生成を許す object を読めない。
	ids(array.concat(array.slice(all_good, 0, 3), [unreadable(all_good[3]), break_glass_role, key_rc, bucket_rc])) == {"[PLAN-EC2R-03]", "[PLAN-EC2R-04]"}
}

test_violation_key_policy_unknown if {
	ids(array.concat(array.slice(all_good, 0, 3), [unknown(all_good[3], "policy"), break_glass_role, key_rc, bucket_rc])) == {"[PLAN-EC2R-03]", "[PLAN-EC2R-04]"}
}

test_violation_trust_unreadable if {
	t := json.patch(trust(good_trust), [{"op": "replace", "path": "/change/after/assume_role_policy", "value": "{"}])
	fixture.has("[PLAN-EC2R-02] p.json: ", messages(array.concat([t], array.slice(all_good, 1, 5))))
}

test_violation_trust_without_statements if {
	fixture.has("[PLAN-EC2R-02] p.json: ", messages(array.concat([trust([])], array.slice(all_good, 1, 5))))
}

test_violation_trust_pattern_with_inner_wildcard if {
	p := "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_*-organization-admin_*"
	t := [json.patch(good_trust[0], [{"op": "replace", "path": "/Condition/ArnLike/aws:PrincipalArn", "value": p}])]
	fixture.has("[PLAN-EC2R-02] p.json: ", messages(array.concat([trust(t)], array.slice(all_good, 1, 5))))
}

test_violation_trust_other_action if {
	t := [json.patch(good_trust[0], [{"op": "replace", "path": "/Action", "value": "sts:AssumeRoleWithWebIdentity"}])]
	fixture.has("[PLAN-EC2R-02] p.json: ", messages(array.concat([trust(t)], array.slice(all_good, 1, 5))))
}

test_violation_trust_with_not_principal if {
	t := [json.patch(good_trust[0], [{"op": "add", "path": "/NotPrincipal", "value": {"AWS": "arn:aws:iam::111111111111:root"}}])]
	fixture.has("[PLAN-EC2R-02] p.json: ", messages(array.concat([trust(t)], array.slice(all_good, 1, 5))))
}

test_violation_role_policy_without_put_object if {
	r := rc("aws_iam_role_policy", "module.organization_baseline.module.ec2_report.aws_iam_role_policy.this", {"policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": sprintf("%s/*", [bucket_arn])}]})})
	fixture.has("[PLAN-EC2R-03] ", messages([all_good[0], r, all_good[2], all_good[3], break_glass_role]))
}

test_violation_bucket_policy_without_writer_deny if {
	b := rc("aws_s3_bucket_policy", "module.organization_baseline.module.ec2_report.aws_s3_bucket_policy.this", {"policy": json.marshal({"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:DeleteObject", "Resource": sprintf("%s/*", [bucket_arn])}]})})
	fixture.has("[PLAN-EC2R-03] ", messages([all_good[0], all_good[1], b, all_good[3], break_glass_role]))
}

test_violation_key_policy_without_generate_data_key if {
	c := json.patch(key_crypto([role_arn], write), [{"op": "replace", "path": "/Action", "value": ["kms:Decrypt"]}])
	found := messages(with_key_statements([key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), c]))
	fixture.has("[PLAN-EC2R-03] ", found)
}

test_violation_role_absent if {
	fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.role の ", messages(array.slice(all_good, 1, 5)))
}

test_violation_bucket_policy_absent if {
	fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.bucket_policy の ", messages([all_good[0], all_good[1], all_good[3], break_glass_role]))
}

test_violation_key_policy_absent if {
	fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.key_policy の ", messages(array.concat(array.slice(all_good, 0, 3), [break_glass_role])))
}

# usecase が入力に在るのに宣言の module の下が無い（module の address が変わった）なら落とす。
test_violation_module_moved if {
	moved := [json.patch(r, [{"op": "replace", "path": "/address", "value": replace(r.address, ".module.ec2_report.", ".module.report.")}]) | some r in array.slice(all_good, 0, 4)]
	fixture.has("[PLAN-EC2R-00] p.json: organization-baseline の resource が入力に在るのに", messages(array.concat(moved, [break_glass_role])))
}

# with で data.policy_plan の下の object を差し替えると既存の値と合わさるので、宣言を丸ごと組み直す。
test_violation_module_declaration_removed if {
	every patch in [
		[{"op": "remove", "path": "/organization_baseline/ec2_report/module"}],
		[{"op": "replace", "path": "/organization_baseline/ec2_report/module", "value": ""}],
		[{"op": "replace", "path": "/organization_baseline/ec2_report/module", "value": 1}],
		[{"op": "remove", "path": "/organization_baseline/ec2_report"}],
	] {
		found := gate.deny with input as fixture.plan(all_good) with data.policy_plan as json.patch(data.policy_plan, patch)
		fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.module が", found)
	}
}

test_violation_admin_actions_declaration_removed if {
	found := gate.deny with input as fixture.plan(all_good) with data.policy_plan.organization_baseline.ec2_report.key_administration_actions as []
	fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.key_administration_actions", found)
}

test_violation_admin_actions_declaration_malformed if {
	every v in [null, "kms:ScheduleKeyDeletion", ["kms:ScheduleKeyDeletion", 1], ["kms:PutKeyPolicy"], ["kms:ScheduleKeyDeletion", "kms:ScheduleKeyDeletion"], ["kms:ScheduleKeyDeletion", "kms:schedulekeydeletion"], ["kms:*", "kms:ScheduleKeyDeletion"], ["s3:GetObject", "kms:ScheduleKeyDeletion"]] {
		decl := json.patch(data.policy_plan, [{"op": "replace", "path": "/organization_baseline/ec2_report/key_administration_actions", "value": v}])
		found := gate.deny with input as fixture.plan(all_good) with data.policy_plan as decl
		fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.key_administration_actions", found)
	}
}

test_violation_admin_actions_declaration_removed_key if {
	decl := json.patch(data.policy_plan, [{"op": "remove", "path": "/organization_baseline/ec2_report/key_administration_actions"}])
	found := gate.deny with input as fixture.plan(all_good) with data.policy_plan as decl
	fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.key_administration_actions", found)
}

# organization-baseline の外の module だけの入力では、宣言の module の下を求めない。
test_pass_only_unrelated_modules if {
	count(messages([rc("aws_iam_role", "module.other.aws_iam_role.this", {"name": "x", "path": "/"})])) == 0
}

bootstrap_user := "arn:aws:iam::111111111111:user/tabp-bootstrap"

key_bootstrap(principals, actions) := {"Sid": "BootstrapExecutorKeyAdministration", "Effect": "Allow", "Principal": {"AWS": principals}, "Action": actions, "Resource": "*"}

# 宣言を差し替えて評価する。with で data.policy_plan の下を差し替えると既存の値と合わさるので、丸ごと組み直す。
ids_with(rcs, ops) := {substring(m, 0, 14) | some m in gate.deny with input as fixture.plan(rcs) with data.policy_plan as json.patch(data.policy_plan, ops)}

with_bootstrap_user := [{"op": "replace", "path": "/organization_baseline/ec2_report/bootstrap_executor_user_arn", "value": bootstrap_user}]

# 段4 の実行者の文は、宣言の Sid で、reference の入力の宣言（bootstrap_executor_user_arn）の user だけを受ける（決定3）。
test_pass_with_bootstrap_executor if {
	count(ids_with(with_key_statements(array.concat(good_key_statements(write), [key_bootstrap([bootstrap_user], admin_actions)])), with_bootstrap_user)) == 0
}

# 入力が null なら段4 の実行者の文を持たない。
test_violation_bootstrap_executor_without_input if {
	ids(with_key_statements(array.concat(good_key_statements(write), [key_bootstrap([bootstrap_user], admin_actions)]))) == {"[PLAN-EC2R-04]"}
}

# 入力が在るのに段4 の実行者の文が無いか、別の user を名指せば落とす。
test_violation_bootstrap_executor_missing_or_other_user if {
	every s in [
		good_key_statements(write),
		array.concat(good_key_statements(write), [key_bootstrap(["arn:aws:iam::111111111111:user/other"], admin_actions)]),
	] {
		ids_with(with_key_statements(s), with_bootstrap_user) == {"[PLAN-EC2R-04]"}
	}
}

test_violation_bootstrap_executor_declaration_malformed if {
	every v in ["", 1, ["x"]] {
		s := array.concat(good_key_statements(write), [key_bootstrap([bootstrap_user], admin_actions)])
		ids_with(with_key_statements(s), [{"op": "replace", "path": "/organization_baseline/ec2_report/bootstrap_executor_user_arn", "value": v}]) == {"[PLAN-EC2R-04]"}
	}
}

test_violation_bootstrap_executor_shapes if {
	every b in [
		key_bootstrap(["arn:aws:iam::222222222222:user/tabp-bootstrap"], admin_actions),
		key_bootstrap(["arn:aws:iam::111111111111:user/x/tabp-bootstrap"], admin_actions),
		key_bootstrap([apply_identity_arn], admin_actions),
		key_bootstrap([bootstrap_user, "arn:aws:iam::111111111111:user/other"], admin_actions),
		key_bootstrap([bootstrap_user], [a | some a in admin_actions; a != "kms:ScheduleKeyDeletion"]),
		json.patch(key_bootstrap([bootstrap_user], admin_actions), [{"op": "add", "path": "/Condition", "value": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]),
	] {
		ids_with(with_key_statements(array.concat(good_key_statements(write), [b])), with_bootstrap_user) == {"[PLAN-EC2R-04]"}
	}
}

test_violation_two_bootstrap_executors if {
	s := array.concat(good_key_statements(write), [key_bootstrap([bootstrap_user], admin_actions), key_bootstrap([bootstrap_user], admin_actions)])
	ids_with(with_key_statements(s), with_bootstrap_user) == {"[PLAN-EC2R-04]"}
}

# 宣言の Sid でない user の文は、4つの文の外の文として落とす。
test_violation_bootstrap_executor_with_other_sid if {
	b := json.patch(key_bootstrap([bootstrap_user], admin_actions), [{"op": "replace", "path": "/Sid", "value": "Other"}])
	ids_with(with_key_statements(array.concat(good_key_statements(write), [b])), with_bootstrap_user) == {"[PLAN-EC2R-04]"}
}

# 削除を除く管理は apply-identity の role に、読み取りは plan の role に名指す。入れ替えれば落とす。
test_violation_admin_and_reader_swapped if {
	s := [key_admin([plan_arn]), key_deleter([break_glass_arn]), key_read([apply_identity_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

# 名前の接尾辞が合っても、reference の入力の宣言と違う role は落とす。
test_violation_other_ci_roles if {
	every s in [
		[key_admin(["arn:aws:iam::111111111111:role/other-ci-apply-identity"]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)],
		[key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read(["arn:aws:iam::111111111111:role/other-ci-plan"]), key_crypto([role_arn], write)],
	] {
		ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
	}
}

test_violation_admin_role_name_suffix if {
	s := [key_admin(["arn:aws:iam::111111111111:role/other"]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

test_violation_reader_role_name_suffix if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read(["arn:aws:iam::111111111111:role/x/tabp-admin-ci-plan"]), key_crypto([role_arn], write)]
	ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
}

# 鍵の生成を許す文が S3 の外のサービスを経由すれば、report の書き込みの object に数えない。
test_violation_key_crypto_via_other_service if {
	c := json.patch(key_crypto([role_arn], write), [{"op": "replace", "path": "/Condition/StringEquals/kms:ViaService", "value": "sqs.ap-northeast-1.amazonaws.com"}])
	ids(with_key_statements([key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), c])) == {"[PLAN-EC2R-03]"}
}

# 書き手は report の role のまま、3つの書き込み先がどれも空なら、03 だけで落とす。
test_violation_all_write_targets_empty if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], [])]
	found := ids([all_good[0], role_policy([]), bucket_policy([], role_arn), key_policy_of(s), break_glass_role, key_rc, bucket_rc])
	found == {"[PLAN-EC2R-03]"}
}

# 段4 の実行者の文の形（決定3）。
test_violation_bootstrap_executor_statement_shapes if {
	every patch in [
		[{"op": "replace", "path": "/Effect", "value": "Deny"}],
		[{"op": "replace", "path": "/Resource", "value": "arn:aws:kms:ap-northeast-1:111111111111:key/k"}],
		[{"op": "replace", "path": "/Principal", "value": {"AWS": [bootstrap_user], "Service": "s3.amazonaws.com"}}],
	] {
		b := json.patch(key_bootstrap([bootstrap_user], admin_actions), patch)
		ids_with(with_key_statements(array.concat(good_key_statements(write), [b])), with_bootstrap_user) == {"[PLAN-EC2R-04]"}
	}
}

# role の ARN の宣言が空か無ければ、どの role も縛れないので落とす。
test_violation_role_arn_declaration_malformed if {
	every patch in [
		[{"op": "replace", "path": "/organization_baseline/ec2_report/apply_identity_role_arn", "value": ""}],
		[{"op": "remove", "path": "/organization_baseline/ec2_report/apply_identity_role_arn"}],
		[{"op": "replace", "path": "/organization_baseline/ec2_report/plan_role_arn", "value": ""}],
		[{"op": "remove", "path": "/organization_baseline/ec2_report/plan_role_arn"}],
	] {
		found := {substring(m, 0, 14) | some m in gate.deny with input as fixture.plan(with_key_statements(good_key_statements(write))) with data.policy_plan as json.patch(data.policy_plan, patch)}
		found == {"[PLAN-EC2R-04]"}
	}
}

with_bucket_statements(statements) := array.concat(
	[all_good[0], all_good[1], rc("aws_s3_bucket_policy", "module.organization_baseline.module.ec2_report.aws_s3_bucket_policy.this", {"policy": json.marshal({"Statement": array.concat([writer_deny], statements)})})],
	[all_good[3], break_glass_role, key_rc, bucket_rc],
)

test_pass_encryption_denies if {
	count(messages(with_bucket_statements(good_encryption))) == 0
}

test_violation_encryption_deny_shapes if {
	every s in [
		[good_encryption[1], managed_key_deny],
		[good_encryption[0], managed_key_deny],
		[json.patch(good_encryption[0], [{"op": "replace", "path": "/Condition", "value": {"StringNotEqualsIfExists": {"s3:x-amz-server-side-encryption": "aws:kms"}}}]), good_encryption[1], managed_key_deny],
		[json.patch(good_encryption[0], [{"op": "replace", "path": "/Condition", "value": {"StringNotEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}}}]), good_encryption[1], managed_key_deny],
		[json.patch(good_encryption[0], [{"op": "replace", "path": "/Condition/Null/s3:x-amz-server-side-encryption", "value": "true"}]), good_encryption[1], managed_key_deny],
		[good_encryption[0], json.patch(good_encryption[1], [{"op": "remove", "path": "/Condition/Null"}]), managed_key_deny],
		[good_encryption[0], encryption_deny("s3:x-amz-server-side-encryption-aws-kms-key-id", "arn:aws:kms:ap-northeast-1:111111111111:key/other"), managed_key_deny],
		[good_encryption[0], encryption_deny("s3:x-amz-server-side-encryption-aws-kms-key-id", "alias/tabp-ec2-report"), managed_key_deny],
		[json.patch(good_encryption[0], [{"op": "replace", "path": "/Effect", "value": "Allow"}]), good_encryption[1], managed_key_deny],
		[json.patch(good_encryption[0], [{"op": "replace", "path": "/Resource", "value": "*"}]), good_encryption[1], managed_key_deny],
		[json.patch(good_encryption[0], [{"op": "replace", "path": "/Action", "value": ["s3:PutObject", "s3:GetObject"]}]), good_encryption[1], managed_key_deny],
		[good_encryption[0], json.patch(good_encryption[1], [{"op": "replace", "path": "/Action", "value": "s3:DeleteObject"}]), managed_key_deny],
	] {
		ids(with_bucket_statements(s)) == {"[PLAN-EC2R-05]"}
	}
}

# 05 が比べる鍵と Bucket の宣言と ARN（PLAN-EC2R-00）。
test_violation_key_declaration_removed if {
	found := gate.deny with input as fixture.plan(all_good) with data.policy_plan as json.patch(data.policy_plan, [{"op": "remove", "path": "/organization_baseline/ec2_report/key"}])
	fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.key の null が入力にありません", found)
}

test_violation_key_absent if {
	fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.key の ", messages(array.slice(all_good, 0, 5)))
}

test_violation_report_arns_not_fixed if {
	every rcs in [
		array.concat(array.slice(all_good, 0, 5), [rc("aws_kms_key", key_rc.address, {}), bucket_rc]),
		array.concat(array.slice(all_good, 0, 5), [unknown(key_rc, "arn"), bucket_rc]),
		array.concat(array.slice(all_good, 0, 5), [key_rc, rc("aws_s3_bucket", bucket_rc.address, {})]),
	] {
		ids(rcs) == {"[PLAN-EC2R-00]"}
	}
}

# 宣言の ARN が重なると、同じ role が管理と読み取りの両方に当たる。
test_violation_overlapping_role_declarations if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([apply_identity_arn]), key_crypto([role_arn], write)]
	ids_with(with_key_statements(s), [{"op": "replace", "path": "/organization_baseline/ec2_report/plan_role_arn", "value": apply_identity_arn}]) == {"[PLAN-EC2R-04]"}
}

# 宣言の ARN を合わせても、break-glass の role か report の role を管理に名指せば落とす。
test_violation_admin_is_break_glass_or_report_role_with_matching_declaration if {
	every admin in [break_glass_arn, role_arn] {
		s := [key_admin([admin]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
		ids_with(with_key_statements(s), [{"op": "replace", "path": "/organization_baseline/ec2_report/apply_identity_role_arn", "value": admin}]) == {"[PLAN-EC2R-04]"}
	}
}

# 管理か読み取りの文が role を1つも名指さなければ落とす（名指した role の縛りは空の集合で真になる）。
test_violation_admin_or_reader_without_roles if {
	every s in [
		[key_admin([]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)],
		[key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([]), key_crypto([role_arn], write)],
	] {
		ids(with_key_statements(s)) == {"[PLAN-EC2R-04]"}
	}
}

# 05 の文の形（Principal と余分な key）。
test_violation_encryption_deny_principal_and_extra_key if {
	every s in [
		[json.patch(good_encryption[0], [{"op": "replace", "path": "/Principal", "value": {"AWS": role_arn}}]), good_encryption[1], managed_key_deny],
		[json.patch(good_encryption[0], [{"op": "add", "path": "/NotResource", "value": "x"}]), good_encryption[1], managed_key_deny],
	] {
		ids(with_bucket_statements(s)) == {"[PLAN-EC2R-05]"}
	}
}

# 管理か読み取りの role が break-glass の role か report の role と同じなら落とす。宣言の ARN をその role に合わせ、
# role の縛りを通したうえで、この条件だけが崩れる入力にする。
renamed_role(address, name) := rc("aws_iam_role", address, {"name": name, "path": "/"})

renamed_trust(name) := json.patch(trust(good_trust), [{"op": "replace", "path": "/change/after/name", "value": name}, {"op": "replace", "path": "/change/after/path", "value": "/"}])

test_violation_admin_or_reader_is_break_glass_role if {
	every c in [
		{"name": "tabp-admin-ci-apply-identity", "admin": true},
		{"name": "tabp-admin-ci-plan", "admin": false},
	] {
		bg := sprintf("arn:aws:iam::111111111111:role/%s", [c.name])
		admin := {true: bg, false: apply_identity_arn}[c.admin]
		reader := {true: plan_arn, false: bg}[c.admin]
		s := [key_admin([admin]), key_deleter([bg]), key_read([reader]), key_crypto([role_arn], write)]
		rcs := [all_good[0], all_good[1], all_good[2], key_policy_of(s), renamed_role(break_glass_role.address, c.name), key_rc, bucket_rc]
		key := {true: "apply_identity_role_arn", false: "plan_role_arn"}[c.admin]
		ids_with(rcs, [{"op": "replace", "path": sprintf("/organization_baseline/ec2_report/%s", [key]), "value": bg}]) == {"[PLAN-EC2R-04]"}
	}
}

test_violation_admin_or_reader_is_report_role if {
	every c in [
		{"name": "tabp-admin-ci-apply-identity", "admin": true},
		{"name": "tabp-admin-ci-plan", "admin": false},
	] {
		report := sprintf("arn:aws:iam::111111111111:role/%s", [c.name])
		admin := {true: report, false: apply_identity_arn}[c.admin]
		reader := {true: plan_arn, false: report}[c.admin]
		s := [key_admin([admin]), key_deleter([break_glass_arn]), key_read([reader]), key_crypto([report], write)]
		rcs := [renamed_trust(c.name), all_good[1], bucket_policy(sprintf("%s/*", [bucket_arn]), report), key_policy_of(s), break_glass_role, key_rc, bucket_rc]
		key := {true: "apply_identity_role_arn", false: "plan_role_arn"}[c.admin]
		ids_with(rcs, [{"op": "replace", "path": sprintf("/organization_baseline/ec2_report/%s", [key]), "value": report}]) == {"[PLAN-EC2R-04]"}
	}
}

test_violation_managed_key_deny_shapes if {
	every m in [
		null,
		json.patch(managed_key_deny, [{"op": "replace", "path": "/Condition/Null/s3:x-amz-server-side-encryption-aws-kms-key-id", "value": "false"}]),
		json.patch(managed_key_deny, [{"op": "remove", "path": "/Condition/Null"}]),
		json.patch(managed_key_deny, [{"op": "replace", "path": "/Condition/StringEquals/s3:x-amz-server-side-encryption", "value": "AES256"}]),
		json.patch(managed_key_deny, [{"op": "replace", "path": "/Effect", "value": "Allow"}]),
		json.patch(managed_key_deny, [{"op": "replace", "path": "/Resource", "value": "*"}]),
		json.patch(managed_key_deny, [{"op": "replace", "path": "/Principal", "value": {"AWS": role_arn}}]),
		json.patch(managed_key_deny, [{"op": "replace", "path": "/Action", "value": ["s3:PutObject", "s3:GetObject"]}]),
		json.patch(managed_key_deny, [{"op": "replace", "path": "/Action", "value": "s3:DeleteObject"}]),
		json.patch(managed_key_deny, [{"op": "add", "path": "/NotResource", "value": "x"}]),
	] {
		statements := [x | some x in [good_encryption[0], good_encryption[1], m]; x != null]
		ids(with_bucket_statements(statements)) == {"[PLAN-EC2R-05]"}
	}
}

test_violation_bucket_absent if {
	fixture.has("[PLAN-EC2R-00] 宣言の policy_plan.organization_baseline.ec2_report.bucket の ", messages(array.slice(all_good, 0, 6)))
}
