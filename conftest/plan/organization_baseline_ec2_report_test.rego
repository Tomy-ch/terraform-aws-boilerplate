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

bucket_policy(write, writer) := rc("aws_s3_bucket_policy", "module.organization_baseline.module.ec2_report.aws_s3_bucket_policy.this", {"policy": json.marshal({"Statement": [{
	"Sid": "DenyObjectWriteByOthers", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject", "s3:ReplicateObject"], "Resource": write,
	"Condition": {"ArnNotEquals": {"aws:PrincipalArn": writer}},
}]})})

break_glass_arn := "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"

apply_identity_arn := "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"

plan_arn := "arn:aws:iam::111111111111:role/tabp-admin-ci-plan"

break_glass_role := rc("aws_iam_role", "module.organization_baseline.module.break_glass.aws_iam_role.this", {"name": "tabp-break-glass", "path": "/break-glass/"})

# internal/ec2-report/tests/encryption.tftest.hcl の期待値と同じ形の4つの文。管理の Action は一部だけを置く。
key_admin(principals) := {"Sid": "ApplyIdentityKeyAdministration", "Effect": "Allow", "Principal": {"AWS": principals}, "Action": ["kms:DescribeKey", "kms:PutKeyPolicy"], "Resource": "*"}

key_deleter(principals) := {"Sid": "BreakGlassKeyAdministration", "Effect": "Allow", "Principal": {"AWS": principals}, "Action": ["kms:DescribeKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"], "Resource": "*"}

key_read(principals) := {"Sid": "PlanRoleRead", "Effect": "Allow", "Principal": {"AWS": principals}, "Action": ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags"], "Resource": "*"}

key_crypto(principals, write) := {
	"Sid": "ReportRoleViaS3", "Effect": "Allow", "Principal": {"AWS": principals}, "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
	"Condition": {"StringEquals": {"kms:ViaService": "s3.ap-northeast-1.amazonaws.com"}, "StringLike": {"kms:EncryptionContext:aws:s3:arn": write}},
}

key_policy_of(statements) := rc("aws_kms_key_policy", "module.organization_baseline.module.ec2_report.aws_kms_key_policy.this", {"policy": json.marshal({"Statement": statements})})

good_key_statements(write) := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]

key_policy(write) := key_policy_of(good_key_statements(write))

all_good := [trust(good_trust), role_policy(sprintf("%s/*", [bucket_arn])), bucket_policy(sprintf("%s/*", [bucket_arn]), role_arn), key_policy([sprintf("%s/*", [bucket_arn])]), break_glass_role]

with_key_statements(statements) := array.concat(array.slice(all_good, 0, 3), [key_policy_of(statements), break_glass_role])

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
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_apply_identity_can_delete_key if {
	s := [key_deleter([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_deleter_second_role if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn, apply_identity_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_admin_second_role if {
	s := [key_admin([apply_identity_arn, "arn:aws:iam::111111111111:role/other"]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_admin_is_report_role if {
	s := [key_admin([role_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_admin_absent if {
	s := [key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_reader_is_admin if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([apply_identity_arn]), key_crypto([role_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_reader_is_break_glass if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([break_glass_arn]), key_crypto([role_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_reader_two_roles if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn, "arn:aws:iam::111111111111:role/other"]), key_crypto([role_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_read_absent if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_crypto([role_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_crypto_to_other_role if {
	s := [key_admin([apply_identity_arn]), key_deleter([break_glass_arn]), key_read([plan_arn]), key_crypto([role_arn, plan_arn], write)]
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_key_extra_statement if {
	extra := {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Action": "kms:DescribeKey", "Resource": "*"}
	s := array.concat(good_key_statements(write), [extra])
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(with_key_statements(s)))
}

test_violation_break_glass_role_absent if {
	fixture.has("[PLAN-EC2R-04] p.json: ", messages(array.slice(all_good, 0, 4)))
}
