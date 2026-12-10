package plan.security_tooling_audit_reader_test

import data.plan.fixture
import data.plan.security_tooling_audit_reader as p

d := data.policy_plan.security_tooling.audit_reader

boundary := "arn:aws:iam::111111111111:policy/tabp-security-ci-boundary-security-tooling"

bucket := "arn:aws:s3:::tabp-log-archive-audit-222222222222-ap-northeast-1-an"

key := "arn:aws:kms:ap-northeast-1:222222222222:key/1234abcd-12ab-34cd-56ef-1234567890ab"

pattern := "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-audit-reader_*"

rc(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

trust_statement := {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root"}, "Action": "sts:AssumeRole", "Condition": {"ArnLike": {"aws:PrincipalArn": pattern}}}

role_with(statements) := rc(d.role, "aws_iam_role", {
	"name": "tabp-security-sec-audit-reader",
	"permissions_boundary": boundary,
	"max_session_duration": 3600,
	"assume_role_policy": json.marshal({"Version": "2012-10-17", "Statement": statements}),
})

role := role_with([trust_statement])

list_statement := {"Sid": "ReadArchiveBucket", "Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketVersions"], "Resource": bucket}

get_statement := {"Sid": "ReadArchiveObjects", "Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": sprintf("%s/AWSLogs/*", [bucket])}

decrypt_statement := {
	"Sid": "DecryptArchiveViaS3",
	"Effect": "Allow",
	"Action": "kms:Decrypt",
	"Resource": key,
	"Condition": {
		"StringEquals": {"kms:ViaService": "s3.ap-northeast-1.amazonaws.com"},
		"StringLike": {"kms:EncryptionContext:aws:s3:arn": sprintf("%s/AWSLogs/*", [bucket])},
	},
}

role_policy_with(statements) := rc(d.role_policy, "aws_iam_role_policy", {
	"name": "read-archive",
	"role": "tabp-security-sec-audit-reader",
	"policy": json.marshal({"Version": "2012-10-17", "Statement": statements}),
})

role_policy := role_policy_with([list_statement, get_statement, decrypt_statement])

policies_exclusive := rc(d.policies_exclusive, "aws_iam_role_policies_exclusive", {"role_name": "tabp-security-sec-audit-reader", "policy_names": ["read-archive"]})

attachments_exclusive := rc(d.attachments_exclusive, "aws_iam_role_policy_attachments_exclusive", {"role_name": "tabp-security-sec-audit-reader", "policy_arns": []})

trail := rc(data.policy_plan.security_tooling.trail, "aws_cloudtrail", {
	"name": "tabp-organization",
	"s3_bucket_name": "tabp-log-archive-audit-222222222222-ap-northeast-1-an",
	"kms_key_id": key,
})

valid := [role, role_policy, policies_exclusive, attachments_exclusive, trail]

patch(x, ops) := json.patch(x, ops)

with_after(x, k, v) := patch(x, [{"op": "add", "path": sprintf("/change/after/%s", [k]), "value": v}])

replace(rcs, i, x) := array.concat(array.concat(array.slice(rcs, 0, i), [x]), array.slice(rcs, i + 1, count(rcs)))

msgs(rcs) := got if {
	got := p.deny with input as fixture.plan(rcs)
}

only(prefix, got) if {
	count(got) == 1
	fixture.has(prefix, got)
}

test_pass_shape if {
	count(msgs(valid)) == 0
}

# 在る資源を読み戻した plan は、値が1つの欄を配列で持ち、managed policy の排他の一覧の0件を null で持ちうる。
test_pass_readback_shape if {
	readback_trust := object.union(trust_statement, {"Action": ["sts:AssumeRole"], "Principal": {"AWS": ["arn:aws:iam::111111111111:root"]}})
	readback_attachments := with_after(attachments_exclusive, "policy_arns", null)
	count(msgs([role_with([readback_trust]), role_policy, policies_exclusive, readback_attachments, trail])) == 0
}

# us-east-1 の identity source の role の path は region の段を持たない。
us_east_1_key := "arn:aws:kms:us-east-1:222222222222:key/1234abcd-12ab-34cd-56ef-1234567890ab"

us_east_1_decrypt := object.union(decrypt_statement, {"Resource": us_east_1_key, "Condition": {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}})

us_east_1_trust := object.union(trust_statement, {"Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_tabp-audit-reader_*"}}})

test_pass_us_east_1_identity_source if {
	rcs := [role_with([us_east_1_trust]), role_policy_with([list_statement, get_statement, us_east_1_decrypt]), policies_exclusive, attachments_exclusive, with_after(trail, "kms_key_id", us_east_1_key)]
	count(msgs(rcs)) == 0
}

# 区別のための対: us-east-1 の pattern は、region の段を持つ鍵の region では通らない。
test_violation_identity_source_region_mismatch if {
	only("[PLAN-SECTOOL-16]", msgs(replace(valid, 0, role_with([us_east_1_trust]))))
}

# 形を保ったまま、名前・Bucket・鍵・permission set だけを取り違えたものを落とす。
test_violation_expectations_from_outside if {
	only("[PLAN-SECTOOL-16] module.security_tooling.module.audit_reader[0].aws_iam_role.this の name tabp-security-sec-audit-reader が、組織の trail の名前から組んだ t4bp-security-sec-audit-reader", msgs(replace(valid, 4, with_after(trail, "name", "t4bp-organization"))))
	every v in ["tabp-org", "TABP-organization", "-organization", "tabp_x-organization"] {
		fixture.has(sprintf("[PLAN-SECTOOL-16] 組織の trail の名前 %s が", [v]), msgs(replace(valid, 4, with_after(trail, "name", v))))
	}
	every v in ["tabp-log-archive-audit-*", "Tabp"] {
		bad := sprintf("arn:aws:s3:::%s", [v])
		rcs := [role, role_policy_with([object.union(list_statement, {"Resource": bad}), object.union(get_statement, {"Resource": sprintf("%s/AWSLogs/*", [bad])}), object.union(decrypt_statement, {"Condition": {"StringLike": {"kms:EncryptionContext:aws:s3:arn": sprintf("%s/AWSLogs/*", [bad])}}})]), policies_exclusive, attachments_exclusive, with_after(trail, "s3_bucket_name", v)]
		fixture.has("[PLAN-SECTOOL-16] 組織の trail の s3_bucket_name", msgs(rcs))
	}
	fixture.has("[PLAN-SECTOOL-16]", msgs(replace(valid, 4, with_after(trail, "s3_bucket_name", "tabp-log-archive-audit-222222222222-ap-northeast-1-an2"))))
	fixture.has("[PLAN-SECTOOL-16]", msgs(replace(valid, 4, with_after(trail, "kms_key_id", "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789"))))
	fixture.has("[PLAN-SECTOOL-16]", p.deny) with input as fixture.plan(valid) with data.policy_plan as object.union(data.policy_plan, {"security_tooling": {"audit_reader_permission_set": "tabp-terraform-plan"}})
	every v in [null, "", "tabp_audit_reader", 1] {
		fixture.has("[PLAN-SECTOOL-16] 宣言 security_tooling.audit_reader_permission_set", p.deny) with input as fixture.plan(valid) with data.policy_plan as object.union(data.policy_plan, {"security_tooling": {"audit_reader_permission_set": v}})
	}
	every attr in ["s3_bucket_name", "kms_key_id"] {
		fixture.has("[PLAN-SECTOOL-16] 組織の trail の", msgs(replace(valid, 4, with_after(trail, attr, null))))
	}
}

# with は object を基の data へ重ねるので、宣言の object ごと差し替える。
declaration(x) := object.union(object.remove(data.policy_plan, ["security_tooling"]), {"security_tooling": object.union(object.remove(data.policy_plan.security_tooling, ["audit_reader"]), {"audit_reader": x})})

test_violation_declaration if {
	every x in [null, {}, object.remove(d, ["role"]), object.union(d, {"role": ""}), object.union(d, {"role": d.role_policy}), object.union(d, {"x": "y"})] {
		fixture.has("[PLAN-SECTOOL-16] 宣言 security_tooling.audit_reader", p.deny) with input as fixture.plan(valid) with data.policy_plan as declaration(x)
	}
}

test_violation_declared_resource_missing if {
	every i in numbers.range(0, 3) {
		fixture.has("[PLAN-SECTOOL-16] 宣言した", msgs(array.concat(array.slice(valid, 0, i), array.slice(valid, i + 1, count(valid)))))
	}
	fixture.has("[PLAN-SECTOOL-16] 宣言 security_tooling.trail", msgs(array.slice(valid, 0, 4)))
}

test_violation_role if {
	every x in [
		with_after(role, "name", null),
		with_after(role, "permissions_boundary", null),
		with_after(role, "permissions_boundary", "arn:aws:iam::aws:policy/ReadOnlyAccess"),
		with_after(role, "max_session_duration", 43200),
		with_after(role, "assume_role_policy", null),
		with_after(role, "assume_role_policy", "{"),
	] {
		fixture.has("[PLAN-SECTOOL-16]", msgs(replace(valid, 0, x)))
	}
}

test_violation_trust if {
	every t in [
		[trust_statement, trust_statement],
		[object.union(trust_statement, {"Effect": "Deny"})],
		[object.union(trust_statement, {"Principal": {"AWS": "arn:aws:iam::222222222222:root"}})],
		[object.union(trust_statement, {"Principal": {"AWS": "*"}})],
		[object.union(trust_statement, {"Principal": {"Service": "s3.amazonaws.com"}})],
		[object.union(trust_statement, {"Action": ["sts:AssumeRole", "sts:TagSession"]})],
		[object.union(trust_statement, {"Action": "sts:*"})],
		[object.remove(trust_statement, ["Condition"])],
		[object.union(object.remove(trust_statement, ["Condition"]), {"Condition": {"StringLike": {"aws:PrincipalArn": pattern}}})],
		[object.union(trust_statement, {"Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::111111111111:role/*"}}})],
		[object.union(trust_statement, {"Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::222222222222:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-audit-reader_*"}}})],
		[object.union(trust_statement, {"Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_*"}}})],
		[object.union(trust_statement, {"Condition": {"ArnLike": {"aws:PrincipalArn": [pattern, pattern]}}})],
		[object.union(trust_statement, {"Condition": {"ArnLike": {"aws:PrincipalArn": pattern, "aws:SourceArn": "x"}}})],
		[object.union(trust_statement, {"NotAction": "iam:*"})],
	] {
		only("[PLAN-SECTOOL-16]", msgs(replace(valid, 0, role_with(t))))
	}
}

test_violation_role_policy if {
	every ss in [
		[list_statement, get_statement],
		[list_statement, get_statement, decrypt_statement, {"Sid": "Extra", "Effect": "Allow", "Action": "s3:GetObjectRetention", "Resource": sprintf("%s/*", [bucket])}],
		[get_statement, list_statement, decrypt_statement],
		[object.union(list_statement, {"Action": ["s3:ListBucket", "s3:ListBucketVersions", "s3:PutBucketPolicy"]}), get_statement, decrypt_statement],
		[object.union(list_statement, {"Resource": "*"}), get_statement, decrypt_statement],
		[object.union(list_statement, {"Resource": [bucket, "arn:aws:s3:::other"]}), get_statement, decrypt_statement],
		[object.union(list_statement, {"Effect": "Deny"}), get_statement, decrypt_statement],
		[object.union(list_statement, {"Condition": {"StringLike": {"s3:prefix": "x"}}}), get_statement, decrypt_statement],
		[list_statement, object.union(get_statement, {"Action": ["s3:GetObject", "s3:DeleteObject"]}), decrypt_statement],
		[list_statement, object.union(get_statement, {"Resource": sprintf("%s/*", [bucket])}), decrypt_statement],
		[list_statement, object.union(get_statement, {"Resource": "arn:aws:s3:::other/AWSLogs/*"}), decrypt_statement],
		[list_statement, get_statement, object.union(decrypt_statement, {"Action": ["kms:Decrypt", "kms:Encrypt"]})],
		[list_statement, get_statement, object.union(decrypt_statement, {"Resource": "arn:aws:kms:ap-northeast-1:222222222222:key/*"})],
		[list_statement, get_statement, object.remove(decrypt_statement, ["Condition"])],
		[list_statement, get_statement, object.union(decrypt_statement, {"Resource": "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"})],
		[list_statement, get_statement, object.union(decrypt_statement, {"Resource": "arn:aws-cn:kms:ap-northeast-1:222222222222:key/1234abcd-12ab-34cd-56ef-1234567890ab"})],
		[list_statement, get_statement, object.union(decrypt_statement, {"Condition": {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}})],
		[list_statement, get_statement, object.union(decrypt_statement, {"Condition": {"StringLike": {"kms:EncryptionContext:aws:s3:arn": sprintf("%s/*", [bucket])}}})],
		[list_statement, get_statement, object.union(object.remove(decrypt_statement, ["Condition"]), {"Condition": {"StringEquals": decrypt_statement.Condition.StringEquals}})],
	] {
		fixture.has("[PLAN-SECTOOL-16]", msgs(replace(valid, 1, role_policy_with(ss))))
	}
	fixture.has("[PLAN-SECTOOL-16]", msgs(replace(valid, 1, with_after(role_policy, "role", "other"))))
	fixture.has("[PLAN-SECTOOL-16]", msgs(replace(valid, 1, with_after(role_policy, "policy", null))))
}

test_violation_key_reader_not_declared if {
	every v in [[], null, {"address": d.role_policy, "sid": "DecryptArchiveViaS3"}, [{"address": d.role_policy, "sid": "DecryptArchiveViaS3"}, {"address": "module.x.aws_iam_role_policy.this", "sid": "Other"}]] {
		only("[PLAN-SECTOOL-16] 宣言 cross_account_key_readers", p.deny) with input as fixture.plan(valid) with data.policy_plan.cross_account_key_readers as v
	}
}

test_violation_exclusives if {
	every x in [
		with_after(policies_exclusive, "policy_names", ["read-archive", "other"]),
		with_after(policies_exclusive, "policy_names", []),
		with_after(policies_exclusive, "role_name", "other"),
	] {
		only("[PLAN-SECTOOL-16]", msgs(replace(valid, 2, x)))
	}
	every x in [
		with_after(attachments_exclusive, "policy_arns", ["arn:aws:iam::aws:policy/AdministratorAccess"]),
		with_after(attachments_exclusive, "role_name", "other"),
		patch(attachments_exclusive, [{"op": "add", "path": "/change/after_unknown/policy_arns", "value": true}]),
	] {
		only("[PLAN-SECTOOL-16]", msgs(replace(valid, 3, x)))
	}
}

test_violation_grant_outside_declaration if {
	every x in [
		rc("module.x.aws_iam_role_policy.other", "aws_iam_role_policy", {"role": "tabp-security-sec-audit-reader", "name": "x", "policy": "{}"}),
		rc("module.x.aws_iam_role_policy_attachment.other", "aws_iam_role_policy_attachment", {"role": "TABP-security-sec-audit-reader", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
		rc("module.x.aws_iam_policy_attachment.other", "aws_iam_policy_attachment", {"roles": ["tabp-security-sec-audit-reader"], "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
	] {
		only("[PLAN-SECTOOL-16]", msgs(array.concat(valid, [x])))
	}
}

# 付与先が plan で決まらない宣言の外の付与は、調査用の role への付与でないと確かめられない。
test_violation_grant_target_unknown if {
	every x in [
		patch(rc("module.x.aws_iam_role_policy.other", "aws_iam_role_policy", {"name": "x", "policy": "{}"}), [{"op": "add", "path": "/change/after_unknown/role", "value": true}]),
		patch(rc("module.x.aws_iam_role_policy_attachment.other", "aws_iam_role_policy_attachment", {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}), [{"op": "add", "path": "/change/after_unknown/role", "value": true}]),
		patch(rc("module.x.aws_iam_policy_attachment.other", "aws_iam_policy_attachment", {"roles": [], "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}), [{"op": "add", "path": "/change/after_unknown/roles", "value": true}]),
		patch(rc("module.x.aws_iam_policy_attachment.other", "aws_iam_policy_attachment", {"roles": ["known", "other"], "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}), [{"op": "add", "path": "/change/after_unknown/roles", "value": [false, true]}]),
		rc("module.x.aws_iam_policy_attachment.other", "aws_iam_policy_attachment", {"roles": ["known", null], "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
		patch(rc("module.x.aws_iam_policy_attachment.other", "aws_iam_policy_attachment", {"roles": null, "users": ["u"], "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}), [{"op": "add", "path": "/change/after_unknown/roles", "value": true}]),
	] {
		only("[PLAN-SECTOOL-16]", msgs(array.concat(valid, [x])))
	}
}

# 区別のための対: 印の無い既知の名前と、role に付けない印の無い null は通る。
test_pass_policy_attachment_roles_known_or_absent if {
	every x in [
		rc("module.x.aws_iam_policy_attachment.other", "aws_iam_policy_attachment", {"roles": ["known", "other"], "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
		rc("module.x.aws_iam_policy_attachment.other", "aws_iam_policy_attachment", {"roles": null, "users": ["u"], "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
	] {
		count(msgs(array.concat(valid, [x]))) == 0
	}
}

# 区別のための対: 付与先が決まっている、ほかの role への付与は通る。
test_pass_grant_to_other_known_role if {
	x := rc("module.x.aws_iam_role_policy.other", "aws_iam_role_policy", {"role": "tabp-security-sec-other", "name": "x", "policy": "{}"})
	count(msgs(array.concat(valid, [x]))) == 0
}

# project の上限（35文字）の対。35文字の project から組んだ名前は通り、36文字の project の trail の名前は形の違反になる。
project_35 := "abcdefghijklmnopqrstuvwxyz012345678"

renamed(project) := [
	with_after(role, "name", sprintf("%s-security-sec-audit-reader", [project])),
	with_after(role_policy, "role", sprintf("%s-security-sec-audit-reader", [project])),
	with_after(policies_exclusive, "role_name", sprintf("%s-security-sec-audit-reader", [project])),
	with_after(attachments_exclusive, "role_name", sprintf("%s-security-sec-audit-reader", [project])),
	with_after(trail, "name", sprintf("%s-organization", [project])),
]

test_pass_longest_project if {
	count(project_35) == 35
	count(msgs(renamed(project_35))) == 0
}

test_violation_project_over_limit if {
	project_36 := concat("", [project_35, "9"])
	fixture.has(sprintf("[PLAN-SECTOOL-16] 組織の trail の名前 %s-organization が", [project_36]), msgs(renamed(project_36)))
}
