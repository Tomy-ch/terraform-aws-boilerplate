package plan.image_registry_test

import data.plan.fixture
import data.plan.image_registry as p

prefix := "module.image_registry.module.repository[\"api\"]"

rc(address, type, after) := {
	"address": address,
	"type": type,
	"change": {"actions": ["create"], "after": after, "after_unknown": {}},
}

repository(after) := rc(sprintf("%s.aws_ecr_repository.this", [prefix]), "aws_ecr_repository", after)

valid_repository := repository({"name": "tabp-dev/api", "force_delete": false})

lifecycle_doc(rules) := json.marshal({"rules": rules})

count_rule(n) := {
	"rulePriority": 1,
	"selection": {"tagStatus": "tagged", "tagPatternList": ["*"], "countType": "imageCountMoreThan", "countNumber": n},
	"action": {"type": "expire"},
}

lifecycle(doc) := rc(sprintf("%s.aws_ecr_lifecycle_policy.this", [prefix]), "aws_ecr_lifecycle_policy", {"repository": "tabp-dev/api", "policy": doc})

valid_lifecycle := lifecycle(lifecycle_doc([count_rule(30)]))

writes_denial := {
	"Effect": "Deny",
	"Principal": {"AWS": "arn:aws:iam::123456789012:root"},
	"Action": ["ecr:CompleteLayerUpload", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart"],
	"Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/tabp-dev-ecr-publish-api"}},
}

deletion_denial := {
	"Effect": "Deny",
	"Principal": {"AWS": "arn:aws:iam::123456789012:root"},
	"Action": "ecr:BatchDeleteImage",
}

repository_policy(statements) := rc(sprintf("%s.aws_ecr_repository_policy.this", [prefix]), "aws_ecr_repository_policy", {"repository": "tabp-dev/api", "policy": json.marshal({"Statement": statements})})

valid_repository_policy := repository_policy([writes_denial, deletion_denial])

boundary := "arn:aws:iam::123456789012:policy/tabp-dev-ci-boundary-image-registry"

role := rc(sprintf("%s.aws_iam_role.publisher", [prefix]), "aws_iam_role", {"name": "tabp-dev-ecr-publish-api", "permissions_boundary": boundary})

registry(rcs) := fixture.plan(rcs)

valid := [valid_repository, valid_lifecycle, valid_repository_policy, role]

replace(i, x) := array.concat(array.concat(array.slice(valid, 0, i), [x]), array.slice(valid, i + 1, count(valid)))

test_pass_registry if {
	count(p.deny) == 0 with input as registry(valid)
}

test_violation_declared_address_absent if {
	every i, k in ["repository", "lifecycle_policy", "repository_policy"] {
		rcs := array.concat(array.slice(valid, 0, i), array.slice(valid, i + 1, count(valid)))
		msgs := p.deny with input as registry(rcs)
		fixture.has(sprintf("[PLAN-ECR-00] %s が入力にありません", [data.policy_plan.image_registry[k]]), msgs)
	}
}

test_violation_lifecycle_missing if {
	other := lifecycle(lifecycle_doc([count_rule(30)]))
	moved := object.union(other, {"change": {"after": {"repository": "tabp-dev/other"}}})
	fixture.has("[PLAN-ECR-04]", p.deny) with input as registry(replace(1, moved))
}

test_violation_untagged_rule if {
	untagged := {"rulePriority": 2, "selection": {"tagStatus": "untagged", "countType": "sinceImagePushed", "countUnit": "days", "countNumber": 14}, "action": {"type": "expire"}}
	fixture.has("[PLAN-ECR-05]", p.deny) with input as registry(replace(1, lifecycle(lifecycle_doc([count_rule(30), untagged]))))
}

test_violation_single_retained_image if {
	fixture.has("[PLAN-ECR-05]", p.deny) with input as registry(replace(1, lifecycle(lifecycle_doc([count_rule(1)]))))
}

test_violation_force_delete if {
	fixture.has("[PLAN-ECR-06]", p.deny) with input as registry(replace(0, repository({"name": "tabp-dev/api", "force_delete": true})))
}

test_violation_allow_statement if {
	allow := {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::210987654321:root"}, "Action": "ecr:BatchGetImage"}
	fixture.has("[PLAN-ECR-07]", p.deny) with input as registry(replace(2, repository_policy([writes_denial, deletion_denial, allow])))
}

test_violation_write_deny_names_other_role if {
	s := object.union(writes_denial, {"Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/other"}}})
	fixture.has("[PLAN-ECR-08]", p.deny) with input as registry(replace(2, repository_policy([s, deletion_denial])))
}

test_violation_write_deny_misses_put_image if {
	s := object.union(writes_denial, {"Action": ["ecr:CompleteLayerUpload", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart"]})
	fixture.has("[PLAN-ECR-08]", p.deny) with input as registry(replace(2, repository_policy([s, deletion_denial])))
}

test_violation_delete_deny_absent if {
	fixture.has("[PLAN-ECR-09]", p.deny) with input as registry(replace(2, repository_policy([writes_denial])))
}

test_violation_delete_deny_conditioned if {
	s := object.union(deletion_denial, {"Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/tabp-dev-ci-apply"}}})
	fixture.has("[PLAN-ECR-09]", p.deny) with input as registry(replace(2, repository_policy([writes_denial, s])))
}

test_violation_second_repository_policy if {
	other := rc("module.extra.aws_ecr_repository_policy.this", "aws_ecr_repository_policy", {"repository": "tabp-dev/api", "policy": json.marshal({"Statement": [deletion_denial]})})
	fixture.has("[PLAN-ECR-10]", p.deny) with input as registry(array.concat(valid, [other]))
}

test_violation_declaration_key_absent if {
	d := object.union(object.remove(data.policy_plan, ["image_registry"]), {"image_registry": object.remove(data.policy_plan.image_registry, ["repository_policy"])})
	fixture.has("[PLAN-ECR-00]", p.deny) with input as registry(valid) with data.policy_plan as d
}

test_violation_repository_name_unknown if {
	fixture.has("[PLAN-ECR-00]", p.deny) with input as registry(replace(0, repository({"force_delete": false})))
}

test_pass_two_retained_images if {
	count(p.deny) == 0 with input as registry(replace(1, lifecycle(lifecycle_doc([count_rule(2)]))))
}

test_violation_lifecycle_policy_unknown if {
	fixture.has("[PLAN-ECR-05]", p.deny) with input as registry(replace(1, rc(sprintf("%s.aws_ecr_lifecycle_policy.this", [prefix]), "aws_ecr_lifecycle_policy", {"repository": "tabp-dev/api"})))
}

test_violation_single_untagged_rule if {
	r := object.union(count_rule(30), {"selection": {"tagStatus": "untagged"}})
	fixture.has("[PLAN-ECR-05]", p.deny) with input as registry(replace(1, lifecycle(lifecycle_doc([r]))))
}

test_violation_age_based_rule if {
	r := object.union(count_rule(30), {"selection": {"countType": "sinceImagePushed", "countUnit": "days"}})
	fixture.has("[PLAN-ECR-05]", p.deny) with input as registry(replace(1, lifecycle(lifecycle_doc([r]))))
}

test_violation_archive_action if {
	r := object.union(count_rule(30), {"action": {"type": "transition", "targetStorageClass": "archive"}})
	fixture.has("[PLAN-ECR-05]", p.deny) with input as registry(replace(1, lifecycle(lifecycle_doc([r]))))
}

# ECR は、Resource を持つ repository policy を、"*" でも受けない。対象の絞りは、文が付く repository が持つ。
test_violation_write_deny_resource_shapes if {
	every patch in [
		{"Resource": "arn:aws:ecr:ap-northeast-1:123456789012:repository/tabp-dev/api"},
		{"Resource": ["*"]},
		{"Resource": "*"},
		{"Resource": null},
		{"NotResource": "arn:aws:ecr:ap-northeast-1:123456789012:repository/tabp-dev/other"},
	] {
		s := object.union(writes_denial, patch)
		fixture.has("[PLAN-ECR-08]", p.deny) with input as registry(replace(2, repository_policy([s, deletion_denial])))
	}
}

# push の role の ARN は、Principal の account root と同じ partition とアカウントで組む。
test_violation_write_deny_role_of_other_account if {
	every patch in [
		{"Principal": {"AWS": "arn:aws:iam::210987654321:root"}},
		{"Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::210987654321:role/tabp-dev-ecr-publish-api"}}},
		{"Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws-us-gov:iam::123456789012:role/tabp-dev-ecr-publish-api"}}},
		{"Principal": {"AWS": ["arn:aws:iam::123456789012:root"]}},
		{"Principal": {"AWS": "arn:aws:iam::123456789012:root", "Service": "ecr.amazonaws.com"}},
	] {
		s := object.union(writes_denial, patch)
		fixture.has("[PLAN-ECR-08]", p.deny) with input as registry(replace(2, repository_policy([s, deletion_denial])))
	}
}

test_violation_write_deny_principal_wildcard if {
	s := object.union(writes_denial, {"Principal": "*"})
	fixture.has("[PLAN-ECR-08]", p.deny) with input as registry(replace(2, repository_policy([s, deletion_denial])))
}

test_violation_write_deny_by_not_action if {
	s := object.union(object.remove(writes_denial, ["Action"]), {"NotAction": "ecr:BatchGetImage"})
	fixture.has("[PLAN-ECR-08]", p.deny) with input as registry(replace(2, repository_policy([s, deletion_denial])))
}

test_violation_delete_deny_resource_shapes if {
	every s in [
		object.union(deletion_denial, {"Resource": "arn:aws:ecr:ap-northeast-1:123456789012:repository/tabp-dev/api"}),
		object.union(deletion_denial, {"NotResource": "arn:aws:ecr:ap-northeast-1:123456789012:repository/tabp-dev/other"}),
		object.union(deletion_denial, {"Resource": "*"}),
		object.union(deletion_denial, {"Resource": null}),
		object.union(deletion_denial, {"Principal": "*"}),
		object.union(deletion_denial, {"Principal": {"AWS": "arn:aws:iam::123456789012:role/example"}}),
		object.union(deletion_denial, {"Principal": {"AWS": "arn:aws:iam::210987654321:root"}}),
	] {
		fixture.has("[PLAN-ECR-09]", p.deny) with input as registry(replace(2, repository_policy([writes_denial, s])))
	}
}

web := "module.image_registry.module.repository[\"web\"]"

web_rcs(policy_role) := [
	rc(sprintf("%s.aws_ecr_repository.this", [web]), "aws_ecr_repository", {"name": "tabp-dev/web", "force_delete": false}),
	rc(sprintf("%s.aws_ecr_lifecycle_policy.this", [web]), "aws_ecr_lifecycle_policy", {"repository": "tabp-dev/web", "policy": lifecycle_doc([count_rule(30)])}),
	rc(sprintf("%s.aws_ecr_repository_policy.this", [web]), "aws_ecr_repository_policy", {"repository": "tabp-dev/web", "policy": json.marshal({"Statement": [
		object.union(writes_denial, {"Condition": {"ArnNotEquals": {"aws:PrincipalArn": sprintf("arn:aws:iam::123456789012:role/%s", [policy_role])}}}),
		deletion_denial,
	]})}),
	rc(sprintf("%s.aws_iam_role.publisher", [web]), "aws_iam_role", {"name": "tabp-dev-ecr-publish-web", "permissions_boundary": boundary}),
]

test_pass_two_instances if {
	count(p.deny) == 0 with input as registry(array.concat(valid, web_rcs("tabp-dev-ecr-publish-web")))
}

test_violation_write_deny_names_role_of_other_instance if {
	fixture.has("[PLAN-ECR-08]", p.deny) with input as registry(array.concat(valid, web_rcs("tabp-dev-ecr-publish-api")))
}

# 層の宣言（conftest/hcl/layer/decl.json の singletons）を差し替えずに読む。registry のスキャンの設定の持ち主が
# account-baseline だけであることを固定する。image-registry が持ち主に入るか key が消えると、その下に置いた設定を層の検査
# （LY401）が落とさなくなる。
test_real_declaration_registry_scanning_owner if {
	data.layer_decl.singletons.aws_ecr_registry_scanning_configuration == ["account-baseline"]
}

# partition とアカウントは、push の role の boundary から読み、Principal と条件の role の ARN を同じものに結ぶ。
gov_role := rc(sprintf("%s.aws_iam_role.publisher", [prefix]), "aws_iam_role", {
	"name": "tabp-dev-ecr-publish-api",
	"permissions_boundary": "arn:aws-us-gov:iam::210987654321:policy/tabp-dev-ci-boundary-image-registry",
})

gov_writes := object.union(writes_denial, {
	"Principal": {"AWS": "arn:aws-us-gov:iam::210987654321:root"},
	"Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws-us-gov:iam::210987654321:role/tabp-dev-ecr-publish-api"}},
})

gov_deletion := object.union(deletion_denial, {"Principal": {"AWS": "arn:aws-us-gov:iam::210987654321:root"}})

gov(statements) := registry([valid_repository, valid_lifecycle, repository_policy(statements), gov_role])

test_pass_other_partition_and_account if {
	count(p.deny) == 0 with input as gov([gov_writes, gov_deletion])
}

test_violation_principal_of_other_account_than_boundary if {
	fixture.has("[PLAN-ECR-08]", p.deny) with input as gov([writes_denial, gov_deletion])
	fixture.has("[PLAN-ECR-09]", p.deny) with input as gov([gov_writes, deletion_denial])
	fixture.has("[PLAN-ECR-08]", p.deny) with input as gov([object.union(gov_writes, {"Condition": writes_denial.Condition}), gov_deletion])
}

# 正しい2文が揃っていても、ほかの文が Resource か NotResource を持てば、ECR が文書ごと受けない。
test_violation_extra_statement_with_resource if {
	every extra in [
		object.union(deletion_denial, {"Sid": "Extra", "Resource": "*"}),
		object.union(deletion_denial, {"Sid": "Extra", "NotResource": "*"}),
		object.union(writes_denial, {"Sid": "Extra", "Resource": null}),
	] {
		msgs := p.deny with input as registry(replace(2, repository_policy([writes_denial, deletion_denial, extra])))
		fixture.has("[PLAN-ECR-11]", msgs)
		not fixture.has("[PLAN-ECR-08]", msgs)
		not fixture.has("[PLAN-ECR-09]", msgs)
	}
}

# 対照: 禁止の key を外した同じ3文目では、PLAN-ECR-11 は出ない（3文目そのものを拒む実装と見分ける）。
test_extra_statement_without_resource_not_ecr_11 if {
	every extra in [
		object.union(deletion_denial, {"Sid": "Extra"}),
		object.union(writes_denial, {"Sid": "Extra"}),
	] {
		msgs := p.deny with input as registry(replace(2, repository_policy([writes_denial, deletion_denial, extra])))
		count(msgs) == 0
		with_key := p.deny with input as registry(replace(2, repository_policy([writes_denial, deletion_denial, object.union(extra, {"Resource": "*"})])))
		{m | some m in with_key; not startswith(m, "[PLAN-ECR-11]")} == set()
		count(with_key) == 1
	}
}
