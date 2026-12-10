package plan.image_registry_test

import data.plan.fixture
import data.plan.image_registry as p
import data.plan.image_registry_fixture as real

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

provider_arn := "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"

trust_of(principal) := json.marshal({"Version": "2012-10-17", "Statement": [{
	"Effect": "Allow",
	"Principal": principal,
	"Action": "sts:AssumeRoleWithWebIdentity",
}]})

role_with(address, name, b, trust) := rc(address, "aws_iam_role", {"name": name, "permissions_boundary": b, "assume_role_policy": trust})

role := role_with(sprintf("%s.aws_iam_role.publisher", [prefix]), "tabp-dev-ecr-publish-api", boundary, trust_of({"Federated": provider_arn}))

key_policy_address := "module.image_registry.module.kms.aws_kms_key_policy.this"

manager := "arn:aws:iam::123456789012:role/tabp-dev-ci-apply"

ecr_grant(principal) := {
	"Sid": "RolesViaEcrGrant",
	"Effect": "Allow",
	"Principal": principal,
	"Action": "kms:CreateGrant",
	"Resource": "*",
	"Condition": {"StringEquals": {"kms:ViaService": "ecr.ap-northeast-1.amazonaws.com"}, "Bool": {"kms:GrantIsForAWSResource": "true"}},
}

ecr_describe(principal) := {
	"Sid": "RolesViaEcr",
	"Effect": "Allow",
	"Principal": principal,
	"Action": "kms:DescribeKey",
	"Resource": "*",
	"Condition": {"StringEquals": {"kms:ViaService": "ecr.ap-northeast-1.amazonaws.com"}},
}

administration := {"Sid": "AccountKeyAdministration", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "kms:DescribeKey", "Resource": "*"}

key_policy(statements) := rc(key_policy_address, "aws_kms_key_policy", {"key_id": "1234abcd-12ab-34cd-56ef-1234567890ab", "policy": json.marshal({"Version": "2012-10-17", "Statement": statements})})

valid_key_policy := key_policy([administration, ecr_grant({"AWS": [manager]}), ecr_describe({"AWS": [manager]})])

registry(rcs) := fixture.plan(rcs)

valid := [valid_repository, valid_lifecycle, valid_repository_policy, role, valid_key_policy]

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
	fixture.has(sprintf("[PLAN-ECR-00] %s が入力にありません", [key_policy_address]), p.deny) with input as registry(array.slice(valid, 0, 4))
	fixture.has(sprintf("[PLAN-ECR-00] %s が入力にありません", [data.policy_plan.image_registry.publisher.role]), p.deny) with input as registry(replace(3, valid_key_policy))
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
	role_with(sprintf("%s.aws_iam_role.publisher", [web]), "tabp-dev-ecr-publish-web", boundary, trust_of({"Federated": provider_arn})),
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
gov_role := role_with(
	sprintf("%s.aws_iam_role.publisher", [prefix]), "tabp-dev-ecr-publish-api",
	"arn:aws-us-gov:iam::210987654321:policy/tabp-dev-ci-boundary-image-registry",
	trust_of({"Federated": "arn:aws-us-gov:iam::210987654321:oidc-provider/token.actions.githubusercontent.com"}),
)

gov_manager := "arn:aws-us-gov:iam::210987654321:role/tabp-dev-ci-apply"

gov_key_policy := key_policy([ecr_grant({"AWS": gov_manager}), ecr_describe({"AWS": gov_manager})])

gov_writes := object.union(writes_denial, {
	"Principal": {"AWS": "arn:aws-us-gov:iam::210987654321:root"},
	"Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws-us-gov:iam::210987654321:role/tabp-dev-ecr-publish-api"}},
})

gov_deletion := object.union(deletion_denial, {"Principal": {"AWS": "arn:aws-us-gov:iam::210987654321:root"}})

gov(statements) := registry([valid_repository, valid_lifecycle, repository_policy(statements), gov_role, gov_key_policy])

gov_reference := {"account": "210987654321", "partition": "aws-us-gov"}

test_pass_other_partition_and_account if {
	count(p.deny) == 0 with input as gov([gov_writes, gov_deletion]) with data.policy_plan.image_registry.reference as gov_reference
}

test_violation_principal_of_other_account_than_boundary if {
	fixture.has("[PLAN-ECR-08]", p.deny) with input as gov([writes_denial, gov_deletion]) with data.policy_plan.image_registry.reference as gov_reference
	fixture.has("[PLAN-ECR-09]", p.deny) with input as gov([gov_writes, deletion_denial]) with data.policy_plan.image_registry.reference as gov_reference
	fixture.has("[PLAN-ECR-08]", p.deny) with input as gov([object.union(gov_writes, {"Condition": writes_denial.Condition}), gov_deletion]) with data.policy_plan.image_registry.reference as gov_reference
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

# 実 plan（terraform show -json）の形。照合の元は、同じファイルの root の data source の値である。
test_pass_real_plan_shapes if {
	every shape in real.shapes {
		count(p.deny) == 0 with input as real.plan(shape)
	}
}

test_violation_real_plan_declared_address_absent if {
	every shape in real.shapes {
		every address in array.concat([data.policy_plan.image_registry[k] | some k in p.declared_keys], [data.policy_plan.image_registry.publisher.role]) {
			fixture.has(sprintf("[PLAN-ECR-00] %s が入力にありません", [address]), p.deny) with input as real.without(shape, address)
		}
	}
}

ecr12 := "[PLAN-ECR-12] dev-workload.json"

real_with_data(data_resources) := real.plan_of(real.resource_changes("no-op"), data_resources)

test_violation_data_source_absent if {
	every data_resources in [
		[],
		[real.known_data[0]],
		[real.known_data[1]],
		array.concat(real.known_data, [real.known_data[0]]),
		[object.union(real.known_data[0], {"address": "data.aws_caller_identity.current[0]"}), real.known_data[1]],
		[object.union(real.known_data[0], {"address": "module.x.data.aws_caller_identity.current"}), real.known_data[1]],
		[object.union(real.known_data[0], {"mode": "managed"}), real.known_data[1]],
	] {
		fixture.has(ecr12, p.deny) with input as real_with_data(data_resources)
	}
	fixture.has(ecr12, p.deny) with input as [{"path": "dev-workload.json", "contents": object.remove(real.plan("no-op")[0].contents, ["prior_state"])}]
}

test_violation_data_source_malformed if {
	every values in [
		[{"account_id": "12345678901"}, {"partition": "aws"}],
		[{"account_id": 123456789012}, {"partition": "aws"}],
		[{"account_id": null}, {"partition": "aws"}],
		[{}, {"partition": "aws"}],
		[{"account_id": "123456789012"}, {"partition": "gcp"}],
		[{"account_id": "123456789012"}, {"partition": ""}],
		[{"account_id": "123456789012"}, {"partition": null}],
	] {
		data_resources := [json.patch(real.known_data[i], [{"op": "replace", "path": "/values", "value": v}]) | some i, v in values]
		fixture.has(ecr12, p.deny) with input as real_with_data(data_resources)
	}
}

# apply まで読みが遅れる data source は、prior_state に前の値が残っていても読めないものとして扱う。
test_violation_data_source_unknown if {
	deferred := {"address": "data.aws_caller_identity.current", "mode": "data", "type": "aws_caller_identity", "name": "current", "change": {"actions": ["read"], "after": {}, "after_unknown": {"account_id": true}}}
	every data_resources in [real.known_data, [real.known_data[1]]] {
		fixture.has(ecr12, p.deny) with input as real.plan_of(array.concat(real.resource_changes("create"), [deferred]), data_resources)
	}
}

test_violation_reference_declaration_malformed if {
	every ref in [null, {}, {"account": "123456789012"}, {"account": "123456789012", "partition": "aws", "region": "ap-northeast-1"}, {"account": "x", "partition": "aws"}] {
		d := object.union(object.remove(data.policy_plan, ["image_registry"]), {"image_registry": object.union(object.remove(data.policy_plan.image_registry, ["reference"]), {"reference": ref})})
		fixture.has("[PLAN-ECR-12] p.json", p.deny) with input as registry(valid) with data.policy_plan as d
	}
}

# 照合の元を求めるのは、宣言した image-registry の resource を持つファイルだけである。
test_pass_file_without_image_registry if {
	other := {"path": "other.json", "contents": {"format_version": "1.2", "resource_changes": [rc("module.x.aws_s3_bucket.this", "aws_s3_bucket", {"bucket": "b"})]}}
	count(p.deny) == 0 with input as array.concat(registry(valid), [other])
}

ecr13 := sprintf("[PLAN-ECR-13] p.json: %s", [key_policy_address])

ecr14 := sprintf("[PLAN-ECR-14] p.json: %s.aws_iam_role.publisher", [prefix])

test_pass_key_policy_principal_as_string if {
	count(p.deny) == 0 with input as registry(replace(4, key_policy([administration, ecr_grant({"AWS": manager}), ecr_describe({"AWS": manager})])))
}

test_violation_key_policy_principal if {
	other := "arn:aws:iam::123456789012:role/tabp-dev-ci-plan"
	every statements in [
		[ecr_grant({"AWS": [other]}), ecr_describe({"AWS": [manager]})],
		[ecr_grant({"AWS": [manager]}), ecr_describe({"AWS": [other]})],
		[ecr_grant({"AWS": [manager, other]}), ecr_describe({"AWS": [manager]})],
		[ecr_grant({"AWS": [manager], "Service": "ecr.amazonaws.com"}), ecr_describe({"AWS": [manager]})],
		[ecr_grant({"AWS": [manager]}), ecr_describe("*")],
		[ecr_grant({"AWS": []}), ecr_describe({"AWS": [manager]})],
		[ecr_grant({"AWS": ["arn:aws:iam::210987654321:role/tabp-dev-ci-apply"]}), ecr_describe({"AWS": [manager]})],
		[ecr_grant({"AWS": [manager]}), ecr_describe({"AWS": ["arn:aws-us-gov:iam::123456789012:role/tabp-dev-ci-apply"]})],
		[ecr_grant({"AWS": ["arn:aws:iam::123456789012:role/tabp-stg-ci-apply"]}), ecr_describe({"AWS": [manager]})],
		[ecr_grant({"AWS": [manager]})],
		[ecr_describe({"AWS": [manager]})],
		[ecr_grant({"AWS": [manager]}), ecr_describe({"AWS": [manager]}), ecr_describe({"AWS": [manager]})],
	] {
		fixture.has(ecr13, p.deny) with input as registry(replace(4, key_policy(statements)))
	}
}

test_violation_key_policy_unreadable if {
	every after in [
		{"key_id": "k"},
		{"key_id": "k", "policy": null},
		{"key_id": "k", "policy": "not json"},
		{"key_id": "k", "policy": json.marshal({"Version": "2012-10-17"})},
	] {
		fixture.has(ecr13, p.deny) with input as registry(replace(4, rc(key_policy_address, "aws_kms_key_policy", after)))
	}
	unknown := json.patch(rc(key_policy_address, "aws_kms_key_policy", {"key_id": "k"}), [{"op": "replace", "path": "/change/after_unknown", "value": {"policy": true}}])
	fixture.has(ecr13, p.deny) with input as registry(replace(4, unknown))
}

# 実 plan の data source が別のアカウントを読めば、宣言の値と一致する文書も落とす。
test_violation_principals_of_other_account_than_data_source if {
	every shape in real.shapes {
		msgs := p.deny with input as real.plan_of(real.resource_changes(shape), [object.union(real.known_data[0], {"values": {"account_id": "210987654321"}}), real.known_data[1]])
		fixture.has(sprintf("[PLAN-ECR-13] dev-workload.json: %s", [key_policy_address]), msgs)
		fixture.has("[PLAN-ECR-14] dev-workload.json", msgs)
	}
}

# name_prefix は同じ usecase の instance の repository の名前から取り、2つに割れれば決めない。
test_violation_key_policy_name_prefix_undecided if {
	split_names := array.concat(valid, [rc("module.image_registry.module.repository[\"web\"].aws_ecr_repository.this", "aws_ecr_repository", {"name": "tabp-stg/web", "force_delete": false})])
	fixture.has(ecr13, p.deny) with input as registry(split_names)
	fixture.has(ecr13, p.deny) with input as registry(array.concat([repository({"name": "other/api", "force_delete": false})], array.slice(valid, 1, 5)))
}

test_violation_federated if {
	every principal in [
		{"Federated": "arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com"},
		{"Federated": "arn:aws-us-gov:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
		{"Federated": "arn:aws:iam::123456789012:oidc-provider/example.com"},
		{"Federated": [provider_arn]},
		{"Federated": null},
		{"Federated": provider_arn, "AWS": "arn:aws:iam::123456789012:root"},
		{"AWS": "arn:aws:iam::123456789012:root"},
		"*",
	] {
		fixture.has(ecr14, p.deny) with input as registry(replace(3, role_with(sprintf("%s.aws_iam_role.publisher", [prefix]), "tabp-dev-ecr-publish-api", boundary, trust_of(principal))))
	}
}

# 信頼条件が plan で決まらないか読めなければ、黙って通さない。role の ARN が決まらない作成でも、Federated のアカウントを見る。
test_violation_federated_unreadable if {
	address := sprintf("%s.aws_iam_role.publisher", [prefix])
	every after in [
		{"name": "tabp-dev-ecr-publish-api", "permissions_boundary": boundary},
		{"name": "tabp-dev-ecr-publish-api", "permissions_boundary": boundary, "assume_role_policy": ""},
		{"name": "tabp-dev-ecr-publish-api", "permissions_boundary": boundary, "assume_role_policy": json.marshal({"Statement": []})},
	] {
		fixture.has(ecr14, p.deny) with input as registry(replace(3, rc(address, "aws_iam_role", after)))
	}
	unknown := json.patch(role, [{"op": "remove", "path": "/change/after/assume_role_policy"}, {"op": "replace", "path": "/change/after_unknown", "value": {"assume_role_policy": true, "arn": true}}])
	fixture.has(ecr14, p.deny) with input as registry(replace(3, unknown))
	other := role_with(address, "tabp-dev-ecr-publish-api", boundary, trust_of({"Federated": "arn:aws:iam::210987654321:oidc-provider/token.actions.githubusercontent.com"}))
	fixture.has(ecr14, p.deny) with input as registry(replace(3, json.patch(other, [{"op": "replace", "path": "/change/after_unknown", "value": {"arn": true}}])))
}

forget(x) := json.patch(x, [{"op": "replace", "path": "/change/actions", "value": ["forget"]}, {"op": "replace", "path": "/change/after", "value": null}])

# 管理から外す（forget）だけの変更は主体を作らない。
test_pass_forgotten_principals if {
	msgs := p.deny with input as registry(array.concat(array.slice(valid, 0, 3), [forget(role), forget(valid_key_policy)]))
	{m | some m in msgs; regex.match(`^\[PLAN-ECR-1[34]\]`, m)} == set()
}
