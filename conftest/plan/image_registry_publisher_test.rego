package plan.image_registry_publisher_test

import data.plan.fixture
import data.plan.image_registry_fixture as real
import data.plan.image_registry_publisher as p

prefix := "module.image_registry.module.repository[\"api\"]"

repo_arn := "arn:aws:ecr:ap-northeast-1:123456789012:repository/tabp-dev/api"

rc(type, name, after) := {
	"address": sprintf("%s.%s.%s", [prefix, type, name]),
	"type": type,
	"change": {"actions": ["create"], "after": after, "after_unknown": {}},
}

publish := {"Effect": "Allow", "Action": [
	"ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:CompleteLayerUpload", "ecr:DescribeImageScanFindings",
	"ecr:DescribeImages", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart",
], "Resource": repo_arn}

login := {"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"}

policy(statements) := object.union(
	fixture.doc("aws_iam_role_policy", sprintf("%s.aws_iam_role_policy.publisher", [prefix]), "policy", {"Statement": statements}),
	{"change": {"actions": ["create"], "after": {"name": "publish", "policy": json.marshal({"Statement": statements})}, "after_unknown": {}}},
)

boundary := "arn:aws:iam::123456789012:policy/tabp-dev-ci-boundary-image-registry"

publisher(after) := rc("aws_iam_role", "publisher", after)

valid_publisher := {"name": "tabp-dev-ecr-publish-api", "arn": "arn:aws:iam::123456789012:role/tabp-dev-ecr-publish-api", "permissions_boundary": boundary}

base := [
	rc("aws_ecr_repository", "this", {"name": "tabp-dev/api"}),
	publisher(valid_publisher),
	rc("aws_iam_role_policies_exclusive", "publisher", {"role_name": "tabp-dev-ecr-publish-api", "policy_names": ["publish"]}),
	rc("aws_iam_role_policy_attachments_exclusive", "publisher", {"role_name": "tabp-dev-ecr-publish-api", "policy_arns": []}),
]

with_policy(statements) := fixture.plan(array.concat(base, [policy(statements)]))

test_pass_publish_vocabulary if {
	count(p.deny) == 0 with input as with_policy([publish, login])
}

test_violation_declared_address_absent if {
	fixture.has("[PLAN-PUB-00]", p.deny) with input as fixture.plan(base)
}

test_violation_extra_action if {
	s := object.union(publish, {"Action": array.concat(publish.Action, ["ecr:BatchDeleteImage"])})
	fixture.has("[PLAN-PUB-01]", p.deny) with input as with_policy([s, login])
}

test_violation_missing_login if {
	fixture.has("[PLAN-PUB-01]", p.deny) with input as with_policy([publish])
}

test_violation_other_repository if {
	s := object.union(publish, {"Resource": "arn:aws:ecr:ap-northeast-1:123456789012:repository/tabp-dev/other"})
	fixture.has("[PLAN-PUB-02]", p.deny) with input as with_policy([s, login])
}

test_violation_all_repositories if {
	s := object.union(publish, {"Resource": "arn:aws:ecr:ap-northeast-1:123456789012:repository/*"})
	fixture.has("[PLAN-PUB-02]", p.deny) with input as with_policy([s, login])
}

test_violation_publish_on_star if {
	s := object.union(login, {"Action": ["ecr:GetAuthorizationToken", "ecr:PutImage"]})
	fixture.has("[PLAN-PUB-03]", p.deny) with input as with_policy([publish, s])
}

test_violation_not_action if {
	s := {"Effect": "Allow", "NotAction": "iam:*", "Resource": repo_arn}
	fixture.has("[PLAN-PUB-03]", p.deny) with input as with_policy([publish, login, s])
}

test_violation_extra_inline_policy_allowed if {
	rcs := [
		rc("aws_ecr_repository", "this", {"name": "tabp-dev/api"}),
		rc("aws_iam_role", "publisher", {"name": "tabp-dev-ecr-publish-api"}),
		rc("aws_iam_role_policies_exclusive", "publisher", {"role_name": "tabp-dev-ecr-publish-api", "policy_names": ["publish", "extra"]}),
		rc("aws_iam_role_policy_attachments_exclusive", "publisher", {"role_name": "tabp-dev-ecr-publish-api", "policy_arns": []}),
		policy([publish, login]),
	]
	fixture.has("[PLAN-PUB-04]", p.deny) with input as fixture.plan(rcs)
}

test_violation_managed_policy_attached if {
	rcs := [
		rc("aws_ecr_repository", "this", {"name": "tabp-dev/api"}),
		rc("aws_iam_role", "publisher", {"name": "tabp-dev-ecr-publish-api"}),
		rc("aws_iam_role_policies_exclusive", "publisher", {"role_name": "tabp-dev-ecr-publish-api", "policy_names": ["publish"]}),
		rc("aws_iam_role_policy_attachments_exclusive", "publisher", {"role_name": "tabp-dev-ecr-publish-api", "policy_arns": ["arn:aws:iam::aws:policy/AdministratorAccess"]}),
		policy([publish, login]),
	]
	fixture.has("[PLAN-PUB-04]", p.deny) with input as fixture.plan(rcs)
}

test_violation_declaration_key_absent if {
	ir := object.union(object.remove(data.policy_plan.image_registry, ["publisher"]), {"publisher": object.remove(data.policy_plan.image_registry.publisher, ["attachments_exclusive"])})
	d := object.union(object.remove(data.policy_plan, ["image_registry"]), {"image_registry": ir})
	fixture.has("[PLAN-PUB-00]", p.deny) with input as with_policy([publish, login]) with data.policy_plan as d
}

test_violation_role_name_unknown if {
	rcs := array.concat([rc("aws_ecr_repository", "this", {"name": "tabp-dev/api"}), rc("aws_iam_role", "publisher", {})], array.slice(base, 2, 4))
	fixture.has("[PLAN-PUB-04]", p.deny) with input as fixture.plan(array.concat(rcs, [policy([publish, login])]))
}

test_violation_exclusive_names_other_role if {
	rcs := [
		rc("aws_ecr_repository", "this", {"name": "tabp-dev/api"}),
		rc("aws_iam_role", "publisher", {"name": "tabp-dev-ecr-publish-api"}),
		rc("aws_iam_role_policies_exclusive", "publisher", {"role_name": "tabp-dev-ecr-publish-web", "policy_names": ["publish"]}),
		rc("aws_iam_role_policy_attachments_exclusive", "publisher", {"role_name": "tabp-dev-ecr-publish-api", "policy_arns": []}),
		policy([publish, login]),
	]
	fixture.has("[PLAN-PUB-04]", p.deny) with input as fixture.plan(rcs)
}

test_violation_publish_on_two_resources if {
	s := object.union(publish, {"Resource": [repo_arn, "arn:aws:ecr:ap-northeast-1:123456789012:repository/tabp-dev/other"]})
	fixture.has("[PLAN-PUB-02]", p.deny) with input as with_policy([s, login])
}

with_publisher(after) := fixture.plan(array.concat([base[0], publisher(after)], array.concat(array.slice(base, 2, 4), [policy([publish, login])])))

# role の ARN が plan で決まらないときは、partition とアカウントの一致を見ない。
test_pass_boundary_with_unknown_role_arn if {
	count(p.deny) == 0 with input as with_publisher(object.remove(valid_publisher, ["arn"]))
}

pub05 := sprintf("[PLAN-PUB-05] p.json: %s.aws_iam_role.publisher の permissions_boundary", [prefix])

named(repo, after) := fixture.plan([rc("aws_ecr_repository", "this", {"name": repo}), publisher(after)])

pub05_of(rcs) := msgs if {
	deny := p.deny with input as rcs
	msgs := {m | some m in deny; startswith(m, "[PLAN-PUB-05]")}
}

# - を含む name_prefix と、aws でない partition。
test_pass_boundary_with_hyphenated_prefix_in_other_partition if {
	after := {"name": "my-app-dev-ecr-publish-api", "arn": "arn:aws-us-gov:iam::123456789012:role/my-app-dev-ecr-publish-api", "permissions_boundary": "arn:aws-us-gov:iam::123456789012:policy/my-app-dev-ci-boundary-image-registry"}
	count(pub05_of(named("my-app-dev/api", after))) == 0
}

test_violation_boundary if {
	every b in [
		null,
		"arn:aws:iam::123456789012:policy/tabp-dev-ci-boundary-ops-notification",
		"arn:aws:iam::210987654321:policy/tabp-dev-ci-boundary-image-registry",
		"arn:aws-us-gov:iam::123456789012:policy/tabp-dev-ci-boundary-image-registry",
		"arn:aws:iam::123456789012:policy/tabp-stg-ci-boundary-image-registry",
		"arn:aws:iam::123456789012:policy/path/tabp-dev-ci-boundary-image-registry",
		"arn:aws:iam::aws:policy/AdministratorAccess",
	] {
		msgs := p.deny with input as with_publisher(object.union(valid_publisher, {"permissions_boundary": b}))
		fixture.has(pub05, msgs)
	}
}

test_violation_boundary_absent if {
	msgs := p.deny with input as with_publisher(object.remove(valid_publisher, ["permissions_boundary"]))
	fixture.has(pub05, msgs)
}

# 論理名に -ecr- を含む role。boundary の名前から name_prefix を取る判定は、この boundary を通す。
test_violation_boundary_named_after_role_prefix if {
	after := {"name": "tabp-dev-ecr-publish-foo-ecr-bar", "permissions_boundary": "arn:aws:iam::123456789012:policy/tabp-dev-ecr-publish-foo-ci-boundary-image-registry"}
	count(pub05_of(named("tabp-dev/foo-ecr-bar", after))) == 1
	count(pub05_of(named("tabp-dev/foo-ecr-bar", object.union(after, {"permissions_boundary": boundary})))) == 0
}

test_violation_boundary_undecided if {
	every after in [
		object.remove(valid_publisher, ["name"]),
		object.union(valid_publisher, {"name": "tabp-stg-ecr-publish-api"}),
		null,
	] {
		count(pub05_of(with_publisher(after))) == 1
	}
}

# repository の名前が plan で決まらないか、<name_prefix>/<論理名> の形でないと、name_prefix を取れない。
test_violation_boundary_without_repository_name if {
	every repo in [null, "tabp-dev", "tabp-dev/api/v2"] {
		count(pub05_of(named(repo, valid_publisher))) == 1
	}
}

# 管理から外す role（forget）は変更後の値を持たない。同じ形でも、作る role は落とす。
test_pass_forgotten_publisher if {
	forgotten := json.patch(publisher(null), [{"op": "replace", "path": "/change/actions", "value": ["forget"]}])
	count(pub05_of(fixture.plan([base[0], forgotten]))) == 0
	count(pub05_of(fixture.plan([base[0], publisher(null)]))) == 1
}

# 実 plan（terraform show -json）の作成・変更なし・読み戻しの形。
test_pass_real_plan_shapes if {
	every shape in real.shapes {
		count(p.deny) == 0 with input as real.plan(shape)
	}
}

test_violation_real_plan_declared_address_absent if {
	every shape in real.shapes {
		every k in p.declared_keys {
			address := data.policy_plan.image_registry.publisher[k]
			fixture.has(sprintf("[PLAN-PUB-00] push の role の %s が入力にありません", [address]), p.deny) with input as real.without(shape, address)
		}
	}
}
