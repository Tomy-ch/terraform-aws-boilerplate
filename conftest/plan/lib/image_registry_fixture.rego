# image-registry を呼ぶ workload root の実 plan（terraform show -json）の最小の形。plan.image_registry・
# plan.image_registry_publisher・plan.publisher_trust のテストが共有する。shape は作成（create）・変更なし（no-op）・
# 読み戻し（readback。書かない欄が ""・0・{}・[] で返り、1要素の配列が文字列で返る）のどれか。
package plan.image_registry_fixture

import data.plan.lib

shapes := ["create", "no-op", "readback"]

account := "123456789012"

repository_module := "module.image_registry.module.repository[\"app\"]"

kms_module := "module.image_registry.module.kms"

name := "tabp-dev/app"

role_name := "tabp-dev-ecr-publish-app"

role_arn := sprintf("arn:aws:iam::%s:role/%s", [account, role_name])

manager := sprintf("arn:aws:iam::%s:role/tabp-dev-ci-apply", [account])

provider_arn := sprintf("arn:aws:iam::%s:oidc-provider/token.actions.githubusercontent.com", [account])

account_root := sprintf("arn:aws:iam::%s:root", [account])

boundary := sprintf("arn:aws:iam::%s:policy/tabp-dev-ci-boundary-image-registry", [account])

key_id := "1234abcd-12ab-34cd-56ef-1234567890ab"

key_arn := sprintf("arn:aws:kms:ap-northeast-1:%s:key/%s", [account, key_id])

repository_arn := sprintf("arn:aws:ecr:ap-northeast-1:%s:repository/%s", [account, name])

# 読み戻しでは、1要素の配列が文字列で返る。
one(shape, x) := x if shape == "readback"

one(shape, x) := [x] if shape != "readback"

lifecycle_document := json.marshal({"rules": [{
	"rulePriority": 1,
	"description": "keep the newest tagged images",
	"selection": {"tagStatus": "tagged", "tagPatternList": ["*"], "countType": "imageCountMoreThan", "countNumber": 30},
	"action": {"type": "expire"},
}]})

repository_document := json.marshal({"Version": "2012-10-17", "Statement": [
	{
		"Sid": "DenyWriteExceptPublisher",
		"Effect": "Deny",
		"Principal": {"AWS": account_root},
		"Action": ["ecr:CompleteLayerUpload", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart"],
		"Condition": {"ArnNotEquals": {"aws:PrincipalArn": role_arn}},
	},
	{"Sid": "DenyImageDeletion", "Effect": "Deny", "Principal": {"AWS": account_root}, "Action": "ecr:BatchDeleteImage"},
]})

trust_document := json.marshal({"Version": "2012-10-17", "Statement": [{
	"Effect": "Allow",
	"Principal": {"Federated": provider_arn},
	"Action": "sts:AssumeRoleWithWebIdentity",
	"Condition": {"StringEquals": {
		"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
		"token.actions.githubusercontent.com:sub": "repo:example@1000001/go-boilerplate@2000001:environment:dev-publish",
		"token.actions.githubusercontent.com:repository_id": "2000001",
		"token.actions.githubusercontent.com:repository_owner_id": "1000001",
	}},
}]})

publisher_document := json.marshal({"Version": "2012-10-17", "Statement": [
	{
		"Sid": "Publish",
		"Effect": "Allow",
		"Action": [
			"ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:CompleteLayerUpload", "ecr:DescribeImageScanFindings",
			"ecr:DescribeImages", "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart",
		],
		"Resource": repository_arn,
	},
	{"Sid": "RegistryLogin", "Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"},
]})

key_document(shape) := json.marshal({"Version": "2012-10-17", "Statement": [
	{"Sid": "AccountKeyAdministration", "Effect": "Allow", "Principal": {"AWS": account_root}, "Action": ["kms:DescribeKey", "kms:PutKeyPolicy"], "Resource": "*"},
	{
		"Sid": "RolesViaEcrGrant",
		"Effect": "Allow",
		"Principal": {"AWS": one(shape, manager)},
		"Action": "kms:CreateGrant",
		"Resource": "*",
		"Condition": {"StringEquals": {"kms:ViaService": "ecr.ap-northeast-1.amazonaws.com"}, "Bool": {"kms:GrantIsForAWSResource": "true"}},
	},
	{
		"Sid": "RolesViaEcr",
		"Effect": "Allow",
		"Principal": {"AWS": one(shape, manager)},
		"Action": "kms:DescribeKey",
		"Resource": "*",
		"Condition": {"StringEquals": {"kms:ViaService": "ecr.ap-northeast-1.amazonaws.com"}},
	},
]})

# 各 resource は、書く値（written）と、作成で決まらない computed な値（computed）と、書かない欄の読み戻しの値（unwritten）を持つ。
resources(shape) := [
	{
		"address": sprintf("%s.aws_ecr_repository.this", [repository_module]),
		"type": "aws_ecr_repository",
		"written": {
			"name": name, "image_tag_mutability": "IMMUTABLE", "force_delete": false,
			"image_scanning_configuration": [{"scan_on_push": true}],
		},
		"computed": {
			"arn": repository_arn, "id": name, "registry_id": account,
			"repository_url": sprintf("%s.dkr.ecr.ap-northeast-1.amazonaws.com/%s", [account, name]),
			"encryption_configuration": [{"encryption_type": "KMS", "kms_key": key_arn}],
		},
		"unwritten": {"tags": {}, "tags_all": {}, "timeouts": null},
	},
	{
		"address": sprintf("%s.aws_ecr_lifecycle_policy.this", [repository_module]),
		"type": "aws_ecr_lifecycle_policy",
		"written": {"repository": name, "policy": lifecycle_document},
		"computed": {"id": name, "registry_id": account},
		"unwritten": {},
	},
	{
		"address": sprintf("%s.aws_ecr_repository_policy.this", [repository_module]),
		"type": "aws_ecr_repository_policy",
		"written": {"repository": name, "policy": repository_document},
		"computed": {"id": name, "registry_id": account},
		"unwritten": {},
	},
	{
		"address": sprintf("%s.aws_iam_role.publisher", [repository_module]),
		"type": "aws_iam_role",
		"written": {"name": role_name, "max_session_duration": 3600, "permissions_boundary": boundary, "assume_role_policy": trust_document},
		"computed": {"arn": role_arn, "id": role_name, "unique_id": "AROAEXAMPLEEXAMPLE", "create_date": "2026-12-01T00:00:00Z", "path": "/"},
		"unwritten": {"description": "", "name_prefix": "", "force_detach_policies": false, "tags": {}, "tags_all": {}, "inline_policy": [], "managed_policy_arns": []},
	},
	{
		"address": sprintf("%s.aws_iam_role_policy.publisher", [repository_module]),
		"type": "aws_iam_role_policy",
		"written": {"name": "publish", "role": role_name, "policy": publisher_document},
		"computed": {"id": sprintf("%s:publish", [role_name])},
		"unwritten": {"name_prefix": ""},
	},
	{
		"address": sprintf("%s.aws_iam_role_policies_exclusive.publisher", [repository_module]),
		"type": "aws_iam_role_policies_exclusive",
		"written": {"role_name": role_name, "policy_names": ["publish"]},
		"computed": {},
		"unwritten": {},
	},
	{
		"address": sprintf("%s.aws_iam_role_policy_attachments_exclusive.publisher", [repository_module]),
		"type": "aws_iam_role_policy_attachments_exclusive",
		"written": {"role_name": role_name, "policy_arns": []},
		"computed": {},
		"unwritten": {},
	},
	{
		"address": sprintf("%s.aws_kms_key.this", [kms_module]),
		"type": "aws_kms_key",
		"written": {
			"key_usage": "ENCRYPT_DECRYPT", "customer_master_key_spec": "SYMMETRIC_DEFAULT", "multi_region": false, "is_enabled": true,
			"enable_key_rotation": true, "rotation_period_in_days": 365, "deletion_window_in_days": 30, "bypass_policy_lockout_safety_check": false,
		},
		"computed": {"arn": key_arn, "id": key_id, "key_id": key_id, "policy": key_document(shape)},
		"unwritten": {"description": "", "custom_key_store_id": "", "xks_key_id": "", "tags": {}, "tags_all": {}},
	},
	{
		"address": sprintf("%s.aws_kms_key_policy.this", [kms_module]),
		"type": "aws_kms_key_policy",
		"written": {"policy": key_document(shape), "bypass_policy_lockout_safety_check": false},
		"computed": {"id": key_id, "key_id": key_id},
		"unwritten": {},
	},
]

# 作成では computed な値が決まらず、書かない欄は null で出る。
change(r, "create") := {
	"actions": ["create"],
	"before": null,
	"after": object.union(r.written, {k: null | some k, _ in r.unwritten}),
	"after_unknown": {k: true | some k, _ in r.computed},
}

change(r, "no-op") := {
	"actions": ["no-op"],
	"before": after,
	"after": after,
	"after_unknown": {},
} if after := object.union(object.union(r.written, r.computed), {k: null | some k, _ in r.unwritten})

change(r, "readback") := {
	"actions": ["no-op"],
	"before": after,
	"after": after,
	"after_unknown": {},
} if after := object.union(object.union(r.written, r.computed), r.unwritten)

resource_change(r, shape) := {
	"address": r.address,
	"module_address": regex.replace(r.address, `\.aws_[a-z0-9_]+\.[a-z0-9_]+$`, ""),
	"mode": "managed",
	"type": r.type,
	"name": regex.replace(r.address, `^.*\.`, ""),
	"provider_name": "registry.terraform.io/hashicorp/aws",
	"change": change(r, shape),
}

resource_changes(shape) := [resource_change(r, shape) | some r in resources(shape)]

known_data := [
	{"address": "data.aws_caller_identity.current", "mode": "data", "type": "aws_caller_identity", "name": "current", "values": {
		"account_id": account, "arn": manager, "id": account, "user_id": "AROAEXAMPLEEXAMPLE:session",
	}},
	{"address": "data.aws_partition.current", "mode": "data", "type": "aws_partition", "name": "current", "values": {
		"partition": "aws", "dns_suffix": "amazonaws.com", "id": "aws", "reverse_dns_prefix": "com.amazonaws",
	}},
]

plan_of(rcs, data_resources) := [{"path": "dev-workload.json", "contents": {
	"format_version": "1.2",
	"terraform_version": "1.14.0",
	"resource_changes": rcs,
	"prior_state": {"values": {"root_module": {"resources": data_resources}}},
	"configuration": {"root_module": {}},
}}]

plan(shape) := plan_of(resource_changes(shape), known_data)

# address（index key を除いた形）の resource を除いた入力。
without(shape, address) := plan_of([rc | some rc in resource_changes(shape); lib.strip_index(rc.address) != address], known_data)
