package plan.deployment_identity_integration_role_test

import data.plan.deployment_identity_integration_role as p
import data.plan.fixture
import data.plan.iam_action_wildcard as wildcard

decl := {
	"module": "module.deployment_identity.",
	"integration_role": {
		"env": "sandbox",
		"role": "module.deployment_identity.module.github_oidc.aws_iam_role.this[\"integration\"]",
		"policy": "module.deployment_identity.module.github_oidc.aws_iam_role_policy.this[\"integration\"]",
		"boundary": "module.deployment_identity.module.github_oidc.aws_iam_policy.integration_boundary[0]",
	},
	"plan_role": {
		"role": "module.deployment_identity.module.github_oidc.aws_iam_role.this[\"plan\"]",
		"policy": "module.deployment_identity.module.github_oidc.aws_iam_role_policy.this[\"plan\"]",
	},
	"replica_tags": {"run": "tabp:run", "usecase": "tabp:usecase"},
	"replica_usecases": {
		"state-backend": {"prefix": "itsb"},
		"audit-evidence": {"prefix": "itae", "integration_policies": audit_page_addresses},
		"private-aws-access": {"prefix": "itpa", "integration_policies": access_page_addresses},
		"account-baseline": {"prefix": "itab"},
		"image-registry": {"prefix": "itir", "integration_policies": [page_addresses[4]]},
		"ops-notification": {"prefix": "iton", "integration_policies": ops_addresses},
		"security-tooling": {"prefix": "itst", "integration_policies": st_addresses},
	},
}

prefix := "module.deployment_identity.module.github_oidc."

# 頁の address（audit-evidence の1・2枚目、private-aws-access の2枚、image-registry、audit-evidence の3枚目の順）。
page_addresses := [
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-audit-evidence\"]",
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-audit-evidence-2\"]",
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-private-aws-access\"]",
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-private-aws-access-2\"]",
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-image-registry\"]",
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-audit-evidence-3\"]",
]

audit_page_addresses := [page_addresses[0], page_addresses[1], page_addresses[5]]

access_page_addresses := array.slice(page_addresses, 2, 4)

boundary_arn := "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary"

replica_buckets := ["arn:aws:s3:::itsb*-sandbox-tfstate-111111111111-ap-northeast-1-an", "arn:aws:s3:::itsb*-sandbox-tfplan-111111111111-ap-northeast-1-an", "arn:aws:s3:::itsb*-sandbox-tfapply-111111111111-ap-northeast-1-an"]

replica_key := "arn:aws:kms:ap-northeast-1:111111111111:key/*"

replica_role := "arn:aws:iam::111111111111:role/itsb*-sandbox-ci-*"

create_buckets := {"Sid": "CreateReplicaBuckets", "Effect": "Allow", "Action": "s3:CreateBucket", "Resource": replica_buckets, "Condition": {"StringEquals": {"s3:x-amz-bucket-namespace": "account-regional"}}}

s3_allow := {"Sid": "ManageReplicaBuckets", "Effect": "Allow", "Action": ["s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:GetAccelerateConfiguration", "s3:GetBucketAcl", "s3:GetBucketCORS", "s3:GetBucketLogging", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketOwnershipControls", "s3:GetBucketPolicy", "s3:GetBucketPublicAccessBlock", "s3:GetBucketRequestPayment", "s3:GetBucketTagging", "s3:GetBucketVersioning", "s3:GetBucketWebsite", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration", "s3:GetReplicationConfiguration", "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:ListBucketVersions", "s3:ListTagsForResource", "s3:PutBucketOwnershipControls", "s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock", "s3:PutBucketTagging", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutLifecycleConfiguration", "s3:TagResource"], "Resource": replica_buckets}

objects_allow := {"Sid": "ManageReplicaObjects", "Effect": "Allow", "Action": ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"], "Resource": [sprintf("%s/*", [b]) | some b in replica_buckets]}

list_buckets := {"Sid": "ListAllMyBuckets", "Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}

create_keys := {
	"Sid": "CreateReplicaKeys",
	"Effect": "Allow",
	"Action": "kms:CreateKey",
	"Resource": "*",
	"Condition": {
		"StringEquals": {"kms:KeySpec": "SYMMETRIC_DEFAULT", "kms:KeyUsage": "ENCRYPT_DECRYPT"},
		"StringEqualsIfExists": {"kms:KeyOrigin": "AWS_KMS"},
		"BoolIfExists": {"kms:MultiRegion": "false"},
	},
}

key_allow := {"Sid": "ManageReplicaKeys", "Effect": "Allow", "Action": ["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"], "Resource": replica_key}

alias_allow := {"Sid": "ManageReplicaKeyAliases", "Effect": "Allow", "Action": ["kms:CreateAlias", "kms:DeleteAlias"], "Resource": ["arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfstate", "arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfoutput", replica_key]}

read_keys := {"Sid": "ReadKeys", "Effect": "Allow", "Action": ["kms:DescribeKey", "kms:ListResourceTags"], "Resource": replica_key}

list_keys := {"Sid": "ListKeys", "Effect": "Allow", "Action": "kms:ListKeys", "Resource": "*"}

list_aliases := {"Sid": "ListKeyAliases", "Effect": "Allow", "Action": "kms:ListAliases", "Resource": "*"}

create_role := {"Sid": "CreateReplicaRoles", "Effect": "Allow", "Action": "iam:CreateRole", "Resource": replica_role, "Condition": {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}}

manage_roles := {"Sid": "ManageReplicaRoles", "Effect": "Allow", "Action": ["iam:DeleteRole", "iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"], "Resource": replica_role}

list_roles := {"Sid": "IamListRoles", "Effect": "Allow", "Action": "iam:ListRoles", "Resource": "*"}

s3_denial := {"Sid": "DenyResidentBuckets", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:s3:::tabp-*", "arn:aws:s3:::tabp-*/*"]}

iam_denial := {"Sid": "DenyResidentIam", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:iam::111111111111:role/tabp-*", "arn:aws:iam::111111111111:policy/tabp-*"]}

d1 := {
	"Sid": "DenyResidentKeyChange",
	"Effect": "Deny",
	"Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"],
	"Resource": "arn:aws:kms:*:111111111111:key/*",
	"Condition": {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-*"}},
}

d2 := {"Sid": "DenyResidentAliasChange", "Effect": "Deny", "Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"], "Resource": "arn:aws:kms:*:111111111111:alias/tabp-*"}

logs_denial := {"Sid": "DenyResidentLogs", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:logs:*:111111111111:log-group:tabp-*", "arn:aws:logs:*:111111111111:delivery-source:tabp-*", "arn:aws:logs:*:111111111111:delivery-destination:tabp-*"]}

alarm_denial := {"Sid": "DenyResidentAlarms", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:cloudwatch:*:111111111111:alarm:tabp-*"}

trail_denial := {"Sid": "DenyResidentTrails", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:cloudtrail:*:111111111111:trail/tabp-*"}

ecr_denial := {"Sid": "DenyResidentRepositories", "Effect": "Deny", "NotAction": "ecr:DescribeRepositories", "Resource": "arn:aws:ecr:*:111111111111:repository/tabp-*"}

topic_denial := {"Sid": "DenyResidentTopics", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:sns:*:111111111111:tabp-*"}

ec2_denial := {
	"Sid": "DenyForeignEc2Change",
	"Effect": "Deny",
	"Action": ["ec2:AssociateRouteTable", "ec2:AuthorizeSecurityGroupIngress", "ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet", "ec2:DeleteVpc", "ec2:DeleteVpcEndpoints", "ec2:DisassociateRouteTable", "ec2:ModifyVpcAttribute", "ec2:ModifyVpcEndpoint", "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress"],
	"Resource": ["arn:aws:ec2:*:111111111111:vpc/*", "arn:aws:ec2:*:111111111111:subnet/*", "arn:aws:ec2:*:111111111111:route-table/*", "arn:aws:ec2:*:111111111111:security-group/*", "arn:aws:ec2:*:111111111111:vpc-endpoint/*"],
	"Condition": {"StringNotEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}},
}

schedule_denial := {"Sid": "DenyResidentSchedules", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:scheduler:*:111111111111:schedule-group/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/*/tabp-*"]}

chat_denial := {"Sid": "DenyResidentChatConfigurations", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:chatbot:*:111111111111:chat-configuration/slack-channel/tabp-*"}

events_denial := {"Sid": "DenyResidentEventRules", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:events:*:111111111111:rule/tabp-*"}

sqs_denial := {"Sid": "DenyResidentQueues", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:sqs:*:111111111111:tabp-*"}

custom_bus_denial := {"Sid": "DenyCustomBusRules", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:events:*:111111111111:rule/*/*"}

lockout_denial := {"Sid": "DenyLockoutSafetyBypass", "Effect": "Deny", "Action": ["kms:CreateKey", "kms:PutKeyPolicy"], "Resource": "*", "Condition": {"Bool": {"kms:BypassPolicyLockoutSafetyCheck": "true"}}}

valid := [create_buckets, s3_allow, objects_allow, list_buckets, s3_denial, create_keys, key_allow, alias_allow, read_keys, list_keys, list_aliases, d1, d2, create_role, manage_roles, list_roles, iam_denial, logs_denial, alarm_denial, trail_denial, topic_denial, ec2_denial, ecr_denial, schedule_denial, chat_denial, events_denial, sqs_denial, custom_bus_denial, lockout_denial]

# audit-evidence の複製の頁（usecases/deployment-identity/internal/github-oidc/tests/replica_policies.tftest.hcl と同じ文）。
vault := "arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an"

landing := "arn:aws:s3:::itae*-sandbox-audit-cfg-111111111111-ap-northeast-1-an"

owned := {"StringEquals": {"s3:ResourceAccount": "111111111111"}}

audit_roles := ["arn:aws:iam::111111111111:role/itae*-sandbox-audit-cfg-replication", "arn:aws:iam::111111111111:role/itae*-sandbox-audit-cfg-batch-replication"]

logs_arn := "arn:aws:logs:ap-northeast-1:111111111111"

log_group := concat("", [logs_arn, ":log-group:itae*-sandbox-audit-access-log"])

sources := [concat("", [logs_arn, ":delivery-source:itae*-sandbox-audit-access-log"]), concat("", [logs_arn, ":delivery-source:itae*-sandbox-audit-cfg-access-log"])]

destination := concat("", [logs_arn, ":delivery-destination:itae*-sandbox-audit-access-log"])

deliveries := array.concat(sources, [destination, concat("", [logs_arn, ":delivery:*"])])

page_1 := [
	{"Sid": "CreateAuditReplicaBuckets", "Effect": "Allow", "Action": "s3:CreateBucket", "Resource": [vault, landing], "Condition": {"StringEquals": {"s3:ResourceAccount": "111111111111", "s3:x-amz-bucket-namespace": "account-regional"}}},
	{"Sid": "ManageAuditReplicaBuckets", "Effect": "Allow", "Action": s3_allow.Action, "Resource": [vault, landing], "Condition": owned},
	{"Sid": "AllowAuditReplicaLogDelivery", "Effect": "Allow", "Action": "s3:AllowVendedLogDeliveryForResource", "Resource": [vault, landing]},
	{"Sid": "ConfigureAuditReplicaVault", "Effect": "Allow", "Action": ["s3:GetMetricsConfiguration", "s3:PutBucketObjectLockConfiguration", "s3:PutMetricsConfiguration"], "Resource": vault, "Condition": owned},
	{"Sid": "PutAuditReplicaReplication", "Effect": "Allow", "Action": "s3:PutReplicationConfiguration", "Resource": landing, "Condition": owned},
	{"Sid": "ManageAuditReplicaObjects", "Effect": "Allow", "Action": ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectRetention", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"], "Resource": [concat("", [vault, "/*"]), concat("", [landing, "/*"])], "Condition": owned},
	{"Sid": "GovernAuditReplicaVaultObjects", "Effect": "Allow", "Action": ["s3:BypassGovernanceRetention", "s3:PutObjectLegalHold", "s3:PutObjectRetention"], "Resource": concat("", [vault, "/*"]), "Condition": owned},
	{"Sid": "ManageAuditReplicaKeyAliases", "Effect": "Allow", "Action": ["kms:CreateAlias", "kms:DeleteAlias"], "Resource": ["arn:aws:kms:ap-northeast-1:111111111111:alias/itae*-sandbox-audit", "arn:aws:kms:ap-northeast-1:111111111111:alias/itae*-sandbox-audit-access-log", replica_key]},
	{"Sid": "WriteAuditReplicaRoles", "Effect": "Allow", "Action": ["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy"], "Resource": audit_roles, "Condition": {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}},
	{"Sid": "ReadAuditReplicaRoles", "Effect": "Allow", "Action": ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"], "Resource": audit_roles},
	{"Sid": "PassAuditReplicaReplicationRole", "Effect": "Allow", "Action": "iam:PassRole", "Resource": audit_roles[0], "Condition": {"StringEquals": {"iam:PassedToService": "s3.amazonaws.com"}}},
	{"Sid": "ManageAuditReplicaTrail", "Effect": "Allow", "Action": ["cloudtrail:AddTags", "cloudtrail:CreateTrail", "cloudtrail:DeleteTrail", "cloudtrail:GetTrailStatus", "cloudtrail:ListTags", "cloudtrail:StartLogging"], "Resource": "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/itae*-sandbox-audit-it"},
	{"Sid": "CloudtrailDescribeTrails", "Effect": "Allow", "Action": "cloudtrail:DescribeTrails", "Resource": "*"},
]

request_tags := {"StringLike": {"aws:RequestTag/tabp:run": "itae*"}, "StringEquals": {"aws:RequestTag/tabp:usecase": "audit-evidence"}}

delivery_tag_condition := object.union(request_tags, {"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}})

audit_alarms := ["arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-failed", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-delayed"]

audit_topic := "arn:aws:sns:ap-northeast-1:111111111111:itae*-sandbox-audit-notify"

audit_alarm_request := object.union(delivery_tag_condition, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": audit_topic}})

resource_tags := {"StringLike": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}

read_tags := {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}

page_2 := array.concat(
	[
		{"Sid": "ManageAuditReplicaLogGroups", "Effect": "Allow", "Action": ["logs:AssociateKmsKey", "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:DeleteRetentionPolicy", "logs:DisassociateKmsKey", "logs:ListTagsForResource", "logs:PutLogGroupDeletionProtection", "logs:PutRetentionPolicy", "logs:TagResource"], "Resource": [log_group, concat("", [log_group, ":*"])]},
		{"Sid": "PutAuditReplicaDeliverySources", "Effect": "Allow", "Action": "logs:PutDeliverySource", "Resource": sources, "Condition": {"ForAllValues:ArnLike": {"logs:LogGeneratingResourceArns": [vault, landing]}, "Null": {"logs:LogGeneratingResourceArns": "false"}}},
		{"Sid": "PutAuditReplicaDeliveryDestination", "Effect": "Allow", "Action": "logs:PutDeliveryDestination", "Resource": destination, "Condition": {"ArnLike": {"logs:DeliveryDestinationResourceArn": log_group}}},
		{"Sid": "ManageAuditReplicaDeliveryEnds", "Effect": "Allow", "Action": ["logs:DeleteDeliveryDestination", "logs:DeleteDeliverySource", "logs:GetDeliveryDestination", "logs:GetDeliverySource", "logs:ListTagsForResource", "logs:TagResource"], "Resource": array.concat(sources, [destination])},
		{"Sid": "CreateAuditReplicaDeliveries", "Effect": "Allow", "Action": "logs:CreateDelivery", "Resource": deliveries, "Condition": request_tags},
		{"Sid": "TagAuditReplicaDeliveries", "Effect": "Allow", "Action": "logs:TagResource", "Resource": "arn:aws:logs:ap-northeast-1:111111111111:delivery:*", "Condition": delivery_tag_condition},
		{"Sid": "ManageAuditReplicaDeliveries", "Effect": "Allow", "Action": ["logs:DeleteDelivery", "logs:GetDelivery", "logs:ListTagsForResource", "logs:UpdateDeliveryConfiguration"], "Resource": deliveries, "Condition": resource_tags},
		{"Sid": "LogsPutResourcePolicy", "Effect": "Allow", "Action": "logs:PutResourcePolicy", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
		{"Sid": "LogsDeleteResourcePolicy", "Effect": "Allow", "Action": "logs:DeleteResourcePolicy", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
		{"Sid": "LogsDescribeDeliverySources", "Effect": "Allow", "Action": "logs:DescribeDeliverySources", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
		{"Sid": "LogsDescribeDeliveryDestinations", "Effect": "Allow", "Action": "logs:DescribeDeliveryDestinations", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
	],
	[{"Sid": sprintf("Unscoped%d", [i]), "Effect": "Allow", "Action": a, "Resource": "*"} |
		some i, a in ["logs:DescribeLogGroups", "logs:DescribeResourcePolicies"]
	],
)

audit_page_3 := [
	{"Sid": "CloudwatchDescribeAlarms", "Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:*"},
	{"Sid": "CreateAuditReplicaAlarms", "Effect": "Allow", "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"], "Resource": audit_alarms, "Condition": audit_alarm_request},
	{"Sid": "ManageAuditReplicaAlarms", "Effect": "Allow", "Action": "cloudwatch:DeleteAlarms", "Resource": audit_alarms, "Condition": resource_tags},
	{"Sid": "ReadAuditReplicaAlarms", "Effect": "Allow", "Action": "cloudwatch:ListTagsForResource", "Resource": audit_alarms, "Condition": read_tags},
]

# private-aws-access の複製の頁（同じ tftest の文）。
ec2_arn(t) := sprintf("arn:aws:ec2:ap-northeast-1:111111111111:%s/*", [t])

ec2_parents := [ec2_arn(t) | some t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint"]]

ec2_all := array.concat(ec2_parents, [ec2_arn("security-group-rule")])

access_request_tags := {
	"StringLike": {"aws:RequestTag/tabp:run": "itpa*"},
	"StringEquals": {"aws:RequestTag/tabp:usecase": "private-aws-access"},
	"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]},
}

access_resource_tags := {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}

access_read_tags := {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}

create_names := ["AuthorizeSecurityGroupIngress", "CreateRouteTable", "CreateSecurityGroup", "CreateSubnet", "CreateVpc", "CreateVpcEndpoint"]

tag_on_create_condition := {
	"StringLike": {"aws:RequestTag/tabp:run": "itpa*"},
	"StringEquals": {"aws:RequestTag/tabp:usecase": "private-aws-access", "ec2:CreateAction": create_names},
	"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]},
}

manage_network := {
	"Sid": "ManagePrivateAccessReplicaNetwork",
	"Effect": "Allow",
	"Action": [
		"ec2:AssociateRouteTable", "ec2:AuthorizeSecurityGroupIngress", "ec2:CreateRouteTable", "ec2:CreateSecurityGroup", "ec2:CreateSubnet", "ec2:CreateVpcEndpoint",
		"ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet", "ec2:DeleteVpc", "ec2:DeleteVpcEndpoints", "ec2:DescribeVpcAttribute",
		"ec2:DisassociateRouteTable", "ec2:ModifyVpcAttribute", "ec2:ModifyVpcEndpoint", "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
	],
	"Resource": ec2_parents,
	"Condition": access_resource_tags,
}

endpoint_services := ["com.amazonaws.ap-northeast-1.ecr.api", "com.amazonaws.ap-northeast-1.ecr.dkr", "com.amazonaws.ap-northeast-1.logs", "com.amazonaws.ap-northeast-1.s3", "com.amazonaws.ap-northeast-1.secretsmanager"]

# endpoint の作成だけ、接続先の service を限る条件を持つ。
access_endpoint_request := {
	"StringLike": {"aws:RequestTag/tabp:run": "itpa*"},
	"StringEquals": {"aws:RequestTag/tabp:usecase": "private-aws-access", "ec2:VpceServiceName": endpoint_services},
	"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]},
}

access_create_condition(name) := access_request_tags if name != "CreateVpcEndpoint"

access_create_condition("CreateVpcEndpoint") := access_endpoint_request

access_page_1 := array.concat(
	[{"Sid": sprintf("PrivateAccessReplica%s", [c[0]]), "Effect": "Allow", "Action": sprintf("ec2:%s", [c[0]]), "Resource": ec2_arn(c[1]), "Condition": access_create_condition(c[0])} |
		some c in [["CreateVpc", "vpc"], ["CreateSubnet", "subnet"], ["CreateRouteTable", "route-table"], ["CreateSecurityGroup", "security-group"], ["CreateVpcEndpoint", "vpc-endpoint"], ["AuthorizeSecurityGroupIngress", "security-group-rule"]]
	],
	[
		manage_network,
		{"Sid": "TagPrivateAccessReplicaOnCreate", "Effect": "Allow", "Action": "ec2:CreateTags", "Resource": ec2_all, "Condition": tag_on_create_condition},
	],
)

in_region := {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}

access_topic := "arn:aws:sns:ap-northeast-1:111111111111:itpa*-sandbox-vpce-notify"

access_alarms := [sprintf("arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itpa*-sandbox-vpce-%s-packets-dropped", [n]) | some n in ["ecr-api", "ecr-dkr", "logs", "secretsmanager"]]

# alarm の通知先は、複製の Topic に限る。
access_alarm_request := object.union(access_request_tags, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": access_topic}})

access_page_2 := array.concat(
	[{"Sid": sprintf("Ec2%s", [a]), "Effect": "Allow", "Action": sprintf("ec2:%s", [a]), "Resource": "*", "Condition": in_region} |
		some a in ["DescribeNetworkAcls", "DescribeNetworkInterfaces", "DescribePrefixLists", "DescribeRouteTables", "DescribeSecurityGroupRules", "DescribeSecurityGroups", "DescribeSubnets", "DescribeVpcEndpointServices", "DescribeVpcEndpoints", "DescribeVpcs"]
	],
	[
		{"Sid": "SnsListTopics", "Effect": "Allow", "Action": "sns:ListTopics", "Resource": "*", "Condition": in_region},
		{"Sid": "CreatePrivateAccessReplicaTopic", "Effect": "Allow", "Action": ["sns:CreateTopic", "sns:TagResource"], "Resource": access_topic, "Condition": access_request_tags},
		{"Sid": "ManagePrivateAccessReplicaTopic", "Effect": "Allow", "Action": ["sns:DeleteTopic", "sns:SetTopicAttributes"], "Resource": access_topic, "Condition": access_resource_tags},
		{"Sid": "ReadPrivateAccessReplicaTopic", "Effect": "Allow", "Action": ["sns:GetTopicAttributes", "sns:ListTagsForResource"], "Resource": access_topic, "Condition": access_read_tags},
		{"Sid": "CreatePrivateAccessReplicaAlarms", "Effect": "Allow", "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"], "Resource": access_alarms, "Condition": access_alarm_request},
		{"Sid": "ManagePrivateAccessReplicaAlarms", "Effect": "Allow", "Action": "cloudwatch:DeleteAlarms", "Resource": access_alarms, "Condition": access_resource_tags},
		{"Sid": "ReadPrivateAccessReplicaAlarms", "Effect": "Allow", "Action": ["cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"], "Resource": access_alarms, "Condition": access_read_tags},
	],
)

registry_repositories := "arn:aws:ecr:ap-northeast-1:111111111111:repository/itir*-sandbox/*"

registry_listing := "arn:aws:ecr:ap-northeast-1:111111111111:repository/*"

registry_roles := "arn:aws:iam::111111111111:role/itir*-sandbox-ecr-publish-*"

manage_repositories := {
	"Sid": "ManageImageReplicaRepositories",
	"Effect": "Allow",
	"Action": [
		"ecr:CreateRepository", "ecr:DeleteLifecyclePolicy", "ecr:DeleteRepository", "ecr:DeleteRepositoryPolicy", "ecr:GetLifecyclePolicy", "ecr:GetRepositoryPolicy",
		"ecr:ListTagsForResource", "ecr:PutImageScanningConfiguration", "ecr:PutImageTagMutability", "ecr:PutLifecyclePolicy", "ecr:SetRepositoryPolicy", "ecr:TagResource",
	],
	"Resource": registry_repositories,
}

list_repositories := {"Sid": "ListRepositories", "Effect": "Allow", "Action": "ecr:DescribeRepositories", "Resource": registry_listing}

probe_repositories := {"Sid": "ProbeImageReplicaRepositoryDeny", "Effect": "Allow", "Action": ["ecr:BatchDeleteImage", "ecr:PutImage"], "Resource": registry_repositories}

write_registry_roles := {
	"Sid": "WriteImageReplicaRoles",
	"Effect": "Allow",
	"Action": ["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy"],
	"Resource": registry_roles,
	"Condition": {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}},
}

read_registry_roles := {
	"Sid": "ReadImageReplicaRoles",
	"Effect": "Allow",
	"Action": ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"],
	"Resource": registry_roles,
}

registry_alias := {"Sid": "ManageImageReplicaKeyAlias", "Effect": "Allow", "Action": ["kms:CreateAlias", "kms:DeleteAlias"], "Resource": ["arn:aws:kms:ap-northeast-1:111111111111:alias/itir*-sandbox-ecr", replica_key]}

list_grants := {"Sid": "ListKeyGrants", "Effect": "Allow", "Action": "kms:ListGrants", "Resource": replica_key}

retire_grants := {
	"Sid": "RetireImageReplicaKeyGrants",
	"Effect": "Allow",
	"Action": "kms:RetireGrant",
	"Resource": replica_key,
	"Condition": {"StringEquals": {"kms:ViaService": "ecr.ap-northeast-1.amazonaws.com"}},
}

page_3 := [manage_repositories, list_repositories, probe_repositories, write_registry_roles, read_registry_roles, registry_alias, list_grants, retire_grants]

page_names := ["tabp-sandbox-ci-integration-audit-evidence", "tabp-sandbox-ci-integration-audit-evidence-2", "tabp-sandbox-ci-integration-private-aws-access", "tabp-sandbox-ci-integration-private-aws-access-2", "tabp-sandbox-ci-integration-image-registry", "tabp-sandbox-ci-integration-audit-evidence-3"]

page_arns := [sprintf("arn:aws:iam::111111111111:policy/%s", [n]) | some n in page_names]

page(i, statements) := change(page_addresses[i], "aws_iam_policy", {"name": page_names[i], "arn": page_arns[i], "policy": json.marshal({"Statement": statements})})

attachment(i, role_name) := change(sprintf("%saws_iam_role_policy_attachment.replica[\"%d\"]", [prefix, i]), "aws_iam_role_policy_attachment", {"role": role_name, "policy_arn": page_arns[i]})

exclusive(role_name, arns) := change(sprintf("%saws_iam_role_policy_attachments_exclusive.this[\"%s\"]", [prefix, role_name]), "aws_iam_role_policy_attachments_exclusive", {"role_name": role_name, "policy_arns": exclusive_arns(role_name, arns)})

integration_name := "tabp-sandbox-ci-integration"

# private-aws-access の2枚と audit-evidence の3枚目と、その付与。audit-evidence の1・2枚目を差し替えるテストにも、参照の形のまま添える。
access_part := [page(2, access_page_1), page(3, access_page_2), attachment(2, integration_name), attachment(3, integration_name), page(5, audit_page_3), attachment(5, integration_name)]

# image-registry の1枚と、その付与。
registry_part(statements) := [page(4, statements), attachment(4, integration_name)]

pages_with_registry(statements) := array.concat([page(0, page_1), page(1, page_2), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns)], array.concat(array.concat(access_part, registry_part(statements)), ops_changes))

pages_and_attachments := pages_with_registry(page_3)

input_with_registry(statements) := fixture.plan(array.concat(base(valid), pages_with_registry(statements)))

registry_address := page_addresses[4]

# ops-notification の複製の頁（usecases/deployment-identity/internal/github-oidc/tests/replica_policies.tftest.hcl と同じ文）。
ops_addresses := [
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-ops-notification\"]",
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-ops-notification-2\"]",
]

ops_east_key := "arn:aws:kms:us-east-1:111111111111:key/*"

ops_list_regions := {"StringEquals": {"aws:RequestedRegion": ["ap-northeast-1", "us-east-1"]}}

ops_roles := ["arn:aws:iam::111111111111:role/iton*-sandbox-ops-heartbeat", "arn:aws:iam::111111111111:role/iton*-sandbox-ops-chat"]

ops_read_policy := "arn:aws:iam::111111111111:policy/iton*-sandbox-ops-chat-read"

ops_bounded := {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}

ops_topics := ["arn:aws:sns:ap-northeast-1:111111111111:iton*-sandbox-ops-notification", "arn:aws:sns:us-east-1:111111111111:iton*-sandbox-ops-notification-us-east-1"]

ops_resource_tags := {"StringLike": {"aws:ResourceTag/tabp:run": "iton*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "ops-notification"}}

ops_read_tags := {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "iton*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "ops-notification"}}

ops_request_tags := {
	"StringLike": {"aws:RequestTag/tabp:run": "iton*"},
	"StringEquals": {"aws:RequestTag/tabp:usecase": "ops-notification"},
	"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]},
}

ops_page_1 := [
	{"Sid": "CreateOpsReplicaTopics", "Effect": "Allow", "Action": ["sns:CreateTopic", "sns:TagResource"], "Resource": ops_topics, "Condition": ops_request_tags},
	{"Sid": "ManageOpsReplicaTopics", "Effect": "Allow", "Action": ["sns:DeleteTopic", "sns:SetTopicAttributes"], "Resource": ops_topics, "Condition": ops_resource_tags},
	{"Sid": "ReadOpsReplicaTopics", "Effect": "Allow", "Action": ["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"], "Resource": ops_topics, "Condition": ops_read_tags},
	{"Sid": "SnsListTopics", "Effect": "Allow", "Action": "sns:ListTopics", "Resource": "*", "Condition": ops_list_regions},
	{"Sid": "SnsListSubscriptions", "Effect": "Allow", "Action": "sns:ListSubscriptions", "Resource": "*", "Condition": ops_list_regions},
	{"Sid": "ManageOpsReplicaEastKeys", "Effect": "Allow", "Action": ["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource"], "Resource": ops_east_key},
	{"Sid": "ReadOpsReplicaEastKeys", "Effect": "Allow", "Action": ["kms:DescribeKey", "kms:ListResourceTags"], "Resource": ops_east_key},
	{"Sid": "ManageOpsReplicaKeyAliases", "Effect": "Allow", "Action": ["kms:CreateAlias", "kms:DeleteAlias"], "Resource": ["arn:aws:kms:ap-northeast-1:111111111111:alias/iton*-sandbox-ops-notification", "arn:aws:kms:us-east-1:111111111111:alias/iton*-sandbox-ops-notification-us-east-1", replica_key, ops_east_key]},
	{"Sid": "ManageOpsReplicaScheduleGroups", "Effect": "Allow", "Action": ["scheduler:CreateScheduleGroup", "scheduler:DeleteScheduleGroup", "scheduler:GetScheduleGroup", "scheduler:ListTagsForResource", "scheduler:TagResource"], "Resource": ["arn:aws:scheduler:ap-northeast-1:111111111111:schedule-group/iton*-sandbox-ops-heartbeat", "arn:aws:scheduler:us-east-1:111111111111:schedule-group/iton*-sandbox-ops-us-east-1"]},
	{"Sid": "ManageOpsReplicaSchedules", "Effect": "Allow", "Action": ["scheduler:CreateSchedule", "scheduler:DeleteSchedule", "scheduler:GetSchedule", "scheduler:UpdateSchedule"], "Resource": ["arn:aws:scheduler:ap-northeast-1:111111111111:schedule/iton*-sandbox-ops-heartbeat/iton*-sandbox-ops-heartbeat", "arn:aws:scheduler:us-east-1:111111111111:schedule/iton*-sandbox-ops-us-east-1/iton*-sandbox-ops-us-east-1"]},
	{"Sid": "SchedulerListScheduleGroups", "Effect": "Allow", "Action": "scheduler:ListScheduleGroups", "Resource": "*", "Condition": ops_list_regions},
	{"Sid": "SchedulerListSchedules", "Effect": "Allow", "Action": "scheduler:ListSchedules", "Resource": "*", "Condition": ops_list_regions},
]

ops_attach := {"Sid": "AttachOpsReplicaChatPolicy", "Effect": "Allow", "Action": ["iam:AttachRolePolicy", "iam:DetachRolePolicy"], "Resource": ops_roles[1], "Condition": {"ArnLike": {"iam:PolicyARN": ops_read_policy}, "StringEquals": {"iam:PermissionsBoundary": boundary_arn}}}

ops_page_2 := [
	{"Sid": "WriteOpsReplicaRoles", "Effect": "Allow", "Action": ["iam:CreateRole", "iam:DeleteRole"], "Resource": ops_roles, "Condition": ops_bounded},
	{"Sid": "WriteOpsReplicaHeartbeatPolicy", "Effect": "Allow", "Action": ["iam:DeleteRolePolicy", "iam:PutRolePolicy"], "Resource": ops_roles[0], "Condition": ops_bounded},
	{"Sid": "ReadOpsReplicaRoles", "Effect": "Allow", "Action": ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"], "Resource": ops_roles},
	ops_attach,
	{"Sid": "ManageOpsReplicaChatPolicy", "Effect": "Allow", "Action": ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:TagPolicy"], "Resource": ops_read_policy},
	{"Sid": "IamListPolicies", "Effect": "Allow", "Action": "iam:ListPolicies", "Resource": "*"},
	{"Sid": "PassOpsReplicaHeartbeatRole", "Effect": "Allow", "Action": "iam:PassRole", "Resource": ops_roles[0], "Condition": {"StringEquals": {"iam:PassedToService": "scheduler.amazonaws.com"}}},
	{"Sid": "PassOpsReplicaChatRole", "Effect": "Allow", "Action": "iam:PassRole", "Resource": ops_roles[1], "Condition": {"StringEquals": {"iam:PassedToService": "chatbot.amazonaws.com"}}},
	{"Sid": "ReadChatbotServiceLinkedRole", "Effect": "Allow", "Action": "iam:GetRole", "Resource": "arn:aws:iam::111111111111:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot"},
	{"Sid": "ChatbotCreateSlackChannelConfiguration", "Effect": "Allow", "Action": "chatbot:CreateSlackChannelConfiguration", "Resource": "*", "Condition": {"StringLike": {"aws:RequestTag/tabp:run": "iton*"}, "StringEquals": {"aws:RequestTag/tabp:usecase": "ops-notification"}}},
	{"Sid": "ManageOpsReplicaChatConfiguration", "Effect": "Allow", "Action": ["chatbot:DeleteSlackChannelConfiguration", "chatbot:TagResource", "chatbot:UpdateSlackChannelConfiguration"], "Resource": "arn:aws:chatbot::111111111111:chat-configuration/slack-channel/iton*-sandbox-ops-chat"},
	{"Sid": "ChatbotDescribeSlackChannelConfigurations", "Effect": "Allow", "Action": "chatbot:DescribeSlackChannelConfigurations", "Resource": "*"},
]

ops_names := ["tabp-sandbox-ci-integration-ops-notification", "tabp-sandbox-ci-integration-ops-notification-2"]

ops_arns := [sprintf("arn:aws:iam::111111111111:policy/%s", [n]) | some n in ops_names]

ops_page(i, statements) := change(ops_addresses[i], "aws_iam_policy", {"name": ops_names[i], "arn": ops_arns[i], "policy": json.marshal({"Statement": statements})})

ops_attachment(i) := change(sprintf("%saws_iam_role_policy_attachment.replica[\"ops-%d\"]", [prefix, i]), "aws_iam_role_policy_attachment", {"role": integration_name, "policy_arn": ops_arns[i]})

# ops-notification と security-tooling の頁と、その付与。audit-evidence の頁を差し替えるケースが、この2つの usecase の頁を名指さずに
# 済むよう、既定で足す。
ops_changes := array.concat([ops_page(0, ops_page_1), ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1)], st_changes)

st_addresses := ["module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-security-tooling\"]"]

st_rule := "arn:aws:events:ap-northeast-1:111111111111:rule/itst*-security-sec-guardduty"

st_queue := "arn:aws:sqs:ap-northeast-1:111111111111:itst*-security-sec-guardduty-dlq"

st_topic := "arn:aws:sns:ap-northeast-1:111111111111:itst*-security-ops-notification"

st_alarms := [sprintf("arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itst*-security-sec-guardduty-%s", [n]) | some n in ["failed", "dlq-sent", "dlq-failed", "success-rate"]]

st_request_tags := {
	"StringLike": {"aws:RequestTag/tabp:run": "itst*"},
	"StringEquals": {"aws:RequestTag/tabp:usecase": "security-tooling"},
	"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]},
}

st_resource_tags := {"StringLike": {"aws:ResourceTag/tabp:run": "itst*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}

st_read_tags := {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itst*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}

st_target := {
	"Sid": "PutFindingReplicaTarget",
	"Effect": "Allow",
	"Action": "events:PutTargets",
	"Resource": st_rule,
	"Condition": {"ForAllValues:ArnLike": {"events:TargetArn": [st_topic]}, "Null": {"events:TargetArn": "false"}},
}

st_create_alarms := {"Sid": "CreateFindingReplicaAlarms", "Effect": "Allow", "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"], "Resource": st_alarms, "Condition": object.union(st_request_tags, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": st_topic}})}

st_create_rule := {"Sid": "CreateFindingReplicaRule", "Effect": "Allow", "Action": ["events:PutRule", "events:TagResource"], "Resource": st_rule, "Condition": st_request_tags}

st_create_queue := {"Sid": "CreateFindingReplicaQueue", "Effect": "Allow", "Action": ["sqs:CreateQueue", "sqs:TagQueue"], "Resource": st_queue, "Condition": st_request_tags}

st_page_1 := [
	st_create_rule,
	{"Sid": "ManageFindingReplicaRule", "Effect": "Allow", "Action": ["events:DeleteRule", "events:DescribeRule", "events:ListTagsForResource", "events:ListTargetsByRule", "events:RemoveTargets"], "Resource": st_rule},
	st_target,
	st_create_queue,
	{"Sid": "ManageFindingReplicaQueue", "Effect": "Allow", "Action": ["sqs:DeleteQueue", "sqs:GetQueueAttributes", "sqs:ListQueueTags", "sqs:SetQueueAttributes"], "Resource": st_queue},
	{"Sid": "EventsListRules", "Effect": "Allow", "Action": "events:ListRules", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
	{"Sid": "SqsListQueues", "Effect": "Allow", "Action": "sqs:ListQueues", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
	{"Sid": "CreateFindingReplicaTopic", "Effect": "Allow", "Action": ["sns:CreateTopic", "sns:TagResource"], "Resource": st_topic, "Condition": st_request_tags},
	{"Sid": "ManageFindingReplicaKeyAliases", "Effect": "Allow", "Action": ["kms:CreateAlias", "kms:DeleteAlias"], "Resource": ["arn:aws:kms:ap-northeast-1:111111111111:alias/itst*-security-ops-notification", "arn:aws:kms:ap-northeast-1:111111111111:alias/itst*-security-sec-guardduty-dlq", replica_key]},
	st_create_alarms,
	{"Sid": "ManageFindingReplicaTopicAndAlarms", "Effect": "Allow", "Action": ["cloudwatch:DeleteAlarms", "sns:DeleteTopic", "sns:SetTopicAttributes"], "Resource": array.concat([st_topic], st_alarms), "Condition": st_resource_tags},
	{"Sid": "ReadFindingReplicaTopicAndAlarms", "Effect": "Allow", "Action": ["cloudwatch:ListTagsForResource", "sns:GetTopicAttributes", "sns:ListTagsForResource"], "Resource": array.concat([st_topic], st_alarms), "Condition": st_read_tags},
]

st_names := ["tabp-sandbox-ci-integration-security-tooling"]

st_arns := [sprintf("arn:aws:iam::111111111111:policy/%s", [n]) | some n in st_names]

st_page(statements) := change(st_addresses[0], "aws_iam_policy", {"name": st_names[0], "arn": st_arns[0], "policy": json.marshal({"Statement": statements})})

st_attachment := change(sprintf("%saws_iam_role_policy_attachment.replica[\"st-0\"]", [prefix]), "aws_iam_role_policy_attachment", {"role": integration_name, "policy_arn": st_arns[0]})

st_changes := [st_page(st_page_1), st_attachment]

exclusive_arns(role_name, arns) := array.concat(array.concat(arns, ops_arns), st_arns) if role_name == integration_name

exclusive_arns(role_name, arns) := arns if role_name != integration_name

blanket_denial := {"Sid": "DenyAll", "Effect": "Deny", "Action": "*", "Resource": "*"}

change(address, type, after) := {"address": address, "type": type, "change": {"actions": ["create"], "after": after, "after_unknown": {}}}

role := change(concat("", [prefix, "aws_iam_role.this[\"integration\"]"]), "aws_iam_role", {"name": "tabp-sandbox-ci-integration", "arn": "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"})

policy(statements) := change(concat("", [prefix, "aws_iam_role_policy.this[\"integration\"]"]), "aws_iam_role_policy", {"name": "integration", "policy": json.marshal({"Statement": statements})})

boundary(statements) := change(concat("", [prefix, "aws_iam_policy.integration_boundary[0]"]), "aws_iam_policy", {"name": "tabp-sandbox-ci-integration-boundary", "arn": boundary_arn, "policy": json.marshal({"Statement": statements})})

plan_policy_with(resources) := change(decl.plan_role.policy, "aws_iam_role_policy", {"name": "plan", "policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": resources}]})})

plan_policy := plan_policy_with(["arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an", "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"])

base(statements) := [role, policy(statements), boundary([blanket_denial]), plan_policy]

input_with(statements) := fixture.plan(array.concat(base(statements), pages_and_attachments))

input_with_pages(extra) := fixture.plan(array.concat(base(valid), array.concat(array.concat(access_part_for(extra), with_registry_page(extra)), ops_changes)))

# extra が同じ address の頁を持てば、access_part の側（audit-evidence の3枚目）を外す。
access_part_for(extra) := [c | some c in access_part; not address_in(c.address, extra)]

address_in(address, changes) if {
	some c in changes
	c.address == address
}

with_registry_page(extra) := extra if {
	some c in extra
	c.address == registry_address
} else := array.concat(extra, [page(4, page_3)])

without(statements, sid) := [s | some s in statements; s.Sid != sid]

replaced(statements, sid, x) := array.concat(without(statements, sid), [x])

# 宣言は丸ごと差し替える（理由は lib/fixture.rego の inline_declaration）。
with_decl(d) := object.union(object.remove(data.policy_plan, ["deployment_identity"]), {"deployment_identity": d})

policy_address := policy(valid).address

boundary_address := boundary([blanket_denial]).address

declaration_message := "[PLAN-INTEG-00] data.policy_plan.deployment_identity.integration_role が"

missing_message(a) := sprintf("[PLAN-INTEG-00] env sandbox の instance に、検証の role の宣言の %s がありません", [a])

resource_message(r) := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が", [policy_address, r])

create_role_message := sprintf("[PLAN-INTEG-05] %s: 検証の role の iam:CreateRole の Allow が", [policy_address])

boundary_message := sprintf("[PLAN-INTEG-05] %s: 複製の role の boundary が", [boundary_address])

messages_for(inp) := msgs if {
	msgs := p.deny with input as inp with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as "sandbox"
}

messages_with_decl(inp, d) := msgs if {
	msgs := p.deny with input as inp with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox"
}

resident_message(kind) := sprintf("[PLAN-INTEG-01] %s: 検証の role が、常駐の %s の名前", [policy_address, kind])

# 欠けた Deny の種類だけを名指す。
only_resident_missing(msgs, kind) if {
	fixture.has(resident_message(kind), msgs)
	every other in {"S3", "IAM"} - {kind} {
		not fixture.has(resident_message(other), msgs)
	}
	not fixture.has("[PLAN-INTEG-02]", msgs)
	not fixture.has("[PLAN-INTEG-03]", msgs)
}

test_pass_reference_shape if {
	count(messages_for(input_with(valid))) == 0
}

# 頁の Resource "*" の Action が、実物の宣言（conftest/plan/decl.json の resource_wildcard_actions）に在ること。頁に Action を
# 足して宣言に足し忘れると、ここで落ちる。
test_pass_pages_wildcard_actions_are_declared if {
	msgs := wildcard.deny with input as fixture.plan([page(0, page_1), page(1, page_2), page(2, access_page_1), page(3, access_page_2)])
	not fixture.has("[PLAN-IAM-03]", msgs)

	undeclared := wildcard.deny with input as fixture.plan([page(1, page_2)]) with data.policy_plan.resource_wildcard_actions as ["logs:DescribeLogGroups"]
	fixture.has("[PLAN-IAM-03]", undeclared)
}

# 資源の ARN を要る EC2 の Action を Resource "*" にした文は、宣言の一覧の外なので PLAN-IAM-03 が落とす。04 は ARN の形の
# Resource だけを読むので、この文を見ない。
test_violation_typed_ec2_action_on_wildcard_resource if {
	every a in ["ec2:DeleteVpc", "ec2:CreateTags", "ec2:ModifyVpcEndpoint", "sns:DeleteTopic"] {
		x := {"Sid": "Typed", "Effect": "Allow", "Action": a, "Resource": "*", "Condition": in_region}
		widened := array.concat(access_page_2, [x])
		found := wildcard.deny with input as fixture.plan([page(3, widened)])
		some m in found
		startswith(m, "[PLAN-IAM-03]")
		contains(m, sprintf("が Resource \"*\" で %s を許可しています", [lower(a)]))

		msgs := messages_for(access_input(access_page_1, widened))
		fixture.has(access_page_message("07", 1), msgs)
		not fixture.has("[PLAN-INTEG-04]", msgs)
	}
}

# 宣言の env でない instance（正規の instance を含む）は、検証の role を持たないことだけを見る。
test_pass_absent_outside_its_env if {
	plan_policy := change("module.deployment_identity.module.github_oidc.aws_iam_role_policy.this[\"plan\"]", "aws_iam_role_policy", {"policy": json.marshal({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::tabp-*"}]})})
	every env in [null, "log-archive"] {
		count(p.deny) == 0 with input as fixture.plan([plan_policy]) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as env
	}
}

test_violation_present_outside_its_env if {
	every c in [[null, "正規の instance（管理アカウントの形）"], ["log-archive", "env log-archive の instance"]] {
		msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(decl) with data.plan.lib.instance_env as c[0]
		every a in [role.address, policy_address, boundary_address] {
			sprintf("[PLAN-INTEG-06] %s は env sandbox にだけ置く検証の role の構成物です。%sには置かないでください", [a, c[1]]) in msgs
		}
		not fixture.has("[PLAN-INTEG-01]", msgs)
	}
}

test_violation_declaration_missing if {
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl({"module": "module.deployment_identity."}) with data.plan.lib.instance_env as "sandbox"
	fixture.has(declaration_message, msgs)
}

test_violation_declaration_outside_module if {
	d := object.union(decl, {"integration_role": object.union(decl.integration_role, {"role": "module.other.aws_iam_role.this[\"integration\"]"})})
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox"
	fixture.has(declaration_message, msgs)
}

test_violation_declaration_extra_key if {
	d := object.union(decl, {"integration_role": object.union(decl.integration_role, {"extra": "x"})})
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox"
	fixture.has(declaration_message, msgs)
}

test_violation_declaration_env_malformed if {
	every env in ["Sandbox", "-sandbox", 1] {
		d := object.union(decl, {"integration_role": object.union(decl.integration_role, {"env": env})})
		msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox"
		fixture.has(declaration_message, msgs)
	}
}

test_violation_role_missing if {
	missing_message(role.address) in messages_for(fixture.plan([policy(valid), boundary([blanket_denial])]))
}

test_violation_policy_missing if {
	missing_message(policy_address) in messages_for(fixture.plan([role, boundary([blanket_denial])]))
}

test_violation_boundary_missing if {
	missing_message(boundary_address) in messages_for(fixture.plan([role, policy(valid)]))
}

test_violation_role_arn_unknown if {
	r := change(role.address, "aws_iam_role", {"name": "tabp-sandbox-ci-integration"})
	fixture.has(sprintf("[PLAN-INTEG-00] %s の arn が plan で決まっていません", [role.address]), messages_for(fixture.plan([r, policy(valid), boundary([blanket_denial])])))
}

test_violation_role_arn_malformed if {
	every arn in ["tabp-sandbox-ci-integration", "arn:aws:iam::1111:role/tabp-sandbox-ci-integration", "arn:aws:s3:::tabp-sandbox-ci-integration"] {
		r := change(role.address, "aws_iam_role", {"name": "tabp-sandbox-ci-integration", "arn": arn})
		fixture.has(sprintf("[PLAN-INTEG-00] %s の arn が IAM の role の ARN の形ではありません", [role.address]), messages_for(fixture.plan([r, policy(valid), boundary([blanket_denial])])))
	}
}

test_violation_role_name_unknown if {
	r := change(role.address, "aws_iam_role", {"arn": "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"})
	fixture.has(sprintf("[PLAN-INTEG-00] %s の name が plan で文字列に決まっていません", [role.address]), messages_for(fixture.plan([r, policy(valid), boundary([blanket_denial])])))
}

test_violation_role_name_not_string if {
	r := change(role.address, "aws_iam_role", {"name": 1, "arn": "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"})
	fixture.has(sprintf("[PLAN-INTEG-00] %s の name が plan で文字列に決まっていません", [role.address]), messages_for(fixture.plan([r, policy(valid), boundary([blanket_denial])])))
}

test_violation_policy_document_empty if {
	sprintf("[PLAN-INTEG-00] %s の文書が読めないか、文を持ちません", [policy_address]) in messages_for(fixture.plan([role, policy([]), boundary([blanket_denial])]))
}

test_violation_policy_document_unparsable if {
	broken := change(policy_address, "aws_iam_role_policy", {"name": "integration", "policy": "{\"Statement\": ["})
	sprintf("[PLAN-INTEG-00] %s の文書が読めないか、文を持ちません", [policy_address]) in messages_for(fixture.plan([role, broken, boundary([blanket_denial])]))
}

test_violation_s3_deny_missing if {
	only_resident_missing(messages_for(input_with(without(valid, "DenyResidentBuckets"))), "S3")
}

test_violation_s3_deny_conditioned if {
	x := object.union(s3_denial, {"Condition": {"Bool": {"aws:SecureTransport": "false"}}})
	only_resident_missing(messages_for(input_with(replaced(valid, "DenyResidentBuckets", x))), "S3")
}

test_violation_s3_deny_without_objects if {
	x := object.union(s3_denial, {"Resource": ["arn:aws:s3:::tabp-*"]})
	only_resident_missing(messages_for(input_with(replaced(valid, "DenyResidentBuckets", x))), "S3")
}

test_violation_iam_deny_limited_actions if {
	x := object.union(iam_denial, {"Action": "iam:*"})
	only_resident_missing(messages_for(input_with(replaced(valid, "DenyResidentIam", x))), "IAM")
}

test_violation_iam_deny_without_policies if {
	x := object.union(iam_denial, {"Resource": ["arn:aws:iam::111111111111:role/tabp-*"]})
	only_resident_missing(messages_for(input_with(replaced(valid, "DenyResidentIam", x))), "IAM")
}

test_violation_alias_deny_missing if {
	fixture.has("[PLAN-INTEG-02]", messages_for(input_with(without(valid, "DenyResidentAliasChange"))))
}

test_violation_alias_deny_without_update if {
	x := object.union(d2, {"Action": ["kms:CreateAlias", "kms:DeleteAlias"]})
	fixture.has("[PLAN-INTEG-02]", messages_for(input_with(replaced(valid, "DenyResidentAliasChange", x))))
}

test_violation_alias_deny_conditioned if {
	x := object.union(d2, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}})
	fixture.has("[PLAN-INTEG-02]", messages_for(input_with(replaced(valid, "DenyResidentAliasChange", x))))
}

test_violation_alias_deny_in_one_region if {
	x := object.union(d2, {"Resource": "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-*"})
	fixture.has("[PLAN-INTEG-02]", messages_for(input_with(replaced(valid, "DenyResidentAliasChange", x))))
}

test_violation_key_deny_missing if {
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(without(valid, "DenyResidentKeyChange"))))
}

test_violation_key_deny_without_untag if {
	x := object.union(d1, {"Action": ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource"]})
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(replaced(valid, "DenyResidentKeyChange", x))))
}

test_violation_key_deny_for_all_values if {
	x := object.union(d1, {"Condition": {"ForAllValues:StringLike": {"kms:ResourceAliases": "alias/tabp-*"}}})
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(replaced(valid, "DenyResidentKeyChange", x))))
}

test_violation_key_deny_other_alias if {
	x := object.union(d1, {"Condition": {"ForAnyValue:StringLike": {"kms:ResourceAliases": "alias/tabp-sandbox-tfstate"}}})
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(replaced(valid, "DenyResidentKeyChange", x))))
}

test_violation_key_deny_without_condition if {
	x := object.remove(d1, ["Condition"])
	fixture.has("[PLAN-INTEG-03]", messages_for(input_with(replaced(valid, "DenyResidentKeyChange", x))))
}

test_violation_allow_reaches_resident_bucket if {
	x := object.union(s3_allow, {"Resource": ["arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"]})
	fixture.has(resource_message("arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"), messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x))))
}

test_violation_allow_wildcard_reaches_resident_bucket if {
	x := object.union(s3_allow, {"Resource": ["arn:aws:s3:::*-sandbox-tfstate-*"]})
	fixture.has(resource_message("arn:aws:s3:::*-sandbox-tfstate-*"), messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x))))
}

test_violation_allow_reaches_resident_alias if {
	x := object.union(alias_allow, {"Resource": ["arn:aws:kms:*:111111111111:alias/*"]})
	fixture.has(resource_message("arn:aws:kms:*:111111111111:alias/*"), messages_for(input_with(replaced(valid, "ManageReplicaKeyAliases", x))))
}

test_violation_allow_reaches_resident_role if {
	x := object.union(create_role, {"Resource": "arn:aws:iam::111111111111:role/t*"})
	fixture.has(resource_message("arn:aws:iam::111111111111:role/t*"), messages_for(input_with(replaced(valid, "CreateReplicaRoles", x))))
}

test_violation_allow_not_arn if {
	x := object.union(s3_allow, {"Resource": "tabp-*"})
	fixture.has(resource_message("tabp-*"), messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x))))
}

test_violation_allow_not_resource if {
	x := {"Sid": "ManageReplicaBuckets", "Effect": "Allow", "Action": "s3:ListBucket", "NotResource": "arn:aws:s3:::tabp-*"}
	sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow が NotResource を使っています。届く範囲を Resource の pattern で読めません", [policy_address]) in messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x)))
}

test_violation_allow_not_action if {
	x := {"Sid": "ManageReplicaBuckets", "Effect": "Allow", "NotAction": "iam:*", "Resource": replica_buckets}
	sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow が NotAction を使っています。届く範囲を Resource の pattern で読めません", [policy_address]) in messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x)))
}

test_violation_allow_reaches_resident_policy if {
	x := {"Sid": "ManageReplicaPolicies", "Effect": "Allow", "Action": "iam:DeletePolicy", "Resource": "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-boundary"}
	fixture.has(resource_message("arn:aws:iam::111111111111:policy/tabp-sandbox-ci-boundary"), messages_for(input_with(array.concat(valid, [x]))))
}

# ? は * と違って1文字だけに当たるので、* を持たない pattern の側（may_start_with の2つめ）で読む。
test_violation_allow_question_mark_reaches_resident_bucket if {
	x := object.union(s3_allow, {"Resource": ["arn:aws:s3:::t?bp-sandbox-tfstate-111111111111-ap-northeast-1-an"]})
	fixture.has(resource_message("arn:aws:s3:::t?bp-sandbox-tfstate-111111111111-ap-northeast-1-an"), messages_for(input_with(replaced(valid, "ManageReplicaBuckets", x))))
}

test_violation_boundary_allows if {
	inp := fixture.plan([role, policy(valid), boundary([{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}])])
	fixture.has(boundary_message, messages_for(inp))
}

test_violation_boundary_allow_mixed_with_blanket_deny if {
	inp := fixture.plan([role, policy(valid), boundary([blanket_denial, {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}])])
	fixture.has(boundary_message, messages_for(inp))
}

test_violation_boundary_empty_statements if {
	fixture.has(boundary_message, messages_for(fixture.plan([role, policy(valid), boundary([])])))
}

test_violation_boundary_conditioned if {
	inp := fixture.plan([role, policy(valid), boundary([object.union(blanket_denial, {"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}})])])
	fixture.has(boundary_message, messages_for(inp))
}

test_violation_create_role_unbounded if {
	x := object.remove(create_role, ["Condition"])
	fixture.has(create_role_message, messages_for(input_with(replaced(valid, "CreateReplicaRoles", x))))
}

# boundary の ARN が plan で決まらなければ、iam:CreateRole の Allow を限る値を確かめられない。
test_violation_create_role_boundary_arn_unknown if {
	b := change(boundary_address, "aws_iam_policy", {"name": "tabp-sandbox-ci-integration-boundary", "policy": json.marshal({"Statement": [blanket_denial]})})
	fixture.has(create_role_message, messages_for(fixture.plan([role, policy(valid), b])))
}

test_violation_create_role_other_boundary if {
	x := object.union(create_role, {"Condition": {"StringEquals": {"iam:PermissionsBoundary": "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-boundary-ops-notification"}}})
	msgs := messages_for(input_with(replaced(valid, "CreateReplicaRoles", x)))
	fixture.has(create_role_message, msgs)
	fixture.has(sprintf("[PLAN-INTEG-07] %s: 検証の role の Allow の文（Sid CreateReplicaRoles）が", [policy_address]), msgs)
}

# --- 07・08 ---

listed_message(sid) := sprintf("[PLAN-INTEG-07] %s: 検証の role の Allow の文（Sid %s）が", [policy_address, sid])

missing_message_08 := sprintf("[PLAN-INTEG-08] %s: 検証の role の文書に、決定23 の文", [policy_address])

narrowed(s, key, values) := object.union(object.remove(s, [key]), {key: values})

# 一覧に無い文（Action を足す、Resource を広げる、条件を外す、一覧に無い service）は 07 で落ちる。同じ Sid の一覧の文は
# 文書から消えるので、08 でも落ちる。
test_violation_statement_outside_list if {
	every c in [
		["ManageReplicaRoles", narrowed(manage_roles, "Action", array.concat(manage_roles.Action, ["iam:PutRolePolicy"]))],
		["ManageReplicaRoles", narrowed(manage_roles, "Action", array.concat(manage_roles.Action, ["iam:PassRole"]))],
		["ManageReplicaObjects", narrowed(objects_allow, "Resource", array.concat(objects_allow.Resource, ["arn:aws:s3:::itsb*-sandbox-other-111111111111-ap-northeast-1-an/*"]))],
		["CreateReplicaBuckets", object.remove(create_buckets, ["Condition"])],
		["ManageReplicaKeyAliases", narrowed(alias_allow, "Resource", ["arn:aws:kms:us-east-1:111111111111:alias/itsb*-sandbox-tfstate", "arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfoutput", replica_key])],
		["ManageReplicaBuckets", narrowed(s3_allow, "Resource", ["arn:aws:s3:::itae*-sandbox-tfstate-111111111111-ap-northeast-1-an"])],
	] {
		msgs := messages_for(input_with(replaced(valid, c[0], c[1])))
		fixture.has(listed_message(c[0]), msgs)
		fixture.has(missing_message_08, msgs)
	}
}

test_violation_extra_statement if {
	every x in [
		{"Sid": "ListRepositories", "Effect": "Allow", "Action": "ecr:DescribeRepositories", "Resource": "arn:aws:ecr:ap-northeast-1:111111111111:repository/*"},
		{"Sid": "DescribeRegions", "Effect": "Allow", "Action": "ec2:DescribeRegions", "Resource": "*"},
		{"Sid": "ManageLogGroups", "Effect": "Allow", "Action": "logs:DeleteLogGroup", "Resource": "arn:aws:logs:ap-northeast-1:111111111111:log-group:itsb*"},
	] {
		msgs := messages_for(input_with(array.concat(valid, [x])))
		fixture.has(listed_message(x.Sid), msgs)
		not fixture.has(missing_message_08, msgs)
	}
}

test_violation_listed_statement_missing if {
	allow_sids := [s.Sid | some s in valid; s.Effect == "Allow"]
	count(allow_sids) == 13
	every sid in allow_sids {
		msgs := messages_for(input_with(without(valid, sid)))
		fixture.has(missing_message_08, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
	}
	every c in [
		["ManageReplicaObjects", narrowed(objects_allow, "Action", ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts"])],
		["CreateReplicaBuckets", narrowed(create_buckets, "Resource", array.slice(replica_buckets, 0, 2))],
		["ReadKeys", narrowed(read_keys, "Action", ["kms:DescribeKey", "kms:GetKeyPolicy"])],
	] {
		fixture.has(missing_message_08, messages_for(input_with(replaced(valid, c[0], c[1]))))
	}
}

test_pass_order_and_sid_ignored if {
	renamed := [object.union(s, {"Sid": sprintf("X%d", [i])}) | some i, s in valid]
	count(messages_for(input_with(array.reverse(renamed)))) == 0
	lowered := replaced(valid, "ReadKeys", narrowed(read_keys, "Action", ["kms:describekey", "KMS:ListResourceTags"]))
	count(messages_for(input_with(lowered))) == 0
}

test_violation_prefix_follows_declaration if {
	msgs := messages_with_decl(input_with(valid), with_usecases(object.union(decl.replica_usecases, {"state-backend": {"prefix": "itzz"}})))
	fixture.has(listed_message("ManageReplicaBuckets"), msgs)
	fixture.has(missing_message_08, msgs)
}

expected_message := sprintf("[PLAN-INTEG-00] %s: 検証の role の文の一覧を組めません", [policy_address])

# 一覧を組めない入力（region が決まらない、boundary の ARN が決まらない、宣言の usecase が一覧と違う）は、07・08 を黙って
# 飛ばさずに 00 で落ちる。
test_violation_expected_unknown if {
	no_region := fixture.plan([role, policy(valid), boundary([blanket_denial])])
	two_regions := fixture.plan([role, policy(valid), boundary([blanket_denial]), plan_policy_with(["arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab", "arn:aws:kms:us-east-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"])])
	no_boundary_arn := fixture.plan([role, policy(valid), change(boundary_address, "aws_iam_policy", {"name": "tabp-sandbox-ci-integration-boundary", "policy": json.marshal({"Statement": [blanket_denial]})}), plan_policy])
	boundary_arn_not_string := fixture.plan([role, policy(valid), change(boundary_address, "aws_iam_policy", {"name": "tabp-sandbox-ci-integration-boundary", "arn": 1, "policy": json.marshal({"Statement": [blanket_denial]})}), plan_policy])
	every inp in [no_region, two_regions, no_boundary_arn, boundary_arn_not_string] {
		msgs := messages_for(inp)
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
		not fixture.has("[PLAN-INTEG-08]", msgs)
	}
	every u in [null, {}, {"other": {"prefix": "itsb"}}, {"state-backend": {"prefix": "itsb"}, "other": {"prefix": "itzz"}}, {"state-backend": "itsb"}, {"state-backend": {}}, {"state-backend": {"prefix": 1}}, object.remove(decl.replica_usecases, ["account-baseline"])] {
		msgs := messages_with_decl(input_with(valid), with_usecases(u))
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
		not fixture.has("[PLAN-INTEG-08]", msgs)
	}
}

with_usecases(u) := object.union(object.remove(decl, ["replica_usecases"]), {"replica_usecases": u})

state_bucket := "arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"

state_key := "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"

to_region(x, r) := json.unmarshal(replace(json.marshal(x), "ap-northeast-1", r))

in_partition(x, partition) := json.unmarshal(replace(json.marshal(x), "arn:aws:", sprintf("arn:%s:", [partition])))

input_with_plan_policy(pp) := fixture.plan(array.concat([role, policy(valid), boundary([blanket_denial]), pp], pages_and_attachments))

test_pass_region_from_either_state_arn if {
	every resources in [[state_bucket], [state_key]] {
		count(messages_for(input_with_plan_policy(plan_policy_with(resources)))) == 0
	}
}

test_violation_region_unknown if {
	every resources in [
		# state の鍵と Bucket を名指さない。
		["arn:aws:kms:ap-northeast-1:111111111111:key/*", "arn:aws:s3:::other-sandbox-tfstate-111111111111-ap-northeast-1-an"],
		# state の鍵と Bucket の region が違う。
		[to_region(state_bucket, "us-east-1"), state_key],
		# 別のアカウントの鍵と Bucket は数えない。
		[replace(state_bucket, "111111111111", "222222222222"), replace(state_key, "111111111111", "222222222222")],
		# ほかの env の state の Bucket は数えない。
		[replace(state_bucket, "-sandbox-", "-log-archive-")],
	] {
		msgs := messages_for(input_with_plan_policy(plan_policy_with(resources)))
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
		not fixture.has("[PLAN-INTEG-08]", msgs)
	}
}

test_violation_region_unknown_without_plan_role_decl if {
	msgs := messages_with_decl(input_with(valid), object.remove(decl, ["plan_role"]))
	fixture.has(expected_message, msgs)
	not fixture.has("[PLAN-INTEG-07]", msgs)
}

test_pass_instance_in_other_region if {
	count(messages_for(fixture.plan(array.concat([role, policy(to_region(valid, "us-east-1")), boundary([blanket_denial]), to_region(plan_policy, "us-east-1")], array.concat([page(0, to_region(page_1, "us-east-1")), page(1, to_region(page_2, "us-east-1")), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns), ops_page(0, ops_in_east(ops_page_1)), ops_page(1, ops_in_east(ops_page_2)), ops_attachment(0), ops_attachment(1)], array.concat(array.concat(to_region(access_part, "us-east-1"), to_region(registry_part(page_3), "us-east-1")), to_region(st_changes, "us-east-1"))))))) == 0
}

# provider のリージョンが us-east-1 の instance の ops-notification の頁。2つの region の文の region が同じになり、一覧の条件は1つの値を持つ。
ops_in_east(x) := json.unmarshal(replace(json.marshal(to_region(x, "us-east-1")), `["us-east-1","us-east-1"]`, `["us-east-1"]`))

test_violation_ops_list_regions_not_deduplicated_in_east if {
	msgs := messages_for(fixture.plan(array.concat([role, policy(to_region(valid, "us-east-1")), boundary([blanket_denial]), to_region(plan_policy, "us-east-1")], array.concat([page(0, to_region(page_1, "us-east-1")), page(1, to_region(page_2, "us-east-1")), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns), ops_page(0, to_region(ops_page_1, "us-east-1")), ops_page(1, ops_in_east(ops_page_2)), ops_attachment(0), ops_attachment(1)], array.concat(to_region(access_part, "us-east-1"), to_region(registry_part(page_3), "us-east-1"))))))
	fixture.has("[PLAN-INTEG-07]", msgs)
}

# 文書の region が揃ってほかの region を指しても、state の region と違えば一覧の文と違う。
test_violation_policy_in_other_region_than_state if {
	msgs := messages_for(input_with(to_region(valid, "us-east-1")))
	fixture.has(listed_message("ManageReplicaBuckets"), msgs)
	fixture.has(missing_message_08, msgs)
}

# aws の partition の外の instance の ops-notification の頁は、us-east-1 の文と Resource を持たない（repository-wide/ADR-0208 決定5）。
ops_east_sids := {"ManageOpsReplicaEastKeys", "ReadOpsReplicaEastKeys"}

ops_without_east(statements) := [json.unmarshal(replace(json.marshal(ops_regional(st)), `["ap-northeast-1","us-east-1"]`, `["ap-northeast-1"]`)) |
	some st in statements
	not st.Sid in ops_east_sids
]

ops_regional(st) := object.union(st, {"Resource": [r | some r in st.Resource; not contains(r, ":us-east-1:")]}) if is_array(st.Resource)

ops_regional(st) := st if not is_array(st.Resource)

audit_pages_and_attachments := array.concat([page(0, page_1), page(1, page_2), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns)], array.concat(access_part, registry_part(page_3)))

outside_aws(first, partition) := in_partition(fixture.plan(array.concat(base(valid), array.concat(audit_pages_and_attachments, array.concat([ops_page(0, first), ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1)], st_changes)))), partition)

test_pass_other_partition if {
	every partition in ["aws-cn", "aws-us-gov"] {
		count(messages_for(outside_aws(ops_without_east(ops_page_1), partition))) == 0
	}
}

# aws の外の instance の頁が、us-east-1 の文か Resource を持てば、一覧の文と違う。
test_violation_ops_east_statements_outside_aws_partition if {
	every partition in ["aws-cn", "aws-us-gov"] {
		msgs := messages_for(outside_aws(ops_page_1, partition))
		fixture.has(ops_page_message("07", 0), msgs)
		fixture.has(ops_page_message("08", 0), msgs)
	}

	# us-east-1 の鍵の文を1つ残しただけでも落ちる。
	east_key := in_partition([st | some st in ops_page_1; st.Sid == "ReadOpsReplicaEastKeys"], "aws-us-gov")
	msgs := messages_for(in_partition(fixture.plan(array.concat(base(valid), array.concat(audit_pages_and_attachments, [ops_page(0, array.concat(ops_without_east(ops_page_1), east_key)), ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1)]))), "aws-us-gov"))
	fixture.has(ops_page_message("07", 0), msgs)
}

test_violation_ops_statement_inline_outside_aws_partition if {
	inp := in_partition(fixture.plan(array.concat(base(array.concat(valid, [ops_attach])), array.concat(audit_pages_and_attachments, [ops_page(0, ops_without_east(ops_page_1)), ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1)]))), "aws-us-gov")
	fixture.has(listed_message("AttachOpsReplicaChatPolicy"), messages_for(inp))
}

# aws の partition の instance は、us-east-1 の文と Resource を欠かせない。
test_violation_ops_east_statements_missing_in_aws_partition if {
	msgs := messages_for(ops_input(ops_without_east(ops_page_1), ops_page_2))
	fixture.has(ops_page_message("07", 0), msgs)
	fixture.has(ops_page_message("08", 0), msgs)
}

usecase_message(u) := sprintf("[PLAN-INTEG-00] %s: usecase %s の、決定23 の文の一覧がありません", [policy_address, u])

# usecase の表に足した usecase が文の一覧を持たなければ、08 が黙る代わりに 00 で落ちる。
test_violation_listed_usecase_without_statements if {
	d := with_usecases({"state-backend": {"prefix": "itsb"}, "other": {"prefix": "itzz"}})
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox" with p.listed_usecases as {"state-backend", "other"}
	fixture.has(usecase_message("other"), msgs)
	not fixture.has(usecase_message("state-backend"), msgs)
	not fixture.has(expected_message, msgs)
}

# 検証の role と掃除の role の usecase の表は、同じ集合を持つ。
test_pass_usecase_tables_agree if {
	p.listed_usecases == object.keys(data.plan.deployment_identity_cleanup_role.usecase_names)
}

# --- 頁（07・08・09・10） ---

page_message(n, i) := sprintf("[PLAN-INTEG-%s] %s: 検証の role の usecase audit-evidence の %d 枚目", [n, page_addresses[i], audit_page_number[i]])

audit_page_number := {0: 1, 1: 2, 5: 3}

page_decl_message := "[PLAN-INTEG-09] data.policy_plan.deployment_identity.replica_usecases の audit-evidence の integration_policies が"

with_pages(extra) := input_with_pages(extra)

# object.union は入れ子の object を混ぜるので、key ごと置き換える。
set(s, patch) := object.union(object.remove(s, object.keys(patch)), patch)

with_audit(c) := with_usecases(object.union(object.remove(decl.replica_usecases, ["audit-evidence"]), {"audit-evidence": c}))

attachments_ok := [attachment(0, integration_name), attachment(1, integration_name), attachment(4, integration_name), exclusive(integration_name, page_arns)]

test_violation_page_1_statement_missing if {
	count(page_1) == 13
	every sid in [s.Sid | some s in page_1] {
		fixture.has(page_message("08", 0), messages_for(with_pages(array.concat([page(0, without(page_1, sid)), page(1, page_2)], attachments_ok))))
	}
}

test_violation_page_2_statement_missing if {
	count(page_2) == 13
	every sid in [s.Sid | some s in page_2] {
		fixture.has(page_message("08", 1), messages_for(with_pages(array.concat([page(0, page_1), page(1, without(page_2, sid))], attachments_ok))))
	}
}

audit_pages := {0: page_1, 1: page_2, 5: audit_page_3}

test_violation_page_3_statement_missing if {
	count(audit_page_3) == 4
	every s in audit_page_3 {
		msgs := messages_for(with_pages(array.concat([page(0, page_1), page(1, page_2), page(5, without(audit_page_3, s.Sid))], attachments_ok)))
		only_missing(msgs, 5, s)
	}
}

# alarm の削除を資源の tag の対から外す、別の usecase の対にする、読み取りの文へ移す。読み取りの文の IfExists の対を外す、厳しくする、広げる。
test_violation_audit_alarm_change_without_resource_tags if {
	every c in [
		["ManageAuditReplicaAlarms", {"Condition": {}}],
		["ManageAuditReplicaAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ManageAuditReplicaAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ManageAuditReplicaAlarms", {"Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ManageAuditReplicaAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ManageAuditReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ReadAuditReplicaAlarms", {"Action": ["cloudwatch:DeleteAlarms", "cloudwatch:ListTagsForResource"]}],
		["ReadAuditReplicaAlarms", {"Condition": {}}],
		["ReadAuditReplicaAlarms", {"Condition": resource_tags}],
		["ReadAuditReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ReadAuditReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadAuditReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itae*"}}}],
		["ReadAuditReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadAuditReplicaAlarms", {"Condition": {"StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ReadAuditReplicaAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ReadAuditReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
	] {
		msgs := messages_for(with_pages(array.concat([page(0, page_1), page(1, page_2), page(5, replaced(audit_page_3, c[0], set(by_sid(audit_page_3, c[0]), c[1])))], attachments_ok)))
		fixture.has(page_message("07", 5), msgs)
		fixture.has(page_message("08", 5), msgs)
	}
}

# audit-evidence の頁の文は、宣言の接頭辞から組む。
audit_with_prefix(x, to) := json.unmarshal(replace(json.marshal(x), "itae", to))

audit_decl(to) := with_usecases(object.union(object.remove(decl.replica_usecases, ["audit-evidence"]), {"audit-evidence": {"prefix": to, "integration_policies": audit_page_addresses}}))

test_pass_audit_prefix_follows_declaration if {
	pages := [page(0, audit_with_prefix(page_1, "zzae")), page(1, audit_with_prefix(page_2, "zzae")), page(5, audit_with_prefix(audit_page_3, "zzae"))]
	count(messages_with_decl(with_pages(array.concat(pages, attachments_ok)), audit_decl("zzae"))) == 0
}

test_violation_audit_prefix_differs_from_declaration if {
	msgs := messages_with_decl(with_pages(array.concat([page(0, page_1), page(1, page_2), page(5, audit_page_3)], attachments_ok)), audit_decl("zzae"))
	fixture.has(page_message("07", 5), msgs)
	fixture.has(page_message("08", 5), msgs)
}

# 頁 i の 08 がちょうど1件で、欠けた文 s の Action を名指す。残った文まで欠けと報告する退行を落とす。
only_missing(msgs, i, s) if {
	missing := [m | some m in msgs; startswith(m, page_message("08", i))]
	count(missing) == 1
	every a in action_list(s.Action) {
		contains(missing[0], sprintf("%q", [lower(a)]))
	}
}

action_list(a) := [a] if is_string(a)

action_list(a) := a if is_array(a)

test_violation_alarm_statement_moved_to_page_2 if {
	create := [s | some s in audit_page_3; s.Sid == "CreateAuditReplicaAlarms"][0]
	msgs := messages_for(with_pages(array.concat([page(0, page_1), page(1, array.concat(page_2, [create])), page(5, without(audit_page_3, create.Sid))], attachments_ok)))
	fixture.has(page_message("07", 1), msgs)
	only_missing(msgs, 5, create)
}

# 2枚目の文書の欠け・空・壊れた JSON も、09 で落ちる（文書の負例の本体は最後の頁を試す）。
test_violation_audit_page_2_document_degenerate if {
	missing := messages_for(fixture.plan(array.concat(base(valid), array.concat([d | some k, d in reference_pages; k != 1], all_attachments))))
	fixture.has(sprintf("[PLAN-INTEG-09] env sandbox の instance に、宣言の頁 %s がありません", [page_addresses[1]]), missing)
	every x in [page(1, []), change(page_addresses[1], "aws_iam_policy", {"name": page_names[1], "arn": page_arns[1], "policy": "{"})] {
		fixture.has(sprintf("[PLAN-INTEG-09] %s の文書が読めないか、文を持ちません", [page_addresses[1]]), messages_for(plan_with_page(1, x)))
	}
}

# 頁 i の文 sid の欄を patch で置き換えると、頁 i に 07 と 08 の違反が出る。
page_statement_differs(i, sid, patch) if {
	changed := [x | some s in audit_pages[i]; x := set(s, [{}, patch][to_number(s.Sid == sid)])]
	ps := [page(k, [d, changed][to_number(k == i)]) | some k, d in audit_pages]
	msgs := messages_for(with_pages(array.concat(ps, attachments_ok)))
	fixture.has(page_message("07", i), msgs)
	fixture.has(page_message("08", i), msgs)
}

test_violation_page_1_statement_differs if {
	every c in [
		["PassAuditReplicaReplicationRole", {"Resource": audit_roles}],
		["PassAuditReplicaReplicationRole", {"Condition": {"StringEquals": {"iam:PassedToService": "batchoperations.s3.amazonaws.com"}}}],
		["WriteAuditReplicaRoles", {"Action": ["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy", "iam:PutRolePermissionsBoundary"]}],
		["GovernAuditReplicaVaultObjects", {"Resource": [concat("", [vault, "/*"]), concat("", [landing, "/*"])]}],
		["ManageAuditReplicaObjects", {"Condition": {}}],
		["ConfigureAuditReplicaVault", {"Resource": [vault, landing]}],
		["ManageAuditReplicaBuckets", {"Condition": {}}],
		["AllowAuditReplicaLogDelivery", {"Condition": owned}],
		["ManageAuditReplicaTrail", {"Resource": "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/*"}],
	] {
		page_statement_differs(0, c[0], c[1])
	}
}

test_violation_page_2_statement_differs if {
	every c in [
		["LogsPutResourcePolicy", {"Condition": {}}],
		["LogsPutResourcePolicy", {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}],
		["LogsDescribeDeliverySources", {"Condition": {}}],
		["LogsDescribeDeliveryDestinations", {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}],
		["ManageAuditReplicaDeliveryEnds", {"Action": ["logs:DeleteDeliveryDestination", "logs:DeleteDeliverySource", "logs:GetDeliveryDestination", "logs:GetDeliverySource", "logs:ListTagsForResource"]}],
		["ManageAuditReplicaDeliveries", {"Condition": {}}],
		["ManageAuditReplicaDeliveries", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "it*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["CreateAuditReplicaDeliveries", {"Condition": {"StringLike": {"aws:RequestTag/tabp:run": "itae*"}}}],
		["TagAuditReplicaDeliveries", {"Condition": {}}],
		["TagAuditReplicaDeliveries", {"Condition": request_tags}],
		["TagAuditReplicaDeliveries", {"Condition": object.union(delivery_tag_condition, {"StringLike": {"aws:RequestTag/tabp:run": "it*"}})}],
		["TagAuditReplicaDeliveries", {"Condition": object.remove(delivery_tag_condition, ["StringEquals"])}],
		["TagAuditReplicaDeliveries", {"Condition": object.union(delivery_tag_condition, {"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase", "Name"]}})}],
		["TagAuditReplicaDeliveries", {"Resource": deliveries}],
		["TagAuditReplicaDeliveries", {"Resource": "*"}],
		["TagAuditReplicaDeliveries", {"Resource": "arn:aws:logs:*:111111111111:delivery:*"}],
		["TagAuditReplicaDeliveries", {"Condition": object.union(request_tags, {"ForAnyValue:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}})}],
		["PutAuditReplicaDeliverySources", {"Condition": {"ForAllValues:ArnLike": {"logs:LogGeneratingResourceArns": [vault, landing]}}}],
	] {
		page_statement_differs(1, c[0], c[1])
	}
}

test_violation_page_3_statement_differs if {
	every c in [
		["CloudwatchDescribeAlarms", {"Resource": "*"}],
		["CloudwatchDescribeAlarms", {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}],
		["ManageAuditReplicaAlarms", {"Action": ["cloudwatch:DeleteAlarms", "cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"]}],
		["ManageAuditReplicaAlarms", {"Action": ["cloudwatch:DeleteAlarms", "cloudwatch:ListTagsForResource", "cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"]}],
		["CreateAuditReplicaAlarms", {"Condition": {}}],
		["CreateAuditReplicaAlarms", {"Condition": delivery_tag_condition}],
		["CreateAuditReplicaAlarms", {"Condition": object.union(request_tags, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": audit_topic}})}],
		["CreateAuditReplicaAlarms", {"Condition": object.union(delivery_tag_condition, {"StringLike": {"aws:RequestTag/tabp:run": "it*"}, "ForAllValues:StringLike": {"cloudwatch:AlarmActions": audit_topic}})}],
		["CreateAuditReplicaAlarms", {"Condition": object.union(delivery_tag_condition, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": "arn:aws:sns:ap-northeast-1:111111111111:tabp-sandbox-ops-notification"}})}],
		["CreateAuditReplicaAlarms", {"Condition": object.union(delivery_tag_condition, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": "arn:aws:sns:*:111111111111:*"}})}],
		["CreateAuditReplicaAlarms", {"Condition": object.union(delivery_tag_condition, {"ForAnyValue:StringLike": {"cloudwatch:AlarmActions": audit_topic}})}],
		["CreateAuditReplicaAlarms", {"Resource": "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-*"}],
		["CreateAuditReplicaAlarms", {"Action": ["cloudwatch:DeleteAlarms", "cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"]}],
		["ManageAuditReplicaAlarms", {"Resource": "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-*"}],
		["CreateAuditReplicaAlarms", {"Condition": object.remove(audit_alarm_request, ["StringLike"])}],
		["CreateAuditReplicaAlarms", {"Condition": object.remove(audit_alarm_request, ["StringEquals"])}],
		["CreateAuditReplicaAlarms", {"Condition": object.union(audit_alarm_request, {"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase", "Name"]}})}],
		["CreateAuditReplicaAlarms", {"Condition": object.union(object.remove(audit_alarm_request, ["ForAllValues:StringEquals"]), {"ForAnyValue:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}})}],
	] {
		page_statement_differs(5, c[0], c[1])
	}
}

test_violation_statement_moved_between_documents if {
	swapped := messages_for(with_pages(array.concat([page(0, page_2), page(1, page_1)], attachments_ok)))
	fixture.has(page_message("07", 0), swapped)
	fixture.has(page_message("08", 1), swapped)

	moved := page_1[10]
	to_inline := messages_for(fixture.plan(array.concat(base(array.concat(valid, [moved])), array.concat([page(0, without(page_1, moved.Sid)), page(1, page_2)], array.concat(attachments_ok, array.concat(access_part, [page(4, page_3)]))))))
	fixture.has(listed_message(moved.Sid), to_inline)
	fixture.has(page_message("08", 0), to_inline)

	to_page := messages_for(fixture.plan(array.concat(base(without(valid, "IamListRoles")), array.concat([page(0, array.concat(page_1, [list_roles])), page(1, page_2)], array.concat(attachments_ok, array.concat(access_part, [page(4, page_3)]))))))
	fixture.has(missing_message_08, to_page)
	fixture.has(page_message("07", 0), to_page)
}

# 頁を持つ usecase と、その頁の位置（page_addresses の何番目から2枚か）。
managed_usecases := [{"usecase": "audit-evidence", "prefix": "itae", "first": 0, "last": 5, "addresses": audit_page_addresses}, {"usecase": "private-aws-access", "prefix": "itpa", "first": 2, "last": 3, "addresses": access_page_addresses}]

with_usecase_decl(u, c) := with_usecases(object.union(object.remove(decl.replica_usecases, [u]), {u: c}))

reference_pages := [page(0, page_1), page(1, page_2), page(2, access_page_1), page(3, access_page_2), page(4, page_3), page(5, audit_page_3)]

reference_statements := [page_1, page_2, access_page_1, access_page_2, page_3, audit_page_3]

# i 番目の頁を x に差し替えた、頁と付与の入力。
plan_with_page(i, x) := fixture.plan(array.concat(base(valid), array.concat([y | some j, d in reference_pages; y := [d, x][to_number(j == i)]], all_attachments)))

# 頁の宣言が壊れても、頁の文を何も見ずに通らず、usecase を名指して 09 で落ちる。
test_violation_pages_declaration_degenerate if {
	every m in managed_usecases {
		a := m.addresses
		extra := sprintf("%saws_iam_policy.replica[\"integration-%s-%d\"]", [prefix, m.usecase, count(a) + 1])
		every c in [
			{"prefix": m.prefix},
			{"prefix": m.prefix, "integration_policies": []},
			{"prefix": m.prefix, "integration_policies": [a[0]]},
			{"prefix": m.prefix, "integration_policies": [a[0], a[0]]},
			{"prefix": m.prefix, "integration_policies": [a[0], "module.other.aws_iam_policy.replica[\"x\"]"]},
			{"prefix": m.prefix, "integration_policies": a[0]},
			{"prefix": m.prefix, "integration_policies": array.concat(a, [extra])},
			{"prefix": m.prefix, "integration_policies": array.slice(a, 0, count(a) - 1)},
		] {
			msgs := messages_with_decl(input_with(valid), with_usecase_decl(m.usecase, c))
			fixture.has(sprintf("[PLAN-INTEG-09] data.policy_plan.deployment_identity.replica_usecases の %s の integration_policies が", [m.usecase]), msgs)
			every other in [o | some o in managed_usecases; o.usecase != m.usecase] {
				not fixture.has(sprintf("[PLAN-INTEG-09] data.policy_plan.deployment_identity.replica_usecases の %s の", [other.usecase]), msgs)
			}
		}
	}
	msgs := messages_with_decl(input_with(valid), with_usecases(object.union(decl.replica_usecases, {"state-backend": {"prefix": "itsb", "integration_policies": [page_addresses[0]]}})))
	fixture.has("[PLAN-INTEG-09] data.policy_plan.deployment_identity.replica_usecases の state-backend は", msgs)
}

# account-baseline の複製（Config）の文は専用の role に在る（決定25）。検証の role に頁を宣言させず、文も持たせない。
test_violation_dedicated_usecase_in_integration_role if {
	paged := messages_with_decl(input_with(valid), with_usecases(object.union(object.remove(decl.replica_usecases, ["account-baseline"]), {"account-baseline": {"prefix": "itab", "integration_policies": [page_addresses[0]]}})))
	fixture.has("[PLAN-INTEG-09] data.policy_plan.deployment_identity.replica_usecases の account-baseline は", paged)

	every x in [
		{"Sid": "Extra", "Effect": "Allow", "Action": "config:PutDeliveryChannel", "Resource": "*"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "s3:CreateBucket", "Resource": "arn:aws:s3:::itab*-sandbox-config-111111111111-ap-northeast-1-an"},
		{"Sid": "Extra", "Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::111111111111:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig", "Condition": {"StringEquals": {"iam:PassedToService": "config.amazonaws.com"}}},
	] {
		fixture.has(sprintf("[PLAN-INTEG-07] %s: 検証の role の Allow の文（Sid Extra）が、決定23 の文の一覧にありません", [policy_address]), messages_for(input_with(array.concat(valid, [x]))))
	}
}

# 頁の文書の欠落・空・壊れた JSON・Deny・name と arn の不一致は、頁の address を名指して 09 で落ちる。
test_violation_page_document_degenerate if {
	every m in managed_usecases {
		i := m.first
		j := m.last
		missing := messages_for(fixture.plan(array.concat(base(valid), array.concat([d | some k, d in reference_pages; k != j], all_attachments))))
		fixture.has(sprintf("[PLAN-INTEG-09] env sandbox の instance に、宣言の頁 %s がありません", [page_addresses[j]]), missing)

		empty := messages_for(plan_with_page(j, page(j, [])))
		fixture.has(sprintf("[PLAN-INTEG-09] %s の文書が読めないか、文を持ちません", [page_addresses[j]]), empty)

		unreadable := messages_for(plan_with_page(j, change(page_addresses[j], "aws_iam_policy", {"name": page_names[j], "arn": page_arns[j], "policy": "{"})))
		fixture.has(sprintf("[PLAN-INTEG-09] %s の文書が読めないか、文を持ちません", [page_addresses[j]]), unreadable)

		with_deny := messages_for(plan_with_page(i, page(i, array.concat(reference_statements[i], [logs_denial]))))
		fixture.has(sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文", [page_addresses[i]]), with_deny)

		document := json.marshal({"Statement": reference_statements[i]})
		every after in [
			{"name": "tabp-sandbox-ci-integration-other", "arn": page_arns[i], "policy": document},
			{"name": page_names[i], "arn": page_arns[j], "policy": document},
			{"name": page_names[i], "policy": document},
		] {
			msgs := messages_for(plan_with_page(i, change(page_addresses[i], "aws_iam_policy", after)))
			fixture.has(sprintf("[PLAN-INTEG-09] %s の name か arn が", [page_addresses[i]]), msgs)
		}
	}
}

cleanup_name := "tabp-sandbox-ci-cleanup"

other_arn := "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-apply-identity-manage"

both_pages := [page(0, page_1), page(1, page_2)]

attach_missing_message(i) := sprintf("[PLAN-INTEG-10] 頁 %s（%s）を検証の role（%s）に付ける aws_iam_role_policy_attachment が、ちょうど1つではありません", [page_addresses[i], page_arns[i], integration_name])

attach_messages(extra) := messages_for(with_pages(array.concat(both_pages, extra)))

extra_attachment(name, after) := change(sprintf("%saws_iam_role_policy_attachment.%s", [prefix, name]), "aws_iam_role_policy_attachment", after)

# 頁の付与が欠ける・重なる。
test_violation_page_attachment_count if {
	fixture.has(attach_missing_message(1), attach_messages([attachment(0, integration_name), exclusive(integration_name, page_arns)]))
	none := attach_messages([exclusive(integration_name, page_arns)])
	fixture.has(attach_missing_message(0), none)
	fixture.has(attach_missing_message(1), none)
	dup := attach_messages(array.concat(attachments_ok, [extra_attachment("dup", {"role": integration_name, "policy_arn": page_arns[1]})]))
	fixture.has(attach_missing_message(1), dup)
	not fixture.has(attach_missing_message(0), dup)
}

# 検証の role に、頁のほかの policy か、plan で決まらない policy を付ける。正しい付与は残すので、付与の欠けでは落ちない。
test_violation_other_policy_attached_to_integration_role if {
	every after in [
		{"role": integration_name, "policy_arn": other_arn},
		{"role": integration_name, "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"},
		{"role": integration_name},
	] {
		msgs := attach_messages(array.concat(attachments_ok, [extra_attachment("x", after)]))
		fixture.has(sprintf("[PLAN-INTEG-10] %saws_iam_role_policy_attachment.x が、宣言の頁のほかの policy", [prefix]), msgs)
		not fixture.has("[PLAN-INTEG-10] 頁 ", msgs)
		not fixture.has("[PLAN-INTEG-10] 検証の role（", msgs)
	}
}

# 頁を、ほかの role か、plan で決まらない role に付ける。正しい付与は残す。
test_violation_page_attached_to_other_role if {
	every after in [
		{"role": cleanup_name, "policy_arn": page_arns[0]},
		{"role": "tabp-sandbox-ci-apply", "policy_arn": page_arns[1]},
		{"policy_arn": page_arns[0]},
	] {
		msgs := attach_messages(array.concat(attachments_ok, [extra_attachment("x", after)]))
		fixture.has(sprintf("[PLAN-INTEG-10] %saws_iam_role_policy_attachment.x が、検証の role の頁（", [prefix]), msgs)
		not fixture.has(sprintf("[PLAN-INTEG-10] %saws_iam_role_policy_attachment.x が、宣言の頁のほかの policy", [prefix]), msgs)
		not fixture.has("[PLAN-INTEG-10] 検証の role（", msgs)
	}
}

# role の名前は大文字と小文字を区別しない。大文字で綴った名前でも、検証の role への付与と読む。
test_violation_integration_role_name_in_other_case if {
	upper_name := upper(integration_name)
	other_policy := attach_messages(array.concat(attachments_ok, [extra_attachment("x", {"role": upper_name, "policy_arn": other_arn})]))
	fixture.has(sprintf("[PLAN-INTEG-10] %saws_iam_role_policy_attachment.x が、宣言の頁のほかの policy", [prefix]), other_policy)

	second := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.second"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": upper_name, "policy_arns": [other_arn]})
	fixture.has(exclusive_message, attach_messages(array.concat(attachments_ok, [second])))
}

# aws_iam_policy_attachment の roles で検証の role に付けるものは、頁でない policy でも受けない。
test_violation_policy_attachment_roles_name_integration_role if {
	every roles in [[integration_name], ["tabp-sandbox-ci-apply", upper(integration_name)], integration_name] {
		x := change(concat("", [prefix, "aws_iam_policy_attachment.x"]), "aws_iam_policy_attachment", {"name": "x", "roles": roles, "policy_arn": other_arn})
		msgs := attach_messages(array.concat(attachments_ok, [x]))
		fixture.has(sprintf("[PLAN-INTEG-10] %saws_iam_policy_attachment.x が、roles で検証の role（", [prefix]), msgs)
		count([m | some m in msgs; startswith(m, "[PLAN-INTEG-10]")]) == 1
	}
	y := change(concat("", [prefix, "aws_iam_policy_attachment.y"]), "aws_iam_policy_attachment", {"name": "y", "roles": ["tabp-sandbox-ci-apply"], "policy_arn": other_arn})
	not fixture.has("[PLAN-INTEG-10]", attach_messages(array.concat(attachments_ok, [y])))
}

exclusive_message := sprintf("[PLAN-INTEG-10] 検証の role（%s）の aws_iam_role_policy_attachments_exclusive が1つではないか", [integration_name])

# 排他の付与が無い・2つ在る・集合が欠ける・余る・空・plan で決まらない。
test_violation_integration_exclusive_differs if {
	two := [attachment(0, integration_name), attachment(1, integration_name), attachment(4, integration_name)]
	exclusive_address := sprintf("%saws_iam_role_policy_attachments_exclusive.this[\"%s\"]", [prefix, integration_name])
	every extra in [
		[],
		[exclusive(integration_name, page_arns), change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.second"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": integration_name, "policy_arns": page_arns})],
		[exclusive(integration_name, [page_arns[0]])],
		[exclusive(integration_name, array.concat(page_arns, [other_arn]))],
		[exclusive(integration_name, [])],
		[change(exclusive_address, "aws_iam_role_policy_attachments_exclusive", {"role_name": integration_name})],
		[change(exclusive_address, "aws_iam_role_policy_attachments_exclusive", {"policy_arns": page_arns})],
	] {
		msgs := attach_messages(array.concat(two, extra))
		fixture.has(exclusive_message, msgs)
		not fixture.has("[PLAN-INTEG-10] 頁 ", msgs)
	}
}

# 頁が、ほかの role か、名前の決まらない role の排他の付与の集合に入る。
test_violation_page_in_other_exclusive if {
	every after in [
		{"role_name": cleanup_name, "policy_arns": [page_arns[0]]},
		{"role_name": "tabp-sandbox-ci-apply", "policy_arns": [other_arn, page_arns[1]]},
		{"policy_arns": [page_arns[0]]},
	] {
		x := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.x"]), "aws_iam_role_policy_attachments_exclusive", after)
		msgs := attach_messages(array.concat(attachments_ok, [x]))
		fixture.has(sprintf("[PLAN-INTEG-10] %saws_iam_role_policy_attachments_exclusive.x が、検証の role の頁（", [prefix]), msgs)
		not fixture.has(exclusive_message, msgs)
	}
}

# role のほかの主体へ配る3つの型。policy_arn が plan で決まらないものも受けない。
test_violation_page_distributed_by_other_attachment_type if {
	every c in [
		["aws_iam_policy_attachment", {"name": "x", "roles": [cleanup_name], "policy_arn": page_arns[0]}],
		["aws_iam_user_policy_attachment", {"user": "x", "policy_arn": page_arns[1]}],
		["aws_iam_group_policy_attachment", {"group": "x", "policy_arn": page_arns[0]}],
		["aws_iam_policy_attachment", {"name": "x", "roles": [cleanup_name]}],
		["aws_iam_user_policy_attachment", {"user": "x"}],
		["aws_iam_group_policy_attachment", {"group": "x"}],
	] {
		address := sprintf("%s%s.x", [prefix, c[0]])
		msgs := attach_messages(array.concat(attachments_ok, [change(address, c[0], c[1])]))
		fixture.has(sprintf("[PLAN-INTEG-10] %s が、検証の role の頁（", [address]), msgs)
		count([m | some m in msgs; startswith(m, "[PLAN-INTEG-10]")]) == 1
	}
}

# module の外の付与でも、頁の ARN を名指すものは受けない。
test_violation_page_distributed_outside_module if {
	address := "module.other.aws_iam_user_policy_attachment.x"
	msgs := attach_messages(array.concat(attachments_ok, [change(address, "aws_iam_user_policy_attachment", {"user": "x", "policy_arn": page_arns[0]})]))
	fixture.has(sprintf("[PLAN-INTEG-10] %s が、検証の role の頁（", [address]), msgs)
}

# 頁を配らない付与（ほかの policy を user に付ける）と、module の外の、policy_arn の決まらない付与は、10 を出さない。
test_pass_unrelated_attachments if {
	every c in [
		change(concat("", [prefix, "aws_iam_user_policy_attachment.x"]), "aws_iam_user_policy_attachment", {"user": "x", "policy_arn": other_arn}),
		change("module.other.aws_iam_group_policy_attachment.x", "aws_iam_group_policy_attachment", {"group": "x"}),
		extra_attachment("y", {"role": "tabp-sandbox-ci-apply", "policy_arn": other_arn}),
	] {
		not fixture.has("[PLAN-INTEG-10]", attach_messages(array.concat(attachments_ok, [c])))
	}
}

# Effect を持たない文も、Allow でない文として落とす。
test_violation_page_statement_without_effect if {
	x := {"Sid": "NoEffect", "Action": "*", "Resource": "*"}
	msgs := messages_for(with_pages(array.concat([page(0, array.concat(page_1, [x])), page(1, page_2)], attachments_ok)))
	fixture.has(sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文（Sid NoEffect）", [page_addresses[0]]), msgs)
}

# 頁の数の表（managed_pages）に在って文の一覧（page_expected）を持たない頁は、08 が欠けを見ない。00 で落ちる。
test_violation_declared_page_without_expected_statements if {
	fourth := concat("", [prefix, "aws_iam_policy.replica[\"integration-audit-evidence-4\"]"])
	d := with_audit({"prefix": "itae", "integration_policies": array.concat(audit_page_addresses, [fourth])})
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox" with p.managed_pages as {"audit-evidence": 4, "image-registry": 1, "private-aws-access": 2}
	fixture.has(usecase_message("audit-evidence"), msgs)
	not fixture.has(usecase_message("state-backend"), msgs)
	not fixture.has(usecase_message("audit-evidence"), messages_for(input_with(valid)))
}

test_violation_page_allow_reaches_resident if {
	every r in [
		"arn:aws:logs:ap-northeast-1:111111111111:log-group:tabp-sandbox-audit-access-log",
		"arn:aws:logs:ap-northeast-1:111111111111:log-group:*",
		"arn:aws:logs:ap-northeast-1:111111111111:delivery-source:t*",
		"arn:aws:logs:ap-northeast-1:111111111111:delivery-destination:tabp-*",
		"arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:*",
		"arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-organization",
		"arn:aws:s3:::tabp-sandbox-audit-111111111111-ap-northeast-1-an",
	] {
		x := {"Sid": "Reach", "Effect": "Allow", "Action": "logs:ListTagsForResource", "Resource": r}
		msgs := messages_for(with_pages(array.concat([page(0, page_1), page(1, array.concat(page_2, [x]))], attachments_ok)))
		fixture.has(sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が", [policy_address, r]), msgs)
	}
	unbounded := [x | some s in page_1; x := set(s, [{}, {"Condition": {}}][to_number(s.Sid == "WriteAuditReplicaRoles")])]
	fixture.has(create_role_message, messages_for(with_pages(array.concat([page(0, unbounded), page(1, page_2)], attachments_ok))))
}

# alarm の列挙の文は、Action がその1つだけで、Resource が provider のリージョンの alarm:* だけのときに限って通る。
test_violation_alarm_listing_widened if {
	listing := "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:*"
	every c in [
		[{"Action": ["cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"]}, listing],
		[{"Action": "cloudwatch:*"}, listing],
		[{"Action": ["cloudwatch:DescribeAlarms", "cloudwatch:DescribeAlarms"]}, listing],
		[{"Action": "cloudwatch:DeleteAlarms"}, listing],
		[{"Resource": [listing, "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:tabp-*"]}, listing],
		[{"Resource": "arn:aws:cloudwatch:*:111111111111:alarm:*"}, "arn:aws:cloudwatch:*:111111111111:alarm:*"],
		[{"Resource": "arn:aws:cloudwatch:us-east-1:111111111111:alarm:*"}, "arn:aws:cloudwatch:us-east-1:111111111111:alarm:*"],
		[{"Resource": "arn:aws:cloudwatch:ap-northeast-1:111111111111:*"}, "arn:aws:cloudwatch:ap-northeast-1:111111111111:*"],
		[{"Resource": "arn:aws:cloudwatch:ap-northeast-1:222222222222:alarm:*"}, "arn:aws:cloudwatch:ap-northeast-1:222222222222:alarm:*"],
		[{"Resource": "arn:aws-cn:cloudwatch:ap-northeast-1:111111111111:alarm:*"}, "arn:aws-cn:cloudwatch:ap-northeast-1:111111111111:alarm:*"],
		[{"Resource": [listing, listing]}, listing],
	] {
		changed := [x | some s in audit_page_3; x := set(s, [{}, c[0]][to_number(s.Sid == "CloudwatchDescribeAlarms")])]
		msgs := messages_for(with_pages(array.concat([page(0, page_1), page(1, page_2), page(5, changed)], attachments_ok)))
		fixture.has(sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が", [policy_address, c[1]]), msgs)
	}
}

# delivery:* と region の鍵（key/*）は、常駐の名前で始まる形に当たらない（tag の条件と D1 が守る）。
test_pass_unnamed_resources_do_not_reach_resident if {
	not fixture.has("[PLAN-INTEG-04]", messages_for(input_with(valid)))
}

# 頁に置いた Deny は数えない。
test_violation_new_resident_denials if {
	every c in [["DenyResidentLogs", "Logs"], ["DenyResidentAlarms", "alarm"], ["DenyResidentTrails", "trail"]] {
		msg := sprintf("[PLAN-INTEG-01] %s: 検証の role が、常駐の %s の名前", [policy_address, c[1]])
		fixture.has(msg, messages_for(input_with(without(valid, c[0]))))
	}
	every x in [
		object.union(logs_denial, {"Resource": ["arn:aws:logs:*:111111111111:log-group:tabp-*", "arn:aws:logs:*:111111111111:delivery-source:tabp-*"]}),
		object.union(logs_denial, {"Resource": ["arn:aws:logs:ap-northeast-1:111111111111:log-group:tabp-*", "arn:aws:logs:ap-northeast-1:111111111111:delivery-source:tabp-*", "arn:aws:logs:ap-northeast-1:111111111111:delivery-destination:tabp-*"]}),
		object.union(logs_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}),
		object.union(logs_denial, {"Action": "logs:Delete*"}),
	] {
		msg := sprintf("[PLAN-INTEG-01] %s: 検証の role が、常駐の Logs の名前", [policy_address])
		fixture.has(msg, messages_for(input_with(replaced(valid, "DenyResidentLogs", x))))
	}
	in_page := fixture.plan(array.concat(base(without(valid, "DenyResidentTrails")), array.concat([page(0, array.concat(page_1, [trail_denial])), page(1, page_2)], array.concat(attachments_ok, array.concat(access_part, [page(4, page_3)])))))
	fixture.has(sprintf("[PLAN-INTEG-01] %s: 検証の role が、常駐の trail の名前", [policy_address]), messages_for(in_page))
}

# tag の key の宣言が無ければ、delivery の文の条件を組めない。07・08 を黙って飛ばさずに 00 で落ちる。
test_violation_replica_tags_unknown if {
	every d in [object.remove(decl, ["replica_tags"]), object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": {"run": "tabp:run"}})] {
		msgs := messages_with_decl(input_with(valid), d)
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
	}
}

test_violation_delivery_tag_key_follows_declaration if {
	d := object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": {"run": "other:run", "usecase": "other:usecase"}})
	msgs := messages_with_decl(input_with(valid), d)
	fixture.has(page_message("07", 1), msgs)
	fixture.has(page_message("08", 1), msgs)
}

# usecase の集合が一覧と同じでも、接頭辞が文字列でなければ文の一覧を組めない。頁の 07・08 を黙って飛ばさずに 00 で落ちる。
test_violation_prefix_not_string_with_all_usecases if {
	every u in [
		object.union(object.remove(decl.replica_usecases, ["audit-evidence"]), {"audit-evidence": {"integration_policies": audit_page_addresses}}),
		object.union(object.remove(decl.replica_usecases, ["audit-evidence"]), {"audit-evidence": {"prefix": 1, "integration_policies": audit_page_addresses}}),
		object.union(object.remove(decl.replica_usecases, ["state-backend"]), {"state-backend": {"prefix": 1}}),
	] {
		msgs := messages_with_decl(input_with(valid), with_usecases(u))
		fixture.has(expected_message, msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
		not fixture.has("[PLAN-INTEG-08]", msgs)
	}
}

# ほかの role の排他の付与が頁を含まなければ、10 を出さない。
test_pass_other_role_exclusive_without_pages if {
	x := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.this[\"apply\"]"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": "tabp-sandbox-ci-apply", "policy_arns": [other_arn]})
	not fixture.has("[PLAN-INTEG-10]", attach_messages(array.concat(attachments_ok, [x])))
}

# 頁の policy の属性が plan で決まらない（after に無い）と、文を読めない。09 で落ちる。
test_violation_page_policy_unknown if {
	unknown := change(page_addresses[1], "aws_iam_policy", {"name": page_names[1], "arn": page_arns[1]})
	msgs := messages_for(with_pages(array.concat([page(0, page_1), unknown], attachments_ok)))
	fixture.has(sprintf("[PLAN-INTEG-09] %s の文書が読めないか、文を持ちません", [page_addresses[1]]), msgs)
}

# --- image-registry の複製（決定23 の image-registry の項） ---

test_violation_ecr_deny_missing if {
	only_resident_missing(messages_for(input_with(without(valid, "DenyResidentRepositories"))), "ECR")
}

test_violation_ecr_deny_shape if {
	every x in [
		object.union(ecr_denial, {"NotAction": ["ecr:DescribeRepositories", "ecr:ListTagsForResource"]}),
		object.union(ecr_denial, {"NotAction": ["ecr:DescribeRepositories", "ecr:DeleteRepository"]}),
		object.union(ecr_denial, {"NotAction": ["ecr:DescribeRepositories", null]}),
		object.union(ecr_denial, {"NotAction": ["ecr:DescribeRepositories", "ecr:DescribeRepositories"]}),
		object.union(ecr_denial, {"NotAction": "ecr:Describe*"}),
		object.union(ecr_denial, {"NotResource": "arn:aws:ecr:*:111111111111:repository/itir*"}),
		object.union(ecr_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}),
		object.union(ecr_denial, {"Resource": "arn:aws:ecr:ap-northeast-1:111111111111:repository/tabp-*"}),
		object.union(ecr_denial, {"Resource": "arn:aws:ecr:*:111111111111:repository/tabp-sandbox/*"}),
		object.union(ecr_denial, {"Resource": ["arn:aws:ecr:*:111111111111:repository/tabp-*", "arn:aws:ecr:*:111111111111:repository/other-*"]}),
		object.union(object.remove(ecr_denial, ["Resource"]), {"NotResource": "arn:aws:ecr:*:111111111111:repository/itir*"}),
	] {
		msgs := messages_for(input_with(replaced(valid, "DenyResidentRepositories", x)))
		only_resident_missing(msgs, "ECR")
		count(outside_closed_set(msgs)) == 1
	}
}

listing_denied_message(sid) := sprintf("[PLAN-INTEG-01] %s: 検証の role の Deny（Sid %s）が、repository の一覧（ecr:describerepositories）を拒みます", [policy_address, sid])

# 一覧も拒む形は、常駐の repository の Deny の形でないこと（01）と、一覧を拒むこと（01 の別の診断）の両方で落ちる。
test_violation_ecr_deny_covers_listing if {
	every x in [
		object.union(object.remove(ecr_denial, ["NotAction"]), {"Action": "ecr:*"}),
		object.union(object.remove(ecr_denial, ["NotAction"]), {"Action": "*"}),
		object.union(ecr_denial, {"NotAction": []}),
		object.union(ecr_denial, {"NotAction": "ecr:ListTagsForResource"}),
		object.union(ecr_denial, {"Action": "ecr:DeleteRepository"}),
	] {
		msgs := messages_for(input_with(replaced(valid, "DenyResidentRepositories", x)))
		only_resident_missing(msgs, "ECR")
		fixture.has(listing_denied_message("DenyResidentRepositories"), msgs)
		count(outside_closed_set(msgs)) == 2
	}
}

test_pass_ecr_deny_case_and_array if {
	every spared in [["ecr:DescribeRepositories"], "ECR:describeREPOSITORIES", ["ECR:DESCRIBEREPOSITORIES"]] {
		count(messages_for(input_with(replaced(valid, "DenyResidentRepositories", object.union(ecr_denial, {"NotAction": spared}))))) == 0
	}
}

# 常駐の repository の Deny が在っても、ほかの Deny が一覧を拒めば落とす。ECR に届く Resource（ECR の ARN、ARN の形でない
# もの、NotResource）は、どれも拒むと読む。
test_violation_other_deny_covers_listing if {
	every c in [
		["DenyResidentIam", object.union(iam_denial, {"Resource": array.concat(iam_denial.Resource, [registry_listing])})],
		["DenyResidentIam", object.union(iam_denial, {"Resource": array.concat(iam_denial.Resource, ["arn:aws:ecr:*:111111111111:repository/itir*"])})],
		["DenyResidentIam", object.union(iam_denial, {"Resource": array.concat(iam_denial.Resource, ["*"])})],
		["DenyResidentIam", object.union(iam_denial, {"Resource": array.concat(iam_denial.Resource, ["arn:aws:*:ap-northeast-1:111111111111:repository/*"])})],
		["DenyResidentIam", object.union(object.remove(iam_denial, ["Action"]), {"NotAction": "s3:*", "Resource": array.concat(iam_denial.Resource, [registry_listing])})],
		["DenyResidentIam", object.union(object.remove(iam_denial, ["Action"]), {"NotAction": ["ecr:ListTagsForResource", null], "Resource": array.concat(iam_denial.Resource, [registry_listing])})],
	] {
		msgs := messages_for(input_with(replaced(valid, c[0], c[1])))
		fixture.has(listing_denied_message(c[0]), msgs)
	}
	every x in [
		{"Sid": "Extra", "Effect": "Deny", "Action": "ecr:DescribeRepositories", "Resource": registry_listing},
		{"Sid": "Extra", "Effect": "Deny", "Action": "ECR:Describe*", "Resource": registry_listing},
		{"Sid": "Extra", "Effect": "Deny", "Action": "*", "NotResource": "arn:aws:s3:::itsb*"},
		{"Sid": "Extra", "Effect": "Deny", "Action": "ecr:DescribeRepositories", "Resource": "repository/tabp-*"},
		{"Sid": "Extra", "Effect": "Deny", "Action": "ecr:DescribeRepositories", "Resource": "arn:aws:sqs:*"},
		{"Sid": "Extra", "Effect": "Deny", "Action": "ecr:DeleteRepository", "NotAction": "ecr:DescribeRepositories", "Resource": registry_listing},
		{"Sid": "Extra", "Effect": "Deny", "Action": "ecr:DescribeRepositories", "Resource": registry_listing, "Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}},
	] {
		msgs := messages_for(input_with(array.concat(valid, [x])))
		fixture.has(listing_denied_message("Extra"), msgs)
	}
}

# 一覧を拒まないほかの Deny は、一覧の診断を出さず、Deny の一覧の外としてだけ落ちる。
test_violation_other_deny_spares_listing_but_outside_list if {
	every x in [
		{"Sid": "Extra", "Effect": "Deny", "Action": "ecr:DeleteRepository", "Resource": registry_listing},
		{"Sid": "Extra", "Effect": "Deny", "NotAction": ["ecr:Describe*", "ecr:ListTagsForResource"], "Resource": registry_listing},
		{"Sid": "Extra", "Effect": "Deny", "NotAction": ["ecr:ListTagsForResource", "ECR:DescribeRepositories"], "Resource": registry_listing},
	] {
		msgs := messages_for(input_with(array.concat(valid, [x])))
		count(msgs) == 1
		fixture.has(closed_set_message("Sid Extra"), msgs)
	}

	# 一覧の文と中身が同じ Deny は、Sid が違っても一覧の内。
	count(messages_for(input_with(array.concat(valid, [object.union(sqs_denial, {"Sid": "Extra"})])))) == 0
}

registry_resource_message(r) := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が", [policy_address, r])

test_pass_repository_listing_is_not_resident_reach if {
	count(messages_for(input_with_registry(page_3))) == 0
	every a in [["ecr:DescribeRepositories"], "ECR:describeREPOSITORIES", ["ECR:DESCRIBEREPOSITORIES"]] {
		x := object.union(list_repositories, {"Action": a})
		count(messages_for(input_with_registry(replaced(page_3, "ListRepositories", x)))) == 0
	}
}

test_violation_repository_listing_with_extra_action if {
	every extra in ["ecr:ListTagsForResource", "ecr:BatchGetImage", "ecr:DeleteRepository", "ecr:PutImage", "ecr:DescribeRepositories", null] {
		x := object.union(list_repositories, {"Action": ["ecr:DescribeRepositories", extra]})
		fixture.has(registry_resource_message(registry_listing), messages_for(input_with_registry(replaced(page_3, "ListRepositories", x))))
	}
}

test_violation_repository_listing_other_action if {
	every a in ["ecr:ListTagsForResource", "ecr:Describe*", []] {
		x := object.union(list_repositories, {"Action": a})
		fixture.has(registry_resource_message(registry_listing), messages_for(input_with_registry(replaced(page_3, "ListRepositories", x))))
	}
}

test_violation_repository_listing_conditioned if {
	x := object.union(list_repositories, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}})
	fixture.has(registry_resource_message(registry_listing), messages_for(input_with_registry(replaced(page_3, "ListRepositories", x))))
}

test_violation_repository_listing_other_region if {
	every r in ["arn:aws:ecr:us-east-1:111111111111:repository/*", "arn:aws:ecr:*:111111111111:repository/*", "arn:aws:ecr:ap-northeast-1:111111111111:*"] {
		x := object.union(list_repositories, {"Resource": r})
		fixture.has(registry_resource_message(r), messages_for(input_with_registry(replaced(page_3, "ListRepositories", x))))
	}
}

test_violation_repository_listing_with_second_resource if {
	second := "arn:aws:ecr:ap-northeast-1:111111111111:repository/tabp-sandbox/app"
	msgs := messages_for(input_with_registry(replaced(page_3, "ListRepositories", object.union(list_repositories, {"Resource": [registry_listing, second]}))))
	fixture.has(registry_resource_message(registry_listing), msgs)
	fixture.has(registry_resource_message(second), msgs)
}

test_violation_repository_probe_reaches_resident if {
	every r in [registry_listing, "arn:aws:ecr:ap-northeast-1:111111111111:repository/tabp-sandbox/*", "arn:aws:ecr:ap-northeast-1:111111111111:repository/*-sandbox/*"] {
		x := object.union(probe_repositories, {"Resource": r})
		fixture.has(registry_resource_message(r), messages_for(input_with_registry(replaced(page_3, "ProbeImageReplicaRepositoryDeny", x))))
	}
}

test_violation_repository_manage_reaches_resident if {
	x := object.union(manage_repositories, {"Resource": registry_listing})
	fixture.has(registry_resource_message(registry_listing), messages_for(input_with_registry(replaced(page_3, "ManageImageReplicaRepositories", x))))
}

registry_page_message(n) := sprintf("[PLAN-INTEG-%s] %s: 検証の role の usecase image-registry の 1 枚目", [n, registry_address])

test_violation_registry_role_write_unbounded if {
	msgs := messages_for(input_with_registry(replaced(page_3, "WriteImageReplicaRoles", object.remove(write_registry_roles, ["Condition"]))))
	fixture.has(registry_page_message("07"), msgs)
	fixture.has("[PLAN-INTEG-05]", msgs)
}

# iam:CreateRole を持たない文は 05 が見ない。inline policy の書き込みを条件の無い別の文へ出す形は、頁の完全一致が落とす。
test_violation_registry_put_role_policy_in_unconditioned_statement if {
	moved := [
		object.union(write_registry_roles, {"Action": ["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy"]}),
		{"Sid": "PutImageReplicaRolePolicies", "Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": registry_roles},
	]
	msgs := messages_for(input_with_registry(array.concat(without(page_3, "WriteImageReplicaRoles"), moved)))
	fixture.has(registry_page_message("07"), msgs)
	fixture.has(registry_page_message("08"), msgs)
}

test_violation_registry_page_extra_action if {
	every pair in [
		["ManageImageReplicaRepositories", "ecr:PutRegistryScanningConfiguration"],
		["ManageImageReplicaRepositories", "ecr:InitiateLayerUpload"],
		["ReadImageReplicaRoles", "iam:PassRole"],
		["WriteImageReplicaRoles", "iam:AttachRolePolicy"],
		["WriteImageReplicaRoles", "iam:PutRolePermissionsBoundary"],
		["ListKeyGrants", "kms:CreateGrant"],
		["ListKeyGrants", "kms:RetireGrant"],
	] {
		some s in page_3
		s.Sid == pair[0]
		x := object.union(s, {"Action": array.concat(lib_array(s.Action), [pair[1]])})
		fixture.has(registry_page_message("07"), messages_for(input_with_registry(replaced(page_3, pair[0], x))))
	}
}

lib_array(x) := x if is_array(x)

lib_array(x) := [x] if is_string(x)

test_violation_registry_page_statement_missing if {
	{s.Sid | some s in page_3} == {"ManageImageReplicaRepositories", "ListRepositories", "ProbeImageReplicaRepositoryDeny", "WriteImageReplicaRoles", "ReadImageReplicaRoles", "ManageImageReplicaKeyAlias", "ListKeyGrants", "RetireImageReplicaKeyGrants"}
	count(page_3) == 8
	every s in page_3 {
		fixture.has(registry_page_message("08"), messages_for(input_with_registry(without(page_3, s.Sid))))
	}
}

test_violation_registry_page_statement_moved_inline if {
	msgs := messages_for(fixture.plan(array.concat(base(array.concat(valid, [list_grants])), pages_with_registry(without(page_3, "ListKeyGrants")))))
	fixture.has("[PLAN-INTEG-07]", msgs)
	fixture.has(registry_page_message("08"), msgs)
}

test_violation_registry_page_holds_deny if {
	fixture.has(sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文（Sid DenyResidentRepositories）が在ります", [registry_address]), messages_for(input_with_registry(array.concat(page_3, [ecr_denial]))))
	count(messages_for(input_with_registry(page_3))) == 0
}

# 常駐の repository の Deny を inline policy から頁へ移すと、頁の Deny（09）と、inline policy に Deny が無いこと（01）の両方で落ちる。
test_violation_ecr_deny_moved_to_page if {
	msgs := messages_for(fixture.plan(array.concat(base(without(valid, "DenyResidentRepositories")), pages_with_registry(array.concat(page_3, [ecr_denial])))))
	fixture.has(sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文（Sid DenyResidentRepositories）が在ります", [registry_address]), msgs)
	fixture.has(resident_message("ECR"), msgs)
}

test_real_declaration_replica_usecases if {
	u := data.policy_plan.deployment_identity.replica_usecases
	object.keys(u) == {"state-backend", "audit-evidence", "account-baseline", "private-aws-access", "image-registry", "ops-notification", "security-tooling"}
	u["image-registry"].prefix == "itir"
	u["image-registry"].integration_policies == ["module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-image-registry\"]"]
	not "cleanup_policies" in object.keys(u["image-registry"])
	u["security-tooling"] == {"prefix": "itst", "integration_policies": st_addresses}
	st_addresses[0] in data.policy_plan.deployment_identity.env_only_policies.sandbox
}

# --- private-aws-access（01 の Topic と EC2 の Deny、04 の tag で限る service、頁の 07・08） ---

access_page_message(n, i) := sprintf("[PLAN-INTEG-%s] %s: 検証の role の usecase private-aws-access の %d 枚目", [n, access_page_addresses[i], i + 1])

all_attachments := array.concat([attachment(0, integration_name), attachment(1, integration_name), attachment(2, integration_name), attachment(3, integration_name), attachment(4, integration_name), attachment(5, integration_name), exclusive(integration_name, page_arns)], ops_changes)

access_input(first, second) := fixture.plan(array.concat(base(valid), array.concat([page(0, page_1), page(1, page_2), page(2, first), page(3, second), page(4, page_3), page(5, audit_page_3)], all_attachments)))

by_sid(statements, sid) := s if {
	some s in statements
	s.Sid == sid
}

# 同じ Sid の文を x に差し替える。
swapped(statements, x) := [y | some s in statements; y := [s, x][to_number(s.Sid == x.Sid)]]

create_vpc := by_sid(access_page_1, "PrivateAccessReplicaCreateVpc")

create_subnet := by_sid(access_page_1, "PrivateAccessReplicaCreateSubnet")

tag_on_create := by_sid(access_page_1, "TagPrivateAccessReplicaOnCreate")

test_pass_access_pages_have_reference_statements if {
	count(access_page_1) == 8
	count(access_page_2) == 17
	count(messages_for(access_input(access_page_1, access_page_2))) == 0
}

# 01: 常駐の Topic の Deny。
test_violation_topic_deny if {
	fixture.has(resident_message("topic"), messages_for(input_with(without(valid, "DenyResidentTopics"))))
	every x in [
		object.union(topic_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}),
		object.union(topic_denial, {"Resource": "arn:aws:sns:ap-northeast-1:111111111111:tabp-*"}),
		object.union(topic_denial, {"Action": "sns:Delete*"}),
		object.union(topic_denial, {"Resource": "arn:aws:sns:*:111111111111:tabp-sandbox-*"}),
	] {
		msgs := messages_for(input_with(replaced(valid, "DenyResidentTopics", x)))
		fixture.has(resident_message("topic"), msgs)
		not fixture.has(resident_message("alarm"), msgs)
	}
	in_page := messages_for(fixture.plan(array.concat(base(without(valid, "DenyResidentTopics")), array.concat([page(0, page_1), page(1, page_2), page(2, access_page_1), page(3, array.concat(access_page_2, [topic_denial])), page(4, page_3)], all_attachments))))
	fixture.has(resident_message("topic"), in_page)
}

ec2_deny_message := sprintf("[PLAN-INTEG-01] %s: 検証の role が、usecase の tag", [policy_address])

# 01: usecase の tag の値が違う（tag の無いものを含む）EC2 の資源への変更の Deny。Action を1つ欠いても落ちる。
test_violation_foreign_ec2_change_deny_action_dropped if {
	ec2_deny_only(messages_for(input_with(without(valid, "DenyForeignEc2Change"))))
	count(ec2_denial.Action) == 12
	every a in ec2_denial.Action {
		ec2_deny_rejected(set(ec2_denial, {"Action": [b | some b in ec2_denial.Action; b != a]}))
	}
}

# EC2 の Deny だけを名指す。変えていない Topic の Deny は落ちない。
ec2_deny_only(msgs) if {
	fixture.has(ec2_deny_message, msgs)
	not fixture.has(resident_message("topic"), msgs)
}

ec2_deny_rejected(x) if ec2_deny_only(messages_for(input_with(replaced(valid, "DenyForeignEc2Change", x))))

# Resource の型を1つ欠いても、region を限っても落ちる。
test_violation_foreign_ec2_change_deny_resource_dropped if {
	count(ec2_denial.Resource) == 5
	every r in ec2_denial.Resource {
		ec2_deny_rejected(set(ec2_denial, {"Resource": [q | some q in ec2_denial.Resource; q != r]}))
	}
	every x in [
		set(ec2_denial, {"Resource": ec2_parents}),
		set(ec2_denial, {"Resource": [replace(r, ":ec2:*:", ":ec2:us-east-1:") | some r in ec2_denial.Resource]}),
	] {
		ec2_deny_rejected(x)
	}
}

# Resource は5つの型とちょうど同じ集合。規則の型まで入ると、新しい規則（資源の tag をまだ持たない）に当たり、複製の
# Security Group への規則の追加を拒む。
test_violation_foreign_ec2_change_deny_resources_widened if {
	every r in [
		"arn:aws:ec2:*:111111111111:security-group-rule/*",
		"arn:aws:ec2:*:111111111111:network-interface/*",
		"*",
		"arn:aws:ec2:*:222222222222:vpc/*",
	] {
		ec2_deny_rejected(set(ec2_denial, {"Resource": array.concat(ec2_denial.Resource, [r])}))
	}
}

# Resource の並びは見ない（集合で比べる）。
test_pass_foreign_ec2_change_deny_resources_reordered if {
	x := set(ec2_denial, {"Resource": array.reverse(ec2_denial.Resource)})
	x.Resource != ec2_denial.Resource
	count(messages_for(input_with(replaced(valid, "DenyForeignEc2Change", x)))) == 0
}

# Action は表とちょうど同じ集合。広げた Deny は、新しい資源が資源の tag を持たないので、作成まで拒む。
test_violation_foreign_ec2_change_deny_actions_widened if {
	every a in ["ec2:*", "*", "ec2:Delete*", array.concat(ec2_denial.Action, ["ec2:CreateSubnet"]), array.concat(ec2_denial.Action, ["ec2:CreateTags"])] {
		ec2_deny_rejected(set(ec2_denial, {"Action": a}))
	}
}

# 条件は、StringNotEquals の資源の tag の完全一致だけ。
test_violation_foreign_ec2_change_deny_weakened if {
	every x in [
		set(ec2_denial, {"Condition": {"Null": {"aws:ResourceTag/tabp:usecase": "true"}}}),
		set(ec2_denial, {"Condition": {"StringNotEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}),
		set(ec2_denial, {"Condition": {"StringNotEquals": {"aws:ResourceTag/tabp:usecase": ["private-aws-access", "audit-evidence"]}}}),
		set(ec2_denial, {"Condition": {"StringNotEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}),
		set(ec2_denial, {"Condition": {"StringNotLike": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}),
		set(ec2_denial, {"Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}),
		set(ec2_denial, {"Condition": {"StringNotEquals": {"aws:RequestTag/tabp:usecase": "private-aws-access"}}}),
		set(ec2_denial, {"Condition": {"StringNotEquals": {"aws:ResourceTag/tabp:run": "private-aws-access"}}}),
		set(ec2_denial, {"Condition": {"StringNotEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access", "aws:ResourceTag/tabp:run": "itpa"}}}),
		set(ec2_denial, {"Condition": {"StringNotEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}, "StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}),
		object.remove(ec2_denial, ["Condition"]),
	] {
		ec2_deny_rejected(x)
	}
}

# Deny を2つの文に割った形は受けない（1つの文が、表の Action をちょうど持つ）。
test_violation_foreign_ec2_change_deny_split if {
	halves := [
		set(ec2_denial, {"Sid": "DenyForeignEc2ChangeA", "Action": array.slice(ec2_denial.Action, 0, 6)}),
		set(ec2_denial, {"Sid": "DenyForeignEc2ChangeB", "Action": array.slice(ec2_denial.Action, 6, 12)}),
	]
	ec2_deny_only(messages_for(input_with(array.concat(without(valid, "DenyForeignEc2Change"), halves))))
}

# 頁にだけ置いた Deny は数えない（外せる policy に置くと、policy を外したときに Deny も消える）。頁の側は 09 で落ちる。
test_violation_foreign_ec2_change_deny_only_in_page if {
	msgs := messages_for(fixture.plan(array.concat(base(without(valid, "DenyForeignEc2Change")), array.concat([page(0, page_1), page(1, page_2), page(2, array.concat(access_page_1, [ec2_denial])), page(3, access_page_2), page(4, page_3)], all_attachments))))
	ec2_deny_only(msgs)
	fixture.has(sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文（Sid DenyForeignEc2Change）", [access_page_addresses[0]]), msgs)
}

# tag の key は宣言から読む。宣言が無ければ、Deny の条件を確かめられないので落ちる。宣言の key が変われば、文の key も追う。
test_violation_foreign_ec2_change_deny_follows_declared_tag_key if {
	ec2_deny_only(messages_with_decl(input_with(valid), object.remove(decl, ["replica_tags"])))
	every t in [{"run": "tabp:run"}, {"run": "tabp:run", "usecase": 1}, {"run": "tabp:run", "usecase": null}, "tabp:usecase"] {
		ec2_deny_only(messages_with_decl(input_with(valid), object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": t})))
	}
	renamed := object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": {"run": "other:run", "usecase": "other:usecase"}})
	ec2_deny_only(messages_with_decl(input_with(valid), renamed))
	x := set(ec2_denial, {"Condition": {"StringNotEquals": {"aws:ResourceTag/other:usecase": "private-aws-access"}}})
	not fixture.has(ec2_deny_message, messages_with_decl(input_with(replaced(valid, "DenyForeignEc2Change", x)), renamed))
}

# --- 04: tag で限る service（EC2）と、表に無い service ---

ec2_shape_message(sid) := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の文（Sid %s）が、EC2 の", [policy_address, sid])

ec2_resource_message(r) := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が、EC2 の資源の ARN の形", [policy_address, r])

service_message(r) := sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が、常駐の名前の形の表", [policy_address, r])

# 1枚目の同じ Sid の文を x に差し替えると、04 が、その文を3つの形のどれでもないと名指す。
shape_rejected(x) if fixture.has(ec2_shape_message(x.Sid), messages_for(access_input(swapped(access_page_1, x), access_page_2)))

run_key := "aws:RequestTag/tabp:run"

usecase_key := "aws:RequestTag/tabp:usecase"

tag_keys := {"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}}

# 作成の文の Condition は、要求の tag の対と aws:TagKeys にちょうど同じ。
test_violation_ec2_create_condition if {
	every c in [
		{},
		object.union({"StringLike": {run_key: "itae*"}, "StringEquals": {usecase_key: "audit-evidence"}}, tag_keys),
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "audit-evidence"}}, tag_keys),
		object.union({"StringLike": {run_key: "itae*"}, "StringEquals": {usecase_key: "private-aws-access"}}, tag_keys),
		object.union({"StringLike": {run_key: "it*"}, "StringEquals": {usecase_key: "private-aws-access"}}, tag_keys),
		object.union({"StringLike": {usecase_key: "private-aws-access"}, "StringEquals": {run_key: "itpa*"}}, tag_keys),
		object.union({"StringLike": {run_key: "itpa*", usecase_key: "private-aws-access"}}, tag_keys),
		object.remove(access_request_tags, ["ForAllValues:StringEquals"]),
		{"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access"}, "ForAnyValue:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}},
		{"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access"}, "ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase", "tabp:env"]}},
		{"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access"}, "ForAllValues:StringLike": {"aws:TagKeys": ["tabp:*"]}},
		{"StringLike": {run_key: "itpa*"}, "StringEqualsIfExists": {usecase_key: "private-aws-access"}, "ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}},
		{"Null": {run_key: "false", usecase_key: "false"}},
		access_resource_tags,
	] {
		shape_rejected(set(create_vpc, {"Condition": c}))
	}
	shape_rejected(object.remove(create_vpc, ["Condition"]))
}

# 変更の文の Condition は、資源の tag の対にちょうど同じ。
test_violation_ec2_change_condition if {
	every c in [
		{},
		{"StringLike": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}},
		{"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}},
		{"StringLike": {"aws:ResourceTag/tabp:run": "itsb*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}},
		{"StringLike": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}, "StringEquals": {"aws:ResourceTag/tabp:run": "itpa*"}},
		{"StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}},
		{"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}},
		{"Null": {"aws:ResourceTag/tabp:usecase": "false"}},
		{"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}},
		{"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": ["private-aws-access", "audit-evidence"]}},
		access_request_tags,
	] {
		shape_rejected(set(manage_network, {"Condition": c}))
	}
	shape_rejected(object.remove(manage_network, ["Condition"]))
}

# ec2:CreateTags の文の Condition は、要求の tag の対と aws:TagKeys に、StringEquals の ec2:CreateAction（作成の6つの名前）を足したもの。
test_violation_ec2_tag_condition if {
	every c in [
		access_request_tags,
		object.union({"StringLike": {run_key: "itpa*", "ec2:CreateAction": create_names}, "StringEquals": {usecase_key: "private-aws-access"}}, tag_keys),
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access"}, "ForAnyValue:StringEquals": {"ec2:CreateAction": create_names}}, tag_keys),
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access", "ec2:CreateAction": array.concat(create_names, ["CreateNetworkInterface"])}}, tag_keys),
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access", "ec2:CreateAction": array.concat(create_names, ["RunInstances"])}}, tag_keys),
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access", "ec2:CreateAction": array.slice(create_names, 0, 5)}}, tag_keys),
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access", "ec2:CreateAction": "*"}}, tag_keys),
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access", "ec2:CreateAction": []}}, tag_keys),
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "audit-evidence", "ec2:CreateAction": create_names}}, tag_keys),
		object.union({"StringLike": {run_key: "itae*"}, "StringEquals": {usecase_key: "private-aws-access", "ec2:CreateAction": create_names}}, tag_keys),
		object.remove(tag_on_create_condition, ["ForAllValues:StringEquals"]),
		{"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "private-aws-access", "ec2:CreateAction": create_names}, "ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase", "Name"]}},
		{"StringEquals": {"ec2:CreateAction": create_names}},
		access_resource_tags,
	] {
		shape_rejected(set(tag_on_create, {"Condition": c}))
	}
	shape_rejected(object.remove(tag_on_create, ["Condition"]))
}

# 作成は Action 1つと新しい型1つ。
test_violation_ec2_create_actions_and_resources if {
	every x in [
		# 作成の文に親の型が混ざる・親の型だけ・Action が2つ・表に無い作成。
		set(create_subnet, {"Resource": [ec2_arn("subnet"), ec2_arn("vpc")]}),
		set(create_subnet, {"Resource": ec2_arn("vpc")}),
		set(create_vpc, {"Action": ["ec2:CreateVpc", "ec2:CreateSubnet"]}),
		set(create_vpc, {"Action": ["ec2:CreateVpc", "ec2:CreateSubnet"], "Resource": [ec2_arn("vpc"), ec2_arn("subnet")]}),
		set(create_vpc, {"Action": "ec2:Create*"}),
		set(create_vpc, {"Action": "ec2:CreateNetworkInterface"}),
		set(create_vpc, {"Action": "ec2:CreateTags"}),
		set(create_vpc, {"Action": []}),
		set(create_vpc, {"Resource": [ec2_arn("vpc"), access_topic]}),
	] {
		shape_rejected(x)
	}
}

# 変更は閉じた Action の集合と親の型、tag は ec2:CreateTags だけ。
test_violation_ec2_change_and_tag_actions_and_resources if {
	every x in [
		# 変更の文に表の外の Action・規則の型。
		set(manage_network, {"Action": array.concat(manage_network.Action, ["ec2:DeleteTags"])}),
		set(manage_network, {"Action": array.concat(manage_network.Action, ["ec2:ModifySecurityGroupRules"])}),
		set(manage_network, {"Action": array.concat(manage_network.Action, ["ec2:CreateNetworkInterface"])}),
		set(manage_network, {"Action": array.concat(manage_network.Action, ["ec2:RunInstances"])}),
		set(manage_network, {"Action": array.concat(manage_network.Action, ["ec2:CreateVpc"])}),
		set(manage_network, {"Action": array.concat(manage_network.Action, ["ec2:CreateTags"])}),
		set(manage_network, {"Action": "ec2:Delete*"}),
		set(manage_network, {"Action": []}),
		set(manage_network, {"Resource": ec2_all}),
		# tag の文に、ほかの Action。
		set(tag_on_create, {"Action": ["ec2:CreateTags", "ec2:DeleteTags"]}),
		set(tag_on_create, {"Action": "ec2:DeleteTags"}),
		# 正しい EC2 の ARN と、範囲の外の Resource が混ざる。
		set(manage_network, {"Resource": array.concat(ec2_parents, ["arn:aws:s3:::itpa*-sandbox-other"])}),
		set(manage_network, {"Resource": array.concat(ec2_parents, [access_topic])}),
		set(tag_on_create, {"Resource": array.concat(ec2_all, ["*"])}),
	] {
		shape_rejected(x)
	}
}

# EC2 の Resource は、instance の region の、6つの型の全体の字面だけ。文も3つの形から外れる。
test_violation_ec2_resource_not_literal if {
	every r in not_literal {
		ec2_resource_rejected([r], r)
	}
}

# 正しい EC2 の ARN と同じ文に混ざっても、Resource ごとに落ちる。
test_violation_ec2_resource_not_literal_mixed if {
	every r in not_literal {
		ec2_resource_rejected(array.concat(ec2_parents, [r]), r)
	}
}

ec2_resource_rejected(resources, r) if {
	msgs := messages_for(access_input(swapped(access_page_1, set(manage_network, {"Resource": resources})), access_page_2))
	fixture.has(ec2_resource_message(r), msgs)
	fixture.has(ec2_shape_message("ManagePrivateAccessReplicaNetwork"), msgs)
}

not_literal := [
	"arn:aws:ec2:ap-northeast-1:111111111111:vpc/vpc-0123456789abcdef0",
	"arn:aws:ec2:ap-northeast-1:111111111111:vpc/vpc-*",
	"arn:aws:ec2:us-east-1:111111111111:vpc/*",
	"arn:aws:ec2:*:111111111111:vpc/*",
	"arn:aws:ec2:ap-northeast-1:111111111111:*",
	"arn:aws:ec2:ap-northeast-1:111111111111:*/*",
	"arn:aws:ec2:ap-northeast-1:111111111111:vpc*/*",
	"arn:aws:ec2:ap-northeast-1:111111111111:instance/*",
	"arn:aws:ec2:ap-northeast-1:222222222222:vpc/*",
	"arn:aws:ec2:ap-northeast-1::vpc/*",
	"arn:aws-cn:ec2:ap-northeast-1:111111111111:vpc/*",
]

# 表（常駐の名前の形と、tag で限る service）に無い service の ARN と、service に wildcard を持つ ARN は、届く範囲を読めない。
# inline policy の文でも、頁の文でも落ちる。
test_violation_resource_of_unlisted_service if {
	every r in [
		"arn:aws:lambda:ap-northeast-1:111111111111:function:itpa*",
		"arn:aws:ssm:ap-northeast-1:111111111111:parameter/itpa*",
		"arn:aws:e*:ap-northeast-1:111111111111:vpc/*",
		"arn:aws:*:ap-northeast-1:111111111111:vpc/*",
		"arn:aws:ec?:ap-northeast-1:111111111111:vpc/*",
		"arn:aws:EC2:ap-northeast-1:111111111111:vpc/*",
		"arn:aws::ap-northeast-1:111111111111:vpc/*",
		"arn:aws:s?:::itpa*-sandbox-other",
	] {
		x := {"Sid": "Other", "Effect": "Allow", "Action": "lambda:GetFunction", "Resource": r}
		fixture.has(service_message(r), messages_for(input_with(array.concat(valid, [x]))))
		fixture.has(service_message(r), messages_for(access_input(access_page_1, array.concat(access_page_2, [x]))))
	}
}

# 正しい EC2 の ARN と同じ文に混ざっても、Resource ごとに落ちる。
test_violation_resource_of_unlisted_service_mixed_with_ec2 if {
	every r in ["arn:aws:lambda:ap-northeast-1:111111111111:function:itpa*", "arn:aws:e*:ap-northeast-1:111111111111:vpc/*", "arn:aws:*:ap-northeast-1:111111111111:vpc/*"] {
		msgs := messages_for(access_input(swapped(access_page_1, set(manage_network, {"Resource": array.concat(ec2_parents, [r])})), access_page_2))
		fixture.has(service_message(r), msgs)
		fixture.has(ec2_shape_message("ManagePrivateAccessReplicaNetwork"), msgs)
	}
}

# 3つの形は、宣言の tag の key と、宣言の同じ usecase の接頭辞から組む。組めなければ、EC2 の文をどれも受けない。
test_violation_ec2_shapes_follow_declaration if {
	ec2_sids := ["PrivateAccessReplicaCreateVpc", "PrivateAccessReplicaAuthorizeSecurityGroupIngress", "ManagePrivateAccessReplicaNetwork", "TagPrivateAccessReplicaOnCreate"]
	every d in [
		object.remove(decl, ["replica_tags"]),
		object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": {"run": "tabp:run"}}),
		object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": {"usecase": "tabp:usecase"}}),
		object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": {"run": "other:run", "usecase": "other:usecase"}}),
		object.union(object.remove(decl, ["replica_tags"]), {"replica_tags": {"run": "tabp:usecase", "usecase": "tabp:run"}}),
		with_usecases(object.union(object.remove(decl.replica_usecases, ["private-aws-access"]), {"private-aws-access": {"prefix": "itzz", "integration_policies": access_page_addresses}})),
		with_usecases(object.union(object.remove(decl.replica_usecases, ["private-aws-access"]), {"private-aws-access": {"prefix": 1, "integration_policies": access_page_addresses}})),
		with_usecases(object.union(object.remove(decl.replica_usecases, ["private-aws-access"]), {"private-aws-access": {"integration_policies": access_page_addresses}})),
	] {
		msgs := messages_with_decl(input_with(valid), d)
		every sid in ec2_sids {
			fixture.has(ec2_shape_message(sid), msgs)
		}
	}

	# tag で限る usecase が宣言に無ければ、inline policy に置いた EC2 の文も受けない。
	absent := messages_with_decl(input_with(array.concat(valid, [create_vpc])), with_usecases(object.remove(decl.replica_usecases, ["private-aws-access"])))
	fixture.has(ec2_shape_message(create_vpc.Sid), absent)

	# instance の region が決まらなければ、EC2 の Resource の字面も形も確かめられない。
	no_region := messages_for(fixture.plan(array.concat([role, policy(valid), boundary([blanket_denial])], pages_and_attachments)))
	fixture.has(ec2_resource_message(ec2_arn("vpc")), no_region)
	every sid in ec2_sids {
		fixture.has(ec2_shape_message(sid), no_region)
	}
}

# 04 は、表の内へ狭めた文を拒まない（Action と Resource の部分集合、ec2:CreateAction の値の並び）。一覧との違いは 07・08 が見る。
test_pass_ec2_shapes_accept_narrower_statements if {
	every x in [
		set(manage_network, {"Action": "ec2:DeleteVpc", "Resource": ec2_arn("vpc")}),
		set(tag_on_create, {"Resource": [ec2_arn("vpc"), ec2_arn("security-group-rule")]}),
		set(tag_on_create, {"Condition": object.union(object.remove(tag_on_create_condition, ["StringEquals"]), {"StringEquals": {usecase_key: "private-aws-access", "ec2:CreateAction": array.reverse(create_names)}})}),
	] {
		msgs := messages_for(access_input(swapped(access_page_1, x), access_page_2))
		not fixture.has("[PLAN-INTEG-04]", msgs)
		fixture.has(access_page_message("07", 0), msgs)
		fixture.has(access_page_message("08", 0), msgs)
	}
	cased := set(create_vpc, {"Action": "EC2:createvpc"})
	count(messages_for(access_input(swapped(access_page_1, cased), access_page_2))) == 0
}

# --- private-aws-access の頁の 07・08・09 ---

test_violation_access_page_1_statement_missing if {
	every sid in [s.Sid | some s in access_page_1] {
		msgs := messages_for(access_input(without(access_page_1, sid), access_page_2))
		fixture.has(access_page_message("08", 0), msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
	}
}

test_violation_access_page_2_statement_missing if {
	every sid in [s.Sid | some s in access_page_2] {
		msgs := messages_for(access_input(access_page_1, without(access_page_2, sid)))
		fixture.has(access_page_message("08", 1), msgs)
		not fixture.has("[PLAN-INTEG-07]", msgs)
	}
}

# Resource "*" の文の aws:RequestedRegion は、07・08 の完全一致が見る（04 は ARN の形の Resource だけを読む）。
test_violation_access_page_region_condition if {
	every c in [
		["Ec2DescribeVpcs", {"Condition": {}}],
		["Ec2DescribeVpcs", {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}],
		["Ec2DescribeVpcs", {"Condition": {"StringEquals": {"aws:RequestedRegion": ["ap-northeast-1", "us-east-1"]}}}],
		["Ec2DescribeVpcs", {"Condition": {"StringLike": {"aws:RequestedRegion": "ap-*"}}}],
		["Ec2DescribeNetworkInterfaces", {"Condition": {}}],
		["SnsListTopics", {"Condition": {}}],
		["SnsListTopics", {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}],
	] {
		msgs := messages_for(access_input(access_page_1, swapped(access_page_2, set(by_sid(access_page_2, c[0]), c[1]))))
		fixture.has(access_page_message("07", 1), msgs)
		fixture.has(access_page_message("08", 1), msgs)
		not fixture.has("[PLAN-INTEG-04]", msgs)
	}
}

# 2枚目の文 sid の欄を patch で置き換えると、2枚目に 07 と 08 の違反が出る。
access_page_2_statement_differs(sid, patch) if {
	msgs := messages_for(access_input(access_page_1, swapped(access_page_2, set(by_sid(access_page_2, sid), patch))))
	fixture.has(access_page_message("07", 1), msgs)
	fixture.has(access_page_message("08", 1), msgs)
}

test_violation_access_topic_statement_differs if {
	every c in [
		["CreatePrivateAccessReplicaTopic", {"Condition": {}}],
		["CreatePrivateAccessReplicaTopic", {"Condition": object.remove(access_request_tags, ["ForAllValues:StringEquals"])}],
		["CreatePrivateAccessReplicaTopic", {"Action": ["sns:CreateTopic", "sns:TagResource", "sns:Subscribe"]}],
		["ManagePrivateAccessReplicaTopic", {"Action": ["sns:DeleteTopic", "sns:SetTopicAttributes", "sns:Publish"]}],
		["ManagePrivateAccessReplicaTopic", {"Condition": {}}],
		["ManagePrivateAccessReplicaTopic", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ManagePrivateAccessReplicaTopic", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ManagePrivateAccessReplicaTopic", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}}}],
		["ManagePrivateAccessReplicaTopic", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ManagePrivateAccessReplicaTopic", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ManagePrivateAccessReplicaTopic", {"Resource": "arn:aws:sns:ap-northeast-1:111111111111:itpa*"}],
		["ManagePrivateAccessReplicaTopic", {"Resource": "arn:aws:sns:us-east-1:111111111111:itpa*-sandbox-vpce-notify"}],
	] { access_page_2_statement_differs(c[0], c[1]) }
}

test_violation_access_alarm_statement_differs if {
	every c in [
		["ManagePrivateAccessReplicaAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["CreatePrivateAccessReplicaAlarms", {"Condition": {}}],
		["CreatePrivateAccessReplicaAlarms", {"Condition": access_request_tags}],
		["CreatePrivateAccessReplicaAlarms", {"Condition": object.union(access_request_tags, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": "arn:aws:sns:ap-northeast-1:111111111111:itpa*-sandbox-vpce-other"}})}],
		["CreatePrivateAccessReplicaAlarms", {"Condition": object.union(access_request_tags, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": "arn:aws:sns:ap-northeast-1:111111111111:tabp-sandbox-ops-notification"}})}],
		["CreatePrivateAccessReplicaAlarms", {"Condition": object.union(access_request_tags, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": "arn:aws:sns:*:111111111111:*"}})}],
		["CreatePrivateAccessReplicaAlarms", {"Condition": object.union(access_request_tags, {"ForAnyValue:StringLike": {"cloudwatch:AlarmActions": access_topic}})}],
		["CreatePrivateAccessReplicaAlarms", {"Condition": {"StringLike": {run_key: "itae*"}, "StringEquals": {usecase_key: "audit-evidence"}, "ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]}}}],
		["ManagePrivateAccessReplicaAlarms", {"Resource": "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itpa*-sandbox-vpce-*"}],
		["ManagePrivateAccessReplicaAlarms", {"Action": ["cloudwatch:DeleteAlarms", "cloudwatch:PutMetricAlarm"]}],
		["ManagePrivateAccessReplicaAlarms", {"Condition": {}}],
		["ManagePrivateAccessReplicaAlarms", {"Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
	] { access_page_2_statement_differs(c[0], c[1]) }
}

test_violation_access_topic_read_statement_differs if {
	every c in [
		["ReadPrivateAccessReplicaTopic", {"Action": ["sns:GetTopicAttributes", "sns:ListTagsForResource", "sns:SetTopicAttributes"]}],
		["ReadPrivateAccessReplicaTopic", {"Action": ["sns:DeleteTopic", "sns:GetTopicAttributes", "sns:ListTagsForResource"]}],
		["ReadPrivateAccessReplicaTopic", {"Condition": {}}],
		["ReadPrivateAccessReplicaTopic", {"Condition": access_resource_tags}],
		["ReadPrivateAccessReplicaTopic", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadPrivateAccessReplicaTopic", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ReadPrivateAccessReplicaTopic", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}}}],
		["ReadPrivateAccessReplicaTopic", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ReadPrivateAccessReplicaTopic", {"Condition": {"StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadPrivateAccessReplicaTopic", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadPrivateAccessReplicaTopic", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
	] { access_page_2_statement_differs(c[0], c[1]) }
}

test_violation_access_alarm_read_statement_differs if {
	every c in [
		["ReadPrivateAccessReplicaAlarms", {"Action": ["cloudwatch:DeleteAlarms", "cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"]}],
		["ReadPrivateAccessReplicaAlarms", {"Condition": {}}],
		["ReadPrivateAccessReplicaAlarms", {"Condition": access_resource_tags}],
		["ReadPrivateAccessReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadPrivateAccessReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ReadPrivateAccessReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}}}],
		["ReadPrivateAccessReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		["ReadPrivateAccessReplicaAlarms", {"Condition": {"StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadPrivateAccessReplicaAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadPrivateAccessReplicaAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
	] { access_page_2_statement_differs(c[0], c[1]) }
}

# 文を、頁と頁の間、usecase と usecase の間、頁と inline policy の間で移す。
test_violation_access_page_statement_moved if {
	every moved in [create_vpc, manage_network, tag_on_create] {
		msgs := messages_for(access_input(without(access_page_1, moved.Sid), array.concat(access_page_2, [moved])))
		fixture.has(access_page_message("08", 0), msgs)
		fixture.has(access_page_message("07", 1), msgs)
		not fixture.has("[PLAN-INTEG-04]", msgs)
	}

	topic := by_sid(access_page_2, "CreatePrivateAccessReplicaTopic")
	back := messages_for(access_input(array.concat(access_page_1, [topic]), without(access_page_2, topic.Sid)))
	fixture.has(access_page_message("07", 0), back)
	fixture.has(access_page_message("08", 1), back)

	whole := messages_for(access_input(access_page_2, access_page_1))
	fixture.has(access_page_message("07", 0), whole)
	fixture.has(access_page_message("08", 1), whole)

	to_other_usecase := messages_for(fixture.plan(array.concat(base(valid), array.concat([page(0, page_1), page(1, array.concat(page_2, [manage_network])), page(2, without(access_page_1, manage_network.Sid)), page(3, access_page_2), page(4, page_3)], all_attachments))))
	fixture.has(page_message("07", 1), to_other_usecase)
	fixture.has(access_page_message("08", 0), to_other_usecase)

	to_inline := messages_for(fixture.plan(array.concat(base(array.concat(valid, [manage_network])), array.concat([page(0, page_1), page(1, page_2), page(2, without(access_page_1, manage_network.Sid)), page(3, access_page_2), page(4, page_3)], all_attachments))))
	fixture.has(listed_message(manage_network.Sid), to_inline)
	fixture.has(access_page_message("08", 0), to_inline)
}

# Topic と alarm の名前の Resource は、常駐の名前（<project>-）に届く形を受けない。
test_violation_access_page_allow_reaches_resident_topic if {
	every r in [
		"arn:aws:sns:ap-northeast-1:111111111111:tabp-sandbox-ops-notification",
		"arn:aws:sns:ap-northeast-1:111111111111:*",
		"arn:aws:sns:*:111111111111:t*-notify",
	] {
		x := {"Sid": "Reach", "Effect": "Allow", "Action": "sns:GetTopicAttributes", "Resource": r}
		msgs := messages_for(access_input(access_page_1, array.concat(access_page_2, [x])))
		fixture.has(sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が、常駐の名前（tabp-）に届きます", [policy_address, r]), msgs)
	}
}

# --- 04: endpoint の接続先の service（ec2:VpceServiceName） ---

create_endpoint := by_sid(access_page_1, "PrivateAccessReplicaCreateVpcEndpoint")

endpoint_condition(services) := {
	"StringLike": {run_key: "itpa*"},
	"StringEquals": {usecase_key: "private-aws-access", "ec2:VpceServiceName": services},
	"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:run", "tabp:usecase"]},
}

# ec2:CreateVpcEndpoint の文は、StringEquals の ec2:VpceServiceName が、instance の region の5つの service とちょうど同じ。
test_violation_ec2_endpoint_service_condition if {
	every c in [
		access_request_tags,
		endpoint_condition(array.concat(endpoint_services, ["com.amazonaws.ap-northeast-1.ssm"])),
		endpoint_condition(array.concat(endpoint_services, ["com.amazonaws.vpce.ap-northeast-1.vpce-svc-0123456789abcdef0"])),
		endpoint_condition(array.slice(endpoint_services, 0, 4)),
		endpoint_condition(to_region(endpoint_services, "us-east-1")),
		endpoint_condition(array.concat(array.slice(endpoint_services, 0, 4), ["com.amazonaws.us-east-1.secretsmanager"])),
		endpoint_condition(["com.amazonaws.ap-northeast-1.*"]),
		endpoint_condition("*"),
		endpoint_condition([]),
		object.union({"StringLike": {run_key: "itpa*", "ec2:VpceServiceName": endpoint_services}, "StringEquals": {usecase_key: "private-aws-access"}}, tag_keys),
		object.union(access_request_tags, {"ForAnyValue:StringEquals": {"ec2:VpceServiceName": endpoint_services}}),
		object.union(access_request_tags, {"StringEqualsIfExists": {"ec2:VpceServiceName": endpoint_services}}),
	] {
		shape_rejected(set(create_endpoint, {"Condition": c}))
	}

	# ほかの作成の Action は、この key を持たない条件とちょうど同じ。
	every x in [create_subnet, create_vpc] {
		shape_rejected(set(x, {"Condition": access_endpoint_request}))
	}

	# 値の並びは見ない（一覧との違いは 07・08 が見る）。
	reordered := messages_for(access_input(swapped(access_page_1, set(create_endpoint, {"Condition": endpoint_condition(array.reverse(endpoint_services))})), access_page_2))
	not fixture.has("[PLAN-INTEG-04]", reordered)
	fixture.has(access_page_message("07", 0), reordered)
	fixture.has(access_page_message("08", 0), reordered)
}

# 作成の Action の条件で、5つの service は正しいまま、要求の tag の対と aws:TagKeys を欠く・違える・余分に持つ。
test_violation_ec2_endpoint_request_tag_condition if {
	every c in [
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {"ec2:VpceServiceName": endpoint_services}}, tag_keys),
		object.remove(access_endpoint_request, ["StringLike"]),
		object.remove(access_endpoint_request, ["ForAllValues:StringEquals"]),
		object.union({"StringLike": {run_key: "itpa*"}, "StringEquals": {usecase_key: "audit-evidence", "ec2:VpceServiceName": endpoint_services}}, tag_keys),
		object.union({"StringLike": {run_key: "itae*"}, "StringEquals": {usecase_key: "private-aws-access", "ec2:VpceServiceName": endpoint_services}}, tag_keys),
		{"StringEquals": {"ec2:VpceServiceName": endpoint_services}},
		object.union(object.remove(access_endpoint_request, ["ForAllValues:StringEquals"]), {"ForAllValues:StringEquals": {"aws:TagKeys": ["tabp:env", "tabp:run", "tabp:usecase"]}}),
	] {
		shape_rejected(set(create_endpoint, {"Condition": c}))
	}
}

# 3つの形（と endpoint の作成）のどれも、正しい Condition に key を1つ足しただけの文を受けない。
test_violation_ec2_condition_with_extra_key if {
	every x in [create_vpc, create_endpoint, manage_network, tag_on_create] {
		equals := object.union(x.Condition.StringEquals, {"aws:PrincipalAccount": "111111111111"})
		shape_rejected(set(x, {"Condition": object.union(object.remove(x.Condition, ["StringEquals"]), {"StringEquals": equals})}))
		shape_rejected(set(x, {"Condition": object.union(x.Condition, {"Bool": {"aws:SecureTransport": "true"}})}))
		like := object.union(x.Condition.StringLike, {"aws:PrincipalArn": "arn:aws:iam::111111111111:role/*"})
		shape_rejected(set(x, {"Condition": object.union(object.remove(x.Condition, ["StringLike"]), {"StringLike": like})}))
	}
}

# --- 宣言を変えた後の正例 ---

# 文の中の、private-aws-access の接頭辞と、2つの tag の key を置き換える。
redeclared(x) := json.unmarshal(replace(replace(replace(json.marshal(x), "itpa*", "zzpa*"), "tabp:run", "other:run"), "tabp:usecase", "other:usecase"))

# 既定でない接頭辞と tag の key の宣言に合わせた、頁4枚と inline policy の文は、違反なし。
test_pass_access_pages_follow_nondefault_prefix_and_tag_keys if {
	d := object.union(object.remove(decl, ["replica_tags", "replica_usecases"]), {
		"replica_tags": {"run": "other:run", "usecase": "other:usecase"},
		"replica_usecases": object.union(object.remove(decl.replica_usecases, ["private-aws-access"]), {"private-aws-access": {"prefix": "zzpa", "integration_policies": access_page_addresses}}),
	})
	pages := [page(i, redeclared(statements)) | some i, statements in reference_statements]
	inp := fixture.plan(array.concat(base(redeclared(valid)), array.concat(pages, redeclared(all_attachments))))
	count(messages_with_decl(inp, d)) == 0

	# 同じ宣言で、既定の字面のままの文は落ちる（宣言を読んでいる）。
	stale := messages_with_decl(input_with(valid), d)
	fixture.has(ec2_deny_message, stale)
	fixture.has(ec2_shape_message("ManagePrivateAccessReplicaNetwork"), stale)
	fixture.has(access_page_message("07", 1), stale)
}

# --- 10: private-aws-access の頁の付与 ---

plan_with_attachments(attachments) := fixture.plan(array.concat(base(valid), array.concat(raw_pages, attachments)))

full_attachments := array.concat(raw_attachments, [exclusive(integration_name, page_arns)])

any_attach_missing_message(i) := attach_missing_message(i) if i < 6

any_attach_missing_message(i) := sprintf("[PLAN-INTEG-10] 頁 %s（%s）を検証の role（%s）に付ける aws_iam_role_policy_attachment が、ちょうど1つではありません", [ops_addresses[i - 6], ops_arns[i - 6], integration_name]) if {
	i >= 6
	i < 8
}

any_attach_missing_message(8) := sprintf("[PLAN-INTEG-10] 頁 %s（%s）を検証の role（%s）に付ける aws_iam_role_policy_attachment が、ちょうど1つではありません", [st_addresses[0], st_arns[0], integration_name])

# 付与の欠け・重なり。
test_violation_access_page_attachment_count if {
	every i in [2, 3, 5] {
		kept := array.concat([attachment(k, integration_name) | some k in [0, 1, 2, 3, 4, 5]; k != i], [ops_attachment(0), ops_attachment(1), st_attachment, exclusive(integration_name, page_arns)])
		msgs := messages_for(plan_with_attachments(kept))
		fixture.has(attach_missing_message(i), msgs)
		every k in [n | some n in numbers.range(0, 8); n != i] {
			not fixture.has(any_attach_missing_message(k), msgs)
		}
		dup := messages_for(plan_with_attachments(array.concat(full_attachments, [extra_attachment("dup", {"role": integration_name, "policy_arn": page_arns[i]})])))
		fixture.has(attach_missing_message(i), dup)
	}
}

# 頁を、掃除の role・apply の role に付ける、user・group へ配る、ほかの role の排他の集合に入れる。
test_violation_access_page_attached_elsewhere if {
	every after in [{"role": cleanup_name, "policy_arn": page_arns[2]}, {"role": "tabp-sandbox-ci-apply", "policy_arn": page_arns[3]}, {"role": cleanup_name, "policy_arn": page_arns[5]}] {
		msgs := messages_for(plan_with_attachments(array.concat(full_attachments, [extra_attachment("x", after)])))
		fixture.has(sprintf("[PLAN-INTEG-10] %saws_iam_role_policy_attachment.x が、検証の role の頁（%s）を", [prefix, after.policy_arn]), msgs)
		not fixture.has("[PLAN-INTEG-10] 頁 ", msgs)
	}
	every c in [
		["aws_iam_policy_attachment", {"name": "x", "roles": [cleanup_name], "policy_arn": page_arns[2]}],
		["aws_iam_user_policy_attachment", {"user": "x", "policy_arn": page_arns[3]}],
		["aws_iam_group_policy_attachment", {"group": "x", "policy_arn": page_arns[2]}],
	] {
		address := sprintf("%s%s.x", [prefix, c[0]])
		msgs := messages_for(plan_with_attachments(array.concat(full_attachments, [change(address, c[0], c[1])])))
		fixture.has(sprintf("[PLAN-INTEG-10] %s が、検証の role の頁（%s）か", [address, c[1].policy_arn]), msgs)
	}
	other := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.x"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": cleanup_name, "policy_arns": [page_arns[3]]})
	fixture.has(sprintf("[PLAN-INTEG-10] %saws_iam_role_policy_attachments_exclusive.x が、検証の role の頁（%s）を", [prefix, page_arns[3]]), messages_for(plan_with_attachments(array.concat(full_attachments, [other]))))
}

# 排他の付与の集合に、足した usecase の頁を足し忘れた形。
test_violation_integration_exclusive_without_access_pages if {
	five := array.concat([attachment(k, integration_name) | some k in [0, 1, 2, 3, 4, 5]], [ops_attachment(0), ops_attachment(1), st_attachment])
	every arns in [array.slice(page_arns, 0, 2), array.slice(page_arns, 0, 3), array.slice(page_arns, 2, 4), array.slice(page_arns, 0, 5)] {
		msgs := messages_for(plan_with_attachments(array.concat(five, [exclusive(integration_name, arns)])))
		fixture.has(exclusive_message, msgs)
		not fixture.has("[PLAN-INTEG-10] 頁 ", msgs)
	}
}

# --- ops-notification の頁 ---

ops_page_message(n, i) := sprintf("[PLAN-INTEG-%s] %s: 検証の role の usecase ops-notification の %d 枚目", [n, ops_addresses[i], i + 1])

ops_input(first, second) := fixture.plan(array.concat(base(valid), array.concat([page(0, page_1), page(1, page_2), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns), ops_page(0, first), ops_page(1, second), ops_attachment(0), ops_attachment(1)], array.concat(array.concat(access_part, registry_part(page_3)), st_changes))))

test_pass_ops_pages if {
	count(messages_for(ops_input(ops_page_1, ops_page_2))) == 0
}

# 頁の文は、頁ごとに一覧とちょうど同じ。欠けても、ほかの頁へ移っても、違う。
test_violation_ops_page_1_statement_missing if {
	every sid in {s.Sid | some s in ops_page_1} {
		fixture.has(ops_page_message("08", 0), messages_for(ops_input(without(ops_page_1, sid), ops_page_2)))
	}
}

test_violation_ops_page_2_statement_missing if {
	every sid in {s.Sid | some s in ops_page_2} {
		fixture.has(ops_page_message("08", 1), messages_for(ops_input(ops_page_1, without(ops_page_2, sid))))
	}
}

test_violation_ops_statement_moved_between_pages if {
	msgs := messages_for(ops_input(array.concat(ops_page_1, [ops_attach]), without(ops_page_2, "AttachOpsReplicaChatPolicy")))
	fixture.has(ops_page_message("07", 0), msgs)
	fixture.has(ops_page_message("08", 1), msgs)
}

# managed policy の付与は、付ける先・付ける policy・boundary の条件の3つで限った1文だけ。どれを緩めても、一覧の文と違う。
# object.union は Condition の中まで混ぜるので、条件を差し替えるケースは、条件を外した文から組む。
ops_attach_unconditioned := object.remove(ops_attach, ["Condition"])

test_violation_ops_attach_widened if {
	every x in [
		object.union(ops_attach, {"Resource": ops_roles}),
		object.union(ops_attach, {"Resource": "arn:aws:iam::111111111111:role/iton*-sandbox-ops-*"}),
		object.union(ops_attach_unconditioned, {"Condition": {"StringEquals": {"iam:PermissionsBoundary": boundary_arn}}}),
		object.union(ops_attach_unconditioned, {"Condition": {"ArnLike": {"iam:PolicyARN": ops_read_policy}}}),
		object.union(ops_attach_unconditioned, {"Condition": {"ArnLike": {"iam:PolicyARN": "arn:aws:iam::111111111111:policy/iton*"}, "StringEquals": {"iam:PermissionsBoundary": boundary_arn}}}),
		object.union(ops_attach_unconditioned, {"Condition": {"ArnLike": {"iam:PolicyARN": [ops_read_policy, "arn:aws:iam::aws:policy/AdministratorAccess"]}, "StringEquals": {"iam:PermissionsBoundary": boundary_arn}}}),
		ops_attach_unconditioned,
		object.union(ops_attach, {"Action": ["iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePermissionsBoundary"]}),
	] {
		msgs := messages_for(ops_input(ops_page_1, replaced(ops_page_2, "AttachOpsReplicaChatPolicy", x)))
		fixture.has(ops_page_message("07", 1), msgs)
		fixture.has(ops_page_message("08", 1), msgs)
	}
}

# 頁の Allow は、常駐の名前（<project>-）の topic・schedule・Slack の channel の構成に届かない。
test_violation_ops_page_reaches_resident if {
	every r in [
		"arn:aws:sns:ap-northeast-1:111111111111:*",
		"arn:aws:sns:us-east-1:111111111111:tabp-sandbox-ops-notification-us-east-1",
		"arn:aws:scheduler:ap-northeast-1:111111111111:schedule-group/*",
		"arn:aws:scheduler:us-east-1:111111111111:schedule/tabp-sandbox-ops-us-east-1/*",
		"arn:aws:scheduler:ap-northeast-1:111111111111:schedule/iton*-sandbox-ops-heartbeat/tabp-sandbox-ops-heartbeat",
		"arn:aws:scheduler:ap-northeast-1:111111111111:schedule/iton*-sandbox-ops-heartbeat/*",
		"arn:aws:chatbot::111111111111:chat-configuration/slack-channel/*",
	] {
		x := object.union(by_sid(ops_page_1, "ManageOpsReplicaTopics"), {"Resource": r})
		fixture.has(sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が", [policy_address, r]), messages_for(ops_input(replaced(ops_page_1, "ManageOpsReplicaTopics", x), ops_page_2)))
	}
}

# 常駐の topic・schedule・Slack の channel の構成を守る Deny は、inline policy に在る。
test_violation_ops_resident_denial_missing if {
	every c in [["DenyResidentTopics", "topic"], ["DenyResidentSchedules", "schedule"], ["DenyResidentChatConfigurations", "Slack の channel の構成"]] {
		fixture.has(resident_message(c[1]), messages_for(input_with(without(valid, c[0]))))
	}
	every c in [
		["DenyResidentTopics", object.union(topic_denial, {"Resource": "arn:aws:sns:ap-northeast-1:111111111111:tabp-*"})],
		["DenyResidentSchedules", object.union(schedule_denial, {"Resource": "arn:aws:scheduler:*:111111111111:schedule-group/tabp-*"})],
		["DenyResidentChatConfigurations", object.union(chat_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-west-2"}}})],
		["DenyResidentTopics", object.union(topic_denial, {"Action": "sns:DeleteTopic"})],
	] {
		fixture.has("[PLAN-INTEG-01]", messages_for(input_with(replaced(valid, c[0], c[1]))))
	}
}

# 頁の Resource "*" の Action が、実物の宣言（conftest/plan/decl.json の resource_wildcard_actions）に在ること。
test_pass_ops_wildcard_actions_declared if {
	msgs := wildcard.deny with input as fixture.plan([ops_page(0, ops_page_1), ops_page(1, ops_page_2)])
	not fixture.has("[PLAN-IAM-03]", msgs)

	undeclared := wildcard.deny with input as fixture.plan([ops_page(0, ops_page_1)]) with data.policy_plan.resource_wildcard_actions as ["sns:ListTopics"]
	fixture.has("[PLAN-IAM-03]", undeclared)
}

# PassRole は、心拍の role を EventBridge Scheduler へ、channel role を Chatbot へ渡すときだけ。条件を外しても、入れ替えても、一覧の文と違う。
ops_statement(sid) := [s | some s in ops_page_2; s.Sid == sid][0]

test_violation_ops_pass_role_widened if {
	every c in [
		["PassOpsReplicaHeartbeatRole", object.remove(ops_statement("PassOpsReplicaHeartbeatRole"), ["Condition"])],
		["PassOpsReplicaChatRole", object.remove(ops_statement("PassOpsReplicaChatRole"), ["Condition"])],
		["PassOpsReplicaHeartbeatRole", object.union(object.remove(ops_statement("PassOpsReplicaHeartbeatRole"), ["Condition"]), {"Condition": {"StringEquals": {"iam:PassedToService": "chatbot.amazonaws.com"}}})],
		["PassOpsReplicaChatRole", object.union(object.remove(ops_statement("PassOpsReplicaChatRole"), ["Condition"]), {"Condition": {"StringEquals": {"iam:PassedToService": ["chatbot.amazonaws.com", "lambda.amazonaws.com"]}}})],
		["PassOpsReplicaChatRole", object.union(ops_statement("PassOpsReplicaChatRole"), {"Resource": "*"})],
		["PassOpsReplicaHeartbeatRole", object.union(ops_statement("PassOpsReplicaHeartbeatRole"), {"Resource": ops_roles})],
	] {
		msgs := messages_for(ops_input(ops_page_1, replaced(ops_page_2, c[0], c[1])))
		fixture.has(ops_page_message("07", 1), msgs)
		fixture.has(ops_page_message("08", 1), msgs)
	}
}

test_violation_ops_attach_boundary_widened if {
	x := object.union(ops_attach_unconditioned, {"Condition": {"ArnLike": {"iam:PolicyARN": ops_read_policy}, "StringEquals": {"iam:PermissionsBoundary": [boundary_arn, "arn:aws:iam::111111111111:policy/other"]}}})
	msgs := messages_for(ops_input(ops_page_1, replaced(ops_page_2, "AttachOpsReplicaChatPolicy", x)))
	fixture.has(ops_page_message("07", 1), msgs)
	fixture.has(ops_page_message("08", 1), msgs)
}

# 頁の文を inline policy へ移しても、頁の欠けと、inline の一覧の外の文として落ちる。
test_violation_ops_statement_moved_inline if {
	msgs := messages_for(fixture.plan(array.concat(base(array.concat(valid, [ops_attach])), [page(0, page_1), page(1, page_2), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns), ops_page(0, ops_page_1), ops_page(1, without(ops_page_2, "AttachOpsReplicaChatPolicy")), ops_attachment(0), ops_attachment(1)])))
	fixture.has(ops_page_message("08", 1), msgs)
	fixture.has(listed_message("AttachOpsReplicaChatPolicy"), msgs)
}

test_violation_ops_list_region_condition_dropped if {
	every sid in ["SnsListTopics", "SnsListSubscriptions", "SchedulerListScheduleGroups", "SchedulerListSchedules"] {
		s := [x | some x in ops_page_1; x.Sid == sid][0]
		msgs := messages_for(ops_input(replaced(ops_page_1, sid, object.remove(s, ["Condition"])), ops_page_2))
		fixture.has(ops_page_message("07", 0), msgs)
		fixture.has(ops_page_message("08", 0), msgs)
	}
}

# topic の作成と tag 付けは、要求の tag の対と、付けてよい key の閉じで限る。
test_violation_ops_topic_create_condition_differs if {
	every c in [
		{"Condition": {}},
		{"Condition": object.remove(ops_request_tags, ["ForAllValues:StringEquals"])},
		{"Condition": object.remove(ops_request_tags, ["StringEquals"])},
		{"Condition": object.remove(ops_request_tags, ["StringLike"])},
		{"Condition": object.union(ops_request_tags, {"StringEquals": {"aws:RequestTag/tabp:usecase": "private-aws-access"}})},
		{"Condition": object.union(ops_request_tags, {"StringLike": {"aws:RequestTag/tabp:run": "itpa*"}})},
		{"Action": ["sns:CreateTopic", "sns:DeleteTopic", "sns:TagResource"]},
	] {
		msgs := messages_for(ops_input(replaced(ops_page_1, "CreateOpsReplicaTopics", set(by_sid(ops_page_1, "CreateOpsReplicaTopics"), c)), ops_page_2))
		fixture.has(ops_page_message("07", 0), msgs)
		fixture.has(ops_page_message("08", 0), msgs)
	}

	# 作成を条件のない文へ戻す。
	merged := set(object.remove(by_sid(ops_page_1, "ManageOpsReplicaTopics"), ["Condition"]), {"Action": ["sns:CreateTopic", "sns:DeleteTopic", "sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource", "sns:SetTopicAttributes", "sns:TagResource"]})
	back := messages_for(ops_input(replaced(without(ops_page_1, "CreateOpsReplicaTopics"), "ManageOpsReplicaTopics", merged), ops_page_2))
	fixture.has(sprintf("%sの Allow の文（Sid ManageOpsReplicaTopics）が", [ops_page_message("07", 0)]), back)
	fixture.has(sprintf("%sに、決定23 の文（Action %v、Resource %v）がありません", [ops_page_message("08", 0), ["sns:createtopic", "sns:tagresource"], sort(ops_topics)]), back)
}

# 変更と削除を資源の tag の対から外す、別の usecase の対にする、読み取りの文へ移す。読み取りの文の IfExists の対を外す、厳しくする、広げる。
test_violation_ops_topic_change_without_resource_tags if {
	every c in [
		["ManageOpsReplicaTopics", {"Condition": {}}],
		["ManageOpsReplicaTopics", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "ops-notification"}}}],
		["ManageOpsReplicaTopics", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "iton*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ManageOpsReplicaTopics", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "iton*"}}}],
		["ManageOpsReplicaTopics", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ManageOpsReplicaTopics", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "iton*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "ops-notification"}}}],
		["ReadOpsReplicaTopics", {"Action": ["sns:DeleteTopic", "sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"]}],
		["ReadOpsReplicaTopics", {"Action": ["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource", "sns:SetTopicAttributes"]}],
		["ReadOpsReplicaTopics", {"Condition": {}}],
		["ReadOpsReplicaTopics", {"Condition": ops_resource_tags}],
		["ReadOpsReplicaTopics", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "ops-notification"}}}],
		["ReadOpsReplicaTopics", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadOpsReplicaTopics", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "iton*"}}}],
		["ReadOpsReplicaTopics", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "iton*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadOpsReplicaTopics", {"Condition": {"StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "ops-notification"}}}],
		["ReadOpsReplicaTopics", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "iton*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "ops-notification"}}}],
		["ReadOpsReplicaTopics", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "iton*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "ops-notification"}}}],
	] {
		msgs := messages_for(ops_input(replaced(ops_page_1, c[0], set(by_sid(ops_page_1, c[0]), c[1])), ops_page_2))
		fixture.has(ops_page_message("07", 0), msgs)
		fixture.has(ops_page_message("08", 0), msgs)
	}
}

# ops-notification の頁の文は、宣言の接頭辞から組む。
ops_with_prefix(x, to) := json.unmarshal(replace(json.marshal(x), "iton", to))

ops_decl(to) := with_usecases(object.union(object.remove(decl.replica_usecases, ["ops-notification"]), {"ops-notification": {"prefix": to, "integration_policies": ops_addresses}}))

test_pass_ops_prefix_follows_declaration if {
	count(messages_with_decl(ops_input(ops_with_prefix(ops_page_1, "zzon"), ops_with_prefix(ops_page_2, "zzon")), ops_decl("zzon"))) == 0
}

test_violation_ops_prefix_differs_from_declaration if {
	msgs := messages_with_decl(ops_input(ops_page_1, ops_page_2), ops_decl("zzon"))
	every i in [0, 1] {
		fixture.has(ops_page_message("07", i), msgs)
		fixture.has(ops_page_message("08", i), msgs)
	}
}

# 排他の付与の集合と、頁の付与は、4枚の全部を、補わずに見る。
raw_exclusive(arns) := change(sprintf("%saws_iam_role_policy_attachments_exclusive.this[\"%s\"]", [prefix, integration_name]), "aws_iam_role_policy_attachments_exclusive", {"role_name": integration_name, "policy_arns": arns})

raw_pages := [page(0, page_1), page(1, page_2), page(2, access_page_1), page(3, access_page_2), page(4, page_3), page(5, audit_page_3), ops_page(0, ops_page_1), ops_page(1, ops_page_2), st_page(st_page_1)]

raw_attachments := [attachment(0, integration_name), attachment(1, integration_name), attachment(2, integration_name), attachment(3, integration_name), attachment(4, integration_name), attachment(5, integration_name), ops_attachment(0), ops_attachment(1), st_attachment]

all_arns := array.concat(array.concat(page_arns, ops_arns), st_arns)

raw_input(extra) := fixture.plan(array.concat(base(valid), array.concat(raw_pages, extra)))

test_pass_raw_pages_and_attachments if {
	count(messages_for(raw_input(array.concat(raw_attachments, [raw_exclusive(all_arns)])))) == 0
}

test_violation_exclusive_literally_empty if {
	fixture.has(exclusive_message, messages_for(raw_input(array.concat(raw_attachments, [raw_exclusive([])]))))
}

test_violation_exclusive_without_one_ops_page if {
	fixture.has(exclusive_message, messages_for(raw_input(array.concat(raw_attachments, [raw_exclusive(array.concat(page_arns, [ops_arns[0]]))]))))
}

test_violation_two_exclusives_each_complete if {
	second := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.second"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": integration_name, "policy_arns": all_arns})
	fixture.has(exclusive_message, messages_for(raw_input(array.concat(raw_attachments, [raw_exclusive(all_arns), second]))))
}

test_violation_no_attachments_at_all if {
	msgs := messages_for(raw_input([raw_exclusive(all_arns)]))
	every i in numbers.range(0, 8) {
		fixture.has(any_attach_missing_message(i), msgs)
	}
}

# 常駐の schedule を守る Deny は、3つの形（常駐の名前の group・その中の schedule・どの group の中でも常駐の名前の schedule）を全部持つ。
test_violation_ops_schedule_denial_form_dropped if {
	every dropped in schedule_denial.Resource {
		x := object.union(schedule_denial, {"Resource": [r | some r in schedule_denial.Resource; r != dropped]})
		fixture.has(resident_message("schedule"), messages_for(input_with(replaced(valid, "DenyResidentSchedules", x))))
	}
}

# --- ops-notification の頁の、partition と provider のリージョンの組 ---

# aws の外の partition の instance（provider のリージョンもその partition のもの）。first は 1枚目の文。
ops_outside(partition, r, first, second) := in_partition(to_region(fixture.plan(array.concat(base(valid), array.concat(audit_pages_and_attachments, array.concat([ops_page(0, first) | first != null], array.concat([ops_page(1, second) | second != null], array.concat([ops_attachment(0), ops_attachment(1)], st_changes)))))), r), partition)

ops_outside_cases := [["aws-cn", "cn-north-1"], ["aws-us-gov", "us-gov-west-1"]]

test_pass_ops_pages_outside_aws_with_own_region if {
	every c in ops_outside_cases {
		count(messages_for(ops_outside(c[0], c[1], ops_without_east(ops_page_1), ops_page_2))) == 0
	}
}

# us-east-1 の Resource を、1つの文に1つ足しただけでも、その文を名指して落とす。
test_violation_ops_single_east_resource_outside_aws if {
	every c in ops_outside_cases {
		regional := ops_without_east(ops_page_1)
		every sid in ["ManageOpsReplicaTopics", "ManageOpsReplicaKeyAliases", "ManageOpsReplicaScheduleGroups", "ManageOpsReplicaSchedules"] {
			st := [x | some x in regional; x.Sid == sid][0]
			extra := object.union(st, {"Resource": array.concat(st.Resource, [sprintf("arn:aws:sns:us-east-1:111111111111:iton*-sandbox-ops-%s", [lower(sid)])])})
			msgs := messages_for(ops_outside(c[0], c[1], replaced(regional, sid, extra), ops_page_2))
			fixture.has(sprintf("%sの Allow の文（Sid %s）が", [ops_page_message("07", 0), sid]), msgs)
		}

		# topic の文には、us-east-1 の正規の topic の ARN を足す。
		every sid in ["CreateOpsReplicaTopics", "ManageOpsReplicaTopics"] {
			st := [x | some x in regional; x.Sid == sid][0]
			extra := object.union(st, {"Resource": array.concat(st.Resource, [ops_topics[1]])})
			msgs := messages_for(ops_outside(c[0], c[1], replaced(regional, sid, extra), ops_page_2))
			fixture.has(sprintf("%sの Allow の文（Sid %s）が", [ops_page_message("07", 0), sid]), msgs)
		}
	}
}

test_violation_ops_single_east_listing_outside_aws if {
	every c in ops_outside_cases {
		regional := ops_without_east(ops_page_1)
		every sid in ["SnsListTopics", "SnsListSubscriptions", "SchedulerListScheduleGroups", "SchedulerListSchedules"] {
			st := [x | some x in regional; x.Sid == sid][0]
			extra := object.union(object.remove(st, ["Condition"]), {"Condition": {"StringEquals": {"aws:RequestedRegion": ["ap-northeast-1", "us-east-1"]}}})
			msgs := messages_for(ops_outside(c[0], c[1], replaced(regional, sid, extra), ops_page_2))
			fixture.has(sprintf("%sの Allow の文（Sid %s）が", [ops_page_message("07", 0), sid]), msgs)
		}
	}
}

# 頁は、partition に依らず2枚とも要る。1枚ずつ欠けても、その頁を名指して落とす。
ops_page_absent(i) := sprintf("[PLAN-INTEG-09] env sandbox の instance に、宣言の頁 %s がありません", [ops_addresses[i]])

test_violation_ops_page_absent if {
	fixture.has(ops_page_absent(0), messages_for(fixture.plan(array.concat(base(valid), array.concat(audit_pages_and_attachments, [ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1)])))))
	fixture.has(ops_page_absent(1), messages_for(fixture.plan(array.concat(base(valid), array.concat(audit_pages_and_attachments, [ops_page(0, ops_page_1), ops_attachment(0), ops_attachment(1)])))))
	every c in ops_outside_cases {
		fixture.has(ops_page_absent(0), messages_for(ops_outside(c[0], c[1], null, ops_page_2)))
		fixture.has(ops_page_absent(1), messages_for(ops_outside(c[0], c[1], ops_without_east(ops_page_1), null)))
	}
}

# grant の廃止は ECR 経由に限る。条件を外すか、ほかの service を名指すか、鍵の外へ広げると落ちる。
test_violation_registry_page_retire_grant_widened if {
	every x in [
		object.remove(retire_grants, ["Condition"]),
		object.union(retire_grants, {"Condition": {"StringEquals": {"kms:ViaService": "s3.ap-northeast-1.amazonaws.com"}}}),
		object.union(retire_grants, {"Resource": "*"}),
		object.union(retire_grants, {"Action": ["kms:RetireGrant", "kms:RevokeGrant"]}),
		object.union(retire_grants, {"Condition": {"StringEquals": {"kms:ViaService": "ecr.us-east-1.amazonaws.com"}}}),
	] {
		msgs := messages_for(input_with_registry(replaced(page_3, "RetireImageReplicaKeyGrants", x)))
		fixture.has(sprintf("%sの Allow の文（Sid RetireImageReplicaKeyGrants）", [registry_page_message("07")]), msgs)
	}
}

# --- security-tooling の頁 ---

st_page_message(n) := sprintf("[PLAN-INTEG-%s] %s: 検証の role の usecase security-tooling の 1 枚目", [n, st_addresses[0]])

st_input_with(inline, statements) := fixture.plan(array.concat(base(inline), array.concat(audit_pages_and_attachments, [ops_page(0, ops_page_1), ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1), st_page(statements), st_attachment])))

st_input(statements) := st_input_with(valid, statements)

test_pass_st_page if {
	count(messages_for(st_input(st_page_1))) == 0
}

test_violation_st_page_statement_missing if {
	every sid in {s.Sid | some s in st_page_1} {
		fixture.has(st_page_message("08"), messages_for(st_input(without(st_page_1, sid))))
	}
}

# 1枚目の文 sid の欄を patch で置き換えると、07 と 08 の違反が出る。
st_statement_differs(sid, patch) if {
	st := [x | some x in st_page_1; x.Sid == sid][0]
	msgs := messages_for(st_input(replaced(st_page_1, sid, set(st, patch))))
	fixture.has(st_page_message("07"), msgs)
	fixture.has(st_page_message("08"), msgs)
}

# 変更と削除の文を、資源の tag の対から外す、別の usecase の対にする。
test_violation_st_change_without_resource_tags if {
	every c in [
		["ManageFindingReplicaTopicAndAlarms", {"Condition": {}}],
		["ManageFindingReplicaTopicAndAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}}],
		["ManageFindingReplicaTopicAndAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itst*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ManageFindingReplicaTopicAndAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itst*"}}}],
		["ManageFindingReplicaTopicAndAlarms", {"Condition": {"StringEquals": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}}],
		["ManageFindingReplicaTopicAndAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ManageFindingReplicaTopicAndAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itst*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}}],
		["ManageFindingReplicaTopicAndAlarms", {"Action": ["cloudwatch:DeleteAlarms", "sns:DeleteTopic"]}],
		["ManageFindingReplicaTopicAndAlarms", {"Resource": st_alarms}],
	] { st_statement_differs(c[0], c[1]) }
}

# 読み取りの文を、資源の tag の対から外す、別の usecase の対にする。変更と削除の Action を読み取りの文へ移す。
test_violation_st_read_without_resource_tags if {
	every c in [
		["ReadFindingReplicaTopicAndAlarms", {"Action": ["cloudwatch:ListTagsForResource", "sns:DeleteTopic", "sns:GetTopicAttributes", "sns:ListTagsForResource"]}],
		["ReadFindingReplicaTopicAndAlarms", {"Action": ["cloudwatch:ListTagsForResource", "sns:GetTopicAttributes", "sns:ListTagsForResource", "sns:SetTopicAttributes"]}],
		["ReadFindingReplicaTopicAndAlarms", {"Action": ["cloudwatch:DeleteAlarms", "cloudwatch:ListTagsForResource", "sns:GetTopicAttributes", "sns:ListTagsForResource"]}],
		["ReadFindingReplicaTopicAndAlarms", {"Condition": {}}],
		["ReadFindingReplicaTopicAndAlarms", {"Condition": st_resource_tags}],
		["ReadFindingReplicaTopicAndAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}}],
		["ReadFindingReplicaTopicAndAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itpa*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadFindingReplicaTopicAndAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itst*"}}}],
		["ReadFindingReplicaTopicAndAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itst*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "private-aws-access"}}}],
		["ReadFindingReplicaTopicAndAlarms", {"Condition": {"StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}}],
		["ReadFindingReplicaTopicAndAlarms", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "itst*"}, "StringEqualsIfExists": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}}],
		["ReadFindingReplicaTopicAndAlarms", {"Condition": {"StringLikeIfExists": {"aws:ResourceTag/tabp:run": "itst*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "security-tooling"}}}],
	] { st_statement_differs(c[0], c[1]) }
}

st_target_unconditioned := object.remove(st_target, ["Condition"])

test_violation_st_put_targets_widened if {
	every x in [
		st_target_unconditioned,
		object.union(st_target_unconditioned, {"Condition": {"ForAllValues:ArnLike": {"events:TargetArn": [st_topic]}}}),
		object.union(st_target_unconditioned, {"Condition": {"Null": {"events:TargetArn": "false"}}}),
		object.union(st_target_unconditioned, {"Condition": {"ForAllValues:ArnLike": {"events:TargetArn": ["arn:aws:sns:ap-northeast-1:111111111111:*"]}, "Null": {"events:TargetArn": "false"}}}),
		object.union(st_target_unconditioned, {"Condition": {"ForAllValues:ArnLike": {"events:TargetArn": [st_topic, st_queue]}, "Null": {"events:TargetArn": "false"}}}),
		object.union(st_target_unconditioned, {"Condition": {"ForAllValues:ArnLike": {"events:TargetArn": ["arn:aws:sns:ap-northeast-1:111111111111:tabp-security-ops-notification"]}, "Null": {"events:TargetArn": "false"}}}),
		object.union(st_target_unconditioned, {"Condition": {"ForAnyValue:ArnLike": {"events:TargetArn": [st_topic]}, "Null": {"events:TargetArn": "false"}}}),
		object.union(st_target, {"Action": ["events:PutTargets", "events:PutRule"]}),
	] {
		msgs := messages_for(st_input(replaced(st_page_1, "PutFindingReplicaTarget", x)))
		fixture.has(st_page_message("07"), msgs)
		fixture.has(st_page_message("08"), msgs)
	}
}

st_alarms_unconditioned := object.remove(st_create_alarms, ["Condition"])

test_violation_st_alarm_actions_widened if {
	every x in [
		st_alarms_unconditioned,
		object.union(st_alarms_unconditioned, {"Condition": st_request_tags}),
		object.union(st_alarms_unconditioned, {"Condition": object.union(st_request_tags, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": "arn:aws:sns:*"}})}),
		object.union(st_alarms_unconditioned, {"Condition": object.union(st_request_tags, {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": "arn:aws:sns:ap-northeast-1:111111111111:tabp-security-ops-notification"}})}),
		object.union(st_alarms_unconditioned, {"Condition": {"ForAllValues:StringLike": {"cloudwatch:AlarmActions": st_topic}}}),
	] {
		msgs := messages_for(st_input(replaced(st_page_1, "CreateFindingReplicaAlarms", x)))
		fixture.has(st_page_message("07"), msgs)
		fixture.has(st_page_message("08"), msgs)
	}
}

test_violation_st_page_reaches_resident if {
	every c in [
		["ManageFindingReplicaRule", "arn:aws:events:ap-northeast-1:111111111111:rule/tabp-security-sec-guardduty"],
		["ManageFindingReplicaRule", "arn:aws:events:ap-northeast-1:111111111111:rule/*"],
		["PutFindingReplicaTarget", "arn:aws:events:ap-northeast-1:111111111111:rule/tabp-security-sec-guardduty"],
		["ManageFindingReplicaQueue", "arn:aws:sqs:ap-northeast-1:111111111111:tabp-security-sec-guardduty-dlq"],
		["ManageFindingReplicaQueue", "arn:aws:sqs:ap-northeast-1:111111111111:*"],
		["ManageFindingReplicaTopicAndAlarms", "arn:aws:sns:ap-northeast-1:111111111111:tabp-security-ops-notification"],
		["ManageFindingReplicaTopicAndAlarms", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:tabp-security-sec-guardduty-failed"],
		["ReadFindingReplicaTopicAndAlarms", "arn:aws:sns:ap-northeast-1:111111111111:tabp-security-ops-notification"],
		["ReadFindingReplicaTopicAndAlarms", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:tabp-security-sec-guardduty-failed"],
		["ManageFindingReplicaKeyAliases", "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-security-sec-guardduty-dlq"],
	] {
		st := [x | some x in st_page_1; x.Sid == c[0]][0]
		x := object.union(st, {"Resource": c[1]})
		fixture.has(sprintf("[PLAN-INTEG-04] %s: 検証の role の Allow の Resource %s が、常駐の名前（tabp-）に届きます", [policy_address, c[1]]), messages_for(st_input(replaced(st_page_1, c[0], x))))
	}
}

test_violation_st_resident_denial_missing if {
	every c in [["DenyResidentEventRules", "EventBridge の rule"], ["DenyResidentQueues", "SQS の queue"]] {
		fixture.has(resident_message(c[1]), messages_for(input_with(without(valid, c[0]))))
	}
	every c in [
		["DenyResidentEventRules", object.union(events_denial, {"Resource": "arn:aws:events:ap-northeast-1:111111111111:rule/tabp-*"}), "EventBridge の rule"],
		["DenyResidentEventRules", object.union(events_denial, {"Action": ["events:PutTargets", "events:RemoveTargets"]}), "EventBridge の rule"],
		["DenyResidentEventRules", object.union(events_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}), "EventBridge の rule"],
		["DenyResidentQueues", object.union(sqs_denial, {"Resource": "arn:aws:sqs:ap-northeast-1:111111111111:tabp-*"}), "SQS の queue"],
		["DenyResidentQueues", object.union(sqs_denial, {"Action": "sqs:DeleteQueue"}), "SQS の queue"],
	] {
		fixture.has(resident_message(c[2]), messages_for(input_with(replaced(valid, c[0], c[1]))))
	}
}

test_violation_st_resident_denial_moved_to_page if {
	every c in [[events_denial, "EventBridge の rule"], [sqs_denial, "SQS の queue"]] {
		msgs := messages_for(st_input_with(without(valid, c[0].Sid), array.concat(st_page_1, [c[0]])))
		fixture.has(sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文（Sid %s）が在ります", [st_addresses[0], c[0].Sid]), msgs)
		fixture.has(resident_message(c[1]), msgs)
	}
}

test_violation_st_statement_moved_inline if {
	msgs := messages_for(st_input_with(array.concat(valid, [st_target]), without(st_page_1, "PutFindingReplicaTarget")))
	fixture.has(sprintf("[PLAN-INTEG-07] %s: 検証の role の Allow の文（Sid PutFindingReplicaTarget）が", [policy_address]), msgs)
	fixture.has(sprintf("%sに、決定23 の文（Action %v、Resource %v）がありません", [st_page_message("08"), ["events:puttargets"], [st_rule]]), msgs)
}

st_decl(to) := with_usecases(object.union(object.remove(decl.replica_usecases, ["security-tooling"]), {"security-tooling": {"prefix": to, "integration_policies": st_addresses}}))

test_pass_st_prefix_follows_declaration if {
	count(messages_with_decl(st_input(json.unmarshal(replace(json.marshal(st_page_1), "itst", "zzst"))), st_decl("zzst"))) == 0
}

test_violation_st_prefix_differs_from_declaration if {
	msgs := messages_with_decl(st_input(st_page_1), st_decl("zzst"))
	fixture.has(st_page_message("07"), msgs)
	fixture.has(st_page_message("08"), msgs)
}

test_pass_st_wildcard_actions_declared if {
	msgs := wildcard.deny with input as fixture.plan([st_page(st_page_1)])
	not fixture.has("[PLAN-IAM-03]", msgs)
	every a in ["events:ListRules", "sqs:ListQueues"] {
		undeclared := wildcard.deny with input as fixture.plan([st_page(st_page_1)]) with data.policy_plan.resource_wildcard_actions as [x | some x in ["events:ListRules", "sqs:ListQueues"]; x != a]
		fixture.has("[PLAN-IAM-03]", undeclared)
	}
}

test_violation_exclusive_without_st_page if {
	fixture.has(exclusive_message, messages_for(raw_input(array.concat(raw_attachments, [raw_exclusive(array.concat(page_arns, ops_arns))]))))
}

st_rule_and_queue_creates := {"CreateFindingReplicaRule": st_create_rule, "CreateFindingReplicaQueue": st_create_queue}

test_violation_st_create_rule_or_queue_widened if {
	every sid, st in st_rule_and_queue_creates {
		unconditioned := object.remove(st, ["Condition"])
		every x in [
			unconditioned,
			object.union(unconditioned, {"Condition": object.remove(st_request_tags, ["ForAllValues:StringEquals"])}),
			object.union(unconditioned, {"Condition": object.union(st_request_tags, {"StringEquals": {"aws:RequestTag/tabp:usecase": "ops-notification"}})}),
			object.union(unconditioned, {"Condition": object.union(st_request_tags, {"StringLike": {"aws:RequestTag/tabp:run": "*"}})}),
		] {
			msgs := messages_for(st_input(replaced(st_page_1, sid, x)))
			fixture.has(sprintf("%sの Allow の文（Sid %s）が", [st_page_message("07"), sid]), msgs)
			fixture.has(sprintf("%sに、決定23 の文（Action %v、Resource %v）がありません", [st_page_message("08"), sort([lower(a) | some a in st.Action]), [st.Resource]]), msgs)
		}
	}
}

test_violation_st_list_region_condition if {
	every c in [["EventsListRules", "events:listrules"], ["SqsListQueues", "sqs:listqueues"]] {
		st := [x | some x in st_page_1; x.Sid == c[0]][0]
		every x in [
			object.remove(st, ["Condition"]),
			object.union(st, {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-west-2"}}}),
			object.union(st, {"Condition": {"StringEquals": {"aws:RequestedRegion": ["ap-northeast-1", "us-east-1"]}}}),
		] {
			msgs := messages_for(st_input(replaced(st_page_1, c[0], x)))
			fixture.has(sprintf("%sの Allow の文（Sid %s）が", [st_page_message("07"), c[0]]), msgs)
			fixture.has(sprintf("%sに、決定23 の文（Action %v、Resource %v）がありません", [st_page_message("08"), [c[1]], ["*"]]), msgs)
		}
	}
}

test_violation_st_page_absent_or_unreadable if {
	absent := fixture.plan(array.concat(base(valid), array.concat(audit_pages_and_attachments, [ops_page(0, ops_page_1), ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1), st_attachment])))
	fixture.has(sprintf("[PLAN-INTEG-09] env sandbox の instance に、宣言の頁 %s がありません", [st_addresses[0]]), messages_for(absent))
	every doc in ["", "{", json.marshal({"Statement": []})] {
		broken := change(st_addresses[0], "aws_iam_policy", {"name": st_names[0], "arn": st_arns[0], "policy": doc})
		msgs := messages_for(fixture.plan(array.concat(base(valid), array.concat(audit_pages_and_attachments, [ops_page(0, ops_page_1), ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1), broken, st_attachment]))))
		fixture.has(sprintf("[PLAN-INTEG-09] %s の文書が読めないか、文を持ちません", [st_addresses[0]]), msgs)
	}
}

test_violation_st_declaration_missing if {
	without_key := with_usecases(object.remove(decl.replica_usecases, ["security-tooling"]))
	fixture.has(sprintf("[PLAN-INTEG-00] %s: 検証の role の文の一覧を組めません", [policy_address]), messages_with_decl(st_input(st_page_1), without_key))
	every c in [{"prefix": "itst"}, {"prefix": "itst", "integration_policies": []}] {
		d := with_usecases(object.union(object.remove(decl.replica_usecases, ["security-tooling"]), {"security-tooling": c}))
		fixture.has("[PLAN-INTEG-09] data.policy_plan.deployment_identity.replica_usecases の security-tooling の integration_policies が", messages_with_decl(st_input(st_page_1), d))
	}
}

custom_bus_message := sprintf("[PLAN-INTEG-01] %s: 検証の role が、custom event bus の rule（arn:aws:events:*:111111111111:rule/*/*）へのすべての Action を", [policy_address])

# Deny の有無だけを検査すると、inline から頁に移した文を見逃す。
test_violation_custom_bus_denial_missing_or_weakened if {
	fixture.has(custom_bus_message, messages_for(input_with(without(valid, "DenyCustomBusRules"))))
	every x in [
		object.union(custom_bus_denial, {"Resource": "arn:aws:events:ap-northeast-1:111111111111:rule/*/*"}),
		object.union(custom_bus_denial, {"Resource": "arn:aws:events:*:111111111111:rule/default/*"}),
		object.union(custom_bus_denial, {"Action": ["events:PutRule", "events:DeleteRule"]}),
		object.union(custom_bus_denial, {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}),
	] {
		fixture.has(custom_bus_message, messages_for(input_with(replaced(valid, "DenyCustomBusRules", x))))
	}
	msgs := messages_for(st_input_with(without(valid, "DenyCustomBusRules"), array.concat(st_page_1, [custom_bus_denial])))
	fixture.has(sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文（Sid DenyCustomBusRules）が在ります", [st_addresses[0]]), msgs)
	fixture.has(custom_bus_message, msgs)
}

closed_set_message(label) := sprintf("[PLAN-INTEG-01] %s: 検証の role の inline policy の Deny（%s）が、決定23 の Deny の一覧のどの文とも", [policy_address, label])

outside_closed_set(msgs) := {m | some m in msgs; not startswith(m, sprintf("[PLAN-INTEG-01] %s: 検証の role の inline policy", [policy_address]))}

# 常駐 ARN の有無だけを検査すると、同じ Deny に複製 ARN を足しても通る。
test_violation_denial_widened_to_replica if {
	every c in [
		[events_denial, st_rule],
		[sqs_denial, st_queue],
		[topic_denial, st_queue],
		[alarm_denial, "arn:aws:cloudwatch:*:111111111111:alarm:itst*"],
		[d2, "arn:aws:kms:ap-northeast-1:111111111111:alias/itst*-security-ops-notification"],
	] {
		x := object.union(c[0], {"Resource": array.concat(lib_as_array(c[0].Resource), [c[1]])})
		fixture.has(closed_set_message(sprintf("Sid %s", [c[0].Sid])), messages_for(input_with(replaced(valid, c[0].Sid, x))))
	}
}

lib_as_array(x) := x if is_array(x)

lib_as_array(x) := [x] if not is_array(x)

# 鍵の lockout の迂回の Deny（Resource "*"）は一覧の文で、同じ Resource "*" の別の Deny は一覧の外。
test_violation_wildcard_resource_denial_outside_list if {
	count(messages_for(input_with(valid))) == 0
	x := {"Sid": "DenyRuleDeletion", "Effect": "Deny", "Action": "events:DeleteRule", "Resource": "*"}
	fixture.has(closed_set_message("Sid DenyRuleDeletion"), messages_for(input_with(array.concat(valid, [x]))))
}

# 具体の run の ARN を拒む Deny は、Sid が新しくても無くても一覧の外。常駐の具体の ARN を拒む Deny も一覧の外だが、
# 常駐の Deny の欠けとしては読まない。
test_violation_denial_on_concrete_run_arn if {
	run_rule := "arn:aws:events:ap-northeast-1:111111111111:rule/itst12345-security-sec-guardduty"
	with_sid := {"Sid": "DenyOneRun", "Effect": "Deny", "Action": "events:DeleteRule", "Resource": run_rule}
	fixture.has(closed_set_message("Sid DenyOneRun"), messages_for(input_with(array.concat(valid, [with_sid]))))
	no_sid := object.remove(with_sid, ["Sid"])
	fixture.has(closed_set_message(sprintf("Sid の無い %d 番目の文", [count(valid) + 1])), messages_for(input_with(array.concat(valid, [no_sid]))))
	resident := object.union(with_sid, {"Resource": "arn:aws:events:ap-northeast-1:111111111111:rule/tabp-security-sec-guardduty"})
	msgs := messages_for(input_with(array.concat(valid, [resident])))
	fixture.has(closed_set_message("Sid DenyOneRun"), msgs)
	not fixture.has(resident_message("EventBridge の rule"), msgs)
}

# NotResource の Deny は一覧に無い。
test_violation_not_resource_denial if {
	x := {"Sid": "DenyQueueDeletion", "Effect": "Deny", "Action": "sqs:DeleteQueue", "NotResource": "arn:aws:sqs:*:111111111111:tabp-security-sec-guardduty-dlq"}
	fixture.has(closed_set_message("Sid DenyQueueDeletion"), messages_for(input_with(array.concat(valid, [x]))))
}

# Action の "?" は "*" の1文字に当たるが、すべての Action ではない。
test_violation_denial_action_not_all if {
	fixture.has(custom_bus_message, messages_for(input_with(replaced(valid, "DenyCustomBusRules", object.union(custom_bus_denial, {"Action": "?"})))))
	every c in [[events_denial, "EventBridge の rule"], [sqs_denial, "SQS の queue"]] {
		fixture.has(resident_message(c[1]), messages_for(input_with(replaced(valid, c[0].Sid, object.union(c[0], {"Action": "?"})))))
	}
}

# custom event bus の Deny の Resource はちょうど rule/*/* だけ。default bus の複製の rule を足すと、複製を作れない。
test_violation_custom_bus_denial_widened_to_default_bus if {
	x := object.union(custom_bus_denial, {"Resource": [custom_bus_denial.Resource, st_rule]})
	msgs := messages_for(input_with(replaced(valid, "DenyCustomBusRules", x)))
	fixture.has(custom_bus_message, msgs)
	fixture.has(closed_set_message("Sid DenyCustomBusRules"), msgs)
}

lockout_missing_message := sprintf("[PLAN-INTEG-01] %s: 検証の role の inline policy に、決定23 の Deny（Action [\"kms:createkey\", \"kms:putkeypolicy\"]", [policy_address])

test_violation_lockout_denial_missing if {
	fixture.has(lockout_missing_message, messages_for(input_with(without(valid, "DenyLockoutSafetyBypass"))))
	not fixture.has(lockout_missing_message, messages_for(input_with(valid)))
}

# 条件だけを外した同じ Action・Resource の文は、無条件に鍵の作成を拒むので一覧の外。
test_violation_lockout_copy_without_condition if {
	x := object.union(object.remove(lockout_denial, ["Condition"]), {"Sid": "DenyKeyCreation"})
	msgs := messages_for(input_with(array.concat(valid, [x])))
	fixture.has(closed_set_message("Sid DenyKeyCreation"), msgs)
	not fixture.has(closed_set_message("Sid DenyLockoutSafetyBypass"), msgs)
}

# 一覧の文に NotResource だけを足すと一覧の外。
test_violation_canonical_denial_with_not_resource if {
	x := object.union(sqs_denial, {"NotResource": "arn:aws:sqs:*:111111111111:tabp-keep"})
	msgs := messages_for(input_with(replaced(valid, "DenyResidentQueues", x)))
	fixture.has(closed_set_message("Sid DenyResidentQueues"), msgs)
	fixture.has(sprintf("[PLAN-INTEG-01] %s: 検証の role の inline policy に、決定23 の Deny（Action [\"*\"]、NotAction []、Resource [\"arn:aws:sqs:*:111111111111:tabp-*\"]", [policy_address]), msgs)
}

# 正規の lockout の Deny を、条件だけを外した文に差し替えると、一覧の外であり、正規の文の欠けでもある。
test_violation_lockout_replaced_by_copy_without_condition if {
	x := object.remove(lockout_denial, ["Condition"])
	msgs := messages_for(input_with(replaced(valid, "DenyLockoutSafetyBypass", x)))
	fixture.has(closed_set_message("Sid DenyLockoutSafetyBypass"), msgs)
	fixture.has(lockout_missing_message, msgs)
}

# 正規の lockout の Deny を inline から頁へ移すと、頁の Allow でない文であり、inline の欠けでもある。
test_violation_lockout_moved_to_page if {
	msgs := messages_for(st_input_with(without(valid, "DenyLockoutSafetyBypass"), array.concat(st_page_1, [lockout_denial])))
	fixture.has(sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文（Sid DenyLockoutSafetyBypass）が在ります", [st_addresses[0]]), msgs)
	fixture.has(lockout_missing_message, msgs)
}
