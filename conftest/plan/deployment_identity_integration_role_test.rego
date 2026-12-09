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
		"audit-evidence": {"prefix": "itae", "integration_policies": page_addresses},
		"account-baseline": {"prefix": "itab"},
		"ops-notification": {"prefix": "iton", "integration_policies": ops_addresses},
	},
}

prefix := "module.deployment_identity.module.github_oidc."

page_addresses := [
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-audit-evidence\"]",
	"module.deployment_identity.module.github_oidc.aws_iam_policy.replica[\"integration-audit-evidence-2\"]",
]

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

topic_denial := {"Sid": "DenyResidentTopics", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:sns:*:111111111111:tabp-*"}

schedule_denial := {"Sid": "DenyResidentSchedules", "Effect": "Deny", "Action": "*", "Resource": ["arn:aws:scheduler:*:111111111111:schedule-group/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/*/tabp-*"]}

chat_denial := {"Sid": "DenyResidentChatConfigurations", "Effect": "Deny", "Action": "*", "Resource": "arn:aws:chatbot:*:111111111111:chat-configuration/slack-channel/tabp-*"}

valid := [create_buckets, s3_allow, objects_allow, list_buckets, s3_denial, create_keys, key_allow, alias_allow, read_keys, list_keys, list_aliases, d1, d2, create_role, manage_roles, list_roles, iam_denial, logs_denial, alarm_denial, trail_denial, topic_denial, schedule_denial, chat_denial]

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
]

request_tags := {"StringLike": {"aws:RequestTag/tabp:run": "itae*"}, "StringEquals": {"aws:RequestTag/tabp:usecase": "audit-evidence"}}

resource_tags := {"StringLike": {"aws:ResourceTag/tabp:run": "itae*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}

page_2 := array.concat(
	[
		{"Sid": "ManageAuditReplicaLogGroups", "Effect": "Allow", "Action": ["logs:AssociateKmsKey", "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:DeleteRetentionPolicy", "logs:DisassociateKmsKey", "logs:ListTagsForResource", "logs:PutLogGroupDeletionProtection", "logs:PutRetentionPolicy", "logs:TagResource"], "Resource": [log_group, concat("", [log_group, ":*"])]},
		{"Sid": "PutAuditReplicaDeliverySources", "Effect": "Allow", "Action": "logs:PutDeliverySource", "Resource": sources, "Condition": {"ForAllValues:ArnLike": {"logs:LogGeneratingResourceArns": [vault, landing]}, "Null": {"logs:LogGeneratingResourceArns": "false"}}},
		{"Sid": "PutAuditReplicaDeliveryDestination", "Effect": "Allow", "Action": "logs:PutDeliveryDestination", "Resource": destination, "Condition": {"ArnLike": {"logs:DeliveryDestinationResourceArn": log_group}}},
		{"Sid": "ManageAuditReplicaDeliveryEnds", "Effect": "Allow", "Action": ["logs:DeleteDeliveryDestination", "logs:DeleteDeliverySource", "logs:GetDeliveryDestination", "logs:GetDeliverySource", "logs:ListTagsForResource", "logs:TagResource"], "Resource": array.concat(sources, [destination])},
		{"Sid": "CreateAuditReplicaDeliveries", "Effect": "Allow", "Action": "logs:CreateDelivery", "Resource": deliveries, "Condition": request_tags},
		{"Sid": "ManageAuditReplicaDeliveries", "Effect": "Allow", "Action": ["logs:DeleteDelivery", "logs:GetDelivery", "logs:ListTagsForResource", "logs:UpdateDeliveryConfiguration"], "Resource": deliveries, "Condition": resource_tags},
		{"Sid": "ManageAuditReplicaAlarms", "Effect": "Allow", "Action": ["cloudwatch:DeleteAlarms", "cloudwatch:ListTagsForResource", "cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"], "Resource": ["arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-failed", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-delayed"]},
		{"Sid": "ManageAuditReplicaTrail", "Effect": "Allow", "Action": ["cloudtrail:AddTags", "cloudtrail:CreateTrail", "cloudtrail:DeleteTrail", "cloudtrail:GetTrailStatus", "cloudtrail:ListTags", "cloudtrail:StartLogging"], "Resource": "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/itae*-sandbox-audit-it"},
		{"Sid": "LogsPutResourcePolicy", "Effect": "Allow", "Action": "logs:PutResourcePolicy", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
		{"Sid": "LogsDeleteResourcePolicy", "Effect": "Allow", "Action": "logs:DeleteResourcePolicy", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
		{"Sid": "LogsDescribeDeliverySources", "Effect": "Allow", "Action": "logs:DescribeDeliverySources", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
		{"Sid": "LogsDescribeDeliveryDestinations", "Effect": "Allow", "Action": "logs:DescribeDeliveryDestinations", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}},
		{"Sid": "CloudwatchDescribeAlarms", "Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:*"},
	],
	[{"Sid": sprintf("Unscoped%d", [i]), "Effect": "Allow", "Action": a, "Resource": "*"} |
		some i, a in ["logs:DescribeLogGroups", "logs:DescribeResourcePolicies", "cloudtrail:DescribeTrails"]
	],
)

page_names := ["tabp-sandbox-ci-integration-audit-evidence", "tabp-sandbox-ci-integration-audit-evidence-2"]

page_arns := [sprintf("arn:aws:iam::111111111111:policy/%s", [n]) | some n in page_names]

page(i, statements) := change(page_addresses[i], "aws_iam_policy", {"name": page_names[i], "arn": page_arns[i], "policy": json.marshal({"Statement": statements})})

attachment(i, role_name) := change(sprintf("%saws_iam_role_policy_attachment.replica[\"%d\"]", [prefix, i]), "aws_iam_role_policy_attachment", {"role": role_name, "policy_arn": page_arns[i]})

exclusive(role_name, arns) := change(sprintf("%saws_iam_role_policy_attachments_exclusive.this[\"%s\"]", [prefix, role_name]), "aws_iam_role_policy_attachments_exclusive", {"role_name": role_name, "policy_arns": exclusive_arns(role_name, arns)})

integration_name := "tabp-sandbox-ci-integration"

pages_and_attachments := array.concat([page(0, page_1), page(1, page_2), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns)], ops_changes)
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

ops_page_1 := [
	{"Sid": "ManageOpsReplicaTopics", "Effect": "Allow", "Action": ["sns:CreateTopic", "sns:DeleteTopic", "sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource", "sns:SetTopicAttributes", "sns:TagResource"], "Resource": ["arn:aws:sns:ap-northeast-1:111111111111:iton*-sandbox-ops-notification", "arn:aws:sns:us-east-1:111111111111:iton*-sandbox-ops-notification-us-east-1"]},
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

# ops-notification の頁と、その付与。audit-evidence の頁を差し替えるケースが、ops-notification の頁を名指さずに済むよう、既定で足す。
ops_changes := [ops_page(0, ops_page_1), ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1)]

# 検証の role の排他の付与の集合は、すべての頁を持つ。ケースが渡すのは audit-evidence の頁の分で、ops-notification の頁は足す。
exclusive_arns(role_name, arns) := array.concat(arns, ops_arns) if role_name == integration_name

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

input_with_pages(extra) := fixture.plan(array.concat(base(valid), array.concat(extra, ops_changes)))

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
	msgs := wildcard.deny with input as fixture.plan([page(0, page_1), page(1, page_2)])
	not fixture.has("[PLAN-IAM-03]", msgs)

	undeclared := wildcard.deny with input as fixture.plan([page(1, page_2)]) with data.policy_plan.resource_wildcard_actions as ["logs:DescribeLogGroups"]
	fixture.has("[PLAN-IAM-03]", undeclared)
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
		{"Sid": "ReadRepositories", "Effect": "Allow", "Action": "ecr:DescribeRepositories", "Resource": "arn:aws:ecr:ap-northeast-1:111111111111:repository/*"},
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
	count(messages_for(fixture.plan(array.concat([role, policy(to_region(valid, "us-east-1")), boundary([blanket_denial]), to_region(plan_policy, "us-east-1")], [page(0, to_region(page_1, "us-east-1")), page(1, to_region(page_2, "us-east-1")), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns), ops_page(0, ops_in_east(ops_page_1)), ops_page(1, ops_in_east(ops_page_2)), ops_attachment(0), ops_attachment(1)])))) == 0
}

# provider のリージョンが us-east-1 の instance の ops-notification の頁。2つの region の文の region が同じになり、一覧の条件は1つの値を持つ。
ops_in_east(x) := json.unmarshal(replace(json.marshal(to_region(x, "us-east-1")), `["us-east-1","us-east-1"]`, `["us-east-1"]`))

# 一覧の条件が us-east-1 を2回持つ頁（provider のリージョンを写しただけの形）は、一覧の文と違う。
test_violation_ops_list_regions_not_deduplicated_in_east if {
	msgs := messages_for(fixture.plan(array.concat([role, policy(to_region(valid, "us-east-1")), boundary([blanket_denial]), to_region(plan_policy, "us-east-1")], [page(0, to_region(page_1, "us-east-1")), page(1, to_region(page_2, "us-east-1")), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns), ops_page(0, to_region(ops_page_1, "us-east-1")), ops_page(1, ops_in_east(ops_page_2)), ops_attachment(0), ops_attachment(1)])))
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

audit_pages_and_attachments := [page(0, page_1), page(1, page_2), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns)]

outside_aws(first, partition) := in_partition(fixture.plan(array.concat(base(valid), array.concat(audit_pages_and_attachments, [ops_page(0, first), ops_page(1, ops_page_2), ops_attachment(0), ops_attachment(1)]))), partition)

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

# aws の外の instance でも、頁の文を inline policy へ置けば、一覧の外の文として落ちる。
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

page_message(n, i) := sprintf("[PLAN-INTEG-%s] %s: 検証の role の usecase audit-evidence の %d 枚目", [n, page_addresses[i], i + 1])

page_decl_message := "[PLAN-INTEG-09] data.policy_plan.deployment_identity.replica_usecases の audit-evidence の integration_policies が"

with_pages(extra) := input_with_pages(extra)

# object.union は入れ子の object を混ぜるので、key ごと置き換える。
set(s, patch) := object.union(object.remove(s, object.keys(patch)), patch)

with_audit(c) := with_usecases(object.union(object.remove(decl.replica_usecases, ["audit-evidence"]), {"audit-evidence": c}))

attachments_ok := [attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns)]

test_violation_page_1_statement_missing if {
	count(page_1) == 11
	every sid in [s.Sid | some s in page_1] {
		fixture.has(page_message("08", 0), messages_for(with_pages(array.concat([page(0, without(page_1, sid)), page(1, page_2)], attachments_ok))))
	}
}

test_violation_page_2_statement_missing if {
	count(page_2) == 16
	every sid in [s.Sid | some s in page_2] {
		fixture.has(page_message("08", 1), messages_for(with_pages(array.concat([page(0, page_1), page(1, without(page_2, sid))], attachments_ok))))
	}
}

test_violation_page_statement_differs if {
	every c in [
		[0, "PassAuditReplicaReplicationRole", {"Resource": audit_roles}],
		[0, "PassAuditReplicaReplicationRole", {"Condition": {"StringEquals": {"iam:PassedToService": "batchoperations.s3.amazonaws.com"}}}],
		[0, "WriteAuditReplicaRoles", {"Action": ["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy", "iam:PutRolePermissionsBoundary"]}],
		[0, "GovernAuditReplicaVaultObjects", {"Resource": [concat("", [vault, "/*"]), concat("", [landing, "/*"])]}],
		[0, "ManageAuditReplicaObjects", {"Condition": {}}],
		[0, "ConfigureAuditReplicaVault", {"Resource": [vault, landing]}],
		[0, "ManageAuditReplicaBuckets", {"Condition": {}}],
		[0, "AllowAuditReplicaLogDelivery", {"Condition": owned}],
		[1, "LogsPutResourcePolicy", {"Condition": {}}],
		[1, "LogsPutResourcePolicy", {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}],
		[1, "LogsDescribeDeliverySources", {"Condition": {}}],
		[1, "LogsDescribeDeliveryDestinations", {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}],
		[1, "CloudwatchDescribeAlarms", {"Resource": "*"}],
		[1, "CloudwatchDescribeAlarms", {"Condition": {"StringEquals": {"aws:RequestedRegion": "ap-northeast-1"}}}],
		[1, "ManageAuditReplicaDeliveryEnds", {"Action": ["logs:DeleteDeliveryDestination", "logs:DeleteDeliverySource", "logs:GetDeliveryDestination", "logs:GetDeliverySource", "logs:ListTagsForResource"]}],
		[1, "ManageAuditReplicaAlarms", {"Action": ["cloudwatch:DeleteAlarms", "cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource", "cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"]}],
		[1, "ManageAuditReplicaDeliveries", {"Condition": {}}],
		[1, "ManageAuditReplicaDeliveries", {"Condition": {"StringLike": {"aws:ResourceTag/tabp:run": "it*"}, "StringEquals": {"aws:ResourceTag/tabp:usecase": "audit-evidence"}}}],
		[1, "CreateAuditReplicaDeliveries", {"Condition": {"StringLike": {"aws:RequestTag/tabp:run": "itae*"}}}],
		[1, "PutAuditReplicaDeliverySources", {"Condition": {"ForAllValues:ArnLike": {"logs:LogGeneratingResourceArns": [vault, landing]}}}],
		[1, "ManageAuditReplicaAlarms", {"Resource": "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-*"}],
	] {
		src := [page_1, page_2][c[0]]
		changed := [x | some s in src; x := set(s, [{}, c[2]][to_number(s.Sid == c[1])])]
		ps := [[page(0, changed), page(1, page_2)], [page(0, page_1), page(1, changed)]][c[0]]
		msgs := messages_for(with_pages(array.concat(ps, attachments_ok)))
		fixture.has(page_message("07", c[0]), msgs)
		fixture.has(page_message("08", c[0]), msgs)
	}
}

test_violation_statement_moved_between_documents if {
	swapped := messages_for(with_pages(array.concat([page(0, page_2), page(1, page_1)], attachments_ok)))
	fixture.has(page_message("07", 0), swapped)
	fixture.has(page_message("08", 1), swapped)

	moved := page_1[10]
	to_inline := messages_for(fixture.plan(array.concat(base(array.concat(valid, [moved])), array.concat([page(0, without(page_1, moved.Sid)), page(1, page_2)], attachments_ok))))
	fixture.has(listed_message(moved.Sid), to_inline)
	fixture.has(page_message("08", 0), to_inline)

	to_page := messages_for(fixture.plan(array.concat(base(without(valid, "IamListRoles")), array.concat([page(0, array.concat(page_1, [list_roles])), page(1, page_2)], attachments_ok))))
	fixture.has(missing_message_08, to_page)
	fixture.has(page_message("07", 0), to_page)
}

# 頁の宣言が壊れても、頁の文を何も見ずに通らず、09 で落ちる。
test_violation_pages_declaration_degenerate if {
	every c in [
		{"prefix": "itae"},
		{"prefix": "itae", "integration_policies": []},
		{"prefix": "itae", "integration_policies": [page_addresses[0]]},
		{"prefix": "itae", "integration_policies": [page_addresses[0], page_addresses[0]]},
		{"prefix": "itae", "integration_policies": [page_addresses[0], "module.other.aws_iam_policy.replica[\"x\"]"]},
		{"prefix": "itae", "integration_policies": page_addresses[0]},
		{"prefix": "itae", "integration_policies": array.concat(page_addresses, [concat("", [prefix, "aws_iam_policy.replica[\"integration-audit-evidence-3\"]"])])},
	] {
		fixture.has(page_decl_message, messages_with_decl(input_with(valid), with_audit(c)))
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

test_violation_page_document_degenerate if {
	missing := messages_for(with_pages(array.concat([page(0, page_1)], attachments_ok)))
	fixture.has(sprintf("[PLAN-INTEG-09] env sandbox の instance に、宣言の頁 %s がありません", [page_addresses[1]]), missing)

	empty := messages_for(with_pages(array.concat([page(0, page_1), page(1, [])], attachments_ok)))
	fixture.has(sprintf("[PLAN-INTEG-09] %s の文書が読めないか、文を持ちません", [page_addresses[1]]), empty)

	unreadable := messages_for(with_pages(array.concat([page(0, page_1), change(page_addresses[1], "aws_iam_policy", {"name": page_names[1], "arn": page_arns[1], "policy": "{"})], attachments_ok)))
	fixture.has(sprintf("[PLAN-INTEG-09] %s の文書が読めないか、文を持ちません", [page_addresses[1]]), unreadable)

	with_deny := messages_for(with_pages(array.concat([page(0, array.concat(page_1, [logs_denial])), page(1, page_2)], attachments_ok)))
	fixture.has(sprintf("[PLAN-INTEG-09] %s: 頁に Allow でない文", [page_addresses[0]]), with_deny)

	every after in [
		{"name": "tabp-sandbox-ci-integration-other", "arn": page_arns[0], "policy": json.marshal({"Statement": page_1})},
		{"name": page_names[0], "arn": page_arns[1], "policy": json.marshal({"Statement": page_1})},
		{"name": page_names[0], "policy": json.marshal({"Statement": page_1})},
	] {
		msgs := messages_for(with_pages(array.concat([change(page_addresses[0], "aws_iam_policy", after), page(1, page_2)], attachments_ok)))
		fixture.has(sprintf("[PLAN-INTEG-09] %s の name か arn が", [page_addresses[0]]), msgs)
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
	two := [attachment(0, integration_name), attachment(1, integration_name)]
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
	third := concat("", [prefix, "aws_iam_policy.replica[\"integration-audit-evidence-3\"]"])
	d := with_audit({"prefix": "itae", "integration_policies": array.concat(page_addresses, [third])})
	msgs := p.deny with input as input_with(valid) with data.policy_plan as with_decl(d) with data.plan.lib.instance_env as "sandbox" with p.managed_pages as {"audit-evidence": 3}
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
		changed := [x | some s in page_2; x := set(s, [{}, c[0]][to_number(s.Sid == "CloudwatchDescribeAlarms")])]
		msgs := messages_for(with_pages(array.concat([page(0, page_1), page(1, changed)], attachments_ok)))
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
	in_page := fixture.plan(array.concat(base(without(valid, "DenyResidentTrails")), array.concat([page(0, array.concat(page_1, [trail_denial])), page(1, page_2)], attachments_ok)))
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
		object.union(object.remove(decl.replica_usecases, ["audit-evidence"]), {"audit-evidence": {"integration_policies": page_addresses}}),
		object.union(object.remove(decl.replica_usecases, ["audit-evidence"]), {"audit-evidence": {"prefix": 1, "integration_policies": page_addresses}}),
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

# --- ops-notification の頁 ---

ops_page_message(n, i) := sprintf("[PLAN-INTEG-%s] %s: 検証の role の usecase ops-notification の %d 枚目", [n, ops_addresses[i], i + 1])

ops_input(first, second) := fixture.plan(array.concat(base(valid), [page(0, page_1), page(1, page_2), attachment(0, integration_name), attachment(1, integration_name), exclusive(integration_name, page_arns), ops_page(0, first), ops_page(1, second), ops_attachment(0), ops_attachment(1)]))

test_pass_ops_pages if {
	count(messages_for(ops_input(ops_page_1, ops_page_2))) == 0
}

# 頁の文は、頁ごとに一覧とちょうど同じ。欠けても、ほかの頁へ移っても、違う。
test_violation_ops_page_statement_missing if {
	every sid in {s.Sid | some s in ops_page_1} {
		fixture.has(ops_page_message("08", 0), messages_for(ops_input(without(ops_page_1, sid), ops_page_2)))
	}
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
		"arn:aws:chatbot::111111111111:chat-configuration/slack-channel/*",
	] {
		x := object.union(ops_page_1[0], {"Resource": r})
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

# 付与の文の boundary の条件に、別の boundary を並べても、一覧の文と違う。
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

# 一覧の文の region の条件は、4つの文のどれか1つを緩めても落ちる。
test_violation_ops_list_region_condition_dropped if {
	every sid in ["SnsListTopics", "SnsListSubscriptions", "SchedulerListScheduleGroups", "SchedulerListSchedules"] {
		s := [x | some x in ops_page_1; x.Sid == sid][0]
		msgs := messages_for(ops_input(replaced(ops_page_1, sid, object.remove(s, ["Condition"])), ops_page_2))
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

all_pages := [page(0, page_1), page(1, page_2), ops_page(0, ops_page_1), ops_page(1, ops_page_2)]

all_attachments := [attachment(0, integration_name), attachment(1, integration_name), ops_attachment(0), ops_attachment(1)]

all_arns := array.concat(page_arns, ops_arns)

exclusive_message := sprintf("[PLAN-INTEG-10] 検証の role（%s）の aws_iam_role_policy_attachments_exclusive が1つではないか", [integration_name])

raw_input(extra) := fixture.plan(array.concat(base(valid), array.concat(all_pages, extra)))

test_pass_raw_pages_and_attachments if {
	count(messages_for(raw_input(array.concat(all_attachments, [raw_exclusive(all_arns)])))) == 0
}

test_violation_exclusive_literally_empty if {
	fixture.has(exclusive_message, messages_for(raw_input(array.concat(all_attachments, [raw_exclusive([])]))))
}

test_violation_exclusive_without_one_ops_page if {
	fixture.has(exclusive_message, messages_for(raw_input(array.concat(all_attachments, [raw_exclusive(array.concat(page_arns, [ops_arns[0]]))]))))
}

test_violation_two_exclusives_each_complete if {
	second := change(concat("", [prefix, "aws_iam_role_policy_attachments_exclusive.second"]), "aws_iam_role_policy_attachments_exclusive", {"role_name": integration_name, "policy_arns": all_arns})
	fixture.has(exclusive_message, messages_for(raw_input(array.concat(all_attachments, [raw_exclusive(all_arns), second]))))
}

test_violation_no_attachments_at_all if {
	msgs := messages_for(raw_input([raw_exclusive(all_arns)]))
	every i in [0, 1] {
		fixture.has(attach_missing_message(i), msgs)
		fixture.has(sprintf("[PLAN-INTEG-10] 頁 %s（%s）を検証の role（%s）に付ける aws_iam_role_policy_attachment が、ちょうど1つではありません", [ops_addresses[i], ops_arns[i], integration_name]), msgs)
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
ops_outside(partition, r, first, second) := in_partition(to_region(fixture.plan(array.concat(base(valid), array.concat(audit_pages_and_attachments, array.concat([ops_page(0, first) | first != null], array.concat([ops_page(1, second) | second != null], [ops_attachment(0), ops_attachment(1)]))))), r), partition)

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
