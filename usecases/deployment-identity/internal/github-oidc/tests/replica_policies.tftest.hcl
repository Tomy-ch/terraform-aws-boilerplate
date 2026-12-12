# 検証の role の usecase ごとの customer managed policy（deployment-identity/ADR-0201 決定7・21・23・24）。
mock_provider "aws" {
  # attachment の policy_arn は ARN の形を検証するので、mock の policy の ARN を ARN の形にする。
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::111111111111:policy/mock" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

# 付与の policy_arn が、排他の付与が名前から組む ARN と同じことを見るために、器の ARN を resource ごとに与える。
override_resource {
  target = aws_iam_policy.replica["integration-audit-evidence"]
  values = { arn = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-audit-evidence" }
}

override_resource {
  target = aws_iam_policy.replica["integration-audit-evidence-2"]
  values = { arn = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-audit-evidence-2" }
}

override_resource {
  target = aws_iam_policy.replica["integration-audit-evidence-3"]
  values = { arn = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-audit-evidence-3" }
}

override_resource {
  target = aws_iam_policy.replica["integration-private-aws-access"]
  values = { arn = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-private-aws-access" }
}

override_resource {
  target = aws_iam_policy.replica["integration-private-aws-access-2"]
  values = { arn = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-private-aws-access-2" }
}

override_resource {
  target = aws_iam_policy.replica["integration-image-registry"]
  values = { arn = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-image-registry" }
}

override_resource {
  target = aws_iam_policy.replica["integration-ops-notification"]
  values = { arn = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-ops-notification" }
}

override_resource {
  target = aws_iam_policy.replica["integration-ops-notification-2"]
  values = { arn = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-ops-notification-2" }
}

override_resource {
  target = aws_iam_policy.replica["integration-security-tooling"]
  values = { arn = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-security-tooling" }
}

variables {
  replica_prefixes             = { state-backend = "itsb", audit-evidence = "itae", account-baseline = "itab", private-aws-access = "itpa", image-registry = "itir", ops-notification = "iton", security-tooling = "itst" }
  name_prefix                  = "tabp-sandbox"
  env                          = "sandbox"
  github                       = { owner = "octo-org", owner_id = "123456", repository = "octo-repo", repository_id = "456789" }
  state_bucket_arn             = "arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"
  state_key_arn                = "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn               = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn       = "arn:aws:s3:::tabp-sandbox-tfplan-111111111111-ap-northeast-1-an"
  apply_output_bucket_arn      = "arn:aws:s3:::tabp-sandbox-tfapply-111111111111-ap-northeast-1-an"
  bootstrap_read_role          = null
  bootstrap_member_account_ids = {}
  break_glass_arns             = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
}

run "replica_policies_in_sandbox" {
  command = apply

  assert {
    condition = { for k, p in aws_iam_policy.replica : k => p.name } == {
      "integration-audit-evidence"       = "tabp-sandbox-ci-integration-audit-evidence"
      "integration-audit-evidence-2"     = "tabp-sandbox-ci-integration-audit-evidence-2"
      "integration-audit-evidence-3"     = "tabp-sandbox-ci-integration-audit-evidence-3"
      "integration-image-registry"       = "tabp-sandbox-ci-integration-image-registry"
      "integration-private-aws-access"   = "tabp-sandbox-ci-integration-private-aws-access"
      "integration-private-aws-access-2" = "tabp-sandbox-ci-integration-private-aws-access-2"
      "integration-ops-notification"     = "tabp-sandbox-ci-integration-ops-notification"
      "integration-ops-notification-2"   = "tabp-sandbox-ci-integration-ops-notification-2"
      "integration-security-tooling"     = "tabp-sandbox-ci-integration-security-tooling"
    }
    error_message = "usecase ごとの customer managed policy が、検証の role の audit-evidence の3枚（名前は tabp-sandbox-ci-integration-audit-evidence と -2 と -3）と private-aws-access と ops-notification の2枚ずつ（名前は tabp-sandbox-ci-integration-<usecase> と -2）と image-registry と security-tooling の1枚ずつ（tabp-sandbox-ci-integration-<usecase>）とちょうど同じではありません。掃除の role の器は作りません。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-ops-notification"].policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid      = "CreateOpsReplicaTopics"
          Effect   = "Allow"
          Action   = ["sns:CreateTopic", "sns:TagResource"]
          Resource = ["arn:aws:sns:ap-northeast-1:111111111111:iton*-sandbox-ops-notification", "arn:aws:sns:us-east-1:111111111111:iton*-sandbox-ops-notification-us-east-1"]
          Condition = {
            StringLike                  = { "aws:RequestTag/tabp:run" = "iton*" }
            StringEquals                = { "aws:RequestTag/tabp:usecase" = "ops-notification" }
            "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
          }
        },
        {
          Sid      = "ManageOpsReplicaTopics"
          Effect   = "Allow"
          Action   = ["sns:DeleteTopic", "sns:SetTopicAttributes"]
          Resource = ["arn:aws:sns:ap-northeast-1:111111111111:iton*-sandbox-ops-notification", "arn:aws:sns:us-east-1:111111111111:iton*-sandbox-ops-notification-us-east-1"]
          Condition = {
            StringLike   = { "aws:ResourceTag/tabp:run" = "iton*" }
            StringEquals = { "aws:ResourceTag/tabp:usecase" = "ops-notification" }
          }
        },
        {
          Sid       = "ReadOpsReplicaTopics"
          Effect    = "Allow"
          Action    = ["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"]
          Resource  = ["arn:aws:sns:ap-northeast-1:111111111111:iton*-sandbox-ops-notification", "arn:aws:sns:us-east-1:111111111111:iton*-sandbox-ops-notification-us-east-1"]
          Condition = { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "iton*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "ops-notification" } }
        },
        { Sid = "SnsListTopics", Effect = "Allow", Action = "sns:ListTopics", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["ap-northeast-1", "us-east-1"] } } },
        { Sid = "SnsListSubscriptions", Effect = "Allow", Action = "sns:ListSubscriptions", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["ap-northeast-1", "us-east-1"] } } },
        {
          Sid      = "ManageOpsReplicaEastKeys"
          Effect   = "Allow"
          Action   = ["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource"]
          Resource = "arn:aws:kms:us-east-1:111111111111:key/*"
        },
        { Sid = "ReadOpsReplicaEastKeys", Effect = "Allow", Action = ["kms:DescribeKey", "kms:ListResourceTags"], Resource = "arn:aws:kms:us-east-1:111111111111:key/*" },
        {
          Sid    = "ManageOpsReplicaKeyAliases"
          Effect = "Allow"
          Action = ["kms:CreateAlias", "kms:DeleteAlias"]
          Resource = [
            "arn:aws:kms:ap-northeast-1:111111111111:alias/iton*-sandbox-ops-notification", "arn:aws:kms:us-east-1:111111111111:alias/iton*-sandbox-ops-notification-us-east-1",
            "arn:aws:kms:ap-northeast-1:111111111111:key/*", "arn:aws:kms:us-east-1:111111111111:key/*",
          ]
        },
        {
          Sid      = "ManageOpsReplicaScheduleGroups"
          Effect   = "Allow"
          Action   = ["scheduler:CreateScheduleGroup", "scheduler:DeleteScheduleGroup", "scheduler:GetScheduleGroup", "scheduler:ListTagsForResource", "scheduler:TagResource"]
          Resource = ["arn:aws:scheduler:ap-northeast-1:111111111111:schedule-group/iton*-sandbox-ops-heartbeat", "arn:aws:scheduler:us-east-1:111111111111:schedule-group/iton*-sandbox-ops-us-east-1"]
        },
        {
          Sid    = "ManageOpsReplicaSchedules"
          Effect = "Allow"
          Action = ["scheduler:CreateSchedule", "scheduler:DeleteSchedule", "scheduler:GetSchedule", "scheduler:UpdateSchedule"]
          Resource = [
            "arn:aws:scheduler:ap-northeast-1:111111111111:schedule/iton*-sandbox-ops-heartbeat/iton*-sandbox-ops-heartbeat",
            "arn:aws:scheduler:us-east-1:111111111111:schedule/iton*-sandbox-ops-us-east-1/iton*-sandbox-ops-us-east-1",
          ]
        },
        { Sid = "SchedulerListScheduleGroups", Effect = "Allow", Action = "scheduler:ListScheduleGroups", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["ap-northeast-1", "us-east-1"] } } },
        { Sid = "SchedulerListSchedules", Effect = "Allow", Action = "scheduler:ListSchedules", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["ap-northeast-1", "us-east-1"] } } },
      ]
    }
    error_message = "検証の role の ops-notification の1枚目（SNS・KMS・Scheduler）が、決定23 の項の文とちょうど同じではありません。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-ops-notification-2"].policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid       = "WriteOpsReplicaRoles"
          Effect    = "Allow"
          Action    = ["iam:CreateRole", "iam:DeleteRole"]
          Resource  = ["arn:aws:iam::111111111111:role/iton*-sandbox-ops-heartbeat", "arn:aws:iam::111111111111:role/iton*-sandbox-ops-chat"]
          Condition = { StringEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary" } }
        },
        {
          Sid       = "WriteOpsReplicaHeartbeatPolicy"
          Effect    = "Allow"
          Action    = ["iam:DeleteRolePolicy", "iam:PutRolePolicy"]
          Resource  = "arn:aws:iam::111111111111:role/iton*-sandbox-ops-heartbeat"
          Condition = { StringEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary" } }
        },
        {
          Sid      = "ReadOpsReplicaRoles"
          Effect   = "Allow"
          Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"]
          Resource = ["arn:aws:iam::111111111111:role/iton*-sandbox-ops-heartbeat", "arn:aws:iam::111111111111:role/iton*-sandbox-ops-chat"]
        },
        {
          Sid      = "AttachOpsReplicaChatPolicy"
          Effect   = "Allow"
          Action   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
          Resource = "arn:aws:iam::111111111111:role/iton*-sandbox-ops-chat"
          Condition = {
            ArnLike      = { "iam:PolicyARN" = "arn:aws:iam::111111111111:policy/iton*-sandbox-ops-chat-read" }
            StringEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary" }
          }
        },
        {
          Sid      = "ManageOpsReplicaChatPolicy"
          Effect   = "Allow"
          Action   = ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:TagPolicy"]
          Resource = "arn:aws:iam::111111111111:policy/iton*-sandbox-ops-chat-read"
        },
        { Sid = "IamListPolicies", Effect = "Allow", Action = "iam:ListPolicies", Resource = "*" },
        { Sid = "PassOpsReplicaHeartbeatRole", Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::111111111111:role/iton*-sandbox-ops-heartbeat", Condition = { StringEquals = { "iam:PassedToService" = "scheduler.amazonaws.com" } } },
        { Sid = "PassOpsReplicaChatRole", Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::111111111111:role/iton*-sandbox-ops-chat", Condition = { StringEquals = { "iam:PassedToService" = "chatbot.amazonaws.com" } } },
        { Sid = "ReadChatbotServiceLinkedRole", Effect = "Allow", Action = "iam:GetRole", Resource = "arn:aws:iam::111111111111:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" },
        {
          Sid      = "ChatbotCreateSlackChannelConfiguration"
          Effect   = "Allow"
          Action   = "chatbot:CreateSlackChannelConfiguration"
          Resource = "*"
          Condition = {
            StringLike   = { "aws:RequestTag/tabp:run" = "iton*" }
            StringEquals = { "aws:RequestTag/tabp:usecase" = "ops-notification" }
          }
        },
        {
          Sid      = "ManageOpsReplicaChatConfiguration"
          Effect   = "Allow"
          Action   = ["chatbot:DeleteSlackChannelConfiguration", "chatbot:TagResource", "chatbot:UpdateSlackChannelConfiguration"]
          Resource = "arn:aws:chatbot::111111111111:chat-configuration/slack-channel/iton*-sandbox-ops-chat"
        },
        { Sid = "ChatbotDescribeSlackChannelConfigurations", Effect = "Allow", Action = "chatbot:DescribeSlackChannelConfigurations", Resource = "*" },
      ]
    }
    error_message = "検証の role の ops-notification の2枚目（IAM・Chatbot）が、決定23 の項の文とちょうど同じではありません。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-security-tooling"].policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid      = "CreateFindingReplicaRule"
          Effect   = "Allow"
          Action   = ["events:PutRule", "events:TagResource"]
          Resource = "arn:aws:events:ap-northeast-1:111111111111:rule/itst*-security-sec-guardduty"
          Condition = {
            StringLike                  = { "aws:RequestTag/tabp:run" = "itst*" }
            StringEquals                = { "aws:RequestTag/tabp:usecase" = "security-tooling" }
            "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
          }
        },
        {
          Sid      = "ManageFindingReplicaRule"
          Effect   = "Allow"
          Action   = ["events:DeleteRule", "events:DescribeRule", "events:ListTagsForResource", "events:ListTargetsByRule", "events:RemoveTargets"]
          Resource = "arn:aws:events:ap-northeast-1:111111111111:rule/itst*-security-sec-guardduty"
        },
        {
          Sid      = "PutFindingReplicaTarget"
          Effect   = "Allow"
          Action   = "events:PutTargets"
          Resource = "arn:aws:events:ap-northeast-1:111111111111:rule/itst*-security-sec-guardduty"
          Condition = {
            "ForAllValues:ArnLike" = { "events:TargetArn" = ["arn:aws:sns:ap-northeast-1:111111111111:itst*-security-ops-notification"] }
            Null                   = { "events:TargetArn" = "false" }
          }
        },
        {
          Sid      = "CreateFindingReplicaQueue"
          Effect   = "Allow"
          Action   = ["sqs:CreateQueue", "sqs:TagQueue"]
          Resource = "arn:aws:sqs:ap-northeast-1:111111111111:itst*-security-sec-guardduty-dlq"
          Condition = {
            StringLike                  = { "aws:RequestTag/tabp:run" = "itst*" }
            StringEquals                = { "aws:RequestTag/tabp:usecase" = "security-tooling" }
            "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
          }
        },
        {
          Sid      = "ManageFindingReplicaQueue"
          Effect   = "Allow"
          Action   = ["sqs:DeleteQueue", "sqs:GetQueueAttributes", "sqs:ListQueueTags", "sqs:SetQueueAttributes"]
          Resource = "arn:aws:sqs:ap-northeast-1:111111111111:itst*-security-sec-guardduty-dlq"
        },
        { Sid = "EventsListRules", Effect = "Allow", Action = "events:ListRules", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = "ap-northeast-1" } } },
        { Sid = "SqsListQueues", Effect = "Allow", Action = "sqs:ListQueues", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = "ap-northeast-1" } } },
        {
          Sid      = "CreateFindingReplicaTopic"
          Effect   = "Allow"
          Action   = ["sns:CreateTopic", "sns:TagResource"]
          Resource = "arn:aws:sns:ap-northeast-1:111111111111:itst*-security-ops-notification"
          Condition = {
            StringLike                  = { "aws:RequestTag/tabp:run" = "itst*" }
            StringEquals                = { "aws:RequestTag/tabp:usecase" = "security-tooling" }
            "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
          }
        },
        {
          Sid      = "ManageFindingReplicaKeyAliases"
          Effect   = "Allow"
          Action   = ["kms:CreateAlias", "kms:DeleteAlias"]
          Resource = ["arn:aws:kms:ap-northeast-1:111111111111:alias/itst*-security-ops-notification", "arn:aws:kms:ap-northeast-1:111111111111:alias/itst*-security-sec-guardduty-dlq", "arn:aws:kms:ap-northeast-1:111111111111:key/*"]
        },
        {
          Sid      = "CreateFindingReplicaAlarms"
          Effect   = "Allow"
          Action   = ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"]
          Resource = [for n in ["failed", "dlq-sent", "dlq-failed", "success-rate"] : "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itst*-security-sec-guardduty-${n}"]
          Condition = {
            StringLike                  = { "aws:RequestTag/tabp:run" = "itst*" }
            StringEquals                = { "aws:RequestTag/tabp:usecase" = "security-tooling" }
            "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
            "ForAllValues:StringLike"   = { "cloudwatch:AlarmActions" = "arn:aws:sns:ap-northeast-1:111111111111:itst*-security-ops-notification" }
          }
        },
        {
          Sid      = "ManageFindingReplicaTopicAndAlarms"
          Effect   = "Allow"
          Action   = ["cloudwatch:DeleteAlarms", "sns:DeleteTopic", "sns:SetTopicAttributes"]
          Resource = concat(["arn:aws:sns:ap-northeast-1:111111111111:itst*-security-ops-notification"], [for n in ["failed", "dlq-sent", "dlq-failed", "success-rate"] : "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itst*-security-sec-guardduty-${n}"])
          Condition = {
            StringLike   = { "aws:ResourceTag/tabp:run" = "itst*" }
            StringEquals = { "aws:ResourceTag/tabp:usecase" = "security-tooling" }
          }
        },
        {
          Sid       = "ReadFindingReplicaTopicAndAlarms"
          Effect    = "Allow"
          Action    = ["cloudwatch:ListTagsForResource", "sns:GetTopicAttributes", "sns:ListTagsForResource"]
          Resource  = concat(["arn:aws:sns:ap-northeast-1:111111111111:itst*-security-ops-notification"], [for n in ["failed", "dlq-sent", "dlq-failed", "success-rate"] : "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itst*-security-sec-guardduty-${n}"])
          Condition = { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "itst*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "security-tooling" } }
        },
      ]
    }
    error_message = "検証の role の security-tooling の頁（Events・SQS・SNS・KMS の alias・CloudWatch）が、決定23 の項の文とちょうど同じではありません。"
  }

  assert {
    condition = alltrue([
      for a, want in {
        "arn:aws:events:ap-northeast-1:111111111111:rule/itst12345-security-sec-guardduty"               = true
        "arn:aws:events:ap-northeast-1:111111111111:rule/tabp-security-sec-guardduty"                    = false
        "arn:aws:sqs:ap-northeast-1:111111111111:itst12345-security-sec-guardduty-dlq"                   = true
        "arn:aws:sqs:ap-northeast-1:111111111111:tabp-security-sec-guardduty-dlq"                        = false
        "arn:aws:sns:ap-northeast-1:111111111111:itst12345-security-ops-notification"                    = true
        "arn:aws:sns:ap-northeast-1:111111111111:tabp-security-ops-notification"                         = false
        "arn:aws:kms:ap-northeast-1:111111111111:alias/itst12345-security-sec-guardduty-dlq"             = true
        "arn:aws:kms:ap-northeast-1:111111111111:alias/itst12345-security-ops-notification"              = true
        "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-security-sec-guardduty-dlq"                  = false
        "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-security-ops-notification"                   = false
        "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itst12345-security-sec-guardduty-dlq-sent" = true
        "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:tabp-security-sec-guardduty-dlq-sent"      = false
        "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:tabp-security-sec-guardduty-failed"        = false
        } : anytrue([
          for r in flatten([for st in jsondecode(aws_iam_policy.replica["integration-security-tooling"].policy).Statement : st.Resource]) :
          length(regexall("^${replace(r, "*", ".*")}$", a)) > 0 if r != "*" && !endswith(r, ":key/*")
      ]) == want
    ])
    error_message = "security-tooling の頁の Resource の名前の pattern が、実名の正例（itst<run>-security-…）に当たらないか、常駐の名前（tabp-security-…）に当たります。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-image-registry"].policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid    = "ManageImageReplicaRepositories"
          Effect = "Allow"
          Action = [
            "ecr:CreateRepository", "ecr:DeleteLifecyclePolicy", "ecr:DeleteRepository", "ecr:DeleteRepositoryPolicy", "ecr:GetLifecyclePolicy", "ecr:GetRepositoryPolicy",
            "ecr:ListTagsForResource", "ecr:PutImageScanningConfiguration", "ecr:PutImageTagMutability", "ecr:PutLifecyclePolicy", "ecr:SetRepositoryPolicy", "ecr:TagResource",
          ]
          Resource = "arn:aws:ecr:ap-northeast-1:111111111111:repository/itir*-sandbox/*"
        },
        { Sid = "ListRepositories", Effect = "Allow", Action = "ecr:DescribeRepositories", Resource = "arn:aws:ecr:ap-northeast-1:111111111111:repository/*" },
        { Sid = "ProbeImageReplicaRepositoryDeny", Effect = "Allow", Action = ["ecr:BatchDeleteImage", "ecr:PutImage"], Resource = "arn:aws:ecr:ap-northeast-1:111111111111:repository/itir*-sandbox/*" },
        {
          Sid       = "WriteImageReplicaRoles"
          Effect    = "Allow"
          Action    = ["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy"]
          Resource  = "arn:aws:iam::111111111111:role/itir*-sandbox-ecr-publish-*"
          Condition = { StringEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary" } }
        },
        {
          Sid      = "ReadImageReplicaRoles"
          Effect   = "Allow"
          Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"]
          Resource = "arn:aws:iam::111111111111:role/itir*-sandbox-ecr-publish-*"
        },
        { Sid = "ManageImageReplicaKeyAlias", Effect = "Allow", Action = ["kms:CreateAlias", "kms:DeleteAlias"], Resource = ["arn:aws:kms:ap-northeast-1:111111111111:alias/itir*-sandbox-ecr", "arn:aws:kms:ap-northeast-1:111111111111:key/*"] },
        { Sid = "ListKeyGrants", Effect = "Allow", Action = "kms:ListGrants", Resource = "arn:aws:kms:ap-northeast-1:111111111111:key/*" },
        {
          Sid       = "RetireImageReplicaKeyGrants"
          Effect    = "Allow"
          Action    = "kms:RetireGrant"
          Resource  = "arn:aws:kms:ap-northeast-1:111111111111:key/*"
          Condition = { StringEquals = { "kms:ViaService" = "ecr.ap-northeast-1.amazonaws.com" } }
        },
      ]
    }
    error_message = "検証の role の image-registry の頁が、決定23 の image-registry の項の文とちょうど同じではありません。"
  }

  assert {
    condition = alltrue([for role in ["integration", "cleanup"] : [for s in jsondecode(aws_iam_role_policy.this[role].policy).Statement : s if s.Sid == "DenyResidentRepositories"] == [{
      Sid       = "DenyResidentRepositories"
      Effect    = "Deny"
      NotAction = "ecr:DescribeRepositories"
      Resource  = "arn:aws:ecr:*:111111111111:repository/tabp-*"
    }]])
    error_message = "検証の role と掃除の role の inline policy が、常駐の repository への、一覧を除くすべての Action を拒む文（NotAction、条件なし、すべての region）を、ちょうど1つずつ持っていません。"
  }

  assert {
    condition     = length([for s in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : s if s.Effect == "Allow" && length([for a in flatten([s.Action]) : a if startswith(a, "ecr:")]) > 0]) == 0
    error_message = "掃除の role が ECR の Allow を持っています。掃除の role は image-registry の複製に Allow を持ちません（決定24）。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-audit-evidence"].policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid       = "CreateAuditReplicaBuckets"
          Effect    = "Allow"
          Action    = "s3:CreateBucket"
          Resource  = ["arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an", "arn:aws:s3:::itae*-sandbox-audit-cfg-111111111111-ap-northeast-1-an"]
          Condition = { StringEquals = { "s3:ResourceAccount" = "111111111111", "s3:x-amz-bucket-namespace" = "account-regional" } }
        },
        {
          Sid       = "ManageAuditReplicaBuckets"
          Effect    = "Allow"
          Action    = ["s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:GetAccelerateConfiguration", "s3:GetBucketAcl", "s3:GetBucketCORS", "s3:GetBucketLogging", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketOwnershipControls", "s3:GetBucketPolicy", "s3:GetBucketPublicAccessBlock", "s3:GetBucketRequestPayment", "s3:GetBucketTagging", "s3:GetBucketVersioning", "s3:GetBucketWebsite", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration", "s3:GetReplicationConfiguration", "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:ListBucketVersions", "s3:ListTagsForResource", "s3:PutBucketOwnershipControls", "s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock", "s3:PutBucketTagging", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutLifecycleConfiguration", "s3:TagResource"]
          Resource  = ["arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an", "arn:aws:s3:::itae*-sandbox-audit-cfg-111111111111-ap-northeast-1-an"]
          Condition = { StringEquals = { "s3:ResourceAccount" = "111111111111" } }
        },
        {
          Sid      = "AllowAuditReplicaLogDelivery"
          Effect   = "Allow"
          Action   = "s3:AllowVendedLogDeliveryForResource"
          Resource = ["arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an", "arn:aws:s3:::itae*-sandbox-audit-cfg-111111111111-ap-northeast-1-an"]
        },
        {
          Sid       = "ConfigureAuditReplicaVault"
          Effect    = "Allow"
          Action    = ["s3:GetMetricsConfiguration", "s3:PutBucketObjectLockConfiguration", "s3:PutMetricsConfiguration"]
          Resource  = "arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an"
          Condition = { StringEquals = { "s3:ResourceAccount" = "111111111111" } }
        },
        {
          Sid       = "PutAuditReplicaReplication"
          Effect    = "Allow"
          Action    = "s3:PutReplicationConfiguration"
          Resource  = "arn:aws:s3:::itae*-sandbox-audit-cfg-111111111111-ap-northeast-1-an"
          Condition = { StringEquals = { "s3:ResourceAccount" = "111111111111" } }
        },
        {
          Sid       = "ManageAuditReplicaObjects"
          Effect    = "Allow"
          Action    = ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectRetention", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"]
          Resource  = ["arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an/*", "arn:aws:s3:::itae*-sandbox-audit-cfg-111111111111-ap-northeast-1-an/*"]
          Condition = { StringEquals = { "s3:ResourceAccount" = "111111111111" } }
        },
        {
          Sid       = "GovernAuditReplicaVaultObjects"
          Effect    = "Allow"
          Action    = ["s3:BypassGovernanceRetention", "s3:PutObjectLegalHold", "s3:PutObjectRetention"]
          Resource  = "arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an/*"
          Condition = { StringEquals = { "s3:ResourceAccount" = "111111111111" } }
        },
        {
          Sid      = "ManageAuditReplicaKeyAliases"
          Effect   = "Allow"
          Action   = ["kms:CreateAlias", "kms:DeleteAlias"]
          Resource = ["arn:aws:kms:ap-northeast-1:111111111111:alias/itae*-sandbox-audit", "arn:aws:kms:ap-northeast-1:111111111111:alias/itae*-sandbox-audit-access-log", "arn:aws:kms:ap-northeast-1:111111111111:key/*"]
        },
        {
          Sid       = "WriteAuditReplicaRoles"
          Effect    = "Allow"
          Action    = ["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy"]
          Resource  = ["arn:aws:iam::111111111111:role/itae*-sandbox-audit-cfg-replication", "arn:aws:iam::111111111111:role/itae*-sandbox-audit-cfg-batch-replication"]
          Condition = { StringEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary" } }
        },
        {
          Sid      = "ReadAuditReplicaRoles"
          Effect   = "Allow"
          Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"]
          Resource = ["arn:aws:iam::111111111111:role/itae*-sandbox-audit-cfg-replication", "arn:aws:iam::111111111111:role/itae*-sandbox-audit-cfg-batch-replication"]
        },
        {
          Sid       = "PassAuditReplicaReplicationRole"
          Effect    = "Allow"
          Action    = "iam:PassRole"
          Resource  = "arn:aws:iam::111111111111:role/itae*-sandbox-audit-cfg-replication"
          Condition = { StringEquals = { "iam:PassedToService" = "s3.amazonaws.com" } }
        },
        {
          Sid      = "ManageAuditReplicaTrail"
          Effect   = "Allow"
          Action   = ["cloudtrail:AddTags", "cloudtrail:CreateTrail", "cloudtrail:DeleteTrail", "cloudtrail:GetTrailStatus", "cloudtrail:ListTags", "cloudtrail:StartLogging"]
          Resource = "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/itae*-sandbox-audit-it"
        },
        { Sid = "CloudtrailDescribeTrails", Effect = "Allow", Action = "cloudtrail:DescribeTrails", Resource = "*" },
      ]
    }
    error_message = "検証の role の audit-evidence の1枚目（S3・KMS の alias・IAM・CloudTrail）が、決定23 の項の文とちょうど同じではありません。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-audit-evidence-2"].policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid      = "ManageAuditReplicaLogGroups"
          Effect   = "Allow"
          Action   = ["logs:AssociateKmsKey", "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:DeleteRetentionPolicy", "logs:DisassociateKmsKey", "logs:ListTagsForResource", "logs:PutLogGroupDeletionProtection", "logs:PutRetentionPolicy", "logs:TagResource"]
          Resource = ["arn:aws:logs:ap-northeast-1:111111111111:log-group:itae*-sandbox-audit-access-log", "arn:aws:logs:ap-northeast-1:111111111111:log-group:itae*-sandbox-audit-access-log:*"]
        },
        {
          Sid      = "PutAuditReplicaDeliverySources"
          Effect   = "Allow"
          Action   = "logs:PutDeliverySource"
          Resource = ["arn:aws:logs:ap-northeast-1:111111111111:delivery-source:itae*-sandbox-audit-access-log", "arn:aws:logs:ap-northeast-1:111111111111:delivery-source:itae*-sandbox-audit-cfg-access-log"]
          Condition = {
            "ForAllValues:ArnLike" = { "logs:LogGeneratingResourceArns" = ["arn:aws:s3:::itae*-sandbox-audit-111111111111-ap-northeast-1-an", "arn:aws:s3:::itae*-sandbox-audit-cfg-111111111111-ap-northeast-1-an"] }
            Null                   = { "logs:LogGeneratingResourceArns" = "false" }
          }
        },
        {
          Sid       = "PutAuditReplicaDeliveryDestination"
          Effect    = "Allow"
          Action    = "logs:PutDeliveryDestination"
          Resource  = "arn:aws:logs:ap-northeast-1:111111111111:delivery-destination:itae*-sandbox-audit-access-log"
          Condition = { ArnLike = { "logs:DeliveryDestinationResourceArn" = "arn:aws:logs:ap-northeast-1:111111111111:log-group:itae*-sandbox-audit-access-log" } }
        },
        {
          Sid      = "ManageAuditReplicaDeliveryEnds"
          Effect   = "Allow"
          Action   = ["logs:DeleteDeliveryDestination", "logs:DeleteDeliverySource", "logs:GetDeliveryDestination", "logs:GetDeliverySource", "logs:ListTagsForResource", "logs:TagResource"]
          Resource = ["arn:aws:logs:ap-northeast-1:111111111111:delivery-source:itae*-sandbox-audit-access-log", "arn:aws:logs:ap-northeast-1:111111111111:delivery-source:itae*-sandbox-audit-cfg-access-log", "arn:aws:logs:ap-northeast-1:111111111111:delivery-destination:itae*-sandbox-audit-access-log"]
        },
        {
          Sid      = "CreateAuditReplicaDeliveries"
          Effect   = "Allow"
          Action   = "logs:CreateDelivery"
          Resource = ["arn:aws:logs:ap-northeast-1:111111111111:delivery-source:itae*-sandbox-audit-access-log", "arn:aws:logs:ap-northeast-1:111111111111:delivery-source:itae*-sandbox-audit-cfg-access-log", "arn:aws:logs:ap-northeast-1:111111111111:delivery-destination:itae*-sandbox-audit-access-log", "arn:aws:logs:ap-northeast-1:111111111111:delivery:*"]
          Condition = {
            StringLike   = { "aws:RequestTag/tabp:run" = "itae*" }
            StringEquals = { "aws:RequestTag/tabp:usecase" = "audit-evidence" }
          }
        },
        {
          Sid      = "TagAuditReplicaDeliveries"
          Effect   = "Allow"
          Action   = "logs:TagResource"
          Resource = "arn:aws:logs:ap-northeast-1:111111111111:delivery:*"
          Condition = {
            StringLike                  = { "aws:RequestTag/tabp:run" = "itae*" }
            StringEquals                = { "aws:RequestTag/tabp:usecase" = "audit-evidence" }
            "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
          }
        },
        {
          Sid      = "ManageAuditReplicaDeliveries"
          Effect   = "Allow"
          Action   = ["logs:DeleteDelivery", "logs:GetDelivery", "logs:ListTagsForResource", "logs:UpdateDeliveryConfiguration"]
          Resource = ["arn:aws:logs:ap-northeast-1:111111111111:delivery-source:itae*-sandbox-audit-access-log", "arn:aws:logs:ap-northeast-1:111111111111:delivery-source:itae*-sandbox-audit-cfg-access-log", "arn:aws:logs:ap-northeast-1:111111111111:delivery-destination:itae*-sandbox-audit-access-log", "arn:aws:logs:ap-northeast-1:111111111111:delivery:*"]
          Condition = {
            StringLike   = { "aws:ResourceTag/tabp:run" = "itae*" }
            StringEquals = { "aws:ResourceTag/tabp:usecase" = "audit-evidence" }
          }
        },
        { Sid = "LogsDescribeLogGroups", Effect = "Allow", Action = "logs:DescribeLogGroups", Resource = "*" },
        { Sid = "LogsDescribeResourcePolicies", Effect = "Allow", Action = "logs:DescribeResourcePolicies", Resource = "*" },
        { Sid = "LogsPutResourcePolicy", Effect = "Allow", Action = "logs:PutResourcePolicy", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = "ap-northeast-1" } } },
        { Sid = "LogsDeleteResourcePolicy", Effect = "Allow", Action = "logs:DeleteResourcePolicy", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = "ap-northeast-1" } } },
        { Sid = "LogsDescribeDeliverySources", Effect = "Allow", Action = "logs:DescribeDeliverySources", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = "ap-northeast-1" } } },
        { Sid = "LogsDescribeDeliveryDestinations", Effect = "Allow", Action = "logs:DescribeDeliveryDestinations", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = "ap-northeast-1" } } },
      ]
    }
    error_message = "検証の role の audit-evidence の2枚目（CloudWatch Logs）が、決定23 の項の文とちょうど同じではありません。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-audit-evidence-3"].policy) == {
      Version = "2012-10-17"
      Statement = [
        { Sid = "CloudwatchDescribeAlarms", Effect = "Allow", Action = "cloudwatch:DescribeAlarms", Resource = "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:*" },
        {
          Sid       = "CreateAuditReplicaAlarms"
          Effect    = "Allow"
          Action    = ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"]
          Resource  = ["arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-failed", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-delayed"]
          Condition = { StringLike = { "aws:RequestTag/tabp:run" = "itae*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "audit-evidence" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }, "ForAllValues:StringLike" = { "cloudwatch:AlarmActions" = "arn:aws:sns:ap-northeast-1:111111111111:itae*-sandbox-audit-notify" } }
        },
        {
          Sid       = "ManageAuditReplicaAlarms"
          Effect    = "Allow"
          Action    = "cloudwatch:DeleteAlarms"
          Resource  = ["arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-failed", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-delayed"]
          Condition = { StringLike = { "aws:ResourceTag/tabp:run" = "itae*" }, StringEquals = { "aws:ResourceTag/tabp:usecase" = "audit-evidence" } }
        },
        {
          Sid       = "ReadAuditReplicaAlarms"
          Effect    = "Allow"
          Action    = "cloudwatch:ListTagsForResource"
          Resource  = ["arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-111111111111-ap-northeast-1-an-delivery-stalled", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-failed", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itae*-sandbox-audit-cfg-replication-delayed"]
          Condition = { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "itae*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "audit-evidence" } }
        },
      ]
    }
    error_message = "検証の role の audit-evidence の3枚目（CloudWatch）が、決定23 の項の文とちょうど同じではありません。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-private-aws-access"].policy) == {
      Version = "2012-10-17"
      Statement = [
        { Sid = "PrivateAccessReplicaCreateVpc", Effect = "Allow", Action = "ec2:CreateVpc", Resource = "arn:aws:ec2:ap-northeast-1:111111111111:vpc/*", Condition = { StringLike = { "aws:RequestTag/tabp:run" = "itpa*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "private-aws-access" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] } } },
        { Sid = "PrivateAccessReplicaCreateSubnet", Effect = "Allow", Action = "ec2:CreateSubnet", Resource = "arn:aws:ec2:ap-northeast-1:111111111111:subnet/*", Condition = { StringLike = { "aws:RequestTag/tabp:run" = "itpa*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "private-aws-access" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] } } },
        { Sid = "PrivateAccessReplicaCreateRouteTable", Effect = "Allow", Action = "ec2:CreateRouteTable", Resource = "arn:aws:ec2:ap-northeast-1:111111111111:route-table/*", Condition = { StringLike = { "aws:RequestTag/tabp:run" = "itpa*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "private-aws-access" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] } } },
        { Sid = "PrivateAccessReplicaCreateSecurityGroup", Effect = "Allow", Action = "ec2:CreateSecurityGroup", Resource = "arn:aws:ec2:ap-northeast-1:111111111111:security-group/*", Condition = { StringLike = { "aws:RequestTag/tabp:run" = "itpa*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "private-aws-access" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] } } },
        { Sid = "PrivateAccessReplicaCreateVpcEndpoint", Effect = "Allow", Action = "ec2:CreateVpcEndpoint", Resource = "arn:aws:ec2:ap-northeast-1:111111111111:vpc-endpoint/*", Condition = { StringLike = { "aws:RequestTag/tabp:run" = "itpa*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "private-aws-access", "ec2:VpceServiceName" = ["com.amazonaws.ap-northeast-1.ecr.api", "com.amazonaws.ap-northeast-1.ecr.dkr", "com.amazonaws.ap-northeast-1.logs", "com.amazonaws.ap-northeast-1.s3", "com.amazonaws.ap-northeast-1.secretsmanager"] }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] } } },
        { Sid = "PrivateAccessReplicaAuthorizeSecurityGroupIngress", Effect = "Allow", Action = "ec2:AuthorizeSecurityGroupIngress", Resource = "arn:aws:ec2:ap-northeast-1:111111111111:security-group-rule/*", Condition = { StringLike = { "aws:RequestTag/tabp:run" = "itpa*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "private-aws-access" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] } } },
        {
          Sid    = "ManagePrivateAccessReplicaNetwork"
          Effect = "Allow"
          Action = [
            "ec2:AssociateRouteTable", "ec2:AuthorizeSecurityGroupIngress", "ec2:CreateRouteTable", "ec2:CreateSecurityGroup", "ec2:CreateSubnet", "ec2:CreateVpcEndpoint",
            "ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet", "ec2:DeleteVpc", "ec2:DeleteVpcEndpoints", "ec2:DescribeVpcAttribute",
            "ec2:DisassociateRouteTable", "ec2:ModifyVpcAttribute", "ec2:ModifyVpcEndpoint", "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
          ]
          Resource  = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint"] : "arn:aws:ec2:ap-northeast-1:111111111111:${t}/*"]
          Condition = { StringLike = { "aws:ResourceTag/tabp:run" = "itpa*" }, StringEquals = { "aws:ResourceTag/tabp:usecase" = "private-aws-access" } }
        },
        {
          Sid      = "TagPrivateAccessReplicaOnCreate"
          Effect   = "Allow"
          Action   = "ec2:CreateTags"
          Resource = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint", "security-group-rule"] : "arn:aws:ec2:ap-northeast-1:111111111111:${t}/*"]
          Condition = {
            StringLike                  = { "aws:RequestTag/tabp:run" = "itpa*" }
            StringEquals                = { "aws:RequestTag/tabp:usecase" = "private-aws-access", "ec2:CreateAction" = ["AuthorizeSecurityGroupIngress", "CreateRouteTable", "CreateSecurityGroup", "CreateSubnet", "CreateVpc", "CreateVpcEndpoint"] }
            "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
          }
        },
      ]
    }
    error_message = "検証の role の private-aws-access の1枚目（EC2 の作成・変更・tag）が、決定23 の項の文とちょうど同じではありません。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-private-aws-access-2"].policy) == {
      Version = "2012-10-17"
      Statement = concat(
        [for a in [
          "DescribeNetworkAcls", "DescribeNetworkInterfaces", "DescribePrefixLists", "DescribeRouteTables", "DescribeSecurityGroupRules",
          "DescribeSecurityGroups", "DescribeSubnets", "DescribeVpcEndpointServices", "DescribeVpcEndpoints", "DescribeVpcs",
        ] : { Sid = "Ec2${a}", Effect = "Allow", Action = "ec2:${a}", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = "ap-northeast-1" } } }],
        [
          { Sid = "SnsListTopics", Effect = "Allow", Action = "sns:ListTopics", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = "ap-northeast-1" } } },
          {
            Sid       = "CreatePrivateAccessReplicaTopic"
            Effect    = "Allow"
            Action    = ["sns:CreateTopic", "sns:TagResource"]
            Resource  = "arn:aws:sns:ap-northeast-1:111111111111:itpa*-sandbox-vpce-notify"
            Condition = { StringLike = { "aws:RequestTag/tabp:run" = "itpa*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "private-aws-access" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] } }
          },
          {
            Sid       = "ManagePrivateAccessReplicaTopic"
            Effect    = "Allow"
            Action    = ["sns:DeleteTopic", "sns:SetTopicAttributes"]
            Resource  = "arn:aws:sns:ap-northeast-1:111111111111:itpa*-sandbox-vpce-notify"
            Condition = { StringLike = { "aws:ResourceTag/tabp:run" = "itpa*" }, StringEquals = { "aws:ResourceTag/tabp:usecase" = "private-aws-access" } }
          },
          { Sid = "ReadPrivateAccessReplicaTopic", Effect = "Allow", Action = ["sns:GetTopicAttributes", "sns:ListTagsForResource"], Resource = "arn:aws:sns:ap-northeast-1:111111111111:itpa*-sandbox-vpce-notify", Condition = { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "itpa*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "private-aws-access" } } },
          {
            Sid       = "CreatePrivateAccessReplicaAlarms"
            Effect    = "Allow"
            Action    = ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"]
            Resource  = [for n in ["ecr-api", "ecr-dkr", "logs", "secretsmanager"] : "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itpa*-sandbox-vpce-${n}-packets-dropped"]
            Condition = { StringLike = { "aws:RequestTag/tabp:run" = "itpa*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "private-aws-access" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }, "ForAllValues:StringLike" = { "cloudwatch:AlarmActions" = "arn:aws:sns:ap-northeast-1:111111111111:itpa*-sandbox-vpce-notify" } }
          },
          {
            Sid       = "ManagePrivateAccessReplicaAlarms"
            Effect    = "Allow"
            Action    = "cloudwatch:DeleteAlarms"
            Resource  = [for n in ["ecr-api", "ecr-dkr", "logs", "secretsmanager"] : "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itpa*-sandbox-vpce-${n}-packets-dropped"]
            Condition = { StringLike = { "aws:ResourceTag/tabp:run" = "itpa*" }, StringEquals = { "aws:ResourceTag/tabp:usecase" = "private-aws-access" } }
          },
          {
            Sid       = "ReadPrivateAccessReplicaAlarms"
            Effect    = "Allow"
            Action    = ["cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"]
            Resource  = [for n in ["ecr-api", "ecr-dkr", "logs", "secretsmanager"] : "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:itpa*-sandbox-vpce-${n}-packets-dropped"]
            Condition = { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "itpa*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "private-aws-access" } }
          },
        ],
      )
    }
    error_message = "検証の role の private-aws-access の2枚目（読み取り・SNS・CloudWatch）が、決定23 の項の文とちょうど同じではありません。"
  }

  assert {
    condition = jsonencode([
      { for k, a in aws_iam_role_policy_attachment.replica : k => [a.role, a.policy_arn] },
      sort(tolist(aws_iam_role_policy_attachments_exclusive.this["integration"].policy_arns)),
      sort(tolist(aws_iam_role_policy_attachments_exclusive.this["cleanup"].policy_arns)),
      ]) == jsonencode([
      {
        "integration-audit-evidence"       = ["tabp-sandbox-ci-integration", "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-audit-evidence"]
        "integration-audit-evidence-2"     = ["tabp-sandbox-ci-integration", "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-audit-evidence-2"]
        "integration-audit-evidence-3"     = ["tabp-sandbox-ci-integration", "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-audit-evidence-3"]
        "integration-image-registry"       = ["tabp-sandbox-ci-integration", "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-image-registry"]
        "integration-private-aws-access"   = ["tabp-sandbox-ci-integration", "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-private-aws-access"]
        "integration-private-aws-access-2" = ["tabp-sandbox-ci-integration", "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-private-aws-access-2"]
        "integration-ops-notification"     = ["tabp-sandbox-ci-integration", "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-ops-notification"]
        "integration-ops-notification-2"   = ["tabp-sandbox-ci-integration", "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-ops-notification-2"]
        "integration-security-tooling"     = ["tabp-sandbox-ci-integration", "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-security-tooling"]
      },
      [for n in ["audit-evidence", "audit-evidence-2", "audit-evidence-3", "image-registry", "ops-notification", "ops-notification-2", "private-aws-access", "private-aws-access-2", "security-tooling"] : "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-${n}"],
      [],
    ])
    error_message = "器の9枚が検証の role にだけ付き、排他の付与の集合が検証の role で器の9枚、掃除の role で空になっていません。"
  }

  assert {
    condition = alltrue([
      for role in ["apply_identity", "apply", "plan", "unlock_identity", "unlock"] :
      length([for a in aws_iam_role_policy_attachments_exclusive.this[role].policy_arns : a if strcontains(a, "-ci-integration-") || strcontains(a, "-ci-cleanup-")]) == 0
    ])
    error_message = "検証の role のほかの role の排他の付与に、usecase ごとの器の ARN が在ります。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_role_policy.apply_identity.policy).Statement : s if s.Effect == "Allow" && contains(flatten([s.Action]), "iam:AttachRolePolicy") && length(setsubtract(flatten([s.Resource]), ["arn:aws:iam::111111111111:role/tabp-sandbox-ci-apply", "arn:aws:iam::111111111111:role/tabp-sandbox-ci-plan", "arn:aws:iam::111111111111:role/tabp-sandbox-ci-apply-identity"])) > 0] == [{
      Sid       = "AttachIntegrationReplicaPolicies"
      Effect    = "Allow"
      Action    = "iam:AttachRolePolicy"
      Resource  = "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"
      Condition = { ArnEquals = { "iam:PolicyARN" = [for n in ["audit-evidence", "audit-evidence-2", "audit-evidence-3", "image-registry", "ops-notification", "ops-notification-2", "private-aws-access", "private-aws-access-2", "security-tooling"] : "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-${n}"] } }
    }]
    error_message = "apply-identity の role の、検証の role と掃除の role への付与の文が、検証の role に器の9枚だけを付ける1文になっていません（掃除の role は器を持たないので、文を出しません）。"
  }

  assert {
    condition = alltrue([
      for s in flatten([for p in values(aws_iam_policy.replica) : jsondecode(p.policy).Statement]) : s.Effect == "Allow"
    ])
    error_message = "usecase ごとの器に Deny の文が在ります。常駐を守る Deny は、外せる policy に置かず、inline policy に置きます。"
  }

  assert {
    condition = toset([
      for s in flatten([for p in values(aws_iam_policy.replica) : jsondecode(p.policy).Statement]) : s.Action if contains(flatten([s.Resource]), "*")
      ]) == toset([
      "ec2:DescribeNetworkAcls", "ec2:DescribeNetworkInterfaces", "ec2:DescribePrefixLists", "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroupRules",
      "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVpcEndpointServices", "ec2:DescribeVpcEndpoints", "ec2:DescribeVpcs", "sns:ListTopics",
      "cloudtrail:DescribeTrails", "logs:DeleteResourcePolicy", "logs:DescribeDeliveryDestinations", "logs:DescribeDeliverySources", "logs:DescribeLogGroups", "logs:DescribeResourcePolicies", "logs:PutResourcePolicy",
      "chatbot:CreateSlackChannelConfiguration", "chatbot:DescribeSlackChannelConfigurations", "iam:ListPolicies", "scheduler:ListScheduleGroups", "scheduler:ListSchedules", "sns:ListSubscriptions",
      "events:ListRules", "sqs:ListQueues",
    ])
    error_message = "器の Resource \"*\" の Allow が、resource type を持たない 26 の Action（1つの Action を1つの文）とちょうど同じではありません。"
  }

  assert {
    condition = alltrue([
      for r in flatten([for s in flatten([for k, p in aws_iam_policy.replica : jsondecode(p.policy).Statement if !strcontains(k, "ops-notification") && !strcontains(k, "security-tooling")]) : s.Resource]) :
      r == "*" || r == "arn:aws:kms:ap-northeast-1:111111111111:key/*" || r == "arn:aws:logs:ap-northeast-1:111111111111:delivery:*" || r == "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:*" || length(regexall("^arn:aws:(s3:::|iam::111111111111:role/|kms:ap-northeast-1:111111111111:alias/|logs:ap-northeast-1:111111111111:(log-group|delivery-source|delivery-destination):|cloudwatch:ap-northeast-1:111111111111:alarm:|cloudtrail:ap-northeast-1:111111111111:trail/)itae\\*-sandbox-audit(-[a-z0-9-]+)?(/\\*|:\\*)?$", r)) == 1 ||
      length(regexall("^arn:aws:ec2:ap-northeast-1:111111111111:(vpc|subnet|route-table|security-group|vpc-endpoint|security-group-rule)/\\*$", r)) == 1 ||
      length(regexall("^arn:aws:(sns:ap-northeast-1:111111111111:|cloudwatch:ap-northeast-1:111111111111:alarm:)itpa\\*-sandbox-vpce-[a-z-]+$", r)) == 1 ||
      r == "arn:aws:ecr:ap-northeast-1:111111111111:repository/*" ||
      length(regexall("^arn:aws:(ecr:ap-northeast-1:111111111111:repository/itir\\*-sandbox/\\*|iam::111111111111:role/itir\\*-sandbox-ecr-publish-\\*|kms:ap-northeast-1:111111111111:alias/itir\\*-sandbox-ecr)$", r)) == 1
    ])
    error_message = "器の Allow の Resource に、複製の名前（itae*-sandbox-audit…・itpa*-sandbox-vpce-…・itir*-sandbox-…）で始まらないものが在ります（\"*\"・region の鍵・delivery・alarm の列挙・EC2 の型の全体・region の repository の一覧を除く）。"
  }

  assert {
    condition = alltrue([
      for s in flatten([for p in values(aws_iam_policy.replica) : jsondecode(p.policy).Statement]) :
      (try(s.Condition.StringLike["aws:RequestTag/tabp:run"], "") == "itpa*" && try(s.Condition.StringEquals["aws:RequestTag/tabp:usecase"], "") == "private-aws-access" && try(s.Condition["ForAllValues:StringEquals"]["aws:TagKeys"], []) == ["tabp:run", "tabp:usecase"]) ||
      (try(s.Condition.StringLike["aws:ResourceTag/tabp:run"], "") == "itpa*" && try(s.Condition.StringEquals["aws:ResourceTag/tabp:usecase"], "") == "private-aws-access")
      if strcontains(jsonencode(s.Resource), ":ec2:")
    ])
    error_message = "EC2 の型の全体を Resource に持つ文に、要求の tag の対（と tag の key の閉じ）か、資源の tag の対の条件が在りません。"
  }

  assert {
    condition     = [for s in flatten([for p in values(aws_iam_policy.replica) : jsondecode(p.policy).Statement]) : s.Sid if length(setintersection(toset(flatten([s.Action])), toset(["ec2:CreateTags", "ec2:DeleteTags", "ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:ModifySecurityGroupRules"]))) > 0] == ["TagPrivateAccessReplicaOnCreate"]
    error_message = "器が、作成の時のほかの tag 付け・tag の削除・ENI の作成と削除・規則の書き換えを与えています。"
  }

  assert {
    condition = alltrue([
      for r in flatten([for s in jsondecode(aws_iam_policy.replica["integration-image-registry"].policy).Statement : s.Resource]) :
      r == "arn:aws:kms:ap-northeast-1:111111111111:key/*" || r == "arn:aws:ecr:ap-northeast-1:111111111111:repository/*" || length(regexall("^arn:aws:(ecr:ap-northeast-1:111111111111:repository/itir\\*-sandbox/\\*|iam::111111111111:role/itir\\*-sandbox-ecr-publish-\\*|kms:ap-northeast-1:111111111111:alias/itir\\*-sandbox-ecr)$", r)) == 1
    ])
    error_message = "image-registry の頁の Allow の Resource に、複製の名前（itir*-sandbox…）でないものが在ります（region の鍵と、repository の列挙を除く）。"
  }

  assert {
    condition     = [for s in jsondecode(aws_iam_policy.replica["integration-image-registry"].policy).Statement : s.Sid if contains(flatten([s.Resource]), "arn:aws:ecr:ap-northeast-1:111111111111:repository/*")] == ["ListRepositories"]
    error_message = "region のすべての repository（repository/*）を Resource に持つ文が、一覧の1文だけではありません。"
  }

  assert {
    condition = alltrue([
      for r in flatten([for s in flatten([for k, p in aws_iam_policy.replica : jsondecode(p.policy).Statement if strcontains(k, "ops-notification")]) : s.Resource]) :
      r == "*" || contains(["arn:aws:kms:ap-northeast-1:111111111111:key/*", "arn:aws:kms:us-east-1:111111111111:key/*", "arn:aws:iam::111111111111:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot"], r) ||
      length(regexall("^arn:aws:(sns:(ap-northeast-1|us-east-1):111111111111:|kms:(ap-northeast-1|us-east-1):111111111111:alias/|scheduler:(ap-northeast-1|us-east-1):111111111111:schedule-group/|iam::111111111111:(role|policy)/|chatbot::111111111111:chat-configuration/slack-channel/)iton\\*-sandbox-ops-[a-z0-9-]+$", r)) == 1 ||
      length(regexall("^arn:aws:scheduler:(ap-northeast-1|us-east-1):111111111111:schedule/iton\\*-sandbox-ops-[a-z0-9-]+/iton\\*-sandbox-ops-[a-z0-9-]+$", r)) == 1
    ])
    error_message = "ops-notification の器の Allow の Resource に、複製の名前（iton*-sandbox-ops-…）で始まらないものが在ります（\"*\"・2つの region の鍵・Chatbot の service-linked role を除く）。"
  }

  assert {
    condition = alltrue([
      for r in flatten([for s in jsondecode(aws_iam_policy.replica["integration-security-tooling"].policy).Statement : s.Resource]) :
      r == "*" || r == "arn:aws:kms:ap-northeast-1:111111111111:key/*" ||
      length(regexall("^arn:aws:(events:ap-northeast-1:111111111111:rule/|sqs:ap-northeast-1:111111111111:|kms:ap-northeast-1:111111111111:alias/|cloudwatch:ap-northeast-1:111111111111:alarm:)itst\\*-security-sec-guardduty(-[a-z-]+)?$", r)) == 1 ||
      length(regexall("^arn:aws:(sns:ap-northeast-1:111111111111:|kms:ap-northeast-1:111111111111:alias/)itst\\*-security-ops-notification$", r)) == 1
    ])
    error_message = "security-tooling の器の Allow の Resource に、複製の名前（itst*-security-sec-guardduty…・itst*-security-ops-notification）で始まらないものが在ります（\"*\"・region の鍵を除く）。"
  }

  assert {
    condition = [
      for a in flatten([for s in jsondecode(aws_iam_policy.replica["integration-security-tooling"].policy).Statement : s.Action]) : a
      if length(regexall("^(guardduty|iam):", a)) > 0 || contains([
        "sns:Subscribe", "sns:Publish", "sns:ListSubscriptionsByTopic", "sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:PurgeQueue", "sqs:GetQueueUrl", "sqs:AddPermission", "sqs:RemovePermission",
        "sqs:UntagQueue", "events:EnableRule", "events:DisableRule", "events:UntagResource", "cloudwatch:DescribeAlarms", "kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey",
      ], a)
    ] == []
    error_message = "security-tooling の器が、GuardDuty・IAM・購読・配信・message の送受信・rule の有効と無効・tag の削除・alarm の読み（列挙の文が与える）・暗号の操作のどれかを与えています。"
  }

  assert {
    condition = [
      for s in flatten([for p in values(aws_iam_policy.replica) : jsondecode(p.policy).Statement]) : [s.Action, s.Resource] if contains(flatten([s.Resource]), "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:*")
    ] == [["cloudwatch:DescribeAlarms", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:*"]]
    error_message = "このリージョンの alarm のすべて（alarm:*）を Resource に取る文が、cloudwatch:DescribeAlarms だけの1つの文ではありません。"
  }

  assert {
    condition = alltrue([
      for s in flatten([for p in values(aws_iam_policy.replica) : jsondecode(p.policy).Statement]) :
      length(setintersection(toset(flatten([s.Action])), toset(["iam:CreatePolicyVersion", "iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary", "iam:UpdateAssumeRolePolicy"]))) == 0
    ])
    error_message = "器が、boundary の付け替え・policy の版の追加・信頼条件の書き換えを与えています。"
  }

  assert {
    condition = [
      for s in flatten([for p in values(aws_iam_policy.replica) : jsondecode(p.policy).Statement]) : s
      if length(setintersection(toset(flatten([s.Action])), toset(["iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:AttachUserPolicy", "iam:AttachGroupPolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy"]))) > 0
      ] == [{
        Sid      = "AttachOpsReplicaChatPolicy"
        Effect   = "Allow"
        Action   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
        Resource = "arn:aws:iam::111111111111:role/iton*-sandbox-ops-chat"
        Condition = {
          ArnLike      = { "iam:PolicyARN" = "arn:aws:iam::111111111111:policy/iton*-sandbox-ops-chat-read" }
          StringEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-integration-boundary" }
        }
    }]
    error_message = "器の managed policy の付け外しが、複製の channel role に、複製の読み取りの policy だけを、全拒否の boundary の条件で付ける1文ではありません。"
  }
}

run "resident_denies_stay_inline" {
  command = plan

  assert {
    condition = alltrue([
      for role in ["integration", "cleanup"] :
      [for s in jsondecode(aws_iam_role_policy.this[role].policy).Statement : s if contains(["DenyResidentLogs", "DenyResidentAlarms", "DenyResidentTrails", "DenyResidentTopics", "DenyForeignEc2Change", "DenyResidentSchedules", "DenyResidentChatConfigurations", "DenyResidentEventRules", "DenyResidentQueues"], s.Sid)] == [
        {
          Sid      = "DenyResidentLogs"
          Effect   = "Deny"
          Action   = "*"
          Resource = ["arn:aws:logs:*:111111111111:log-group:tabp-*", "arn:aws:logs:*:111111111111:delivery-source:tabp-*", "arn:aws:logs:*:111111111111:delivery-destination:tabp-*"]
        },
        { Sid = "DenyResidentAlarms", Effect = "Deny", Action = "*", Resource = "arn:aws:cloudwatch:*:111111111111:alarm:tabp-*" },
        { Sid = "DenyResidentTrails", Effect = "Deny", Action = "*", Resource = "arn:aws:cloudtrail:*:111111111111:trail/tabp-*" },
        { Sid = "DenyResidentTopics", Effect = "Deny", Action = "*", Resource = "arn:aws:sns:*:111111111111:tabp-*" },
        {
          Sid    = "DenyForeignEc2Change"
          Effect = "Deny"
          Action = [
            "ec2:AssociateRouteTable", "ec2:AuthorizeSecurityGroupIngress", "ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet", "ec2:DeleteVpc",
            "ec2:DeleteVpcEndpoints", "ec2:DisassociateRouteTable", "ec2:ModifyVpcAttribute", "ec2:ModifyVpcEndpoint", "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
          ]
          Resource  = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint"] : "arn:aws:ec2:*:111111111111:${t}/*"]
          Condition = { StringNotEquals = { "aws:ResourceTag/tabp:usecase" = "private-aws-access" } }
        },
        { Sid = "DenyResidentSchedules", Effect = "Deny", Action = "*", Resource = ["arn:aws:scheduler:*:111111111111:schedule-group/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/tabp-*", "arn:aws:scheduler:*:111111111111:schedule/*/tabp-*"] },
        { Sid = "DenyResidentChatConfigurations", Effect = "Deny", Action = "*", Resource = "arn:aws:chatbot:*:111111111111:chat-configuration/slack-channel/tabp-*" },
        { Sid = "DenyResidentEventRules", Effect = "Deny", Action = "*", Resource = "arn:aws:events:*:111111111111:rule/tabp-*" },
        { Sid = "DenyResidentQueues", Effect = "Deny", Action = "*", Resource = "arn:aws:sqs:*:111111111111:tabp-*" },
      ]
    ])
    error_message = "検証の role と掃除の role の inline policy に、常駐の Log Group・配送元・配送先・alarm・trail・Topic・schedule・Slack の channel の構成・EventBridge の rule・SQS の queue を守る条件なしの Deny と、usecase の tag の値が private-aws-access でない（tag を持たないものを含む）EC2 の資源への変更を拒む Deny が、リージョンを限らず、同じ Sid を重ねずに在りません。"
  }

  assert {
    condition = (
      [for s in jsondecode(aws_iam_role_policy.this["integration"].policy).Statement : s if s.Sid == "DenyCustomBusRules"] == [
        { Sid = "DenyCustomBusRules", Effect = "Deny", Action = "*", Resource = "arn:aws:events:*:111111111111:rule/*/*" },
      ] &&
      length([for s in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : s if s.Sid == "DenyCustomBusRules"]) == 0
    )
    error_message = "検証の role の inline policy に、custom event bus のすべての rule（rule/*/*）へのすべての Action を、すべての region で条件なしに拒む1文が無いか、掃除の role に同じ文が在ります。"
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement :
      s.Effect == "Deny" || alltrue([for w in ["itae", "audit-evidence", "itpa", "private-aws-access"] : !strcontains(jsonencode(s.Resource), w) && !strcontains(jsonencode(try(s.Condition, {})), w)])
    ])
    error_message = "掃除の role に、audit-evidence か private-aws-access の複製の名前か tag の条件を持つ Allow が在ります。掃除は、この2つの usecase の複製を消しません。"
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.this["integration"].policy).Statement :
      s.Effect == "Deny" || (!strcontains(jsonencode(s.Resource), "itae") && !strcontains(jsonencode(s.Resource), "itpa") && !strcontains(jsonencode(s.Resource), ":ec2:") && !strcontains(jsonencode(try(s.Condition, {})), "private-aws-access"))
    ])
    error_message = "検証の role の inline policy に、audit-evidence か private-aws-access の複製の Allow が在ります。state-backend のほかの usecase の Allow は器に置きます。"
  }

  assert {
    condition = alltrue(flatten([
      for role in ["integration", "cleanup"] : [
        for s in jsondecode(aws_iam_role_policy.this[role].policy).Statement :
        s.Effect == "Deny" || (!strcontains(jsonencode(s.Resource), "itir") && !strcontains(jsonencode(s.Resource), ":ecr:") && !strcontains(jsonencode(try(s.Condition, {})), "image-registry") && !strcontains(jsonencode(try(s.Condition, {})), "itir"))
      ]
    ]))
    error_message = "検証の role か掃除の role の inline policy に、image-registry の複製の Allow（名前・ECR の Resource・tag の条件）が在ります。検証の role の Allow は頁に置き、掃除の role は Allow を持ちません。"
  }

  assert {
    condition = alltrue(flatten([
      for role in ["integration", "cleanup"] : [
        for s in jsondecode(aws_iam_role_policy.this[role].policy).Statement :
        s.Effect == "Deny" || (!strcontains(jsonencode(s), "itst") && !strcontains(jsonencode(s), "security-tooling") && !strcontains(jsonencode(s.Action), "events:") && !strcontains(jsonencode(s.Action), "sqs:"))
      ]
    ]))
    error_message = "検証の role か掃除の role の inline policy に、security-tooling の複製の Allow（名前・EventBridge と SQS の Action・tag の条件）が在ります。検証の role の Allow は頁に置き、掃除の role は Allow を持ちません（決定24）。"
  }
}

run "no_replica_policies_outside_sandbox" {
  command = plan

  variables {
    name_prefix             = "tabp-dev"
    env                     = "dev"
    state_bucket_arn        = "arn:aws:s3:::tabp-dev-tfstate-111111111111-ap-northeast-1-an"
    plan_output_bucket_arn  = "arn:aws:s3:::tabp-dev-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn = "arn:aws:s3:::tabp-dev-tfapply-111111111111-ap-northeast-1-an"
  }

  assert {
    condition     = length(aws_iam_policy.replica) == 0 && length(aws_iam_role_policy_attachment.replica) == 0
    error_message = "dev に、usecase ごとの器かその付与が在ります。"
  }

  assert {
    condition     = length([for s in jsondecode(aws_iam_role_policy.apply_identity.policy).Statement : s if s.Effect == "Allow" && contains(flatten([s.Action]), "iam:AttachRolePolicy") && (strcontains(jsonencode(s.Resource), "*") || strcontains(jsonencode(s.Resource), "-ci-integration") || strcontains(jsonencode(s.Resource), "-ci-cleanup") || strcontains(jsonencode(try(s.Condition, {})), "-ci-integration-") || strcontains(jsonencode(try(s.Condition, {})), "-ci-cleanup-"))]) == 0
    error_message = "dev の apply-identity の role が、検証の role か掃除の role への付与か、器の付与か、wildcard を含む Resource への付与を許す文を持っています。"
  }
}

# 接頭辞は入力から組む。字面の itae を持つと、接頭辞を変えた入力で常駐の名前の空間と食い違う。
run "audit_evidence_prefix_follows_input" {
  command = plan

  variables {
    replica_prefixes = { state-backend = "itsb", audit-evidence = "zzauditz", account-baseline = "itab", private-aws-access = "zzaccess", image-registry = "itir", ops-notification = "iton", security-tooling = "itst" }
  }

  assert {
    condition     = alltrue([for p in values(aws_iam_policy.replica) : !strcontains(p.policy, "itae") && !strcontains(p.policy, "itpa")]) && length(aws_iam_policy.replica) == 9
    error_message = "接頭辞の入力を変えても、器の文に itae か itpa が残っています。"
  }

  assert {
    condition = alltrue([
      for r in flatten([for s in flatten([for k in ["integration-audit-evidence", "integration-audit-evidence-2", "integration-audit-evidence-3"] : jsondecode(aws_iam_policy.replica[k].policy).Statement]) : s.Resource]) :
      r == "*" || endswith(r, ":key/*") || endswith(r, ":delivery:*") || endswith(r, ":alarm:*") || strcontains(r, "zzauditz*-sandbox-audit")
    ])
    error_message = "接頭辞の入力を変えても、audit-evidence の器の Resource が入力の接頭辞の複製の名前になっていません。"
  }

  assert {
    condition = alltrue([
      for r in flatten([for s in flatten([for k in ["integration-private-aws-access", "integration-private-aws-access-2"] : jsondecode(aws_iam_policy.replica[k].policy).Statement]) : s.Resource]) :
      r == "*" || length(regexall("^arn:aws:ec2:ap-northeast-1:111111111111:[a-z-]+/\\*$", r)) == 1 || strcontains(r, ":zzaccess*-sandbox-vpce-")
    ])
    error_message = "接頭辞の入力を変えても、private-aws-access の器の Resource が、EC2 の型の全体か、入力の接頭辞の複製の名前になっていません。"
  }

  # 名前で限る文の Resource を、文ごとに字面で見る。上の assert は "*" を受けるので、名前の Resource が "*" に広がっても通る。
  assert {
    condition = { for s in flatten([for k in ["integration-private-aws-access", "integration-private-aws-access-2"] : jsondecode(aws_iam_policy.replica[k].policy).Statement]) : s.Sid => s.Resource if !startswith(s.Sid, "Ec2Describe") && s.Sid != "SnsListTopics" && !strcontains(jsonencode(s.Resource), ":ec2:") } == {
      CreatePrivateAccessReplicaTopic  = "arn:aws:sns:ap-northeast-1:111111111111:zzaccess*-sandbox-vpce-notify"
      ManagePrivateAccessReplicaTopic  = "arn:aws:sns:ap-northeast-1:111111111111:zzaccess*-sandbox-vpce-notify"
      ReadPrivateAccessReplicaTopic    = "arn:aws:sns:ap-northeast-1:111111111111:zzaccess*-sandbox-vpce-notify"
      CreatePrivateAccessReplicaAlarms = ["arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-ecr-api-packets-dropped", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-ecr-dkr-packets-dropped", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-logs-packets-dropped", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-secretsmanager-packets-dropped"]
      ManagePrivateAccessReplicaAlarms = ["arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-ecr-api-packets-dropped", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-ecr-dkr-packets-dropped", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-logs-packets-dropped", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-secretsmanager-packets-dropped"]
      ReadPrivateAccessReplicaAlarms   = ["arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-ecr-api-packets-dropped", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-ecr-dkr-packets-dropped", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-logs-packets-dropped", "arn:aws:cloudwatch:ap-northeast-1:111111111111:alarm:zzaccess*-sandbox-vpce-secretsmanager-packets-dropped"]
    }
    error_message = "接頭辞の入力を変えたとき、Topic と alarm の6文の Resource が、入力の接頭辞の複製の名前の ARN とちょうど同じではありません。"
  }

  assert {
    condition = toset([for s in flatten([for k in ["integration-private-aws-access", "integration-private-aws-access-2"] : jsondecode(aws_iam_policy.replica[k].policy).Statement]) : s.Sid if contains(flatten([s.Resource]), "*")]) == toset([
      "Ec2DescribeNetworkAcls", "Ec2DescribeNetworkInterfaces", "Ec2DescribePrefixLists", "Ec2DescribeRouteTables", "Ec2DescribeSecurityGroupRules",
      "Ec2DescribeSecurityGroups", "Ec2DescribeSubnets", "Ec2DescribeVpcEndpointServices", "Ec2DescribeVpcEndpoints", "Ec2DescribeVpcs", "SnsListTopics",
    ])
    error_message = "private-aws-access の器で Resource に \"*\" を持つ文が、resource type を持たない 11 の Action の文とちょうど同じではありません。"
  }

  # 1枚目（EC2）の Resource を、文ごとに見る。上の形の assert は、型の ARN が1つ欠けても、別の型に入れ替わっても通る。
  assert {
    condition = { for s in jsondecode(aws_iam_policy.replica["integration-private-aws-access"].policy).Statement : s.Sid => s.Resource } == {
      PrivateAccessReplicaCreateVpc                     = "arn:aws:ec2:ap-northeast-1:111111111111:vpc/*"
      PrivateAccessReplicaCreateSubnet                  = "arn:aws:ec2:ap-northeast-1:111111111111:subnet/*"
      PrivateAccessReplicaCreateRouteTable              = "arn:aws:ec2:ap-northeast-1:111111111111:route-table/*"
      PrivateAccessReplicaCreateSecurityGroup           = "arn:aws:ec2:ap-northeast-1:111111111111:security-group/*"
      PrivateAccessReplicaCreateVpcEndpoint             = "arn:aws:ec2:ap-northeast-1:111111111111:vpc-endpoint/*"
      PrivateAccessReplicaAuthorizeSecurityGroupIngress = "arn:aws:ec2:ap-northeast-1:111111111111:security-group-rule/*"
      ManagePrivateAccessReplicaNetwork                 = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint"] : "arn:aws:ec2:ap-northeast-1:111111111111:${t}/*"]
      TagPrivateAccessReplicaOnCreate                   = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint", "security-group-rule"] : "arn:aws:ec2:ap-northeast-1:111111111111:${t}/*"]
    }
    error_message = "接頭辞の入力を変えたとき、1枚目の EC2 の文の Resource が、文ごとの型の ARN とちょうど同じではありません。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-audit-evidence-2"].policy).Statement : s.Condition if contains(["CreateAuditReplicaDeliveries", "TagAuditReplicaDeliveries", "ManageAuditReplicaDeliveries"], s.Sid)] == [
      { StringLike = { "aws:RequestTag/tabp:run" = "zzauditz*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "audit-evidence" } },
      { StringLike = { "aws:RequestTag/tabp:run" = "zzauditz*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "audit-evidence" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] } },
      { StringLike = { "aws:ResourceTag/tabp:run" = "zzauditz*" }, StringEquals = { "aws:ResourceTag/tabp:usecase" = "audit-evidence" } },
    ]
    error_message = "delivery の文の tag の条件が、入力の接頭辞になっていません。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-audit-evidence-3"].policy).Statement : s.Condition if contains(["CreateAuditReplicaAlarms", "ManageAuditReplicaAlarms", "ReadAuditReplicaAlarms"], s.Sid)] == [
      { StringLike = { "aws:RequestTag/tabp:run" = "zzauditz*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "audit-evidence" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }, "ForAllValues:StringLike" = { "cloudwatch:AlarmActions" = "arn:aws:sns:ap-northeast-1:111111111111:zzauditz*-sandbox-audit-notify" } },
      { StringLike = { "aws:ResourceTag/tabp:run" = "zzauditz*" }, StringEquals = { "aws:ResourceTag/tabp:usecase" = "audit-evidence" } },
      { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "zzauditz*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "audit-evidence" } },
    ]
    error_message = "alarm の作成の文の要求の tag と通知先の条件か、削除の文の資源の tag の条件か、読み取りの文の IfExists の資源の tag の条件が、入力の接頭辞になっていません。"
  }
}

run "image_registry_prefix_follows_input" {
  command = plan

  variables {
    replica_prefixes = { state-backend = "itsb", audit-evidence = "itae", account-baseline = "itab", image-registry = "zzimagez", private-aws-access = "itpa", ops-notification = "iton", security-tooling = "itst" }
  }

  assert {
    condition     = !strcontains(aws_iam_policy.replica["integration-image-registry"].policy, "itir") && length(aws_iam_policy.replica) == 9
    error_message = "接頭辞の入力を変えても、image-registry の頁の文に itir が残っています。"
  }

  assert {
    condition     = [for s in jsondecode(aws_iam_policy.replica["integration-image-registry"].policy).Statement : s if s.Sid == "ListRepositories"] == [{ Sid = "ListRepositories", Effect = "Allow", Action = "ecr:DescribeRepositories", Resource = "arn:aws:ecr:ap-northeast-1:111111111111:repository/*" }]
    error_message = "接頭辞の入力を変えたとき、repository の一覧の文が、region の repository/* への ecr:DescribeRepositories の1文ではありません。"
  }

  assert {
    condition = { for s in jsondecode(aws_iam_policy.replica["integration-image-registry"].policy).Statement : s.Sid => s.Resource } == {
      ManageImageReplicaRepositories  = "arn:aws:ecr:ap-northeast-1:111111111111:repository/zzimagez*-sandbox/*"
      ListRepositories                = "arn:aws:ecr:ap-northeast-1:111111111111:repository/*"
      ProbeImageReplicaRepositoryDeny = "arn:aws:ecr:ap-northeast-1:111111111111:repository/zzimagez*-sandbox/*"
      WriteImageReplicaRoles          = "arn:aws:iam::111111111111:role/zzimagez*-sandbox-ecr-publish-*"
      ReadImageReplicaRoles           = "arn:aws:iam::111111111111:role/zzimagez*-sandbox-ecr-publish-*"
      ManageImageReplicaKeyAlias      = ["arn:aws:kms:ap-northeast-1:111111111111:alias/zzimagez*-sandbox-ecr", "arn:aws:kms:ap-northeast-1:111111111111:key/*"]
      ListKeyGrants                   = "arn:aws:kms:ap-northeast-1:111111111111:key/*"
      RetireImageReplicaKeyGrants     = "arn:aws:kms:ap-northeast-1:111111111111:key/*"
    }
    error_message = "接頭辞の入力を変えたとき、image-registry の頁の8文の Resource が、入力の接頭辞の複製の名前（と、region の repository の一覧・region の鍵）とちょうど同じではありません。"
  }

  assert {
    condition     = alltrue([for role in ["integration", "cleanup"] : [for s in jsondecode(aws_iam_role_policy.this[role].policy).Statement : s if s.Sid == "DenyResidentRepositories"] == [{ Sid = "DenyResidentRepositories", Effect = "Deny", NotAction = "ecr:DescribeRepositories", Resource = "arn:aws:ecr:*:111111111111:repository/tabp-*" }]])
    error_message = "接頭辞の入力を変えたとき、常駐の repository の Deny が、常駐の名前（repository/<project>-*）への、一覧を除く Deny の1文ではありません。"
  }
}

run "private_aws_access_tag_conditions_follow_input" {
  command = plan

  variables {
    replica_prefixes = { state-backend = "itsb", audit-evidence = "itae", account-baseline = "itab", private-aws-access = "zzaccess", image-registry = "itir", ops-notification = "iton", security-tooling = "itst" }
  }

  assert {
    condition = alltrue([
      for s in flatten([for k in ["integration-private-aws-access", "integration-private-aws-access-2"] : jsondecode(aws_iam_policy.replica[k].policy).Statement]) :
      length(s.Condition.StringLike) > 0 && alltrue([for v in values(s.Condition.StringLike) : v == "zzaccess*"])
      if can(s.Condition.StringLike)
    ]) && length([for s in flatten([for k in ["integration-private-aws-access", "integration-private-aws-access-2"] : jsondecode(aws_iam_policy.replica[k].policy).Statement]) : s if can(s.Condition.StringLike)]) == 12
    error_message = "private-aws-access の tag の条件を持つ 12 文の、実行の識別子の値（要求の tag と資源の tag のどちらも）が、入力の接頭辞になっていません。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-private-aws-access-2"].policy).Statement : s.Condition if contains(["ReadPrivateAccessReplicaTopic", "ReadPrivateAccessReplicaAlarms"], s.Sid)] == [
      { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "zzaccess*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "private-aws-access" } },
      { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "zzaccess*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "private-aws-access" } },
    ]
    error_message = "private-aws-access の読み取りの2文の IfExists の資源の tag の条件が、入力の接頭辞になっていません。"
  }
}

# ops-notification の文は、接頭辞・project・provider のリージョンの入力から組む。provider のリージョンが us-east-1 のときは、2つの region の
# 文の region が同じになり、一覧の文の region は1つの値、alias の文の鍵の Resource は1つになる。付与と PassRole の条件は、入力に依らず残る。
run "ops_notification_follows_inputs" {
  command = plan

  variables {
    name_prefix             = "other-sandbox"
    replica_prefixes        = { state-backend = "itsb", audit-evidence = "itae", account-baseline = "itab", private-aws-access = "itpa", image-registry = "itir", ops-notification = "zzopszz", security-tooling = "itst" }
    state_bucket_arn        = "arn:aws:s3:::other-sandbox-tfstate-111111111111-us-east-1-an"
    state_key_arn           = "arn:aws:kms:us-east-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn          = "arn:aws:kms:us-east-1:111111111111:key/5678abcd-12ab-34cd-56ef-1234567890ab"
    plan_output_bucket_arn  = "arn:aws:s3:::other-sandbox-tfplan-111111111111-us-east-1-an"
    apply_output_bucket_arn = "arn:aws:s3:::other-sandbox-tfapply-111111111111-us-east-1-an"
    break_glass_arns        = ["arn:aws:iam::111111111111:role/break-glass/other-break-glass"]
  }

  override_data {
    target = data.aws_region.current
    values = { region = "us-east-1" }
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-image-registry"].policy).Statement : s if s.Sid == "RetireImageReplicaKeyGrants"] == [{
      Sid       = "RetireImageReplicaKeyGrants"
      Effect    = "Allow"
      Action    = "kms:RetireGrant"
      Resource  = "arn:aws:kms:us-east-1:111111111111:key/*"
      Condition = { StringEquals = { "kms:ViaService" = "ecr.us-east-1.amazonaws.com" } }
    }]
    error_message = "provider のリージョンを変えたとき、grant の廃止の文の鍵と、条件の ECR のリージョンが、provider のリージョンに揃っていません。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-ops-notification"].policy).Statement == [
      {
        Sid      = "CreateOpsReplicaTopics"
        Effect   = "Allow"
        Action   = ["sns:CreateTopic", "sns:TagResource"]
        Resource = ["arn:aws:sns:us-east-1:111111111111:zzopszz*-sandbox-ops-notification", "arn:aws:sns:us-east-1:111111111111:zzopszz*-sandbox-ops-notification-us-east-1"]
        Condition = {
          StringLike                  = { "aws:RequestTag/tabp:run" = "zzopszz*" }
          StringEquals                = { "aws:RequestTag/tabp:usecase" = "ops-notification" }
          "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
        }
      },
      {
        Sid      = "ManageOpsReplicaTopics"
        Effect   = "Allow"
        Action   = ["sns:DeleteTopic", "sns:SetTopicAttributes"]
        Resource = ["arn:aws:sns:us-east-1:111111111111:zzopszz*-sandbox-ops-notification", "arn:aws:sns:us-east-1:111111111111:zzopszz*-sandbox-ops-notification-us-east-1"]
        Condition = {
          StringLike   = { "aws:ResourceTag/tabp:run" = "zzopszz*" }
          StringEquals = { "aws:ResourceTag/tabp:usecase" = "ops-notification" }
        }
      },
      {
        Sid       = "ReadOpsReplicaTopics"
        Effect    = "Allow"
        Action    = ["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"]
        Resource  = ["arn:aws:sns:us-east-1:111111111111:zzopszz*-sandbox-ops-notification", "arn:aws:sns:us-east-1:111111111111:zzopszz*-sandbox-ops-notification-us-east-1"]
        Condition = { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "zzopszz*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "ops-notification" } }
      },
      { Sid = "SnsListTopics", Effect = "Allow", Action = "sns:ListTopics", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["us-east-1"] } } },
      { Sid = "SnsListSubscriptions", Effect = "Allow", Action = "sns:ListSubscriptions", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["us-east-1"] } } },
      {
        Sid      = "ManageOpsReplicaEastKeys"
        Effect   = "Allow"
        Action   = ["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource"]
        Resource = "arn:aws:kms:us-east-1:111111111111:key/*"
      },
      { Sid = "ReadOpsReplicaEastKeys", Effect = "Allow", Action = ["kms:DescribeKey", "kms:ListResourceTags"], Resource = "arn:aws:kms:us-east-1:111111111111:key/*" },
      {
        Sid      = "ManageOpsReplicaKeyAliases"
        Effect   = "Allow"
        Action   = ["kms:CreateAlias", "kms:DeleteAlias"]
        Resource = ["arn:aws:kms:us-east-1:111111111111:alias/zzopszz*-sandbox-ops-notification", "arn:aws:kms:us-east-1:111111111111:alias/zzopszz*-sandbox-ops-notification-us-east-1", "arn:aws:kms:us-east-1:111111111111:key/*"]
      },
      {
        Sid      = "ManageOpsReplicaScheduleGroups"
        Effect   = "Allow"
        Action   = ["scheduler:CreateScheduleGroup", "scheduler:DeleteScheduleGroup", "scheduler:GetScheduleGroup", "scheduler:ListTagsForResource", "scheduler:TagResource"]
        Resource = ["arn:aws:scheduler:us-east-1:111111111111:schedule-group/zzopszz*-sandbox-ops-heartbeat", "arn:aws:scheduler:us-east-1:111111111111:schedule-group/zzopszz*-sandbox-ops-us-east-1"]
      },
      {
        Sid      = "ManageOpsReplicaSchedules"
        Effect   = "Allow"
        Action   = ["scheduler:CreateSchedule", "scheduler:DeleteSchedule", "scheduler:GetSchedule", "scheduler:UpdateSchedule"]
        Resource = ["arn:aws:scheduler:us-east-1:111111111111:schedule/zzopszz*-sandbox-ops-heartbeat/zzopszz*-sandbox-ops-heartbeat", "arn:aws:scheduler:us-east-1:111111111111:schedule/zzopszz*-sandbox-ops-us-east-1/zzopszz*-sandbox-ops-us-east-1"]
      },
      { Sid = "SchedulerListScheduleGroups", Effect = "Allow", Action = "scheduler:ListScheduleGroups", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["us-east-1"] } } },
      { Sid = "SchedulerListSchedules", Effect = "Allow", Action = "scheduler:ListSchedules", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["us-east-1"] } } },
    ]
    error_message = "ops-notification の1枚目が、入力の接頭辞と、us-east-1 の provider のリージョンから組んだ文とちょうど同じではありません。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-ops-notification-2"].policy).Statement == [
      {
        Sid       = "WriteOpsReplicaRoles"
        Effect    = "Allow"
        Action    = ["iam:CreateRole", "iam:DeleteRole"]
        Resource  = ["arn:aws:iam::111111111111:role/zzopszz*-sandbox-ops-heartbeat", "arn:aws:iam::111111111111:role/zzopszz*-sandbox-ops-chat"]
        Condition = { StringEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::111111111111:policy/other-sandbox-ci-integration-boundary" } }
      },
      {
        Sid       = "WriteOpsReplicaHeartbeatPolicy"
        Effect    = "Allow"
        Action    = ["iam:DeleteRolePolicy", "iam:PutRolePolicy"]
        Resource  = "arn:aws:iam::111111111111:role/zzopszz*-sandbox-ops-heartbeat"
        Condition = { StringEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::111111111111:policy/other-sandbox-ci-integration-boundary" } }
      },
      {
        Sid      = "ReadOpsReplicaRoles"
        Effect   = "Allow"
        Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"]
        Resource = ["arn:aws:iam::111111111111:role/zzopszz*-sandbox-ops-heartbeat", "arn:aws:iam::111111111111:role/zzopszz*-sandbox-ops-chat"]
      },
      {
        Sid      = "AttachOpsReplicaChatPolicy"
        Effect   = "Allow"
        Action   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
        Resource = "arn:aws:iam::111111111111:role/zzopszz*-sandbox-ops-chat"
        Condition = {
          ArnLike      = { "iam:PolicyARN" = "arn:aws:iam::111111111111:policy/zzopszz*-sandbox-ops-chat-read" }
          StringEquals = { "iam:PermissionsBoundary" = "arn:aws:iam::111111111111:policy/other-sandbox-ci-integration-boundary" }
        }
      },
      {
        Sid      = "ManageOpsReplicaChatPolicy"
        Effect   = "Allow"
        Action   = ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:TagPolicy"]
        Resource = "arn:aws:iam::111111111111:policy/zzopszz*-sandbox-ops-chat-read"
      },
      { Sid = "IamListPolicies", Effect = "Allow", Action = "iam:ListPolicies", Resource = "*" },
      { Sid = "PassOpsReplicaHeartbeatRole", Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::111111111111:role/zzopszz*-sandbox-ops-heartbeat", Condition = { StringEquals = { "iam:PassedToService" = "scheduler.amazonaws.com" } } },
      { Sid = "PassOpsReplicaChatRole", Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::111111111111:role/zzopszz*-sandbox-ops-chat", Condition = { StringEquals = { "iam:PassedToService" = "chatbot.amazonaws.com" } } },
      { Sid = "ReadChatbotServiceLinkedRole", Effect = "Allow", Action = "iam:GetRole", Resource = "arn:aws:iam::111111111111:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" },
      {
        Sid      = "ChatbotCreateSlackChannelConfiguration"
        Effect   = "Allow"
        Action   = "chatbot:CreateSlackChannelConfiguration"
        Resource = "*"
        Condition = {
          StringLike   = { "aws:RequestTag/tabp:run" = "zzopszz*" }
          StringEquals = { "aws:RequestTag/tabp:usecase" = "ops-notification" }
        }
      },
      {
        Sid      = "ManageOpsReplicaChatConfiguration"
        Effect   = "Allow"
        Action   = ["chatbot:DeleteSlackChannelConfiguration", "chatbot:TagResource", "chatbot:UpdateSlackChannelConfiguration"]
        Resource = "arn:aws:chatbot::111111111111:chat-configuration/slack-channel/zzopszz*-sandbox-ops-chat"
      },
      { Sid = "ChatbotDescribeSlackChannelConfigurations", Effect = "Allow", Action = "chatbot:DescribeSlackChannelConfigurations", Resource = "*" },
    ]
    error_message = "ops-notification の2枚目が、入力の接頭辞と project から組んだ文とちょうど同じではありません。"
  }

  assert {
    condition = alltrue([
      for role in ["integration", "cleanup"] :
      [for s in jsondecode(aws_iam_role_policy.this[role].policy).Statement : s if contains(["DenyResidentTopics", "DenyResidentSchedules", "DenyResidentChatConfigurations"], s.Sid)] == [
        { Sid = "DenyResidentTopics", Effect = "Deny", Action = "*", Resource = "arn:aws:sns:*:111111111111:other-*" },
        { Sid = "DenyResidentSchedules", Effect = "Deny", Action = "*", Resource = ["arn:aws:scheduler:*:111111111111:schedule-group/other-*", "arn:aws:scheduler:*:111111111111:schedule/other-*", "arn:aws:scheduler:*:111111111111:schedule/*/other-*"] },
        { Sid = "DenyResidentChatConfigurations", Effect = "Deny", Action = "*", Resource = "arn:aws:chatbot:*:111111111111:chat-configuration/slack-channel/other-*" },
      ]
    ])
    error_message = "常駐の topic・schedule・Slack の channel の構成を守る Deny が、入力の project の名前の、条件の無い、すべての region の文ではありません。"
  }
}

# 決定21 の上限（1枚は 6,144 文字の 90%、role あたりの managed policy は 10 枚）。入力は policy_length_sandbox と同じ境界。
run "replica_policy_length" {
  command = apply

  variables {
    name_prefix             = "abcdefghijklmnopqrstuvwxyz0123456-sandbox"
    state_bucket_arn        = format("arn:aws-us-gov:s3:::%063d", 1)
    state_key_arn           = "arn:aws-us-gov:kms:us-isof-south-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn          = "arn:aws-us-gov:kms:us-isof-south-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab"
    plan_output_bucket_arn  = format("arn:aws-us-gov:s3:::%063d", 2)
    apply_output_bucket_arn = format("arn:aws-us-gov:s3:::%063d", 3)
    break_glass_arns        = [for i in range(4) : format("arn:aws-us-gov:iam::123456789012:group/break-glass/%0128d", i)]
    replica_prefixes        = { state-backend = "itsbitsb", audit-evidence = "itaeitae", account-baseline = "itab", private-aws-access = "itpaitpa", image-registry = "itiritir", ops-notification = "iton", security-tooling = "itstitst" }
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "123456789012" }
  }
  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-us-gov" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "us-isof-south-1" }
  }
  override_resource {
    target = aws_iam_openid_connect_provider.github
    values = { arn = "arn:aws-us-gov:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
  }

  # endpoint の service の名前と、リージョンの条件と、EC2 の ARN は、provider のリージョンに追う。
  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-private-aws-access"].policy).Statement : s.Condition.StringEquals["ec2:VpceServiceName"] if s.Sid == "PrivateAccessReplicaCreateVpcEndpoint"] == [[
      "com.amazonaws.us-isof-south-1.ecr.api", "com.amazonaws.us-isof-south-1.ecr.dkr", "com.amazonaws.us-isof-south-1.logs", "com.amazonaws.us-isof-south-1.s3", "com.amazonaws.us-isof-south-1.secretsmanager",
    ]]
    error_message = "endpoint の作成の文の service の名前が、provider のリージョン（us-isof-south-1）の5つになっていません。"
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.replica["integration-private-aws-access-2"].policy).Statement : s.Resource == "*" && s.Condition == { StringEquals = { "aws:RequestedRegion" = "us-isof-south-1" } } if contains(flatten([s.Resource]), "*")
    ]) && length([for s in jsondecode(aws_iam_policy.replica["integration-private-aws-access-2"].policy).Statement : s if contains(flatten([s.Resource]), "*")]) == 11
    error_message = "Resource に \"*\" を持つ文が 11 個でないか、Resource が \"*\" だけでないか、リージョンの条件が provider のリージョン（us-isof-south-1）になっていません。"
  }

  assert {
    condition = { for s in jsondecode(aws_iam_policy.replica["integration-private-aws-access"].policy).Statement : s.Sid => s.Resource } == {
      PrivateAccessReplicaCreateVpc                     = "arn:aws-us-gov:ec2:us-isof-south-1:123456789012:vpc/*"
      PrivateAccessReplicaCreateSubnet                  = "arn:aws-us-gov:ec2:us-isof-south-1:123456789012:subnet/*"
      PrivateAccessReplicaCreateRouteTable              = "arn:aws-us-gov:ec2:us-isof-south-1:123456789012:route-table/*"
      PrivateAccessReplicaCreateSecurityGroup           = "arn:aws-us-gov:ec2:us-isof-south-1:123456789012:security-group/*"
      PrivateAccessReplicaCreateVpcEndpoint             = "arn:aws-us-gov:ec2:us-isof-south-1:123456789012:vpc-endpoint/*"
      PrivateAccessReplicaAuthorizeSecurityGroupIngress = "arn:aws-us-gov:ec2:us-isof-south-1:123456789012:security-group-rule/*"
      ManagePrivateAccessReplicaNetwork                 = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint"] : "arn:aws-us-gov:ec2:us-isof-south-1:123456789012:${t}/*"]
      TagPrivateAccessReplicaOnCreate                   = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint", "security-group-rule"] : "arn:aws-us-gov:ec2:us-isof-south-1:123456789012:${t}/*"]
    }
    error_message = "1枚目の EC2 の文の Resource が、provider の partition・リージョン・アカウントの、文ごとの型の ARN とちょうど同じではありません。"
  }

  assert {
    condition     = length(aws_iam_policy.replica) == 9 && alltrue([for p in values(aws_iam_policy.replica) : length(p.policy) <= 5529 && length(p.name) <= 128])
    error_message = "境界の入力で、usecase ごとの器が9枚でないか、5,529 文字（6,144 文字の 90%）か、名前の上限を超えています。"
  }

  assert {
    condition     = length(aws_iam_role_policy.this["integration"].policy) <= 9216 && length(aws_iam_role_policy.this["cleanup"].policy) <= 9216
    error_message = "境界の入力で、検証の role か掃除の role の inline policy が 9,216 文字（10,240 文字の 90%）を超えています。"
  }

  assert {
    condition     = [for s in jsondecode(aws_iam_policy.replica["integration-audit-evidence-3"].policy).Statement : s.Resource if s.Sid == "CloudwatchDescribeAlarms"] == ["arn:aws-us-gov:cloudwatch:us-isof-south-1:123456789012:alarm:*"]
    error_message = "alarm の列挙の文の Resource が、入力の partition・リージョン・アカウントの alarm:* ではありません。"
  }

  assert {
    condition     = [for s in jsondecode(aws_iam_policy.replica["integration-audit-evidence-3"].policy).Statement : s.Condition["ForAllValues:StringLike"]["cloudwatch:AlarmActions"] if s.Sid == "CreateAuditReplicaAlarms"] == ["arn:aws-us-gov:sns:us-isof-south-1:123456789012:itaeitae*-sandbox-audit-notify"]
    error_message = "alarm の作成の文の通知先の条件が、入力の partition・リージョン・アカウント・接頭辞の複製の Topic の ARN ではありません。"
  }

  assert {
    condition = alltrue([
      for role in ["integration", "cleanup"] :
      [for s in jsondecode(aws_iam_role_policy.this[role].policy).Statement : s if s.Sid == "DenyResidentRepositories"] == [{
        Sid       = "DenyResidentRepositories"
        Effect    = "Deny"
        NotAction = "ecr:DescribeRepositories"
        Resource  = "arn:aws-us-gov:ecr:*:123456789012:repository/${split("-", var.name_prefix)[0]}-*"
      }]
    ])
    error_message = "境界の入力で、常駐の repository の Deny が、入力の partition・アカウント・project の repository/<project>-*（region は *）への、一覧を除く Deny の1文ではありません。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-image-registry"].policy).Statement : s if s.Sid == "ListRepositories"] == [{
      Sid      = "ListRepositories"
      Effect   = "Allow"
      Action   = "ecr:DescribeRepositories"
      Resource = "arn:aws-us-gov:ecr:us-isof-south-1:123456789012:repository/*"
    }]
    error_message = "境界の入力で、repository の一覧の文が、入力の partition・リージョン・アカウントの repository/* への ecr:DescribeRepositories の1文ではありません。"
  }

  assert {
    condition     = [for s in jsondecode(aws_iam_policy.replica["integration-audit-evidence-2"].policy).Statement : s.Resource if s.Sid == "TagAuditReplicaDeliveries"] == ["arn:aws-us-gov:logs:us-isof-south-1:123456789012:delivery:*"]
    error_message = "delivery の tag の書き込みの Resource が、provider の partition・リージョン・アカウントの delivery:* になっていません。"
  }

  assert {
    condition     = length(aws_iam_role_policy_attachments_exclusive.this["integration"].policy_arns) == 9
    error_message = "検証の role の managed policy が、器の9枚ではありません（決定21 の上限は 10 枚）。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-security-tooling"].policy).Statement : [s.Sid, s.Resource, try(s.Condition, null)]] == [
      ["CreateFindingReplicaRule", "arn:aws-us-gov:events:us-isof-south-1:123456789012:rule/itstitst*-security-sec-guardduty", {
        StringLike                  = { "aws:RequestTag/tabp:run" = "itstitst*" }
        StringEquals                = { "aws:RequestTag/tabp:usecase" = "security-tooling" }
        "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
      }],
      ["ManageFindingReplicaRule", "arn:aws-us-gov:events:us-isof-south-1:123456789012:rule/itstitst*-security-sec-guardduty", null],
      ["PutFindingReplicaTarget", "arn:aws-us-gov:events:us-isof-south-1:123456789012:rule/itstitst*-security-sec-guardduty", {
        "ForAllValues:ArnLike" = { "events:TargetArn" = ["arn:aws-us-gov:sns:us-isof-south-1:123456789012:itstitst*-security-ops-notification"] }
        Null                   = { "events:TargetArn" = "false" }
      }],
      ["CreateFindingReplicaQueue", "arn:aws-us-gov:sqs:us-isof-south-1:123456789012:itstitst*-security-sec-guardduty-dlq", {
        StringLike                  = { "aws:RequestTag/tabp:run" = "itstitst*" }
        StringEquals                = { "aws:RequestTag/tabp:usecase" = "security-tooling" }
        "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
      }],
      ["ManageFindingReplicaQueue", "arn:aws-us-gov:sqs:us-isof-south-1:123456789012:itstitst*-security-sec-guardduty-dlq", null],
      ["EventsListRules", "*", { StringEquals = { "aws:RequestedRegion" = "us-isof-south-1" } }],
      ["SqsListQueues", "*", { StringEquals = { "aws:RequestedRegion" = "us-isof-south-1" } }],
      ["CreateFindingReplicaTopic", "arn:aws-us-gov:sns:us-isof-south-1:123456789012:itstitst*-security-ops-notification", {
        StringLike                  = { "aws:RequestTag/tabp:run" = "itstitst*" }
        StringEquals                = { "aws:RequestTag/tabp:usecase" = "security-tooling" }
        "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
      }],
      ["ManageFindingReplicaKeyAliases", [
        "arn:aws-us-gov:kms:us-isof-south-1:123456789012:alias/itstitst*-security-ops-notification",
        "arn:aws-us-gov:kms:us-isof-south-1:123456789012:alias/itstitst*-security-sec-guardduty-dlq",
        "arn:aws-us-gov:kms:us-isof-south-1:123456789012:key/*",
      ], null],
      ["CreateFindingReplicaAlarms", [for n in ["failed", "dlq-sent", "dlq-failed", "success-rate"] : "arn:aws-us-gov:cloudwatch:us-isof-south-1:123456789012:alarm:itstitst*-security-sec-guardduty-${n}"], {
        StringLike                  = { "aws:RequestTag/tabp:run" = "itstitst*" }
        StringEquals                = { "aws:RequestTag/tabp:usecase" = "security-tooling" }
        "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
        "ForAllValues:StringLike"   = { "cloudwatch:AlarmActions" = "arn:aws-us-gov:sns:us-isof-south-1:123456789012:itstitst*-security-ops-notification" }
      }],
      ["ManageFindingReplicaTopicAndAlarms", concat(["arn:aws-us-gov:sns:us-isof-south-1:123456789012:itstitst*-security-ops-notification"], [for n in ["failed", "dlq-sent", "dlq-failed", "success-rate"] : "arn:aws-us-gov:cloudwatch:us-isof-south-1:123456789012:alarm:itstitst*-security-sec-guardduty-${n}"]), {
        StringLike   = { "aws:ResourceTag/tabp:run" = "itstitst*" }
        StringEquals = { "aws:ResourceTag/tabp:usecase" = "security-tooling" }
      }],
      ["ReadFindingReplicaTopicAndAlarms", concat(["arn:aws-us-gov:sns:us-isof-south-1:123456789012:itstitst*-security-ops-notification"], [for n in ["failed", "dlq-sent", "dlq-failed", "success-rate"] : "arn:aws-us-gov:cloudwatch:us-isof-south-1:123456789012:alarm:itstitst*-security-sec-guardduty-${n}"]), {
        StringLikeIfExists   = { "aws:ResourceTag/tabp:run" = "itstitst*" }
        StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "security-tooling" }
      }],
    ]
    error_message = "境界の入力で、security-tooling の頁の Resource と条件が、入力の接頭辞・partition・リージョン・アカウントから組まれていません。"
  }

  assert {
    condition = alltrue([
      for role in ["integration", "cleanup"] :
      [for s in jsondecode(aws_iam_role_policy.this[role].policy).Statement : s if contains(["DenyResidentEventRules", "DenyResidentQueues"], s.Sid)] == [
        { Sid = "DenyResidentEventRules", Effect = "Deny", Action = "*", Resource = "arn:aws-us-gov:events:*:123456789012:rule/${split("-", var.name_prefix)[0]}-*" },
        { Sid = "DenyResidentQueues", Effect = "Deny", Action = "*", Resource = "arn:aws-us-gov:sqs:*:123456789012:${split("-", var.name_prefix)[0]}-*" },
      ]
    ])
    error_message = "境界の入力で、常駐の rule と queue を守る Deny が、入力の partition・アカウント・project の、条件の無い、すべての region の文ではありません。"
  }

  assert {
    condition = (
      [for s in jsondecode(aws_iam_role_policy.this["integration"].policy).Statement : s if s.Sid == "DenyCustomBusRules"] == [
        { Sid = "DenyCustomBusRules", Effect = "Deny", Action = "*", Resource = "arn:aws-us-gov:events:*:123456789012:rule/*/*" },
      ] &&
      [for s in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : s.Sid if s.Effect == "Deny"] == [
        "DenyResidentBuckets", "DenyResidentKeyChange", "DenyResidentAliasChange", "DenyResidentIam",
        "DenyResidentLogs", "DenyResidentAlarms", "DenyResidentTrails", "DenyResidentTopics", "DenyForeignEc2Change", "DenyResidentRepositories",
        "DenyResidentSchedules", "DenyResidentChatConfigurations", "DenyResidentEventRules", "DenyResidentQueues",
      ] &&
      length([for s in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : s if { for k, v in s : k => v if k != "Sid" } == { Effect = "Deny", Action = "*", Resource = "arn:aws-us-gov:events:*:123456789012:rule/*/*" }]) == 0 &&
      alltrue([for s in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : !contains(flatten([try(s.Resource, [])]), "arn:aws-us-gov:events:*:123456789012:rule/*/*")])
    )
    error_message = "境界の入力で、検証の role の custom event bus の rule の Deny が、入力の partition とアカウントの rule/*/* への、条件の無い Action \"*\" の1文ではないか、掃除の role の Deny が常駐を守る14の文ではないか、掃除の role に同じ custom event bus の Deny か、その ARN を Resource に持つ文が在ります。"
  }

  # us-east-1 は aws の partition の region（repository-wide/ADR-0208 決定5）。ほかの partition の instance は、頁の集合は同じで、
  # us-east-1 の文と Resource を持たない。常駐を守る Deny は、partition に依らず置く。
  assert {
    condition = (
      alltrue([for p in values(aws_iam_policy.replica) : !strcontains(p.policy, "us-east-1")]) &&
      alltrue([for role in ["integration", "cleanup"] : !strcontains(aws_iam_role_policy.this[role].policy, "us-east-1")])
    )
    error_message = "aws の partition の外の instance の policy に、us-east-1 を名指す文が在ります。"
  }

  assert {
    condition = jsondecode(aws_iam_policy.replica["integration-ops-notification"].policy).Statement == [
      {
        Sid      = "CreateOpsReplicaTopics"
        Effect   = "Allow"
        Action   = ["sns:CreateTopic", "sns:TagResource"]
        Resource = ["arn:aws-us-gov:sns:us-isof-south-1:123456789012:iton*-sandbox-ops-notification"]
        Condition = {
          StringLike                  = { "aws:RequestTag/tabp:run" = "iton*" }
          StringEquals                = { "aws:RequestTag/tabp:usecase" = "ops-notification" }
          "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
        }
      },
      {
        Sid      = "ManageOpsReplicaTopics"
        Effect   = "Allow"
        Action   = ["sns:DeleteTopic", "sns:SetTopicAttributes"]
        Resource = ["arn:aws-us-gov:sns:us-isof-south-1:123456789012:iton*-sandbox-ops-notification"]
        Condition = {
          StringLike   = { "aws:ResourceTag/tabp:run" = "iton*" }
          StringEquals = { "aws:ResourceTag/tabp:usecase" = "ops-notification" }
        }
      },
      {
        Sid       = "ReadOpsReplicaTopics"
        Effect    = "Allow"
        Action    = ["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"]
        Resource  = ["arn:aws-us-gov:sns:us-isof-south-1:123456789012:iton*-sandbox-ops-notification"]
        Condition = { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "iton*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "ops-notification" } }
      },
      { Sid = "SnsListTopics", Effect = "Allow", Action = "sns:ListTopics", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["us-isof-south-1"] } } },
      { Sid = "SnsListSubscriptions", Effect = "Allow", Action = "sns:ListSubscriptions", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["us-isof-south-1"] } } },
      {
        Sid      = "ManageOpsReplicaKeyAliases"
        Effect   = "Allow"
        Action   = ["kms:CreateAlias", "kms:DeleteAlias"]
        Resource = ["arn:aws-us-gov:kms:us-isof-south-1:123456789012:alias/iton*-sandbox-ops-notification", "arn:aws-us-gov:kms:us-isof-south-1:123456789012:key/*"]
      },
      {
        Sid      = "ManageOpsReplicaScheduleGroups"
        Effect   = "Allow"
        Action   = ["scheduler:CreateScheduleGroup", "scheduler:DeleteScheduleGroup", "scheduler:GetScheduleGroup", "scheduler:ListTagsForResource", "scheduler:TagResource"]
        Resource = ["arn:aws-us-gov:scheduler:us-isof-south-1:123456789012:schedule-group/iton*-sandbox-ops-heartbeat"]
      },
      {
        Sid      = "ManageOpsReplicaSchedules"
        Effect   = "Allow"
        Action   = ["scheduler:CreateSchedule", "scheduler:DeleteSchedule", "scheduler:GetSchedule", "scheduler:UpdateSchedule"]
        Resource = ["arn:aws-us-gov:scheduler:us-isof-south-1:123456789012:schedule/iton*-sandbox-ops-heartbeat/iton*-sandbox-ops-heartbeat"]
      },
      { Sid = "SchedulerListScheduleGroups", Effect = "Allow", Action = "scheduler:ListScheduleGroups", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["us-isof-south-1"] } } },
      { Sid = "SchedulerListSchedules", Effect = "Allow", Action = "scheduler:ListSchedules", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = ["us-isof-south-1"] } } },
    ]
    error_message = "aws の partition の外の instance の ops-notification の1枚目が、provider のリージョンの文だけ（us-east-1 の鍵の文と Resource を持たない形）ではありません。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-ops-notification-2"].policy).Statement : s.Resource if contains(["AttachOpsReplicaChatPolicy", "ManageOpsReplicaChatPolicy", "ManageOpsReplicaChatConfiguration"], s.Sid)] == [
      "arn:aws-us-gov:iam::123456789012:role/iton*-sandbox-ops-chat", "arn:aws-us-gov:iam::123456789012:policy/iton*-sandbox-ops-chat-read", "arn:aws-us-gov:chatbot::123456789012:chat-configuration/slack-channel/iton*-sandbox-ops-chat",
    ]
    error_message = "ops-notification の2枚目の Resource が、入力の partition とアカウントから組まれていません。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-ops-notification-2"].policy).Statement : [s.Sid, try(s.Condition, null)]] == [
      ["WriteOpsReplicaRoles", { StringEquals = { "iam:PermissionsBoundary" = "arn:aws-us-gov:iam::123456789012:policy/abcdefghijklmnopqrstuvwxyz0123456-sandbox-ci-integration-boundary" } }],
      ["WriteOpsReplicaHeartbeatPolicy", { StringEquals = { "iam:PermissionsBoundary" = "arn:aws-us-gov:iam::123456789012:policy/abcdefghijklmnopqrstuvwxyz0123456-sandbox-ci-integration-boundary" } }],
      ["ReadOpsReplicaRoles", null],
      ["AttachOpsReplicaChatPolicy", {
        ArnLike      = { "iam:PolicyARN" = "arn:aws-us-gov:iam::123456789012:policy/iton*-sandbox-ops-chat-read" }
        StringEquals = { "iam:PermissionsBoundary" = "arn:aws-us-gov:iam::123456789012:policy/abcdefghijklmnopqrstuvwxyz0123456-sandbox-ci-integration-boundary" }
      }],
      ["ManageOpsReplicaChatPolicy", null],
      ["IamListPolicies", null],
      ["PassOpsReplicaHeartbeatRole", { StringEquals = { "iam:PassedToService" = "scheduler.amazonaws.com" } }],
      ["PassOpsReplicaChatRole", { StringEquals = { "iam:PassedToService" = "chatbot.amazonaws.com" } }],
      ["ReadChatbotServiceLinkedRole", null],
      ["ChatbotCreateSlackChannelConfiguration", { StringLike = { "aws:RequestTag/tabp:run" = "iton*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "ops-notification" } }],
      ["ManageOpsReplicaChatConfiguration", null],
      ["ChatbotDescribeSlackChannelConfigurations", null],
    ]
    error_message = "aws の partition の外の instance の ops-notification の2枚目の、文の並びと条件が、aws の partition のものと同じではありません。"
  }

  assert {
    condition = alltrue([
      for role in ["integration", "cleanup"] :
      [for s in jsondecode(aws_iam_role_policy.this[role].policy).Statement : s.Resource if contains(["DenyResidentTopics", "DenyResidentSchedules", "DenyResidentChatConfigurations"], s.Sid)] == [
        "arn:aws-us-gov:sns:*:123456789012:abcdefghijklmnopqrstuvwxyz0123456-*",
        ["arn:aws-us-gov:scheduler:*:123456789012:schedule-group/abcdefghijklmnopqrstuvwxyz0123456-*", "arn:aws-us-gov:scheduler:*:123456789012:schedule/abcdefghijklmnopqrstuvwxyz0123456-*", "arn:aws-us-gov:scheduler:*:123456789012:schedule/*/abcdefghijklmnopqrstuvwxyz0123456-*"],
        "arn:aws-us-gov:chatbot:*:123456789012:chat-configuration/slack-channel/abcdefghijklmnopqrstuvwxyz0123456-*",
      ]
    ])
    error_message = "常駐の topic・schedule・Slack の channel の構成を守る Deny の Resource が、入力の partition・アカウント・project から組まれていません。"
  }
}

# us-east-1 を置くのは aws の partition だけで、ほかのどの partition でも置かない。
run "ops_notification_in_aws_cn" {
  command = plan

  variables {
    state_bucket_arn        = "arn:aws-cn:s3:::tabp-sandbox-tfstate-111111111111-cn-north-1-an"
    state_key_arn           = "arn:aws-cn:kms:cn-north-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn          = "arn:aws-cn:kms:cn-north-1:111111111111:key/5678abcd-12ab-34cd-56ef-1234567890ab"
    plan_output_bucket_arn  = "arn:aws-cn:s3:::tabp-sandbox-tfplan-111111111111-cn-north-1-an"
    apply_output_bucket_arn = "arn:aws-cn:s3:::tabp-sandbox-tfapply-111111111111-cn-north-1-an"
    break_glass_arns        = ["arn:aws-cn:iam::111111111111:role/break-glass/tabp-break-glass"]
  }

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-cn" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "cn-north-1" }
  }
  override_resource {
    target = aws_iam_openid_connect_provider.github
    values = { arn = "arn:aws-cn:iam::111111111111:oidc-provider/token.actions.githubusercontent.com" }
  }

  assert {
    condition = (
      length(aws_iam_policy.replica) == 9 &&
      alltrue([for p in values(aws_iam_policy.replica) : !strcontains(p.policy, "us-east-1")]) &&
      [for s in jsondecode(aws_iam_policy.replica["integration-ops-notification"].policy).Statement : s.Sid] == [
        "CreateOpsReplicaTopics", "ManageOpsReplicaTopics", "ReadOpsReplicaTopics", "SnsListTopics", "SnsListSubscriptions", "ManageOpsReplicaKeyAliases", "ManageOpsReplicaScheduleGroups", "ManageOpsReplicaSchedules", "SchedulerListScheduleGroups", "SchedulerListSchedules",
      ]
    )
    error_message = "aws-cn の instance の ops-notification の頁が、us-east-1 の文か Resource を持つか、頁の集合が違います。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-ops-notification"].policy).Statement : [s.Resource, try(s.Condition, null)] if contains(["CreateOpsReplicaTopics", "ManageOpsReplicaTopics", "SnsListTopics", "SnsListSubscriptions", "SchedulerListScheduleGroups", "SchedulerListSchedules"], s.Sid)] == [
      [["arn:aws-cn:sns:cn-north-1:111111111111:iton*-sandbox-ops-notification"], { StringLike = { "aws:RequestTag/tabp:run" = "iton*" }, StringEquals = { "aws:RequestTag/tabp:usecase" = "ops-notification" }, "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] } }],
      [["arn:aws-cn:sns:cn-north-1:111111111111:iton*-sandbox-ops-notification"], { StringLike = { "aws:ResourceTag/tabp:run" = "iton*" }, StringEquals = { "aws:ResourceTag/tabp:usecase" = "ops-notification" } }],
      ["*", { StringEquals = { "aws:RequestedRegion" = ["cn-north-1"] } }],
      ["*", { StringEquals = { "aws:RequestedRegion" = ["cn-north-1"] } }],
      ["*", { StringEquals = { "aws:RequestedRegion" = ["cn-north-1"] } }],
      ["*", { StringEquals = { "aws:RequestedRegion" = ["cn-north-1"] } }],
    ]
    error_message = "aws-cn の instance の ops-notification の topic の Resource か、4つの一覧の文の region の条件が、provider のリージョンだけではありません。"
  }

  assert {
    condition = [for s in jsondecode(aws_iam_policy.replica["integration-ops-notification"].policy).Statement : s if contains(["CreateOpsReplicaTopics", "ManageOpsReplicaTopics", "ReadOpsReplicaTopics"], s.Sid)] == [
      {
        Sid      = "CreateOpsReplicaTopics"
        Effect   = "Allow"
        Action   = ["sns:CreateTopic", "sns:TagResource"]
        Resource = ["arn:aws-cn:sns:cn-north-1:111111111111:iton*-sandbox-ops-notification"]
        Condition = {
          StringLike                  = { "aws:RequestTag/tabp:run" = "iton*" }
          StringEquals                = { "aws:RequestTag/tabp:usecase" = "ops-notification" }
          "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
        }
      },
      {
        Sid      = "ManageOpsReplicaTopics"
        Effect   = "Allow"
        Action   = ["sns:DeleteTopic", "sns:SetTopicAttributes"]
        Resource = ["arn:aws-cn:sns:cn-north-1:111111111111:iton*-sandbox-ops-notification"]
        Condition = {
          StringLike   = { "aws:ResourceTag/tabp:run" = "iton*" }
          StringEquals = { "aws:ResourceTag/tabp:usecase" = "ops-notification" }
        }
      },
      {
        Sid       = "ReadOpsReplicaTopics"
        Effect    = "Allow"
        Action    = ["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"]
        Resource  = ["arn:aws-cn:sns:cn-north-1:111111111111:iton*-sandbox-ops-notification"]
        Condition = { StringLikeIfExists = { "aws:ResourceTag/tabp:run" = "iton*" }, StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = "ops-notification" } }
      },
    ]
    error_message = "aws-cn の instance の ops-notification の topic の作成の文と管理の文が、Action・Resource・Condition の分け方のとおりではありません。"
  }
}

# ops-notification の頁の長さ（aws の partition で、名前と接頭辞が最も長い入力）。
run "ops_notification_policy_length" {
  command = plan

  variables {
    name_prefix      = "abcdefghijklmnopqrstuvwxyz0123456-sandbox"
    replica_prefixes = { state-backend = "itsb", audit-evidence = "itae", account-baseline = "itab", private-aws-access = "itpa", image-registry = "itir", ops-notification = "itonxxxx", security-tooling = "itst" }
    state_bucket_arn = "arn:aws:s3:::abcdefghijklmnopqrstuvwxyz0123456-sandbox-tfstate-111111111111-ap-southeast-4-an"
    state_key_arn    = "arn:aws:kms:ap-southeast-4:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn   = "arn:aws:kms:ap-southeast-4:111111111111:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  }

  override_data {
    target = data.aws_region.current
    values = { region = "ap-southeast-4" }
  }

  assert {
    condition     = length(aws_iam_policy.replica) == 9 && alltrue([for p in values(aws_iam_policy.replica) : length(p.policy) <= 5529 && length(p.name) <= 128])
    error_message = "境界の入力で、usecase ごとの器が9枚でないか、5,529 文字（6,144 文字の 90%）か、名前の上限を超えています。"
  }

  assert {
    condition     = length(aws_iam_role_policy.this["integration"].policy) <= 9216 && length(aws_iam_role_policy.this["cleanup"].policy) <= 9216
    error_message = "境界の入力で、検証の role か掃除の role の inline policy が 9,216 文字（10,240 文字の 90%）を超えています。"
  }
}
