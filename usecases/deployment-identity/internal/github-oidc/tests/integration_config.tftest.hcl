# Config の検証の role（deployment-identity/ADR-0201 決定25、repository-wide/ADR-0602 決定13）。
mock_provider "aws" {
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

# provider の ARN は plan では決まらないので、mock の apply で確かめる。
run "config_role_in_sandbox" {
  command = apply

  assert {
    condition     = aws_iam_role.this["integration_config"].name == "tabp-sandbox-ci-integration-config" && aws_iam_role.this["integration_config"].max_session_duration == 3600 && aws_iam_role.this["integration_config"].permissions_boundary == null
    error_message = "sandbox の Config の検証の role が、名前 tabp-sandbox-ci-integration-config・セッションの上限1時間・boundary なしで作られていません。"
  }

  assert {
    condition = jsondecode(aws_iam_role.this["integration_config"].assume_role_policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Effect    = "Allow"
          Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
          Action    = "sts:AssumeRoleWithWebIdentity"
          Condition = {
            StringEquals = {
              "token.actions.githubusercontent.com:aud"                 = "sts.amazonaws.com"
              "token.actions.githubusercontent.com:sub"                 = "repo:octo-org@123456/octo-repo@456789:environment:sandbox-integration-config"
              "token.actions.githubusercontent.com:repository_id"       = "456789"
              "token.actions.githubusercontent.com:repository_owner_id" = "123456"
            }
          }
        },
      ]
    }
    error_message = "Config の検証の role の信頼条件が、environment sandbox-integration-config と、リポジトリと所有者の ID に完全一致で限られた1文になっていません。"
  }

  assert {
    condition     = output.roles.integration_config == { name = "tabp-sandbox-ci-integration-config", environment = "sandbox-integration-config" } && output.role_arns.integration_config == "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration-config"
    error_message = "Config の検証の role の名前・environment・ARN が output に出ていません。"
  }

  assert {
    condition = jsonencode([
      aws_iam_role_policy.this["integration_config"].name,
      aws_iam_role_policies_exclusive.this["integration_config"].role_name,
      sort(tolist(aws_iam_role_policies_exclusive.this["integration_config"].policy_names)),
      aws_iam_role_policy_attachments_exclusive.this["integration_config"].role_name,
      sort(tolist(aws_iam_role_policy_attachments_exclusive.this["integration_config"].policy_arns)),
    ]) == jsonencode(["integration_config", "tabp-sandbox-ci-integration-config", ["integration_config"], "tabp-sandbox-ci-integration-config", []])
    error_message = "Config の検証の role が、inline policy の integration_config だけを持ち、managed policy を持たない排他になっていません。"
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.this["integration_config"].policy) == {
      Version = "2012-10-17"
      Statement = [
        { Sid = "DenyResidentBuckets", Effect = "Deny", Action = "*", Resource = ["arn:aws:s3:::tabp-*", "arn:aws:s3:::tabp-*/*"] },
        {
          Sid       = "DenyResidentKeyChange"
          Effect    = "Deny"
          Action    = ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"]
          Resource  = "arn:aws:kms:*:111111111111:key/*"
          Condition = { "ForAnyValue:StringLike" = { "kms:ResourceAliases" = "alias/tabp-*" } }
        },
        { Sid = "DenyResidentAliasChange", Effect = "Deny", Action = ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"], Resource = "arn:aws:kms:*:111111111111:alias/tabp-*" },
        { Sid = "DenyResidentIam", Effect = "Deny", Action = "*", Resource = ["arn:aws:iam::111111111111:role/tabp-*", "arn:aws:iam::111111111111:policy/tabp-*"] },
        { Sid = "ListAllMyBuckets", Effect = "Allow", Action = "s3:ListAllMyBuckets", Resource = "*" },
        {
          Sid      = "CreateReplicaKeys"
          Effect   = "Allow"
          Action   = "kms:CreateKey"
          Resource = "*"
          Condition = {
            StringEquals         = { "kms:KeySpec" = "SYMMETRIC_DEFAULT", "kms:KeyUsage" = "ENCRYPT_DECRYPT" }
            StringEqualsIfExists = { "kms:KeyOrigin" = "AWS_KMS" }
            BoolIfExists         = { "kms:MultiRegion" = "false" }
          }
        },
        {
          Sid      = "ManageReplicaKeys"
          Effect   = "Allow"
          Action   = ["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"]
          Resource = "arn:aws:kms:ap-northeast-1:111111111111:key/*"
        },
        { Sid = "ReadKeys", Effect = "Allow", Action = ["kms:DescribeKey", "kms:ListResourceTags"], Resource = "arn:aws:kms:ap-northeast-1:111111111111:key/*" },
        { Sid = "ListKeys", Effect = "Allow", Action = "kms:ListKeys", Resource = "*" },
        { Sid = "ListKeyAliases", Effect = "Allow", Action = "kms:ListAliases", Resource = "*" },
        { Sid = "DenyLockoutSafetyBypass", Effect = "Deny", Action = ["kms:CreateKey", "kms:PutKeyPolicy"], Resource = "*", Condition = { Bool = { "kms:BypassPolicyLockoutSafetyCheck" = "true" } } },
        {
          Sid       = "CreateReplicaBuckets"
          Effect    = "Allow"
          Action    = "s3:CreateBucket"
          Resource  = "arn:aws:s3:::itab*-sandbox-config-111111111111-ap-northeast-1-an"
          Condition = { StringEquals = { "s3:x-amz-bucket-namespace" = "account-regional" } }
        },
        {
          Sid      = "ManageReplicaBuckets"
          Effect   = "Allow"
          Action   = ["s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:GetAccelerateConfiguration", "s3:GetBucketAcl", "s3:GetBucketCORS", "s3:GetBucketLogging", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketOwnershipControls", "s3:GetBucketPolicy", "s3:GetBucketPublicAccessBlock", "s3:GetBucketRequestPayment", "s3:GetBucketTagging", "s3:GetBucketVersioning", "s3:GetBucketWebsite", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration", "s3:GetReplicationConfiguration", "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:ListBucketVersions", "s3:ListTagsForResource", "s3:PutBucketOwnershipControls", "s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock", "s3:PutBucketTagging", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutLifecycleConfiguration", "s3:TagResource"]
          Resource = "arn:aws:s3:::itab*-sandbox-config-111111111111-ap-northeast-1-an"
        },
        {
          Sid       = "ManageReplicaObjects"
          Effect    = "Allow"
          Action    = ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"]
          Resource  = "arn:aws:s3:::itab*-sandbox-config-111111111111-ap-northeast-1-an/*"
          Condition = { StringEquals = { "s3:ResourceAccount" = "111111111111" } }
        },
        { Sid = "ManageReplicaKeyAliases", Effect = "Allow", Action = ["kms:CreateAlias", "kms:DeleteAlias"], Resource = ["arn:aws:kms:ap-northeast-1:111111111111:alias/itab*-sandbox-config", "arn:aws:kms:ap-northeast-1:111111111111:key/*"] },
        { Sid = "CreateConfigServiceLinkedRole", Effect = "Allow", Action = "iam:CreateServiceLinkedRole", Resource = "arn:aws:iam::111111111111:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig", Condition = { StringEquals = { "iam:AWSServiceName" = "config.amazonaws.com" } } },
        { Sid = "ReadConfigServiceLinkedRole", Effect = "Allow", Action = ["iam:GetRole", "iam:GetServiceLinkedRoleDeletionStatus"], Resource = "arn:aws:iam::111111111111:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig" },
        { Sid = "ReadAbsentConfigServiceLinkedRole", Effect = "Allow", Action = "iam:GetRole", Resource = "arn:aws:iam::111111111111:role/AWSServiceRoleForConfig" },
        {
          Sid      = "TagConfigServiceLinkedRole"
          Effect   = "Allow"
          Action   = "iam:TagRole"
          Resource = "arn:aws:iam::111111111111:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
          Condition = {
            StringLike                  = { "aws:RequestTag/tabp:run" = "itab*" }
            StringEquals                = { "aws:RequestTag/tabp:usecase" = "account-baseline" }
            "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
            StringLikeIfExists          = { "aws:ResourceTag/tabp:run" = "itab*" }
            StringEqualsIfExists        = { "aws:ResourceTag/tabp:usecase" = "account-baseline" }
          }
        },
        {
          Sid      = "DeleteConfigServiceLinkedRole"
          Effect   = "Allow"
          Action   = "iam:DeleteServiceLinkedRole"
          Resource = "arn:aws:iam::111111111111:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
          Condition = {
            StringLike   = { "aws:ResourceTag/tabp:run" = "itab*" }
            StringEquals = { "aws:ResourceTag/tabp:usecase" = "account-baseline" }
          }
        },
        { Sid = "PassConfigServiceLinkedRole", Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::111111111111:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig", Condition = { StringEquals = { "iam:PassedToService" = "config.amazonaws.com" } } },
        {
          Sid       = "DenyOtherKeyChange"
          Effect    = "Deny"
          Action    = ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"]
          Resource  = "arn:aws:kms:*:111111111111:key/*"
          Condition = { "ForAnyValue:StringNotLike" = { "kms:ResourceAliases" = "alias/itab*-sandbox-config" } }
        },
        { Sid = "DenyKeyCreateOutsideRegion", Effect = "Deny", Action = "kms:CreateKey", Resource = "*", Condition = { StringNotEquals = { "aws:RequestedRegion" = "ap-northeast-1" } } },
        { Sid = "ReadConfigRecorders", Effect = "Allow", Action = ["config:DescribeConfigurationRecorderStatus", "config:DescribeConfigurationRecorders"], Resource = "arn:aws:config:*:111111111111:configuration-recorder/itab*-sandbox/*" },
        { Sid = "ManageConfigRecorders", Effect = "Allow", Action = ["config:DeleteConfigurationRecorder", "config:PutConfigurationRecorder", "config:StartConfigurationRecorder", "config:StopConfigurationRecorder"], Resource = "arn:aws:config:*:111111111111:configuration-recorder/itab*-sandbox/*" },
        { Sid = "ListConfigRecorders", Effect = "Allow", Action = "config:ListConfigurationRecorders", Resource = "*" },
        { Sid = "ReadDeliveryChannels", Effect = "Allow", Action = "config:DescribeDeliveryChannels", Resource = "*" },
        { Sid = "PutDeliveryChannels", Effect = "Allow", Action = "config:PutDeliveryChannel", Resource = "*" },
        { Sid = "DeleteDeliveryChannels", Effect = "Allow", Action = "config:DeleteDeliveryChannel", Resource = "*" },
        { Sid = "ReadRetentionConfigurations", Effect = "Allow", Action = "config:DescribeRetentionConfigurations", Resource = "*" },
        { Sid = "PutRetentionConfigurations", Effect = "Allow", Action = "config:PutRetentionConfiguration", Resource = "*" },
        { Sid = "DeleteRetentionConfigurations", Effect = "Allow", Action = "config:DeleteRetentionConfiguration", Resource = "*" },
        {
          Sid       = "DenyConfigOutsideRegions"
          Effect    = "Deny"
          Action    = ["config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel", "config:DeleteRetentionConfiguration", "config:DescribeConfigurationRecorderStatus", "config:DescribeConfigurationRecorders", "config:DescribeDeliveryChannels", "config:DescribeRetentionConfigurations", "config:ListConfigurationRecorders", "config:PutConfigurationRecorder", "config:PutDeliveryChannel", "config:PutRetentionConfiguration", "config:StartConfigurationRecorder", "config:StopConfigurationRecorder"]
          Resource  = "*"
          Condition = { StringNotEquals = { "aws:RequestedRegion" = ["ap-northeast-1", "us-east-1"] } }
        },
      ]
    }
    error_message = "Config の検証の role の inline policy が、常駐を守る Deny・配信先の Bucket と鍵と alias・Config の service-linked role・recorder と delivery channel と retention configuration・使うリージョンの外の Deny になっていません。"
  }

  # Config の Action と、Config の service-linked role への権限は、この role だけが持つ（決定25）。apply の role の作成と読み取りは決定13 の分で、
  # 停止と削除を持たない。
  assert {
    condition = alltrue([
      for k in ["integration", "cleanup"] :
      !strcontains(aws_iam_role_policy.this[k].policy, "config:") && !strcontains(aws_iam_role_policy.this[k].policy, "AWSServiceRoleForConfig") && !strcontains(aws_iam_role_policy.this[k].policy, "itab")
    ])
    error_message = "検証の role か掃除の role の inline policy が、Config の Action か、Config の service-linked role か、account-baseline の複製の名前を持っています。"
  }

  assert {
    condition     = length(aws_iam_policy.replica) > 0 && alltrue([for p in values(aws_iam_policy.replica) : !strcontains(p.policy, "config:") && !strcontains(p.policy, "AWSServiceRoleForConfig") && !strcontains(p.policy, "itab")])
    error_message = "検証の role の usecase ごとの customer managed policy が無いか、Config の Action か、Config の service-linked role か、account-baseline の複製の名前を持っています。"
  }

  # Allow の Resource は、常駐の名前（<project>-）に当たる形を持たない。
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.this["integration_config"].policy).Statement :
      alltrue([for r in flatten([s.Resource]) : !strcontains(r, "tabp-")]) if s.Effect == "Allow"
    ])
    error_message = "Config の検証の role の Allow の Resource が、常駐の名前（tabp-）を持っています。"
  }
}

run "config_role_follows_inputs" {
  command = apply

  variables {
    replica_prefixes        = { state-backend = "itsb", audit-evidence = "itae", account-baseline = "zzcfg", private-aws-access = "itpa", image-registry = "itir", ops-notification = "iton", security-tooling = "itst" }
    name_prefix             = "other-sandbox"
    state_bucket_arn        = "arn:aws:s3:::other-sandbox-tfstate-222222222222-us-west-2-an"
    state_key_arn           = "arn:aws:kms:us-west-2:222222222222:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn          = "arn:aws:kms:us-west-2:222222222222:key/5678abcd-12ab-34cd-56ef-1234567890ab"
    plan_output_bucket_arn  = "arn:aws:s3:::other-sandbox-tfplan-222222222222-us-west-2-an"
    apply_output_bucket_arn = "arn:aws:s3:::other-sandbox-tfapply-222222222222-us-west-2-an"
    break_glass_arns        = ["arn:aws:iam::222222222222:role/break-glass/other-break-glass"]
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "222222222222" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "us-west-2" }
  }

  assert {
    condition = jsonencode({ for s in jsondecode(aws_iam_role_policy.this["integration_config"].policy).Statement : s.Sid => s.Resource if contains(["CreateReplicaBuckets", "ManageReplicaObjects", "ManageReplicaKeyAliases", "ManageConfigRecorders", "ReadConfigServiceLinkedRole", "ReadAbsentConfigServiceLinkedRole", "DenyResidentIam"], s.Sid) }) == jsonencode({
      CreateReplicaBuckets              = "arn:aws:s3:::zzcfg*-sandbox-config-222222222222-us-west-2-an"
      DenyResidentIam                   = ["arn:aws:iam::222222222222:role/other-*", "arn:aws:iam::222222222222:policy/other-*"]
      ManageConfigRecorders             = "arn:aws:config:*:222222222222:configuration-recorder/zzcfg*-sandbox/*"
      ManageReplicaKeyAliases           = ["arn:aws:kms:us-west-2:222222222222:alias/zzcfg*-sandbox-config", "arn:aws:kms:us-west-2:222222222222:key/*"]
      ReadConfigServiceLinkedRole       = "arn:aws:iam::222222222222:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
      ReadAbsentConfigServiceLinkedRole = "arn:aws:iam::222222222222:role/AWSServiceRoleForConfig"
      ManageReplicaObjects              = "arn:aws:s3:::zzcfg*-sandbox-config-222222222222-us-west-2-an/*"
    })
    error_message = "Config の検証の role の Resource が、入力の接頭辞・project・アカウント・リージョンから組まれていません。"
  }

  # 鍵の2つの Deny は、入力の接頭辞の alias と、provider の region に従う。
  assert {
    condition = jsonencode({ for s in jsondecode(aws_iam_role_policy.this["integration_config"].policy).Statement : s.Sid => [s.Resource, s.Condition] if contains(["DenyOtherKeyChange", "DenyKeyCreateOutsideRegion"], s.Sid) }) == jsonencode({
      DenyKeyCreateOutsideRegion = ["*", { StringNotEquals = { "aws:RequestedRegion" = "us-west-2" } }]
      DenyOtherKeyChange         = ["arn:aws:kms:*:222222222222:key/*", { "ForAnyValue:StringNotLike" = { "kms:ResourceAliases" = "alias/zzcfg*-sandbox-config" } }]
    })
    error_message = "ほかの alias を持つ鍵の変更の Deny と、provider の region の外の鍵の作成の Deny が、入力の接頭辞と region になっていません。"
  }

  # Config の Deny は、provider の region と us-east-1（使うリージョン）の外を拒む。
  assert {
    condition     = jsonencode([for s in jsondecode(aws_iam_role_policy.this["integration_config"].policy).Statement : s.Condition if s.Sid == "DenyConfigOutsideRegions"]) == jsonencode([{ StringNotEquals = { "aws:RequestedRegion" = ["us-east-1", "us-west-2"] } }])
    error_message = "Config の Deny のリージョンが、provider の region（us-west-2）と us-east-1 になっていません。"
  }

  # tag の key は project に依らない字面（fixture の default_tags の key）で、値の接頭辞と usecase は入力に従う。
  assert {
    condition = jsonencode({ for s in jsondecode(aws_iam_role_policy.this["integration_config"].policy).Statement : s.Sid => s.Condition if contains(["TagConfigServiceLinkedRole", "DeleteConfigServiceLinkedRole"], s.Sid) }) == jsonencode({
      DeleteConfigServiceLinkedRole = {
        StringLike   = { "aws:ResourceTag/tabp:run" = "zzcfg*" }
        StringEquals = { "aws:ResourceTag/tabp:usecase" = "account-baseline" }
      }
      TagConfigServiceLinkedRole = {
        StringLike                  = { "aws:RequestTag/tabp:run" = "zzcfg*" }
        StringEquals                = { "aws:RequestTag/tabp:usecase" = "account-baseline" }
        "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
        StringLikeIfExists          = { "aws:ResourceTag/tabp:run" = "zzcfg*" }
        StringEqualsIfExists        = { "aws:ResourceTag/tabp:usecase" = "account-baseline" }
      }
    })
    error_message = "Config の service-linked role の tag の書き込みと削除の条件が、入力の接頭辞と、複製の tag の2つの key になっていません。"
  }

  assert {
    condition     = !strcontains(aws_iam_role_policy.this["integration_config"].policy, "itab") && !strcontains(aws_iam_role_policy.this["integration_config"].policy, "tabp-")
    error_message = "Config の検証の role の inline policy に、字面の接頭辞か project が残っています。"
  }
}

run "no_config_role_outside_sandbox" {
  command = plan

  variables {
    name_prefix             = "tabp-dev"
    env                     = "dev"
    state_bucket_arn        = "arn:aws:s3:::tabp-dev-tfstate-111111111111-ap-northeast-1-an"
    plan_output_bucket_arn  = "arn:aws:s3:::tabp-dev-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn = "arn:aws:s3:::tabp-dev-tfapply-111111111111-ap-northeast-1-an"
  }

  assert {
    condition     = !contains(keys(aws_iam_role.this), "integration_config") && !contains(keys(aws_iam_role_policy.this), "integration_config") && !contains(keys(aws_iam_role_policies_exclusive.this), "integration_config") && !contains(keys(aws_iam_role_policy_attachments_exclusive.this), "integration_config") && !contains(keys(output.roles), "integration_config")
    error_message = "dev に、Config の検証の role か、その排他の resource か output が在ります。"
  }

  assert {
    condition     = !strcontains(aws_iam_role_policy.apply_identity.policy, "ci-integration-config")
    error_message = "dev の apply-identity の role が、Config の検証の role の権限を持っています。"
  }
}

run "no_config_role_in_admin" {
  command = plan

  variables {
    name_prefix                  = "tabp-admin"
    env                          = "admin"
    state_bucket_arn             = "arn:aws:s3:::tabp-admin-tfstate-111111111111-ap-northeast-1-an"
    plan_output_bucket_arn       = "arn:aws:s3:::tabp-admin-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::tabp-admin-tfapply-111111111111-ap-northeast-1-an"
    bootstrap_read_role          = { name = "tabp-bootstrap-read", path = "/bootstrap/" }
    bootstrap_member_account_ids = { dev = "222222222222" }
    break_glass_arns             = ["arn:aws:iam::111111111111:user/break-glass/break-glass-1", "arn:aws:iam::111111111111:group/break-glass/break-glass", "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  }

  assert {
    condition     = !contains(keys(aws_iam_role.this), "integration_config") && !contains(keys(aws_iam_role_policies_exclusive.this), "integration_config")
    error_message = "admin に、Config の検証の role が在ります。"
  }
}

# 集合を持たない partition では、リージョンごとの文と Deny を置かない（account-baseline を plan できない。account-baseline/ADR-0101 決定2）。
run "config_role_without_region_set" {
  command = apply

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

  assert {
    condition     = !strcontains(aws_iam_role_policy.this["integration_config"].policy, "config:") && strcontains(aws_iam_role_policy.this["integration_config"].policy, "DenyResidentBuckets")
    error_message = "集合を持たない partition の Config の検証の role に、Config の Action が在るか、常駐を守る Deny がありません。"
  }
}

# Config の検証の role の inline policy が、入力の境界（33文字の project、8文字の接頭辞、aws の partition の既定で有効な集合の内で
# 最も長い region。opt-in の region では使うリージョンが us-east-1 だけになり、Deny が短くなる）でも、
# 上限の 90% に収まる。リージョンごとの文と Deny は、集合を持つ partition（aws）でだけ入る。
run "config_policy_length" {
  command = apply

  variables {
    name_prefix             = "abcdefghijklmnopqrstuvwxyz0123456-sandbox"
    replica_prefixes        = { state-backend = "itsbitsb", audit-evidence = "itaeitae", account-baseline = "itabitab", private-aws-access = "itpaitpa", image-registry = "itiritir", ops-notification = "itoniton", security-tooling = "itstitst" }
    state_bucket_arn        = format("arn:aws:s3:::%063d", 1)
    state_key_arn           = "arn:aws:kms:ap-southeast-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn          = "arn:aws:kms:ap-southeast-2:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab"
    plan_output_bucket_arn  = format("arn:aws:s3:::%063d", 2)
    apply_output_bucket_arn = format("arn:aws:s3:::%063d", 3)
    break_glass_arns        = [for i in range(4) : format("arn:aws:iam::123456789012:group/break-glass/%0128d", i)]
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "123456789012" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "ap-southeast-2" }
  }
  override_resource {
    target = aws_iam_openid_connect_provider.github
    values = { arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
  }

  assert {
    condition     = length([for s in jsondecode(aws_iam_role_policy.this["integration_config"].policy).Statement : s if s.Sid == "DenyConfigOutsideRegions" || s.Sid == "ManageConfigRecorders"]) == 2
    error_message = "境界の入力の policy に、リージョンごとの文か集合の外の Deny が入っていません。測る対象が欠けています。"
  }

  assert {
    condition     = length(aws_iam_role.this["integration_config"].name) <= 64
    error_message = "境界の入力（33文字の project）で、Config の検証の role の名前が IAM の上限の 64 文字を超えています。"
  }

  # 上限の 90% を超えたら、文を usecase の customer managed policy へ移す（決定21）。
  assert {
    condition     = length(aws_iam_role_policy.this["integration_config"].policy) <= 9216
    error_message = "境界の入力で、Config の検証の role の inline policy が上限（10,240 文字）の 90% を超えています: ${length(aws_iam_role_policy.this["integration_config"].policy)}"
  }

  assert {
    condition     = length(aws_iam_role_policy.apply_identity.policy) <= 10240
    error_message = "境界の入力で、sandbox の apply-identity の role の inline policy が 10,240 文字を超えています: ${length(aws_iam_role_policy.apply_identity.policy)}"
  }
}

# opt-in のリージョン（repository-wide/ADR-0209 の意図的に捨てるもの）は、provider の region でも使うリージョンに入れない。
run "config_deny_excludes_opt_in_region" {
  command = apply

  variables {
    state_key_arn  = "arn:aws:kms:ap-southeast-5:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn = "arn:aws:kms:ap-southeast-5:111111111111:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "ap-southeast-5" }
  }

  assert {
    condition     = jsonencode([for s in jsondecode(aws_iam_role_policy.this["integration_config"].policy).Statement : s.Condition if s.Sid == "DenyConfigOutsideRegions"]) == jsonencode([{ StringNotEquals = { "aws:RequestedRegion" = ["us-east-1"] } }])
    error_message = "opt-in の provider の region（ap-southeast-5）が、Config の Deny の使うリージョンに入っています。"
  }
}
