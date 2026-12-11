# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

locals {
  organization_id = aws_organizations_organization.this.id
  prod_path       = "${local.organization_id}/${local.root_id}/${aws_organizations_organizational_unit.top["Workloads"].id}/${aws_organizations_organizational_unit.workloads["Prod"].id}/"

  # メンバーの CI の apply 系と lock の解除の role（deployment-identity の `<project>-<env>-ci-<役割>`）。
  state_writer_role_patterns = flatten([
    for env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"] : [
      for suffix in ["apply", "apply-identity", "unlock", "unlock-identity"] : "arn:aws:iam::*:role/${var.project}-${env}-ci-${suffix}"
    ]
  ])
  break_glass_role_arn_pattern    = "arn:aws:iam::*:role${var.break_glass_role_path}${var.break_glass_role_name}"
  stacksets_exec_role_arn_pattern = "arn:aws:iam::*:role/stacksets-exec-*"
  bootstrap_read_role_arn_pattern = "arn:aws:iam::*:role${var.bootstrap_read_role_path}${var.bootstrap_read_role_name}"
  baseline_apply_role_patterns    = [for env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"] : "arn:aws:iam::*:role/${var.project}-${env}-ci-apply"]
  # sandbox の Config の検証の role（`<project>-sandbox-ci-integration-config`。deployment-identity/ADR-0201 決定25）。アカウントを固定する。
  baseline_config_integration_role_arn = "arn:aws:iam::${aws_organizations_account.this["sandbox"].id}:role/${var.project}-sandbox-ci-integration-config"

  # audit-evidence の構成物の名前の先頭（`<project>-<env>-audit`）。
  vault_prefix    = "${var.project}-log-archive-audit"
  vault_exception = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/${var.project}-log-archive-ci-apply" } }

  # security-tooling の構成物の名前。security-tooling の README の固定の名前と security-tooling/ADR-0201 決定1 の名前に揃える。
  organization_trail_name = "${var.project}-organization"
  detection_prefix        = "${var.project}-security-sec-cloudtrail-logs"
  guardduty_notification  = "${var.project}-security-sec-guardduty"
  # 既定で有効な全リージョンの統制を読み書きする、メンバーの workload の CI の role（repository-wide/ADR-0209）。
  # 名前だけでなく、その env のアカウントの ID で限る。
  unused_region_exception_patterns = concat(
    flatten([
      for env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"] : [
        for suffix in ["plan", "apply"] : "arn:aws:iam::${aws_organizations_account.this[env].id}:role/${var.project}-${env}-ci-${suffix}"
      ]
    ]),
    # メンバーの break-glass の role。所有者の手元の plan・apply と VPC BPA の取り込み直しのため（organization-baseline/ADR-0101 決定9 の但し書き）。 v1.0.0 で削除: #141
    [for env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"] : "arn:aws:iam::${aws_organizations_account.this[env].id}:role${var.break_glass_role_path}${var.break_glass_role_name}"], # v1.0.0 で削除: #141
  )

  # 例外は名前だけでなく security のアカウントの ID で限る（security-tooling/ADR-0201 決定2）。
  detection_exception = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::${aws_organizations_account.this["security"].id}:role/${var.project}-security-ci-apply" } }

  service_control_policies = {
    deny-leave-and-close = {
      description = "メンバーが組織から離脱することと、アカウントを閉じることを拒む。"
      statements = [{
        Sid      = "DenyLeaveOrganizationAndCloseAccount"
        Effect   = "Deny"
        Action   = ["account:CloseAccount", "organizations:LeaveOrganization"]
        Resource = "*"
      }]
    }
    deny-bootstrap-role = {
      description = "立ち上げの後、メンバーの OrganizationAccountAccessRole と立ち上げの読み取りの role の使用を拒む。"
      statements = [{
        Sid       = "DenyOrganizationAccountAccessRole"
        Effect    = "Deny"
        Action    = "*"
        Resource  = "*"
        Condition = { ArnLike = { "aws:PrincipalArn" = ["arn:aws:iam::*:role/OrganizationAccountAccessRole", local.bootstrap_read_role_arn_pattern] } }
      }]
    }
    deny-state-write = {
      description = "メンバーの state Bucket の object の書き込みを、CI の apply 系と lock の解除の role と break-glass の role に限る。"
      statements = [{
        Sid      = "DenyStateWriteExceptCi"
        Effect   = "Deny"
        Action   = ["s3:DeleteObject*", "s3:PutObject*", "s3:Replicate*", "s3:RestoreObject"]
        Resource = "arn:aws:s3:::${var.project}-*-tfstate-*/*"
        Condition = {
          ArnNotLike = { "aws:PrincipalArn" = concat(local.state_writer_role_patterns, [local.break_glass_role_arn_pattern]) }
        }
      }]
    }
    protect-governance-roles = {
      description = "メンバーの break-glass の role と立ち上げの読み取りの role の変更を拒む。"
      statements = [{
        Sid      = "DenyBreakGlassRoleChange"
        Effect   = "Deny"
        Action   = ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
        Resource = local.break_glass_role_arn_pattern
        # StackSet の service-linked role は SCP の外だが、role を作る stacksets-exec-* は SCP を受ける（organization-baseline/ADR-0202）。
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.stacksets_exec_role_arn_pattern } }
        }, {
        # 例外は名前で当たるので、その名前の role をメンバーの主体に作らせない。作るのは SCP の外の service-linked role である。
        Sid      = "DenyStackSetsExecutionRoleChange"
        Effect   = "Deny"
        Action   = ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
        Resource = local.stacksets_exec_role_arn_pattern
        }, {
        # 立ち上げの読み取りの role も StackSet が置く（organization-baseline/ADR-0203）。
        Sid       = "DenyBootstrapReadRoleChange"
        Effect    = "Deny"
        Action    = ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
        Resource  = local.bootstrap_read_role_arn_pattern
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.stacksets_exec_role_arn_pattern } }
      }]
    }
    # 広げる変更で、文を protect-governance-roles へ移してこの policy を消す（organization-baseline/ADR-0101 決定5）。
    protect-identity-center-roles = {
      description = "メンバーの IAM Identity Center の role と SAML provider への書き込みを拒む。"
      # Identity Center がメンバーでこれらを置くのは、SCP を受けない service-linked role である。
      statements = [{
        Sid      = "DenyIdentityCenterRoleChange"
        Effect   = "Deny"
        Action   = ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
        Resource = "arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*"
        }, {
        Sid      = "DenyIdentityCenterSamlProviderChange"
        Effect   = "Deny"
        Action   = ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
        Resource = "arn:aws:iam::*:saml-provider/AWSSSO_*"
      }]
    }
    deny-guardduty-stop = {
      description = "sandbox で GuardDuty を止めることと消すことを拒む。"
      statements = [{
        Sid    = "DenyGuardDutyStop"
        Effect = "Deny"
        Action = [
          "guardduty:DeleteDetector",
          "guardduty:DisassociateFromAdministratorAccount",
          "guardduty:DisassociateFromMasterAccount",
          "guardduty:UpdateDetector",
        ]
        Resource = "*"
      }]
    }
    # 中身は security-tooling が決める（security-tooling/ADR-0201）。
    deny-detection-stop = {
      description = "組織の検知を止めることと隠すことを、security の CI の apply の role の外に拒む。"
      statements = [
        {
          Sid    = "DenyGuardDutyChange"
          Effect = "Deny"
          Action = [
            "guardduty:CreateDetector",
            "guardduty:CreateFilter",
            "guardduty:CreateIPSet",
            "guardduty:CreateTrustedEntitySet",
            "guardduty:DeleteDetector",
            "guardduty:DeleteMembers",
            "guardduty:DisassociateFromAdministratorAccount",
            "guardduty:DisassociateFromMasterAccount",
            "guardduty:DisassociateMembers",
            "guardduty:StopMonitoringMembers",
            "guardduty:UpdateDetector",
            "guardduty:UpdateFilter",
            "guardduty:UpdateIPSet",
            "guardduty:UpdateMalwareScanSettings",
            "guardduty:UpdateMemberDetectors",
            "guardduty:UpdateOrganizationConfiguration",
            "guardduty:UpdateTrustedEntitySet",
          ]
          Resource  = "*"
          Condition = local.detection_exception
        },
        {
          Sid    = "DenyInspectorChange"
          Effect = "Deny"
          Action = [
            "inspector2:CreateFilter",
            "inspector2:Disable",
            "inspector2:DisassociateMember",
            "inspector2:Enable",
            "inspector2:UpdateConfiguration",
            "inspector2:UpdateEc2DeepInspectionConfiguration",
            "inspector2:UpdateFilter",
            "inspector2:UpdateOrgEc2DeepInspectionConfiguration",
            "inspector2:UpdateOrganizationConfiguration",
          ]
          Resource  = "*"
          Condition = local.detection_exception
        },
        {
          Sid    = "DenyMacieChange"
          Effect = "Deny"
          Action = [
            "macie2:BatchUpdateAutomatedDiscoveryAccounts",
            "macie2:CreateAllowList",
            "macie2:CreateFindingsFilter",
            "macie2:DeleteMember",
            "macie2:DisableMacie",
            "macie2:DisassociateFromAdministratorAccount",
            "macie2:DisassociateFromMasterAccount",
            "macie2:DisassociateMember",
            "macie2:EnableMacie",
            "macie2:PutClassificationExportConfiguration",
            "macie2:PutFindingsPublicationConfiguration",
            "macie2:UpdateAllowList",
            "macie2:UpdateAutomatedDiscoveryConfiguration",
            "macie2:UpdateClassificationScope",
            "macie2:UpdateFindingsFilter",
            "macie2:UpdateMacieSession",
            "macie2:UpdateMemberSession",
            "macie2:UpdateOrganizationConfiguration",
            "macie2:UpdateResourceProfile",
            "macie2:UpdateResourceProfileDetections",
            "macie2:UpdateSensitivityInspectionTemplate",
          ]
          Resource  = "*"
          Condition = local.detection_exception
        },
        {
          Sid    = "DenySecurityHubChange"
          Effect = "Deny"
          Action = [
            "securityhub:BatchDisableStandards",
            "securityhub:BatchUpdateAutomationRules",
            "securityhub:BatchUpdateStandardsControlAssociations",
            "securityhub:CreateAutomationRule",
            "securityhub:CreateFindingAggregator",
            "securityhub:DeleteConfigurationPolicy",
            "securityhub:DeleteFindingAggregator",
            "securityhub:DeleteMembers",
            "securityhub:DisableImportFindingsForProduct",
            "securityhub:DisableSecurityHub",
            "securityhub:DisassociateFromAdministratorAccount",
            "securityhub:DisassociateFromMasterAccount",
            "securityhub:DisassociateMembers",
            "securityhub:EnableSecurityHub",
            "securityhub:StartConfigurationPolicyDisassociation",
            "securityhub:UpdateConfigurationPolicy",
            "securityhub:UpdateFindingAggregator",
            "securityhub:UpdateOrganizationConfiguration",
            "securityhub:UpdateSecurityControl",
            "securityhub:UpdateSecurityHubConfiguration",
            "securityhub:UpdateStandardsControl",
          ]
          Resource  = "*"
          Condition = local.detection_exception
        },
        {
          Sid       = "DenyConfigAggregatorChange"
          Effect    = "Deny"
          Action    = ["config:DeleteConfigurationAggregator", "config:PutConfigurationAggregator"]
          Resource  = "*"
          Condition = local.detection_exception
        },
        {
          # 例外を置かない（security-tooling/ADR-0201 決定3）。
          Sid      = "DenyOrganizationTrailStop"
          Effect   = "Deny"
          Action   = ["cloudtrail:DeleteTrail", "cloudtrail:StopLogging"]
          Resource = "arn:aws:cloudtrail:*:*:trail/${local.organization_trail_name}"
        },
        {
          Sid       = "DenyOrganizationTrailChange"
          Effect    = "Deny"
          Action    = ["cloudtrail:PutEventSelectors", "cloudtrail:PutInsightSelectors", "cloudtrail:UpdateTrail"]
          Resource  = "arn:aws:cloudtrail:*:*:trail/${local.organization_trail_name}"
          Condition = local.detection_exception
        },
        {
          Sid    = "DenyTrailLogChange"
          Effect = "Deny"
          Action = [
            "logs:AssociateKmsKey",
            "logs:DeleteDataProtectionPolicy",
            "logs:DeleteLogGroup",
            "logs:DeleteLogStream",
            "logs:DeleteMetricFilter",
            "logs:DeleteRetentionPolicy",
            "logs:DisassociateKmsKey",
            "logs:PutDataProtectionPolicy",
            "logs:PutLogGroupDeletionProtection",
            "logs:PutMetricFilter",
            "logs:PutRetentionPolicy",
            "logs:PutTransformer",
          ]
          Resource  = "arn:aws:logs:*:*:log-group:${local.detection_prefix}*"
          Condition = local.detection_exception
        },
        {
          Sid       = "DenyTrailAlarmChange"
          Effect    = "Deny"
          Action    = ["cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutAlarmMuteRule", "cloudwatch:PutMetricAlarm"]
          Resource  = "arn:aws:cloudwatch:*:*:alarm:${local.detection_prefix}*"
          Condition = local.detection_exception
        },
        {
          Sid       = "DenyTrailKeyChange"
          Effect    = "Deny"
          Action    = ["kms:DisableKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"]
          Resource  = "arn:aws:kms:*:*:key/*"
          Condition = merge(local.detection_exception, { "ForAnyValue:StringLike" = { "kms:ResourceAliases" = "alias/${local.detection_prefix}*" } })
        },
        {
          Sid       = "DenyTrailAliasChange"
          Effect    = "Deny"
          Action    = ["kms:DeleteAlias", "kms:UpdateAlias"]
          Resource  = "arn:aws:kms:*:*:alias/${local.detection_prefix}*"
          Condition = local.detection_exception
        },
        {
          Sid    = "DenyTrailRoleChange"
          Effect = "Deny"
          Action = [
            "iam:AttachRolePolicy",
            "iam:DeleteRole",
            "iam:DeleteRolePermissionsBoundary",
            "iam:DeleteRolePolicy",
            "iam:DetachRolePolicy",
            "iam:PutRolePermissionsBoundary",
            "iam:PutRolePolicy",
            "iam:UpdateAssumeRolePolicy",
          ]
          Resource  = ["arn:aws:iam::*:role/${local.detection_prefix}*", "arn:aws:iam::*:role/${var.project}-security-sec-config-org"]
          Condition = local.detection_exception
        },
        {
          Sid    = "DenyGuardDutyNotificationChange"
          Effect = "Deny"
          Action = [
            "cloudwatch:DeleteAlarms",
            "cloudwatch:DisableAlarmActions",
            "cloudwatch:PutAlarmMuteRule",
            "cloudwatch:PutMetricAlarm",
            "events:DeleteRule",
            "events:DisableRule",
            "events:PutRule",
            "events:PutTargets",
            "events:RemoveTargets",
          ]
          Resource = [
            "arn:aws:cloudwatch:*:*:alarm:${local.guardduty_notification}-*",
            "arn:aws:events:*:*:rule/${local.guardduty_notification}",
            "arn:aws:events:*:*:rule/${local.guardduty_notification}-*",
          ]
          Condition = local.detection_exception
        },
        {
          Sid    = "DenyGuardDutyNotificationQueueChange"
          Effect = "Deny"
          Action = [
            "sqs:AddPermission",
            "sqs:DeleteMessage",
            "sqs:DeleteQueue",
            "sqs:PurgeQueue",
            "sqs:RemovePermission",
            "sqs:SetQueueAttributes",
            "sqs:StartMessageMoveTask",
          ]
          Resource = "arn:aws:sqs:*:*:${local.guardduty_notification}-*"
          # sts:AssumeRoot の root のセッションの回復（queue policy の解除）は拒まない（organization-baseline/ADR-0101 決定8、PLAN-ORG-04）。
          Condition = merge(local.detection_exception, { Null = { "aws:AssumedRoot" = "true" } })
        },
        {
          Sid       = "DenyGuardDutyNotificationKeyChange"
          Effect    = "Deny"
          Action    = ["kms:DisableKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"]
          Resource  = "arn:aws:kms:*:*:key/*"
          Condition = merge(local.detection_exception, { "ForAnyValue:StringLike" = { "kms:ResourceAliases" = "alias/${local.guardduty_notification}-*" } })
        },
        {
          Sid       = "DenyGuardDutyNotificationAliasChange"
          Effect    = "Deny"
          Action    = ["kms:DeleteAlias", "kms:UpdateAlias"]
          Resource  = "arn:aws:kms:*:*:alias/${local.guardduty_notification}-*"
          Condition = local.detection_exception
        },
      ]
    }
    # 中身は account-baseline が決める（account-baseline/ADR-0201）。
    deny-baseline-stop = {
      description = "account-baseline のアカウント単位の安全側の設定を、CI の apply の role の外が止めることと変えることを拒む。Config の Action だけは、sandbox の Config の検証の role も外す。"
      statements = [{
        Sid    = "DenyBaselineStop"
        Effect = "Deny"
        Action = [
          "access-analyzer:CreateArchiveRule",
          "access-analyzer:DeleteAnalyzer",
          "access-analyzer:UpdateArchiveRule",
          "ec2:CreateVpcBlockPublicAccessExclusion",
          "ec2:DisableEbsEncryptionByDefault",
          "ec2:ModifyVpcBlockPublicAccessExclusion",
          "ec2:ModifyVpcBlockPublicAccessOptions",
          "ecr:PutRegistryScanningConfiguration",
          "elasticmapreduce:PutBlockPublicAccessConfiguration",
          "iam:CreateAccountAlias",
          "iam:DeleteAccountAlias",
          "s3:PutAccountPublicAccessBlock",
          "ssm:ResetServiceSetting",
          "ssm:UpdateServiceSetting",
        ]
        Resource = "*"
        Condition = {
          ArnNotLike = { "aws:PrincipalArn" = local.baseline_apply_role_patterns }
        }
        }, {
        # 例外が違う Action だけを分ける。同じ Action を上の文にも置くと、上の文が検証の role を拒む。
        Sid    = "DenyBaselineConfigStop"
        Effect = "Deny"
        Action = [
          "config:DeleteConfigurationRecorder",
          "config:DeleteDeliveryChannel",
          "config:DeleteRetentionConfiguration",
          "config:PutConfigurationRecorder",
          "config:PutDeliveryChannel",
          "config:PutRetentionConfiguration",
          "config:StopConfigurationRecorder",
        ]
        Resource = "*"
        Condition = {
          ArnNotLike = { "aws:PrincipalArn" = concat(local.baseline_apply_role_patterns, [local.baseline_config_integration_role_arn]) }
        }
      }]
    }
    # 中身は audit-evidence が決める（audit-evidence/ADR-0105）。
    protect-log-vault = {
      description = "log-archive の証跡の保管庫の Bucket・鍵・配送・alarm・role を、log-archive の CI の apply の role の外が変えることを拒む。"
      statements = [
        {
          Sid    = "DenyVaultBucketChange"
          Effect = "Deny"
          Action = [
            "s3:AllowVendedLogDeliveryForResource",
            "s3:DeleteBucket",
            "s3:DeleteBucketPolicy",
            "s3:DeleteBucketWebsite",
            "s3:PutAccelerateConfiguration",
            "s3:PutAnalyticsConfiguration",
            "s3:PutBucketAcl",
            "s3:PutBucketCORS",
            "s3:PutBucketLogging",
            "s3:PutBucketNotification",
            "s3:PutBucketObjectLockConfiguration",
            "s3:PutBucketOwnershipControls",
            "s3:PutBucketPolicy",
            "s3:PutBucketPublicAccessBlock",
            "s3:PutBucketVersioning",
            "s3:PutBucketWebsite",
            "s3:PutEncryptionConfiguration",
            "s3:PutIntelligentTieringConfiguration",
            "s3:PutLifecycleConfiguration",
            "s3:PutMetricsConfiguration",
            "s3:PutReplicationConfiguration",
          ]
          Resource = "arn:aws:s3:::${local.vault_prefix}-*"
          # sts:AssumeRoot の root のセッションの回復（Bucket Policy の解除）は拒まない（organization-baseline/ADR-0101 決定8、PLAN-ORG-04）。
          Condition = merge(local.vault_exception, { Null = { "aws:AssumedRoot" = "true" } })
        },
        {
          Sid       = "DenyVaultKeyChange"
          Effect    = "Deny"
          Action    = ["kms:CreateGrant", "kms:DisableKey", "kms:DisableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"]
          Resource  = "arn:aws:kms:*:*:key/*"
          Condition = merge(local.vault_exception, { "ForAnyValue:StringLike" = { "kms:ResourceAliases" = "alias/${local.vault_prefix}*" } })
        },
        {
          Sid       = "DenyVaultAliasChange"
          Effect    = "Deny"
          Action    = ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"]
          Resource  = "arn:aws:kms:*:*:alias/${local.vault_prefix}*"
          Condition = local.vault_exception
        },
        {
          Sid    = "DenyVaultLogChange"
          Effect = "Deny"
          Action = [
            "logs:AssociateKmsKey",
            "logs:CreateDelivery",
            "logs:DeleteDataProtectionPolicy",
            "logs:DeleteDelivery",
            "logs:DeleteDeliveryDestination",
            "logs:DeleteDeliveryDestinationPolicy",
            "logs:DeleteDeliverySource",
            "logs:DeleteLogGroup",
            "logs:DeleteLogStream",
            "logs:DeleteRetentionPolicy",
            "logs:DisassociateKmsKey",
            "logs:PutDeliveryDestination",
            "logs:PutDeliveryDestinationPolicy",
            "logs:PutDataProtectionPolicy",
            "logs:PutDeliverySource",
            "logs:PutLogGroupDeletionProtection",
            "logs:PutRetentionPolicy",
            "logs:PutSubscriptionFilter",
            "logs:PutTransformer",
            "logs:UpdateDeliveryConfiguration",
          ]
          Resource = [
            "arn:aws:logs:*:*:delivery-destination:${local.vault_prefix}*",
            "arn:aws:logs:*:*:delivery-source:${local.vault_prefix}*",
            "arn:aws:logs:*:*:delivery:*",
            "arn:aws:logs:*:*:log-group:${local.vault_prefix}*",
          ]
          Condition = local.vault_exception
        },
        {
          Sid       = "DenyVaultLogResourcePolicyChange"
          Effect    = "Deny"
          Action    = ["logs:DeleteResourcePolicy", "logs:PutResourcePolicy"]
          Resource  = "*"
          Condition = merge(local.vault_exception, { StringEquals = { "aws:PrincipalAccount" = aws_organizations_account.this["log-archive"].id } })
        },
        {
          Sid       = "DenyVaultAlarmChange"
          Effect    = "Deny"
          Action    = ["cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutAlarmMuteRule", "cloudwatch:PutLogAlarm", "cloudwatch:PutMetricAlarm", "cloudwatch:SetAlarmState"]
          Resource  = "arn:aws:cloudwatch:*:*:alarm:${local.vault_prefix}*"
          Condition = local.vault_exception
        },
        {
          Sid      = "DenyVaultInventoryChange"
          Effect   = "Deny"
          Action   = "s3:PutInventoryConfiguration"
          Resource = "arn:aws:s3:::${local.vault_prefix}-*"
          Condition = { ArnNotLike = { "aws:PrincipalArn" = [
            local.vault_exception.ArnNotLike["aws:PrincipalArn"],
            "arn:aws:iam::*:role/${local.vault_prefix}-cfg-batch-replication",
            "arn:aws:iam::*:role/${local.vault_prefix}-gd-batch-replication",
          ] } }
        },
        {
          Sid    = "DenyVaultRoleChange"
          Effect = "Deny"
          Action = [
            "iam:AttachRolePolicy",
            "iam:DeleteRole",
            "iam:DeleteRolePermissionsBoundary",
            "iam:DeleteRolePolicy",
            "iam:DetachRolePolicy",
            "iam:PutRolePermissionsBoundary",
            "iam:PutRolePolicy",
            "iam:UpdateAssumeRolePolicy",
            "iam:UpdateRole",
            "iam:UpdateRoleDescription",
          ]
          Resource  = "arn:aws:iam::*:role/${local.vault_prefix}-*"
          Condition = local.vault_exception
        },
        {
          Sid       = "DenyVaultReplicationRolePass"
          Effect    = "Deny"
          Action    = "iam:PassRole"
          Resource  = [for k in ["cfg", "gd"] : "arn:aws:iam::*:role/${local.vault_prefix}-${k}-replication"]
          Condition = local.vault_exception
        },
      ]
    }
    deny-enable-region = {
      description = "opt-in のリージョンを有効にすることと、使うリージョンの外への要求を拒む。後者は global のサービスと、メンバーの workload の CI の plan・apply の role を外す。"
      statements = [
        # account-baseline/ADR-0201 決定4。
        {
          Sid      = "DenyEnableRegion"
          Effect   = "Deny"
          Action   = "account:EnableRegion"
          Resource = "*"
        },
        # organization-baseline/ADR-0101 決定12、repository-wide/ADR-0209 決定9。
        {
          Sid    = "DenyUnusedRegions"
          Effect = "Deny"
          # AWS の例の SCP（aws-samples/service-control-policy-examples の Region-controls）が、要求のリージョンで拒まない Action。
          NotAction = [
            "a4b:*", "acm:*", "aws-marketplace-management:*", "aws-marketplace:*", "aws-portal:*", "budgets:*", "ce:*",
            "chime:*", "cloudfront:*", "config:*", "cur:*", "directconnect:*", "ec2:DescribeRegions",
            "ec2:DescribeTransitGateways", "ec2:DescribeVpnGateways", "fms:*", "globalaccelerator:*", "health:*", "iam:*",
            "importexport:*", "kms:*", "mobileanalytics:*", "networkmanager:*", "organizations:*", "pricing:*", "route53:*",
            "route53domains:*", "route53-recovery-cluster:*", "route53-recovery-control-config:*",
            "route53-recovery-readiness:*", "s3:GetAccountPublic*", "s3:ListAllMyBuckets", "s3:ListMultiRegionAccessPoints",
            "s3:PutAccountPublic*", "shield:*", "sts:*", "support:*", "trustedadvisor:*", "waf-regional:*", "waf:*",
            "wafv2:*", "wellarchitected:*",
          ]
          Resource = "*"
          # AWS の例の条件に、sts:AssumeRoot の特権のセッションを外す条件を足す（organization-baseline/ADR-0101 決定8）。
          Condition = {
            StringNotEquals = { "aws:RequestedRegion" = sort(var.used_regions) }
            ArnNotLike      = { "aws:PrincipalArn" = local.unused_region_exception_patterns }
            Null            = { "aws:AssumedRoot" = "true" }
          }
        },
      ]
    }
    deny-root-user = {
      description = "メンバーの root の要求を拒む。sts:AssumeRoot の特権のセッションは外す。"
      statements = [{
        Sid      = "DenyRootUser"
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
        Condition = {
          ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::*:root" }
          Null    = { "aws:AssumedRoot" = "true" }
        }
      }]
    }
    deny-iam-user = {
      description = "メンバーで IAM user と長期の資格情報を作ることを拒む。"
      statements = [{
        Sid    = "DenyIamUserCredentials"
        Effect = "Deny"
        Action = [
          "iam:CreateAccessKey",
          "iam:CreateLoginProfile",
          "iam:CreateServiceSpecificCredential",
          "iam:CreateUser",
          "iam:UploadSSHPublicKey",
          "iam:UploadSigningCertificate",
        ]
        Resource = "*"
      }]
    }
    data-perimeter-prod-resources = {
      description = "下位の環境の主体が Prod の OU に在る resource を操作すること（role の引き受けを含む）を拒む。"
      statements = [{
        Sid       = "DenyProdResources"
        Effect    = "Deny"
        Action    = "*"
        Resource  = "*"
        Condition = { "ForAnyValue:StringLike" = { "aws:ResourceOrgPaths" = "${local.prod_path}*" } }
      }]
    }
  }

  # RCP は STS の Web Identity と SAML の引き受けを対象にしない。GitHub の OIDC と Identity Center の到達がそれを使う。
  data_perimeter_actions = ["kms:*", "s3:*", "secretsmanager:*"]

  resource_control_policies = {
    data-perimeter-org-principals = {
      description = "組織の外の主体が、S3・KMS・Secrets Manager の resource と role の引き受けに届くことを拒む。"
      statements = [{
        Sid       = "DenyPrincipalsOutsideOrganization"
        Effect    = "Deny"
        Principal = "*"
        Action    = concat(local.data_perimeter_actions, ["sts:AssumeRole"])
        Resource  = "*"
        Condition = {
          StringNotEqualsIfExists = { "aws:PrincipalOrgID" = local.organization_id }
          BoolIfExists            = { "aws:PrincipalIsAWSService" = "false" }
        }
      }]
    }
    data-perimeter-prod-principals = {
      description = "Prod の OU の外の主体が、Prod の S3・KMS・Secrets Manager に届くことと、管理アカウント以外から Prod の role を引き受けることを拒む。"
      statements = [
        {
          Sid       = "DenyPrincipalsOutsideProd"
          Effect    = "Deny"
          Principal = "*"
          Action    = local.data_perimeter_actions
          Resource  = "*"
          Condition = {
            "ForAllValues:StringNotLike" = { "aws:PrincipalOrgPaths" = "${local.prod_path}*" }
            BoolIfExists                 = { "aws:PrincipalIsAWSService" = "false" }
          }
        },
        {
          Sid       = "DenyAssumeRoleOutsideProdAndManagement"
          Effect    = "Deny"
          Principal = "*"
          Action    = "sts:AssumeRole"
          Resource  = "*"
          Condition = {
            "ForAllValues:StringNotLike" = { "aws:PrincipalOrgPaths" = "${local.prod_path}*" }
            StringNotEqualsIfExists      = { "aws:PrincipalAccount" = aws_organizations_organization.this.master_account_id }
            BoolIfExists                 = { "aws:PrincipalIsAWSService" = "false" }
          }
        },
      ]
    }
  }

  ec2_declarative_policy = {
    ec2_attributes = {
      serial_console_access        = { status = { "@@assign" = "disabled" } }
      image_block_public_access    = { state = { "@@assign" = "block_new_sharing" } }
      snapshot_block_public_access = { state = { "@@assign" = "block_all_sharing" } }
      instance_metadata_defaults = {
        http_tokens                 = { "@@assign" = "required" }
        http_put_response_hop_limit = { "@@assign" = "2" }
        http_endpoint               = { "@@assign" = "no_preference" }
        instance_metadata_tags      = { "@@assign" = "no_preference" }
        http_tokens_enforced        = { "@@assign" = "enabled" }
      }
    }
  }

  # scan type とリージョンの正本は security-tooling/ADR-0401 決定2。
  inspector_scan_types = ["ec2_scanning", "ecr_scanning", "lambda_standard_scanning"]
  # 集合のうち、Inspector が Lambda code scanning を提供しないリージョン。集合にリージョンが足されて Contract Test が赤になったら、
  # Inspector User Guide の Regions and endpoints でそのリージョンの提供を確かめてから、この一覧か期待値を直す。
  inspector_code_unavailable_regions = ["ap-northeast-2", "ap-northeast-3", "ap-south-1", "ca-central-1", "eu-west-3", "sa-east-1", "us-west-1"]
  inspector_scan = {
    enable_in_regions  = { "@@assign" = sort(var.delegated_admin_regions) }
    disable_in_regions = { "@@assign" = [] }
  }
  inspector_code_scan = {
    enable_in_regions  = { "@@assign" = sort(setsubtract(var.delegated_admin_regions, local.inspector_code_unavailable_regions)) }
    disable_in_regions = { "@@assign" = [] }
  }
  inspector_policy = {
    inspector = {
      enablement = { for k in local.inspector_scan_types : k => merge(local.inspector_scan,
      { for c in(k == "lambda_standard_scanning" ? ["lambda_code_scanning"] : []) : c => local.inspector_code_scan }) }
    }
  }

  # 保護プランとリージョンの正本は security-tooling/ADR-0402 決定2・3。リージョンのブロックは default を継がないので、
  # どのブロックも全部の保護プランを書く。
  guardduty_features       = ["foundational", "s3_data_events", "eks_audit_logs", "ebs_malware_protection", "rds_login_events", "lambda_network_logs", "ai_protection"]
  guardduty_runtime_agents = ["eks_addon_management", "ec2_agent_management", "ecs_fargate_agent_management"]
  guardduty_block = merge(
    { for k in local.guardduty_features : k => { status = { "@@assign" = "enabled" } } },
    { runtime_monitoring = {
      status                   = { "@@assign" = "enabled" }
      additional_configuration = { for k in local.guardduty_runtime_agents : k => { status = { "@@assign" = "enabled" } } }
    } },
  )
  guardduty_policy = {
    guardduty = {
      enablement = { for r in sort(var.delegated_admin_regions) : r => local.guardduty_block }
    }
  }

  policies = merge(
    { for k, v in local.service_control_policies : k => {
      type        = "SERVICE_CONTROL_POLICY"
      description = v.description
      content     = jsonencode({ Version = "2012-10-17", Statement = v.statements })
    } },
    { for k, v in local.resource_control_policies : k => {
      type        = "RESOURCE_CONTROL_POLICY"
      description = v.description
      content     = jsonencode({ Version = "2012-10-17", Statement = v.statements })
    } },
    {
      ec2-defaults = {
        type        = "DECLARATIVE_POLICY_EC2"
        description = "EC2 の serial console、AMI と snapshot の公開、IMDSv2 を組織で固定する。"
        content     = jsonencode(local.ec2_declarative_policy)
      }
      inspector-scans = {
        type        = "INSPECTOR_POLICY"
        description = "Inspector の EC2・ECR・Lambda の scan を、組織の policy で有効にする。"
        content     = jsonencode(local.inspector_policy)
      }
      guardduty-enablement = {
        type        = "GUARDDUTY_POLICY"
        description = "GuardDuty と保護プランを、組織の policy で有効にする。"
        content     = jsonencode(local.guardduty_policy)
      }
    },
  )

  # 最終の付け先へ広げた policy と、その OU（organization-baseline/ADR-0101 決定5〜7・13・14）。広げた policy は、最終の付け先に
  # Sandbox を含むものだけを PolicyStaging にも付けたままにする（同 決定4。試しの間の sandbox に Sandbox の policy を効かせる）。
  final_targets = {
    deny-state-write               = ["Security", "Workloads", "Sandbox"]
    protect-governance-roles       = ["Security", "Workloads", "Sandbox"]
    deny-root-user                 = ["Security", "Workloads", "Sandbox"]
    deny-iam-user                  = ["Security", "Workloads"]
    deny-guardduty-stop            = ["Sandbox"]
    deny-baseline-stop             = ["Security", "Workloads", "Sandbox"]
    protect-log-vault              = ["Security"]
    deny-enable-region             = ["Security", "Workloads", "Sandbox"]
    data-perimeter-org-principals  = ["Security", "Workloads", "Sandbox"]
    data-perimeter-prod-principals = ["Prod"]
    data-perimeter-prod-resources  = ["NonProd", "Sandbox"]
    ec2-defaults                   = ["Security", "Workloads", "Sandbox"]
    inspector-scans                = ["Security", "Workloads", "Sandbox"]
    guardduty-enablement           = ["Security", "Workloads", "Sandbox"]
  }

  ou_ids = merge(
    { for k, ou in aws_organizations_organizational_unit.top : k => ou.id },
    { for k, ou in aws_organizations_organizational_unit.workloads : k => ou.id },
  )

  # 付け先。新しい policy は PolicyStaging で試してから広げる（organization-baseline/ADR-0101）。
  attachments = merge(
    { "deny-leave-and-close/root" = { policy = "deny-leave-and-close", target_id = local.root_id } },
    { for k in [
      "deny-detection-stop",
      "protect-identity-center-roles",
    ] : "${k}/policy-staging" => { policy = k, target_id = aws_organizations_organizational_unit.top["PolicyStaging"].id } },
    { for a in flatten([for p, ous in local.final_targets : [for ou in ous : { policy = p, ou = ou }]]) :
    "${a.policy}/${lower(a.ou)}" => { policy = a.policy, target_id = local.ou_ids[a.ou] } },
    { for p, ous in local.final_targets :
    "${p}/policy-staging-sandbox" => { policy = p, target_id = aws_organizations_organizational_unit.top["PolicyStaging"].id } if contains(ous, "Sandbox") },
    # 立ち上げを終えたアカウントでは、OrganizationAccountAccessRole を使わせない（organization-baseline/ADR-0101）。
    { for k, a in aws_organizations_account.this : "deny-bootstrap-role/${k}" => { policy = "deny-bootstrap-role", target_id = a.id } if !contains(var.bootstrapping, k) },
  )
}

resource "aws_organizations_policy" "this" {
  for_each = local.policies

  name        = "${var.project}-${each.key}"
  description = each.value.description
  type        = each.value.type
  content     = each.value.content

  # RCP・declarative policy・GuardDuty と Inspector の policy の種類が組織で有効になってから作る。
  depends_on = [aws_organizations_organization.this]
}

resource "aws_organizations_policy_attachment" "this" {
  for_each = local.attachments

  policy_id = aws_organizations_policy.this[each.value.policy].id
  target_id = each.value.target_id

  depends_on = [aws_guardduty_organization_admin_account.this, aws_inspector2_delegated_admin_account.this]
}

# GuardDuty の policy が管理アカウントで GuardDuty を有効にする前提の role（organization-baseline/ADR-0101 決定14）。
# description と tag を書かない。CI の role は、この role の更新・tag・削除を持たない（deployment-identity/ADR-0201 決定3）。
resource "aws_iam_service_linked_role" "guardduty" {
  aws_service_name = "guardduty.amazonaws.com"

  lifecycle {
    prevent_destroy = true
  }
}

# 管理アカウントは OU に入らないので、GuardDuty の policy を直に付ける。付けは role と委任管理者の指定の後に行う（同 決定14）。
resource "aws_organizations_policy_attachment" "management" {
  policy_id = aws_organizations_policy.this["guardduty-enablement"].id
  target_id = aws_organizations_organization.this.master_account_id

  depends_on = [aws_iam_service_linked_role.guardduty, aws_guardduty_organization_admin_account.this]
}

# 広げても PolicyStaging に残る付けの、広げる前の address。
moved {
  from = aws_organizations_policy_attachment.this["protect-governance-roles/policy-staging"]
  to   = aws_organizations_policy_attachment.this["protect-governance-roles/policy-staging-sandbox"]
}

moved {
  from = aws_organizations_policy_attachment.this["deny-root-user/policy-staging"]
  to   = aws_organizations_policy_attachment.this["deny-root-user/policy-staging-sandbox"]
}

moved {
  from = aws_organizations_policy_attachment.this["deny-guardduty-stop/policy-staging"]
  to   = aws_organizations_policy_attachment.this["deny-guardduty-stop/policy-staging-sandbox"]
}

moved {
  from = aws_organizations_policy_attachment.this["deny-baseline-stop/policy-staging"]
  to   = aws_organizations_policy_attachment.this["deny-baseline-stop/policy-staging-sandbox"]
}

moved {
  from = aws_organizations_policy_attachment.this["deny-enable-region/policy-staging"]
  to   = aws_organizations_policy_attachment.this["deny-enable-region/policy-staging-sandbox"]
}

moved {
  from = aws_organizations_policy_attachment.this["data-perimeter-prod-resources/policy-staging"]
  to   = aws_organizations_policy_attachment.this["data-perimeter-prod-resources/policy-staging-sandbox"]
}

moved {
  from = aws_organizations_policy_attachment.this["deny-state-write/policy-staging"]
  to   = aws_organizations_policy_attachment.this["deny-state-write/policy-staging-sandbox"]
}

moved {
  from = aws_organizations_policy_attachment.this["ec2-defaults/policy-staging"]
  to   = aws_organizations_policy_attachment.this["ec2-defaults/policy-staging-sandbox"]
}
