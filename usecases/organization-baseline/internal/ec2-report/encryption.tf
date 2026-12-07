# kics-scan disable=7ebc9038-0bde-479a-acc4-6ed7b6758899,e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# 7ebc9038（鍵の inline の policy）: Key Policy は aws_kms_key_policy が持つ。inline と併用すると互いに上書きする（AWS Provider の aws_kms_key の NOTE）。文書は conftest/plan の plan.kms_key_policy と plan.organization_baseline_ec2_report が見る。撤回: KICS が aws_kms_key_policy の文書を見るようになったとき。
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

# Key Policy はアカウントへ管理を委任しない（organization-baseline/ADR-0102 決定3・6）。
locals {
  # modules/kms の administration_actions と同じ集合。
  key_administration_actions = [
    "kms:CancelKeyDeletion",
    "kms:CreateAlias",
    "kms:DeleteAlias",
    "kms:DescribeKey",
    "kms:DisableKey",
    "kms:DisableKeyRotation",
    "kms:EnableKey",
    "kms:EnableKeyRotation",
    "kms:GetKeyPolicy",
    "kms:GetKeyRotationStatus",
    "kms:ListGrants",
    "kms:ListKeyPolicies",
    "kms:ListResourceTags",
    "kms:PutKeyPolicy",
    "kms:RevokeGrant",
    "kms:RotateKeyOnDemand",
    "kms:ScheduleKeyDeletion",
    "kms:TagResource",
    "kms:UntagResource",
    "kms:UpdateAlias",
    "kms:UpdateKeyDescription",
  ]
  # aws_kms_key と aws_kms_key_policy の Read が呼ぶ Action。
  key_read_actions = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags"]

  key_role_arns = [var.manage_role_arn, var.break_glass_role_arn, var.plan_role_arn, local.role_arn]
}

resource "aws_kms_key" "this" {
  key_usage                          = "ENCRYPT_DECRYPT"
  customer_master_key_spec           = "SYMMETRIC_DEFAULT"
  multi_region                       = false
  is_enabled                         = true
  enable_key_rotation                = true
  rotation_period_in_days            = 365
  deletion_window_in_days            = 30
  bypass_policy_lockout_safety_check = false

  lifecycle {
    precondition {
      condition     = local.manage_role_ready
      error_message = "manage_role_arn が、このアカウントの role の ARN ではありません。deployment-identity の ec2_report_manage_role_arn を渡してください。"
    }
  }
}

resource "aws_kms_alias" "this" {
  name          = "alias/${local.name}"
  target_key_id = aws_kms_key.this.key_id
}

resource "aws_kms_key_policy" "this" {
  key_id                             = aws_kms_key.this.id
  bypass_policy_lockout_safety_check = false

  # role の ARN を path と名前から組み、Key Policy を report の role の作成の後に置く。KMS は存在しない principal を名指す
  # Key Policy を拒む。
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      # 鍵の削除は break-glass の role にだけ許す（organization-baseline/ADR-0102 決定3）。
      {
        Sid       = "ApplyIdentityKeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = [var.manage_role_arn] }
        Action    = [for a in local.key_administration_actions : a if a != "kms:ScheduleKeyDeletion"]
        Resource  = "*"
      },
      {
        Sid       = "BreakGlassKeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = [var.break_glass_role_arn] }
        Action    = local.key_administration_actions
        Resource  = "*"
      },
      {
        Sid       = "PlanRoleRead"
        Effect    = "Allow"
        Principal = { AWS = [var.plan_role_arn] }
        Action    = local.key_read_actions
        Resource  = "*"
      },
      # object の ARN で限れるのは Bucket Key を使わない Bucket だけ（modules/kms の README「Key Policy の文書」）。
      {
        Sid       = "ReportRoleViaS3"
        Effect    = "Allow"
        Principal = { AWS = ["arn:${local.partition}:iam::${local.account}:role${aws_iam_role.this.path}${aws_iam_role.this.name}"] }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["${local.bucket_arn}/*"] }
        }
      },
      ],
      # 段4 の apply が Key Policy を置くので、lockout の安全検査が呼び手の名指しを求める（organization-baseline/ADR-0102 決定3）。
      [for u in compact([var.bootstrap_executor_user_name]) : {
        Sid       = "BootstrapExecutorKeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = ["arn:${local.partition}:iam::${local.account}:user/${u}"] }
        Action    = local.key_administration_actions
        Resource  = "*"
    }])
  })

  # Key Policy の書き込みが落ちても alias は残す。
  depends_on = [aws_kms_alias.this]

  lifecycle {
    precondition {
      condition     = alltrue([for a in local.key_role_arns : startswith(a, "arn:${local.partition}:iam::${local.account}:role/")])
      error_message = "manage_role_arn・break_glass_role_arn・plan_role_arn は、この鍵と同じアカウントと partition の role にしてください。"
    }

    precondition {
      condition     = length(distinct(local.key_role_arns)) == length(local.key_role_arns)
      error_message = "manage_role_arn・break_glass_role_arn・plan_role_arn と report の role は、互いに異なる role にしてください。"
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.this.arn
    }
    bucket_key_enabled       = false
    blocked_encryption_types = ["SSE-C"]
  }

  # 鍵を名指す暗号化の設定は、Key Policy が既定から置き換わった後に作る。
  depends_on = [aws_kms_key_policy.this]
}
