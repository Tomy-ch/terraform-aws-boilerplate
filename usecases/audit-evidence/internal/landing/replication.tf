# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

locals {
  rule_id = local.guardduty == null ? "config-to-vault" : "guardduty-to-vault"
  # 保管庫の、この書き手の prefix にだけ複製する（audit-evidence/ADR-0106 決定4）。
  vault_writer_prefixes = local.guardduty == null ? [for a in local.config_accounts : "${local.vault_arn}/AWSLogs/${a}/Config/*"] : ["${local.vault_arn}/AWSLogs/${local.guardduty.account_id}/GuardDuty/*"]
}

# trust に条件を付けない（audit-evidence/ADR-0106 決定4）。
resource "aws_iam_role" "replication" {
  name                 = "${var.name}-replication"
  max_session_duration = 3600
  permissions_boundary = var.permissions_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "s3.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  lifecycle {
    precondition {
      condition     = startswith(var.permissions_boundary_arn, "arn:${local.partition}:iam::${local.account}:policy/")
      error_message = "permissions_boundary_arn が、この module と同じアカウントと partition の policy ではありません。"
    }
  }
}

# 鍵の暗号操作は IAM で与えず、証跡の鍵の Key Policy が名指す（ADR-0301 決定12）。
resource "aws_iam_role_policy" "replication" {
  name = "replicate"
  role = aws_iam_role.replication.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadSourceBucket"
        Effect   = "Allow"
        Action   = ["s3:GetReplicationConfiguration", "s3:ListBucket"]
        Resource = local.bucket_arn
      },
      {
        Sid      = "ReadSourceObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObjectLegalHold", "s3:GetObjectRetention", "s3:GetObjectVersionAcl", "s3:GetObjectVersionForReplication", "s3:GetObjectVersionTagging"]
        Resource = "${local.bucket_arn}/*"
      },
      {
        Sid      = "Replicate${local.writer_label}"
        Effect   = "Allow"
        Action   = ["s3:ReplicateObject", "s3:ReplicateTags"]
        Resource = local.vault_writer_prefixes
      },
    ]
  })
}

resource "aws_iam_role_policies_exclusive" "replication" {
  role_name    = aws_iam_role.replication.name
  policy_names = [aws_iam_role_policy.replication.name]
}

resource "aws_iam_role_policy_attachments_exclusive" "replication" {
  role_name   = aws_iam_role.replication.name
  policy_arns = []
}

# 複製の metrics は RTC を使わずに有効にする（audit-evidence/ADR-0106 決定3）。
resource "aws_s3_bucket_replication_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  role   = aws_iam_role.replication.arn

  rule {
    id       = local.rule_id
    status   = "Enabled"
    priority = 0

    # GuardDuty の受けの Bucket は、書き出し先の作成が書きうる key AWSLogs/ を運ばない。保管庫は複製を書き手の prefix の外で
    # 拒む（audit-evidence/ADR-0106 決定3）。
    filter {
      prefix = local.guardduty == null ? "AWSLogs/" : "AWSLogs/${local.guardduty.account_id}/GuardDuty/"
    }

    delete_marker_replication {
      status = "Disabled"
    }

    source_selection_criteria {
      sse_kms_encrypted_objects {
        status = "Enabled"
      }
    }

    destination {
      bucket = local.vault_arn

      encryption_configuration {
        replica_kms_key_id = var.kms_key_arn
      }

      metrics {
        status = "Enabled"
      }
    }
  }

  # 版管理の前の複製のルールは拒まれ、role の権限の前の複製は失敗する。同じ Bucket の他の設定の要求と重ねない
  # （audit-evidence/ADR-0106 決定3）。
  depends_on = [
    aws_s3_bucket_versioning.this,
    aws_iam_role_policies_exclusive.replication,
    aws_s3_bucket_public_access_block.this,
    aws_s3_bucket_ownership_controls.this,
    aws_s3_bucket_server_side_encryption_configuration.this,
    aws_s3_bucket_policy.this,
  ]
}

# S3 が生成する manifest の job は、複製元の Bucket の inventory の設定を書く（Amazon S3 User Guide
# 「Configuring an IAM role for S3 Batch Replication」）。manifest と完了の report は保存しない（audit-evidence/ADR-0106 決定8）。
resource "aws_iam_role" "batch_replication" {
  name                 = "${var.name}-batch-replication"
  max_session_duration = 3600
  permissions_boundary = var.permissions_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "batchoperations.s3.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  lifecycle {
    precondition {
      condition     = startswith(var.permissions_boundary_arn, "arn:${local.partition}:iam::${local.account}:policy/")
      error_message = "permissions_boundary_arn が、この module と同じアカウントと partition の policy ではありません。"
    }
  }
}

resource "aws_iam_role_policy" "batch_replication" {
  name = "initiate-replication"
  role = aws_iam_role.batch_replication.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "InitiateReplication"
        Effect   = "Allow"
        Action   = "s3:InitiateReplication"
        Resource = "${local.bucket_arn}/*"
      },
      {
        Sid      = "GenerateManifest"
        Effect   = "Allow"
        Action   = ["s3:GetReplicationConfiguration", "s3:PutInventoryConfiguration"]
        Resource = local.bucket_arn
      },
    ]
  })
}

resource "aws_iam_role_policies_exclusive" "batch_replication" {
  role_name    = aws_iam_role.batch_replication.name
  policy_names = [aws_iam_role_policy.batch_replication.name]
}

resource "aws_iam_role_policy_attachments_exclusive" "batch_replication" {
  role_name   = aws_iam_role.batch_replication.name
  policy_arns = []
}
