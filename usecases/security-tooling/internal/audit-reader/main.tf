# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account    = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  bucket_arn = "arn:${local.partition}:s3:::${var.archive.bucket_name}"
  # identity source が us-east-1 のとき path に region の段は無い（IAM Identity Center User Guide「Referencing permission sets
  # in resource policies」）。名前の後ろの接尾辞は割当の作り直しで変わるので、_* で受ける（security-tooling/ADR-0501 決定2）。
  permission_set_role_pattern = "arn:${local.partition}:iam::${local.account}:role/aws-reserved/sso.amazonaws.com/${var.identity_center_region == "us-east-1" ? "" : "${var.identity_center_region}/"}AWSReservedSSO_${var.permission_set_name}_*"
}

# 証跡の保管庫を読む調査用の role（security-tooling/ADR-0501 決定1・2）。
resource "aws_iam_role" "this" {
  name                 = var.role_name
  max_session_duration = 3600
  permissions_boundary = var.permissions_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${local.account}:root" }
      Action    = "sts:AssumeRole"
      Condition = { ArnLike = { "aws:PrincipalArn" = local.permission_set_role_pattern } }
    }]
  })

  lifecycle {
    precondition {
      condition     = startswith(var.permissions_boundary_arn, "arn:${local.partition}:iam::${local.account}:policy/")
      error_message = "permissions_boundary_arn が、この module と同じアカウントと partition の policy ではありません。"
    }
    precondition {
      condition     = startswith(var.archive.kms_key_arn, "arn:${local.partition}:kms:${local.region}:")
      error_message = "archive.kms_key_arn が、この module と同じ partition・リージョンの鍵ではありません。"
    }
  }
}

# 鍵の復号は、log-archive の証跡の鍵の Key Policy がこの role を名指す文の写しである（repository-wide/ADR-0301 決定12 の但し書き）。
resource "aws_iam_role_policy" "this" {
  name = "read-archive"
  role = aws_iam_role.this.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "ReadArchiveBucket", Effect = "Allow", Action = ["s3:ListBucket", "s3:ListBucketVersions"], Resource = local.bucket_arn },
      { Sid = "ReadArchiveObjects", Effect = "Allow", Action = ["s3:GetObject", "s3:GetObjectVersion"], Resource = "${local.bucket_arn}/AWSLogs/*" },
      {
        Sid      = "DecryptArchiveViaS3"
        Effect   = "Allow"
        Action   = "kms:Decrypt"
        Resource = var.archive.kms_key_arn
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "${local.bucket_arn}/AWSLogs/*" }
        }
      },
    ]
  })
}

resource "aws_iam_role_policies_exclusive" "this" {
  role_name    = aws_iam_role.this.name
  policy_names = [aws_iam_role_policy.this.name]
}

resource "aws_iam_role_policy_attachments_exclusive" "this" {
  role_name   = aws_iam_role.this.name
  policy_arns = []
}
