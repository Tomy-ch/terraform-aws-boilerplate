# kics-scan disable=f861041c-8c9f-4156-acfc-5e6e524f5884,e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# f861041c（アクセスログ）: 持たない（usecases/organization-baseline/docs/adr/0102-ec2-account-status-report.md 決定6）。撤回: 同 ADR が変わったとき。
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  region    = data.aws_region.current.region
  partition = data.aws_partition.current.partition

  name        = "${var.project}-ec2-report"
  bucket_name = "${local.name}-${local.account}-${local.region}-an"
  bucket_arn  = "arn:${local.partition}:s3:::${local.bucket_name}"
  role_path   = "/ec2-report/"
  role_arn    = "arn:${local.partition}:iam::${local.account}:role${local.role_path}${local.name}"

  # organization-baseline/ADR-0102 決定2。
  retention_days = 30

  # 参照が、同じ apply で付ける作成の権限の後に Bucket と role の作成を置く（organization-baseline/ADR-0102 決定5）。
  manage_role_ready = startswith(var.manage_role_arn, "arn:${local.partition}:iam::${local.account}:role/")
}

# 版管理は aws_s3_bucket_versioning.this が有効にする。このルールは非推奨の inline の versioning しか認めない。撤回: ルールが分離した resource を認めたとき。
# nosemgrep: terraform.aws.best-practice.aws-s3-bucket-versioning-not-enabled
resource "aws_s3_bucket" "this" {
  #checkov:skip=CKV_AWS_18:S3 サーバーアクセスログを持たない（usecases/organization-baseline/docs/adr/0102-ec2-account-status-report.md 決定6）。撤回: 同 ADR が変わったとき
  #checkov:skip=CKV2_AWS_62:書き込みを知らせる相手が無い。読み手は make の入口が report の ID で取りに行く（usecases/organization-baseline/docs/adr/0102-ec2-account-status-report.md 決定1）。撤回: 通知を受ける読み手を足したとき
  #checkov:skip=CKV_AWS_144:report は30日で消える一時の出力で、リージョン障害に備えて複製しない（usecases/organization-baseline/docs/adr/0102-ec2-account-status-report.md 決定2・6）。撤回: 保持を延ばす要件ができたとき
  bucket           = local.bucket_name
  bucket_namespace = "account-regional"
  force_destroy    = false

  lifecycle {
    precondition {
      condition     = length(local.bucket_name) <= 63
      error_message = "Bucket の完全な名前（${local.bucket_name}）が63文字を超えます。"
    }

    precondition {
      condition     = local.manage_role_ready
      error_message = "manage_role_arn が、このアカウントの role の ARN ではありません。deployment-identity の ec2_report_manage_role_arn を渡してください。"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket = aws_s3_bucket.this.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    id     = "expire-ec2-report"
    status = "Enabled"

    filter {}

    expiration {
      days = local.retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = local.retention_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  # 現行版の失効が残す delete marker は、days と同じ expiration に書けない。
  rule {
    id     = "remove-expired-delete-markers"
    status = "Enabled"

    filter {}

    expiration {
      expired_object_delete_marker = true
    }
  }

  depends_on = [aws_s3_bucket_versioning.this]
}
