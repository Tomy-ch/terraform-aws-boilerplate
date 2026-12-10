# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10,f861041c-8c9f-4156-acfc-5e6e524f5884
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。
# f861041c（アクセスログ）: S3 サーバーアクセスログは CloudWatch Logs へ配送する（usecases/audit-evidence/docs/adr/0104-server-access-logs-to-cloudwatch.md）。撤回: KICS が CloudWatch Logs への配送を認めたとき。

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account     = data.aws_caller_identity.current.account_id
  region      = data.aws_region.current.region
  partition   = data.aws_partition.current.partition
  bucket_name = "${var.name}-${local.account}-${local.region}-an"
  # aws_s3_bucket.this.arn は作成の plan で決まらない。S3 の ARN は region とアカウントを持たないので名前から組める。
  bucket_arn      = "arn:${local.partition}:s3:::${local.bucket_name}"
  vault_arn       = "arn:${local.partition}:s3:::${var.vault_bucket_name}"
  config_accounts = sort(var.config_source_accounts)

  # 書き手の種類（audit-evidence/ADR-0106 決定1）。Config のときに組む値は、種類を足す前と同じにする。
  guardduty     = var.guardduty
  writer_label  = local.guardduty == null ? "Config" : "GuardDuty"
  detector_arns = local.guardduty == null ? [] : sort([for r, id in local.guardduty.detectors : "arn:${local.partition}:guardduty:${r}:${local.guardduty.account_id}:detector/${id}"])
  # GuardDuty は書き出しの前に folder が在ることを求める（GuardDuty User Guide「Exporting generated findings to Amazon S3」）。
  folder_keys = local.guardduty == null ? {} : { for r, _ in local.guardduty.detectors : r => "AWSLogs/${local.guardduty.account_id}/GuardDuty/${r}/" }
}

# 版管理は aws_s3_bucket_versioning.this が有効にする。このルールは非推奨の inline の versioning しか認めない。撤回: ルールが分離した resource を認めたとき。
# nosemgrep: terraform.aws.best-practice.aws-s3-bucket-versioning-not-enabled
resource "aws_s3_bucket" "this" {
  #checkov:skip=CKV_AWS_18:S3 サーバーアクセスログは CloudWatch Logs へ配送する（usecases/audit-evidence/docs/adr/0104-server-access-logs-to-cloudwatch.md）。撤回: Checkov が CloudWatch Logs への配送を認めたとき
  #checkov:skip=CKV2_AWS_62:event notification を持たない（usecases/audit-evidence/docs/adr/0103-deviations-replication-mfa-delete-notifications.md）。撤回: 同 ADR が変わったとき
  bucket           = local.bucket_name
  bucket_namespace = "account-regional"
  # Config は Object Lock の既定の保持を持つ Bucket へ配信できない（usecases/audit-evidence/docs/adr/0106-config-landing-bucket-and-replication.md）。
  object_lock_enabled = false
  force_destroy       = var.force_destroy

  lifecycle {
    # variable の validation が他の object を参照できるのは Terraform 1.9 からで、下限の 1.7.0（versions.tf）では書けない。
    precondition {
      condition     = length(local.bucket_name) <= 63
      error_message = "Bucket の完全な名前（${local.bucket_name}）が63文字を超えます。name を短くしてください。"
    }

    precondition {
      condition     = endswith(var.vault_bucket_name, "-${local.account}-${local.region}-an")
      error_message = "vault_bucket_name が、この module と同じアカウントとリージョンの account regional namespace の Bucket ではありません。"
    }

    # 2つの入力にまたがる検査は、variable の validation では下限の 1.7.0 で書けない。
    precondition {
      condition     = (length(var.config_source_accounts) > 0) != (var.guardduty != null)
      error_message = "config_source_accounts（1件以上）と guardduty の、ちょうど一方を渡してください。"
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

# 複製は複製元と複製先の両方の版管理を要る（Amazon S3 User Guide「Requirements and considerations for replication」）。
resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    # Bucket Key を使うと暗号化コンテキストが Bucket の ARN になり、Key Policy が複製元の object を名指せない。
    bucket_key_enabled       = false
    blocked_encryption_types = ["SSE-C"]
  }

  lifecycle {
    # S3 は PutBucketEncryption で鍵を検証しないので、別の場所の鍵は書き込みまで落ちない。
    precondition {
      condition     = startswith(var.kms_key_arn, "arn:${local.partition}:kms:${local.region}:${local.account}:key/")
      error_message = "kms_key_arn が、Bucket と同じ partition・リージョン・アカウントの鍵ではありません。"
    }
  }
}

# 複製が済んでいない版は lifecycle が失効させない（Amazon S3 User Guide「S3 Lifecycle and S3 Replication」）。
resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    id     = "expire-after-replication"
    status = "Enabled"

    # folder は 0 byte なので、GuardDuty の受けの Bucket では失効させない（audit-evidence/ADR-0106 決定5）。
    filter {
      object_size_greater_than = local.guardduty == null ? null : 0
    }

    expiration {
      days = 1
    }

    noncurrent_version_expiration {
      noncurrent_days = 1
    }

    # S3 は、大きさの filter を持つルールの abort_incomplete_multipart_upload を拒む。GuardDuty の受けの Bucket では別のルールに置く。
    dynamic "abort_incomplete_multipart_upload" {
      for_each = local.guardduty == null ? [1] : []

      content {
        days_after_initiation = 1
      }
    }
  }

  # expired_object_delete_marker は days と同じ expiration に書けない。
  rule {
    id     = "expire-delete-markers"
    status = "Enabled"

    filter {}

    expiration {
      expired_object_delete_marker = true
    }
  }

  dynamic "rule" {
    for_each = local.guardduty == null ? [] : [1]

    content {
      id     = "abort-incomplete-multipart-upload"
      status = "Enabled"

      filter {}

      abort_incomplete_multipart_upload {
        days_after_initiation = 1
      }
    }
  }

  # 複製のルールと並んで作ると、PutBucketReplication が MissingRequestBodyError で落ちることがある。
  depends_on = [aws_s3_bucket_versioning.this, aws_s3_bucket_replication_configuration.this]
}

resource "aws_cloudwatch_log_delivery_source" "access_log" {
  name         = var.access_log_source_name
  log_type     = "S3_SERVER_ACCESS_LOGS"
  resource_arn = aws_s3_bucket.this.arn
}

resource "aws_cloudwatch_log_delivery" "access_log" {
  delivery_source_name     = aws_cloudwatch_log_delivery_source.access_log.name
  delivery_destination_arn = var.access_log_destination_arn
}

# 書くのは log-archive の CI の apply の role で、Bucket Policy と Key Policy がこの key に限って許す（audit-evidence/ADR-0106 決定9）。
resource "aws_s3_object" "folder" {
  for_each = local.folder_keys

  bucket = aws_s3_bucket.this.id
  key    = each.value

  # 複製のルールの後に書かないと、folder が保管庫へ複製されない。
  depends_on = [aws_s3_bucket_policy.this, aws_s3_bucket_server_side_encryption_configuration.this, aws_s3_bucket_replication_configuration.this]
}
