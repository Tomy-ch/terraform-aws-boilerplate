# kics-scan disable=7ebc9038-0bde-479a-acc4-6ed7b6758899,f861041c-8c9f-4156-acfc-5e6e524f5884,4bc4dd4c-7d8d-405e-a0fb-57fa4c31b4d9,e592a0c5-5bdb-414c-9066-5dba7cdea370
# 7ebc9038（鍵の inline の policy）: Key Policy は aws_kms_key_policy が持つ。inline と併用すると互いに上書きする（AWS Provider の aws_kms_key の NOTE）。撤回: KICS が aws_kms_key_policy の文書を見るようになったとき。
# f861041c（アクセスログ）: 配信先の Bucket は検証の run の間だけ在り、destroy で消える。Config の検証の role は s3:PutBucketLogging とログの配送の権限を持たない（deployment-identity/ADR-0201 決定25）。撤回: 検証の fixture にアクセスログを持たせると決めたとき。
# 4bc4dd4c（HTTP の要求を受ける）: KICS が TLS の Deny を読めない（Resource を aws_s3_bucket.this.arn で書いても同じ所見が出た）。TLS の Deny が効くことは、検証の中身（scripts/replica-probe-account-baseline）の delivery の段が、http の endpoint への要求の拒否で確かめる。撤回: KICS が TLS の Deny を読めるようになったとき。
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持ち、この fixture は作らない。撤回: KICS がファイルの外の宣言を数えるようになったとき。

locals {
  account   = data.aws_caller_identity.current.account_id
  region    = data.aws_region.current.region
  partition = data.aws_partition.current.partition
  # usecase の名前の導出（usecases/account-baseline/main.tf の local.name_prefix）と同じ形。recorder と delivery channel の名前になる。
  name        = "${var.project}-sandbox"
  bucket_name = "${local.name}-config-${local.account}-${local.region}-an"
  # aws_s3_bucket.this.arn は作成の plan で決まらない。S3 の ARN は region とアカウントを持たないので名前から組める。
  bucket_arn = "arn:${local.partition}:s3:::${local.bucket_name}"
  alias_name = "alias/${local.name}-config"

  # modules/default-regions の aws の集合と同じ（usecase の root が internal/config-recorder に渡すもの）。fixture は module を
  # 1つしか呼べない（ADR-0102 決定12）ので写す。Config の検証の role は、この集合の外の Config の要求を拒む（deployment-identity/ADR-0201 決定25）。
  regions = toset([
    "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-southeast-1", "ap-southeast-2",
    "ca-central-1", "eu-central-1", "eu-north-1", "eu-west-1", "eu-west-2", "eu-west-3", "sa-east-1",
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
  ])
}

module "config_recorder" {
  source = "../../../internal/config-recorder"

  name_prefix = local.name
  regions     = local.regions
  delivery = {
    bucket_name = aws_s3_bucket.this.id
    kms_key_arn = aws_kms_key.this.arn
  }
  # API の下限。
  retention_days = 30

  # delivery channel の作成は、配信先への書き込みの確かめを伴う。Bucket Policy と Key Policy が先に要る。
  depends_on = [aws_s3_bucket_policy.this, aws_kms_key_policy.this, aws_s3_bucket_server_side_encryption_configuration.this]
}

# 配信先の Bucket。常駐の配信先（ログ保管のアカウントの audit-evidence の受けの Bucket）の代わりに、同じアカウントに置く。
# 版管理は aws_s3_bucket_versioning.this が有効にする。このルールは非推奨の inline の versioning しか認めない。撤回: ルールが分離した resource を認めたとき。
# nosemgrep: terraform.aws.best-practice.aws-s3-bucket-versioning-not-enabled
resource "aws_s3_bucket" "this" {
  #checkov:skip=CKV_AWS_18:配信先の Bucket は検証の run の間だけ在り、destroy で消える。Config の検証の role は s3:PutBucketLogging とログの配送の権限を持たない（deployment-identity/ADR-0201 決定25）。撤回: 検証の fixture にアクセスログを持たせると決めたとき
  #checkov:skip=CKV2_AWS_62:書き込みを知らせる相手が無い。配信の確かめは、検証の中身が配信先の object を読んで行う。撤回: 通知を受ける読み手を置くとき
  #checkov:skip=CKV_AWS_144:検証の run の間だけ在る Bucket で、リージョン障害に備えて複製しない。撤回: 検証の fixture に複製を持たせると決めたとき
  bucket           = local.bucket_name
  bucket_namespace = "account-regional"
  # Config が書いた object と版を残したまま destroy する。
  force_destroy = true

  lifecycle {
    precondition {
      condition     = length(local.bucket_name) <= 63
      error_message = "Bucket の完全な名前（${local.bucket_name}）が63文字を超えます。project を短くしてください。"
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
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    id     = "expire"
    status = "Enabled"

    filter {}

    expiration {
      days = 1
    }

    noncurrent_version_expiration {
      noncurrent_days = 1
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  depends_on = [aws_s3_bucket_versioning.this]
}

# Config の文は、常駐の受けの Bucket（usecases/audit-evidence/internal/config-landing/policy.tf）と同じ形。
resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "AWSConfigBucketPermissionsCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = local.bucket_arn
        Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
      },
      {
        Sid       = "AWSConfigBucketExistenceCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:ListBucket"
        Resource  = local.bucket_arn
        Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
      },
      {
        Sid       = "AWSConfigBucketDelivery"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn}/AWSLogs/${local.account}/Config/*"
        Condition = { StringEquals = {
          "s3:x-amz-acl"      = "bucket-owner-full-control"
          "aws:SourceAccount" = local.account
        } }
      },
    ]
  })

  # 同じ Bucket への PutBucketPolicy と PutPublicAccessBlock の並行は OperationAborted で落ちうる。
  depends_on = [aws_s3_bucket_public_access_block.this, aws_s3_bucket_ownership_controls.this]
}

# 配信先の鍵。Config の検証の role が作れるのは provider の region の、鍵の仕様を限った鍵だけ（deployment-identity/ADR-0201 決定23・25）。
resource "aws_kms_key" "this" {
  key_usage                          = "ENCRYPT_DECRYPT"
  customer_master_key_spec           = "SYMMETRIC_DEFAULT"
  multi_region                       = false
  is_enabled                         = true
  enable_key_rotation                = true
  rotation_period_in_days            = 365
  deletion_window_in_days            = 30
  bypass_policy_lockout_safety_check = false
}

# 管理の文は modules/kms の AccountKeyAdministration と同じ Action（暗号操作と kms:CreateGrant を含まない）。
resource "aws_kms_key_policy" "this" {
  key_id = aws_kms_key.this.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountKeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:${local.partition}:iam::${local.account}:root" }
        Action = [
          "kms:CancelKeyDeletion", "kms:CreateAlias", "kms:DeleteAlias", "kms:DescribeKey", "kms:DisableKey", "kms:DisableKeyRotation",
          "kms:EnableKey", "kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListGrants", "kms:ListKeyPolicies",
          "kms:ListResourceTags", "kms:PutKeyPolicy", "kms:RevokeGrant", "kms:RotateKeyOnDemand", "kms:ScheduleKeyDeletion",
          "kms:TagResource", "kms:UntagResource", "kms:UpdateAlias", "kms:UpdateKeyDescription",
        ]
        Resource = "*"
      },
      {
        Sid       = "ConfigService"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
      },
    ]
  })
}

# Config の検証の role は、この名前の alias だけを持つ鍵のほかを変えられない（deployment-identity/ADR-0201 決定25）。
resource "aws_kms_alias" "this" {
  name          = local.alias_name
  target_key_id = aws_kms_key.this.key_id
}
