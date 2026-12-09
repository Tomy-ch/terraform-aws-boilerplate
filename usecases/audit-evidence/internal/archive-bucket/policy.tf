# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,4bc4dd4c-7d8d-405e-a0fb-57fa4c31b4d9
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# 4bc4dd4c（HTTP の要求を受ける）: Statement を concat で組むので KICS が TLS の Deny を読めない。Deny の在ることは Policy Test の PLAN-AUDIT-03 が見る。撤回: KICS が concat を評価するか、Statement を literal の列で書けるようになったとき。

locals {
  objects = "${local.bucket_arn}/*"
  trail   = var.writers.cloudtrail_organization_trail
  # 組織の trail の aws:SourceArn は、管理アカウントが持つ trail の ARN（CloudTrail User Guide「Amazon S3 bucket policy for CloudTrail」）。
  trail_arn       = "arn:${data.aws_partition.current.partition}:cloudtrail:${local.trail.region}:${local.trail.owner_account_id}:trail/${local.trail.trail_name}"
  config_accounts = sort(var.writers.config_source_accounts)
  guardduty       = var.writers.guardduty
  detector_arns   = local.guardduty == null ? [] : [for r, id in local.guardduty.detectors : "arn:${data.aws_partition.current.partition}:guardduty:${r}:${local.guardduty.account_id}:detector/${id}"]

  # Bucket と鍵の設定の変更の拒否は、Bucket Policy ではなく SCP が持つ（audit-evidence/ADR-0102 決定6）。
  deny_statements = [
    {
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [local.bucket_arn, local.objects]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    },
    {
      Sid       = "DenyObjectWriteByNonService"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = local.objects
      Condition = { Bool = { "aws:PrincipalIsAWSService" = "false" } }
    },
    {
      Sid       = "DenyObjectDeletion"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
      Resource  = local.objects
    },
    # 既定より長い保持は、取り消せない保管の費用になる（Amazon S3 User Guide「Object Lock considerations」の上限の例）。
    {
      Sid       = "DenyRetentionBeyondDefault"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject", "s3:PutObjectRetention"]
      Resource  = local.objects
      Condition = { NumericGreaterThan = { "s3:object-lock-remaining-retention-days" = tostring(var.retention.days) } }
    },
    # 否定の演算子は条件キーが無い要求で真になるので、Null で header が在ることを確かめてから値を比べる。
    {
      Sid       = "DenyOtherLockMode"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject", "s3:PutObjectRetention"]
      Resource  = local.objects
      Condition = {
        Null            = { "s3:object-lock-mode" = "false" }
        StringNotEquals = { "s3:object-lock-mode" = var.retention.mode }
      }
    },
    # hold は保持の上限の Deny を越えて object を残す。
    {
      Sid       = "DenyLegalHold"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObjectLegalHold"
      Resource  = local.objects
    },
    {
      Sid       = "DenyLegalHoldOnWrite"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = local.objects
      Condition = { Null = { "s3:object-lock-legal-hold" = "false" } }
    },
    {
      Sid       = "DenyEventHold"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject", "s3:PutObjectRetention", "s3:ReplicateObject"]
      Resource  = local.objects
      Condition = { Null = { "s3:object-lock-event-hold" = "false" } }
    },
    # 複製で書けるのは Config の受けの Bucket から届く prefix だけにする（audit-evidence/ADR-0102 決定1）。保持と mode の
    # 条件キーは s3:ReplicateObject に無いので、replica が保持を運べないことは複製元が Object Lock を持たないことで保つ。
    merge(concat(
      [{
        Sid       = "DenyReplicationOutsideConfig"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:ReplicateDelete", "s3:ReplicateObject", "s3:ReplicateTags"]
      }],
      [for r in [local.objects] : { Resource = r } if length(local.config_accounts) == 0],
      [for a in [local.config_accounts] : { NotResource = [for x in a : "${local.bucket_arn}/AWSLogs/${x}/Config/*"] } if length(a) > 0],
    )...),
  ]

  cloudtrail_statements = [
    {
      Sid       = "AWSCloudTrailAclCheck"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:GetBucketAcl"
      Resource  = local.bucket_arn
      Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
    },
    {
      Sid       = "AWSCloudTrailWrite"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${local.bucket_arn}/AWSLogs/${local.trail.owner_account_id}/*"
      Condition = { StringEquals = {
        "s3:x-amz-acl"  = "bucket-owner-full-control"
        "aws:SourceArn" = local.trail_arn
      } }
    },
    {
      Sid       = "AWSCloudTrailOrganizationWrite"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${local.bucket_arn}/AWSLogs/${local.trail.organization_id}/*"
      Condition = { StringEquals = {
        "s3:x-amz-acl"  = "bucket-owner-full-control"
        "aws:SourceArn" = local.trail_arn
      } }
    },
  ]
}

# 文の形は GuardDuty User Guide「Exporting generated findings to Amazon S3」の Bucket Policy の例の4文。Deny は Principal を
# GuardDuty に限るので、CloudTrail の書き込みに当たらない（audit-evidence/ADR-0102 決定5）。
locals {
  guardduty_statements = flatten([for g in local.guardduty == null ? [] : [local.guardduty] : [
    {
      Sid       = "DenyGuardDutyUnencryptedObjectUploads"
      Effect    = "Deny"
      Principal = { Service = "guardduty.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = local.objects
      Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" } }
    },
    {
      Sid       = "DenyGuardDutyIncorrectEncryptionHeader"
      Effect    = "Deny"
      Principal = { Service = "guardduty.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = local.objects
      Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = var.kms_key_arn } }
    },
    {
      Sid       = "AWSGuardDutyGetBucketLocation"
      Effect    = "Allow"
      Principal = { Service = "guardduty.amazonaws.com" }
      Action    = "s3:GetBucketLocation"
      Resource  = local.bucket_arn
      Condition = { StringEquals = {
        "aws:SourceAccount" = g.account_id
        "aws:SourceArn"     = local.detector_arns
      } }
    },
    {
      Sid       = "AWSGuardDutyWrite"
      Effect    = "Allow"
      Principal = { Service = "guardduty.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${local.bucket_arn}/AWSLogs/${g.account_id}/GuardDuty/*"
      Condition = { StringEquals = {
        "aws:SourceAccount" = g.account_id
        "aws:SourceArn"     = local.detector_arns
      } }
    },
  ]])
}

resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat(local.deny_statements, local.cloudtrail_statements, local.guardduty_statements)
  })

  # 同じ Bucket への PutBucketPolicy と PutPublicAccessBlock の並行は OperationAborted で落ちうる。
  depends_on = [aws_s3_bucket_public_access_block.this, aws_s3_bucket_ownership_controls.this]

  lifecycle {
    # opt-in のリージョンの GuardDuty は Regional の service principal で書く（GuardDuty User Guide「Exporting generated
    # findings to Amazon S3」）。文はその principal を組まないので受けない。
    precondition {
      condition     = alltrue([for r, _ in local.guardduty == null ? {} : local.guardduty.detectors : contains(module.default_regions.by_partition[data.aws_partition.current.partition], r)])
      error_message = "writers.guardduty.detectors は、既定で有効なリージョン（modules/default-regions。opt-in でないもの）だけにしてください。"
    }
  }
}

module "default_regions" {
  source = "../../../../modules/default-regions"

  home_region = data.aws_region.current.region
}
