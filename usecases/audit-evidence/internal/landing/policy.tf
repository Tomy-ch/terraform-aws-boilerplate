# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,4bc4dd4c-7d8d-405e-a0fb-57fa4c31b4d9
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# 4bc4dd4c（HTTP の要求を受ける）: Statement を concat で組むので KICS が TLS の Deny を読めない。Deny の在ることは tests/landing.tftest.hcl の文書の完全一致が見る。撤回: KICS が concat を評価するか、Statement を literal の列で書けるようになったとき。

locals {
  objects = "${local.bucket_arn}/*"

  # lifecycle の失効は要求ではないので、削除の Deny に当たらない。
  deny_statements = [
    {
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [local.bucket_arn, local.objects]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    },
    merge(
      {
        Sid       = "DenyObjectWriteByNonService"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = local.objects
        Condition = { Bool = { "aws:PrincipalIsAWSService" = "false" } }
      },
      # folder を書く role だけを外し、その role の書き込みは次の文で folder の key に限る（audit-evidence/ADR-0106 決定6）。
      [for g in local.guardduty == null ? [] : [local.guardduty] : { Condition = {
        Bool         = { "aws:PrincipalIsAWSService" = "false" }
        ArnNotEquals = { "aws:PrincipalArn" = g.folder_writer_role_arn }
      } }]...
    ),
    {
      Sid       = "DenyObjectDeletion"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
      Resource  = local.objects
    },
  ]

  folder_writer_statements = [for g in local.guardduty == null ? [] : [local.guardduty] : {
    Sid         = "DenyFolderWriterOutsideFolders"
    Effect      = "Deny"
    Principal   = "*"
    Action      = "s3:PutObject"
    NotResource = sort([for k in values(local.folder_keys) : "${local.bucket_arn}/${k}"])
    Condition   = { ArnEquals = { "aws:PrincipalArn" = g.folder_writer_role_arn } }
  }]

  # 文の形は GuardDuty User Guide「Exporting generated findings to Amazon S3」の Bucket Policy の例の4文。Deny は Principal を
  # GuardDuty に限る（audit-evidence/ADR-0102 決定1・2）。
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
    # GuardDuty は書き出し先の作成のときに、自分の service principal で HeadBucket を打つ（User Guide の例の外。audit-evidence/ADR-0102）。
    # HeadBucket は s3:prefix を持たないので、prefix の条件では狭めない。
    {
      Sid       = "AWSGuardDutyListBucket"
      Effect    = "Allow"
      Principal = { Service = "guardduty.amazonaws.com" }
      Action    = "s3:ListBucket"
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

  # 書き込みの文はアカウントごとに分ける（audit-evidence/ADR-0102 決定4）。
  config_statements = flatten([for accounts in [local.config_accounts] : concat(
    [
      {
        Sid       = "AWSConfigBucketPermissionsCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = local.bucket_arn
        Condition = { StringEquals = { "aws:SourceAccount" = local.config_accounts } }
      },
      {
        Sid       = "AWSConfigBucketExistenceCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:ListBucket"
        Resource  = local.bucket_arn
        Condition = { StringEquals = { "aws:SourceAccount" = local.config_accounts } }
      },
    ],
    [for a in local.config_accounts : {
      Sid       = "AWSConfigBucketDelivery${a}"
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "${local.bucket_arn}/AWSLogs/${a}/Config/*"
      Condition = { StringEquals = {
        "s3:x-amz-acl"      = "bucket-owner-full-control"
        "aws:SourceAccount" = a
      } }
    }],
  ) if length(accounts) > 0])
}

resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat(local.deny_statements, local.folder_writer_statements, local.guardduty_statements, local.config_statements)
  })

  # 同じ Bucket への PutBucketPolicy と PutPublicAccessBlock の並行は OperationAborted で落ちうる。
  depends_on = [aws_s3_bucket_public_access_block.this, aws_s3_bucket_ownership_controls.this]

  lifecycle {
    # opt-in のリージョンの GuardDuty は Regional の service principal で書く（GuardDuty User Guide「Exporting generated
    # findings to Amazon S3」）。文はその principal を組まないので受けない。
    precondition {
      condition     = alltrue([for r, _ in local.folder_keys : contains(module.default_regions.by_partition[local.partition], r)])
      error_message = "guardduty.detectors は、既定で有効なリージョン（modules/default-regions。opt-in でないもの）だけにしてください。"
    }
  }
}

module "default_regions" {
  source = "../../../../modules/default-regions"

  home_region = local.region
}
