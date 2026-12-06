mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  # Bucket Policy が鍵の ARN を名指すので、plan の時点で ARN を与える。
  mock_resource "aws_kms_key" {
    override_during = plan
    defaults        = { arn = "arn:aws:kms:ap-northeast-1:111111111111:key/00000000-0000-0000-0000-000000000000" }
  }
}

variables {
  project              = "tabp"
  manage_role_arn      = "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"
  break_glass_role_arn = "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"
  plan_role_arn        = "arn:aws:iam::111111111111:role/tabp-admin-ci-plan"
}

# Bucket Policy は Deny だけを持ち、書き込みの許可は role の identity policy が持つ（organization-baseline/ADR-0102 決定1）。
# 文書は名前と鍵の ARN から組む。
run "bucket_policy" {
  command = plan

  assert {
    condition = jsondecode(aws_s3_bucket_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid       = "DenyInsecureTransport"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:*"
          Resource = [
            "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an",
            "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*",
          ]
          Condition = { Bool = { "aws:SecureTransport" = "false" } }
        },
        {
          Sid       = "DenyObjectWriteByOthers"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:PutObject", "s3:ReplicateObject"]
          Resource  = "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*"
          Condition = { ArnNotEquals = { "aws:PrincipalArn" = "arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report" } }
        },
        {
          Sid       = "DenyObjectWriteWithOtherEncryption"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:PutObject"
          Resource  = "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*"
          Condition = {
            Null            = { "s3:x-amz-server-side-encryption" = "false" }
            StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
          }
        },
        {
          Sid       = "DenyObjectWriteWithOtherKey"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:PutObject"
          Resource  = "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*"
          Condition = {
            Null            = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = "false" }
            StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = "arn:aws:kms:ap-northeast-1:111111111111:key/00000000-0000-0000-0000-000000000000" }
          }
        },
        {
          Sid       = "DenyObjectEncryptionWithManagedKey"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:PutObject"
          Resource  = "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*"
          Condition = {
            StringEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
            Null         = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = "true" }
          }
        },
        {
          Sid       = "DenyObjectDeletion"
          Effect    = "Deny"
          Principal = "*"
          Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:ReplicateDelete"]
          Resource  = "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*"
        },
      ]
    }
    error_message = "Bucket Policy が、TLS の要求・report の role の外の書き込み・aws:kms でない暗号化の書き込み・report の鍵でない鍵の書き込み・鍵を名指さない aws:kms の書き込み・削除を拒む6つの Deny だけになっていません。"
  }
}

# Bucket Policy は Bucket を id で指す（作成の plan では Bucket と組で決まらない）。
run "bucket_policy_target" {
  command = plan

  override_resource {
    target          = aws_s3_bucket.this
    override_during = plan
    values          = { id = "bucket-id" }
  }

  assert {
    condition     = aws_s3_bucket_policy.this.bucket == "bucket-id"
    error_message = "Bucket Policy が、この module の Bucket を id で指していません。"
  }
}
