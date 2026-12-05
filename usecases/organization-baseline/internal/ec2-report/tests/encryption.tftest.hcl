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
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ap-northeast-1:111111111111:key/00000000-0000-0000-0000-000000000000" }
  }
}

variables {
  project         = "tabp"
  manage_role_arn = "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"
}

run "default_encryption" {
  command = apply

  assert {
    condition = (
      one(one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms"
      && one(one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default).kms_master_key_id == module.kms.key_arn
      && one(aws_s3_bucket_server_side_encryption_configuration.this.rule).bucket_key_enabled == false
      && one(aws_s3_bucket_server_side_encryption_configuration.this.rule).blocked_encryption_types == tolist(["SSE-C"])
    )
    error_message = "既定の暗号化が、専用の鍵の SSE-KMS（Bucket Key 無効、SSE-C を拒む）になっていません。"
  }

  assert {
    condition     = output.key_alias_name == "alias/tabp-ec2-report" && module.kms.alias_name == output.key_alias_name
    error_message = "鍵の alias が alias/<project>-ec2-report になっていません。"
  }
}

# 鍵の暗号操作は Key Policy が report の role を名指して、S3 経由で Bucket の object に限って許す（repository-wide/ADR-0301 決定12）。
run "key_users" {
  command = plan

  assert {
    condition = [for s in jsondecode(module.kms.key_policy).Statement : s if s.Sid != "AccountKeyAdministration"] == [
      {
        Sid       = "RolesViaS3ReadWrite0"
        Effect    = "Allow"
        Principal = { AWS = ["arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report"] }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*"] }
        }
      },
    ]
    error_message = "Key Policy の管理の委任の外の文が、report の role に S3 経由で Bucket の object の復号と鍵の生成だけを許す1つの文を持っていません。"
  }
}
