# GuardDuty の finding の書き出しのリージョン（security-tooling/ADR-0104）。宛先と鍵の値は internal/finding-export の Unit Test が見る。
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  project                    = "t4bp"
  archive                    = { bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  finding_export_bucket_name = "t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  log_retention_days         = 400
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
}

run "used_regions" {
  command = plan

  assert {
    condition     = module.finding_export.regions == toset(["ap-northeast-1", "us-east-1"])
    error_message = "書き出し先のリージョンが、使うリージョン（provider の region と us-east-1）になっていません。"
  }

  assert {
    condition = module.finding_export.destinations == {
      "ap-northeast-1" = { destination_arn = "arn:aws:s3:::t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
      "us-east-1"      = { destination_arn = "arn:aws:s3:::t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
    }
    error_message = "書き出し先の宛先と鍵が、入力 finding_export_bucket_name の Bucket と archive の鍵になっていません。"
  }
}

run "unsupported_partition" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-cn" }
  }

  expect_failures = [data.aws_partition.current]
}
