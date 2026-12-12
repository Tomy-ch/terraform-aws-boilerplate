# Config の組織の aggregator と role の名前（security-tooling/ADR-0302 決定1・2）。role と aggregator の値は
# internal/config-aggregator の Unit Test と、Policy Test（plan.security_tooling_aggregator）が見る。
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

# 取り違えが見えるよう、reference とは別の値を渡す。
variables {
  project                    = "t4bp"
  archive                    = { bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  finding_export_bucket_name = "t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  log_retention_days         = 400
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
}

run "names" {
  command = plan

  assert {
    condition     = [module.config_aggregator.name, module.config_aggregator.role_name] == ["t4bp-organization", "t4bp-security-sec-config-org"]
    error_message = "aggregator の名前が <project>-organization、role の名前が <project>-security-sec-config-org になっていません。"
  }
}

# project の上限（35文字）で、role の名前が IAM の上限（64文字）に収まる。
run "longest_project" {
  command = plan

  variables {
    project = "abcdefghijklmnopqrstuvwxyz012345678"
  }

  assert {
    condition     = module.config_aggregator.role_name == "abcdefghijklmnopqrstuvwxyz012345678-security-sec-config-org" && length(module.config_aggregator.role_name) == 59 && module.config_aggregator.name == "abcdefghijklmnopqrstuvwxyz012345678-organization"
    error_message = "project が 35 文字のとき、role の名前が 59 文字の <project>-security-sec-config-org（IAM の上限は 64 文字）、aggregator の名前が <project>-organization になっていません。"
  }
}
