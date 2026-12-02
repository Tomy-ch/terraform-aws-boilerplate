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
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:ap-northeast-1:111111111111:log-group:tabp-log-archive-audit-access-log" }
  }
  mock_resource "aws_cloudwatch_log_delivery_destination" {
    defaults = { arn = "arn:aws:logs:ap-northeast-1:111111111111:delivery-destination:tabp-log-archive-audit-access-log" }
  }
}

variables {
  name                = "tabp-log-archive-audit-access-log"
  retention_days      = 365
  kms_key_arn         = "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  deletion_protection = true
  delivery_sources    = ["tabp-log-archive-audit"]
}

# conftest/plan の plan.log_group は作成の plan で resource policy の resource_arn を読むので、ARN は plan で決まる。
run "log_group_arn_known_at_plan" {
  command = plan

  assert {
    condition     = output.log_group_arn == "arn:aws:logs:ap-northeast-1:111111111111:log-group:tabp-log-archive-audit-access-log"
    error_message = "log_group_arn が、plan の時点で partition・リージョン・アカウント・名前から組んだ ARN になっていません。"
  }
  assert {
    condition     = aws_cloudwatch_log_resource_policy.this.resource_arn == output.log_group_arn
    error_message = "resource policy の resource_arn が、plan の時点で log_group_arn と一致しません。"
  }
}

run "outputs" {
  command = apply

  assert {
    condition     = output.log_group_name == "tabp-log-archive-audit-access-log"
    error_message = "log_group_name が Log Group の名前ではありません。"
  }
  assert {
    condition     = output.log_group_arn == aws_cloudwatch_log_group.this.arn
    error_message = "log_group_arn が、API が返す Log Group の ARN（:* を除いた形）と違います。"
  }
  assert {
    condition     = output.delivery_destination_arn == "arn:aws:logs:ap-northeast-1:111111111111:delivery-destination:tabp-log-archive-audit-access-log"
    error_message = "delivery_destination_arn が delivery destination の ARN ではありません。"
  }
}
