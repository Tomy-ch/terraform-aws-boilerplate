# 組織の trail の引数（security-tooling/ADR-0101 決定1-5）。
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

override_resource {
  target = aws_cloudtrail.this
  values = { arn = "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/t4bp-organization" }
}

variables {
  name          = "t4bp-organization"
  archive       = { bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  log_group_arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs"
  role_arn      = "arn:aws:iam::123456789012:role/t4bp-security-sec-cloudtrail-logs"
}

run "trail" {
  command = apply

  assert {
    condition = [
      aws_cloudtrail.this.name,
      aws_cloudtrail.this.is_organization_trail,
      aws_cloudtrail.this.is_multi_region_trail,
      aws_cloudtrail.this.include_global_service_events,
      aws_cloudtrail.this.enable_log_file_validation,
      aws_cloudtrail.this.s3_bucket_name,
      aws_cloudtrail.this.kms_key_id,
      aws_cloudtrail.this.cloud_watch_logs_group_arn,
      aws_cloudtrail.this.cloud_watch_logs_role_arn,
      ] == [
      "t4bp-organization",
      true,
      true,
      true,
      true,
      "t4bp-log-archive-audit-222222222222-ap-northeast-1-an",
      "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789",
      "arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs:*",
      "arn:aws:iam::123456789012:role/t4bp-security-sec-cloudtrail-logs",
    ]
    error_message = "組織の trail が、入力の名前の multi-region の組織の trail で、global の事象と log file validation を持ち、入力の Bucket と鍵と、Log Group（:* 付き）と role へ配送する形になっていません。"
  }

  assert {
    condition = (
      length(aws_cloudtrail.this.event_selector) == 0 &&
      length(aws_cloudtrail.this.advanced_event_selector) == 0 &&
      length(aws_cloudtrail.this.insight_selector) == 0 &&
      aws_cloudtrail.this.sns_topic_name == null &&
      aws_cloudtrail.this.s3_key_prefix == null &&
      aws_cloudtrail.this.tags == null &&
      aws_cloudtrail.this.enable_logging != false
    )
    error_message = "組織の trail に selector・SNS の通知・S3 の接頭辞・tag のどれかが書かれているか、logging が止まる形になっています。"
  }

  assert {
    condition     = output.trail_arn == "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/t4bp-organization"
    error_message = "出力 trail_arn が組織の trail の ARN になっていません。"
  }
}

run "rejects_name_ending_with_symbol" {
  command = plan

  variables {
    name = "t4bp-organization-"
  }

  expect_failures = [var.name]
}

run "rejects_name_with_consecutive_symbols" {
  command = plan

  variables {
    name = "t4bp--organization"
  }

  expect_failures = [var.name]
}
