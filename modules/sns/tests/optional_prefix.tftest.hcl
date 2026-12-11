# alarm_name_prefix を省いた形。ほかのテストのファイルは、ファイル共通の variables に接頭辞を置くので、省略を確かめられない。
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
  name        = "tabp-dev-ops-notification"
  kms_key_arn = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}

run "omits_prefix_without_cloudwatch" {
  command = plan

  variables {
    publishers = ["events", "budgets"]
  }

  assert {
    condition     = length([for s in jsondecode(aws_sns_topic_policy.this.policy).Statement : s if s.Effect == "Deny"]) == 1
    error_message = "cloudwatch を含まないとき、Deny が TLS の1文だけになっていません。"
  }
}

run "rejects_omitted_prefix_with_cloudwatch" {
  command = plan

  variables {
    publishers = ["cloudwatch"]
  }

  expect_failures = [aws_sns_topic_policy.this]
}
