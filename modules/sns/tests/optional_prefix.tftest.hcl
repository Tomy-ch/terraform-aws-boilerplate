# publisher_name_prefix を省いた形。ほかのテストのファイルは、ファイル共通の variables に接頭辞を置くので、省略を確かめられない。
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

run "omits_prefix_without_named_publishers" {
  command = plan

  variables {
    publishers = ["costalerts"]
  }

  assert {
    condition = jsondecode(aws_sns_topic_policy.this.policy).Statement == [
      { Sid = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = "sns:Publish", Resource = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification", Condition = { Bool = { "aws:SecureTransport" = "false" } } },
      { Sid = "AllowCostAlertsPublish", Effect = "Allow", Principal = { Service = "costalerts.amazonaws.com" }, Action = "sns:Publish", Resource = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification", Condition = { StringEquals = { "aws:SourceAccount" = "123456789012" } } },
    ]
    error_message = "budgets・cloudwatch・events を含まないとき、Topic Policy が TLS の Deny と Cost Anomaly Detection の Allow の2文になっていません（名前で限る Deny が無い）。"
  }
}

run "rejects_omitted_prefix_with_cloudwatch" {
  command = plan

  variables {
    publishers = ["cloudwatch"]
  }

  expect_failures = [aws_sns_topic_policy.this]
}

run "rejects_omitted_prefix_with_events" {
  command = plan

  variables {
    publishers = ["events"]
  }

  expect_failures = [aws_sns_topic_policy.this]
}

run "rejects_omitted_prefix_with_budgets" {
  command = plan

  variables {
    publishers = ["budgets"]
  }

  expect_failures = [aws_sns_topic_policy.this]
}
