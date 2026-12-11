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
  publishers  = ["cloudwatch"]

  publisher_name_prefix = "tabp-"

  deny_insecure_transport = {
    Sid       = "DenyInsecureTransport"
    Effect    = "Deny"
    Principal = "*"
    Action    = "sns:Publish"
    Resource  = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
    Condition = { Bool = { "aws:SecureTransport" = "false" } }
  }
  deny_cloudwatch = {
    Sid       = "DenyCloudWatchPublishFromOtherAlarms"
    Effect    = "Deny"
    Principal = { Service = "cloudwatch.amazonaws.com" }
    Action    = "sns:Publish"
    Resource  = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
    Condition = { ArnNotLike = { "aws:SourceArn" = "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:tabp-*" } }
  }
  deny_budgets = {
    Sid       = "DenyBudgetsPublishFromOtherBudgets"
    Effect    = "Deny"
    Principal = { Service = "budgets.amazonaws.com" }
    Action    = "sns:Publish"
    Resource  = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
    Condition = { ArnNotLike = { "aws:SourceArn" = "arn:aws:budgets::123456789012:budget/tabp-*" } }
  }
  deny_events = {
    Sid       = "DenyEventsPublishFromOtherRules"
    Effect    = "Deny"
    Principal = { Service = "events.amazonaws.com" }
    Action    = "sns:Publish"
    Resource  = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
    Condition = { ArnNotLike = { "aws:SourceArn" = "arn:aws:events:ap-northeast-1:123456789012:rule/tabp-*" } }
  }
  allow = {
    for k, v in { budgets = "AllowBudgetsPublish", cloudwatch = "AllowCloudWatchPublish", costalerts = "AllowCostAlertsPublish", events = "AllowEventsPublish" } : k => {
      Sid                 = v
      Effect              = "Allow"
      Principal           = { Service = "${k}.amazonaws.com" }
      Action              = "sns:Publish"
      Resource            = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
      Condition           = { StringEquals = { "aws:SourceAccount" = "123456789012" } }
    }
  }
}

run "no_publishers" {
  command = plan

  variables {
    publishers            = []
    publisher_name_prefix = null
  }

  assert {
    condition     = jsondecode(aws_sns_topic_policy.this.policy) == { Version = "2012-10-17", Statement = [var.deny_insecure_transport] }
    error_message = "publishers が空のときの Topic Policy が、TLS でない publish の Deny の1文になっていません。"
  }
}

run "one_publisher" {
  command = plan

  assert {
    condition     = jsondecode(aws_sns_topic_policy.this.policy) == { Version = "2012-10-17", Statement = [var.deny_insecure_transport, var.deny_cloudwatch, var.allow.cloudwatch] }
    error_message = "cloudwatch だけのときの Topic Policy が、TLS の Deny、接頭辞の外の alarm を拒む Deny、CloudWatch の Allow の3文になっていません。"
  }
}

run "two_publishers" {
  command = plan

  variables {
    publishers = ["events", "budgets"]
  }

  assert {
    condition     = jsondecode(aws_sns_topic_policy.this.policy) == { Version = "2012-10-17", Statement = [var.deny_insecure_transport, var.deny_budgets, var.deny_events, var.allow.budgets, var.allow.events] }
    error_message = "budgets と events のときの Topic Policy が、TLS の Deny、接頭辞の外の budget と rule を拒む2つの Deny、2つの Allow になっていません（cloudwatch が無いので、alarm を拒む Deny は無い）。"
  }
}

run "all_publishers" {
  command = plan

  variables {
    publishers = ["events", "costalerts", "cloudwatch", "budgets"]
  }

  assert {
    condition = jsondecode(aws_sns_topic_policy.this.policy) == {
      Version   = "2012-10-17"
      Statement = [var.deny_insecure_transport, var.deny_budgets, var.deny_cloudwatch, var.deny_events, var.allow.budgets, var.allow.cloudwatch, var.allow.costalerts, var.allow.events]
    }
    error_message = "4つの publisher のときの Topic Policy が、TLS の Deny、名前順の3つの送り手の Deny、名前順の4つの Allow になっていません（Cost Anomaly Detection に Deny は無い）。"
  }
}

run "alarm_prefix_follows_input_partition_and_region" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "us-west-2" }
  }

  variables {
    kms_key_arn           = "arn:aws:kms:us-west-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    publisher_name_prefix = "other-"
  }

  assert {
    condition     = jsondecode(aws_sns_topic_policy.this.policy).Statement[1].Condition == { ArnNotLike = { "aws:SourceArn" = "arn:aws:cloudwatch:us-west-2:123456789012:alarm:other-*" } }
    error_message = "alarm を拒む Deny の ARN が、Topic のリージョンと入力の接頭辞から組まれていません。"
  }
}

run "source_arn_heads_follow_input_partition_and_region" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "us-west-2" }
  }

  variables {
    kms_key_arn           = "arn:aws:kms:us-west-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    publishers            = ["events", "budgets"]
    publisher_name_prefix = "other-"
  }

  assert {
    condition = { for s in jsondecode(aws_sns_topic_policy.this.policy).Statement : s.Sid => s.Condition if s.Effect == "Deny" && s.Sid != "DenyInsecureTransport" } == {
      DenyBudgetsPublishFromOtherBudgets = { ArnNotLike = { "aws:SourceArn" = "arn:aws:budgets::123456789012:budget/other-*" } }
      DenyEventsPublishFromOtherRules    = { ArnNotLike = { "aws:SourceArn" = "arn:aws:events:us-west-2:123456789012:rule/other-*" } }
    }
    error_message = "budget と rule を拒む Deny の ARN が、Topic のリージョン（Budgets はリージョンを持たない）と入力の接頭辞から組まれていません。"
  }
}

run "source_arn_heads_follow_input_partition" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-us-gov" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "us-gov-west-1" }
  }

  variables {
    kms_key_arn = "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    publishers  = ["events", "budgets", "cloudwatch"]
  }

  assert {
    condition = { for s in jsondecode(aws_sns_topic_policy.this.policy).Statement : s.Sid => s.Condition.ArnNotLike["aws:SourceArn"] if s.Effect == "Deny" && s.Sid != "DenyInsecureTransport" } == {
      DenyBudgetsPublishFromOtherBudgets   = "arn:aws-us-gov:budgets::123456789012:budget/tabp-*"
      DenyCloudWatchPublishFromOtherAlarms = "arn:aws-us-gov:cloudwatch:us-gov-west-1:123456789012:alarm:tabp-*"
      DenyEventsPublishFromOtherRules      = "arn:aws-us-gov:events:us-gov-west-1:123456789012:rule/tabp-*"
    }
    error_message = "送り手を拒む Deny の ARN が、Topic の partition から組まれていません。"
  }
}

