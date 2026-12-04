# Log Group と、break-glass・root・sts:AssumeRoot の使用の metric filter と alarm の値（security-tooling/ADR-0102 決定2・3）。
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
  name             = "t4bp-security-sec-cloudtrail-logs"
  retention_days   = 400
  kms_key_arn      = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
}

run "log_group" {
  command = plan

  assert {
    condition = [
      aws_cloudwatch_log_group.this.name,
      aws_cloudwatch_log_group.this.log_group_class,
      aws_cloudwatch_log_group.this.retention_in_days,
      aws_cloudwatch_log_group.this.kms_key_id,
      aws_cloudwatch_log_group.this.deletion_protection_enabled,
      aws_cloudwatch_log_group.this.skip_destroy,
      ] == [
      "t4bp-security-sec-cloudtrail-logs",
      "STANDARD",
      400,
      "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      true,
      false,
    ]
    error_message = "Log Group の名前・class・保持・鍵・削除の保護が入力と固定の値になっていません。"
  }
}

run "metric_filters" {
  command = plan

  assert {
    condition = { for k, f in aws_cloudwatch_log_metric_filter.this : k => f.pattern } == {
      "root-usage"              = "{$.userIdentity.type=\"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !=\"AwsServiceEvent\"}"
      "break-glass-sign-in"     = "{ ($.eventSource = \"signin.amazonaws.com\") && ($.eventName = \"ConsoleLogin\") && ($.userIdentity.arn = \"arn:aws:iam::*:user/break-glass/*\") }"
      "break-glass-assume-role" = "{ ($.eventSource = \"sts.amazonaws.com\") && ($.eventName = \"AssumeRole\") && ($.requestParameters.roleArn = \"arn:aws:iam::*:role/break-glass/*\") }"
      "break-glass-switch-role" = "{ ($.eventSource = \"signin.amazonaws.com\") && ($.eventName = \"SwitchRole\") && ($.additionalEventData.SwitchTo = \"arn:aws:iam::*:role/break-glass/*\") }"
      "assume-root"             = "{ ($.eventSource = \"sts.amazonaws.com\") && ($.eventName = \"AssumeRoot\") }"
    }
    error_message = "metric filter の5つの事象と、その文字列が決定2 のとおりになっていません。"
  }

  assert {
    condition = alltrue([for k, f in aws_cloudwatch_log_metric_filter.this : [
      f.name,
      f.log_group_name,
      [for m in f.metric_transformation : [m.name, m.namespace, m.value, m.default_value]],
      ] == [
      "t4bp-security-sec-cloudtrail-logs-${k}",
      "t4bp-security-sec-cloudtrail-logs",
      [["t4bp-security-sec-cloudtrail-logs-${k}", "LogMetrics", "1", "0"]],
    ]])
    error_message = "metric filter が、この Log Group に置かれて、事象ごとの名前の metric に1を数える形になっていません。"
  }
}

run "alarms" {
  command = plan

  assert {
    condition     = length(aws_cloudwatch_metric_alarm.this) == 5
    error_message = "alarm が5つの事象の分だけありません。"
  }

  assert {
    condition     = keys(aws_cloudwatch_metric_alarm.this) == keys(aws_cloudwatch_log_metric_filter.this)
    error_message = "alarm が metric filter と1対1になっていません。"
  }

  assert {
    condition = alltrue([for k, a in aws_cloudwatch_metric_alarm.this : [
      a.alarm_name, a.namespace, a.metric_name, a.statistic, a.period, a.evaluation_periods, a.datapoints_to_alarm,
      a.threshold, a.comparison_operator, a.treat_missing_data, a.actions_enabled,
      ] == [
      "t4bp-security-sec-cloudtrail-logs-${k}", "LogMetrics", "t4bp-security-sec-cloudtrail-logs-${k}", "Sum", 60, 1, 1,
      1, "GreaterThanOrEqualToThreshold", "notBreaching", true,
    ]])
    error_message = "alarm が、その事象の metric の1分の合計が1以上で1回の評価で鳴り、欠落を正常とみなす形になっていません。"
  }

  assert {
    condition = alltrue([for a in aws_cloudwatch_metric_alarm.this : [
      a.alarm_actions, a.ok_actions, a.insufficient_data_actions,
    ] == [for _ in range(3) : toset(["arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"])]])
    error_message = "alarm の3つの action が、入力の Topic だけになっていません。"
  }
}

run "rejects_topic_in_another_account" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:210987654321:t4bp-security-ops-notification"
  }

  expect_failures = [aws_cloudwatch_metric_alarm.this]
}

run "rejects_topic_in_another_region" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:us-east-1:123456789012:t4bp-security-ops-notification-us-east-1"
  }

  expect_failures = [aws_cloudwatch_metric_alarm.this]
}

run "rejects_key_in_another_account" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:ap-northeast-1:210987654321:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [aws_cloudwatch_log_group.this]
}

run "rejects_key_in_another_region" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [aws_cloudwatch_log_group.this]
}

run "rejects_key_in_another_partition" {
  command = plan

  variables {
    kms_key_arn = "arn:aws-cn:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [aws_cloudwatch_log_group.this]
}

run "rejects_key_alias" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:ap-northeast-1:123456789012:alias/t4bp-security-sec-cloudtrail-logs"
  }

  expect_failures = [aws_cloudwatch_log_group.this]
}

run "rejects_topic_in_another_partition" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws-cn:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
  }

  expect_failures = [aws_cloudwatch_metric_alarm.this]
}

run "rejects_name_out_of_charset" {
  command = plan

  variables {
    name = "t4bp security"
  }

  expect_failures = [var.name]
}

run "accepts_name_of_64" {
  command = plan

  variables {
    name = "t4bp-security-sec-cloudtrail-logs-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }

  assert {
    condition     = aws_cloudwatch_log_group.this.name == "t4bp-security-sec-cloudtrail-logs-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    error_message = "64 文字の名前を受けていません。"
  }
}

run "rejects_name_over_64" {
  command = plan

  variables {
    name = "t4bp-security-sec-cloudtrail-logs-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }

  expect_failures = [var.name]
}
