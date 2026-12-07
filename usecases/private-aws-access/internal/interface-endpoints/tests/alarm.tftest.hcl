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
  mock_data "aws_vpc_endpoint_service" {
    defaults = { vpc_endpoint_policy_supported = true }
  }
}

variables {
  name             = "tabp-dev"
  vpc_id           = "vpc-0123456789abcdef0"
  subnet_ids       = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"]
  notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
  ingress_from = {
    app = {
      security_group_id = "sg-0123456789abcdef0"
      uses              = ["image_pull", "log_write", "secret_read"]
    }
    batch = {
      security_group_id = "sg-0123456789abcdef1"
      uses              = ["image_pull", "log_write"]
    }
  }
}

run "watches_dropped_packets_of_every_endpoint" {
  command = apply

  assert {
    condition     = keys(aws_cloudwatch_metric_alarm.packets_dropped) == keys(aws_vpc_endpoint.this) && length(aws_cloudwatch_metric_alarm.packets_dropped) == 4
    error_message = "alarm が endpoint ごとに1つではありません。"
  }
  assert {
    condition     = { for s, a in aws_cloudwatch_metric_alarm.packets_dropped : s => a.alarm_name } == { "ecr.api" = "tabp-dev-vpce-ecr-api-packets-dropped", "ecr.dkr" = "tabp-dev-vpce-ecr-dkr-packets-dropped", "logs" = "tabp-dev-vpce-logs-packets-dropped", "secretsmanager" = "tabp-dev-vpce-secretsmanager-packets-dropped" }
    error_message = "alarm の名前が <name>-vpce-<service>-packets-dropped ではありません。"
  }
  assert {
    condition = alltrue([
      for s, a in aws_cloudwatch_metric_alarm.packets_dropped :
      a.dimensions == tomap({ "Endpoint Type" = "Interface", "Service Name" = "com.amazonaws.ap-northeast-1.${s}", "VPC Endpoint Id" = aws_vpc_endpoint.this[s].id, "VPC Id" = "vpc-0123456789abcdef0" })
    ])
    error_message = "alarm の次元が、その endpoint を指す4つの組ではありません。"
  }
}

run "alarms_on_sustained_drops_and_stays_quiet_without_traffic" {
  command = plan

  assert {
    condition = alltrue([
      for a in aws_cloudwatch_metric_alarm.packets_dropped :
      a.namespace == "AWS/PrivateLinkEndpoints" && a.metric_name == "PacketsDropped" && a.statistic == "Sum" && a.period == 300 && a.evaluation_periods == 3 && a.datapoints_to_alarm == 3 && a.threshold == 0 && a.comparison_operator == "GreaterThanThreshold"
    ])
    error_message = "alarm が、PacketsDropped の5分の合計が3回続けて 0 を超えたときに鳴る形ではありません。"
  }
  assert {
    condition     = alltrue([for a in aws_cloudwatch_metric_alarm.packets_dropped : a.treat_missing_data == "notBreaching"])
    error_message = "通信の無い間（metric が出ない間）を、閾値の超過として扱っています。"
  }
}

run "notifies_the_topic_on_every_state_change" {
  command = plan

  assert {
    condition = alltrue([
      for a in aws_cloudwatch_metric_alarm.packets_dropped :
      a.actions_enabled == true && a.alarm_actions == toset([var.notify_topic_arn]) && a.ok_actions == toset([var.notify_topic_arn]) && a.insufficient_data_actions == toset([var.notify_topic_arn])
    ])
    error_message = "alarm の3つの action が、通知先の Topic だけではないか、action が無効です。"
  }
}

run "rejects_a_topic_of_another_account" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:210987654321:tabp-dev-ops-notification"
  }

  expect_failures = [aws_cloudwatch_metric_alarm.packets_dropped]
}

run "rejects_a_topic_of_another_region" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:us-east-1:123456789012:tabp-dev-ops-notification"
  }

  expect_failures = [aws_cloudwatch_metric_alarm.packets_dropped]
}

run "rejects_a_topic_of_another_partition" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws-cn:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
  }

  expect_failures = [aws_cloudwatch_metric_alarm.packets_dropped]
}
