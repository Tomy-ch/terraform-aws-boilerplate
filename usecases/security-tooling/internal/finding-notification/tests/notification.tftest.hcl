# GuardDuty の finding の通知の rule・target・dead-letter queue・alarm の値（security-tooling/ADR-0103 決定1-5・8）。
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
  name               = "t4bp-security-sec-guardduty"
  notify_topic_arn   = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
  kms_key_alias_name = "alias/t4bp-security-sec-guardduty-dlq"
  kms_key_arn        = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
}

run "rule_exact" {
  command = plan

  assert {
    condition = [
      aws_cloudwatch_event_rule.this.name,
      aws_cloudwatch_event_rule.this.state,
      ] == [
      "t4bp-security-sec-guardduty",
      "ENABLED",
    ]
    error_message = "rule が、入力の名前で、有効になっていません。"
  }

  # event_bus_name を書かない rule は、default の event bus に置かれる。
  assert {
    condition = alltrue([
      aws_cloudwatch_event_rule.this.event_bus_name == null,
      aws_cloudwatch_event_rule.this.schedule_expression == null,
      aws_cloudwatch_event_rule.this.role_arn == null,
    ])
    error_message = "rule が、event bus の指定・時刻の式・role のどれかを持っています。"
  }

  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.this.event_pattern) == { source = ["aws.guardduty"], "detail-type" = ["GuardDuty Finding"] }
    error_message = "event pattern が、GuardDuty の finding のすべて（source と detail-type だけ）になっていません。"
  }
}

run "target_exact" {
  command = plan

  assert {
    condition = [
      aws_cloudwatch_event_target.this.rule,
      aws_cloudwatch_event_target.this.target_id,
      aws_cloudwatch_event_target.this.arn,
      length(aws_cloudwatch_event_target.this.input_transformer),
      ] == [
      "t4bp-security-sec-guardduty",
      "ops-notification",
      "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification",
      0,
    ]
    error_message = "target が、この rule の、入力の Topic 1つで、input transformer を持たない形になっていません。"
  }

  assert {
    condition = alltrue([
      aws_cloudwatch_event_target.this.event_bus_name == null,
      aws_cloudwatch_event_target.this.role_arn == null,
      aws_cloudwatch_event_target.this.input == null,
      aws_cloudwatch_event_target.this.input_path == null,
    ])
    error_message = "target が、event bus の指定・role・input・input_path のどれかを持っています。"
  }

  assert {
    condition     = [for d in aws_cloudwatch_event_target.this.dead_letter_config : d.arn] == ["arn:aws:sqs:ap-northeast-1:123456789012:t4bp-security-sec-guardduty-dlq"]
    error_message = "target の dead-letter queue が、名前から組んだこの queue の ARN になっていません。"
  }

  assert {
    condition     = [for r in aws_cloudwatch_event_target.this.retry_policy : [r.maximum_event_age_in_seconds, r.maximum_retry_attempts]] == [[86400, 185]]
    error_message = "target の再試行が、既定の値（86,400 秒・185 回）の明示になっていません。"
  }
}

run "dlq_exact" {
  command = plan

  assert {
    condition = [
      aws_sqs_queue.dlq.name,
      aws_sqs_queue.dlq.fifo_queue,
      aws_sqs_queue.dlq.message_retention_seconds,
      aws_sqs_queue.dlq.visibility_timeout_seconds,
      aws_sqs_queue.dlq.kms_master_key_id,
      aws_sqs_queue.dlq.kms_data_key_reuse_period_seconds,
      ] == [
      "t4bp-security-sec-guardduty-dlq",
      false,
      1209600,
      30,
      "alias/t4bp-security-sec-guardduty-dlq",
      300,
    ]
    error_message = "dead-letter queue が、標準の queue で、保持 14 日・visibility timeout 30 秒・入力の alias の鍵・データ鍵の再利用 300 秒になっていません。"
  }
}

run "dlq_policy_exact" {
  command = plan

  assert {
    condition = jsondecode(aws_sqs_queue_policy.dlq.policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid       = "EventBridgeDeadLetter"
          Effect    = "Allow"
          Principal = { Service = "events.amazonaws.com" }
          Action    = "sqs:SendMessage"
          Resource  = "arn:aws:sqs:ap-northeast-1:123456789012:t4bp-security-sec-guardduty-dlq"
          Condition = { ArnEquals = { "aws:SourceArn" = "arn:aws:events:ap-northeast-1:123456789012:rule/t4bp-security-sec-guardduty" } }
        },
        {
          Sid       = "DenyInsecureTransport"
          Effect    = "Deny"
          Principal = "*"
          Action    = "sqs:*"
          Resource  = "arn:aws:sqs:ap-northeast-1:123456789012:t4bp-security-sec-guardduty-dlq"
          Condition = { Bool = { "aws:SecureTransport" = "false" } }
        },
      ]
    }
    error_message = "queue policy が、この rule を要求元とする EventBridge の sqs:SendMessage の Allow 1つと、TLS でない要求の Deny 1つだけになっていません。"
  }
}

run "delivery_alarms_exact" {
  command = plan

  assert {
    condition = { for k, a in aws_cloudwatch_metric_alarm.count : k => [
      a.alarm_name,
      a.namespace,
      a.metric_name,
      a.dimensions,
      a.statistic,
      a.period,
      a.evaluation_periods,
      a.datapoints_to_alarm,
      a.threshold,
      a.comparison_operator,
      a.treat_missing_data,
      a.actions_enabled,
      length(a.metric_query),
      ] } == {
      "failed"     = ["t4bp-security-sec-guardduty-failed", "AWS/Events", "FailedInvocations", tomap({ RuleName = "t4bp-security-sec-guardduty" }), "Sum", 300, 1, 1, 1, "GreaterThanOrEqualToThreshold", "notBreaching", true, 0]
      "dlq-sent"   = ["t4bp-security-sec-guardduty-dlq-sent", "AWS/Events", "InvocationsSentToDlq", tomap({ RuleName = "t4bp-security-sec-guardduty" }), "Sum", 300, 1, 1, 1, "GreaterThanOrEqualToThreshold", "notBreaching", true, 0]
      "dlq-failed" = ["t4bp-security-sec-guardduty-dlq-failed", "AWS/Events", "InvocationsFailedToBeSentToDlq", tomap({ RuleName = "t4bp-security-sec-guardduty" }), "Sum", 300, 1, 1, 1, "GreaterThanOrEqualToThreshold", "notBreaching", true, 0]
    }
    error_message = "配送の失敗・dead-letter queue へ送った・送れなかったの3つの alarm が、この rule の AWS/Events の metric の合計を、300 秒・1 回・1 以上・欠測は鳴らさない形で見ていません。"
  }

  assert {
    condition = [
      aws_cloudwatch_metric_alarm.success_rate.alarm_name,
      aws_cloudwatch_metric_alarm.success_rate.evaluation_periods,
      aws_cloudwatch_metric_alarm.success_rate.datapoints_to_alarm,
      aws_cloudwatch_metric_alarm.success_rate.threshold,
      aws_cloudwatch_metric_alarm.success_rate.comparison_operator,
      aws_cloudwatch_metric_alarm.success_rate.treat_missing_data,
      aws_cloudwatch_metric_alarm.success_rate.actions_enabled,
      ] == [
      "t4bp-security-sec-guardduty-success-rate",
      1,
      1,
      100,
      "LessThanThreshold",
      "notBreaching",
      true,
    ]
    error_message = "成功の割合の alarm が、式の値を、1 回・100 未満・欠測は鳴らさない形で見ていません。"
  }

  # 式の alarm は、alarm の側に metric を持たない。
  assert {
    condition = alltrue([
      aws_cloudwatch_metric_alarm.success_rate.namespace == null,
      aws_cloudwatch_metric_alarm.success_rate.metric_name == null,
      aws_cloudwatch_metric_alarm.success_rate.statistic == null,
      aws_cloudwatch_metric_alarm.success_rate.period == null,
    ])
    error_message = "成功の割合の alarm が、式のほかに、alarm の側の metric を持っています。"
  }

  assert {
    condition = { for q in aws_cloudwatch_metric_alarm.success_rate.metric_query : q.id => [
      q.expression == null ? "" : q.expression,
      q.return_data,
      [for m in q.metric : [m.namespace, m.metric_name, m.dimensions, m.stat, m.period]],
      ] } == {
      "rate"      = ["100 * succeeded / attempts", true, []]
      "succeeded" = ["", false, [["AWS/Events", "SuccessfulInvocationAttempts", tomap({ RuleName = "t4bp-security-sec-guardduty" }), "Sum", 300]]]
      "attempts"  = ["", false, [["AWS/Events", "InvocationAttempts", tomap({ RuleName = "t4bp-security-sec-guardduty" }), "Sum", 300]]]
    }
    error_message = "成功の割合の式が、この rule の SuccessfulInvocationAttempts と InvocationAttempts の 300 秒の合計の百分率になっていません。"
  }

  assert {
    condition = alltrue([for a in concat(values(aws_cloudwatch_metric_alarm.count), [aws_cloudwatch_metric_alarm.success_rate]) : [
      a.alarm_actions, a.ok_actions, a.insufficient_data_actions,
      ] == [
      toset(["arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"]),
      toset(["arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"]),
      toset(["arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"]),
    ]])
    error_message = "4つの alarm の3つの action が、入力の Topic 1つだけになっていません。"
  }

  assert {
    condition     = keys(aws_cloudwatch_metric_alarm.count) == ["dlq-failed", "dlq-sent", "failed"]
    error_message = "数える alarm が、failed・dlq-sent・dlq-failed の3つではありません（成功の割合の alarm と合わせて4つ）。"
  }
}

# リージョンを literal にした実装を落とす。
run "follows_provider_region" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "eu-west-1" }
  }

  variables {
    notify_topic_arn = "arn:aws:sns:eu-west-1:123456789012:t4bp-security-ops-notification"
    kms_key_arn      = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  assert {
    condition = [
      [for d in aws_cloudwatch_event_target.this.dead_letter_config : d.arn],
      [for s in jsondecode(aws_sqs_queue_policy.dlq.policy).Statement : s.Resource],
      jsondecode(aws_sqs_queue_policy.dlq.policy).Statement[0].Condition.ArnEquals["aws:SourceArn"],
      ] == [
      ["arn:aws:sqs:eu-west-1:123456789012:t4bp-security-sec-guardduty-dlq"],
      ["arn:aws:sqs:eu-west-1:123456789012:t4bp-security-sec-guardduty-dlq", "arn:aws:sqs:eu-west-1:123456789012:t4bp-security-sec-guardduty-dlq"],
      "arn:aws:events:eu-west-1:123456789012:rule/t4bp-security-sec-guardduty",
    ]
    error_message = "dead-letter queue と rule の ARN が、provider の region に従っていません。"
  }
}

# rule の名前の上限は 64 文字。project の上限（35 文字）で、固定部を足した名前が収まること。
run "names_fit_longest_project" {
  command = plan

  variables {
    name               = "abcdefghijklmnopqrstuvwxyz012345678-security-sec-guardduty"
    kms_key_alias_name = "alias/abcdefghijklmnopqrstuvwxyz012345678-security-sec-guardduty-dlq"
  }

  assert {
    condition     = alltrue([length(aws_cloudwatch_event_rule.this.name) <= 64, length(aws_sqs_queue.dlq.name) <= 80, length(aws_cloudwatch_metric_alarm.success_rate.alarm_name) <= 255])
    error_message = "35 文字の project で、rule（64 文字）・queue（80 文字）・alarm（255 文字）の名前が上限を超えます。"
  }
}

run "topic_in_other_region_fails" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:us-east-1:123456789012:t4bp-security-ops-notification-us-east-1"
  }

  expect_failures = [aws_cloudwatch_event_target.this]
}

run "topic_in_other_account_fails" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:210987654321:t4bp-security-ops-notification"
  }

  expect_failures = [aws_cloudwatch_event_target.this]
}

run "topic_in_other_partition_fails" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws-cn:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
  }

  expect_failures = [aws_cloudwatch_event_target.this]
}

run "key_in_other_region_fails" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [aws_sqs_queue.dlq]
}

run "key_in_other_partition_fails" {
  command = plan

  variables {
    kms_key_arn = "arn:aws-cn:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [aws_sqs_queue.dlq]
}

# queue policy が、この queue に付くこと。queue の URL は作成の後に決まる。
run "queue_policy_on_this_queue" {
  command = apply

  assert {
    condition     = aws_sqs_queue_policy.dlq.queue_url == aws_sqs_queue.dlq.url
    error_message = "queue policy の queue_url が、この dead-letter queue の URL ではありません。"
  }
}

run "key_in_other_account_fails" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:ap-northeast-1:210987654321:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [aws_sqs_queue.dlq]
}

run "aws_managed_alias_is_rejected" {
  command = plan

  variables {
    kms_key_alias_name = "alias/aws/sqs"
  }

  expect_failures = [var.kms_key_alias_name]
}
