# kics-scan disable=e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10,e39f87f5-0abf-488b-864c-63ee1f588140
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。
# e39f87f5（S3 の通知）: SQS の queue を持つファイルに aws_s3_bucket_notification が無いことを落とす。この queue は EventBridge の dead-letter queue で、S3 のイベントの送り先ではない。撤回: KICS がこの query を通知の送り先を持つ Bucket に限ったとき。

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  arn_prefix = "arn:${data.aws_partition.current.partition}"
  arn_suffix = "${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}"

  queue_name = "${var.name}-dlq"

  # resource の arn は作成の plan で決まらないので、名前から組む。Policy Test は決まらない値を拒む。
  rule_arn  = "${local.arn_prefix}:events:${local.arn_suffix}:rule/${var.name}"
  queue_arn = "${local.arn_prefix}:sqs:${local.arn_suffix}:${local.queue_name}"
}

# GuardDuty の finding のすべて。severity で絞らない（security-tooling/ADR-0103 決定1）。
resource "aws_cloudwatch_event_rule" "this" {
  name          = var.name
  description   = "GuardDuty の finding を ops-notification の Topic へ送る。"
  state         = "ENABLED"
  event_pattern = jsonencode({ source = ["aws.guardduty"], "detail-type" = ["GuardDuty Finding"] })
}

# 配送できなかった event を残す（同 決定3・4）。消費者を持たないので、redrive の設定を置かない。
resource "aws_sqs_queue" "dlq" {
  name                              = local.queue_name
  fifo_queue                        = false
  message_retention_seconds         = 1209600
  visibility_timeout_seconds        = 30
  kms_master_key_id                 = var.kms_key_alias_name
  kms_data_key_reuse_period_seconds = 300

  lifecycle {
    precondition {
      condition     = startswith(var.kms_key_arn, "${local.arn_prefix}:kms:${local.arn_suffix}:key/")
      error_message = "kms_key_arn が、queue と同じ partition・リージョン・アカウントの鍵ではありません。"
    }
  }
}

resource "aws_sqs_queue_policy" "dlq" {
  queue_url = aws_sqs_queue.dlq.url
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EventBridgeDeadLetter"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = local.queue_arn
        Condition = { ArnEquals = { "aws:SourceArn" = local.rule_arn } }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "sqs:*"
        Resource  = local.queue_arn
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
}

# event を加工せずに送る。送り手は EventBridge の service principal で、role を使わない（同 決定2）。
resource "aws_cloudwatch_event_target" "this" {
  rule      = aws_cloudwatch_event_rule.this.name
  target_id = "ops-notification"
  arn       = var.notify_topic_arn

  dead_letter_config {
    arn = local.queue_arn
  }

  retry_policy {
    maximum_event_age_in_seconds = 86400
    maximum_retry_attempts       = 185
  }

  # dead_letter_config の ARN は名前から組むので、queue と queue policy への暗黙の依存が無い。
  depends_on = [aws_sqs_queue_policy.dlq]

  lifecycle {
    precondition {
      condition     = startswith(var.notify_topic_arn, "${local.arn_prefix}:sns:${local.arn_suffix}:")
      error_message = "notify_topic_arn が、rule と同じ partition・リージョン・アカウントの Topic ではありません。"
    }
  }
}

locals {
  # dead-letter queue の2つの metric の名前の綴りは、公式の頁の間で Dlq と DLQ が食い違う。監視の頁の表の綴りで置く
  # （security-tooling/ADR-0103 の「保証しないこと」）。
  count_alarms = {
    "failed"     = { metric = "FailedInvocations", what = "Topic への配送に失敗しました" }
    "dlq-sent"   = { metric = "InvocationsSentToDlq", what = "配送できなかった event を dead-letter queue へ送りました" }
    "dlq-failed" = { metric = "InvocationsFailedToBeSentToDlq", what = "配送できなかった event を dead-letter queue へ送れませんでした" }
  }
}

resource "aws_cloudwatch_metric_alarm" "count" {
  for_each = local.count_alarms

  alarm_name          = "${var.name}-${each.key}"
  alarm_description   = "GuardDuty の finding の通知の rule が、${each.value.what}。"
  namespace           = "AWS/Events"
  metric_name         = each.value.metric
  dimensions          = { RuleName = aws_cloudwatch_event_rule.this.name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  datapoints_to_alarm = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  actions_enabled     = true

  alarm_actions             = [var.notify_topic_arn]
  ok_actions                = [var.notify_topic_arn]
  insufficient_data_actions = [var.notify_topic_arn]
}

# 試行のうち成功した割合。再試行で後から成功した失敗も拾う（security-tooling/ADR-0103 決定5）。
resource "aws_cloudwatch_metric_alarm" "success_rate" {
  alarm_name          = "${var.name}-success-rate"
  alarm_description   = "GuardDuty の finding の通知の rule で、Topic への配送の試行に成功しなかったものが在ります。"
  evaluation_periods  = 1
  datapoints_to_alarm = 1
  threshold           = 100
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "notBreaching"
  actions_enabled     = true

  metric_query {
    id          = "rate"
    expression  = "100 * succeeded / attempts"
    label       = "成功した試行の割合"
    return_data = true
  }

  metric_query {
    id          = "succeeded"
    return_data = false

    metric {
      namespace   = "AWS/Events"
      metric_name = "SuccessfulInvocationAttempts"
      dimensions  = { RuleName = aws_cloudwatch_event_rule.this.name }
      stat        = "Sum"
      period      = 300
    }
  }

  metric_query {
    id          = "attempts"
    return_data = false

    metric {
      namespace   = "AWS/Events"
      metric_name = "InvocationAttempts"
      dimensions  = { RuleName = aws_cloudwatch_event_rule.this.name }
      stat        = "Sum"
      period      = 300
    }
  }

  alarm_actions             = [var.notify_topic_arn]
  ok_actions                = [var.notify_topic_arn]
  insufficient_data_actions = [var.notify_topic_arn]
}
