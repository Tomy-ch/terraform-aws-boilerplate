# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で、この module の resource を親に取らない。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

# endpoint か、その先の service の不調を通知する（private-aws-access/ADR-0202）。
resource "aws_cloudwatch_metric_alarm" "packets_dropped" {
  for_each = local.services

  alarm_name          = "${var.name}-vpce-${replace(each.key, ".", "-")}-packets-dropped"
  alarm_description   = "VPC Endpoint (${each.key}) の PacketsDropped が、5分の合計で3回続けて 0 を超えました。"
  namespace           = "AWS/PrivateLinkEndpoints"
  metric_name         = "PacketsDropped"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 3
  datapoints_to_alarm = 3
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching" # metric は endpoint が通信を受けた1分にだけ出る（AWS PrivateLink Guide「CloudWatch metrics for AWS PrivateLink」）
  actions_enabled     = true

  dimensions = {
    "Endpoint Type"   = "Interface"
    "Service Name"    = aws_vpc_endpoint.this[each.key].service_name
    "VPC Endpoint Id" = aws_vpc_endpoint.this[each.key].id
    "VPC Id"          = var.vpc_id
  }

  alarm_actions             = [var.notify_topic_arn]
  ok_actions                = [var.notify_topic_arn]
  insufficient_data_actions = [var.notify_topic_arn]

  lifecycle {
    precondition {
      condition     = startswith(var.notify_topic_arn, "arn:${data.aws_partition.current.partition}:sns:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:")
      error_message = "notify_topic_arn が、endpoint と同じ partition・region・アカウントの Topic ではありません。"
    }
  }
}
