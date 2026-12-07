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
