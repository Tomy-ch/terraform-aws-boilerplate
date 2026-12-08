output "rule_name" {
  description = "rule の名前。"
  value       = aws_cloudwatch_event_rule.this.name
}

output "topic_arn" {
  description = "rule の target の Topic の ARN。"
  value       = aws_cloudwatch_event_target.this.arn
}

output "queue_name" {
  description = "dead-letter queue の名前。"
  value       = aws_sqs_queue.dlq.name
}

output "queue_arn" {
  description = "dead-letter queue の ARN。名前から組むので plan で決まる。"
  value       = local.queue_arn
}

output "queue_key" {
  description = "dead-letter queue が鍵を指す値（alias の名前）。"
  value       = aws_sqs_queue.dlq.kms_master_key_id
}

output "alarm_names" {
  description = "配送の alarm の名前の集合。"
  value       = toset(concat([for a in aws_cloudwatch_metric_alarm.count : a.alarm_name], [aws_cloudwatch_metric_alarm.success_rate.alarm_name]))
}
