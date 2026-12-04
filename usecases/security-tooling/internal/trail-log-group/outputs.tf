output "log_group_name" {
  description = "Log Group の名前。"
  value       = aws_cloudwatch_log_group.this.name
}

output "log_group_arn" {
  description = "Log Group の ARN（API が付ける :* を除いた形）。"
  value       = aws_cloudwatch_log_group.this.arn
}

output "alarm_actions" {
  description = "事象ごとの alarm の3つの action の宛先を合わせた集合。"
  value       = { for k, a in aws_cloudwatch_metric_alarm.this : k => setunion(a.alarm_actions, a.ok_actions, a.insufficient_data_actions) }
}
