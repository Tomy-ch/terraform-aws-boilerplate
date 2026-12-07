output "security_group_ids" {
  description = "機能ごとの、endpoint の Security Group の ID。使われている機能だけを持つ。"
  value       = { for capability, sg in aws_security_group.this : capability => sg.id }
}

output "subnet_ids" {
  description = "endpoint の ENI を置く subnet の ID。"
  value       = toset(var.subnet_ids)
}

output "alarm_names" {
  description = "endpoint の alarm の名前。"
  value       = [for a in aws_cloudwatch_metric_alarm.packets_dropped : a.alarm_name]
}
