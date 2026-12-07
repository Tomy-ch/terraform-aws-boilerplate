output "security_group_ids" {
  description = "機能ごとの、endpoint の Security Group の ID。使われている機能だけを持つ。"
  value       = { for capability, sg in aws_security_group.this : capability => sg.id }
}

output "subnet_ids" {
  description = "endpoint ごとの、ENI を置く subnet の ID。"
  value       = { for service, endpoint in aws_vpc_endpoint.this : service => endpoint.subnet_ids }
}

output "capabilities" {
  description = "語彙の機能の名前。"
  value       = toset(keys(local.capabilities))
}

output "alarm_names" {
  description = "endpoint の alarm の名前。"
  value       = [for a in aws_cloudwatch_metric_alarm.packets_dropped : a.alarm_name]
}
