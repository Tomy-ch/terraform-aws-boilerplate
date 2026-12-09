output "role_arn" {
  description = "Config が引き受ける role の ARN。"
  value       = aws_iam_role.this.arn
}

output "role_name" {
  description = "Config が引き受ける role の名前。usecase が組んだ名前を Unit Test が見る。"
  value       = aws_iam_role.this.name
}

output "name" {
  description = "aggregator の名前。usecase が組んだ名前を Unit Test が見る。"
  value       = aws_config_configuration_aggregator.this.name
}
