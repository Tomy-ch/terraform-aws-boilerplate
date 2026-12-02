output "role_arn" {
  description = "CloudTrail が引き受ける role の ARN。"
  value       = aws_iam_role.this.arn
}

output "log_group_arn" {
  description = "inline policy の Resource に組んだ Log Group の ARN（:* を除く）。usecase が作った Log Group の arn との一致を Unit Test が見る。"
  value       = local.log_group_arn
}
