output "log_group_arn" {
  description = "組織の trail を受ける CloudWatch Logs の Log Group の ARN（:* を除いた形）。"
  value       = module.log_group.log_group_arn
}
