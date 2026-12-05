output "ops_notification_permissions_boundary_arn" {
  description = "ops-notification が作る role に付ける permissions boundary の ARN。deployment-identity の permissions_boundary_arns と同じ名前の規則で組む。"
  value       = local.ops_notification_boundary_arn
}

output "security_tooling_permissions_boundary_arn" {
  description = "security-tooling が作る role に付ける permissions boundary の ARN。deployment-identity の permissions_boundary_arns と同じ名前の規則で組む。"
  value       = local.security_tooling_boundary_arn
}

output "config_delivery" {
  description = "account-baseline の Config の配信先として渡す Bucket の名前と鍵の ARN。"
  value       = local.config_delivery
}
