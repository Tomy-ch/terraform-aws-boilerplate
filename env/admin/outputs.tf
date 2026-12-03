output "ops_notification_permissions_boundary_arn" {
  description = "ops-notification が作る role に付ける permissions boundary の ARN。deployment-identity の permissions_boundary_arns と同じ名前の規則で組む。"
  value       = local.ops_notification_boundary_arn
}

output "config_delivery" {
  description = "account-baseline の Config の配信先として渡す Bucket の名前と、鍵の alias の ARN と鍵の ARN。"
  value       = merge(local.config_delivery, { key_alias_arn = local.config_delivery_key_alias_arn })
}
