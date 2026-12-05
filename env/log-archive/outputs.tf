output "ops_notification_permissions_boundary_arn" {
  description = "ops-notification が作る role に付ける permissions boundary の ARN。deployment-identity の permissions_boundary_arns と同じ名前の規則で組む。"
  value       = local.ops_notification_boundary_arn
}

output "audit_evidence_permissions_boundary_arn" {
  description = "audit-evidence が作る role に付ける permissions boundary の ARN。deployment-identity の permissions_boundary_arns と同じ名前の規則で組む。"
  value       = local.audit_evidence_boundary_arn
}

output "config_delivery" {
  description = "account-baseline の Config の配信先として渡す Bucket の名前と鍵の ARN。"
  value       = local.config_delivery
}
