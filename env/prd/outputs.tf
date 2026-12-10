output "ops_notification_permissions_boundary_arn" {
  description = "ops-notification が作る role に付ける permissions boundary の ARN。deployment-identity の permissions_boundary_arns と同じ名前の規則で組む。"
  value       = local.ops_notification_boundary_arn
}

output "config_delivery" {
  description = "account-baseline の Config の配信先として渡す Bucket の名前と鍵の ARN。"
  value       = local.config_delivery
}

output "image_registry_repositories" {
  description = "論理名ごとの repository の ARN と URL。発火側の push の宛先と、Compute のユースケースの image の入力に使う。"
  value       = module.image_registry.repositories
}

output "image_registry_publisher_role_arns" {
  description = "論理名ごとの、発火側が assume する push の role の ARN。"
  value       = module.image_registry.publisher_role_arns
}

output "image_registry_permissions_boundary_arn" {
  description = "image-registry が作る role に付ける permissions boundary の ARN。deployment-identity の permissions_boundary_arns と同じ名前の規則で組む。"
  value       = local.image_registry_boundary_arn
}

output "image_registry_manager_role_arn" {
  description = "image-registry の鍵が ECR 経由の grant を許す apply の role の ARN。deployment-identity の apply_role_arn と同じ名前の規則で組む。"
  value       = local.registry_manager_role_arn
}

output "github_oidc_provider_arn" {
  description = "push の role の信頼条件の Principal にする OIDC provider の ARN。deployment-identity の github_oidc_provider_arn と同じ名前の規則で組む。"
  value       = local.github_oidc_provider_arn
}
