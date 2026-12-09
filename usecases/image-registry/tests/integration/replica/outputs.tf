output "region" {
  description = "複製を置いた region。"
  value       = data.aws_region.current.region
}

output "api_repository_name" {
  description = "複製の repository（論理名 api）の名前。"
  value       = split(":repository/", module.image_registry.repositories["api"].arn)[1]
}

output "worker_repository_name" {
  description = "複製の repository（論理名 worker）の名前。"
  value       = split(":repository/", module.image_registry.repositories["worker"].arn)[1]
}

output "api_publisher_role_name" {
  description = "複製の push の role（論理名 api）の名前。"
  value       = split(":role/", module.image_registry.publisher_role_arns["api"])[1]
}

output "worker_publisher_role_name" {
  description = "複製の push の role（論理名 worker）の名前。"
  value       = split(":role/", module.image_registry.publisher_role_arns["worker"])[1]
}

output "kms_key_arn" {
  description = "複製の repository を暗号化する鍵の ARN。"
  value       = data.aws_kms_alias.ecr.target_key_arn
}

output "kms_key_id" {
  description = "複製の repository を暗号化する鍵の ID。"
  value       = data.aws_kms_alias.ecr.target_key_id
}

output "kms_alias_name" {
  description = "複製の鍵の alias の名前。"
  value       = data.aws_kms_alias.ecr.name
}
