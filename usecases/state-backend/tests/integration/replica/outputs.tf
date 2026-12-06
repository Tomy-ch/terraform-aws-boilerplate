output "region" {
  description = "複製を置いた region。"
  value       = data.aws_region.current.region
}

output "state_bucket_name" {
  description = "複製の state Bucket の名前。backend-write の backend の bucket に渡す。"
  value       = module.state_backend.bucket_name
}

output "plan_output_bucket_name" {
  description = "複製の plan の出力の Bucket の名前。"
  value       = module.state_backend.plan_output_bucket_name
}

output "apply_output_bucket_name" {
  description = "複製の apply の出力の Bucket の名前。"
  value       = split(":", module.state_backend.apply_output_bucket_arn)[5]
}

output "state_key_arn" {
  description = "複製の state の鍵の ARN。backend-write の backend の kms_key_id に渡す。"
  value       = module.state_backend.state_key_arn
}

output "state_key_id" {
  description = "複製の state の鍵の ID。destroy の後の残存の照合（replica-test residue -key-id）に渡す。"
  value       = split("/", module.state_backend.state_key_arn)[1]
}

output "state_key_alias_name" {
  description = "複製の state の鍵の alias の名前（`alias/<project>-sandbox-tfstate`）。"
  value       = module.state_backend.state_key_alias_name
}

output "output_key_arn" {
  description = "複製の出力の鍵の ARN。"
  value       = module.state_backend.output_key_arn
}

output "output_key_id" {
  description = "複製の出力の鍵の ID。destroy の後の残存の照合に渡す。"
  value       = split("/", module.state_backend.output_key_arn)[1]
}

output "output_key_alias_name" {
  description = "複製の出力の鍵の alias の名前（`alias/<project>-sandbox-tfoutput`）。"
  value       = module.state_backend.output_key_alias_name
}

output "empty_role_names" {
  description = "複製の空の role の名前。キーは ci_role_arns の属性名（plan・apply_identity・unlock_identity・unlock）。"
  value       = { for k, r in aws_iam_role.empty : k => r.name }
}
