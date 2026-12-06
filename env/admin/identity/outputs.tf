output "plan_output_bucket_name" {
  description = "CI の plan の出力を置く Bucket の名前。CI の plan の job が init の後に読み、出力の保存先にする。"
  value       = module.state_backend.plan_output_bucket_name
}

output "ec2_report_role_arn" {
  description = "EC2 の account status report を始める role の ARN。人が report の profile の role_arn に写す（docs/setup/organization-baseline.md 3.15）。"
  value       = module.organization_baseline.ec2_report.role_arn
}
