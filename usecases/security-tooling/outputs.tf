output "log_group_arn" {
  description = "組織の trail を受ける CloudWatch Logs の Log Group の ARN（:* を除いた形）。"
  value       = module.log_group.log_group_arn
}

output "audit_reader_role_arn" {
  description = "証跡の保管庫を読む調査用の role の ARN。audit_reader_permission_set_name が null のときは null。"
  value       = one(module.audit_reader[*].role_arn)
}

output "macie_regions" {
  description = "Macie の組織の設定と、security の Macie の session を置くリージョンの集合。呼ぶ root は、このリージョンごとに session を import で取り込む。"
  value       = module.macie.regions
}
