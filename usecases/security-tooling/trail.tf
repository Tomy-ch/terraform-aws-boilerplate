# 組織の trail（security-tooling/ADR-0101）。#51505 で state から外すときに、このファイルと internal/organization-trail が外れる
# （README の失敗の表）。
module "organization_trail" {
  source = "./internal/organization-trail"

  name          = "${var.project}-organization"
  archive       = var.archive
  log_group_arn = module.log_group.log_group_arn
  role_arn      = module.cloudtrail_logs.role_arn

  # CreateTrail は role が Log Group へ書けることを確かめるので、role の権限と鍵の Key Policy の後に作る。
  depends_on = [module.cloudtrail_logs, module.log_key]
}

output "trail_arn" {
  description = "組織の trail の ARN。所有者の管理アカウントの ID を持つ。"
  value       = module.organization_trail.trail_arn
}
