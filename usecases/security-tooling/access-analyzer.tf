# IAM Access Analyzer の組織の外部アクセスの analyzer（security-tooling/ADR-0303）。委任管理者が組織を対象に置く分析なので、
# 使うリージョンに置く（repository-wide/ADR-0209 決定1）。名前は deployment-identity の security の CI の role の Resource が
# 組んで指す。
locals {
  organization_analyzer_name = "${var.project}-organization-external"
}

module "access_analyzer" {
  source = "./internal/access-analyzer"

  name    = local.organization_analyzer_name
  regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]
}
