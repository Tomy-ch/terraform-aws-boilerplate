# 委任管理者が組織を対象に置く、IAM Access Analyzer の外部アクセスの analyzer（security-tooling/ADR-0303 決定1）。
resource "aws_accessanalyzer_analyzer" "this" {
  for_each = var.regions

  region        = each.key
  analyzer_name = var.name
  type          = "ORGANIZATION"
}
