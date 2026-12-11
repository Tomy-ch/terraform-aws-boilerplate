# kics-scan disable=e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。
# 委任管理者が組織を対象に置く、IAM Access Analyzer の外部アクセスの analyzer（security-tooling/ADR-0303 決定1）。
resource "aws_accessanalyzer_analyzer" "this" {
  for_each = var.regions

  region        = each.key
  analyzer_name = var.name
  type          = "ORGANIZATION"
}
