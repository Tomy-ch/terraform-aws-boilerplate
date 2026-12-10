# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。

# 削除時に Provider は BASIC・規則なしを PUT する（account-baseline/ADR-0105）。削除と置換は PLAN-STATE-* の保護対象。
resource "aws_ecr_registry_scanning_configuration" "this" {
  for_each = var.regions

  region    = each.key
  scan_type = "ENHANCED"

  rule {
    scan_frequency = "CONTINUOUS_SCAN"

    repository_filter {
      filter      = "*"
      filter_type = "WILDCARD"
    }
  }
}
