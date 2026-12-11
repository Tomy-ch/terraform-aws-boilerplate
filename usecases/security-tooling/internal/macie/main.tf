# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。

# 委任管理者の組織の設定。組織に新しく加わるアカウントで Macie を自動で有効にする（security-tooling/ADR-0403 決定2）。
resource "aws_macie2_organization_configuration" "this" {
  for_each = var.regions

  region      = each.key
  auto_enable = true
}

# 委任管理者の指定が有効にした、security のアカウント自身の Macie の session（security-tooling/ADR-0403 決定3）。呼ぶ root が
# import で取り込む。引数を書かないので、Provider は UpdateMacieSession を呼ばない。
resource "aws_macie2_account" "this" {
  for_each = var.regions

  region = each.key
}
