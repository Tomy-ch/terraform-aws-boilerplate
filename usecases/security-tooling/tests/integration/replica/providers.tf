# この fixture は backend を持たない。state は検証の driver の一時ディレクトリの local に置く。
# region は env の root と同じくリテラルで書く（egress が root の provider の region をリテラルで読む）。
provider "aws" {
  region = "ap-northeast-1"

  # 照合は、この2つの tag で複製を数える。検証の role の作成の権限も、この2つの tag の値と key の集合で限る
  # （deployment-identity/ADR-0201 決定23）。
  default_tags {
    tags = {
      "tabp:run"     = var.project
      "tabp:usecase" = "security-tooling"
    }
  }
}

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}
