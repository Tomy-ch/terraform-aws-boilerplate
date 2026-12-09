# この fixture は backend を持たない。state は検証の driver の一時ディレクトリの local に置く。
# region は env の root と同じくリテラルで書く（egress が root の provider の region をリテラルで読む）。検証の器の env の
# region と食い違えば、driver が記録の region と -region を照らして落とす。
provider "aws" {
  region = "ap-northeast-1"

  # 照合（scripts/replica-test の present・residue）は、この2つの tag で複製を数える。検証の role の鍵の削除の予約も、
  # この2つの tag の値で限る（deployment-identity/ADR-0201 決定23）。
  default_tags {
    tags = {
      "tabp:run"     = var.project
      "tabp:usecase" = "image-registry"
    }
  }
}

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}
