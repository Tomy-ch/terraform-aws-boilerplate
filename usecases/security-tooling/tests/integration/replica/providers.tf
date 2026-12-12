# region は env の root と同じくリテラルで書く（egress が root の provider の region をリテラルで読む）。
provider "aws" {
  region = "ap-northeast-1"

  # tag のキーや値を変えるときは、照合と、検証の role の作成の条件（usecases/deployment-identity/docs/adr/0201-enumerated-permissions.md
  # 決定23 の security-tooling の項）を同時に見直す。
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
