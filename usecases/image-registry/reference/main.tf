provider "aws" {
  region = "ap-northeast-1"
}

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

# env の workload root と同じく、3つの ARN を送り側の名前の規則とアカウント・partition から組む（ADR-0102 決定16）。
locals {
  account_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}"
}

module "image_registry" {
  source = "../"

  project                   = "tabp"
  env                       = "dev"
  github_oidc_provider_arn  = "${local.account_arn}:oidc-provider/token.actions.githubusercontent.com"
  registry_manager_role_arn = "${local.account_arn}:role/tabp-dev-ci-apply"
  permissions_boundary_arn  = "${local.account_arn}:policy/tabp-dev-ci-boundary-image-registry"
  repositories = {
    api = {
      retained_images = 30
      publisher = {
        owner         = "example"
        owner_id      = "1000001"
        repository    = "go-boilerplate"
        repository_id = "2000001"
        environment   = "dev-publish"
      }
    }
  }
}
