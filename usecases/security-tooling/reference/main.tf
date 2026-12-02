provider "aws" {
  region = "ap-northeast-1"
}

module "security_tooling" {
  source = "../"

  project                  = "tabp"
  permissions_boundary_arn = "arn:aws:iam::123456789012:policy/tabp-security-ci-boundary-security-tooling"
  log_retention_days       = 365
}
