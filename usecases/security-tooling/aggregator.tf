# Config の組織の aggregator と、Config が引き受ける role（security-tooling/ADR-0302）。名前は SCP `deny-detection-stop` の
# role を守る文が名指す（security-tooling/ADR-0201 決定1）。
locals {
  config_aggregator_name      = "${var.project}-organization"
  config_aggregator_role_name = "${var.project}-security-sec-config-org"
}

module "config_aggregator" {
  source = "./internal/config-aggregator"

  name                     = local.config_aggregator_name
  role_name                = local.config_aggregator_role_name
  permissions_boundary_arn = var.permissions_boundary_arn
}
