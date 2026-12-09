# Config の組織の aggregator と、Config が引き受ける role（security-tooling/ADR-0302）。名前は SCP `deny-detection-stop` の
# role を守る文が名指す（security-tooling/ADR-0201 決定1）。
module "config_aggregator" {
  source = "./internal/config-aggregator"

  name                     = "${var.project}-organization"
  role_name                = "${var.project}-security-sec-config-org"
  permissions_boundary_arn = var.permissions_boundary_arn
}
