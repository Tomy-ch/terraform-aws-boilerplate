# 証跡の保管庫を読む調査用の role（security-tooling/ADR-0501）。名前は audit-evidence が名前から組んで Bucket Policy と Key Policy に
# 名指す公開契約である。
locals {
  audit_reader_role_name = "${var.project}-security-sec-audit-reader"
}

module "audit_reader" {
  source = "./internal/audit-reader"
  count  = var.audit_reader_permission_set_name == null ? 0 : 1

  role_name                = local.audit_reader_role_name
  permissions_boundary_arn = var.permissions_boundary_arn
  permission_set_name      = var.audit_reader_permission_set_name
  # IAM Identity Center の region は、provider の region と同じとして扱う（README の unsupported）。
  identity_center_region = data.aws_region.current.region
  archive                = var.archive
}
