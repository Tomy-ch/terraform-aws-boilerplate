locals {
  # Log Group・鍵の alias・role で同じ名前。接頭辞 <project>-security-sec- は deployment-identity の security-tooling の組が
  # role の書き込みと boundary の配送を限る範囲（deployment-identity/ADR-0201 決定14・15）。
  name = "${var.project}-security-sec-cloudtrail-logs"
}

module "cloudtrail_logs" {
  source = "./internal/cloudtrail-logs"

  name                     = local.name
  permissions_boundary_arn = var.permissions_boundary_arn
}

# role の鍵の権限は、この Key Policy が持つ（module.cloudtrail_logs の inline policy は kms の Action を持たない）。
module "log_key" {
  source = "../../modules/kms"

  name = local.name
  users = {
    roles    = [{ arn = module.cloudtrail_logs.role_arn, via = "logs", access = "read-write", log_groups = [local.name] }]
    services = { logs = [local.name] }
  }
}

module "log_group" {
  source = "../../modules/log-group"

  name                = local.name
  retention_days      = var.log_retention_days
  kms_key_arn         = module.log_key.key_arn
  deletion_protection = true
}

# #51505 で tainted になった組織の trail を、消さずに state から外す（README の失敗の表）。取り込み直す変更が消す。
removed {
  from = module.organization_trail

  lifecycle {
    destroy = false
  }
}
