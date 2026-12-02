locals {
  # Log Group・鍵の alias・role で同じ名前。接頭辞 <project>-security-sec- は deployment-identity の security-tooling の組が
  # role の書き込みと boundary の配送を限る範囲（deployment-identity/ADR-0201 決定13・15）。
  name = "${var.project}-security-sec-cloudtrail-logs"
}

module "cloudtrail_logs" {
  source = "./internal/cloudtrail-logs"

  name                     = local.name
  permissions_boundary_arn = var.permissions_boundary_arn
}

# 鍵の暗号操作は IAM で与えず、Log Group の鍵の Key Policy が role を名指す（ADR-0301 決定12、security-tooling/ADR-0101 決定5）。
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
