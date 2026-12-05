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

# Log Group と、break-glass・root・sts:AssumeRoot の使用の metric filter と alarm（security-tooling/ADR-0102）。
module "log_group" {
  source = "./internal/trail-log-group"

  name             = local.name
  retention_days   = var.log_retention_days
  kms_key_arn      = module.log_key.key_arn
  notify_topic_arn = var.notify_topic_arn
}
