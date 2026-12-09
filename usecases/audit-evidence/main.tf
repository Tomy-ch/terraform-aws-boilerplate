data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  name            = "${var.project}-${var.env}-audit"
  access_log_name = "${local.name}-access-log"
  # Config の配信は受けの Bucket が受け、複製で保管庫へ運ぶ（audit-evidence/ADR-0106）。
  landing_name            = "${local.name}-cfg"
  landing_access_log_name = "${local.landing_name}-access-log"
  config_accounts         = sort(var.writers.config_source_accounts)
  landing                 = length(local.config_accounts) > 0
  # 受けの Bucket の ARN は名前から組む（Bucket の属性は作成の plan で決まらない）。
  landing_arn = "arn:${data.aws_partition.current.partition}:s3:::${local.landing_name}-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.region}-an"
  trail       = var.writers.cloudtrail_organization_trail

  # 保持の使い分けの根拠は audit-evidence/ADR-0101。
  retention = var.env == "sandbox" ? { mode = "GOVERNANCE", days = 1 } : { mode = "COMPLIANCE", days = var.retention_days }
}

module "archive_key" {
  source = "../../modules/kms"

  name = local.name
  users = {
    roles = flatten([for arn in local.landing ? [module.config_landing[0].replication_role_arn] : [] : [
      { arn = arn, via = "s3-replication", access = "read", object_prefixes = ["${local.landing_arn}/AWSLogs/"] },
      { arn = arn, via = "s3-replication", access = "read-write", object_prefixes = [for a in local.config_accounts : "${module.archive.bucket_arn}/AWSLogs/${a}/Config/"] },
    ]])
    services = {
      cloudtrail = ["arn:${data.aws_partition.current.partition}:cloudtrail:${local.trail.region}:${local.trail.owner_account_id}:trail/${local.trail.trail_name}"]
      config     = sort(var.writers.config_source_accounts)
      guardduty  = var.writers.guardduty == null ? [] : [for r, id in var.writers.guardduty.detectors : "arn:${data.aws_partition.current.partition}:guardduty:${r}:${var.writers.guardduty.account_id}:detector/${id}"]
    }
  }
  # Config の配信元のアカウントと trail を作るアカウントが、alias の ARN から鍵の ARN を引く。鍵のアカウント自身は root への委任が
  # 持つ（audit-evidence/ADR-0201 決定5）。
  describe_key_accounts = setsubtract(setunion(var.writers.config_source_accounts, [local.trail.creator_account_id]), [data.aws_caller_identity.current.account_id])
}

# CloudWatch Logs は Log Group ごとに別の鍵を勧める（CloudWatch Logs User Guide「Encrypt log data using AWS KMS」）。
module "access_log_key" {
  source = "../../modules/kms"

  name  = local.access_log_name
  users = { services = { logs = [local.access_log_name] } }
}

module "access_log" {
  source = "../../modules/vended-log-group"

  name                = local.access_log_name
  retention_days      = var.access_log_retention_days
  kms_key_arn         = module.access_log_key.key_arn
  deletion_protection = var.env != "sandbox"
  delivery_sources    = concat([local.access_log_name], local.landing ? [local.landing_access_log_name] : [])
}

module "archive" {
  source = "./internal/archive-bucket"

  name                       = local.name
  kms_key_arn                = module.archive_key.key_arn
  retention                  = local.retention
  force_destroy              = var.env == "sandbox"
  writers                    = var.writers
  access_log_source_name     = local.access_log_name
  access_log_destination_arn = module.access_log.delivery_destination_arn
  notify_topic_arn           = var.notify_topic_arn
}

module "config_landing" {
  source = "./internal/config-landing"
  count  = local.landing ? 1 : 0

  name                       = local.landing_name
  kms_key_arn                = module.archive_key.key_arn
  vault_bucket_name          = module.archive.bucket_name
  config_source_accounts     = var.writers.config_source_accounts
  force_destroy              = var.env == "sandbox"
  permissions_boundary_arn   = var.permissions_boundary_arn
  access_log_source_name     = local.landing_access_log_name
  access_log_destination_arn = module.access_log.delivery_destination_arn
  notify_topic_arn           = var.notify_topic_arn
}
