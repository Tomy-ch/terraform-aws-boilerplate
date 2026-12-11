# workload root は identity root の state を読めないので、permissions boundary の ARN を名前の規則から組む
# （ADR-0102 決定16 のただし書き、deployment-identity/ADR-0201 決定15）。
data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  env                           = "security"
  ops_notification_boundary_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/tabp-${local.env}-ci-boundary-ops-notification"
  security_tooling_boundary_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/tabp-${local.env}-ci-boundary-security-tooling"
}

module "ops_notification" {
  source = "../../usecases/ops-notification"

  project = "tabp"
  env     = local.env
  chat = {
    slack = { team_id = "T0BKS4FL4AV", channel_id = "C0CK6PHQZJR" }
  }
  permissions_boundary_arn = local.ops_notification_boundary_arn
}

data "aws_region" "current" {}

# 組織の ID と管理アカウントの ID は、メンバーアカウントでも組織の読み取りで得る（repository-wide/ADR-0605 決定1）。
data "aws_organizations_organization" "this" {
  return_organization_only = true
}

# ほかのメンバーアカウントの ID は、管理アカウントが RAM で組織へ共有するアカウントの ID の一覧から、完全な ARN で読む
# （repository-wide/ADR-0605 決定2・5）。
data "aws_ssm_parameter" "account_ids" {
  name = "arn:${data.aws_partition.current.partition}:ssm:${data.aws_region.current.region}:${data.aws_organizations_organization.this.master_account_id}:parameter/tabp/organization-baseline/account-ids"
}

locals {
  log_archive_account_id = jsondecode(data.aws_ssm_parameter.account_ids.insecure_value)["log-archive"]
  # audit-evidence の保管の Bucket の名前の規則（audit-evidence の README の公開契約）。
  archive = {
    bucket_name = "tabp-log-archive-audit-${local.log_archive_account_id}-${data.aws_region.current.region}-an"
    kms_key_arn = data.aws_kms_key.archive.arn
  }
  # GuardDuty の finding の書き出しを受ける Bucket の名前の規則（audit-evidence の README の公開契約）。
  finding_export_bucket_name = "tabp-log-archive-audit-gd-${local.log_archive_account_id}-${data.aws_region.current.region}-an"
}

# audit-evidence の鍵の ARN は作るまで決まらないので、固定の alias の ARN から引く（audit-evidence/ADR-0201 決定5）。
data "aws_kms_key" "archive" {
  key_id = "arn:${data.aws_partition.current.partition}:kms:${data.aws_region.current.region}:${local.log_archive_account_id}:alias/tabp-log-archive-audit"
}

locals {
  # GuardDuty の finding の通知の dead-letter queue を読める permission set。env/admin/identity の organization-baseline の
  # permission_sets.terraform_plan の名前と同じにする（organization-baseline/ADR-0204 決定7）。
  dlq_reader_permission_set_name = "tabp-terraform-plan"
  # 証跡の保管庫を読む調査用の role を引き受けてよい permission set。env/admin/identity の organization-baseline の
  # permission_sets.audit_reader の名前と同じにする（organization-baseline/ADR-0204 決定12）。
  audit_reader_permission_set_name = "tabp-audit-reader"
}

module "security_tooling" {
  source = "../../usecases/security-tooling"

  project                    = "tabp"
  archive                    = local.archive
  finding_export_bucket_name = local.finding_export_bucket_name
  permissions_boundary_arn   = local.security_tooling_boundary_arn
  log_retention_days         = 365
  notify_topic_arn           = module.ops_notification.topic_arn

  dlq_reader_permission_set_name   = local.dlq_reader_permission_set_name
  audit_reader_permission_set_name = local.audit_reader_permission_set_name
}

module "finops" {
  source = "../../usecases/finops"

  project                = "tabp"
  env                    = local.env
  notification_topic_arn = module.ops_notification.topic_arn
  monthly_budget_usd     = 30
  anomaly_threshold_usd  = 30
}

# 代替の連絡先は個人の情報なので、人が置く parameter にだけ持つ（docs/setup/account-baseline.md）。
data "aws_ssm_parameter" "security_contact" {
  name = "/tabp/account-baseline/security-contact"
}

locals {
  # Config の受けの Bucket の名前は audit-evidence の README の固定の名前の規則で組む。Config は保管庫へ直接は配信できず、
  # 受けの Bucket が複製で保管庫へ運ぶ（audit-evidence/ADR-0106）。鍵は保管庫と同じ鍵である。
  config_delivery = {
    bucket_name = "tabp-log-archive-audit-cfg-${local.log_archive_account_id}-${data.aws_region.current.region}-an"
    kms_key_arn = data.aws_kms_key.archive.arn
  }
}

module "account_baseline" {
  source = "../../usecases/account-baseline"

  project                       = "tabp"
  env                           = local.env
  config_delivery               = local.config_delivery
  config_history_retention_days = 2557
  security_contact              = jsondecode(data.aws_ssm_parameter.security_contact.value)
}
