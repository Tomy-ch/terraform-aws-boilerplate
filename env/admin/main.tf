# workload root は identity root の state を読めないので、permissions boundary の ARN を名前の規則から組む
# （ADR-0102 決定16 のただし書き、deployment-identity/ADR-0201 決定15）。
data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  env                           = "admin"
  ops_notification_boundary_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/tabp-${local.env}-ci-boundary-ops-notification"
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

# 予算は組織全体の費用に対するもの。
module "finops" {
  source = "../../usecases/finops"

  project                = "tabp"
  env                    = local.env
  notification_topic_arn = module.ops_notification.topic_arn
  monthly_budget_usd     = 100
  anomaly_threshold_usd  = 100
}

data "aws_region" "current" {}

# log-archive のアカウントの ID は、管理アカウントの ID の一覧の parameter から読む（repository-wide/ADR-0605）。
data "aws_ssm_parameter" "account_ids" {
  name = "/tabp/organization-baseline/account-ids"
}

# 代替の連絡先は個人の情報なので、人が置く parameter にだけ持つ（docs/setup/account-baseline.md）。
data "aws_ssm_parameter" "security_contact" {
  name = "/tabp/account-baseline/security-contact"
}

locals {
  log_archive_account_id = jsondecode(data.aws_ssm_parameter.account_ids.insecure_value)["log-archive"]
  # Config の受けの Bucket と鍵の alias の名前は、audit-evidence の README の固定の名前の規則で組む。Config は保管庫へ
  # 直接は配信できず、受けの Bucket が複製で保管庫へ運ぶ（audit-evidence/ADR-0106）。
  audit_evidence_name           = "tabp-log-archive-audit"
  config_delivery_bucket_name   = "${local.audit_evidence_name}-cfg-${local.log_archive_account_id}-${data.aws_region.current.region}-an"
  config_delivery_key_alias_arn = "arn:${data.aws_partition.current.partition}:kms:${data.aws_region.current.region}:${local.log_archive_account_id}:alias/${local.audit_evidence_name}"
  # account-baseline へ渡す値と出力を同じ local から作り、テストが出力で渡す値を固定する。
  config_delivery = {
    bucket_name = local.config_delivery_bucket_name
    kms_key_arn = data.aws_kms_key.config_delivery.arn
  }
}

# Config の s3_kms_key_arn は鍵の ARN を求める。別のアカウントの alias は DescribeKey で alias の ARN から引く
# （audit-evidence/ADR-0201 決定5）。
data "aws_kms_key" "config_delivery" {
  key_id = local.config_delivery_key_alias_arn
}

module "account_baseline" {
  source = "../../usecases/account-baseline"

  project                       = "tabp"
  env                           = local.env
  config_delivery               = local.config_delivery
  config_history_retention_days = 2557
  security_contact              = jsondecode(data.aws_ssm_parameter.security_contact.value)
}
