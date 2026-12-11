# workload root は identity root の state を読めないので、permissions boundary の ARN を名前の規則から組む
# （ADR-0102 決定16 のただし書き、deployment-identity/ADR-0201 決定15）。
data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  env                           = "log-archive"
  ops_notification_boundary_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/tabp-${local.env}-ci-boundary-ops-notification"
  audit_evidence_boundary_arn   = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/tabp-${local.env}-ci-boundary-audit-evidence"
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
  account_ids = merge(jsondecode(data.aws_ssm_parameter.account_ids.insecure_value), { admin = data.aws_organizations_organization.this.master_account_id })
  # Config の配信先にこの保管庫を使うアカウントの env。account-baseline を配線したメンバーの env を足す。
  config_source_envs = ["admin", "security", "log-archive", "dev", "stg", "prd"]

  audit_evidence_writers = {
    # 組織の trail の名前は audit-evidence の README の依存が持つ。
    cloudtrail_organization_trail = {
      trail_name       = "tabp-organization"
      owner_account_id = data.aws_organizations_organization.this.master_account_id
      # 組織の trail は、CloudTrail の委任管理者の security のアカウントが作る（security-tooling/ADR-0001 決定2）。
      creator_account_id = local.account_ids["security"]
      organization_id    = data.aws_organizations_organization.this.id
      region             = data.aws_region.current.region
    }
    config_source_accounts = [for e in local.config_source_envs : local.account_ids[e]]
    # GuardDuty の委任管理者（security）の detector。ID はほかの値から組めず、detector を作り直すと変わる
    # （usecases/audit-evidence の README の依存）。保管庫の鍵を作った apply の後で足す（audit-evidence/ADR-0102 の影響）。
    guardduty = {
      account_id = local.account_ids["security"]
      detectors = {
        "ap-northeast-1" = "76d10d5cf15afcdec2638ed96b47dec7"
        "us-east-1"      = "2ad10d5cec78e42c477f23c8bceafa17"
      }
    }
  }
}

module "audit_evidence" {
  source = "../../usecases/audit-evidence"

  project                   = "tabp"
  env                       = local.env
  retention_days            = 365
  writers                   = local.audit_evidence_writers
  access_log_retention_days = 365
  notify_topic_arn          = module.ops_notification.topic_arn
  permissions_boundary_arn  = local.audit_evidence_boundary_arn
  # 証跡を読む調査用の role は、security のアカウントの security-tooling が作る（security-tooling/ADR-0501）。
  audit_reader_account_id = local.account_ids["security"]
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
  # このアカウント自身の Config は、同じ root の audit-evidence の出力を配信先にする。出力は Bucket Policy と Key Policy の後に
  # 決まるので、config_source_envs を広げる更新が delivery channel の作成より先に走る。
  config_delivery = {
    bucket_name = module.audit_evidence.config_bucket_name
    kms_key_arn = module.audit_evidence.kms_key_arn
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
