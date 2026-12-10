# workload root は identity root の state を読めないので、permissions boundary の ARN を名前の規則から組む
# （ADR-0102 決定16 のただし書き、deployment-identity/ADR-0201 決定15）。
data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  env                           = "sandbox"
  ops_notification_boundary_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/tabp-${local.env}-ci-boundary-ops-notification"
  image_registry_boundary_arn   = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/tabp-${local.env}-ci-boundary-image-registry"
  # 主体としてだけ使う2つの識別子も、送り側の名前の規則から組む。違う値は実 plan の plan.image_registry が落とす（ADR-0102 決定16）。
  registry_manager_role_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/tabp-${local.env}-ci-apply"
  github_oidc_provider_arn  = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"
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

module "finops" {
  source = "../../usecases/finops"

  project                = "tabp"
  env                    = local.env
  notification_topic_arn = module.ops_notification.topic_arn
  monthly_budget_usd     = 65
  anomaly_threshold_usd  = 65
}

# 代替の連絡先は個人の情報なので、人が置く parameter にだけ持つ（docs/setup/account-baseline.md）。
data "aws_ssm_parameter" "security_contact" {
  name = "/tabp/account-baseline/security-contact"
}

# sandbox は Config を置かない（account-baseline/ADR-0102）。account alias は sandbox だけに置く（account-baseline/ADR-0104）。
module "account_baseline" {
  source = "../../usecases/account-baseline"

  project                       = "tabp"
  env                           = "sandbox"
  config_delivery               = null
  config_history_retention_days = null
  security_contact              = jsondecode(data.aws_ssm_parameter.security_contact.value)
}

module "image_registry" {
  source = "../../usecases/image-registry"

  project                   = "tabp"
  env                       = local.env
  github_oidc_provider_arn  = local.github_oidc_provider_arn
  registry_manager_role_arn = local.registry_manager_role_arn
  permissions_boundary_arn  = local.image_registry_boundary_arn
  repositories = {
    app = {
      retained_images = 30
      publisher = {
        owner         = "Tomy-ch"
        owner_id      = "182787471"
        repository    = "go-boilerplate"
        repository_id = "1012007660"
        environment   = "${local.env}-publish"
      }
    }
  }
}
