locals {
  name_prefix = "${var.project}-${var.env}"
  # account alias は AWS の全体で一意なので、アカウントの ID を含める（account-baseline/ADR-0104）。
  account_alias = var.env == "sandbox" ? "${var.project}-sandbox-${data.aws_caller_identity.current.account_id}" : null
}

data "aws_caller_identity" "current" {}

# partition ごとの、既定で有効なリージョン（repository-wide/ADR-0209）。
module "default_regions" {
  source = "../../modules/default-regions"
}

data "aws_partition" "current" {
  lifecycle {
    precondition {
      condition     = var.env == "sandbox" || (var.config_delivery != null && var.config_history_retention_days != null)
      error_message = "sandbox の外では config_delivery と config_history_retention_days を null にできません。"
    }
    postcondition {
      condition     = contains(keys(module.default_regions.by_partition), self.partition)
      error_message = "partition ${self.partition} は account-baseline の対象の外です（README の unsupported）。"
    }
  }
}

module "account_controls" {
  source = "./internal/account-controls"

  security_contact = var.security_contact
  account_alias    = local.account_alias
  # 管理アカウントの password policy は organization-baseline の break-glass が持つ。
  manage_password_policy = var.env != "admin"
}

module "regional_controls" {
  source = "./internal/regional-controls"

  name_prefix = local.name_prefix
  regions     = module.default_regions.by_partition[data.aws_partition.current.partition]
}

# sandbox の例外は公式推奨からの逸脱（account-baseline/ADR-0102 決定6）。
module "config_recorder" {
  source = "./internal/config-recorder"
  # null の入力は上の precondition が落とす。ここで数から外すのは、同じ誤りを2つのエラーで報告しないためである。
  count = var.env == "sandbox" || var.config_delivery == null || var.config_history_retention_days == null ? 0 : 1

  name_prefix    = local.name_prefix
  regions        = module.default_regions.by_partition[data.aws_partition.current.partition]
  delivery       = var.config_delivery
  retention_days = var.config_history_retention_days
}
