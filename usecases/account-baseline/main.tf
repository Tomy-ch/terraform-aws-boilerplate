locals {
  name_prefix = "${var.project}-${var.env}"
  # account alias は AWS の全体で一意なので、アカウントの ID を含める（account-baseline/ADR-0104）。
  account_alias = var.env == "sandbox" ? "${var.project}-sandbox-${data.aws_caller_identity.current.account_id}" : null
}

data "aws_caller_identity" "current" {}

# partition ごとの、既定で有効なリージョン（repository-wide/ADR-0209）。
module "default_regions" {
  source = "../../modules/default-regions"

  home_region = data.aws_region.current.region
}

data "aws_region" "current" {}

data "aws_partition" "current" {
  lifecycle {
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

# 管理アカウントは Inspector の範囲の外なので置かない（account-baseline/ADR-0105 決定2）。
module "registry_scanning" {
  source = "./internal/registry-scanning"
  count  = var.env == "admin" ? 0 : 1

  regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]
}

# sandbox の例外は公式推奨からの逸脱（account-baseline/ADR-0102 決定6）。count は var.env だけで書く（scripts/setup の
# audit の確認が var.env だけから評価する）。sandbox の外の null は、子の入力の validation が plan で落とす。
module "config_recorder" {
  source = "./internal/config-recorder"
  count  = var.env == "sandbox" ? 0 : 1

  name_prefix    = local.name_prefix
  regions        = module.default_regions.used_by_partition[data.aws_partition.current.partition]
  delivery       = var.config_delivery
  retention_days = var.config_history_retention_days
}
