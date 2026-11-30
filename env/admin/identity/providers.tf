provider "aws" {
  region = "ap-northeast-1"
}

# 立ち上げの中のメンバーアカウントの provider（organization-baseline/ADR-0203、deployment-identity/ADR-0201 決定22）。
# 引き受けてよい主体は、管理アカウントの IAM の Allow とメンバーの role の信頼条件が限る。
data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_iam_session_context" "current" {
  arn = data.aws_caller_identity.current.arn
}

locals {
  # break-glass の role は、v1.0.0 まで所有者が手元から apply するときの呼び出し元である。立ち上げの読み取りの role の
  # 信頼条件は plan の role だけなので、apply-identity と同じく OrganizationAccountAccessRole を引き受ける。 v1.0.0 で削除: #141
  bootstrap_role = (
    contains([module.deployment_identity.apply_identity_role_arn, module.organization_baseline.break_glass_role_arn], data.aws_iam_session_context.current.issuer_arn)
    ? "role/OrganizationAccountAccessRole"
    : "role${module.organization_baseline.bootstrap_read_role.path}${module.organization_baseline.bootstrap_read_role.name}"
  )
  bootstrap_role_arns = {
    for env, id in module.organization_baseline.bootstrapping_account_ids :
    env => "arn:${data.aws_partition.current.partition}:iam::${id}:${local.bootstrap_role}"
  }
}

provider "aws" {
  alias  = "security"
  region = "ap-northeast-1"

  assume_role {
    role_arn = local.bootstrap_role_arns["security"]
  }
}

provider "aws" {
  alias  = "log_archive"
  region = "ap-northeast-1"

  assume_role {
    role_arn = local.bootstrap_role_arns["log-archive"]
  }
}
