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
  # session の発行元で、引き受ける role と session の名前の末尾を1つの判定から決める。末尾は CloudTrail で、メンバーでの
  # 操作がどの主体の立ち上げかを見分ける。
  bootstrap_session_kind = (
    data.aws_iam_session_context.current.issuer_arn == module.deployment_identity.apply_identity_role_arn ? "apply" :
    # 管理アカウントの break-glass の role は、所有者が手元から apply する session（docs/setup/organization-baseline.md 3.14）。 v1.0.0 で削除: #141
    data.aws_iam_session_context.current.issuer_arn == module.organization_baseline.break_glass_role_arn ? "local" :
    "plan"
  )
  bootstrap_role = (
    local.bootstrap_session_kind == "plan"
    ? "role${module.organization_baseline.bootstrap_read_role.path}${module.organization_baseline.bootstrap_read_role.name}"
    : "role/OrganizationAccountAccessRole"
  )
  bootstrap_role_arns = {
    for env, id in module.organization_baseline.bootstrapping_account_ids :
    env => "arn:${data.aws_partition.current.partition}:iam::${id}:${local.bootstrap_role}"
  }
  bootstrap_session_names = {
    for env in keys(module.organization_baseline.bootstrapping_account_ids) :
    env => "tabp-${env}-bootstrap-${local.bootstrap_session_kind}"
  }
}

# 管理から外す（removed の forget）にも、state に記録した元の provider の設定が要る。forget はメンバーの API を
# 呼ばないので、メンバーの role を引き受けない。
# tflint-ignore: terraform_unused_declarations # forget に要り、resource が使わない。member-bootstrap.md 3.4 の3 の後片付けで消す
provider "aws" {
  alias  = "dev"
  region = "ap-northeast-1"
}

# tflint-ignore: terraform_unused_declarations # forget に要り、resource が使わない。member-bootstrap.md 3.4 の3 の後片付けで消す
provider "aws" {
  alias  = "stg"
  region = "ap-northeast-1"
}

# tflint-ignore: terraform_unused_declarations # forget に要り、resource が使わない。member-bootstrap.md 3.4 の3 の後片付けで消す
provider "aws" {
  alias  = "prd"
  region = "ap-northeast-1"
}

provider "aws" {
  alias  = "sandbox"
  region = "ap-northeast-1"

  assume_role {
    role_arn     = local.bootstrap_role_arns["sandbox"]
    session_name = local.bootstrap_session_names["sandbox"]
  }
}
