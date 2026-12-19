# module の project と env は repo-settings がリテラルとして読むので、ここに同じ値を書いて import の ID に使う。
locals {
  project = "tabp"
  env     = "dev"
  # ops-migrate の role の段（deployment-identity/ADR-0201 決定24）。true（段2）は log-archive の記録の鍵を alias から引き、
  # role に鍵の文を置く。CI の入口の登録簿の、ops の role の assume の拒否を確かめ始める時点と一致させる（scripts/lib/cientry）。
  ops_ledger_key_lookup = true
  # image-registry の repository の論理名。workload root（env/dev/main.tf）の同じ local と同じ字面にする。conftest/hcl/root の検査が
  # 一致を見る（deployment-identity/ADR-0201 決定13）。
  image_registry_repositories = ["app"]
}

module "state_backend" {
  source = "../../../usecases/state-backend"

  provision_service = true

  project                                 = "tabp"
  env                                     = "dev"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = module.deployment_identity.plan_role_arn
    apply           = module.deployment_identity.apply_role_arn
    apply_identity  = module.deployment_identity.apply_identity_role_arn
    unlock_identity = module.deployment_identity.unlock_identity_role_arn
    unlock          = module.deployment_identity.unlock_role_arn
  }
  # v1.0.0 で削除: #141
  break_glass_role_arn = local.break_glass_arn
  service = {
    role_arns = {
      plan    = module.deployment_identity.service_role_arns["plan"]
      backend = module.deployment_identity.service_role_arns["backend"]
      unlock  = module.deployment_identity.service_role_arns["unlock"]
    }
    state_keys           = local.service_state_keys
    break_glass_role_arn = local.break_glass_arn
    provisioning_grant   = module.deployment_identity.service_provisioning_grant
  }
}

module "deployment_identity" {
  source = "../../../usecases/deployment-identity"

  provision_service = true

  project = "tabp"
  env     = "dev"
  github = {
    owner               = "Tomy-ch"
    owner_id            = "182787471"
    repository          = "terraform-aws-admin-boilerplate"
    repository_id       = "1370808564"
    previous_repository = "terraform-aws-boilerplate"
  }
  state_bucket_arn          = module.state_backend.bucket_arn
  state_key_arn             = module.state_backend.state_key_arn
  output_key_arn            = module.state_backend.output_key_arn
  plan_output_bucket_arn    = module.state_backend.plan_output_bucket_arn
  apply_output_bucket_arn   = module.state_backend.apply_output_bucket_arn
  break_glass_arns          = [local.break_glass_arn]
  management_account_id     = data.aws_organizations_organization.this.master_account_id
  log_archive_account_id    = jsondecode(data.aws_ssm_parameter.account_ids.insecure_value)["log-archive"]
  ops_ledger_key_lookup     = local.ops_ledger_key_lookup
  ops_ledger_key_account_id = jsondecode(data.aws_ssm_parameter.account_ids.insecure_value)["log-archive"]
  service = {
    github = {
      owner         = "Tomy-ch"
      owner_id      = "182787471"
      repository    = "terraform-aws-service-boilerplate"
      repository_id = "1494671082"
    }
    bucket_names     = module.state_backend.service_bucket_names
    key_alias_names  = module.state_backend.service_key_alias_names
    contract_version = "2"
    state_keys       = local.service_state_keys
    registry_project = "tasbp"
  }
  service_state_key_arn = module.state_backend.service_state_key_arn

  image_registry_repositories = local.image_registry_repositories
}

# repository-wide/ADR-0605 決定1。
data "aws_organizations_organization" "this" {
  return_organization_only = true
}

# log-archive の ID は、管理アカウントが RAM で組織へ共有するアカウントの ID の一覧から、完全な ARN で読む（repository-wide/ADR-0605
# 決定2・5）。account-baseline の Config の配信先の鍵の ARN を、workload root が alias の ARN から引くためである。
data "aws_ssm_parameter" "account_ids" {
  name = "arn:${data.aws_partition.current.partition}:ssm:${data.aws_region.current.region}:${data.aws_organizations_organization.this.master_account_id}:parameter/${local.project}/organization-baseline/account-ids"
}

# organization-baseline の member_break_glass_role（name と path）と同じ形。メンバーの root は organization-baseline を呼べない。
locals {
  service_state_keys = ["service/terraform.tfstate"]
  break_glass_arn    = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/break-glass/${local.project}-break-glass"
}
