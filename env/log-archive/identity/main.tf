# module の project と env は repo-settings がリテラルとして読むので、ここに同じ値を書いて import の ID に使う。
locals {
  project = "tabp"
  env     = "log-archive"
}

module "state_backend" {
  source = "../../../usecases/state-backend"

  project                                 = "tabp"
  env                                     = "log-archive"
  state_noncurrent_version_retention_days = 90
  # 読み手は organization-baseline の terraform_plan の permission set（state-backend/ADR-0201 決定10）。
  output_reader_permission_set_name = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = module.deployment_identity.plan_role_arn
    apply           = module.deployment_identity.apply_role_arn
    apply_identity  = module.deployment_identity.apply_identity_role_arn
    unlock_identity = module.deployment_identity.unlock_identity_role_arn
    unlock          = module.deployment_identity.unlock_role_arn
  }
  # v1.0.0 で削除: #141
  break_glass_role_arn = local.break_glass_arn
}

module "deployment_identity" {
  source = "../../../usecases/deployment-identity"

  project = "tabp"
  env     = "log-archive"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = module.state_backend.bucket_arn
  state_key_arn           = module.state_backend.state_key_arn
  output_key_arn          = module.state_backend.output_key_arn
  plan_output_bucket_arn  = module.state_backend.plan_output_bucket_arn
  apply_output_bucket_arn = module.state_backend.apply_output_bucket_arn
  break_glass_arns        = [local.break_glass_arn]
  management_account_id   = data.aws_organizations_organization.this.master_account_id
}

# repository-wide/ADR-0605 決定1。
data "aws_organizations_organization" "this" {
  return_organization_only = true
}

# organization-baseline の member_break_glass_role（name と path）と同じ形。メンバーの root は organization-baseline を呼べない。
locals {
  break_glass_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/break-glass/${local.project}-break-glass"
}
