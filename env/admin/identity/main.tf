module "state_backend" {
  source = "../../../usecases/state-backend"

  project                                 = "tabp"
  env                                     = "admin"
  state_noncurrent_version_retention_days = 90
  ci_role_arns = {
    plan            = module.deployment_identity.plan_role_arn
    apply           = module.deployment_identity.apply_role_arn
    apply_identity  = module.deployment_identity.apply_identity_role_arn
    unlock_identity = module.deployment_identity.unlock_identity_role_arn
    unlock          = module.deployment_identity.unlock_role_arn
  }
}

module "deployment_identity" {
  source = "../../../usecases/deployment-identity"

  project = "tabp"
  env     = "admin"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = module.state_backend.bucket_arn
  state_key_arn           = module.state_backend.state_key_arn
  plan_output_bucket_arn  = module.state_backend.plan_output_bucket_arn
  apply_output_bucket_arn = module.state_backend.apply_output_bucket_arn
  break_glass_arns        = module.organization_baseline.break_glass_arns

  bootstrap_read_role          = module.organization_baseline.bootstrap_read_role
  bootstrap_member_account_ids = module.organization_baseline.bootstrapping_account_ids
}

module "organization_baseline" {
  source = "../../../usecases/organization-baseline"

  project                      = "tabp"
  bootstrap_read_principal_arn = module.deployment_identity.plan_role_arn
  # 立ち上げを終えたアカウントを外す PR で、OrganizationAccountAccessRole が使えなくなる（docs/setup/organization-baseline.md）。
  bootstrapping = []
}

# 立ち上げを閉じたメンバーアカウントの構成物は、そのアカウントの identity root（env/<env>/identity）が取り込んで持つ
# （repository-wide/ADR-0604 決定6、docs/setup/member-bootstrap.md の 3.4）。管理から外すだけで、実体は消さない。
removed {
  from = module.state_backend_security

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.deployment_identity_security

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.state_backend_log_archive

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.deployment_identity_log_archive

  lifecycle {
    destroy = false
  }
}
