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
  # state-backend の break_glass_role_arn（variables.tf）。 v1.0.0 で削除: #141
  break_glass_role_arn = module.organization_baseline.break_glass_role_arn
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

  identity_center_instance_arn = module.organization_baseline.identity_center_instance_arn
  # 割当を置くアカウントだけを渡す。作る変更の plan では新しいアカウントの ID が決まらず、渡すと CI の role の policy が決まらない。
  identity_center_member_account_ids = module.organization_baseline.identity_center_instance_arn == null ? {} : {
    for k, id in module.organization_baseline.account_ids : k => id if contains([for a in local.identity_center.member_assignments : a.account], k)
  }

  log_archive_account_id = lookup(module.organization_baseline.account_ids, "log-archive", null)
}

module "organization_baseline" {
  source = "../../../usecases/organization-baseline"

  project                      = "tabp"
  bootstrap_read_principal_arn = module.deployment_identity.plan_role_arn
  # 立ち上げを終えたアカウントを外す PR で、OrganizationAccountAccessRole が使えなくなる（docs/setup/organization-baseline.md）。
  bootstrapping = ["dev", "stg", "prd", "sandbox"]

  state_bucket_arn        = module.state_backend.bucket_arn
  plan_output_bucket_arn  = module.state_backend.plan_output_bucket_arn
  apply_output_bucket_arn = module.state_backend.apply_output_bucket_arn
  state_key_arn           = module.state_backend.state_key_arn

  identity_center                 = local.identity_center
  identity_center_manage_role_arn = module.deployment_identity.identity_center_manage_role_arn
}

locals {
  # user と group は人が付けた label で、ID は管理アカウントの parameter が持つ（docs/setup/organization-baseline.md 3.3）。
  identity_center = {
    management_assignments = [
      for p in ["read_only", "terraform_plan", "billing", "support", "organization_admin"] : { permission_set = p, user = "owner" }
    ]
    member_assignments = [
      for pair in setproduct(["security", "log-archive", "dev", "stg", "prd", "sandbox"], ["read_only", "terraform_plan", "billing", "support"]) :
      { account = pair[0], permission_set = pair[1], group = "operators" }
    ]
  }
}

module "state_backend_dev" {
  source = "../../../usecases/state-backend"
  providers = {
    aws = aws.dev
  }

  project                                 = "tabp"
  env                                     = "dev"
  state_noncurrent_version_retention_days = 90
  ci_role_arns = {
    plan            = module.deployment_identity_dev.plan_role_arn
    apply           = module.deployment_identity_dev.apply_role_arn
    apply_identity  = module.deployment_identity_dev.apply_identity_role_arn
    unlock_identity = module.deployment_identity_dev.unlock_identity_role_arn
    unlock          = module.deployment_identity_dev.unlock_role_arn
  }
}

module "deployment_identity_dev" {
  source = "../../../usecases/deployment-identity"
  providers = {
    aws = aws.dev
  }

  project = "tabp"
  env     = "dev"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = module.state_backend_dev.bucket_arn
  state_key_arn           = module.state_backend_dev.state_key_arn
  plan_output_bucket_arn  = module.state_backend_dev.plan_output_bucket_arn
  apply_output_bucket_arn = module.state_backend_dev.apply_output_bucket_arn
  break_glass_arns        = [local.member_break_glass_arns["dev"]]
  management_account_id   = data.aws_caller_identity.current.account_id
  log_archive_account_id  = module.organization_baseline.account_ids["log-archive"]
}

module "state_backend_stg" {
  source = "../../../usecases/state-backend"
  providers = {
    aws = aws.stg
  }

  project                                 = "tabp"
  env                                     = "stg"
  state_noncurrent_version_retention_days = 90
  ci_role_arns = {
    plan            = module.deployment_identity_stg.plan_role_arn
    apply           = module.deployment_identity_stg.apply_role_arn
    apply_identity  = module.deployment_identity_stg.apply_identity_role_arn
    unlock_identity = module.deployment_identity_stg.unlock_identity_role_arn
    unlock          = module.deployment_identity_stg.unlock_role_arn
  }
}

module "deployment_identity_stg" {
  source = "../../../usecases/deployment-identity"
  providers = {
    aws = aws.stg
  }

  project = "tabp"
  env     = "stg"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = module.state_backend_stg.bucket_arn
  state_key_arn           = module.state_backend_stg.state_key_arn
  plan_output_bucket_arn  = module.state_backend_stg.plan_output_bucket_arn
  apply_output_bucket_arn = module.state_backend_stg.apply_output_bucket_arn
  break_glass_arns        = [local.member_break_glass_arns["stg"]]
  management_account_id   = data.aws_caller_identity.current.account_id
  log_archive_account_id  = module.organization_baseline.account_ids["log-archive"]
}

module "state_backend_prd" {
  source = "../../../usecases/state-backend"
  providers = {
    aws = aws.prd
  }

  project                                 = "tabp"
  env                                     = "prd"
  state_noncurrent_version_retention_days = 90
  ci_role_arns = {
    plan            = module.deployment_identity_prd.plan_role_arn
    apply           = module.deployment_identity_prd.apply_role_arn
    apply_identity  = module.deployment_identity_prd.apply_identity_role_arn
    unlock_identity = module.deployment_identity_prd.unlock_identity_role_arn
    unlock          = module.deployment_identity_prd.unlock_role_arn
  }
}

module "deployment_identity_prd" {
  source = "../../../usecases/deployment-identity"
  providers = {
    aws = aws.prd
  }

  project = "tabp"
  env     = "prd"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = module.state_backend_prd.bucket_arn
  state_key_arn           = module.state_backend_prd.state_key_arn
  plan_output_bucket_arn  = module.state_backend_prd.plan_output_bucket_arn
  apply_output_bucket_arn = module.state_backend_prd.apply_output_bucket_arn
  break_glass_arns        = [local.member_break_glass_arns["prd"]]
  management_account_id   = data.aws_caller_identity.current.account_id
  log_archive_account_id  = module.organization_baseline.account_ids["log-archive"]
}

module "state_backend_sandbox" {
  source = "../../../usecases/state-backend"
  providers = {
    aws = aws.sandbox
  }

  project                                 = "tabp"
  env                                     = "sandbox"
  state_noncurrent_version_retention_days = 90
  ci_role_arns = {
    plan            = module.deployment_identity_sandbox.plan_role_arn
    apply           = module.deployment_identity_sandbox.apply_role_arn
    apply_identity  = module.deployment_identity_sandbox.apply_identity_role_arn
    unlock_identity = module.deployment_identity_sandbox.unlock_identity_role_arn
    unlock          = module.deployment_identity_sandbox.unlock_role_arn
  }
}

module "deployment_identity_sandbox" {
  source = "../../../usecases/deployment-identity"
  providers = {
    aws = aws.sandbox
  }

  project = "tabp"
  env     = "sandbox"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = module.state_backend_sandbox.bucket_arn
  state_key_arn           = module.state_backend_sandbox.state_key_arn
  plan_output_bucket_arn  = module.state_backend_sandbox.plan_output_bucket_arn
  apply_output_bucket_arn = module.state_backend_sandbox.apply_output_bucket_arn
  break_glass_arns        = [local.member_break_glass_arns["sandbox"]]
  management_account_id   = data.aws_caller_identity.current.account_id
  log_archive_account_id  = module.organization_baseline.account_ids["log-archive"]
}

locals {
  member_break_glass_arns = {
    for env, id in module.organization_baseline.bootstrapping_account_ids :
    env => "arn:${data.aws_partition.current.partition}:iam::${id}:role${module.organization_baseline.member_break_glass_role.path}${module.organization_baseline.member_break_glass_role.name}"
  }
}
