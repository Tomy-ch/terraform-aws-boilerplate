module "state_backend" {
  source = "../../../usecases/state-backend"

  project                                 = "tabp"
  env                                     = "admin"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = module.deployment_identity.plan_role_arn
    apply           = module.deployment_identity.apply_role_arn
    apply_identity  = module.deployment_identity.apply_identity_role_arn
    unlock_identity = module.deployment_identity.unlock_identity_role_arn
    unlock          = module.deployment_identity.unlock_role_arn
  }
  bootstrap_executor_user_name = local.bootstrap_executor_user_name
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
  output_key_arn          = module.state_backend.output_key_arn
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

  ec2_report = {
    bucket_arn     = module.organization_baseline.ec2_report.bucket_arn
    role_arn       = module.organization_baseline.ec2_report.role_arn
    key_alias_name = module.organization_baseline.ec2_report.key_alias_name
  }
}

module "organization_baseline" {
  source = "../../../usecases/organization-baseline"

  project                      = "tabp"
  bootstrap_read_principal_arn = module.deployment_identity.plan_role_arn
  # 立ち上げを終えたアカウントを外す PR で、OrganizationAccountAccessRole が使えなくなる（docs/setup/organization-baseline.md）。
  bootstrapping = []

  state_bucket_arn        = module.state_backend.bucket_arn
  plan_output_bucket_arn  = module.state_backend.plan_output_bucket_arn
  apply_output_bucket_arn = module.state_backend.apply_output_bucket_arn
  state_key_arn           = module.state_backend.state_key_arn
  output_key_arn          = module.state_backend.output_key_arn

  identity_center                 = local.identity_center_enabled ? local.identity_center : null
  identity_center_manage_role_arn = module.deployment_identity.identity_center_manage_role_arn
  ec2_report_manage_role_arn      = module.deployment_identity.ec2_report_manage_role_arn
  ec2_report_plan_role_arn        = module.deployment_identity.plan_role_arn
  bootstrap_executor_user_name    = local.bootstrap_executor_user_name
}

locals {
  # 新しいアカウントの bootstrap の段4 の実行者（一時 IAM user の名前）。段3 で入れ、段5 の最初の変更で null に戻す（docs/setup/bootstrap.md）。
  bootstrap_executor_user_name = null

  # IAM Identity Center を有効にする前（bootstrap の段2-5）は false にする。段2 の最初の plan の前に false にし、
  # organization-baseline 手順書の 3.3 の手順7 で true に戻す（docs/setup/bootstrap.md）。
  identity_center_enabled = true

  # user と group は人が付けた label で、ID は管理アカウントの parameter が持つ（docs/setup/organization-baseline.md 3.3）。
  identity_center = {
    management_assignments = [
      for p in ["read_only", "terraform_plan", "billing", "support", "organization_admin"] : { permission_set = p, user = "owner" }
    ]
    member_assignments = concat(
      [
        for pair in setproduct(["security", "log-archive", "dev", "stg", "prd", "sandbox"], ["read_only", "terraform_plan", "billing", "support"]) :
        { account = pair[0], permission_set = pair[1], group = "operators" }
      ],
      # 証跡の読み手は、plan と apply の出力の読み手（operators）と分ける（organization-baseline/ADR-0204 決定12）。
      [{ account = "security", permission_set = "audit_reader", group = "auditors" }],
    )
  }
}
