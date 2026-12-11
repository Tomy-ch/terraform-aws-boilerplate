locals {
  # 実環境テストの複製を作る usecase と、その複製の名前の接頭辞（deployment-identity/ADR-0201 決定23）。
  replica_prefixes = {
    state-backend      = "itsb"
    audit-evidence     = "itae"
    account-baseline   = "itab"
    private-aws-access = "itpa"
    image-registry     = "itir"
    ops-notification   = "iton"
    security-tooling   = "itst"
  }
}

module "github_oidc" {
  source = "./internal/github-oidc"

  name_prefix             = "${var.project}-${var.env}"
  env                     = var.env
  github                  = var.github
  state_bucket_arn        = var.state_bucket_arn
  state_key_arn           = var.state_key_arn
  output_key_arn          = var.output_key_arn
  plan_output_bucket_arn  = var.plan_output_bucket_arn
  apply_output_bucket_arn = var.apply_output_bucket_arn
  break_glass_arns        = var.break_glass_arns

  bootstrap_read_role          = var.bootstrap_read_role
  bootstrap_member_account_ids = var.bootstrap_member_account_ids

  identity_center_instance_arn       = var.identity_center_instance_arn
  identity_center_member_account_ids = var.identity_center_member_account_ids

  ec2_report = var.ec2_report

  log_archive_account_id = var.log_archive_account_id
  management_account_id  = var.management_account_id

  replica_prefixes = local.replica_prefixes
}

module "service_linked_roles" {
  source = "./internal/service-linked-roles"
}
