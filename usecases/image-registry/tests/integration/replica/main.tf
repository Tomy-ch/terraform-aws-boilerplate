# registry 単位のスキャン設定は account-baseline の責務なので、fixture では作らない（../../../README.md の「所有者」）。
module "image_registry" {
  source = "../../.."

  project = var.project
  env     = "sandbox"

  # push の role は全拒否の boundary の下に置く。実 push はこの fixture の検証に含めない。
  repositories = { for k in ["api", "worker"] : k => {
    retained_images = 2
    publisher = {
      owner         = "Tomy-ch"
      owner_id      = "182787471"
      repository    = "terraform-aws-boilerplate"
      repository_id = "1370808564"
      environment   = "sandbox-integration"
    }
  } }

  # 検証の role は IAM の OIDC provider を読めないので、ARN は partition とアカウントから組む。
  github_oidc_provider_arn  = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"
  registry_manager_role_arn = var.integration_role_arn
  permissions_boundary_arn  = var.permissions_boundary_arn
}

# ユースケースの公開 output は鍵を返さない。
data "aws_kms_alias" "ecr" {
  name = "alias/${var.project}-sandbox-ecr"

  depends_on = [module.image_registry]
}
