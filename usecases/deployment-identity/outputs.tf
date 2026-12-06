output "plan_role_arn" {
  description = "plan の role の ARN。GitHub Actions の plan の job が assume する。"
  value       = module.github_oidc.role_arns["plan"]
}

output "apply_role_arn" {
  description = "apply の role の ARN。workload root を apply する job が assume する。"
  value       = module.github_oidc.role_arns["apply"]
}

output "apply_identity_role_arn" {
  description = "apply-identity の role の ARN。identity root を apply する job が assume する。"
  value       = module.github_oidc.role_arns["apply_identity"]
}

output "unlock_identity_role_arn" {
  description = "unlock-identity の role の ARN。identity root の state に残った lock を外す job が assume する。"
  value       = module.github_oidc.role_arns["unlock_identity"]
}

output "unlock_role_arn" {
  description = "unlock の role の ARN。workload root の state に残った lock を外す job が assume する。"
  value       = module.github_oidc.role_arns["unlock"]
}

output "github_oidc_provider_arn" {
  description = "GitHub Actions の OIDC provider の ARN。このアカウントで、本リポジトリの外の CI を信頼する role（ADR-0602 決定19）が信頼条件の Principal に使う。"
  value       = module.github_oidc.oidc_provider_arn
}

output "permissions_boundary_arns" {
  description = "IAM の role を作る workload root の usecase ごとの permissions boundary の ARN（usecase の名前を key にした map）。その usecase が作るすべての role に付ける（deployment-identity/ADR-0201 決定15）。"
  value       = module.github_oidc.permissions_boundary_arns
}

output "identity_center_read_policy" {
  description = "管理アカウントの plan の role に付ける、IAM Identity Center の読み取りの customer managed policy（`<project>-admin-ci-governance-read-2`）の文書（JSON）。apply-identity の role は同じ文を `<project>-admin-ci-apply-identity-governance-3` で持つ。`identity_center_instance_arn` が null なら null。"
  value       = module.github_oidc.governance_read_2_policy
}

output "identity_center_manage_role_arn" {
  description = "IAM Identity Center の permission set・付与・割当を書き込む role（apply-identity）の ARN。その書き込みと読み取りの policy を role に付けた後に決まる。`identity_center_instance_arn` が null なら null。`organization-baseline` の `identity_center_manage_role_arn` に渡す。"
  value       = module.github_oidc.identity_center_manage_role_arn
}

output "ec2_report_manage_role_arn" {
  description = "EC2 の account status report の Bucket と role を作る role（apply-identity）の ARN。その作成と読み取りの policy を role に付けた後に決まる。`ec2_report` が null なら null。`organization-baseline` の `ec2_report_manage_role_arn` に渡す。"
  value       = module.github_oidc.ec2_report_manage_role_arn
}
