output "break_glass_arns" {
  description = "管理アカウントの break-glass の IAM user・group・role の ARN。`deployment-identity` が apply の role にこれらの変更を拒ませる。"
  value       = module.break_glass.arns
}

output "account_ids" {
  description = "メンバーアカウントの env から ID への map。"
  value       = module.organization.account_ids
}

output "account_ids_parameter_arn" {
  description = "メンバーアカウントの env から ID への map（JSON）を持ち、RAM で組織へ共有する parameter の ARN。メンバーの root がこの ARN で読む（repository-wide/ADR-0605）。"
  value       = module.account_ids.parameter_arn
}

output "bootstrapping_account_ids" {
  description = "`bootstrapping` に入れたメンバーアカウントの env から ID への map。管理アカウントの identity root が、立ち上げの provider の引き受け先に使う。"
  value       = module.organization.bootstrapping_account_ids
}

output "bootstrap_read_role" {
  description = "メンバーアカウントへ配る、立ち上げの plan の読み取りの role の名前と path。`deployment-identity` が、その role を配る StackSet の権限と、plan の role の引き受けの Resource に使う。"
  value = {
    name = local.bootstrap_read_role_name
    path = local.bootstrap_read_path
  }
}

output "member_break_glass_role" {
  description = "メンバーアカウントへ配る break-glass の role の名前と path。管理アカウントの identity root が、立ち上げの中のメンバーの `deployment-identity` に渡す break-glass の ARN を組むのに使う。"
  value = {
    name = local.break_glass_role_name
    path = local.break_glass_path
  }
}

# v1.0.0 まで、所有者が管理アカウントの identity root と workload root を手元から apply するための、state Bucket と鍵の
# policy の例外（state-backend の break_glass_role_arn）が使う。 v1.0.0 で削除: #141
output "break_glass_role_arn" {
  description = "管理アカウントの break-glass の role の ARN。名前から組むので plan の時点で決まり、それを名指す policy は role の作成を待つ。"
  value       = module.break_glass.role_arn
}

output "identity_center_instance_arn" {
  description = "IAM Identity Center のインスタンスの ARN。`identity_center` が null なら null。`deployment-identity` が Identity Center の権限の Resource を組む。"
  value       = var.identity_center == null ? null : module.access[0].instance_arn
}

output "ec2_report" {
  description = "EC2 の account status report の出力の Bucket の名前と ARN、report を始める role の ARN、鍵の alias の名前。名前から組むので plan で決まる。`deployment-identity` が管理アカウントの apply-identity の権限と apply の role の Deny に使い、人が report の profile の `role_arn` に写す。"
  value = {
    bucket_name    = module.ec2_report.bucket_name
    bucket_arn     = module.ec2_report.bucket_arn
    role_arn       = module.ec2_report.role_arn
    key_alias_name = module.ec2_report.key_alias_name
  }
}
