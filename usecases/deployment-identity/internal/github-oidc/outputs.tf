output "role_arns" {
  description = "役割（plan / apply / apply_identity / unlock_identity / unlock）ごとの role の ARN。"
  # computed の arn を読まず名前から組む。role の置換でも plan で決まり、Key Policy の文書が unknown にならない。
  # r を読むのは role の作成を待つ依存のためで、KMS は存在しない principal を名指す Key Policy を拒む。
  value = { for k, r in local.all_roles : k => local.role_arns[k] if r.name == local.roles[k].name }
}

output "roles" {
  description = "役割ごとの role の名前と、信頼条件が受け入れる GitHub の environment 名。"
  value       = { for k, r in local.env_roles : k => { name = local.all_roles[k].name, environment = r.environment } }
}

output "role_policies" {
  description = "役割ごとの inline policy の文書（JSON）。"
  value       = { for k, p in local.all_policies : k => p.policy }
}

output "governance_read_policy" {
  description = "管理アカウントの plan と apply-identity の role が共有する、統制の読み取りの customer managed policy の文書（JSON）。管理アカウントの外では null。"
  value       = one(aws_iam_policy.governance_read[*].policy)
}

output "oidc_provider_arn" {
  description = "GitHub Actions の OIDC provider の ARN。"
  # computed の arn を読まず、issuer の URL から組む。env が名前の規則から組む値と plan で照らせる（ADR-0102 決定16）。
  value = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/${trimprefix(aws_iam_openid_connect_provider.github.url, "https://")}"
}

output "permissions_boundary_arns" {
  description = "IAM の role を作る workload root の usecase ごとの permissions boundary の ARN（usecase の名前を key にした map）。"
  # 名前から組み、policy の作成を待つ。
  value = { for k, p in aws_iam_policy.boundary : k => local.boundary_policy_arns[k] if p.name == local.boundary_policy_names[k] }
}

output "governance_read_2_policy" {
  description = "管理アカウントの plan の role に付ける、IAM Identity Center の読み取りの customer managed policy の文書（JSON）。apply-identity の role は同じ文を governance-3 で持つ。Identity Center のインスタンスを受けないときは null。"
  value       = one(aws_iam_policy.governance_read_2[*].policy)
}

output "workload_read_2_policy" {
  description = "plan と apply の role に付ける、env の root がユースケースへ渡す値の読み取りの customer managed policy の文書（JSON）。"
  value       = aws_iam_policy.workload_read_2.policy
}

output "workload_3_policy" {
  description = "apply の role に付ける、S3 の Bucket・CloudWatch Logs・metric alarm の管理の customer managed policy の文書（JSON）。"
  value       = aws_iam_policy.workload_3.policy
}

output "identity_center_manage_role_arn" {
  description = "IAM Identity Center の permission set・付与・割当を書き込む role（apply-identity）の ARN。その書き込みと読み取りの policy を role に付けた後に決まる。Identity Center のインスタンスを受けないときは null。"
  value       = local.identity_center ? local.role_arns["apply_identity"] : null

  # 受け手の permission set の作成を付与の後に置く（organization-baseline/ADR-0204 決定11）。
  depends_on = [aws_iam_role_policy_attachment.governance_3]
}

output "ec2_report_manage_role_arn" {
  description = "EC2 の account status report の Bucket と role を作る role（apply-identity）の ARN。その作成と読み取りの policy を role に付けた後に決まる。ec2_report を受けないときは null。"
  value       = local.ec2_report ? local.role_arns["apply_identity"] : null

  # 受け手の Bucket と role の作成を付与の後に置く（organization-baseline/ADR-0102 決定5）。
  depends_on = [aws_iam_role_policy_attachment.governance_4, aws_iam_role_policy_attachment.governance_read]
}

output "workload_policies" {
  description = "env によらず apply と plan の role に付ける workload の customer managed policy と、ops-notification の boundary の文書（JSON。policy の名前の `<name_prefix>-ci-` の後を key にした map）。"
  value = {
    "apply-workload"            = aws_iam_policy.workload.policy
    "apply-workload-read"       = aws_iam_policy.workload_read.policy
    "apply-workload-2"          = aws_iam_policy.workload_2.policy
    "apply-workload-read-2"     = aws_iam_policy.workload_read_2.policy
    "apply-workload-3"          = aws_iam_policy.workload_3.policy
    "boundary-ops-notification" = aws_iam_policy.boundary["ops-notification"].policy
  }
}
