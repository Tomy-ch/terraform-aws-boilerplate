output "arns" {
  description = "管理アカウントの break-glass の IAM user 2つ・group・role の ARN。path と名前から組むので、plan の時点で決まる。"
  value       = local.arns
}

# v1.0.0 まで、所有者が管理アカウントの2つの root を手元から apply するための、state Bucket と鍵の policy の例外が使う。
# computed の arn を読まず名前から組み、role を作る plan でも Key Policy の文書が決まるようにする。role を読むのは作成を
# 待つ依存のためで、KMS は存在しない principal を名指す Key Policy を拒む。 v1.0.0 で削除: #141
output "role_arn" {
  description = "管理アカウントの break-glass の role の ARN。"
  value       = aws_iam_role.this.name == var.role_name ? local.arns[3] : null
}
