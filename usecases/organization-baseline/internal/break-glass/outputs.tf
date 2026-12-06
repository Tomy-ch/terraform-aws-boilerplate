output "arns" {
  description = "管理アカウントの break-glass の IAM user 2つ・group・role の ARN。path と名前から組むので、plan の時点で決まる。"
  value       = local.arns
}

# EC2 の account status report の鍵の Key Policy（organization-baseline/ADR-0102 決定5）と、v1.0.0 までの state Bucket と鍵の
# policy の例外（organization-baseline の出力 break_glass_role_arn）が使う。computed の arn を読まず名前から組み、role を作る
# plan でも Key Policy の文書が決まるようにする。role を読むのは作成を待つ依存のためで、KMS は存在しない principal を名指す
# Key Policy を拒む。
output "role_arn" {
  description = "管理アカウントの break-glass の role の ARN。"
  value       = aws_iam_role.this.name == var.role_name ? local.arns[3] : null
}
