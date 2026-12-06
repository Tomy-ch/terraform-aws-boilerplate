# 名前から組み、plan で決まる。deployment-identity が権限の Resource に使うので、この module の resource を参照しない
# （参照すると、作成の権限の付与を待つ resource との間で循環する）。
output "bucket_name" {
  description = "report の出力の Bucket の名前。"
  value       = local.bucket_name
}

output "bucket_arn" {
  description = "report の出力の Bucket の ARN。"
  value       = local.bucket_arn
}

output "role_arn" {
  description = "report を始める role の ARN。"
  value       = local.role_arn
}

output "key_alias_name" {
  description = "report の出力を暗号化する鍵の alias の名前（`alias/<project>-ec2-report`）。"
  value       = "alias/${local.name}"
}

output "retention_days" {
  description = "lifecycle が現行版と旧版を失効させる日数。"
  value       = one(aws_s3_bucket_lifecycle_configuration.this.rule[0].expiration).days
}

output "key_policy" {
  description = "鍵の Key Policy の文書（JSON の文字列）。呼び出し側のテストが、名指した role を確かめるための出力。"
  value       = aws_kms_key_policy.this.policy
}
