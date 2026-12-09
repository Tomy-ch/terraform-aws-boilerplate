output "region" {
  description = "複製の配信先を置いた region（home。グローバルな resource を記録する recorder の region）。"
  value       = local.region
}

output "regions" {
  description = "recorder・delivery channel・retention configuration を置いた region の、辞書順の空白区切り。"
  value       = join(" ", sort(local.regions))
}

output "recorder_name" {
  description = "複製の recorder と delivery channel の名前。"
  value       = local.name
}

output "bucket_name" {
  description = "複製の配信先の Bucket の名前。"
  value       = aws_s3_bucket.this.id
}

output "kms_key_arn" {
  description = "複製の配信先の鍵の ARN。"
  value       = aws_kms_key.this.arn
}

output "kms_key_id" {
  description = "複製の配信先の鍵の ID。destroy の後の残存の照合に渡す。"
  value       = aws_kms_key.this.key_id
}

output "kms_alias_name" {
  description = "複製の配信先の鍵の alias の名前。"
  value       = aws_kms_alias.this.name
}
