output "region" {
  description = "複製の配信先を置いた region（home。グローバルな resource を記録する recorder の region）。"
  value       = local.region
}

# recorder と delivery channel は、どの region でも同じ名前を持つ。期待残存の宣言は、region ごとに1つの output を名指す。
output "recorder_name" {
  description = "home の region の、複製の recorder の名前。"
  value       = local.name
}

output "recorder_name_us_east_1" {
  description = "us-east-1 の、複製の recorder の名前。"
  value       = local.name
}

output "delivery_channel_name" {
  description = "home の region の、複製の delivery channel の名前。"
  value       = local.name
}

output "delivery_channel_name_us_east_1" {
  description = "us-east-1 の、複製の delivery channel の名前。"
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
