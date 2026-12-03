output "trail_arn" {
  description = "組織の trail の ARN。所有者の管理アカウントの ID を持つ。"
  value       = aws_cloudtrail.this.arn
}

output "trail_name" {
  description = "組織の trail の名前。"
  value       = aws_cloudtrail.this.name
}

output "delivery" {
  description = "trail の配信先と配送先の値。usecase の Unit Test が、usecase が渡した値との一致を見る。"
  value = {
    s3_bucket_name             = aws_cloudtrail.this.s3_bucket_name
    kms_key_id                 = aws_cloudtrail.this.kms_key_id
    cloud_watch_logs_group_arn = aws_cloudtrail.this.cloud_watch_logs_group_arn
    cloud_watch_logs_role_arn  = aws_cloudtrail.this.cloud_watch_logs_role_arn
  }
}
