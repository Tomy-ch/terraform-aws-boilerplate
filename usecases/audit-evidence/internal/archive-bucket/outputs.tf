output "bucket_name" {
  description = "Bucket の名前。Object Lock の既定の保持の後に置く Bucket Policy の後に決まり、配信を設定する消費者が、そのどちらの前にも書き始めない。"
  value       = aws_s3_bucket_policy.this.bucket
}

output "bucket_arn" {
  description = "Bucket の ARN。名前から組むので plan で決まる。"
  value       = local.bucket_arn

  depends_on = [aws_s3_bucket.this]
}

output "retention" {
  description = "Object Lock の既定の保持（mode と days）。"
  value = {
    mode = one(one(aws_s3_bucket_object_lock_configuration.this.rule).default_retention).mode
    days = one(one(aws_s3_bucket_object_lock_configuration.this.rule).default_retention).days
  }
}

output "force_destroy" {
  description = "destroy のとき保持中の版を含む object を消すか。"
  value       = aws_s3_bucket.this.force_destroy
}

output "bucket_policy" {
  description = "Bucket Policy の文書。usecase が渡した読み手の配線を Unit Test が見る。"
  value       = aws_s3_bucket_policy.this.policy
}
