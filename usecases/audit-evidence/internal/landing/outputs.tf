output "bucket_name" {
  description = "受けの Bucket の名前。Bucket Policy・複製のルール・folder の後に決まり、書き手の宛先を設定する消費者がそれらの前に書き始めない。"
  value       = aws_s3_bucket_policy.this.bucket

  depends_on = [aws_s3_bucket_replication_configuration.this, aws_s3_object.folder]
}

# Key Policy の Policy Test が作成の plan で文書を読めるよう、ARN を role の名前から組む。名前を参照するので、Key Policy は role の
# 作成の後に書かれる（KMS は作る前の role を名指せない）。
output "replication_role_arn" {
  description = "複製の role の ARN。証跡の鍵の Key Policy が名指す。plan で決まる。"
  value       = "arn:${local.partition}:iam::${local.account}:role/${aws_iam_role.replication.name}"
}

output "batch_replication_role_arn" {
  description = "複製に失敗した版を運ぶ S3 Batch Replication の job に渡す role の ARN。"
  value       = aws_iam_role.batch_replication.arn
}
