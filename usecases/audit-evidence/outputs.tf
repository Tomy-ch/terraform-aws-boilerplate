output "bucket_name" {
  description = "証跡を保管する Bucket の名前。組織の trail の s3_bucket_name に渡す。Config の配信先は config_bucket_name。Object Lock の既定の保持と Bucket Policy の後に決まる。"
  value       = module.archive.bucket_name
}

output "bucket_arn" {
  description = "証跡を保管する Bucket の ARN。組織の trail の S3 data events の対象から、この Bucket を除くのに使う。"
  value       = module.archive.bucket_arn
}

output "kms_key_arn" {
  description = "証跡を暗号化する鍵の ARN。組織の trail の kms_key_id と、Config の delivery channel の s3_kms_key_arn に渡す。Key Policy の後に決まる。"
  value       = module.archive_key.key_arn
}

output "kms_alias_name" {
  description = "証跡の鍵の alias の名前（alias/<project>-<env>-audit）。Config の配信元のアカウントが、この alias の ARN への kms:DescribeKey で鍵の ARN を引く。名前は公開契約で、入力だけから決まる。"
  value       = module.archive_key.alias_name
}

output "access_log_group_arn" {
  description = "Bucket の S3 サーバーアクセスログを受ける Log Group の ARN。"
  value       = module.access_log.log_group_arn
}

output "config_bucket_name" {
  description = "Config の配信を受ける Bucket の名前（<project>-<env>-audit-cfg-<account_id>-<region>-an）。Config の delivery channel の s3_bucket_name に渡す。writers.config_source_accounts が空のときは null。Bucket Policy と複製のルールの後に決まる。"
  value       = one(module.config_landing[*].bucket_name)
}

output "config_batch_replication_role_arn" {
  description = "複製に失敗した Config の版を保管庫へ運ぶ S3 Batch Replication の job に渡す role の ARN。writers.config_source_accounts が空のときは null。"
  value       = one(module.config_landing[*].batch_replication_role_arn)
}

output "guardduty_bucket_name" {
  description = "GuardDuty の finding の書き出しを受ける Bucket の名前（<project>-<env>-audit-gd-<account_id>-<region>-an）。GuardDuty の書き出し先の宛先に渡す。writers.guardduty を渡さないときは null。Bucket Policy・複製のルール・folder の後に決まる。"
  value       = one(module.guardduty_landing[*].bucket_name)
}

output "guardduty_batch_replication_role_arn" {
  description = "複製に失敗した GuardDuty の finding の版を保管庫へ運ぶ S3 Batch Replication の job に渡す role の ARN。writers.guardduty を渡さないときは null。"
  value       = one(module.guardduty_landing[*].batch_replication_role_arn)
}
