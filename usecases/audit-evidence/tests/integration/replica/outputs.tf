output "region" {
  description = "複製を置いた region。"
  value       = local.region
}

output "bucket_name" {
  description = "複製の保管庫の Bucket の名前。"
  value       = module.audit_evidence.bucket_name
}

output "landing_bucket_name" {
  description = "複製の Config の受けの Bucket の名前。"
  value       = module.audit_evidence.config_bucket_name
}

output "kms_key_arn" {
  description = "複製の保管庫の鍵の ARN。"
  value       = module.audit_evidence.kms_key_arn
}

output "kms_key_id" {
  description = "複製の保管庫の鍵の ID。destroy の後の残存の照合に渡す。"
  value       = split("/", module.audit_evidence.kms_key_arn)[1]
}

output "kms_alias_name" {
  description = "複製の保管庫の鍵の alias の名前。"
  value       = module.audit_evidence.kms_alias_name
}

output "access_log_kms_key_arn" {
  description = "複製のアクセスログの鍵の ARN。"
  value       = data.aws_kms_alias.access_log.target_key_arn
}

output "access_log_kms_key_id" {
  description = "複製のアクセスログの鍵の ID。destroy の後の残存の照合に渡す。"
  value       = data.aws_kms_alias.access_log.target_key_id
}

output "access_log_kms_alias_name" {
  description = "複製のアクセスログの鍵の alias の名前。"
  value       = data.aws_kms_alias.access_log.name
}

output "replication_role_name" {
  description = "複製の、受けの Bucket の複製の role の名前。"
  value       = "${local.name}-cfg-replication"
}

output "batch_replication_role_name" {
  description = "複製の Batch Replication の role の名前。"
  value       = split("/", module.audit_evidence.config_batch_replication_role_arn)[1]
}

output "log_group_name" {
  description = "複製のアクセスログの Log Group の名前。"
  value       = split(":", module.audit_evidence.access_log_group_arn)[6]
}

output "delivery_source_name" {
  description = "複製の保管庫の delivery source の名前。"
  value       = "${local.name}-access-log"
}

output "landing_delivery_source_name" {
  description = "複製の受けの Bucket の delivery source の名前。"
  value       = "${local.name}-cfg-access-log"
}

output "delivery_destination_name" {
  description = "複製の delivery destination の名前。"
  value       = "${local.name}-access-log"
}

output "delivery_stalled_alarm_name" {
  description = "複製の、保管庫への配信の停滞の metric alarm の名前。"
  value       = "${module.audit_evidence.bucket_name}-delivery-stalled"
}

output "replication_failed_alarm_name" {
  description = "複製の、受けの Bucket の複製の失敗の metric alarm の名前。"
  value       = "${local.name}-cfg-replication-failed"
}

output "replication_delayed_alarm_name" {
  description = "複製の、受けの Bucket の複製の遅れの metric alarm の名前。"
  value       = "${local.name}-cfg-replication-delayed"
}

output "trail_name" {
  description = "保管庫への書き手の trail の名前。"
  value       = aws_cloudtrail.writer.name
}
