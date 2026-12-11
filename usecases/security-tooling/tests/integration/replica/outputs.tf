output "region" {
  description = "複製を置いた region。"
  value       = data.aws_region.current.region
}

output "rule_name" {
  description = "複製の rule の名前。"
  value       = module.finding_notification.rule_name
}

output "queue_name" {
  description = "複製の dead-letter queue の名前。"
  value       = module.finding_notification.queue_name
}

output "topic_name" {
  description = "複製の通知先の Topic の名前。"
  value       = aws_sns_topic.this.name
}

output "alarm_names" {
  description = "複製の配送の alarm の名前。key は名前の `<rule の名前>-` の後ろ。"
  value       = { for n in module.finding_notification.alarm_names : trimprefix(n, "${local.name}-") => n }
}

output "topic_kms_key_arn" {
  description = "複製の Topic を暗号化する鍵の ARN。"
  value       = aws_kms_key.topic.arn
}

output "topic_kms_key_id" {
  description = "複製の Topic を暗号化する鍵の ID。"
  value       = aws_kms_key.topic.key_id
}

output "topic_kms_alias_name" {
  description = "複製の Topic の鍵の alias の名前。"
  value       = aws_kms_alias.topic.name
}

output "dlq_kms_key_arn" {
  description = "複製の dead-letter queue を暗号化する鍵の ARN。"
  value       = aws_kms_key.dlq.arn
}

output "dlq_kms_key_id" {
  description = "複製の dead-letter queue を暗号化する鍵の ID。"
  value       = aws_kms_key.dlq.key_id
}

output "dlq_kms_alias_name" {
  description = "複製の dead-letter queue の鍵の alias の名前。"
  value       = aws_kms_alias.dlq.name
}

# 検証の driver は読まない。tests/policies.tftest.hcl が、元の module の出力と照らす。
output "copied_policies" {
  description = "modules/kms と modules/sns から写した文書（JSON の文字列）。topic は Topic Policy、topic_key と dlq_key は Key Policy。"
  value = {
    topic     = aws_sns_topic_policy.this.policy
    topic_key = aws_kms_key_policy.topic.policy
    dlq_key   = aws_kms_key_policy.dlq.policy
  }
}
