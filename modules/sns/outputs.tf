output "topic_arn" {
  description = "Topic の ARN。名前から組むので plan で決まる。"
  value       = local.topic_arn

  # 送り手と購読者の設定は、Topic の作成と Topic Policy の置き換えの後に作る。
  depends_on = [aws_sns_topic.this, aws_sns_topic_policy.this]
}
