# kics-scan disable=7ebc9038-0bde-479a-acc4-6ed7b6758899,e592a0c5-5bdb-414c-9066-5dba7cdea370,e39f87f5-0abf-488b-864c-63ee1f588140
# 7ebc9038（鍵の inline の policy）: Key Policy は aws_kms_key_policy が持つ。inline と併用すると互いに上書きする（AWS Provider の aws_kms_key の NOTE）。撤回: KICS が aws_kms_key_policy の文書を見るようになったとき。
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持ち、この fixture は作らない。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e39f87f5（S3 の通知）: SNS の Topic を持つファイルに aws_s3_bucket_notification が無いことを落とす。この Topic は S3 のイベントの送り先ではない。撤回: KICS がこの query を通知の送り先を持つ Bucket に限ったとき。

# 通知の経路（internal/finding-notification）だけを呼び、入力が名指す前提（通知先の Topic と、dead-letter queue の鍵と alias）を持つ。
# Topic と2つの鍵は、ユースケースの root（notification.tf）と ops-notification が modules/kms と modules/sns で作るものの写しで、
# fixture は module を1つしか呼べない（ADR-0102 決定12）。3つの文書が元の module の出力と同じことは tests/policies.tftest.hcl が見る。
# Topic に購読を置かず、配送は確かめない（security-tooling/ADR-0103 の検証方法）。
locals {
  account   = data.aws_caller_identity.current.account_id
  region    = data.aws_region.current.region
  partition = data.aws_partition.current.partition

  # usecases/security-tooling/notification.tf の local.finding_notification_name と、env が security の ops-notification の Topic の
  # 名前（usecases/ops-notification/main.tf の local.topic_name）と同じ形。
  name       = "${var.project}-security-sec-guardduty"
  dlq_name   = "${local.name}-dlq"
  topic_name = "${var.project}-security-ops-notification"
  topic_arn  = "arn:${local.partition}:sns:${local.region}:${local.account}:${local.topic_name}"
  rule_arn   = "arn:${local.partition}:events:${local.region}:${local.account}:rule/${local.name}"
  queue_arn  = "arn:${local.partition}:sqs:${local.region}:${local.account}:${local.dlq_name}"

  # modules/kms の AccountKeyAdministration。
  key_administration = {
    Sid       = "AccountKeyAdministration"
    Effect    = "Allow"
    Principal = { AWS = "arn:${local.partition}:iam::${local.account}:root" }
    Action = [
      "kms:CancelKeyDeletion", "kms:CreateAlias", "kms:DeleteAlias", "kms:DescribeKey", "kms:DisableKey", "kms:DisableKeyRotation",
      "kms:EnableKey", "kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListGrants", "kms:ListKeyPolicies",
      "kms:ListResourceTags", "kms:PutKeyPolicy", "kms:RevokeGrant", "kms:RotateKeyOnDemand", "kms:ScheduleKeyDeletion",
      "kms:TagResource", "kms:UntagResource", "kms:UpdateAlias", "kms:UpdateKeyDescription",
    ]
    Resource = "*"
  }

  # modules/kms に users.services.sns = [{ topic = <Topic>, publishers = ["cloudwatch", "events"] }] を渡したときの文書。
  topic_key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.key_administration,
      {
        Sid       = "SnsPublisherCloudWatch"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
      },
      {
        Sid       = "SnsPublisherEvents"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = { StringEquals = { "kms:EncryptionContext:aws:sns:topicArn" = [local.topic_arn] } }
      },
    ]
  })

  # modules/kms に users.services.sqs = [{ queue = <dead-letter queue>, senders = ["events"], rules = [<rule>] }] を渡したときの文書。
  dlq_key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.key_administration,
      {
        Sid       = "SqsSenderEvents"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
      },
      {
        Sid       = "SqsSenderEventsBySource"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { ArnEquals = { "aws:SourceArn" = [local.rule_arn, local.queue_arn] } }
      },
    ]
  })

  # modules/sns に publishers = ["cloudwatch", "events"] と alarm_name_prefix = "<project>-" を渡したときの文書。
  topic_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "sns:Publish"
        Resource  = local.topic_arn
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "DenyCloudWatchPublishFromOtherAlarms"
        Effect    = "Deny"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = local.topic_arn
        Condition = { ArnNotLike = { "aws:SourceArn" = "arn:${local.partition}:cloudwatch:${local.region}:${local.account}:alarm:${var.project}-*" } }
      },
      {
        Sid       = "AllowCloudWatchPublish"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = local.topic_arn
        Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
      },
      {
        Sid       = "AllowEventsPublish"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = local.topic_arn
        Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
      },
    ]
  })
}

# 鍵の引数は modules/kms の aws_kms_key と同じ。削除の猶予は期待残存の宣言の deletion_after_days と同じ。
resource "aws_kms_key" "topic" {
  key_usage                          = "ENCRYPT_DECRYPT"
  customer_master_key_spec           = "SYMMETRIC_DEFAULT"
  multi_region                       = false
  is_enabled                         = true
  enable_key_rotation                = true
  rotation_period_in_days            = 365
  deletion_window_in_days            = 30
  bypass_policy_lockout_safety_check = false
}

resource "aws_kms_alias" "topic" {
  name          = "alias/${local.topic_name}"
  target_key_id = aws_kms_key.topic.key_id
}

resource "aws_kms_key_policy" "topic" {
  key_id                             = aws_kms_key.topic.id
  policy                             = local.topic_key_policy
  bypass_policy_lockout_safety_check = false

  depends_on = [aws_kms_alias.topic]
}

# Topic の引数は modules/sns の aws_sns_topic と同じ。Topic は Key Policy の置き換えの後に作る（modules/kms の output key_arn）。
resource "aws_sns_topic" "this" {
  name              = local.topic_name
  kms_master_key_id = aws_kms_key.topic.arn
  fifo_topic        = false
  signature_version = 2
  tracing_config    = "PassThrough"

  depends_on = [aws_kms_key_policy.topic]
}

resource "aws_sns_topic_policy" "this" {
  arn    = aws_sns_topic.this.arn
  policy = local.topic_policy
}

resource "aws_kms_key" "dlq" {
  key_usage                          = "ENCRYPT_DECRYPT"
  customer_master_key_spec           = "SYMMETRIC_DEFAULT"
  multi_region                       = false
  is_enabled                         = true
  enable_key_rotation                = true
  rotation_period_in_days            = 365
  deletion_window_in_days            = 30
  bypass_policy_lockout_safety_check = false
}

resource "aws_kms_alias" "dlq" {
  name          = "alias/${local.dlq_name}"
  target_key_id = aws_kms_key.dlq.key_id
}

resource "aws_kms_key_policy" "dlq" {
  key_id                             = aws_kms_key.dlq.id
  policy                             = local.dlq_key_policy
  bypass_policy_lockout_safety_check = false

  depends_on = [aws_kms_alias.dlq]
}

module "finding_notification" {
  source = "../../../internal/finding-notification"

  name               = local.name
  notify_topic_arn   = local.topic_arn
  kms_key_alias_name = aws_kms_alias.dlq.name
  kms_key_arn        = aws_kms_key.dlq.arn

  # queue は鍵の Key Policy の後に、target と alarm は Topic と Topic Policy の後に作る。
  depends_on = [aws_kms_key_policy.dlq, aws_sns_topic_policy.this]
}
