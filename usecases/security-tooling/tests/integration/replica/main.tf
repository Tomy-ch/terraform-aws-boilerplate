# kics-scan disable=7ebc9038-0bde-479a-acc4-6ed7b6758899,e592a0c5-5bdb-414c-9066-5dba7cdea370,e39f87f5-0abf-488b-864c-63ee1f588140
# 7ebc9038（鍵の inline の policy）: Key Policy は aws_kms_key_policy が持つ。inline と併用すると互いに上書きする（AWS Provider の aws_kms_key の NOTE）。撤回: KICS が aws_kms_key_policy の文書を見るようになったとき。
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持ち、この fixture は作らない。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e39f87f5（S3 の通知）: SNS の Topic を持つファイルに aws_s3_bucket_notification が無いことを落とす。この Topic は S3 のイベントの送り先ではない。撤回: KICS がこの query を通知の送り先を持つ Bucket に限ったとき。

# 通知の経路だけを呼ぶため、入力が指す Topic・鍵・alias は fixture 内に置く。
locals {
  account   = data.aws_caller_identity.current.account_id
  region    = data.aws_region.current.region
  partition = data.aws_partition.current.partition

  # 名前を変えるときは、期待残存の宣言と、本体の命名（usecases/security-tooling/notification.tf の local.finding_notification_name、
  # usecases/ops-notification/main.tf の local.topic_name）を照合する。
  name       = "${var.project}-security-sec-guardduty"
  dlq_name   = "${local.name}-dlq"
  topic_name = "${var.project}-security-ops-notification"
  topic_arn  = "arn:${local.partition}:sns:${local.region}:${local.account}:${local.topic_name}"
  rule_arn   = "arn:${local.partition}:events:${local.region}:${local.account}:rule/${local.name}"
  queue_arn  = "arn:${local.partition}:sqs:${local.region}:${local.account}:${local.dlq_name}"

  # 鍵の管理文の正本は modules/kms/policy.tf の AccountKeyAdministration。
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

  # modules/kms との照合は tests/policies.tftest.hcl の topic_key_policy_matches_modules_kms。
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

  # modules/kms との照合は tests/policies.tftest.hcl の dlq_key_policy_matches_modules_kms。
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

  # modules/sns との照合は tests/policies.tftest.hcl の topic_policy_matches_modules_sns。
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
        Sid       = "DenyEventsPublishFromOtherRules"
        Effect    = "Deny"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = local.topic_arn
        Condition = { ArnNotLike = { "aws:SourceArn" = "arn:${local.partition}:events:${local.region}:${local.account}:rule/${var.project}-*" } }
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

# 鍵の引数の参照元は modules/kms/main.tf の aws_kms_key.this。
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

# modules/kms の key_arn 出力を通さないため、Key Policy の置き換えをここで待つ。Topic の引数の参照元は modules/sns/main.tf の aws_sns_topic.this。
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
