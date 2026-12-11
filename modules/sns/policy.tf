# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。

locals {
  account   = data.aws_caller_identity.current.account_id
  topic_arn = "arn:${data.aws_partition.current.partition}:sns:${data.aws_region.current.region}:${local.account}:${var.name}"

  # CloudWatch の送り手は、名前が alarm_name_prefix で始まる alarm に限る。Allow は固定値のままにし、外れる alarm を Deny で拒む
  # （README「公式推奨からの逸脱」）。aws:SourceArn が無い要求も、否定の演算子で拒まれる側に倒れる。
  # 接頭辞の無い cloudwatch は aws_sns_topic_policy の precondition が拒むので、ここで Deny が消えた形は plan を通らない。
  cloudwatch_deny = contains(var.publishers, "cloudwatch") && var.alarm_name_prefix != null ? [{
    Sid       = "DenyCloudWatchPublishFromOtherAlarms"
    Effect    = "Deny"
    Principal = { Service = "cloudwatch.amazonaws.com" }
    Action    = "sns:Publish"
    Resource  = local.topic_arn
    Condition = { ArnNotLike = { "aws:SourceArn" = "arn:${data.aws_partition.current.partition}:cloudwatch:${data.aws_region.current.region}:${local.account}:alarm:${var.alarm_name_prefix}*" } }
  }] : []

  # Allow は、公式の例の aws:SourceArn のワイルドカードを置かず、アカウントの固定値だけで限る（README「公式推奨からの逸脱」）。
  publish_statements = [for p in sort(tolist(var.publishers)) : {
    Sid       = { budgets = "AllowBudgetsPublish", cloudwatch = "AllowCloudWatchPublish", costalerts = "AllowCostAlertsPublish", events = "AllowEventsPublish" }[p]
    Effect    = "Allow"
    Principal = { Service = "${p}.amazonaws.com" }
    Action    = "sns:Publish"
    Resource  = local.topic_arn
    Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
  }]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "sns:Publish"
      Resource  = local.topic_arn
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }], local.cloudwatch_deny, local.publish_statements)
  })
}

resource "aws_sns_topic_policy" "this" {
  arn    = aws_sns_topic.this.arn
  policy = local.policy

  lifecycle {
    # validation が他の変数を参照できるのは Terraform 1.9 からで、下限の 1.7 では precondition に置く。
    precondition {
      condition     = contains(var.publishers, "cloudwatch") == (var.alarm_name_prefix != null)
      error_message = "alarm_name_prefix は、publishers に cloudwatch を含むときだけ渡してください（含むなら必須）。"
    }
  }
}
