# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。

locals {
  account   = data.aws_caller_identity.current.account_id
  topic_arn = "arn:${data.aws_partition.current.partition}:sns:${data.aws_region.current.region}:${local.account}:${var.name}"

  # 名前で限る送り手は、名前が publisher_name_prefix で始まるものに限る。Allow は固定値のままにし、外れる送り手を Deny で拒む
  # （README「公式推奨からの逸脱」）。aws:SourceArn が無い要求も、否定の演算子で拒まれる側に倒れる。
  # 接頭辞の無い形は aws_sns_topic_policy の precondition が拒むので、ここで Deny が消えた形は plan を通らない。
  named_publishers = {
    budgets    = { sid = "DenyBudgetsPublishFromOtherBudgets", source_arn_head = "arn:${data.aws_partition.current.partition}:budgets::${local.account}:budget/" }
    cloudwatch = { sid = "DenyCloudWatchPublishFromOtherAlarms", source_arn_head = "arn:${data.aws_partition.current.partition}:cloudwatch:${data.aws_region.current.region}:${local.account}:alarm:" }
    events     = { sid = "DenyEventsPublishFromOtherRules", source_arn_head = "arn:${data.aws_partition.current.partition}:events:${data.aws_region.current.region}:${local.account}:rule/" }
  }
  name_denies = var.publisher_name_prefix == null ? [] : [for p in sort(tolist(setintersection(var.publishers, keys(local.named_publishers)))) : {
    Sid       = local.named_publishers[p].sid
    Effect    = "Deny"
    Principal = { Service = "${p}.amazonaws.com" }
    Action    = "sns:Publish"
    Resource  = local.topic_arn
    Condition = { ArnNotLike = { "aws:SourceArn" = "${local.named_publishers[p].source_arn_head}${var.publisher_name_prefix}*" } }
  }]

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
    }], local.name_denies, local.publish_statements)
  })
}

resource "aws_sns_topic_policy" "this" {
  arn    = aws_sns_topic.this.arn
  policy = local.policy

  lifecycle {
    # validation が他の変数を参照できるのは Terraform 1.9 からで、下限の 1.7 では precondition に置く。
    precondition {
      condition     = (length(setintersection(var.publishers, keys(local.named_publishers))) > 0) == (var.publisher_name_prefix != null)
      error_message = "publisher_name_prefix は、publishers に budgets・cloudwatch・events のどれかを含むときだけ渡してください（含むなら必須）。"
    }
  }
}
