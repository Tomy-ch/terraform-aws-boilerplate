# kics-scan disable=ef0b316a-211e-42f1-888e-64efe172b755,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10,e592a0c5-5bdb-414c-9066-5dba7cdea370
# ef0b316a（保持日数）: KICS は変数参照の値を解けず、許容値に無いと判定する。許容値への限定は usecase の variables.tf の validation が持つ。撤回: KICS が変数参照の値を解くようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

# metric filter は Log Group と同じ module に置く（ADR-0102 決定18、layer の LY301）。modules/log-group は filter を持たないので、
# Log Group をここで作る（modules/log-group の README の「持たないもの」）。
resource "aws_cloudwatch_log_group" "this" {
  name                        = var.name
  log_group_class             = "STANDARD"
  retention_in_days           = var.retention_days
  kms_key_id                  = var.kms_key_arn
  deletion_protection_enabled = true
  skip_destroy                = false

  lifecycle {
    precondition {
      condition     = startswith(var.kms_key_arn, "arn:${data.aws_partition.current.partition}:kms:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:key/")
      error_message = "kms_key_arn が、Log Group と同じ partition・リージョン・アカウントの鍵ではありません。"
    }
  }
}

locals {
  # break-glass の user と role は path /break-glass/ で見分ける（organization-baseline/ADR-0201 決定1・4）。アカウントは組織の全体。
  break_glass_user = "arn:${data.aws_partition.current.partition}:iam::*:user/break-glass/*"
  break_glass_role = "arn:${data.aws_partition.current.partition}:iam::*:role/break-glass/*"

  # 欄の名前は AWS の文書に無いか例が無いので、実際の事象の形に合わせる（security-tooling/ADR-0102 決定2）。
  patterns = {
    # Security Hub の CloudWatch.1 の文字列そのまま。項を足すと、その control が filter を認めない。
    "root-usage"              = "{$.userIdentity.type=\"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !=\"AwsServiceEvent\"}"
    "break-glass-sign-in"     = "{ ($.eventSource = \"signin.amazonaws.com\") && ($.eventName = \"ConsoleLogin\") && ($.userIdentity.arn = \"${local.break_glass_user}\") }"
    "break-glass-assume-role" = "{ ($.eventSource = \"sts.amazonaws.com\") && ($.eventName = \"AssumeRole\") && ($.requestParameters.roleArn = \"${local.break_glass_role}\") }"
    "break-glass-switch-role" = "{ ($.eventSource = \"signin.amazonaws.com\") && ($.eventName = \"SwitchRole\") && ($.additionalEventData.SwitchTo = \"${local.break_glass_role}\") }"
    "assume-root"             = "{ ($.eventSource = \"sts.amazonaws.com\") && ($.eventName = \"AssumeRoot\") }"
  }
}

resource "aws_cloudwatch_log_metric_filter" "this" {
  for_each = local.patterns

  name           = "${var.name}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.this.name
  pattern        = each.value

  metric_transformation {
    name          = "${var.name}-${each.key}"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each = aws_cloudwatch_log_metric_filter.this

  alarm_name          = each.value.name
  alarm_description   = "組織の trail の Log Group に、${each.key} の事象が記録されました。誰がどこで行ったかは CloudTrail で読みます。"
  namespace           = aws_cloudwatch_log_metric_filter.this[each.key].metric_transformation[0].namespace
  metric_name         = aws_cloudwatch_log_metric_filter.this[each.key].metric_transformation[0].name
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  datapoints_to_alarm = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  actions_enabled     = true

  alarm_actions             = [var.notify_topic_arn]
  ok_actions                = [var.notify_topic_arn]
  insufficient_data_actions = [var.notify_topic_arn]

  lifecycle {
    precondition {
      condition     = startswith(var.notify_topic_arn, "arn:${data.aws_partition.current.partition}:sns:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:")
      error_message = "notify_topic_arn が、Log Group と同じ partition・リージョン・アカウントの Topic ではありません。"
    }
  }
}
