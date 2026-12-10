# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

data "aws_partition" "current" {}

# 組織の設定が作る委任管理者の detector が要る。無いリージョンでは plan が止まる。
data "aws_guardduty_detector" "this" {
  for_each = var.regions

  region = each.key
}

# 委任管理者の書き出し先は、同じリージョンのメンバーの finding も運ぶ。prefix を付けず、GuardDuty が書く
# AWSLogs/<account>/GuardDuty/<region>/ を GuardDuty の受けの Bucket の Bucket Policy の Allow に合わせる（security-tooling/ADR-0104）。
resource "aws_guardduty_publishing_destination" "this" {
  for_each = var.regions

  region           = each.key
  detector_id      = data.aws_guardduty_detector.this[each.key].id
  destination_type = "S3"
  destination_arn  = "arn:${data.aws_partition.current.partition}:s3:::${var.bucket_name}"
  kms_key_arn      = var.kms_key_arn

  lifecycle {
    precondition {
      condition     = split(":", var.kms_key_arn)[1] == data.aws_partition.current.partition
      error_message = "kms_key_arn の partition が、この module の partition（${data.aws_partition.current.partition}）と違います。"
    }
  }
}
