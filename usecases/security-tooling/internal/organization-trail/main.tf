# kics-scan disable=482b7d26-0bdb-4b5f-bf6f-545826c0a3dd,e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# 482b7d26（trail の SNS の通知）: 配信ごとの通知は置かない。検知の通知は #610 の metric filter と alarm と、audit-evidence の配信の途絶の alarm が持ち、security の apply の role は SNS の通知の設定の権限を持たない（README の unsupported）。撤回: 配信ごとの通知が要ると決めたとき。
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

# 組織の trail（security-tooling/ADR-0101）。委任管理者の security のアカウントから作り、所有者は管理アカウントになる。
# selector・SNS の通知・tag・enable_logging を書かない。書くと、security の apply の role が持たない Action を呼ぶ
# （deployment-identity/ADR-0201 決定18）。
resource "aws_cloudtrail" "this" {
  #checkov:skip=CKV2_AWS_10:CloudWatch Logs との統合は持つ。Log Group の ARN を usecase から入力で受けるので、Checkov のグラフが module を越えて辿れない（internal/organization-trail の Unit Test が cloud_watch_logs_group_arn を固定する）。撤回: Checkov が module の入力を辿るようになったとき
  #checkov:skip=CKV_AWS_252:配信ごとの通知は置かない。検知の通知は #610 の metric filter と alarm と、audit-evidence の配信の途絶の alarm が持ち、security の apply の role は SNS の通知の設定の権限を持たない（README の unsupported）。撤回: 配信ごとの通知が要ると決めたとき
  name                          = var.name
  s3_bucket_name                = var.archive.bucket_name
  kms_key_id                    = var.archive.kms_key_arn
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  # CloudTrail は Log Group の ARN に log stream の wildcard を求める（provider の文書）。
  cloud_watch_logs_group_arn = "${var.log_group_arn}:*"
  cloud_watch_logs_role_arn  = var.role_arn
}
