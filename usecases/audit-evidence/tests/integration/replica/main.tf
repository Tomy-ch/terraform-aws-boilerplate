locals {
  account = data.aws_caller_identity.current.account_id
  region  = data.aws_region.current.region
  # usecase の名前の導出（usecases/audit-evidence/main.tf の local.name）と同じ形。
  name       = "${var.project}-sandbox-audit"
  trail_name = "${local.name}-it"
}

module "audit_evidence" {
  source = "../../.."

  project = var.project
  env     = "sandbox"
  # sandbox の保持は GOVERNANCE・1日で固定され、この値は使われない。
  retention_days = 365
  writers = {
    cloudtrail_organization_trail = {
      trail_name         = local.trail_name
      owner_account_id   = local.account
      creator_account_id = local.account
      # 下の trail は単独アカウントの trail で、組織の prefix の文は使われない。
      organization_id = "o-0000000000"
      region          = local.region
    }
    # 受けの Bucket・複製のルール・複製の role・複製の alarm を作る。Config は置かないので object は流れない。
    config_source_accounts = [local.account]
  }
  access_log_retention_days = 365
  # 常駐の通知の Topic は渡さない（複製は常駐と識別子を共有しない）。実在しない Topic の ARN。
  notify_topic_arn         = "arn:${data.aws_partition.current.partition}:sns:${local.region}:${local.account}:${local.name}-notify"
  permissions_boundary_arn = var.permissions_boundary_arn
}

# 保管庫への書き手。組織の trail の代わりに、単独アカウントの trail を置く。組織の trail と同じく、すべてのリージョンと
# グローバルサービスの event を記録し、log file の検証を有効にする。
# trail の ARN が、保管庫の Bucket Policy の aws:SourceArn と Key Policy の暗号化コンテキストに一致する。
resource "aws_cloudtrail" "writer" {
  name                          = local.trail_name
  s3_bucket_name                = module.audit_evidence.bucket_name
  kms_key_id                    = module.audit_evidence.kms_key_arn
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true

  # 保管庫の Object Lock の既定の保持は、既に在る版に遡らない。既定の保持が入る前に配信が始まらないよう、usecase の全体を待つ。
  depends_on = [module.audit_evidence]
}

# アクセスログの鍵は usecase の公開 output に無い。alias から引く。
data "aws_kms_alias" "access_log" {
  name = "alias/${local.name}-access-log"

  depends_on = [module.audit_evidence]
}
