provider "aws" {
  region = "ap-northeast-1"
}

module "audit_evidence" {
  source = "../"

  project        = "tabp"
  env            = "log-archive"
  retention_days = 731
  writers = {
    cloudtrail_organization_trail = {
      trail_name         = "tabp-org"
      owner_account_id   = "111111111111"
      creator_account_id = "333333333333"
      organization_id    = "o-abcdefghij"
      region             = "ap-northeast-1"
    }
    config_source_accounts = ["111111111111", "111111111111"]
    guardduty = {
      account_id = "444444444444"
      detectors  = { "ap-northeast-1" = "0123456789abcdef0123456789abcdef", "us-east-1" = "fedcba9876543210fedcba9876543210" }
    }
  }
  access_log_retention_days = 365
  notify_topic_arn          = "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-ops-notification"
  permissions_boundary_arn  = "arn:aws:iam::123456789012:policy/tabp-log-archive-ci-boundary-audit-evidence"
  audit_reader_account_id   = "222222222222"
}
