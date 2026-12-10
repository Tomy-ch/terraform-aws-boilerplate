provider "aws" {
  region = "ap-northeast-1"
}

module "security_tooling" {
  source = "../"

  project = "tabp"
  archive = {
    bucket_name = "tabp-log-archive-audit-222222222222-ap-northeast-1-an"
    kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789"
  }
  finding_export_bucket_name = "tabp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/tabp-security-ci-boundary-security-tooling"
  log_retention_days         = 365
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:tabp-security-ops-notification"

  dlq_reader_permission_set_name = "tabp-terraform-plan"
}
