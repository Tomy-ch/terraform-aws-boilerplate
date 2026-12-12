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

  dlq_reader_permission_set_name   = "tabp-terraform-plan"
  audit_reader_permission_set_name = "tabp-audit-reader"
}

data "aws_caller_identity" "current" {}

# 委任管理者の指定が使うリージョンごとに有効にした、security の Macie の session を取り込む（README の公開契約）。session は作れない
# （CI の role は EnableMacie を持たない）。ID はアカウントの ID で、リージョンは @ の後に書く（AWS Provider の Enhanced Region Support）。
locals {
  macie_account_import_ids = { for r in module.security_tooling.macie_regions : r => "${data.aws_caller_identity.current.account_id}@${r}" }
}

import {
  for_each = local.macie_account_import_ids

  to = module.security_tooling.module.macie.aws_macie2_account.this[each.key]
  id = each.value
}
