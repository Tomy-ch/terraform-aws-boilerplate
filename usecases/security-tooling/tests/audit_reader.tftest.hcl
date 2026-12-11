# 証跡の保管庫を読む調査用の role の名前と有無（security-tooling/ADR-0501 決定1・3）。role と inline policy の値は
# internal/audit-reader の Unit Test と、Policy Test（plan.security_tooling_audit_reader）が見る。
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

# 取り違えが見えるよう、reference とは別の値を渡す。
variables {
  project                          = "t4bp"
  archive                          = { bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  permissions_boundary_arn         = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  log_retention_days               = 400
  notify_topic_arn                 = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
  finding_export_bucket_name       = "t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  audit_reader_permission_set_name = "t4bp-audit-reader"
}

run "names" {
  command = plan

  assert {
    condition     = length(module.audit_reader) == 1 && module.audit_reader[0].role_name == "t4bp-security-sec-audit-reader"
    error_message = "調査用の role が1つでないか、名前が <project>-security-sec-audit-reader になっていません。"
  }
}

run "without_permission_set" {
  command = plan

  variables {
    audit_reader_permission_set_name = null
  }

  assert {
    condition     = length(module.audit_reader) == 0 && output.audit_reader_role_arn == null
    error_message = "audit_reader_permission_set_name が null なのに、調査用の role が作られているか、出力が null ではありません。"
  }
}

# project の上限（35文字）で、role の名前が IAM の上限（64文字）に収まる。
run "longest_project" {
  command = plan

  variables {
    project = "abcdefghijklmnopqrstuvwxyz012345678"
  }

  assert {
    condition     = module.audit_reader[0].role_name == "abcdefghijklmnopqrstuvwxyz012345678-security-sec-audit-reader" && length(module.audit_reader[0].role_name) == 61
    error_message = "project が 35 文字のとき、調査用の role の名前が 61 文字の <project>-security-sec-audit-reader（IAM の上限は 64 文字）になっていません。"
  }
}

run "permission_set_name_with_wildcard" {
  command = plan

  variables {
    audit_reader_permission_set_name = "t4bp-*"
  }

  expect_failures = [var.audit_reader_permission_set_name]
}
