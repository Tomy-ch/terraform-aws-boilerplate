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

variables {
  project                    = "tabp"
  archive                    = { bucket_name = "tabp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  finding_export_bucket_name = "tabp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/tabp-security-ci-boundary-security-tooling"
  log_retention_days         = 365
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:tabp-security-ops-notification"
}

run "accepts_boundary_inputs" {
  command = plan

  variables {
    project            = "abcdefghijklmnopqrstuvwxyz012345678"
    log_retention_days = 3653
  }
}

run "rejects_project_36_chars" {
  command = plan

  variables {
    project = "abcdefghijklmnopqrstuvwxyz0123456789"
  }

  expect_failures = [var.project]
}

run "rejects_uppercase_project" {
  command = plan

  variables {
    project = "Tabp"
  }

  expect_failures = [var.project]
}

# analyzer の名前（<project>-organization-external）は英字で始まるので、project の先頭を英小文字に限る。拒むのは var.project で、
# 内部 module の名前の validation まで進まない。
run "rejects_digit_first_project" {
  command = plan

  variables {
    project = "1abc"
  }

  expect_failures = [var.project]
}

run "rejects_project_with_hyphen" {
  command = plan

  variables {
    project = "ta-bp"
  }

  expect_failures = [var.project]
}

run "rejects_alias_arn_for_archive_key" {
  command = plan

  variables {
    archive = { bucket_name = "tabp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:alias/tabp-log-archive-audit" }
  }

  expect_failures = [var.archive]
}

run "rejects_multi_region_key_for_archive" {
  command = plan

  variables {
    archive = { bucket_name = "tabp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/mrk-0123456789abcdef0123456789abcdef" }
  }

  expect_failures = [var.archive]
}

run "rejects_bucket_arn_for_archive" {
  command = plan

  variables {
    archive = { bucket_name = "arn:aws:s3:::tabp-log-archive-audit", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  }

  expect_failures = [var.archive]
}

run "rejects_aws_managed_boundary" {
  command = plan

  variables {
    permissions_boundary_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
  }

  expect_failures = [var.permissions_boundary_arn]
}

run "rejects_retention_below_365" {
  command = plan

  variables {
    log_retention_days = 180
  }

  expect_failures = [var.log_retention_days]
}

run "rejects_notify_topic_not_sns_arn" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-ops-notification"
  }

  expect_failures = [var.notify_topic_arn]
}

run "rejects_notify_topic_fifo" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-security-ops-notification.fifo"
  }

  expect_failures = [var.notify_topic_arn]
}

run "rejects_empty_notify_topic" {
  command = plan

  variables {
    notify_topic_arn = ""
  }

  expect_failures = [var.notify_topic_arn]
}

run "accepts_dlq_reader_permission_set_name" {
  command = plan

  variables {
    dlq_reader_permission_set_name = "Ab0+=,.@_-Ab0+=,.@_-Ab0+=,.@_-Ab"
  }
}

run "dlq_reader_permission_set_name_defaults_to_null" {
  command = plan

  assert {
    condition     = var.dlq_reader_permission_set_name == null
    error_message = "dlq_reader_permission_set_name の既定が null ではありません。"
  }
}

run "rejects_dlq_reader_permission_set_name_33_chars" {
  command = plan

  variables {
    dlq_reader_permission_set_name = "abcdefghijklmnopqrstuvwxyz0123456"
  }

  expect_failures = [var.dlq_reader_permission_set_name]
}

run "rejects_dlq_reader_permission_set_name_with_wildcard" {
  command = plan

  variables {
    dlq_reader_permission_set_name = "tabp-*"
  }

  expect_failures = [var.dlq_reader_permission_set_name]
}

run "rejects_dlq_reader_permission_set_name_with_question_mark" {
  command = plan

  variables {
    dlq_reader_permission_set_name = "tabp-terraform-pla?"
  }

  expect_failures = [var.dlq_reader_permission_set_name]
}

run "rejects_empty_dlq_reader_permission_set_name" {
  command = plan

  variables {
    dlq_reader_permission_set_name = ""
  }

  expect_failures = [var.dlq_reader_permission_set_name]
}

run "rejects_finding_export_bucket_as_arn" {
  command = plan

  variables {
    finding_export_bucket_name = "arn:aws:s3:::tabp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  }

  expect_failures = [var.finding_export_bucket_name]
}
