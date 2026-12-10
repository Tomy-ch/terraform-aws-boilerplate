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
  name                       = "tabp-log-archive-audit-cfg"
  kms_key_arn                = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  vault_bucket_name          = "tabp-log-archive-audit-123456789012-ap-northeast-1-an"
  config_source_accounts     = ["222222222222"]
  force_destroy              = false
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/tabp-log-archive-ci-boundary-audit-evidence"
  access_log_source_name     = "tabp-log-archive-audit-cfg-access-log"
  access_log_destination_arn = "arn:aws:logs:ap-northeast-1:123456789012:delivery-destination:tabp-log-archive-audit-access-log"
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-ops-notification"
}

run "writers_reject_neither" {
  command = plan

  variables {
    config_source_accounts = []
  }

  expect_failures = [aws_s3_bucket.this]
}

run "writers_reject_both" {
  command = plan

  variables {
    guardduty = {
      account_id             = "333333333333"
      detectors              = { "ap-northeast-1" = "76d10d5cf15afcdec2638ed96b47dec7" }
      folder_writer_role_arn = "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"
    }
  }

  expect_failures = [aws_s3_bucket.this]
}

run "guardduty_rejects_non_account_id" {
  command = plan

  variables {
    config_source_accounts = []
    guardduty = {
      account_id             = "33333333333"
      detectors              = { "ap-northeast-1" = "76d10d5cf15afcdec2638ed96b47dec7" }
      folder_writer_role_arn = "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"
    }
  }

  expect_failures = [var.guardduty]
}

run "guardduty_rejects_empty_detectors" {
  command = plan

  variables {
    config_source_accounts = []
    guardduty = {
      account_id             = "333333333333"
      detectors              = {}
      folder_writer_role_arn = "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"
    }
  }

  expect_failures = [var.guardduty]
}

run "guardduty_rejects_non_region_key" {
  command = plan

  variables {
    config_source_accounts = []
    guardduty = {
      account_id             = "333333333333"
      detectors              = { "tokyo" = "76d10d5cf15afcdec2638ed96b47dec7" }
      folder_writer_role_arn = "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"
    }
  }

  expect_failures = [var.guardduty]
}

run "guardduty_rejects_role_with_path" {
  command = plan

  variables {
    config_source_accounts = []
    guardduty = {
      account_id             = "333333333333"
      detectors              = { "ap-northeast-1" = "76d10d5cf15afcdec2638ed96b47dec7" }
      folder_writer_role_arn = "arn:aws:iam::123456789012:role/ci/tabp-log-archive-ci-apply"
    }
  }

  expect_failures = [var.guardduty]
}

run "guardduty_rejects_opt_in_region" {
  command = plan

  variables {
    config_source_accounts = []
    guardduty = {
      account_id             = "333333333333"
      detectors              = { "ap-east-1" = "76d10d5cf15afcdec2638ed96b47dec7" }
      folder_writer_role_arn = "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"
    }
  }

  expect_failures = [aws_s3_bucket_policy.this]
}

run "bucket_rejects_vault_in_other_account" {
  command = plan

  variables {
    vault_bucket_name = "tabp-log-archive-audit-210987654321-ap-northeast-1-an"
  }

  expect_failures = [aws_s3_bucket.this]
}

run "bucket_rejects_name_over_63_characters" {
  command = plan

  variables {
    name = "abcdefghijklmnopqr-log-archive-audit-cfg"
  }

  expect_failures = [aws_s3_bucket.this]
}

run "encryption_rejects_key_in_other_account" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:ap-northeast-1:210987654321:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [aws_s3_bucket_server_side_encryption_configuration.this]
}

run "roles_reject_boundary_in_other_account" {
  command = plan

  variables {
    permissions_boundary_arn = "arn:aws:iam::210987654321:policy/tabp-log-archive-ci-boundary-audit-evidence"
  }

  expect_failures = [aws_iam_role.replication, aws_iam_role.batch_replication]
}

run "alarms_reject_topic_in_other_account" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:210987654321:tabp-log-archive-ops-notification"
  }

  expect_failures = [aws_cloudwatch_metric_alarm.replication]
}

run "name_rejects_uppercase" {
  command = plan

  variables {
    name = "Tabp-log-archive-audit-cfg"
  }

  expect_failures = [var.name]
}

run "name_rejects_reserved_prefix" {
  command = plan

  variables {
    name = "xn--log-archive-audit-cfg"
  }

  expect_failures = [var.name]
}

run "kms_key_arn_rejects_alias_arn" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:ap-northeast-1:123456789012:alias/tabp-log-archive-audit"
  }

  expect_failures = [var.kms_key_arn]
}

run "kms_key_arn_rejects_multi_region_key" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:ap-northeast-1:123456789012:key/mrk-1234abcd12ab34cd56ef1234567890ab"
  }

  expect_failures = [var.kms_key_arn]
}

run "vault_bucket_name_rejects_malformed" {
  command = plan

  variables {
    vault_bucket_name = "Tabp_Vault"
  }

  expect_failures = [var.vault_bucket_name]
}

run "permissions_boundary_rejects_aws_managed" {
  command = plan

  variables {
    permissions_boundary_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
  }

  expect_failures = [var.permissions_boundary_arn]
}

run "access_log_source_name_rejects_invalid_chars" {
  command = plan

  variables {
    access_log_source_name = "tabp/log-archive"
  }

  expect_failures = [var.access_log_source_name]
}

run "access_log_destination_arn_rejects_log_group_arn" {
  command = plan

  variables {
    access_log_destination_arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-log-archive-audit-access-log"
  }

  expect_failures = [var.access_log_destination_arn]
}

run "notify_topic_arn_rejects_fifo" {
  command = plan

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-ops-notification.fifo"
  }

  expect_failures = [var.notify_topic_arn]
}

run "bucket_rejects_vault_in_other_region" {
  command = plan

  variables {
    vault_bucket_name = "tabp-log-archive-audit-123456789012-us-east-1-an"
  }

  expect_failures = [aws_s3_bucket.this]
}

run "encryption_rejects_key_in_other_region" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }

  expect_failures = [aws_s3_bucket_server_side_encryption_configuration.this]
}

run "config_source_accounts_rejects_non_account_id" {
  command = plan

  variables {
    config_source_accounts = ["22222222222"]
  }

  expect_failures = [var.config_source_accounts]
}

run "guardduty_rejects_opt_in_region_among_default" {
  command = plan

  variables {
    config_source_accounts = []
    guardduty = {
      account_id             = "333333333333"
      detectors              = { "ap-northeast-1" = "aaaa", "me-south-1" = "bbbb" }
      folder_writer_role_arn = "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"
    }
  }

  expect_failures = [aws_s3_bucket_policy.this]
}

# 名前は `<name>-<account>-<region>-an` で、name の33字が Bucket の64字になる。
run "bucket_rejects_name_of_64_characters" {
  command = plan

  variables {
    name = "tabp-log-archive-audit-gd-abcdefg"
  }

  expect_failures = [aws_s3_bucket.this]
}

run "bucket_accepts_name_of_63_characters" {
  command = plan

  variables {
    name = "tabp-log-archive-audit-gd-abcdef"
  }
}
