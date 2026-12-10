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

# 鍵・delivery destination・Bucket の ARN の validation を通すため、形のある値にする。
override_resource {
  target = module.archive_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.access_log_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.access_log.aws_cloudwatch_log_delivery_destination.this
  values = { arn = "arn:aws:logs:ap-northeast-1:123456789012:delivery-destination:tabp-log-archive-audit-access-log" }
}

override_resource {
  target = module.access_log.aws_cloudwatch_log_group.this
  values = { arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-log-archive-audit-access-log" }
}

override_resource {
  target = module.archive.aws_s3_bucket.this
  values = {
    id  = "tabp-log-archive-audit-123456789012-ap-northeast-1-an"
    arn = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
  }
}

override_resource {
  target = module.config_landing[0].aws_iam_role.replication
  values = { arn = "arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication" }
}

override_resource {
  target = module.config_landing[0].aws_iam_role.batch_replication
  values = { arn = "arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-batch-replication" }
}

override_resource {
  target = module.config_landing[0].aws_s3_bucket.this
  values = {
    id  = "tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
    arn = "arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
  }
}

override_resource {
  target = module.guardduty_landing[0].aws_iam_role.replication
  values = { arn = "arn:aws:iam::123456789012:role/tabp-log-archive-audit-gd-replication" }
}

override_resource {
  target = module.guardduty_landing[0].aws_iam_role.batch_replication
  values = { arn = "arn:aws:iam::123456789012:role/tabp-log-archive-audit-gd-batch-replication" }
}

override_resource {
  target = module.guardduty_landing[0].aws_s3_bucket.this
  values = {
    id  = "tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an"
    arn = "arn:aws:s3:::tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an"
  }
}

variables {
  project        = "tabp"
  env            = "log-archive"
  retention_days = 731
  writers = {
    cloudtrail_organization_trail = {
      trail_name         = "tabp-org"
      owner_account_id   = "111111111111"
      creator_account_id = "111111111111"
      organization_id    = "o-abcdefghij"
      region             = "ap-northeast-1"
    }
    config_source_accounts = ["111111111111"]
  }
  access_log_retention_days = 365
  notify_topic_arn          = "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-ops-notification"
  permissions_boundary_arn  = "arn:aws:iam::123456789012:policy/tabp-log-archive-ci-boundary-audit-evidence"
}

run "outputs" {
  command = apply

  assert {
    condition     = output.bucket_name == "tabp-log-archive-audit-123456789012-ap-northeast-1-an"
    error_message = "bucket_name が保管の Bucket の完全な名前を返していません。"
  }

  assert {
    condition     = output.bucket_arn == "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
    error_message = "bucket_arn が保管の Bucket の ARN を返していません。"
  }

  assert {
    condition     = output.kms_key_arn == "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    error_message = "kms_key_arn が証跡の鍵の ARN を返していません。"
  }

  assert {
    condition     = output.access_log_group_arn == "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-log-archive-audit-access-log"
    error_message = "access_log_group_arn がアクセスログの Log Group の ARN を返していません。"
  }

  assert {
    condition     = output.config_bucket_name == "tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
    error_message = "config_bucket_name が Config の受けの Bucket の完全な名前を返していません。"
  }

  assert {
    condition     = output.config_batch_replication_role_arn == "arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-batch-replication"
    error_message = "config_batch_replication_role_arn が Batch Replication の role の ARN を返していません。"
  }
}

run "outputs_without_config" {
  command = plan

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name         = "tabp-org"
        owner_account_id   = "111111111111"
        creator_account_id = "111111111111"
        organization_id    = "o-abcdefghij"
        region             = "ap-northeast-1"
      }
    }
  }

  assert {
    condition     = output.config_bucket_name == null && output.config_batch_replication_role_arn == null && length(module.config_landing) == 0
    error_message = "Config の配信元が無いのに、受けの Bucket か Batch Replication の role を置いています。"
  }
}

run "outputs_with_guardduty" {
  command = apply

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name         = "tabp-org"
        owner_account_id   = "111111111111"
        creator_account_id = "111111111111"
        organization_id    = "o-abcdefghij"
        region             = "ap-northeast-1"
      }
      guardduty = {
        account_id = "444444444444"
        detectors  = { "ap-northeast-1" = "aaaa" }
      }
    }
  }

  assert {
    condition     = output.guardduty_bucket_name == "tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an"
    error_message = "guardduty_bucket_name が GuardDuty の受けの Bucket の完全な名前を返していません。"
  }

  assert {
    condition     = output.guardduty_batch_replication_role_arn == "arn:aws:iam::123456789012:role/tabp-log-archive-audit-gd-batch-replication"
    error_message = "guardduty_batch_replication_role_arn が GuardDuty の受けの Bucket の Batch Replication の role の ARN を返していません。"
  }

  assert {
    condition     = output.config_bucket_name == null && length(module.config_landing) == 0
    error_message = "GuardDuty だけを渡したのに、Config の受けの Bucket を置いています。"
  }
}

run "outputs_without_guardduty" {
  command = plan

  assert {
    condition     = output.guardduty_bucket_name == null && output.guardduty_batch_replication_role_arn == null && length(module.guardduty_landing) == 0
    error_message = "writers.guardduty が無いのに、GuardDuty の受けの Bucket か Batch Replication の role を置いています。"
  }
}

# README「公開契約」の固定の名前。入力だけから決まるので作成の plan で読む。
run "fixed_names" {
  command = plan

  assert {
    condition     = output.kms_alias_name == "alias/tabp-log-archive-audit"
    error_message = "kms_alias_name が alias/<project>-<env>-audit になっていません。Config の配信元のアカウントが鍵を引く名前です。"
  }

  assert {
    condition     = output.kms_alias_name == module.archive_key.alias_name
    error_message = "kms_alias_name が証跡の鍵の alias を返していません。"
  }

  assert {
    condition     = output.bucket_arn == "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
    error_message = "bucket_arn が plan の時点で arn:<partition>:s3:::<project>-<env>-audit-<account>-<region>-an になっていません。"
  }
}
