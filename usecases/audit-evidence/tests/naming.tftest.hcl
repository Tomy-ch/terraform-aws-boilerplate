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
  target = module.config_landing[0].aws_s3_bucket.this
  values = {
    id  = "tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
    arn = "arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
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

run "names" {
  command = plan

  assert {
    condition     = module.archive_key.alias_name == "alias/tabp-log-archive-audit"
    error_message = "証跡の鍵の alias が alias/<project>-<env>-audit になっていません。"
  }

  assert {
    condition     = module.access_log_key.alias_name == "alias/tabp-log-archive-audit-access-log"
    error_message = "アクセスログの鍵の alias が alias/<project>-<env>-audit-access-log になっていません。"
  }

  assert {
    condition     = output.bucket_arn == "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
    error_message = "保管の Bucket の名前が <project>-<env>-audit-<account>-<region>-an になっていません。"
  }
}

run "sandbox_names" {
  command = plan

  variables {
    env = "sandbox"
  }

  assert {
    condition     = output.kms_alias_name == "alias/tabp-sandbox-audit"
    error_message = "sandbox の証跡の鍵の alias が alias/<project>-<env>-audit になっていません。"
  }

  assert {
    condition     = output.bucket_arn == "arn:aws:s3:::tabp-sandbox-audit-123456789012-ap-northeast-1-an"
    error_message = "sandbox の保管の Bucket の名前が <project>-<env>-audit-<account>-<region>-an になっていません。"
  }
}

# 長すぎる名前は internal/archive-bucket と internal/landing の precondition が落とす（各 module の tests）。
# 受けの Bucket の名前は保管庫より `-cfg` の4字、`-gd` の3字長い。
run "accepts_longest_project_without_config" {
  command = plan

  variables {
    project = "tabpabcdefghij"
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
}

run "accepts_longest_project_with_config" {
  command = plan

  variables {
    project = "tabpabcdef"
  }
}

run "accepts_longest_project_with_guardduty" {
  command = plan

  variables {
    project = "tabpabcdefg"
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
}
