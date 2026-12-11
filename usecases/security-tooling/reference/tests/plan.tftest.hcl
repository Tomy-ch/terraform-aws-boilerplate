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

override_resource {
  target = module.security_tooling.module.log_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.security_tooling.module.finding_dlq_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.security_tooling.module.cloudtrail_logs.aws_iam_role.this
  values = { arn = "arn:aws:iam::123456789012:role/tabp-security-sec-cloudtrail-logs" }
}

override_resource {
  target = module.security_tooling.module.config_aggregator.aws_iam_role.this
  values = { arn = "arn:aws:iam::123456789012:role/tabp-security-sec-config-org" }
}

override_resource {
  target = module.security_tooling.module.log_group.aws_cloudwatch_log_group.this
  values = { arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-security-sec-cloudtrail-logs" }
}

# mock の provider からは import できないので、main.tf の Macie の session の取り込み先を override する。
override_resource {
  target = module.security_tooling.module.macie.aws_macie2_account.this
}

run "reference_applies" {
  command = apply

  assert {
    condition     = module.security_tooling.log_group_arn == "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-security-sec-cloudtrail-logs"
    error_message = "reference の Log Group の ARN が <project>-security-sec-cloudtrail-logs の形になっていません。"
  }
}

run "macie_session_import_ids" {
  command = plan

  assert {
    condition     = local.macie_account_import_ids == { "ap-northeast-1" = "123456789012@ap-northeast-1", "us-east-1" = "123456789012@us-east-1" }
    error_message = "取り込む Macie の session の ID が、使うリージョンごとの <このアカウントの ID>@<リージョン> になっていません。"
  }
}
