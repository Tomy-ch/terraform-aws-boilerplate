# trail.tf を外すときに、このファイルごと外す。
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

override_resource {
  target = module.security_tooling.module.organization_trail.aws_cloudtrail.this
  values = { arn = "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-organization" }
}

# mock の provider からは import できないので、main.tf の Macie の session の取り込み先を override する。
override_resource {
  target = module.security_tooling.module.macie.aws_macie2_account.this
}

run "trail" {
  command = apply

  assert {
    condition     = module.security_tooling.trail_arn == "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-organization"
    error_message = "reference の組織の trail の ARN が、出力 trail_arn に出ていません。"
  }
}
