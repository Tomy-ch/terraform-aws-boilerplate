# Policy Test の入力を作る（make tf-policy）。ARN を与える理由は conftest/plan/README.md の「入力」。
mock_provider "aws" {
  override_during = plan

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
  target          = module.security_tooling.module.log_key.aws_kms_key.this
  override_during = plan
  values = {
    arn    = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    policy = null
  }
}

override_resource {
  target          = module.security_tooling.module.finding_dlq_key.aws_kms_key.this
  override_during = plan
  values = {
    arn    = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab"
    policy = null
  }
}

override_resource {
  target          = module.security_tooling.module.cloudtrail_logs.aws_iam_role.this
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-security-sec-cloudtrail-logs" }
}

override_resource {
  target          = module.security_tooling.module.config_aggregator.aws_iam_role.this
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-security-sec-config-org" }
}

override_resource {
  target          = module.security_tooling.module.audit_reader[0].aws_iam_role.this
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-security-sec-audit-reader" }
}

override_resource {
  target          = module.security_tooling.module.log_group.aws_cloudwatch_log_group.this
  override_during = plan
  values          = { arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-security-sec-cloudtrail-logs" }
}

# reference の plan は configuration を持たないので、queue policy の親を queue の URL で見せる（plan.security_tooling_notification）。
override_resource {
  target          = module.security_tooling.module.finding_notification.aws_sqs_queue.dlq
  override_during = plan
  values          = { url = "https://sqs.ap-northeast-1.amazonaws.com/123456789012/tabp-security-sec-guardduty-dlq" }
}

# mock の provider からは import できないので、main.tf の Macie の session の取り込み先を override する。
override_resource {
  target = module.security_tooling.module.macie.aws_macie2_account.this
}

run "policy_input" {
  command = plan
}
