# provider の region が us-east-1 のとき、target が入力の Topic を向き、dead-letter queue の ARN と読み手の文が us-east-1 に従う。
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

override_resource {
  target = module.log_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.finding_dlq_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:us-east-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.cloudtrail_logs.aws_iam_role.this
  values = { arn = "arn:aws:iam::123456789012:role/t4bp-security-sec-cloudtrail-logs" }
}

override_resource {
  target = module.config_aggregator.aws_iam_role.this
  values = { arn = "arn:aws:iam::123456789012:role/t4bp-security-sec-config-org" }
}

override_resource {
  target = module.log_group.aws_cloudwatch_log_group.this
  values = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs" }
}

variables {
  project                        = "t4bp"
  archive                        = { bucket_name = "t4bp-log-archive-audit-222222222222-us-east-1-an", kms_key_arn = "arn:aws:kms:us-east-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  finding_export_bucket_name     = "t4bp-log-archive-audit-gd-222222222222-us-east-1-an"
  permissions_boundary_arn       = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  log_retention_days             = 400
  notify_topic_arn               = "arn:aws:sns:us-east-1:123456789012:t4bp-security-ops-notification"
  dlq_reader_permission_set_name = "t4bp-terraform-plan"
}

run "provider_region_us_east_1" {
  command = apply

  assert {
    condition     = [module.finding_notification.topic_arn, module.finding_notification.queue_arn] == ["arn:aws:sns:us-east-1:123456789012:t4bp-security-ops-notification", "arn:aws:sqs:us-east-1:123456789012:t4bp-security-sec-guardduty-dlq"]
    error_message = "provider の region が us-east-1 のとき、target が入力の Topic を向いていないか、dead-letter queue が us-east-1 の ARN になっていません。"
  }

  assert {
    condition = [for s in jsondecode(module.finding_dlq_key.key_policy).Statement : [s.Condition.StringEquals["kms:ViaService"], s.Condition.ArnLike["aws:PrincipalArn"]] if s.Sid == "PermissionSetsViaSqsRead0"] == [[
      "sqs.us-east-1.amazonaws.com",
      "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_t4bp-terraform-plan_*",
    ]]
    # us-east-1 の IAM Identity Center の role は、path にリージョンを持たない（modules/kms）。
    error_message = "読み手の文の kms:ViaService と permission set の role の pattern が、provider の region に従っていません。"
  }
}

run "finding_export_us_east_1" {
  command = plan

  assert {
    condition     = module.finding_export.regions == toset(["us-east-1"])
    error_message = "provider の region が us-east-1 のとき、書き出し先のリージョンが us-east-1 だけになっていません。"
  }
}
