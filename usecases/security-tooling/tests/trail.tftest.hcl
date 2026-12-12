# trail.tf を外すときに、このファイルごと外す（README の失敗の表）。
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
  target = module.log_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.finding_dlq_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab" }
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
  values = { arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs" }
}

override_resource {
  target = module.organization_trail.aws_cloudtrail.this
  values = { arn = "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/t4bp-organization" }
}

variables {
  project                    = "t4bp"
  archive                    = { bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  finding_export_bucket_name = "t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  log_retention_days         = 400
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
}

# trail の名前は audit-evidence の公開契約の <project>-organization（Bucket Policy と Key Policy の aws:SourceArn）。
run "trail_wiring" {
  command = apply

  assert {
    condition     = [module.organization_trail.trail_name, output.trail_arn] == ["t4bp-organization", "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/t4bp-organization"]
    error_message = "組織の trail の名前が <project>-organization になっていないか、出力 trail_arn が組織の trail の ARN になっていません。"
  }

  # trail.tf が archive と、このユースケースの Log Group と role を取り違えずに渡すこと。
  assert {
    condition = module.organization_trail.delivery == {
      s3_bucket_name             = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an"
      kms_key_id                 = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789"
      cloud_watch_logs_group_arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs:*"
      cloud_watch_logs_role_arn  = "arn:aws:iam::123456789012:role/t4bp-security-sec-cloudtrail-logs"
    }
    error_message = "組織の trail の配信先と配送先が、入力 archive の Bucket と鍵と、このユースケースの Log Group（:* 付き）と role になっていません。"
  }
}
