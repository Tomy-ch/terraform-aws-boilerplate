# root が各 usecase に渡す permissions boundary の ARN を、deployment-identity の permissions_boundary_arns と
# 同じ名前の規則（<project>-<env>-ci-boundary-<usecase>）で固定し、組織とアカウントの一覧から組む値の配線も固定する。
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
  mock_data "aws_organizations_organization" {
    defaults = { id = "o-abcdefghij", master_account_id = "222222222222" }
  }
  mock_data "aws_ssm_parameter" {
    defaults = { insecure_value = "{\"log-archive\":\"111111111111\",\"security\":\"123456789012\"}" }
  }
  mock_data "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789" }
  }
  mock_data "aws_iam_role" {
    defaults = {
      path = "/aws-service-role/management.chatbot.amazonaws.com/"
      arn  = "arn:aws:iam::123456789012:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot"
    }
  }
}

# mock の provider からは import できないので、imports.tf の取り込み先を override する。取り込む値は trail の設定から組まれるので、
# 設定が参照する Log Group と role の ARN を plan で既知にする。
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
  target          = module.security_tooling.module.log_group.aws_cloudwatch_log_group.this
  override_during = plan
  values          = { arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-security-sec-cloudtrail-logs" }
}

override_resource {
  target = module.security_tooling.module.organization_trail.aws_cloudtrail.this
}

override_resource {
  target = module.security_tooling.module.macie.aws_macie2_account.this
}

# account-baseline の配線は account_baseline_wiring.tftest.hcl が見る。
override_data {
  target = data.aws_ssm_parameter.security_contact
  values = { value = "{}" }
}

override_module {
  target = module.account_baseline
}

# security の ops-notification の Topic の ARN を作成の plan で決める。security-tooling の alarm と、GuardDuty の finding の通知の
# target の precondition が、渡された Topic が同じリージョンとアカウントであることをこの値で見る（us-east-1 の Topic を渡すと落ちる）。
override_resource {
  target          = module.ops_notification.module.sns.aws_sns_topic.this
  override_during = plan
  values          = { arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-security-ops-notification" }
}

override_resource {
  target          = module.ops_notification.module.us_east_1_topic.aws_sns_topic.this
  override_during = plan
  values          = { arn = "arn:aws:sns:us-east-1:123456789012:tabp-security-ops-notification-us-east-1" }
}

run "boundary_arn_follows_the_naming_rule" {
  command = plan

  assert {
    condition     = output.ops_notification_permissions_boundary_arn == "arn:aws:iam::123456789012:policy/tabp-security-ci-boundary-ops-notification"
    error_message = "permissions boundary の ARN が <project>-<env>-ci-boundary-ops-notification の規則と違います。"
  }
}

run "security_tooling_wiring" {
  command = plan

  assert {
    condition     = output.security_tooling_permissions_boundary_arn == "arn:aws:iam::123456789012:policy/tabp-security-ci-boundary-security-tooling"
    error_message = "security-tooling の permissions boundary の ARN が <project>-<env>-ci-boundary-security-tooling の規則と違います。"
  }

  assert {
    condition = [
      data.aws_ssm_parameter.account_ids.name,
      data.aws_kms_key.archive.key_id,
      local.log_archive_account_id,
      ] == [
      "arn:aws:ssm:ap-northeast-1:222222222222:parameter/tabp/organization-baseline/account-ids",
      "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-log-archive-audit",
      "111111111111",
    ]
    error_message = "アカウントの ID の一覧を管理アカウントの完全な ARN で読み、audit-evidence の鍵を log-archive の alias の ARN から引いていません。"
  }

  assert {
    condition     = local.archive == { bucket_name = "tabp-log-archive-audit-111111111111-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789" }
    error_message = "組織の trail の配信先が、audit-evidence の公開契約の Bucket の名前と、alias から引いた鍵の ARN になっていません。"
  }

  assert {
    condition     = local.dlq_reader_permission_set_name == "tabp-terraform-plan"
    error_message = "dead-letter queue の読み手に渡す permission set の名前が、tabp-terraform-plan ではありません。"
  }

  assert {
    condition     = local.audit_reader_permission_set_name == "tabp-audit-reader"
    error_message = "調査用の role を引き受けてよい permission set の名前が、tabp-audit-reader ではありません。"
  }

  assert {
    condition     = local.organization_trail_arn == "arn:aws:cloudtrail:ap-northeast-1:222222222222:trail/tabp-organization"
    error_message = "取り込む組織の trail の ARN が、組織の管理アカウントの ID を持つ tabp-organization の ARN になっていません。"
  }

  assert {
    condition     = local.macie_account_import_ids == { "ap-northeast-1" = "123456789012@ap-northeast-1", "us-east-1" = "123456789012@us-east-1" }
    error_message = "取り込む Macie の session の ID が、使うリージョンごとの <このアカウントの ID>@<リージョン> になっていません。"
  }
}
