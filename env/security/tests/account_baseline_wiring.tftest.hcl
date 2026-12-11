# root が account-baseline に渡す Config の配信先を、log-archive のアカウントの ID と audit-evidence の固定の名前の規則
# から組むことと、鍵の ARN を保管庫の鍵の alias の ARN から引くことを固定する。代替の連絡先の形は account-baseline の入力の検査が見る。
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
  mock_data "aws_regions" {
    defaults = { names = ["ap-northeast-1", "us-east-1"] }
  }
  mock_resource "aws_iam_service_linked_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig" }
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

override_data {
  target = data.aws_ssm_parameter.security_contact
  values = {
    value = "{\"name\":\"Security Team\",\"title\":\"Security\",\"email_address\":\"security@example.com\",\"phone_number\":\"+81 3 0000 0000\"}"
  }
}

run "config_delivery_follows_the_audit_evidence_names" {
  command = plan

  assert {
    condition     = output.config_delivery.bucket_name == "tabp-log-archive-audit-cfg-111111111111-ap-northeast-1-an"
    error_message = "Config の配信先の Bucket の名前が、audit-evidence の受けの Bucket の <project>-log-archive-audit-cfg-<log-archive のアカウント>-<region>-an と違います。"
  }

  assert {
    condition     = data.aws_kms_key.archive.key_id == "arn:aws:kms:ap-northeast-1:111111111111:alias/tabp-log-archive-audit"
    error_message = "鍵を、log-archive のアカウントの alias/<project>-log-archive-audit から引いていません。"
  }

  assert {
    condition     = output.config_delivery.kms_key_arn == data.aws_kms_key.archive.arn
    error_message = "account-baseline に、alias から DescribeKey で引いた鍵の ARN を渡していません。"
  }

  assert {
    condition     = output.config_delivery.kms_key_arn == "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789"
    error_message = "account-baseline に渡す鍵の ARN が、DescribeKey の結果と違います。"
  }
}
