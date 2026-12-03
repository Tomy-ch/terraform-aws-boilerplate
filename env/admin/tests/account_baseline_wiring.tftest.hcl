# root が account-baseline に渡す Config の配信先を、log-archive のアカウントの ID と audit-evidence の固定の名前の規則
# から組むことと、鍵の ARN を alias の ARN から引くことを固定する。代替の連絡先の形は account-baseline の入力の検査が見る。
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
  mock_data "aws_regions" {
    defaults = { names = ["ap-northeast-1", "us-east-1"] }
  }
  mock_data "aws_iam_role" {
    defaults = {
      path = "/aws-service-role/management.chatbot.amazonaws.com/"
      arn  = "arn:aws:iam::123456789012:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot"
    }
  }
  mock_data "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ap-northeast-1:210987654321:key/11111111-2222-3333-4444-555555555555" }
  }
  mock_resource "aws_iam_service_linked_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig" }
  }
}

override_data {
  target = data.aws_ssm_parameter.account_ids
  values = {
    insecure_value = "{\"log-archive\":\"210987654321\",\"security\":\"111111111111\"}"
  }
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
    condition     = output.config_delivery.bucket_name == "tabp-log-archive-audit-cfg-210987654321-ap-northeast-1-an"
    error_message = "Config の配信先の Bucket の名前が、audit-evidence の受けの Bucket の <project>-log-archive-audit-cfg-<log-archive のアカウント>-<region>-an と違います。"
  }

  assert {
    condition     = output.config_delivery.key_alias_arn == "arn:aws:kms:ap-northeast-1:210987654321:alias/tabp-log-archive-audit"
    error_message = "鍵の alias の ARN が、log-archive のアカウントの alias/<project>-log-archive-audit と違います。"
  }

  assert {
    condition     = data.aws_kms_key.config_delivery.key_id == output.config_delivery.key_alias_arn
    error_message = "鍵の ARN を、alias の ARN から引いていません。"
  }

  assert {
    condition     = output.config_delivery.kms_key_arn == "arn:aws:kms:ap-northeast-1:210987654321:key/11111111-2222-3333-4444-555555555555"
    error_message = "account-baseline に、DescribeKey で引いた鍵の ARN を渡していません。"
  }
}
