# log-archive の root は、自分の Config の配信先を同じ root の audit-evidence の出力から受ける。名前の規則で組んで
# alias から引くと、Bucket Policy と Key Policy の更新を待たずに delivery channel が作られうる。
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
    defaults = { insecure_value = "{\"log-archive\":\"111111111111\",\"security\":\"333333333333\",\"dev\":\"111111111111\",\"stg\":\"222222222222\",\"prd\":\"111111111111\"}" }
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

# 名前の規則からは組めない値にする。規則で組む形へ戻すと、この値と一致しなくなって落ちる。
override_module {
  target = module.audit_evidence
  outputs = {
    config_bucket_name = "audit-evidence-config-bucket-output"
    kms_key_arn        = "arn:aws:kms:ap-northeast-1:999999999999:key/99999999-9999-9999-9999-999999999999"
  }
}

override_data {
  target = data.aws_ssm_parameter.security_contact
  values = {
    value = "{\"name\":\"Security Team\",\"title\":\"Security\",\"email_address\":\"security@example.com\",\"phone_number\":\"+81 3 0000 0000\"}"
  }
}

run "config_delivery_is_the_audit_evidence_output" {
  command = plan

  assert {
    condition = output.config_delivery == {
      bucket_name = "audit-evidence-config-bucket-output"
      kms_key_arn = "arn:aws:kms:ap-northeast-1:999999999999:key/99999999-9999-9999-9999-999999999999"
    }
    error_message = "account-baseline に渡す Config の配信先が、audit-evidence の config_bucket_name と kms_key_arn の出力になっていません。"
  }

  assert {
    condition     = contains(local.audit_evidence_writers.config_source_accounts, "111111111111")
    error_message = "このアカウント自身が、audit-evidence の Config の配信元に入っていません。Bucket Policy が自分の配信を受けません。"
  }
}
