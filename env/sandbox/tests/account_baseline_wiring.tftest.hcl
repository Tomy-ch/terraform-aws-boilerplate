# sandbox の root が account-baseline を env sandbox で呼ぶことを、alias の名前で固定する。sandbox で Config を置かないことは
# account-baseline の Contract Test が、代替の連絡先の形は入力の検査が見る。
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
}

override_data {
  target = data.aws_ssm_parameter.security_contact
  values = {
    value = "{\"name\":\"Security Team\",\"title\":\"Security\",\"email_address\":\"security@example.com\",\"phone_number\":\"+81 3 0000 0000\"}"
  }
}

run "sandbox_has_alias" {
  command = plan

  assert {
    condition     = module.account_baseline.account_alias == "tabp-sandbox-123456789012"
    error_message = "sandbox の account alias が tabp-sandbox-<アカウントの ID> になっていません（account-baseline/ADR-0104）。"
  }
}
