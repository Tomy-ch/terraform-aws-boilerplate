# root が ops-notification に渡す permissions boundary の ARN を、deployment-identity の permissions_boundary_arns と
# 同じ名前の規則（<project>-<env>-ci-boundary-<usecase>）で固定し、組織とアカウントの一覧から組む値の配線も固定する。
# 管理アカウントと log-archive は同じ ID にしてあり、この2つの取り違えは見分けない。log-archive の ID を apply する
# アカウントや管理アカウントと取り違えないことは account_baseline_wiring.tftest.hcl が見る。
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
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
    defaults = { insecure_value = "{\"log-archive\":\"222222222222\",\"dev\":\"111111111111\"}" }
  }
  mock_data "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  }
  mock_data "aws_iam_role" {
    defaults = {
      path = "/aws-service-role/management.chatbot.amazonaws.com/"
      arn  = "arn:aws:iam::111111111111:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot"
    }
  }
}

# account-baseline の配線は account_baseline_wiring.tftest.hcl が見る。
override_data {
  target = data.aws_ssm_parameter.security_contact
  values = { value = "{}" }
}

override_module {
  target = module.account_baseline
}

run "boundary_arn_follows_the_naming_rule" {
  command = plan

  assert {
    condition     = output.ops_notification_permissions_boundary_arn == "arn:aws:iam::111111111111:policy/tabp-dev-ci-boundary-ops-notification"
    error_message = "permissions boundary の ARN が <project>-<env>-ci-boundary-ops-notification の規則と違います。"
  }
}

run "account_ids_wiring" {
  command = plan

  assert {
    condition = [
      data.aws_ssm_parameter.account_ids.name,
      data.aws_kms_key.archive.key_id,
      local.log_archive_account_id,
      ] == [
      "arn:aws:ssm:ap-northeast-1:222222222222:parameter/tabp/organization-baseline/account-ids",
      "arn:aws:kms:ap-northeast-1:222222222222:alias/tabp-log-archive-audit",
      "222222222222",
    ]
    error_message = "アカウントの ID の一覧を管理アカウントの完全な ARN で読み、audit-evidence の鍵を log-archive の alias の ARN から引いていません。"
  }
}
