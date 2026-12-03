# root が ops-notification に渡す permissions boundary の ARN を、deployment-identity の permissions_boundary_arns と
# 同じ名前の規則（<project>-<env>-ci-boundary-<usecase>）で固定する。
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
    defaults = { insecure_value = "{\"log-archive\":\"111111111111\",\"security\":\"333333333333\"}" }
  }
  mock_data "aws_iam_role" {
    defaults = {
      path = "/aws-service-role/management.chatbot.amazonaws.com/"
      arn  = "arn:aws:iam::123456789012:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot"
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
    condition     = output.ops_notification_permissions_boundary_arn == "arn:aws:iam::123456789012:policy/tabp-log-archive-ci-boundary-ops-notification"
    error_message = "permissions boundary の ARN が <project>-<env>-ci-boundary-ops-notification の規則と違います。"
  }
}

run "audit_evidence_writers" {
  command = plan

  assert {
    condition = local.audit_evidence_writers == {
      cloudtrail_organization_trail = {
        trail_name         = "tabp-organization"
        owner_account_id   = "222222222222"
        creator_account_id = "333333333333"
        organization_id    = "o-abcdefghij"
        region             = "ap-northeast-1"
      }
      config_source_accounts = ["222222222222", "333333333333", "111111111111"]
    }
    error_message = "audit-evidence の書き手が、組織の trail の名前 tabp-organization と、組織の読み取りから得た管理アカウント・組織・リージョンと、共有のアカウントの ID の一覧の security（trail を作るアカウント）と、Config を配信する管理・security・log-archive のアカウントになっていません。"
  }

  # ほかのメンバーの ID は、管理アカウントが共有する一覧を完全な ARN で読む（repository-wide/ADR-0605 決定5）。
  assert {
    condition     = data.aws_ssm_parameter.account_ids.name == "arn:aws:ssm:ap-northeast-1:222222222222:parameter/tabp/organization-baseline/account-ids"
    error_message = "アカウントの ID の一覧の parameter を、管理アカウントの完全な ARN で読んでいません。"
  }

  assert {
    condition     = module.audit_evidence.kms_alias_name == "alias/tabp-log-archive-audit"
    error_message = "audit-evidence が log-archive の env で呼ばれていません。"
  }
}
