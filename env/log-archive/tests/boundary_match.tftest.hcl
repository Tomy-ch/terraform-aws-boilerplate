# root が組んだ permissions boundary の ARN が、送り側の deployment-identity が公開する
# permissions_boundary_arns["ops-notification"]・["audit-evidence"] と一致することを、両方を同じテストで走らせて確かめる
# （ADR-0102 決定16 のただし書き）。deployment-identity の入力は identity root（env/log-archive/identity）と同じ project と env にする。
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

run "sender" {
  command = plan

  module {
    source = "../../usecases/deployment-identity"
  }

  variables {
    project = "tabp"
    env     = "log-archive"
    github = {
      owner         = "Tomy-ch"
      owner_id      = "182787471"
      repository    = "terraform-aws-boilerplate"
      repository_id = "1370808564"
    }
    state_bucket_arn        = "arn:aws:s3:::tabp-log-archive-tfstate-123456789012-ap-northeast-1-an"
    state_key_arn           = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn          = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab"
    plan_output_bucket_arn  = "arn:aws:s3:::tabp-log-archive-tfplan-123456789012-ap-northeast-1-an"
    apply_output_bucket_arn = "arn:aws:s3:::tabp-log-archive-tfapply-123456789012-ap-northeast-1-an"
    break_glass_arns        = ["arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"]
  }
}

run "receiver_matches_the_sender" {
  command = plan

  assert {
    condition     = output.ops_notification_permissions_boundary_arn == run.sender.permissions_boundary_arns["ops-notification"]
    error_message = "root が組んだ permissions boundary の ARN が、deployment-identity の permissions_boundary_arns[\"ops-notification\"] と一致しません。"
  }

  assert {
    condition     = output.audit_evidence_permissions_boundary_arn == run.sender.permissions_boundary_arns["audit-evidence"]
    error_message = "root が組んだ permissions boundary の ARN が、deployment-identity の permissions_boundary_arns[\"audit-evidence\"] と一致しません。"
  }
}
