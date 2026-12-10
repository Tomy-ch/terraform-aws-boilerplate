# root が名前の規則から組んだ ARN（ops-notification と image-registry の permissions boundary、image-registry の鍵の管理の
# role、OIDC provider）が、送り側の deployment-identity の output と一致することを、両方を同じテストで走らせて確かめる
# （ADR-0102 決定16 のただし書き）。deployment-identity の入力は identity root（env/dev/identity）と同じ project と env にする。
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

run "sender" {
  command = plan

  module {
    source = "../../usecases/deployment-identity"
  }

  variables {
    project = "tabp"
    env     = "dev"
    github = {
      owner         = "Tomy-ch"
      owner_id      = "182787471"
      repository    = "terraform-aws-boilerplate"
      repository_id = "1370808564"
    }
    state_bucket_arn        = "arn:aws:s3:::tabp-dev-tfstate-111111111111-ap-northeast-1-an"
    state_key_arn           = "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn          = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-12ab-34cd-56ef-1234567890ab"
    plan_output_bucket_arn  = "arn:aws:s3:::tabp-dev-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn = "arn:aws:s3:::tabp-dev-tfapply-111111111111-ap-northeast-1-an"
    break_glass_arns        = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  }
}

run "receiver_matches_the_sender" {
  command = plan

  assert {
    condition     = output.ops_notification_permissions_boundary_arn == run.sender.permissions_boundary_arns["ops-notification"]
    error_message = "root が組んだ permissions boundary の ARN が、deployment-identity の permissions_boundary_arns[\"ops-notification\"] と一致しません。"
  }

  assert {
    condition     = output.image_registry_permissions_boundary_arn == run.sender.permissions_boundary_arns["image-registry"]
    error_message = "root が組んだ permissions boundary の ARN が、deployment-identity の permissions_boundary_arns[\"image-registry\"] と一致しません。"
  }

  assert {
    condition     = output.image_registry_manager_role_arn == run.sender.apply_role_arn
    error_message = "root が組んだ image-registry の鍵の管理の role の ARN が、deployment-identity の apply_role_arn と一致しません。"
  }

  assert {
    condition     = output.github_oidc_provider_arn == run.sender.github_oidc_provider_arn
    error_message = "root が組んだ OIDC provider の ARN が、deployment-identity の github_oidc_provider_arn と一致しません。"
  }
}
