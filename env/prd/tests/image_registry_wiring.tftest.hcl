# image-registry の配線: env が渡す入力（論理名・repository と role の名前）と、root の output が module の戻り値をそのまま渡すこと。
# 名前の規則から組む3つの ARN の送り側との照合は boundary_match.tftest.hcl、実 plan での主体の照合は plan.image_registry が持つ。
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
    defaults = { insecure_value = "{\"log-archive\":\"222222222222\",\"prd\":\"111111111111\"}" }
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

run "wires_image_registry" {
  command = plan

  assert {
    condition     = keys(module.image_registry.repositories) == ["app"] && module.image_registry.repositories["app"].arn == "arn:aws:ecr:ap-northeast-1:111111111111:repository/tabp-prd/app"
    error_message = "image-registry の repository が tabp-prd/app の1つになっていません。"
  }

  assert {
    condition     = module.image_registry.publisher_role_arns == { app = "arn:aws:iam::111111111111:role/tabp-prd-ecr-publish-app" }
    error_message = "image-registry の push の role が tabp-prd-ecr-publish-app の1つになっていません。"
  }
}

run "forwards_image_registry_outputs" {
  command = plan

  override_module {
    target = module.image_registry
    outputs = {
      repositories = {
        app   = { arn = "arn:aws:ecr:ap-northeast-1:999999999999:repository/forwarded", url = "999999999999.dkr.ecr.ap-northeast-1.amazonaws.com/forwarded" }
        other = { arn = "arn:aws:ecr:ap-northeast-1:999999999999:repository/other", url = "999999999999.dkr.ecr.ap-northeast-1.amazonaws.com/other" }
      }
      publisher_role_arns = { app = "arn:aws:iam::999999999999:role/forwarded", other = "arn:aws:iam::999999999999:role/other" }
    }
  }

  assert {
    condition = jsonencode(output.image_registry_repositories) == jsonencode({
      app   = { arn = "arn:aws:ecr:ap-northeast-1:999999999999:repository/forwarded", url = "999999999999.dkr.ecr.ap-northeast-1.amazonaws.com/forwarded" }
      other = { arn = "arn:aws:ecr:ap-northeast-1:999999999999:repository/other", url = "999999999999.dkr.ecr.ap-northeast-1.amazonaws.com/other" }
    })
    error_message = "image_registry_repositories が module の repositories をそのまま渡していません。"
  }

  assert {
    condition     = jsonencode(output.image_registry_publisher_role_arns) == jsonencode({ app = "arn:aws:iam::999999999999:role/forwarded", other = "arn:aws:iam::999999999999:role/other" })
    error_message = "image_registry_publisher_role_arns が module の publisher_role_arns をそのまま渡していません。"
  }
}
