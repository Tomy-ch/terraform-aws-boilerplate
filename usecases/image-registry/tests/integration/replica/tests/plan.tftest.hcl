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
  mock_data "aws_kms_alias" {
    defaults = {
      target_key_arn = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
      target_key_id  = "1234abcd-12ab-34cd-56ef-1234567890ab"
    }
  }
}

variables {
  project                  = "itirab"
  integration_role_arn     = "arn:aws:iam::123456789012:role/tabp-sandbox-ci-integration"
  permissions_boundary_arn = "arn:aws:iam::123456789012:policy/tabp-sandbox-ci-integration-boundary"
}

run "names_follow_the_replica_project" {
  command = plan

  assert {
    condition = [output.api_repository_name, output.worker_repository_name, output.api_publisher_role_name, output.worker_publisher_role_name] == [
      "itirab-sandbox/api", "itirab-sandbox/worker", "itirab-sandbox-ecr-publish-api", "itirab-sandbox-ecr-publish-worker",
    ]
    error_message = "repository と push の role の名前の output が、期待残存の宣言の名前（<project>-sandbox/<論理名>、<project>-sandbox-ecr-publish-<論理名>）と違います。"
  }

  assert {
    condition     = data.aws_kms_alias.ecr.name == "alias/itirab-sandbox-ecr"
    error_message = "鍵を引く alias の名前が、ユースケースの付ける名前と違います。"
  }
}

run "makes_two_repositories" {
  command = plan

  assert {
    condition     = sort(keys(module.image_registry.repositories)) == tolist(["api", "worker"]) && sort(keys(module.image_registry.publisher_role_arns)) == tolist(["api", "worker"])
    error_message = "複製の repository と push の role が、論理名 api と worker の2つずつではありません。"
  }
}

run "rejects_a_project_outside_the_prefix" {
  command = plan

  variables {
    project = "itsbab"
  }

  expect_failures = [var.project]
}

run "rejects_a_role_other_than_the_integration_role" {
  command = plan

  variables {
    integration_role_arn = "arn:aws:iam::123456789012:role/tabp-sandbox-ci-apply"
  }

  expect_failures = [var.integration_role_arn]
}
