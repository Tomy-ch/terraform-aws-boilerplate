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
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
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

# 写しと正本のずれの検査なので、実物の期待残存の宣言を読む（ADR-0702 決定17 の但し書き）。宣言の名前が、名前を返す output に
# 結び付いていること。鍵の data source は module の作成を待つので、mock の apply で値を決める。
run "outputs_match_the_declaration" {
  command = apply

  variables {
    declaration = jsondecode(file("../../../../../scripts/replica-test/expected/image-registry.json")).kinds
  }

  assert {
    condition = { for kind in ["ecr-repository", "iam-role"] : kind => { for n in var.declaration[kind].names : n.output => "itirab-${n.name}" } } == {
      ecr-repository = { api_repository_name = output.api_repository_name, worker_repository_name = output.worker_repository_name }
      iam-role       = { api_publisher_role_name = output.api_publisher_role_name, worker_publisher_role_name = output.worker_publisher_role_name }
    }
    error_message = "期待残存の宣言の repository と role の名前が、種類ごとに、同じ名前を返す output に結び付いていません。"
  }

  assert {
    condition     = { for n in var.declaration["kms-alias"].names : n.output => "alias/itirab-${n.name}" } == { kms_alias_name = output.kms_alias_name }
    error_message = "期待残存の宣言の alias の名前が、alias の名前の output に結び付いていません。"
  }

  assert {
    condition = var.declaration["kms-key"].keys == [{ arn_output = "kms_key_arn", id_output = "kms_key_id" }] && [output.kms_key_arn, output.kms_key_id, output.region] == [
      "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab", "1234abcd-12ab-34cd-56ef-1234567890ab", "ap-northeast-1",
    ]
    error_message = "鍵の ARN と ID と region の output が、alias の参照先の鍵と provider の region になっていません。"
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
