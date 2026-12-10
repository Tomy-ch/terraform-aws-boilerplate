mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_regions" {
    defaults = { names = ["ap-northeast-1", "us-east-1"] }
  }
  mock_resource "aws_iam_service_linked_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig" }
  }
}

variables {
  project = "tabp"
  env     = "dev"
  config_delivery = {
    bucket_name = "tabp-log-archive-audit-evidence-210987654321-ap-northeast-1-an"
    kms_key_arn = "arn:aws:kms:ap-northeast-1:210987654321:key/11111111-2222-3333-4444-555555555555"
  }
  config_history_retention_days = 2557
  security_contact = {
    name          = "Security Team"
    title         = "Security"
    email_address = "security@example.com"
    phone_number  = "+81 3 0000 0000"
  }
}

run "workload_account" {
  command = plan

  assert {
    condition     = length(module.regional_controls.regions) == 17 && contains(module.regional_controls.regions, "ap-northeast-1") && !contains(module.regional_controls.regions, "af-south-1")
    error_message = "リージョンごとの設定が、aws の partition の既定で有効な17のリージョンに置かれていません。"
  }

  assert {
    condition     = length(module.config_recorder) == 1 && module.config_recorder[0].recorders["ap-northeast-1"] && length([for k, v in module.config_recorder[0].recorders : k if v]) == 1
    error_message = "Config の recorder が置かれていないか、グローバルな resource を記録するのが provider のリージョンだけになっていません。"
  }

  assert {
    condition     = length(module.config_recorder) == 1 && sort(keys(module.config_recorder[0].recorders)) == tolist(["ap-northeast-1", "us-east-1"])
    error_message = "Config の recorder が、使うリージョン（provider のリージョンと us-east-1）のちょうど2つに置かれていません。"
  }

  assert {
    condition     = module.config_recorder[0].delivery[0].bucket_name == var.config_delivery.bucket_name && module.config_recorder[0].delivery[0].kms_key_arn == var.config_delivery.kms_key_arn
    error_message = "config_delivery が Config の配信先に渡っていません。"
  }

  assert {
    condition     = module.account_controls.password_policy_count == 1
    error_message = "管理アカウントの外で、IAM の password policy を置いていません。"
  }

  assert {
    condition     = length(module.registry_scanning) == 1 && sort(keys(module.registry_scanning[0].configurations)) == tolist(["ap-northeast-1", "us-east-1"])
    error_message = "registry のスキャンの設定が、使うリージョン（provider のリージョンと us-east-1）のちょうど2つに置かれていません（account-baseline/ADR-0105 決定2）。"
  }
}

run "sandbox_has_no_config" {
  command = plan

  variables {
    env                           = "sandbox"
    config_delivery               = null
    config_history_retention_days = null
  }

  assert {
    condition     = length(module.config_recorder) == 0
    error_message = "sandbox に AWS Config を置いています（#86、account-baseline/ADR-0102）。"
  }

  assert {
    condition     = length(module.regional_controls.regions) == 17
    error_message = "sandbox でも、リージョンごとの設定は置かなければなりません。"
  }

  assert {
    condition     = module.account_controls.password_policy_count == 1
    error_message = "sandbox に IAM の password policy を置いていません。"
  }

  assert {
    condition     = module.account_controls.account_alias == "tabp-sandbox-123456789012"
    error_message = "sandbox の account alias が <project>-sandbox-<アカウントの ID> になっていません（account-baseline/ADR-0104）。"
  }
}

run "alias_only_in_sandbox" {
  command = plan

  assert {
    condition     = module.account_controls.account_alias == null
    error_message = "sandbox の外に account alias を置いています（account-baseline/ADR-0104）。"
  }
}

run "management_account_has_no_password_policy" {
  command = plan

  variables {
    env = "admin"
  }

  assert {
    condition     = module.account_controls.password_policy_count == 0
    error_message = "管理アカウントに password policy を置いています（organization-baseline の break-glass が持つ）。"
  }

  assert {
    condition     = length(module.config_recorder) == 1
    error_message = "管理アカウントに AWS Config を置いていません。"
  }

  assert {
    condition     = length(module.registry_scanning) == 0
    error_message = "管理アカウントに registry のスキャンの設定を置いています（Inspector の範囲の外。account-baseline/ADR-0105 決定2）。"
  }
}

run "unsupported_partition" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-iso" }
  }

  expect_failures = [data.aws_partition.current]
}

run "every_other_env_has_config_and_password_policy" {
  command = plan

  variables {
    env = "security"
  }

  assert {
    condition     = length(module.config_recorder) == 1 && module.account_controls.password_policy_count == 1
    error_message = "security に AWS Config か password policy を置いていません。"
  }

  assert {
    condition     = length(module.registry_scanning) == 1 && sort(keys(module.registry_scanning[0].configurations)) == tolist(["ap-northeast-1", "us-east-1"])
    error_message = "security の使うリージョン（ap-northeast-1 と us-east-1）に、registry のスキャンの設定が置かれていません。"
  }
}

# Config の除外を Inspector の対象判定に流用すると、このケースが落ちる（account-baseline/ADR-0105 決定2）。
run "sandbox_has_registry_scanning" {
  command = plan

  variables {
    env                           = "sandbox"
    config_delivery               = null
    config_history_retention_days = null
  }

  assert {
    condition     = length(module.registry_scanning) == 1 && sort(keys(module.registry_scanning[0].configurations)) == tolist(["ap-northeast-1", "us-east-1"])
    error_message = "sandbox の使うリージョンに、registry のスキャンの設定が置かれていません。"
  }
}

run "us_gov_partition" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-us-gov" }
  }

  expect_failures = [data.aws_partition.current]
}

# sandbox で Config を置かないのは env による。値を渡しても置かない（account-baseline/ADR-0102）。
run "sandbox_ignores_config_values" {
  command = plan

  variables {
    env = "sandbox"
  }

  assert {
    condition     = length(module.config_recorder) == 0
    error_message = "sandbox で Config の入力に値を渡すと、AWS Config を置いています（account-baseline/ADR-0102）。"
  }
}

run "sandbox_project_at_the_alias_limit" {
  command = plan

  variables {
    env                           = "sandbox"
    project                       = join("", [for i in range(42) : "a"])
    config_delivery               = null
    config_history_retention_days = null
  }

  assert {
    condition     = length(module.account_controls.account_alias) == 63
    error_message = "42文字の project の sandbox で、63文字の account alias を組んでいません。"
  }
}

# 43文字の project が落ちることは、子の precondition を usecase の run から expect_failures で名指せないので、
# internal/account-controls の alias_too_long が64文字の alias で見る。

# 使うリージョンは provider のリージョンから組む。東京の外の home でも、recorder は home と us-east-1 にだけ置く。
run "recorder_follows_provider_region" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "eu-west-1" }
  }

  override_data {
    target = module.config_recorder[0].data.aws_region.home
    values = { region = "eu-west-1" }
  }

  assert {
    condition     = jsonencode(module.config_recorder[0].recorders) == jsonencode({ "eu-west-1" = true, "us-east-1" = false })
    error_message = "provider のリージョンが eu-west-1 のとき、Config の recorder が eu-west-1 と us-east-1 だけに置かれ、グローバルな記録が eu-west-1 に無ければなりません。"
  }

  assert {
    condition     = sort(keys(module.registry_scanning[0].configurations)) == tolist(["eu-west-1", "us-east-1"])
    error_message = "provider のリージョンが eu-west-1 のとき、registry のスキャンの設定が eu-west-1 と us-east-1 だけに置かれていません。"
  }
}
