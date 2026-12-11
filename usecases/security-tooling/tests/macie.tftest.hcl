# Macie の組織の設定と security の Macie の session を、使うリージョン（repository-wide/ADR-0209）に置くこと
# （security-tooling/ADR-0403）と、出力 macie_regions の契約。値の形は internal/macie の Unit Test が見る。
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
}

variables {
  project                    = "t4bp"
  archive                    = { bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  log_retention_days         = 400
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
  finding_export_bucket_name = "t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
}

run "used_regions" {
  command = plan

  assert {
    condition     = output.macie_regions == toset(["ap-northeast-1", "us-east-1"])
    error_message = "出力 macie_regions が、provider の region と us-east-1 の集合になっていません。"
  }

  assert {
    condition     = module.macie.organization_configurations == { "ap-northeast-1" = true, "us-east-1" = true } && module.macie.accounts == { "ap-northeast-1" = "ap-northeast-1", "us-east-1" = "us-east-1" }
    error_message = "組織の設定と session が、出力 macie_regions のリージョンにちょうど1つずつ置かれていません。"
  }
}

# provider の region が us-east-1 なら、使うリージョンは1つになる。
run "home_us_east_1" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "us-east-1" }
  }

  assert {
    condition     = output.macie_regions == toset(["us-east-1"])
    error_message = "provider の region が us-east-1 のとき、出力 macie_regions が us-east-1 だけになっていません。"
  }
}

# provider の region が東京でも us-east-1 でもないときも、使うリージョンはその region と us-east-1 になる。
run "home_eu_west_1" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "eu-west-1" }
  }

  assert {
    condition     = output.macie_regions == toset(["eu-west-1", "us-east-1"])
    error_message = "provider の region が eu-west-1 のとき、出力 macie_regions が eu-west-1 と us-east-1 になっていません。"
  }

  assert {
    condition     = module.macie.organization_configurations == { "eu-west-1" = true, "us-east-1" = true } && module.macie.accounts == { "eu-west-1" = "eu-west-1", "us-east-1" = "us-east-1" }
    error_message = "provider の region が eu-west-1 のとき、組織の設定と session が eu-west-1 と us-east-1 にちょうど1つずつ、そのリージョンで置かれていません。"
  }
}

# 使うリージョンの集合を持たない partition では、plan を止める。
run "unsupported_partition" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-us-gov" }
  }

  expect_failures = [data.aws_partition.current]
}
