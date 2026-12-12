# 組織の外部アクセスの analyzer を、使うリージョン（repository-wide/ADR-0209 決定8）に1つずつ、固定の名前で置くこと
# （security-tooling/ADR-0303）。値の形は internal/access-analyzer の Unit Test が見る。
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

# 取り違えが見えるよう、reference とは別の値を渡す。
variables {
  project                    = "t4bp"
  archive                    = { bucket_name = "t4bp-log-archive-audit-123456789012-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:123456789012:key/abcdef01-2345-6789-abcd-ef0123456789" }
  finding_export_bucket_name = "t4bp-log-archive-audit-gd-123456789012-ap-northeast-1-an"
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  log_retention_days         = 400
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
}

run "used_regions" {
  command = plan

  assert {
    condition = module.access_analyzer.analyzers == {
      "ap-northeast-1" = { name = "t4bp-organization-external", type = "ORGANIZATION" }
      "us-east-1"      = { name = "t4bp-organization-external", type = "ORGANIZATION" }
    }
    error_message = "analyzer が、provider の region と us-east-1 にちょうど1つずつ、名前 <project>-organization-external の ORGANIZATION として置かれていません。"
  }

  assert {
    condition     = toset(keys(module.access_analyzer.analyzers)) == output.macie_regions
    error_message = "analyzer を置くリージョンが、Macie を置く使うリージョンと違います。"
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
    condition     = keys(module.access_analyzer.analyzers) == ["us-east-1"]
    error_message = "provider の region が us-east-1 のとき、analyzer が us-east-1 にだけ置かれていません。"
  }
}

run "home_eu_west_1" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "eu-west-1" }
  }

  assert {
    condition     = keys(module.access_analyzer.analyzers) == ["eu-west-1", "us-east-1"]
    error_message = "provider の region が eu-west-1 のとき、analyzer が eu-west-1 と us-east-1 に置かれていません。"
  }
}

# project の上限（35文字）でも、名前は analyzer の名前の上限（255文字）に収まる。
run "longest_project" {
  command = plan

  variables {
    project = "abcdefghijklmnopqrstuvwxyz012345678"
  }

  assert {
    condition     = module.access_analyzer.analyzers == { for r in ["ap-northeast-1", "us-east-1"] : r => { name = "abcdefghijklmnopqrstuvwxyz012345678-organization-external", type = "ORGANIZATION" } }
    error_message = "project が 35 文字のとき、analyzer の名前が <project>-organization-external になっていません。"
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
