# Macie の組織の設定と security の Macie の session（security-tooling/ADR-0403）。
mock_provider "aws" {}

variables {
  regions = ["ap-northeast-1", "us-east-1"]
}

run "organization_configuration" {
  command = plan

  assert {
    condition = jsonencode({
      for r, c in aws_macie2_organization_configuration.this : r => [c.region, c.auto_enable]
      }) == jsonencode({
      "ap-northeast-1" = ["ap-northeast-1", true]
      "us-east-1"      = ["us-east-1", true]
    })
    error_message = "組織の設定が、regions の各リージョンに1つずつ、そのリージョンで auto_enable = true で置かれていません。"
  }

  assert {
    condition     = output.regions == toset(["ap-northeast-1", "us-east-1"])
    error_message = "出力 regions が、組織の設定を置いたリージョンの集合になっていません。"
  }
}

run "account" {
  command = plan

  assert {
    condition     = { for r, a in aws_macie2_account.this : r => a.region } == { "ap-northeast-1" = "ap-northeast-1", "us-east-1" = "us-east-1" }
    error_message = "security の Macie の session が、regions の各リージョンに1つずつ置かれていません。"
  }
}

run "single_region" {
  command = plan

  variables {
    regions = ["us-east-1"]
  }

  assert {
    condition     = keys(aws_macie2_organization_configuration.this) == ["us-east-1"] && keys(aws_macie2_account.this) == ["us-east-1"]
    error_message = "regions が us-east-1 だけのとき、組織の設定と session が us-east-1 にだけ置かれていません。"
  }
}

run "three_regions" {
  command = plan

  variables {
    regions = ["ap-south-1", "eu-west-1", "us-east-1"]
  }

  assert {
    condition     = { for r, c in aws_macie2_organization_configuration.this : r => c.region } == { "ap-south-1" = "ap-south-1", "eu-west-1" = "eu-west-1", "us-east-1" = "us-east-1" }
    error_message = "組織の設定が、regions の3つのリージョンにちょうど1つずつ、そのリージョンで置かれていません。"
  }

  assert {
    condition     = { for r, a in aws_macie2_account.this : r => a.region } == { "ap-south-1" = "ap-south-1", "eu-west-1" = "eu-west-1", "us-east-1" = "us-east-1" }
    error_message = "session が、regions の3つのリージョンにちょうど1つずつ、そのリージョンで置かれていません。"
  }
}

run "empty_regions" {
  command = plan

  variables {
    regions = []
  }

  expect_failures = [var.regions]
}

run "invalid_region" {
  command = plan

  variables {
    regions = ["ap-northeast-1", "US-EAST-1"]
  }

  expect_failures = [var.regions]
}
