mock_provider "aws" {}

variables {
  regions = ["ap-northeast-1", "us-east-1"]
}

run "enhanced_continuous_for_all_repositories_per_region" {
  command = plan

  assert {
    condition     = toset(keys(aws_ecr_registry_scanning_configuration.this)) == var.regions && alltrue([for k, c in aws_ecr_registry_scanning_configuration.this : c.region == k])
    error_message = "registry のスキャンの設定が、渡したリージョンのそれぞれにちょうど1つ置かれていません。"
  }

  assert {
    condition = jsonencode(output.configurations) == jsonencode({
      for r in ["ap-northeast-1", "us-east-1"] : r => {
        scan_type = "ENHANCED"
        rules     = [{ scan_frequency = "CONTINUOUS_SCAN", filters = [{ filter = "*", filter_type = "WILDCARD" }] }]
      }
    })
    error_message = "registry のスキャンの設定が、ENHANCED・継続スキャン・filter * の規則1つになっていません（account-baseline/ADR-0105 決定1）。"
  }
}

# home が us-east-1 なら、使うリージョンは1つになる（modules/default-regions）。
run "single_region" {
  command = plan

  variables {
    regions = ["us-east-1"]
  }

  assert {
    condition     = keys(aws_ecr_registry_scanning_configuration.this) == ["us-east-1"] && aws_ecr_registry_scanning_configuration.this["us-east-1"].region == "us-east-1"
    error_message = "リージョンが1つの集合で、そのリージョンにちょうど1つ置かれていません。"
  }
}

run "empty_regions" {
  command = plan

  variables {
    regions = []
  }

  expect_failures = [var.regions]
}
