# 組織の外部アクセスの analyzer（security-tooling/ADR-0303）。
mock_provider "aws" {}

variables {
  name    = "t4bp-organization-external"
  regions = ["ap-northeast-1", "us-east-1"]
}

run "analyzers" {
  command = plan

  assert {
    condition = jsonencode({
      for r, a in aws_accessanalyzer_analyzer.this : r => [a.region, a.analyzer_name, a.type, a.configuration]
      }) == jsonencode({
      "ap-northeast-1" = ["ap-northeast-1", "t4bp-organization-external", "ORGANIZATION", []]
      "us-east-1"      = ["us-east-1", "t4bp-organization-external", "ORGANIZATION", []]
    })
    error_message = "analyzer が、regions の各リージョンに1つずつ、そのリージョンで、同じ名前の ORGANIZATION（外部アクセス）として、configuration を書かずに置かれていません。"
  }

  assert {
    condition     = alltrue([for a in aws_accessanalyzer_analyzer.this : a.tags == null])
    error_message = "analyzer が tags を書いています（security の CI の apply の role は tag の書き込みを持たない）。"
  }

  assert {
    condition     = output.analyzers == { "ap-northeast-1" = { name = "t4bp-organization-external", type = "ORGANIZATION" }, "us-east-1" = { name = "t4bp-organization-external", type = "ORGANIZATION" } }
    error_message = "出力 analyzers が、置いたリージョンから名前と type への対応になっていません。"
  }
}

run "single_region" {
  command = plan

  variables {
    regions = ["us-east-1"]
  }

  assert {
    condition     = keys(aws_accessanalyzer_analyzer.this) == ["us-east-1"]
    error_message = "regions が us-east-1 だけのとき、analyzer が us-east-1 にだけ置かれていません。"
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

run "invalid_name" {
  command = plan

  variables {
    name = "1-organization-external"
  }

  expect_failures = [var.name]
}

# 規則の上限の 255 文字は通し、256 文字は拒む。
run "longest_name" {
  command = plan

  variables {
    name = "a${join("", [for i in range(254) : "b"])}"
  }

  assert {
    condition     = { for r, a in aws_accessanalyzer_analyzer.this : r => a.analyzer_name } == { for r in ["ap-northeast-1", "us-east-1"] : r => "a${join("", [for i in range(254) : "b"])}" }
    error_message = "255 文字の名前が、どのリージョンの analyzer にもそのまま渡っていません。"
  }
}

run "too_long_name" {
  command = plan

  variables {
    name = "a${join("", [for i in range(255) : "b"])}"
  }

  expect_failures = [var.name]
}

# 規則（英字で始まり、英数字と _ . - が続く）の両端: 1文字の名前と、大文字・_・.・- を含む名前は通す。
run "shortest_and_mixed_names" {
  command = plan

  variables {
    regions = ["us-east-1"]
    name    = "a"
  }

  assert {
    condition     = { for r, a in aws_accessanalyzer_analyzer.this : r => a.analyzer_name } == { "us-east-1" = "a" }
    error_message = "1 文字の名前が analyzer に渡っていません。"
  }
}

run "mixed_name" {
  command = plan

  variables {
    regions = ["us-east-1"]
    name    = "A_b.c-1"
  }

  assert {
    condition     = { for r, a in aws_accessanalyzer_analyzer.this : r => a.analyzer_name } == { "us-east-1" = "A_b.c-1" }
    error_message = "大文字・_・.・- を含む名前が analyzer に渡っていません。"
  }
}

run "invalid_middle_space" {
  command = plan

  variables {
    name = "a b"
  }

  expect_failures = [var.name]
}

run "invalid_middle_slash" {
  command = plan

  variables {
    name = "a/b"
  }

  expect_failures = [var.name]
}

run "invalid_middle_non_ascii" {
  command = plan

  variables {
    name = "aé"
  }

  expect_failures = [var.name]
}
