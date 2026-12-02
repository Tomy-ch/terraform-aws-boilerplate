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
  project                  = "tabp"
  permissions_boundary_arn = "arn:aws:iam::123456789012:policy/tabp-security-ci-boundary-security-tooling"
  log_retention_days       = 365
}

run "accepts_boundary_inputs" {
  command = plan

  variables {
    project            = "abcdefghijklmnopqrstuvwxyz012345678"
    log_retention_days = 3653
  }
}

run "rejects_project_36_chars" {
  command = plan

  variables {
    project = "abcdefghijklmnopqrstuvwxyz0123456789"
  }

  expect_failures = [var.project]
}

run "rejects_uppercase_project" {
  command = plan

  variables {
    project = "Tabp"
  }

  expect_failures = [var.project]
}

run "rejects_project_with_hyphen" {
  command = plan

  variables {
    project = "ta-bp"
  }

  expect_failures = [var.project]
}




run "rejects_aws_managed_boundary" {
  command = plan

  variables {
    permissions_boundary_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
  }

  expect_failures = [var.permissions_boundary_arn]
}

run "rejects_retention_below_365" {
  command = plan

  variables {
    log_retention_days = 180
  }

  expect_failures = [var.log_retention_days]
}
