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
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan"
    apply           = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply"
    apply_identity  = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply-identity"
    unlock_identity = "arn:aws:iam::123456789012:role/tabp-admin-ci-unlock-identity"
    unlock          = "arn:aws:iam::123456789012:role/tabp-admin-ci-unlock"
  }
}

run "name_follows_project_env" {
  command = plan

  variables {
    project = "tabp"
    env     = "admin"
  }

  assert {
    condition     = output.bucket_name == "tabp-admin-tfstate-123456789012-ap-northeast-1-an"
    error_message = "Bucket 名の前半が <project>-<env>-tfstate になっていません。"
  }
}

# 超えたときに落とすのは modules/s3 の precondition で、expect_failures は子 module の resource を指せない。
run "project_at_limit_with_sandbox" {
  command = plan

  variables {
    project = "abcdefghijklmnop"
    env     = "sandbox"
  }

  assert {
    condition     = length(output.bucket_name) == 63
    error_message = "project が16文字で env が sandbox のとき、plan が通っていません。"
  }
}

run "project_at_limit_with_log_archive" {
  command = plan

  variables {
    project = "abcdefghijkl"
    env     = "log-archive"
  }

  assert {
    condition     = length(output.bucket_name) == 63
    error_message = "project が12文字で env が log-archive のとき、plan が通っていません。"
  }
}

run "env_security" {
  command = plan

  variables {
    project = "tabp"
    env     = "security"
  }

  assert {
    condition     = startswith(output.bucket_name, "tabp-security-tfstate-")
    error_message = "env が security の Bucket 名になっていません。"
  }
}

run "env_dev" {
  command = plan

  variables {
    project = "tabp"
    env     = "dev"
  }

  assert {
    condition     = output.bucket_name == "tabp-dev-tfstate-123456789012-ap-northeast-1-an"
    error_message = "env = dev から Bucket 名が組まれていません。"
  }
}

run "env_stg" {
  command = plan

  variables {
    project = "tabp"
    env     = "stg"
  }

  assert {
    condition     = output.bucket_name == "tabp-stg-tfstate-123456789012-ap-northeast-1-an"
    error_message = "env = stg から Bucket 名が組まれていません。"
  }
}

run "env_prd" {
  command = plan

  variables {
    project = "tabp"
    env     = "prd"
  }

  assert {
    condition     = output.bucket_name == "tabp-prd-tfstate-123456789012-ap-northeast-1-an"
    error_message = "env = prd から Bucket 名が組まれていません。"
  }
}

run "project_digits" {
  command = plan

  variables {
    project = "t4bp2"
    env     = "admin"
  }

  assert {
    condition     = output.bucket_name == "t4bp2-admin-tfstate-123456789012-ap-northeast-1-an"
    error_message = "数字を含む project が受け入れられていません。"
  }
}

run "project_hyphen" {
  command = plan

  variables {
    project = "tabp-x"
    env     = "admin"
  }

  expect_failures = [var.project]
}

run "project_uppercase" {
  command = plan

  variables {
    project = "Tabp"
    env     = "admin"
  }

  expect_failures = [var.project]
}

run "project_empty" {
  command = plan

  variables {
    project = ""
    env     = "admin"
  }

  expect_failures = [var.project]
}

run "env_unknown" {
  command = plan

  variables {
    project = "tabp"
    env     = "mgmt"
  }

  expect_failures = [var.env]
}

run "env_uppercase" {
  command = plan

  variables {
    project = "tabp"
    env     = "Dev"
  }

  expect_failures = [var.env]
}

run "env_suffix" {
  command = plan

  variables {
    project = "tabp"
    env     = "devx"
  }

  expect_failures = [var.env]
}

run "output_reader_permission_set_name_rejects_wildcard" {
  command = plan

  variables {
    project                           = "tabp"
    env                               = "admin"
    output_reader_permission_set_name = "tabp-*"
  }

  expect_failures = [var.output_reader_permission_set_name]
}

run "output_reader_permission_set_name_rejects_too_long" {
  command = plan

  variables {
    project                           = "tabp"
    env                               = "admin"
    output_reader_permission_set_name = "a234567890123456789012345678901234"
  }

  expect_failures = [var.output_reader_permission_set_name]
}

run "output_key_name_follows_project_env" {
  command = plan

  variables {
    project = "tabp"
    env     = "dev"
  }

  assert {
    condition     = module.output_kms.alias_name == "alias/tabp-dev-tfoutput"
    error_message = "出力の鍵の alias が alias/<project>-<env>-tfoutput になっていません。"
  }
}
