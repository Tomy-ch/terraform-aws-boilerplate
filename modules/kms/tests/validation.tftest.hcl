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
  name = "tabp-admin-tfstate"
  users = {
    roles = [{ arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
  }
}

run "name_rejects_other_characters" {
  command = plan

  variables {
    name = "tabp admin"
  }

  expect_failures = [var.name]
}

run "name_rejects_aws_prefix" {
  command = plan

  variables {
    name = "aws/tfstate"
  }

  expect_failures = [var.name]
}

run "name_rejects_empty" {
  command = plan

  variables {
    name = ""
  }

  expect_failures = [var.name]
}

run "name_accepts_250_characters" {
  command = plan

  variables {
    name = format("%0250d", 0)
  }
}

run "name_rejects_251_characters" {
  command = plan

  variables {
    name = format("%0251d", 0)
  }

  expect_failures = [var.name]
}

run "users_rejects_no_grantee" {
  command = plan

  variables {
    users = {}
  }

  expect_failures = [var.users]
}

run "users_rejects_unknown_via" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "sqs", access = "read-write" }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_user_arn" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:user/bootstrap", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_wildcard_arn" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/*", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_account_root" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:root", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_role" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] },
        { arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] },
      ]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_group_arn" {
  command = plan

  variables {
    users = {
      services = { logs = ["arn:aws:logs:ap-northeast-1:123456789012:log-group:x"] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_role_arn_without_name" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_512_character_log_group" {
  command = plan

  variables {
    users = {
      services = { logs = [format("/%0511d", 0)] }
    }
  }
}

run "users_rejects_513_character_log_group" {
  command = plan

  variables {
    users = {
      services = { logs = [format("/%0512d", 0)] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_empty_log_group" {
  command = plan

  variables {
    users = {
      services = { logs = [""] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_group_with_asterisk" {
  command = plan

  variables {
    users = {
      services = { logs = ["*"] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_group_with_question_mark" {
  command = plan

  variables {
    users = {
      services = { logs = ["a?b"] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_group_with_colon" {
  command = plan

  variables {
    users = {
      services = { logs = ["a:b"] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_group_with_space" {
  command = plan

  variables {
    users = {
      services = { logs = ["a b"] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_log_group" {
  command = plan

  variables {
    users = {
      services = { logs = ["/x", "/x"] }
    }
  }

  expect_failures = [var.users]
}

# 他のアカウントの role は、型では見られない（アカウント ID は data から決まる）。
run "users_rejects_other_account_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::210987654321:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_other_partition_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws-cn:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "policy_accepts_32768_characters" {
  command = plan

  variables {
    users = {
      services = { logs = concat([for i in range(57) : format("/%0500d", i)], [format("/%s", join("", [for i in range(195) : "z"]))]) }
    }
  }

  assert {
    condition     = length(aws_kms_key_policy.this.policy) == 32768
    error_message = "境界の文書が 32768 文字になっていません。文書の形が変わったなら、名前の長さを直してください。"
  }
}

run "policy_rejects_32769_characters" {
  command = plan

  variables {
    users = {
      services = { logs = concat([for i in range(57) : format("/%0500d", i)], [format("/%s", join("", [for i in range(196) : "z"]))]) }
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "policy_rejects_over_32kb" {
  command = plan

  variables {
    users = {
      services = { logs = [for i in range(70) : format("/%0500d", i)] }
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_unknown_access" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "write" }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_read_without_objects" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read" }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_read_write_without_objects" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write" }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_read_write_objects_only" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/identity/terraform.tfstate"] }]
    }
  }
}

run "users_accepts_read_write_prefixes" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = [
        "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/",
        "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/a/b.c/",
      ] }]
    }
  }
}

run "users_accepts_read_write_bucket_wide_prefix" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/"] }]
    }
  }
}

run "users_rejects_malformed_object_prefix" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = [
        "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr",
      ] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_prefix_with_asterisk" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/*"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_prefix_with_question_mark" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/p?/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_prefix_with_policy_variable" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/$${aws:username}/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_prefix_with_dollar" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/a$b/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_prefix_with_brace" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/a{b}/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_prefix_with_empty_segment" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr//"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_prefix_with_leading_slash" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an//"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_bucket_arn_as_object_prefix" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_object_prefix" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = [
        "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/",
        "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/",
      ] }]
    }
  }

  expect_failures = [var.users]
}

# read の object は事前に決まるので、接頭辞を受けない。
run "users_rejects_object_prefixes_on_read" {
  command = plan

  variables {
    users = {
      roles = [{
        arn             = "arn:aws:iam::123456789012:role/r"
        via             = "s3"
        access          = "read"
        objects         = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/k"]
        object_prefixes = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/pr/"]
      }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_prefixes_on_sns_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = ["t"], object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_objects_on_ecr_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "ecr", access = "grant", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/k"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_prefixes_on_ecr_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "ecr", access = "grant", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_ecr_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "ecr", access = "grant" }]
    }
  }
}

run "users_rejects_object_prefix_in_other_partition" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws-cn:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_object_prefix_in_other_account_namespace" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-111111111111-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_object_prefix_in_global_namespace_bucket" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan/pr/"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_read_write_object_outside_namespace" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", objects = ["arn:aws:s3:::tabp-admin-tfstate-111111111111-ap-northeast-1-an/k"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_bucket_arn_as_object" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::bkt"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_non_s3_object" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:logs:ap-northeast-1:123456789012:log-group:x"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_with_asterisk" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::bkt/identity/*"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_with_question_mark" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::bkt/k?"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_object" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::bkt/k", "arn:aws:s3:::bkt/k"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_same_role_with_read_and_read_write" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] },
        { arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/k"] },
      ]
    }
  }
}

run "users_rejects_duplicate_role_read" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/a"] },
        { arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/b"] },
      ]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_in_other_partition" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws-cn:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/k"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_object_in_global_namespace_bucket" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate/k"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_object_in_other_account_namespace" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-111111111111-ap-northeast-1-an/k"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_object_in_other_region_namespace" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-us-east-1-an/k"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_object_without_an_suffix" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1/k"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_namespace_suffix_without_separator" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate123456789012-ap-northeast-1-an/k"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_namespace_suffix_inside_bucket_name" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an-x/k"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_namespace_suffix_only_in_key" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate/x-123456789012-ap-northeast-1-an"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_one_object_outside_namespace" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/a", "arn:aws:s3:::tabp-admin-tfstate/b"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_accepts_object_in_own_namespace" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/k"] }]
    }
  }
}

run "users_accepts_sns_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = ["tabp-dev-ops-notification"] }]
    }
  }
}

run "users_rejects_sns_role_read" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read", topics = ["t"], objects = ["arn:aws:s3:::bkt/k"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sns_role_without_topics" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write" }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_logs_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read-write", log_groups = ["tabp-security-sec-trail"] }]
    }
  }
}

run "users_rejects_logs_role_read" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read", log_groups = ["g"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_logs_role_without_log_groups" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read-write" }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_groups_on_sns_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = ["t"], log_groups = ["g"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_group_arn_on_logs_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read-write", log_groups = ["arn:aws:logs:ap-northeast-1:123456789012:log-group:g"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_group_wildcard" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read-write", log_groups = ["*"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_group_question_mark" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read-write", log_groups = ["a?b"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_empty_log_group_on_logs_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read-write", log_groups = [""] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_log_group_513_chars" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read-write", log_groups = [format("/%0512d", 0)] }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_log_group_512_chars" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read-write", log_groups = [format("/%0511d", 0)] }]
    }
  }
}

run "users_rejects_duplicate_log_groups" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/trail", via = "logs", access = "read-write", log_groups = ["g", "g"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_topics_on_s3_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "s3", access = "read-write", topics = ["t"], object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_fifo_topic" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = ["t.fifo"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_topic_arn" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = ["arn:aws:sns:ap-northeast-1:123456789012:t"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_topic_with_asterisk" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = ["t*"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_256_character_topic" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = [format("%0256d", 0)] }]
    }
  }
}

run "users_rejects_257_character_topic" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = [format("%0257d", 0)] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_topic" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = ["t", "t"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_only_sns_service" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "tabp-dev-ops-notification", publishers = ["cloudwatch"] }] }
    }
  }
}

run "users_rejects_sns_service_without_publishers" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "t", publishers = [] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_unknown_sns_publisher" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "t", publishers = ["ses"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_sns_service_topic" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "t", publishers = ["events"] }, { topic = "t", publishers = ["budgets"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sns_service_fifo_topic" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "t.fifo", publishers = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sns_service_topic_arn" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "arn:aws:sns:ap-northeast-1:123456789012:t", publishers = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_sns_role" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = ["a"] },
        { arn = "arn:aws:iam::123456789012:role/heartbeat", via = "sns", access = "read-write", topics = ["b"] },
      ]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_empty_sns_services_only" {
  command = plan

  variables {
    users = {
      services = { sns = [] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sns_service_null_publishers" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "t", publishers = null }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sns_publisher_wrong_case" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "t", publishers = ["Events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sns_topic_trailing_newline" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "t\n", publishers = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_256_character_sns_service_topic" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = format("%0256d", 0), publishers = ["events"] }] }
    }
  }
}

run "users_rejects_257_character_sns_service_topic" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = format("%0257d", 0), publishers = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_cloudtrail_only" {
  command = plan

  variables {
    users = { services = { cloudtrail = ["arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org"] } }
  }
}

run "users_accepts_config_only" {
  command = plan

  variables {
    users = { services = { config = ["111111111111"] } }
  }
}

run "users_rejects_cloudtrail_wildcard" {
  command = plan

  variables {
    users = { services = { cloudtrail = ["arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/*"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_cloudtrail_non_trail_arn" {
  command = plan

  variables {
    users = { services = { cloudtrail = ["arn:aws:cloudtrail:ap-northeast-1:111111111111:eventdatastore/abc"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_cloudtrail_short_name" {
  command = plan

  variables {
    users = { services = { cloudtrail = ["arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/ab"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_cloudtrail" {
  command = plan

  variables {
    users = { services = { cloudtrail = [
      "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org",
      "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org",
    ] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_other_partition_cloudtrail" {
  command = plan

  variables {
    users = { services = { cloudtrail = ["arn:aws-cn:cloudtrail:cn-north-1:111111111111:trail/tabp-org"] } }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_config_non_account" {
  command = plan

  variables {
    users = { services = { config = ["1111"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_config_wildcard" {
  command = plan

  variables {
    users = { services = { config = ["*"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_config" {
  command = plan

  variables {
    users = { services = { config = ["111111111111", "111111111111"] } }
  }

  expect_failures = [var.users]
}

run "users_accepts_guardduty_only" {
  command = plan

  variables {
    users = { services = { guardduty = ["arn:aws:guardduty:ap-northeast-1:111111111111:detector/0123456789abcdef0123456789abcdef"] } }
  }
}

run "users_rejects_guardduty_wildcard_detector" {
  command = plan

  variables {
    users = { services = { guardduty = ["arn:aws:guardduty:ap-northeast-1:111111111111:detector/*"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_guardduty_wildcard_region" {
  command = plan

  variables {
    users = { services = { guardduty = ["arn:aws:guardduty:*:111111111111:detector/aaaa"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_guardduty_non_detector_arn" {
  command = plan

  variables {
    users = { services = { guardduty = ["arn:aws:guardduty:ap-northeast-1:111111111111:detector/aaaa/filter/x"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_guardduty_account_id" {
  command = plan

  variables {
    users = { services = { guardduty = ["111111111111"] } }
  }

  expect_failures = [var.users]
}

run "users_accepts_300_character_detector_id" {
  command = plan

  variables {
    users = { services = { guardduty = ["arn:aws:guardduty:ap-northeast-1:111111111111:detector/${join("", [for i in range(300) : "a"])}"] } }
  }
}

run "users_rejects_301_character_detector_id" {
  command = plan

  variables {
    users = { services = { guardduty = ["arn:aws:guardduty:ap-northeast-1:111111111111:detector/${join("", [for i in range(301) : "a"])}"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_guardduty" {
  command = plan

  variables {
    users = { services = { guardduty = [
      "arn:aws:guardduty:ap-northeast-1:111111111111:detector/aaaa",
      "arn:aws:guardduty:ap-northeast-1:111111111111:detector/aaaa",
    ] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_other_partition_guardduty" {
  command = plan

  variables {
    users = { services = { guardduty = ["arn:aws-cn:guardduty:cn-north-1:111111111111:detector/aaaa"] } }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_guardduty_empty_detector_id" {
  command = plan

  variables {
    users = { services = { guardduty = ["arn:aws:guardduty:ap-northeast-1:111111111111:detector/"] } }
  }

  expect_failures = [var.users]
}

run "users_accepts_one_character_detector_id" {
  command = plan

  variables {
    users = { services = { guardduty = ["arn:aws:guardduty:ap-northeast-1:111111111111:detector/a"] } }
  }
}

run "users_accepts_same_partition_guardduty_outside_aws" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-cn" }
  }

  variables {
    users = { services = { guardduty = ["arn:aws-cn:guardduty:cn-north-1:111111111111:detector/aaaa"] } }
  }
}

run "users_rejects_guardduty_with_one_other_partition" {
  command = plan

  variables {
    users = { services = { guardduty = [
      "arn:aws:guardduty:ap-northeast-1:111111111111:detector/aaaa",
      "arn:aws-cn:guardduty:cn-north-1:111111111111:detector/bbbb",
    ] } }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_accepts_three_character_trail_name" {
  command = plan

  variables {
    users = { services = { cloudtrail = ["arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/abc"] } }
  }
}

run "users_accepts_128_character_trail_name" {
  command = plan

  variables {
    users = { services = { cloudtrail = ["arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaz"] } }
  }
}

run "users_rejects_129_character_trail_name" {
  command = plan

  variables {
    users = { services = { cloudtrail = ["arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaazx"] } }
  }

  expect_failures = [var.users]
}

run "users_rejects_grant_via_s3" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "grant" }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_read_write_via_ecr" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "ecr", access = "read-write" }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_object_with_policy_variable" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/$${aws:username}"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_read_write_object_with_dollar" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/a$b"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_read_write_object_with_brace" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/a{b}"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_object_with_other_punctuation" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/a-b_c.d/e:f=g"] }]
    }
  }
}

run "users_rejects_same_role_read_write_split" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/k"] },
        { arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] },
      ]
    }
  }

  expect_failures = [var.users]
}

run "describe_key_accounts_accepts_other_accounts" {
  command = plan

  variables {
    describe_key_accounts = ["111111111111", "222222222222"]
  }
}

run "describe_key_accounts_rejects_own_account" {
  command = plan

  variables {
    describe_key_accounts = ["111111111111", "123456789012"]
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "describe_key_accounts_rejects_non_account" {
  command = plan

  variables {
    describe_key_accounts = ["1111"]
  }

  expect_failures = [var.describe_key_accounts]
}

run "describe_key_accounts_rejects_root_arn" {
  command = plan

  variables {
    describe_key_accounts = ["arn:aws:iam::111111111111:root"]
  }

  expect_failures = [var.describe_key_accounts]
}

run "describe_key_accounts_rejects_wildcard" {
  command = plan

  variables {
    describe_key_accounts = ["*"]
  }

  expect_failures = [var.describe_key_accounts]
}

run "users_rejects_describe_key_accounts_only" {
  command = plan

  variables {
    users                 = {}
    describe_key_accounts = ["111111111111"]
  }

  expect_failures = [var.users]
}

run "users_accepts_object_prefixes_on_replication_read" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3-replication", access = "read", object_prefixes = ["arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an/AWSLogs/"] }]
    }
  }
}

run "users_rejects_replication_without_objects" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3-replication", access = "read-write" }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_grant_on_replication_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3-replication", access = "grant", object_prefixes = ["arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an/AWSLogs/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_topics_on_replication_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3-replication", access = "read", topics = ["t"], object_prefixes = ["arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an/AWSLogs/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_permission_sets_only" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }
}

run "users_rejects_permission_set_name_with_wildcard" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-*", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_name_too_long" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "a234567890123456789012345678901234", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_permission_set_name_at_limit" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "a2345678901234567890123456789012", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }
}

run "users_rejects_permission_set_region_not_a_region" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-*", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_without_prefixes" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = [] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_prefix_with_wildcard" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/p*/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_duplicate_prefixes" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = [
        "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/",
        "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/",
      ] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_permission_sets" {
  command = plan

  variables {
    users = {
      permission_sets = [
        { name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] },
        { name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/"] },
      ]
    }
  }

  expect_failures = [var.users]
}

run "permission_set_rejects_other_account_bucket" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-210987654321-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "permission_set_rejects_other_partition_bucket" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws-cn:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_rejects_permission_set_prefix_without_trailing_slash" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_prefix_bucket_only" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_name_with_question_mark" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-pla?", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_prefix_with_policy_variable" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/$${aws:username}/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_name_empty" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_name_33_characters" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "a23456789012345678901234567890123", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_region_with_slash" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1/x", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_permission_set_region_uppercase" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "AP-NORTHEAST-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] }]
    }
  }

  expect_failures = [var.users]
}

run "permission_set_rejects_other_region_bucket" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-us-east-1-an/"] }]
    }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "users_accepts_sqs_service_only" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["tabp-security-sec-guardduty"] }] }
    }
  }
}

run "users_accepts_permission_set_with_sqs_only" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", sqs = true }]
    }
  }
}

run "users_rejects_permission_set_without_prefixes_and_sqs" {
  command = plan

  variables {
    users = {
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1" }]
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_without_senders" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = [] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_unknown_sender" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events", "sns"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_queue_with_wildcard" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-*", senders = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_fifo_queue" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq.fifo", senders = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_rule_with_wildcard" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["tabp-security-sec-*"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_rule_on_custom_bus" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["bus/tabp-security-sec-guardduty"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_sqs_queues" {
  command = plan

  variables {
    users = {
      services = { sqs = [
        { queue = "tabp-security-sec-guardduty-dlq", senders = ["events"] },
        { queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["tabp-security-sec-guardduty"] },
      ] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_duplicate_sqs_rules" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["tabp-security-sec-guardduty", "tabp-security-sec-guardduty"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_sqs_names_at_limit" {
  command = plan

  variables {
    users = {
      services = { sqs = [{
        queue   = "q2345678901234567890123456789012345678901234567890123456789012345678901234567890"
        senders = ["events"]
        rules   = ["r.345678901234567890123456789012345678901234567890123456789_1234"]
      }] }
    }
  }
}

run "users_rejects_sqs_queue_too_long" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "q23456789012345678901234567890123456789012345678901234567890123456789012345678901", senders = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_empty_queue" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "", senders = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_queue_with_question_mark" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dl?", senders = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_queue_with_policy_variable" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-$${aws:username}", senders = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_queue_arn" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-sec-guardduty-dlq", senders = ["events"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_rule_too_long" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["r.345678901234567890123456789012345678901234567890123456789_12345"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_empty_rule" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = [""] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_rule_with_question_mark" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["tabp-security-sec-guardd?ty"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_rejects_sqs_rule_with_policy_variable" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["tabp-$${aws:username}"] }] }
    }
  }

  expect_failures = [var.users]
}

run "users_accepts_sqs_names_of_one_character" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "q", senders = ["events"], rules = ["r"] }] }
    }
  }
}

# 別のアカウントの role の S3 を経た読み取り。鍵のアカウントを差し替えて、新しい値だけで組む。
run "cross_account_s3_readers_accepts_other_account_role" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  variables {
    users = { cross_account_s3_readers = [{ arn = "arn:aws:iam::222222222222:role/r", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/AWSLogs/"] }] }
  }

  assert {
    condition     = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Sid] == ["AccountKeyAdministration", "CrossAccountRolesViaS3Read0"]
    error_message = "別のアカウントの role だけを渡したときの Key Policy が、管理の委任とその1文になっていません。"
  }
}

run "cross_account_s3_readers_rejects_same_account_role" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  variables {
    users = { cross_account_s3_readers = [{ arn = "arn:aws:iam::111111111111:role/r", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/AWSLogs/"] }] }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "cross_account_s3_readers_rejects_other_partition_role" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  variables {
    users = { cross_account_s3_readers = [{ arn = "arn:aws-cn:iam::222222222222:role/r", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/AWSLogs/"] }] }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "cross_account_s3_readers_rejects_bucket_outside_key_namespace" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  variables {
    users = { cross_account_s3_readers = [{ arn = "arn:aws:iam::222222222222:role/r", object_prefixes = ["arn:aws:s3:::tabp-x-222222222222-ap-northeast-1-an/AWSLogs/"] }] }
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "cross_account_s3_readers_rejects_malformed_role" {
  command = plan

  variables {
    users = { cross_account_s3_readers = [{ arn = "arn:aws:iam::222222222222:role/*", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/AWSLogs/"] }] }
  }

  expect_failures = [var.users]
}

run "cross_account_s3_readers_rejects_root" {
  command = plan

  variables {
    users = { cross_account_s3_readers = [{ arn = "arn:aws:iam::222222222222:root", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/AWSLogs/"] }] }
  }

  expect_failures = [var.users]
}

run "cross_account_s3_readers_rejects_duplicate_role" {
  command = plan

  variables {
    users = { cross_account_s3_readers = [
      { arn = "arn:aws:iam::222222222222:role/r", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/a/"] },
      { arn = "arn:aws:iam::222222222222:role/r", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/b/"] },
    ] }
  }

  expect_failures = [var.users]
}

run "cross_account_s3_readers_rejects_bad_prefixes" {
  command = plan

  variables {
    users = { cross_account_s3_readers = [
      { arn = "arn:aws:iam::222222222222:role/a", object_prefixes = [] },
    ] }
  }

  expect_failures = [var.users]
}

run "cross_account_s3_readers_rejects_bucket_wide_prefix" {
  command = plan

  variables {
    users = { cross_account_s3_readers = [{ arn = "arn:aws:iam::222222222222:role/a", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/"] }] }
  }

  expect_failures = [var.users]
}

run "cross_account_s3_readers_rejects_prefix_with_wildcard" {
  command = plan

  variables {
    users = { cross_account_s3_readers = [{ arn = "arn:aws:iam::222222222222:role/a", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/AWS*/"] }] }
  }

  expect_failures = [var.users]
}

run "cross_account_s3_readers_rejects_duplicate_prefix" {
  command = plan

  variables {
    users = { cross_account_s3_readers = [{ arn = "arn:aws:iam::222222222222:role/a", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/a/", "arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/a/"] }] }
  }

  expect_failures = [var.users]
}
