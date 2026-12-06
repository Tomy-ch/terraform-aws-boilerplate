mock_provider "aws" {}

variables {
  security_contact = {
    name          = "Security Team"
    title         = "Security"
    email_address = "security@example.com"
    phone_number  = "+81 3 0000 0000"
  }
  manage_password_policy = true
  account_alias          = null
}

run "member_account" {
  command = plan

  assert {
    condition = (
      aws_s3_account_public_access_block.this.block_public_acls &&
      aws_s3_account_public_access_block.this.block_public_policy &&
      aws_s3_account_public_access_block.this.ignore_public_acls &&
      aws_s3_account_public_access_block.this.restrict_public_buckets
    )
    error_message = "アカウントの S3 Public Access Block の4項目が true になっていません（S3.1）。"
  }

  assert {
    condition = (
      aws_account_alternate_contact.security.alternate_contact_type == "SECURITY" &&
      aws_account_alternate_contact.security.name == "Security Team" &&
      aws_account_alternate_contact.security.title == "Security" &&
      aws_account_alternate_contact.security.email_address == "security@example.com" &&
      aws_account_alternate_contact.security.phone_number == "+81 3 0000 0000"
    )
    error_message = "security_contact が SECURITY の代替の連絡先に渡っていません（Account.1）。"
  }

  # organization-baseline の break-glass が管理アカウントに置く値と同じ（IAM.7・15・16）。
  assert {
    condition = (
      aws_iam_account_password_policy.this[0].minimum_password_length == 14 &&
      aws_iam_account_password_policy.this[0].password_reuse_prevention == 24 &&
      aws_iam_account_password_policy.this[0].require_lowercase_characters &&
      aws_iam_account_password_policy.this[0].require_uppercase_characters &&
      aws_iam_account_password_policy.this[0].require_numbers &&
      aws_iam_account_password_policy.this[0].require_symbols &&
      aws_iam_account_password_policy.this[0].max_password_age == 90 &&
      aws_iam_account_password_policy.this[0].allow_users_to_change_password &&
      !aws_iam_account_password_policy.this[0].hard_expiry
    )
    error_message = "password policy の値が、organization-baseline の break-glass と同じになっていません。"
  }
}

run "management_account" {
  command = plan

  variables {
    manage_password_policy = false
  }

  assert {
    condition     = length(aws_iam_account_password_policy.this) == 0
    error_message = "manage_password_policy = false で password policy を置いています。"
  }
}

run "alias_when_given" {
  command = plan

  variables {
    account_alias = "tabp-sandbox-123456789012"
  }

  assert {
    condition     = aws_iam_account_alias.this[0].account_alias == "tabp-sandbox-123456789012"
    error_message = "account_alias を account alias に置いていません。"
  }
}

run "no_alias_when_null" {
  command = plan

  assert {
    condition     = length(aws_iam_account_alias.this) == 0
    error_message = "account_alias が null なのに account alias を置いています。"
  }
}

run "alias_too_long" {
  command = plan

  variables {
    account_alias = "${join("", [for i in range(43) : "a"])}-sandbox-123456789012"
  }

  expect_failures = [aws_iam_account_alias.this[0]]
}

run "alias_at_the_limit" {
  command = plan

  variables {
    account_alias = "${join("", [for i in range(42) : "a"])}-sandbox-123456789012"
  }

  assert {
    condition     = length(aws_iam_account_alias.this[0].account_alias) == 63
    error_message = "63文字の account alias を受けていません。"
  }
}

run "alias_with_double_hyphen" {
  command = plan

  variables {
    account_alias = "a--b"
  }

  expect_failures = [aws_iam_account_alias.this[0]]
}

run "alias_starting_with_hyphen" {
  command = plan

  variables {
    account_alias = "-abc"
  }

  expect_failures = [aws_iam_account_alias.this[0]]
}

run "alias_ending_with_hyphen" {
  command = plan

  variables {
    account_alias = "abc-"
  }

  expect_failures = [aws_iam_account_alias.this[0]]
}

run "alias_too_short" {
  command = plan

  variables {
    account_alias = "ab"
  }

  expect_failures = [aws_iam_account_alias.this[0]]
}

run "alias_at_the_minimum" {
  command = plan

  variables {
    account_alias = "abc"
  }

  assert {
    condition     = aws_iam_account_alias.this[0].account_alias == "abc"
    error_message = "3文字の account alias を受けていません。"
  }
}
