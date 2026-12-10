# 証跡の保管庫を読む調査用の role の値（security-tooling/ADR-0501）。
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
}

variables {
  role_name                = "t4bp-security-sec-audit-reader"
  permissions_boundary_arn = "arn:aws:iam::111111111111:policy/t4bp-security-ci-boundary-security-tooling"
  permission_set_name      = "t4bp-audit-reader"
  identity_center_region   = "ap-northeast-1"
  archive = {
    bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an"
    kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }
}

run "role" {
  command = plan

  assert {
    condition = [
      aws_iam_role.this.name,
      aws_iam_role.this.permissions_boundary,
      aws_iam_role.this.max_session_duration,
      jsondecode(aws_iam_role.this.assume_role_policy),
      ] == [
      "t4bp-security-sec-audit-reader",
      "arn:aws:iam::111111111111:policy/t4bp-security-ci-boundary-security-tooling",
      3600,
      {
        Version = "2012-10-17"
        Statement = [{
          Effect    = "Allow"
          Principal = { AWS = "arn:aws:iam::111111111111:root" }
          Action    = "sts:AssumeRole"
          Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_t4bp-audit-reader_*" } }
        }]
      },
    ]
    error_message = "調査用の role が、入力の名前と boundary と、セッションの上限 3600 秒と、このアカウントの入力の permission set の role だけを信頼する形になっていません。"
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        { Sid = "ReadArchiveBucket", Effect = "Allow", Action = ["s3:ListBucket", "s3:ListBucketVersions"], Resource = "arn:aws:s3:::t4bp-log-archive-audit-222222222222-ap-northeast-1-an" },
        { Sid = "ReadArchiveObjects", Effect = "Allow", Action = ["s3:GetObject", "s3:GetObjectVersion"], Resource = "arn:aws:s3:::t4bp-log-archive-audit-222222222222-ap-northeast-1-an/AWSLogs/*" },
        {
          Sid      = "DecryptArchiveViaS3"
          Effect   = "Allow"
          Action   = "kms:Decrypt"
          Resource = "arn:aws:kms:ap-northeast-1:222222222222:key/1234abcd-12ab-34cd-56ef-1234567890ab"
          Condition = {
            StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
            StringLike   = { "kms:EncryptionContext:aws:s3:arn" = "arn:aws:s3:::t4bp-log-archive-audit-222222222222-ap-northeast-1-an/AWSLogs/*" }
          }
        },
      ]
    }
    error_message = "調査用の role の inline policy が、保管庫の一覧と AWSLogs の下の読み取りと、S3 を経た AWSLogs の下の復号の3文になっていません。"
  }

  assert {
    condition     = aws_iam_role_policy.this.name == "read-archive" && aws_iam_role_policies_exclusive.this.policy_names == toset(["read-archive"]) && length(aws_iam_role_policy_attachments_exclusive.this.policy_arns) == 0
    error_message = "調査用の role の inline policy が read-archive の1つだけでないか、managed policy の排他の一覧が空ではありません。"
  }
}

# us-east-1 の identity source の role の path は region の段を持たない。
run "identity_center_in_us_east_1" {
  command = plan

  variables {
    identity_center_region = "us-east-1"
  }

  assert {
    condition     = jsondecode(aws_iam_role.this.assume_role_policy).Statement[0].Condition.ArnLike["aws:PrincipalArn"] == "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_t4bp-audit-reader_*"
    error_message = "us-east-1 の identity source の permission set の role の pattern が、region の段を持っています。"
  }
}

run "key_in_other_region" {
  command = plan

  variables {
    archive = {
      bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an"
      kms_key_arn = "arn:aws:kms:us-east-1:222222222222:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    }
  }

  expect_failures = [aws_iam_role.this]
}

run "boundary_in_other_account" {
  command = plan

  variables {
    permissions_boundary_arn = "arn:aws:iam::222222222222:policy/t4bp-security-ci-boundary-security-tooling"
  }

  expect_failures = [aws_iam_role.this]
}

run "permission_set_name_with_wildcard" {
  command = plan

  variables {
    permission_set_name = "t4bp-*"
  }

  expect_failures = [var.permission_set_name]
}

run "identity_center_region_not_a_region" {
  command = plan

  variables {
    identity_center_region = "ap-northeast"
  }

  expect_failures = [var.identity_center_region]
}

run "role_name_too_long" {
  command = plan

  variables {
    role_name = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz012"
  }

  expect_failures = [var.role_name]
}
