# Config の組織の aggregator と、Config が引き受ける role の値（security-tooling/ADR-0302）。
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  name                     = "t4bp-organization"
  role_name                = "t4bp-security-sec-config-org"
  permissions_boundary_arn = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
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
      "t4bp-security-sec-config-org",
      "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling",
      3600,
      {
        Version = "2012-10-17"
        Statement = [{
          Effect    = "Allow"
          Principal = { Service = "config.amazonaws.com" }
          Action    = "sts:AssumeRole"
          Condition = { StringEquals = { "aws:SourceAccount" = "123456789012" } }
        }]
      },
    ]
    error_message = "Config が引き受ける role が、入力の名前と boundary と、セッションの上限 3600 秒と、このアカウントの要求に限って Config だけを信頼する形になっていません。"
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        { Sid = "DescribeOrganization", Effect = "Allow", Action = "organizations:DescribeOrganization", Resource = "*" },
        { Sid = "ListAWSServiceAccessForOrganization", Effect = "Allow", Action = "organizations:ListAWSServiceAccessForOrganization", Resource = "*" },
        { Sid = "ListAccounts", Effect = "Allow", Action = "organizations:ListAccounts", Resource = "*" },
        { Sid = "ListDelegatedAdministrators", Effect = "Allow", Action = "organizations:ListDelegatedAdministrators", Resource = "*" },
      ]
    }
    error_message = "role の inline policy が、組織の4つの読み取りの、Action ごとの文だけになっていません。"
  }

  assert {
    condition = (
      aws_iam_role_policy.this.name == "read-organization" && aws_iam_role_policy.this.role == "t4bp-security-sec-config-org" &&
      aws_iam_role_policies_exclusive.this.role_name == "t4bp-security-sec-config-org" && aws_iam_role_policies_exclusive.this.policy_names == toset(["read-organization"]) &&
      aws_iam_role_policy_attachments_exclusive.this.role_name == "t4bp-security-sec-config-org" && length(aws_iam_role_policy_attachments_exclusive.this.policy_arns) == 0
    )
    error_message = "role の inline policy が read-organization だけに、managed policy が無しに固定されていないか、別の role に付いています。"
  }
}

# 信頼の条件のアカウントは、provider のアカウントに従う。
run "role_in_another_account" {
  command = plan

  variables {
    permissions_boundary_arn = "arn:aws:iam::222222222222:policy/t4bp-security-ci-boundary-security-tooling"
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "222222222222" }
  }

  assert {
    condition     = jsondecode(aws_iam_role.this.assume_role_policy).Statement[0].Condition == { StringEquals = { "aws:SourceAccount" = "222222222222" } }
    error_message = "信頼の条件の aws:SourceAccount が、provider のアカウントになっていません。"
  }
}

run "aggregator" {
  command = plan

  assert {
    condition = (
      aws_config_configuration_aggregator.this.name == "t4bp-organization" &&
      length(aws_config_configuration_aggregator.this.account_aggregation_source) == 0 &&
      length(aws_config_configuration_aggregator.this.organization_aggregation_source) == 1 &&
      aws_config_configuration_aggregator.this.organization_aggregation_source[0].all_regions == true &&
      aws_config_configuration_aggregator.this.organization_aggregation_source[0].regions == null &&
      aws_config_configuration_aggregator.this.tags == null
    )
    error_message = "aggregator が、入力の名前で、組織の source 1つ（すべてのリージョン）だけを持ち、アカウントの source・リージョンの列挙・tag を持たない形になっていません。"
  }
}

# role の ARN は作成の plan で決まらないので、aggregator が渡す role は apply（mock）で見る。
run "aggregator_role" {
  command = apply

  override_resource {
    target = aws_iam_role.this
    values = { arn = "arn:aws:iam::123456789012:role/t4bp-security-sec-config-org" }
  }

  assert {
    condition     = aws_config_configuration_aggregator.this.organization_aggregation_source[0].role_arn == "arn:aws:iam::123456789012:role/t4bp-security-sec-config-org" && output.role_arn == "arn:aws:iam::123456789012:role/t4bp-security-sec-config-org"
    error_message = "aggregator が渡す role か、出力 role_arn が、この module が作る role の ARN ではありません。"
  }
}

run "rejects_boundary_in_another_account" {
  command = plan

  variables {
    permissions_boundary_arn = "arn:aws:iam::999999999999:policy/t4bp-security-ci-boundary-security-tooling"
  }

  expect_failures = [aws_iam_role.this]
}

run "rejects_boundary_in_another_partition" {
  command = plan

  variables {
    permissions_boundary_arn = "arn:aws-cn:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  }

  expect_failures = [aws_iam_role.this]
}

run "rejects_role_name_longer_than_64" {
  command = plan

  variables {
    role_name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }

  expect_failures = [var.role_name]
}

run "rejects_empty_name" {
  command = plan

  variables {
    name = ""
  }

  expect_failures = [var.name]
}
