# CloudTrail が引き受ける role の値（security-tooling/ADR-0101 決定5）。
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
  name                     = "t4bp-security-sec-cloudtrail-logs"
  permissions_boundary_arn = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
}

run "role" {
  command = plan

  assert {
    condition = [
      aws_iam_role.this.name,
      aws_iam_role.this.permissions_boundary,
      jsondecode(aws_iam_role.this.assume_role_policy),
      ] == [
      "t4bp-security-sec-cloudtrail-logs",
      "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling",
      { Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "sts:AssumeRole" }] },
    ]
    error_message = "CloudTrail が引き受ける role が、入力の名前と boundary と、CloudTrail だけを信頼する形になっていません。"
  }

  # 作成の plan で文書が決まるよう、Log Group の ARN を名前から組む。鍵の権限を IAM に置かない（ADR-0301 決定12）。
  assert {
    condition = jsondecode(aws_iam_role_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs:log-stream:*"
      }]
    }
    error_message = "role の inline policy が、名前の Log Group の log stream への CreateLogStream と PutLogEvents だけになっていないか、作成の plan で決まっていません。"
  }

  assert {
    condition     = aws_iam_role_policies_exclusive.this.policy_names == toset(["deliver"]) && length(aws_iam_role_policy_attachments_exclusive.this.policy_arns) == 0
    error_message = "role の inline policy が deliver だけに、managed policy が無しに固定されていません。"
  }

  assert {
    condition     = output.log_group_arn == "arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs"
    error_message = "出力 log_group_arn が、名前と provider のアカウント・region・partition から組んだ Log Group の ARN になっていません。"
  }
}

run "rejects_boundary_in_another_account" {
  command = plan

  variables {
    permissions_boundary_arn = "arn:aws:iam::999999999999:policy/t4bp-security-ci-boundary-security-tooling"
  }

  expect_failures = [aws_iam_role.this]
}

run "rejects_name_longer_than_64" {
  command = plan

  variables {
    name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  }

  expect_failures = [var.name]
}
