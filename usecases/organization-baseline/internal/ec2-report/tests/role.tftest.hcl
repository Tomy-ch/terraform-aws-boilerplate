mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ap-northeast-1:111111111111:key/00000000-0000-0000-0000-000000000000" }
  }
}

variables {
  project              = "tabp"
  manage_role_arn      = "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"
  break_glass_role_arn = "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"
  plan_role_arn        = "arn:aws:iam::111111111111:role/tabp-admin-ci-plan"
}

run "role" {
  command = plan

  assert {
    condition     = aws_iam_role.this.name == "tabp-ec2-report" && aws_iam_role.this.path == "/ec2-report/" && aws_iam_role.this.max_session_duration == 3600
    error_message = "role が、path /ec2-report/ の tabp-ec2-report（最長1時間のセッション）になっていません。"
  }

  assert {
    condition     = output.role_arn == "arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report"
    error_message = "role_arn が path と名前から組んだ ARN ではありません。"
  }

  # 管理アカウントの organization_admin の permission set の role だけが引き受ける（organization-baseline/ADR-0102 決定4）。
  assert {
    condition = jsondecode(aws_iam_role.this.assume_role_policy) == {
      Version = "2012-10-17"
      Statement = [{
        Sid       = "AssumeFromOrganizationAdmin"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::111111111111:root" }
        Action    = "sts:AssumeRole"
        Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-organization-admin_*" } }
      }]
    }
    error_message = "信頼が、管理アカウントの organization_admin の permission set の role だけに限られていません。"
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        { Sid = "Ec2StartDeclarativePoliciesReport", Effect = "Allow", Action = "ec2:StartDeclarativePoliciesReport", Resource = "*", Condition = { StringEquals = { "ec2:Region" = "ap-northeast-1" } } },
        { Sid = "Ec2DescribeDeclarativePoliciesReports", Effect = "Allow", Action = "ec2:DescribeDeclarativePoliciesReports", Resource = "*", Condition = { StringEquals = { "ec2:Region" = "ap-northeast-1" } } },
        {
          Sid       = "ReadAndCancelReports"
          Effect    = "Allow"
          Action    = ["ec2:CancelDeclarativePoliciesReport", "ec2:GetDeclarativePoliciesReportSummary"]
          Resource  = "arn:aws:ec2:ap-northeast-1:111111111111:declarative-policies-report/*"
          Condition = { StringEquals = { "ec2:Region" = "ap-northeast-1" } }
        },
        { Sid = "OrganizationsDescribeOrganization", Effect = "Allow", Action = "organizations:DescribeOrganization", Resource = "*" },
        { Sid = "OrganizationsListAWSServiceAccessForOrganization", Effect = "Allow", Action = "organizations:ListAWSServiceAccessForOrganization", Resource = "*" },
        { Sid = "OrganizationsListAccounts", Effect = "Allow", Action = "organizations:ListAccounts", Resource = "*" },
        { Sid = "OrganizationsListDelegatedAdministrators", Effect = "Allow", Action = "organizations:ListDelegatedAdministrators", Resource = "*" },
        { Sid = "OrganizationsListRoots", Effect = "Allow", Action = "organizations:ListRoots", Resource = "*" },
        {
          Sid    = "ReadOrganizationTree"
          Effect = "Allow"
          Action = [
            "organizations:DescribeAccount",
            "organizations:DescribeOrganizationalUnit",
            "organizations:ListAccountsForParent",
            "organizations:ListChildren",
            "organizations:ListOrganizationalUnitsForParent",
          ]
          Resource = [
            "arn:aws:organizations::111111111111:account/o-*/*",
            "arn:aws:organizations::111111111111:ou/o-*/ou-*",
            "arn:aws:organizations::111111111111:root/o-*/r-*",
          ]
        },
        { Sid = "WriteReports", Effect = "Allow", Action = "s3:PutObject", Resource = "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*" },
        { Sid = "ReadReports", Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*" },
        { Sid = "ListReports", Effect = "Allow", Action = "s3:ListBucket", Resource = "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an" },
      ]
    }
    error_message = "role の inline policy が、report の開始・読み取り・取り消しと組織の読み取りと Bucket の読み書きの文だけになっていません。鍵の暗号操作は IAM で与えません。"
  }

  assert {
    condition     = aws_iam_role_policies_exclusive.this.role_name == aws_iam_role.this.name && aws_iam_role_policies_exclusive.this.policy_names == toset([aws_iam_role_policy.this.name])
    error_message = "帯域外の inline policy を剥がす排他の resource が、この role の1つの inline policy だけを持っていません。"
  }

  assert {
    condition     = aws_iam_role_policy_attachments_exclusive.this.role_name == aws_iam_role.this.name && length(aws_iam_role_policy_attachments_exclusive.this.policy_arns) == 0
    error_message = "帯域外の managed policy を剥がす排他の resource が、空の一覧になっていません。"
  }
}

# identity source が us-east-1 のとき、Identity Center は role の path に region を置かない。
run "trust_in_us_east_1" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "us-east-1" }
  }

  assert {
    condition     = jsondecode(aws_iam_role.this.assume_role_policy).Statement[0].Condition.ArnLike["aws:PrincipalArn"] == "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_tabp-organization-admin_*"
    error_message = "us-east-1 の信頼の pattern に region の段が残っています。"
  }
}
