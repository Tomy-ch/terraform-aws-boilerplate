# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

locals {
  # Identity Center が管理アカウントに作る organization_admin の role。接尾辞は割当ごとに Identity Center が決め、
  # identity source が us-east-1 のとき path に region が無い（IAM Identity Center User Guide「Referencing permission sets」）。
  organization_admin_role_pattern = "arn:${local.partition}:iam::${local.account}:role/aws-reserved/sso.amazonaws.com/${local.region == "us-east-1" ? "" : "${local.region}/"}AWSReservedSSO_${var.project}-organization-admin_*"

  region_condition = { StringEquals = { "ec2:Region" = local.region } }
  org_arn_prefix   = "arn:${local.partition}:organizations::${local.account}"

  # resource 型を持たない Action は、Action ごとの別の文にする（repository-wide/ADR-0301 決定9）。
  wildcard_statements = concat(
    [for a in ["ec2:StartDeclarativePoliciesReport", "ec2:DescribeDeclarativePoliciesReports"] : {
      Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*", Condition = local.region_condition
    }],
    [{
      Sid       = "ReadAndCancelReports"
      Effect    = "Allow"
      Action    = ["ec2:CancelDeclarativePoliciesReport", "ec2:GetDeclarativePoliciesReportSummary"]
      Resource  = "arn:${local.partition}:ec2:${local.region}:${local.account}:declarative-policies-report/*"
      Condition = local.region_condition
    }],
    [for a in [
      "organizations:DescribeOrganization",
      "organizations:ListAWSServiceAccessForOrganization",
      "organizations:ListAccounts",
      "organizations:ListDelegatedAdministrators",
      "organizations:ListRoots",
      ] : {
      Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*"
    }],
  )
}

resource "aws_iam_role" "this" {
  name                 = local.name
  path                 = local.role_path
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AssumeFromOrganizationAdmin"
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${local.account}:root" }
      Action    = "sts:AssumeRole"
      Condition = { ArnLike = { "aws:PrincipalArn" = local.organization_admin_role_pattern } }
    }]
  })

  lifecycle {
    precondition {
      condition     = local.manage_role_ready
      error_message = "manage_role_arn が、このアカウントの role の ARN ではありません。deployment-identity の ec2_report_manage_role_arn を渡してください。"
    }
  }
}

# 権限は organization-baseline/ADR-0102 決定4。組織の resource は作る前に組織の ID が決まらないので pattern で書く。
resource "aws_iam_role_policy" "this" {
  name = "ec2-report"
  role = aws_iam_role.this.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(local.wildcard_statements, [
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
        Resource = ["${local.org_arn_prefix}:account/o-*/*", "${local.org_arn_prefix}:ou/o-*/ou-*", "${local.org_arn_prefix}:root/o-*/r-*"]
      },
      { Sid = "WriteReports", Effect = "Allow", Action = "s3:PutObject", Resource = "${local.bucket_arn}/*" },
      { Sid = "ReadReports", Effect = "Allow", Action = "s3:GetObject", Resource = "${local.bucket_arn}/*" },
      { Sid = "ListReports", Effect = "Allow", Action = "s3:ListBucket", Resource = local.bucket_arn },
    ])
  })
}

resource "aws_iam_role_policies_exclusive" "this" {
  role_name    = aws_iam_role.this.name
  policy_names = [aws_iam_role_policy.this.name]
}

resource "aws_iam_role_policy_attachments_exclusive" "this" {
  role_name   = aws_iam_role.this.name
  policy_arns = []
}
