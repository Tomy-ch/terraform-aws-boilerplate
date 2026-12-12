# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
}

# Config が組織のアカウントの一覧を読むときに引き受ける role（security-tooling/ADR-0302 決定2・3）。信頼を、このアカウントの
# 要求に限る。aggregator が role を引き受けるときに aws:SourceAccount を載せることは、公式の文書で決まらない。載せなければ
# aggregator の source の状態が失敗になる（README の失敗の表）。
resource "aws_iam_role" "this" {
  name                 = var.role_name
  max_session_duration = 3600
  permissions_boundary = var.permissions_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    }]
  })

  lifecycle {
    precondition {
      condition     = startswith(var.permissions_boundary_arn, "arn:${local.partition}:iam::${local.account}:policy/")
      error_message = "permissions_boundary_arn が、この module と同じアカウントと partition の policy ではありません。"
    }
  }
}

# 公式の CLI の手順が示す4つの Action を、inline policy に列挙して持つ（security-tooling/ADR-0302 決定3）。
# どれも resource-level 権限を持たないので、Action ごとの文にする（ADR-0301 決定9）。
resource "aws_iam_role_policy" "this" {
  name = "read-organization"
  role = aws_iam_role.this.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      for a in ["organizations:DescribeOrganization", "organizations:ListAWSServiceAccessForOrganization", "organizations:ListAccounts", "organizations:ListDelegatedAdministrators"] :
      { Sid = split(":", a)[1], Effect = "Allow", Action = a, Resource = "*" }
    ]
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

# 組織の aggregator（security-tooling/ADR-0302 決定1）。provider の region に1つ置き、すべてのリージョンを集める。
resource "aws_config_configuration_aggregator" "this" {
  name = var.name

  organization_aggregation_source {
    all_regions = true
    role_arn    = aws_iam_role.this.arn
  }

  # Put は Config が role を引き受けられることを前提にし、Provider は Put を再試行しない。role の ARN の参照だけでは、
  # inline policy より先に作られうる。
  depends_on = [aws_iam_role_policy.this, aws_iam_role_policies_exclusive.this, aws_iam_role_policy_attachments_exclusive.this]
}
