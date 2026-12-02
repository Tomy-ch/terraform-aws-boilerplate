# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition

  # Log Group の ARN を名前から組み、作成の plan でも inline policy の文書を決める（Policy Test が plan で見る）。
  log_group_arn = "arn:${local.partition}:logs:${data.aws_region.current.region}:${local.account}:log-group:${var.name}"
}

# CloudTrail が Log Group へ配送するときに引き受ける role（security-tooling/ADR-0101 決定5）。信頼に条件を置かない
# （CloudTrail User Guide の role の例。委任管理者の配置で渡る aws:SourceArn の値は文書に無い）。
resource "aws_iam_role" "this" {
  name                 = var.name
  max_session_duration = 3600
  permissions_boundary = var.permissions_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  lifecycle {
    precondition {
      condition     = startswith(var.permissions_boundary_arn, "arn:${local.partition}:iam::${local.account}:policy/")
      error_message = "permissions_boundary_arn が、この module と同じアカウントと partition の policy ではありません。"
    }
  }
}

# 鍵の暗号操作は IAM で与えず、Log Group の鍵の Key Policy（親の module.log_key）が role を名指す（ADR-0301 決定12、security-tooling/ADR-0101 決定5）。
resource "aws_iam_role_policy" "this" {
  name = "deliver"
  role = aws_iam_role.this.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${local.log_group_arn}:log-stream:*"
    }]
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
