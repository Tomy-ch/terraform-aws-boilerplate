# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持ち、この fixture の空の role を親に取らない。撤回: KICS がファイルの外の宣言を数えるようになったとき。

locals {
  # 検証の role が apply の席に入るので、残りの4つの席を空の role で埋める。
  empty_roles = {
    plan            = "plan"
    apply_identity  = "apply-identity"
    unlock_identity = "unlock-identity"
    unlock          = "unlock"
  }
}

# Key Policy と Bucket Policy が名指すためだけの role。boundary が全拒否で、policy を付けない。
resource "aws_iam_role" "empty" {
  for_each = local.empty_roles

  name                 = "${var.project}-sandbox-ci-${each.value}"
  permissions_boundary = var.permissions_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowThisAccountOnly"
      Effect    = "Allow"
      Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

module "state_backend" {
  source = "../../.."

  project                                 = var.project
  env                                     = "sandbox"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = aws_iam_role.empty["plan"].arn
    apply           = var.integration_role_arn
    apply_identity  = aws_iam_role.empty["apply_identity"].arn
    unlock_identity = aws_iam_role.empty["unlock_identity"].arn
    unlock          = aws_iam_role.empty["unlock"].arn
  }
}
