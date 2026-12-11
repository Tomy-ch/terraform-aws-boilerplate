# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たず、tag の書き込みの権限も持たない（deployment-identity/ADR-0201）。撤回: 共通の tag 入力を配線したとき。

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

# thumbprint_list は書かない（deployment-identity/ADR-0101 決定4）。
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

locals {
  issuer = "token.actions.githubusercontent.com"

  # immutable 形式の sub（deployment-identity/ADR-0101 決定2・7）。
  sub_prefix = "repo:${var.github.owner}@${var.github.owner_id}/${var.github.repository}@${var.github.repository_id}"

  roles = {
    plan            = { name = "${var.name_prefix}-ci-plan", environment = "${var.env}-plan" }
    apply           = { name = "${var.name_prefix}-ci-apply", environment = "${var.env}-apply" }
    apply_identity  = { name = "${var.name_prefix}-ci-apply-identity", environment = "${var.env}-apply-identity" }
    unlock_identity = { name = "${var.name_prefix}-ci-unlock-identity", environment = "${var.env}-unlock-identity" }
    unlock          = { name = "${var.name_prefix}-ci-unlock", environment = "${var.env}-unlock" }
    integration     = { name = "${var.name_prefix}-ci-integration", environment = "${var.env}-integration", envs = ["sandbox"] }
    cleanup         = { name = "${var.name_prefix}-ci-cleanup", environment = "${var.env}-cleanup", envs = ["sandbox"] }
    # Config の検証の role（deployment-identity/ADR-0201 決定25）。
    integration_config = { name = "${var.name_prefix}-ci-integration-config", environment = "${var.env}-integration-config", envs = ["sandbox"] }
  }

  # envs を持つ役割は、その env でだけ作る（deployment-identity/ADR-0001 決定1、ADR-0201 決定23-25）。
  env_roles   = { for k, r in local.roles : k => r if contains(try(r.envs, [var.env]), var.env) }
  integration = contains(keys(local.env_roles), "integration")

  # apply-identity は他の role を管理する権限を持つので、resource を分けて先に書き込む（deployment-identity/ADR-0201 決定4）。
  ci_roles = { for k, r in local.env_roles : k => r if k != "apply_identity" }

  # role の作成を待たずに決まる ARN。apply-identity の policy が、まだ無い role を管理する権限を先に持てる。
  role_arns = { for k, r in local.env_roles : k => "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/${r.name}" }

  trust_policies = { for k, r in local.env_roles : k => jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "${local.issuer}:aud"                 = "sts.amazonaws.com"
            "${local.issuer}:sub"                 = "${local.sub_prefix}:environment:${r.environment}"
            "${local.issuer}:repository_id"       = var.github.repository_id
            "${local.issuer}:repository_owner_id" = var.github.owner_id
          }
        }
      },
    ]
  }) }

  all_roles    = merge(aws_iam_role.this, { apply_identity = aws_iam_role.apply_identity })
  all_policies = merge(aws_iam_role_policy.this, { apply_identity = aws_iam_role_policy.apply_identity })
}

resource "aws_iam_role" "apply_identity" {
  name                 = local.roles.apply_identity.name
  max_session_duration = 3600
  assume_role_policy   = local.trust_policies.apply_identity
}

resource "aws_iam_role" "this" {
  for_each = local.ci_roles

  name                 = each.value.name
  max_session_duration = 3600
  assume_role_policy   = local.trust_policies[each.key]

  # 同じ apply で role を足すとき、apply-identity が CreateRole の権限を得てから作る。
  depends_on = [aws_iam_role_policy.apply_identity]
}

moved {
  from = aws_iam_role.this["apply_identity"]
  to   = aws_iam_role.apply_identity
}

resource "aws_iam_role_policies_exclusive" "this" {
  for_each = local.env_roles

  role_name    = local.all_roles[each.key].name
  policy_names = [local.all_policies[each.key].name]
}

# apply-identity の role に env によらず付ける（deployment-identity/ADR-0201 決定21）。
resource "aws_iam_policy" "manage" {
  name = local.manage_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.manage_statements
  })
}

# 管理アカウントの apply-identity の role にだけ付ける（deployment-identity/ADR-0201 決定7）。
resource "aws_iam_policy" "governance" {
  count = local.management ? 1 : 0

  name = local.governance_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.governance_manage_statements
  })

  # 同じ apply で、apply-identity が CreatePolicy の権限を得てから作る（決定4 と同じ順序）。
  depends_on = [aws_iam_role_policy.apply_identity]
}

# 委任管理者の指定と解除（deployment-identity/ADR-0201 決定7・21）。
resource "aws_iam_policy" "governance_2" {
  count = local.management ? 1 : 0

  name = local.governance_2_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat(local.delegated_admin_manage_statements, local.delegated_admin_region_deny.apply)
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# 統制の構成物の読み取り。管理アカウントの plan と apply-identity の role に付ける（deployment-identity/ADR-0201 決定7・21）。
# apply-identity の inline policy から文を受け取るので、inline policy の書き込みに依存させない（決定21）。
resource "aws_iam_policy" "governance_read" {
  count = local.management ? 1 : 0

  name = local.governance_read_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat(local.governance_read_statements, local.delegated_admin_read_statements, local.account_ids_read_statements, local.ec2_report_read_statements)
  })
}

# 委任管理者の指定の読み取り。管理アカウントの plan と apply-identity の role に付ける（deployment-identity/ADR-0201 決定7・21）。
resource "aws_iam_policy" "governance_read_3" {
  count = local.management ? 1 : 0

  name = local.governance_read_3_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.delegated_admin_read_3_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# IAM Identity Center の permission set・付与・割当の読み取り。管理アカウントの plan の role に付ける
# （deployment-identity/ADR-0201 決定7・21）。
resource "aws_iam_policy" "governance_read_2" {
  count = local.identity_center ? 1 : 0

  name = local.governance_read_2_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.identity_center_read_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# IAM Identity Center の permission set・付与・割当の書き込みと読み取り。読みを同じ付与で届け、作成の直後の読み戻しを
# 作成と同じ反映に揃える（deployment-identity/ADR-0201 決定21）。
resource "aws_iam_policy" "governance_3" {
  count = local.identity_center ? 1 : 0

  name = local.governance_3_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat(local.identity_center_manage_statements, local.identity_center_read_statements)
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# EC2 の account status report の Bucket と role の作成と設定（deployment-identity/ADR-0201 決定3・7）。
resource "aws_iam_policy" "governance_4" {
  count = local.ec2_report ? 1 : 0

  name = local.governance_4_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.ec2_report_manage_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

resource "aws_iam_policy" "members" {
  count = local.management ? 1 : 0

  name = local.members_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.members_manage_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# apply の role の workload の権限（deployment-identity/ADR-0201 決定17）。
resource "aws_iam_policy" "workload" {
  name = local.workload_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.workload_manage_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

resource "aws_iam_policy" "workload_read" {
  name = local.workload_read_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.workload_read_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# env の root がユースケースへ渡す値と、S3 の Bucket・CloudWatch Logs・metric alarm の読み取り（deployment-identity/ADR-0201 決定17・21）。
resource "aws_iam_policy" "workload_read_2" {
  name = local.workload_read_2_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.workload_read_2_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# account-baseline の管理（deployment-identity/ADR-0201 決定17・21）。
resource "aws_iam_policy" "workload_2" {
  name = local.workload_2_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.baseline_manage_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# S3 の Bucket・CloudWatch Logs・metric alarm の管理（deployment-identity/ADR-0201 決定13・17）。
resource "aws_iam_policy" "workload_3" {
  name = local.workload_3_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.storage_manage_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# security-tooling の管理と読み取り。security の apply の role と、読み取りは plan の role にも付ける（deployment-identity/ADR-0201 決定13・17）。
resource "aws_iam_policy" "security_tooling" {
  count = local.security ? 1 : 0

  name = local.security_tooling_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.security_tooling_manage_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

resource "aws_iam_policy" "security_tooling_read" {
  count = local.security ? 1 : 0

  name = local.security_tooling_read_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.security_tooling_read_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# audit-evidence の管理。log-archive の apply の role に付ける（deployment-identity/ADR-0201 決定13・17）。
resource "aws_iam_policy" "audit_evidence" {
  count = local.object_lock_configurable ? 1 : 0

  name = local.audit_evidence_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.audit_evidence_manage_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# image-registry の管理と読み取り。dev・stg・prd・sandbox の apply の role と、読み取りは plan の role にも付ける（deployment-identity/ADR-0201 決定13・17）。
resource "aws_iam_policy" "image_registry" {
  count = local.image_registry ? 1 : 0

  name = local.image_registry_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.image_registry_manage_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

resource "aws_iam_policy" "image_registry_read" {
  count = local.image_registry ? 1 : 0

  name = local.image_registry_read_policy_name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.image_registry_read_statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# 検証の role と掃除の role の、usecase ごとの文（deployment-identity/ADR-0201 決定7・21・23・24）。
resource "aws_iam_policy" "replica" {
  for_each = { for k, p in local.replica_policies : k => p if local.integration }

  name = "${var.name_prefix}-ci-${each.key}"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value.statements
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# apply の role が作る role の permissions boundary。role を作る usecase ごとに1つ（deployment-identity/ADR-0201 決定15）。
resource "aws_iam_policy" "boundary" {
  for_each = local.boundary_policy_names

  name = each.value
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat(local.boundary_allow_statements[each.key], local.bootstrap_deny_statements)
  })

  depends_on = [aws_iam_role_policy.apply_identity]
}

# 付け外しは policy ごとの attachment に持たせ、policy_arn で policy を参照する（repository-wide/ADR-0301 決定21、deployment-identity/ADR-0201 決定7）。
resource "aws_iam_role_policy_attachment" "manage" {
  role       = aws_iam_role.apply_identity.name
  policy_arn = aws_iam_policy.manage.arn
}

resource "aws_iam_role_policy_attachment" "governance" {
  count = local.management ? 1 : 0

  role       = aws_iam_role.apply_identity.name
  policy_arn = aws_iam_policy.governance[0].arn
}

resource "aws_iam_role_policy_attachment" "governance_2" {
  count = local.management ? 1 : 0

  role       = aws_iam_role.apply_identity.name
  policy_arn = aws_iam_policy.governance_2[0].arn
}

resource "aws_iam_role_policy_attachment" "governance_read" {
  count = local.management ? 1 : 0

  role       = aws_iam_role.apply_identity.name
  policy_arn = aws_iam_policy.governance_read[0].arn
}

resource "aws_iam_role_policy_attachment" "governance_read_3" {
  count = local.management ? 1 : 0

  role       = aws_iam_role.apply_identity.name
  policy_arn = aws_iam_policy.governance_read_3[0].arn
}

resource "aws_iam_role_policy_attachment" "governance_3" {
  count = local.identity_center ? 1 : 0

  role       = aws_iam_role.apply_identity.name
  policy_arn = aws_iam_policy.governance_3[0].arn
}

resource "aws_iam_role_policy_attachment" "governance_4" {
  count = local.ec2_report ? 1 : 0

  role       = aws_iam_role.apply_identity.name
  policy_arn = aws_iam_policy.governance_4[0].arn
}

resource "aws_iam_role_policy_attachment" "members" {
  count = local.management ? 1 : 0

  role       = aws_iam_role.apply_identity.name
  policy_arn = aws_iam_policy.members[0].arn
}

resource "aws_iam_role_policy_attachment" "workload" {
  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.workload.arn
}

resource "aws_iam_role_policy_attachment" "workload_read" {
  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.workload_read.arn
}

resource "aws_iam_role_policy_attachment" "workload_2" {
  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.workload_2.arn
}

resource "aws_iam_role_policy_attachment" "workload_read_2" {
  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.workload_read_2.arn
}

resource "aws_iam_role_policy_attachment" "workload_3" {
  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.workload_3.arn
}

resource "aws_iam_role_policy_attachment" "security_tooling" {
  count = local.security ? 1 : 0

  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.security_tooling[0].arn
}

resource "aws_iam_role_policy_attachment" "security_tooling_read" {
  count = local.security ? 1 : 0

  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.security_tooling_read[0].arn
}

resource "aws_iam_role_policy_attachment" "audit_evidence" {
  count = local.object_lock_configurable ? 1 : 0

  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.audit_evidence[0].arn
}

resource "aws_iam_role_policy_attachment" "image_registry" {
  count = local.image_registry ? 1 : 0

  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.image_registry[0].arn
}

resource "aws_iam_role_policy_attachment" "image_registry_read" {
  count = local.image_registry ? 1 : 0

  role       = aws_iam_role.this["apply"].name
  policy_arn = aws_iam_policy.image_registry_read[0].arn
}

# plan の role は workload の読み取りを apply の role と同じ policy で受ける（deployment-identity/ADR-0201 決定17）。
resource "aws_iam_role_policy_attachment" "plan_workload_read" {
  role       = aws_iam_role.this["plan"].name
  policy_arn = aws_iam_policy.workload_read.arn
}

resource "aws_iam_role_policy_attachment" "plan_workload_read_2" {
  role       = aws_iam_role.this["plan"].name
  policy_arn = aws_iam_policy.workload_read_2.arn
}

resource "aws_iam_role_policy_attachment" "plan_security_tooling_read" {
  count = local.security ? 1 : 0

  role       = aws_iam_role.this["plan"].name
  policy_arn = aws_iam_policy.security_tooling_read[0].arn
}

resource "aws_iam_role_policy_attachment" "plan_image_registry_read" {
  count = local.image_registry ? 1 : 0

  role       = aws_iam_role.this["plan"].name
  policy_arn = aws_iam_policy.image_registry_read[0].arn
}

resource "aws_iam_role_policy_attachment" "plan_governance_read" {
  count = local.management ? 1 : 0

  role       = aws_iam_role.this["plan"].name
  policy_arn = aws_iam_policy.governance_read[0].arn
}

resource "aws_iam_role_policy_attachment" "plan_governance_read_3" {
  count = local.management ? 1 : 0

  role       = aws_iam_role.this["plan"].name
  policy_arn = aws_iam_policy.governance_read_3[0].arn
}

resource "aws_iam_role_policy_attachment" "plan_governance_read_2" {
  count = local.identity_center ? 1 : 0

  role       = aws_iam_role.this["plan"].name
  policy_arn = aws_iam_policy.governance_read_2[0].arn
}

# 常駐を守る Deny（inline policy）が入ってから、Allow の頁を付ける。
resource "aws_iam_role_policy_attachment" "replica" {
  for_each = aws_iam_policy.replica

  role       = aws_iam_role.this[local.replica_policies[each.key].role].name
  policy_arn = each.value.arn

  depends_on = [aws_iam_role_policy.this]
}

resource "aws_iam_role_policy_attachments_exclusive" "this" {
  for_each = local.env_roles

  role_name   = local.all_roles[each.key].name
  policy_arns = lookup(local.managed_policy_arns, each.key, [])

  depends_on = [
    aws_iam_role_policy_attachment.manage,
    aws_iam_role_policy_attachment.governance,
    aws_iam_role_policy_attachment.governance_2,
    aws_iam_role_policy_attachment.governance_read,
    aws_iam_role_policy_attachment.governance_read_3,
    aws_iam_role_policy_attachment.governance_3,
    aws_iam_role_policy_attachment.governance_4,
    aws_iam_role_policy_attachment.members,
    aws_iam_role_policy_attachment.workload,
    aws_iam_role_policy_attachment.workload_read,
    aws_iam_role_policy_attachment.workload_2,
    aws_iam_role_policy_attachment.workload_read_2,
    aws_iam_role_policy_attachment.workload_3,
    aws_iam_role_policy_attachment.security_tooling,
    aws_iam_role_policy_attachment.security_tooling_read,
    aws_iam_role_policy_attachment.audit_evidence,
    aws_iam_role_policy_attachment.image_registry,
    aws_iam_role_policy_attachment.image_registry_read,
    aws_iam_role_policy_attachment.plan_workload_read,
    aws_iam_role_policy_attachment.plan_workload_read_2,
    aws_iam_role_policy_attachment.plan_security_tooling_read,
    aws_iam_role_policy_attachment.plan_image_registry_read,
    aws_iam_role_policy_attachment.plan_governance_read,
    aws_iam_role_policy_attachment.plan_governance_read_3,
    aws_iam_role_policy_attachment.plan_governance_read_2,
    aws_iam_role_policy_attachment.replica,
  ]
}

module "default_regions" {
  source = "../../../../modules/default-regions"

  home_region = data.aws_region.current.region
}
