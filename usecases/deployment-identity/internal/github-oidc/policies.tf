# Action の一覧の根拠（Provider の各 resource が呼ぶ API）は usecases/deployment-identity/docs/adr/0201 が持つ。
locals {
  identity_state_key = "${var.state_bucket_arn}/identity/terraform.tfstate"
  workload_state_key = "${var.state_bucket_arn}/workload/terraform.tfstate"
  # pr/ は Pull Request の plan、branch/ は保護ブランチの plan（deployment-identity/ADR-0201 決定8）。
  plan_output_keys = ["${var.plan_output_bucket_arn}/pr/*", "${var.plan_output_bucket_arn}/branch/*"]

  state_key_read_actions = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags"]
  # deployment-identity/ADR-0201 決定5。
  state_key_administration_actions = [
    "kms:CancelKeyDeletion",
    "kms:CreateAlias",
    "kms:DeleteAlias",
    "kms:DescribeKey",
    "kms:DisableKey",
    "kms:DisableKeyRotation",
    "kms:EnableKey",
    "kms:EnableKeyRotation",
    "kms:GetKeyPolicy",
    "kms:GetKeyRotationStatus",
    "kms:ListGrants",
    "kms:ListKeyPolicies",
    "kms:ListResourceTags",
    "kms:PutKeyPolicy",
    "kms:RevokeGrant",
    "kms:RotateKeyOnDemand",
    "kms:ScheduleKeyDeletion",
    "kms:TagResource",
    "kms:UntagResource",
    "kms:UpdateAlias",
    "kms:UpdateKeyDescription",
  ]
  state_key_arn_prefix = "arn:${data.aws_partition.current.partition}:kms:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:key/"

  identity_role_arns = [for k in keys(local.env_roles) : local.role_arns[k]]

  iam_arn_prefix  = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}"
  ci_arn_patterns = ["${local.iam_arn_prefix}:role/${var.name_prefix}-ci-*", "${local.iam_arn_prefix}:policy/${var.name_prefix}-ci-*"]
  # break-glass の Deny は path の pattern で書く（deployment-identity/ADR-0201 決定5）。入力はこの prefix の下に限る。
  break_glass_arn_prefixes = [for t in ["group", "role", "user"] : "${local.iam_arn_prefix}:${t}/break-glass/"]

  workload_policy_name        = "${var.name_prefix}-ci-apply-workload"
  workload_policy_arn         = "${local.iam_arn_prefix}:policy/${local.workload_policy_name}"
  workload_read_policy_name   = "${var.name_prefix}-ci-apply-workload-read"
  workload_read_policy_arn    = "${local.iam_arn_prefix}:policy/${local.workload_read_policy_name}"
  workload_2_policy_name      = "${var.name_prefix}-ci-apply-workload-2"
  workload_2_policy_arn       = "${local.iam_arn_prefix}:policy/${local.workload_2_policy_name}"
  workload_read_2_policy_name = "${var.name_prefix}-ci-apply-workload-read-2"
  workload_read_2_policy_arn  = "${local.iam_arn_prefix}:policy/${local.workload_read_2_policy_name}"
  workload_3_policy_name      = "${var.name_prefix}-ci-apply-workload-3"
  workload_3_policy_arn       = "${local.iam_arn_prefix}:policy/${local.workload_3_policy_name}"
  workload_read_policy_arns   = [local.workload_read_policy_arn, local.workload_read_2_policy_arn]
  workload_policy_arns        = [local.workload_policy_arn, local.workload_read_policy_arn, local.workload_2_policy_arn, local.workload_read_2_policy_arn, local.workload_3_policy_arn]
  # 決定13・14。role を作る usecase ごとの、IAM の名前の先頭に置く小文字の接頭辞と、その role を渡すサービス。IAM の書き込みの
  # Allow は usecase ごとにこの組と決定15 の boundary で書き、ほかの usecase の組と束ねない。passed は渡してよい role の名前の
  # pattern で、audit-evidence は複製の role だけを渡し、Batch Replication の role を渡さない（決定13）。image-registry の role は
  # どのサービスにも渡さない（passed_to が空）ので、pass_roles の文を policy に結ばない。
  security       = var.env == "security"
  image_registry = contains(["dev", "stg", "prd", "sandbox"], var.env)
  usecase_iam_all = {
    "ops-notification" = { prefix = "${var.name_prefix}-ops-", passed_to = ["chatbot.amazonaws.com", "scheduler.amazonaws.com"], passed = ["*"], enabled = true }
    "security-tooling" = { prefix = "${var.name_prefix}-sec-", passed_to = ["cloudtrail.amazonaws.com"], passed = ["*"], enabled = local.security }
    "audit-evidence"   = { prefix = "${var.name_prefix}-audit-", passed_to = ["s3.amazonaws.com"], passed = ["cfg-replication", "gd-replication"], enabled = local.object_lock_configurable }
    "image-registry"   = { prefix = "${var.name_prefix}-ecr-", passed_to = [], passed = ["*"], enabled = local.image_registry }
  }
  usecase_iam           = { for k, u in local.usecase_iam_all : k => u if u.enabled }
  boundary_policy_names = { for k in keys(local.usecase_iam) : k => "${var.name_prefix}-ci-boundary-${k}" }
  boundary_policy_arns  = { for k, n in local.boundary_policy_names : k => "${local.iam_arn_prefix}:policy/${n}" }
  # security-tooling の管理と読み取り（決定13・17）。
  security_tooling_policy_name      = "${var.name_prefix}-ci-apply-security-tooling"
  security_tooling_policy_arns      = [for a in ["${local.iam_arn_prefix}:policy/${local.security_tooling_policy_name}"] : a if local.security]
  security_tooling_read_policy_name = "${var.name_prefix}-ci-apply-security-tooling-read"
  security_tooling_read_policy_arns = [for a in ["${local.iam_arn_prefix}:policy/${local.security_tooling_read_policy_name}"] : a if local.security]
  # audit-evidence の管理（決定13・17）。読み取りは共有の workload の読み取りの policy が持つ。
  audit_evidence_policy_name = "${var.name_prefix}-ci-apply-audit-evidence"
  audit_evidence_policy_arns = [for a in ["${local.iam_arn_prefix}:policy/${local.audit_evidence_policy_name}"] : a if local.object_lock_configurable]
  # image-registry の管理と読み取り（決定13・17）。
  image_registry_policy_name      = "${var.name_prefix}-ci-apply-image-registry"
  image_registry_policy_arns      = [for a in ["${local.iam_arn_prefix}:policy/${local.image_registry_policy_name}"] : a if local.image_registry]
  image_registry_read_policy_name = "${var.name_prefix}-ci-apply-image-registry-read"
  image_registry_read_policy_arns = [for a in ["${local.iam_arn_prefix}:policy/${local.image_registry_read_policy_name}"] : a if local.image_registry]

  bucket_read_actions = [
    "s3:GetAccelerateConfiguration",
    "s3:GetBucketAcl",
    "s3:GetBucketCORS",
    "s3:GetBucketLogging",
    "s3:GetBucketObjectLockConfiguration",
    "s3:GetBucketOwnershipControls",
    "s3:GetBucketPolicy",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetBucketRequestPayment",
    "s3:GetBucketTagging",
    "s3:GetBucketVersioning",
    "s3:GetBucketWebsite",
    "s3:GetEncryptionConfiguration",
    "s3:GetLifecycleConfiguration",
    "s3:GetReplicationConfiguration",
    "s3:ListTagsForResource",
  ]

  bucket_configure_actions = [
    "s3:DeleteBucketPolicy",
    "s3:PutBucketOwnershipControls",
    "s3:PutBucketPolicy",
    "s3:PutBucketPublicAccessBlock",
    "s3:PutBucketVersioning",
    "s3:PutEncryptionConfiguration",
  ]

  # 3つの Bucket に同じ Action を与える文は、Resource を3つにした1つの文にする（inline policy の長さ）。
  bucket_arns = [var.state_bucket_arn, var.plan_output_bucket_arn, var.apply_output_bucket_arn]

  bucket_read_statements = [
    { Sid = "ListBuckets", Effect = "Allow", Action = "s3:ListBucket", Resource = local.bucket_arns },
    { Sid = "ReadBucketConfiguration", Effect = "Allow", Action = local.bucket_read_actions, Resource = local.bucket_arns },
  ]

  identity_read_statements = [
    {
      Sid    = "ReadGitHubProvider"
      Effect = "Allow"
      Action = [
        "iam:GetOpenIDConnectProvider",
        "iam:ListOpenIDConnectProviderTags",
      ]
      Resource = aws_iam_openid_connect_provider.github.arn
    },
    {
      Sid    = "ReadCiRoles"
      Effect = "Allow"
      Action = [
        "iam:GetRole",
        "iam:GetRolePolicy",
        "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies",
        "iam:ListRoleTags",
      ]
      Resource = local.identity_role_arns
    },
    { Sid = "ListKeyAliases", Effect = "Allow", Action = "kms:ListAliases", Resource = "*" },
    {
      Sid      = "ReadCiPolicies"
      Effect   = "Allow"
      Action   = ["iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyTags", "iam:ListPolicyVersions"]
      Resource = "${local.iam_arn_prefix}:policy/${var.name_prefix}-ci-*"
    },
  ]

  # 統制の構成物（organization-baseline）は管理アカウントの identity root だけが持つ（deployment-identity/ADR-0201 決定3）。
  management = var.env == "admin"

  # 組織の ID は作る前に決まらないので、Organizations の ARN は pattern で書く（deployment-identity/ADR-0201 決定4）。
  org_arn_prefix = "arn:${data.aws_partition.current.partition}:organizations::${data.aws_caller_identity.current.account_id}"
  org_root_arns  = ["${local.org_arn_prefix}:root/o-*/r-*"]
  org_ou_arns    = ["${local.org_arn_prefix}:ou/o-*/ou-*"]
  org_policy_arn = "${local.org_arn_prefix}:policy/o-*/*/p-*"
  # メンバーアカウントの ID は作るまで決まらない。
  org_account_arns                         = ["${local.org_arn_prefix}:account/o-*/*"]
  member_account_emails_parameter_arn      = "arn:${data.aws_partition.current.partition}:ssm:${local.regional_arn_suffix}:parameter/${trimsuffix(var.name_prefix, "-${var.env}")}/organization-baseline/member-account-emails"
  identity_center_principals_parameter_arn = "arn:${data.aws_partition.current.partition}:ssm:${local.regional_arn_suffix}:parameter/${trimsuffix(var.name_prefix, "-${var.env}")}/organization-baseline/identity-center-principals"
  # アカウントの ID の一覧は、organization-baseline が parameter に書き、RAM で組織へ共有する（repository-wide/ADR-0605）。
  account_ids_parameter_arn = "arn:${data.aws_partition.current.partition}:ssm:${local.regional_arn_suffix}:parameter/${trimsuffix(var.name_prefix, "-${var.env}")}/organization-baseline/account-ids"
  # メンバーアカウントは、管理アカウントの ID から共有の parameter の完全な ARN を組む（repository-wide/ADR-0605 決定5）。
  shared_account_ids_parameter_arns = [for id in compact([var.management_account_id]) : "arn:${data.aws_partition.current.partition}:ssm:${data.aws_region.current.region}:${id}:parameter/${trimsuffix(var.name_prefix, "-${var.env}")}/organization-baseline/account-ids" if !local.management]
  # 共有の ARN の末尾の ID は作るまで決まらない。
  account_ids_share_arns = ["arn:${data.aws_partition.current.partition}:ram:${local.regional_arn_suffix}:resource-share/*"]

  # IAM Identity Center（deployment-identity/ADR-0201 決定3・4）。permission set の ID は作るまで決まらない。
  identity_center              = local.management && var.identity_center_instance_arn != null
  identity_center_instance_arn = coalesce(var.identity_center_instance_arn, "-")
  identity_center_scope_arns = [
    local.identity_center_instance_arn,
    "arn:${data.aws_partition.current.partition}:sso:::permissionSet/${regex("[^/]+$", local.identity_center_instance_arn)}/*",
  ]
  identity_center_account_arns = [
    for id in distinct(concat([data.aws_caller_identity.current.account_id], sort(values(var.identity_center_member_account_ids)))) :
    "arn:${data.aws_partition.current.partition}:sso:::account/${id}"
  ]
  # 管理アカウントへの割当で Identity Center が呼び手の権限で作る role（IAM Identity Center User Guide「Referencing permission
  # sets in resource policies」）。identity source が us-east-1 のとき path に region が無い。
  identity_center_role_arn = "${local.iam_arn_prefix}:role/aws-reserved/sso.amazonaws.com/${data.aws_region.current.region == "us-east-1" ? "" : "${data.aws_region.current.region}/"}AWSReservedSSO_${trimsuffix(var.name_prefix, "-${var.env}")}-*"
  # permission set に付ける AWS managed policy の閉じた一覧（organization-baseline/ADR-0204）。
  identity_center_managed_policy_arns = [for p in ["ReadOnlyAccess", "job-function/Billing", "AWSSupportAccess", "AdministratorAccess"] : "arn:${data.aws_partition.current.partition}:iam::aws:policy/${p}"]

  break_glass_user_arns  = [for a in var.break_glass_arns : a if strcontains(a, ":user/")]
  break_glass_group_arns = [for a in var.break_glass_arns : a if strcontains(a, ":group/")]
  break_glass_role_arns  = [for a in var.break_glass_arns : a if strcontains(a, ":role/")]
  administrator_access   = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AdministratorAccess"

  # メンバーへ role を配る StackSet の名前は、配る role の名前と同じである。ARN の末尾の ID は作るまで決まらないので `:*` で書く（deployment-identity/ADR-0201 決定3・4）。
  cfn_arn_prefix       = "arn:${data.aws_partition.current.partition}:cloudformation:${local.regional_arn_suffix}"
  bootstrap_read_names = [for r in [var.bootstrap_read_role] : r.name if r != null]
  stack_set_names      = concat([for a in local.break_glass_role_arns : regex("[^/]+$", a)], local.bootstrap_read_names)
  stack_set_arns       = [for n in local.stack_set_names : "${local.cfn_arn_prefix}:stackset/${n}:*"]
  # UpdateStackSet と stack instance の操作は、stackset-target と type の resource 型も要る（Service Authorization Reference）。ARN の形は deployment-identity/ADR-0201 決定4。
  stack_instance_arns = concat(
    local.stack_set_arns,
    [for n in local.stack_set_names : "arn:${data.aws_partition.current.partition}:cloudformation::${data.aws_caller_identity.current.account_id}:stackset-target/${n}:*"],
  )
  stack_set_type_arn     = "arn:${data.aws_partition.current.partition}:cloudformation:*:*:type/resource/AWS-IAM-Role"
  stack_set_write_arns   = concat(local.stack_instance_arns, [local.stack_set_type_arn])
  stack_instance_actions = ["cloudformation:CreateStackInstances", "cloudformation:UpdateStackInstances"]

  governance_policy_name = "${var.name_prefix}-ci-apply-identity-governance"
  governance_policy_arn  = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/${local.governance_policy_name}"
  # 委任管理者の指定と解除は2つ目の policy に置く（決定21）。
  governance_2_policy_name   = "${var.name_prefix}-ci-apply-identity-governance-2"
  governance_2_policy_arn    = "${local.iam_arn_prefix}:policy/${local.governance_2_policy_name}"
  governance_policy_arns     = [for a in [local.governance_policy_arn, local.governance_2_policy_arn] : a if local.management]
  manage_policy_name         = "${var.name_prefix}-ci-apply-identity-manage"
  manage_policy_arn          = "${local.iam_arn_prefix}:policy/${local.manage_policy_name}"
  members_policy_name        = "${var.name_prefix}-ci-apply-identity-members"
  members_policy_arns        = [for a in ["${local.iam_arn_prefix}:policy/${local.members_policy_name}"] : a if local.management]
  apply_identity_policy_arns = concat([local.manage_policy_arn], local.governance_policy_arns, local.members_policy_arns)
  # 統制の読み取りは、plan と apply-identity の role が共有する policy に置く（決定7・21）。
  governance_read_policy_name = "${var.name_prefix}-ci-governance-read"
  governance_read_policy_arns = [for a in ["${local.iam_arn_prefix}:policy/${local.governance_read_policy_name}"] : a if local.management]
  # IAM Identity Center の読み取りは、plan の role には2つ目の読み取りの policy に置き、apply-identity の role には書き込みと
  # 同じ governance-3 に置く（決定21）。付与の条件には管理アカウントで常に登録し、policy は Identity Center のインスタンスを
  # 受けたときだけ作る。文を持たない policy は IAM が拒む。
  governance_read_2_policy_name = "${var.name_prefix}-ci-governance-read-2"
  governance_read_2_policy_arns = [for a in ["${local.iam_arn_prefix}:policy/${local.governance_read_2_policy_name}"] : a if local.management]
  # 委任管理者の指定の読み取りは、plan と apply-identity の role が共有する3つ目の読み取りの policy に置く（決定7・21）。
  governance_read_3_policy_name = "${var.name_prefix}-ci-governance-read-3"
  governance_read_3_policy_arns = [for a in ["${local.iam_arn_prefix}:policy/${local.governance_read_3_policy_name}"] : a if local.management]
  shared_read_policy_arns       = concat(local.governance_read_policy_arns, local.governance_read_2_policy_arns, local.governance_read_3_policy_arns)
  # IAM Identity Center の permission set と割当の作成と設定と読み取り（決定7・21）。
  governance_3_policy_name = "${var.name_prefix}-ci-apply-identity-governance-3"
  governance_3_policy_arns = [for a in ["${local.iam_arn_prefix}:policy/${local.governance_3_policy_name}"] : a if local.management]

  # EC2 の account status report の Bucket と role の作成と設定（決定3・7。organization-baseline/ADR-0102）。
  governance_4_policy_name = "${var.name_prefix}-ci-apply-identity-governance-4"
  governance_4_policy_arns = [for a in ["${local.iam_arn_prefix}:policy/${local.governance_4_policy_name}"] : a if local.management]

  managed_policy_arns = {
    apply_identity = concat(local.apply_identity_policy_arns, local.governance_read_policy_arns, local.governance_read_3_policy_arns, local.identity_center ? local.governance_3_policy_arns : [], local.ec2_report ? local.governance_4_policy_arns : [])
    apply          = concat(local.workload_policy_arns, local.security_tooling_policy_arns, local.security_tooling_read_policy_arns, local.audit_evidence_policy_arns, local.image_registry_policy_arns, local.image_registry_read_policy_arns)
    plan           = concat(local.workload_read_policy_arns, local.security_tooling_read_policy_arns, local.image_registry_read_policy_arns, local.governance_read_policy_arns, local.governance_read_3_policy_arns, local.identity_center ? local.governance_read_2_policy_arns : [])
    integration    = local.replica_policy_arns.integration
    cleanup        = local.replica_policy_arns.cleanup
  }

  regional_arn_suffix = "${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}"
  # workload root の usecase の構成物は、名前を `<name_prefix>-` で始める pattern で限る（決定13）。
  # 置かれる region は provider の region と us-east-1（repository-wide/ADR-0208 決定4・5）。
  workload_regions      = distinct(concat([data.aws_region.current.region], data.aws_partition.current.partition == "aws" ? ["us-east-1"] : []))
  workload_arn_suffixes = [for r in local.workload_regions : "${r}:${data.aws_caller_identity.current.account_id}"]
  workload_key_arns     = [for x in local.workload_arn_suffixes : "arn:${data.aws_partition.current.partition}:kms:${x}:key/*"]
  workload_topic_arns   = [for x in local.workload_arn_suffixes : "arn:${data.aws_partition.current.partition}:sns:${x}:${var.name_prefix}-*"]
  workload_schedule_arns = flatten([for x in local.workload_arn_suffixes : [
    "arn:${data.aws_partition.current.partition}:scheduler:${x}:schedule-group/${var.name_prefix}-*",
    "arn:${data.aws_partition.current.partition}:scheduler:${x}:schedule/${var.name_prefix}-*/*",
  ]])
  workload_key_conditions = {
    StringEquals = { "kms:KeySpec" = "SYMMETRIC_DEFAULT", "kms:KeyUsage" = "ENCRYPT_DECRYPT", "kms:KeyOrigin" = "AWS_KMS" }
    Bool         = { "kms:MultiRegion" = "false" }
  }
  # monitor と subscription の ARN は名前を含まないので、名前で限れない（決定13）。
  workload_budget_arn    = "arn:${data.aws_partition.current.partition}:budgets::${data.aws_caller_identity.current.account_id}:budget/${var.name_prefix}-*"
  anomaly_detection_arns = [for t in ["anomalymonitor", "anomalysubscription"] : "arn:${data.aws_partition.current.partition}:ce::${data.aws_caller_identity.current.account_id}:${t}/*"]
  # project は英小文字と数字だけなので（usecases/deployment-identity の variables.tf）、name_prefix の最初の - の前が project である。
  bootstrap_tag_key = "${split("-", var.name_prefix)[0]}:bootstrap"
  # アカウントの前提の構成物（deployment-identity/ADR-0201 決定3）。aws 以外の partition にはこの role が無いので、文を置かない。
  chatbot_slr_arn = "${local.iam_arn_prefix}:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot"
  chatbot_slr_read_statements = [for s in [
    { Sid = "ReadChatbotServiceLinkedRole", Effect = "Allow", Action = "iam:GetRole", Resource = local.chatbot_slr_arn },
  ] : s if data.aws_partition.current.partition == "aws"]
  # account-baseline の構成物（決定13）。リージョンごとの構成物は、Config と registry のスキャンの設定が使うリージョンに、ほかが
  # repository-wide/ADR-0209 の集合のすべてに在る。ARN の region を `*` にして、region の Deny で限る（ADR-0209 決定4、repository-wide/ADR-0301 決定11 の但し書き）。
  # 集合を持たない partition では account-baseline を plan できないので、リージョンごとの文と Deny を置かない（account-baseline/ADR-0101 決定2）。
  baseline_regions   = sort(tolist(lookup(module.default_regions.by_partition, data.aws_partition.current.partition, toset([]))))
  baseline_supported = length(local.baseline_regions) > 0
  # 費用の掛かる記録（Config）と委任管理者の指定は、使うリージョン（repository-wide/ADR-0209 決定8）にだけ在る。opt-in の
  # リージョン（同 意図的に捨てるもの）は、provider の region でも許さない。
  used_regions = sort(tolist(setintersection(
    lookup(module.default_regions.used_by_partition, data.aws_partition.current.partition, toset([])),
    lookup(module.default_regions.by_partition, data.aws_partition.current.partition, toset([])),
  )))
  account_arn    = "arn:${data.aws_partition.current.partition}:account::${data.aws_caller_identity.current.account_id}:account"
  config_slr_arn = "${local.iam_arn_prefix}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
  # CreateAnalyzer は、Access Analyzer の SLR が無ければ呼び手の権限で作る（Service Authorization Reference の依存の Action）。
  analyzer_slr_arn         = "${local.iam_arn_prefix}:role/aws-service-role/access-analyzer.amazonaws.com/AWSServiceRoleForAccessAnalyzer"
  baseline_arn_suffix      = "*:${data.aws_caller_identity.current.account_id}"
  config_recorder_arn      = "arn:${data.aws_partition.current.partition}:config:${local.baseline_arn_suffix}:configuration-recorder/${var.name_prefix}/*"
  analyzer_arn             = "arn:${data.aws_partition.current.partition}:access-analyzer:${local.baseline_arn_suffix}:analyzer/${var.name_prefix}-external"
  ssm_service_setting_arns = [for id in ["documents/console/public-sharing-permission", "automation/customer-script-log-destination"] : "arn:${data.aws_partition.current.partition}:ssm:${local.baseline_arn_suffix}:servicesetting/ssm/${id}"]
  ec2_region_condition     = { StringEquals = { "ec2:Region" = local.baseline_regions } }
  # アカウントに1つの設定と global のサービス（account・IAM・S3 の Public Access Block）は、リージョンで限らない。
  baseline_account_read_statements = concat([
    { Sid = "ReadAlternateContact", Effect = "Allow", Action = "account:GetAlternateContact", Resource = local.account_arn },
    { Sid = "ReadConfigServiceLinkedRole", Effect = "Allow", Action = "iam:GetRole", Resource = local.config_slr_arn },
    { Sid = "ReadAccountPublicAccessBlock", Effect = "Allow", Action = "s3:GetAccountPublicAccessBlock", Resource = "*" },
    { Sid = "ReadPasswordPolicy", Effect = "Allow", Action = "iam:GetAccountPasswordPolicy", Resource = "*" },
    ], [
    # account alias は sandbox だけに置く（account-baseline/ADR-0104）。
    for s in [{ Sid = "ListAccountAliases", Effect = "Allow", Action = "iam:ListAccountAliases", Resource = "*" }] : s if var.env == "sandbox"
  ])
  # registry のスキャンの設定で管理アカウントを外すのは、Inspector の範囲に合わせるため（security-tooling/ADR-0401 決定6）。
  # resource-level 権限を持たず、削除も同じ PutRegistryScanningConfiguration で BASIC に戻す。
  registry_scanning_read_statements   = local.management ? [] : [{ Sid = "ReadRegistryScanningConfiguration", Effect = "Allow", Action = "ecr:GetRegistryScanningConfiguration", Resource = "*" }]
  registry_scanning_manage_statements = local.management ? [] : [{ Sid = "PutRegistryScanningConfiguration", Effect = "Allow", Action = "ecr:PutRegistryScanningConfiguration", Resource = "*" }]
  baseline_regional_read_statements = concat([
    { Sid = "ReadConfigRecorders", Effect = "Allow", Action = ["config:DescribeConfigurationRecorderStatus", "config:DescribeConfigurationRecorders"], Resource = local.config_recorder_arn },
    { Sid = "ReadAnalyzers", Effect = "Allow", Action = "access-analyzer:GetAnalyzer", Resource = local.analyzer_arn },
    { Sid = "ReadSsmServiceSettings", Effect = "Allow", Action = "ssm:GetServiceSetting", Resource = local.ssm_service_setting_arns },
    { Sid = "ReadDeliveryChannels", Effect = "Allow", Action = "config:DescribeDeliveryChannels", Resource = "*" },
    { Sid = "ReadRetentionConfigurations", Effect = "Allow", Action = "config:DescribeRetentionConfigurations", Resource = "*" },
    { Sid = "ReadEbsEncryptionByDefault", Effect = "Allow", Action = "ec2:GetEbsEncryptionByDefault", Resource = "*", Condition = local.ec2_region_condition },
    { Sid = "DescribeRegions", Effect = "Allow", Action = "ec2:DescribeRegions", Resource = "*", Condition = local.ec2_region_condition },
    { Sid = "ReadVpcBlockPublicAccess", Effect = "Allow", Action = "ec2:DescribeVpcBlockPublicAccessOptions", Resource = "*", Condition = local.ec2_region_condition },
    { Sid = "ReadEmrBlockPublicAccess", Effect = "Allow", Action = "elasticmapreduce:GetBlockPublicAccessConfiguration", Resource = "*" },
  ], local.registry_scanning_read_statements)
  baseline_read_statements       = concat(local.baseline_account_read_statements, [for s in local.baseline_regional_read_statements : s if local.baseline_supported])
  security_contact_parameter_arn = "arn:${data.aws_partition.current.partition}:ssm:${local.regional_arn_suffix}:parameter/${trimsuffix(var.name_prefix, "-${var.env}")}/account-baseline/security-contact"
  workload_read_2_statements = concat(
    [{ Sid = "ReadSecurityContactParameter", Effect = "Allow", Action = "ssm:GetParameter", Resource = local.security_contact_parameter_arn }],
    [for s in [{ Sid = "ReadAccountIdsParameterForWorkload", Effect = "Allow", Action = "ssm:GetParameter", Resource = local.account_ids_parameter_arn }] : s if local.management],
    [for a in local.shared_account_ids_parameter_arns : { Sid = "ReadAccountIdsParameterForWorkload", Effect = "Allow", Action = "ssm:GetParameter", Resource = a }],
    # log-archive の鍵は、この provider のリージョンに在ることを前提にする。IAM の Resource に alias の ARN が効くかは公式に無いので、
    # 鍵の ARN の pattern で限る（決定17）。
    [for id in compact([var.log_archive_account_id]) : { Sid = "DescribeLogArchiveKeys", Effect = "Allow", Action = "kms:DescribeKey", Resource = "arn:${data.aws_partition.current.partition}:kms:${data.aws_region.current.region}:${id}:key/*" }],
    # メンバーアカウントの env の root は、組織の ID と管理アカウントの ID を data source で読む（repository-wide/ADR-0605 決定1）。
    [for s in [{ Sid = "DescribeOrganization", Effect = "Allow", Action = "organizations:DescribeOrganization", Resource = "*" }] : s if !local.management],
    local.storage_read_statements,
  )
  # S3 の Bucket・CloudWatch Logs・metric alarm の構成物（決定13）。S3 の ARN は region とアカウントを持たない。
  workload_bucket_arn           = "arn:${data.aws_partition.current.partition}:s3:::${var.name_prefix}-*"
  workload_log_group_arns       = [for x in local.workload_arn_suffixes : "arn:${data.aws_partition.current.partition}:logs:${x}:log-group:${var.name_prefix}-*"]
  workload_log_delivery_arns    = flatten([for x in local.workload_arn_suffixes : [for t in ["delivery-source", "delivery-destination"] : "arn:${data.aws_partition.current.partition}:logs:${x}:${t}:${var.name_prefix}-*"]])
  workload_log_delivery_id_arns = [for x in local.workload_arn_suffixes : "arn:${data.aws_partition.current.partition}:logs:${x}:delivery:*"]
  workload_alarm_arns           = [for x in local.workload_arn_suffixes : "arn:${data.aws_partition.current.partition}:cloudwatch:${x}:alarm:${var.name_prefix}-*"]
  object_lock_configurable      = var.env == "log-archive"
  storage_read_statements = concat([
    { Sid = "ReadWorkloadBuckets", Effect = "Allow", Action = sort(concat(local.bucket_read_actions, ["s3:GetMetricsConfiguration", "s3:ListBucket"])), Resource = local.workload_bucket_arn },
    {
      Sid      = "ReadWorkloadLogs"
      Effect   = "Allow"
      Action   = ["logs:GetDelivery", "logs:GetDeliveryDestination", "logs:GetDeliverySource", "logs:ListTagsForResource"]
      Resource = concat(local.workload_log_group_arns, local.workload_log_delivery_arns, local.workload_log_delivery_id_arns)
    },
    { Sid = "DescribeWorkloadMetricFilters", Effect = "Allow", Action = "logs:DescribeMetricFilters", Resource = local.workload_log_group_arns },
    { Sid = "DescribeLogGroups", Effect = "Allow", Action = "logs:DescribeLogGroups", Resource = "*" },
    { Sid = "DescribeLogResourcePolicies", Effect = "Allow", Action = "logs:DescribeResourcePolicies", Resource = "*" },
    { Sid = "ReadWorkloadAlarms", Effect = "Allow", Action = ["cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"], Resource = local.workload_alarm_arns },
    ], [for s in [
      { Sid = "ReadGuardDutyFolders", Effect = "Allow", Action = ["s3:GetObject", "s3:GetObjectTagging"], Resource = local.audit_evidence_folder_arn, Condition = local.own_account_bucket_condition },
  ] : s if local.object_lock_configurable])
  # Object Lock の既定の保持の書き込みは、取り消せない保持を掛けるので、log-archive に限る（決定13）。
  # Object Lock を有効にした CreateBucket もこの Action を要する。
  storage_manage_statements = concat([
    {
      Sid       = "CreateWorkloadBuckets"
      Effect    = "Allow"
      Action    = "s3:CreateBucket"
      Resource  = local.workload_bucket_arn
      Condition = { StringEquals = { "s3:x-amz-bucket-namespace" = "account-regional" } }
    },
    # s3:PutLifecycleConfiguration は DeleteBucketLifecycle を、s3:PutMetricsConfiguration は DeleteBucketMetricsConfiguration を兼ねる。
    # s3:AllowVendedLogDeliveryForResource は、Bucket を配送元にする logs:PutDeliverySource が要する。
    { Sid = "ConfigureWorkloadBuckets", Effect = "Allow", Action = sort(concat(local.bucket_configure_actions, ["s3:AllowVendedLogDeliveryForResource", "s3:PutLifecycleConfiguration", "s3:PutMetricsConfiguration"])), Resource = local.workload_bucket_arn },
    ], [for s in [
      { Sid = "PutWorkloadObjectLock", Effect = "Allow", Action = "s3:PutBucketObjectLockConfiguration", Resource = local.workload_bucket_arn },
    ] : s if local.object_lock_configurable], [
    {
      Sid      = "ManageWorkloadLogGroups"
      Effect   = "Allow"
      Action   = ["logs:AssociateKmsKey", "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:DeleteMetricFilter", "logs:DeleteRetentionPolicy", "logs:DisassociateKmsKey", "logs:PutLogGroupDeletionProtection", "logs:PutMetricFilter", "logs:PutRetentionPolicy"]
      Resource = local.workload_log_group_arns
    },
    {
      Sid      = "ManageWorkloadLogDeliveries"
      Effect   = "Allow"
      Action   = ["logs:CreateDelivery", "logs:DeleteDelivery", "logs:DeleteDeliveryDestination", "logs:DeleteDeliverySource", "logs:PutDeliveryDestination", "logs:PutDeliverySource", "logs:UpdateDeliveryConfiguration"]
      Resource = concat(local.workload_log_delivery_arns, local.workload_log_delivery_id_arns)
    },
    { Sid = "PutLogResourcePolicies", Effect = "Allow", Action = "logs:PutResourcePolicy", Resource = "*" },
    { Sid = "DeleteLogResourcePolicies", Effect = "Allow", Action = "logs:DeleteResourcePolicy", Resource = "*" },
    { Sid = "ManageWorkloadAlarms", Effect = "Allow", Action = ["cloudwatch:DeleteAlarms", "cloudwatch:PutMetricAlarm"], Resource = local.workload_alarm_arns },
  ])
  baseline_account_manage_statements = concat([
    # AlternateContactTypes は一覧のキーで、StringEquals は成り立たない。ForAllValues は空の一覧にも成り立つので、Null を外さない（決定4）。
    {
      Sid      = "PutAlternateContact"
      Effect   = "Allow"
      Action   = "account:PutAlternateContact"
      Resource = local.account_arn
      Condition = {
        "ForAllValues:StringEquals" = { "account:AlternateContactTypes" = "SECURITY" }
        Null                        = { "account:AlternateContactTypes" = "false" }
      }
    },
    { Sid = "CreateConfigServiceLinkedRole", Effect = "Allow", Action = "iam:CreateServiceLinkedRole", Resource = local.config_slr_arn, Condition = { StringEquals = { "iam:AWSServiceName" = "config.amazonaws.com" } } },
    { Sid = "CreateAnalyzerServiceLinkedRole", Effect = "Allow", Action = "iam:CreateServiceLinkedRole", Resource = local.analyzer_slr_arn, Condition = { StringEquals = { "iam:AWSServiceName" = "access-analyzer.amazonaws.com" } } },
    # PutConfigurationRecorder は、recorder の role を渡す PassRole を要する（Service Authorization Reference の依存の Action）。
    { Sid = "PassConfigServiceLinkedRole", Effect = "Allow", Action = "iam:PassRole", Resource = local.config_slr_arn, Condition = { StringEquals = { "iam:PassedToService" = "config.amazonaws.com" } } },
    { Sid = "PutAccountPublicAccessBlock", Effect = "Allow", Action = "s3:PutAccountPublicAccessBlock", Resource = "*" },
    ], local.management ? [] : [
    { Sid = "UpdatePasswordPolicy", Effect = "Allow", Action = "iam:UpdateAccountPasswordPolicy", Resource = "*" },
    ], [
    for s in [
      { Sid = "CreateAccountAlias", Effect = "Allow", Action = "iam:CreateAccountAlias", Resource = "*" },
      { Sid = "DeleteAccountAlias", Effect = "Allow", Action = "iam:DeleteAccountAlias", Resource = "*" },
    ] : s if var.env == "sandbox"
  ])
  baseline_regional_manage_statements = concat([
    { Sid = "ManageConfigRecorders", Effect = "Allow", Action = ["config:PutConfigurationRecorder", "config:StartConfigurationRecorder"], Resource = local.config_recorder_arn },
    { Sid = "CreateAnalyzers", Effect = "Allow", Action = "access-analyzer:CreateAnalyzer", Resource = local.analyzer_arn },
    { Sid = "UpdateSsmServiceSettings", Effect = "Allow", Action = "ssm:UpdateServiceSetting", Resource = local.ssm_service_setting_arns },
    { Sid = "PutDeliveryChannels", Effect = "Allow", Action = "config:PutDeliveryChannel", Resource = "*" },
    { Sid = "PutRetentionConfigurations", Effect = "Allow", Action = "config:PutRetentionConfiguration", Resource = "*" },
    { Sid = "EnableEbsEncryptionByDefault", Effect = "Allow", Action = "ec2:EnableEbsEncryptionByDefault", Resource = "*", Condition = local.ec2_region_condition },
    { Sid = "ModifyVpcBlockPublicAccess", Effect = "Allow", Action = "ec2:ModifyVpcBlockPublicAccessOptions", Resource = "*", Condition = local.ec2_region_condition },
    { Sid = "PutEmrBlockPublicAccess", Effect = "Allow", Action = "elasticmapreduce:PutBlockPublicAccessConfiguration", Resource = "*" },
  ], local.registry_scanning_manage_statements)
  baseline_manage_statements = concat(local.baseline_account_manage_statements, [for s in local.baseline_regional_manage_statements : s if local.baseline_supported])
  # aws:RequestedRegion は要求が呼んだ endpoint の region で、常に要求の文脈に在る（IAM User Guide）。StringNotEquals は key が
  # 無い要求も拒む。
  used_region_action_prefixes = ["config:", "ecr:"]
  baseline_region_deny = { for role, statements in {
    plan  = local.baseline_regional_read_statements
    apply = concat(local.baseline_regional_read_statements, local.baseline_regional_manage_statements)
    } : role => [for s in [
      {
        Sid       = "DenyBaselineOutsideRegions"
        Effect    = "Deny"
        Action    = sort(distinct([for a in flatten([for st in statements : st.Action]) : a if !anytrue([for p in local.used_region_action_prefixes : startswith(a, p)])]))
        Resource  = "*"
        Condition = { StringNotEquals = { "aws:RequestedRegion" = local.baseline_regions } }
      },
      {
        Sid       = "DenyBaselineOutsideUsedRegions"
        Effect    = "Deny"
        Action    = sort(distinct([for a in flatten([for st in statements : st.Action]) : a if anytrue([for p in local.used_region_action_prefixes : startswith(a, p)])]))
        Resource  = "*"
        Condition = { StringNotEquals = { "aws:RequestedRegion" = local.used_regions } }
      },
  ] : s if local.baseline_supported] }
  workload_read_statements = concat([
    {
      Sid      = "ReadWorkloadTopics"
      Effect   = "Allow"
      Action   = ["sns:GetTopicAttributes", "sns:ListTagsForResource"]
      Resource = local.workload_topic_arns
    },
    {
      Sid       = "ReadWorkloadKeys"
      Effect    = "Allow"
      Action    = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags"]
      Resource  = local.workload_key_arns
      Condition = local.workload_key_conditions
    },
    {
      Sid      = "ReadWorkloadSchedules"
      Effect   = "Allow"
      Action   = ["scheduler:GetSchedule", "scheduler:GetScheduleGroup", "scheduler:ListTagsForResource"]
      Resource = local.workload_schedule_arns
    },
    { Sid = "DescribeChatConfigurations", Effect = "Allow", Action = "chatbot:DescribeSlackChannelConfigurations", Resource = "*" },
    {
      Sid      = "ReadWorkloadRoles"
      Effect   = "Allow"
      Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies"]
      Resource = "${local.iam_arn_prefix}:role/${var.name_prefix}-*"
    },
    {
      Sid      = "ReadWorkloadPolicies"
      Effect   = "Allow"
      Action   = ["iam:GetPolicy", "iam:GetPolicyVersion"]
      Resource = "${local.iam_arn_prefix}:policy/${var.name_prefix}-*"
    },
    # Provider は tag を付けなくても Read のたびに ListTagsForResource を呼ぶ。
    { Sid = "ReadWorkloadBudgets", Effect = "Allow", Action = ["budgets:ListTagsForResource", "budgets:ViewBudget"], Resource = local.workload_budget_arn },
    { Sid = "ReadAnomalyDetection", Effect = "Allow", Action = ["ce:GetAnomalyMonitors", "ce:GetAnomalySubscriptions", "ce:ListTagsForResource"], Resource = local.anomaly_detection_arns },
  ], local.chatbot_slr_read_statements, local.baseline_read_statements)

  # usecase ごとの IAM の書き込み（決定13・14）。
  usecase_iam_statements = { for k, u in local.usecase_iam : k => {
    manage_roles = {
      Sid    = "ManageBoundedRoles"
      Effect = "Allow"
      Action = [
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePermissionsBoundary",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
        "iam:UpdateRole",
        "iam:UpdateRoleDescription",
      ]
      Resource  = ["${local.iam_arn_prefix}:role/${u.prefix}*"]
      Condition = { StringEquals = { "iam:PermissionsBoundary" = [local.boundary_policy_arns[k]] } }
    }
    attach_policies = {
      Sid      = "AttachWorkloadPolicies"
      Effect   = "Allow"
      Action   = "iam:AttachRolePolicy"
      Resource = ["${local.iam_arn_prefix}:role/${u.prefix}*"]
      Condition = {
        StringEquals = { "iam:PermissionsBoundary" = [local.boundary_policy_arns[k]] }
        ArnLike      = { "iam:PolicyARN" = ["${local.iam_arn_prefix}:policy/${u.prefix}*"] }
      }
    }
    manage_policies = {
      Sid    = "ManageWorkloadPolicies"
      Effect = "Allow"
      Action = [
        "iam:CreatePolicy",
        "iam:CreatePolicyVersion",
        "iam:DeletePolicy",
        "iam:DeletePolicyVersion",
        "iam:ListPolicyVersions",
        "iam:SetDefaultPolicyVersion",
      ]
      Resource = ["${local.iam_arn_prefix}:policy/${u.prefix}*"]
    }
    pass_roles = {
      Sid       = "PassWorkloadRoles"
      Effect    = "Allow"
      Action    = "iam:PassRole"
      Resource  = [for p in u.passed : "${local.iam_arn_prefix}:role/${u.prefix}${p}"]
      Condition = { StringEquals = { "iam:PassedToService" = u.passed_to } }
    }
  } }
  ops_notification_iam = local.usecase_iam_statements["ops-notification"]

  # 組織の trail（決定13・18）。trail は管理アカウントが所有し、委任管理者の要求で評価される ARN のアカウントが公式の文書に無いので、
  # アカウントの位置だけを `*` にする。名前は audit-evidence の公開契約。
  organization_trail_arn = "arn:${data.aws_partition.current.partition}:cloudtrail:${data.aws_region.current.region}:*:trail/${trimsuffix(var.name_prefix, "-${var.env}")}-organization"
  # GuardDuty の finding の通知（決定13）。名前は security-tooling/ADR-0201 決定1 が決める。
  finding_notification_rule_arn  = "arn:${data.aws_partition.current.partition}:events:${local.regional_arn_suffix}:rule/${var.name_prefix}-sec-guardduty"
  finding_notification_queue_arn = "arn:${data.aws_partition.current.partition}:sqs:${local.regional_arn_suffix}:${var.name_prefix}-sec-guardduty-dlq"
  # GuardDuty の finding の書き出し先（決定13、security-tooling/ADR-0104）。detector と書き出し先の ID は AWS が振るので ID の位置を
  # `*` にし、region の位置も `*` にして DenyFindingExportOutsideUsedRegions で使うリージョンに限る（repository-wide/ADR-0209 決定4）。
  finding_detector_arn    = "arn:${data.aws_partition.current.partition}:guardduty:${local.baseline_arn_suffix}:detector/*"
  finding_destination_arn = "${local.finding_detector_arn}/publishingdestination/*"
  # Config の組織の aggregator（決定13・14・18）。ARN の末尾は AWS が振る ID で、名前で名指せない（Service Authorization Reference）。
  config_aggregator_arn      = "arn:${data.aws_partition.current.partition}:config:${local.regional_arn_suffix}:config-aggregator/*"
  config_aggregator_role_arn = "${local.iam_arn_prefix}:role/${local.usecase_iam_all["security-tooling"].prefix}config-org"
  # IAM Access Analyzer の組織の外部アクセスの analyzer（決定13、security-tooling/ADR-0303）。名前は security-tooling の公開契約。
  # 同じ Action を account-baseline の analyzer が repository-wide/ADR-0209 の集合のすべてで使うので、Action を拒む Deny を置かず、
  # Resource を使うリージョンの ARN に限る（ADR-0209 決定4）。削除と tag の書き込みは与えない（決定18）。
  organization_analyzer_arns = [for r in local.used_regions : "arn:${data.aws_partition.current.partition}:access-analyzer:${r}:${data.aws_caller_identity.current.account_id}:analyzer/${trimsuffix(var.name_prefix, "-${var.env}")}-organization-external"]
  # Provider は tag を GetAnalyzer の応答から取り、ListTagsForResource を呼ばない。
  security_tooling_analyzer_manage_statements = [for s in [{ Sid = "CreateOrganizationAnalyzers", Effect = "Allow", Action = "access-analyzer:CreateAnalyzer", Resource = local.organization_analyzer_arns }] : s if length(local.used_regions) > 0]
  security_tooling_analyzer_read_statements   = [for s in [{ Sid = "ReadOrganizationAnalyzers", Effect = "Allow", Action = "access-analyzer:GetAnalyzer", Resource = local.organization_analyzer_arns }] : s if length(local.used_regions) > 0]
  # trail の削除・logging の停止・selector と tag の書き込みは与えない（決定18）。CloudTrail が引き受ける role は inline policy
  # だけを持つので、customer managed policy の書き込みを置かない。
  security_tooling_manage_statements = concat(
    [{ Sid = "ManageOrganizationTrail", Effect = "Allow", Action = ["cloudtrail:CreateTrail", "cloudtrail:StartLogging", "cloudtrail:UpdateTrail"], Resource = local.organization_trail_arn }],
    # 組織の trail を作る主体の最小権限のうち、委任管理者の security に要る読み（CloudTrail User Guide「Prepare for creating a
    # trail for your organization」）。信頼アクセスと SLR の作成は与えない（決定13 の公式推奨からの逸脱）。
    [for a in ["organizations:ListAccounts", "organizations:ListAWSServiceAccessForOrganization"] : { Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*" }],
    [{ Sid = "ReadCloudTrailServiceLinkedRole", Effect = "Allow", Action = "iam:GetRole", Resource = "${local.iam_arn_prefix}:role/aws-service-role/cloudtrail.amazonaws.com/AWSServiceRoleForCloudTrail" }],
    flatten([for k, s in local.usecase_iam_statements : [s.manage_roles, s.pass_roles] if k == "security-tooling"]),
    [
      { Sid = "ManageFindingNotificationRule", Effect = "Allow", Action = ["events:DeleteRule", "events:PutRule", "events:RemoveTargets"], Resource = local.finding_notification_rule_arn },
      # events:TargetArn は target の ARN の配列で、dead-letter queue の ARN を含まない（Service Authorization Reference）。
      {
        Sid      = "PutFindingNotificationTarget"
        Effect   = "Allow"
        Action   = "events:PutTargets"
        Resource = local.finding_notification_rule_arn
        Condition = {
          "ForAllValues:ArnEquals" = { "events:TargetArn" = ["arn:${data.aws_partition.current.partition}:sns:${local.regional_arn_suffix}:${var.name_prefix}-ops-notification"] }
          Null                     = { "events:TargetArn" = "false" }
        }
      },
      # message の読み・削除・消去・移動・送信は与えない（security-tooling/ADR-0201 決定1）。
      { Sid = "ManageFindingNotificationQueue", Effect = "Allow", Action = ["sqs:CreateQueue", "sqs:DeleteQueue", "sqs:SetQueueAttributes"], Resource = local.finding_notification_queue_arn },
    ],
    local.security_tooling_finding_export_manage_statements,
    local.security_tooling_finding_export_destination_statements,
    local.security_tooling_macie_manage_statements,
    local.security_tooling_analyzer_manage_statements,
    [
      # aggregator の削除と tag の書き込みは与えない（決定18）。削除は、集めたデータも消す。
      { Sid = "PutConfigAggregator", Effect = "Allow", Action = "config:PutConfigurationAggregator", Resource = local.config_aggregator_arn },
      # 委任管理者が Put を呼ぶと、Config が呼び手の資格情報で ListDelegatedAdministrators を呼び、委任を確かめる（AWS Config API
      # Reference の PutConfigurationAggregator）。resource 型を持たない（Service Authorization Reference）。
      { Sid = "ListConfigDelegatedAdministrators", Effect = "Allow", Action = "organizations:ListDelegatedAdministrators", Resource = "*" },
      # PassWorkloadRoles の渡し先に足すと、接頭辞のどの role も Config へ渡せるので、role を1つ名指す文に分ける（決定14）。
      {
        Sid       = "PassConfigAggregatorRole"
        Effect    = "Allow"
        Action    = "iam:PassRole"
        Resource  = local.config_aggregator_role_arn
        Condition = { StringEquals = { "iam:PassedToService" = ["config.amazonaws.com"] } }
      },
    ],
  )
  # CreatePublishingDestination は resource 型を持たない（Service Authorization Reference）。tag を付けないので TagResource を
  # 与えない。GuardDuty は書き出しを設定する主体に、宛先の Bucket の GetBucketLocation と PutObject を求める（GuardDuty User
  # Guide「Exporting generated findings to Amazon S3」）。宛先の GuardDuty の受けの Bucket の Bucket Policy はこの role を許さない
  # （security-tooling/ADR-0104 決定4）。S3 の Action の aws:RequestedRegion は Bucket のリージョンなので、region の Deny に入れない。
  security_tooling_finding_export_manage_statements = [for s in [
    { Sid = "GuarddutyCreatePublishingDestination", Effect = "Allow", Action = "guardduty:CreatePublishingDestination", Resource = "*" },
    { Sid = "ManageFindingPublishingDestinations", Effect = "Allow", Action = ["guardduty:DeletePublishingDestination", "guardduty:UpdatePublishingDestination"], Resource = local.finding_destination_arn },
  ] : s if local.baseline_supported]
  # audit-evidence の保管庫の名前（audit-evidence の README の公開契約）。
  audit_archive_bucket_arn = one([for id in compact([var.log_archive_account_id]) : "arn:${data.aws_partition.current.partition}:s3:::${trimsuffix(var.name_prefix, "-${var.env}")}-log-archive-audit-${id}-${data.aws_region.current.region}-an"])
  security_tooling_finding_export_destination_statements = flatten([for id in compact([var.log_archive_account_id]) : [for s in [
    { Sid = "FindingExportDestinationLocation", Effect = "Allow", Action = "s3:GetBucketLocation", Resource = "arn:${data.aws_partition.current.partition}:s3:::${trimsuffix(var.name_prefix, "-${var.env}")}-log-archive-audit-gd-${id}-${data.aws_region.current.region}-an" },
    { Sid = "FindingExportDestinationWrite", Effect = "Allow", Action = "s3:PutObject", Resource = "arn:${data.aws_partition.current.partition}:s3:::${trimsuffix(var.name_prefix, "-${var.env}")}-log-archive-audit-gd-${id}-${data.aws_region.current.region}-an/AWSLogs/${data.aws_caller_identity.current.account_id}/GuardDuty/*" },
  ] : s if local.baseline_supported]])
  # Provider は書き出し先の tag を DescribePublishingDestination の応答から取り、ListTagsForResource を呼ばない。作成の後も、
  # 状態が PUBLISHING になるまで DescribePublishingDestination で待つ。
  security_tooling_finding_export_read_statements = [for s in [
    { Sid = "ReadFindingPublishingDestinations", Effect = "Allow", Action = "guardduty:DescribePublishingDestination", Resource = local.finding_destination_arn },
    { Sid = "GetGuardDutyDetectors", Effect = "Allow", Action = "guardduty:GetDetector", Resource = local.finding_detector_arn },
    # ListDetectors は resource 型を持たない（Service Authorization Reference）。
    { Sid = "GuarddutyListDetectors", Effect = "Allow", Action = "guardduty:ListDetectors", Resource = "*" },
  ] : s if local.baseline_supported]
  # 書き出し先の Action は、使うリージョンの外を拒む（repository-wide/ADR-0209 決定4）。plan と apply の role の inline policy に置き、
  # boundary へ写さない（決定5 が boundary にも置くと名指す Deny の外。DenyBaseline* と同じ）。
  finding_export_region_deny = { for role, statements in {
    plan  = local.security_tooling_finding_export_read_statements
    apply = concat(local.security_tooling_finding_export_read_statements, local.security_tooling_finding_export_manage_statements)
    } : role => [for s in [{
      Sid       = "DenyFindingExportOutsideUsedRegions"
      Effect    = "Deny"
      Action    = sort(flatten([for st in statements : st.Action]))
      Resource  = "*"
      Condition = { StringNotEquals = { "aws:RequestedRegion" = local.used_regions } }
  }] : s if local.security && length(statements) > 0] }
  # Macie の委任管理者の組織の設定と自分の session（決定13、repository-wide/ADR-0209 決定4）。書き込みは組織の設定の更新だけで、
  # 既存のアカウントのメンバーへの登録は所有者の書き込みの入口が行うので、メンバーの権限は与えない。どの Action も resource 型を
  # 持たない（Service Authorization Reference）ので、Action ごとの文にし、DenyMacieOutsideUsedRegions で使うリージョンに限る。
  security_tooling_macie_manage_statements = [for a in ["macie2:UpdateOrganizationConfiguration"] : { Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*" } if local.baseline_supported]
  security_tooling_macie_read_statements   = [for a in ["macie2:DescribeOrganizationConfiguration", "macie2:GetMacieSession"] : { Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*" } if local.baseline_supported]
  # Macie の Action は、使うリージョンの外を拒む。plan と apply の role の inline policy に置き、boundary へ写さない。
  macie_region_deny = { for role, statements in {
    plan  = local.security_tooling_macie_read_statements
    apply = concat(local.security_tooling_macie_read_statements, local.security_tooling_macie_manage_statements)
    } : role => [for s in [{
      Sid       = "DenyMacieOutsideUsedRegions"
      Effect    = "Deny"
      Action    = sort(flatten([for st in statements : st.Action]))
      Resource  = "*"
      Condition = { StringNotEquals = { "aws:RequestedRegion" = local.used_regions } }
  }] : s if local.security && length(statements) > 0] }
  security_tooling_read_statements = concat(
    [
      { Sid = "ReadOrganizationTrail", Effect = "Allow", Action = ["cloudtrail:GetTrailStatus", "cloudtrail:ListTags"], Resource = local.organization_trail_arn },
      { Sid = "CloudtrailDescribeTrails", Effect = "Allow", Action = "cloudtrail:DescribeTrails", Resource = "*" },
      { Sid = "ReadFindingNotificationRule", Effect = "Allow", Action = ["events:DescribeRule", "events:ListTagsForResource", "events:ListTargetsByRule"], Resource = local.finding_notification_rule_arn },
      { Sid = "ReadFindingNotificationQueue", Effect = "Allow", Action = ["sqs:GetQueueAttributes", "sqs:ListQueueTags"], Resource = local.finding_notification_queue_arn },
    ],
    local.security_tooling_finding_export_read_statements,
    local.security_tooling_macie_read_statements,
    local.security_tooling_analyzer_read_statements,
    [
      # DescribeConfigurationAggregators は resource-level 権限を持たない（Service Authorization Reference）。aggregator を置く
      # provider の region の endpoint への要求に限る。
      { Sid = "ConfigDescribeConfigurationAggregators", Effect = "Allow", Action = "config:DescribeConfigurationAggregators", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = data.aws_region.current.region } } },
      { Sid = "ReadConfigAggregatorTags", Effect = "Allow", Action = "config:ListTagsForResource", Resource = local.config_aggregator_arn },
    ],
  )

  # 受けの Bucket（Config と GuardDuty）の複製のルール（決定13）。受けの Bucket と複製の role の名前は audit-evidence/ADR-0106
  # 決定1・4 が決める。audit-evidence の role は inline policy だけを持つので、customer managed policy の付与と書き込みを置かない。
  audit_evidence_landing_bucket_arns = [for k in ["cfg", "gd"] : "arn:${data.aws_partition.current.partition}:s3:::${local.usecase_iam_all["audit-evidence"].prefix}${k}-*"]
  # GuardDuty の受けの Bucket の folder（audit-evidence/ADR-0106 決定9）。Bucket Policy が、この role の書き込みを folder の key に限る。
  # Bucket は名前の規則（audit-evidence/ADR-0106 決定1）から組む。folder の key は委任管理者のアカウントとリージョンを持ち、
  # この root では決まらないので pattern で書き、Bucket のアカウントをこのアカウントに限る（repository-wide/ADR-0301 決定11）。
  own_account_bucket_condition = { StringEquals = { "s3:ResourceAccount" = data.aws_caller_identity.current.account_id } }
  audit_evidence_folder_arn    = "arn:${data.aws_partition.current.partition}:s3:::${local.usecase_iam_all["audit-evidence"].prefix}gd-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.region}-an/AWSLogs/*/GuardDuty/*/"
  audit_evidence_manage_statements = concat(
    [
      { Sid = "PutLandingReplication", Effect = "Allow", Action = "s3:PutReplicationConfiguration", Resource = local.audit_evidence_landing_bucket_arns },
      # aws_s3_object の Create は PutObject を、Read は HeadObject（s3:GetObject）と tag の読み取りを呼ぶ（Provider 6.73.0）。
      { Sid = "WriteGuardDutyFolders", Effect = "Allow", Action = "s3:PutObject", Resource = local.audit_evidence_folder_arn, Condition = local.own_account_bucket_condition },
    ],
    flatten([for k, s in local.usecase_iam_statements : [s.manage_roles, s.pass_roles] if k == "audit-evidence"]),
  )

  # ECR の repository と、その lifecycle policy・repository policy（決定13・18）。置かれるのは provider の region だけ。repository の
  # 削除と tag の書き込みは与えない。push の role は inline policy だけを持ち、どのサービスにも渡さないので、customer managed
  # policy の付与と書き込みと PassRole を置かない。
  image_registry_repository_arn = "arn:${data.aws_partition.current.partition}:ecr:${local.regional_arn_suffix}:repository/${var.name_prefix}/*"
  image_registry_manage_statements = concat(
    [{
      Sid    = "ManageRepositories"
      Effect = "Allow"
      Action = [
        "ecr:CreateRepository",
        "ecr:DeleteLifecyclePolicy",
        "ecr:DeleteRepositoryPolicy",
        "ecr:PutImageScanningConfiguration",
        "ecr:PutImageTagMutability",
        "ecr:PutLifecyclePolicy",
        "ecr:SetRepositoryPolicy",
      ]
      Resource = local.image_registry_repository_arn
    }],
    [for k, s in local.usecase_iam_statements : s.manage_roles if k == "image-registry"],
  )
  image_registry_read_statements = [{
    Sid      = "ReadRepositories"
    Effect   = "Allow"
    Action   = ["ecr:DescribeRepositories", "ecr:GetLifecyclePolicy", "ecr:GetRepositoryPolicy", "ecr:ListTagsForResource"]
    Resource = local.image_registry_repository_arn
  }]

  # apply の role の workload の管理（決定13・14・18）。鍵と Topic の削除は与えない。
  workload_manage_statements = [
    {
      Sid      = "CreateWorkloadKeys"
      Effect   = "Allow"
      Action   = "kms:CreateKey"
      Resource = "*"
      Condition = {
        StringEquals         = { "kms:KeySpec" = "SYMMETRIC_DEFAULT", "kms:KeyUsage" = "ENCRYPT_DECRYPT" }
        StringEqualsIfExists = { "kms:KeyOrigin" = "AWS_KMS" }
        BoolIfExists         = { "kms:MultiRegion" = "false" }
      }
    },
    {
      Sid       = "ManageWorkloadKeys"
      Effect    = "Allow"
      Action    = ["kms:EnableKeyRotation", "kms:PutKeyPolicy"]
      Resource  = local.workload_key_arns
      Condition = local.workload_key_conditions
    },
    {
      Sid      = "ManageWorkloadKeyAliases"
      Effect   = "Allow"
      Action   = ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"]
      Resource = concat([for x in local.workload_arn_suffixes : "arn:${data.aws_partition.current.partition}:kms:${x}:alias/${var.name_prefix}-*"], local.workload_key_arns)
    },
    {
      Sid      = "ManageWorkloadTopics"
      Effect   = "Allow"
      Action   = ["sns:CreateTopic", "sns:SetTopicAttributes"]
      Resource = local.workload_topic_arns
    },
    {
      Sid      = "ManageWorkloadSchedules"
      Effect   = "Allow"
      Action   = ["scheduler:CreateSchedule", "scheduler:CreateScheduleGroup", "scheduler:DeleteSchedule", "scheduler:DeleteScheduleGroup", "scheduler:UpdateSchedule"]
      Resource = local.workload_schedule_arns
    },
    { Sid = "CreateChatConfigurations", Effect = "Allow", Action = "chatbot:CreateSlackChannelConfiguration", Resource = "*" },
    {
      Sid      = "ManageChatConfigurations"
      Effect   = "Allow"
      Action   = ["chatbot:DeleteSlackChannelConfiguration", "chatbot:UpdateSlackChannelConfiguration"]
      Resource = "arn:${data.aws_partition.current.partition}:chatbot::${data.aws_caller_identity.current.account_id}:chat-configuration/slack-channel/${var.name_prefix}-*"
    },
    # 共有の policy の文書を env で変えないために、ops-notification の組だけを使う（決定13・14・17）。
    local.ops_notification_iam.manage_roles,
    local.ops_notification_iam.attach_policies,
    # iam:PermissionsBoundary を受けないので、条件つきの文に入れない。
    { Sid = "ListWorkloadRoleInstanceProfiles", Effect = "Allow", Action = "iam:ListInstanceProfilesForRole", Resource = "${local.iam_arn_prefix}:role/${var.name_prefix}-*" },
    local.ops_notification_iam.manage_policies,
    local.ops_notification_iam.pass_roles,
    {
      Sid       = "CreateChatbotServiceLinkedRole"
      Effect    = "Allow"
      Action    = "iam:CreateServiceLinkedRole"
      Resource  = local.chatbot_slr_arn
      Condition = { StringEquals = { "iam:AWSServiceName" = "management.chatbot.amazonaws.com" } }
    },
    # budgets:ModifyBudget は予算と通知の作成・更新・削除を1つの Action で許す（決定13・18）。
    { Sid = "ManageWorkloadBudgets", Effect = "Allow", Action = "budgets:ModifyBudget", Resource = local.workload_budget_arn },
    { Sid = "CreateAnomalyMonitors", Effect = "Allow", Action = "ce:CreateAnomalyMonitor", Resource = "*" },
    { Sid = "CreateAnomalySubscriptions", Effect = "Allow", Action = "ce:CreateAnomalySubscription", Resource = "*" },
    {
      Sid      = "ManageAnomalyDetection"
      Effect   = "Allow"
      Action   = ["ce:DeleteAnomalyMonitor", "ce:DeleteAnomalySubscription", "ce:UpdateAnomalyMonitor", "ce:UpdateAnomalySubscription"]
      Resource = local.anomaly_detection_arns
    },
  ]

  # role を作る usecase ごとの boundary の Allow（決定15・16）。Deny は bootstrap_deny_statements を足す。
  boundary_allow_statements = {
    "ops-notification" = concat(
      [
        { Sid = "PublishTopics", Effect = "Allow", Action = "sns:Publish", Resource = [for x in local.workload_arn_suffixes : "arn:${data.aws_partition.current.partition}:sns:${x}:${local.usecase_iam["ops-notification"].prefix}*"] },
        {
          Sid       = "UseKeysViaSns"
          Effect    = "Allow"
          Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
          Resource  = local.workload_key_arns
          Condition = { StringEquals = { "kms:ViaService" = [for r in local.workload_regions : "sns.${r}.amazonaws.com"] } }
        },
        {
          Sid      = "ReadAlarms"
          Effect   = "Allow"
          Action   = ["cloudwatch:DescribeAlarmHistory", "cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"]
          Resource = [for x in local.workload_arn_suffixes : "arn:${data.aws_partition.current.partition}:cloudwatch:${x}:alarm:*"]
        },
      ],
      # boundary は 6,144 文字が上限なので、Sid に service の名前を入れない。
      [for a in ["cloudwatch:DescribeAlarmsForMetric", "cloudwatch:GetMetricData", "cloudwatch:GetMetricStatistics", "cloudwatch:GetMetricWidgetImage", "cloudwatch:ListMetrics"] : { Sid = title(split(":", a)[1]), Effect = "Allow", Action = a, Resource = "*" }],
    )
    # CloudTrail が引き受ける role の、provider の region の自分の Log Group への配送（security-tooling/ADR-0101 決定5）。
    "security-tooling" = concat([
      {
        Sid      = "WriteTrailLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:${data.aws_partition.current.partition}:logs:${local.regional_arn_suffix}:log-group:${local.usecase_iam_all["security-tooling"].prefix}*:log-stream:*"
      },
      # customer managed key で暗号化した Log Group への配送の上限（security-tooling/ADR-0101 決定5、決定16）。Action は
      # CloudWatch Logs User Guide の例の組を、鍵の Resource を持つものに限って列挙する。
      {
        Sid       = "UseKeysViaLogs"
        Effect    = "Allow"
        Action    = ["kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey", "kms:GenerateDataKeyPair", "kms:GenerateDataKeyPairWithoutPlaintext", "kms:GenerateDataKeyWithoutPlaintext", "kms:ReEncryptFrom", "kms:ReEncryptTo"]
        Resource  = "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:key/*"
        Condition = { StringEquals = { "kms:ViaService" = "logs.${data.aws_region.current.region}.amazonaws.com" } }
      },
      ],
      # Config が引き受ける role の、組織の読み取りの上限（決定15）。AWS の managed policy AWSConfigRoleForOrganizations の
      # 4つで、どれも resource-level 権限を持たないので、Action ごとの文にする。
      [for a in ["organizations:DescribeOrganization", "organizations:ListAWSServiceAccessForOrganization", "organizations:ListAccounts", "organizations:ListDelegatedAdministrators"] : { Sid = title(split(":", a)[1]), Effect = "Allow", Action = a, Resource = "*" }],
      # 調査用の role の、log-archive の保管庫の読み取りと、S3 を経た証跡の鍵の復号の上限（security-tooling/ADR-0501 決定1、決定15・16）。
      flatten([for id in compact([var.log_archive_account_id]) : [
        { Sid = "ReadArchiveBucket", Effect = "Allow", Action = ["s3:ListBucket", "s3:ListBucketVersions"], Resource = local.audit_archive_bucket_arn },
        { Sid = "ReadArchiveObjects", Effect = "Allow", Action = ["s3:GetObject", "s3:GetObjectVersion"], Resource = "${local.audit_archive_bucket_arn}/AWSLogs/*" },
        {
          Sid       = "DecryptArchiveViaS3"
          Effect    = "Allow"
          Action    = "kms:Decrypt"
          Resource  = "arn:${data.aws_partition.current.partition}:kms:${data.aws_region.current.region}:${id}:key/*"
          Condition = { StringEquals = { "kms:ViaService" = "s3.${data.aws_region.current.region}.amazonaws.com" } }
        },
      ]]),
    )
    # Config の受けの Bucket から保管庫への複製の role と、Batch Replication の role（audit-evidence/ADR-0106 決定4・8）。
    # 保管庫の名前は受けの Bucket と違い、接頭辞の直後にアカウントの ID を置く。
    "audit-evidence" = [
      { Sid = "LandingBuckets", Effect = "Allow", Action = ["s3:GetReplicationConfiguration", "s3:ListBucket", "s3:PutInventoryConfiguration"], Resource = local.audit_evidence_landing_bucket_arns },
      {
        Sid      = "LandingObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObjectLegalHold", "s3:GetObjectRetention", "s3:GetObjectVersionAcl", "s3:GetObjectVersionForReplication", "s3:GetObjectVersionTagging", "s3:InitiateReplication"]
        Resource = [for a in local.audit_evidence_landing_bucket_arns : "${a}/*"]
      },
      {
        Sid      = "ReplicateToVault"
        Effect   = "Allow"
        Action   = ["s3:ReplicateObject", "s3:ReplicateTags"]
        Resource = [for w in ["Config", "GuardDuty"] : "arn:${data.aws_partition.current.partition}:s3:::${local.usecase_iam_all["audit-evidence"].prefix}${data.aws_caller_identity.current.account_id}-*/AWSLogs/*/${w}/*"]
      },
      {
        Sid       = "UseKeysViaS3"
        Effect    = "Allow"
        Action    = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"]
        Resource  = local.workload_key_arns
        Condition = { StringEquals = { "kms:ViaService" = [for r in local.workload_regions : "s3.${r}.amazonaws.com"] } }
      },
    ]
    # push の role の語彙（image-registry/ADR-0102）。KMS の暗号操作は置かない。push と pull の暗号操作は ECR が作る grant が持つ
    # （`modules/kms` の `via = "ecr"`）。
    "image-registry" = [
      {
        Sid    = "Publish"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:BatchGetImage",
          "ecr:CompleteLayerUpload",
          "ecr:DescribeImageScanFindings",
          "ecr:DescribeImages",
          "ecr:InitiateLayerUpload",
          "ecr:PutImage",
          "ecr:UploadLayerPart",
        ]
        Resource = local.image_registry_repository_arn
      },
      { Sid = "RegistryLogin", Effect = "Allow", Action = "ecr:GetAuthorizationToken", Resource = "*" },
    ]
  }

  # Resource "*" でしか与えられない Action は、Action ごとの別の文にする（deployment-identity/ADR-0201 決定1）。
  governance_wildcard_read_actions = [
    "iam:GetAccountPasswordPolicy",
    "iam:ListOrganizationsFeatures",
    # アカウントの作成の待ち。統制の policy の長さを抑えるため、読みに置く。
    "organizations:DescribeCreateAccountStatus",
    "organizations:DescribeOrganization",
    "organizations:ListAWSServiceAccessForOrganization",
    "organizations:ListAccounts",
    "organizations:ListRoots",
    "sso:ListInstances",
  ]
  governance_read_statements = [for s in concat(
    [for a in local.governance_wildcard_read_actions : { Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*" }],
    [
      {
        Sid      = "ReadOrganizationalUnits"
        Effect   = "Allow"
        Action   = ["organizations:DescribeOrganizationalUnit", "organizations:ListAccountsForParent", "organizations:ListParents", "organizations:ListTagsForResource"]
        Resource = local.org_ou_arns
      },
      {
        Sid      = "ReadOrganizationPolicies"
        Effect   = "Allow"
        Action   = ["organizations:DescribePolicy", "organizations:ListTagsForResource", "organizations:ListTargetsForPolicy"]
        Resource = local.org_policy_arn
      },
      { Sid = "ReadMemberAccounts", Effect = "Allow", Action = ["organizations:DescribeAccount", "organizations:ListParents", "organizations:ListTagsForResource"], Resource = local.org_account_arns },
      { Sid = "ReadMemberAccountEmails", Effect = "Allow", Action = "ssm:GetParameter", Resource = local.member_account_emails_parameter_arn },
      { Sid = "ReadIdentityCenterPrincipals", Effect = "Allow", Action = "ssm:GetParameter", Resource = local.identity_center_principals_parameter_arn },
      { Sid = "ReadBreakGlassUsers", Effect = "Allow", Action = ["iam:GetUser", "iam:ListUserTags"], Resource = local.break_glass_user_arns },
      { Sid = "ReadBreakGlassGroup", Effect = "Allow", Action = ["iam:GetGroup", "iam:GetGroupPolicy"], Resource = local.break_glass_group_arns },
      {
        Sid      = "ReadBreakGlassRole"
        Effect   = "Allow"
        Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:ListRoleTags"]
        Resource = local.break_glass_role_arns
      },
      {
        Sid    = "ReadMemberRoleStackSets"
        Effect = "Allow"
        Action = [
          "cloudformation:DescribeStackInstance",
          "cloudformation:DescribeStackSet",
          "cloudformation:DescribeStackSetOperation",
          "cloudformation:ListStackInstances",
          "cloudformation:ListStackSetOperationResults",
        ]
        Resource = local.stack_set_arns
      },
    ],
  ) : s if local.management]

  identity_center_read_statements = [for s in [
    {
      Sid      = "ReadIdentityCenterPermissionSets"
      Effect   = "Allow"
      Action   = ["sso:DescribePermissionSet", "sso:GetInlinePolicyForPermissionSet", "sso:ListManagedPoliciesInPermissionSet", "sso:ListTagsForResource"]
      Resource = local.identity_center_scope_arns
    },
    { Sid = "ReadIdentityCenterAssignments", Effect = "Allow", Action = "sso:ListAccountAssignments", Resource = concat(local.identity_center_scope_arns, local.identity_center_account_arns) },
  ] : s if local.identity_center]

  # permission set の削除は与えない（deployment-identity/ADR-0201 決定3）。
  identity_center_manage_statements = [
    {
      Sid    = "ManageIdentityCenterPermissionSets"
      Effect = "Allow"
      Action = [
        "sso:AttachManagedPolicyToPermissionSet",
        "sso:CreatePermissionSet",
        "sso:DeleteInlinePolicyFromPermissionSet",
        "sso:DetachManagedPolicyFromPermissionSet",
        "sso:PutInlinePolicyToPermissionSet",
        "sso:UpdatePermissionSet",
      ]
      Resource = local.identity_center_scope_arns
    },
    {
      Sid      = "ManageIdentityCenterAssignments"
      Effect   = "Allow"
      Action   = ["sso:CreateAccountAssignment", "sso:DeleteAccountAssignment", "sso:ProvisionPermissionSet"]
      Resource = concat(local.identity_center_scope_arns, local.identity_center_account_arns)
    },
    {
      Sid      = "ReadIdentityCenterOperationStatus"
      Effect   = "Allow"
      Action   = ["sso:DescribeAccountAssignmentCreationStatus", "sso:DescribeAccountAssignmentDeletionStatus", "sso:DescribePermissionSetProvisioningStatus"]
      Resource = local.identity_center_instance_arn
    },
    # 付与と inline policy の書き込みが要る、resource 型を持たない Action（Service Authorization Reference）。
    { Sid = "SsoPutPermissionsPolicy", Effect = "Allow", Action = "sso:PutPermissionsPolicy", Resource = "*" },
    # aws:ViaAWSService は付けない（deployment-identity/ADR-0201 決定4）。
    {
      Sid    = "ManageIdentityCenterRoles"
      Effect = "Allow"
      Action = [
        "iam:CreateRole",
        "iam:DeleteRole",
        "iam:DeleteRolePolicy",
        "iam:GetRole",
        "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies",
        "iam:PutRolePolicy",
        "iam:UpdateRole",
        "iam:UpdateRoleDescription",
      ]
      Resource = local.identity_center_role_arn
    },
    {
      Sid       = "AttachIdentityCenterRolePolicies"
      Effect    = "Allow"
      Action    = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
      Resource  = local.identity_center_role_arn
      Condition = { ArnEquals = { "iam:PolicyARN" = local.identity_center_managed_policy_arns } }
    },
    { Sid = "ManageIdentityCenterSamlProvider", Effect = "Allow", Action = ["iam:CreateSAMLProvider", "iam:GetSAMLProvider", "iam:UpdateSAMLProvider"], Resource = "${local.iam_arn_prefix}:saml-provider/AWSSSO_*_DO_NOT_DELETE" },
    { Sid = "IamListRoles", Effect = "Allow", Action = "iam:ListRoles", Resource = "*" },
    { Sid = "IamListPolicies", Effect = "Allow", Action = "iam:ListPolicies", Resource = "*" },
  ]

  # アカウントの ID の一覧の parameter と共有の読み（repository-wide/ADR-0605）。統制の読み取りの policy に置く（決定21）。
  account_ids_read_statements = [for s in concat(
    [for a in ["ram:GetResourceShareAssociations", "ram:GetResourceShares", "ssm:DescribeParameters"] : { Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*" }],
    [
      { Sid = "ReadAccountIdsParameter", Effect = "Allow", Action = ["ssm:GetParameter", "ssm:ListTagsForResource"], Resource = local.account_ids_parameter_arn },
      { Sid = "ReadAccountIdsShare", Effect = "Allow", Action = "ram:ListResourceSharePermissions", Resource = local.account_ids_share_arns },
    ],
  ) : s if local.management]

  # 立ち上げの中のメンバーアカウントへの引き受け（repository-wide/ADR-0604 決定6、deployment-identity/ADR-0201 決定22）。
  bootstrap_account_ids = sort(distinct(values(var.bootstrap_member_account_ids)))
  bootstrap_assume_arns = {
    plan           = [for r in [var.bootstrap_read_role] : [for id in local.bootstrap_account_ids : "arn:${data.aws_partition.current.partition}:iam::${id}:role${r.path}${r.name}"] if r != null]
    apply_identity = [for id in local.bootstrap_account_ids : "arn:${data.aws_partition.current.partition}:iam::${id}:role/OrganizationAccountAccessRole"]
  }
  bootstrap_assume_statements = {
    plan           = [for arns in local.bootstrap_assume_arns.plan : { Sid = "AssumeBootstrapReadRoles", Effect = "Allow", Action = "sts:AssumeRole", Resource = arns } if local.management && length(arns) > 0]
    apply_identity = [for s in [{ Sid = "AssumeBootstrapAccessRoles", Effect = "Allow", Action = "sts:AssumeRole", Resource = local.bootstrap_assume_arns.apply_identity }] : s if local.management && length(local.bootstrap_account_ids) > 0]
  }

  # EC2 の account status report の Bucket と role（organization-baseline/ADR-0102。deployment-identity/ADR-0201 決定3）。
  ec2_report       = local.management && var.ec2_report != null
  ec2_report_input = coalesce(var.ec2_report, { bucket_arn = "-", role_arn = "-", key_alias_name = "-" })
  ec2_report_read_statements = [for s in [
    { Sid = "ReadEc2ReportBucket", Effect = "Allow", Action = concat(["s3:ListBucket"], local.bucket_read_actions), Resource = local.ec2_report_input.bucket_arn },
    {
      Sid      = "ReadEc2ReportRole"
      Effect   = "Allow"
      Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:ListRoleTags"]
      Resource = local.ec2_report_input.role_arn
    },
  ] : s if local.ec2_report]
  # 鍵は作るまで ARN が決まらないので、provider の region の key/* を鍵の性質の条件で限る（決定4）。
  ec2_report_key_arns = "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:key/*"
  # Bucket・role の削除は与えない（deployment-identity/ADR-0201 決定3）。鍵は Key Policy を置くまで IAM で設定し、
  # 置いた後は Key Policy の名指しで管理する（organization-baseline/ADR-0102 決定3）。
  ec2_report_manage_statements = [for s in [
    { Sid = "CreateEc2ReportBucket", Effect = "Allow", Action = "s3:CreateBucket", Resource = local.ec2_report_input.bucket_arn },
    { Sid = "ManageEc2ReportBucket", Effect = "Allow", Action = concat(local.bucket_configure_actions, ["s3:PutLifecycleConfiguration"]), Resource = local.ec2_report_input.bucket_arn },
    {
      Sid    = "ManageEc2ReportRole"
      Effect = "Allow"
      Action = [
        "iam:CreateRole",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
        "iam:UpdateRole",
        "iam:UpdateRoleDescription",
      ]
      Resource = local.ec2_report_input.role_arn
    },
    {
      Sid      = "CreateEc2ReportKey"
      Effect   = "Allow"
      Action   = "kms:CreateKey"
      Resource = "*"
      Condition = {
        StringEquals         = { "kms:KeySpec" = "SYMMETRIC_DEFAULT", "kms:KeyUsage" = "ENCRYPT_DECRYPT" }
        StringEqualsIfExists = { "kms:KeyOrigin" = "AWS_KMS" }
        BoolIfExists         = { "kms:MultiRegion" = "false" }
      }
    },
    {
      Sid       = "SetUpEc2ReportKey"
      Effect    = "Allow"
      Action    = concat(local.state_key_read_actions, ["kms:CreateAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy"])
      Resource  = local.ec2_report_key_arns
      Condition = local.workload_key_conditions
    },
    {
      Sid      = "CreateEc2ReportKeyAlias"
      Effect   = "Allow"
      Action   = "kms:CreateAlias"
      Resource = "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:${local.ec2_report_input.key_alias_name}"
    },
  ] : s if local.ec2_report]
  # deployment-identity/ADR-0201 決定5。
  ec2_report_deny_statements = [for s in [
    { Sid = "DenyEc2ReportChange", Effect = "Deny", Action = "*", Resource = [local.ec2_report_input.role_arn, local.ec2_report_input.bucket_arn, "${local.ec2_report_input.bucket_arn}/*"] },
  ] : s if local.ec2_report]

  governance_wildcard_write_actions = [
    "iam:DeleteAccountPasswordPolicy",
    "iam:DisableOrganizationsRootCredentialsManagement",
    "iam:DisableOrganizationsRootSessions",
    "iam:EnableOrganizationsRootCredentialsManagement",
    "iam:EnableOrganizationsRootSessions",
    "iam:UpdateAccountPasswordPolicy",
    "organizations:CreateAccount",
    "organizations:CreateOrganization",
  ]

  # 組織の削除・メンバーの閉鎖・組織からの除外と、prevent_destroy を持つ構成物の削除は与えない（deployment-identity/ADR-0201 決定3）。
  governance_manage_statements = concat(
    [for a in local.governance_wildcard_write_actions : { Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*" }],
    [for a in ["organizations:DisableAWSServiceAccess", "organizations:EnableAWSServiceAccess"] : {
      Sid       = replace(title(replace(a, ":", " ")), " ", "")
      Effect    = "Allow"
      Action    = a
      Resource  = "*"
      Condition = { StringEquals = { "organizations:ServicePrincipal" = "iam.amazonaws.com" } }
    }],
    [
      {
        Sid       = "CreateOrganizationsServiceLinkedRole"
        Effect    = "Allow"
        Action    = "iam:CreateServiceLinkedRole"
        Resource  = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/organizations.amazonaws.com/AWSServiceRoleForOrganizations"
        Condition = { StringEquals = { "iam:AWSServiceName" = "organizations.amazonaws.com" } }
      },
      { Sid = "ManagePolicyTypes", Effect = "Allow", Action = ["organizations:DisablePolicyType", "organizations:EnablePolicyType"], Resource = local.org_root_arns },
      { Sid = "CreateOrganizationalUnits", Effect = "Allow", Action = "organizations:CreateOrganizationalUnit", Resource = concat(local.org_root_arns, local.org_ou_arns) },
      { Sid = "UpdateOrganizationalUnits", Effect = "Allow", Action = "organizations:UpdateOrganizationalUnit", Resource = local.org_ou_arns },
      # 作ったアカウントを Root から対応表の OU へ移す（Provider の Create が呼ぶ）。
      { Sid = "MoveMemberAccounts", Effect = "Allow", Action = "organizations:MoveAccount", Resource = concat(local.org_account_arns, local.org_root_arns, local.org_ou_arns) },
      {
        Sid      = "ManageOrganizationPolicies"
        Effect   = "Allow"
        Action   = ["organizations:CreatePolicy", "organizations:DeletePolicy", "organizations:UpdatePolicy"]
        Resource = local.org_policy_arn
      },
      # 付け先は Root・OU と、アカウントを名指す policy（deny-bootstrap-role は立ち上げを閉じたアカウントに付ける）の account。
      {
        Sid      = "AttachOrganizationPolicies"
        Effect   = "Allow"
        Action   = ["organizations:AttachPolicy", "organizations:DetachPolicy"]
        Resource = concat(local.org_root_arns, local.org_ou_arns, local.org_account_arns, [local.org_policy_arn])
      },
      { Sid = "ManageBreakGlassUsers", Effect = "Allow", Action = ["iam:CreateUser", "iam:UpdateUser"], Resource = local.break_glass_user_arns },
      {
        Sid    = "ManageBreakGlassGroup"
        Effect = "Allow"
        Action = [
          "iam:AddUserToGroup",
          "iam:CreateGroup",
          "iam:DeleteGroup",
          "iam:DeleteGroupPolicy",
          "iam:ListAttachedGroupPolicies",
          "iam:ListGroupPolicies",
          "iam:PutGroupPolicy",
          "iam:RemoveUserFromGroup",
          "iam:UpdateGroup",
        ]
        Resource = local.break_glass_group_arns
      },
      {
        Sid      = "ManageBreakGlassRole"
        Effect   = "Allow"
        Action   = ["iam:CreateRole", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:UpdateRoleDescription"]
        Resource = local.break_glass_role_arns
      },
      {
        Sid       = "AttachBreakGlassAdministratorAccess"
        Effect    = "Allow"
        Action    = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
        Resource  = local.break_glass_role_arns
        Condition = { ArnEquals = { "iam:PolicyARN" = local.administrator_access } }
      },
      # RAM の API を呼ぶ role には、共有する parameter の resource policy の読み書きが要る（Systems Manager User Guide「Working with shared parameters」）。
      {
        Sid      = "ManageAccountIdsParameter"
        Effect   = "Allow"
        Action   = ["ssm:AddTagsToResource", "ssm:DeleteParameter", "ssm:DeleteResourcePolicy", "ssm:GetResourcePolicies", "ssm:PutParameter", "ssm:PutResourcePolicy", "ssm:RemoveTagsFromResource"]
        Resource = local.account_ids_parameter_arn
      },
      {
        Sid      = "ManageAccountIdsShare"
        Effect   = "Allow"
        Action   = ["ram:AssociateResourceShare", "ram:CreateResourceShare", "ram:DeleteResourceShare", "ram:DisassociateResourceShare", "ram:TagResource", "ram:UntagResource", "ram:UpdateResourceShare"]
        Resource = local.account_ids_share_arns
      },
    ],
  )

  # メンバーアカウントへ role を配る StackSet と、立ち上げの中のメンバーの引き受け（deployment-identity/ADR-0201 決定7・22）。
  members_manage_statements = [for s in concat(
    # StackSet に tag を付けないので、tag を伴う作成を拒む。
    [{ Sid = "CloudformationCreateStackSet", Effect = "Allow", Action = "cloudformation:CreateStackSet", Resource = "*", Condition = { Null = { "aws:TagKeys" = "true" } } }],
    [
      # StackSet と stack instance の削除は与えない。メンバーの break-glass と立ち上げの読み取りの role が消える（deployment-identity/ADR-0201「与えないもの」）。
      { Sid = "UpdateMemberRoleStackSets", Effect = "Allow", Action = "cloudformation:UpdateStackSet", Resource = local.stack_set_write_arns },
      { Sid = "ManageMemberRoleStackInstances", Effect = "Allow", Action = local.stack_instance_actions, Resource = local.stack_instance_arns },
      # TargetRegion は type の評価にだけ付くので、条件はこの文に置く。ForAllValues は空の一覧にも成り立つので、Null を外さない（deployment-identity/ADR-0201 決定4）。
      {
        Sid      = "LimitMemberRoleStackInstanceRegions"
        Effect   = "Allow"
        Action   = local.stack_instance_actions
        Resource = [local.stack_set_type_arn]
        Condition = {
          "ForAllValues:StringEquals" = { "cloudformation:TargetRegion" = data.aws_region.current.region }
          Null                        = { "cloudformation:TargetRegion" = "false" }
        }
      },
    ],
    local.bootstrap_assume_statements.apply_identity,
  ) : s if local.management]

  # 委任管理者の指定（organization-baseline の internal/delegated-admin。deployment-identity/ADR-0201 決定7）。
  # 指定するサービスの主体。Config と Access Analyzer は Organizations の API で、ほかはサービスの API で指定する。
  delegated_admin_service_principals = ["access-analyzer.amazonaws.com", "cloudtrail.amazonaws.com", "config.amazonaws.com", "guardduty.amazonaws.com", "inspector2.amazonaws.com", "securityhub.amazonaws.com"]
  # Macie は指定だけを Organizations に登録させ、解除の登録は許さない（Macie の文書が指定に挙げるのは EnableAWSServiceAccess と
  # RegisterDelegatedAdministrator だけ）。使うリージョンの集合を持たない partition では Macie を指定しないので許さない。
  macie_service_principals = [for p in ["macie.amazonaws.com"] : p if local.baseline_supported]
  cloudtrail_slr_arns = {
    "cloudtrail.amazonaws.com"         = "${local.iam_arn_prefix}:role/aws-service-role/cloudtrail.amazonaws.com/AWSServiceRoleForCloudTrail"
    "context.cloudtrail.amazonaws.com" = "${local.iam_arn_prefix}:role/aws-service-role/context.cloudtrail.amazonaws.com/AWSServiceRoleForCloudTrailEventContext"
  }
  inspector_slr_arn           = "${local.iam_arn_prefix}:role/aws-service-role/inspector2.amazonaws.com/AWSServiceRoleForAmazonInspector2"
  inspector_agentless_slr_arn = "${local.iam_arn_prefix}:role/aws-service-role/agentless.inspector2.amazonaws.com/AWSServiceRoleForAmazonInspector2Agentless"
  inspector_ami_slr_arn       = "${local.iam_arn_prefix}:role/aws-service-role/ami.inspector2.amazonaws.com/AWSServiceRoleForAmazonInspector2Ami"
  # GuardDuty の policy が管理アカウントで GuardDuty を有効にする前提の SLR（organization-baseline/ADR-0101 決定14）。
  guardduty_slr_arn = "${local.iam_arn_prefix}:role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty"
  # GuardDuty・Inspector・Security Hub・Macie の指定はリージョンごとで、ADR-0209 決定8 の使うリージョンに置く。Security Hub の Action は
  # 管理アカウントの hub を resource に取る（Service Authorization Reference）。
  delegated_admin_regional_read_actions   = ["guardduty:ListOrganizationAdminAccounts", "inspector2:ListDelegatedAdminAccounts"]
  delegated_admin_regional_manage_actions = ["guardduty:DisableOrganizationAdminAccount", "guardduty:EnableOrganizationAdminAccount", "inspector2:DisableDelegatedAdminAccount", "inspector2:EnableDelegatedAdminAccount", "macie2:DisableOrganizationAdminAccount", "macie2:EnableOrganizationAdminAccount"]
  macie_read_actions                      = ["macie2:ListOrganizationAdminAccounts"]
  securityhub_hub_arn                     = "arn:${data.aws_partition.current.partition}:securityhub:${local.baseline_arn_suffix}:hub/default"
  securityhub_read_actions                = ["securityhub:ListOrganizationAdminAccounts"]
  securityhub_manage_actions              = ["securityhub:DisableOrganizationAdminAccount", "securityhub:EnableOrganizationAdminAccount"]
  delegated_admin_read_statements = [for s in concat(
    [
      { Sid = "OrganizationsListDelegatedAdministrators", Effect = "Allow", Action = "organizations:ListDelegatedAdministrators", Resource = "*" },
      { Sid = "ReadCloudTrailServiceLinkedRoles", Effect = "Allow", Action = "iam:GetRole", Resource = values(local.cloudtrail_slr_arns) },
    ],
    [for a in local.delegated_admin_regional_read_actions : { Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*" } if local.baseline_supported],
    [for s in [{ Sid = "ReadSecurityHubAdminAccounts", Effect = "Allow", Action = local.securityhub_read_actions, Resource = local.securityhub_hub_arn }] : s if local.baseline_supported],
    # Provider は名前で GetRole を呼び、NoSuchEntity だけを不在と読む。無い role と消えた role への GetRole は path を持たない ARN で
    # 評価されるので、作成の直後の Read と、消えた role の refresh のために両方の ARN を与える。
    [for s in [{ Sid = "ReadGuardDutyServiceLinkedRole", Effect = "Allow", Action = "iam:GetRole", Resource = [local.guardduty_slr_arn, "${local.iam_arn_prefix}:role/AWSServiceRoleForAmazonGuardDuty"] }] : s if local.baseline_supported],
  ) : s if local.management]
  # 使うリージョンの外の拒否を policy の中にも置き、付けた時点から、inline policy と -governance-2 の Deny を待たずに効かせる。
  delegated_admin_read_3_statements = concat(
    local.delegated_admin_read_statements,
    [for a in local.macie_read_actions : { Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*" } if local.baseline_supported && local.management],
    local.delegated_admin_region_deny.plan,
  )
  delegated_admin_manage_statements = concat(
    [
      {
        Sid       = "RegisterDelegatedAdministrators"
        Effect    = "Allow"
        Action    = ["organizations:DeregisterDelegatedAdministrator", "organizations:RegisterDelegatedAdministrator"]
        Resource  = local.org_account_arns
        Condition = { StringEquals = { "organizations:ServicePrincipal" = local.delegated_admin_service_principals } }
      },
    ],
    [for p in local.macie_service_principals : {
      Sid       = "RegisterMacieDelegatedAdministrator"
      Effect    = "Allow"
      Action    = "organizations:RegisterDelegatedAdministrator"
      Resource  = local.org_account_arns
      Condition = { StringEquals = { "organizations:ServicePrincipal" = p } }
    }],
    [
      # GuardDuty・Inspector・Security Hub・Macie の指定は、呼び手の権限で信頼アクセスを有効にする（各サービスの文書）。指定先のアカウントの読み取りは ReadMemberAccounts。
      {
        Sid       = "EnableSecurityServiceAccess"
        Effect    = "Allow"
        Action    = "organizations:EnableAWSServiceAccess"
        Resource  = "*"
        Condition = { StringEquals = { "organizations:ServicePrincipal" = concat(["guardduty.amazonaws.com", "inspector2.amazonaws.com"], local.macie_service_principals, ["securityhub.amazonaws.com"]) } }
      },
      { Sid = "CloudtrailRegisterOrganizationDelegatedAdmin", Effect = "Allow", Action = "cloudtrail:RegisterOrganizationDelegatedAdmin", Resource = "*" },
      { Sid = "CloudtrailDeregisterOrganizationDelegatedAdmin", Effect = "Allow", Action = "cloudtrail:DeregisterOrganizationDelegatedAdmin", Resource = "*" },
      # 指定の中の GetRole は、SLR がまだ無いと path を持たない ARN で評価される。plan は指定を呼ばないので、plan の role に置かない。
      {
        Sid      = "ReadAbsentCloudTrailServiceLinkedRoles"
        Effect   = "Allow"
        Action   = "iam:GetRole"
        Resource = [for a in values(local.cloudtrail_slr_arns) : "${local.iam_arn_prefix}:role/${regex("[^/]+$", a)}"]
      },
    ],
    # CloudTrail の指定は、CloudTrail の SLR が無ければ呼び手の権限で作る（CloudTrail の文書）。
    [for svc, arn in local.cloudtrail_slr_arns : {
      Sid       = svc == "cloudtrail.amazonaws.com" ? "CreateCloudTrailServiceLinkedRole" : "CreateCloudTrailEventContextServiceLinkedRole"
      Effect    = "Allow"
      Action    = "iam:CreateServiceLinkedRole"
      Resource  = arn
      Condition = { StringEquals = { "iam:AWSServiceName" = svc } }
    }],
    # Inspector の指定は、Inspector の3つの SLR が無ければ呼び手の権限で作る。
    [for s in [{
      Sid       = "CreateInspectorServiceLinkedRole"
      Effect    = "Allow"
      Action    = "iam:CreateServiceLinkedRole"
      Resource  = local.inspector_slr_arn
      Condition = { StringEquals = { "iam:AWSServiceName" = "inspector2.amazonaws.com" } }
      }, {
      Sid       = "CreateInspectorAgentlessServiceLinkedRole"
      Effect    = "Allow"
      Action    = "iam:CreateServiceLinkedRole"
      Resource  = local.inspector_agentless_slr_arn
      Condition = { StringEquals = { "iam:AWSServiceName" = "agentless.inspector2.amazonaws.com" } }
      }, {
      Sid       = "CreateInspectorAmiServiceLinkedRole"
      Effect    = "Allow"
      Action    = "iam:CreateServiceLinkedRole"
      Resource  = local.inspector_ami_slr_arn
      Condition = { StringEquals = { "iam:AWSServiceName" = "ami.inspector2.amazonaws.com" } }
    }] : s if local.baseline_supported],
    # organization-baseline が持つ GuardDuty の SLR の作成。読み取りは plan の role と共有する -governance-read-3 が持つ。
    [for s in [{
      Sid       = "CreateGuardDutyServiceLinkedRole"
      Effect    = "Allow"
      Action    = "iam:CreateServiceLinkedRole"
      Resource  = local.guardduty_slr_arn
      Condition = { StringEquals = { "iam:AWSServiceName" = "guardduty.amazonaws.com" } }
    }] : s if local.baseline_supported],
    [for a in local.delegated_admin_regional_manage_actions : { Sid = replace(title(replace(a, ":", " ")), " ", ""), Effect = "Allow", Action = a, Resource = "*" } if local.baseline_supported],
    [for s in [{ Sid = "ManageSecurityHubAdminAccounts", Effect = "Allow", Action = local.securityhub_manage_actions, Resource = local.securityhub_hub_arn }] : s if local.baseline_supported],
  )
  # リージョンごとの Action は使うリージョンの外を拒む（ADR-0209 決定4・8）。
  delegated_admin_region_deny = { for role, actions in {
    plan  = concat(local.delegated_admin_regional_read_actions, local.macie_read_actions, local.securityhub_read_actions)
    apply = concat(local.delegated_admin_regional_read_actions, local.macie_read_actions, local.delegated_admin_regional_manage_actions, local.securityhub_read_actions, local.securityhub_manage_actions)
    } : role => [for s in [{
      Sid       = "DenyDelegatedAdminOutsideRegions"
      Effect    = "Deny"
      Action    = sort(actions)
      Resource  = "*"
      Condition = { StringNotEquals = { "aws:RequestedRegion" = local.used_regions } }
  }] : s if local.baseline_supported && local.management] }

  ci_policy_management_statements = [
    # 作成と削除は CI の policy の名前の pattern で限り、付与は role ごとに列挙した ARN の条件で限る（決定4）。
    {
      Sid      = "ManageCiPolicies"
      Effect   = "Allow"
      Action   = ["iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion"]
      Resource = "${local.iam_arn_prefix}:policy/${var.name_prefix}-ci-*"
    },
    {
      Sid       = "AttachApplyWorkloadPolicy"
      Effect    = "Allow"
      Action    = "iam:AttachRolePolicy"
      Resource  = local.role_arns.apply
      Condition = { ArnEquals = { "iam:PolicyARN" = concat(local.workload_policy_arns, local.security_tooling_policy_arns, local.security_tooling_read_policy_arns, local.audit_evidence_policy_arns, local.image_registry_policy_arns, local.image_registry_read_policy_arns) } }
    },
    # plan の role は workload の読み取りを apply の role と、統制の読み取りを apply-identity の role と同じ policy で受ける（決定7・17）。
    {
      Sid       = "AttachPlanReadPolicy"
      Effect    = "Allow"
      Action    = "iam:AttachRolePolicy"
      Resource  = local.role_arns.plan
      Condition = { ArnEquals = { "iam:PolicyARN" = concat(local.workload_read_policy_arns, local.security_tooling_read_policy_arns, local.image_registry_read_policy_arns, local.shared_read_policy_arns) } }
    },
    {
      Sid       = "AttachApplyIdentityPolicies"
      Effect    = "Allow"
      Action    = "iam:AttachRolePolicy"
      Resource  = local.role_arns.apply_identity
      Condition = { ArnEquals = { "iam:PolicyARN" = concat(local.apply_identity_policy_arns, local.shared_read_policy_arns, local.governance_3_policy_arns, local.governance_4_policy_arns) } }
    },
  ]
  # 検証の role と掃除の role への付与は、role ごとの文に分ける。検証の role の policy を掃除の role に付けられないようにする。
  replica_policy_attach_statements = [for role, sid in { integration = "AttachIntegrationReplicaPolicies", cleanup = "AttachCleanupReplicaPolicies" } : {
    Sid       = sid
    Effect    = "Allow"
    Action    = "iam:AttachRolePolicy"
    Resource  = local.role_arns[role]
    Condition = { ArnEquals = { "iam:PolicyARN" = local.replica_policy_arns[role] } }
  } if length(local.replica_policy_arns[role]) > 0]

  # apply-identity の role の、核の外の権限（deployment-identity/ADR-0201 決定21）。
  manage_statements = concat([
    # s3:PutLifecycleConfiguration は DeleteBucketLifecycle の権限も兼ねる。
    { Sid = "ConfigureBuckets", Effect = "Allow", Action = concat(local.bucket_configure_actions, ["s3:PutLifecycleConfiguration"]), Resource = local.bucket_arns },
    { Sid = "CreateApplyOutputBucket", Effect = "Allow", Action = "s3:CreateBucket", Resource = var.apply_output_bucket_arn },
    {
      Sid    = "ManageGitHubProvider"
      Effect = "Allow"
      Action = [
        "iam:AddClientIDToOpenIDConnectProvider",
        "iam:CreateOpenIDConnectProvider",
        "iam:DeleteOpenIDConnectProvider",
        "iam:RemoveClientIDFromOpenIDConnectProvider",
        "iam:UpdateOpenIDConnectProviderThumbprint",
      ]
      Resource = aws_iam_openid_connect_provider.github.arn
    },
    # state の鍵と出力の鍵とそれぞれの alias を作る権限は与えない（deployment-identity/ADR-0201 決定3）。
    { Sid = "ManageStateKey", Effect = "Allow", Action = ["kms:EnableKeyRotation", "kms:PutKeyPolicy"], Resource = var.state_key_arn },
    { Sid = "ManageOutputKey", Effect = "Allow", Action = ["kms:EnableKeyRotation", "kms:PutKeyPolicy"], Resource = var.output_key_arn },
    ], [for s in [
      {
        Sid       = "CreateChatbotServiceLinkedRole"
        Effect    = "Allow"
        Action    = "iam:CreateServiceLinkedRole"
        Resource  = local.chatbot_slr_arn
        Condition = { StringEquals = { "iam:AWSServiceName" = "management.chatbot.amazonaws.com" } }
      },
      { Sid = "UpdateChatbotServiceLinkedRole", Effect = "Allow", Action = "iam:UpdateRole", Resource = local.chatbot_slr_arn },
    ] : s if data.aws_partition.current.partition == "aws"],
    # メンバーアカウントの identity root は、管理アカウントの ID を data source で読む（repository-wide/ADR-0605 決定1）。
    [for s in [{ Sid = "DescribeOrganization", Effect = "Allow", Action = "organizations:DescribeOrganization", Resource = "*" }] : s if !local.management],
    # メンバーアカウントの identity root は、log-archive の ID を共有の parameter から読む（repository-wide/ADR-0605 決定2）。
    [for a in local.shared_account_ids_parameter_arns : { Sid = "ReadAccountIdsParameter", Effect = "Allow", Action = "ssm:GetParameter", Resource = a }],
  )

  # 検証の role（deployment-identity/ADR-0201 決定23）と掃除の role（同 決定24）。
  project                   = split("-", var.name_prefix)[0]
  integration_boundary_name = "${var.name_prefix}-ci-integration-boundary"
  integration_boundary_arn  = "${local.iam_arn_prefix}:policy/${local.integration_boundary_name}"
  replica_name_prefix       = { for u, p in var.replica_prefixes : u => "${p}*-${var.env}-" }
  replica_key_arn           = "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:key/*"
  resident_key_arn          = "arn:${data.aws_partition.current.partition}:kms:*:${data.aws_caller_identity.current.account_id}:key/*"

  # tag の key は複製の fixture の default_tags の key（project に依らない字面）と同じにする。
  replica_key_tag_condition = { for u, p in var.replica_prefixes : u => {
    StringLike   = { "aws:ResourceTag/tabp:run" = "${p}*" }
    StringEquals = { "aws:ResourceTag/tabp:usecase" = u }
  } }
  # 読み取りの文の条件。無い対象への要求では資源の tag の key が要求の文脈に無く、拒否でなく各 API の不在の応答が返る。
  replica_read_tag_condition = { for u, p in var.replica_prefixes : u => {
    StringLikeIfExists   = { "aws:ResourceTag/tabp:run" = "${p}*" }
    StringEqualsIfExists = { "aws:ResourceTag/tabp:usecase" = u }
  } }

  state_backend_replica_bucket_arns = [for n in ["tfstate", "tfplan", "tfapply"] : "arn:${data.aws_partition.current.partition}:s3:::${local.replica_name_prefix["state-backend"]}${n}-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.region}-an"]
  state_backend_replica_alias_arns  = [for n in ["tfstate", "tfoutput"] : "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:alias/${local.replica_name_prefix["state-backend"]}${n}"]
  state_backend_replica_role_arn    = "${local.iam_arn_prefix}:role/${local.replica_name_prefix["state-backend"]}ci-*"

  # audit-evidence の複製（決定23 の audit-evidence の項）。名前は usecases/audit-evidence の導出（<project>-<env>-audit…）に合わせる。
  audit_evidence_replica_name        = "${local.replica_name_prefix["audit-evidence"]}audit"
  audit_evidence_replica_vault_arn   = "arn:${data.aws_partition.current.partition}:s3:::${local.audit_evidence_replica_name}-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.region}-an"
  audit_evidence_replica_landing_arn = "arn:${data.aws_partition.current.partition}:s3:::${local.audit_evidence_replica_name}-cfg-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.region}-an"
  audit_evidence_replica_bucket_arns = [local.audit_evidence_replica_vault_arn, local.audit_evidence_replica_landing_arn]
  audit_evidence_replica_role_arns   = [for n in ["replication", "batch-replication"] : "${local.iam_arn_prefix}:role/${local.audit_evidence_replica_name}-cfg-${n}"]
  audit_evidence_replica_logs_arn    = "arn:${data.aws_partition.current.partition}:logs:${local.regional_arn_suffix}"
  audit_evidence_replica_log_group   = "${local.audit_evidence_replica_logs_arn}:log-group:${local.audit_evidence_replica_name}-access-log"
  audit_evidence_replica_destination = "${local.audit_evidence_replica_logs_arn}:delivery-destination:${local.audit_evidence_replica_name}-access-log"
  audit_evidence_replica_sources     = [for n in ["access-log", "cfg-access-log"] : "${local.audit_evidence_replica_logs_arn}:delivery-source:${local.audit_evidence_replica_name}-${n}"]
  # image-registry の複製（決定23 の image-registry の項）。名前は usecases/image-registry の main.tf の導出に合わせる。
  image_registry_replica_repository_arn = "arn:${data.aws_partition.current.partition}:ecr:${local.regional_arn_suffix}:repository/${trimsuffix(local.replica_name_prefix["image-registry"], "-")}/*"
  image_registry_replica_role_arn       = "${local.iam_arn_prefix}:role/${local.replica_name_prefix["image-registry"]}ecr-publish-*"
  image_registry_replica_alias_arn      = "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:alias/${local.replica_name_prefix["image-registry"]}ecr"
  # CreateDelivery と UpdateDeliveryConfiguration は配送元と配送先の resource type も要するので、Resource に並べる。
  audit_evidence_replica_delivery_arns    = concat(local.audit_evidence_replica_sources, [local.audit_evidence_replica_destination, "${local.audit_evidence_replica_logs_arn}:delivery:*"])
  audit_evidence_replica_notify_topic_arn = "arn:${data.aws_partition.current.partition}:sns:${local.regional_arn_suffix}:${local.audit_evidence_replica_name}-notify"
  audit_evidence_replica_request_condition = {
    StringLike                  = { "aws:RequestTag/tabp:run" = "${var.replica_prefixes["audit-evidence"]}*" }
    StringEquals                = { "aws:RequestTag/tabp:usecase" = "audit-evidence" }
    "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
  }
  audit_evidence_replica_alarm_arns = [for n in [
    "${local.audit_evidence_replica_name}-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.region}-an-delivery-stalled",
    "${local.audit_evidence_replica_name}-cfg-replication-failed",
    "${local.audit_evidence_replica_name}-cfg-replication-delayed",
  ] : "arn:${data.aws_partition.current.partition}:cloudwatch:${local.regional_arn_suffix}:alarm:${n}"]
  # object の Resource は Bucket の名前の接頭辞に * を含み、ほかの Bucket の同じ形の key にも当たるので、アカウントで限る。
  audit_evidence_replica_account_condition = { StringEquals = { "s3:ResourceAccount" = data.aws_caller_identity.current.account_id } }

  # 1枚の policy に入らないので、頁を手で割る。1枚目は S3・KMS の alias・IAM・CloudTrail、2枚目は CloudWatch Logs、3枚目は CloudWatch。
  audit_evidence_integration_pages = [
    [
      {
        Sid       = "CreateAuditReplicaBuckets"
        Effect    = "Allow"
        Action    = "s3:CreateBucket"
        Resource  = local.audit_evidence_replica_bucket_arns
        Condition = { StringEquals = { "s3:ResourceAccount" = data.aws_caller_identity.current.account_id, "s3:x-amz-bucket-namespace" = "account-regional" } }
      },
      {
        Sid       = "ManageAuditReplicaBuckets"
        Effect    = "Allow"
        Action    = sort(concat(local.bucket_read_actions, local.bucket_configure_actions, ["s3:DeleteBucket", "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:ListBucketVersions", "s3:PutBucketTagging", "s3:PutLifecycleConfiguration", "s3:TagResource"]))
        Resource  = local.audit_evidence_replica_bucket_arns
        Condition = local.audit_evidence_replica_account_condition
      },
      # s3:AllowVendedLogDeliveryForResource は s3:ResourceAccount を受けないので、条件の無い別の文にする。
      { Sid = "AllowAuditReplicaLogDelivery", Effect = "Allow", Action = "s3:AllowVendedLogDeliveryForResource", Resource = local.audit_evidence_replica_bucket_arns },
      {
        Sid       = "ConfigureAuditReplicaVault"
        Effect    = "Allow"
        Action    = ["s3:GetMetricsConfiguration", "s3:PutBucketObjectLockConfiguration", "s3:PutMetricsConfiguration"]
        Resource  = local.audit_evidence_replica_vault_arn
        Condition = local.audit_evidence_replica_account_condition
      },
      { Sid = "PutAuditReplicaReplication", Effect = "Allow", Action = "s3:PutReplicationConfiguration", Resource = local.audit_evidence_replica_landing_arn, Condition = local.audit_evidence_replica_account_condition },
      {
        Sid       = "ManageAuditReplicaObjects"
        Effect    = "Allow"
        Action    = ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectRetention", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"]
        Resource  = [for a in local.audit_evidence_replica_bucket_arns : "${a}/*"]
        Condition = local.audit_evidence_replica_account_condition
      },
      # 保管庫の object にだけ与える（決定23 の audit-evidence の項）。
      {
        Sid       = "GovernAuditReplicaVaultObjects"
        Effect    = "Allow"
        Action    = ["s3:BypassGovernanceRetention", "s3:PutObjectLegalHold", "s3:PutObjectRetention"]
        Resource  = "${local.audit_evidence_replica_vault_arn}/*"
        Condition = local.audit_evidence_replica_account_condition
      },
      {
        Sid      = "ManageAuditReplicaKeyAliases"
        Effect   = "Allow"
        Action   = ["kms:CreateAlias", "kms:DeleteAlias"]
        Resource = concat([for n in ["", "-access-log"] : "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:alias/${local.audit_evidence_replica_name}${n}"], [local.replica_key_arn])
      },
      {
        Sid       = "WriteAuditReplicaRoles"
        Effect    = "Allow"
        Action    = ["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy"]
        Resource  = local.audit_evidence_replica_role_arns
        Condition = { StringEquals = { "iam:PermissionsBoundary" = local.integration_boundary_arn } }
      },
      {
        Sid      = "ReadAuditReplicaRoles"
        Effect   = "Allow"
        Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"]
        Resource = local.audit_evidence_replica_role_arns
      },
      # 受けの Bucket の複製の設定の書き込みが、複製の role を S3 へ渡す。Batch Replication の role は渡さない。
      {
        Sid       = "PassAuditReplicaReplicationRole"
        Effect    = "Allow"
        Action    = "iam:PassRole"
        Resource  = local.audit_evidence_replica_role_arns[0]
        Condition = { StringEquals = { "iam:PassedToService" = "s3.amazonaws.com" } }
      },
      # fixture の書き手の trail（決定23 の audit-evidence の項）。
      {
        Sid      = "ManageAuditReplicaTrail"
        Effect   = "Allow"
        Action   = ["cloudtrail:AddTags", "cloudtrail:CreateTrail", "cloudtrail:DeleteTrail", "cloudtrail:GetTrailStatus", "cloudtrail:ListTags", "cloudtrail:StartLogging"]
        Resource = "arn:${data.aws_partition.current.partition}:cloudtrail:${local.regional_arn_suffix}:trail/${local.audit_evidence_replica_name}-it"
      },
      { Sid = "CloudtrailDescribeTrails", Effect = "Allow", Action = "cloudtrail:DescribeTrails", Resource = "*" },
    ],
    concat(
      [
        {
          Sid      = "ManageAuditReplicaLogGroups"
          Effect   = "Allow"
          Action   = ["logs:AssociateKmsKey", "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:DeleteRetentionPolicy", "logs:DisassociateKmsKey", "logs:ListTagsForResource", "logs:PutLogGroupDeletionProtection", "logs:PutRetentionPolicy", "logs:TagResource"]
          Resource = [local.audit_evidence_replica_log_group, "${local.audit_evidence_replica_log_group}:*"]
        },
        # ForAllValues は空の一覧にも成り立つので、Null を外さない。
        {
          Sid      = "PutAuditReplicaDeliverySources"
          Effect   = "Allow"
          Action   = "logs:PutDeliverySource"
          Resource = local.audit_evidence_replica_sources
          Condition = {
            "ForAllValues:ArnLike" = { "logs:LogGeneratingResourceArns" = local.audit_evidence_replica_bucket_arns }
            Null                   = { "logs:LogGeneratingResourceArns" = "false" }
          }
        },
        {
          Sid       = "PutAuditReplicaDeliveryDestination"
          Effect    = "Allow"
          Action    = "logs:PutDeliveryDestination"
          Resource  = local.audit_evidence_replica_destination
          Condition = { ArnLike = { "logs:DeliveryDestinationResourceArn" = local.audit_evidence_replica_log_group } }
        },
        # Service Authorization Reference は logs:DeleteDeliverySource の resource type を delivery destination とするので、両方の形を並べる。
        # logs:TagResource は tag を伴う PutDeliverySource と PutDeliveryDestination が要する。
        {
          Sid      = "ManageAuditReplicaDeliveryEnds"
          Effect   = "Allow"
          Action   = ["logs:DeleteDeliveryDestination", "logs:DeleteDeliverySource", "logs:GetDeliveryDestination", "logs:GetDeliverySource", "logs:ListTagsForResource", "logs:TagResource"]
          Resource = concat(local.audit_evidence_replica_sources, [local.audit_evidence_replica_destination])
        },
        {
          Sid      = "CreateAuditReplicaDeliveries"
          Effect   = "Allow"
          Action   = "logs:CreateDelivery"
          Resource = local.audit_evidence_replica_delivery_arns
          Condition = {
            StringLike   = { "aws:RequestTag/tabp:run" = "${var.replica_prefixes["audit-evidence"]}*" }
            StringEquals = { "aws:RequestTag/tabp:usecase" = "audit-evidence" }
          }
        },
        # logs:TagResource は tag を伴う CreateDelivery が要する。delivery は名前を持たないので、このリージョンの常駐の delivery にも
        # 複製の tag の対を付けて、下の資源の tag の条件の内へ取り込める。
        {
          Sid      = "TagAuditReplicaDeliveries"
          Effect   = "Allow"
          Action   = "logs:TagResource"
          Resource = "${local.audit_evidence_replica_logs_arn}:delivery:*"
          Condition = {
            StringLike                  = { "aws:RequestTag/tabp:run" = "${var.replica_prefixes["audit-evidence"]}*" }
            StringEquals                = { "aws:RequestTag/tabp:usecase" = "audit-evidence" }
            "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
          }
        },
        {
          Sid       = "ManageAuditReplicaDeliveries"
          Effect    = "Allow"
          Action    = ["logs:DeleteDelivery", "logs:GetDelivery", "logs:ListTagsForResource", "logs:UpdateDeliveryConfiguration"]
          Resource  = local.audit_evidence_replica_delivery_arns
          Condition = local.replica_key_tag_condition["audit-evidence"]
        },
      ],
      [for a in ["DescribeLogGroups", "DescribeResourcePolicies"] : { Sid = "Logs${a}", Effect = "Allow", Action = "logs:${a}", Resource = "*" }],
      # Log Group の resource policy は resource type も、対象を限る条件 key も持たない。リージョンだけを限る。
      [for a in ["PutResourcePolicy", "DeleteResourcePolicy"] : { Sid = "Logs${a}", Effect = "Allow", Action = "logs:${a}", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = data.aws_region.current.region } } }],
      # delivery source と delivery destination の一覧も resource type を持たない。残存の照合が、どの run の複製も残っていないことを数える。
      [for a in ["DescribeDeliverySources", "DescribeDeliveryDestinations"] : { Sid = "Logs${a}", Effect = "Allow", Action = "logs:${a}", Resource = "*", Condition = { StringEquals = { "aws:RequestedRegion" = data.aws_region.current.region } } }],
    ),
    concat(
      # alarm の接頭辞の列挙は、名前の ARN の Resource では通らない。残存の照合が、どの run の複製も残っていないことを数える。
      # このリージョンの常駐の alarm の名前と構成も読める。
      [{ Sid = "CloudwatchDescribeAlarms", Effect = "Allow", Action = "cloudwatch:DescribeAlarms", Resource = "arn:${data.aws_partition.current.partition}:cloudwatch:${local.regional_arn_suffix}:alarm:*" }],
      [
        # alarm の通知先を、fixture が渡す複製の Topic の名前の形に限る。PutMetricAlarm は既存 alarm を上書きでき、その場合は Tags が無視される。
        {
          Sid       = "CreateAuditReplicaAlarms"
          Effect    = "Allow"
          Action    = ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"]
          Resource  = local.audit_evidence_replica_alarm_arns
          Condition = merge(local.audit_evidence_replica_request_condition, { "ForAllValues:StringLike" = { "cloudwatch:AlarmActions" = local.audit_evidence_replica_notify_topic_arn } })
        },
        # 変更と削除の限り方は private_access_integration_pages の SNS の文と同じ。
        { Sid = "ManageAuditReplicaAlarms", Effect = "Allow", Action = "cloudwatch:DeleteAlarms", Resource = local.audit_evidence_replica_alarm_arns, Condition = local.replica_key_tag_condition["audit-evidence"] },
        { Sid = "ReadAuditReplicaAlarms", Effect = "Allow", Action = "cloudwatch:ListTagsForResource", Resource = local.audit_evidence_replica_alarm_arns, Condition = local.replica_read_tag_condition["audit-evidence"] },
      ],
    ),
  ]

  # ops-notification の複製（決定23 の ops-notification の項）。名前は usecases/ops-notification の導出（<project>-<env>-ops-…）に合わせる。
  # usecase は、topic・鍵・alias・schedule group・schedule を provider のリージョンと us-east-1 に、Slack の channel の構成を
  # global に作る（ops-notification/ADR-0001 決定1、repository-wide/ADR-0208）。
  ops_notification_replica_name          = "${local.replica_name_prefix["ops-notification"]}ops"
  ops_notification_replica_east_suffix   = "us-east-1:${data.aws_caller_identity.current.account_id}"
  ops_notification_replica_east          = data.aws_partition.current.partition == "aws"
  ops_notification_replica_list_regions  = { StringEquals = { "aws:RequestedRegion" = distinct(concat([data.aws_region.current.region], local.ops_notification_replica_east ? ["us-east-1"] : [])) } }
  ops_notification_replica_east_key_arn  = "arn:${data.aws_partition.current.partition}:kms:${local.ops_notification_replica_east_suffix}:key/*"
  ops_notification_replica_heartbeat_arn = "${local.iam_arn_prefix}:role/${local.ops_notification_replica_name}-heartbeat"
  ops_notification_replica_chat_role_arn = "${local.iam_arn_prefix}:role/${local.ops_notification_replica_name}-chat"
  ops_notification_replica_role_arns     = [local.ops_notification_replica_heartbeat_arn, local.ops_notification_replica_chat_role_arn]
  ops_notification_replica_policy_arn    = "${local.iam_arn_prefix}:policy/${local.ops_notification_replica_name}-chat-read"
  ops_notification_replica_chat_arn      = "arn:${data.aws_partition.current.partition}:chatbot::${data.aws_caller_identity.current.account_id}:chat-configuration/slack-channel/${local.ops_notification_replica_name}-chat"
  ops_notification_replica_topic_arns = [for i, arn in [
    "arn:${data.aws_partition.current.partition}:sns:${local.regional_arn_suffix}:${local.ops_notification_replica_name}-notification",
    "arn:${data.aws_partition.current.partition}:sns:${local.ops_notification_replica_east_suffix}:${local.ops_notification_replica_name}-notification-us-east-1",
  ] : arn if i == 0 || local.ops_notification_replica_east]
  ops_notification_replica_alias_arns = [for i, arn in [
    "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:alias/${local.ops_notification_replica_name}-notification",
    "arn:${data.aws_partition.current.partition}:kms:${local.ops_notification_replica_east_suffix}:alias/${local.ops_notification_replica_name}-notification-us-east-1",
  ] : arn if i == 0 || local.ops_notification_replica_east]
  ops_notification_replica_group_arns = [for i, arn in [
    "arn:${data.aws_partition.current.partition}:scheduler:${local.regional_arn_suffix}:schedule-group/${local.ops_notification_replica_name}-heartbeat",
    "arn:${data.aws_partition.current.partition}:scheduler:${local.ops_notification_replica_east_suffix}:schedule-group/${local.ops_notification_replica_name}-us-east-1",
  ] : arn if i == 0 || local.ops_notification_replica_east]
  # schedule は、同じ名前の group の中に在る。tag を持たず、作成を要求の tag で限れないので、名前の形が唯一の境界になる。
  ops_notification_replica_schedule_arns = [for i, arn in [
    "arn:${data.aws_partition.current.partition}:scheduler:${local.regional_arn_suffix}:schedule/${local.ops_notification_replica_name}-heartbeat/${local.ops_notification_replica_name}-heartbeat",
    "arn:${data.aws_partition.current.partition}:scheduler:${local.ops_notification_replica_east_suffix}:schedule/${local.ops_notification_replica_name}-us-east-1/${local.ops_notification_replica_name}-us-east-1",
  ] : arn if i == 0 || local.ops_notification_replica_east]
  ops_notification_replica_boundary_condition = { StringEquals = { "iam:PermissionsBoundary" = local.integration_boundary_arn } }
  ops_notification_replica_request_condition = {
    StringLike                  = { "aws:RequestTag/tabp:run" = "${var.replica_prefixes["ops-notification"]}*" }
    StringEquals                = { "aws:RequestTag/tabp:usecase" = "ops-notification" }
    "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
  }

  # us-east-1 は aws の partition の region なので、ほかの partition では、us-east-1 の文と Resource を置かない
  # （repository-wide/ADR-0208 決定5）。頁の集合は partition に依らず同じにする。
  ops_notification_integration_pages = [for page in local.ops_notification_replica_pages : [
    for st in page : st if local.ops_notification_replica_east || !contains(["ManageOpsReplicaEastKeys", "ReadOpsReplicaEastKeys"], st.Sid)
  ]]
  # 1枚の policy に入らないので、頁を手で割る。1枚目は SNS・KMS・Scheduler、2枚目は IAM・Chatbot。
  # resource type を持たない Action は、1つの Action を1つの文にして "*" で与える（決定1）。
  ops_notification_replica_pages = [
    [
      { Sid = "CreateOpsReplicaTopics", Effect = "Allow", Action = ["sns:CreateTopic", "sns:TagResource"], Resource = local.ops_notification_replica_topic_arns, Condition = local.ops_notification_replica_request_condition },
      # 変更と削除の限り方は private_access_integration_pages の SNS の文と同じ。
      { Sid = "ManageOpsReplicaTopics", Effect = "Allow", Action = ["sns:DeleteTopic", "sns:SetTopicAttributes"], Resource = local.ops_notification_replica_topic_arns, Condition = local.replica_key_tag_condition["ops-notification"] },
      {
        Sid       = "ReadOpsReplicaTopics"
        Effect    = "Allow"
        Action    = ["sns:GetTopicAttributes", "sns:ListSubscriptionsByTopic", "sns:ListTagsForResource"]
        Resource  = local.ops_notification_replica_topic_arns
        Condition = local.replica_read_tag_condition["ops-notification"]
      },
      { Sid = "SnsListTopics", Effect = "Allow", Action = "sns:ListTopics", Resource = "*", Condition = local.ops_notification_replica_list_regions },
      { Sid = "SnsListSubscriptions", Effect = "Allow", Action = "sns:ListSubscriptions", Resource = "*", Condition = local.ops_notification_replica_list_regions },
      # provider のリージョンの鍵の管理と読み取り（ManageReplicaKeys・ReadKeys）と同じ形。否定の確認の対照を持たないので kms:UntagResource は
      # 与えない。常駐の鍵は DenyResidentKeyChange（リージョンを限らない）が守る。
      {
        Sid      = "ManageOpsReplicaEastKeys"
        Effect   = "Allow"
        Action   = ["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource"]
        Resource = local.ops_notification_replica_east_key_arn
      },
      { Sid = "ReadOpsReplicaEastKeys", Effect = "Allow", Action = ["kms:DescribeKey", "kms:ListResourceTags"], Resource = local.ops_notification_replica_east_key_arn },
      {
        Sid      = "ManageOpsReplicaKeyAliases"
        Effect   = "Allow"
        Action   = ["kms:CreateAlias", "kms:DeleteAlias"]
        Resource = concat(local.ops_notification_replica_alias_arns, distinct(concat([local.replica_key_arn], local.ops_notification_replica_east ? [local.ops_notification_replica_east_key_arn] : [])))
      },
      {
        Sid      = "ManageOpsReplicaScheduleGroups"
        Effect   = "Allow"
        Action   = ["scheduler:CreateScheduleGroup", "scheduler:DeleteScheduleGroup", "scheduler:GetScheduleGroup", "scheduler:ListTagsForResource", "scheduler:TagResource"]
        Resource = local.ops_notification_replica_group_arns
      },
      {
        Sid      = "ManageOpsReplicaSchedules"
        Effect   = "Allow"
        Action   = ["scheduler:CreateSchedule", "scheduler:DeleteSchedule", "scheduler:GetSchedule", "scheduler:UpdateSchedule"]
        Resource = local.ops_notification_replica_schedule_arns
      },
      { Sid = "SchedulerListScheduleGroups", Effect = "Allow", Action = "scheduler:ListScheduleGroups", Resource = "*", Condition = local.ops_notification_replica_list_regions },
      { Sid = "SchedulerListSchedules", Effect = "Allow", Action = "scheduler:ListSchedules", Resource = "*", Condition = local.ops_notification_replica_list_regions },
    ],
    [
      { Sid = "WriteOpsReplicaRoles", Effect = "Allow", Action = ["iam:CreateRole", "iam:DeleteRole"], Resource = local.ops_notification_replica_role_arns, Condition = local.ops_notification_replica_boundary_condition },
      # inline policy を持つのは心拍の role だけ。
      { Sid = "WriteOpsReplicaHeartbeatPolicy", Effect = "Allow", Action = ["iam:DeleteRolePolicy", "iam:PutRolePolicy"], Resource = local.ops_notification_replica_heartbeat_arn, Condition = local.ops_notification_replica_boundary_condition },
      # iam:TagRole は iam:PermissionsBoundary を受けないので、読み取りと同じ条件の無い文で与える。
      {
        Sid      = "ReadOpsReplicaRoles"
        Effect   = "Allow"
        Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"]
        Resource = local.ops_notification_replica_role_arns
      },
      # 検証の role が managed policy の付与を持つのは、この1組だけ: 付ける先は複製の channel role、付ける policy は複製の読み取りの
      # policy、role は全拒否の boundary を持つ。
      {
        Sid      = "AttachOpsReplicaChatPolicy"
        Effect   = "Allow"
        Action   = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]
        Resource = local.ops_notification_replica_chat_role_arn
        Condition = {
          ArnLike      = { "iam:PolicyARN" = local.ops_notification_replica_policy_arn }
          StringEquals = { "iam:PermissionsBoundary" = local.integration_boundary_arn }
        }
      },
      {
        Sid      = "ManageOpsReplicaChatPolicy"
        Effect   = "Allow"
        Action   = ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:TagPolicy"]
        Resource = local.ops_notification_replica_policy_arn
      },
      { Sid = "IamListPolicies", Effect = "Allow", Action = "iam:ListPolicies", Resource = "*" },
      { Sid = "PassOpsReplicaHeartbeatRole", Effect = "Allow", Action = "iam:PassRole", Resource = local.ops_notification_replica_heartbeat_arn, Condition = { StringEquals = { "iam:PassedToService" = "scheduler.amazonaws.com" } } },
      { Sid = "PassOpsReplicaChatRole", Effect = "Allow", Action = "iam:PassRole", Resource = local.ops_notification_replica_chat_role_arn, Condition = { StringEquals = { "iam:PassedToService" = "chatbot.amazonaws.com" } } },
      # usecase が data source で読む。
      { Sid = "ReadChatbotServiceLinkedRole", Effect = "Allow", Action = "iam:GetRole", Resource = "${local.iam_arn_prefix}:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" },
      # 作成は resource type を持たないので、要求の tag の対で限る。
      {
        Sid      = "ChatbotCreateSlackChannelConfiguration"
        Effect   = "Allow"
        Action   = "chatbot:CreateSlackChannelConfiguration"
        Resource = "*"
        Condition = {
          StringLike   = { "aws:RequestTag/tabp:run" = "${var.replica_prefixes["ops-notification"]}*" }
          StringEquals = { "aws:RequestTag/tabp:usecase" = "ops-notification" }
        }
      },
      {
        Sid      = "ManageOpsReplicaChatConfiguration"
        Effect   = "Allow"
        Action   = ["chatbot:DeleteSlackChannelConfiguration", "chatbot:TagResource", "chatbot:UpdateSlackChannelConfiguration"]
        Resource = local.ops_notification_replica_chat_arn
      },
      { Sid = "ChatbotDescribeSlackChannelConfigurations", Effect = "Allow", Action = "chatbot:DescribeSlackChannelConfigurations", Resource = "*" },
    ],
  ]

  # private-aws-access の複製（決定23 の private-aws-access の項）。EC2 の資源は ARN が ID で、名前で限れない。作成は要求の
  # tag の対、変更と削除は資源の tag の対で限る。Topic と alarm は名前を持つので、名前で限る。
  private_access_replica_name    = "${local.replica_name_prefix["private-aws-access"]}vpce"
  private_access_replica_ec2_arn = "arn:${data.aws_partition.current.partition}:ec2:${local.regional_arn_suffix}"
  private_access_replica_ec2_arns = { for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint", "security-group-rule"] :
  t => "${local.private_access_replica_ec2_arn}:${t}/*" }
  private_access_replica_topic_arn = "arn:${data.aws_partition.current.partition}:sns:${local.regional_arn_suffix}:${local.private_access_replica_name}-notify"
  private_access_replica_alarm_arns = [for n in ["ecr-api", "ecr-dkr", "logs", "secretsmanager"] :
  "arn:${data.aws_partition.current.partition}:cloudwatch:${local.regional_arn_suffix}:alarm:${local.private_access_replica_name}-${n}-packets-dropped"]
  # 付けてよい tag の key を、fixture の default_tags の2つに閉じる。ほかの key を付けられると、資源の tag を条件にする
  # ほかの文の内へ複製を持ち込める。
  private_access_replica_request_condition = {
    StringLike                  = { "aws:RequestTag/tabp:run" = "${var.replica_prefixes["private-aws-access"]}*" }
    StringEquals                = { "aws:RequestTag/tabp:usecase" = "private-aws-access" }
    "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
  }
  # 作成の Action と、それが作る resource type。ec2:CreateTags を作成の時だけに限る条件の値にも使う。
  private_access_replica_ec2_creates = {
    CreateVpc                     = "vpc"
    CreateSubnet                  = "subnet"
    CreateRouteTable              = "route-table"
    CreateSecurityGroup           = "security-group"
    CreateVpcEndpoint             = "vpc-endpoint"
    AuthorizeSecurityGroupIngress = "security-group-rule"
  }
  # 既に在る資源への EC2 の書き込み。usecase の tag の値が違う資源への要求を、Deny でも拒む（DenyForeignEc2Change）。
  # AuthorizeSecurityGroupIngress は新しい規則も作るが、Deny の Resource は Security Group の型で、規則の型に当たらない。
  # ほかの作成の Action は入れない。新しい資源が Deny の Resource の型に当たり、資源の tag をまだ持たないので、作成を拒む。
  private_access_replica_ec2_changes = [
    "ec2:AssociateRouteTable", "ec2:AuthorizeSecurityGroupIngress", "ec2:DeleteRouteTable", "ec2:DeleteSecurityGroup", "ec2:DeleteSubnet", "ec2:DeleteVpc", "ec2:DeleteVpcEndpoints",
    "ec2:DisassociateRouteTable", "ec2:ModifyVpcAttribute", "ec2:ModifyVpcEndpoint", "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
  ]
  private_access_replica_region_condition = { StringEquals = { "aws:RequestedRegion" = data.aws_region.current.region } }
  # endpoint の接続先を、ユースケースが置く service（interface 型の4つと S3 の gateway 型）に限る。条件 key を受けるのは作成の
  # Action だけ（変更の Action は受けない）。
  private_access_replica_endpoint_services = [for s in ["ecr.api", "ecr.dkr", "logs", "s3", "secretsmanager"] :
  "com.amazonaws.${data.aws_region.current.region}.${s}"]
  private_access_replica_create_conditions = { for a, t in local.private_access_replica_ec2_creates : a => merge(
    local.private_access_replica_request_condition,
    try({ CreateVpcEndpoint = { StringEquals = merge(local.private_access_replica_request_condition.StringEquals, { "ec2:VpceServiceName" = local.private_access_replica_endpoint_services }) } }[a], {}),
  ) }

  # 1枚目は EC2 の作成・変更・tag、2枚目は読み取りと SNS・CloudWatch。
  private_access_integration_pages = [
    concat(
      # 新しい資源は要求の tag で限る。1 Action = 新しい型 1つ。親の型を同じ文に置くと、tag を付けた資源をどの親にも作れる。
      [for a in ["CreateVpc", "CreateSubnet", "CreateRouteTable", "CreateSecurityGroup", "CreateVpcEndpoint", "AuthorizeSecurityGroupIngress"] : {
        Sid       = "PrivateAccessReplica${a}"
        Effect    = "Allow"
        Action    = "ec2:${a}"
        Resource  = local.private_access_replica_ec2_arns[local.private_access_replica_ec2_creates[a]]
        Condition = local.private_access_replica_create_conditions[a]
      }],
      [
        # 作成の Action の親（既に在る資源）と、変更と破棄。DescribeVpcAttribute は VPC の resource type を持つ。
        # RevokeSecurityGroupEgress は aws_security_group の Create が、ModifyVpcAttribute は DNS hostnames の設定が、
        # ModifyVpcEndpoint は関連付けを宣言へ戻す Update が呼ぶ。
        {
          Sid    = "ManagePrivateAccessReplicaNetwork"
          Effect = "Allow"
          Action = sort(distinct(concat(
            local.private_access_replica_ec2_changes,
            [for a, t in local.private_access_replica_ec2_creates : "ec2:${a}" if a != "CreateVpc"],
            ["ec2:DescribeVpcAttribute"],
          )))
          Resource  = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint"] : local.private_access_replica_ec2_arns[t]]
          Condition = local.replica_key_tag_condition["private-aws-access"]
        },
        # 作成の要求に tag が在ると、EC2 は ec2:CreateTags も認可する。作成の時のほかの tag 付けと ec2:DeleteTags は与えない。
        {
          Sid      = "TagPrivateAccessReplicaOnCreate"
          Effect   = "Allow"
          Action   = "ec2:CreateTags"
          Resource = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint", "security-group-rule"] : local.private_access_replica_ec2_arns[t]]
          Condition = merge(local.private_access_replica_request_condition, {
            StringEquals = { "aws:RequestTag/tabp:usecase" = "private-aws-access", "ec2:CreateAction" = sort(keys(local.private_access_replica_ec2_creates)) }
          })
        },
      ],
    ),
    concat(
      # EC2 の Describe と sns:ListTopics は resource type を持たない。リージョンだけを限る。
      [for a in [
        "DescribeNetworkAcls", "DescribeNetworkInterfaces", "DescribePrefixLists", "DescribeRouteTables", "DescribeSecurityGroupRules",
        "DescribeSecurityGroups", "DescribeSubnets", "DescribeVpcEndpointServices", "DescribeVpcEndpoints", "DescribeVpcs",
      ] : { Sid = "Ec2${a}", Effect = "Allow", Action = "ec2:${a}", Resource = "*", Condition = local.private_access_replica_region_condition }],
      [
        { Sid = "SnsListTopics", Effect = "Allow", Action = "sns:ListTopics", Resource = "*", Condition = local.private_access_replica_region_condition },
        # 作成と tag 付けは要求の tag の対で、変更と削除は資源の tag の対で限る。読み取りは資源の tag の対を IfExists で限る。
        # IfExists でない条件は、無い対象への要求を不在の応答でなく拒否にするので、破棄の後の読み直しが不在を見分けられない。
        { Sid = "CreatePrivateAccessReplicaTopic", Effect = "Allow", Action = ["sns:CreateTopic", "sns:TagResource"], Resource = local.private_access_replica_topic_arn, Condition = local.private_access_replica_request_condition },
        { Sid = "ManagePrivateAccessReplicaTopic", Effect = "Allow", Action = ["sns:DeleteTopic", "sns:SetTopicAttributes"], Resource = local.private_access_replica_topic_arn, Condition = local.replica_key_tag_condition["private-aws-access"] },
        { Sid = "ReadPrivateAccessReplicaTopic", Effect = "Allow", Action = ["sns:GetTopicAttributes", "sns:ListTagsForResource"], Resource = local.private_access_replica_topic_arn, Condition = local.replica_read_tag_condition["private-aws-access"] },
        # alarm の通知先を複製の Topic に限る。PutMetricAlarm は既に在る alarm の設定を上書きでき、そのとき Tags は無視される。
        {
          Sid       = "CreatePrivateAccessReplicaAlarms"
          Effect    = "Allow"
          Action    = ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"]
          Resource  = local.private_access_replica_alarm_arns
          Condition = merge(local.private_access_replica_request_condition, { "ForAllValues:StringLike" = { "cloudwatch:AlarmActions" = local.private_access_replica_topic_arn } })
        },
        { Sid = "ManagePrivateAccessReplicaAlarms", Effect = "Allow", Action = "cloudwatch:DeleteAlarms", Resource = local.private_access_replica_alarm_arns, Condition = local.replica_key_tag_condition["private-aws-access"] },
        { Sid = "ReadPrivateAccessReplicaAlarms", Effect = "Allow", Action = ["cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource"], Resource = local.private_access_replica_alarm_arns, Condition = local.replica_read_tag_condition["private-aws-access"] },
      ],
    ),
  ]

  resident_alarm_deny_statement = { Sid = "DenyResidentAlarms", Effect = "Deny", Action = "*", Resource = "arn:${data.aws_partition.current.partition}:cloudwatch:*:${data.aws_caller_identity.current.account_id}:alarm:${local.project}-*" }
  resident_topic_deny_statement = { Sid = "DenyResidentTopics", Effect = "Deny", Action = "*", Resource = "arn:${data.aws_partition.current.partition}:sns:*:${data.aws_caller_identity.current.account_id}:${local.project}-*" }

  image_registry_integration_pages = [[
    {
      Sid    = "ManageImageReplicaRepositories"
      Effect = "Allow"
      Action = [
        "ecr:CreateRepository", "ecr:DeleteLifecyclePolicy", "ecr:DeleteRepository", "ecr:DeleteRepositoryPolicy", "ecr:GetLifecyclePolicy", "ecr:GetRepositoryPolicy",
        "ecr:ListTagsForResource", "ecr:PutImageScanningConfiguration", "ecr:PutImageTagMutability", "ecr:PutLifecyclePolicy", "ecr:SetRepositoryPolicy", "ecr:TagResource",
      ]
      Resource = local.image_registry_replica_repository_arn
    },
    # destroy の後の残存の照合は、region のすべての repository の名前を読んでから接頭辞で絞る。常駐の repository の Deny も、
    # この一覧は拒まない。
    { Sid = "ListRepositories", Effect = "Allow", Action = "ecr:DescribeRepositories", Resource = "arn:${data.aws_partition.current.partition}:ecr:${local.regional_arn_suffix}:repository/*" },
    # 複数の種類の policy が拒むとき、AWS が報せる理由は1つで、どれかは決まっていない。許可が無いと、複製の repository policy の
    # 明示の Deny が拒んだことを見分けられない。
    { Sid = "ProbeImageReplicaRepositoryDeny", Effect = "Allow", Action = ["ecr:BatchDeleteImage", "ecr:PutImage"], Resource = local.image_registry_replica_repository_arn },
    {
      Sid       = "WriteImageReplicaRoles"
      Effect    = "Allow"
      Action    = ["iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:PutRolePolicy"]
      Resource  = local.image_registry_replica_role_arn
      Condition = { StringEquals = { "iam:PermissionsBoundary" = local.integration_boundary_arn } }
    },
    # iam:TagRole は条件 iam:PermissionsBoundary を受けない。
    {
      Sid      = "ReadImageReplicaRoles"
      Effect   = "Allow"
      Action   = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"]
      Resource = local.image_registry_replica_role_arn
    },
    { Sid = "ManageImageReplicaKeyAlias", Effect = "Allow", Action = ["kms:CreateAlias", "kms:DeleteAlias"], Resource = [local.image_registry_replica_alias_arn, local.replica_key_arn] },
    # repository の作成と削除で ECR が鍵の grant を作り、廃止することを読む。
    { Sid = "ListKeyGrants", Effect = "Allow", Action = "kms:ListGrants", Resource = local.replica_key_arn },
    # ECR は repository を消した主体の資格で grant を廃止する。kms:RetireGrant は Key Policy では効かないので、IAM の側に置く
    # （Amazon ECR User Guide「Encryption at rest」、AWS KMS Developer Guide「Retiring and revoking grants」）。
    {
      Sid       = "RetireImageReplicaKeyGrants"
      Effect    = "Allow"
      Action    = "kms:RetireGrant"
      Resource  = local.replica_key_arn
      Condition = { StringEquals = { "kms:ViaService" = "ecr.${data.aws_region.current.region}.amazonaws.com" } }
    },
  ]]

  # replica_name_prefix は実行先の env を埋め込むため、ここでは使わない。複製名は deployment-identity/ADR-0201 決定23を参照。
  security_tooling_replica_prefix    = var.replica_prefixes["security-tooling"]
  security_tooling_replica_name      = "${local.security_tooling_replica_prefix}*-security-sec-guardduty"
  security_tooling_replica_rule_arn  = "arn:${data.aws_partition.current.partition}:events:${local.regional_arn_suffix}:rule/${local.security_tooling_replica_name}"
  security_tooling_replica_queue_arn = "arn:${data.aws_partition.current.partition}:sqs:${local.regional_arn_suffix}:${local.security_tooling_replica_name}-dlq"
  security_tooling_replica_topic_arn = "arn:${data.aws_partition.current.partition}:sns:${local.regional_arn_suffix}:${local.security_tooling_replica_prefix}*-security-ops-notification"
  security_tooling_replica_alias_arns = [for n in ["${local.security_tooling_replica_prefix}*-security-ops-notification", "${local.security_tooling_replica_name}-dlq"] :
  "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:alias/${n}"]
  security_tooling_replica_alarm_arns = [for n in ["failed", "dlq-sent", "dlq-failed", "success-rate"] :
  "arn:${data.aws_partition.current.partition}:cloudwatch:${local.regional_arn_suffix}:alarm:${local.security_tooling_replica_name}-${n}"]
  security_tooling_replica_request_condition = {
    StringLike                  = { "aws:RequestTag/tabp:run" = "${local.security_tooling_replica_prefix}*" }
    StringEquals                = { "aws:RequestTag/tabp:usecase" = "security-tooling" }
    "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
  }
  security_tooling_replica_region_condition = { StringEquals = { "aws:RequestedRegion" = data.aws_region.current.region } }

  # 一覧権限は、alarm が `audit_evidence_integration_pages`、Topic が `private_access_integration_pages` に依存する。この頁には重ねて足さない。
  security_tooling_integration_pages = [[
    { Sid = "CreateFindingReplicaRule", Effect = "Allow", Action = ["events:PutRule", "events:TagResource"], Resource = local.security_tooling_replica_rule_arn, Condition = local.security_tooling_replica_request_condition },
    {
      Sid      = "ManageFindingReplicaRule"
      Effect   = "Allow"
      Action   = ["events:DeleteRule", "events:DescribeRule", "events:ListTagsForResource", "events:ListTargetsByRule", "events:RemoveTargets"]
      Resource = local.security_tooling_replica_rule_arn
    },
    # events:TargetArn は target の ARN の配列で、dead-letter queue の ARN を含まない（Service Authorization Reference）。
    # IAM は dead-letter queue の宛先を限らない。ForAllValues は空の一覧にも成り立つので、Null を外さない。
    {
      Sid      = "PutFindingReplicaTarget"
      Effect   = "Allow"
      Action   = "events:PutTargets"
      Resource = local.security_tooling_replica_rule_arn
      Condition = {
        "ForAllValues:ArnLike" = { "events:TargetArn" = [local.security_tooling_replica_topic_arn] }
        Null                   = { "events:TargetArn" = "false" }
      }
    },
    { Sid = "CreateFindingReplicaQueue", Effect = "Allow", Action = ["sqs:CreateQueue", "sqs:TagQueue"], Resource = local.security_tooling_replica_queue_arn, Condition = local.security_tooling_replica_request_condition },
    {
      Sid      = "ManageFindingReplicaQueue"
      Effect   = "Allow"
      Action   = ["sqs:DeleteQueue", "sqs:GetQueueAttributes", "sqs:ListQueueTags", "sqs:SetQueueAttributes"]
      Resource = local.security_tooling_replica_queue_arn
    },
    # この2つの一覧権限が必要な理由は deployment-identity/ADR-0201 決定23の Events・SQS の項を参照。
    { Sid = "EventsListRules", Effect = "Allow", Action = "events:ListRules", Resource = "*", Condition = local.security_tooling_replica_region_condition },
    { Sid = "SqsListQueues", Effect = "Allow", Action = "sqs:ListQueues", Resource = "*", Condition = local.security_tooling_replica_region_condition },
    { Sid = "CreateFindingReplicaTopic", Effect = "Allow", Action = ["sns:CreateTopic", "sns:TagResource"], Resource = local.security_tooling_replica_topic_arn, Condition = local.security_tooling_replica_request_condition },
    { Sid = "ManageFindingReplicaKeyAliases", Effect = "Allow", Action = ["kms:CreateAlias", "kms:DeleteAlias"], Resource = concat(local.security_tooling_replica_alias_arns, [local.replica_key_arn]) },
    # PutMetricAlarm は既存 alarm を上書きでき、その場合は Tags が無視される。
    {
      Sid       = "CreateFindingReplicaAlarms"
      Effect    = "Allow"
      Action    = ["cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"]
      Resource  = local.security_tooling_replica_alarm_arns
      Condition = merge(local.security_tooling_replica_request_condition, { "ForAllValues:StringLike" = { "cloudwatch:AlarmActions" = local.security_tooling_replica_topic_arn } })
    },
    # Topic と alarm の変更と削除の限り方は private_access_integration_pages の SNS の文と同じ。頁の長さのため、Topic と alarm を
    # 1つの文にまとめる。
    {
      Sid       = "ManageFindingReplicaTopicAndAlarms"
      Effect    = "Allow"
      Action    = ["cloudwatch:DeleteAlarms", "sns:DeleteTopic", "sns:SetTopicAttributes"]
      Resource  = concat([local.security_tooling_replica_topic_arn], local.security_tooling_replica_alarm_arns)
      Condition = local.replica_key_tag_condition["security-tooling"]
    },
    {
      Sid       = "ReadFindingReplicaTopicAndAlarms"
      Effect    = "Allow"
      Action    = ["cloudwatch:ListTagsForResource", "sns:GetTopicAttributes", "sns:ListTagsForResource"]
      Resource  = concat([local.security_tooling_replica_topic_arn], local.security_tooling_replica_alarm_arns)
      Condition = local.replica_read_tag_condition["security-tooling"]
    },
  ]]

  # 複製を作る usecase ごとの塊。integration は検証の role の Allow、cleanup は掃除の role の Allow、deny は、その usecase が
  # 足す service の常駐の構成物を守る Deny（2つの role の inline policy に置く）。
  replica_usecases = {
    state-backend = {
      integration = [
        {
          Sid       = "CreateReplicaBuckets"
          Effect    = "Allow"
          Action    = "s3:CreateBucket"
          Resource  = local.state_backend_replica_bucket_arns
          Condition = { StringEquals = { "s3:x-amz-bucket-namespace" = "account-regional" } }
        },
        # s3:TagResource は tag を伴う CreateBucket が、s3:PutLifecycleConfiguration は DeleteBucketLifecycle も、
        # s3:ListBucketMultipartUploads は検証の driver が Bucket を空にする前の途中の upload の列挙が要する。
        {
          Sid      = "ManageReplicaBuckets"
          Effect   = "Allow"
          Action   = sort(concat(local.bucket_read_actions, local.bucket_configure_actions, ["s3:DeleteBucket", "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:ListBucketVersions", "s3:PutBucketTagging", "s3:PutLifecycleConfiguration", "s3:TagResource"]))
          Resource = local.state_backend_replica_bucket_arns
        },
        {
          Sid      = "ManageReplicaObjects"
          Effect   = "Allow"
          Action   = ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"]
          Resource = [for a in local.state_backend_replica_bucket_arns : "${a}/*"]
        },
        {
          Sid      = "ManageReplicaKeyAliases"
          Effect   = "Allow"
          Action   = ["kms:CreateAlias", "kms:DeleteAlias"]
          Resource = concat(local.state_backend_replica_alias_arns, [local.replica_key_arn])
        },
        {
          Sid       = "CreateReplicaRoles"
          Effect    = "Allow"
          Action    = "iam:CreateRole"
          Resource  = local.state_backend_replica_role_arn
          Condition = { StringEquals = { "iam:PermissionsBoundary" = local.integration_boundary_arn } }
        },
        # iam:PermissionsBoundary を受けない Action は、条件つきの文に入れない。iam:TagRole は tag を伴う CreateRole が要する。
        {
          Sid      = "ManageReplicaRoles"
          Effect   = "Allow"
          Action   = ["iam:DeleteRole", "iam:GetRole", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole", "iam:ListRolePolicies", "iam:ListRoleTags", "iam:TagRole"]
          Resource = local.state_backend_replica_role_arn
        },
      ]
      cleanup = [
        {
          Sid      = "ReadReplicaBuckets"
          Effect   = "Allow"
          Action   = ["s3:GetBucketLocation", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketTagging", "s3:ListBucket", "s3:ListBucketVersions"]
          Resource = local.state_backend_replica_bucket_arns
        },
        # aws-nuke の S3Bucket の Remove は、中身を消す前に Bucket Policy と logging を外す。
        { Sid = "RemoveReplicaBuckets", Effect = "Allow", Action = ["s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:PutBucketLogging"], Resource = local.state_backend_replica_bucket_arns },
        { Sid = "RemoveReplicaObjects", Effect = "Allow", Action = ["s3:DeleteObject", "s3:DeleteObjectVersion"], Resource = [for a in local.state_backend_replica_bucket_arns : "${a}/*"] },
        { Sid = "ScheduleReplicaKeyDeletion", Effect = "Allow", Action = "kms:ScheduleKeyDeletion", Resource = local.replica_key_arn, Condition = local.replica_key_tag_condition["state-backend"] },
        { Sid = "DeleteReplicaAliases", Effect = "Allow", Action = "kms:DeleteAlias", Resource = local.state_backend_replica_alias_arns },
        { Sid = "DeleteReplicaAliasesOfKeys", Effect = "Allow", Action = "kms:DeleteAlias", Resource = local.replica_key_arn, Condition = local.replica_key_tag_condition["state-backend"] },
        { Sid = "RemoveReplicaRoles", Effect = "Allow", Action = ["iam:DeleteRole", "iam:GetRole"], Resource = local.state_backend_replica_role_arn },
      ]
      deny = []
    }
    # 掃除は audit-evidence の複製を消さない（決定24）。常駐を守る Deny は2つの role の両方に置く。
    audit-evidence = {
      integration = flatten(local.audit_evidence_integration_pages)
      cleanup     = []
      deny = [
        { Sid = "DenyResidentLogs", Effect = "Deny", Action = "*", Resource = [for t in ["log-group", "delivery-source", "delivery-destination"] : "arn:${data.aws_partition.current.partition}:logs:*:${data.aws_caller_identity.current.account_id}:${t}:${local.project}-*"] },
        local.resident_alarm_deny_statement,
        { Sid = "DenyResidentTrails", Effect = "Deny", Action = "*", Resource = "arn:${data.aws_partition.current.partition}:cloudtrail:*:${data.aws_caller_identity.current.account_id}:trail/${local.project}-*" },
      ]
    }
    # account-baseline の複製（Config）は、検証の role と掃除の role に文を持たない。専用の role の inline policy に置く（決定25）。
    account-baseline = { integration = [], cleanup = [], deny = [] }
    # 掃除は private-aws-access の複製を消さない（決定24）。EC2 の資源は名前を持たないので、常駐を名前の Deny で守れない。
    # usecase の tag の値がこの usecase でない資源（tag を持たない資源を含む。否定の演算子は key が無いと真）への、既に在る
    # 資源への書き込みを拒む。規則の追加（AuthorizeSecurityGroupIngress）のほかの作成の Action は入れない。Resource に規則の型を
    # 置かない（新しい資源は資源の tag をまだ持たないので、作成を拒む）。EC2 の複製を作る usecase を足すときは、値を並べる。
    private-aws-access = {
      integration = flatten(local.private_access_integration_pages)
      cleanup     = []
      deny = [
        local.resident_alarm_deny_statement,
        local.resident_topic_deny_statement,
        {
          Sid       = "DenyForeignEc2Change"
          Effect    = "Deny"
          Action    = local.private_access_replica_ec2_changes
          Resource  = [for t in ["vpc", "subnet", "route-table", "security-group", "vpc-endpoint"] : "arn:${data.aws_partition.current.partition}:ec2:*:${data.aws_caller_identity.current.account_id}:${t}/*"]
          Condition = { StringNotEquals = { "aws:ResourceTag/tabp:usecase" = "private-aws-access" } }
        },
      ]
    }
    # 掃除は image-registry の複製を消さない（決定24）。Deny が一覧を拒まない理由は、ListRepositories の文に書く。
    image-registry = {
      integration = flatten(local.image_registry_integration_pages)
      cleanup     = []
      deny = [
        { Sid = "DenyResidentRepositories", Effect = "Deny", NotAction = "ecr:DescribeRepositories", Resource = "arn:${data.aws_partition.current.partition}:ecr:*:${data.aws_caller_identity.current.account_id}:repository/${local.project}-*" },
      ]
    }
    # 掃除は ops-notification の複製を消さない（決定24）。常駐を守る Deny は2つの role の両方に置く。
    ops-notification = {
      integration = flatten(local.ops_notification_integration_pages)
      cleanup     = []
      deny = [
        local.resident_topic_deny_statement,
        { Sid = "DenyResidentSchedules", Effect = "Deny", Action = "*", Resource = [for t in ["schedule-group/", "schedule/", "schedule/*/"] : "arn:${data.aws_partition.current.partition}:scheduler:*:${data.aws_caller_identity.current.account_id}:${t}${local.project}-*"] },
        { Sid = "DenyResidentChatConfigurations", Effect = "Deny", Action = "*", Resource = "arn:${data.aws_partition.current.partition}:chatbot:*:${data.aws_caller_identity.current.account_id}:chat-configuration/slack-channel/${local.project}-*" },
      ]
    }
    # target の付け外しも rule の ARN で評価される。常駐 rule の Deny は target 操作も覆うこと。
    security-tooling = {
      integration = flatten(local.security_tooling_integration_pages)
      cleanup     = []
      deny = [
        local.resident_alarm_deny_statement,
        local.resident_topic_deny_statement,
        { Sid = "DenyResidentEventRules", Effect = "Deny", Action = "*", Resource = "arn:${data.aws_partition.current.partition}:events:*:${data.aws_caller_identity.current.account_id}:rule/${local.project}-*" },
        { Sid = "DenyResidentQueues", Effect = "Deny", Action = "*", Resource = "arn:${data.aws_partition.current.partition}:sqs:*:${data.aws_caller_identity.current.account_id}:${local.project}-*" },
      ]
    }
  }

  # usecase に依らない文。鍵は作成の時点で名前を持たないので、鍵の作成と管理と読み取りは usecase の塊に置かない。
  resident_deny_statements = [
    { Sid = "DenyResidentBuckets", Effect = "Deny", Action = "*", Resource = ["arn:${data.aws_partition.current.partition}:s3:::${local.project}-*", "arn:${data.aws_partition.current.partition}:s3:::${local.project}-*/*"] },
    # modules/kms の Key Policy は鍵の管理をアカウントへ委ねるので、常駐の鍵の守りはこの2つの文で決まる。
    {
      Sid       = "DenyResidentKeyChange"
      Effect    = "Deny"
      Action    = ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"]
      Resource  = local.resident_key_arn
      Condition = { "ForAnyValue:StringLike" = { "kms:ResourceAliases" = "alias/${local.project}-*" } }
    },
    { Sid = "DenyResidentAliasChange", Effect = "Deny", Action = ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"], Resource = "arn:${data.aws_partition.current.partition}:kms:*:${data.aws_caller_identity.current.account_id}:alias/${local.project}-*" },
    { Sid = "DenyResidentIam", Effect = "Deny", Action = "*", Resource = ["${local.iam_arn_prefix}:role/${local.project}-*", "${local.iam_arn_prefix}:policy/${local.project}-*"] },
  ]
  # 検証の role にだけ置く Deny。複製の rule の Resource（rule/<接頭辞>*-…）の * は / にも当たり、custom event bus の rule
  # （rule/<bus>/<rule>）に届く。掃除の role は events の Allow を持たないので、置かない。
  integration_only_deny_statements = [
    { Sid = "DenyCustomBusRules", Effect = "Deny", Action = "*", Resource = "arn:${data.aws_partition.current.partition}:events:*:${data.aws_caller_identity.current.account_id}:rule/*/*" },
  ]
  integration_common_statements = concat(local.resident_deny_statements, [
    { Sid = "ListAllMyBuckets", Effect = "Allow", Action = "s3:ListAllMyBuckets", Resource = "*" },
    # 作成の時点の鍵の tag の評価を文書で確かめられないので、tag の条件に頼らない。
    {
      Sid      = "CreateReplicaKeys"
      Effect   = "Allow"
      Action   = "kms:CreateKey"
      Resource = "*"
      Condition = {
        StringEquals         = { "kms:KeySpec" = "SYMMETRIC_DEFAULT", "kms:KeyUsage" = "ENCRYPT_DECRYPT" }
        StringEqualsIfExists = { "kms:KeyOrigin" = "AWS_KMS" }
        BoolIfExists         = { "kms:MultiRegion" = "false" }
      }
    },
    # kms:TagResource は tag を伴う CreateKey が、kms:UntagResource は検証の driver の否定の確認の対照が要する。常駐の鍵は
    # DenyResidentKeyChange が守る。
    {
      Sid      = "ManageReplicaKeys"
      Effect   = "Allow"
      Action   = ["kms:EnableKeyRotation", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"]
      Resource = local.replica_key_arn
    },
    # destroy の後の残存の照合は region のすべての鍵を読むので、読み取りに条件を付けない。
    { Sid = "ReadKeys", Effect = "Allow", Action = ["kms:DescribeKey", "kms:ListResourceTags"], Resource = local.replica_key_arn },
    { Sid = "ListKeys", Effect = "Allow", Action = "kms:ListKeys", Resource = "*" },
    { Sid = "ListKeyAliases", Effect = "Allow", Action = "kms:ListAliases", Resource = "*" },
    local.lockout_bypass_deny_statement,
    { Sid = "IamListRoles", Effect = "Allow", Action = "iam:ListRoles", Resource = "*" },
  ])
  cleanup_common_statements = concat(local.resident_deny_statements, [
    { Sid = "ListAllMyBuckets", Effect = "Allow", Action = "s3:ListAllMyBuckets", Resource = "*" },
    { Sid = "ReadKeys", Effect = "Allow", Action = ["kms:DescribeKey", "kms:ListResourceTags"], Resource = local.replica_key_arn },
    { Sid = "ListKeys", Effect = "Allow", Action = "kms:ListKeys", Resource = "*" },
    { Sid = "ListKeyAliases", Effect = "Allow", Action = "kms:ListAliases", Resource = "*" },
    { Sid = "IamListRoles", Effect = "Allow", Action = "iam:ListRoles", Resource = "*" },
    # アカウントの取り違えの確かめ（aws-nuke の起動時の確認と、掃除の driver の guard）。
    { Sid = "DescribeRegions", Effect = "Allow", Action = "ec2:DescribeRegions", Resource = "*" },
    { Sid = "ListAccountAliases", Effect = "Allow", Action = "iam:ListAccountAliases", Resource = "*" },
    { Sid = "DescribeOrganization", Effect = "Allow", Action = "organizations:DescribeOrganization", Resource = "*" },
  ])

  # inline policy の中の文の並び。表と文の Sid の集合の一致は、aws_iam_role_policy.this の precondition が見る。
  integration_sid_order = [
    "CreateReplicaBuckets", "ManageReplicaBuckets", "ManageReplicaObjects", "ListAllMyBuckets", "DenyResidentBuckets",
    "CreateReplicaKeys", "ManageReplicaKeys", "ManageReplicaKeyAliases", "ReadKeys", "ListKeys", "ListKeyAliases",
    "DenyResidentKeyChange", "DenyResidentAliasChange", "DenyLockoutSafetyBypass",
    "CreateReplicaRoles", "ManageReplicaRoles", "IamListRoles", "DenyResidentIam",
    "DenyResidentLogs", "DenyResidentAlarms", "DenyResidentTrails", "DenyResidentTopics", "DenyForeignEc2Change", "DenyResidentRepositories",
    "DenyResidentSchedules", "DenyResidentChatConfigurations", "DenyResidentEventRules", "DenyResidentQueues", "DenyCustomBusRules",
  ]
  cleanup_sid_order = [
    "ListAllMyBuckets", "ReadReplicaBuckets", "RemoveReplicaBuckets", "RemoveReplicaObjects", "DenyResidentBuckets",
    "ReadKeys", "ListKeys", "ListKeyAliases", "ScheduleReplicaKeyDeletion", "DeleteReplicaAliases", "DeleteReplicaAliasesOfKeys",
    "DenyResidentKeyChange", "DenyResidentAliasChange", "RemoveReplicaRoles", "IamListRoles", "DenyResidentIam",
    "DenyResidentLogs", "DenyResidentAlarms", "DenyResidentTrails", "DenyResidentTopics", "DenyForeignEc2Change", "DenyResidentRepositories",
    "DenyResidentSchedules", "DenyResidentChatConfigurations", "DenyResidentEventRules", "DenyResidentQueues",
    "DescribeRegions", "ListAccountAliases", "DescribeOrganization",
  ]
  # inline policy に文を置く usecase。
  replica_inline_usecases = ["state-backend"]
  # 検証の role と掃除の role のどちらにも文を置かない usecase。文は専用の role（決定25）の inline policy に在る。
  replica_dedicated_usecases = ["account-baseline"]
  # inline に置かない usecase の、role ごとの頁（policy 1枚 = 文の list 1つ）。頁を持たない role には器を作らない。
  replica_managed_pages = {
    audit-evidence     = { integration = local.audit_evidence_integration_pages, cleanup = [] }
    private-aws-access = { integration = local.private_access_integration_pages, cleanup = [] }
    image-registry     = { integration = local.image_registry_integration_pages, cleanup = [] }
    ops-notification   = { integration = local.ops_notification_integration_pages, cleanup = [] }
    security-tooling   = { integration = local.security_tooling_integration_pages, cleanup = [] }
  }
  replica_policies = merge([for u, roles in local.replica_managed_pages : merge([for role, pages in roles : {
    for i, statements in pages : "${role}-${u}${i == 0 ? "" : "-${i + 1}"}" => { role = role, statements = statements }
  }]...)]...)
  replica_policy_arns = { for role in ["integration", "cleanup"] : role => [
    for k in sort(keys(local.replica_policies)) : "${local.iam_arn_prefix}:policy/${var.name_prefix}-ci-${k}" if local.replica_policies[k].role == role && local.integration
  ] }
  # 同じ Sid の文は1つに畳む（複数の usecase が同じ service の常駐を守る Deny を持つ）。字面が違えば precondition が落とす。
  integration_statement_json_by_sid = { for s in concat(local.integration_common_statements, flatten([for u in local.replica_inline_usecases : local.replica_usecases[u].integration]), flatten([for u, c in local.replica_usecases : c.deny]), local.integration_only_deny_statements) : s.Sid => jsonencode(s)... }
  cleanup_statement_json_by_sid     = { for s in concat(local.cleanup_common_statements, flatten([for u in local.replica_inline_usecases : local.replica_usecases[u].cleanup]), flatten([for u, c in local.replica_usecases : c.deny])) : s.Sid => jsonencode(s)... }
  integration_statement_by_sid      = { for sid, js in local.integration_statement_json_by_sid : sid => jsondecode(js[0]) }
  cleanup_statement_by_sid          = { for sid, js in local.cleanup_statement_json_by_sid : sid => jsondecode(js[0]) }
  integration_statements            = [for sid in local.integration_sid_order : local.integration_statement_by_sid[sid]]
  cleanup_statements = concat(
    [for sid in local.cleanup_sid_order : local.cleanup_statement_by_sid[sid]],
    [for a in local.shared_account_ids_parameter_arns : { Sid = "ReadAccountIdsParameter", Effect = "Allow", Action = "ssm:GetParameter", Resource = a }],
  )

  # Config の検証の role（deployment-identity/ADR-0201 決定25）。account-baseline の検証の fixture が、Config の recorder・delivery channel・
  # retention configuration・service-linked role と、配信先の Bucket・鍵・alias を作り、消す。
  config_replica_name         = trimsuffix(local.replica_name_prefix["account-baseline"], "-")
  config_replica_recorder_arn = "arn:${data.aws_partition.current.partition}:config:${local.baseline_arn_suffix}:configuration-recorder/${local.config_replica_name}/*"
  config_replica_bucket_arn   = "arn:${data.aws_partition.current.partition}:s3:::${local.config_replica_name}-config-${data.aws_caller_identity.current.account_id}-${data.aws_region.current.region}-an"
  config_replica_alias_arn    = "arn:${data.aws_partition.current.partition}:kms:${local.regional_arn_suffix}:alias/${local.config_replica_name}-config"
  # リージョンごとの文。ARN の region は `*` にして、DenyConfigOutsideRegions で repository-wide/ADR-0209 決定8 の使うリージョンに限る。
  # delivery channel と retention configuration の Action と ListConfigurationRecorders は resource type を持たない
  # （Service Authorization Reference）ので、1つの Action を1つの文にして `"*"` で与える（決定1）。
  config_replica_regional_statements = [
    { Sid = "ReadConfigRecorders", Effect = "Allow", Action = ["config:DescribeConfigurationRecorderStatus", "config:DescribeConfigurationRecorders"], Resource = local.config_replica_recorder_arn },
    { Sid = "ManageConfigRecorders", Effect = "Allow", Action = ["config:DeleteConfigurationRecorder", "config:PutConfigurationRecorder", "config:StartConfigurationRecorder", "config:StopConfigurationRecorder"], Resource = local.config_replica_recorder_arn },
    # 作る前の確かめは、名前に依らずに recorder の有無を読む。
    { Sid = "ListConfigRecorders", Effect = "Allow", Action = "config:ListConfigurationRecorders", Resource = "*" },
    { Sid = "ReadDeliveryChannels", Effect = "Allow", Action = "config:DescribeDeliveryChannels", Resource = "*" },
    { Sid = "PutDeliveryChannels", Effect = "Allow", Action = "config:PutDeliveryChannel", Resource = "*" },
    { Sid = "DeleteDeliveryChannels", Effect = "Allow", Action = "config:DeleteDeliveryChannel", Resource = "*" },
    { Sid = "ReadRetentionConfigurations", Effect = "Allow", Action = "config:DescribeRetentionConfigurations", Resource = "*" },
    { Sid = "PutRetentionConfigurations", Effect = "Allow", Action = "config:PutRetentionConfiguration", Resource = "*" },
    { Sid = "DeleteRetentionConfigurations", Effect = "Allow", Action = "config:DeleteRetentionConfiguration", Resource = "*" },
  ]
  config_integration_statements = concat(
    # 検証の role の usecase に依らない文のうち、IAM の role の一覧を除く。この role は複製の role を作らない。
    [for s in local.integration_common_statements : s if s.Sid != "IamListRoles"],
    [
      {
        Sid       = "CreateReplicaBuckets"
        Effect    = "Allow"
        Action    = "s3:CreateBucket"
        Resource  = local.config_replica_bucket_arn
        Condition = { StringEquals = { "s3:x-amz-bucket-namespace" = "account-regional" } }
      },
      {
        Sid      = "ManageReplicaBuckets"
        Effect   = "Allow"
        Action   = sort(concat(local.bucket_read_actions, local.bucket_configure_actions, ["s3:DeleteBucket", "s3:ListBucket", "s3:ListBucketMultipartUploads", "s3:ListBucketVersions", "s3:PutBucketTagging", "s3:PutLifecycleConfiguration", "s3:TagResource"]))
        Resource = local.config_replica_bucket_arn
      },
      # object の Resource は Bucket の名前の接頭辞に * を含み、ほかの Bucket の同じ形の key にも当たるので、アカウントで限る。
      {
        Sid       = "ManageReplicaObjects"
        Effect    = "Allow"
        Action    = ["s3:AbortMultipartUpload", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:GetObject", "s3:GetObjectVersion", "s3:ListMultipartUploadParts", "s3:PutObject"]
        Resource  = "${local.config_replica_bucket_arn}/*"
        Condition = { StringEquals = { "s3:ResourceAccount" = data.aws_caller_identity.current.account_id } }
      },
      { Sid = "ManageReplicaKeyAliases", Effect = "Allow", Action = ["kms:CreateAlias", "kms:DeleteAlias"], Resource = [local.config_replica_alias_arn, local.replica_key_arn] },
      { Sid = "CreateConfigServiceLinkedRole", Effect = "Allow", Action = "iam:CreateServiceLinkedRole", Resource = local.config_slr_arn, Condition = { StringEquals = { "iam:AWSServiceName" = "config.amazonaws.com" } } },
      { Sid = "ReadConfigServiceLinkedRole", Effect = "Allow", Action = ["iam:GetRole", "iam:GetServiceLinkedRoleDeletionStatus"], Resource = local.config_slr_arn },
      # service-linked role が無いとき名前で引く GetRole は、path を持たない ARN で評価される。作る前の確かめと destroy の後の段が、
      # 無いことを NoSuchEntity で読む。
      { Sid = "ReadAbsentConfigServiceLinkedRole", Effect = "Allow", Action = "iam:GetRole", Resource = "${local.iam_arn_prefix}:role/AWSServiceRoleForConfig" },
      # service-linked role の所有は、実行の識別子の tag で決める。IAM は作成で tag を受けないので、作成の後の要求で付ける。
      # 付けられる tag を複製の2つの key と値に限り、付けられるのを、2つの tag のそれぞれが無いか複製の値を持つ role に、消せるのを、
      # その2つの tag を持つ role に限る。
      {
        Sid      = "TagConfigServiceLinkedRole"
        Effect   = "Allow"
        Action   = "iam:TagRole"
        Resource = local.config_slr_arn
        Condition = {
          StringLike                  = { "aws:RequestTag/tabp:run" = "${var.replica_prefixes["account-baseline"]}*" }
          StringEquals                = { "aws:RequestTag/tabp:usecase" = "account-baseline" }
          "ForAllValues:StringEquals" = { "aws:TagKeys" = ["tabp:run", "tabp:usecase"] }
          StringLikeIfExists          = { "aws:ResourceTag/tabp:run" = "${var.replica_prefixes["account-baseline"]}*" }
          StringEqualsIfExists        = { "aws:ResourceTag/tabp:usecase" = "account-baseline" }
        }
      },
      { Sid = "DeleteConfigServiceLinkedRole", Effect = "Allow", Action = "iam:DeleteServiceLinkedRole", Resource = local.config_slr_arn, Condition = local.replica_key_tag_condition["account-baseline"] },
      { Sid = "PassConfigServiceLinkedRole", Effect = "Allow", Action = "iam:PassRole", Resource = local.config_slr_arn, Condition = { StringEquals = { "iam:PassedToService" = "config.amazonaws.com" } } },
      # 鍵の Allow は provider の region の key/* で、ほかの usecase の複製の鍵にも当たる。alias を持たない鍵（作成の直後）と、
      # この role の複製の alias だけを持つ鍵のほかは、変えさせない。
      {
        Sid       = "DenyOtherKeyChange"
        Effect    = "Deny"
        Action    = ["kms:CreateAlias", "kms:DeleteAlias", "kms:EnableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion", "kms:TagResource", "kms:UntagResource"]
        Resource  = local.resident_key_arn
        Condition = { "ForAnyValue:StringNotLike" = { "kms:ResourceAliases" = "alias/${local.config_replica_name}-config" } }
      },
      # 鍵を消せるのは provider の region だけなので、作れるのもそこに限る。
      { Sid = "DenyKeyCreateOutsideRegion", Effect = "Deny", Action = "kms:CreateKey", Resource = "*", Condition = { StringNotEquals = { "aws:RequestedRegion" = data.aws_region.current.region } } },
    ],
    [for s in local.config_replica_regional_statements : s if local.baseline_supported],
    [for s in [{
      Sid       = "DenyConfigOutsideRegions"
      Effect    = "Deny"
      Action    = sort(distinct(flatten([for st in local.config_replica_regional_statements : st.Action])))
      Resource  = "*"
      Condition = { StringNotEquals = { "aws:RequestedRegion" = local.used_regions } }
    }] : s if local.baseline_supported],
  )

  # 決定1。apply-identity と apply の role に同じ文で置く。
  lockout_bypass_deny_statement = { Sid = "DenyLockoutSafetyBypass", Effect = "Deny", Action = ["kms:CreateKey", "kms:PutKeyPolicy"], Resource = "*", Condition = { Bool = { "kms:BypassPolicyLockoutSafetyCheck" = "true" } } }

  # apply の role の統制の Deny（deployment-identity/ADR-0201 決定5）。Resource "*" で、条件を付けない。
  governance_change_actions = concat(
    [for v in ["Accept", "Attach", "Cancel", "Close", "Create", "Decline", "Delete", "Deregister", "Detach", "Disable", "Enable", "Invite", "Leave", "Move", "Put", "Register", "Remove", "Tag", "Terminate", "Untag", "Update"] : "organizations:${v}*"],
    ["account:CloseAccount"],
    ["iam:DeleteAccountPasswordPolicy", "iam:DisableOrganizationsRoot*", "iam:EnableOrganizationsRoot*"],
    # メンバーの password policy は account-baseline が apply の role で持つ（決定5）。
    local.management ? ["iam:UpdateAccountPasswordPolicy"] : [],
    ["sso:*AccountAssignment", "sso:*FromPermissionSet", "sso:*ToPermissionSet"],
    [for a in ["CreatePermissionSet", "DeletePermissionSet", "ProvisionPermissionSet", "PutPermissionsPolicy", "UpdatePermissionSet"] : "sso:${a}"],
    [for a in ["ActivateOrganizationsAccess", "CreateStackInstances", "CreateStackSet", "DeactivateOrganizationsAccess", "DeleteStackInstances", "DeleteStackSet", "ImportStacksToStackSet", "StopStackSetOperation", "UpdateStackInstances", "UpdateStackSet"] : "cloudformation:${a}"],
    ["sts:AssumeRoot"],
  )

  # apply の role の Deny（deployment-identity/ADR-0201 決定5）。
  bootstrap_deny_statements = concat([
    { Sid = "DenyIdentityChange", Effect = "Deny", Action = "*", Resource = concat(local.ci_arn_patterns, [aws_iam_openid_connect_provider.github.arn]) },
    { Sid = "DenyIdentityStateChange", Effect = "Deny", Action = "*", Resource = [local.identity_state_key, "${local.identity_state_key}.tflock"] },
    { Sid = "DenyStateBucketChange", Effect = "Deny", NotAction = ["s3:GetEncryptionConfiguration", "s3:ListBucket"], Resource = var.state_bucket_arn },
    { Sid = "DenyStateVersionDeletion", Effect = "Deny", Action = "s3:DeleteObjectVersion", Resource = "${var.state_bucket_arn}/*" },
    { Sid = "DenyPlanOutputChange", Effect = "Deny", Action = "*", Resource = [var.plan_output_bucket_arn, "${var.plan_output_bucket_arn}/*"] },
    { Sid = "DenyApplyOutputBucketChange", Effect = "Deny", Action = "*", Resource = var.apply_output_bucket_arn },
    { Sid = "DenyApplyOutputChange", Effect = "Deny", NotAction = ["s3:PutObject"], Resource = "${var.apply_output_bucket_arn}/*" },
    # kms:* にすると、Key Policy が role を名指して許す暗号操作まで塞ぐ。
    { Sid = "DenyStateAndOutputKeyChange", Effect = "Deny", Action = local.state_key_administration_actions, Resource = [var.state_key_arn, var.output_key_arn] },
    { Sid = "DenyGovernanceChange", Effect = "Deny", Action = local.governance_change_actions, Resource = "*" },
    { Sid = "DenyBreakGlassChange", Effect = "Deny", Action = "*", Resource = [for p in local.break_glass_arn_prefixes : "${p}*"] },
    ], [for s in [
      { Sid = "DenyIdentityCenterPrincipalsChange", Effect = "Deny", Action = "*", Resource = local.identity_center_principals_parameter_arn },
      # Identity Center が管理アカウントに作る role と SAML provider。path と名前の接頭辞は Identity Center が固定で付ける。
      {
        Sid      = "DenyIdentityCenterRoleChange"
        Effect   = "Deny"
        Action   = "*"
        Resource = ["${local.iam_arn_prefix}:role/aws-reserved/sso.amazonaws.com/*", "${local.iam_arn_prefix}:saml-provider/AWSSSO_*"]
      },
  ] : s if local.management], local.ec2_report_deny_statements)

  statements = {
    plan = concat(
      local.bucket_read_statements,
      [
        { Sid = "ReadState", Effect = "Allow", Action = "s3:GetObject", Resource = [local.identity_state_key, local.workload_state_key] },
        { Sid = "WritePlanOutput", Effect = "Allow", Action = "s3:PutObject", Resource = local.plan_output_keys },
        { Sid = "ReadStateKey", Effect = "Allow", Action = local.state_key_read_actions, Resource = var.state_key_arn },
        { Sid = "ReadOutputKey", Effect = "Allow", Action = local.state_key_read_actions, Resource = var.output_key_arn },
        # 決定8。resource type を持たない global の Action なので、DenyBaselineOutsideRegions の列挙に入れない。
        { Sid = "SimulatePolicyDocuments", Effect = "Allow", Action = "iam:SimulateCustomPolicy", Resource = "*" },
      ],
      local.identity_read_statements,
      local.bootstrap_assume_statements.plan,
      local.baseline_region_deny.plan,
      local.delegated_admin_region_deny.plan,
      local.finding_export_region_deny.plan,
      local.macie_region_deny.plan,
    )

    apply = concat([
      { Sid = "ListStateBucket", Effect = "Allow", Action = "s3:ListBucket", Resource = var.state_bucket_arn },
      { Sid = "ReadStateBucketEncryption", Effect = "Allow", Action = "s3:GetEncryptionConfiguration", Resource = var.state_bucket_arn },
      { Sid = "WriteWorkloadState", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = local.workload_state_key },
      { Sid = "LockWorkloadState", Effect = "Allow", Action = ["s3:DeleteObject", "s3:GetObject", "s3:PutObject"], Resource = "${local.workload_state_key}.tflock" },
      { Sid = "ListKeyAliases", Effect = "Allow", Action = "kms:ListAliases", Resource = "*" },
      { Sid = "WriteWorkloadApplyOutput", Effect = "Allow", Action = "s3:PutObject", Resource = "${var.apply_output_bucket_arn}/*" },
      ], local.bootstrap_deny_statements, [
      { Sid = "DenyBoundaryRemoval", Effect = "Deny", Action = "iam:DeleteRolePermissionsBoundary", Resource = "*" },
      local.lockout_bypass_deny_statement,
      # 人が tag を付けた、管理アカウントの bootstrap の前提の異常検知を守る（決定13）。boundary へ写さない。
      {
        Sid       = "DenyBootstrapAnomalyDetectionChange"
        Effect    = "Deny"
        Action    = ["ce:DeleteAnomalyMonitor", "ce:DeleteAnomalySubscription", "ce:UntagResource", "ce:UpdateAnomalyMonitor", "ce:UpdateAnomalySubscription"]
        Resource  = local.anomaly_detection_arns
        Condition = { Null = { "aws:ResourceTag/${local.bootstrap_tag_key}" = "false" } }
      },
    ], local.baseline_region_deny.apply, local.finding_export_region_deny.apply, local.macie_region_deny.apply)

    apply_identity = concat(
      local.bucket_read_statements,
      [
        { Sid = "WriteIdentityState", Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = local.identity_state_key },
        { Sid = "LockIdentityState", Effect = "Allow", Action = ["s3:DeleteObject", "s3:GetObject", "s3:PutObject"], Resource = "${local.identity_state_key}.tflock" },
        {
          Sid    = "ManageCiRoles"
          Effect = "Allow"
          Action = [
            "iam:CreateRole",
            "iam:DeleteRole",
            "iam:DeleteRolePolicy",
            "iam:DetachRolePolicy",
            "iam:ListInstanceProfilesForRole",
            "iam:PutRolePolicy",
            "iam:UpdateAssumeRolePolicy",
            "iam:UpdateRole",
            "iam:UpdateRoleDescription",
          ]
          Resource = local.identity_role_arns
        },
        { Sid = "ReadStateKey", Effect = "Allow", Action = local.state_key_read_actions, Resource = var.state_key_arn },
        { Sid = "ReadOutputKey", Effect = "Allow", Action = local.state_key_read_actions, Resource = var.output_key_arn },
        local.lockout_bypass_deny_statement,
      ],
      local.identity_read_statements,
      [{ Sid = "WriteApplyOutput", Effect = "Allow", Action = "s3:PutObject", Resource = "${var.plan_output_bucket_arn}/apply/*" }],
      local.ci_policy_management_statements,
      local.replica_policy_attach_statements,
      local.chatbot_slr_read_statements,
    )

    # 範囲と、各 Action が要る理由は deployment-identity/ADR-0201 決定9（unlock は決定11）。
    unlock_identity = [
      { Sid = "ListIdentityLock", Effect = "Allow", Action = "s3:ListBucket", Resource = var.state_bucket_arn, Condition = { StringEquals = { "s3:prefix" = "identity/terraform.tfstate.tflock" } } },
      { Sid = "RemoveIdentityLock", Effect = "Allow", Action = ["s3:DeleteObject", "s3:GetObject"], Resource = "${local.identity_state_key}.tflock" },
    ]

    integration = local.integration_statements

    cleanup = local.cleanup_statements

    integration_config = local.config_integration_statements

    unlock = [
      { Sid = "ListWorkloadLock", Effect = "Allow", Action = "s3:ListBucket", Resource = var.state_bucket_arn, Condition = { StringEquals = { "s3:prefix" = "workload/terraform.tfstate.tflock" } } },
      { Sid = "RemoveWorkloadLock", Effect = "Allow", Action = ["s3:DeleteObject", "s3:GetObject"], Resource = "${local.workload_state_key}.tflock" },
    ]
  }
}

resource "aws_iam_role_policy" "apply_identity" {
  name = "apply_identity"
  role = aws_iam_role.apply_identity.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.statements.apply_identity
  })

  # 文を受け取る policy を付けてから、inline policy から外す（決定21）。
  depends_on = [aws_iam_role_policy_attachment.manage, aws_iam_role_policy_attachment.governance_read]

  lifecycle {
    # 別のアカウントやリージョンの鍵を渡すと、apply-identity は自分の state の鍵を管理できなくなる。他の role は
    # この policy の後に作るので、ここで落ちれば他の role の policy にも届かない。
    precondition {
      condition     = startswith(var.state_key_arn, local.state_key_arn_prefix)
      error_message = "state_key_arn が、role と同じ partition・リージョン・アカウントの鍵ではありません。"
    }

    precondition {
      condition     = startswith(var.output_key_arn, local.state_key_arn_prefix)
      error_message = "output_key_arn が、role と同じ partition・リージョン・アカウントの鍵ではありません。"
    }

    # apply の role の DenyBreakGlassChange は path の pattern なので、その外の ARN には効かない。
    precondition {
      condition     = length(var.break_glass_arns) > 0 && alltrue([for a in var.break_glass_arns : anytrue([for p in local.break_glass_arn_prefixes : startswith(a, p)])])
      error_message = "break_glass_arns が空か、role と同じ partition・アカウントの、path が /break-glass/ の IAM user・group・role の ARN ではありません。"
    }

    precondition {
      condition = (
        (local.management || (var.identity_center_instance_arn == null && length(var.identity_center_member_account_ids) == 0)) &&
        (var.identity_center_instance_arn != null || length(var.identity_center_member_account_ids) == 0) &&
        (var.identity_center_instance_arn == null || startswith(local.identity_center_instance_arn, "arn:${data.aws_partition.current.partition}:sso:::instance/"))
      )
      error_message = "identity_center_instance_arn は管理アカウント（env が admin）でだけ、role と同じ partition のインスタンスの ARN を渡してください。identity_center_member_account_ids は identity_center_instance_arn を渡すときだけ空でない値にできます。"
    }

    # report の構成物は管理アカウントの identity root だけが持つ（organization-baseline/ADR-0102）。
    precondition {
      condition = var.ec2_report == null || (local.management && alltrue([
        startswith(try(var.ec2_report.role_arn, ""), "${local.iam_arn_prefix}:role/"),
        startswith(try(var.ec2_report.bucket_arn, ""), "arn:${data.aws_partition.current.partition}:s3:::"),
      ]))
      error_message = "ec2_report は管理アカウント（env が admin）でだけ、role と同じ partition・アカウントの role の ARN と Bucket の ARN で渡してください。"
    }

    # 管理アカウントでは種類ごとの文の Resource になる。空の Resource は IAM が拒む。
    precondition {
      condition     = !local.management || (length(local.break_glass_user_arns) > 0 && length(local.break_glass_group_arns) > 0 && length(local.break_glass_role_arns) > 0)
      error_message = "管理アカウント（env が admin）の break_glass_arns は、break-glass の IAM user・group・role をそれぞれ1つ以上含めてください。"
    }

    # role の名前は StackSet の名前にもなる。IAM が許して StackSet が許さない名前では、Allow がどの StackSet にも当たらない。
    precondition {
      condition     = !local.management || alltrue([for n in local.stack_set_names : can(regex("^[A-Za-z][-A-Za-z0-9]*$", n))])
      error_message = "管理アカウント（env が admin）の break-glass の role と立ち上げの読み取りの role の名前は、英字で始まり英数字とハイフンだけの名前にしてください（StackSet の名前の制約）。"
    }

    # 立ち上げの読み取りの role を配る StackSet は管理アカウントにだけ在る。メンバーの引き受けも管理アカウントの CI だけが行う。
    precondition {
      condition     = local.management == (var.bootstrap_read_role != null) && (local.management || length(var.bootstrap_member_account_ids) == 0)
      error_message = "bootstrap_read_role は管理アカウント（env が admin）でだけ、必ず渡してください。bootstrap_member_account_ids は管理アカウントでだけ空でない値にできます。"
    }
  }
}

moved {
  from = aws_iam_role_policy.this["apply_identity"]
  to   = aws_iam_role_policy.apply_identity
}

resource "aws_iam_role_policy" "this" {
  for_each = local.ci_roles

  name = each.key
  role = aws_iam_role.this[each.key].name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.statements[each.key]
  })

  # plan の role の統制の読み取りは、共有の policy を付けてから inline policy から外す（決定21）。
  depends_on = [aws_iam_role_policy_attachment.plan_governance_read]

  lifecycle {
    # 検証と掃除の role の文は Sid の順の表で並べる。表に無い文は文書から落ち、文の無い Sid は表の参照で落ちる。
    precondition {
      condition = (
        toset(local.integration_sid_order) == toset(keys(local.integration_statement_by_sid)) && length(local.integration_sid_order) == length(local.integration_statement_by_sid) &&
        toset(local.cleanup_sid_order) == toset(keys(local.cleanup_statement_by_sid)) && length(local.cleanup_sid_order) == length(local.cleanup_statement_by_sid)
      )
      error_message = "検証の role か掃除の role の文の Sid が、並びの表（integration_sid_order・cleanup_sid_order）と一致しません。"
    }

    precondition {
      condition = alltrue([for js in concat(values(local.integration_statement_json_by_sid), values(local.cleanup_statement_json_by_sid)) :
      length(distinct(js)) == 1])
      error_message = "検証の role か掃除の role の文に、同じ Sid で字面の違うものが在ります。同じ文は1つの local を参照してください。"
    }

    precondition {
      condition = (
        toset(keys(local.replica_usecases)) == toset(keys(var.replica_prefixes)) &&
        toset(concat(local.replica_inline_usecases, keys(local.replica_managed_pages), local.replica_dedicated_usecases)) == toset(keys(local.replica_usecases)) &&
        length(concat(local.replica_inline_usecases, keys(local.replica_managed_pages), local.replica_dedicated_usecases)) == length(local.replica_usecases) &&
        alltrue([for u in local.replica_dedicated_usecases : length(concat(local.replica_usecases[u].integration, local.replica_usecases[u].cleanup, local.replica_usecases[u].deny)) == 0])
      )
      error_message = "複製を作る usecase の塊（replica_usecases）と接頭辞の入力（replica_prefixes）が一致しないか、usecase が inline policy・customer managed policy・専用の role のちょうど1つに置かれていないか、専用の role に置く usecase が検証の role か掃除の role の文を持っています。"
    }
  }
}
