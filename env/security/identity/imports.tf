# 管理アカウントの identity root が立ち上げで作った構成物を取り込む（repository-wide/ADR-0604 決定6）。ID は設定と data source から組む。
locals {
  name_prefix = "${local.project}-${local.env}"
  iam_arn     = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}"
  bucket_names = {
    s3          = module.state_backend.bucket_name
    plan_output = module.state_backend.plan_output_bucket_name
    # apply の出力の Bucket は plan の出力と同じ internal の module が、名前の tfplan を tfapply に替えて組む。名前の output は無い。
    apply_output = replace(module.state_backend.plan_output_bucket_name, "-tfplan-", "-tfapply-")
  }
  role_names = {
    plan            = "${local.name_prefix}-ci-plan"
    apply           = "${local.name_prefix}-ci-apply"
    apply_identity  = "${local.name_prefix}-ci-apply-identity"
    unlock_identity = "${local.name_prefix}-ci-unlock-identity"
    unlock          = "${local.name_prefix}-ci-unlock"
  }
  ci_role_names = { for k, n in local.role_names : k => n if k != "apply_identity" }
  policy_arns = {
    manage          = "${local.iam_arn}:policy/${local.name_prefix}-ci-apply-identity-manage"
    workload        = "${local.iam_arn}:policy/${local.name_prefix}-ci-apply-workload"
    workload_read   = "${local.iam_arn}:policy/${local.name_prefix}-ci-apply-workload-read"
    workload_2      = "${local.iam_arn}:policy/${local.name_prefix}-ci-apply-workload-2"
    workload_read_2 = "${local.iam_arn}:policy/${local.name_prefix}-ci-apply-workload-read-2"
    workload_3      = "${local.iam_arn}:policy/${local.name_prefix}-ci-apply-workload-3"
    # security の env だけに在る（deployment-identity の security）。
    security_tooling      = "${local.iam_arn}:policy/${local.name_prefix}-ci-apply-security-tooling"
    security_tooling_read = "${local.iam_arn}:policy/${local.name_prefix}-ci-apply-security-tooling-read"
  }
  boundary_policy_arns = {
    "ops-notification" = "${local.iam_arn}:policy/${local.name_prefix}-ci-boundary-ops-notification"
    "security-tooling" = "${local.iam_arn}:policy/${local.name_prefix}-ci-boundary-security-tooling"
  }
  attachments = {
    manage                     = "${local.role_names.apply_identity}/${local.policy_arns.manage}"
    workload                   = "${local.role_names.apply}/${local.policy_arns.workload}"
    workload_read              = "${local.role_names.apply}/${local.policy_arns.workload_read}"
    workload_2                 = "${local.role_names.apply}/${local.policy_arns.workload_2}"
    workload_read_2            = "${local.role_names.apply}/${local.policy_arns.workload_read_2}"
    workload_3                 = "${local.role_names.apply}/${local.policy_arns.workload_3}"
    plan_workload_read         = "${local.role_names.plan}/${local.policy_arns.workload_read}"
    plan_workload_read_2       = "${local.role_names.plan}/${local.policy_arns.workload_read_2}"
    security_tooling           = "${local.role_names.apply}/${local.policy_arns.security_tooling}"
    security_tooling_read      = "${local.role_names.apply}/${local.policy_arns.security_tooling_read}"
    plan_security_tooling_read = "${local.role_names.plan}/${local.policy_arns.security_tooling_read}"
  }
  # count の index は数なので、ARN を key に、index を値に持つ。aws のほかの partition では role を作らない。
  chatbot_slr = data.aws_partition.current.partition == "aws" ? { "${local.iam_arn}:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" = 0 } : {}
}

# 鍵の ID は作るまで決まらない。module の state_key_arn は取り込み先の属性から来るので、import の id に使うと循環する。
data "aws_kms_alias" "state" {
  name = module.state_backend.state_key_alias_name
}

data "aws_kms_alias" "output" {
  name = module.state_backend.output_key_alias_name
}

import {
  to = module.state_backend.module.s3.aws_s3_bucket.this
  id = local.bucket_names.s3
}

import {
  to = module.state_backend.module.s3.aws_s3_bucket_public_access_block.this
  id = local.bucket_names.s3
}

import {
  to = module.state_backend.module.s3.aws_s3_bucket_ownership_controls.this
  id = local.bucket_names.s3
}

import {
  to = module.state_backend.module.s3.aws_s3_bucket_versioning.this
  id = local.bucket_names.s3
}

import {
  to = module.state_backend.module.s3.aws_s3_bucket_lifecycle_configuration.this
  id = local.bucket_names.s3
}

import {
  to = module.state_backend.module.s3.aws_s3_bucket_server_side_encryption_configuration.this
  id = local.bucket_names.s3
}

import {
  to = module.state_backend.module.s3.aws_s3_bucket_policy.this
  id = local.bucket_names.s3
}

import {
  to = module.state_backend.module.plan_output.aws_s3_bucket.this
  id = local.bucket_names.plan_output
}

import {
  to = module.state_backend.module.plan_output.aws_s3_bucket_public_access_block.this
  id = local.bucket_names.plan_output
}

import {
  to = module.state_backend.module.plan_output.aws_s3_bucket_ownership_controls.this
  id = local.bucket_names.plan_output
}

import {
  to = module.state_backend.module.plan_output.aws_s3_bucket_versioning.this
  id = local.bucket_names.plan_output
}

import {
  to = module.state_backend.module.plan_output.aws_s3_bucket_lifecycle_configuration.this
  id = local.bucket_names.plan_output
}

import {
  to = module.state_backend.module.plan_output.aws_s3_bucket_server_side_encryption_configuration.this
  id = local.bucket_names.plan_output
}

import {
  to = module.state_backend.module.plan_output.aws_s3_bucket_policy.this
  id = local.bucket_names.plan_output
}

import {
  to = module.state_backend.module.apply_output.aws_s3_bucket.this
  id = local.bucket_names.apply_output
}

import {
  to = module.state_backend.module.apply_output.aws_s3_bucket_public_access_block.this
  id = local.bucket_names.apply_output
}

import {
  to = module.state_backend.module.apply_output.aws_s3_bucket_ownership_controls.this
  id = local.bucket_names.apply_output
}

import {
  to = module.state_backend.module.apply_output.aws_s3_bucket_versioning.this
  id = local.bucket_names.apply_output
}

import {
  to = module.state_backend.module.apply_output.aws_s3_bucket_lifecycle_configuration.this
  id = local.bucket_names.apply_output
}

import {
  to = module.state_backend.module.apply_output.aws_s3_bucket_server_side_encryption_configuration.this
  id = local.bucket_names.apply_output
}

import {
  to = module.state_backend.module.apply_output.aws_s3_bucket_policy.this
  id = local.bucket_names.apply_output
}

import {
  to = module.state_backend.module.kms.aws_kms_key.this
  id = data.aws_kms_alias.state.target_key_id
}

import {
  to = module.state_backend.module.kms.aws_kms_alias.this
  id = module.state_backend.state_key_alias_name
}

import {
  to = module.state_backend.module.kms.aws_kms_key_policy.this
  id = data.aws_kms_alias.state.target_key_id
}

import {
  to = module.state_backend.module.output_kms.aws_kms_key.this
  id = data.aws_kms_alias.output.target_key_id
}

import {
  to = module.state_backend.module.output_kms.aws_kms_alias.this
  id = module.state_backend.output_key_alias_name
}

import {
  to = module.state_backend.module.output_kms.aws_kms_key_policy.this
  id = data.aws_kms_alias.output.target_key_id
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_openid_connect_provider.github
  id = "${local.iam_arn}:oidc-provider/token.actions.githubusercontent.com"
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role.apply_identity
  id = local.role_names.apply_identity
}

import {
  for_each = local.ci_role_names
  to       = module.deployment_identity.module.github_oidc.aws_iam_role.this[each.key]
  id       = each.value
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy.apply_identity
  id = "${local.role_names.apply_identity}:apply_identity"
}

import {
  for_each = local.ci_role_names
  to       = module.deployment_identity.module.github_oidc.aws_iam_role_policy.this[each.key]
  id       = "${each.value}:${each.key}"
}

import {
  for_each = local.role_names
  to       = module.deployment_identity.module.github_oidc.aws_iam_role_policies_exclusive.this[each.key]
  id       = each.value
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_policy.manage
  id = local.policy_arns.manage
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_policy.workload
  id = local.policy_arns.workload
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_read
  id = local.policy_arns.workload_read
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_2
  id = local.policy_arns.workload_2
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_read_2
  id = local.policy_arns.workload_read_2
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_3
  id = local.policy_arns.workload_3
}

import {
  for_each = local.boundary_policy_arns
  to       = module.deployment_identity.module.github_oidc.aws_iam_policy.boundary[each.key]
  id       = each.value
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.manage
  id = local.attachments.manage
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload
  id = local.attachments.workload
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload_read
  id = local.attachments.workload_read
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload_2
  id = local.attachments.workload_2
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload_read_2
  id = local.attachments.workload_read_2
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload_3
  id = local.attachments.workload_3
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.plan_workload_read
  id = local.attachments.plan_workload_read
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.plan_workload_read_2
  id = local.attachments.plan_workload_read_2
}

import {
  for_each = local.role_names
  to       = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachments_exclusive.this[each.key]
  id       = each.value
}

import {
  for_each = local.chatbot_slr
  to       = module.deployment_identity.module.service_linked_roles.aws_iam_service_linked_role.chatbot[each.value]
  id       = each.key
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_policy.security_tooling[0]
  id = local.policy_arns.security_tooling
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_policy.security_tooling_read[0]
  id = local.policy_arns.security_tooling_read
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.security_tooling[0]
  id = local.attachments.security_tooling
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.security_tooling_read[0]
  id = local.attachments.security_tooling_read
}

import {
  to = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.plan_security_tooling_read[0]
  id = local.attachments.plan_security_tooling_read
}
