# mock の provider からは import できないので、import の取り込み先を override する。ID は locals の値で見る。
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
  mock_data "aws_organizations_organization" {
    defaults = { master_account_id = "999999999999" }
  }
  mock_data "aws_ssm_parameter" {
    defaults = { insecure_value = "{\"log-archive\":\"333333333333\",\"security\":\"111111111111\"}" }
  }
  mock_data "aws_kms_alias" {
    defaults = { target_key_id = "1234abcd-12ab-34cd-56ef-1234567890ab" }
  }
  # attachment の policy_arn は ARN の形を検証するので、mock の policy の ARN を ARN の形にする。
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::111111111111:policy/mock" }
  }
}

# state の鍵の Key Policy の precondition（同じアカウントの role）を plan で評価させるため、role の ARN を既知の値にする。
override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.this
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:role/tabp-security-ci-plan" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.apply_identity
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:role/tabp-security-ci-apply-identity" }
}

override_resource {
  target = module.state_backend.module.s3.aws_s3_bucket.this
  values = { arn = "arn:aws:s3:::tabp-security-tfstate-111111111111-ap-northeast-1-an" }
}

override_resource {
  target = module.state_backend.module.plan_output.aws_s3_bucket.this
  values = { arn = "arn:aws:s3:::tabp-security-tfplan-111111111111-ap-northeast-1-an" }
}

override_resource {
  target = module.state_backend.module.apply_output.aws_s3_bucket.this
  values = { arn = "arn:aws:s3:::tabp-security-tfapply-111111111111-ap-northeast-1-an" }
}

override_resource {
  target = module.state_backend.module.s3.aws_s3_bucket_public_access_block.this
}

override_resource {
  target = module.state_backend.module.s3.aws_s3_bucket_ownership_controls.this
}

override_resource {
  target = module.state_backend.module.s3.aws_s3_bucket_versioning.this
}

override_resource {
  target = module.state_backend.module.s3.aws_s3_bucket_lifecycle_configuration.this
}

override_resource {
  target = module.state_backend.module.s3.aws_s3_bucket_server_side_encryption_configuration.this
}

override_resource {
  target = module.state_backend.module.s3.aws_s3_bucket_policy.this
}

override_resource {
  target = module.state_backend.module.plan_output.aws_s3_bucket_public_access_block.this
}

override_resource {
  target = module.state_backend.module.plan_output.aws_s3_bucket_ownership_controls.this
}

override_resource {
  target = module.state_backend.module.plan_output.aws_s3_bucket_versioning.this
}

override_resource {
  target = module.state_backend.module.plan_output.aws_s3_bucket_lifecycle_configuration.this
}

override_resource {
  target = module.state_backend.module.plan_output.aws_s3_bucket_server_side_encryption_configuration.this
}

override_resource {
  target = module.state_backend.module.plan_output.aws_s3_bucket_policy.this
}

override_resource {
  target = module.state_backend.module.apply_output.aws_s3_bucket_public_access_block.this
}

override_resource {
  target = module.state_backend.module.apply_output.aws_s3_bucket_ownership_controls.this
}

override_resource {
  target = module.state_backend.module.apply_output.aws_s3_bucket_versioning.this
}

override_resource {
  target = module.state_backend.module.apply_output.aws_s3_bucket_lifecycle_configuration.this
}

override_resource {
  target = module.state_backend.module.apply_output.aws_s3_bucket_server_side_encryption_configuration.this
}

override_resource {
  target = module.state_backend.module.apply_output.aws_s3_bucket_policy.this
}

override_resource {
  target = module.state_backend.module.kms.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.state_backend.module.kms.aws_kms_alias.this
}

override_resource {
  target = module.state_backend.module.kms.aws_kms_key_policy.this
}

# 出力の鍵の ID は、出力の鍵の alias の data source から取る。state の鍵と別の値にする。
override_data {
  target = data.aws_kms_alias.output
  values = { target_key_id = "5678abcd-12ab-34cd-56ef-1234567890ab" }
}

# CI の role の policy が出力の鍵の ARN を持つので、ARN を既知の値にする。
override_resource {
  target          = module.state_backend.module.output_kms.aws_kms_key.this
  override_during = plan
  values          = { arn = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.state_backend.module.output_kms.aws_kms_alias.this
}

override_resource {
  target = module.state_backend.module.output_kms.aws_kms_key_policy.this
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_openid_connect_provider.github
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy.apply_identity
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy.this
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policies_exclusive.this
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_policy.manage
  values = { arn = "arn:aws:iam::111111111111:policy/mock" }
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_policy.workload
  values = { arn = "arn:aws:iam::111111111111:policy/mock" }
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_read
  values = { arn = "arn:aws:iam::111111111111:policy/mock" }
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_2
  values = { arn = "arn:aws:iam::111111111111:policy/mock" }
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_read_2
  values = { arn = "arn:aws:iam::111111111111:policy/mock" }
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_3
  values = { arn = "arn:aws:iam::111111111111:policy/mock" }
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_policy.security_tooling
  values = { arn = "arn:aws:iam::111111111111:policy/mock" }
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_policy.security_tooling_read
  values = { arn = "arn:aws:iam::111111111111:policy/mock" }
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_policy.boundary
  values = { arn = "arn:aws:iam::111111111111:policy/mock" }
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.manage
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload_read
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload_2
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.plan_workload_read
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload_read_2
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.workload_3
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.plan_workload_read_2
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.security_tooling
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.security_tooling_read
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachment.plan_security_tooling_read
}

override_resource {
  target = module.deployment_identity.module.github_oidc.aws_iam_role_policy_attachments_exclusive.this
}

override_resource {
  target = module.deployment_identity.module.service_linked_roles.aws_iam_service_linked_role.chatbot
}

run "bucket_names" {
  command = plan

  assert {
    condition = local.bucket_names == {
      s3           = "tabp-security-tfstate-111111111111-ap-northeast-1-an"
      plan_output  = "tabp-security-tfplan-111111111111-ap-northeast-1-an"
      apply_output = "tabp-security-tfapply-111111111111-ap-northeast-1-an"
    }
    error_message = "取り込む3つの Bucket の名前が、usecase の命名と一致しません。"
  }

  assert {
    condition     = module.state_backend.state_key_alias_name == "alias/tabp-security-tfstate"
    error_message = "state の鍵の alias が alias/tabp-security-tfstate になっていません。"
  }
}

run "iam_import_ids" {
  command = plan

  assert {
    condition = local.role_names == {
      plan            = "tabp-security-ci-plan"
      apply           = "tabp-security-ci-apply"
      apply_identity  = "tabp-security-ci-apply-identity"
      unlock_identity = "tabp-security-ci-unlock-identity"
      unlock          = "tabp-security-ci-unlock"
    }
    error_message = "取り込む role の名前が、deployment-identity の命名と一致しません。"
  }

  assert {
    condition = local.attachments == {
      manage                     = "tabp-security-ci-apply-identity/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-identity-manage"
      workload                   = "tabp-security-ci-apply/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload"
      workload_read              = "tabp-security-ci-apply/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-read"
      workload_2                 = "tabp-security-ci-apply/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-2"
      workload_read_2            = "tabp-security-ci-apply/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-read-2"
      workload_3                 = "tabp-security-ci-apply/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-3"
      plan_workload_read         = "tabp-security-ci-plan/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-read"
      plan_workload_read_2       = "tabp-security-ci-plan/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-read-2"
      security_tooling           = "tabp-security-ci-apply/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-security-tooling"
      security_tooling_read      = "tabp-security-ci-apply/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-security-tooling-read"
      plan_security_tooling_read = "tabp-security-ci-plan/arn:aws:iam::111111111111:policy/tabp-security-ci-apply-security-tooling-read"
    }
    error_message = "取り込む attachment の ID（role の名前と policy の ARN）が、deployment-identity の付け方と一致しません。"
  }

  assert {
    condition = local.boundary_policy_arns == {
      "ops-notification" = "arn:aws:iam::111111111111:policy/tabp-security-ci-boundary-ops-notification"
      "security-tooling" = "arn:aws:iam::111111111111:policy/tabp-security-ci-boundary-security-tooling"
    }
    error_message = "取り込む boundary の policy の ARN が、deployment-identity の命名と一致しません。"
  }

  assert {
    condition     = length(local.chatbot_slr) == 1 && lookup(local.chatbot_slr, "arn:aws:iam::111111111111:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot", null) == 0
    error_message = "取り込む Chatbot の service-linked role が、aws の partition で1つになっていません。"
  }
}

run "state_key_id_from_alias" {
  command = plan

  assert {
    condition     = data.aws_kms_alias.state.name == "alias/tabp-security-tfstate" && data.aws_kms_alias.state.target_key_id == "1234abcd-12ab-34cd-56ef-1234567890ab"
    error_message = "鍵の ID を、state の鍵の alias の data source から取っていません。"
  }
}

run "output_key_id_from_alias" {
  command = plan

  assert {
    condition     = data.aws_kms_alias.output.name == "alias/tabp-security-tfoutput" && data.aws_kms_alias.output.target_key_id == "5678abcd-12ab-34cd-56ef-1234567890ab"
    error_message = "出力の鍵の ID を、出力の鍵の alias の data source から取っていません。"
  }
}

run "break_glass_arn" {
  command = plan

  assert {
    condition     = local.break_glass_arn == "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"
    error_message = "break-glass の role の ARN が、organization-baseline の member_break_glass_role と同じ path と名前になっていません。"
  }
}

# log-archive の ID は、管理アカウントが共有するアカウントの ID の一覧を、完全な ARN で読む（repository-wide/ADR-0605 決定5）。
run "account_ids_parameter_arn" {
  command = plan

  assert {
    condition     = data.aws_ssm_parameter.account_ids.name == "arn:aws:ssm:ap-northeast-1:999999999999:parameter/tabp/organization-baseline/account-ids"
    error_message = "アカウントの ID の一覧の parameter を、管理アカウントの完全な ARN で読んでいません。"
  }
}
