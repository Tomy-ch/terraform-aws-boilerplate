# 公開 output の名前と、それが返す値の配線を固定する（ADR-0202 決定4）。
mock_provider "aws" {
  # attachment の policy_arn は ARN の形を検証するので、mock の policy の ARN を ARN の形にする。
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::123456789012:policy/mock" }
  }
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
  project                      = "tabp"
  env                          = "admin"
  github                       = { owner = "octo-org", owner_id = "123456", repository = "octo-repo", repository_id = "456789" }
  state_bucket_arn             = "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an"
  state_key_arn                = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn               = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn       = "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an"
  apply_output_bucket_arn      = "arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an"
  break_glass_arns             = ["arn:aws:iam::123456789012:user/break-glass/break-glass-1", "arn:aws:iam::123456789012:user/break-glass/break-glass-2", "arn:aws:iam::123456789012:group/break-glass/break-glass", "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"]
  bootstrap_read_role          = { name = "tabp-bootstrap-read", path = "/bootstrap/" }
  bootstrap_member_account_ids = { dev = "111111111111" }
}

run "outputs" {
  command = apply

  assert {
    condition = [output.plan_role_arn, output.apply_role_arn, output.apply_identity_role_arn, output.unlock_identity_role_arn, output.unlock_role_arn] == [
      module.github_oidc.role_arns["plan"],
      module.github_oidc.role_arns["apply"],
      module.github_oidc.role_arns["apply_identity"],
      module.github_oidc.role_arns["unlock_identity"],
      module.github_oidc.role_arns["unlock"],
    ]
    error_message = "plan_role_arn / apply_role_arn / apply_identity_role_arn / unlock_identity_role_arn / unlock_role_arn が、それぞれの役割の role の ARN を返していません。"
  }

  assert {
    condition     = length(toset([output.plan_role_arn, output.apply_role_arn, output.apply_identity_role_arn, output.unlock_identity_role_arn, output.unlock_role_arn])) == 5
    error_message = "5つの role の ARN が互いに異なっていません。"
  }

  assert {
    condition     = output.github_oidc_provider_arn == module.github_oidc.oidc_provider_arn
    error_message = "github_oidc_provider_arn が OIDC provider の ARN を返していません。"
  }

  assert {
    condition     = output.permissions_boundary_arns == module.github_oidc.permissions_boundary_arns && output.permissions_boundary_arns == { "ops-notification" = "arn:aws:iam::123456789012:policy/tabp-admin-ci-boundary-ops-notification" }
    error_message = "permissions_boundary_arns が、role を作る usecase ごとの boundary の ARN（usecase の名前を key にした map）を返していません。"
  }

  # env の root が名前から組む ARN と比べるので、key（usecase の名前）と ARN の形を固定する。
  assert {
    condition = keys(output.permissions_boundary_arns) == ["ops-notification"] && alltrue([
      for k, v in output.permissions_boundary_arns : can(regex("^arn:aws:iam::123456789012:policy/${var.project}-${var.env}-ci-boundary-${k}$", v))
    ])
    error_message = "permissions_boundary_arns の key が usecase の名前（ops-notification）でないか、値が arn:<partition>:iam::<account>:policy/<project>-<env>-ci-boundary-<usecase> の形ではありません。"
  }

  assert {
    condition = [for sid in ["ReadBreakGlassUsers", "ReadBreakGlassGroup", "ReadBreakGlassRole"] : one([for s in jsondecode(module.github_oidc.governance_read_policy).Statement : s.Resource if s.Sid == sid])] == [
      ["arn:aws:iam::123456789012:user/break-glass/break-glass-1", "arn:aws:iam::123456789012:user/break-glass/break-glass-2"],
      ["arn:aws:iam::123456789012:group/break-glass/break-glass"],
      ["arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"],
    ]
    error_message = "break_glass_arns が内部の module の権限へ渡っていません。"
  }

  assert {
    condition = [
      one([for s in jsondecode(module.github_oidc.role_policies["plan"]).Statement : s.Resource if s.Sid == "AssumeBootstrapReadRoles"]),
      one([for s in jsondecode(module.github_oidc.governance_read_policy).Statement : s.Resource if s.Sid == "ReadMemberRoleStackSets"]),
      ] == [
      ["arn:aws:iam::111111111111:role/bootstrap/tabp-bootstrap-read"],
      ["arn:aws:cloudformation:ap-northeast-1:123456789012:stackset/tabp-break-glass:*", "arn:aws:cloudformation:ap-northeast-1:123456789012:stackset/tabp-bootstrap-read:*"],
    ]
    error_message = "bootstrap_read_role と bootstrap_member_account_ids が内部の module の権限へ渡っていません。"
  }
}

run "identity_center_wiring" {
  command = apply

  variables {
    identity_center_instance_arn       = "arn:aws:sso:::instance/ssoins-1234567890abcdef"
    identity_center_member_account_ids = { security = "222222222222" }
  }

  assert {
    condition = one([for s in jsondecode(module.github_oidc.governance_read_2_policy).Statement : s.Resource if s.Sid == "ReadIdentityCenterAssignments"]) == [
      "arn:aws:sso:::instance/ssoins-1234567890abcdef",
      "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/*",
      "arn:aws:sso:::account/123456789012",
      "arn:aws:sso:::account/222222222222",
    ]
    error_message = "identity_center_instance_arn と identity_center_member_account_ids が内部の module の権限へ渡っていません。"
  }

  assert {
    condition     = output.identity_center_read_policy == module.github_oidc.governance_read_2_policy && output.identity_center_read_policy != null
    error_message = "identity_center_read_policy が、Identity Center の読み取りの policy の文書を返していません。"
  }

  assert {
    condition     = output.identity_center_manage_role_arn == "arn:aws:iam::123456789012:role/tabp-admin-ci-apply-identity" && output.identity_center_manage_role_arn == output.apply_identity_role_arn
    error_message = "identity_center_manage_role_arn が、apply-identity の role の ARN を返していません。"
  }
}

run "ec2_report_wiring" {
  command = apply

  variables {
    ec2_report = {
      bucket_arn     = "arn:aws:s3:::tabp-ec2-report-123456789012-ap-northeast-1-an"
      role_arn       = "arn:aws:iam::123456789012:role/ec2-report/tabp-ec2-report"
      key_alias_name = "alias/tabp-ec2-report"
    }
  }

  assert {
    condition     = one([for s in jsondecode(module.github_oidc.role_policies["apply"]).Statement : s.Resource if s.Sid == "DenyEc2ReportChange"]) == ["arn:aws:iam::123456789012:role/ec2-report/tabp-ec2-report", "arn:aws:s3:::tabp-ec2-report-123456789012-ap-northeast-1-an", "arn:aws:s3:::tabp-ec2-report-123456789012-ap-northeast-1-an/*"]
    error_message = "ec2_report が内部の module の apply の role の Deny へ渡っていません。"
  }

  assert {
    condition     = output.ec2_report_manage_role_arn == "arn:aws:iam::123456789012:role/tabp-admin-ci-apply-identity" && output.ec2_report_manage_role_arn == output.apply_identity_role_arn
    error_message = "ec2_report_manage_role_arn が、apply-identity の role の ARN を返していません。"
  }
}

run "ec2_report_manage_role_arn_null_without_input" {
  command = plan

  assert {
    condition     = output.ec2_report_manage_role_arn == null
    error_message = "ec2_report が null なのに、ec2_report_manage_role_arn が null ではありません。"
  }
}

run "identity_center_read_policy_null_without_instance" {
  command = plan

  assert {
    condition     = output.identity_center_read_policy == null
    error_message = "identity_center_instance_arn が null なのに、identity_center_read_policy が null ではありません。"
  }

  assert {
    condition     = output.identity_center_manage_role_arn == null
    error_message = "identity_center_instance_arn が null なのに、identity_center_manage_role_arn が null ではありません。"
  }
}

# 取り違えが見えるよう、上の admin とは別の値を渡す。
run "wiring" {
  command = apply

  variables {
    project                      = "t4bp"
    env                          = "dev"
    bootstrap_read_role          = null
    bootstrap_member_account_ids = {}
    state_bucket_arn             = "arn:aws:s3:::t4bp-dev-tfstate-123456789012-ap-northeast-1-an"
    state_key_arn                = "arn:aws:kms:ap-northeast-1:123456789012:key/abcdef01-2345-6789-abcd-ef0123456789"
    output_key_arn               = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-2345-6789-abcd-ef0123456789"
    plan_output_bucket_arn       = "arn:aws:s3:::t4bp-dev-tfplan-123456789012-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::t4bp-dev-tfapply-123456789012-ap-northeast-1-an"
    break_glass_arns             = ["arn:aws:iam::123456789012:role/break-glass/t4bp-break-glass"]
  }

  assert {
    condition = module.github_oidc.roles == {
      plan            = { name = "t4bp-dev-ci-plan", environment = "dev-plan" }
      apply           = { name = "t4bp-dev-ci-apply", environment = "dev-apply" }
      apply_identity  = { name = "t4bp-dev-ci-apply-identity", environment = "dev-apply-identity" }
      unlock_identity = { name = "t4bp-dev-ci-unlock-identity", environment = "dev-unlock-identity" }
      unlock          = { name = "t4bp-dev-ci-unlock", environment = "dev-unlock" }
    }
    error_message = "role と environment の名前が、project と env から組まれていません。"
  }

  assert {
    condition     = output.permissions_boundary_arns == { "image-registry" = "arn:aws:iam::123456789012:policy/t4bp-dev-ci-boundary-image-registry", "ops-notification" = "arn:aws:iam::123456789012:policy/t4bp-dev-ci-boundary-ops-notification" }
    error_message = "permissions_boundary_arns の boundary の名前が、project と env から組まれていません。"
  }

  # run "outputs" と同じ理由で、key と ARN の形を固定する。
  assert {
    condition = keys(output.permissions_boundary_arns) == ["image-registry", "ops-notification"] && alltrue([
      for k, v in output.permissions_boundary_arns : can(regex("^arn:aws:iam::123456789012:policy/${var.project}-${var.env}-ci-boundary-${k}$", v))
    ])
    error_message = "permissions_boundary_arns の key が usecase の名前（dev では image-registry と ops-notification）でないか、値が arn:<partition>:iam::<account>:policy/<project>-<env>-ci-boundary-<usecase> の形ではありません。"
  }

  assert {
    condition = one([for s in jsondecode(module.github_oidc.role_policies["plan"]).Statement : s.Resource if s.Sid == "ListBuckets"]) == [
      "arn:aws:s3:::t4bp-dev-tfstate-123456789012-ap-northeast-1-an",
      "arn:aws:s3:::t4bp-dev-tfplan-123456789012-ap-northeast-1-an",
      "arn:aws:s3:::t4bp-dev-tfapply-123456789012-ap-northeast-1-an",
    ]
    error_message = "state_bucket_arn・plan_output_bucket_arn・apply_output_bucket_arn が内部の module の権限へ渡っていません。"
  }

  assert {
    condition     = one([for s in jsondecode(module.github_oidc.role_policies["plan"]).Statement : s.Resource if s.Sid == "ReadStateKey"]) == "arn:aws:kms:ap-northeast-1:123456789012:key/abcdef01-2345-6789-abcd-ef0123456789"
    error_message = "state_key_arn が内部の module の権限へ渡っていません。"
  }

  # 2つの鍵に別の ARN を渡し、出力の鍵の文が state の鍵でなく出力の鍵を指すことを見る。
  assert {
    condition = alltrue([
      for k in ["plan", "apply_identity"] : one([for s in jsondecode(module.github_oidc.role_policies[k]).Statement : s.Resource if s.Sid == "ReadOutputKey"]) == "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-2345-6789-abcd-ef0123456789"
    ])
    error_message = "output_key_arn が、plan と apply-identity の role の出力の鍵の読み取りへ渡っていません。"
  }

  assert {
    condition     = one([for s in jsondecode(module.github_oidc.role_policies["apply"]).Statement : s.Resource if s.Sid == "DenyStateAndOutputKeyChange"]) == [var.state_key_arn, "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-2345-6789-abcd-ef0123456789"]
    error_message = "output_key_arn が、apply の role の出力の鍵の変更の Deny へ渡っていません。"
  }

  assert {
    condition     = one([for s in jsondecode(module.github_oidc.role_policies["apply"]).Statement : s.Resource if s.Sid == "DenyBreakGlassChange"]) == ["arn:aws:iam::123456789012:group/break-glass/*", "arn:aws:iam::123456789012:role/break-glass/*", "arn:aws:iam::123456789012:user/break-glass/*"]
    error_message = "apply の role の break-glass の Deny が、path が /break-glass/ の user・group・role の pattern になっていません。"
  }

  assert {
    condition     = one([for s in jsondecode(module.github_oidc.role_policies["apply"]).Statement : s.Resource if s.Sid == "WriteWorkloadApplyOutput"]) == "arn:aws:s3:::t4bp-dev-tfapply-123456789012-ap-northeast-1-an/*"
    error_message = "apply の role が、apply_output_bucket_arn の Bucket の object に apply の出力を書けません。"
  }

  assert {
    condition     = !strcontains(module.github_oidc.workload_3_policy, "s3:PutBucketObjectLockConfiguration")
    error_message = "env が dev の apply の role に、Object Lock の既定の保持の書き込みが渡っています。"
  }
}

# env は内部の module の Object Lock の既定の保持の書き込みの有無へ渡る（deployment-identity/ADR-0201 決定13）。
run "object_lock_wiring" {
  command = apply

  variables {
    env                          = "log-archive"
    bootstrap_read_role          = null
    bootstrap_member_account_ids = {}
    state_bucket_arn             = "arn:aws:s3:::tabp-log-archive-tfstate-111111111111-ap-northeast-1-an"
    state_key_arn                = "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789"
    output_key_arn               = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-2345-6789-abcd-ef0123456789"
    plan_output_bucket_arn       = "arn:aws:s3:::tabp-log-archive-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::tabp-log-archive-tfapply-111111111111-ap-northeast-1-an"
    break_glass_arns             = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  }

  override_data {
    target = module.github_oidc.data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  assert {
    condition     = one([for s in jsondecode(module.github_oidc.workload_3_policy).Statement : s.Resource if s.Sid == "PutWorkloadObjectLock"]) == "arn:aws:s3:::tabp-log-archive-*"
    error_message = "env が log-archive の apply の role に、Object Lock の既定の保持の書き込みが渡っていません。"
  }
}

run "log_archive_wiring" {
  command = apply

  variables {
    log_archive_account_id = "333333333333"
  }

  assert {
    condition     = one([for s in jsondecode(module.github_oidc.workload_read_2_policy).Statement : s.Resource if s.Sid == "DescribeLogArchiveKeys"]) == "arn:aws:kms:ap-northeast-1:333333333333:key/*"
    error_message = "log_archive_account_id が、内部の module の log-archive の鍵の DescribeKey へ渡っていません。"
  }
}

# env が security のときだけ、security-tooling の boundary が permissions_boundary_arns に加わる（deployment-identity/ADR-0201 決定15）。
run "management_account_id_wiring" {
  command = apply

  variables {
    env                          = "log-archive"
    bootstrap_read_role          = null
    bootstrap_member_account_ids = {}
    state_bucket_arn             = "arn:aws:s3:::tabp-log-archive-tfstate-111111111111-ap-northeast-1-an"
    state_key_arn                = "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789"
    output_key_arn               = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-2345-6789-abcd-ef0123456789"
    plan_output_bucket_arn       = "arn:aws:s3:::tabp-log-archive-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::tabp-log-archive-tfapply-111111111111-ap-northeast-1-an"
    break_glass_arns             = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
    management_account_id        = "444444444444"
  }

  override_data {
    target = module.github_oidc.data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  assert {
    condition     = one([for s in jsondecode(module.github_oidc.workload_read_2_policy).Statement : s.Resource if s.Sid == "ReadAccountIdsParameterForWorkload"]) == "arn:aws:ssm:ap-northeast-1:444444444444:parameter/tabp/organization-baseline/account-ids"
    error_message = "management_account_id が、内部の module の共有の account-ids の parameter の GetParameter へ渡っていません。"
  }
}

run "security_tooling_boundary_wiring" {
  command = apply

  variables {
    env                          = "security"
    bootstrap_read_role          = null
    bootstrap_member_account_ids = {}
    state_bucket_arn             = "arn:aws:s3:::tabp-security-tfstate-111111111111-ap-northeast-1-an"
    state_key_arn                = "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789"
    output_key_arn               = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-2345-6789-abcd-ef0123456789"
    plan_output_bucket_arn       = "arn:aws:s3:::tabp-security-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::tabp-security-tfapply-111111111111-ap-northeast-1-an"
    break_glass_arns             = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  }

  override_data {
    target = module.github_oidc.data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  assert {
    condition = output.permissions_boundary_arns == module.github_oidc.permissions_boundary_arns && output.permissions_boundary_arns == {
      "ops-notification" = "arn:aws:iam::111111111111:policy/tabp-security-ci-boundary-ops-notification"
      "security-tooling" = "arn:aws:iam::111111111111:policy/tabp-security-ci-boundary-security-tooling"
    }
    error_message = "env が security の permissions_boundary_arns が、ops-notification と security-tooling の boundary の ARN を返していません。"
  }
}

# env が log-archive のときだけ、audit-evidence の boundary が permissions_boundary_arns に加わる（deployment-identity/ADR-0201 決定15）。
run "audit_evidence_boundary_wiring" {
  command = apply

  variables {
    env                          = "log-archive"
    bootstrap_read_role          = null
    bootstrap_member_account_ids = {}
    state_bucket_arn             = "arn:aws:s3:::tabp-log-archive-tfstate-111111111111-ap-northeast-1-an"
    state_key_arn                = "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789"
    output_key_arn               = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-2345-6789-abcd-ef0123456789"
    plan_output_bucket_arn       = "arn:aws:s3:::tabp-log-archive-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::tabp-log-archive-tfapply-111111111111-ap-northeast-1-an"
    break_glass_arns             = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  }

  override_data {
    target = module.github_oidc.data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  assert {
    condition = output.permissions_boundary_arns == module.github_oidc.permissions_boundary_arns && output.permissions_boundary_arns == {
      "audit-evidence"   = "arn:aws:iam::111111111111:policy/tabp-log-archive-ci-boundary-audit-evidence"
      "ops-notification" = "arn:aws:iam::111111111111:policy/tabp-log-archive-ci-boundary-ops-notification"
    }
    error_message = "env が log-archive の permissions_boundary_arns が、ops-notification と audit-evidence の boundary の ARN を返していません。"
  }
}

run "no_audit_evidence_boundary_in_sandbox" {
  command = apply

  variables {
    env                          = "sandbox"
    bootstrap_read_role          = null
    bootstrap_member_account_ids = {}
    state_bucket_arn             = "arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"
    state_key_arn                = "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789"
    output_key_arn               = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-2345-6789-abcd-ef0123456789"
    plan_output_bucket_arn       = "arn:aws:s3:::tabp-sandbox-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::tabp-sandbox-tfapply-111111111111-ap-northeast-1-an"
    break_glass_arns             = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  }

  override_data {
    target = module.github_oidc.data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  assert {
    condition = output.permissions_boundary_arns == {
      "image-registry"   = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-boundary-image-registry"
      "ops-notification" = "arn:aws:iam::111111111111:policy/tabp-sandbox-ci-boundary-ops-notification"
    }
    error_message = "env が sandbox の permissions_boundary_arns が、image-registry と ops-notification の boundary の ARN だけを返していません（audit-evidence の boundary は log-archive にだけ置く）。"
  }
}

run "image_registry_boundary_in_stg" {
  command = apply

  variables {
    env                          = "stg"
    bootstrap_read_role          = null
    bootstrap_member_account_ids = {}
    state_bucket_arn             = "arn:aws:s3:::tabp-stg-tfstate-111111111111-ap-northeast-1-an"
    state_key_arn                = "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789"
    output_key_arn               = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-2345-6789-abcd-ef0123456789"
    plan_output_bucket_arn       = "arn:aws:s3:::tabp-stg-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::tabp-stg-tfapply-111111111111-ap-northeast-1-an"
    break_glass_arns             = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  }

  override_data {
    target = module.github_oidc.data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  assert {
    condition = output.permissions_boundary_arns == {
      "image-registry"   = "arn:aws:iam::111111111111:policy/tabp-stg-ci-boundary-image-registry"
      "ops-notification" = "arn:aws:iam::111111111111:policy/tabp-stg-ci-boundary-ops-notification"
    }
    error_message = "env が stg の permissions_boundary_arns が、image-registry と ops-notification の boundary の ARN だけを返していません。"
  }
}

run "image_registry_boundary_in_prd" {
  command = apply

  variables {
    env                          = "prd"
    bootstrap_read_role          = null
    bootstrap_member_account_ids = {}
    state_bucket_arn             = "arn:aws:s3:::tabp-prd-tfstate-111111111111-ap-northeast-1-an"
    state_key_arn                = "arn:aws:kms:ap-northeast-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789"
    output_key_arn               = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-2345-6789-abcd-ef0123456789"
    plan_output_bucket_arn       = "arn:aws:s3:::tabp-prd-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::tabp-prd-tfapply-111111111111-ap-northeast-1-an"
    break_glass_arns             = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  }

  override_data {
    target = module.github_oidc.data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  assert {
    condition = output.permissions_boundary_arns == {
      "image-registry"   = "arn:aws:iam::111111111111:policy/tabp-prd-ci-boundary-image-registry"
      "ops-notification" = "arn:aws:iam::111111111111:policy/tabp-prd-ci-boundary-ops-notification"
    }
    error_message = "env が prd の permissions_boundary_arns が、image-registry と ops-notification の boundary の ARN だけを返していません。"
  }
}
