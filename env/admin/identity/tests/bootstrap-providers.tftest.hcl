# 立ち上げの中のメンバーの provider が引き受ける role を、呼び出し元の session の発行元で選ぶ分岐を固定する。
mock_provider "aws" {
  mock_data "aws_ssm_parameter" {
    defaults = { value = "{\"security\":\"security@example.com\",\"log-archive\":\"log-archive@example.com\",\"dev\":\"dev@example.com\",\"stg\":\"stg@example.com\",\"prd\":\"prd@example.com\",\"sandbox\":\"sandbox@example.com\"}" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012", arn = "arn:aws:sts::123456789012:assumed-role/tabp-admin-ci-plan/session" }
  }
  mock_data "aws_iam_session_context" {
    defaults = { issuer_arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  # 子の OU の parent_id の検査を通す形にする。
  mock_resource "aws_organizations_organization" {
    defaults = {
      id                = "o-exampleorg1"
      master_account_id = "123456789012"
      roots             = [{ id = "r-exam", arn = "arn:aws:organizations::123456789012:root/o-exampleorg1/r-exam", name = "Root", policy_types = [] }]
    }
  }
  mock_resource "aws_organizations_organizational_unit" {
    defaults = { id = "ou-exam-abcdefgh" }
  }
}

mock_provider "aws" {
  alias = "sandbox"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "444444444444" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

# 立ち上げの中のアカウントが無い間も、立ち上げの provider の仕組みが env ごとに role と session の名前を選ぶ分岐を見るため、
# organization-baseline の出力を差し替えて sandbox を立ち上げの中に置く。仕組みは member-bootstrap.md 3.4 の3 の後片付けで消す。
override_module {
  target = module.organization_baseline
  outputs = {
    break_glass_arns             = ["arn:aws:iam::123456789012:user/break-glass/break-glass-1", "arn:aws:iam::123456789012:group/break-glass/break-glass", "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"]
    break_glass_role_arn         = "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"
    account_ids                  = { security = "111111111111", "log-archive" = "222222222222", dev = "111111111111", stg = "222222222222", prd = "333333333333", sandbox = "444444444444" }
    account_ids_parameter_arn    = "arn:aws:ssm:ap-northeast-1:123456789012:parameter/tabp/organization-baseline/account-ids"
    bootstrapping_account_ids    = { sandbox = "444444444444" }
    bootstrap_read_role          = { name = "tabp-bootstrap-read", path = "/bootstrap/" }
    member_break_glass_role      = { name = "tabp-break-glass", path = "/break-glass/" }
    identity_center_instance_arn = null
  }
}

# state の鍵の Key Policy の precondition（同じアカウントの role）を plan で評価させるため、role の ARN を既知の値にする。
override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.this["plan"]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.apply_identity
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply-identity" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.this["unlock_identity"]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-unlock-identity" }
}

# state Bucket は import の取り込み先なので override で与える。出力の Bucket は、deployment_identity の
# plan_output_bucket_arn の validation を通すため、ARN だけ形のある値にする。
override_resource {
  target = module.state_backend.module.s3.aws_s3_bucket.this
  values = { arn = "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an" }
}

override_resource {
  target = module.state_backend.module.plan_output.aws_s3_bucket.this
  values = { arn = "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an" }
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

# 見るのは、立ち上げの provider が引く local の値（env ごとに、そのアカウントの role と session の名前を選んでいること）である。

run "apply_identity_selects_organization_access_role" {
  command = plan

  override_data {
    target = data.aws_iam_session_context.current
    values = { issuer_arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply-identity" }
  }

  assert {
    condition = local.bootstrap_role_arns == {
      sandbox = "arn:aws:iam::444444444444:role/OrganizationAccountAccessRole"
    }
    error_message = "apply-identity の role の session で、bootstrap_role_arns がそのアカウントの OrganizationAccountAccessRole を選んでいません。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      sandbox = "tabp-sandbox-bootstrap-apply"
    }
    error_message = "apply-identity の role の sessionで、立ち上げの session の名前の末尾が apply ではありません。"
  }
}

run "break_glass_selects_organization_access_role" {
  command = plan

  override_data {
    target = data.aws_iam_session_context.current
    values = { issuer_arn = "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass" }
  }

  assert {
    condition = local.bootstrap_role_arns == {
      sandbox = "arn:aws:iam::444444444444:role/OrganizationAccountAccessRole"
    }
    error_message = "管理アカウントの break-glass の role の session で、bootstrap_role_arns が OrganizationAccountAccessRole を選んでいません。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      sandbox = "tabp-sandbox-bootstrap-local"
    }
    error_message = "管理アカウントの break-glass の role の sessionで、立ち上げの session の名前の末尾が local ではありません。"
  }
}

run "plan_selects_bootstrap_read_role" {
  command = plan

  assert {
    condition = local.bootstrap_role_arns == {
      sandbox = "arn:aws:iam::444444444444:role/bootstrap/tabp-bootstrap-read"
    }
    error_message = "plan の role の session で、bootstrap_role_arns がそのアカウントの立ち上げの読み取りの role を選んでいません。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      sandbox = "tabp-sandbox-bootstrap-plan"
    }
    error_message = "plan の role の sessionで、立ち上げの session の名前の末尾が plan ではありません。"
  }
}

# apply-identity と break-glass の role に名前の近い role や、role の session でない主体（発行元を持たない）が、
# OrganizationAccountAccessRole へ落ちないことを見る。
run "near_name_selects_bootstrap_read_role" {
  command = plan

  override_data {
    target = data.aws_iam_session_context.current
    values = { issuer_arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply" }
  }

  assert {
    condition = local.bootstrap_role_arns == {
      sandbox = "arn:aws:iam::444444444444:role/bootstrap/tabp-bootstrap-read"
    }
    error_message = "apply-identity の role でない session で、bootstrap_role_arns が立ち上げの読み取りの role のほかを選んでいます。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      sandbox = "tabp-sandbox-bootstrap-plan"
    }
    error_message = "apply-identity の role に名前の近い role の sessionで、立ち上げの session の名前の末尾が plan ではありません。"
  }
}

run "break_glass_without_path_selects_bootstrap_read_role" {
  command = plan

  override_data {
    target = data.aws_iam_session_context.current
    values = { issuer_arn = "arn:aws:iam::123456789012:role/tabp-break-glass" }
  }

  assert {
    condition = local.bootstrap_role_arns == {
      sandbox = "arn:aws:iam::444444444444:role/bootstrap/tabp-bootstrap-read"
    }
    error_message = "path の違う break-glass の名前の role の session で、bootstrap_role_arns が立ち上げの読み取りの role のほかを選んでいます。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      sandbox = "tabp-sandbox-bootstrap-plan"
    }
    error_message = "path の違う break-glass の名前の role の sessionで、立ち上げの session の名前の末尾が plan ではありません。"
  }
}

run "other_principal_selects_bootstrap_read_role" {
  command = plan

  override_data {
    target = data.aws_iam_session_context.current
    values = { issuer_arn = "" }
  }

  assert {
    condition = local.bootstrap_role_arns == {
      sandbox = "arn:aws:iam::444444444444:role/bootstrap/tabp-bootstrap-read"
    }
    error_message = "発行元を持たない主体で、bootstrap_role_arns が立ち上げの読み取りの role のほかを選んでいます。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      sandbox = "tabp-sandbox-bootstrap-plan"
    }
    error_message = "発行元を持たない主体で、立ち上げの session の名前の末尾が plan ではありません。"
  }
}

run "member_break_glass_arns_use_member_accounts" {
  command = plan

  assert {
    condition = local.member_break_glass_arns == {
      sandbox = "arn:aws:iam::444444444444:role/break-glass/tabp-break-glass"
    }
    error_message = "メンバーの deployment-identity に渡す break-glass の ARN が、そのメンバーのアカウントの role の ARN になっていません。"
  }
}
