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
  alias = "dev"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias = "stg"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias = "prd"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "333333333333" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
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

# Identity Center のインスタンスと主体の ID は、人が有効にして置くもので、mock の provider は持たない。
override_data {
  target = module.organization_baseline.module.access[0].data.aws_ssoadmin_instances.this
  values = { arns = ["arn:aws:sso:::instance/ssoins-0000000000000000"], identity_store_ids = ["d-0000000000"] }
}

override_data {
  target = module.organization_baseline.module.access[0].data.aws_ssm_parameter.principals
  values = { value = "{\"users\":{\"owner\":\"00000000-0000-0000-0000-000000000001\"},\"groups\":{\"operators\":\"00000000-0000-0000-0000-000000000002\"}}" }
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

override_resource {
  target          = module.organization_baseline.module.organization.aws_organizations_account.this["dev"]
  override_during = plan
  values          = { id = "111111111111" }
}

override_resource {
  target          = module.organization_baseline.module.organization.aws_organizations_account.this["stg"]
  override_during = plan
  values          = { id = "222222222222" }
}

override_resource {
  target          = module.organization_baseline.module.organization.aws_organizations_account.this["prd"]
  override_during = plan
  values          = { id = "333333333333" }
}

override_resource {
  target          = module.organization_baseline.module.organization.aws_organizations_account.this["sandbox"]
  override_during = plan
  values          = { id = "444444444444" }
}

# mock の provider は assume_role を評価しないので、provider の block の role_arn と session_name が引く添字はここでは
# 見えない。見るのは、provider が引く local の値（env ごとに、そのアカウントの role と session の名前を選んでいること）である。

run "apply_identity_selects_organization_access_role" {
  command = plan

  override_data {
    target = data.aws_iam_session_context.current
    values = { issuer_arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply-identity" }
  }

  assert {
    condition = local.bootstrap_role_arns == {
      dev     = "arn:aws:iam::111111111111:role/OrganizationAccountAccessRole"
      stg     = "arn:aws:iam::222222222222:role/OrganizationAccountAccessRole"
      prd     = "arn:aws:iam::333333333333:role/OrganizationAccountAccessRole"
      sandbox = "arn:aws:iam::444444444444:role/OrganizationAccountAccessRole"
    }
    error_message = "apply-identity の role の session で、bootstrap_role_arns がそのアカウントの OrganizationAccountAccessRole を選んでいません。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      dev     = "tabp-dev-bootstrap-apply"
      stg     = "tabp-stg-bootstrap-apply"
      prd     = "tabp-prd-bootstrap-apply"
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
      dev     = "arn:aws:iam::111111111111:role/OrganizationAccountAccessRole"
      stg     = "arn:aws:iam::222222222222:role/OrganizationAccountAccessRole"
      prd     = "arn:aws:iam::333333333333:role/OrganizationAccountAccessRole"
      sandbox = "arn:aws:iam::444444444444:role/OrganizationAccountAccessRole"
    }
    error_message = "管理アカウントの break-glass の role の session で、bootstrap_role_arns が OrganizationAccountAccessRole を選んでいません。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      dev     = "tabp-dev-bootstrap-local"
      stg     = "tabp-stg-bootstrap-local"
      prd     = "tabp-prd-bootstrap-local"
      sandbox = "tabp-sandbox-bootstrap-local"
    }
    error_message = "管理アカウントの break-glass の role の sessionで、立ち上げの session の名前の末尾が local ではありません。"
  }
}

run "plan_selects_bootstrap_read_role" {
  command = plan

  assert {
    condition = local.bootstrap_role_arns == {
      dev     = "arn:aws:iam::111111111111:role/bootstrap/tabp-bootstrap-read"
      stg     = "arn:aws:iam::222222222222:role/bootstrap/tabp-bootstrap-read"
      prd     = "arn:aws:iam::333333333333:role/bootstrap/tabp-bootstrap-read"
      sandbox = "arn:aws:iam::444444444444:role/bootstrap/tabp-bootstrap-read"
    }
    error_message = "plan の role の session で、bootstrap_role_arns がそのアカウントの立ち上げの読み取りの role を選んでいません。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      dev     = "tabp-dev-bootstrap-plan"
      stg     = "tabp-stg-bootstrap-plan"
      prd     = "tabp-prd-bootstrap-plan"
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
      dev     = "arn:aws:iam::111111111111:role/bootstrap/tabp-bootstrap-read"
      stg     = "arn:aws:iam::222222222222:role/bootstrap/tabp-bootstrap-read"
      prd     = "arn:aws:iam::333333333333:role/bootstrap/tabp-bootstrap-read"
      sandbox = "arn:aws:iam::444444444444:role/bootstrap/tabp-bootstrap-read"
    }
    error_message = "apply-identity の role でない session で、bootstrap_role_arns が立ち上げの読み取りの role のほかを選んでいます。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      dev     = "tabp-dev-bootstrap-plan"
      stg     = "tabp-stg-bootstrap-plan"
      prd     = "tabp-prd-bootstrap-plan"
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
      dev     = "arn:aws:iam::111111111111:role/bootstrap/tabp-bootstrap-read"
      stg     = "arn:aws:iam::222222222222:role/bootstrap/tabp-bootstrap-read"
      prd     = "arn:aws:iam::333333333333:role/bootstrap/tabp-bootstrap-read"
      sandbox = "arn:aws:iam::444444444444:role/bootstrap/tabp-bootstrap-read"
    }
    error_message = "path の違う break-glass の名前の role の session で、bootstrap_role_arns が立ち上げの読み取りの role のほかを選んでいます。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      dev     = "tabp-dev-bootstrap-plan"
      stg     = "tabp-stg-bootstrap-plan"
      prd     = "tabp-prd-bootstrap-plan"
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
      dev     = "arn:aws:iam::111111111111:role/bootstrap/tabp-bootstrap-read"
      stg     = "arn:aws:iam::222222222222:role/bootstrap/tabp-bootstrap-read"
      prd     = "arn:aws:iam::333333333333:role/bootstrap/tabp-bootstrap-read"
      sandbox = "arn:aws:iam::444444444444:role/bootstrap/tabp-bootstrap-read"
    }
    error_message = "発行元を持たない主体で、bootstrap_role_arns が立ち上げの読み取りの role のほかを選んでいます。"
  }

  assert {
    condition = local.bootstrap_session_names == {
      dev     = "tabp-dev-bootstrap-plan"
      stg     = "tabp-stg-bootstrap-plan"
      prd     = "tabp-prd-bootstrap-plan"
      sandbox = "tabp-sandbox-bootstrap-plan"
    }
    error_message = "発行元を持たない主体で、立ち上げの session の名前の末尾が plan ではありません。"
  }
}

# deployment-identity の break_glass_arns の precondition は、渡した ARN が provider と同じアカウントであることを見る。
# env ごとに別の ID にしているので、module に別の env の provider か ARN を渡すと plan が落ちる。
run "member_modules_use_member_accounts" {
  command = plan

  assert {
    condition = local.member_break_glass_arns == {
      dev     = "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"
      stg     = "arn:aws:iam::222222222222:role/break-glass/tabp-break-glass"
      prd     = "arn:aws:iam::333333333333:role/break-glass/tabp-break-glass"
      sandbox = "arn:aws:iam::444444444444:role/break-glass/tabp-break-glass"
    }
    error_message = "メンバーの deployment-identity に渡す break-glass の ARN が、そのメンバーのアカウントの role の ARN になっていません。"
  }

  assert {
    condition     = module.state_backend_dev.bucket_name == "tabp-dev-tfstate-111111111111-ap-northeast-1-an"
    error_message = "dev の state-backend が、dev のアカウントの provider で呼ばれていません。"
  }

  assert {
    condition     = module.state_backend_stg.bucket_name == "tabp-stg-tfstate-222222222222-ap-northeast-1-an"
    error_message = "stg の state-backend が、stg のアカウントの provider で呼ばれていません。"
  }

  assert {
    condition     = module.state_backend_prd.bucket_name == "tabp-prd-tfstate-333333333333-ap-northeast-1-an"
    error_message = "prd の state-backend が、prd のアカウントの provider で呼ばれていません。"
  }

  assert {
    condition     = module.state_backend_sandbox.bucket_name == "tabp-sandbox-tfstate-444444444444-ap-northeast-1-an"
    error_message = "sandbox の state-backend が、sandbox のアカウントの provider で呼ばれていません。"
  }
}
