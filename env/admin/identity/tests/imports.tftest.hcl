# import block の取り込み先と id は見ない（usecases/state-backend/README.md「検証方法」の段2 の突合）。
# mock の provider からは import できないので、取り込み先をすべて override する。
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
  alias = "prd"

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
  alias = "sandbox"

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

run "admin_state_bucket_name" {
  command = plan

  assert {
    condition     = local.state_bucket_name == "tabp-admin-tfstate-123456789012-ap-northeast-1-an"
    error_message = "管理アカウントの state Bucket の名前が tabp-admin-tfstate-<account_id>-<region>-an になっていません。"
  }

  # CI の plan が init の後に読む output（.makefiles/terraform/operation/ci.mk）。
  assert {
    condition     = output.plan_output_bucket_name == "tabp-admin-tfplan-123456789012-ap-northeast-1-an"
    error_message = "output plan_output_bucket_name が管理アカウントの plan の出力の Bucket の名前を返していません。"
  }
}

run "admin_state_key_alias_name" {
  command = plan

  assert {
    condition     = module.state_backend.state_key_alias_name == "alias/tabp-admin-tfstate"
    error_message = "管理アカウントの state の鍵の alias が alias/tabp-admin-tfstate になっていません。"
  }
}

run "admin_break_glass_arns" {
  command = plan

  assert {
    condition = module.organization_baseline.break_glass_arns == [
      "arn:aws:iam::123456789012:user/break-glass/break-glass-1",
      "arn:aws:iam::123456789012:user/break-glass/break-glass-2",
      "arn:aws:iam::123456789012:group/break-glass/break-glass",
      "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass",
    ]
    error_message = "管理アカウントの break-glass の ARN が、path と名前から組んだ値になっていません。"
  }
}

run "admin_identity_center" {
  command = plan

  assert {
    condition     = module.organization_baseline.identity_center_instance_arn == "arn:aws:sso:::instance/ssoins-0000000000000000"
    error_message = "管理アカウントの identity root が、Identity Center の permission set と割当を組んでいません。"
  }

  assert {
    condition     = length(local.identity_center.management_assignments) == 5 && length(local.identity_center.member_assignments) == 24
    error_message = "管理アカウントの割当は permission set 5つ、メンバー6つへの割当は organization_admin の外の4つずつです。"
  }

  assert {
    condition = (
      toset([for a in local.identity_center.member_assignments : a.account]) == toset(["security", "log-archive", "dev", "stg", "prd", "sandbox"]) &&
      toset([for a in local.identity_center.member_assignments : a.permission_set]) == toset(["read_only", "terraform_plan", "billing", "support"]) &&
      toset([for a in local.identity_center.member_assignments : a.group]) == toset(["operators"])
    )
    error_message = "メンバーへの割当が、6つのメンバーアカウントへ organization_admin の外の4つを operators の group で割り当てていません。"
  }

  assert {
    condition     = keys(module.organization_baseline.bootstrapping_account_ids) == ["dev", "prd", "sandbox", "stg"]
    error_message = "管理アカウントの identity root が立ち上げに入れるのは dev・stg・prd・sandbox です（security・log-archive は閉じたまま）。"
  }

  # organization-baseline のインスタンスと、割当を置くメンバーアカウントだけが、deployment-identity の Identity Center の権限へ届くこと。
  assert {
    condition = one([for s in jsondecode(module.deployment_identity.identity_center_read_policy).Statement : s.Resource if s.Sid == "ReadIdentityCenterAssignments"]) == [
      "arn:aws:sso:::instance/ssoins-0000000000000000",
      "arn:aws:sso:::permissionSet/ssoins-0000000000000000/*",
      "arn:aws:sso:::account/123456789012",
      "arn:aws:sso:::account/111111111111",
      "arn:aws:sso:::account/222222222222",
      "arn:aws:sso:::account/333333333333",
      "arn:aws:sso:::account/444444444444",
    ]
    error_message = "organization-baseline の Identity Center のインスタンスとメンバーアカウントが、deployment-identity の Identity Center の権限の Resource へ渡っていません。"
  }

  # メンバーアカウントの ID は作るまで決まらないので、plan で決まる値にする。
  override_resource {
    target          = module.organization_baseline.module.organization.aws_organizations_account.this["security"]
    override_during = plan
    values          = { id = "333333333333" }
  }
  override_resource {
    target          = module.organization_baseline.module.organization.aws_organizations_account.this["log-archive"]
    override_during = plan
    values          = { id = "444444444444" }
  }
  override_resource {
    target          = module.organization_baseline.module.organization.aws_organizations_account.this["dev"]
    override_during = plan
    values          = { id = "111111111111" }
  }
  override_resource {
    target          = module.organization_baseline.module.organization.aws_organizations_account.this["stg"]
    override_during = plan
    values          = { id = "111111111111" }
  }
  override_resource {
    target          = module.organization_baseline.module.organization.aws_organizations_account.this["prd"]
    override_during = plan
    values          = { id = "222222222222" }
  }
  override_resource {
    target          = module.organization_baseline.module.organization.aws_organizations_account.this["sandbox"]
    override_during = plan
    values          = { id = "222222222222" }
  }
}

# identity_center を null にした採用者（docs/setup/bootstrap.md 段3）の形。organization-baseline の出力だけを差し替え、
# Identity Center のインスタンスが無くメンバーアカウントが在るとき、deployment-identity の precondition を通ることを見る。
run "without_identity_center" {
  command = plan

  override_module {
    target = module.organization_baseline
    outputs = {
      break_glass_arns             = ["arn:aws:iam::123456789012:user/break-glass/break-glass-1", "arn:aws:iam::123456789012:user/break-glass/break-glass-2", "arn:aws:iam::123456789012:group/break-glass/break-glass", "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"]
      account_ids                  = { security = "111111111111", "log-archive" = "222222222222", dev = "111111111111", stg = "111111111111", prd = "222222222222", sandbox = "222222222222" }
      account_ids_parameter_arn    = "arn:aws:ssm:ap-northeast-1:123456789012:parameter/tabp/organization-baseline/account-ids"
      bootstrapping_account_ids    = { dev = "111111111111", stg = "111111111111", prd = "222222222222", sandbox = "222222222222" }
      bootstrap_read_role          = { name = "tabp-bootstrap-read", path = "/bootstrap/" }
      member_break_glass_role      = { name = "tabp-break-glass", path = "/break-glass/" }
      identity_center_instance_arn = null
    }
  }

  assert {
    condition     = module.deployment_identity.identity_center_read_policy == null
    error_message = "Identity Center のインスタンスが無いのに、deployment-identity が Identity Center の読み取りの policy を作っています。"
  }
}

# bootstrap-check plan -mock が、この run の plan を check-plan.expected と突き合わせる（make check-plan-expected）。
# 判定はそのツールが持つので、ここでは assert を置かない。
run "check_plan" {
  command = plan
}
