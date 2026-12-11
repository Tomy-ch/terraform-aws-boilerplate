# 公開 output の名前と、それが返す値の配線を固定する（repository-wide/ADR-0202 決定4）。
mock_provider "aws" {
  mock_data "aws_ssm_parameter" {
    defaults = { value = "{\"security\":\"security@example.com\",\"log-archive\":\"log-archive@example.com\",\"dev\":\"dev@example.com\",\"stg\":\"stg@example.com\",\"prd\":\"prd@example.com\",\"sandbox\":\"sandbox@example.com\"}" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  # 管理アカウントの ID を、caller と入力の ARN の 111111111111 と変え、組織から引く配線を見分ける。
  mock_resource "aws_organizations_organization" {
    defaults = {
      id                = "o-exampleorg1"
      arn               = "arn:aws:organizations::444444444444:organization/o-exampleorg1"
      master_account_id = "444444444444"
      roots             = [{ id = "r-exam", arn = "arn:aws:organizations::111111111111:root/o-exampleorg1/r-exam", name = "Root", policy_types = [] }]
    }
  }
  # OU の ID は子の OU の parent_id の検査を通る形にする。
  mock_resource "aws_organizations_organizational_unit" {
    defaults = { id = "ou-exam-abcdefgh" }
  }
  # 委任管理者の指定は、Provider がアカウントの ID を12桁の数字として検査する。
  mock_resource "aws_organizations_account" {
    defaults = { id = "111111111111" }
  }
  # RAM の関連付けは、Provider が resource と共有と principal を ARN として検査する。
  mock_resource "aws_ssm_parameter" {
    defaults = { arn = "arn:aws:ssm:ap-northeast-1:111111111111:parameter/tabp/organization-baseline/account-ids" }
  }
  mock_resource "aws_ram_resource_share" {
    defaults = { arn = "arn:aws:ram:ap-northeast-1:111111111111:resource-share/00000000-0000-0000-0000-000000000000" }
  }
  # 付与と割当は、Provider が permission set の ARN の形を検査する。
  mock_resource "aws_ssoadmin_permission_set" {
    defaults = { arn = "arn:aws:sso:::permissionSet/ssoins-0000000000000000/ps-0000000000000000" }
  }
}

variables {
  project                         = "tabp"
  bootstrap_read_principal_arn    = "arn:aws:iam::111111111111:role/tabp-admin-ci-plan"
  state_bucket_arn                = "arn:aws:s3:::tabp-admin-tfstate-111111111111-ap-northeast-1-an"
  plan_output_bucket_arn          = "arn:aws:s3:::tabp-admin-tfplan-111111111111-ap-northeast-1-an"
  apply_output_bucket_arn         = "arn:aws:s3:::tabp-admin-tfapply-111111111111-ap-northeast-1-an"
  state_key_arn                   = "arn:aws:kms:ap-northeast-1:111111111111:key/00000000-0000-0000-0000-000000000000"
  output_key_arn                  = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-0000-0000-0000-000000000000"
  identity_center_manage_role_arn = "arn:aws:iam::444444444444:role/tabp-admin-ci-apply-identity"
  ec2_report_manage_role_arn      = "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"
  ec2_report_plan_role_arn        = "arn:aws:iam::111111111111:role/tabp-admin-ci-plan"
}

override_data {
  target = module.access[0].data.aws_ssoadmin_instances.this
  values = { arns = ["arn:aws:sso:::instance/ssoins-0000000000000000"], identity_store_ids = ["d-0000000000"] }
}

override_data {
  target = module.access[0].data.aws_ssm_parameter.principals
  values = { value = "{\"users\":{\"owner\":\"00000000-0000-0000-0000-000000000001\"},\"groups\":{\"operators\":\"00000000-0000-0000-0000-000000000002\"}}" }
}

# 管理アカウントとメンバーアカウントの割当の対象を見分けるため、メンバーの ID を変える。
override_resource {
  target = module.organization.aws_organizations_account.this["security"]
  values = { id = "222222222222" }
}

override_resource {
  target = module.organization.aws_organizations_account.this["log-archive"]
  values = { id = "333333333333" }
}

override_resource {
  target = module.break_glass.aws_iam_user.this["break-glass-1"]
  values = { arn = "arn:aws:iam::111111111111:user/break-glass/break-glass-1" }
}

override_resource {
  target = module.break_glass.aws_iam_user.this["break-glass-2"]
  values = { arn = "arn:aws:iam::111111111111:user/break-glass/break-glass-2" }
}

run "outputs" {
  command = apply

  assert {
    condition     = output.break_glass_arns == module.break_glass.arns
    error_message = "break_glass_arns が、管理アカウントの break-glass の IAM の ARN を返していません。"
  }

  assert {
    condition     = [for a in output.break_glass_arns : split("/", split(":", a)[5])[0]] == ["user", "user", "group", "role"]
    error_message = "break_glass_arns は user 2つ・group・role の順の4つです。"
  }

  assert {
    condition     = output.account_ids == module.organization.account_ids && keys(output.account_ids) == ["dev", "log-archive", "prd", "sandbox", "security", "stg"]
    error_message = "account_ids が、メンバーアカウントの env から ID への map を返していません。"
  }

  assert {
    condition     = output.account_ids_parameter_arn == module.account_ids.parameter_arn
    error_message = "account_ids_parameter_arn が、アカウントの ID の一覧を持つ parameter の ARN を返していません。"
  }

  assert {
    condition     = module.organization.delegated_admin.regions == module.default_regions.used_by_partition["aws"] && module.organization.delegated_admin.account_id == output.account_ids["security"]
    error_message = "セキュリティのサービスの委任管理者が、security のアカウントに、repository-wide/ADR-0209 の使うリージョンの各リージョンで指定されていません。"
  }

  assert {
    condition     = module.organization.delegated_admin.service_regions == { for k in ["guardduty", "inspector2", "securityhub", "macie"] : k => module.default_regions.used_by_partition["aws"] }
    error_message = "GuardDuty・Inspector・Security Hub・Macie の指定のリージョンが、それぞれ repository-wide/ADR-0209 の使うリージョンと違います。"
  }

  assert {
    condition     = output.bootstrapping_account_ids == {}
    error_message = "bootstrapping の既定（空）で、bootstrapping_account_ids が空になっていません。"
  }

  assert {
    condition     = output.bootstrap_read_role == { name = "${var.project}-bootstrap-read", path = "/bootstrap/" }
    error_message = "bootstrap_read_role が、メンバーへ配る読み取りの role の名前と path を返していません。"
  }

  assert {
    condition     = output.member_break_glass_role == { name = "${var.project}-break-glass", path = "/break-glass/" }
    error_message = "member_break_glass_role が、メンバーへ配る break-glass の role の名前と path を返していません。"
  }

  # v1.0.0 で削除: #141
  assert {
    condition     = output.break_glass_role_arn == "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass" && output.break_glass_role_arn == output.break_glass_arns[3]
    error_message = "break_glass_role_arn が、break-glass の role の path と名前から組んだ ARN を返していません。"
  }

  assert {
    condition     = output.identity_center_instance_arn == null
    error_message = "identity_center が null のとき、identity_center_instance_arn は null です。"
  }

  assert {
    condition = output.ec2_report == {
      bucket_name    = "tabp-ec2-report-111111111111-ap-northeast-1-an"
      bucket_arn     = "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an"
      role_arn       = "arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report"
      key_alias_name = "alias/tabp-ec2-report"
    }
    error_message = "ec2_report が、report の Bucket の名前と ARN・role の ARN・鍵の alias を返していません。"
  }

  assert {
    condition     = module.ec2_report.bucket_name == output.ec2_report.bucket_name && module.ec2_report.role_arn == output.ec2_report.role_arn
    error_message = "ec2_report が、internal/ec2-report の出力を返していません。"
  }
}

# identity_center の有無によらず、report の構成物を作る（organization-baseline/ADR-0102）。
run "ec2_report_without_identity_center" {
  command = plan

  assert {
    condition     = var.identity_center == null && output.ec2_report.role_arn == "arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report"
    error_message = "identity_center が null のときも、report の role を作っていません。"
  }
}


# Key Policy の管理は apply-identity（鍵の削除を除く）と break-glass の role に、読み取りは plan の role に名指す（organization-baseline/ADR-0102 決定3・5）。
run "ec2_report_key_principals" {
  command = plan

  assert {
    condition = [for s in jsondecode(module.ec2_report.key_policy).Statement : s.Principal.AWS] == [
      ["arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"],
      ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"],
      ["arn:aws:iam::111111111111:role/tabp-admin-ci-plan"],
      ["arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report"],
    ]
    error_message = "report の鍵の Key Policy が、管理に ec2_report_manage_role_arn と break-glass の role を順に、読み取りに ec2_report_plan_role_arn を、暗号操作に report の role を名指していません。"
  }

  assert {
    condition     = !contains(jsondecode(module.ec2_report.key_policy).Statement[0].Action, "kms:ScheduleKeyDeletion") && contains(jsondecode(module.ec2_report.key_policy).Statement[1].Action, "kms:ScheduleKeyDeletion")
    error_message = "report の鍵の削除が、ec2_report_manage_role_arn に許されているか、break-glass の role に許されていません。"
  }
}

# 段4 の実行者は、state-backend と同じ入力で受け、report の鍵の管理者として名指す（organization-baseline/ADR-0102 決定3）。
run "ec2_report_key_bootstrap_executor" {
  command = plan

  variables {
    bootstrap_executor_user_name = "tabp-bootstrap"
  }

  assert {
    condition     = [for s in jsondecode(module.ec2_report.key_policy).Statement : s.Principal.AWS] == [["arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"], ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"], ["arn:aws:iam::111111111111:role/tabp-admin-ci-plan"], ["arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report"], ["arn:aws:iam::111111111111:user/tabp-bootstrap"]]
    error_message = "bootstrap_executor_user_name の user が、report の鍵の5つ目の文に名指されていません。"
  }
}

run "identity_center_outputs" {
  command = apply

  variables {
    identity_center = {
      management_assignments = [{ permission_set = "organization_admin", user = "owner" }]
      member_assignments     = [{ account = "security", permission_set = "read_only", group = "operators" }]
    }
  }

  assert {
    condition     = output.identity_center_instance_arn == "arn:aws:sso:::instance/ssoins-0000000000000000"
    error_message = "identity_center_instance_arn が、Identity Center のインスタンスの ARN を返していません。"
  }

  assert {
    condition = module.access[0].assignment_target_ids == {
      management = { "organization_admin/owner" = "444444444444" }
      member     = { "security/read_only/operators" = output.account_ids["security"] }
    }
    error_message = "割当の対象が、組織の管理アカウントと、env から引いたメンバーアカウントになっていません。"
  }

  assert {
    condition     = module.organization.management_account_id == "444444444444" && output.account_ids["security"] == "222222222222"
    error_message = "組織の管理アカウントとメンバーアカウントの ID が、mock の値と違います。"
  }

  assert {
    condition = (
      module.access[0].organization_admin_deny_resources.DenyBootstrapBucketChange == flatten([for b in [var.state_bucket_arn, var.plan_output_bucket_arn, var.apply_output_bucket_arn] : [b, "${b}/*"]])
      && module.access[0].organization_admin_deny_resources.DenyStateKeyChange == var.state_key_arn
      && module.access[0].organization_admin_deny_resources.DenyOutputKeyChange == var.output_key_arn
      && var.output_key_arn != var.state_key_arn
      && module.access[0].organization_admin_deny_resources.DenyCiIdentityChange == [
        "arn:aws:iam::444444444444:role/tabp-admin-ci-*",
        "arn:aws:iam::444444444444:policy/tabp-admin-ci-*",
        "arn:aws:iam::444444444444:oidc-provider/token.actions.githubusercontent.com",
      ]
    )
    error_message = "organization_admin の Deny が、渡した3つの Bucket・state の鍵・出力の鍵と、組織の管理アカウントの CI の role を名指していません。"
  }
}

# partition を data.aws_partition から渡す配線を見分ける。対象の partition は aws だけなので、リージョンの集合を差し替えて
# 別の partition の値を通す。
run "identity_center_partition" {
  command = plan

  variables {
    identity_center = {
      management_assignments = [{ permission_set = "organization_admin", user = "owner" }]
    }
    identity_center_manage_role_arn = "arn:aws-us-gov:iam::444444444444:role/tabp-admin-ci-apply-identity"
  }

  override_module {
    target  = module.default_regions
    outputs = { by_partition = { "aws-us-gov" = toset(["us-gov-west-1"]) }, used_by_partition = { "aws-us-gov" = toset(["us-gov-west-1"]) } }
  }

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-us-gov" }
  }

  assert {
    condition = module.access[0].organization_admin_deny_resources.DenyCiIdentityChange == [
      "arn:aws-us-gov:iam::444444444444:role/tabp-admin-ci-*",
      "arn:aws-us-gov:iam::444444444444:policy/tabp-admin-ci-*",
      "arn:aws-us-gov:iam::444444444444:oidc-provider/token.actions.githubusercontent.com",
    ]
    error_message = "organization_admin の Deny が、data.aws_partition の partition で CI の role・policy・OIDC provider の ARN を組んでいません。"
  }
}

# Inspector の policy が scan を有効にするリージョンは、usecase の root が default-regions から渡す集合で決まる
# （repository-wide/ADR-0209、security-tooling/ADR-0401 決定2）。集合を差し替え、root が集合を literal で渡す形を見分ける。
run "inspector_regions_follow_used_regions" {
  command = plan
  # 前の run の state（Identity Center の割当）を引き継がない。
  state_key = "inspector"

  # 使うリージョンが Lambda code scanning の提供の無い us-west-1 を含む形で、scan と code の集合を読み分ける。
  override_module {
    target  = module.default_regions
    outputs = { by_partition = { aws = toset(["ap-northeast-1", "us-east-1", "us-west-1"]) }, used_by_partition = { aws = toset(["us-east-1", "us-west-1"]) } }
  }

  assert {
    condition     = alltrue([for k, r in module.organization.inspector_regions.scan : r == toset(["us-east-1", "us-west-1"])]) && length(module.organization.inspector_regions.scan) == 3
    error_message = "Inspector の policy の EC2・ECR・Lambda standard のリージョンが、default-regions の使うリージョンと違います。"
  }

  assert {
    condition     = module.organization.inspector_regions.code == toset(["us-east-1"])
    error_message = "Inspector の policy の Lambda code のリージョンが、使うリージョンから提供の無いリージョンを引いた集合と違います。"
  }
}

# provider のリージョンが us-east-1 なら、使うリージョンは us-east-1 の1つで、リージョンごとの指定もそこに1つずつ
# （repository-wide/ADR-0209 決定8）。
run "delegated_admin_in_us_east_1" {
  command   = plan
  state_key = "delegated_admin_in_us_east_1"

  override_data {
    target = data.aws_region.current
    values = { region = "us-east-1" }
  }

  assert {
    condition     = module.organization.delegated_admin.service_regions == { for k in ["guardduty", "inspector2", "securityhub", "macie"] : k => toset(["us-east-1"]) }
    error_message = "provider のリージョンが us-east-1 のとき、GuardDuty・Inspector・Security Hub・Macie の指定が us-east-1 の1つずつになっていません。"
  }
}

# GuardDuty の policy がブロックを持つリージョンは、usecase の root が default-regions から渡す使うリージョンで決まる
# （repository-wide/ADR-0209、security-tooling/ADR-0402 決定3）。集合を差し替え、root が集合を literal で渡す形を見分ける。
run "guardduty_regions_follow_used_regions" {
  command   = plan
  state_key = "inspector"

  override_module {
    target  = module.default_regions
    outputs = { by_partition = { aws = toset(["ap-northeast-1", "us-east-1", "us-west-1"]) }, used_by_partition = { aws = toset(["us-east-1", "us-west-1"]) } }
  }

  assert {
    condition     = module.organization.guardduty_policy.regions == toset(["us-east-1", "us-west-1"])
    error_message = "GuardDuty の policy のリージョンのブロックが、default-regions の使うリージョンと違います。"
  }
}

# PLAN-ORG-14 が引く写し（conftest/plan/decl.json）が、policies.tf の保護プランと agent の管理の一覧とずれないこと。
run "guardduty_declaration_copy" {
  command   = plan
  state_key = "inspector"

  assert {
    condition     = jsondecode(file("${path.module}/../../conftest/plan/decl.json")).policy_plan.organization_baseline.guardduty == { features = module.organization.guardduty_policy.features, runtime_agents = module.organization.guardduty_policy.runtime_agents }
    error_message = "conftest/plan/decl.json の organization_baseline.guardduty が、policies.tf の guardduty_features・guardduty_runtime_agents と違います。"
  }
}

# 管理アカウントへの GuardDuty の policy の付けの順序（organization-baseline/ADR-0101 決定14）を、resource_order の宣言が持つこと。
# 宣言から消すと、HCL の depends_on を外しても検査が赤にならない。
run "management_attachment_order_declared" {
  command   = plan
  state_key = "inspector"

  assert {
    condition = toset([
      for r in jsondecode(file("${path.module}/../../conftest/hcl/resource_order/decl.json")).resource_order_decl.rules : r.after
      if r.module == "usecases/organization-baseline/internal/organization" && r.resource == "aws_organizations_policy_attachment.management"
    ]) == toset(["aws_iam_service_linked_role.guardduty", "aws_guardduty_organization_admin_account.this"])
    error_message = "conftest/hcl/resource_order/decl.json が、管理アカウントへの付けの、service-linked role と GuardDuty の委任管理者の指定の後の2つの順序を持ちません。"
  }
}

# Lambda code scanning を提供するリージョンの期待値（security-tooling/ADR-0401 決定2）。変えるときは、Inspector User Guide の
# Regions and endpoints で提供を確かめてから、期待値か policies.tf の inspector_code_unavailable_regions を直す。
run "inspector_code_regions" {
  command   = plan
  state_key = "inspector"

  assert {
    condition     = module.organization.inspector_regions.code == toset(["ap-northeast-1", "us-east-1"])
    error_message = "Inspector の policy の Lambda code のリージョンが、使うリージョン（provider のリージョンと us-east-1）と違います。"
  }

  # 使うリージョンは provider のリージョンで変わるので、提供の無いリージョンの一覧そのものは既定で有効な集合と照らす。
  assert {
    condition = setsubtract(module.default_regions.by_partition["aws"], module.organization.inspector_regions.code_unavailable) == toset([
      "ap-northeast-1", "ap-southeast-1", "ap-southeast-2", "eu-central-1", "eu-north-1",
      "eu-west-1", "eu-west-2", "us-east-1", "us-east-2", "us-west-2",
    ])
    error_message = "既定で有効なリージョンのうち Lambda code scanning を提供するリージョンが、security-tooling/ADR-0401 決定2 の10リージョンと違います。"
  }

  # PLAN-ORG-13 が引く写し（conftest/plan/decl.json）が、Terraform の一覧とずれないこと。使うリージョンが提供の在るリージョン
  # だけのときは、plan の期待が写しのずれで変わらない。
  assert {
    condition     = toset(jsondecode(file("${path.module}/../../conftest/plan/decl.json")).policy_plan.organization_baseline.inspector.lambda_code_unavailable_regions) == module.organization.inspector_regions.code_unavailable
    error_message = "conftest/plan/decl.json の organization_baseline.inspector.lambda_code_unavailable_regions が、policies.tf の inspector_code_unavailable_regions と違います。"
  }

  assert {
    condition     = length(setsubtract(module.organization.inspector_regions.code_unavailable, module.default_regions.by_partition["aws"])) == 0
    error_message = "Lambda code scanning を引くリージョンに、default-regions の集合の外のリージョンが在ります。"
  }
}
