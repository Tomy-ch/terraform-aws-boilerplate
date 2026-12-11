# アカウントと partition を wiring.tftest.hcl と違う値にする。ARN をそれらの data から組んでいなければ落ちる。
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "210987654321" }
  }
  mock_data "aws_region" {
    defaults = { region = "cn-north-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws-cn" }
  }
  mock_data "aws_organizations_organization" {
    defaults = { id = "o-abcdefghij", master_account_id = "222222222222" }
  }
  mock_data "aws_ssm_parameter" {
    defaults = { insecure_value = "{\"log-archive\":\"111111111111\",\"security\":\"123456789012\"}" }
  }
  mock_data "aws_kms_key" {
    defaults = { arn = "arn:aws-cn:kms:cn-north-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789" }
  }
}

# ops-notification は aws の partition の外では動かない（ops-notification/ADR-0001 決定1）ので、この root の配線だけを見る。
override_module {
  target  = module.ops_notification
  outputs = { topic_arn = "arn:aws-cn:sns:cn-north-1:210987654321:tabp-security-ops-notification" }
}

# security-tooling の中身は usecases/security-tooling/tests/ が見るので、この root の配線だけを見る。module ごと override すると
# imports.tf の取り込み先が無くなるので、wiring.tftest.hcl と同じく取り込み先と、取り込む値を組む trail の設定が参照する
# Log Group と role を override する。
override_resource {
  target          = module.security_tooling.module.cloudtrail_logs.aws_iam_role.this
  override_during = plan
  values          = { arn = "arn:aws-cn:iam::210987654321:role/tabp-security-sec-cloudtrail-logs" }
}

override_resource {
  target          = module.security_tooling.module.config_aggregator.aws_iam_role.this
  override_during = plan
  values          = { arn = "arn:aws-cn:iam::210987654321:role/tabp-security-sec-config-org" }
}

override_resource {
  target          = module.security_tooling.module.log_group.aws_cloudwatch_log_group.this
  override_during = plan
  values          = { arn = "arn:aws-cn:logs:cn-north-1:210987654321:log-group:tabp-security-sec-cloudtrail-logs" }
}

override_resource {
  target = module.security_tooling.module.organization_trail.aws_cloudtrail.this
}

override_resource {
  target = module.security_tooling.module.macie.aws_macie2_account.this
}

# security-tooling は使うリージョンの集合を持たない partition で plan を止める（usecases/security-tooling の README の unsupported）。
# この root の配線だけを見るため、aws-cn の使うリージョンを仮に置く。
override_module {
  target  = module.security_tooling.module.default_regions
  outputs = { used_by_partition = { "aws-cn" = toset(["cn-north-1"]) } }
}

# account-baseline の配線は account_baseline_wiring.tftest.hcl が見る。
override_data {
  target = data.aws_ssm_parameter.security_contact
  values = { value = "{}" }
}

override_module {
  target = module.account_baseline
}

run "boundary_arn_is_built_from_the_account_and_partition" {
  command = plan

  assert {
    condition     = output.ops_notification_permissions_boundary_arn == "arn:aws-cn:iam::210987654321:policy/tabp-security-ci-boundary-ops-notification"
    error_message = "permissions boundary の ARN が、apply するアカウントと partition から組まれていません。"
  }

  assert {
    condition     = output.security_tooling_permissions_boundary_arn == "arn:aws-cn:iam::210987654321:policy/tabp-security-ci-boundary-security-tooling"
    error_message = "security-tooling の permissions boundary の ARN が、apply するアカウントと partition から組まれていません。"
  }

  assert {
    condition = [data.aws_ssm_parameter.account_ids.name, data.aws_kms_key.archive.key_id] == [
      "arn:aws-cn:ssm:cn-north-1:222222222222:parameter/tabp/organization-baseline/account-ids",
      "arn:aws-cn:kms:cn-north-1:111111111111:alias/tabp-log-archive-audit",
    ]
    error_message = "アカウントの ID の一覧の parameter と audit-evidence の鍵の alias を、provider の partition と region と、組織と一覧から読んだアカウントで組んでいません。"
  }

  assert {
    condition     = local.organization_trail_arn == "arn:aws-cn:cloudtrail:cn-north-1:222222222222:trail/tabp-organization"
    error_message = "取り込む組織の trail の ARN を、provider の partition と region と、組織の管理アカウントで組んでいません。"
  }

  assert {
    condition     = local.macie_account_import_ids == { "cn-north-1" = "210987654321@cn-north-1" }
    error_message = "取り込む Macie の session の ID を、security-tooling が置くリージョンと、apply するアカウントで組んでいません。"
  }
}
