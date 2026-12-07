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
    defaults = { insecure_value = "{\"log-archive\":\"111111111111\",\"security\":\"333333333333\",\"dev\":\"111111111111\",\"stg\":\"222222222222\",\"prd\":\"111111111111\"}" }
  }
}

# ops-notification は aws の partition の外では動かない（ops-notification/ADR-0001 決定1）ので、この root の配線だけを見る。
# audit-evidence は ops-notification の Topic を受けるので、同じく置き換える。
override_module {
  target = module.ops_notification
}

override_module {
  target = module.audit_evidence
}

# finops は ops_notification の Topic の ARN を受ける。上の override は出力を持たないので、finops も配線の外に置く。
override_module {
  target = module.finops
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
    condition     = output.ops_notification_permissions_boundary_arn == "arn:aws-cn:iam::210987654321:policy/tabp-log-archive-ci-boundary-ops-notification"
    error_message = "permissions boundary の ARN が、apply するアカウントと partition から組まれていません。"
  }
}

run "trail_writer_follows_the_region_and_organization" {
  command = plan

  assert {
    condition = local.audit_evidence_writers.cloudtrail_organization_trail == {
      trail_name         = "tabp-organization"
      owner_account_id   = "222222222222"
      creator_account_id = "333333333333"
      organization_id    = "o-abcdefghij"
      region             = "cn-north-1"
    }
    error_message = "組織の trail の書き手の region・管理アカウント・組織が、provider の region と組織の読み取りから組まれていません。"
  }
}
