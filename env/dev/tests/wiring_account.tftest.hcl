# アカウントと partition を wiring.tftest.hcl と違う値にする。ARN をそれらの data から組んでいなければ落ちる。
# 管理アカウントと log-archive は同じ ID にしてあり、この2つの取り違えは見分けない（account_baseline_wiring.tftest.hcl が見る）。
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
  }
  mock_data "aws_region" {
    defaults = { region = "cn-north-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws-cn" }
  }
  mock_data "aws_organizations_organization" {
    defaults = { id = "o-abcdefghij", master_account_id = "111111111111" }
  }
  mock_data "aws_ssm_parameter" {
    defaults = { insecure_value = "{\"log-archive\":\"111111111111\",\"dev\":\"222222222222\"}" }
  }
  mock_data "aws_kms_key" {
    defaults = { arn = "arn:aws-cn:kms:cn-north-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789" }
  }
}

# ops-notification は aws の partition の外では動かない（ops-notification/ADR-0001 決定1）ので、この root の配線だけを見る。
override_module {
  target  = module.ops_notification
  outputs = { topic_arn = "arn:aws-cn:sns:cn-north-1:222222222222:tabp-dev-ops-notification" }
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
    condition     = output.ops_notification_permissions_boundary_arn == "arn:aws-cn:iam::222222222222:policy/tabp-dev-ci-boundary-ops-notification"
    error_message = "permissions boundary の ARN が、apply するアカウントと partition から組まれていません。"
  }

  assert {
    condition = [data.aws_ssm_parameter.account_ids.name, data.aws_kms_key.archive.key_id] == [
      "arn:aws-cn:ssm:cn-north-1:111111111111:parameter/tabp/organization-baseline/account-ids",
      "arn:aws-cn:kms:cn-north-1:111111111111:alias/tabp-log-archive-audit",
    ]
    error_message = "アカウントの ID の一覧の parameter と audit-evidence の鍵の alias を、provider の partition と region と、組織と一覧から読んだアカウントで組んでいません。"
  }

  assert {
    condition = output.config_delivery == {
      bucket_name = "tabp-log-archive-audit-cfg-111111111111-cn-north-1-an"
      kms_key_arn = "arn:aws-cn:kms:cn-north-1:111111111111:key/abcdef01-2345-6789-abcd-ef0123456789"
    }
    error_message = "Config の配信先を、一覧から読んだ log-archive のアカウントと provider の region と、alias から引いた鍵で組んでいません。"
  }
}
