mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_vpc_endpoint_service" {
    defaults = { vpc_endpoint_policy_supported = true }
  }
}

# 消費者の Security Group の ID は apply まで決まらない。決まらない ID のまま plan が通り、機能の集合が plan で決まることを見る。
run "plans_with_security_group_ids_that_are_not_known_yet" {
  command = plan

  assert {
    condition     = keys(module.private_aws_access.endpoint_security_group_ids) == ["image_pull", "log_write", "secret_read"]
    error_message = "消費者の Security Group の ID が決まる前に、機能ごとの Security Group の集合を決められません。"
  }
}

run "reference_serves_every_capability" {
  command = apply

  assert {
    condition     = keys(module.private_aws_access.endpoint_security_group_ids) == ["image_pull", "log_write", "secret_read"]
    error_message = "reference の構成が、語彙のすべての機能の Security Group を持っていません。"
  }
  assert {
    condition     = module.private_aws_access.s3_prefix_list_id != null
    error_message = "reference の構成が、S3 の gateway 型の endpoint を持っていません。"
  }
}
