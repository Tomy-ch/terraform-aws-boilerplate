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

variables {
  project = "itpaab"
}

# 消費者の役の Security Group は、このユースケースと同じ apply で作る。ID は plan の時点で決まらない。
run "plans_with_consumer_security_groups_unknown_until_apply" {
  command = plan

  assert {
    condition     = sort(keys(module.private_aws_access.endpoint_security_group_ids)) == tolist(["image_pull", "log_write", "secret_read"])
    error_message = "機能の Security Group の key が、消費者の使う機能の和と違います。"
  }

  assert {
    condition = output.alarm_names == {
      ecr-api        = "itpaab-sandbox-vpce-ecr-api-packets-dropped"
      ecr-dkr        = "itpaab-sandbox-vpce-ecr-dkr-packets-dropped"
      logs           = "itpaab-sandbox-vpce-logs-packets-dropped"
      secretsmanager = "itpaab-sandbox-vpce-secretsmanager-packets-dropped"
    }
    error_message = "alarm の名前の output が、ユースケースの付ける名前と違います。"
  }

  assert {
    condition     = output.notify_topic_name == "itpaab-sandbox-vpce-notify"
    error_message = "通知先の Topic の名前が、複製の名前の形と違います。"
  }
}

# Network Firewall を置かない理由（main.tf の先頭の抑止）は、VPC が外部への経路を持たないことに依る。
run "route_table_has_no_route_out_of_the_vpc" {
  command = plan

  assert {
    condition     = length(aws_route_table.this.route) == 0 && length(aws_route_table.this.propagating_vgws) == 0
    error_message = "fixture の Route Table が経路を持っています。外部への経路を足すなら、main.tf の先頭の抑止の理由を見直してください。"
  }
}

run "rejects_project_outside_the_replica_prefix" {
  command = plan

  variables {
    project = "tabp"
  }

  expect_failures = [var.project]
}

run "rejects_project_with_a_one_character_run_identifier" {
  command = plan

  variables {
    project = "itpaa"
  }

  expect_failures = [var.project]
}

run "accepts_project_with_the_longest_run_identifier" {
  command = plan

  variables {
    project = "itpa0123456789ab"
  }

  assert {
    condition     = output.notify_topic_name == "itpa0123456789ab-sandbox-vpce-notify"
    error_message = "実行の識別子が12文字の project を受けません。"
  }
}

run "rejects_project_longer_than_the_run_identifier" {
  command = plan

  variables {
    project = "itpa0123456789abc"
  }

  expect_failures = [var.project]
}
