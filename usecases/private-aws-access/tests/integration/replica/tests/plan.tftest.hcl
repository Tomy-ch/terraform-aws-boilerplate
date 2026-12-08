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

run "route_table_has_no_route_out_of_the_vpc" {
  command = plan

  assert {
    condition     = length(aws_route_table.this.route) == 0 && length(aws_route_table.this.propagating_vgws) == 0
    error_message = "fixture の Route Table が経路を持っています。外部への経路を足すなら、main.tf の先頭の抑止の理由を見直してください。"
  }

  assert {
    condition     = length(aws_route_table.spare.route) == 0 && length(aws_route_table.spare.propagating_vgws) == 0
    error_message = "fixture の予備の Route Table が経路を持っています。外部への経路を足すなら、main.tf の先頭の抑止の理由を見直してください。"
  }
}

# ID は plan では決まらないので、ID の形の値を与えて配線を見る。
run "exposes_the_spare_subnet_and_route_table" {
  command = plan

  override_resource {
    target          = aws_subnet.spare
    override_during = plan
    values          = { id = "subnet-0a00000000000000d" }
  }

  override_resource {
    target          = aws_route_table.spare
    override_during = plan
    values          = { id = "rtb-0a00000000000000d" }
  }

  assert {
    condition     = output.subnet_spare_id == "subnet-0a00000000000000d"
    error_message = "subnet_spare_id が、予備の subnet の ID を返していません。"
  }

  assert {
    condition     = output.route_table_spare_id == "rtb-0a00000000000000d"
    error_message = "route_table_spare_id が、予備の Route Table の ID を返していません。"
  }

  assert {
    condition     = length(distinct([aws_subnet.a.availability_zone, aws_subnet.c.availability_zone, aws_subnet.spare.availability_zone])) == 3
    error_message = "予備の subnet が、ユースケースに渡す subnet と別の、3つ目の AZ に在りません。endpoint は、1つの AZ に subnet を1つしか持てません。"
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
