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
  project          = "tabp"
  env              = "dev"
  vpc_id           = "vpc-0123456789abcdef0"
  subnet_ids       = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1", "subnet-0123456789abcdef2"]
  route_table_ids  = ["rtb-0123456789abcdef0", "rtb-0123456789abcdef1", "rtb-0123456789abcdef2"]
  notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
  ingress_from = {
    app = {
      security_group_id = "sg-0123456789abcdef0"
      uses              = ["image_pull", "log_write", "secret_read"]
    }
  }
}

run "names_the_resources_from_project_and_env" {
  command = plan

  variables {
    project = "acme"
    env     = "sandbox"
  }

  assert {
    condition     = length(module.interface_endpoints.alarm_names) == 4 && alltrue([for a in module.interface_endpoints.alarm_names : startswith(a, "acme-sandbox-vpce-")])
    error_message = "alarm が4つ無いか、名前が <project>-<env>-vpce- で始まっていません。"
  }
}

run "passes_the_subnets_to_the_interface_endpoints_and_the_route_tables_to_the_gateway_endpoint" {
  command = plan

  assert {
    condition     = length(module.interface_endpoints.subnet_ids) == 4 && alltrue([for ids in values(module.interface_endpoints.subnet_ids) : ids == toset(var.subnet_ids)])
    error_message = "interface 型の endpoint のどれかの subnet が、入力の subnet_ids の全部ではありません。"
  }
  assert {
    condition     = module.gateway_endpoint[0].route_table_ids == toset(var.route_table_ids)
    error_message = "gateway 型の endpoint の Route Table が、入力の route_table_ids ではありません。"
  }
}

run "creates_the_gateway_endpoint_only_for_consumers_that_pull_images" {
  command = plan

  variables {
    ingress_from = {
      worker = {
        security_group_id = "sg-0123456789abcdef2"
        uses              = ["log_write", "secret_read"]
      }
    }
  }

  assert {
    condition     = length(module.gateway_endpoint) == 0
    error_message = "image_pull を使う消費者が居ないのに、S3 の gateway 型の endpoint を作っています。"
  }
}

run "creates_nothing_without_consumers" {
  command = plan

  variables {
    ingress_from = {}
  }

  assert {
    condition     = length(module.gateway_endpoint) == 0 && length(module.interface_endpoints.security_group_ids) == 0
    error_message = "消費者が居ないのに、endpoint を作っています。"
  }
}

# 導出が持つ語彙を、tests/validation.tftest.hcl が受けることを見る3つに固定する。導出にだけ機能を足すと落ちる。validation にだけ足した機能は、渡した plan が導出で失敗する。
run "serves_exactly_the_capabilities_the_input_accepts" {
  command = plan

  assert {
    condition     = module.interface_endpoints.capabilities == toset(["image_pull", "log_write", "secret_read"])
    error_message = "導出の語彙が、入力の validation が受ける機能の集合と違います。"
  }
}
