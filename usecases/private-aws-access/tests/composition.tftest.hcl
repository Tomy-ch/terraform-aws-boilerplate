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
    condition     = module.interface_endpoints.security_group_ids != null && alltrue([for a in module.interface_endpoints.alarm_names : startswith(a, "acme-sandbox-vpce-")])
    error_message = "alarm の名前が <project>-<env>-vpce- で始まっていません。"
  }
}

run "passes_the_subnets_to_the_interface_endpoints_and_the_route_tables_to_the_gateway_endpoint" {
  command = plan

  assert {
    condition     = module.interface_endpoints.subnet_ids == toset(var.subnet_ids)
    error_message = "interface 型の endpoint の subnet が、入力の subnet_ids ではありません。"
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
