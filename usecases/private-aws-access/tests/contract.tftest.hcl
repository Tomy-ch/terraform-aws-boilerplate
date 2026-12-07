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

run "outputs_one_security_group_per_used_capability_and_the_s3_prefix_list" {
  command = apply

  assert {
    condition     = keys(output.endpoint_security_group_ids) == ["image_pull", "log_write", "secret_read"] && output.endpoint_security_group_ids == module.interface_endpoints.security_group_ids
    error_message = "endpoint_security_group_ids が、使われている機能ごとの Security Group の ID ではありません。"
  }
  assert {
    condition     = output.s3_prefix_list_id == module.gateway_endpoint[0].prefix_list_id && output.s3_prefix_list_id != null
    error_message = "s3_prefix_list_id が、S3 の gateway 型の endpoint の prefix list ではありません。"
  }
}

run "outputs_null_prefix_list_without_image_pull" {
  command = apply

  variables {
    ingress_from = {
      worker = {
        security_group_id = "sg-0123456789abcdef2"
        uses              = ["log_write"]
      }
    }
  }

  assert {
    condition     = output.s3_prefix_list_id == null
    error_message = "image_pull を使う消費者が居ないのに、s3_prefix_list_id が null ではありません。"
  }
  assert {
    condition     = keys(output.endpoint_security_group_ids) == ["log_write"]
    error_message = "endpoint_security_group_ids が、使われていない機能のキーを持っています。"
  }
}

run "outputs_empty_map_without_consumers" {
  command = apply

  variables {
    ingress_from = {}
  }

  assert {
    condition     = output.endpoint_security_group_ids == {} && output.s3_prefix_list_id == null
    error_message = "消費者が居ないのに、出力が空ではありません。"
  }
}
