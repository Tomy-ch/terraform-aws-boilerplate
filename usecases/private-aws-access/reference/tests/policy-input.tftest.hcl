# Policy Test の入力を作る（make tf-policy）。ID を与える理由は conftest/plan/README.md の「入力」。
mock_provider "aws" {
  override_during = plan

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

# ingress の規則の referenced_security_group_id が、消費者の Security Group の ID を持つ。
override_resource {
  target          = aws_security_group.consumer["app"]
  override_during = plan
  values          = { id = "sg-0a00000000000000a" }
}

override_resource {
  target          = aws_security_group.consumer["batch"]
  override_during = plan
  values          = { id = "sg-0b00000000000000b" }
}

# endpoint の security_group_ids と ingress の規則の security_group_id が、機能の Security Group の ID を持つ。
override_resource {
  target          = module.private_aws_access.module.interface_endpoints.aws_security_group.this["image_pull"]
  override_during = plan
  values          = { id = "sg-0e00000000000001a" }
}

override_resource {
  target          = module.private_aws_access.module.interface_endpoints.aws_security_group.this["log_write"]
  override_during = plan
  values          = { id = "sg-0e00000000000002b" }
}

override_resource {
  target          = module.private_aws_access.module.interface_endpoints.aws_security_group.this["secret_read"]
  override_during = plan
  values          = { id = "sg-0e00000000000003c" }
}

run "policy_input" {
  command = plan
}
