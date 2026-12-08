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
  name             = "tabp-dev"
  vpc_id           = "vpc-0123456789abcdef0"
  subnet_ids       = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"]
  notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification"
  ingress_from = {
    app = {
      security_group_id = "sg-0123456789abcdef0"
      uses              = ["image_pull", "log_write", "secret_read"]
    }
    batch = {
      security_group_id = "sg-0123456789abcdef1"
      uses              = ["image_pull", "log_write"]
    }
  }
}

run "creates_one_security_group_per_used_capability" {
  command = plan

  assert {
    condition     = { for c, sg in aws_security_group.this : c => sg.name } == { image_pull = "tabp-dev-vpce-image-pull", log_write = "tabp-dev-vpce-log-write", secret_read = "tabp-dev-vpce-secret-read" }
    error_message = "Security Group の名前が <name>-vpce-<機能> ではありません。"
  }
  assert {
    condition     = alltrue([for sg in aws_security_group.this : sg.vpc_id == "vpc-0123456789abcdef0" && sg.description != "" && sg.tags == null])
    error_message = "Security Group が入力の VPC に無いか、description が空か、tag が付いています。"
  }
}

# 規則の集合を完全一致で固定する。消費者が挙げていない機能への規則が足されても落ちる。
run "allows_each_consumer_only_into_the_capabilities_it_uses" {
  command = apply

  assert {
    condition     = keys(aws_vpc_security_group_ingress_rule.this) == ["app/image_pull", "app/log_write", "app/secret_read", "batch/image_pull", "batch/log_write"]
    error_message = "ingress の規則の集合が、消費者と機能の組の集合と一致しません。"
  }
  assert {
    condition = alltrue([
      for k, r in aws_vpc_security_group_ingress_rule.this :
      r.security_group_id == aws_security_group.this[split("/", k)[1]].id && r.referenced_security_group_id == var.ingress_from[split("/", k)[0]].security_group_id
    ])
    error_message = "規則が、機能の Security Group に、その消費者の Security Group からの到達を許していません。"
  }
  assert {
    condition     = alltrue([for r in aws_vpc_security_group_ingress_rule.this : r.ip_protocol == "tcp" && r.from_port == 443 && r.to_port == 443])
    error_message = "規則が 443/tcp ではありません。"
  }
  assert {
    condition     = alltrue([for r in aws_vpc_security_group_ingress_rule.this : r.cidr_ipv4 == null && r.cidr_ipv6 == null && r.prefix_list_id == null])
    error_message = "規則が CIDR か prefix list で許しています。"
  }
}
