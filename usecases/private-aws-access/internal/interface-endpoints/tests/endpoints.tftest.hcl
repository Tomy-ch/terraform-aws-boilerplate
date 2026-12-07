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

run "creates_nothing_without_consumers" {
  command = plan

  variables {
    ingress_from = {}
  }

  assert {
    condition     = length(aws_vpc_endpoint.this) == 0 && length(aws_security_group.this) == 0 && length(aws_vpc_security_group_ingress_rule.this) == 0 && length(aws_cloudwatch_metric_alarm.packets_dropped) == 0
    error_message = "消費者が居ないのに、endpoint・Security Group・規則・alarm のどれかを作っています。"
  }
  assert {
    condition     = output.security_group_ids == {}
    error_message = "消費者が居ないのに、security_group_ids が空ではありません。"
  }
}

run "creates_only_the_endpoints_of_the_used_capabilities" {
  command = plan

  variables {
    ingress_from = {
      worker = {
        security_group_id = "sg-0123456789abcdef2"
        uses              = ["log_write"]
      }
    }
  }

  assert {
    condition     = keys(aws_vpc_endpoint.this) == ["logs"]
    error_message = "log_write だけを使う消費者に対して、logs のほかの endpoint を作っています。"
  }
  assert {
    condition     = keys(aws_security_group.this) == ["log_write"]
    error_message = "使われていない機能の Security Group を作っています。"
  }
}

run "creates_one_interface_endpoint_per_service_of_the_used_capabilities" {
  command = plan

  assert {
    condition     = keys(aws_vpc_endpoint.this) == ["ecr.api", "ecr.dkr", "logs", "secretsmanager"]
    error_message = "endpoint の集合が、使われている機能から導いた service の集合と一致しません。"
  }
  assert {
    condition     = alltrue([for s, e in aws_vpc_endpoint.this : e.vpc_endpoint_type == "Interface" && e.service_name == "com.amazonaws.ap-northeast-1.${s}" && e.vpc_id == "vpc-0123456789abcdef0"])
    error_message = "endpoint が、入力の VPC の、provider の region の interface 型ではありません。"
  }
  assert {
    condition     = alltrue([for e in aws_vpc_endpoint.this : e.private_dns_enabled == true])
    error_message = "private DNS を有効にしていない endpoint があります。"
  }
  assert {
    condition     = alltrue([for e in aws_vpc_endpoint.this : e.subnet_ids == toset(["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"])])
    error_message = "endpoint の subnet が入力の subnet の全部と一致しません。"
  }
  assert {
    condition     = alltrue([for e in aws_vpc_endpoint.this : e.tags == null])
    error_message = "endpoint に tag が付いています。"
  }
}

run "attaches_the_security_group_of_each_capability_that_uses_the_service" {
  command = apply

  assert {
    condition     = alltrue([for s in ["ecr.api", "ecr.dkr"] : aws_vpc_endpoint.this[s].security_group_ids == toset([aws_security_group.this["image_pull"].id])])
    error_message = "ECR の endpoint に、image_pull の Security Group だけが付いていません。"
  }
  assert {
    condition     = aws_vpc_endpoint.this["logs"].security_group_ids == toset([aws_security_group.this["log_write"].id])
    error_message = "logs の endpoint に、log_write の Security Group だけが付いていません。"
  }
  assert {
    condition     = aws_vpc_endpoint.this["secretsmanager"].security_group_ids == toset([aws_security_group.this["secret_read"].id])
    error_message = "secretsmanager の endpoint に、secret_read の Security Group だけが付いていません。"
  }
  assert {
    condition     = output.security_group_ids == { for c, sg in aws_security_group.this : c => sg.id } && keys(output.security_group_ids) == ["image_pull", "log_write", "secret_read"]
    error_message = "security_group_ids が、使われている機能ごとの Security Group の ID ではありません。"
  }
}

run "follows_the_region_of_the_provider" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "us-west-2" }
  }

  variables {
    notify_topic_arn = "arn:aws:sns:us-west-2:123456789012:tabp-dev-ops-notification"
  }

  assert {
    condition     = aws_vpc_endpoint.this["ecr.dkr"].service_name == "com.amazonaws.us-west-2.ecr.dkr"
    error_message = "service_name が provider の region に従っていません。"
  }
}
