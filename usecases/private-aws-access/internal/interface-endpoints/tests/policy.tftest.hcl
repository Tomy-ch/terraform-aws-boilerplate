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

# 文の集合を完全一致で固定する。条件の片方を外しても、Action を足しても、既定の全許可へ戻しても落ちる。
run "allows_the_actions_of_the_capability_only_within_this_account" {
  command = plan

  assert {
    condition = { for s, e in aws_vpc_endpoint.this : s => jsondecode(e.policy) } == {
      for s, actions in {
        "ecr.api"        = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetAuthorizationToken", "ecr:GetDownloadUrlForLayer"]
        "ecr.dkr"        = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetAuthorizationToken", "ecr:GetDownloadUrlForLayer"]
        "logs"           = ["logs:CreateLogStream", "logs:PutLogEvents"]
        "secretsmanager" = ["secretsmanager:GetSecretValue"]
        } : s => {
        Version = "2012-10-17"
        Statement = [
          {
            Sid       = "AllowThisAccount"
            Effect    = "Allow"
            Principal = "*"
            Action    = actions
            Resource  = "*"
            Condition = {
              StringEquals = {
                "aws:PrincipalAccount" = "123456789012"
                "aws:ResourceAccount"  = "123456789012"
              }
            }
          },
        ]
      }
    }
    error_message = "endpoint policy が、機能の Action を、主体と資源の両方をこのアカウントに限って許す1文ではありません。"
  }
}

run "takes_the_account_from_the_caller" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "210987654321" }
  }

  variables {
    notify_topic_arn = "arn:aws:sns:ap-northeast-1:210987654321:tabp-dev-ops-notification"
  }

  assert {
    condition     = alltrue([for e in aws_vpc_endpoint.this : jsondecode(e.policy).Statement[0].Condition.StringEquals == { "aws:PrincipalAccount" = "210987654321", "aws:ResourceAccount" = "210987654321" }])
    error_message = "endpoint policy の境界が、呼び出したアカウントではありません。"
  }
}

# endpoint policy を持てない service の endpoint は全許可になる。
run "rejects_a_service_that_does_not_support_endpoint_policies" {
  command = plan

  override_data {
    target = data.aws_vpc_endpoint_service.this["logs"]
    values = { vpc_endpoint_policy_supported = false }
  }

  expect_failures = [aws_vpc_endpoint.this["logs"]]
}
