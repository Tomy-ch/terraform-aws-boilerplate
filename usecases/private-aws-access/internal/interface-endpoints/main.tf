data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

data "aws_partition" "current" {}

locals {
  # 語彙と Action は private-aws-access/ADR-0101 決定2 と ADR-0201 決定2 が決める。
  capabilities = {
    image_pull = {
      "ecr.api" = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetAuthorizationToken", "ecr:GetDownloadUrlForLayer"]
      "ecr.dkr" = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetAuthorizationToken", "ecr:GetDownloadUrlForLayer"]
    }
    log_write = {
      "logs" = ["logs:CreateLogStream", "logs:PutLogEvents"]
    }
    secret_read = {
      "secretsmanager" = ["secretsmanager:GetSecretValue"]
    }
  }

  used_capabilities = toset(flatten([for consumer in values(var.ingress_from) : tolist(consumer.uses)]))

  # 1つの service を2つ以上の機能が共有しうるので、値は機能の list である。
  services = {
    for service in distinct(flatten([for capability in local.used_capabilities : keys(local.capabilities[capability])])) :
    service => [for capability in sort(local.used_capabilities) : capability if contains(keys(local.capabilities[capability]), service)]
  }

  actions = {
    for service, capabilities in local.services :
    service => sort(distinct(flatten([for capability in capabilities : local.capabilities[capability][service]])))
  }

  rules = merge([
    for consumer, c in var.ingress_from : {
      for capability in c.uses : "${consumer}/${capability}" => { consumer = consumer, capability = capability }
    }
  ]...)
}

data "aws_vpc_endpoint_service" "this" {
  for_each = local.services

  service      = each.key
  service_type = "Interface"
}

resource "aws_security_group" "this" {
  for_each = local.used_capabilities

  name        = "${var.name}-vpce-${replace(each.key, "_", "-")}"
  description = "VPC Endpoint of the ${each.key} capability. Reachable only from the consumers that use it."
  vpc_id      = var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each = local.rules

  security_group_id            = aws_security_group.this[each.value.capability].id
  description                  = "HTTPS from the ${each.value.consumer} consumer"
  referenced_security_group_id = var.ingress_from[each.value.consumer].security_group_id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_endpoint" "this" {
  for_each = local.services

  vpc_id              = var.vpc_id
  vpc_endpoint_type   = "Interface"
  service_name        = "com.amazonaws.${data.aws_region.current.region}.${each.key}"
  private_dns_enabled = true # Provider の既定は false。ecr.dkr は private DNS が必須（Amazon ECR User Guide「Amazon ECR interface VPC endpoints」）
  subnet_ids          = var.subnet_ids
  security_group_ids  = [for capability in each.value : aws_security_group.this[capability].id]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowThisAccount"
        Effect    = "Allow"
        Principal = "*"
        Action    = local.actions[each.key]
        Resource  = "*"
        Condition = {
          StringEquals = {
            "aws:PrincipalAccount" = data.aws_caller_identity.current.account_id
            "aws:ResourceAccount"  = data.aws_caller_identity.current.account_id
          }
        }
      },
    ]
  })

  lifecycle {
    precondition {
      condition     = data.aws_vpc_endpoint_service.this[each.key].vpc_endpoint_policy_supported
      error_message = "${each.key} の endpoint service が endpoint policy を持てません。policy を持てない endpoint は、すべての主体にすべての操作を通します。"
    }
  }
}
