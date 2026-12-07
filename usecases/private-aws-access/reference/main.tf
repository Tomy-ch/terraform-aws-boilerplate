provider "aws" {
  region = "ap-northeast-1"
}

# 消費者の役の Security Group。実際の構成では、消費者の usecase（ECS を置く usecase 等）が自分の Security Group を持ち、env がその ID を渡す。
resource "aws_security_group" "consumer" {
  for_each = toset(["app", "batch"])

  name        = "tabp-prd-${each.key}"
  description = "Stand-in for the security group of the ${each.key} consumer."
  vpc_id      = "vpc-0123456789abcdef0"
}

module "private_aws_access" {
  source = "../"

  project          = "tabp"
  env              = "prd"
  vpc_id           = "vpc-0123456789abcdef0"
  subnet_ids       = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1", "subnet-0123456789abcdef2"]
  route_table_ids  = ["rtb-0123456789abcdef0", "rtb-0123456789abcdef1", "rtb-0123456789abcdef2"]
  notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-prd-ops-notification"

  ingress_from = {
    app = {
      security_group_id = aws_security_group.consumer["app"].id
      uses              = ["image_pull", "log_write", "secret_read"]
    }
    batch = {
      security_group_id = aws_security_group.consumer["batch"].id
      uses              = ["image_pull", "log_write"]
    }
  }
}
