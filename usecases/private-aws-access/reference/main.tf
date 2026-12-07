provider "aws" {
  region = "ap-northeast-1"
}

module "private_aws_access" {
  source = "../"

  project          = "tabp"
  env              = "prd"
  vpc_id           = "vpc-0123456789abcdef0"
  subnet_ids       = ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1", "subnet-0123456789abcdef2"]
  route_table_ids  = ["rtb-0123456789abcdef0", "rtb-0123456789abcdef1", "rtb-0123456789abcdef2"]
  notify_topic_arn = "arn:aws:sns:ap-northeast-1:123456789012:tabp-prd-ops-notification"

  # 消費者の Security Group の ID は、消費者の usecase の出力を env が渡す。ここでは仮の値を置く。
  ingress_from = {
    app = {
      security_group_id = "sg-0a00000000000000a"
      uses              = ["image_pull", "log_write", "secret_read"]
    }
    batch = {
      security_group_id = "sg-0b00000000000000b"
      uses              = ["image_pull", "log_write"]
    }
  }
}
