mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  vpc_id          = "vpc-0123456789abcdef0"
  route_table_ids = ["rtb-0123456789abcdef0", "rtb-0123456789abcdef1"]
}

run "creates_a_gateway_endpoint_for_s3_in_the_provider_region" {
  command = plan

  assert {
    condition     = aws_vpc_endpoint.s3.vpc_endpoint_type == "Gateway"
    error_message = "S3 の endpoint が gateway 型ではありません。"
  }
  assert {
    condition     = aws_vpc_endpoint.s3.service_name == "com.amazonaws.ap-northeast-1.s3"
    error_message = "service_name が provider の region の S3 ではありません。"
  }
  assert {
    condition     = aws_vpc_endpoint.s3.vpc_id == "vpc-0123456789abcdef0"
    error_message = "endpoint が入力の VPC にありません。"
  }
  assert {
    condition     = aws_vpc_endpoint.s3.tags == null
    error_message = "endpoint に tag が付いています。"
  }
}

run "associates_every_route_table_and_nothing_else" {
  command = plan

  assert {
    condition     = aws_vpc_endpoint.s3.route_table_ids == toset(["rtb-0123456789abcdef0", "rtb-0123456789abcdef1"])
    error_message = "route_table_ids が入力の Route Table の全部と一致しません。"
  }
}

run "follows_the_region_of_the_provider" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "us-west-2" }
  }

  assert {
    condition     = aws_vpc_endpoint.s3.service_name == "com.amazonaws.us-west-2.s3"
    error_message = "service_name が provider の region に従っていません。"
  }
}

run "outputs_the_prefix_list_of_the_endpoint" {
  command = apply

  assert {
    condition     = output.prefix_list_id == aws_vpc_endpoint.s3.prefix_list_id
    error_message = "prefix_list_id が endpoint の prefix list ではありません。"
  }
}
