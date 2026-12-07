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
  route_table_ids = ["rtb-0123456789abcdef0"]
}

# 文の集合を完全一致で固定する。文を足しても、既定の全許可（Action と Resource が "*"）へ戻しても落ちる。
run "allows_only_reading_the_ecr_layer_bucket" {
  command = plan

  assert {
    condition = jsondecode(aws_vpc_endpoint.s3.policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid       = "AllowEcrLayerDownload"
          Effect    = "Allow"
          Principal = "*"
          Action    = "s3:GetObject"
          Resource  = "arn:aws:s3:::prod-ap-northeast-1-starport-layer-bucket/*"
        },
      ]
    }
    error_message = "S3 の gateway 型の endpoint policy が、ECR の layer の Bucket の読み取りの1文ではありません。"
  }
}

run "builds_the_layer_bucket_arn_from_partition_and_region" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "cn-north-1" }
  }
  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-cn" }
  }

  assert {
    condition     = jsondecode(aws_vpc_endpoint.s3.policy).Statement[0].Resource == "arn:aws-cn:s3:::prod-cn-north-1-starport-layer-bucket/*"
    error_message = "layer の Bucket の ARN が partition と region に従っていません。"
  }
}
