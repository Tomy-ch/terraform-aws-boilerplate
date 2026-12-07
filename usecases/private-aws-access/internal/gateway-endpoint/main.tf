data "aws_region" "current" {}

data "aws_partition" "current" {}

locals {
  # ECR が image の layer を置く AWS 所有の Bucket（Amazon ECR User Guide「Amazon ECR interface VPC endpoints」の「Minimum Amazon S3 Bucket Permissions for Amazon ECR」）。
  ecr_layer_objects_arn = "arn:${data.aws_partition.current.partition}:s3:::prod-${data.aws_region.current.region}-starport-layer-bucket/*"
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = var.vpc_id
  vpc_endpoint_type = "Gateway"
  service_name      = "com.amazonaws.${data.aws_region.current.region}.s3"
  route_table_ids   = var.route_table_ids

  # gateway 型の Principal は "*" しか受けない。layer の Bucket は AWS のアカウントに在るので、アカウントの条件を付けない（private-aws-access/ADR-0201 決定4）。
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowEcrLayerDownload"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = local.ecr_layer_objects_arn
      },
    ]
  })
}
