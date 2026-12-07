# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370,e38a8e0a-b88b-4902-b3fe-b0fcb17d5c10
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で、この module の resource を親に取らない。撤回: KICS がファイルの外の宣言を数えるようになったとき。
# e38a8e0a（tag）: tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。この module はその入力を持たない。撤回: 共通の tag 入力を配線したとき。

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
