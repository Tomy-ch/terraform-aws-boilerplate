# Amazon Macie（security-tooling/ADR-0403）。委任管理者の指定と同じ、使うリージョン（regions.tf）に置く。
module "macie" {
  source = "./internal/macie"

  regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]
}
