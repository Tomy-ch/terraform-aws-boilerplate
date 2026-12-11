# Amazon Macie（security-tooling/ADR-0403）。委任管理者の指定と同じ、使うリージョンに置く（repository-wide/ADR-0209 決定1）。
module "default_regions" {
  source = "../../modules/default-regions"

  home_region = data.aws_region.current.region
}

data "aws_partition" "current" {
  lifecycle {
    postcondition {
      condition     = contains(keys(module.default_regions.used_by_partition), self.partition)
      error_message = "partition ${self.partition} は使うリージョンの集合を持たないので、security-tooling の対象の外です（README の unsupported）。"
    }
  }
}

module "macie" {
  source = "./internal/macie"

  regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]
}
