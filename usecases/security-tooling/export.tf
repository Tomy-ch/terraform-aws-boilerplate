# 書き出すリージョンは、log-archive の writers.guardduty が許す detector の集合と揃える（security-tooling/ADR-0104）。
module "default_regions" {
  source = "../../modules/default-regions"

  home_region = data.aws_region.current.region
}

data "aws_partition" "current" {
  lifecycle {
    postcondition {
      condition     = contains(keys(module.default_regions.used_by_partition), self.partition)
      error_message = "partition ${self.partition} は GuardDuty の finding の書き出しの対象の外です（README の unsupported）。"
    }
  }
}

module "finding_export" {
  source = "./internal/finding-export"

  regions     = module.default_regions.used_by_partition[data.aws_partition.current.partition]
  bucket_name = var.finding_export_bucket_name
  kms_key_arn = var.archive.kms_key_arn
}
