# 書き出すリージョンは、log-archive の writers.guardduty が許す detector の集合と揃える（security-tooling/ADR-0104）。
# 使うリージョンと partition の確かめは、macie.tf の module.default_regions と data.aws_partition.current を共有する。
module "finding_export" {
  source = "./internal/finding-export"

  regions     = module.default_regions.used_by_partition[data.aws_partition.current.partition]
  bucket_name = var.finding_export_bucket_name
  kms_key_arn = var.archive.kms_key_arn
}
