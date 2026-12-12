# 使うリージョン（repository-wide/ADR-0209 決定8）。委任管理者の指定と同じリージョンに置く構成物（Macie の組織の設定、組織の
# analyzer）と、GuardDuty の finding の書き出し先（export.tf）が引く（同 決定1）。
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
