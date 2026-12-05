# #51505 で state から外した組織の trail を、同じ address に取り込み直す（usecases/security-tooling/README.md の失敗の表）。
# trail は管理アカウントが所有するので、ID は管理アカウントの ID を持つ ARN にする。
locals {
  organization_trail_arn = "arn:${data.aws_partition.current.partition}:cloudtrail:${data.aws_region.current.region}:${data.aws_organizations_organization.this.master_account_id}:trail/tabp-organization"
}

import {
  to = module.security_tooling.module.organization_trail.aws_cloudtrail.this
  id = local.organization_trail_arn
}
