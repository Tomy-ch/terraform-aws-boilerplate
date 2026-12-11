# #51505 で state から外した組織の trail を、同じ address に取り込み直す（usecases/security-tooling/README.md の失敗の表）。
# trail は管理アカウントが所有するので、ID は管理アカウントの ID を持つ ARN にする。
locals {
  organization_trail_arn = "arn:${data.aws_partition.current.partition}:cloudtrail:${data.aws_region.current.region}:${data.aws_organizations_organization.this.master_account_id}:trail/tabp-organization"
}

import {
  to = module.security_tooling.module.organization_trail.aws_cloudtrail.this
  id = local.organization_trail_arn
}

# 委任管理者の指定が使うリージョンごとに有効にした、このアカウントの Macie の session を取り込む（security-tooling/ADR-0403 決定3）。
# session は作れない（CI の role は EnableMacie を持たない）。ID はアカウントの ID で、リージョンは @ の後に書く（AWS Provider の
# Enhanced Region Support）。
locals {
  macie_account_import_ids = { for r in module.security_tooling.macie_regions : r => "${data.aws_caller_identity.current.account_id}@${r}" }
}

import {
  for_each = local.macie_account_import_ids

  to = module.security_tooling.module.macie.aws_macie2_account.this[each.key]
  id = each.value
}
