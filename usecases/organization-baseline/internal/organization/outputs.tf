output "root_id" {
  description = "組織の Root の ID。メンバーの break-glass の role を配る StackSet の展開先。"
  value       = local.root_id
}

output "account_ids" {
  description = "メンバーアカウントの env から ID への map。"
  value       = { for k, a in aws_organizations_account.this : k => a.id }
}

output "bootstrapping_account_ids" {
  description = "立ち上げ中のメンバーアカウントの env から ID への map。"
  value       = { for k, a in aws_organizations_account.this : k => a.id if contains(var.bootstrapping, k) }
}

output "arn" {
  description = "組織の ARN。アカウントの ID の一覧を共有する宛先。"
  value       = aws_organizations_organization.this.arn
}

output "delegated_admin" {
  description = "委任管理者にしたアカウントの ID、指定したサービスの主体、GuardDuty・Inspector・Security Hub・Macie を指定したリージョンの集合と、そのサービスごとの集合。usecase の Contract Test が配線を確かめるのに使う。"
  value = {
    account_id         = aws_cloudtrail_organization_delegated_admin_account.this.account_id
    service_principals = sort(concat(["cloudtrail.amazonaws.com", "guardduty.amazonaws.com", "inspector2.amazonaws.com", "macie.amazonaws.com", "securityhub.amazonaws.com"], keys(aws_organizations_delegated_administrator.this)))
    regions            = toset(keys(aws_guardduty_organization_admin_account.this))
    service_regions = {
      guardduty   = toset(keys(aws_guardduty_organization_admin_account.this))
      inspector2  = toset(keys(aws_inspector2_delegated_admin_account.this))
      securityhub = toset(keys(aws_securityhub_organization_admin_account.this))
      macie       = toset(keys(aws_macie2_organization_admin_account.this))
    }
  }
}

output "management_account_id" {
  description = "組織の管理アカウントの ID。"
  value       = aws_organizations_organization.this.master_account_id
}

output "inspector_regions" {
  description = "Inspector の policy の文書が scan を有効にするリージョン（scan は EC2・ECR・Lambda standard、code は Lambda code）と、Lambda code scanning を引くリージョン。usecase の Contract Test が配線を確かめるのに使う。"
  value = {
    scan             = { for k in local.inspector_scan_types : k => toset(jsondecode(aws_organizations_policy.this["inspector-scans"].content).inspector.enablement[k].enable_in_regions["@@assign"]) }
    code             = toset(jsondecode(aws_organizations_policy.this["inspector-scans"].content).inspector.enablement.lambda_standard_scanning.lambda_code_scanning.enable_in_regions["@@assign"])
    code_unavailable = toset(local.inspector_code_unavailable_regions)
  }
}

output "guardduty_policy" {
  description = "GuardDuty の policy の文書がブロックを持つリージョンと、ブロックが有効にする保護プランと agent の管理。usecase の Contract Test が配線と Policy Test の写しを確かめるのに使う。"
  value = {
    regions        = toset(keys(jsondecode(aws_organizations_policy.this["guardduty-enablement"].content).guardduty.enablement))
    features       = local.guardduty_features
    runtime_agents = local.guardduty_runtime_agents
  }
}
