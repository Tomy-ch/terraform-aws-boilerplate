output "regions" {
  description = "組織の設定を置いたリージョンの集合。usecase が渡した集合を Unit Test が見る。"
  value       = toset(keys(aws_macie2_organization_configuration.this))
}

output "organization_configurations" {
  description = "リージョンから、組織の設定の auto_enable への対応。usecase の Unit Test が置いたリージョンを見る。"
  value       = { for r, c in aws_macie2_organization_configuration.this : r => c.auto_enable }
}

output "accounts" {
  description = "リージョンから、security の Macie の session の region への対応。usecase の Unit Test が置いたリージョンを見る。"
  value       = { for r, a in aws_macie2_account.this : r => a.region }
}
