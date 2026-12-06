output "account_alias" {
  description = "このアカウントの account alias。sandbox だけで `<project>-sandbox-<アカウントの ID>`、ほかの env では null（account-baseline/ADR-0104）。"
  value       = module.account_controls.account_alias
}
