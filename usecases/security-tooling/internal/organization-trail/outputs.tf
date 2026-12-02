output "trail_arn" {
  description = "組織の trail の ARN。所有者の管理アカウントの ID を持つ。"
  value       = aws_cloudtrail.this.arn
}

output "trail_name" {
  description = "組織の trail の名前。"
  value       = aws_cloudtrail.this.name
}
