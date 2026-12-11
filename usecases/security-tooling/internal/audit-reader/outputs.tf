output "role_arn" {
  description = "調査用の role の ARN。"
  value       = aws_iam_role.this.arn
}

output "role_name" {
  description = "調査用の role の名前。usecase が組んだ名前を Unit Test が見る。"
  value       = aws_iam_role.this.name
}
