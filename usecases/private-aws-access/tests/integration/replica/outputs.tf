output "region" {
  description = "複製を置いた region。"
  value       = data.aws_region.current.region
}

output "vpc_id" {
  description = "複製の VPC の ID。endpoint は、この VPC への所属で数える。"
  value       = aws_vpc.this.id
}

output "subnet_a_id" {
  description = "1つ目の AZ の subnet の ID。"
  value       = aws_subnet.a.id
}

output "subnet_c_id" {
  description = "2つ目の AZ の subnet の ID。"
  value       = aws_subnet.c.id
}

output "subnet_spare_id" {
  description = "ユースケースに渡さない、3つ目の AZ の予備の subnet の ID。"
  value       = aws_subnet.spare.id
}

output "route_table_id" {
  description = "複製の Route Table の ID。"
  value       = aws_route_table.this.id
}

output "route_table_spare_id" {
  description = "ユースケースに渡さない、予備の Route Table の ID。"
  value       = aws_route_table.spare.id
}

output "consumer_app_security_group_id" {
  description = "すべての機能を使う消費者の役の Security Group の ID。"
  value       = aws_security_group.consumer_app.id
}

output "consumer_batch_security_group_id" {
  description = "image の取得とログの書き込みを使う消費者の役の Security Group の ID。"
  value       = aws_security_group.consumer_batch.id
}

output "endpoint_image_pull_security_group_id" {
  description = "image の取得の endpoint の Security Group の ID。"
  value       = module.private_aws_access.endpoint_security_group_ids["image_pull"]
}

output "endpoint_log_write_security_group_id" {
  description = "ログの書き込みの endpoint の Security Group の ID。"
  value       = module.private_aws_access.endpoint_security_group_ids["log_write"]
}

output "endpoint_secret_read_security_group_id" {
  description = "secret の読み取りの endpoint の Security Group の ID。"
  value       = module.private_aws_access.endpoint_security_group_ids["secret_read"]
}

output "notify_topic_name" {
  description = "alarm の通知先の Topic の名前。"
  value       = aws_sns_topic.notify.name
}

# ユースケースは alarm の名前を公開しない。照合が名前で数えるので、ユースケースの付ける名前をここで組む。
output "alarm_names" {
  description = "interface 型の endpoint ごとの alarm の名前。key は service の名前の `.` を `-` に置いたもの。"
  value       = { for s in ["ecr-api", "ecr-dkr", "logs", "secretsmanager"] : s => "${var.project}-sandbox-vpce-${s}-packets-dropped" }
}
