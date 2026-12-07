output "prefix_list_id" {
  description = "S3 の gateway 型の endpoint の prefix list の ID。"
  value       = aws_vpc_endpoint.s3.prefix_list_id
}

output "route_table_ids" {
  description = "endpoint の経路を持たせた Route Table の ID。"
  value       = aws_vpc_endpoint.s3.route_table_ids
}
