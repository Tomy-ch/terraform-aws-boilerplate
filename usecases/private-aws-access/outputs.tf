output "endpoint_security_group_ids" {
  description = "機能ごとの、endpoint の Security Group の ID。キーは、どれかの消費者が使う機能だけ。消費者の Security Group の egress の規則の宛先に使う。"
  value       = module.interface_endpoints.security_group_ids
}

output "s3_prefix_list_id" {
  description = "S3 の gateway 型の endpoint の prefix list の ID。image_pull を使う消費者の Security Group の egress の規則の宛先に使う。image_pull を使う消費者が居なければ null。"
  value       = one(module.gateway_endpoint[*].prefix_list_id)
}
