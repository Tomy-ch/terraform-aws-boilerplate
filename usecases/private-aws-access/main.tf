locals {
  name = "${var.project}-${var.env}"
}

module "interface_endpoints" {
  source = "./internal/interface-endpoints"

  name             = local.name
  vpc_id           = var.vpc_id
  subnet_ids       = var.subnet_ids
  ingress_from     = var.ingress_from
  notify_topic_arn = var.notify_topic_arn
}

# ECR は image の layer を S3 から渡す（private-aws-access/ADR-0101 決定3）。
module "gateway_endpoint" {
  source = "./internal/gateway-endpoint"
  count  = anytrue([for consumer in values(var.ingress_from) : contains(consumer.uses, "image_pull")]) ? 1 : 0

  vpc_id          = var.vpc_id
  route_table_ids = var.route_table_ids
}
