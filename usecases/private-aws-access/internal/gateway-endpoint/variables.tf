variable "vpc_id" {
  description = "endpoint を置く VPC の ID。"
  type        = string
  nullable    = false
}

variable "route_table_ids" {
  description = "endpoint の経路を持たせる Route Table の ID。ここに無い Route Table の subnet からは、この endpoint を通って S3 に届かない。"
  type        = list(string)
  nullable    = false
}
