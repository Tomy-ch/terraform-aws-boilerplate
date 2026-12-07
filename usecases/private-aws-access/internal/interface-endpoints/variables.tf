variable "name" {
  description = "Security Group と alarm の名前の先頭（`<project>-<env>`）。"
  type        = string
  nullable    = false
}

variable "vpc_id" {
  description = "endpoint と Security Group を置く VPC の ID。"
  type        = string
  nullable    = false
}

variable "subnet_ids" {
  description = "endpoint の ENI を置く subnet の ID。AZ ごとに1つ。"
  type        = list(string)
  nullable    = false
}

variable "ingress_from" {
  description = "endpoint へ届いてよい消費者。キーは消費者の名前で、`uses` はその消費者が使う機能。`uses` は plan の時点で決まる値にする。"
  type = map(object({
    security_group_id = string
    uses              = set(string)
  }))
  nullable = false
}

variable "notify_topic_arn" {
  description = "endpoint の alarm を通知する SNS の Topic の ARN。"
  type        = string
  nullable    = false
}
