variable "project" {
  description = "AWS 資源の名前の先頭に置くプロジェクトの token。endpoint の Security Group は `<project>-<env>-vpce-<機能>` になる。"
  type        = string
  nullable    = false

  # ハイフンを許すと `<project>-<env>` の境目を名前から読めなくなる。42 は network-foundation の project と同じ上限。
  validation {
    condition     = can(regex("^[a-z0-9]{1,42}$", var.project))
    error_message = "project は英小文字と数字だけで、42 文字以下にしてください。"
  }
}

variable "env" {
  description = "endpoint を置くアカウントの env の token。VPC を持つ dev・stg・prd・sandbox に限る。"
  type        = string
  nullable    = false

  validation {
    condition     = contains(["dev", "stg", "prd", "sandbox"], var.env)
    error_message = "env は dev / stg / prd / sandbox のいずれかにしてください。"
  }
}

variable "vpc_id" {
  description = "endpoint を置く VPC の ID。network-foundation の vpc_id を渡す。"
  type        = string
  nullable    = false

  validation {
    condition     = trimspace(var.vpc_id) != ""
    error_message = "vpc_id を空にしないでください。"
  }
}

variable "subnet_ids" {
  description = "interface 型の endpoint の ENI を置く subnet の ID。network-foundation の private_subnet_ids（AZ ごとに1つ）を渡す。"
  type        = list(string)
  nullable    = false

  validation {
    condition     = length(var.subnet_ids) >= 2 && length(var.subnet_ids) <= 4
    error_message = "subnet_ids は 2 個以上 4 個以下にしてください。"
  }

  validation {
    condition     = length(distinct(var.subnet_ids)) == length(var.subnet_ids) && alltrue([for id in var.subnet_ids : id != null && try(trimspace(id) != "", false)])
    error_message = "subnet_ids に同じ ID を2回入れたり、null や空の ID を入れたりしないでください。"
  }
}

variable "route_table_ids" {
  description = "S3 の gateway 型の endpoint の経路を持たせる Route Table の ID。network-foundation の private_route_table_ids を、欠かさずに渡す。"
  type        = list(string)
  nullable    = false

  validation {
    condition     = length(var.route_table_ids) >= 1
    error_message = "route_table_ids は 1 個以上にしてください。"
  }

  validation {
    condition     = length(distinct(var.route_table_ids)) == length(var.route_table_ids) && alltrue([for id in var.route_table_ids : id != null && try(trimspace(id) != "", false)])
    error_message = "route_table_ids に同じ ID を2回入れたり、null や空の ID を入れたりしないでください。"
  }
}

variable "ingress_from" {
  description = "endpoint へ届いてよい消費者。キーは消費者の名前、security_group_id はその消費者の Security Group、uses はその消費者が使う機能（image_pull・log_write・secret_read）。endpoint は、どれかの消費者が使う機能の分だけ作る。消費者が居なければ {} を渡す。uses は plan の時点で決まる値にする。"
  type = map(object({
    security_group_id = string
    uses              = set(string)
  }))
  nullable = false

  # "/" を許すと、消費者と機能の組のキー（<消費者>/<機能>）を一意に読めなくなる。
  validation {
    condition     = alltrue([for name in keys(var.ingress_from) : can(regex("^[a-z][a-z0-9_]{0,31}$", name))])
    error_message = "ingress_from のキーは、英小文字で始まる、英小文字・数字・アンダースコアの 32 文字以下にしてください。"
  }

  validation {
    condition     = alltrue([for consumer in values(var.ingress_from) : consumer.uses != null && try(length(consumer.uses) >= 1 && length(setsubtract(consumer.uses, ["image_pull", "log_write", "secret_read"])) == 0, false)])
    error_message = "ingress_from の uses は、image_pull / log_write / secret_read から 1 つ以上を選んでください。"
  }

  validation {
    condition     = length(distinct([for consumer in values(var.ingress_from) : consumer.security_group_id])) == length(var.ingress_from) && alltrue([for consumer in values(var.ingress_from) : consumer.security_group_id != null && try(trimspace(consumer.security_group_id) != "", false)])
    error_message = "ingress_from の security_group_id は、null や空にせず、消費者ごとに別の Security Group にしてください。apply まで決まらない ID は、決まった時点で確かめます。"
  }
}

variable "notify_topic_arn" {
  description = "endpoint の alarm を通知する SNS の Topic の ARN。endpoint と同じアカウント・region の Topic（ops-notification の topic_arn）を渡す。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}$", var.notify_topic_arn))
    error_message = "notify_topic_arn は SNS の Topic の ARN にしてください。FIFO の Topic は受けません。"
  }
}
