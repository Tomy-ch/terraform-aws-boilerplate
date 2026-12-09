variable "home_region" {
  description = "呼ぶ側の provider のリージョン（data.aws_region の値）。使うリージョンの集合（used_by_partition）を組むのに使う。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", var.home_region))
    error_message = "home_region は、リージョンの名前の形でなければなりません。"
  }
}
