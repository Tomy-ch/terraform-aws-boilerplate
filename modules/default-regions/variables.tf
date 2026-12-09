variable "home_region" {
  description = "呼ぶ側の provider のリージョン。使うリージョンの集合（used_by_partition）を組むのに使う。渡さなければ used_by_partition は key を持たない。"
  type        = string
  default     = null

  validation {
    condition     = var.home_region == null || can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", coalesce(var.home_region, "-")))
    error_message = "home_region は、リージョンの名前の形でなければなりません。"
  }
}
