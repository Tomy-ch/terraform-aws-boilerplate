variable "name" {
  description = "analyzer の名前。どのリージョンでも同じ名前にする。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[A-Za-z][0-9A-Za-z_.-]{0,254}$", var.name))
    error_message = "name は、英字で始まり、英数字と _ . - だけの 1-255 文字にしてください（IAM Access Analyzer の analyzer の名前の規則）。"
  }
}

variable "regions" {
  description = "analyzer を置くリージョンの集合。使うリージョン（modules/default-regions の used_by_partition）。"
  type        = set(string)
  nullable    = false

  validation {
    condition     = length(var.regions) > 0 && alltrue([for r in var.regions : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", r))])
    error_message = "regions は、リージョンの名前を1つ以上持つ集合にしてください。"
  }
}
