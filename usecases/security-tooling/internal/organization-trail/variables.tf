variable "name" {
  description = "組織の trail の名前（`<project>-organization`）。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{1,126}[A-Za-z0-9]$", var.name)) && !can(regex("[._-][._-]", var.name))
    error_message = "name は CloudTrail の trail の名前（英数字で始まり英数字で終わる 3-128 文字の英数字・.・_・-。記号を連ねない）にしてください。"
  }
}

variable "archive" {
  description = "配信先の Bucket の名前と、key の ARN（usecase の入力 archive）。"
  type = object({
    bucket_name = string
    kms_key_arn = string
  })
  nullable = false
}

variable "log_group_arn" {
  description = "配送先の Log Group の ARN（:* を除く）。"
  type        = string
  nullable    = false
}

variable "role_arn" {
  description = "CloudTrail が Log Group へ配送するときに引き受ける role の ARN。"
  type        = string
  nullable    = false
}
