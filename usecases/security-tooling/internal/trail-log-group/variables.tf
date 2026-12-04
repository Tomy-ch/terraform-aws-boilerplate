variable "name" {
  description = "Log Group の名前（`<project>-security-sec-cloudtrail-logs`）。metric filter と alarm の名前の接頭辞にもする。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]{1,64}$", var.name))
    error_message = "name は英数字・_・.・- だけの 1-64 文字にしてください。"
  }
}

variable "retention_days" {
  description = "ログを残す日数。"
  type        = number
  nullable    = false
}

variable "kms_key_arn" {
  description = "ログの暗号化に使う KMS の鍵の ARN。Log Group と同じ partition・リージョン・アカウントの鍵にする。"
  type        = string
  nullable    = false
}

variable "notify_topic_arn" {
  description = "alarm の3つの action の宛先。Log Group と同じ partition・リージョン・アカウントの、ops-notification の Topic の ARN。"
  type        = string
  nullable    = false
}
