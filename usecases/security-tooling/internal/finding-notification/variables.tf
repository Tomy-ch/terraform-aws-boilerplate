variable "name" {
  description = "EventBridge の rule の名前（`<project>-security-sec-guardduty`）。dead-letter queue（`-dlq`）と alarm（`-failed`・`-dlq-sent`・`-dlq-failed`・`-success-rate`）の名前の接頭辞にもする。"
  type        = string
  nullable    = false

  # rule の名前は 64 文字まで。
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]{1,64}$", var.name))
    error_message = "name は英数字・_・.・- だけの 1-64 文字にしてください。"
  }
}

variable "notify_topic_arn" {
  description = "rule の target と、alarm の3つの action の宛先。rule と同じ partition・リージョン・アカウントの、ops-notification の Topic の ARN。"
  type        = string
  nullable    = false
}

variable "kms_key_alias_name" {
  description = "dead-letter queue を暗号化する KMS の鍵の alias の名前（`alias/<name>`）。queue は鍵をこの名前で指す。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^alias/[A-Za-z0-9/_-]{1,250}$", var.kms_key_alias_name)) && !startswith(var.kms_key_alias_name, "alias/aws/")
    error_message = "kms_key_alias_name は顧客管理の鍵の alias の名前（alias/<name>）にしてください。AWS managed key の alias（alias/aws/）は受けません。"
  }
}

variable "kms_key_arn" {
  description = "kms_key_alias_name の alias が指す鍵の ARN。queue と同じ partition・リージョン・アカウントの鍵にする。queue は、この値が決まった後（鍵の alias と Key Policy の後）に作る。"
  type        = string
  nullable    = false
}
