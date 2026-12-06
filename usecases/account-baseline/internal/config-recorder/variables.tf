variable "name_prefix" {
  description = "recorder と delivery channel の名前（`<project>-<env>`）。"
  type        = string
  nullable    = false
}

variable "regions" {
  description = "recorder を置くリージョンの集合。provider のリージョン（home）を含まなければならない。"
  type        = set(string)
  nullable    = false

  validation {
    condition     = length(var.regions) > 0
    error_message = "regions は空にできません。"
  }
}

variable "delivery" {
  description = "Config の配信先。ログ保管のアカウントの audit-evidence の Bucket の名前と鍵の ARN。"
  type = object({
    bucket_name = string
    kms_key_arn = string
  })

  # usecase の root は sandbox で null を渡す。ここへ届くのは sandbox の外だけなので、null を validation で落とす
  # （nullable = false の拒否は terraform test の expect_failures で名指せない）。
  validation {
    condition     = var.delivery != null
    error_message = "sandbox の外では Config の配信先（config_delivery）を null にできません。"
  }
}

variable "retention_days" {
  description = "Config の構成の履歴を保持する日数。"
  type        = number

  validation {
    condition     = var.retention_days != null
    error_message = "sandbox の外では Config の構成の履歴の保持日数（config_history_retention_days）を null にできません。"
  }
}
