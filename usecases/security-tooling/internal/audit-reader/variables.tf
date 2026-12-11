variable "role_name" {
  description = "調査用の role の名前（`<project>-security-sec-audit-reader`）。audit-evidence が名前から組んで名指すので、公開契約である。"
  type        = string
  nullable    = false

  # role の名前の上限（64文字）。
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]{1,64}$", var.role_name))
    error_message = "role_name は英数字・_・.・- だけの 1-64 文字にしてください。"
  }
}

variable "permissions_boundary_arn" {
  description = "role に付ける permissions boundary の customer managed policy の ARN。同じアカウントの policy にする。"
  type        = string
  nullable    = false
}

variable "permission_set_name" {
  description = "role を引き受けてよい IAM Identity Center の permission set の名前。このアカウントのその permission set の role だけを信頼する。"
  type        = string
  nullable    = false

  # 名前は trust の ArnLike の pattern に置かれるので、* と ? と IAM の policy 変数の文字を閉じる。
  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{1,32}$", var.permission_set_name))
    error_message = "permission_set_name は permission set の名前（英数字と +=,.@_- の 1-32 文字）にしてください。"
  }
}

variable "identity_center_region" {
  description = "IAM Identity Center のインスタンスの region。permission set の role の path に入る。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.identity_center_region))
    error_message = "identity_center_region は region の名前（例: ap-northeast-1）にしてください。"
  }
}

variable "archive" {
  description = "読む保管庫。log-archive のアカウントの audit-evidence の出力 bucket_name と kms_key_arn の値。"
  type = object({
    bucket_name = string
    kms_key_arn = string
  })
  nullable = false
}
