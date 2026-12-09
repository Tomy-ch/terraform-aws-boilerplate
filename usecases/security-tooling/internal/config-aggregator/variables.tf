variable "name" {
  description = "aggregator の名前（`<project>-organization`）。変えると aggregator は置換になる。"
  type        = string
  nullable    = false

  # aggregator の名前の上限（256文字）のうち、このリポジトリの名前に使う文字。
  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,256}$", var.name))
    error_message = "name は英数字・_・- だけの 1-256 文字にしてください。"
  }
}

variable "role_name" {
  description = "Config が引き受ける role の名前（`<project>-security-sec-config-org`）。"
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
