variable "name" {
  description = "CloudTrail が引き受ける role の名前と、配送先の Log Group の名前（`<project>-security-sec-cloudtrail-logs`）。"
  type        = string
  nullable    = false

  # role の名前の上限（64文字）と、Log Group の名前と共通に許す文字。
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]{1,64}$", var.name))
    error_message = "name は英数字・_・.・- だけの 1-64 文字にしてください。"
  }
}

variable "permissions_boundary_arn" {
  description = "role に付ける permissions boundary の customer managed policy の ARN。同じアカウントの policy にする。"
  type        = string
  nullable    = false
}
