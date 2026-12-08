variable "project" {
  description = "複製の project。`itae` に実行の識別子を続ける。複製の名前と tag `tabp:run` の値になる。"
  type        = string
  nullable    = false

  # itae + 9文字で受けの Bucket の名前（<project>-sandbox-audit-cfg-<アカウント>-ap-northeast-1-an）が62文字になる（上限は63文字）。
  # 常駐の project は itae で始まらない。
  validation {
    condition     = can(regex("^itae[0-9a-z]{2,9}$", var.project))
    error_message = "project は itae で始め、実行の識別子（英小文字・数字の2-9文字）を続けてください。"
  }
}

variable "permissions_boundary_arn" {
  description = "複製の role（Config の受けの Bucket の複製と Batch Replication）に付ける全拒否の permissions boundary（`<常駐の project>-sandbox-ci-integration-boundary`）の ARN。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:policy/[a-z0-9]+-sandbox-ci-integration-boundary$", var.permissions_boundary_arn))
    error_message = "permissions_boundary_arn は path を持たない <project>-sandbox-ci-integration-boundary の customer managed policy の ARN にしてください。"
  }
}
