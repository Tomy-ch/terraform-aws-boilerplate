variable "project" {
  description = "複製の project。接頭辞 itir に実行の識別子を続ける。複製の名前と、実行の識別子の tag の値になる。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^itir[0-9a-z]{2,12}$", var.project))
    error_message = "project は itir で始め、実行の識別子（英小文字・数字の2-12文字）を続けてください。"
  }
}

variable "integration_role_arn" {
  description = "検証の role（`<常駐の project>-sandbox-ci-integration`）の ARN。複製の registry_manager_role_arn に渡し、複製の鍵の、ECR 経由の grant の作成をこの role に限る。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[a-z0-9]+-sandbox-ci-integration$", var.integration_role_arn))
    error_message = "integration_role_arn は path を持たない検証の role（<project>-sandbox-ci-integration）の ARN にしてください。"
  }
}

variable "permissions_boundary_arn" {
  description = "複製の push の role に付ける全拒否の permissions boundary（`<常駐の project>-sandbox-ci-integration-boundary`）の ARN。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:policy/[a-z0-9]+-sandbox-ci-integration-boundary$", var.permissions_boundary_arn))
    error_message = "permissions_boundary_arn は path を持たない <project>-sandbox-ci-integration-boundary の customer managed policy の ARN にしてください。"
  }
}
