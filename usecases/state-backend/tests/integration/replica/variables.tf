variable "project" {
  description = "複製の project。`itsb` に実行の識別子を続ける。複製の名前と tag `tabp:run` の値になる。"
  type        = string
  nullable    = false

  # itsb + 12文字で state Bucket の名前が63文字に届く。常駐の project は itsb で始まらない。
  validation {
    condition     = can(regex("^itsb[0-9a-z]{2,12}$", var.project))
    error_message = "project は itsb で始め、実行の識別子（英小文字・数字の2-12文字）を続けてください。"
  }
}

variable "integration_role_arn" {
  description = "検証の role（`<常駐の project>-sandbox-ci-integration`）の ARN。複製の ci_role_arns.apply に渡し、複製の workload root の state と lock file と apply の出力の Bucket へ書けるようにする。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[a-z0-9]+-sandbox-ci-integration$", var.integration_role_arn))
    error_message = "integration_role_arn は path を持たない検証の role（<project>-sandbox-ci-integration）の ARN にしてください。"
  }
}

variable "permissions_boundary_arn" {
  description = "複製の空の role に付ける全拒否の permissions boundary（`<常駐の project>-sandbox-ci-integration-boundary`）の ARN。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:policy/[a-z0-9]+-sandbox-ci-integration-boundary$", var.permissions_boundary_arn))
    error_message = "permissions_boundary_arn は path を持たない <project>-sandbox-ci-integration-boundary の customer managed policy の ARN にしてください。"
  }
}

variable "region" {
  description = "複製を作る region。検証の driver が、検証の器の env の region を渡す。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.region))
    error_message = "region はリージョンの名前（例: ap-northeast-1）にしてください。"
  }
}
