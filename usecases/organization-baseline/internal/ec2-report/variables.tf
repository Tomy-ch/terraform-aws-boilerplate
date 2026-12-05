variable "project" {
  description = "Bucket・鍵の alias・role の名前の先頭に置くプロジェクトの token。permission set の名前 `<project>-organization-admin` と同じ token にする。"
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]+$", var.project)) && length(var.project) <= 13
    error_message = "project は英小文字と数字だけの13文字以内にしてください。"
  }
}

variable "manage_role_arn" {
  description = "Bucket と role を作る管理アカウントの CI の role の ARN（`deployment-identity` の `ec2_report_manage_role_arn`）。Bucket と role の作成を、この値が決まった後に行う。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.manage_role_arn))
    error_message = "manage_role_arn は IAM の role の ARN にしてください。"
  }
}
