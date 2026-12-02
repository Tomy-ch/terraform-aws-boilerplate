variable "project" {
  description = "プロジェクトの識別子。組織の trail の名前（<project>-organization）と、security のアカウントに作る構成物の名前（<project>-security-sec-cloudtrail-logs）を組む。"
  type        = string
  nullable    = false

  # IAM の role の名前は64文字まで。<project>-security-sec-cloudtrail-logs の固定部は 29 文字。
  validation {
    condition     = can(regex("^[a-z0-9]{1,35}$", var.project))
    error_message = "project は英小文字と数字だけの 1-35 文字にしてください。"
  }
}

variable "permissions_boundary_arn" {
  description = "このユースケースが作る IAM role のすべてに付ける permissions boundary の customer managed policy の ARN。同じアカウントの policy にする。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:policy/[A-Za-z0-9+=,.@_/-]+$", var.permissions_boundary_arn))
    error_message = "permissions_boundary_arn は customer managed policy の ARN（arn:<partition>:iam::<account>:policy/<name>）にしてください。AWS managed policy は受けません。"
  }
}

variable "log_retention_days" {
  description = "組織の trail を受ける CloudWatch Logs の Log Group の保持日数。"
  type        = number
  nullable    = false

  validation {
    condition     = contains([365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days は 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653 のいずれかにしてください。"
  }
}
