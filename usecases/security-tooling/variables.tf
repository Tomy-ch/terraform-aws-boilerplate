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

variable "archive" {
  description = "組織の trail の配信先。log-archive のアカウントの audit-evidence の出力 bucket_name と kms_key_arn の値。kms_key_arn は key の ARN にする（CloudTrail は key の ARN を返すので、alias の ARN を渡すと plan に差分が残り続ける）。"
  type = object({
    bucket_name = string
    kms_key_arn = string
  })
  nullable = false

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.archive.bucket_name))
    error_message = "archive.bucket_name は S3 の Bucket の名前にしてください。"
  }

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.archive.kms_key_arn))
    error_message = "archive.kms_key_arn は KMS の鍵の ARN（arn:<partition>:kms:<region>:<account>:key/<key-id>）にしてください。alias の ARN と多リージョンの鍵は受けません。"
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

variable "notify_topic_arn" {
  description = "break-glass・root・sts:AssumeRoot の使用の alarm の通知先。security のアカウントの ops-notification の出力 topic_arn の値。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}$", var.notify_topic_arn))
    error_message = "notify_topic_arn は SNS の Topic の ARN（arn:<partition>:sns:<region>:<account>:<name>）にしてください。FIFO の Topic は受けません。"
  }
}
