variable "name" {
  description = "Bucket 名の前半で、role と alarm の名前の先頭。module が Bucket 名に `-<account_id>-<region>-an` を付ける。"
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", var.name))
    error_message = "name は英小文字・数字・ハイフンだけで、先頭と末尾は英小文字か数字にしてください。"
  }

  validation {
    condition     = !anytrue([for p in ["xn--", "sthree-", "amzn-s3-demo-"] : startswith(var.name, p)])
    error_message = "name を S3 が予約している接頭辞（xn--、sthree-、amzn-s3-demo-）で始めないでください。"
  }
}

variable "kms_key_arn" {
  description = "受けの Bucket の既定の暗号化と、replica の暗号化に使う KMS の鍵（証跡の鍵）の ARN。Bucket と同じ partition・リージョン・アカウントの鍵にする。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.kms_key_arn))
    error_message = "kms_key_arn は KMS の鍵の ARN（arn:<partition>:kms:<region>:<account>:key/<key-id>）にしてください。alias の ARN と多リージョンの鍵は受けません。"
  }
}

variable "vault_bucket_name" {
  description = "複製先の保管庫の Bucket の名前。受けの Bucket と同じアカウントとリージョンの Bucket にする。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.vault_bucket_name))
    error_message = "vault_bucket_name は S3 の Bucket の名前にしてください。"
  }
}

variable "config_source_accounts" {
  description = "AWS Config が配信するアカウントの ID。Config の受けの Bucket のときに1件以上を渡し、GuardDuty の受けの Bucket のときは渡さない（guardduty とちょうど一方）。"
  type        = set(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for a in var.config_source_accounts : can(regex("^[0-9]{12}$", a))])
    error_message = "config_source_accounts は12桁のアカウントの ID にしてください。"
  }
}

variable "guardduty" {
  description = "GuardDuty の受けの Bucket のときに渡す、finding を書き出す委任管理者のアカウントの ID、リージョンの名前から detector の ID への map、folder を書く role（log-archive の CI の apply の role）の ARN。config_source_accounts とちょうど一方。"
  type = object({
    account_id             = string
    detectors              = map(string)
    folder_writer_role_arn = string
  })
  default = null

  validation {
    condition     = var.guardduty == null || can(regex("^[0-9]{12}$", var.guardduty.account_id))
    error_message = "guardduty.account_id は12桁のアカウントの ID にしてください。"
  }

  # detector の ID の長さは GuardDuty API Reference「GetDetector」の DetectorId の制約。
  validation {
    condition     = var.guardduty == null || (try(length(var.guardduty.detectors), 0) > 0 && alltrue([for r, id in try(var.guardduty.detectors, {}) : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", r)) && can(regex("^[A-Za-z0-9]{1,300}$", id))]))
    error_message = "guardduty.detectors は、リージョンの名前（例: ap-northeast-1）から detector の ID（英数字の 1-300 文字）への1件以上の map にしてください。"
  }

  validation {
    condition     = var.guardduty == null || can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]+$", var.guardduty.folder_writer_role_arn))
    error_message = "guardduty.folder_writer_role_arn は IAM の role の ARN（path を持たない arn:<partition>:iam::<account>:role/<name>）にしてください。"
  }
}

variable "force_destroy" {
  description = "destroy のとき、object を消してから Bucket を消すか。"
  type        = bool
  nullable    = false
}

variable "permissions_boundary_arn" {
  description = "複製の role と Batch Replication の role に付ける permissions boundary の customer managed policy の ARN。この module と同じアカウントの policy にする。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:policy/[A-Za-z0-9+=,.@_/-]+$", var.permissions_boundary_arn))
    error_message = "permissions_boundary_arn は customer managed policy の ARN（arn:<partition>:iam::<account>:policy/<name>）にしてください。AWS managed policy は受けません。"
  }
}

variable "access_log_source_name" {
  description = "S3 のサーバーアクセスログの delivery source の名前。受け口の Log Group の resource policy が同じ名前を名指す。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,60}$", var.access_log_source_name))
    error_message = "access_log_source_name は英数字・_・- だけで 1-60 文字にしてください。"
  }
}

variable "access_log_destination_arn" {
  description = "サーバーアクセスログの配送の宛先（delivery destination）の ARN。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:logs:[a-z0-9-]+:[0-9]{12}:delivery-destination:[A-Za-z0-9_-]{1,60}$", var.access_log_destination_arn))
    error_message = "access_log_destination_arn は CloudWatch Logs の delivery destination の ARN にしてください。"
  }
}

variable "notify_topic_arn" {
  description = "複製の失敗と滞りの alarm を通知する SNS の Topic の ARN。Bucket と同じアカウントとリージョンの Topic にする。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}$", var.notify_topic_arn))
    error_message = "notify_topic_arn は SNS の Topic の ARN にしてください。FIFO の Topic は受けません。"
  }
}
