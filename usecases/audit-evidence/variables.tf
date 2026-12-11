variable "project" {
  description = "AWS 資源の名前の先頭に置くプロジェクトの token。保管の Bucket 名は `<project>-<env>-audit-<account_id>-<region>-an`、Config の受けの Bucket 名は `<project>-<env>-audit-cfg-<account_id>-<region>-an` になる。Bucket 名は63文字までなので、log-archive の ap-northeast-1 では、受けの Bucket を作るとき project は10字まで、作らないとき14字まで。"
  type        = string

  # ハイフンを許すと `<project>-<env>` の境目を名前から読めなくなる。
  validation {
    condition     = can(regex("^[a-z0-9]+$", var.project))
    error_message = "project は英小文字と数字だけにしてください。"
  }
}

variable "env" {
  description = "置くアカウントの env の token。組織の証跡を保管するログ保管のアカウントは `log-archive`、検証は `sandbox`。log-archive は保持を COMPLIANCE で、sandbox は GOVERNANCE の1日で掛ける。"
  type        = string

  validation {
    condition     = contains(["log-archive", "sandbox"], var.env)
    error_message = "env は log-archive か sandbox にしてください。"
  }
}

variable "retention_days" {
  description = "証跡の各版を Object Lock でロックし、その後に失効させるまでの日数。log-archive では取り消せない（COMPLIANCE）。sandbox では使わず、1日で掛ける。"
  type        = number
  nullable    = false

  # 範囲の根拠は audit-evidence/ADR-0101 決定3。
  validation {
    condition     = var.retention_days >= 365 && var.retention_days <= 3653 && floor(var.retention_days) == var.retention_days
    error_message = "retention_days は 365 以上 3653 以下の整数にしてください。"
  }
}

variable "writers" {
  description = "証跡を書き込むサービス。cloudtrail_organization_trail は組織の trail（名前・所有する管理アカウントの ID・trail を作るアカウントの ID・組織の ID・リージョン）、config_source_accounts は AWS Config が配信するアカウントの ID で、1件以上のとき Config の受けの Bucket と保管庫への複製を置く。guardduty は finding を export する GuardDuty の委任管理者のアカウントの ID と、リージョンごとの detector の ID。Bucket Policy と鍵の Key Policy の文は module が組む。"
  type = object({
    cloudtrail_organization_trail = object({
      trail_name         = string
      owner_account_id   = string
      creator_account_id = string
      organization_id    = string
      region             = string
    })
    config_source_accounts = optional(set(string), [])
    guardduty = optional(object({
      account_id = string
      detectors  = map(string)
    }))
  })
  nullable = false

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{1,126}[A-Za-z0-9]$", var.writers.cloudtrail_organization_trail.trail_name)) && !can(regex("[._-][._-]", var.writers.cloudtrail_organization_trail.trail_name)) && !can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$", var.writers.cloudtrail_organization_trail.trail_name))
    error_message = "writers.cloudtrail_organization_trail.trail_name は CloudTrail の trail の名前（英数字で始まり英数字で終わる 3-128 文字の英数字・.・_・-。記号を連ねず、IP アドレスの形にしない）にしてください。"
  }

  validation {
    condition     = can(regex("^[0-9]{12}$", var.writers.cloudtrail_organization_trail.owner_account_id))
    error_message = "writers.cloudtrail_organization_trail.owner_account_id は12桁のアカウントの ID にしてください。"
  }

  validation {
    condition     = can(regex("^[0-9]{12}$", var.writers.cloudtrail_organization_trail.creator_account_id))
    error_message = "writers.cloudtrail_organization_trail.creator_account_id は12桁のアカウントの ID にしてください。"
  }

  validation {
    condition     = can(regex("^o-[a-z0-9]{10,32}$", var.writers.cloudtrail_organization_trail.organization_id))
    error_message = "writers.cloudtrail_organization_trail.organization_id は組織の ID（o-<10-32 文字の英小文字と数字>）にしてください。"
  }

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.writers.cloudtrail_organization_trail.region))
    error_message = "writers.cloudtrail_organization_trail.region はリージョンの名前（例: ap-northeast-1）にしてください。"
  }

  validation {
    condition     = alltrue([for a in var.writers.config_source_accounts : can(regex("^[0-9]{12}$", a))])
    error_message = "writers.config_source_accounts は12桁のアカウントの ID にしてください。"
  }

  validation {
    condition     = alltrue([for g in var.writers.guardduty == null ? [] : [var.writers.guardduty] : can(regex("^[0-9]{12}$", g.account_id))])
    error_message = "writers.guardduty.account_id は12桁のアカウントの ID にしてください。"
  }

  # detector の ID の長さは GuardDuty API Reference「GetDetector」の DetectorId の制約。
  validation {
    condition     = alltrue([for g in var.writers.guardduty == null ? [] : [var.writers.guardduty] : try(length(g.detectors), 0) > 0 && alltrue([for r, id in coalesce(g.detectors, {}) : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", r)) && can(regex("^[A-Za-z0-9]{1,300}$", id))])])
    error_message = "writers.guardduty.detectors は、リージョンの名前（例: ap-northeast-1）から detector の ID（英数字の 1-300 文字）への1件以上の map にしてください。"
  }
}

variable "access_log_retention_days" {
  description = "S3 のサーバーアクセスログの Log Group の保持日数。"
  type        = number
  nullable    = false

  validation {
    condition     = contains([365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.access_log_retention_days)
    error_message = "access_log_retention_days は 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653 のいずれかにしてください。"
  }
}

variable "notify_topic_arn" {
  description = "配信の途絶の alarm を通知する SNS の Topic の ARN。同じアカウントとリージョンの Topic（ops-notification）にする。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}$", var.notify_topic_arn))
    error_message = "notify_topic_arn は SNS の Topic の ARN にしてください。FIFO の Topic は受けません。"
  }
}

variable "permissions_boundary_arn" {
  description = "Config の複製の role と Batch Replication の role に付ける permissions boundary の customer managed policy の ARN。deployment-identity の出力 permissions_boundary_arns[\"audit-evidence\"] を渡す。writers.config_source_accounts が空のときは role を作らないので使わないが、同じ形の値を渡す。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:policy/[A-Za-z0-9+=,.@_/-]+$", var.permissions_boundary_arn))
    error_message = "permissions_boundary_arn は customer managed policy の ARN（arn:<partition>:iam::<account>:policy/<name>）にしてください。AWS managed policy は受けません。"
  }
}

variable "audit_reader_account_id" {
  description = "証跡を読む調査用の role（<project>-security-sec-audit-reader。security-tooling の公開契約）を持つ security のアカウントの ID。その role の ARN を名前から組み、保管庫の Bucket Policy と証跡の鍵の Key Policy に完全一致で名指して、保管庫の一覧と AWSLogs/ の下の読み取りと、S3 を経た復号だけを許す。null なら読み手を置かない。"
  type        = string
  default     = null

  validation {
    condition     = var.audit_reader_account_id == null || can(regex("^[0-9]{12}$", var.audit_reader_account_id))
    error_message = "audit_reader_account_id は null か、12 桁のアカウントの ID にしてください。"
  }
}
