variable "regions" {
  description = "書き出し先を置くリージョンの集合。委任管理者の detector が在るリージョン（modules/default-regions の used_by_partition）。"
  type        = set(string)
  nullable    = false

  validation {
    condition     = length(var.regions) > 0 && alltrue([for r in var.regions : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", r))])
    error_message = "regions は、リージョンの名前を1つ以上持つ集合にしてください。"
  }
}

variable "bucket_name" {
  description = "書き出し先の Bucket の名前（log-archive の audit-evidence の GuardDuty の受けの Bucket）。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.bucket_name))
    error_message = "bucket_name は S3 の Bucket の名前にしてください。"
  }
}

variable "kms_key_arn" {
  description = "書き出しの暗号化に使う鍵の ARN（audit-evidence の証跡の鍵）。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.kms_key_arn))
    error_message = "kms_key_arn は KMS の鍵の ARN（arn:<partition>:kms:<region>:<account>:key/<key-id>）にしてください。alias の ARN は受けません。"
  }
}
