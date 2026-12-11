variable "name_prefix" {
  description = "role の名前の前半。role 名は `<name_prefix>-ci-<役割>` になる。"
  type        = string

  # 最初の `-` の前を project として tag の key `<project>:bootstrap` を組む。
  validation {
    condition     = can(regex("^[a-z0-9]+-.+$", var.name_prefix))
    error_message = "name_prefix は `<project>-<env>` の形（project は英小文字と数字だけ、env は空でない）にしてください。"
  }
}

variable "env" {
  description = "GitHub の environment 名の前半。environment 名は `<env>-<役割>` になる。"
  type        = string
}

variable "github" {
  description = "role を assume してよい GitHub のリポジトリの名前と、変わらない数値の ID。"
  type = object({
    owner         = string
    owner_id      = string
    repository    = string
    repository_id = string
  })
}

variable "state_bucket_arn" {
  description = "state Bucket の ARN。S3 の Action の Resource をこの Bucket と、その state の key に絞る。"
  type        = string
}

variable "state_key_arn" {
  description = "state の鍵の ARN。plan と apply-identity の鍵の Action と、apply の role の鍵の Deny の Resource をこの鍵に絞る。"
  type        = string
}

variable "output_key_arn" {
  description = "plan と apply の出力の鍵の ARN。plan と apply-identity の鍵の Action と、apply の role の鍵の Deny の Resource をこの鍵に絞る。"
  type        = string
}

variable "plan_output_bucket_arn" {
  description = "plan の出力の Bucket の ARN。plan の role の書き込みと、Bucket の設定の Resource をこの Bucket に絞る。"
  type        = string
}

variable "apply_output_bucket_arn" {
  description = "workload root の apply の出力の Bucket の ARN。apply-identity の作成と設定、plan の読み取り、apply の書き込みの Resource をこの Bucket に絞る。"
  type        = string
}

variable "break_glass_arns" {
  description = "break-glass の IAM user・group・role の ARN。apply の role の Deny と、管理アカウントの plan と apply-identity の role の読み取りの Resource に使う。"
  type        = list(string)
}

variable "bootstrap_read_role" {
  description = "メンバーの立ち上げの読み取りの role の名前と path。管理アカウントでだけ渡す。"
  type = object({
    name = string
    path = string
  })
  default = null
}

variable "bootstrap_member_account_ids" {
  description = "立ち上げの中のメンバーアカウントの、env から ID への対応。管理アカウントでだけ空でない。"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "identity_center_instance_arn" {
  description = "IAM Identity Center のインスタンスの ARN。管理アカウントでだけ渡す。null なら Identity Center の権限を置かない。"
  type        = string
  default     = null
}

variable "identity_center_member_account_ids" {
  description = "Identity Center の割当の Resource に加えるメンバーアカウントの、env から ID への対応。identity_center_instance_arn を渡すときだけ空でない。"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "ec2_report" {
  description = "EC2 の account status report の Bucket と role の ARN と、鍵の alias の名前。管理アカウントでだけ渡す。null なら report の権限と Deny を置かない。"
  type = object({
    bucket_arn     = string
    role_arn       = string
    key_alias_name = string
  })
  default = null
}

variable "management_account_id" {
  description = "管理アカウントの ID。メンバーアカウントで、共有のアカウントの ID の一覧の parameter を完全な ARN で読む。null なら読みを与えない。"
  type        = string
  default     = null
}

variable "log_archive_account_id" {
  description = "log-archive のアカウントの ID。null なら、その鍵の DescribeKey と、security の GuardDuty の finding の書き出し先（log-archive の GuardDuty の受けの Bucket）の S3 の権限を与えない。"
  type        = string
  default     = null
}

variable "replica_prefixes" {
  description = "実環境テストの複製を作る usecase と、その複製の名前の接頭辞の対応（deployment-identity/ADR-0201 決定23）。検証の role と掃除の role と Config の検証の role（同 決定25）の Allow の Resource と、掃除の role の鍵の tag の条件を、この接頭辞から組む。"
  type        = map(string)
  nullable    = false

  validation {
    condition     = length(var.replica_prefixes) > 0 && alltrue([for u, p in var.replica_prefixes : can(regex("^[a-z][a-z0-9-]{0,63}$", u)) && can(regex("^[a-z]{2,8}$", p))])
    error_message = "replica_prefixes は空にせず、key は usecase の名前、値は英小文字2〜8文字の接頭辞にしてください。"
  }

  validation {
    condition     = alltrue([for u in ["state-backend", "audit-evidence", "account-baseline", "private-aws-access", "image-registry", "ops-notification", "security-tooling"] : contains(keys(var.replica_prefixes), u)])
    error_message = "replica_prefixes は、state-backend と audit-evidence と account-baseline と private-aws-access と image-registry と ops-notification と security-tooling の接頭辞を持たせてください。検証の role と掃除の role と Config の検証の role の文は、その複製の名前から組みます。"
  }

  # 同じ接頭辞と、片方が他方の前方一致になる接頭辞は、usecase の名前の空間を重ねる。
  validation {
    condition     = alltrue([for ka, a in var.replica_prefixes : alltrue([for kb, b in var.replica_prefixes : ka == kb || !startswith(a, b)])])
    error_message = "replica_prefixes の接頭辞は、互いの前方一致にしないでください（同じ値も受けません）。"
  }
}
