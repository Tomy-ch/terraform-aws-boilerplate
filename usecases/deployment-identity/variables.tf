variable "project" {
  description = "AWS 資源の名前の先頭に置くプロジェクトの token。role 名は `<project>-<env>-ci-<役割>` になる。"
  type        = string

  # ハイフンを許すと `<project>-<env>` の境目を名前から読めなくなる。
  validation {
    condition     = can(regex("^[a-z0-9]+$", var.project))
    error_message = "project は英小文字と数字だけにしてください。"
  }

  # 複製を作る usecase の接頭辞は、検証の role が作る複製の名前の空間で、常駐の名前と重ねない
  # （deployment-identity/ADR-0201 決定23）。
  validation {
    condition     = alltrue([for p in values(local.replica_prefixes) : !startswith(var.project, p)])
    error_message = "project は、実環境テストの複製の名前の接頭辞（${join("・", sort(values(local.replica_prefixes)))}）で始めないでください。"
  }

  # 最も長い role 名 `<project>-log-archive-ci-unlock-identity` を IAM の上限の64文字に収める。
  validation {
    condition     = length(var.project) <= 33
    error_message = "project は33文字以内にしてください。"
  }
}

variable "env" {
  description = "role を置くアカウントの env の token。管理アカウントは `admin`、統制のメンバーアカウントは `security` と `log-archive`。GitHub の environment 名は `<env>-<役割>` になる。役割はこのユースケースの README の role の表が持つ。"
  type        = string

  validation {
    condition     = contains(["dev", "stg", "prd", "sandbox", "admin", "security", "log-archive"], var.env)
    error_message = "env は dev / stg / prd / sandbox / admin / security / log-archive のいずれかにしてください。"
  }
}

variable "github" {
  description = "role を assume してよい GitHub のリポジトリ。所有者とリポジトリの名前と、変わらない数値の ID（`gh api repos/<owner>/<repo> --jq '.owner.id, .id'`）を受ける。"
  type = object({
    owner         = string
    owner_id      = string
    repository    = string
    repository_id = string
  })

  # 信頼条件の sub に `*` `?` `:` が入らないよう、GitHub が名前に許す文字に限る。
  validation {
    condition     = length(var.github.owner) <= 39 && can(regex("^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$", var.github.owner))
    error_message = "github.owner は英数字とハイフンだけの39文字以内で、先頭と末尾を英数字にしてください。"
  }

  validation {
    condition     = length(var.github.repository) <= 100 && can(regex("^[A-Za-z0-9._-]+$", var.github.repository))
    error_message = "github.repository は英数字・ピリオド・アンダースコア・ハイフンだけの100文字以内にしてください。"
  }

  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.github.owner_id)) && can(regex("^[1-9][0-9]*$", var.github.repository_id))
    error_message = "github.owner_id と github.repository_id は、0 で始まらない数字の文字列にしてください。"
  }
}

variable "state_bucket_arn" {
  description = "このアカウントの state Bucket の ARN（`state-backend` の `bucket_arn`）。CI の role の S3 の Action をこの Bucket と state の key に絞る。"
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]*[a-z0-9]$", var.state_bucket_arn))
    error_message = "state_bucket_arn は S3 Bucket の ARN（arn:<partition>:s3:::<bucket>）にしてください。"
  }
}

variable "state_key_arn" {
  description = "このアカウントの state の鍵の ARN（`state-backend` の `state_key_arn`）。plan と apply-identity の role の鍵の Action と、apply の role の鍵の Deny をこの鍵に絞る。"
  type        = string

  # 多リージョンの鍵（mrk-）を受けないのは、modules/kms が多リージョンの鍵を作らないからである。
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.state_key_arn))
    error_message = "state_key_arn は KMS の鍵の ARN（arn:<partition>:kms:<region>:<account>:key/<key-id>）にしてください。alias の ARN と多リージョンの鍵は受けません。"
  }
}

variable "output_key_arn" {
  description = "このアカウントの plan と apply の出力の鍵の ARN（`state-backend` の `output_key_arn`）。plan と apply-identity の role の鍵の Action と、apply の role の鍵の Deny をこの鍵に絞る。"
  type        = string

  # 多リージョンの鍵（mrk-）を受けないのは、modules/kms が多リージョンの鍵を作らないからである。
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.output_key_arn))
    error_message = "output_key_arn は KMS の鍵の ARN（arn:<partition>:kms:<region>:<account>:key/<key-id>）にしてください。alias の ARN と多リージョンの鍵は受けません。"
  }
}

variable "plan_output_bucket_arn" {
  description = "このアカウントの plan の出力の Bucket の ARN（`state-backend` の `plan_output_bucket_arn`）。plan の role の書き込みと、Bucket の設定の Action をこの Bucket に絞る。"
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]*-[0-9]{12}-[a-z0-9-]+-an$", var.plan_output_bucket_arn))
    error_message = "plan_output_bucket_arn は account-regional の S3 Bucket の ARN（arn:<partition>:s3:::<bucket>-<account>-<region>-an）にしてください。"
  }
}

variable "apply_output_bucket_arn" {
  description = "このアカウントの workload root の apply の出力の Bucket の ARN（`state-backend` の `apply_output_bucket_arn`）。apply-identity の role の作成と設定の Action と、plan の role の読み取りと、apply の role の書き込みをこの Bucket に絞る。"
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]*-[0-9]{12}-[a-z0-9-]+-an$", var.apply_output_bucket_arn))
    error_message = "apply_output_bucket_arn は account-regional の S3 Bucket の ARN（arn:<partition>:s3:::<bucket>-<account>-<region>-an）にしてください。"
  }
}

variable "break_glass_arns" {
  description = "このアカウントの break-glass の IAM user・group・role の ARN（`organization-baseline` の `break_glass_arns`）。apply の role はこれらへのすべての Action を拒む。管理アカウント（`admin`）では、apply-identity の role の break-glass の作成と設定、plan の role の読み取りの Resource にもなる。"
  type        = list(string)

  validation {
    condition     = length(var.break_glass_arns) > 0 && length(var.break_glass_arns) <= 4 && alltrue([for a in var.break_glass_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:((user|role)/break-glass/[A-Za-z0-9+=,.@_-]{1,64}|group/break-glass/[A-Za-z0-9+=,.@_-]{1,128})$", a))])
    error_message = "break_glass_arns は、path が /break-glass/ の IAM user・group・role の ARN（名前は IAM の上限の長さまで）の、1つ以上4つ以下の一覧にしてください。"
  }
}

variable "bootstrap_read_role" {
  description = "メンバーアカウントの立ち上げの plan に使う読み取りの role の名前と path（`organization-baseline` の `bootstrap_read_role`）。管理アカウント（`admin`）でだけ渡す。apply-identity の role の、その role を配る StackSet の作成と更新、plan の role のその StackSet の読み取りと、その role の引き受けの Resource になる。"
  type = object({
    name = string
    path = string
  })
  default = null

  # 名前は StackSet の名前にもなるので、IAM と StackSet の両方が許す名前に限る。
  validation {
    condition     = var.bootstrap_read_role == null || (can(regex("^[A-Za-z][-A-Za-z0-9]{0,63}$", var.bootstrap_read_role.name)) && can(regex("^/[A-Za-z0-9+=,.@_-]{1,64}/$", var.bootstrap_read_role.path)))
    error_message = "bootstrap_read_role の name は英字で始まり英数字とハイフンだけの64文字以内に、path は / で挟んだ64文字以内の1段の path にしてください。"
  }
}

variable "bootstrap_member_account_ids" {
  description = "立ち上げの中のメンバーアカウントの、env から ID への対応（`organization-baseline` の `bootstrapping_account_ids`）。管理アカウント（`admin`）でだけ渡す。apply-identity の role はそのアカウントの `OrganizationAccountAccessRole` を、plan の role はそのアカウントの `bootstrap_read_role` を引き受けられる。"
  type        = map(string)
  default     = {}
  nullable    = false

  validation {
    condition     = alltrue([for k, v in var.bootstrap_member_account_ids : contains(["dev", "stg", "prd", "sandbox", "security", "log-archive"], k) && can(regex("^[0-9]{12}$", v))])
    error_message = "bootstrap_member_account_ids は、メンバーの env（dev / stg / prd / sandbox / security / log-archive）から12桁のアカウント ID への対応にしてください。"
  }
}

variable "identity_center_instance_arn" {
  description = "IAM Identity Center のインスタンスの ARN（`organization-baseline` の `identity_center_instance_arn`）。管理アカウント（`admin`）でだけ渡す。`null` なら Identity Center の権限を置かない。渡すと、plan と apply-identity の role に permission set・付与・割当の読み取りを、apply-identity の role にその作成と設定と、管理アカウントの Identity Center の role への書き込みを許す。"
  type        = string
  default     = null

  validation {
    condition     = var.identity_center_instance_arn == null || can(regex("^arn:aws[a-z-]*:sso:::instance/(sso)?ins-[a-zA-Z0-9.-]{16}$", var.identity_center_instance_arn))
    error_message = "identity_center_instance_arn は IAM Identity Center のインスタンスの ARN（arn:<partition>:sso:::instance/ssoins-<16文字>）にしてください。"
  }
}

variable "ec2_report" {
  description = "EC2 の account status report の Bucket と role の ARN と、鍵の alias の名前（`organization-baseline` の `ec2_report`）。管理アカウント（`admin`）でだけ渡す。`null` なら report の権限を置かない。渡すと、apply-identity の role に Bucket・鍵・role の作成と設定と鍵の alias の作成を、plan と apply-identity の role に Bucket と role の読み取りを許し、apply の role と permissions boundary に Bucket・object・role へのすべての Action を拒ませる。"
  type = object({
    bucket_arn     = string
    role_arn       = string
    key_alias_name = string
  })
  default = null

  validation {
    condition = var.ec2_report == null || (
      can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", try(var.ec2_report.bucket_arn, "")))
      && can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", try(var.ec2_report.role_arn, "")))
      && can(regex("^alias/[A-Za-z0-9/_-]+$", try(var.ec2_report.key_alias_name, "")))
    )
    error_message = "ec2_report は、S3 Bucket の ARN（arn:<partition>:s3:::<bucket>）、wildcard を含まない IAM role の ARN、alias/ で始まる鍵の alias の名前にしてください。"
  }
}

variable "identity_center_member_account_ids" {
  description = "メンバーアカウントの env から ID への対応（`organization-baseline` の `account_ids`）。`identity_center_instance_arn` を渡すときだけ空でない値を渡せる。Identity Center の割当の Resource を、管理アカウントとこのアカウントに限る。"
  type        = map(string)
  default     = {}
  nullable    = false

  validation {
    condition     = alltrue([for k, v in var.identity_center_member_account_ids : contains(["dev", "stg", "prd", "sandbox", "security", "log-archive"], k) && can(regex("^[0-9]{12}$", v))])
    error_message = "identity_center_member_account_ids は、メンバーの env（dev / stg / prd / sandbox / security / log-archive）から12桁のアカウント ID への対応にしてください。"
  }
}

variable "management_account_id" {
  description = "管理アカウントの ID。メンバーアカウント（env が `admin` でない）の identity root が、組織の data source（DescribeOrganization）で読んで渡す。workload の plan と apply の role と apply-identity の role に、管理アカウントが RAM で共有するアカウントの ID の一覧の parameter の、完全な ARN の `ssm:GetParameter` を与える（repository-wide/ADR-0605 決定5）。null なら与えない。管理アカウントでは渡さない。"
  type        = string
  default     = null

  validation {
    condition     = var.management_account_id == null || can(regex("^[0-9]{12}$", var.management_account_id))
    error_message = "management_account_id は12桁のアカウント ID にしてください。"
  }

  validation {
    condition     = var.env != "admin" || var.management_account_id == null
    error_message = "management_account_id は管理アカウント（env が admin）では渡さないでください。"
  }
}

variable "log_archive_account_id" {
  description = "log-archive のアカウントの ID（`organization-baseline` の `account_ids` の `log-archive`）。workload の plan と apply の role に、そのアカウントの鍵の `kms:DescribeKey` を与える。account-baseline が Config の配信先の鍵の ARN を、security では security-tooling が組織の trail の配信先の鍵の ARN を、alias の ARN から引くためである。null なら与えない。"
  type        = string
  default     = null

  validation {
    condition     = var.log_archive_account_id == null || can(regex("^[0-9]{12}$", var.log_archive_account_id))
    error_message = "log_archive_account_id は12桁のアカウント ID にしてください。"
  }
}
