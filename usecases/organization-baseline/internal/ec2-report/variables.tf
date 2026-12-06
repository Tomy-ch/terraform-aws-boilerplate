variable "project" {
  description = "Bucket・鍵の alias・role の名前の先頭に置くプロジェクトの token。permission set の名前 `<project>-organization-admin` と同じ token にする。"
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]+$", var.project)) && length(var.project) <= 13
    error_message = "project は英小文字と数字だけの13文字以内にしてください。"
  }
}

variable "manage_role_arn" {
  description = "Bucket・鍵・role を作る管理アカウントの CI の role の ARN（`deployment-identity` の `ec2_report_manage_role_arn`）。鍵の管理を許す2つの role の1つ。Bucket・鍵・role の作成を、この値が決まった後に行う。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.manage_role_arn))
    error_message = "manage_role_arn は IAM の role の ARN にしてください。"
  }
}

variable "break_glass_role_arn" {
  description = "管理アカウントの break-glass の role の ARN（`internal/break-glass` の `role_arn`）。鍵の管理を許す2つの role の1つ。Key Policy の書き込みを、この値が決まった後（role の作成の後）に行う。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.break_glass_role_arn))
    error_message = "break_glass_role_arn は IAM の role の ARN にしてください。"
  }
}

variable "plan_role_arn" {
  description = "管理アカウントの CI の plan の role の ARN（`deployment-identity` の `plan_role_arn`）。Key Policy が鍵の読み取りだけを許す。"
  type        = string
  nullable    = false

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.plan_role_arn))
    error_message = "plan_role_arn は IAM の role の ARN にしてください。"
  }
}

variable "bootstrap_executor_user_name" {
  description = "新しいアカウントの bootstrap で段4 の apply を実行する IAM user の名前（path を持たないもの）。値が在れば、鍵の Key Policy がこの user に鍵の管理を許す。段5 の最初の変更で null に戻す（docs/setup/bootstrap.md）。"
  type        = string
  default     = null

  validation {
    condition     = var.bootstrap_executor_user_name == null ? true : can(regex("^[A-Za-z0-9+=,.@_-]{1,64}$", var.bootstrap_executor_user_name))
    error_message = "bootstrap_executor_user_name は path を持たない IAM user の名前（英数字と +=,.@_- の64文字まで）にしてください。ARN は受けません。"
  }
}
