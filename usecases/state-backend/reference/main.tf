provider "aws" {
  region = "ap-northeast-1"
}

module "state_backend" {
  source = "../"

  project                                 = "tabp"
  env                                     = "admin"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan"
    apply           = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply"
    apply_identity  = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply-identity"
    unlock_identity = "arn:aws:iam::123456789012:role/tabp-admin-ci-unlock-identity"
    unlock          = "arn:aws:iam::123456789012:role/tabp-admin-ci-unlock"
  }
}

provider "aws" {
  alias  = "security"
  region = "ap-northeast-1"
}

module "state_backend_security" {
  source = "../"
  providers = {
    aws = aws.security
  }

  project                                 = "tabp"
  env                                     = "security"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = "arn:aws:iam::111111111111:role/tabp-security-ci-plan"
    apply           = "arn:aws:iam::111111111111:role/tabp-security-ci-apply"
    apply_identity  = "arn:aws:iam::111111111111:role/tabp-security-ci-apply-identity"
    unlock_identity = "arn:aws:iam::111111111111:role/tabp-security-ci-unlock-identity"
    unlock          = "arn:aws:iam::111111111111:role/tabp-security-ci-unlock"
  }
}

provider "aws" {
  alias  = "log_archive"
  region = "ap-northeast-1"
}

module "state_backend_log_archive" {
  source = "../"
  providers = {
    aws = aws.log_archive
  }

  project                                 = "tabp"
  env                                     = "log-archive"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-plan"
    apply           = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-apply"
    apply_identity  = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-apply-identity"
    unlock_identity = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-unlock-identity"
    unlock          = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-unlock"
  }
}

provider "aws" {
  alias  = "sandbox"
  region = "ap-northeast-1"
}

module "state_backend_sandbox" {
  source = "../"
  providers = {
    aws = aws.sandbox
  }

  project                                 = "tabp"
  env                                     = "sandbox"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-plan"
    apply           = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-apply"
    apply_identity  = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-apply-identity"
    unlock_identity = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-unlock-identity"
    unlock          = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-unlock"
  }
}

provider "aws" {
  alias  = "dev"
  region = "ap-northeast-1"
}

module "state_backend_dev" {
  source = "../"
  providers = {
    aws = aws.dev
  }

  project                                 = "tabp"
  env                                     = "dev"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = "arn:aws:iam::444444444444:role/tabp-dev-ci-plan"
    apply           = "arn:aws:iam::444444444444:role/tabp-dev-ci-apply"
    apply_identity  = "arn:aws:iam::444444444444:role/tabp-dev-ci-apply-identity"
    unlock_identity = "arn:aws:iam::444444444444:role/tabp-dev-ci-unlock-identity"
    unlock          = "arn:aws:iam::444444444444:role/tabp-dev-ci-unlock"
  }
}

provider "aws" {
  alias  = "stg"
  region = "ap-northeast-1"
}

module "state_backend_stg" {
  source = "../"
  providers = {
    aws = aws.stg
  }

  project                                 = "tabp"
  env                                     = "stg"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = "arn:aws:iam::555555555555:role/tabp-stg-ci-plan"
    apply           = "arn:aws:iam::555555555555:role/tabp-stg-ci-apply"
    apply_identity  = "arn:aws:iam::555555555555:role/tabp-stg-ci-apply-identity"
    unlock_identity = "arn:aws:iam::555555555555:role/tabp-stg-ci-unlock-identity"
    unlock          = "arn:aws:iam::555555555555:role/tabp-stg-ci-unlock"
  }
}

provider "aws" {
  alias  = "prd"
  region = "ap-northeast-1"
}

module "state_backend_prd" {
  source = "../"
  providers = {
    aws = aws.prd
  }

  project                                 = "tabp"
  env                                     = "prd"
  state_noncurrent_version_retention_days = 90
  output_reader_permission_set_name       = "tabp-terraform-plan"
  ci_role_arns = {
    plan            = "arn:aws:iam::666666666666:role/tabp-prd-ci-plan"
    apply           = "arn:aws:iam::666666666666:role/tabp-prd-ci-apply"
    apply_identity  = "arn:aws:iam::666666666666:role/tabp-prd-ci-apply-identity"
    unlock_identity = "arn:aws:iam::666666666666:role/tabp-prd-ci-unlock-identity"
    unlock          = "arn:aws:iam::666666666666:role/tabp-prd-ci-unlock"
  }
}
