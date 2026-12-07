provider "aws" {
  region = "ap-northeast-1"
}

module "deployment_identity" {
  source = "../"

  project = "tabp"
  env     = "admin"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an"
  state_key_arn           = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn          = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn  = "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an"
  apply_output_bucket_arn = "arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an"
  break_glass_arns        = ["arn:aws:iam::123456789012:user/break-glass/break-glass-1", "arn:aws:iam::123456789012:user/break-glass/break-glass-2", "arn:aws:iam::123456789012:group/break-glass/break-glass", "arn:aws:iam::123456789012:role/break-glass/tabp-break-glass"]

  bootstrap_read_role          = { name = "tabp-bootstrap-read", path = "/bootstrap/" }
  bootstrap_member_account_ids = { security = "111111111111" }

  identity_center_instance_arn       = "arn:aws:sso:::instance/ssoins-0000000000000000"
  identity_center_member_account_ids = { security = "111111111111" }

  ec2_report = {
    bucket_arn     = "arn:aws:s3:::tabp-ec2-report-123456789012-ap-northeast-1-an"
    role_arn       = "arn:aws:iam::123456789012:role/ec2-report/tabp-ec2-report"
    key_alias_name = "alias/tabp-ec2-report"
  }
}

provider "aws" {
  alias  = "security"
  region = "ap-northeast-1"
}

module "deployment_identity_security" {
  source = "../"
  providers = {
    aws = aws.security
  }

  project = "tabp"
  env     = "security"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = "arn:aws:s3:::tabp-security-tfstate-111111111111-ap-northeast-1-an"
  state_key_arn           = "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn          = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn  = "arn:aws:s3:::tabp-security-tfplan-111111111111-ap-northeast-1-an"
  apply_output_bucket_arn = "arn:aws:s3:::tabp-security-tfapply-111111111111-ap-northeast-1-an"
  break_glass_arns        = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  management_account_id   = "123456789012"
}

provider "aws" {
  alias  = "log_archive"
  region = "ap-northeast-1"
}

module "deployment_identity_log_archive" {
  source = "../"
  providers = {
    aws = aws.log_archive
  }

  project = "tabp"
  env     = "log-archive"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = "arn:aws:s3:::tabp-log-archive-tfstate-222222222222-ap-northeast-1-an"
  state_key_arn           = "arn:aws:kms:ap-northeast-1:222222222222:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn          = "arn:aws:kms:ap-northeast-1:222222222222:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn  = "arn:aws:s3:::tabp-log-archive-tfplan-222222222222-ap-northeast-1-an"
  apply_output_bucket_arn = "arn:aws:s3:::tabp-log-archive-tfapply-222222222222-ap-northeast-1-an"
  break_glass_arns        = ["arn:aws:iam::222222222222:role/break-glass/tabp-break-glass"]
  management_account_id   = "123456789012"
}

# 検証の role と掃除の role は sandbox にだけ在る（deployment-identity/ADR-0201 決定23・24）。Policy Test の
# plan.deployment_identity_integration_role と plan.deployment_identity_cleanup_role が見る。
provider "aws" {
  alias  = "sandbox"
  region = "ap-northeast-1"
}

module "deployment_identity_sandbox" {
  source = "../"
  providers = {
    aws = aws.sandbox
  }

  project = "tabp"
  env     = "sandbox"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = "arn:aws:s3:::tabp-sandbox-tfstate-333333333333-ap-northeast-1-an"
  state_key_arn           = "arn:aws:kms:ap-northeast-1:333333333333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn          = "arn:aws:kms:ap-northeast-1:333333333333:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn  = "arn:aws:s3:::tabp-sandbox-tfplan-333333333333-ap-northeast-1-an"
  apply_output_bucket_arn = "arn:aws:s3:::tabp-sandbox-tfapply-333333333333-ap-northeast-1-an"
  break_glass_arns        = ["arn:aws:iam::333333333333:role/break-glass/tabp-break-glass"]
  management_account_id   = "123456789012"
}

# image-registry の policy と boundary は dev・stg・prd・sandbox にだけ在る（deployment-identity/ADR-0201 決定13・15・17）。
provider "aws" {
  alias  = "dev"
  region = "ap-northeast-1"
}

module "deployment_identity_dev" {
  source = "../"
  providers = {
    aws = aws.dev
  }

  project = "tabp"
  env     = "dev"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = "arn:aws:s3:::tabp-dev-tfstate-444444444444-ap-northeast-1-an"
  state_key_arn           = "arn:aws:kms:ap-northeast-1:444444444444:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn          = "arn:aws:kms:ap-northeast-1:444444444444:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn  = "arn:aws:s3:::tabp-dev-tfplan-444444444444-ap-northeast-1-an"
  apply_output_bucket_arn = "arn:aws:s3:::tabp-dev-tfapply-444444444444-ap-northeast-1-an"
  break_glass_arns        = ["arn:aws:iam::444444444444:role/break-glass/tabp-break-glass"]
  management_account_id   = "123456789012"
}

provider "aws" {
  alias  = "stg"
  region = "ap-northeast-1"
}

module "deployment_identity_stg" {
  source = "../"
  providers = {
    aws = aws.stg
  }

  project = "tabp"
  env     = "stg"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = "arn:aws:s3:::tabp-stg-tfstate-555555555555-ap-northeast-1-an"
  state_key_arn           = "arn:aws:kms:ap-northeast-1:555555555555:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn          = "arn:aws:kms:ap-northeast-1:555555555555:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn  = "arn:aws:s3:::tabp-stg-tfplan-555555555555-ap-northeast-1-an"
  apply_output_bucket_arn = "arn:aws:s3:::tabp-stg-tfapply-555555555555-ap-northeast-1-an"
  break_glass_arns        = ["arn:aws:iam::555555555555:role/break-glass/tabp-break-glass"]
  management_account_id   = "123456789012"
}

provider "aws" {
  alias  = "prd"
  region = "ap-northeast-1"
}

module "deployment_identity_prd" {
  source = "../"
  providers = {
    aws = aws.prd
  }

  project = "tabp"
  env     = "prd"
  github = {
    owner         = "Tomy-ch"
    owner_id      = "182787471"
    repository    = "terraform-aws-boilerplate"
    repository_id = "1370808564"
  }
  state_bucket_arn        = "arn:aws:s3:::tabp-prd-tfstate-666666666666-ap-northeast-1-an"
  state_key_arn           = "arn:aws:kms:ap-northeast-1:666666666666:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn          = "arn:aws:kms:ap-northeast-1:666666666666:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn  = "arn:aws:s3:::tabp-prd-tfplan-666666666666-ap-northeast-1-an"
  apply_output_bucket_arn = "arn:aws:s3:::tabp-prd-tfapply-666666666666-ap-northeast-1-an"
  break_glass_arns        = ["arn:aws:iam::666666666666:role/break-glass/tabp-break-glass"]
  management_account_id   = "123456789012"
}
