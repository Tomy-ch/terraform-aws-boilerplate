mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias = "security"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias = "log_archive"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias = "sandbox"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "333333333333" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias = "dev"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "444444444444" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias = "stg"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "555555555555" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias = "prd"

  mock_data "aws_caller_identity" {
    defaults = { account_id = "666666666666" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

run "reference_bucket_name" {
  command = plan

  assert {
    condition     = module.state_backend.bucket_name == "tabp-admin-tfstate-123456789012-ap-northeast-1-an"
    error_message = "reference の値から state Bucket の名前が組まれていません。"
  }

  assert {
    condition     = module.state_backend.plan_output_bucket_name == "tabp-admin-tfplan-123456789012-ap-northeast-1-an"
    error_message = "reference の値から plan の出力の Bucket の名前が組まれていません。"
  }

  assert {
    condition     = module.state_backend.state_key_alias_name == "alias/tabp-admin-tfstate"
    error_message = "reference の値から state の鍵の alias の名前が組まれていません。"
  }
}

# policy-input.tftest.hcl はメンバーの形の instance の ARN を名前の規則どおりに与える。名前がずれれば、ここで落ちる。
run "reference_member_bucket_name" {
  command = plan

  assert {
    condition     = module.state_backend_security.bucket_name == "tabp-security-tfstate-111111111111-ap-northeast-1-an"
    error_message = "メンバーの形の instance の値から state Bucket の名前が組まれていません。"
  }

  assert {
    condition     = module.state_backend_security.plan_output_bucket_name == "tabp-security-tfplan-111111111111-ap-northeast-1-an"
    error_message = "メンバーの形の instance の値から plan の出力の Bucket の名前が組まれていません。"
  }

  assert {
    condition     = module.state_backend_security.state_key_alias_name == "alias/tabp-security-tfstate"
    error_message = "メンバーの形の instance の値から state の鍵の alias の名前が組まれていません。"
  }
}

run "reference_log_archive_bucket_name" {
  command = plan

  assert {
    condition     = module.state_backend_log_archive.bucket_name == "tabp-log-archive-tfstate-222222222222-ap-northeast-1-an"
    error_message = "メンバーの形の instance の値から state Bucket の名前が組まれていません。"
  }

  assert {
    condition     = module.state_backend_log_archive.plan_output_bucket_name == "tabp-log-archive-tfplan-222222222222-ap-northeast-1-an"
    error_message = "メンバーの形の instance の値から plan の出力の Bucket の名前が組まれていません。"
  }

  assert {
    condition     = module.state_backend_log_archive.state_key_alias_name == "alias/tabp-log-archive-tfstate"
    error_message = "メンバーの形の instance の値から state の鍵の alias の名前が組まれていません。"
  }
}

# ARN は plan では決まらないので、名前の規則どおりの値を与えて配線を見る。
run "reference_apply_output_bucket" {
  command = plan

  override_resource {
    target          = module.state_backend.module.apply_output.aws_s3_bucket.this
    override_during = plan
    values          = { arn = "arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an" }
  }

  assert {
    condition     = module.state_backend.apply_output_bucket_arn == "arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an"
    error_message = "reference の apply_output_bucket_arn が、apply の出力の Bucket の ARN を返していません。"
  }
}
