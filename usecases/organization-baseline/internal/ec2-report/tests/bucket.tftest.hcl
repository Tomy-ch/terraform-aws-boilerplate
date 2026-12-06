mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ap-northeast-1:111111111111:key/00000000-0000-0000-0000-000000000000" }
  }
}

variables {
  project              = "tabp"
  manage_role_arn      = "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"
  break_glass_role_arn = "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"
  plan_role_arn        = "arn:aws:iam::111111111111:role/tabp-admin-ci-plan"
}

run "bucket" {
  command = plan

  assert {
    condition     = output.bucket_name == "tabp-ec2-report-111111111111-ap-northeast-1-an"
    error_message = "Bucket の名前が <project>-ec2-report-<account>-<region>-an になっていません。"
  }

  assert {
    condition     = aws_s3_bucket.this.bucket == output.bucket_name && aws_s3_bucket.this.bucket_namespace == "account-regional" && aws_s3_bucket.this.force_destroy == false
    error_message = "Bucket が、account regional namespace の、force_destroy の無い Bucket ではありません。"
  }

  assert {
    condition     = output.bucket_arn == "arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an"
    error_message = "bucket_arn が名前から組んだ ARN ではありません。"
  }

  assert {
    condition = (
      aws_s3_bucket_public_access_block.this.block_public_acls
      && aws_s3_bucket_public_access_block.this.block_public_policy
      && aws_s3_bucket_public_access_block.this.ignore_public_acls
      && aws_s3_bucket_public_access_block.this.restrict_public_buckets
    )
    error_message = "Public Access Block の4つの設定がすべて true ではありません。"
  }

  assert {
    condition     = one(aws_s3_bucket_ownership_controls.this.rule).object_ownership == "BucketOwnerEnforced"
    error_message = "ACL が無効（BucketOwnerEnforced）になっていません。"
  }

  assert {
    condition     = one(aws_s3_bucket_versioning.this.versioning_configuration).status == "Enabled"
    error_message = "版管理が有効になっていません。"
  }
}

run "lifecycle" {
  command = plan

  assert {
    condition     = [for r in aws_s3_bucket_lifecycle_configuration.this.rule : r.id] == ["expire-ec2-report", "remove-expired-delete-markers"]
    error_message = "lifecycle の規則が、report の失効と delete marker の除去の2つになっていません。"
  }

  assert {
    condition     = alltrue([for r in aws_s3_bucket_lifecycle_configuration.this.rule : r.status == "Enabled" && length(r.filter) == 1])
    error_message = "lifecycle の規則が、filter を1つ持つ有効な規則になっていません。"
  }

  assert {
    condition = (
      one(aws_s3_bucket_lifecycle_configuration.this.rule[0].expiration).days == 30
      && one(aws_s3_bucket_lifecycle_configuration.this.rule[0].noncurrent_version_expiration).noncurrent_days == 30
      && one(aws_s3_bucket_lifecycle_configuration.this.rule[0].abort_incomplete_multipart_upload).days_after_initiation == 1
    )
    error_message = "現行版と旧版が30日で失効せず、未完了の multipart が1日で破棄されません。"
  }

  assert {
    condition     = one(aws_s3_bucket_lifecycle_configuration.this.rule[1].expiration).expired_object_delete_marker == true
    error_message = "失効した delete marker を除く規則がありません。"
  }

  assert {
    condition     = output.retention_days == 30
    error_message = "retention_days が lifecycle の日数を返していません。"
  }
}

# 権限を付ける apply の後に作る順序を、参照で作る（organization-baseline/ADR-0102 決定5）。
run "manage_role_in_other_account" {
  command = plan

  variables {
    manage_role_arn = "arn:aws:iam::222222222222:role/tabp-admin-ci-apply-identity"
  }

  expect_failures = [aws_s3_bucket.this, aws_iam_role.this, aws_kms_key.this]
}

run "manage_role_not_role" {
  command = plan

  variables {
    manage_role_arn = "arn:aws:iam::111111111111:user/tabp-admin-ci-apply-identity"
  }

  expect_failures = [var.manage_role_arn]
}

run "project_with_hyphen" {
  command = plan

  variables {
    project = "tabp-x"
  }

  expect_failures = [var.project]
}

run "project_at_limit" {
  command = plan

  variables {
    project = "abcdefghijklm"
  }

  assert {
    condition     = output.bucket_name == "abcdefghijklm-ec2-report-111111111111-ap-northeast-1-an"
    error_message = "13文字の project で plan が通っていません。"
  }
}

run "project_over_limit" {
  command = plan

  variables {
    project = "abcdefghijklmn"
  }

  expect_failures = [var.project]
}

# 名前の長さは region で変わる。63文字を超える名前の Bucket を作らない。
run "bucket_name_at_63" {
  command = plan

  variables {
    project = "abcdefghijklm"
  }

  override_data {
    target = data.aws_region.current
    values = { region = "xx-xxxxxxxxxxxxxxxxx-1" }
  }

  assert {
    condition     = length(output.bucket_name) == 63
    error_message = "63文字の Bucket の名前で plan が通っていません。"
  }
}

run "bucket_name_over_63" {
  command = plan

  variables {
    project = "abcdefghijklm"
  }

  override_data {
    target = data.aws_region.current
    values = { region = "xx-xxxxxxxxxxxxxxxxxx-1" }
  }

  expect_failures = [aws_s3_bucket.this]
}

# report の key の接頭辞は文書が定めないので、規則は Bucket のすべての object に掛ける。prefix は Provider が computed に
# するので plan で決まらず、mock の apply は乱数を入れる。plan で決まる and と tag を見る。
run "lifecycle_filter" {
  command = plan

  assert {
    condition     = alltrue([for r in aws_s3_bucket_lifecycle_configuration.this.rule : length(r.filter) == 1 && length(one(r.filter).and) == 0 && length(one(r.filter).tag) == 0])
    error_message = "lifecycle の規則の filter が、tag と and の無い1つの filter になっていません。"
  }
}
