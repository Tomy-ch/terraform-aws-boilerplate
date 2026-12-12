# GuardDuty の finding の書き出し先（security-tooling/ADR-0104）。
mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

override_data {
  target = data.aws_guardduty_detector.this["ap-northeast-1"]
  values = { id = "76d10d5cf15afcdec2638ed96b47dec7" }
}

override_data {
  target = data.aws_guardduty_detector.this["us-east-1"]
  values = { id = "2ad10d5cec78e42c477f23c8bceafa17" }
}

variables {
  regions     = ["ap-northeast-1", "us-east-1"]
  bucket_name = "t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789"
}

run "destinations" {
  command = plan

  assert {
    condition = jsonencode({
      for r, d in aws_guardduty_publishing_destination.this : r => [d.region, d.detector_id, d.destination_arn, d.kms_key_arn, d.destination_type, d.tags]
      }) == jsonencode({
      "ap-northeast-1" = ["ap-northeast-1", "76d10d5cf15afcdec2638ed96b47dec7", "arn:aws:s3:::t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an", "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789", "S3", null]
      "us-east-1"      = ["us-east-1", "2ad10d5cec78e42c477f23c8bceafa17", "arn:aws:s3:::t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an", "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789", "S3", null]
    })
    error_message = "書き出し先が、regions の各リージョンに1つずつ、そのリージョンの detector に、宛先の Bucket の ARN（prefix なし）と証跡の鍵で、tag なしで置かれていません。"
  }

  assert {
    condition     = { for r, d in data.aws_guardduty_detector.this : r => d.region } == { "ap-northeast-1" = "ap-northeast-1", "us-east-1" = "us-east-1" }
    error_message = "detector を、regions の各リージョンで読んでいません。"
  }

  assert {
    condition     = output.regions == toset(["ap-northeast-1", "us-east-1"])
    error_message = "出力 regions が、書き出し先を置いたリージョンの集合になっていません。"
  }

  assert {
    condition = jsonencode(output.destinations) == jsonencode({
      "ap-northeast-1" = { destination_arn = "arn:aws:s3:::t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
      "us-east-1"      = { destination_arn = "arn:aws:s3:::t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
    })
    error_message = "出力 destinations が、リージョンごとの宛先の Bucket の ARN と鍵の ARN になっていません。"
  }
}

run "empty_regions" {
  command = plan

  variables {
    regions = []
  }

  expect_failures = [var.regions]
}

run "invalid_region" {
  command = plan

  variables {
    regions = ["ap-northeast-1", "US-EAST-1"]
  }

  expect_failures = [var.regions]
}

run "invalid_bucket_name" {
  command = plan

  variables {
    bucket_name = "arn:aws:s3:::t4bp-log-archive"
  }

  expect_failures = [var.bucket_name]
}

run "alias_key" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:alias/abcdef01-2345-6789-abcd-ef0123456789"
  }

  expect_failures = [var.kms_key_arn]
}

# 鍵の partition が呼ぶ側と違うと、ARN の Bucket と鍵の組が成り立たない。
run "other_partition_key" {
  command = plan

  variables {
    kms_key_arn = "arn:aws-cn:kms:cn-north-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789"
  }

  expect_failures = [aws_guardduty_publishing_destination.this]
}
