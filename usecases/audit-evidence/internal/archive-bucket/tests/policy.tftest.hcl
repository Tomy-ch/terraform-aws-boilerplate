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

override_resource {
  target = aws_s3_bucket.this
  values = {
    id  = "tabp-log-archive-audit-123456789012-ap-northeast-1-an"
    arn = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
  }
}

variables {
  name          = "tabp-log-archive-audit"
  kms_key_arn   = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  retention     = { mode = "COMPLIANCE", days = 365 }
  force_destroy = false
  writers = {
    cloudtrail_organization_trail = {
      trail_name       = "tabp-org"
      owner_account_id = "111111111111"
      organization_id  = "o-abcdefghij"
      region           = "ap-northeast-1"
    }
  }
  access_log_source_name     = "tabp-log-archive-audit-access-log"
  access_log_destination_arn = "arn:aws:logs:ap-northeast-1:123456789012:delivery-destination:tabp-log-archive-audit-access-log"
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-ops-notification"
  bucket                     = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
  trail                      = "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org"

  deny_statements = [
    {
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = ["arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an", "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    },
    {
      Sid       = "DenyObjectWriteByNonService"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/*"
      Condition = { Bool = { "aws:PrincipalIsAWSService" = "false" } }
    },
    {
      Sid       = "DenyObjectDeletion"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/*"
    },
    {
      Sid       = "DenyRetentionBeyondDefault"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject", "s3:PutObjectRetention"]
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/*"
      Condition = { NumericGreaterThan = { "s3:object-lock-remaining-retention-days" = "365" } }
    },
    {
      Sid       = "DenyOtherLockMode"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject", "s3:PutObjectRetention"]
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/*"
      Condition = {
        Null            = { "s3:object-lock-mode" = "false" }
        StringNotEquals = { "s3:object-lock-mode" = "COMPLIANCE" }
      }
    },
    {
      Sid       = "DenyLegalHold"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObjectLegalHold"
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/*"
    },
    {
      Sid       = "DenyLegalHoldOnWrite"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/*"
      Condition = { Null = { "s3:object-lock-legal-hold" = "false" } }
    },
    {
      Sid       = "DenyEventHold"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:PutObject", "s3:PutObjectRetention", "s3:ReplicateObject"]
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/*"
      Condition = { Null = { "s3:object-lock-event-hold" = "false" } }
    },
  ]

  deny_all_replication = {
    Sid       = "DenyReplicationOutsideLandings"
    Effect    = "Deny"
    Principal = "*"
    Action    = ["s3:ReplicateDelete", "s3:ReplicateObject", "s3:ReplicateTags"]
    Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/*"
  }

  cloudtrail_statements = [
    {
      Sid       = "AWSCloudTrailAclCheck"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:GetBucketAcl"
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
      Condition = { StringEquals = { "aws:SourceArn" = "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org" } }
    },
    {
      Sid       = "AWSCloudTrailWrite"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/AWSLogs/111111111111/*"
      Condition = { StringEquals = {
        "s3:x-amz-acl"  = "bucket-owner-full-control"
        "aws:SourceArn" = "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org"
      } }
    },
    {
      Sid       = "AWSCloudTrailOrganizationWrite"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/AWSLogs/o-abcdefghij/*"
      Condition = { StringEquals = {
        "s3:x-amz-acl"  = "bucket-owner-full-control"
        "aws:SourceArn" = "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org"
      } }
    },
  ]
}

run "without_config" {
  command = apply

  assert {
    condition = jsondecode(aws_s3_bucket_policy.this.policy) == {
      Version   = "2012-10-17"
      Statement = concat(var.deny_statements, [var.deny_all_replication], var.cloudtrail_statements)
    }
    error_message = "Bucket Policy が、Deny の9文（Config のアカウントが無いときの複製の Deny はすべての object）と組織の trail の3文になっていません。"
  }

  assert {
    condition     = aws_s3_bucket_policy.this.bucket == aws_s3_bucket.this.id
    error_message = "Bucket Policy が、この module の Bucket に付いていません。"
  }
}

# 作成の plan で Policy Test が文書を読めるよう、Bucket の ARN は名前から組む。override_resource は既定で apply にだけ効く。
run "document_known_at_plan" {
  command = plan

  assert {
    condition = jsondecode(aws_s3_bucket_policy.this.policy) == {
      Version   = "2012-10-17"
      Statement = concat(var.deny_statements, [var.deny_all_replication], var.cloudtrail_statements)
    }
    error_message = "Bucket Policy の文書が plan の時点で決まっていないか、Bucket の名前から組んだ ARN を指していません。"
  }

  assert {
    condition     = output.bucket_arn == var.bucket
    error_message = "bucket_arn が plan の時点で Bucket の名前から組んだ ARN になっていません。"
  }
}

run "with_config" {
  command = apply

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name       = "tabp-org"
        owner_account_id = "111111111111"
        organization_id  = "o-abcdefghij"
        region           = "ap-northeast-1"
      }
      config_source_accounts = ["333333333333", "111111111111"]
    }
  }

  # Config の配信は受けの Bucket が受け、保管庫は複製でだけ受ける（audit-evidence/ADR-0106）。
  assert {
    condition = jsondecode(aws_s3_bucket_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = concat(var.deny_statements, [{
        Sid       = "DenyReplicationOutsideLandings"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:ReplicateDelete", "s3:ReplicateObject", "s3:ReplicateTags"]
        NotResource = [
          "${var.bucket}/AWSLogs/111111111111/Config/*",
          "${var.bucket}/AWSLogs/333333333333/Config/*",
        ]
      }], var.cloudtrail_statements)
    }
    error_message = "Config のアカウントを渡したときの Bucket Policy が、Config の prefix の外の複製を拒む Deny を持ち、Config の Allow を持たない形になっていません。"
  }
}

run "governance_conditions" {
  command = apply

  variables {
    retention = { mode = "GOVERNANCE", days = 1 }
  }

  assert {
    condition     = [for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Condition if s.Sid == "DenyRetentionBeyondDefault"][0] == { NumericGreaterThan = { "s3:object-lock-remaining-retention-days" = "1" } }
    error_message = "保持の上限の Deny が、入力の日数になっていません。"
  }

  assert {
    condition     = [for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Condition if s.Sid == "DenyOtherLockMode"][0].StringNotEquals == { "s3:object-lock-mode" = "GOVERNANCE" }
    error_message = "mode の Deny が、入力の mode 以外を拒んでいません。"
  }
}

run "with_guardduty" {
  command = apply

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name       = "tabp-org"
        owner_account_id = "111111111111"
        organization_id  = "o-abcdefghij"
        region           = "ap-northeast-1"
      }
      guardduty = {
        account_id = "444444444444"
        detectors  = { "us-east-1" = "bbbb", "ap-northeast-1" = "aaaa" }
      }
    }
  }

  # GuardDuty の書き出しは受けの Bucket が受け、保管庫は複製でだけ受ける（audit-evidence/ADR-0106）。
  assert {
    condition = jsondecode(aws_s3_bucket_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = concat(var.deny_statements, [{
        Sid         = "DenyReplicationOutsideLandings"
        Effect      = "Deny"
        Principal   = "*"
        Action      = ["s3:ReplicateDelete", "s3:ReplicateObject", "s3:ReplicateTags"]
        NotResource = ["${var.bucket}/AWSLogs/444444444444/GuardDuty/*"]
      }], var.cloudtrail_statements)
    }
    error_message = "detector を渡したときの Bucket Policy が、GuardDuty の prefix の外の複製を拒む Deny を持ち、GuardDuty の Allow と Deny を持たない形になっていません。"
  }
}

run "with_config_and_guardduty" {
  command = apply

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name       = "tabp-org"
        owner_account_id = "111111111111"
        organization_id  = "o-abcdefghij"
        region           = "ap-northeast-1"
      }
      config_source_accounts = ["333333333333", "111111111111"]
      guardduty = {
        account_id = "444444444444"
        detectors  = { "ap-northeast-1" = "aaaa" }
      }
    }
  }

  assert {
    condition = [for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.NotResource if s.Sid == "DenyReplicationOutsideLandings"] == [[
      "${var.bucket}/AWSLogs/111111111111/Config/*",
      "${var.bucket}/AWSLogs/333333333333/Config/*",
      "${var.bucket}/AWSLogs/444444444444/GuardDuty/*",
    ]]
    error_message = "Config と GuardDuty を渡したときの複製の Deny が、両方の書き手の prefix の外を拒んでいません。"
  }
}

# 証跡を読む別のアカウントの role（audit-evidence/ADR-0102 決定2）。Deny と trail の文はそのままで、読み手の2文が後ろに付く。
run "with_reader" {
  command = plan

  variables {
    reader_role_arn = "arn:aws:iam::222222222222:role/tabp-security-sec-audit-reader"
  }

  assert {
    condition = jsondecode(aws_s3_bucket_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = concat(var.deny_statements, [var.deny_all_replication], var.cloudtrail_statements, [
        { Sid = "AuditReaderListBucket", Effect = "Allow", Principal = { AWS = "arn:aws:iam::222222222222:role/tabp-security-sec-audit-reader" }, Action = ["s3:ListBucket", "s3:ListBucketVersions"], Resource = var.bucket },
        { Sid = "AuditReaderGetObjects", Effect = "Allow", Principal = { AWS = "arn:aws:iam::222222222222:role/tabp-security-sec-audit-reader" }, Action = ["s3:GetObject", "s3:GetObjectVersion"], Resource = "${var.bucket}/AWSLogs/*" },
      ])
    }
    error_message = "読み手を渡したときの Bucket Policy が、Deny の9文と trail の3文に、読み手の一覧と AWSLogs/ の下の読み取りの2文を足したものになっていません。"
  }
}

run "rejects_reader_with_wildcard" {
  command = plan

  variables {
    reader_role_arn = "arn:aws:iam::222222222222:role/*"
  }

  expect_failures = [var.reader_role_arn]
}

run "rejects_reader_not_role" {
  command = plan

  variables {
    reader_role_arn = "arn:aws:iam::222222222222:root"
  }

  expect_failures = [var.reader_role_arn]
}
