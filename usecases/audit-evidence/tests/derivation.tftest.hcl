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

# 鍵・delivery destination・Bucket の ARN の validation を通すため、形のある値にする。
override_resource {
  target = module.archive_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.access_log_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.access_log.aws_cloudwatch_log_delivery_destination.this
  values = { arn = "arn:aws:logs:ap-northeast-1:123456789012:delivery-destination:tabp-log-archive-audit-access-log" }
}

override_resource {
  target = module.access_log.aws_cloudwatch_log_group.this
  values = { arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-log-archive-audit-access-log" }
}

override_resource {
  target = module.archive.aws_s3_bucket.this
  values = {
    id  = "tabp-log-archive-audit-123456789012-ap-northeast-1-an"
    arn = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
  }
}

override_resource {
  target = module.config_landing[0].aws_s3_bucket.this
  values = {
    id  = "tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
    arn = "arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
  }
}

variables {
  project        = "tabp"
  env            = "log-archive"
  retention_days = 731
  writers = {
    cloudtrail_organization_trail = {
      trail_name         = "tabp-org"
      owner_account_id   = "111111111111"
      creator_account_id = "111111111111"
      organization_id    = "o-abcdefghij"
      region             = "ap-northeast-1"
    }
    config_source_accounts = ["111111111111"]
  }
  access_log_retention_days = 365
  notify_topic_arn          = "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-ops-notification"
  permissions_boundary_arn  = "arn:aws:iam::123456789012:policy/tabp-log-archive-ci-boundary-audit-evidence"
}

run "log_archive" {
  command = plan

  assert {
    condition     = module.archive.retention == { mode = "COMPLIANCE", days = 731 }
    error_message = "log-archive の既定の保持が、COMPLIANCE と retention_days になっていません。"
  }

  assert {
    condition     = module.archive.force_destroy == false
    error_message = "log-archive の Bucket が force_destroy を持っています。"
  }

}

run "sandbox" {
  command = plan

  variables {
    env = "sandbox"
  }

  assert {
    condition     = module.archive.retention == { mode = "GOVERNANCE", days = 1 }
    error_message = "sandbox の既定の保持が、GOVERNANCE の1日になっていません。"
  }

  assert {
    condition     = module.archive.force_destroy == true
    error_message = "sandbox の Bucket が force_destroy を持っていません。"
  }

}

run "key_policy_wiring" {
  command = plan

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name         = "tabp-org"
        owner_account_id   = "111111111111"
        creator_account_id = "111111111111"
        organization_id    = "o-abcdefghij"
        region             = "us-west-2"
      }
      config_source_accounts = ["333333333333", "111111111111"]
    }
  }

  assert {
    condition     = [for s in jsondecode(module.archive_key.key_policy).Statement : s.Condition.StringEquals["aws:SourceArn"] if s.Sid == "CloudTrailEncrypt"] == [["arn:aws:cloudtrail:us-west-2:111111111111:trail/tabp-org"]]
    error_message = "証跡の鍵の CloudTrail の文が、trail の名前・所有するアカウント・リージョンから組んだ ARN を要求元にしていません。"
  }

  assert {
    condition     = [for s in jsondecode(module.archive_key.key_policy).Statement : s.Condition.StringEquals["aws:SourceAccount"] if s.Sid == "ConfigService"] == [["111111111111", "333333333333"]]
    error_message = "証跡の鍵の Config の文が、Config のアカウントを昇順で要求元にしていません。"
  }

  assert {
    condition = { for s in jsondecode(module.archive_key.key_policy).Statement : s.Sid => [s.Principal.AWS, s.Condition.StringLike["kms:EncryptionContext:aws:s3:arn"]] if startswith(s.Sid, "RolesViaS3Replication") } == {
      RolesViaS3ReplicationRead0 = [["arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication"], ["arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an/AWSLogs/*"]]
      RolesViaS3ReplicationWrite0 = [["arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication"], [
        "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/AWSLogs/111111111111/Config/*",
        "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/AWSLogs/333333333333/Config/*",
      ]]
    }
    error_message = "証跡の鍵の複製の role の文が、受けの Bucket の AWSLogs/ の復号と、保管庫の Config のアカウントごとの prefix の暗号化になっていません。"
  }

  assert {
    condition     = [for s in jsondecode(module.access_log_key.key_policy).Statement : s.Sid] == ["AccountKeyAdministration", "LogsService"]
    error_message = "アクセスログの鍵が、CloudWatch Logs の文だけを持っていません。"
  }
}

run "guardduty_key_policy_wiring" {
  command = plan

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name         = "tabp-org"
        owner_account_id   = "111111111111"
        creator_account_id = "111111111111"
        organization_id    = "o-abcdefghij"
        region             = "ap-northeast-1"
      }
      guardduty = {
        account_id = "444444444444"
        detectors  = { "us-east-1" = "bbbb", "ap-northeast-1" = "aaaa" }
      }
    }
  }

  assert {
    condition = [for s in jsondecode(module.archive_key.key_policy).Statement : s.Condition.StringEquals if s.Sid == "GuardDutyEncrypt"] == [{
      "aws:SourceAccount" = ["444444444444"]
      "aws:SourceArn" = [
        "arn:aws:guardduty:ap-northeast-1:444444444444:detector/aaaa",
        "arn:aws:guardduty:us-east-1:444444444444:detector/bbbb",
      ]
    }]
    error_message = "証跡の鍵の GuardDuty の文が、writers.guardduty のアカウントとリージョンごとの detector から組んだ ARN を要求元にしていません。"
  }

  # GuardDuty の受けの Bucket の複製の role と folder を書く role（audit-evidence/ADR-0106 決定4・9）。
  assert {
    condition = { for s in jsondecode(module.archive_key.key_policy).Statement : s.Sid => [s.Principal.AWS, s.Condition] if contains(["RolesViaS3ReadWrite0", "RolesViaS3ReplicationRead0", "RolesViaS3ReplicationWrite0"], s.Sid) } == {
      RolesViaS3ReadWrite0 = [["arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"], {
        StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
        StringLike = { "kms:EncryptionContext:aws:s3:arn" = [
          "arn:aws:s3:::tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an/AWSLogs/444444444444/GuardDuty/ap-northeast-1/",
          "arn:aws:s3:::tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an/AWSLogs/444444444444/GuardDuty/us-east-1/",
        ] }
      }]
      RolesViaS3ReplicationRead0 = [["arn:aws:iam::123456789012:role/tabp-log-archive-audit-gd-replication"], {
        StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
        StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an/AWSLogs/*"] }
      }]
      RolesViaS3ReplicationWrite0 = [["arn:aws:iam::123456789012:role/tabp-log-archive-audit-gd-replication"], {
        StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
        StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/AWSLogs/444444444444/GuardDuty/*"] }
      }]
    }
    error_message = "証跡の鍵が、GuardDuty の受けの Bucket の複製の role に受けの Bucket の読みと保管庫の GuardDuty の prefix への書き込みを、folder を書く role に folder の key だけを許していません。"
  }

  assert {
    condition     = length(module.guardduty_landing) == 1 && length(module.config_landing) == 0
    error_message = "writers.guardduty を渡したときに、GuardDuty の受けの Bucket だけが置かれていません。"
  }
}

run "guardduty_absent" {
  command = plan

  assert {
    condition     = length([for s in jsondecode(module.archive_key.key_policy).Statement : s if s.Sid == "GuardDutyEncrypt"]) == 0
    error_message = "writers.guardduty を渡さないのに、証跡の鍵に GuardDuty の文が出ています。"
  }
}

run "describe_key_wiring" {
  command = plan

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name         = "tabp-organization"
        owner_account_id   = "222222222222"
        creator_account_id = "333333333333"
        organization_id    = "o-abcdefghij"
        region             = "ap-northeast-1"
      }
      config_source_accounts = ["222222222222", "111111111111"]
    }
  }

  assert {
    condition = [for s in jsondecode(module.archive_key.key_policy).Statement : s if s.Sid == "CrossAccountDescribeKey"] == [{
      Sid       = "CrossAccountDescribeKey"
      Effect    = "Allow"
      Principal = { AWS = ["arn:aws:iam::111111111111:root", "arn:aws:iam::222222222222:root", "arn:aws:iam::333333333333:root"] }
      Action    = "kms:DescribeKey"
      Resource  = "*"
      Condition = { StringEquals = { "kms:RequestAlias" = "alias/tabp-log-archive-audit" } }
    }]
    error_message = "証跡の鍵が、Config の配信元の各アカウントと trail を作るアカウントの root に、alias を指した DescribeKey だけを許していません。"
  }
}

# 123456789012 は mock の caller（鍵のアカウント）。
run "describe_key_excludes_own_account" {
  command = plan

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name         = "tabp-organization"
        owner_account_id   = "222222222222"
        creator_account_id = "123456789012"
        organization_id    = "o-abcdefghij"
        region             = "ap-northeast-1"
      }
      config_source_accounts = ["222222222222", "123456789012"]
    }
  }

  assert {
    condition     = [for s in jsondecode(module.archive_key.key_policy).Statement : s.Principal.AWS if s.Sid == "CrossAccountDescribeKey"] == [["arn:aws:iam::222222222222:root"]]
    error_message = "証跡の鍵が、鍵のアカウント自身にも CrossAccountDescribeKey の文で DescribeKey を許しているか、外のアカウントに許していません。"
  }
}

run "describe_key_absent_without_outside_accounts" {
  command = plan

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name         = "tabp-organization"
        owner_account_id   = "222222222222"
        creator_account_id = "123456789012"
        organization_id    = "o-abcdefghij"
        region             = "ap-northeast-1"
      }
    }
  }

  assert {
    condition     = length([for s in jsondecode(module.archive_key.key_policy).Statement : s if s.Sid == "CrossAccountDescribeKey"]) == 0
    error_message = "Config の配信元が無く trail を鍵のアカウントで作るのに、証跡の鍵が DescribeKey を許しています。"
  }

  assert {
    condition     = length([for s in jsondecode(module.archive_key.key_policy).Statement : s if startswith(s.Sid, "RolesViaS3Replication")]) == 0
    error_message = "受けの Bucket が無いのに、証跡の鍵が複製の role に暗号操作を許しています。"
  }
}

# Config と GuardDuty を併せて渡したとき、証跡の鍵が2つの複製の role をどちらも名指す（audit-evidence/ADR-0106 決定4）。
run "both_landings_key_policy_wiring" {
  command = plan

  variables {
    writers = {
      cloudtrail_organization_trail = {
        trail_name         = "tabp-org"
        owner_account_id   = "111111111111"
        creator_account_id = "111111111111"
        organization_id    = "o-abcdefghij"
        region             = "ap-northeast-1"
      }
      config_source_accounts = ["222222222222"]
      guardduty = {
        account_id = "444444444444"
        detectors  = { "ap-northeast-1" = "aaaa" }
      }
    }
  }

  assert {
    condition = jsonencode({ for s in jsondecode(module.archive_key.key_policy).Statement : s.Sid => sort(s.Principal.AWS) if startswith(s.Sid, "RolesViaS3Replication") }) == jsonencode({
      RolesViaS3ReplicationRead0  = ["arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication"]
      RolesViaS3ReplicationRead1  = ["arn:aws:iam::123456789012:role/tabp-log-archive-audit-gd-replication"]
      RolesViaS3ReplicationWrite0 = ["arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication"]
      RolesViaS3ReplicationWrite1 = ["arn:aws:iam::123456789012:role/tabp-log-archive-audit-gd-replication"]
    })
    error_message = "Config と GuardDuty を併せて渡したとき、証跡の鍵が2つの複製の role の読みと書きを名指していません。"
  }

  assert {
    condition = jsonencode({ for s in jsondecode(module.archive_key.key_policy).Statement : s.Sid => s.Condition.StringLike["kms:EncryptionContext:aws:s3:arn"] if startswith(s.Sid, "RolesViaS3Replication") }) == jsonencode({
      RolesViaS3ReplicationRead0  = ["arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an/AWSLogs/*"]
      RolesViaS3ReplicationRead1  = ["arn:aws:s3:::tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an/AWSLogs/*"]
      RolesViaS3ReplicationWrite0 = ["arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/AWSLogs/222222222222/Config/*"]
      RolesViaS3ReplicationWrite1 = ["arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/AWSLogs/444444444444/GuardDuty/*"]
    })
    error_message = "Config と GuardDuty を併せて渡したとき、2つの複製の role の鍵の文が、それぞれの受けの Bucket と保管庫の書き手の prefix を名指していません。"
  }

  assert {
    condition     = length(module.config_landing) == 1 && length(module.guardduty_landing) == 1
    error_message = "Config と GuardDuty を併せて渡したとき、2つの受けの Bucket が置かれていません。"
  }
}

# 証跡を読む security の調査用の role（audit-evidence/ADR-0102 決定2・ADR-0201 決定6）。Bucket Policy と Key Policy が、アカウントの ID
# と公開契約の名前から組んだ同じ role を名指す。
run "audit_reader_wiring" {
  command = plan

  variables {
    audit_reader_account_id = "222222222222"
  }

  assert {
    condition = [for s in jsondecode(module.archive_key.key_policy).Statement : [s.Principal.AWS, s.Action, s.Condition] if startswith(s.Sid, "CrossAccountRolesViaS3Read")] == [[
      ["arn:aws:iam::222222222222:role/tabp-security-sec-audit-reader"],
      "kms:Decrypt",
      {
        StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
        StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["${module.archive.bucket_arn}/AWSLogs/*"] }
      },
    ]]
    error_message = "証跡の鍵の読み手の文が、security の調査用の role 1つに、保管庫の AWSLogs/ の下の S3 を経た復号だけを許す形になっていません。"
  }

  assert {
    condition     = [for s in jsondecode(module.archive.bucket_policy).Statement : s.Principal.AWS if startswith(s.Sid, "AuditReader")] == ["arn:aws:iam::222222222222:role/tabp-security-sec-audit-reader", "arn:aws:iam::222222222222:role/tabp-security-sec-audit-reader"]
    error_message = "保管庫の Bucket Policy の読み手の2文が、Key Policy と同じ security の調査用の role を名指していません。"
  }
}

run "audit_reader_absent" {
  command = plan

  assert {
    condition     = length([for s in jsondecode(module.archive_key.key_policy).Statement : s if startswith(s.Sid, "CrossAccountRolesViaS3Read")]) == 0 && length([for s in jsondecode(module.archive.bucket_policy).Statement : s if startswith(s.Sid, "AuditReader")]) == 0
    error_message = "audit_reader_account_id を渡さないのに、読み手の文が Key Policy か Bucket Policy に在ります。"
  }
}
