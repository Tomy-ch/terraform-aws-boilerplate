# GuardDuty の受けの Bucket（audit-evidence/ADR-0106 決定1・4-6・9）。Config の受けの Bucket は landing.tftest.hcl が見る。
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
    id  = "tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an"
    arn = "arn:aws:s3:::tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an"
  }
}

override_resource {
  target = aws_iam_role.replication
  values = { arn = "arn:aws:iam::123456789012:role/tabp-log-archive-audit-gd-replication" }
}

variables {
  name              = "tabp-log-archive-audit-gd"
  kms_key_arn       = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  vault_bucket_name = "tabp-log-archive-audit-123456789012-ap-northeast-1-an"
  guardduty = {
    account_id             = "444444444444"
    detectors              = { "us-east-1" = "bbbb", "ap-northeast-1" = "aaaa" }
    folder_writer_role_arn = "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"
  }
  force_destroy              = false
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/tabp-log-archive-ci-boundary-audit-evidence"
  access_log_source_name     = "tabp-log-archive-audit-gd-access-log"
  access_log_destination_arn = "arn:aws:logs:ap-northeast-1:123456789012:delivery-destination:tabp-log-archive-audit-access-log"
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-ops-notification"

  landing   = "arn:aws:s3:::tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an"
  vault     = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
  writer    = "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"
  detectors = ["arn:aws:guardduty:ap-northeast-1:444444444444:detector/aaaa", "arn:aws:guardduty:us-east-1:444444444444:detector/bbbb"]
}

run "bucket" {
  command = apply

  assert {
    condition     = aws_s3_bucket.this.bucket == "tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an" && aws_s3_bucket.this.object_lock_enabled == false
    error_message = "GuardDuty の受けの Bucket が、`<name>-<account>-<region>-an` の Object Lock を持たない Bucket になっていません。"
  }

  assert {
    condition     = output.bucket_name == "tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an"
    error_message = "出力 bucket_name が GuardDuty の受けの Bucket の名前ではありません。"
  }
}

run "folders" {
  command = apply

  assert {
    condition = jsonencode({ for r, o in aws_s3_object.folder : r => [o.bucket, o.key, o.content, o.content_base64, o.source] }) == jsonencode({
      "ap-northeast-1" = ["tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an", "AWSLogs/444444444444/GuardDuty/ap-northeast-1/", null, null, null]
      "us-east-1"      = ["tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an", "AWSLogs/444444444444/GuardDuty/us-east-1/", null, null, null]
    })
    error_message = "folder が、detector のリージョンごとに `AWSLogs/<account>/GuardDuty/<Region>/` の空の object になっていません（audit-evidence/ADR-0106 決定9）。"
  }
}

run "lifecycle" {
  command = apply

  assert {
    condition = [for r in aws_s3_bucket_lifecycle_configuration.this.rule : {
      id         = r.id
      status     = r.status
      days       = try(one(r.expiration).days, null)
      marker     = try(one(r.expiration).expired_object_delete_marker, null)
      noncurrent = try(one(r.noncurrent_version_expiration).noncurrent_days, null)
      multipart  = try(one(r.abort_incomplete_multipart_upload).days_after_initiation, null)
      }] == [
      { id = "expire-after-replication", status = "Enabled", days = 1, marker = false, noncurrent = 1, multipart = null },
      { id = "expire-delete-markers", status = "Enabled", days = 0, marker = true, noncurrent = null, multipart = null },
      { id = "abort-incomplete-multipart-upload", status = "Enabled", days = null, marker = null, noncurrent = null, multipart = 1 },
    ]
    error_message = "GuardDuty の受けの Bucket の lifecycle が、Config の受けの Bucket と同じ失効の日数で、中断した upload の中止を失効のルールから分けた有効なルールに置く形になっていません。"
  }
}

run "replication" {
  command = apply

  assert {
    condition     = [for r in aws_s3_bucket_replication_configuration.this.rule : [r.id, one(r.filter).prefix, one(r.destination).bucket, one(one(r.destination).encryption_configuration).replica_kms_key_id]] == [["guardduty-to-vault", "AWSLogs/444444444444/GuardDuty/", var.vault, var.kms_key_arn]]
    error_message = "GuardDuty の受けの Bucket の複製のルールが、AWSLogs/<委任管理者>/GuardDuty/ を証跡の鍵で保管庫へ運ぶ guardduty-to-vault の1ルールになっていません（key AWSLogs/ を運ばない。audit-evidence/ADR-0106 決定3）。"
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.replication.policy).Statement == [
      { Sid = "ReadSourceBucket", Effect = "Allow", Action = ["s3:GetReplicationConfiguration", "s3:ListBucket"], Resource = var.landing },
      { Sid = "ReadSourceObjects", Effect = "Allow", Action = ["s3:GetObjectLegalHold", "s3:GetObjectRetention", "s3:GetObjectVersionAcl", "s3:GetObjectVersionForReplication", "s3:GetObjectVersionTagging"], Resource = "${var.landing}/*" },
      { Sid = "ReplicateGuardDuty", Effect = "Allow", Action = ["s3:ReplicateObject", "s3:ReplicateTags"], Resource = ["${var.vault}/AWSLogs/444444444444/GuardDuty/*"] },
    ]
    error_message = "GuardDuty の複製の role の権限が、受けの Bucket の読み取りと、保管庫の GuardDuty の prefix への複製だけになっていません（audit-evidence/ADR-0106 決定4）。"
  }

  assert {
    condition     = aws_iam_role.replication.name == "tabp-log-archive-audit-gd-replication" && aws_iam_role.batch_replication.name == "tabp-log-archive-audit-gd-batch-replication"
    error_message = "GuardDuty の受けの Bucket の2つの role の名前が、`<name>-replication`・`<name>-batch-replication` になっていません。"
  }
}

# 複製の prefix は委任管理者のアカウントに追従する。
run "replication_follows_admin" {
  command = apply

  variables {
    guardduty = {
      account_id             = "555555555555"
      detectors              = { "ap-northeast-1" = "cccc" }
      folder_writer_role_arn = "arn:aws:iam::123456789012:role/tabp-log-archive-ci-apply"
    }
  }

  assert {
    condition     = [for r in aws_s3_bucket_replication_configuration.this.rule : one(r.filter).prefix] == ["AWSLogs/555555555555/GuardDuty/"]
    error_message = "GuardDuty の受けの Bucket の複製のルールの prefix が、委任管理者のアカウントの AWSLogs/<委任管理者>/GuardDuty/ に追従していません。"
  }
}

run "alarms" {
  command = apply

  assert {
    condition = { for k, a in aws_cloudwatch_metric_alarm.replication : k => [a.alarm_name, a.alarm_description, a.dimensions.RuleId] } == {
      failed  = ["tabp-log-archive-audit-gd-replication-failed", "GuardDuty の受けの Bucket から保管庫への複製に失敗した版があります。", "guardduty-to-vault"]
      delayed = ["tabp-log-archive-audit-gd-replication-delayed", "GuardDuty の受けの Bucket から保管庫への複製が1時間を超えて滞っています。", "guardduty-to-vault"]
    }
    error_message = "GuardDuty の受けの Bucket の複製の alarm の名前・説明・複製のルールが違います。"
  }

  assert {
    condition = alltrue([for a in aws_cloudwatch_metric_alarm.replication : a.dimensions.SourceBucket == "tabp-log-archive-audit-gd-123456789012-ap-northeast-1-an" && a.dimensions.DestinationBucket == "tabp-log-archive-audit-123456789012-ap-northeast-1-an" && alltrue([
      for x in [a.alarm_actions, a.ok_actions, a.insufficient_data_actions] : x == toset([var.notify_topic_arn])
    ])])
    error_message = "GuardDuty の受けの Bucket の複製の alarm が、受けの Bucket と保管庫の組を見て、すべての遷移を入力の Topic へ知らせていません。"
  }
}

run "bucket_policy" {
  command = apply

  assert {
    condition = jsondecode(aws_s3_bucket_policy.this.policy).Version == "2012-10-17" && jsondecode(aws_s3_bucket_policy.this.policy).Statement == [
      { Sid = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = "s3:*", Resource = [var.landing, "${var.landing}/*"], Condition = { Bool = { "aws:SecureTransport" = "false" } } },
      { Sid = "DenyObjectWriteByNonService", Effect = "Deny", Principal = "*", Action = "s3:PutObject", Resource = "${var.landing}/*", Condition = { Bool = { "aws:PrincipalIsAWSService" = "false" }, ArnNotEquals = { "aws:PrincipalArn" = var.writer } } },
      { Sid = "DenyObjectDeletion", Effect = "Deny", Principal = "*", Action = ["s3:DeleteObject", "s3:DeleteObjectVersion"], Resource = "${var.landing}/*" },
      { Sid = "DenyFolderWriterOutsideFolders", Effect = "Deny", Principal = "*", Action = "s3:PutObject", NotResource = ["${var.landing}/AWSLogs/444444444444/GuardDuty/ap-northeast-1/", "${var.landing}/AWSLogs/444444444444/GuardDuty/us-east-1/"], Condition = { ArnEquals = { "aws:PrincipalArn" = var.writer } } },
      { Sid = "DenyGuardDutyUnencryptedObjectUploads", Effect = "Deny", Principal = { Service = "guardduty.amazonaws.com" }, Action = "s3:PutObject", Resource = "${var.landing}/*", Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" } } },
      { Sid = "DenyGuardDutyIncorrectEncryptionHeader", Effect = "Deny", Principal = { Service = "guardduty.amazonaws.com" }, Action = "s3:PutObject", Resource = "${var.landing}/*", Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = var.kms_key_arn } } },
      { Sid = "AWSGuardDutyGetBucketLocation", Effect = "Allow", Principal = { Service = "guardduty.amazonaws.com" }, Action = "s3:GetBucketLocation", Resource = var.landing, Condition = { StringEquals = { "aws:SourceAccount" = "444444444444", "aws:SourceArn" = var.detectors } } },
      { Sid = "AWSGuardDutyWrite", Effect = "Allow", Principal = { Service = "guardduty.amazonaws.com" }, Action = "s3:PutObject", Resource = "${var.landing}/*", Condition = { StringEquals = { "aws:SourceAccount" = "444444444444", "aws:SourceArn" = var.detectors } } },
    ]
    error_message = "GuardDuty の受けの Bucket Policy が、folder を書く role を folder の key に限った例外の Deny と、GuardDuty の Deny 2文と Allow 2文になっていません（audit-evidence/ADR-0106 決定6、ADR-0102 決定1・2）。"
  }
}

# 作成の plan で Policy Test が文書を読めるよう、Bucket の ARN は名前から組む。
run "document_known_at_plan" {
  command = plan

  assert {
    condition     = length(jsondecode(aws_s3_bucket_policy.this.policy).Statement) == 8
    error_message = "GuardDuty の受けの Bucket Policy の文書が plan の時点で決まっていません。"
  }
}
