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
    id  = "tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
    arn = "arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
  }
}

override_resource {
  target = aws_iam_role.replication
  values = { arn = "arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication" }
}

variables {
  name                       = "tabp-log-archive-audit-cfg"
  kms_key_arn                = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  vault_bucket_name          = "tabp-log-archive-audit-123456789012-ap-northeast-1-an"
  config_source_accounts     = ["222222222222", "111111111111"]
  force_destroy              = false
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/tabp-log-archive-ci-boundary-audit-evidence"
  access_log_source_name     = "tabp-log-archive-audit-cfg-access-log"
  access_log_destination_arn = "arn:aws:logs:ap-northeast-1:123456789012:delivery-destination:tabp-log-archive-audit-access-log"
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:tabp-log-archive-ops-notification"

  landing = "arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
  vault   = "arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an"
}

run "bucket" {
  command = apply

  assert {
    condition     = aws_s3_bucket.this.bucket == "tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an" && aws_s3_bucket.this.bucket_namespace == "account-regional"
    error_message = "受けの Bucket の名前が `<name>-<account>-<region>-an` の account regional namespace になっていません。"
  }

  assert {
    condition     = aws_s3_bucket.this.object_lock_enabled == false
    error_message = "受けの Bucket が Object Lock を持っています。Config は Object Lock の既定の保持を持つ Bucket へ配信できません。"
  }

  assert {
    condition     = one(aws_s3_bucket_versioning.this.versioning_configuration).status == "Enabled"
    error_message = "受けの Bucket の版管理が有効ではありません。複製は複製元の版管理を要ります。"
  }

  assert {
    condition = (
      one(one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms" &&
      one(one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default).kms_master_key_id == var.kms_key_arn &&
      one(aws_s3_bucket_server_side_encryption_configuration.this.rule).bucket_key_enabled == false
    )
    error_message = "受けの Bucket の暗号化が、証跡の鍵の SSE-KMS で Bucket Key を使わない形になっていません。"
  }

  assert {
    condition = (
      aws_s3_bucket_public_access_block.this.block_public_acls && aws_s3_bucket_public_access_block.this.block_public_policy &&
      aws_s3_bucket_public_access_block.this.ignore_public_acls && aws_s3_bucket_public_access_block.this.restrict_public_buckets &&
      one(aws_s3_bucket_ownership_controls.this.rule).object_ownership == "BucketOwnerEnforced"
    )
    error_message = "受けの Bucket の公開の遮断か Object Ownership が、すべて有効・BucketOwnerEnforced になっていません。"
  }

  assert {
    condition     = output.bucket_name == "tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
    error_message = "出力 bucket_name が受けの Bucket の名前ではありません。"
  }
}

run "lifecycle" {
  command = apply

  assert {
    condition = [for r in aws_s3_bucket_lifecycle_configuration.this.rule : {
      id         = r.id
      days       = one(r.expiration).days
      marker     = one(r.expiration).expired_object_delete_marker
      noncurrent = try(one(r.noncurrent_version_expiration).noncurrent_days, null)
      multipart  = try(one(r.abort_incomplete_multipart_upload).days_after_initiation, null)
      }] == [
      { id = "expire-after-replication", days = 1, marker = false, noncurrent = 1, multipart = 1 },
      { id = "expire-delete-markers", days = 0, marker = true, noncurrent = null, multipart = null },
    ]
    error_message = "受けの Bucket の lifecycle が、現行と非現行の版を1日で失効させ、中断した upload と期限切れの delete marker を消す形になっていません。"
  }
}

run "replication_rule" {
  command = apply

  assert {
    condition     = aws_s3_bucket_replication_configuration.this.role == "arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication"
    error_message = "複製のルールが複製の role を使っていません。"
  }

  assert {
    condition = [for r in aws_s3_bucket_replication_configuration.this.rule : {
      id      = r.id
      status  = r.status
      prefix  = one(r.filter).prefix
      marker  = one(r.delete_marker_replication).status
      sse_kms = one(one(r.source_selection_criteria).sse_kms_encrypted_objects).status
      bucket  = one(r.destination).bucket
      key     = one(one(r.destination).encryption_configuration).replica_kms_key_id
      metrics = one(one(r.destination).metrics).status
      rtc     = length(one(r.destination).replication_time)
      }] == [{
      id      = "config-to-vault"
      status  = "Enabled"
      prefix  = "AWSLogs/"
      marker  = "Disabled"
      sse_kms = "Enabled"
      bucket  = var.vault
      key     = var.kms_key_arn
      metrics = "Enabled"
      rtc     = 0
    }]
    error_message = "複製のルールが、AWSLogs/ の SSE-KMS の object を証跡の鍵で保管庫へ運び、delete marker を運ばず、metrics を有効にして RTC を使わない1ルールになっていません。"
  }
}

# 複製と失効のルールを作る順序（audit-evidence/ADR-0106 決定3）を、resource_order の宣言が持つこと。宣言から消すと、HCL の
# depends_on を外しても検査が赤にならない。
run "replication_order_declared" {
  command = plan

  assert {
    condition = toset([
      for r in jsondecode(file("${path.module}/../../../../conftest/hcl/resource_order/decl.json")).resource_order_decl.rules : "${r.resource}<-${r.after}"
      if r.module == "usecases/audit-evidence/internal/landing"
      ]) == toset([
      "aws_s3_bucket_replication_configuration.this<-aws_s3_bucket_versioning.this",
      "aws_s3_bucket_replication_configuration.this<-aws_s3_bucket_public_access_block.this",
      "aws_s3_bucket_replication_configuration.this<-aws_s3_bucket_ownership_controls.this",
      "aws_s3_bucket_replication_configuration.this<-aws_s3_bucket_server_side_encryption_configuration.this",
      "aws_s3_bucket_replication_configuration.this<-aws_s3_bucket_policy.this",
      "aws_s3_bucket_lifecycle_configuration.this<-aws_s3_bucket_replication_configuration.this",
    ])
    error_message = "conftest/hcl/resource_order/decl.json が、受けの Bucket の複製のルールの5つの前と、失効のルールの複製の後の順序を持ちません。"
  }
}

run "replication_role" {
  command = apply

  assert {
    condition = jsondecode(aws_iam_role.replication.assume_role_policy) == {
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Principal = { Service = "s3.amazonaws.com" }, Action = "sts:AssumeRole" }]
    }
    error_message = "複製の role の trust が、S3 だけに条件なしで許す形になっていません。"
  }

  assert {
    condition     = aws_iam_role.replication.name == "tabp-log-archive-audit-cfg-replication" && aws_iam_role.replication.permissions_boundary == var.permissions_boundary_arn
    error_message = "複製の role の名前か permissions boundary が違います。"
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.replication.policy).Statement == [
      { Sid = "ReadSourceBucket", Effect = "Allow", Action = ["s3:GetReplicationConfiguration", "s3:ListBucket"], Resource = var.landing },
      { Sid = "ReadSourceObjects", Effect = "Allow", Action = ["s3:GetObjectLegalHold", "s3:GetObjectRetention", "s3:GetObjectVersionAcl", "s3:GetObjectVersionForReplication", "s3:GetObjectVersionTagging"], Resource = "${var.landing}/*" },
      { Sid = "ReplicateConfig", Effect = "Allow", Action = ["s3:ReplicateObject", "s3:ReplicateTags"], Resource = ["${var.vault}/AWSLogs/111111111111/Config/*", "${var.vault}/AWSLogs/222222222222/Config/*"] },
    ]
    error_message = "複製の role の権限が、受けの Bucket の読み取りと、保管庫の Config の prefix への複製だけになっていません（KMS の Action を持たないこと）。"
  }

  assert {
    condition     = aws_iam_role_policies_exclusive.replication.policy_names == toset(["replicate"]) && length(aws_iam_role_policy_attachments_exclusive.replication.policy_arns) == 0
    error_message = "複製の role が、inline の replicate のほかの policy を持ちえます。"
  }
}

run "batch_replication_role" {
  command = apply

  assert {
    condition = jsondecode(aws_iam_role.batch_replication.assume_role_policy) == {
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Principal = { Service = "batchoperations.s3.amazonaws.com" }, Action = "sts:AssumeRole" }]
    }
    error_message = "Batch Replication の role の trust が、S3 Batch Operations だけに許す形になっていません。"
  }

  assert {
    condition     = aws_iam_role.batch_replication.name == "tabp-log-archive-audit-cfg-batch-replication" && aws_iam_role.batch_replication.permissions_boundary == var.permissions_boundary_arn
    error_message = "Batch Replication の role の名前か permissions boundary が違います。"
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.batch_replication.policy).Statement == [
      { Sid = "InitiateReplication", Effect = "Allow", Action = "s3:InitiateReplication", Resource = "${var.landing}/*" },
      { Sid = "GenerateManifest", Effect = "Allow", Action = ["s3:GetReplicationConfiguration", "s3:PutInventoryConfiguration"], Resource = var.landing },
    ]
    error_message = "Batch Replication の role の権限が、受けの Bucket の複製の開始と manifest の生成だけになっていません。"
  }

  assert {
    condition     = aws_iam_role_policies_exclusive.batch_replication.policy_names == toset(["initiate-replication"]) && length(aws_iam_role_policy_attachments_exclusive.batch_replication.policy_arns) == 0
    error_message = "Batch Replication の role が、inline の initiate-replication のほかの policy を持ちえます。"
  }
}

run "bucket_policy" {
  command = apply

  assert {
    condition = jsondecode(aws_s3_bucket_policy.this.policy).Statement == [
      { Sid = "DenyInsecureTransport", Effect = "Deny", Principal = "*", Action = "s3:*", Resource = [var.landing, "${var.landing}/*"], Condition = { Bool = { "aws:SecureTransport" = "false" } } },
      { Sid = "DenyObjectWriteByNonService", Effect = "Deny", Principal = "*", Action = "s3:PutObject", Resource = "${var.landing}/*", Condition = { Bool = { "aws:PrincipalIsAWSService" = "false" } } },
      { Sid = "DenyObjectDeletion", Effect = "Deny", Principal = "*", Action = ["s3:DeleteObject", "s3:DeleteObjectVersion"], Resource = "${var.landing}/*" },
      { Sid = "AWSConfigBucketPermissionsCheck", Effect = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = "s3:GetBucketAcl", Resource = var.landing, Condition = { StringEquals = { "aws:SourceAccount" = ["111111111111", "222222222222"] } } },
      { Sid = "AWSConfigBucketExistenceCheck", Effect = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = "s3:ListBucket", Resource = var.landing, Condition = { StringEquals = { "aws:SourceAccount" = ["111111111111", "222222222222"] } } },
      { Sid = "AWSConfigBucketDelivery111111111111", Effect = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = "s3:PutObject", Resource = "${var.landing}/AWSLogs/111111111111/Config/*", Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control", "aws:SourceAccount" = "111111111111" } } },
      { Sid = "AWSConfigBucketDelivery222222222222", Effect = "Allow", Principal = { Service = "config.amazonaws.com" }, Action = "s3:PutObject", Resource = "${var.landing}/AWSLogs/222222222222/Config/*", Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control", "aws:SourceAccount" = "222222222222" } } },
    ]
    error_message = "受けの Bucket Policy が、主体の例外の無い3つの Deny と、アカウントごとの Config の Allow になっていません（audit-evidence/ADR-0106 決定6）。"
  }
}

run "alarms" {
  command = apply

  assert {
    condition = { for k, a in aws_cloudwatch_metric_alarm.replication : k => jsonencode({
      name       = a.alarm_name
      metric     = a.metric_name
      statistic  = a.statistic
      period     = a.period
      threshold  = a.threshold
      comparison = a.comparison_operator
      missing    = a.treat_missing_data
      }) } == {
      failed  = jsonencode({ name = "tabp-log-archive-audit-cfg-replication-failed", metric = "OperationsFailedReplication", statistic = "Sum", period = 300, threshold = 1, comparison = "GreaterThanOrEqualToThreshold", missing = "ignore" })
      delayed = jsonencode({ name = "tabp-log-archive-audit-cfg-replication-delayed", metric = "ReplicationLatency", statistic = "Maximum", period = 300, threshold = 3600, comparison = "GreaterThanThreshold", missing = "ignore" })
    }
    error_message = "複製の alarm が、失敗（5分の合計が1以上）と滞り（最大が1時間を超える）を、欠けた data を ignore として読む形になっていません。"
  }

  assert {
    condition = alltrue([for a in aws_cloudwatch_metric_alarm.replication : a.dimensions == tomap({
      SourceBucket      = "tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an"
      DestinationBucket = "tabp-log-archive-audit-123456789012-ap-northeast-1-an"
      RuleId            = "config-to-vault"
    })])
    error_message = "複製の alarm の dimension が、受けの Bucket・保管庫・複製のルールの組になっていません。"
  }

  assert {
    condition = alltrue([for a in aws_cloudwatch_metric_alarm.replication : alltrue([
      for x in [a.alarm_actions, a.ok_actions, a.insufficient_data_actions] : x == toset([var.notify_topic_arn])
    ])])
    error_message = "複製の alarm が、すべての遷移を入力の Topic へ知らせていません。"
  }
}

run "access_log" {
  command = apply

  assert {
    condition = (
      aws_cloudwatch_log_delivery_source.access_log.name == var.access_log_source_name &&
      aws_cloudwatch_log_delivery_source.access_log.log_type == "S3_SERVER_ACCESS_LOGS" &&
      aws_cloudwatch_log_delivery_source.access_log.resource_arn == var.landing &&
      aws_cloudwatch_log_delivery.access_log.delivery_destination_arn == var.access_log_destination_arn
    )
    error_message = "受けの Bucket のサーバーアクセスログが、入力の宛先へ配送されていません。"
  }
}
