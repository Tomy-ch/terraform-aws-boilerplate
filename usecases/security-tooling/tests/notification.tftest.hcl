# 読み手の名前は、env が渡す名前（<project>-terraform-plan）と別の値を渡す。名前を固定した実装を落とす。
# GuardDuty の finding の通知の配線（security-tooling/ADR-0103 決定4・8）。rule・queue・alarm の値は internal/finding-notification の、
# Key Policy の文の形は modules/kms の Unit Test が見る。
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
  target = module.log_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.finding_dlq_key.aws_kms_key.this
  values = { arn = "arn:aws:kms:ap-northeast-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab" }
}

override_resource {
  target = module.cloudtrail_logs.aws_iam_role.this
  values = { arn = "arn:aws:iam::123456789012:role/t4bp-security-sec-cloudtrail-logs" }
}

override_resource {
  target = module.config_aggregator.aws_iam_role.this
  values = { arn = "arn:aws:iam::123456789012:role/t4bp-security-sec-config-org" }
}

override_resource {
  target = module.log_group.aws_cloudwatch_log_group.this
  values = { arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs" }
}

variables {
  project                        = "t4bp"
  archive                        = { bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  finding_export_bucket_name     = "t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  permissions_boundary_arn       = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  log_retention_days             = 400
  notify_topic_arn               = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
  dlq_reader_permission_set_name = "t4bp-dlq-readers"
}

run "notification_wired" {
  command = apply

  # SCP deny-detection-stop が守る名前（security-tooling/ADR-0201 決定1）。
  assert {
    condition = [
      module.finding_notification.rule_name,
      module.finding_notification.queue_name,
      module.finding_dlq_key.alias_name,
      module.finding_notification.alarm_names,
      ] == [
      "t4bp-security-sec-guardduty",
      "t4bp-security-sec-guardduty-dlq",
      "alias/t4bp-security-sec-guardduty-dlq",
      toset([
        "t4bp-security-sec-guardduty-dlq-failed",
        "t4bp-security-sec-guardduty-dlq-sent",
        "t4bp-security-sec-guardduty-failed",
        "t4bp-security-sec-guardduty-success-rate",
      ]),
    ]
    error_message = "rule・dead-letter queue・鍵の alias・alarm の名前が、<project>-security-sec-guardduty とその接頭辞になっていません。"
  }

  assert {
    condition     = [module.finding_notification.topic_arn, module.finding_notification.queue_key] == ["arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification", "alias/t4bp-security-sec-guardduty-dlq"]
    error_message = "target が入力 notify_topic_arn の Topic を向いていないか、queue がこの鍵の alias を指していません。"
  }

  assert {
    condition = [for s in jsondecode(module.finding_dlq_key.key_policy).Statement : s if s.Sid != "AccountKeyAdministration"] == [
      {
        Sid       = "PermissionSetsViaSqsRead0"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:CallerAccount" = "123456789012", "kms:ViaService" = "sqs.ap-northeast-1.amazonaws.com" }
          ArnLike      = { "aws:PrincipalArn" = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_t4bp-dlq-readers_*" }
        }
      },
      {
        Sid       = "SqsSenderEvents"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = "123456789012" } }
      },
      {
        Sid       = "SqsSenderEventsBySource"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { ArnEquals = { "aws:SourceArn" = [
          "arn:aws:events:ap-northeast-1:123456789012:rule/t4bp-security-sec-guardduty",
          "arn:aws:sqs:ap-northeast-1:123456789012:t4bp-security-sec-guardduty-dlq",
        ] } }
      },
    ]
    error_message = "dead-letter queue の鍵の Key Policy が、管理の委任のほかに、読み手の permission set の文と、EventBridge の2つの文（アカウントで限る文、この rule と queue の ARN で限る文）だけを持つ形になっていません。"
  }
}

run "no_reader_by_default" {
  command = apply

  variables {
    dlq_reader_permission_set_name = null
  }

  assert {
    condition     = [for s in jsondecode(module.finding_dlq_key.key_policy).Statement : s.Sid] == ["AccountKeyAdministration", "SqsSenderEvents", "SqsSenderEventsBySource"]
    error_message = "dlq_reader_permission_set_name を渡さないのに、Key Policy が人に復号を許す文を持っています。"
  }

  assert {
    condition     = [for s in jsondecode(module.finding_dlq_key.key_policy).Statement : s.Principal if s.Sid != "AccountKeyAdministration"] == [{ Service = "events.amazonaws.com" }, { Service = "events.amazonaws.com" }]
    error_message = "dlq_reader_permission_set_name を渡さないとき、管理の委任のほかの文の主体が EventBridge だけになっていません。"
  }
}
