# 鍵・Log Group・CloudTrail が引き受ける role の組み合わせ（security-tooling/ADR-0101 決定5）。role の値は
# internal/cloudtrail-logs の、Log Group の保持・鍵・削除の保護の値は Policy Test（plan.security_tooling）が見る。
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

# 作成後の Log Group の arn は、API が返す形（:* を除く）にする。
override_resource {
  target = module.log_group.aws_cloudwatch_log_group.this
  values = { arn = "arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs" }
}

# 取り違えが見えるよう、reference とは別の値を渡す。
variables {
  project                    = "t4bp"
  archive                    = { bucket_name = "t4bp-log-archive-audit-222222222222-ap-northeast-1-an", kms_key_arn = "arn:aws:kms:ap-northeast-1:222222222222:key/abcdef01-2345-6789-abcd-ef0123456789" }
  finding_export_bucket_name = "t4bp-log-archive-audit-gd-222222222222-ap-northeast-1-an"
  permissions_boundary_arn   = "arn:aws:iam::123456789012:policy/t4bp-security-ci-boundary-security-tooling"
  log_retention_days         = 400
  notify_topic_arn           = "arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"
}

run "log_group" {
  command = apply

  assert {
    condition     = [module.log_group.log_group_name, output.log_group_arn, module.log_key.alias_name] == ["t4bp-security-sec-cloudtrail-logs", "arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs", "alias/t4bp-security-sec-cloudtrail-logs"]
    error_message = "Log Group と鍵の alias が <project>-security-sec-cloudtrail-logs の名前になっていないか、出力 log_group_arn がその ARN（:* を除く）になっていません。"
  }

  # role の inline policy は Log Group の ARN を名前から組む。作られた Log Group の arn と一致しなければ、配送の権限が別の Log Group を指す。
  assert {
    condition     = module.cloudtrail_logs.log_group_arn == module.log_group.log_group_arn
    error_message = "role の inline policy に組んだ Log Group の ARN が、作られた Log Group の arn と一致しません。"
  }

  assert {
    condition = module.log_group.alarm_actions == {
      for k in ["root-usage", "break-glass-sign-in", "break-glass-assume-role", "break-glass-switch-role", "assume-root"] :
      k => toset(["arn:aws:sns:ap-northeast-1:123456789012:t4bp-security-ops-notification"])
    }
    error_message = "5つの事象の alarm の宛先が、入力 notify_topic_arn の Topic だけになっていません。"
  }
}

run "key_policy" {
  command = apply

  assert {
    condition = [for s in jsondecode(module.log_key.key_policy).Statement : { sid = s.Sid, principal = s.Principal, context = s.Condition.ArnEquals["kms:EncryptionContext:aws:logs:arn"] } if s.Sid != "AccountKeyAdministration"] == [
      { sid = "LogsService", principal = { Service = "logs.ap-northeast-1.amazonaws.com" }, context = ["arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs"] },
      { sid = "RolesViaLogs0", principal = { AWS = ["arn:aws:iam::123456789012:role/t4bp-security-sec-cloudtrail-logs"] }, context = ["arn:aws:logs:ap-northeast-1:123456789012:log-group:t4bp-security-sec-cloudtrail-logs"] },
    ]
    error_message = "Log Group の鍵の Key Policy が、CloudWatch Logs のサービスと CloudTrail が引き受ける role を、この Log Group の暗号化コンテキストに限って許していません。"
  }
}
