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
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:ap-northeast-1:123456789012:itstab-security-ops-notification" }
  }
}

# 2つの鍵の取り違えを拾うため、鍵ごとに違う値を与える。
override_resource {
  target = aws_kms_key.topic
  values = {
    arn    = "arn:aws:kms:ap-northeast-1:123456789012:key/11111111-1111-4111-8111-111111111111"
    key_id = "11111111-1111-4111-8111-111111111111"
    id     = "11111111-1111-4111-8111-111111111111"
  }
}

override_resource {
  target = aws_kms_key.dlq
  values = {
    arn    = "arn:aws:kms:ap-northeast-1:123456789012:key/22222222-2222-4222-8222-222222222222"
    key_id = "22222222-2222-4222-8222-222222222222"
    id     = "22222222-2222-4222-8222-222222222222"
  }
}

variables {
  project = "itstab"
}

run "names_follow_the_replica_project" {
  command = plan

  assert {
    condition = [output.rule_name, output.queue_name, output.topic_name, output.topic_kms_alias_name, output.dlq_kms_alias_name] == [
      "itstab-security-sec-guardduty", "itstab-security-sec-guardduty-dlq", "itstab-security-ops-notification",
      "alias/itstab-security-ops-notification", "alias/itstab-security-sec-guardduty-dlq",
    ]
    error_message = "rule・queue・Topic・2つの alias の名前が、ユースケースと ops-notification の付ける名前（<project>-security-…）と違います。"
  }

  assert {
    condition = output.alarm_names == {
      failed       = "itstab-security-sec-guardduty-failed"
      dlq-sent     = "itstab-security-sec-guardduty-dlq-sent"
      dlq-failed   = "itstab-security-sec-guardduty-dlq-failed"
      success-rate = "itstab-security-sec-guardduty-success-rate"
    }
    error_message = "alarm の名前の output が、通知の module の4つの alarm の名前と違います。"
  }
}

# 宣言とのずれを拾うため実物を読む（ADR-0702 決定17 の但し書き）。鍵の ARN は作成後に決まるので mock の apply を使う。
run "outputs_match_the_declaration" {
  command = apply

  variables {
    declaration = jsondecode(file("../../../../../scripts/replica-test/expected/security-tooling.json")).kinds
    residue     = jsondecode(file("../../../../../scripts/replica-test/expected/security-tooling.json")).residue
  }

  assert {
    condition = { for kind in ["events-rule", "sqs-queue", "sns-topic"] : kind => { for n in var.declaration[kind].names : n.output => "itstab-${n.name}" } } == {
      events-rule = { rule_name = output.rule_name }
      sqs-queue   = { queue_name = output.queue_name }
      sns-topic   = { topic_name = output.topic_name }
    }
    error_message = "期待残存の宣言の rule・queue・Topic の名前が、種類ごとに、同じ名前を返す output に結び付いていません。"
  }

  assert {
    condition = { for n in var.declaration["kms-alias"].names : n.output => "alias/itstab-${n.name}" } == {
      topic_kms_alias_name = output.topic_kms_alias_name, dlq_kms_alias_name = output.dlq_kms_alias_name
    }
    error_message = "期待残存の宣言の alias の名前が、alias の名前の output に結び付いていません。"
  }

  assert {
    condition     = var.declaration["metric-alarm"].names_output == "alarm_names" && sort([for n in var.declaration["metric-alarm"].names : "itstab-${n.name}"]) == sort(values(output.alarm_names))
    error_message = "期待残存の宣言の alarm の名前が、alarm の名前の output の値の集合と違います。"
  }

  assert {
    condition = var.declaration["kms-key"].keys == [
      { arn_output = "topic_kms_key_arn", id_output = "topic_kms_key_id" }, { arn_output = "dlq_kms_key_arn", id_output = "dlq_kms_key_id" },
      ] && [output.topic_kms_key_arn, output.topic_kms_key_id, output.dlq_kms_key_arn, output.dlq_kms_key_id, output.region] == [
      "arn:aws:kms:ap-northeast-1:123456789012:key/11111111-1111-4111-8111-111111111111", "11111111-1111-4111-8111-111111111111",
      "arn:aws:kms:ap-northeast-1:123456789012:key/22222222-2222-4222-8222-222222222222", "22222222-2222-4222-8222-222222222222", "ap-northeast-1",
    ]
    error_message = "鍵の ARN と ID と region の output が、宣言の keys の順の鍵と provider の region になっていません。"
  }

  assert {
    condition     = [for r in var.residue : r.deletion_after_days if r.kind == "kms-key"] == [aws_kms_key.topic.deletion_window_in_days] && aws_kms_key.dlq.deletion_window_in_days == aws_kms_key.topic.deletion_window_in_days
    error_message = "2つの鍵の削除の猶予が、期待残存の宣言の鍵の deletion_after_days と違います。"
  }
}

run "wires_the_prerequisites" {
  command = apply

  assert {
    condition     = module.finding_notification.topic_arn == aws_sns_topic.this.arn && aws_sns_topic.this.kms_master_key_id == "arn:aws:kms:ap-northeast-1:123456789012:key/11111111-1111-4111-8111-111111111111"
    error_message = "rule の target が fixture の Topic でないか、Topic が Topic の鍵で暗号化されていません。"
  }

  assert {
    condition = [aws_kms_key_policy.topic.key_id, aws_kms_alias.topic.target_key_id, aws_kms_key_policy.dlq.key_id, aws_kms_alias.dlq.target_key_id] == [
      "11111111-1111-4111-8111-111111111111", "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "22222222-2222-4222-8222-222222222222",
    ]
    error_message = "2つの Key Policy と alias が、それぞれ Topic の鍵と DLQ の鍵に付いていません。"
  }

  assert {
    condition     = module.finding_notification.queue_key == "alias/itstab-security-sec-guardduty-dlq"
    error_message = "dead-letter queue が DLQ の鍵の alias で鍵を指していません。"
  }
}

# project の長さの範囲が、実物の期待残存の宣言の project_max_length と同じこと。
run "accepts_the_longest_project_of_the_declaration" {
  command = plan

  variables {
    project     = "itst123456789012"
    declaration = jsondecode(file("../../../../../scripts/replica-test/expected/security-tooling.json"))
  }

  assert {
    condition     = var.declaration.name_prefix == "itst" && var.declaration.project_max_length == length(var.project)
    error_message = "受ける最も長い project（接頭辞 itst と12文字）が、期待残存の宣言の接頭辞と project_max_length と違います。"
  }
}

run "rejects_a_project_longer_than_the_declaration" {
  command = plan

  variables {
    project = "itst1234567890123"
  }

  expect_failures = [var.project]
}

run "rejects_a_run_id_of_one_character" {
  command = plan

  variables {
    project = "itsta"
  }

  expect_failures = [var.project]
}

# fixture が呼べる internal は、層の宣言で finding-notification だけである（macie などを足すと落ちる）。
run "layer_declaration_allows_only_finding_notification" {
  command = plan

  variables {
    layer = jsondecode(file("../../../../../conftest/hcl/layer/decl.json")).layer_decl
  }

  assert {
    condition     = var.layer.fixture_internals["security-tooling"] == ["finding-notification"]
    error_message = "層の宣言の fixture_internals が、security-tooling に finding-notification だけを許していません。"
  }
}

run "rejects_a_project_outside_the_prefix" {
  command = plan

  variables {
    project = "itirab"
  }

  expect_failures = [var.project]
}

# 通知の経路の kms_key_arn が DLQ の鍵であること。Topic の鍵だけを別の region に置くと、Topic の鍵を渡したときは、通知の経路の
# queue の precondition（同じ region の鍵）で落ちる。
run "passes_the_dlq_key_to_the_notification_path" {
  command   = apply
  state_key = "dlq_key_input"

  override_resource {
    target = aws_kms_key.topic
    values = {
      arn    = "arn:aws:kms:us-west-2:123456789012:key/11111111-1111-4111-8111-111111111111"
      key_id = "11111111-1111-4111-8111-111111111111"
      id     = "11111111-1111-4111-8111-111111111111"
    }
  }

  assert {
    condition     = startswith(output.topic_kms_key_arn, "arn:aws:kms:us-west-2:")
    error_message = "Topic の鍵が、DLQ の鍵と別の region に置かれていません（この run は取り違えを検出しません）。"
  }
}
