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
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:ap-northeast-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
      key_id = "1234abcd-12ab-34cd-56ef-1234567890ab"
    }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:ap-northeast-1:123456789012:itstab-security-ops-notification" }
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

# 写しと正本のずれの検査なので、実物の期待残存の宣言を読む（ADR-0702 決定17 の但し書き）。宣言の名前が、名前を返す output に
# 結び付いていること。鍵の ARN は作成の後に決まるので、mock の apply で値を決める。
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
      aws_kms_key.topic.arn, aws_kms_key.topic.key_id, aws_kms_key.dlq.arn, aws_kms_key.dlq.key_id, "ap-northeast-1",
    ]
    error_message = "鍵の ARN と ID と region の output が、宣言の keys の順の鍵と provider の region になっていません。"
  }

  assert {
    condition     = [for r in var.residue : r.deletion_after_days if r.kind == "kms-key"] == [aws_kms_key.topic.deletion_window_in_days] && aws_kms_key.dlq.deletion_window_in_days == aws_kms_key.topic.deletion_window_in_days
    error_message = "2つの鍵の削除の猶予が、期待残存の宣言の鍵の deletion_after_days と違います。"
  }
}

# 通知の経路の入力が、fixture の前提の resource を指すこと。
run "wires_the_prerequisites" {
  command = apply

  assert {
    condition     = module.finding_notification.topic_arn == aws_sns_topic.this.arn && aws_sns_topic.this.kms_master_key_id == aws_kms_key.topic.arn
    error_message = "rule の target が fixture の Topic でないか、Topic が fixture の Topic の鍵で暗号化されていません。"
  }

  assert {
    condition     = module.finding_notification.queue_key == aws_kms_alias.dlq.name && aws_kms_alias.dlq.target_key_id == aws_kms_key.dlq.key_id && aws_kms_alias.topic.target_key_id == aws_kms_key.topic.key_id
    error_message = "dead-letter queue が fixture の alias で鍵を指していないか、2つの alias が fixture の鍵を指していません。"
  }

}

run "rejects_a_project_outside_the_prefix" {
  command = plan

  variables {
    project = "itirab"
  }

  expect_failures = [var.project]
}
