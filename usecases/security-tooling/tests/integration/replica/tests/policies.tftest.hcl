# 写した3つの文書が、元の module に同じ入力を渡したときの出力と同じことを確かめる。入力は fixture の run の output から取る。
# Topic Policy は modules/sns の公開の output に無いので、その run の resource を読む。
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

run "fixture" {
  command = apply
}

run "topic_key_policy_matches_modules_kms" {
  command = apply

  module {
    source = "../../../../../modules/kms"
  }

  variables {
    name  = trimprefix(run.fixture.topic_kms_alias_name, "alias/")
    users = { services = { sns = [{ topic = run.fixture.topic_name, publishers = ["cloudwatch", "events"] }] } }
  }

  assert {
    condition     = jsondecode(output.key_policy) == jsondecode(run.fixture.copied_policies.topic_key)
    error_message = "fixture の Topic の鍵の Key Policy が、modules/kms に Topic と送り手（cloudwatch・events）を渡したときの文書と違います。"
  }
}

run "dlq_key_policy_matches_modules_kms" {
  command = apply

  module {
    source = "../../../../../modules/kms"
  }

  variables {
    name  = trimprefix(run.fixture.dlq_kms_alias_name, "alias/")
    users = { services = { sqs = [{ queue = run.fixture.queue_name, senders = ["events"], rules = [run.fixture.rule_name] }] } }
  }

  assert {
    condition     = jsondecode(output.key_policy) == jsondecode(run.fixture.copied_policies.dlq_key)
    error_message = "fixture の dead-letter queue の鍵の Key Policy が、modules/kms に queue と rule と送り手（events）を渡したときの文書と違います。"
  }
}

run "topic_policy_matches_modules_sns" {
  command = apply

  module {
    source = "../../../../../modules/sns"
  }

  variables {
    name              = run.fixture.topic_name
    kms_key_arn       = run.fixture.topic_kms_key_arn
    publishers        = ["cloudwatch", "events"]
    alarm_name_prefix = "${var.project}-"
  }

  assert {
    condition     = jsondecode(aws_sns_topic_policy.this.policy) == jsondecode(run.fixture.copied_policies.topic)
    error_message = "fixture の Topic Policy が、modules/sns に送り手（cloudwatch・events）と alarm の接頭辞 <project>- を渡したときの文書と違います。"
  }
}
