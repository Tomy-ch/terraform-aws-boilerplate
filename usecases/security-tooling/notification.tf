# GuardDuty の finding の通知（security-tooling/ADR-0103）。rule・dead-letter queue・その鍵と alias・alarm の名前と接頭辞は、
# organization-baseline の SCP deny-detection-stop が守る名前である（security-tooling/ADR-0201 決定1）。
locals {
  finding_notification_name = "${var.project}-security-sec-guardduty"
  finding_dlq_name          = "${local.finding_notification_name}-dlq"
}

data "aws_region" "current" {}

# dead-letter queue の鍵。EventBridge の文は、アカウントで限る文と、rule と queue の ARN で限る文の2つを持つ（security-tooling/ADR-0103 決定4）。
module "finding_dlq_key" {
  source = "../../modules/kms"

  name = local.finding_dlq_name
  users = {
    services = { sqs = [{ queue = local.finding_dlq_name, senders = ["events"], rules = [local.finding_notification_name] }] }
    # IAM Identity Center の region は、provider の region と同じとして扱う（README の unsupported）。
    permission_sets = var.dlq_reader_permission_set_name == null ? [] : [{
      name                   = var.dlq_reader_permission_set_name
      identity_center_region = data.aws_region.current.region
      sqs                    = true
    }]
  }
}

module "finding_notification" {
  source = "./internal/finding-notification"

  name               = local.finding_notification_name
  notify_topic_arn   = var.notify_topic_arn
  kms_key_alias_name = module.finding_dlq_key.alias_name
  kms_key_arn        = module.finding_dlq_key.key_arn
}
