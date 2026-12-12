# Policy Test の入力を作る（make tf-policy）。ARN を与える理由は conftest/plan/README.md の「入力」。
mock_provider "aws" {
  override_during = plan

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

mock_provider "aws" {
  alias           = "security"
  override_during = plan

  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias           = "log_archive"
  override_during = plan

  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias           = "sandbox"
  override_during = plan

  mock_data "aws_caller_identity" {
    defaults = { account_id = "333333333333" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias           = "dev"
  override_during = plan

  mock_data "aws_caller_identity" {
    defaults = { account_id = "444444444444" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias           = "stg"
  override_during = plan

  mock_data "aws_caller_identity" {
    defaults = { account_id = "555555555555" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

mock_provider "aws" {
  alias           = "prd"
  override_during = plan

  mock_data "aws_caller_identity" {
    defaults = { account_id = "666666666666" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_openid_connect_provider.github
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.this["plan"]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.this["apply"]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.apply_identity
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply-identity" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.this["unlock_identity"]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-unlock-identity" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_role.this["unlock"]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-unlock" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.manage
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-identity-manage" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.governance[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-identity-governance" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.governance_2[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-identity-governance-2" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.governance_read[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-governance-read" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.governance_read_2[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-governance-read-2" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.governance_read_3[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-governance-read-3" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.governance_3[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-identity-governance-3" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.governance_4[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-identity-governance-4" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.members[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-identity-members" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.workload
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-workload" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_read
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-workload-read" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_2
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-workload-2" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_read_2
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-workload-read-2" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.workload_3
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-apply-workload-3" }
}

override_resource {
  target          = module.deployment_identity.module.github_oidc.aws_iam_policy.boundary["ops-notification"]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:policy/tabp-admin-ci-boundary-ops-notification" }
}

override_resource {
  target          = module.deployment_identity.module.service_linked_roles.aws_iam_service_linked_role.chatbot[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::123456789012:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_openid_connect_provider.github
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_role.this["plan"]
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:role/tabp-security-ci-plan" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_role.this["apply"]
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:role/tabp-security-ci-apply" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_role.this["unlock_identity"]
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:role/tabp-security-ci-unlock-identity" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_role.this["unlock"]
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:role/tabp-security-ci-unlock" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_role.apply_identity
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:role/tabp-security-ci-apply-identity" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.manage
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-apply-identity-manage" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.workload
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.workload_read
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-read" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.workload_2
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-2" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.workload_read_2
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-read-2" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.workload_3
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-apply-workload-3" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.boundary["ops-notification"]
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-boundary-ops-notification" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.security_tooling[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-apply-security-tooling" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.security_tooling_read[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-apply-security-tooling-read" }
}

override_resource {
  target          = module.deployment_identity_security.module.github_oidc.aws_iam_policy.boundary["security-tooling"]
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:policy/tabp-security-ci-boundary-security-tooling" }
}

override_resource {
  target          = module.deployment_identity_security.module.service_linked_roles.aws_iam_service_linked_role.chatbot[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::111111111111:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_openid_connect_provider.github
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:oidc-provider/token.actions.githubusercontent.com" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_role.this["plan"]
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-plan" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_role.this["apply"]
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-apply" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_role.this["unlock_identity"]
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-unlock-identity" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_role.this["unlock"]
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-unlock" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_role.apply_identity
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:role/tabp-log-archive-ci-apply-identity" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_policy.manage
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:policy/tabp-log-archive-ci-apply-identity-manage" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_policy.workload
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:policy/tabp-log-archive-ci-apply-workload" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_policy.workload_read
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:policy/tabp-log-archive-ci-apply-workload-read" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_policy.workload_2
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:policy/tabp-log-archive-ci-apply-workload-2" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_policy.workload_read_2
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:policy/tabp-log-archive-ci-apply-workload-read-2" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_policy.workload_3
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:policy/tabp-log-archive-ci-apply-workload-3" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_policy.boundary["ops-notification"]
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:policy/tabp-log-archive-ci-boundary-ops-notification" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_policy.audit_evidence[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:policy/tabp-log-archive-ci-apply-audit-evidence" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.github_oidc.aws_iam_policy.boundary["audit-evidence"]
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:policy/tabp-log-archive-ci-boundary-audit-evidence" }
}

override_resource {
  target          = module.deployment_identity_log_archive.module.service_linked_roles.aws_iam_service_linked_role.chatbot[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::222222222222:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_openid_connect_provider.github
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:oidc-provider/token.actions.githubusercontent.com" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.this["plan"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-plan" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.this["apply"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-apply" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.this["unlock_identity"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-unlock-identity" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.this["unlock"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-unlock" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.this["integration"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-integration" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.this["cleanup"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-cleanup" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.this["integration_config"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-integration-config" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_role.apply_identity
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:role/tabp-sandbox-ci-apply-identity" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.manage
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-apply-identity-manage" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.workload
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-apply-workload" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.workload_read
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-apply-workload-read" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.workload_2
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-apply-workload-2" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.workload_read_2
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-apply-workload-read-2" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.workload_3
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-apply-workload-3" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.boundary["ops-notification"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-boundary-ops-notification" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.integration_boundary[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-boundary" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.image_registry[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-apply-image-registry" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.image_registry_read[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-apply-image-registry-read" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.boundary["image-registry"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-boundary-image-registry" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.replica["integration-audit-evidence"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-audit-evidence" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.replica["integration-audit-evidence-2"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-audit-evidence-2" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.replica["integration-audit-evidence-3"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-audit-evidence-3" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.replica["integration-private-aws-access"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-private-aws-access" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.replica["integration-private-aws-access-2"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-private-aws-access-2" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.replica["integration-image-registry"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-image-registry" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.replica["integration-ops-notification"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-ops-notification" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.replica["integration-ops-notification-2"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-ops-notification-2" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.github_oidc.aws_iam_policy.replica["integration-security-tooling"]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:policy/tabp-sandbox-ci-integration-security-tooling" }
}

override_resource {
  target          = module.deployment_identity_sandbox.module.service_linked_roles.aws_iam_service_linked_role.chatbot[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::333333333333:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_openid_connect_provider.github
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:oidc-provider/token.actions.githubusercontent.com" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_role.this["plan"]
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:role/tabp-dev-ci-plan" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_role.this["apply"]
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:role/tabp-dev-ci-apply" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_role.this["unlock_identity"]
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:role/tabp-dev-ci-unlock-identity" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_role.this["unlock"]
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:role/tabp-dev-ci-unlock" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_role.apply_identity
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:role/tabp-dev-ci-apply-identity" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.manage
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-apply-identity-manage" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.workload
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-apply-workload" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.workload_read
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-apply-workload-read" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.workload_2
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-apply-workload-2" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.workload_read_2
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-apply-workload-read-2" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.workload_3
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-apply-workload-3" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.boundary["ops-notification"]
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-boundary-ops-notification" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.image_registry[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-apply-image-registry" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.image_registry_read[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-apply-image-registry-read" }
}

override_resource {
  target          = module.deployment_identity_dev.module.github_oidc.aws_iam_policy.boundary["image-registry"]
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:policy/tabp-dev-ci-boundary-image-registry" }
}

override_resource {
  target          = module.deployment_identity_dev.module.service_linked_roles.aws_iam_service_linked_role.chatbot[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::444444444444:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_openid_connect_provider.github
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:oidc-provider/token.actions.githubusercontent.com" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_role.this["plan"]
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:role/tabp-stg-ci-plan" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_role.this["apply"]
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:role/tabp-stg-ci-apply" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_role.this["unlock_identity"]
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:role/tabp-stg-ci-unlock-identity" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_role.this["unlock"]
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:role/tabp-stg-ci-unlock" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_role.apply_identity
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:role/tabp-stg-ci-apply-identity" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.manage
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-apply-identity-manage" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.workload
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-apply-workload" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.workload_read
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-apply-workload-read" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.workload_2
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-apply-workload-2" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.workload_read_2
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-apply-workload-read-2" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.workload_3
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-apply-workload-3" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.boundary["ops-notification"]
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-boundary-ops-notification" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.image_registry[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-apply-image-registry" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.image_registry_read[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-apply-image-registry-read" }
}

override_resource {
  target          = module.deployment_identity_stg.module.github_oidc.aws_iam_policy.boundary["image-registry"]
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:policy/tabp-stg-ci-boundary-image-registry" }
}

override_resource {
  target          = module.deployment_identity_stg.module.service_linked_roles.aws_iam_service_linked_role.chatbot[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::555555555555:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_openid_connect_provider.github
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:oidc-provider/token.actions.githubusercontent.com" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_role.this["plan"]
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:role/tabp-prd-ci-plan" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_role.this["apply"]
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:role/tabp-prd-ci-apply" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_role.this["unlock_identity"]
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:role/tabp-prd-ci-unlock-identity" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_role.this["unlock"]
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:role/tabp-prd-ci-unlock" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_role.apply_identity
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:role/tabp-prd-ci-apply-identity" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.manage
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-apply-identity-manage" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.workload
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-apply-workload" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.workload_read
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-apply-workload-read" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.workload_2
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-apply-workload-2" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.workload_read_2
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-apply-workload-read-2" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.workload_3
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-apply-workload-3" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.boundary["ops-notification"]
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-boundary-ops-notification" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.image_registry[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-apply-image-registry" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.image_registry_read[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-apply-image-registry-read" }
}

override_resource {
  target          = module.deployment_identity_prd.module.github_oidc.aws_iam_policy.boundary["image-registry"]
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:policy/tabp-prd-ci-boundary-image-registry" }
}

override_resource {
  target          = module.deployment_identity_prd.module.service_linked_roles.aws_iam_service_linked_role.chatbot[0]
  override_during = plan
  values          = { arn = "arn:aws:iam::666666666666:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot" }
}

run "policy_input" {
  command = plan
}
