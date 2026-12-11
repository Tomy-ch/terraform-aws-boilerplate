mock_provider "aws" {
  mock_data "aws_ssm_parameter" {
    defaults = { value = "{\"security\":\"security@example.com\",\"log-archive\":\"log-archive@example.com\",\"dev\":\"dev@example.com\",\"stg\":\"stg@example.com\",\"prd\":\"prd@example.com\",\"sandbox\":\"sandbox@example.com\"}" }
  }
  mock_resource "aws_organizations_organization" {
    defaults = {
      id                = "o-exampleorg1"
      master_account_id = "111111111111"
      roots             = [{ id = "r-exam", arn = "arn:aws:organizations::111111111111:root/o-exampleorg1/r-exam", name = "Root", policy_types = [] }]
    }
  }
  # 委任管理者の指定は、Provider がアカウントの ID を12桁の数字として検査する。
  mock_resource "aws_organizations_account" {
    defaults = { id = "111111111111" }
  }
}

variables {
  project                  = "tabp"
  break_glass_role_name    = "tabp-break-glass"
  break_glass_role_path    = "/break-glass/"
  bootstrap_read_role_name = "tabp-bootstrap-read"
  bootstrap_read_role_path = "/bootstrap/"
  bootstrapping            = ["security", "log-archive", "dev", "stg", "prd", "sandbox"]
  delegated_admin_regions  = ["ap-northeast-1"]
  used_regions             = ["ap-northeast-1", "us-east-1"]
}

override_resource {
  target = aws_organizations_organizational_unit.top["Security"]
  values = { id = "ou-exam-security" }
}

override_resource {
  target = aws_organizations_organizational_unit.top["Workloads"]
  values = { id = "ou-exam-workload" }
}

override_resource {
  target = aws_organizations_organizational_unit.workloads["Prod"]
  values = { id = "ou-exam-prodprod" }
}

override_resource {
  target = aws_organizations_organizational_unit.workloads["NonProd"]
  values = { id = "ou-exam-nonprodx" }
}

override_resource {
  target = aws_organizations_organizational_unit.top["Sandbox"]
  values = { id = "ou-exam-sandboxx" }
}

override_resource {
  target = aws_organizations_organizational_unit.top["PolicyStaging"]
  values = { id = "ou-exam-stagingx" }
}

run "organization" {
  command = plan

  assert {
    condition     = aws_organizations_organization.this.feature_set == "ALL"
    error_message = "組織は all features で作ってください。"
  }

  assert {
    condition     = toset(aws_organizations_organization.this.enabled_policy_types) == toset(["DECLARATIVE_POLICY_EC2", "GUARDDUTY_POLICY", "INSPECTOR_POLICY", "RESOURCE_CONTROL_POLICY", "SERVICE_CONTROL_POLICY"])
    error_message = "有効にする policy の種類は SCP・RCP・EC2 の declarative policy・GuardDuty の policy・Inspector の policy の5つです。"
  }

  assert {
    condition     = aws_organizations_aws_service_access.iam.service_principal == "iam.amazonaws.com"
    error_message = "Terraform が持つ信頼アクセスは IAM だけです。"
  }

  assert {
    condition     = toset(aws_iam_organizations_features.this.enabled_features) == toset(["RootCredentialsManagement", "RootSessions"])
    error_message = "root の資格情報の中央管理と特権のセッションの両方を有効にしてください。"
  }
}

run "organizational_units" {
  command = apply

  assert {
    condition     = output.management_account_id == "111111111111"
    error_message = "management_account_id が、組織の管理アカウントの ID を返していません。"
  }

  assert {
    condition     = toset(keys(aws_organizations_organizational_unit.top)) == toset(["Security", "Workloads", "Sandbox", "PolicyStaging"])
    error_message = "Root の直下の OU は Security・Workloads・Sandbox・PolicyStaging です。"
  }

  assert {
    condition     = alltrue([for ou in aws_organizations_organizational_unit.top : ou.parent_id == "r-exam"])
    error_message = "Root の直下の OU の親は Root です。"
  }

  assert {
    condition     = toset(keys(aws_organizations_organizational_unit.workloads)) == toset(["Prod", "NonProd"])
    error_message = "Workloads の下の OU は Prod と NonProd です。"
  }

  assert {
    condition     = alltrue([for ou in aws_organizations_organizational_unit.workloads : ou.parent_id == "ou-exam-workload"])
    error_message = "Prod と NonProd の親は Workloads です。"
  }
}

run "policies" {
  command = apply

  assert {
    condition = { for k, p in aws_organizations_policy.this : k => p.type } == {
      deny-leave-and-close           = "SERVICE_CONTROL_POLICY"
      deny-bootstrap-role            = "SERVICE_CONTROL_POLICY"
      deny-state-write               = "SERVICE_CONTROL_POLICY"
      protect-governance-roles       = "SERVICE_CONTROL_POLICY"
      deny-guardduty-stop            = "SERVICE_CONTROL_POLICY"
      deny-detection-stop            = "SERVICE_CONTROL_POLICY"
      protect-identity-center-roles  = "SERVICE_CONTROL_POLICY"
      deny-root-user                 = "SERVICE_CONTROL_POLICY"
      deny-iam-user                  = "SERVICE_CONTROL_POLICY"
      deny-baseline-stop             = "SERVICE_CONTROL_POLICY"
      deny-enable-region             = "SERVICE_CONTROL_POLICY"
      protect-log-vault              = "SERVICE_CONTROL_POLICY"
      data-perimeter-prod-resources  = "SERVICE_CONTROL_POLICY"
      data-perimeter-org-principals  = "RESOURCE_CONTROL_POLICY"
      data-perimeter-prod-principals = "RESOURCE_CONTROL_POLICY"
      ec2-defaults                   = "DECLARATIVE_POLICY_EC2"
      inspector-scans                = "INSPECTOR_POLICY"
      guardduty-enablement           = "GUARDDUTY_POLICY"
    }
    error_message = "policy の一覧と種類が計画と違います。"
  }

  assert {
    condition     = alltrue([for k, p in aws_organizations_policy.this : p.name == "tabp-${k}"])
    error_message = "policy の名前は <project>-<policy> です。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-leave-and-close"].content).Statement == [{
      Sid      = "DenyLeaveOrganizationAndCloseAccount"
      Effect   = "Deny"
      Action   = ["account:CloseAccount", "organizations:LeaveOrganization"]
      Resource = "*"
    }]
    error_message = "離脱と閉鎖の拒否の文書が違います。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-root-user"].content).Statement[0].Condition == {
      ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::*:root" }
      Null    = { "aws:AssumedRoot" = "true" }
    }
    error_message = "root の拒否は、sts:AssumeRoot の特権のセッション（aws:AssumedRoot が在る要求）を外してください。"
  }

  assert {
    condition = (
      length(jsondecode(aws_organizations_policy.this["deny-state-write"].content).Statement) == 1 &&
      jsondecode(aws_organizations_policy.this["deny-state-write"].content).Statement[0].Effect == "Deny" &&
      keys(jsondecode(aws_organizations_policy.this["deny-state-write"].content).Statement[0].Condition) == ["ArnNotLike"] &&
      keys(jsondecode(aws_organizations_policy.this["deny-state-write"].content).Statement[0].Condition.ArnNotLike) == ["aws:PrincipalArn"]
    )
    error_message = "state の書き込みの拒否は、Effect が Deny の文1つで、Condition は ArnNotLike の aws:PrincipalArn だけです。"
  }

  assert {
    condition = toset(jsondecode(aws_organizations_policy.this["deny-state-write"].content).Statement[0].Condition.ArnNotLike["aws:PrincipalArn"]) == toset(concat(
      flatten([for env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"] : [
        for suffix in ["apply", "apply-identity", "unlock", "unlock-identity"] : "arn:aws:iam::*:role/tabp-${env}-ci-${suffix}"
      ]]),
      ["arn:aws:iam::*:role/break-glass/tabp-break-glass"],
    ))
    error_message = "state の書き込みの拒否から外すのは、メンバーの env の CI の apply 系と lock の解除の role と break-glass の role だけです。"
  }

  assert {
    condition = (
      jsondecode(aws_organizations_policy.this["protect-governance-roles"].content).Statement[0].Resource == "arn:aws:iam::*:role/break-glass/tabp-break-glass" &&
      jsondecode(aws_organizations_policy.this["protect-governance-roles"].content).Statement[0].Condition == { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/stacksets-exec-*" } }
    )
    error_message = "統制の role の保護の対象は break-glass の role で、外すのは StackSet の実行の role（stacksets-exec-*）だけです。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-governance-roles"].content).Statement[1] == {
      Sid      = "DenyStackSetsExecutionRoleChange"
      Effect   = "Deny"
      Action   = ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
      Resource = "arn:aws:iam::*:role/stacksets-exec-*"
    }
    error_message = "例外にした StackSet の実行の role の名前を、メンバーの主体が作ったり変えたりすることを拒んでください。"
  }

  # 立ち上げの読み取りの role も StackSet の実行の role のほかには変えさせない（organization-baseline/ADR-0203）。
  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-governance-roles"].content).Statement[2] == {
      Sid       = "DenyBootstrapReadRoleChange"
      Effect    = "Deny"
      Action    = ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
      Resource  = "arn:aws:iam::*:role/bootstrap/tabp-bootstrap-read"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/stacksets-exec-*" } }
    }
    error_message = "立ち上げの読み取りの role の変更を、StackSet の実行の role のほかに拒んでください。"
  }

  assert {
    condition     = output.root_id == "r-exam"
    error_message = "root_id は組織の Root の ID です。"
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.this["data-perimeter-prod-resources"].content).Statement[0].Condition["ForAnyValue:StringLike"]["aws:ResourceOrgPaths"] == "o-exampleorg1/r-exam/ou-exam-workload/ou-exam-prodprod/*"
    error_message = "下位の環境の SCP は Prod の OU の path の resource を拒んでください。"
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.this["data-perimeter-org-principals"].content).Statement[0].Condition.StringNotEqualsIfExists["aws:PrincipalOrgID"] == "o-exampleorg1"
    error_message = "組織の境界の RCP は組織の ID で限ってください。"
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.this["data-perimeter-prod-principals"].content).Statement[1].Condition.StringNotEqualsIfExists["aws:PrincipalAccount"] == "111111111111"
    error_message = "Prod の RCP は、role の引き受けだけを管理アカウントの主体に開けてください。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["ec2-defaults"].content) == {
      ec2_attributes = {
        serial_console_access        = { status = { "@@assign" = "disabled" } }
        image_block_public_access    = { state = { "@@assign" = "block_new_sharing" } }
        snapshot_block_public_access = { state = { "@@assign" = "block_all_sharing" } }
        instance_metadata_defaults = {
          http_tokens                 = { "@@assign" = "required" }
          http_put_response_hop_limit = { "@@assign" = "2" }
          http_endpoint               = { "@@assign" = "no_preference" }
          instance_metadata_tags      = { "@@assign" = "no_preference" }
          http_tokens_enforced        = { "@@assign" = "enabled" }
        }
      }
    }
    error_message = "EC2 の declarative policy の値が計画と違います。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-bootstrap-role"].content).Statement == [{
      Sid       = "DenyOrganizationAccountAccessRole"
      Effect    = "Deny"
      Action    = "*"
      Resource  = "*"
      Condition = { ArnLike = { "aws:PrincipalArn" = ["arn:aws:iam::*:role/OrganizationAccountAccessRole", "arn:aws:iam::*:role/bootstrap/tabp-bootstrap-read"] } }
    }]
    error_message = "立ち上げの role の拒否の文書が違います。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-iam-user"].content).Statement[0].Action == [
      "iam:CreateAccessKey",
      "iam:CreateLoginProfile",
      "iam:CreateServiceSpecificCredential",
      "iam:CreateUser",
      "iam:UploadSSHPublicKey",
      "iam:UploadSigningCertificate",
    ]
    error_message = "IAM user と長期の資格情報の作成の拒否が、Action をすべて持っていません。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-guardduty-stop"].content).Statement[0].Action == [
      "guardduty:DeleteDetector",
      "guardduty:DisassociateFromAdministratorAccount",
      "guardduty:DisassociateFromMasterAccount",
      "guardduty:UpdateDetector",
    ]
    error_message = "sandbox の GuardDuty の拒否の Action が違います。"
  }

  assert {
    condition = (
      jsondecode(aws_organizations_policy.this["deny-state-write"].content).Statement[0].Action == ["s3:DeleteObject*", "s3:PutObject*", "s3:Replicate*", "s3:RestoreObject"] &&
      jsondecode(aws_organizations_policy.this["deny-state-write"].content).Statement[0].Resource == "arn:aws:s3:::tabp-*-tfstate-*/*"
    )
    error_message = "state の書き込みの拒否の Action か Resource が違います。"
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.this["protect-governance-roles"].content).Statement[0].Action == ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
    error_message = "break-glass の role の保護の Action が違います。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["data-perimeter-prod-principals"].content).Statement[0] == {
      Sid       = "DenyPrincipalsOutsideProd"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["kms:*", "s3:*", "secretsmanager:*"]
      Resource  = "*"
      Condition = {
        "ForAllValues:StringNotLike" = { "aws:PrincipalOrgPaths" = "o-exampleorg1/r-exam/ou-exam-workload/ou-exam-prodprod/*" }
        BoolIfExists                 = { "aws:PrincipalIsAWSService" = "false" }
      }
    }
    error_message = "Prod の RCP の1つ目の文が違います。"
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.this["data-perimeter-org-principals"].content).Statement[0].Action == ["kms:*", "s3:*", "secretsmanager:*", "sts:AssumeRole"]
    error_message = "組織の境界の RCP の Action が違います。"
  }

  assert {
    condition     = alltrue([for k, p in aws_organizations_policy.this : length(p.content) <= (p.type == "RESOURCE_CONTROL_POLICY" ? 5120 : 10240)])
    error_message = "policy の文書が上限（RCP 5,120 文字、ほかは SCP と同じ 10,240 文字。GuardDuty・Inspector の policy と declarative policy の上限は quota の頁に無いので、SCP の線を当てる）を超えます。"
  }
}

run "attachments" {
  command   = apply
  state_key = "attachments"

  # 管理アカウントの ID を、メンバーのアカウントの mock の ID と違う値にする。
  override_resource {
    target = aws_organizations_organization.this
    values = {
      id                = "o-exampleorg1"
      master_account_id = "123456789012"
      roots             = [{ id = "r-exam", arn = "arn:aws:organizations::123456789012:root/o-exampleorg1/r-exam", name = "Root", policy_types = [] }]
    }
  }

  assert {
    condition     = aws_organizations_policy_attachment.this["deny-leave-and-close/root"].target_id == "r-exam"
    error_message = "Root に付けるのは離脱と閉鎖の拒否です。"
  }

  assert {
    condition     = [for k, a in aws_organizations_policy_attachment.this : k if a.target_id == "r-exam"] == ["deny-leave-and-close/root"]
    error_message = "Root に付けてよいのは離脱と閉鎖の拒否だけです。新しい policy は PolicyStaging で試してから広げます。"
  }

  assert {
    condition = toset([for k, a in aws_organizations_policy_attachment.this : split("/", k)[0] if a.target_id == "ou-exam-stagingx"]) == toset([
      "deny-state-write",
      "data-perimeter-prod-resources",
      "ec2-defaults",
      "deny-detection-stop",
      "protect-identity-center-roles",
      "protect-governance-roles",
      "deny-root-user",
      "deny-guardduty-stop",
      "deny-baseline-stop",
      "deny-enable-region",
      "data-perimeter-org-principals",
      "inspector-scans",
      "guardduty-enablement",
    ])
    error_message = "PolicyStaging に付けるのは、試している deny-detection-stop・protect-identity-center-roles と、最終の付け先に Sandbox を含む policy の写しです。ほかの広げた policy は外します。"
  }

  # 試している policy は、PolicyStaging の外に付かない。
  assert {
    condition     = { for k, a in aws_organizations_policy_attachment.this : k => a.target_id if split("/", k)[0] == "deny-detection-stop" || a.policy_id == aws_organizations_policy.this["deny-detection-stop"].id } == { "deny-detection-stop/policy-staging" = "ou-exam-stagingx" } && aws_organizations_policy_attachment.this["deny-detection-stop/policy-staging"].policy_id == aws_organizations_policy.this["deny-detection-stop"].id
    error_message = "deny-detection-stop は、試している間は PolicyStaging にだけ付けます（organization-baseline/ADR-0101 決定4）。"
  }

  assert {
    condition     = { for k, a in aws_organizations_policy_attachment.this : k => a.target_id if split("/", k)[0] == "protect-identity-center-roles" || a.policy_id == aws_organizations_policy.this["protect-identity-center-roles"].id } == { "protect-identity-center-roles/policy-staging" = "ou-exam-stagingx" } && aws_organizations_policy_attachment.this["protect-identity-center-roles/policy-staging"].policy_id == aws_organizations_policy.this["protect-identity-center-roles"].id
    error_message = "protect-identity-center-roles は、試している間は PolicyStaging にだけ付けます（organization-baseline/ADR-0101 決定4・決定5）。"
  }

  # Identity Center は、メンバーで role と SAML provider を service-linked role で置く（SCP を受けない）ので、例外を置かない。
  # Action を * にすると、role の ARN を Resource に持つ引き受けまで文に入る（organization-baseline/ADR-0101 決定5）。
  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-identity-center-roles"].content).Statement == [{
      Sid      = "DenyIdentityCenterRoleChange"
      Effect   = "Deny"
      Action   = ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
      Resource = "arn:aws:iam::*:role/aws-reserved/sso.amazonaws.com/*"
      }, {
      Sid      = "DenyIdentityCenterSamlProviderChange"
      Effect   = "Deny"
      Action   = ["iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"]
      Resource = "arn:aws:iam::*:saml-provider/AWSSSO_*"
    }]
    error_message = "protect-identity-center-roles は、メンバーの IAM Identity Center の role と SAML provider への書き込みの動詞を、例外なしに拒む2つの文です（organization-baseline/ADR-0101 決定5）。"
  }

  # 試しの間の sandbox に Sandbox の policy を効かせるため、最終の付け先に Sandbox を含む policy は PolicyStaging にも付く
  # （organization-baseline/ADR-0101 決定4）。下の assert は Sandbox に付く policy が無いと何も見ないので、在ることも見る。
  assert {
    condition     = length([for k, a in aws_organizations_policy_attachment.this : k if a.target_id == "ou-exam-sandboxx"]) > 0
    error_message = "Sandbox に付く policy がありません。"
  }

  assert {
    condition = alltrue([
      for p, policy in aws_organizations_policy.this : contains([for k, a in aws_organizations_policy_attachment.this : a.target_id if split("/", k)[0] == p], "ou-exam-stagingx")
      if contains([for k, a in aws_organizations_policy_attachment.this : a.target_id if split("/", k)[0] == p], "ou-exam-sandboxx")
    ])
    error_message = "Sandbox に付く policy が、PolicyStaging に付いていません。"
  }

  # 最終の付け先へ広げた policy は、organization-baseline/ADR-0101 決定5〜7 の表の付け先にだけ付く。
  assert {
    condition = {
      for p, policy in aws_organizations_policy.this :
      p => toset([for k, a in aws_organizations_policy_attachment.this : a.target_id if split("/", k)[0] == p]) if policy.type == "RESOURCE_CONTROL_POLICY"
      } == {
      data-perimeter-org-principals  = toset(["ou-exam-security", "ou-exam-workload", "ou-exam-sandboxx", "ou-exam-stagingx"])
      data-perimeter-prod-principals = toset(["ou-exam-prodprod"])
    }
    error_message = "RCP とその付け先が、organization-baseline/ADR-0101 決定6 の表（組織の外の主体の拒否は Security・Workloads・Sandbox、Prod の外の主体の拒否は Prod）と違います。RCP を足すなら、この表にも足します。"
  }

  assert {
    condition = {
      for k, a in aws_organizations_policy_attachment.this : k => a.target_id
      if contains(["deny-state-write", "protect-governance-roles", "deny-root-user", "deny-iam-user", "deny-guardduty-stop", "deny-baseline-stop", "protect-log-vault", "deny-enable-region", "data-perimeter-prod-resources"], split("/", k)[0])
      } == {
      "deny-state-write/security"                            = "ou-exam-security"
      "deny-state-write/workloads"                           = "ou-exam-workload"
      "deny-state-write/sandbox"                             = "ou-exam-sandboxx"
      "deny-state-write/policy-staging-sandbox"              = "ou-exam-stagingx"
      "protect-governance-roles/security"                    = "ou-exam-security"
      "protect-governance-roles/workloads"                   = "ou-exam-workload"
      "protect-governance-roles/sandbox"                     = "ou-exam-sandboxx"
      "protect-governance-roles/policy-staging-sandbox"      = "ou-exam-stagingx"
      "deny-root-user/security"                              = "ou-exam-security"
      "deny-root-user/workloads"                             = "ou-exam-workload"
      "deny-root-user/sandbox"                               = "ou-exam-sandboxx"
      "deny-root-user/policy-staging-sandbox"                = "ou-exam-stagingx"
      "deny-iam-user/security"                               = "ou-exam-security"
      "deny-iam-user/workloads"                              = "ou-exam-workload"
      "deny-guardduty-stop/sandbox"                          = "ou-exam-sandboxx"
      "deny-guardduty-stop/policy-staging-sandbox"           = "ou-exam-stagingx"
      "deny-baseline-stop/security"                          = "ou-exam-security"
      "deny-baseline-stop/workloads"                         = "ou-exam-workload"
      "deny-baseline-stop/sandbox"                           = "ou-exam-sandboxx"
      "deny-baseline-stop/policy-staging-sandbox"            = "ou-exam-stagingx"
      "protect-log-vault/security"                           = "ou-exam-security"
      "deny-enable-region/security"                          = "ou-exam-security"
      "deny-enable-region/workloads"                         = "ou-exam-workload"
      "deny-enable-region/sandbox"                           = "ou-exam-sandboxx"
      "deny-enable-region/policy-staging-sandbox"            = "ou-exam-stagingx"
      "data-perimeter-prod-resources/nonprod"                = "ou-exam-nonprodx"
      "data-perimeter-prod-resources/sandbox"                = "ou-exam-sandboxx"
      "data-perimeter-prod-resources/policy-staging-sandbox" = "ou-exam-stagingx"
    }
    error_message = "広げた SCP とその付け先が、organization-baseline/ADR-0101 決定5 の表と違います。PolicyStaging に残す付けの key は、policies.tf の moved block の宛先です。deny-state-write は、この run の bootstrapping が6つすべてでも OU に付きます（同 決定10）。"
  }

  assert {
    condition = {
      for k, a in aws_organizations_policy_attachment.this : k => a.target_id
      if aws_organizations_policy.this[split("/", k)[0]].type == "DECLARATIVE_POLICY_EC2"
      } == {
      "ec2-defaults/security"               = "ou-exam-security"
      "ec2-defaults/workloads"              = "ou-exam-workload"
      "ec2-defaults/sandbox"                = "ou-exam-sandboxx"
      "ec2-defaults/policy-staging-sandbox" = "ou-exam-stagingx"
    }
    error_message = "declarative policy とその付け先が、organization-baseline/ADR-0101 決定7（ec2-defaults は Security・Workloads・Sandbox）と違います。PolicyStaging に残す付けの key は、policies.tf の moved block の宛先です。declarative policy を足すなら、この表にも足します。"
  }

  assert {
    condition = {
      for k, a in aws_organizations_policy_attachment.this : k => a.target_id
      if aws_organizations_policy.this[split("/", k)[0]].type == "INSPECTOR_POLICY"
      } == {
      "inspector-scans/security"               = "ou-exam-security"
      "inspector-scans/workloads"              = "ou-exam-workload"
      "inspector-scans/sandbox"                = "ou-exam-sandboxx"
      "inspector-scans/policy-staging-sandbox" = "ou-exam-stagingx"
    }
    error_message = "Inspector の policy とその付け先が、organization-baseline/ADR-0101 決定13（Security・Workloads・Sandbox）と、決定4 の PolicyStaging の写しと違います。"
  }

  # key と policy_id の両方で選び、どの付けも guardduty-enablement の policy を付けることも見る。
  assert {
    condition = jsonencode({
      for k, a in aws_organizations_policy_attachment.this : k => [a.target_id, a.policy_id == aws_organizations_policy.this["guardduty-enablement"].id]
      if aws_organizations_policy.this[split("/", k)[0]].type == "GUARDDUTY_POLICY" || a.policy_id == aws_organizations_policy.this["guardduty-enablement"].id
      }) == jsonencode({
      "guardduty-enablement/security"               = ["ou-exam-security", true]
      "guardduty-enablement/workloads"              = ["ou-exam-workload", true]
      "guardduty-enablement/sandbox"                = ["ou-exam-sandboxx", true]
      "guardduty-enablement/policy-staging-sandbox" = ["ou-exam-stagingx", true]
    })
    error_message = "GuardDuty の policy の OU への付け先が、organization-baseline/ADR-0101 決定14（Security・Workloads・Sandbox）と、決定4 の PolicyStaging の写しと違います。"
  }

  assert {
    condition     = jsonencode([aws_organizations_policy_attachment.management.target_id, aws_organizations_policy_attachment.management.policy_id == aws_organizations_policy.this["guardduty-enablement"].id]) == jsonencode(["123456789012", true])
    error_message = "管理アカウントへの直の付けが、guardduty-enablement を管理アカウント（組織の master_account_id）に付けていません（organization-baseline/ADR-0101 決定14）。"
  }

  assert {
    condition     = length([for k, a in aws_organizations_policy_attachment.this : k if a.target_id == "123456789012"]) == 0
    error_message = "OU の付け先の一覧から、管理アカウントへ付く付けがあります。管理アカウントに付けてよいのは aws_organizations_policy_attachment.management の GuardDuty の policy だけです。"
  }

  assert {
    condition     = aws_iam_service_linked_role.guardduty.aws_service_name == "guardduty.amazonaws.com" && length(coalesce(aws_iam_service_linked_role.guardduty.tags, {})) == 0 && aws_iam_service_linked_role.guardduty.custom_suffix == null
    error_message = "管理アカウントの GuardDuty の service-linked role が、guardduty.amazonaws.com の、tag と接尾辞の無い role ではありません。"
  }

  assert {
    condition     = [for k, a in aws_organizations_policy_attachment.this : k if endswith(k, "/policy-staging")] == ["deny-detection-stop/policy-staging", "protect-identity-center-roles/policy-staging"]
    error_message = "PolicyStaging で試している policy は deny-detection-stop と protect-identity-center-roles です。ほかの policy はすべて最終の付け先へ広げ、PolicyStaging には最終の付け先に Sandbox を含む policy の写しだけを付けます。試す policy を足すなら、この assert にも足します。"
  }

  # 付け先ごとに直接付く SCP は外さない FullAWSAccess を含めて10まで、RCP は RCPFullAWSAccess を含めて5まで
  # （AWS Organizations User Guide「Quotas and service limits」。RCPFullAWSAccess が5に数えられることはそこが述べる）。
  assert {
    condition = alltrue([for t in distinct([for a in aws_organizations_policy_attachment.this : a.target_id]) : alltrue([
      for type, limit in { SERVICE_CONTROL_POLICY = 10, RESOURCE_CONTROL_POLICY = 5 } :
      length([for k, a in aws_organizations_policy_attachment.this : k if a.target_id == t && aws_organizations_policy.this[split("/", k)[0]].type == type]) + 1 <= limit
    ])])
    error_message = "付け先に直接付く SCP が FullAWSAccess を含めて10を、RCP が RCPFullAWSAccess を含めて5を超えます。確かめ終えた policy のうち最終の付け先に Sandbox を含まないものを広げて PolicyStaging から外すか、試している policy を広げてから足します。最終の付け先に Sandbox を含む policy は、広げても PolicyStaging に残ります。"
  }

  assert {
    condition     = !contains([for k, a in aws_organizations_policy_attachment.this : split("/", k)[0]], "deny-bootstrap-role")
    error_message = "OrganizationAccountAccessRole の拒否は、アカウントを作る変更まで付けません。"
  }
}

# 既定のリージョンの集合を literal で書く形と、Lambda code の提供の無いリージョンを引き忘れる形を見分ける
# （organization-baseline/ADR-0101 決定13、security-tooling/ADR-0401 決定2）。
run "inspector_policy" {
  command = plan

  variables {
    delegated_admin_regions = ["us-west-1", "us-east-1", "ap-northeast-1"]
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["inspector-scans"].content) == {
      inspector = {
        enablement = {
          ec2_scanning = {
            enable_in_regions  = { "@@assign" = ["ap-northeast-1", "us-east-1", "us-west-1"] }
            disable_in_regions = { "@@assign" = [] }
          }
          ecr_scanning = {
            enable_in_regions  = { "@@assign" = ["ap-northeast-1", "us-east-1", "us-west-1"] }
            disable_in_regions = { "@@assign" = [] }
          }
          lambda_standard_scanning = {
            enable_in_regions  = { "@@assign" = ["ap-northeast-1", "us-east-1", "us-west-1"] }
            disable_in_regions = { "@@assign" = [] }
            lambda_code_scanning = {
              enable_in_regions  = { "@@assign" = ["ap-northeast-1", "us-east-1"] }
              disable_in_regions = { "@@assign" = [] }
            }
          }
        }
      }
    }
    error_message = "Inspector の policy の文書が、入力のリージョンの集合を整列して3つの scan type に書き、Lambda code scanning から提供の無いリージョンを引いた形と違います。"
  }
}

# 保護プランとリージョンの正本は security-tooling/ADR-0402 決定2・3。リージョンごとのブロックは default を継がないので、
# どのブロックも全部の保護プランを持つ。
run "guardduty_policy" {
  command = plan

  variables {
    delegated_admin_regions = ["us-east-1", "ap-northeast-1"]
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["guardduty-enablement"].content) == {
      guardduty = {
        enablement = { for r in ["ap-northeast-1", "us-east-1"] : r => {
          foundational           = { status = { "@@assign" = "enabled" } }
          s3_data_events         = { status = { "@@assign" = "enabled" } }
          eks_audit_logs         = { status = { "@@assign" = "enabled" } }
          ebs_malware_protection = { status = { "@@assign" = "enabled" } }
          rds_login_events       = { status = { "@@assign" = "enabled" } }
          lambda_network_logs    = { status = { "@@assign" = "enabled" } }
          ai_protection          = { status = { "@@assign" = "enabled" } }
          runtime_monitoring = {
            status = { "@@assign" = "enabled" }
            additional_configuration = {
              eks_addon_management         = { status = { "@@assign" = "enabled" } }
              ec2_agent_management         = { status = { "@@assign" = "enabled" } }
              ecs_fargate_agent_management = { status = { "@@assign" = "enabled" } }
            }
          }
        } }
      }
    }
    error_message = "GuardDuty の policy の文書が、入力のリージョンごとのブロックに8つの保護プランと3つの agent の管理を enabled で書いた形と違います。default のブロックと disabled は書きません。"
  }
}

run "inspector_policy_code_empty" {
  command = plan

  variables {
    delegated_admin_regions = ["us-west-1", "sa-east-1"]
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.this["inspector-scans"].content).inspector.enablement.lambda_standard_scanning.lambda_code_scanning == { enable_in_regions = { "@@assign" = [] }, disable_in_regions = { "@@assign" = [] } }
    error_message = "Lambda code scanning の提供の無いリージョンだけのとき、lambda_code_scanning の key を残して一覧を空にしていません。"
  }
}

# 中身の正本は account-baseline/ADR-0201。
run "baseline_scps" {
  command = apply
  # 前の run の state のアカウント（ID は mock の既定）を引き継がず、sandbox の ID だけを別にして作る。
  state_key = "baseline_scps"

  override_resource {
    target = aws_organizations_account.this["sandbox"]
    values = { id = "444444444444" }
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-baseline-stop"].content).Statement == [
      {
        Sid    = "DenyBaselineStop"
        Effect = "Deny"
        Action = [
          "access-analyzer:CreateArchiveRule",
          "access-analyzer:DeleteAnalyzer",
          "access-analyzer:UpdateArchiveRule",
          "ec2:CreateVpcBlockPublicAccessExclusion",
          "ec2:DisableEbsEncryptionByDefault",
          "ec2:ModifyVpcBlockPublicAccessExclusion",
          "ec2:ModifyVpcBlockPublicAccessOptions",
          "ecr:PutRegistryScanningConfiguration",
          "elasticmapreduce:PutBlockPublicAccessConfiguration",
          "iam:CreateAccountAlias",
          "iam:DeleteAccountAlias",
          "s3:PutAccountPublicAccessBlock",
          "ssm:ResetServiceSetting",
          "ssm:UpdateServiceSetting",
        ]
        Resource = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = [
          "arn:aws:iam::*:role/tabp-security-ci-apply",
          "arn:aws:iam::*:role/tabp-log-archive-ci-apply",
          "arn:aws:iam::*:role/tabp-sandbox-ci-apply",
          "arn:aws:iam::*:role/tabp-dev-ci-apply",
          "arn:aws:iam::*:role/tabp-stg-ci-apply",
          "arn:aws:iam::*:role/tabp-prd-ci-apply",
        ] } }
      },
      {
        Sid    = "DenyBaselineConfigStop"
        Effect = "Deny"
        Action = [
          "config:DeleteConfigurationRecorder",
          "config:DeleteDeliveryChannel",
          "config:DeleteRetentionConfiguration",
          "config:PutConfigurationRecorder",
          "config:PutDeliveryChannel",
          "config:PutRetentionConfiguration",
          "config:StopConfigurationRecorder",
        ]
        Resource = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = [
          "arn:aws:iam::*:role/tabp-security-ci-apply",
          "arn:aws:iam::*:role/tabp-log-archive-ci-apply",
          "arn:aws:iam::*:role/tabp-sandbox-ci-apply",
          "arn:aws:iam::*:role/tabp-dev-ci-apply",
          "arn:aws:iam::*:role/tabp-stg-ci-apply",
          "arn:aws:iam::*:role/tabp-prd-ci-apply",
          "arn:aws:iam::444444444444:role/tabp-sandbox-ci-integration-config",
        ] } }
      },
    ]
    error_message = "deny-baseline-stop が、そのほかの Action の文（例外は CI の apply の role）と Config の Action の文（例外に sandbox の Config の検証の role を足す）の2つになっていません（account-baseline/ADR-0201。break-glass は例外にしない。PLAN-ORG-05）。"
  }

  assert {
    condition     = [for st in jsondecode(aws_organizations_policy.this["deny-enable-region"].content).Statement : st if st.Sid == "DenyEnableRegion"] == [{ Sid = "DenyEnableRegion", Effect = "Deny", Action = "account:EnableRegion", Resource = "*" }]
    error_message = "deny-enable-region の DenyEnableRegion が、例外なしに account:EnableRegion だけを拒む形になっていません。"
  }
}

run "baseline_scps_project" {
  command   = apply
  state_key = "baseline_scps_project"

  variables {
    project = "other"
  }

  override_resource {
    target = aws_organizations_account.this["sandbox"]
    values = { id = "555555555555" }
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-baseline-stop"].content).Statement == [
      {
        Sid    = "DenyBaselineStop"
        Effect = "Deny"
        Action = [
          "access-analyzer:CreateArchiveRule",
          "access-analyzer:DeleteAnalyzer",
          "access-analyzer:UpdateArchiveRule",
          "ec2:CreateVpcBlockPublicAccessExclusion",
          "ec2:DisableEbsEncryptionByDefault",
          "ec2:ModifyVpcBlockPublicAccessExclusion",
          "ec2:ModifyVpcBlockPublicAccessOptions",
          "ecr:PutRegistryScanningConfiguration",
          "elasticmapreduce:PutBlockPublicAccessConfiguration",
          "iam:CreateAccountAlias",
          "iam:DeleteAccountAlias",
          "s3:PutAccountPublicAccessBlock",
          "ssm:ResetServiceSetting",
          "ssm:UpdateServiceSetting",
        ]
        Resource = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = [
          "arn:aws:iam::*:role/other-security-ci-apply",
          "arn:aws:iam::*:role/other-log-archive-ci-apply",
          "arn:aws:iam::*:role/other-sandbox-ci-apply",
          "arn:aws:iam::*:role/other-dev-ci-apply",
          "arn:aws:iam::*:role/other-stg-ci-apply",
          "arn:aws:iam::*:role/other-prd-ci-apply",
        ] } }
      },
      {
        Sid    = "DenyBaselineConfigStop"
        Effect = "Deny"
        Action = [
          "config:DeleteConfigurationRecorder",
          "config:DeleteDeliveryChannel",
          "config:DeleteRetentionConfiguration",
          "config:PutConfigurationRecorder",
          "config:PutDeliveryChannel",
          "config:PutRetentionConfiguration",
          "config:StopConfigurationRecorder",
        ]
        Resource = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = [
          "arn:aws:iam::*:role/other-security-ci-apply",
          "arn:aws:iam::*:role/other-log-archive-ci-apply",
          "arn:aws:iam::*:role/other-sandbox-ci-apply",
          "arn:aws:iam::*:role/other-dev-ci-apply",
          "arn:aws:iam::*:role/other-stg-ci-apply",
          "arn:aws:iam::*:role/other-prd-ci-apply",
          "arn:aws:iam::555555555555:role/other-sandbox-ci-integration-config",
        ] } }
      },
    ]
    error_message = "deny-baseline-stop の例外が、project と sandbox のアカウントの ID から組まれていません。"
  }
}

# 中身の正本は audit-evidence/ADR-0105。
run "vault_scp" {
  command = apply
  # 前の run の state のアカウント（ID は mock の既定）を引き継がず、log-archive の ID を別にして作る。
  state_key = "vault_scp"

  override_resource {
    target = aws_organizations_account.this["log-archive"]
    values = { id = "222222222222" }
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[0] == {
      Sid    = "DenyVaultBucketChange"
      Effect = "Deny"
      Action = [
        "s3:AllowVendedLogDeliveryForResource",
        "s3:DeleteBucket",
        "s3:DeleteBucketPolicy",
        "s3:DeleteBucketWebsite",
        "s3:PutAccelerateConfiguration",
        "s3:PutAnalyticsConfiguration",
        "s3:PutBucketAcl",
        "s3:PutBucketCORS",
        "s3:PutBucketLogging",
        "s3:PutBucketNotification",
        "s3:PutBucketObjectLockConfiguration",
        "s3:PutBucketOwnershipControls",
        "s3:PutBucketPolicy",
        "s3:PutBucketPublicAccessBlock",
        "s3:PutBucketVersioning",
        "s3:PutBucketWebsite",
        "s3:PutEncryptionConfiguration",
        "s3:PutIntelligentTieringConfiguration",
        "s3:PutLifecycleConfiguration",
        "s3:PutMetricsConfiguration",
        "s3:PutReplicationConfiguration",
      ]
      Resource = "arn:aws:s3:::tabp-log-archive-audit-*"
      Condition = {
        ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/tabp-log-archive-ci-apply" }
        Null       = { "aws:AssumedRoot" = "true" }
      }
    }
    error_message = "protect-log-vault の DenyVaultBucketChange が、audit-evidence/ADR-0105 の Action・Resource・例外と違います（break-glass は例外にしない。PLAN-ORG-05）。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[1] == {
      Sid      = "DenyVaultKeyChange"
      Effect   = "Deny"
      Action   = ["kms:CreateGrant", "kms:DisableKey", "kms:DisableKeyRotation", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"]
      Resource = "arn:aws:kms:*:*:key/*"
      Condition = {
        ArnNotLike               = { "aws:PrincipalArn" = "arn:aws:iam::*:role/tabp-log-archive-ci-apply" }
        "ForAnyValue:StringLike" = { "kms:ResourceAliases" = "alias/tabp-log-archive-audit*" }
      }
    }
    error_message = "protect-log-vault の DenyVaultKeyChange が、audit-evidence/ADR-0105 の Action・Resource・例外と違います（break-glass は例外にしない。PLAN-ORG-05）。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[2] == {
      Sid       = "DenyVaultAliasChange"
      Effect    = "Deny"
      Action    = ["kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias"]
      Resource  = "arn:aws:kms:*:*:alias/tabp-log-archive-audit*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/tabp-log-archive-ci-apply" } }
    }
    error_message = "protect-log-vault の DenyVaultAliasChange が、audit-evidence/ADR-0105 の Action・Resource・例外と違います（break-glass は例外にしない。PLAN-ORG-05）。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[3] == {
      Sid    = "DenyVaultLogChange"
      Effect = "Deny"
      Action = [
        "logs:AssociateKmsKey",
        "logs:CreateDelivery",
        "logs:DeleteDataProtectionPolicy",
        "logs:DeleteDelivery",
        "logs:DeleteDeliveryDestination",
        "logs:DeleteDeliveryDestinationPolicy",
        "logs:DeleteDeliverySource",
        "logs:DeleteLogGroup",
        "logs:DeleteLogStream",
        "logs:DeleteRetentionPolicy",
        "logs:DisassociateKmsKey",
        "logs:PutDeliveryDestination",
        "logs:PutDeliveryDestinationPolicy",
        "logs:PutDataProtectionPolicy",
        "logs:PutDeliverySource",
        "logs:PutLogGroupDeletionProtection",
        "logs:PutRetentionPolicy",
        "logs:PutSubscriptionFilter",
        "logs:PutTransformer",
        "logs:UpdateDeliveryConfiguration",
      ]
      Resource = [
        "arn:aws:logs:*:*:delivery-destination:tabp-log-archive-audit*",
        "arn:aws:logs:*:*:delivery-source:tabp-log-archive-audit*",
        "arn:aws:logs:*:*:delivery:*",
        "arn:aws:logs:*:*:log-group:tabp-log-archive-audit*",
      ]
      Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/tabp-log-archive-ci-apply" } }
    }
    error_message = "protect-log-vault の DenyVaultLogChange が、audit-evidence/ADR-0105 の Action・Resource・例外と違います（break-glass は例外にしない。PLAN-ORG-05）。"
  }

  # 加えて log-archive のアカウントの主体に限り、security のアカウントの resource policy に当てない。
  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[4] == {
      Sid      = "DenyVaultLogResourcePolicyChange"
      Effect   = "Deny"
      Action   = ["logs:DeleteResourcePolicy", "logs:PutResourcePolicy"]
      Resource = "*"
      Condition = {
        ArnNotLike   = { "aws:PrincipalArn" = "arn:aws:iam::*:role/tabp-log-archive-ci-apply" }
        StringEquals = { "aws:PrincipalAccount" = "222222222222" }
      }
    }
    error_message = "protect-log-vault の DenyVaultLogResourcePolicyChange が、audit-evidence/ADR-0105 の Action・例外と、log-archive のアカウントの主体への限定と違います。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[5] == {
      Sid       = "DenyVaultAlarmChange"
      Effect    = "Deny"
      Action    = ["cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutAlarmMuteRule", "cloudwatch:PutLogAlarm", "cloudwatch:PutMetricAlarm", "cloudwatch:SetAlarmState"]
      Resource  = "arn:aws:cloudwatch:*:*:alarm:tabp-log-archive-audit*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/tabp-log-archive-ci-apply" } }
    }
    error_message = "protect-log-vault の DenyVaultAlarmChange が、audit-evidence/ADR-0105 の Action・Resource・例外と違います（break-glass は例外にしない。PLAN-ORG-05）。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[6] == {
      Sid      = "DenyVaultInventoryChange"
      Effect   = "Deny"
      Action   = "s3:PutInventoryConfiguration"
      Resource = "arn:aws:s3:::tabp-log-archive-audit-*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = [
        "arn:aws:iam::*:role/tabp-log-archive-ci-apply",
        "arn:aws:iam::*:role/tabp-log-archive-audit-cfg-batch-replication",
        "arn:aws:iam::*:role/tabp-log-archive-audit-gd-batch-replication",
      ] } }
    }
    error_message = "protect-log-vault の DenyVaultInventoryChange が、audit-evidence/ADR-0105 の Action・Resource・例外と違います（break-glass は例外にしない。PLAN-ORG-05）。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[7] == {
      Sid    = "DenyVaultRoleChange"
      Effect = "Deny"
      Action = [
        "iam:AttachRolePolicy",
        "iam:DeleteRole",
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePermissionsBoundary",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
        "iam:UpdateRole",
        "iam:UpdateRoleDescription",
      ]
      Resource  = "arn:aws:iam::*:role/tabp-log-archive-audit-*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/tabp-log-archive-ci-apply" } }
    }
    error_message = "protect-log-vault の DenyVaultRoleChange が、audit-evidence/ADR-0105 の Action・Resource・例外と違います（break-glass は例外にしない。PLAN-ORG-05）。"
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[8] == {
      Sid       = "DenyVaultReplicationRolePass"
      Effect    = "Deny"
      Action    = "iam:PassRole"
      Resource  = ["arn:aws:iam::*:role/tabp-log-archive-audit-cfg-replication", "arn:aws:iam::*:role/tabp-log-archive-audit-gd-replication"]
      Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::*:role/tabp-log-archive-ci-apply" } }
    }
    error_message = "protect-log-vault の DenyVaultReplicationRolePass が、audit-evidence/ADR-0105 の Action・Resource・例外と違います（break-glass は例外にしない。PLAN-ORG-05）。"
  }

  assert {
    condition     = length(jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement) == 9
    error_message = "protect-log-vault の文の数が audit-evidence/ADR-0105 と違います。"
  }
}

run "vault_scp_project" {
  command   = apply
  state_key = "vault_scp_project"

  variables {
    project = "other"
  }

  assert {
    condition = [for s in jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement : s.Resource] == [
      "arn:aws:s3:::other-log-archive-audit-*",
      "arn:aws:kms:*:*:key/*",
      "arn:aws:kms:*:*:alias/other-log-archive-audit*",
      [
        "arn:aws:logs:*:*:delivery-destination:other-log-archive-audit*",
        "arn:aws:logs:*:*:delivery-source:other-log-archive-audit*",
        "arn:aws:logs:*:*:delivery:*",
        "arn:aws:logs:*:*:log-group:other-log-archive-audit*",
      ],
      "*",
      "arn:aws:cloudwatch:*:*:alarm:other-log-archive-audit*",
      "arn:aws:s3:::other-log-archive-audit-*",
      "arn:aws:iam::*:role/other-log-archive-audit-*",
      ["arn:aws:iam::*:role/other-log-archive-audit-cfg-replication", "arn:aws:iam::*:role/other-log-archive-audit-gd-replication"],
    ]
    error_message = "protect-log-vault の Resource が project から組まれていません。"
  }

  assert {
    condition = [for s in jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement : s.Condition.ArnNotLike["aws:PrincipalArn"]] == concat(
      [for i in range(6) : "arn:aws:iam::*:role/other-log-archive-ci-apply"],
      [["arn:aws:iam::*:role/other-log-archive-ci-apply", "arn:aws:iam::*:role/other-log-archive-audit-cfg-batch-replication", "arn:aws:iam::*:role/other-log-archive-audit-gd-batch-replication"]],
      [for i in range(2) : "arn:aws:iam::*:role/other-log-archive-ci-apply"],
    )
    error_message = "protect-log-vault の例外が project から組まれていません。"
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.this["protect-log-vault"].content).Statement[1].Condition["ForAnyValue:StringLike"] == { "kms:ResourceAliases" = "alias/other-log-archive-audit*" }
    error_message = "protect-log-vault の鍵の alias の条件が project から組まれていません。"
  }
}

# 中身の正本は security-tooling/ADR-0201。
run "detection_scp" {
  command   = apply
  state_key = "detection_scp"

  override_resource {
    target = aws_organizations_account.this["security"]
    values = { id = "333333333333" }
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-detection-stop"].content).Statement == [
      {
        Sid    = "DenyGuardDutyChange"
        Effect = "Deny"
        Action = [
          "guardduty:CreateDetector",
          "guardduty:CreateFilter",
          "guardduty:CreateIPSet",
          "guardduty:CreateTrustedEntitySet",
          "guardduty:DeleteDetector",
          "guardduty:DeleteMembers",
          "guardduty:DisassociateFromAdministratorAccount",
          "guardduty:DisassociateFromMasterAccount",
          "guardduty:DisassociateMembers",
          "guardduty:StopMonitoringMembers",
          "guardduty:UpdateDetector",
          "guardduty:UpdateFilter",
          "guardduty:UpdateIPSet",
          "guardduty:UpdateMalwareScanSettings",
          "guardduty:UpdateMemberDetectors",
          "guardduty:UpdateOrganizationConfiguration",
          "guardduty:UpdateTrustedEntitySet",
        ]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid    = "DenyInspectorChange"
        Effect = "Deny"
        Action = [
          "inspector2:CreateFilter",
          "inspector2:Disable",
          "inspector2:DisassociateMember",
          "inspector2:Enable",
          "inspector2:UpdateConfiguration",
          "inspector2:UpdateEc2DeepInspectionConfiguration",
          "inspector2:UpdateFilter",
          "inspector2:UpdateOrgEc2DeepInspectionConfiguration",
          "inspector2:UpdateOrganizationConfiguration",
        ]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid    = "DenyMacieChange"
        Effect = "Deny"
        Action = [
          "macie2:BatchUpdateAutomatedDiscoveryAccounts",
          "macie2:CreateAllowList",
          "macie2:CreateFindingsFilter",
          "macie2:DeleteMember",
          "macie2:DisableMacie",
          "macie2:DisassociateFromAdministratorAccount",
          "macie2:DisassociateFromMasterAccount",
          "macie2:DisassociateMember",
          "macie2:EnableMacie",
          "macie2:PutClassificationExportConfiguration",
          "macie2:PutFindingsPublicationConfiguration",
          "macie2:UpdateAllowList",
          "macie2:UpdateAutomatedDiscoveryConfiguration",
          "macie2:UpdateClassificationScope",
          "macie2:UpdateFindingsFilter",
          "macie2:UpdateMacieSession",
          "macie2:UpdateMemberSession",
          "macie2:UpdateOrganizationConfiguration",
          "macie2:UpdateResourceProfile",
          "macie2:UpdateResourceProfileDetections",
          "macie2:UpdateSensitivityInspectionTemplate",
        ]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid    = "DenySecurityHubChange"
        Effect = "Deny"
        Action = [
          "securityhub:BatchDisableStandards",
          "securityhub:BatchUpdateAutomationRules",
          "securityhub:BatchUpdateStandardsControlAssociations",
          "securityhub:CreateAutomationRule",
          "securityhub:CreateFindingAggregator",
          "securityhub:DeleteConfigurationPolicy",
          "securityhub:DeleteFindingAggregator",
          "securityhub:DeleteMembers",
          "securityhub:DisableImportFindingsForProduct",
          "securityhub:DisableSecurityHub",
          "securityhub:DisassociateFromAdministratorAccount",
          "securityhub:DisassociateFromMasterAccount",
          "securityhub:DisassociateMembers",
          "securityhub:EnableSecurityHub",
          "securityhub:StartConfigurationPolicyDisassociation",
          "securityhub:UpdateConfigurationPolicy",
          "securityhub:UpdateFindingAggregator",
          "securityhub:UpdateOrganizationConfiguration",
          "securityhub:UpdateSecurityControl",
          "securityhub:UpdateSecurityHubConfiguration",
          "securityhub:UpdateStandardsControl",
        ]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid       = "DenyConfigAggregatorChange"
        Effect    = "Deny"
        Action    = ["config:DeleteConfigurationAggregator", "config:PutConfigurationAggregator"]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid      = "DenyOrganizationTrailStop"
        Effect   = "Deny"
        Action   = ["cloudtrail:DeleteTrail", "cloudtrail:StopLogging"]
        Resource = "arn:aws:cloudtrail:*:*:trail/tabp-organization"
      },
      {
        Sid       = "DenyOrganizationTrailChange"
        Effect    = "Deny"
        Action    = ["cloudtrail:PutEventSelectors", "cloudtrail:PutInsightSelectors", "cloudtrail:UpdateTrail"]
        Resource  = "arn:aws:cloudtrail:*:*:trail/tabp-organization"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid    = "DenyTrailLogChange"
        Effect = "Deny"
        Action = [
          "logs:AssociateKmsKey",
          "logs:DeleteDataProtectionPolicy",
          "logs:DeleteLogGroup",
          "logs:DeleteLogStream",
          "logs:DeleteMetricFilter",
          "logs:DeleteRetentionPolicy",
          "logs:DisassociateKmsKey",
          "logs:PutDataProtectionPolicy",
          "logs:PutLogGroupDeletionProtection",
          "logs:PutMetricFilter",
          "logs:PutRetentionPolicy",
          "logs:PutTransformer",
        ]
        Resource  = "arn:aws:logs:*:*:log-group:tabp-security-sec-cloudtrail-logs*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid       = "DenyTrailAlarmChange"
        Effect    = "Deny"
        Action    = ["cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutAlarmMuteRule", "cloudwatch:PutMetricAlarm"]
        Resource  = "arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-cloudtrail-logs*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid      = "DenyTrailKeyChange"
        Effect   = "Deny"
        Action   = ["kms:DisableKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"]
        Resource = "arn:aws:kms:*:*:key/*"
        Condition = {
          ArnNotLike               = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" }
          "ForAnyValue:StringLike" = { "kms:ResourceAliases" = "alias/tabp-security-sec-cloudtrail-logs*" }
        }
      },
      {
        Sid       = "DenyTrailAliasChange"
        Effect    = "Deny"
        Action    = ["kms:DeleteAlias", "kms:UpdateAlias"]
        Resource  = "arn:aws:kms:*:*:alias/tabp-security-sec-cloudtrail-logs*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid    = "DenyTrailRoleChange"
        Effect = "Deny"
        Action = [
          "iam:AttachRolePolicy",
          "iam:DeleteRole",
          "iam:DeleteRolePermissionsBoundary",
          "iam:DeleteRolePolicy",
          "iam:DetachRolePolicy",
          "iam:PutRolePermissionsBoundary",
          "iam:PutRolePolicy",
          "iam:UpdateAssumeRolePolicy",
        ]
        Resource  = ["arn:aws:iam::*:role/tabp-security-sec-cloudtrail-logs*", "arn:aws:iam::*:role/tabp-security-sec-config-org"]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid    = "DenyGuardDutyNotificationChange"
        Effect = "Deny"
        Action = [
          "cloudwatch:DeleteAlarms",
          "cloudwatch:DisableAlarmActions",
          "cloudwatch:PutAlarmMuteRule",
          "cloudwatch:PutMetricAlarm",
          "events:DeleteRule",
          "events:DisableRule",
          "events:PutRule",
          "events:PutTargets",
          "events:RemoveTargets",
        ]
        Resource = [
          "arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-guardduty-*",
          "arn:aws:events:*:*:rule/tabp-security-sec-guardduty",
          "arn:aws:events:*:*:rule/tabp-security-sec-guardduty-*",
        ]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
      {
        Sid    = "DenyGuardDutyNotificationQueueChange"
        Effect = "Deny"
        Action = [
          "sqs:AddPermission",
          "sqs:DeleteMessage",
          "sqs:DeleteQueue",
          "sqs:PurgeQueue",
          "sqs:RemovePermission",
          "sqs:SetQueueAttributes",
          "sqs:StartMessageMoveTask",
        ]
        Resource = "arn:aws:sqs:*:*:tabp-security-sec-guardduty-*"
        Condition = {
          ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" }
          Null       = { "aws:AssumedRoot" = "true" }
        }
      },
      {
        Sid      = "DenyGuardDutyNotificationKeyChange"
        Effect   = "Deny"
        Action   = ["kms:DisableKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"]
        Resource = "arn:aws:kms:*:*:key/*"
        Condition = {
          ArnNotLike               = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" }
          "ForAnyValue:StringLike" = { "kms:ResourceAliases" = "alias/tabp-security-sec-guardduty-*" }
        }
      },
      {
        Sid       = "DenyGuardDutyNotificationAliasChange"
        Effect    = "Deny"
        Action    = ["kms:DeleteAlias", "kms:UpdateAlias"]
        Resource  = "arn:aws:kms:*:*:alias/tabp-security-sec-guardduty-*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/tabp-security-ci-apply" } }
      },
    ]
    error_message = "deny-detection-stop の文が、security-tooling/ADR-0201 の Action・Resource・例外と違います（例外は security のアカウントの CI の apply の role だけ、trail の停止と削除は例外なし、dead-letter queue の文は sts:AssumeRoot の root のセッションも除く、break-glass は例外にしない。PLAN-ORG-04・PLAN-ORG-05）。"
  }
}

run "detection_scp_project" {
  command   = apply
  state_key = "detection_scp_project"

  variables {
    project = "other"
  }

  override_resource {
    target = aws_organizations_account.this["security"]
    values = { id = "333333333333" }
  }

  assert {
    condition = [for s in jsondecode(aws_organizations_policy.this["deny-detection-stop"].content).Statement : s.Resource] == [
      "*",
      "*",
      "*",
      "*",
      "*",
      "arn:aws:cloudtrail:*:*:trail/other-organization",
      "arn:aws:cloudtrail:*:*:trail/other-organization",
      "arn:aws:logs:*:*:log-group:other-security-sec-cloudtrail-logs*",
      "arn:aws:cloudwatch:*:*:alarm:other-security-sec-cloudtrail-logs*",
      "arn:aws:kms:*:*:key/*",
      "arn:aws:kms:*:*:alias/other-security-sec-cloudtrail-logs*",
      ["arn:aws:iam::*:role/other-security-sec-cloudtrail-logs*", "arn:aws:iam::*:role/other-security-sec-config-org"],
      ["arn:aws:cloudwatch:*:*:alarm:other-security-sec-guardduty-*", "arn:aws:events:*:*:rule/other-security-sec-guardduty", "arn:aws:events:*:*:rule/other-security-sec-guardduty-*"],
      "arn:aws:sqs:*:*:other-security-sec-guardduty-*",
      "arn:aws:kms:*:*:key/*",
      "arn:aws:kms:*:*:alias/other-security-sec-guardduty-*",
    ]
    error_message = "deny-detection-stop の Resource が project から組まれていません。"
  }

  assert {
    condition     = toset(flatten([for s in jsondecode(aws_organizations_policy.this["deny-detection-stop"].content).Statement : s.Condition.ArnNotLike["aws:PrincipalArn"] if can(s.Condition)])) == toset(["arn:aws:iam::333333333333:role/other-security-ci-apply"])
    error_message = "deny-detection-stop の例外が project から組まれていません。"
  }

  assert {
    condition = [for s in jsondecode(aws_organizations_policy.this["deny-detection-stop"].content).Statement : s.Condition if s.Sid == "DenyGuardDutyNotificationQueueChange"] == [{
      ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::333333333333:role/other-security-ci-apply" }
      Null       = { "aws:AssumedRoot" = "true" }
    }]
    error_message = "DenyGuardDutyNotificationQueueChange の条件が、project から組んだ例外の role と、sts:AssumeRoot の root のセッションの除外の2つではありません。"
  }

  assert {
    condition     = [for s in jsondecode(aws_organizations_policy.this["deny-detection-stop"].content).Statement : s.Condition["ForAnyValue:StringLike"] if s.Sid == "DenyTrailKeyChange"] == [{ "kms:ResourceAliases" = "alias/other-security-sec-cloudtrail-logs*" }]
    error_message = "deny-detection-stop の鍵の alias の条件が project から組まれていません。"
  }

  assert {
    condition     = [for s in jsondecode(aws_organizations_policy.this["deny-detection-stop"].content).Statement : s.Condition["ForAnyValue:StringLike"] if s.Sid == "DenyGuardDutyNotificationKeyChange"] == [{ "kms:ResourceAliases" = "alias/other-security-sec-guardduty-*" }]
    error_message = "deny-detection-stop の通知の鍵の alias の条件が project から組まれていません。"
  }
}

run "member_accounts" {
  command = apply

  # deployment-identity の plan と apply-identity の role は、この名前の parameter だけを読める（同 permissions.tftest.hcl）。
  assert {
    condition     = data.aws_ssm_parameter.member_account_emails.name == "/tabp/organization-baseline/member-account-emails"
    error_message = "メールの parameter の名前が /<project>/organization-baseline/member-account-emails ではありません。"
  }

  assert {
    condition = { for k, a in aws_organizations_account.this : k => [a.name, a.email, a.parent_id] } == {
      security      = ["tabp-security", "security@example.com", "ou-exam-security"]
      "log-archive" = ["tabp-log-archive", "log-archive@example.com", "ou-exam-security"]
      dev           = ["tabp-dev", "dev@example.com", "ou-exam-nonprodx"]
      stg           = ["tabp-stg", "stg@example.com", "ou-exam-nonprodx"]
      prd           = ["tabp-prd", "prd@example.com", "ou-exam-prodprod"]
      sandbox       = ["tabp-sandbox", "sandbox@example.com", "ou-exam-sandboxx"]
    }
    error_message = "メンバーアカウントの名前・メール・所属の OU が、対応表と parameter から組まれていません。"
  }

  assert {
    condition     = alltrue([for a in aws_organizations_account.this : a.role_name == null && a.iam_user_access_to_billing == null && a.close_on_deletion == null])
    error_message = "role_name・iam_user_access_to_billing・close_on_deletion は既定に任せ、書かないでください（Read が state に書かないので、書くと import の後に作り直しの差分が出る）。"
  }

  assert {
    condition     = keys(output.account_ids) == ["dev", "log-archive", "prd", "sandbox", "security", "stg"] && output.bootstrapping_account_ids == output.account_ids
    error_message = "account_ids と、すべてが立ち上げ中のときの bootstrapping_account_ids が、作ったアカウントの ID を返していません。"
  }

  assert {
    condition     = [for k, v in local.attachments : k if v.policy == "deny-bootstrap-role"] == []
    error_message = "立ち上げ中のアカウントに deny-bootstrap-role を付けています。"
  }
}

run "bootstrap_finished" {
  command = apply

  variables {
    bootstrapping = ["log-archive", "dev", "stg", "prd", "sandbox"]
  }

  assert {
    condition     = { for k, v in local.attachments : k => v.target_id if v.policy == "deny-bootstrap-role" } == { "deny-bootstrap-role/security" = aws_organizations_account.this["security"].id }
    error_message = "立ち上げを終えたアカウントにだけ、そのアカウントを付け先にして deny-bootstrap-role を付けてください。"
  }

  assert {
    condition     = keys(output.bootstrapping_account_ids) == ["dev", "log-archive", "prd", "sandbox", "stg"]
    error_message = "bootstrapping_account_ids が、立ち上げ中のアカウントだけを返していません。"
  }
}

# 新しいアカウントのうち一部だけを立ち上げに入れた形（dev・stg・prd が立ち上げ中、sandbox は閉じたまま）。
run "bootstrap_member_envs" {
  command = apply

  variables {
    bootstrapping = ["dev", "stg", "prd"]
  }

  assert {
    condition = { for k, v in local.attachments : k => v.target_id if v.policy == "deny-bootstrap-role" } == {
      "deny-bootstrap-role/security"    = aws_organizations_account.this["security"].id
      "deny-bootstrap-role/log-archive" = aws_organizations_account.this["log-archive"].id
      "deny-bootstrap-role/sandbox"     = aws_organizations_account.this["sandbox"].id
    }
    error_message = "立ち上げの外の security・log-archive・sandbox にだけ、そのアカウントを付け先にして deny-bootstrap-role を付けてください。"
  }

  assert {
    condition     = keys(output.bootstrapping_account_ids) == ["dev", "prd", "stg"]
    error_message = "bootstrapping_account_ids が、立ち上げ中の dev・stg・prd だけを返していません。"
  }
}

# 立ち上げ中のアカウントが無い形（env/admin/identity の値）。
run "bootstrap_closed" {
  command = apply

  variables {
    bootstrapping = []
  }

  assert {
    condition = { for k, a in aws_organizations_policy_attachment.this : k => a.target_id if split("/", k)[0] == "deny-state-write" } == {
      "deny-state-write/security"               = "ou-exam-security"
      "deny-state-write/workloads"              = "ou-exam-workload"
      "deny-state-write/sandbox"                = "ou-exam-sandboxx"
      "deny-state-write/policy-staging-sandbox" = "ou-exam-stagingx"
    }
    error_message = "deny-state-write は、立ち上げ中のアカウントが無くても Security・Workloads・Sandbox と PolicyStaging の写しに付きます（organization-baseline/ADR-0101 決定10）。"
  }
}

run "emails_must_match_accounts" {
  command = plan

  override_data {
    target = data.aws_ssm_parameter.member_account_emails
    values = { value = "{\"security\":\"security@example.com\"}" }
  }

  expect_failures = [aws_organizations_account.this]
}

run "emails_must_not_misspell_accounts" {
  command = plan

  override_data {
    target = data.aws_ssm_parameter.member_account_emails
    values = { value = "{\"security\":\"security@example.com\",\"log-archive\":\"log-archive@example.com\",\"dev\":\"dev@example.com\",\"stg\":\"stg@example.com\",\"prod\":\"prd@example.com\",\"sandbox\":\"sandbox@example.com\"}" }
  }

  expect_failures = [aws_organizations_account.this]
}

run "emails_must_be_addresses" {
  command = plan

  override_data {
    target = data.aws_ssm_parameter.member_account_emails
    values = { value = "{\"security\":\"security@example.com\",\"log-archive\":\"not-an-address\",\"dev\":\"dev@example.com\",\"stg\":\"stg@example.com\",\"prd\":\"prd@example.com\",\"sandbox\":\"sandbox@example.com\"}" }
  }

  expect_failures = [aws_organizations_account.this["log-archive"]]
}

run "delegated_admin" {
  command = apply
  # 前の run の state の作成済みのアカウントには override が効かないので、state を分ける。
  state_key = "delegated_admin"

  variables {
    delegated_admin_regions = ["ap-northeast-1", "us-east-1", "us-west-2"]
  }

  # security と log-archive に別の ID を置き、指定先を ID の値で確かめる。
  override_resource {
    target = aws_organizations_account.this["security"]
    values = { id = "222222222222" }
  }
  override_resource {
    target = aws_organizations_account.this["log-archive"]
    values = { id = "333333333333" }
  }

  assert {
    condition = (
      { for k, a in aws_guardduty_organization_admin_account.this : k => a.admin_account_id } == { for r in var.delegated_admin_regions : r => "222222222222" } &&
      { for k, a in aws_inspector2_delegated_admin_account.this : k => a.account_id } == { for r in var.delegated_admin_regions : r => "222222222222" } &&
      { for k, a in aws_securityhub_organization_admin_account.this : k => a.admin_account_id } == { for r in var.delegated_admin_regions : r => "222222222222" } &&
      { for k, a in aws_macie2_organization_admin_account.this : k => a.admin_account_id } == { for r in var.delegated_admin_regions : r => "222222222222" }
    )
    error_message = "GuardDuty・Inspector・Security Hub・Macie の委任管理者が、各リージョンでちょうど security のアカウントの ID（222222222222）になっていません。"
  }

  assert {
    condition = alltrue(concat(
      [for k, a in aws_guardduty_organization_admin_account.this : a.region == k && a.admin_account_id == aws_organizations_account.this["security"].id],
      [for k, a in aws_inspector2_delegated_admin_account.this : a.region == k && a.account_id == aws_organizations_account.this["security"].id],
      [for k, a in aws_securityhub_organization_admin_account.this : a.region == k && a.admin_account_id == aws_organizations_account.this["security"].id],
      [for k, a in aws_macie2_organization_admin_account.this : a.region == k && a.admin_account_id == aws_organizations_account.this["security"].id],
    )) && toset(keys(aws_guardduty_organization_admin_account.this)) == var.delegated_admin_regions && toset(keys(aws_inspector2_delegated_admin_account.this)) == var.delegated_admin_regions && toset(keys(aws_securityhub_organization_admin_account.this)) == var.delegated_admin_regions && toset(keys(aws_macie2_organization_admin_account.this)) == var.delegated_admin_regions
    error_message = "GuardDuty・Inspector・Security Hub・Macie の委任管理者が、各リージョンで security のアカウントに指定されていません。"
  }

  assert {
    condition     = aws_cloudtrail_organization_delegated_admin_account.this.account_id == aws_organizations_account.this["security"].id
    error_message = "CloudTrail の委任管理者が、CloudTrail の API で security のアカウントに登録されていません。"
  }

  assert {
    condition     = { for k, a in aws_organizations_delegated_administrator.this : k => a.account_id } == { for k in ["access-analyzer.amazonaws.com", "config.amazonaws.com"] : k => aws_organizations_account.this["security"].id }
    error_message = "AWS Config と IAM Access Analyzer の委任管理者が、Organizations の API で security のアカウントに登録されていません。"
  }

  assert {
    condition     = jsonencode(output.delegated_admin.service_principals) == jsonencode(["access-analyzer.amazonaws.com", "cloudtrail.amazonaws.com", "config.amazonaws.com", "guardduty.amazonaws.com", "inspector2.amazonaws.com", "macie.amazonaws.com", "securityhub.amazonaws.com"])
    error_message = "委任管理者を指定したサービスが、7つのサービスになっていません。"
  }
}

# 使うリージョンが1つなら、リージョンごとの指定もそのリージョンの1つだけ。
run "delegated_admin_single_region" {
  command = apply

  variables {
    delegated_admin_regions = ["eu-west-1"]
  }

  assert {
    condition = (
      keys(aws_guardduty_organization_admin_account.this) == ["eu-west-1"] && keys(aws_inspector2_delegated_admin_account.this) == ["eu-west-1"] &&
      keys(aws_securityhub_organization_admin_account.this) == ["eu-west-1"] && keys(aws_macie2_organization_admin_account.this) == ["eu-west-1"] &&
      aws_macie2_organization_admin_account.this["eu-west-1"].region == "eu-west-1"
    )
    error_message = "使うリージョンが1つのとき、GuardDuty・Inspector・Security Hub・Macie の指定が、そのリージョンの1つずつになっていません。"
  }
}

run "delegated_admin_regions_not_empty" {
  command = plan

  variables {
    delegated_admin_regions = []
  }

  expect_failures = [var.delegated_admin_regions]
}

# 使うリージョンの外への要求の拒否（repository-wide/ADR-0209、organization-baseline/ADR-0101）。
# NotAction は AWS の例の SCP（aws-samples/service-control-policy-examples の Region-controls）の一覧との完全一致。
run "unused_regions_scp" {
  command = apply
  # 前の run の state のアカウント（ID は mock の既定）を引き継がず、env ごとに別の ID で作る。
  state_key = "unused_regions_scp"

  variables {
    used_regions = ["us-east-1", "eu-west-1"]
  }

  override_resource {
    target = aws_organizations_account.this["security"]
    values = { id = "333333333333" }
  }

  override_resource {
    target = aws_organizations_account.this["log-archive"]
    values = { id = "222222222222" }
  }

  override_resource {
    target = aws_organizations_account.this["sandbox"]
    values = { id = "444444444444" }
  }

  override_resource {
    target = aws_organizations_account.this["dev"]
    values = { id = "555555555555" }
  }

  override_resource {
    target = aws_organizations_account.this["stg"]
    values = { id = "666666666666" }
  }

  override_resource {
    target = aws_organizations_account.this["prd"]
    values = { id = "777777777777" }
  }

  assert {
    condition = jsondecode(aws_organizations_policy.this["deny-enable-region"].content) == {
      Version = "2012-10-17"
      Statement = [{ Sid = "DenyEnableRegion", Effect = "Deny", Action = "account:EnableRegion", Resource = "*" }, {
        Sid    = "DenyUnusedRegions"
        Effect = "Deny"
        NotAction = [
          "a4b:*", "acm:*", "aws-marketplace-management:*", "aws-marketplace:*", "aws-portal:*", "budgets:*", "ce:*",
          "chime:*", "cloudfront:*", "config:*", "cur:*", "directconnect:*", "ec2:DescribeRegions",
          "ec2:DescribeTransitGateways", "ec2:DescribeVpnGateways", "fms:*", "globalaccelerator:*", "health:*", "iam:*",
          "importexport:*", "kms:*", "mobileanalytics:*", "networkmanager:*", "organizations:*", "pricing:*", "route53:*",
          "route53domains:*", "route53-recovery-cluster:*", "route53-recovery-control-config:*",
          "route53-recovery-readiness:*", "s3:GetAccountPublic*", "s3:ListAllMyBuckets", "s3:ListMultiRegionAccessPoints",
          "s3:PutAccountPublic*", "shield:*", "sts:*", "support:*", "trustedadvisor:*", "waf-regional:*", "waf:*",
          "wafv2:*", "wellarchitected:*",
        ]
        Resource = "*"
        Condition = {
          StringNotEquals = { "aws:RequestedRegion" = ["eu-west-1", "us-east-1"] }
          ArnNotLike = { "aws:PrincipalArn" = [
            "arn:aws:iam::333333333333:role/tabp-security-ci-plan", "arn:aws:iam::333333333333:role/tabp-security-ci-apply",
            "arn:aws:iam::222222222222:role/tabp-log-archive-ci-plan", "arn:aws:iam::222222222222:role/tabp-log-archive-ci-apply",
            "arn:aws:iam::444444444444:role/tabp-sandbox-ci-plan", "arn:aws:iam::444444444444:role/tabp-sandbox-ci-apply",
            "arn:aws:iam::555555555555:role/tabp-dev-ci-plan", "arn:aws:iam::555555555555:role/tabp-dev-ci-apply",
            "arn:aws:iam::666666666666:role/tabp-stg-ci-plan", "arn:aws:iam::666666666666:role/tabp-stg-ci-apply",
            "arn:aws:iam::777777777777:role/tabp-prd-ci-plan", "arn:aws:iam::777777777777:role/tabp-prd-ci-apply",
            # メンバーの break-glass の role（organization-baseline/ADR-0101 決定9 の但し書き）。 v1.0.0 で削除: #141
            "arn:aws:iam::333333333333:role/break-glass/tabp-break-glass", "arn:aws:iam::222222222222:role/break-glass/tabp-break-glass", # v1.0.0 で削除: #141
            "arn:aws:iam::444444444444:role/break-glass/tabp-break-glass", "arn:aws:iam::555555555555:role/break-glass/tabp-break-glass", # v1.0.0 で削除: #141
            "arn:aws:iam::666666666666:role/break-glass/tabp-break-glass", "arn:aws:iam::777777777777:role/break-glass/tabp-break-glass", # v1.0.0 で削除: #141
          ] }
          Null = { "aws:AssumedRoot" = "true" }
        }
      }]
    }
    error_message = "deny-enable-region の文が、DenyEnableRegion と、AWS の例の形（NotAction の一覧、使うリージョンの外の要求、メンバーの workload の CI の plan・apply の role の例外）と違います。例外は env ごとのアカウントの ID で限ります。break-glass の role は、v1.0.0 までの但し書きのほかは例外にしません（organization-baseline/ADR-0101 決定9・11）。sts:AssumeRoot の特権のセッションは外します（同 決定8）。"
  }
}

run "used_regions_not_empty" {
  command = plan

  variables {
    used_regions = []
  }

  expect_failures = [var.used_regions]
}
