mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { region = "ap-northeast-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ap-northeast-1:111111111111:key/00000000-0000-0000-0000-000000000000" }
  }
}

variables {
  project              = "tabp"
  manage_role_arn      = "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"
  break_glass_role_arn = "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"
  plan_role_arn        = "arn:aws:iam::111111111111:role/tabp-admin-ci-plan"
}

run "default_encryption" {
  command = apply

  assert {
    condition = (
      one(one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms"
      && one(one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default).kms_master_key_id == aws_kms_key.this.arn
      && one(aws_s3_bucket_server_side_encryption_configuration.this.rule).bucket_key_enabled == false
      && one(aws_s3_bucket_server_side_encryption_configuration.this.rule).blocked_encryption_types == tolist(["SSE-C"])
    )
    error_message = "既定の暗号化が、専用の鍵の SSE-KMS（Bucket Key 無効、SSE-C を拒む）になっていません。"
  }

  assert {
    condition     = output.key_alias_name == "alias/tabp-ec2-report" && aws_kms_alias.this.name == output.key_alias_name && aws_kms_alias.this.target_key_id == aws_kms_key.this.key_id
    error_message = "鍵の alias が、alias/<project>-ec2-report で鍵を指していません。"
  }
}

# modules/kms と同じ不変条件（organization-baseline/ADR-0102 決定5）。
run "key_properties" {
  command = plan

  assert {
    condition = (
      aws_kms_key.this.key_usage == "ENCRYPT_DECRYPT"
      && aws_kms_key.this.customer_master_key_spec == "SYMMETRIC_DEFAULT"
      && aws_kms_key.this.multi_region == false
      && aws_kms_key.this.is_enabled == true
      && aws_kms_key.this.enable_key_rotation == true
      && aws_kms_key.this.rotation_period_in_days == 365
      && aws_kms_key.this.deletion_window_in_days == 30
      && aws_kms_key.this.bypass_policy_lockout_safety_check == false
      && aws_kms_key_policy.this.bypass_policy_lockout_safety_check == false
    )
    error_message = "鍵が、対称・単一 region・有効・365日の自動回転・30日の削除の猶予・lockout の安全チェックを外さない形になっていません。"
  }
}

# Key Policy はアカウントへ管理を委任せず、管理・読み取り・暗号操作の相手を名指す（organization-baseline/ADR-0102 決定3）。
run "key_policy" {
  command = plan

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        {
          Sid       = "ApplyIdentityKeyAdministration"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"] }
          Action = [
            "kms:CancelKeyDeletion",
            "kms:CreateAlias",
            "kms:DeleteAlias",
            "kms:DescribeKey",
            "kms:DisableKey",
            "kms:DisableKeyRotation",
            "kms:EnableKey",
            "kms:EnableKeyRotation",
            "kms:GetKeyPolicy",
            "kms:GetKeyRotationStatus",
            "kms:ListGrants",
            "kms:ListKeyPolicies",
            "kms:ListResourceTags",
            "kms:PutKeyPolicy",
            "kms:RevokeGrant",
            "kms:RotateKeyOnDemand",
            "kms:TagResource",
            "kms:UntagResource",
            "kms:UpdateAlias",
            "kms:UpdateKeyDescription",
          ]
          Resource = "*"
        },
        {
          Sid       = "BreakGlassKeyAdministration"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"] }
          Action = [
            "kms:CancelKeyDeletion",
            "kms:CreateAlias",
            "kms:DeleteAlias",
            "kms:DescribeKey",
            "kms:DisableKey",
            "kms:DisableKeyRotation",
            "kms:EnableKey",
            "kms:EnableKeyRotation",
            "kms:GetKeyPolicy",
            "kms:GetKeyRotationStatus",
            "kms:ListGrants",
            "kms:ListKeyPolicies",
            "kms:ListResourceTags",
            "kms:PutKeyPolicy",
            "kms:RevokeGrant",
            "kms:RotateKeyOnDemand",
            "kms:ScheduleKeyDeletion",
            "kms:TagResource",
            "kms:UntagResource",
            "kms:UpdateAlias",
            "kms:UpdateKeyDescription",
          ]
          Resource = "*"
        },
        {
          Sid       = "PlanRoleRead"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::111111111111:role/tabp-admin-ci-plan"] }
          Action    = ["kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags"]
          Resource  = "*"
        },
        {
          Sid       = "ReportRoleViaS3"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report"] }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
          Resource  = "*"
          Condition = {
            StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
            StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-ec2-report-111111111111-ap-northeast-1-an/*"] }
          }
        },
      ]
    }
    error_message = "Key Policy が、鍵の削除を除く管理を apply-identity の role に、21 Action の管理を break-glass の role に、読み取りを plan の role に、S3 経由の Bucket の object の暗号操作を report の role に名指す4つの文だけになっていません。"
  }

  assert {
    condition     = !contains(jsondecode(aws_kms_key_policy.this.policy).Statement[0].Action, "kms:ScheduleKeyDeletion")
    error_message = "apply-identity の role に鍵の削除を許しています。"
  }

  assert {
    condition     = length(jsondecode(aws_kms_key_policy.this.policy).Statement[1].Action) == 21 && contains(jsondecode(aws_kms_key_policy.this.policy).Statement[1].Action, "kms:ScheduleKeyDeletion")
    error_message = "break-glass の role の管理が、鍵の削除を含む21 Action になっていません。"
  }

  assert {
    condition     = toset(jsondecode(aws_kms_key_policy.this.policy).Statement[1].Action) == toset(jsondecode(file("${path.module}/../../../../conftest/plan/decl.json")).policy_plan.organization_baseline.ec2_report.key_administration_actions)
    error_message = "break-glass の role の管理の Action が、conftest/plan/decl.json の key_administration_actions と一致しません。"
  }

  assert {
    condition     = toset(jsondecode(aws_kms_key_policy.this.policy).Statement[0].Action) == setsubtract(toset(jsondecode(file("${path.module}/../../../../conftest/plan/decl.json")).policy_plan.organization_baseline.ec2_report.key_administration_actions), ["kms:ScheduleKeyDeletion"])
    error_message = "apply-identity の role の管理の Action が、conftest/plan/decl.json の key_administration_actions から kms:ScheduleKeyDeletion を除いたものと一致しません。"
  }

  assert {
    condition     = !strcontains(aws_kms_key_policy.this.policy, ":root")
    error_message = "Key Policy がアカウントの root を名指しています。"
  }

  assert {
    condition     = output.key_policy == aws_kms_key_policy.this.policy
    error_message = "key_policy が Key Policy の文書を返していません。"
  }
}

run "rejects_key_role_in_other_account" {
  command = plan

  variables {
    plan_role_arn = "arn:aws:iam::222222222222:role/tabp-admin-ci-plan"
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "rejects_shared_key_role" {
  command = plan

  variables {
    plan_role_arn = "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "rejects_break_glass_role_arn_not_role" {
  command = plan

  variables {
    break_glass_role_arn = "arn:aws:iam::111111111111:user/break-glass/break-glass-1"
  }

  expect_failures = [var.break_glass_role_arn]
}

run "rejects_plan_role_arn_not_role" {
  command = plan

  variables {
    plan_role_arn = "arn:aws:iam::111111111111:user/tabp-admin"
  }

  expect_failures = [var.plan_role_arn]
}

run "rejects_break_glass_role_in_other_account" {
  command = plan

  variables {
    break_glass_role_arn = "arn:aws:iam::222222222222:role/break-glass/tabp-break-glass"
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "rejects_key_role_in_other_partition" {
  command = plan

  variables {
    plan_role_arn = "arn:aws-us-gov:iam::111111111111:role/tabp-admin-ci-plan"
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "rejects_manage_role_as_break_glass" {
  command = plan

  variables {
    break_glass_role_arn = "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "rejects_manage_role_as_plan_role" {
  command = plan

  variables {
    plan_role_arn = "arn:aws:iam::111111111111:role/tabp-admin-ci-apply-identity"
  }

  expect_failures = [aws_kms_key_policy.this]
}

run "rejects_report_role_as_plan_role" {
  command = plan

  variables {
    plan_role_arn = "arn:aws:iam::111111111111:role/ec2-report/tabp-ec2-report"
  }

  expect_failures = [aws_kms_key_policy.this]
}

# 段4 の実行者は、渡したときだけ鍵の管理者として名指す（organization-baseline/ADR-0102 決定3）。
run "key_policy_with_bootstrap_executor" {
  command = plan

  variables {
    bootstrap_executor_user_name = "tabp-bootstrap"
  }

  assert {
    condition     = length(jsondecode(aws_kms_key_policy.this.policy).Statement) == 5
    error_message = "段4 の実行者を渡したのに、Key Policy が5つの文になっていません。"
  }

  assert {
    condition     = jsondecode(aws_kms_key_policy.this.policy).Statement[4].Sid == "BootstrapExecutorKeyAdministration" && jsondecode(aws_kms_key_policy.this.policy).Statement[4].Principal == { AWS = ["arn:aws:iam::111111111111:user/tabp-bootstrap"] } && jsondecode(aws_kms_key_policy.this.policy).Statement[4].Resource == "*"
    error_message = "段4 の実行者の文が、path の無い IAM user を名指す BootstrapExecutorKeyAdministration になっていません。"
  }

  assert {
    condition     = jsondecode(aws_kms_key_policy.this.policy).Statement[4].Action == jsondecode(aws_kms_key_policy.this.policy).Statement[1].Action
    error_message = "段4 の実行者の管理の Action が、break-glass の role と同じ21 Action になっていません。"
  }
}

run "key_policy_without_bootstrap_executor" {
  command = plan

  assert {
    condition     = length(jsondecode(aws_kms_key_policy.this.policy).Statement) == 4 && !strcontains(aws_kms_key_policy.this.policy, ":user/")
    error_message = "段4 の実行者を渡さないのに、Key Policy に IAM user の文があります。"
  }
}

run "rejects_bootstrap_executor_arn" {
  command = plan

  variables {
    bootstrap_executor_user_name = "arn:aws:iam::111111111111:user/tabp-bootstrap"
  }

  expect_failures = [var.bootstrap_executor_user_name]
}
