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

variables {
  name = "tabp-admin-tfstate"

  administration = {
    Sid       = "AccountKeyAdministration"
    Effect    = "Allow"
    Principal = { AWS = "arn:aws:iam::123456789012:root" }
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
  }

  roles_via_s3 = [
    {
      Sid       = "RolesViaS3ReadWrite0"
      Effect    = "Allow"
      Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-admin-ci-apply"] }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource  = "*"
      Condition = {
        StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
        StringLike = { "kms:EncryptionContext:aws:s3:arn" = [
          "arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/*",
          "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/workload/terraform.tfstate",
        ] }
      }
    },
    {
      Sid       = "RolesViaS3ReadWrite1"
      Effect    = "Allow"
      Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-admin-ci-plan"] }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource  = "*"
      Condition = {
        StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
        StringLike = { "kms:EncryptionContext:aws:s3:arn" = [
          "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/*",
          "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/*",
        ] }
      }
    },
  ]

  logs_service = {
    Sid       = "LogsService"
    Effect    = "Allow"
    Principal = { Service = "logs.ap-northeast-1.amazonaws.com" }
    Action    = ["kms:Decrypt", "kms:Describe*", "kms:Encrypt", "kms:GenerateDataKey*", "kms:ReEncrypt*"]
    Resource  = "*"
    Condition = { ArnEquals = { "kms:EncryptionContext:aws:logs:arn" = [
      "arn:aws:logs:ap-northeast-1:123456789012:log-group:/tabp/admin/s3-access/plan",
      "arn:aws:logs:ap-northeast-1:123456789012:log-group:/tabp/admin/s3-access/state",
    ] } }
  }
}

# 文書は鍵の ARN を参照しない（Resource は Key Policy では "*" で、この鍵を指す）ので、plan で決まる。
run "roles_via_s3" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/"] },
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply", via = "s3", access = "read-write", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/workload/terraform.tfstate"], object_prefixes = ["arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/"] },
      ]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version   = "2012-10-17"
      Statement = concat([var.administration], var.roles_via_s3)
    }
    error_message = "read-write の role だけを渡したときの Key Policy が、管理の委任と、role ごとに ARN の昇順の Sid で object を StringLike で限った S3 経由の文になっていません。"
  }
}

run "single_role" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/"] }]
    }
  }

  assert {
    condition     = jsondecode(aws_kms_key_policy.this.policy).Statement[1].Principal == { AWS = ["arn:aws:iam::123456789012:role/tabp-admin-ci-plan"] }
    error_message = "role が1件のときも Principal.AWS が配列になっていません。"
  }
}

# organization-baseline の report の鍵は、この module を使わずに同じ管理の Action を名指す（organization-baseline/ADR-0102 決定3）。
# その集合の宣言（conftest/plan/decl.json）が、この module の集合と同じであることを見る。
run "administration_actions_match_ec2_report_declaration" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
    }
  }

  assert {
    condition     = toset(jsondecode(aws_kms_key_policy.this.policy).Statement[0].Action) == toset(jsondecode(file("../../conftest/plan/decl.json")).policy_plan.organization_baseline.ec2_report.key_administration_actions)
    error_message = "modules/kms の管理の Action が、conftest/plan/decl.json の organization_baseline.ec2_report.key_administration_actions と一致しません。"
  }

  # 集合の比較は重複を潰すので、件数も揃える。
  assert {
    condition     = length(jsondecode(aws_kms_key_policy.this.policy).Statement[0].Action) == length(jsondecode(file("../../conftest/plan/decl.json")).policy_plan.organization_baseline.ec2_report.key_administration_actions)
    error_message = "modules/kms の管理の Action の件数が、conftest/plan/decl.json の key_administration_actions の件数と違います。"
  }
}

# 入力の並べ替えで文書が変わると、差分が出続ける。
run "roles_order_does_not_matter" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply", via = "s3", access = "read-write", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/workload/terraform.tfstate"], object_prefixes = ["arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/"] },
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] },
      ]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version   = "2012-10-17"
      Statement = concat([var.administration], var.roles_via_s3)
    }
    error_message = "role と object の並びを入れ替えると Key Policy が変わります。"
  }
}

run "logs_service" {
  command = plan

  variables {
    users = {
      services = { logs = ["/tabp/admin/s3-access/state", "/tabp/admin/s3-access/plan"] }
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version   = "2012-10-17"
      Statement = [var.administration, var.logs_service]
    }
    error_message = "Log Group だけを渡したときの Key Policy が、管理の委任と、Log Group を名指した CloudWatch Logs の2文になっていません。"
  }
}

run "roles_and_logs" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-apply", via = "s3", access = "read-write", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/workload/terraform.tfstate"], object_prefixes = ["arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/"] },
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/"] },
      ]
      services = { logs = ["/tabp/admin/s3-access/plan", "/tabp/admin/s3-access/state"] }
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version   = "2012-10-17"
      Statement = concat([var.administration], var.roles_via_s3, [var.logs_service])
    }
    error_message = "role と Log Group を渡したときの Key Policy が3文になっていません。"
  }
}

run "read_roles" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/"] },
        {
          arn    = "arn:aws:iam::123456789012:role/tabp-admin-ci-unlock-identity"
          via    = "s3"
          access = "read"
          objects = [
            "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/identity/terraform.tfstate.tflock",
            "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/a.tflock",
          ]
        },
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-reader", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp.admin-reader-123456789012-ap-northeast-1-an/k"] },
      ]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        var.administration,
        merge(var.roles_via_s3[1], { Sid = "RolesViaS3ReadWrite0" }),
        {
          Sid       = "RolesViaS3Read0"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-admin-ci-reader"] }
          Action    = "kms:Decrypt"
          Resource  = "*"
          Condition = { StringEquals = {
            "kms:ViaService"                   = "s3.ap-northeast-1.amazonaws.com"
            "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp.admin-reader-123456789012-ap-northeast-1-an/k"]
          } }
        },
        {
          Sid       = "RolesViaS3Read1"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-admin-ci-unlock-identity"] }
          Action    = "kms:Decrypt"
          Resource  = "*"
          Condition = { StringEquals = {
            "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com"
            "kms:EncryptionContext:aws:s3:arn" = [
              "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/a.tflock",
              "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/identity/terraform.tfstate.tflock",
            ]
          } }
        },
      ]
    }
    error_message = "read の role の文が、ARN の昇順の Sid で、kms:Decrypt だけを名指した object の暗号化コンテキストに限って許していません。"
  }
}

run "read_role_only" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp.admin-reader-123456789012-ap-northeast-1-an/k"] }]
    }
  }

  assert {
    condition     = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Sid] == ["AccountKeyAdministration", "RolesViaS3Read0"]
    error_message = "read の role だけを渡したときの Key Policy が、管理の委任と read の1文になっていません。"
  }
}

run "sns_role" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-dev-heartbeat", via = "sns", access = "read-write", topics = ["tabp-dev-ops-notification", "tabp-dev-alerts"] },
        { arn = "arn:aws:iam::123456789012:role/tabp-dev-ci-apply", via = "sns", access = "read-write", topics = ["tabp-dev-alerts"] },
      ]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        var.administration,
        {
          Sid       = "RolesViaSns0"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-dev-ci-apply"] }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
          Resource  = "*"
          Condition = { StringEquals = {
            "kms:ViaService"                         = "sns.ap-northeast-1.amazonaws.com"
            "kms:EncryptionContext:aws:sns:topicArn" = ["arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-alerts"]
          } }
        },
        {
          Sid       = "RolesViaSns1"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-dev-heartbeat"] }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
          Resource  = "*"
          Condition = { StringEquals = {
            "kms:ViaService" = "sns.ap-northeast-1.amazonaws.com"
            "kms:EncryptionContext:aws:sns:topicArn" = [
              "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-alerts",
              "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification",
            ]
          } }
        },
      ]
    }
    error_message = "via が sns の role の文が、ARN の昇順の Sid で、SNS を経由し名指した Topic の暗号化コンテキストに限って許していません。"
  }
}

run "logs_role" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-security-sec-trail", via = "logs", access = "read-write", log_groups = ["tabp-security-sec-trail", "tabp-security-sec-a"] },
        { arn = "arn:aws:iam::123456789012:role/tabp-security-sec-a", via = "logs", access = "read-write", log_groups = ["tabp-security-sec-a"] },
      ]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        var.administration,
        {
          Sid       = "RolesViaLogs0"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-security-sec-a"] }
          Action    = ["kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey", "kms:GenerateDataKeyPair", "kms:GenerateDataKeyPairWithoutPlaintext", "kms:GenerateDataKeyWithoutPlaintext", "kms:ReEncryptFrom", "kms:ReEncryptTo"]
          Resource  = "*"
          Condition = {
            StringEquals = { "kms:ViaService" = "logs.ap-northeast-1.amazonaws.com" }
            ArnEquals    = { "kms:EncryptionContext:aws:logs:arn" = ["arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-security-sec-a"] }
          }
        },
        {
          Sid       = "RolesViaLogs1"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-security-sec-trail"] }
          Action    = ["kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey", "kms:GenerateDataKeyPair", "kms:GenerateDataKeyPairWithoutPlaintext", "kms:GenerateDataKeyWithoutPlaintext", "kms:ReEncryptFrom", "kms:ReEncryptTo"]
          Resource  = "*"
          Condition = {
            StringEquals = { "kms:ViaService" = "logs.ap-northeast-1.amazonaws.com" }
            ArnEquals = { "kms:EncryptionContext:aws:logs:arn" = [
              "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-security-sec-a",
              "arn:aws:logs:ap-northeast-1:123456789012:log-group:tabp-security-sec-trail",
            ] }
          }
        },
      ]
    }
    error_message = "via が logs の role の文が、ARN の昇順の Sid で、CloudWatch Logs を経由し名指した Log Group の暗号化コンテキストに限って、CloudWatch Logs User Guide の例の組を許していません。"
  }
}

run "sns_services" {
  command = plan

  variables {
    users = {
      services = { sns = [
        { topic = "tabp-dev-ops-notification", publishers = ["events", "costalerts", "cloudwatch", "budgets"] },
        { topic = "tabp-dev-alerts", publishers = ["events"] },
      ] }
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        var.administration,
        {
          Sid       = "SnsPublisherBudgets"
          Effect    = "Allow"
          Principal = { Service = "budgets.amazonaws.com" }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
          Resource  = "*"
          Condition = { StringEquals = { "aws:SourceAccount" = "123456789012" } }
        },
        {
          Sid       = "SnsPublisherCloudWatch"
          Effect    = "Allow"
          Principal = { Service = "cloudwatch.amazonaws.com" }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
          Resource  = "*"
          Condition = { StringEquals = { "aws:SourceAccount" = "123456789012" } }
        },
        {
          Sid       = "SnsPublisherCostAlerts"
          Effect    = "Allow"
          Principal = { Service = "costalerts.amazonaws.com" }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
          Resource  = "*"
          Condition = { StringEquals = { "aws:SourceAccount" = "123456789012" } }
        },
        {
          Sid       = "SnsPublisherEvents"
          Effect    = "Allow"
          Principal = { Service = "events.amazonaws.com" }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
          Resource  = "*"
          Condition = { StringEquals = { "kms:EncryptionContext:aws:sns:topicArn" = [
            "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-alerts",
            "arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-ops-notification",
          ] } }
        },
      ]
    }
    error_message = "SNS へ publish するサービスの文が、Budgets・CloudWatch・Cost Anomaly Detection はアカウント、EventBridge は Topic の暗号化コンテキストに限った4文になっていません。"
  }
}

run "sns_services_only_named_publishers" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "tabp-dev-ops-notification", publishers = ["cloudwatch"] }] }
    }
  }

  assert {
    condition     = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Sid] == ["AccountKeyAdministration", "SnsPublisherCloudWatch"]
    error_message = "publishers に無いサービスの文が出ています。"
  }
}

run "sns_events_only_for_topics_that_name_it" {
  command = plan

  variables {
    users = {
      services = { sns = [
        { topic = "tabp-dev-a", publishers = ["events"] },
        { topic = "tabp-dev-b", publishers = ["cloudwatch"] },
      ] }
    }
  }

  assert {
    condition = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Condition if s.Sid == "SnsPublisherEvents"] == [
      { StringEquals = { "kms:EncryptionContext:aws:sns:topicArn" = ["arn:aws:sns:ap-northeast-1:123456789012:tabp-dev-a"] } },
    ]
    error_message = "EventBridge の文が、events を名指さない Topic の ARN を含んでいます。"
  }
}

run "sns_services_budgets_only" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "tabp-dev-ops-notification", publishers = ["budgets"] }] }
    }
  }

  assert {
    condition     = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Sid] == ["AccountKeyAdministration", "SnsPublisherBudgets"]
    error_message = "publishers に無いサービスの文が出ています。"
  }
}

run "sns_services_events_only" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "tabp-dev-ops-notification", publishers = ["events"] }] }
    }
  }

  assert {
    condition     = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Sid] == ["AccountKeyAdministration", "SnsPublisherEvents"]
    error_message = "publishers に無いサービスの文が出ています。"
  }
}

run "sns_services_costalerts_only" {
  command = plan

  variables {
    users = {
      services = { sns = [{ topic = "tabp-dev-ops-notification", publishers = ["costalerts"] }] }
    }
  }

  assert {
    condition     = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Sid] == ["AccountKeyAdministration", "SnsPublisherCostAlerts"]
    error_message = "publishers に無いサービスの文が出ています。"
  }
}

run "all_users" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/"] },
        { arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp.admin-reader-123456789012-ap-northeast-1-an/k"] },
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "sns", access = "read-write", topics = ["t"] },
      ]
      services = {
        logs = ["/tabp/admin/s3-access/plan"]
        sns  = [{ topic = "t", publishers = ["budgets", "cloudwatch", "costalerts", "events"] }]
      }
    }
  }

  assert {
    condition = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Sid] == [
      "AccountKeyAdministration", "RolesViaS3ReadWrite0", "RolesViaS3Read0", "LogsService",
      "RolesViaSns0", "SnsPublisherBudgets", "SnsPublisherCloudWatch", "SnsPublisherCostAlerts", "SnsPublisherEvents",
    ]
    error_message = "利用者の種類をすべて渡したときの文の並びが変わっています。"
  }
}

run "key_policy_output" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/"] },
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-unlock", via = "s3", access = "read", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/workload/terraform.tfstate.tflock"] },
      ]
    }
  }

  assert {
    condition     = output.key_policy == aws_kms_key_policy.this.policy
    error_message = "key_policy が、Key Policy の resource の文書を返していません。"
  }

  assert {
    condition     = length(jsondecode(output.key_policy).Statement) == 3
    error_message = "key_policy が、委任・read-write・read の3文の文書になっていません。"
  }
}

# 組織の trail は鍵の外のアカウント（管理アカウント）が持つ。値は ARN の文字列のまま、要求元と暗号化コンテキストの両方を限る。
run "cloudtrail_service" {
  command = plan

  variables {
    users = {
      services = { cloudtrail = [
        "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org",
        "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-another",
      ] }
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        var.administration,
        {
          Sid       = "CloudTrailEncrypt"
          Effect    = "Allow"
          Principal = { Service = "cloudtrail.amazonaws.com" }
          Action    = "kms:GenerateDataKey*"
          Resource  = "*"
          Condition = { StringEquals = {
            "aws:SourceArn" = [
              "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-another",
              "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org",
            ]
            "kms:EncryptionContext:aws:cloudtrail:arn" = [
              "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-another",
              "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org",
            ]
          } }
        },
        {
          Sid       = "CloudTrailDescribeKey"
          Effect    = "Allow"
          Principal = { Service = "cloudtrail.amazonaws.com" }
          Action    = "kms:DescribeKey"
          Resource  = "*"
          Condition = { StringEquals = { "aws:SourceArn" = [
            "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-another",
            "arn:aws:cloudtrail:ap-northeast-1:111111111111:trail/tabp-org",
          ] } }
        },
      ]
    }
    error_message = "trail だけを渡したときの Key Policy が、管理の委任と CloudTrail の2文になっていません。"
  }
}

run "config_service" {
  command = plan

  variables {
    users = {
      services = { config = ["333333333333", "222222222222"] }
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        var.administration,
        {
          Sid       = "ConfigService"
          Effect    = "Allow"
          Principal = { Service = "config.amazonaws.com" }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
          Resource  = "*"
          Condition = { StringEquals = { "aws:SourceAccount" = ["222222222222", "333333333333"] } }
        },
      ]
    }
    error_message = "Config のアカウントだけを渡したときの Key Policy が、管理の委任と Config の文になっていません。"
  }
}

run "guardduty_service" {
  command = plan

  variables {
    users = {
      services = { guardduty = [
        "arn:aws:guardduty:us-east-1:111111111111:detector/bbbb",
        "arn:aws:guardduty:ap-northeast-1:111111111111:detector/aaaa",
      ] }
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        var.administration,
        {
          Sid       = "GuardDutyEncrypt"
          Effect    = "Allow"
          Principal = { Service = "guardduty.amazonaws.com" }
          Action    = "kms:GenerateDataKey"
          Resource  = "*"
          Condition = { StringEquals = {
            "aws:SourceAccount" = ["111111111111"]
            "aws:SourceArn" = [
              "arn:aws:guardduty:ap-northeast-1:111111111111:detector/aaaa",
              "arn:aws:guardduty:us-east-1:111111111111:detector/bbbb",
            ]
          } }
        },
      ]
    }
    error_message = "detector だけを渡したときの Key Policy が、管理の委任と GuardDuty の文になっていません。"
  }
}

run "guardduty_source_accounts" {
  command = plan

  variables {
    users = {
      services = { guardduty = [
        "arn:aws:guardduty:us-east-1:222222222222:detector/cccc",
        "arn:aws:guardduty:ap-northeast-1:111111111111:detector/aaaa",
        "arn:aws:guardduty:us-east-1:111111111111:detector/bbbb",
      ] }
    }
  }

  assert {
    condition = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Condition if s.Sid == "GuardDutyEncrypt"] == [{ StringEquals = {
      "aws:SourceAccount" = ["111111111111", "222222222222"]
      "aws:SourceArn" = [
        "arn:aws:guardduty:ap-northeast-1:111111111111:detector/aaaa",
        "arn:aws:guardduty:us-east-1:111111111111:detector/bbbb",
        "arn:aws:guardduty:us-east-1:222222222222:detector/cccc",
      ]
    } }]
    error_message = "detector のアカウントが2つのとき、GuardDuty の文の aws:SourceAccount が両方のアカウントを重ねずに昇順で持っていません。"
  }
}

run "guardduty_after_config" {
  command = plan

  variables {
    users = {
      services = {
        config    = ["222222222222"]
        guardduty = ["arn:aws:guardduty:ap-northeast-1:111111111111:detector/aaaa"]
      }
    }
    describe_key_accounts = ["222222222222"]
  }

  assert {
    condition     = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Sid] == ["AccountKeyAdministration", "ConfigService", "GuardDutyEncrypt", "CrossAccountDescribeKey"]
    error_message = "GuardDuty の文が、Config の文の後・DescribeKey の文の前に置かれていません。"
  }
}

run "describe_key_accounts" {
  command = plan

  variables {
    users                 = { services = { config = ["222222222222", "111111111111"] } }
    describe_key_accounts = ["222222222222", "111111111111"]
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        var.administration,
        {
          Sid       = "ConfigService"
          Effect    = "Allow"
          Principal = { Service = "config.amazonaws.com" }
          Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
          Resource  = "*"
          Condition = { StringEquals = { "aws:SourceAccount" = ["111111111111", "222222222222"] } }
        },
        {
          Sid       = "CrossAccountDescribeKey"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::111111111111:root", "arn:aws:iam::222222222222:root"] }
          Action    = "kms:DescribeKey"
          Resource  = "*"
          Condition = { StringEquals = { "kms:RequestAlias" = "alias/tabp-admin-tfstate" } }
        },
      ]
    }
    error_message = "describe_key_accounts を渡したときの Key Policy の末尾が、各アカウントの root に alias を指した DescribeKey だけを許す文になっていません。"
  }
}

run "describe_key_single_account" {
  command = plan

  variables {
    users                 = { services = { config = ["111111111111"] } }
    describe_key_accounts = ["111111111111"]
  }

  assert {
    condition     = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Principal if s.Sid == "CrossAccountDescribeKey"] == [{ AWS = ["arn:aws:iam::111111111111:root"] }]
    error_message = "アカウントが1件のときも CrossAccountDescribeKey の Principal.AWS が配列になっていません。"
  }
}

run "describe_key_accounts_absent" {
  command = plan

  variables {
    users = { services = { config = ["111111111111"] } }
  }

  assert {
    condition     = length([for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s if s.Sid == "CrossAccountDescribeKey"]) == 0
    error_message = "describe_key_accounts を渡さないのに、CrossAccountDescribeKey の文が出ています。"
  }
}

run "services_without_cloudtrail_config_and_guardduty" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/"] }]
    }
  }

  assert {
    condition     = length([for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s if contains(["CloudTrailEncrypt", "CloudTrailDescribeKey", "ConfigService", "GuardDutyEncrypt"], s.Sid)]) == 0
    error_message = "trail と Config と detector を渡さないのに、その文が出ています。"
  }
}

run "roles_via_ecr" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/tabp-dev-ci-apply", via = "ecr", access = "grant" }]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [var.administration, {
        Sid       = "RolesViaEcrGrant"
        Effect    = "Allow"
        Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-dev-ci-apply"] }
        Action    = "kms:CreateGrant"
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "ecr.ap-northeast-1.amazonaws.com" }
          Bool         = { "kms:GrantIsForAWSResource" = "true" }
        }
        }, {
        Sid       = "RolesViaEcr"
        Effect    = "Allow"
        Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-dev-ci-apply"] }
        Action    = "kms:DescribeKey"
        Resource  = "*"
        Condition = { StringEquals = { "kms:ViaService" = "ecr.ap-northeast-1.amazonaws.com" } }
      }]
    }
    error_message = "via = ecr の role の Key Policy が、管理の委任と、ECR 経由の grant の作成（AWS の resource 向けに限る）と、鍵の参照の3文になっていません。"
  }
}

run "read_and_read_write_role" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/"] },
        {
          arn    = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan"
          via    = "s3"
          access = "read"
          objects = [
            "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/workload/terraform.tfstate",
            "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/identity/terraform.tfstate",
          ]
        },
      ]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy) == {
      Version = "2012-10-17"
      Statement = [
        var.administration,
        merge(var.roles_via_s3[1], { Sid = "RolesViaS3ReadWrite0" }),
        {
          Sid       = "RolesViaS3Read0"
          Effect    = "Allow"
          Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-admin-ci-plan"] }
          Action    = "kms:Decrypt"
          Resource  = "*"
          Condition = { StringEquals = {
            "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com"
            "kms:EncryptionContext:aws:s3:arn" = [
              "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/identity/terraform.tfstate",
              "arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/workload/terraform.tfstate",
            ]
          } }
        },
      ]
    }
    error_message = "read と read-write を併せ持つ role の文が、書く object の復号と鍵の生成の文と、読むだけの object の復号の文に分かれていません。"
  }
}

run "read_write_objects_only" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/r", via = "s3", access = "read-write", objects = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/identity/terraform.tfstate"] }]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy).Statement[1].Condition == {
      StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
      StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-admin-tfstate-123456789012-ap-northeast-1-an/identity/terraform.tfstate"] }
    }
    error_message = "固定の object だけの read-write の文が、StringLike でその object に限っていません。"
  }
}

run "replication_role" {
  command = plan

  variables {
    users = {
      roles = [
        { arn = "arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication", via = "s3-replication", access = "read", object_prefixes = ["arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an/AWSLogs/"] },
        { arn = "arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication", via = "s3-replication", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/AWSLogs/222222222222/Config/"] },
      ]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy).Statement == [
      var.administration,
      {
        Sid       = "RolesViaS3ReplicationRead0"
        Effect    = "Allow"
        Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication"] }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-log-archive-audit-cfg-123456789012-ap-northeast-1-an/AWSLogs/*"] }
        }
      },
      {
        Sid       = "RolesViaS3ReplicationWrite0"
        Effect    = "Allow"
        Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-log-archive-audit-cfg-replication"] }
        Action    = ["kms:Encrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-log-archive-audit-123456789012-ap-northeast-1-an/AWSLogs/222222222222/Config/*"] }
        }
      },
    ]
    error_message = "via が s3-replication の role の文が、複製元の接頭辞の復号と、複製先の接頭辞の暗号化と鍵の生成に分かれていません。"
  }
}

run "permission_set_reader" {
  command = plan

  variables {
    users = {
      roles = [{ arn = "arn:aws:iam::123456789012:role/tabp-admin-ci-plan", via = "s3", access = "read-write", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/"] }]
      permission_sets = [{
        name                   = "tabp-terraform-plan"
        identity_center_region = "ap-northeast-1"
        object_prefixes = [
          "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/",
          "arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/",
        ]
      }]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy).Statement == [
      var.administration,
      {
        Sid       = "RolesViaS3ReadWrite0"
        Effect    = "Allow"
        Principal = { AWS = ["arn:aws:iam::123456789012:role/tabp-admin-ci-plan"] }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/*"] }
        }
      },
      {
        Sid       = "PermissionSetsViaS3Read0"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = "123456789012"
            "kms:ViaService"    = "s3.ap-northeast-1.amazonaws.com"
          }
          ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan_*" }
          StringLike = { "kms:EncryptionContext:aws:s3:arn" = [
            "arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/*",
            "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/*",
          ] }
        }
      },
    ]
    error_message = "permission set の読み手の文が、Principal * をアカウントと S3 経由と permission set の role の名前の pattern と object で限った復号だけになっていません。"
  }
}

# IAM Identity Center の region が us-east-1 のとき、permission set の role の path に region の段は無い（IAM Identity Center User Guide）。
run "permission_set_reader_us_east_1" {
  command = plan

  variables {
    users = {
      permission_sets = [{
        name                   = "tabp-terraform-plan"
        identity_center_region = "us-east-1"
        object_prefixes        = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"]
      }]
    }
  }

  assert {
    condition     = jsondecode(aws_kms_key_policy.this.policy).Statement[1].Condition.ArnLike == { "aws:PrincipalArn" = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_tabp-terraform-plan_*" }
    error_message = "IAM Identity Center の region が us-east-1 のとき、role の path から region の段を落としていません。"
  }

  assert {
    condition     = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Sid] == ["AccountKeyAdministration", "PermissionSetsViaS3Read0"]
    error_message = "permission set だけを渡したときの Key Policy が、管理の委任と読み手の1文になっていません。"
  }
}

run "permission_set_reader_follows_partition" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-us-gov" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "us-gov-west-1" }
  }
  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "210987654321" }
  }

  variables {
    users = {
      permission_sets = [{
        name                   = "tabp-terraform-plan"
        identity_center_region = "us-gov-west-1"
        object_prefixes        = ["arn:aws-us-gov:s3:::tabp-admin-tfplan-210987654321-us-gov-west-1-an/"]
      }]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy).Statement[1].Condition == {
      StringEquals = {
        "kms:CallerAccount" = "210987654321"
        "kms:ViaService"    = "s3.us-gov-west-1.amazonaws.com"
      }
      ArnLike    = { "aws:PrincipalArn" = "arn:aws-us-gov:iam::210987654321:role/aws-reserved/sso.amazonaws.com/us-gov-west-1/AWSReservedSSO_tabp-terraform-plan_*" }
      StringLike = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws-us-gov:s3:::tabp-admin-tfplan-210987654321-us-gov-west-1-an/*"] }
    }
    error_message = "permission set の読み手の文の partition・アカウント・region が、鍵のものに従っていません。"
  }
}

run "permission_sets_one_statement_each" {
  command = plan

  variables {
    users = {
      permission_sets = [
        { name = "b-reader", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] },
        { name = "a-reader", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/"] },
      ]
    }
  }

  assert {
    condition = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : try(s.Condition.ArnLike["aws:PrincipalArn"], s.Sid)] == [
      "AccountKeyAdministration",
      "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_a-reader_*",
      "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_b-reader_*",
    ]
    error_message = "permission set ごとに1文を、名前の順に並べていません。"
  }

  assert {
    condition = {
      for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Condition.ArnLike["aws:PrincipalArn"] => s.Condition.StringLike["kms:EncryptionContext:aws:s3:arn"] if s.Sid != "AccountKeyAdministration"
      } == {
      "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_a-reader_*" = ["arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/*"]
      "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_b-reader_*" = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/*"]
    }
    error_message = "permission set ごとの文が、その permission set の object_prefixes でない Bucket を許しています。"
  }
}

# Bucket の中の接頭辞は、Bucket 全体に広げずにその接頭辞の下だけを許す。
run "permission_set_reader_sub_prefix" {
  command = plan

  variables {
    users = {
      permission_sets = [
        { name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/"] },
      ]
    }
  }

  assert {
    condition     = one([for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Condition.StringLike["kms:EncryptionContext:aws:s3:arn"] if s.Sid != "AccountKeyAdministration"]) == ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/branch/*", "arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/pr/*"]
    error_message = "permission set の読み手の文の object が、object_prefixes の接頭辞の下だけになっていません。"
  }
}

run "sqs_events_sender" {
  command = plan

  variables {
    users = {
      services = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"] }] }
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy).Statement == [
      var.administration,
      {
        Sid       = "SqsSenderEvents"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = "123456789012" } }
      },
    ]
    error_message = "rules を渡さない SQS の送り手の文が、EventBridge への、アカウントで限った復号と鍵の生成の1つになっていません。"
  }
}

run "sqs_events_sender_with_rules" {
  command = plan

  variables {
    users = {
      services = { sqs = [
        { queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["tabp-security-sec-guardduty"] },
        { queue = "tabp-security-other-dlq", senders = ["events"] },
      ] }
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy).Statement == [
      var.administration,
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
          "arn:aws:events:ap-northeast-1:123456789012:rule/tabp-security-sec-guardduty",
          "arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-sec-guardduty-dlq",
        ] } }
      },
    ]
    error_message = "rules を渡した SQS の送り手の文が、アカウントで限った文と、rules を渡した queue とその rule の ARN で限った文の2つになっていません。"
  }
}

run "permission_set_sqs_reader" {
  command = plan

  variables {
    users = {
      services        = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"] }] }
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", sqs = true }]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy).Statement == [
      var.administration,
      {
        Sid       = "PermissionSetsViaSqsRead0"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = "123456789012"
            "kms:ViaService"    = "sqs.ap-northeast-1.amazonaws.com"
          }
          ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan_*" }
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
    ]
    error_message = "SQS を経る permission set の読み手の文が、Principal * をアカウントと SQS 経由と permission set の role の名前の pattern で限った復号だけになっていません。"
  }
}

run "permission_set_s3_and_sqs_reader" {
  command = plan

  variables {
    users = {
      permission_sets = [
        { name = "tabp-terraform-plan", identity_center_region = "ap-northeast-1", sqs = true, object_prefixes = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/"] },
        { name = "tabp-read-only", identity_center_region = "us-east-1", sqs = true },
        { name = "tabp-billing", identity_center_region = "ap-northeast-1", object_prefixes = ["arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/"] },
      ]
    }
  }

  assert {
    condition = jsondecode(aws_kms_key_policy.this.policy).Statement == [
      var.administration,
      {
        Sid       = "PermissionSetsViaS3Read0"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = "123456789012"
            "kms:ViaService"    = "s3.ap-northeast-1.amazonaws.com"
          }
          ArnLike    = { "aws:PrincipalArn" = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-billing_*" }
          StringLike = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-admin-tfapply-123456789012-ap-northeast-1-an/*"] }
        }
      },
      {
        Sid       = "PermissionSetsViaS3Read1"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = "123456789012"
            "kms:ViaService"    = "s3.ap-northeast-1.amazonaws.com"
          }
          ArnLike    = { "aws:PrincipalArn" = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan_*" }
          StringLike = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-admin-tfplan-123456789012-ap-northeast-1-an/*"] }
        }
      },
      {
        Sid       = "PermissionSetsViaSqsRead0"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = "123456789012"
            "kms:ViaService"    = "sqs.ap-northeast-1.amazonaws.com"
          }
          ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_tabp-read-only_*" }
        }
      },
      {
        Sid       = "PermissionSetsViaSqsRead1"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = "123456789012"
            "kms:ViaService"    = "sqs.ap-northeast-1.amazonaws.com"
          }
          ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/ap-northeast-1/AWSReservedSSO_tabp-terraform-plan_*" }
        }
      },
    ]
    error_message = "S3 と SQS の両方を渡した permission set の文が、経由するサービスごとの文になっていないか、S3 だけ・SQS だけの permission set にもう一方の文が出ているか、番号が名前の昇順ではありません。"
  }
}

run "sqs_events_sender_sources" {
  command = plan

  variables {
    users = {
      services = { sqs = [
        { queue = "tabp-security-b-dlq", senders = ["events"], rules = ["tabp-security-shared", "tabp-security-b"] },
        { queue = "tabp-security-a-dlq", senders = ["events"], rules = ["tabp-security-shared", "tabp-security-a"] },
      ] }
    }
  }

  assert {
    condition = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s.Condition.ArnEquals["aws:SourceArn"] if s.Sid == "SqsSenderEventsBySource"] == [[
      "arn:aws:events:ap-northeast-1:123456789012:rule/tabp-security-a",
      "arn:aws:events:ap-northeast-1:123456789012:rule/tabp-security-b",
      "arn:aws:events:ap-northeast-1:123456789012:rule/tabp-security-shared",
      "arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-a-dlq",
      "arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-b-dlq",
    ]]
    error_message = "要求元の ARN が、rules を渡した queue と rule のすべてを、重ねずに昇順で持っていません。"
  }
}

run "sqs_statements_follow_partition_region_and_account" {
  command = plan

  variables {
    users = {
      services        = { sqs = [{ queue = "tabp-security-sec-guardduty-dlq", senders = ["events"], rules = ["tabp-security-sec-guardduty"] }] }
      permission_sets = [{ name = "tabp-terraform-plan", identity_center_region = "cn-north-1", sqs = true }]
    }
  }
  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-cn" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "cn-northwest-1" }
  }
  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "210987654321" }
  }

  assert {
    condition = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s if s.Sid != "AccountKeyAdministration"] == [
      {
        Sid       = "PermissionSetsViaSqsRead0"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = "210987654321"
            "kms:ViaService"    = "sqs.cn-northwest-1.amazonaws.com"
          }
          ArnLike = { "aws:PrincipalArn" = "arn:aws-cn:iam::210987654321:role/aws-reserved/sso.amazonaws.com/cn-north-1/AWSReservedSSO_tabp-terraform-plan_*" }
        }
      },
      {
        Sid       = "SqsSenderEvents"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = "210987654321" } }
      },
      {
        Sid       = "SqsSenderEventsBySource"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { ArnEquals = { "aws:SourceArn" = [
          "arn:aws-cn:events:cn-northwest-1:210987654321:rule/tabp-security-sec-guardduty",
          "arn:aws-cn:sqs:cn-northwest-1:210987654321:tabp-security-sec-guardduty-dlq",
        ] } }
      },
    ]
    error_message = "SQS の文の ARN と条件の値が、鍵の partition と region とアカウントに従っていません。"
  }
}

# 別のアカウントの role の S3 を経た読み取り（repository-wide/ADR-0301 決定12 の但し書き）。鍵のアカウントを差し替えて、別のアカウントの
# role と、鍵のアカウントの namespace の Bucket を組む。
run "cross_account_s3_readers" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }

  variables {
    users = {
      cross_account_s3_readers = [
        { arn = "arn:aws:iam::222222222222:role/z-reader", object_prefixes = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/b/", "arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/a/"] },
        { arn = "arn:aws:iam::222222222222:role/a-reader", object_prefixes = ["arn:aws:s3:::tabp-y-111111111111-ap-northeast-1-an/AWSLogs/"] },
      ]
    }
  }

  assert {
    condition = [for s in jsondecode(aws_kms_key_policy.this.policy).Statement : s if s.Sid != "AccountKeyAdministration"] == [
      {
        Sid       = "CrossAccountRolesViaS3Read0"
        Effect    = "Allow"
        Principal = { AWS = ["arn:aws:iam::222222222222:role/a-reader"] }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-y-111111111111-ap-northeast-1-an/AWSLogs/*"] }
        }
      },
      {
        Sid       = "CrossAccountRolesViaS3Read1"
        Effect    = "Allow"
        Principal = { AWS = ["arn:aws:iam::222222222222:role/z-reader"] }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.ap-northeast-1.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:s3:arn" = ["arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/a/*", "arn:aws:s3:::tabp-x-111111111111-ap-northeast-1-an/b/*"] }
        }
      },
    ]
    error_message = "別のアカウントの role の文が、ARN の昇順に1 role 1文で、S3 を経た kms:Decrypt だけを、接頭辞の末尾に * を付けた pattern（昇順）に限る形になっていません。"
  }
}
