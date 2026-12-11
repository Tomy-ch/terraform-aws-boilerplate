# 掃除の role（deployment-identity/ADR-0201 決定24、ADR-0001 決定1）。
mock_provider "aws" {
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::111111111111:policy/mock" }
  }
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

variables {
  replica_prefixes             = { state-backend = "itsb", audit-evidence = "itae", account-baseline = "itab", private-aws-access = "itpa", image-registry = "itir", ops-notification = "iton", security-tooling = "itst" }
  name_prefix                  = "tabp-sandbox"
  env                          = "sandbox"
  github                       = { owner = "octo-org", owner_id = "123456", repository = "octo-repo", repository_id = "456789" }
  state_bucket_arn             = "arn:aws:s3:::tabp-sandbox-tfstate-111111111111-ap-northeast-1-an"
  state_key_arn                = "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  output_key_arn               = "arn:aws:kms:ap-northeast-1:111111111111:key/5678abcd-12ab-34cd-56ef-1234567890ab"
  plan_output_bucket_arn       = "arn:aws:s3:::tabp-sandbox-tfplan-111111111111-ap-northeast-1-an"
  apply_output_bucket_arn      = "arn:aws:s3:::tabp-sandbox-tfapply-111111111111-ap-northeast-1-an"
  bootstrap_read_role          = null
  bootstrap_member_account_ids = {}
  break_glass_arns             = ["arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
  management_account_id        = "222222222222"
}

run "cleanup_role_in_sandbox" {
  command = apply

  assert {
    condition     = aws_iam_role.this["cleanup"].name == "tabp-sandbox-ci-cleanup" && aws_iam_role.this["cleanup"].max_session_duration == 3600 && aws_iam_role.this["cleanup"].permissions_boundary == null
    error_message = "sandbox の掃除の role が、名前 tabp-sandbox-ci-cleanup・セッションの上限1時間・boundary なしで作られていません。"
  }

  assert {
    condition     = jsondecode(aws_iam_role.this["cleanup"].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:octo-org@123456/octo-repo@456789:environment:sandbox-cleanup" && length(jsondecode(aws_iam_role.this["cleanup"].assume_role_policy).Statement) == 1
    error_message = "掃除の role の信頼条件が、environment sandbox-cleanup に限られた1文になっていません。"
  }

  assert {
    condition = [for st in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : st.Sid] == [
      "ListAllMyBuckets", "ReadReplicaBuckets", "RemoveReplicaBuckets", "RemoveReplicaObjects", "DenyResidentBuckets",
      "ReadKeys", "ListKeys", "ListKeyAliases", "ScheduleReplicaKeyDeletion", "DeleteReplicaAliases", "DeleteReplicaAliasesOfKeys",
      "DenyResidentKeyChange", "DenyResidentAliasChange", "RemoveReplicaRoles", "IamListRoles", "DenyResidentIam",
      "DenyResidentLogs", "DenyResidentAlarms", "DenyResidentTrails", "DenyResidentTopics", "DenyForeignEc2Change", "DenyResidentRepositories",
      "DenyResidentSchedules", "DenyResidentChatConfigurations", "DenyResidentEventRules", "DenyResidentQueues",
      "DescribeRegions", "ListAccountAliases", "DescribeOrganization", "ReadAccountIdsParameter",
    ]
    error_message = "掃除の role の文が、決定24 の並びになっていません。"
  }

  # 作らず、鍵と IAM を管理しない（ADR-0602 決定13）。Allow の Action はこの一覧に閉じる。
  assert {
    condition = length(setsubtract(toset(flatten([for st in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : st.Action if st.Effect == "Allow"])), toset([
      "s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetBucketObjectLockConfiguration", "s3:GetBucketTagging", "s3:ListBucket", "s3:ListBucketVersions",
      "s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:PutBucketLogging", "s3:DeleteObject", "s3:DeleteObjectVersion",
      "kms:DescribeKey", "kms:ListResourceTags", "kms:ListKeys", "kms:ListAliases", "kms:ScheduleKeyDeletion", "kms:DeleteAlias",
      "iam:DeleteRole", "iam:GetRole", "iam:ListRoles", "ec2:DescribeRegions", "iam:ListAccountAliases", "organizations:DescribeOrganization", "ssm:GetParameter",
    ]))) == 0
    error_message = "掃除の role の Allow に、決定24 の外の Action（作成・鍵の管理・IAM の付け外しなど）があります。"
  }

  assert {
    condition = alltrue([
      for st in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : alltrue([
        for r in flatten([st.Resource]) : r == "*" || startswith(r, "arn:aws:s3:::itsb*-sandbox-") || startswith(r, "arn:aws:kms:ap-northeast-1:111111111111:") || startswith(r, "arn:aws:iam::111111111111:role/itsb*-sandbox-ci-") || startswith(r, "arn:aws:ssm:")
      ]) if st.Effect == "Allow"
    ])
    error_message = "掃除の role の Allow の Resource が、複製の名前の形・この region の鍵と alias・共有の parameter の外を含みます。"
  }

  assert {
    condition = toset(flatten([
      for st in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : st.Resource if st.Sid == "DeleteReplicaAliases"
    ])) == toset(["arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfstate", "arn:aws:kms:ap-northeast-1:111111111111:alias/itsb*-sandbox-tfoutput"])
    error_message = "掃除の role の alias の削除が、複製の state の鍵と出力の鍵の2つの alias に限られていません。"
  }

  assert {
    condition = [
      for st in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : st.Condition
      if contains(["ScheduleReplicaKeyDeletion", "DeleteReplicaAliasesOfKeys"], st.Sid)
    ] == [for _ in range(2) : { StringLike = { "aws:ResourceTag/tabp:run" = "itsb*" }, StringEquals = { "aws:ResourceTag/tabp:usecase" = "state-backend" } }]
    error_message = "鍵の削除の予約と鍵の側の alias の削除の2文が無いか、run の接頭辞と usecase の値の tag の条件で限られていません。"
  }

  assert {
    condition     = [for st in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : st.Resource if st.Sid == "ReadAccountIdsParameter"] == ["arn:aws:ssm:ap-northeast-1:222222222222:parameter/tabp/organization-baseline/account-ids"]
    error_message = "掃除の role が、管理アカウントの共有の account の ID の parameter を読めません。"
  }
}

run "no_cleanup_outside_sandbox" {
  command = plan

  variables {
    name_prefix             = "tabp-dev"
    env                     = "dev"
    state_bucket_arn        = "arn:aws:s3:::tabp-dev-tfstate-111111111111-ap-northeast-1-an"
    state_key_arn           = "arn:aws:kms:ap-northeast-1:111111111111:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    plan_output_bucket_arn  = "arn:aws:s3:::tabp-dev-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn = "arn:aws:s3:::tabp-dev-tfapply-111111111111-ap-northeast-1-an"
  }

  assert {
    condition     = !contains(keys(aws_iam_role.this), "cleanup") && !contains(keys(aws_iam_role_policy.this), "cleanup") && !strcontains(aws_iam_role_policy.apply_identity.policy, "ci-cleanup")
    error_message = "dev に掃除の role が在るか、apply-identity が掃除の role を管理しています。"
  }
}

# tag の key は複製の fixture の default_tags の字面で、project に依らない。
run "tag_condition_independent_of_project" {
  command = plan

  variables {
    name_prefix             = "other-sandbox"
    state_bucket_arn        = "arn:aws:s3:::other-sandbox-tfstate-111111111111-ap-northeast-1-an"
    plan_output_bucket_arn  = "arn:aws:s3:::other-sandbox-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn = "arn:aws:s3:::other-sandbox-tfapply-111111111111-ap-northeast-1-an"
    break_glass_arns        = ["arn:aws:iam::111111111111:role/break-glass/other-break-glass"]
  }

  assert {
    condition = [
      for st in jsondecode(aws_iam_role_policy.this["cleanup"].policy).Statement : st.Condition
      if contains(["ScheduleReplicaKeyDeletion", "DeleteReplicaAliasesOfKeys"], st.Sid)
    ] == [for _ in range(2) : { StringLike = { "aws:ResourceTag/tabp:run" = "itsb*" }, StringEquals = { "aws:ResourceTag/tabp:usecase" = "state-backend" } }]
    error_message = "project が tabp でないとき、鍵の tag の条件の key が fixture の tabp:run・tabp:usecase でなくなっています。"
  }
}

run "no_cleanup_in_admin" {
  command = plan

  variables {
    name_prefix                  = "tabp-admin"
    env                          = "admin"
    state_bucket_arn             = "arn:aws:s3:::tabp-admin-tfstate-111111111111-ap-northeast-1-an"
    plan_output_bucket_arn       = "arn:aws:s3:::tabp-admin-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn      = "arn:aws:s3:::tabp-admin-tfapply-111111111111-ap-northeast-1-an"
    bootstrap_read_role          = { name = "tabp-bootstrap-read", path = "/bootstrap/" }
    bootstrap_member_account_ids = { dev = "222222222222" }
    break_glass_arns             = ["arn:aws:iam::111111111111:user/break-glass/break-glass-1", "arn:aws:iam::111111111111:group/break-glass/break-glass", "arn:aws:iam::111111111111:role/break-glass/tabp-break-glass"]
    management_account_id        = null
  }

  assert {
    condition     = !contains(keys(aws_iam_role.this), "cleanup") && !contains(keys(aws_iam_role_policy.this), "cleanup") && !contains(keys(aws_iam_role_policies_exclusive.this), "cleanup") && !strcontains(aws_iam_role_policy.apply_identity.policy, "ci-cleanup")
    error_message = "admin に掃除の role が在るか、apply-identity が掃除の role を管理しています。"
  }
}

run "no_cleanup_in_log_archive" {
  command = plan

  variables {
    name_prefix             = "tabp-log-archive"
    env                     = "log-archive"
    state_bucket_arn        = "arn:aws:s3:::tabp-log-archive-tfstate-111111111111-ap-northeast-1-an"
    plan_output_bucket_arn  = "arn:aws:s3:::tabp-log-archive-tfplan-111111111111-ap-northeast-1-an"
    apply_output_bucket_arn = "arn:aws:s3:::tabp-log-archive-tfapply-111111111111-ap-northeast-1-an"
  }

  assert {
    condition     = !contains(keys(aws_iam_role.this), "cleanup") && !contains(keys(aws_iam_role_policy.this), "cleanup") && !contains(keys(aws_iam_role_policies_exclusive.this), "cleanup") && !strcontains(aws_iam_role_policy.apply_identity.policy, "ci-cleanup")
    error_message = "log-archive に掃除の role が在るか、apply-identity が掃除の role を管理しています。"
  }
}

# 掃除の role の inline policy が、入力の境界（33文字の project、最も長い partition と region）でも IAM の上限に収まる。
run "cleanup_policy_length" {
  command = apply

  variables {
    name_prefix             = "abcdefghijklmnopqrstuvwxyz0123456-sandbox"
    state_bucket_arn        = format("arn:aws-us-gov:s3:::%063d", 1)
    state_key_arn           = "arn:aws-us-gov:kms:us-isof-south-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    output_key_arn          = "arn:aws-us-gov:kms:us-isof-south-1:123456789012:key/5678abcd-12ab-34cd-56ef-1234567890ab"
    plan_output_bucket_arn  = format("arn:aws-us-gov:s3:::%063d", 2)
    apply_output_bucket_arn = format("arn:aws-us-gov:s3:::%063d", 3)
    break_glass_arns        = [for i in range(4) : format("arn:aws-us-gov:iam::123456789012:group/break-glass/%0128d", i)]
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "123456789012" }
  }
  override_data {
    target = data.aws_partition.current
    values = { partition = "aws-us-gov" }
  }
  override_data {
    target = data.aws_region.current
    values = { region = "us-isof-south-1" }
  }
  override_resource {
    target = aws_iam_openid_connect_provider.github
    values = { arn = "arn:aws-us-gov:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
  }

  assert {
    condition     = length(aws_iam_role.this["cleanup"].name) <= 64 && length(aws_iam_role_policy.this["cleanup"].policy) <= 10240
    error_message = "境界の入力で、掃除の role の名前か inline policy が IAM の上限を超えています。"
  }
}
