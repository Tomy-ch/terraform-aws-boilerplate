# kics-scan disable=e592a0c5-5bdb-414c-9066-5dba7cdea370
# e592a0c5（IAM Access Analyzer）: KICS はファイルごとに analyzer の宣言を求める。analyzer はアカウント単位の統制で account-baseline が持つ（docs/v1.0-plan/scope.md 第7節）。撤回: KICS がファイルの外の宣言を数えるようになったとき。

locals {
  account   = data.aws_caller_identity.current.account_id
  region    = data.aws_region.current.region
  partition = data.aws_partition.current.partition

  # 管理の委任は暗号操作と kms:CreateGrant を含まない。暗号操作は下の文で名指した相手だけに許す（README「公式推奨からの逸脱」）。
  administration_actions = [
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

  # S3 経由の role は文を分けて、暗号化コンテキストの object を role ごとに限る。
  s3_writers = { for r in var.users.roles : r.arn => sort(concat(r.objects, [for p in r.object_prefixes : "${p}*"])) if r.via == "s3" && r.access == "read-write" }
  s3_readers = { for r in var.users.roles : r.arn => sort(r.objects) if r.via == "s3" && r.access == "read" }
  # 複製元の object の復号と、複製先の object の暗号化を、role ごとに別の文にする（Amazon S3 User Guide「Troubleshooting replication」）。
  replication_readers = { for r in var.users.roles : r.arn => sort(concat(r.objects, [for p in r.object_prefixes : "${p}*"])) if r.via == "s3-replication" && r.access == "read" }
  replication_writers = { for r in var.users.roles : r.arn => sort(concat(r.objects, [for p in r.object_prefixes : "${p}*"])) if r.via == "s3-replication" && r.access == "read-write" }
  ecr_roles           = sort([for r in var.users.roles : r.arn if r.via == "ecr"])
  cross_account_s3_readers = [for r in sort([for x in var.users.cross_account_s3_readers : x.arn]) : {
    arn     = r
    objects = sort([for p in one([for x in var.users.cross_account_s3_readers : x.object_prefixes if x.arn == r]) : "${p}*"])
  }]
  log_groups = sort(distinct(var.users.services.logs))
  trails     = sort(distinct(var.users.services.cloudtrail))
  config     = sort(distinct(var.users.services.config))
  detectors  = sort(distinct(var.users.services.guardduty))
  describers = sort(tolist(var.describe_key_accounts))
  # permission set の role の ARN の接尾辞は割当の作り直しで変わるので、名前の pattern で名指す。identity source が us-east-1 のとき
  # path に region の段は無い（IAM Identity Center User Guide「Referencing permission sets in resource policies」）。
  permission_set_principals = { for p in var.users.permission_sets : p.name =>
    "arn:${local.partition}:iam::${local.account}:role/aws-reserved/sso.amazonaws.com/${p.identity_center_region == "us-east-1" ? "" : "${p.identity_center_region}/"}AWSReservedSSO_${p.name}_*"
  }
  permission_set_readers = { for p in var.users.permission_sets : p.name => {
    principal = local.permission_set_principals[p.name]
    objects   = sort([for o in p.object_prefixes : "${o}*"])
  } if length(p.object_prefixes) > 0 }
  permission_set_sqs_readers = sort([for p in var.users.permission_sets : p.name if p.sqs])

  sqs_event_queues = [for q in var.users.services.sqs : q if contains(q.senders, "events")]
  sqs_event_sources = sort(distinct(flatten([for q in local.sqs_event_queues : concat(
    [for r in q.rules : "arn:${local.partition}:events:${local.region}:${local.account}:rule/${r}"],
    ["arn:${local.partition}:sqs:${local.region}:${local.account}:${q.queue}"],
  ) if length(q.rules) > 0])))

  sns_roles      = { for r in var.users.roles : r.arn => sort(r.topics) if r.via == "sns" }
  logs_roles     = { for r in var.users.roles : r.arn => sort(r.log_groups) if r.via == "logs" }
  sns_publishers = { for p in ["budgets", "cloudwatch", "costalerts", "events"] : p => sort([for t in var.users.services.sns : t.topic if contains(t.publishers, p)]) }
  topic_arn      = "arn:${local.partition}:sns:${local.region}:${local.account}"

  statements = concat(
    [{
      Sid       = "AccountKeyAdministration"
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${local.account}:root" }
      Action    = local.administration_actions
      Resource  = "*"
    }],
    # object の ARN で限れるのは Bucket Key を使わない Bucket だけ（README「Key Policy の文書」）。
    # 固定の object も StringLike に置く。
    [for i, arn in sort(keys(local.s3_writers)) : {
      Sid       = "RolesViaS3ReadWrite${i}"
      Effect    = "Allow"
      Principal = { AWS = [arn] }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource  = "*"
      Condition = {
        StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" }
        StringLike   = { "kms:EncryptionContext:aws:s3:arn" = local.s3_writers[arn] }
      }
    }],
    [for i, arn in sort(keys(local.s3_readers)) : {
      Sid       = "RolesViaS3Read${i}"
      Effect    = "Allow"
      Principal = { AWS = [arn] }
      Action    = "kms:Decrypt"
      Resource  = "*"
      Condition = { StringEquals = {
        "kms:ViaService"                   = "s3.${local.region}.amazonaws.com"
        "kms:EncryptionContext:aws:s3:arn" = local.s3_readers[arn]
      } }
    }],
    # Principal を * にし、固定値の kms:CallerAccount で鍵のアカウントの主体に限る（KMS Developer Guide「Key policies」）。
    [for i, name in sort(keys(local.permission_set_readers)) : {
      Sid       = "PermissionSetsViaS3Read${i}"
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = "kms:Decrypt"
      Resource  = "*"
      Condition = {
        StringEquals = {
          "kms:CallerAccount" = local.account
          "kms:ViaService"    = "s3.${local.region}.amazonaws.com"
        }
        ArnLike    = { "aws:PrincipalArn" = local.permission_set_readers[name].principal }
        StringLike = { "kms:EncryptionContext:aws:s3:arn" = local.permission_set_readers[name].objects }
      }
    }],
    # 別のアカウントの role は ARN の完全一致で名指し、接頭辞の下の object の S3 を経た復号だけを許す。KMS は別のアカウントの主体に、
    # Key Policy と主体の IAM policy の両方を求める（repository-wide/ADR-0301 決定12 の但し書き）。
    [for i, r in local.cross_account_s3_readers : {
      Sid       = "CrossAccountRolesViaS3Read${i}"
      Effect    = "Allow"
      Principal = { AWS = [r.arn] }
      Action    = "kms:Decrypt"
      Resource  = "*"
      Condition = {
        StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" }
        StringLike   = { "kms:EncryptionContext:aws:s3:arn" = r.objects }
      }
    }],
    # SQS は暗号化コンテキストを文書にしていないので、queue では限らない（README「Key Policy の文書」）。
    [for i, name in local.permission_set_sqs_readers : {
      Sid       = "PermissionSetsViaSqsRead${i}"
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = "kms:Decrypt"
      Resource  = "*"
      Condition = {
        StringEquals = {
          "kms:CallerAccount" = local.account
          "kms:ViaService"    = "sqs.${local.region}.amazonaws.com"
        }
        ArnLike = { "aws:PrincipalArn" = local.permission_set_principals[name] }
      }
    }],
    [for i, arn in sort(keys(local.replication_readers)) : {
      Sid       = "RolesViaS3ReplicationRead${i}"
      Effect    = "Allow"
      Principal = { AWS = [arn] }
      Action    = "kms:Decrypt"
      Resource  = "*"
      Condition = {
        StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" }
        StringLike   = { "kms:EncryptionContext:aws:s3:arn" = local.replication_readers[arn] }
      }
    }],
    [for i, arn in sort(keys(local.replication_writers)) : {
      Sid       = "RolesViaS3ReplicationWrite${i}"
      Effect    = "Allow"
      Principal = { AWS = [arn] }
      Action    = ["kms:Encrypt", "kms:GenerateDataKey"]
      Resource  = "*"
      Condition = {
        StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" }
        StringLike   = { "kms:EncryptionContext:aws:s3:arn" = local.replication_writers[arn] }
      }
    }],
    # ECR は repository の作成者の権限で grant を作る（Amazon ECR User Guide「Encryption at rest」）。grant の廃止の kms:RetireGrant は
    # Key Policy では効かないので置かない。repository を消す主体の IAM の側に要る（AWS KMS Developer Guide「Retiring and revoking grants」）。
    # 管理の委任は CreateGrant を含まないので、作成者の role を名指す。
    # kms:GrantIsForAWSResource は CreateGrant にだけ効く条件キーなので、grant の作成を別の文にする（ADR-0301 案D）。
    length(local.ecr_roles) == 0 ? [] : [{
      Sid       = "RolesViaEcrGrant"
      Effect    = "Allow"
      Principal = { AWS = local.ecr_roles }
      Action    = "kms:CreateGrant"
      Resource  = "*"
      Condition = {
        StringEquals = { "kms:ViaService" = "ecr.${local.region}.amazonaws.com" }
        Bool         = { "kms:GrantIsForAWSResource" = "true" }
      }
    }],
    length(local.ecr_roles) == 0 ? [] : [{
      Sid       = "RolesViaEcr"
      Effect    = "Allow"
      Principal = { AWS = local.ecr_roles }
      Action    = "kms:DescribeKey"
      Resource  = "*"
      Condition = { StringEquals = { "kms:ViaService" = "ecr.${local.region}.amazonaws.com" } }
    }],
    length(local.log_groups) == 0 ? [] : [{
      Sid       = "LogsService"
      Effect    = "Allow"
      Principal = { Service = "logs.${local.region}.amazonaws.com" }
      Action    = ["kms:Decrypt", "kms:Describe*", "kms:Encrypt", "kms:GenerateDataKey*", "kms:ReEncrypt*"]
      Resource  = "*"
      Condition = { ArnEquals = { "kms:EncryptionContext:aws:logs:arn" = [
        for n in local.log_groups : "arn:${local.partition}:logs:${local.region}:${local.account}:log-group:${n}"
      ] } }
    }],
    # SNS は Topic の ARN を暗号化コンテキスト aws:sns:topicArn に渡す（Amazon SNS Developer Guide「Setting up Amazon SNS topic encryption」）。
    [for i, arn in sort(keys(local.sns_roles)) : {
      Sid       = "RolesViaSns${i}"
      Effect    = "Allow"
      Principal = { AWS = [arn] }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
      Resource  = "*"
      Condition = { StringEquals = {
        "kms:ViaService"                         = "sns.${local.region}.amazonaws.com"
        "kms:EncryptionContext:aws:sns:topicArn" = [for t in local.sns_roles[arn] : "${local.topic_arn}:${t}"]
      } }
    }],
    # CloudWatch Logs は、customer managed key で暗号化した Log Group へ書く主体にも鍵の権限を求める（CloudWatch Logs User Guide
    # 「Encrypt log data in CloudWatch Logs using AWS KMS」の Step 3）。Action は例の組を、鍵の Resource を持つものに限って列挙する。
    [for i, arn in sort(keys(local.logs_roles)) : {
      Sid       = "RolesViaLogs${i}"
      Effect    = "Allow"
      Principal = { AWS = [arn] }
      Action    = ["kms:Decrypt", "kms:DescribeKey", "kms:Encrypt", "kms:GenerateDataKey", "kms:GenerateDataKeyPair", "kms:GenerateDataKeyPairWithoutPlaintext", "kms:GenerateDataKeyWithoutPlaintext", "kms:ReEncryptFrom", "kms:ReEncryptTo"]
      Resource  = "*"
      Condition = {
        StringEquals = { "kms:ViaService" = "logs.${local.region}.amazonaws.com" }
        ArnEquals    = { "kms:EncryptionContext:aws:logs:arn" = [for n in local.logs_roles[arn] : "arn:${local.partition}:logs:${local.region}:${local.account}:log-group:${n}"] }
      }
    }],
    # CloudWatch と Budgets は公式の例の aws:SourceArn のワイルドカードを置かず、アカウントの固定値だけで限る（README「公式推奨からの逸脱」）。
    [for p in ["budgets", "cloudwatch", "costalerts"] : {
      Sid       = { budgets = "SnsPublisherBudgets", cloudwatch = "SnsPublisherCloudWatch", costalerts = "SnsPublisherCostAlerts" }[p]
      Effect    = "Allow"
      Principal = { Service = "${p}.amazonaws.com" }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
      Resource  = "*"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    } if length(local.sns_publishers[p]) > 0],
    # EventBridge から暗号化した Topic へ送る経路では、Key Policy に aws:Source* の条件を置けない（Amazon SNS Developer Guide「Managing Amazon SNS encryption keys and costs」）。
    length(local.sns_publishers.events) == 0 ? [] : [{
      Sid       = "SnsPublisherEvents"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
      Resource  = "*"
      Condition = { StringEquals = {
        "kms:EncryptionContext:aws:sns:topicArn" = [for t in local.sns_publishers.events : "${local.topic_arn}:${t}"]
      } }
    }],
    # EventBridge が dead-letter queue へ書くときに載せる要求元のキーは公式の文書で決まらないので、アカウントで限る文と、
    # rule と queue の ARN で限る文を分ける（README「Key Policy の文書」）。
    length(local.sqs_event_queues) == 0 ? [] : [{
      Sid       = "SqsSenderEvents"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource  = "*"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account } }
    }],
    length(local.sqs_event_sources) == 0 ? [] : [{
      Sid       = "SqsSenderEventsBySource"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource  = "*"
      Condition = { ArnEquals = { "aws:SourceArn" = local.sqs_event_sources } }
    }],
    # aws:SourceAccount を足さない。組織の trail では管理アカウントを指し、trail を限らない（README「Key Policy の文書」）。
    length(local.trails) == 0 ? [] : [
      {
        Sid       = "CloudTrailEncrypt"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:GenerateDataKey*"
        Resource  = "*"
        Condition = { StringEquals = {
          "aws:SourceArn"                            = local.trails
          "kms:EncryptionContext:aws:cloudtrail:arn" = local.trails
        } }
      },
      {
        Sid       = "CloudTrailDescribeKey"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:DescribeKey"
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceArn" = local.trails } }
      },
    ],
    length(local.config) == 0 ? [] : [{
      Sid       = "ConfigService"
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource  = "*"
      Condition = { StringEquals = { "aws:SourceAccount" = local.config } }
    }],
    # Action と条件キーは GuardDuty User Guide「Exporting generated findings to Amazon S3」の Key Policy の例のもの。
    length(local.detectors) == 0 ? [] : [{
      Sid       = "GuardDutyEncrypt"
      Effect    = "Allow"
      Principal = { Service = "guardduty.amazonaws.com" }
      Action    = "kms:GenerateDataKey"
      Resource  = "*"
      Condition = { StringEquals = {
        "aws:SourceAccount" = sort(distinct([for a in local.detectors : split(":", a)[4]]))
        "aws:SourceArn"     = local.detectors
      } }
    }],
    # 別のアカウントの鍵は key ARN か alias ARN でしか指せない（AWS KMS API Reference「DescribeKey」）。alias を介した呼び出しに限る。
    length(local.describers) == 0 ? [] : [{
      Sid       = "CrossAccountDescribeKey"
      Effect    = "Allow"
      Principal = { AWS = [for a in local.describers : "arn:${local.partition}:iam::${a}:root"] }
      Action    = "kms:DescribeKey"
      Resource  = "*"
      Condition = { StringEquals = { "kms:RequestAlias" = local.alias_name } }
    }],
  )

  policy = jsonencode({ Version = "2012-10-17", Statement = local.statements })
}

resource "aws_kms_key_policy" "this" {
  key_id                             = aws_kms_key.this.id
  policy                             = local.policy
  bypass_policy_lockout_safety_check = false

  # Key Policy の書き込みが落ちても alias は残す（README「保証しないもの」）。
  depends_on = [aws_kms_alias.this]

  lifecycle {
    # variable の validation が他の object を参照できるのは Terraform 1.9 からで、下限の 1.7.0（versions.tf）では書けない。
    precondition {
      condition     = alltrue([for r in var.users.roles : startswith(r.arn, "arn:${local.partition}:iam::${local.account}:role/")])
      error_message = "users.roles[*].arn は、この鍵と同じアカウントと partition の role にしてください。"
    }

    precondition {
      condition     = alltrue([for r in var.users.cross_account_s3_readers : startswith(r.arn, "arn:${local.partition}:iam::") && !startswith(r.arn, "arn:${local.partition}:iam::${local.account}:")])
      error_message = "users.cross_account_s3_readers[*].arn は、この鍵と同じ partition の、別のアカウントの role にしてください。同じアカウントの role は users.roles で渡してください。"
    }

    precondition {
      condition     = alltrue(flatten([for o in concat(flatten([for r in var.users.roles : concat(r.objects, r.object_prefixes)]), flatten(var.users.permission_sets[*].object_prefixes), flatten(var.users.cross_account_s3_readers[*].object_prefixes)) : startswith(o, "arn:${local.partition}:s3:::")]))
      error_message = "users.roles[*].objects と object_prefixes と users.permission_sets[*].object_prefixes と users.cross_account_s3_readers[*].object_prefixes は、この鍵と同じ partition の S3 の object にしてください。"
    }

    # 所有は Bucket の名前の account regional namespace の接尾辞で読む。PLAN-KMS-12 と同じ判定なので、片方を変えたらもう片方も変える（README「保証しないもの」）。
    precondition {
      condition     = alltrue([for o in concat(flatten([for r in var.users.roles : concat(r.objects, r.object_prefixes)]), flatten(var.users.permission_sets[*].object_prefixes), flatten(var.users.cross_account_s3_readers[*].object_prefixes)) : endswith(try(regex("^arn:[^:]+:s3:::([^/]+)/", o)[0], ""), "-${local.account}-${local.region}-an")])
      error_message = "users.roles[*].objects と object_prefixes と users.permission_sets[*].object_prefixes と users.cross_account_s3_readers[*].object_prefixes は、この鍵のアカウントと region の account regional namespace の Bucket（名前が -<account>-<region>-an で終わる）の object にしてください。"
    }

    precondition {
      condition     = alltrue([for a in var.users.services.cloudtrail : startswith(a, "arn:${local.partition}:cloudtrail:")])
      error_message = "users.services.cloudtrail は、この鍵と同じ partition の trail にしてください。"
    }

    precondition {
      condition     = alltrue([for a in var.users.services.guardduty : startswith(a, "arn:${local.partition}:guardduty:")])
      error_message = "users.services.guardduty は、この鍵と同じ partition の detector にしてください。"
    }

    precondition {
      condition     = !contains(var.describe_key_accounts, local.account)
      error_message = "describe_key_accounts に、この鍵のアカウント自身を渡さないでください。鍵のアカウントへの DescribeKey は管理の委任が持ちます。"
    }

    precondition {
      condition     = length(local.policy) <= 32768
      error_message = "Key Policy が 32768 文字を超えます（${length(local.policy)} 文字）。users を減らしてください。"
    }
  }
}
