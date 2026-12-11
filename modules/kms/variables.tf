variable "name" {
  description = "alias の名前の後半。module が `alias/` を付ける。"
  type        = string

  validation {
    condition     = can(regex("^[a-zA-Z0-9/_-]{1,250}$", var.name))
    error_message = "name は英数字・/・_・- だけで、1 文字以上 250 文字以下にしてください（alias/<name> が 256 文字まで）。"
  }

  validation {
    condition     = !startswith(var.name, "aws/")
    error_message = "name を aws/ で始めないでください。AWS 管理鍵の alias に予約されています。"
  }
}

variable "users" {
  description = "鍵の暗号操作を許す相手。roles は経由するサービスごとの IAM role と、その利用の範囲。via が s3 の role は、access が read なら objects に名指した S3 の object の復号だけを、read-write なら objects の object と object_prefixes の接頭辞の下の object の復号と鍵の生成だけを許す。via が s3-replication の role は S3 の複製の role で、access が read なら objects と object_prefixes の下の複製元の object の復号だけを、read-write なら複製先の object の暗号化と鍵の生成だけを許す。同じ role に read と read-write を併せて渡せる。via が sns の role は topics に名指した SNS の Topic へ publish するときだけ鍵を使える。via が ecr の role は access を grant とし、ECR が repository の暗号化に使う grant の作成と廃止だけを許す。via が logs の role は access を read-write とし、log_groups に名指した CloudWatch Logs の Log Group へ CloudWatch Logs を経て読み書きするときだけ鍵を使える。services.logs は CloudWatch Logs の Log Group の名前。services.sns は SNS の Topic の名前と、その Topic へ publish する AWS のサービス（budgets・cloudwatch・costalerts・events）。services.cloudtrail は鍵で暗号化して配信する CloudTrail の trail の ARN、services.config は鍵で暗号化して配信する AWS Config のアカウントの ID。services.guardduty は鍵で暗号化して finding を export する GuardDuty の detector の ARN。trail と Config のアカウントと detector は鍵の外のアカウントでもよい。permission_sets は IAM Identity Center の permission set の名前と、IAM Identity Center の region と、S3 の object の接頭辞で、鍵のアカウントのその permission set の role に、接頭辞の下の object の S3 を経た復号だけを許す。合わせて1件以上。 services.sqs は、この鍵で暗号化した SQS の標準の queue へ書く AWS のサービス。senders が events の queue は、EventBridge に、このアカウントの要求に限って復号と鍵の生成を許す。rules に default の event bus の rule の名前を渡すと、その rule と queue の ARN を要求元（aws:SourceArn）に名指す文を足す。rule の実在と、rule が queue を dead-letter queue に持つことは確かめない。permission_sets[*] は、object_prefixes を1件以上渡すか、sqs を true にする（両方でもよい）。cross_account_s3_readers は、この鍵と別のアカウントの IAM role と、その role が S3 を経て復号できる object の接頭辞（1件以上）で、role の ARN を完全一致で名指して、接頭辞の下の object の S3 を経た復号だけを許す。その role の IAM policy にも同じ許可が要る。sqs を true にすると、その permission set の role に、SQS を経た復号だけを許す。SQS は暗号化コンテキストを文書にしていないので、この文は queue では限らない（鍵で暗号化したすべての queue の message に及ぶ）。"
  type = object({
    roles = optional(list(object({
      arn             = string
      via             = string
      access          = string
      objects         = optional(list(string), [])
      object_prefixes = optional(list(string), [])
      topics          = optional(list(string), [])
      log_groups      = optional(list(string), [])
    })), [])
    services = optional(object({
      logs = optional(list(string), [])
      sns = optional(list(object({
        topic      = string
        publishers = set(string)
      })), [])
      cloudtrail = optional(list(string), [])
      config     = optional(list(string), [])
      guardduty  = optional(list(string), [])
      sqs = optional(list(object({
        queue   = string
        senders = set(string)
        rules   = optional(list(string), [])
      })), [])
    }), {})
    permission_sets = optional(list(object({
      name                   = string
      identity_center_region = string
      object_prefixes        = optional(list(string), [])
      sqs                    = optional(bool, false)
    })), [])
    cross_account_s3_readers = optional(list(object({
      arn             = string
      object_prefixes = list(string)
    })), [])
  })
  nullable = false

  # 誰も暗号操作できない鍵は作る意味が無い。管理の委任は暗号操作を含まない。
  validation {
    condition     = length(var.users.roles) + length(var.users.services.logs) + length(var.users.services.sns) + length(var.users.services.cloudtrail) + length(var.users.services.config) + length(var.users.services.guardduty) + length(var.users.services.sqs) + length(var.users.permission_sets) + length(var.users.cross_account_s3_readers) > 0
    error_message = "users に roles・services.logs・services.sns・services.cloudtrail・services.config・services.guardduty・services.sqs・permission_sets・cross_account_s3_readers のいずれかを1件以上渡してください。"
  }

  validation {
    condition     = alltrue([for r in var.users.roles : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", r.arn))])
    error_message = "users.roles[*].arn は IAM role の ARN にしてください。user・root・ワイルドカードは受けません。"
  }

  validation {
    condition     = alltrue([for r in var.users.roles : contains(["s3", "s3-replication", "sns", "ecr", "logs"], r.via)])
    error_message = "users.roles[*].via は s3・s3-replication・sns・ecr・logs のどれかにしてください。"
  }

  validation {
    condition     = alltrue([for r in var.users.roles : contains(r.via == "ecr" ? ["grant"] : ["read", "read-write"], r.access)])
    error_message = "users.roles[*].access は、via が ecr のとき grant、それ以外のとき read か read-write にしてください。"
  }

  # S3 経由の文は object の暗号化コンテキストで限る。限る object の無い文は、鍵で暗号化したすべての object に及ぶ。
  validation {
    condition = alltrue([for r in var.users.roles : contains(["s3", "s3-replication"], r.via) ? (
      length(r.objects) + length(r.object_prefixes) > 0 && (r.access == "read-write" || r.via == "s3-replication" || length(r.object_prefixes) == 0)
    ) : length(r.objects) + length(r.object_prefixes) == 0])
    error_message = "users.roles[*] は、via が s3 か s3-replication なら objects と object_prefixes を合わせて1件以上（via が s3 の object_prefixes は access が read-write のときだけ）に、どちらでもなければ objects と object_prefixes を空にしてください。"
  }

  # read-write の objects は Key Policy の StringLike に置かれ、* と ? をワイルドカードとして読む。StringEquals と StringLike は
  # IAM の policy 変数（${...}）も置き換えるので、固定の object の ARN に閉じる。
  validation {
    condition = alltrue(flatten([for r in var.users.roles : [
      for o in r.objects : can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]*[a-z0-9]/[^*?\\$\\{\\}]+$", o))
    ]]))
    error_message = "users.roles[*].objects は S3 の object の ARN（arn:<partition>:s3:::<bucket>/<key>）にしてください。* と ? と、IAM の policy 変数の文字（$ と { と }）は受けません。"
  }

  validation {
    condition     = alltrue([for r in var.users.roles : length(distinct(r.objects)) == length(r.objects)])
    error_message = "users.roles[*].objects に同じ object を重ねないでください。"
  }

  # module が末尾に * を付けて StringLike に置くので、接頭辞の中の wildcard と IAM の policy 変数の文字を閉じる。
  validation {
    condition = alltrue(flatten([for r in var.users.roles : [
      for p in r.object_prefixes : can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]*[a-z0-9]/([^/*?\\$\\{\\}]+/)*$", p))
    ]]))
    error_message = "users.roles[*].object_prefixes は、S3 の Bucket の ARN に / と、空か / で終わる key の接頭辞を続けた値（arn:<partition>:s3:::<bucket>/<prefix>）にしてください。接頭辞は / で始めず、空の区切り（//）を作らず、* と ? と $ と { と } を含めないでください。"
  }

  validation {
    condition     = alltrue([for r in var.users.roles : length(distinct(r.object_prefixes)) == length(r.object_prefixes)])
    error_message = "users.roles[*].object_prefixes に同じ接頭辞を重ねないでください。"
  }

  validation {
    condition     = alltrue([for r in var.users.roles : r.via == "sns" ? r.access == "read-write" && length(r.topics) > 0 : length(r.topics) == 0])
    error_message = "users.roles[*] は、via が sns なら access を read-write・topics を1件以上に、via が sns でなければ topics を空にしてください。"
  }

  validation {
    condition     = alltrue(flatten([for r in var.users.roles : [for t in r.topics : can(regex("^[A-Za-z0-9_-]{1,256}$", t))]]))
    error_message = "users.roles[*].topics は SNS の Topic の名前（ARN ではない。英数字・_・- の 1-256 文字。FIFO の Topic は受けません）にしてください。"
  }

  validation {
    condition     = alltrue([for r in var.users.roles : length(distinct(r.topics)) == length(r.topics)])
    error_message = "users.roles[*].topics に同じ Topic を重ねないでください。"
  }

  validation {
    condition     = alltrue([for r in var.users.roles : r.via == "logs" ? r.access == "read-write" && length(r.log_groups) > 0 : length(r.log_groups) == 0])
    error_message = "users.roles[*] は、via が logs なら access を read-write・log_groups を1件以上に、via が logs でなければ log_groups を空にしてください。"
  }

  validation {
    condition     = alltrue(flatten([for r in var.users.roles : [for n in r.log_groups : can(regex("^[.\\-_/#A-Za-z0-9]{1,512}$", n))]]))
    error_message = "users.roles[*].log_groups は Log Group の名前（ARN ではない）にしてください。"
  }

  validation {
    condition     = alltrue([for r in var.users.roles : length(distinct(r.log_groups)) == length(r.log_groups)])
    error_message = "users.roles[*].log_groups に同じ Log Group を重ねないでください。"
  }

  validation {
    condition     = length(distinct([for r in var.users.roles : "${r.via} ${r.arn} ${r.access}"])) == length(var.users.roles)
    error_message = "users.roles に同じ role と via と access の組を重ねないでください。"
  }

  # Key Policy の ArnEquals は * と ? をワイルドカードとして読むので、名前の文字をここで閉じる。
  validation {
    condition     = alltrue([for n in var.users.services.logs : can(regex("^[.\\-_/#A-Za-z0-9]{1,512}$", n))])
    error_message = "users.services.logs は Log Group の名前（ARN ではない）にしてください。"
  }

  validation {
    condition     = length(distinct(var.users.services.logs)) == length(var.users.services.logs)
    error_message = "users.services.logs に同じ Log Group を重ねないでください。"
  }

  validation {
    condition     = alltrue([for t in var.users.services.sns : can(regex("^[A-Za-z0-9_-]{1,256}$", t.topic))])
    error_message = "users.services.sns[*].topic は SNS の Topic の名前（ARN ではない。英数字・_・- の 1-256 文字。FIFO の Topic は受けません）にしてください。"
  }

  validation {
    condition     = length(distinct([for t in var.users.services.sns : t.topic])) == length(var.users.services.sns)
    error_message = "users.services.sns に同じ Topic を重ねないでください。"
  }

  validation {
    condition     = alltrue([for t in var.users.services.sns : t.publishers != null && length(t.publishers) > 0 && length(setsubtract(t.publishers, ["budgets", "cloudwatch", "costalerts", "events"])) == 0])
    error_message = "users.services.sns[*].publishers は budgets・cloudwatch・costalerts・events から1つ以上にしてください。"
  }

  # Key Policy の StringEquals は * と ? をワイルドカードとして読まないが、要求元を名指す値なので閉じる。
  validation {
    condition     = alltrue([for a in var.users.services.cloudtrail : can(regex("^arn:aws[a-z-]*:cloudtrail:[a-z0-9-]+:[0-9]{12}:trail/[A-Za-z0-9][A-Za-z0-9._-]{2,127}$", a))])
    error_message = "users.services.cloudtrail は CloudTrail の trail の ARN（arn:<partition>:cloudtrail:<region>:<account>:trail/<name>）にしてください。"
  }

  validation {
    condition     = length(distinct(var.users.services.cloudtrail)) == length(var.users.services.cloudtrail)
    error_message = "users.services.cloudtrail に同じ trail を重ねないでください。"
  }

  validation {
    condition     = alltrue([for a in var.users.services.config : can(regex("^[0-9]{12}$", a))])
    error_message = "users.services.config は12桁のアカウントの ID にしてください。"
  }

  validation {
    condition     = length(distinct(var.users.services.config)) == length(var.users.services.config)
    error_message = "users.services.config に同じアカウントを重ねないでください。"
  }

  # detector の ID の長さは GuardDuty API Reference「GetDetector」の DetectorId の制約。
  validation {
    condition     = alltrue([for a in var.users.services.guardduty : can(regex("^arn:aws[a-z-]*:guardduty:[a-z0-9-]+:[0-9]{12}:detector/[A-Za-z0-9]{1,300}$", a))])
    error_message = "users.services.guardduty は GuardDuty の detector の ARN（arn:<partition>:guardduty:<region>:<account>:detector/<detector の ID>）にしてください。"
  }

  validation {
    condition     = length(distinct(var.users.services.guardduty)) == length(var.users.services.guardduty)
    error_message = "users.services.guardduty に同じ detector を重ねないでください。"
  }

  # 別のアカウントの role は ARN の完全一致で名指す（repository-wide/ADR-0301 決定12 の但し書き）。
  validation {
    condition     = alltrue([for r in var.users.cross_account_s3_readers : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", r.arn))])
    error_message = "users.cross_account_s3_readers[*].arn は IAM role の ARN にしてください。user・root・ワイルドカードは受けません。"
  }

  validation {
    condition     = length(distinct([for r in var.users.cross_account_s3_readers : r.arn])) == length(var.users.cross_account_s3_readers)
    error_message = "users.cross_account_s3_readers に同じ role を重ねないでください。"
  }

  validation {
    condition = alltrue([for r in var.users.cross_account_s3_readers : length(r.object_prefixes) > 0 && length(distinct(r.object_prefixes)) == length(r.object_prefixes) && alltrue([
      for o in r.object_prefixes : can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]*[a-z0-9]/([^/*?\\$\\{\\}]+/)+$", o))
    ])])
    error_message = "users.cross_account_s3_readers[*].object_prefixes は1件以上の重ならない値で、S3 の Bucket の ARN に / と、/ で終わる空でない key の接頭辞を続けた値（arn:<partition>:s3:::<bucket>/<prefix>/）にしてください。* と ? と $ と { と } を含めないでください。"
  }

  # 名前と region は Key Policy の ArnLike の pattern に置かれるので、* と ? と IAM の policy 変数の文字を閉じる。
  validation {
    condition     = alltrue([for p in var.users.permission_sets : can(regex("^[A-Za-z0-9+=,.@_-]{1,32}$", p.name))])
    error_message = "users.permission_sets[*].name は permission set の名前（英数字と +=,.@_- の 1-32 文字）にしてください。"
  }

  validation {
    condition     = alltrue([for p in var.users.permission_sets : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", p.identity_center_region))])
    error_message = "users.permission_sets[*].identity_center_region は region の名前（例: ap-northeast-1）にしてください。"
  }

  validation {
    condition     = length(distinct([for p in var.users.permission_sets : p.name])) == length(var.users.permission_sets)
    error_message = "users.permission_sets に同じ permission set を重ねないでください。"
  }

  validation {
    condition = alltrue([for p in var.users.permission_sets : (length(p.object_prefixes) > 0 || p.sqs) && length(distinct(p.object_prefixes)) == length(p.object_prefixes) && alltrue([
      for o in p.object_prefixes : can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]*[a-z0-9]/([^/*?\\$\\{\\}]+/)*$", o))
    ])])
    error_message = "users.permission_sets[*] は、object_prefixes を1件以上渡すか、sqs を true にしてください。object_prefixes は重ならない値で、S3 の Bucket の ARN に / と、空か / で終わる key の接頭辞を続けた値（arn:<partition>:s3:::<bucket>/<prefix>）にしてください。* と ? と $ と { と } を含めないでください。"
  }

  # 名前は Key Policy の ArnEquals の ARN に置かれるので、* と ? と IAM の policy 変数の文字を閉じる。EventBridge の dead-letter queue は
  # 標準の queue だけ（EventBridge User Guide「Using dead-letter queues to process undelivered events」）。
  validation {
    condition     = alltrue([for q in var.users.services.sqs : can(regex("^[A-Za-z0-9_-]{1,80}$", q.queue))])
    error_message = "users.services.sqs[*].queue は SQS の標準の queue の名前（ARN ではない。英数字・_・- の 1-80 文字。FIFO の queue は受けません）にしてください。"
  }

  validation {
    condition     = length(distinct([for q in var.users.services.sqs : q.queue])) == length(var.users.services.sqs)
    error_message = "users.services.sqs に同じ queue を重ねないでください。"
  }

  validation {
    condition     = alltrue([for q in var.users.services.sqs : q.senders != null && length(q.senders) > 0 && length(setsubtract(q.senders, ["events"])) == 0])
    error_message = "users.services.sqs[*].senders は events の1つにしてください。"
  }

  validation {
    condition     = alltrue([for q in var.users.services.sqs : length(distinct(q.rules)) == length(q.rules) && alltrue([for r in q.rules : can(regex("^[A-Za-z0-9._-]{1,64}$", r))])])
    error_message = "users.services.sqs[*].rules は、default の event bus の rule の名前（ARN ではない。英数字・.・_・- の 1-64 文字）の重ならない値にしてください。"
  }
}

variable "describe_key_accounts" {
  description = "鍵の外のアカウントの ID。各アカウントの root に、alias（alias/<name>）を指した kms:DescribeKey だけを許す。相手のアカウントが alias の ARN から鍵の ARN を引くための入力で、暗号操作を許さない。鍵のアカウント自身は受けない。users の「合わせて1件以上」には数えない。"
  type        = set(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for a in var.describe_key_accounts : can(regex("^[0-9]{12}$", a))])
    error_message = "describe_key_accounts は12桁のアカウントの ID にしてください。"
  }
}
