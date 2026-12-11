# kms

customer managed key と、その Key Policy・alias を持つ一般 module（ADR-0102 決定12・15）。呼び出し1回が、鍵1本・Key Policy 1文書・alias 1つを作る。鍵の単位（usecase ごとか、共有か）はこの module では決めず、呼び出す usecase が決める。

## 持つもの

| resource | 値 |
| --- | --- |
| `aws_kms_key` | 対称の暗号化鍵（`SYMMETRIC_DEFAULT`、`ENCRYPT_DECRYPT`）、単一 region、有効、自動 rotation 365 日、削除の猶予 30 日、lockout の安全チェックを外さない。inline の `policy` と tag を持たない |
| `aws_kms_key_policy` | 下の文書。lockout の安全チェックを外さない |
| `aws_kms_alias` | `alias/<name>` |

| 入力 | 意味 |
| --- | --- |
| `name` | alias の名前の後半。英数字・`/`・`_`・`-` だけで 1-250 文字、`aws/` で始めない（KMS の `CreateAlias`）。前半 `<project>-<env>-<purpose>` は呼び出す usecase が組み、その形は usecase のテストで固定する |
| `users.roles` | 鍵を使う IAM role の ARN と、経由するサービス（`via`）と、利用の範囲（`access`）の組。同じアカウントと partition の role だけを受ける（ARN が plan で決まれば plan で、決まらなければ apply で落ちる）。同じ role と `via` と `access` の組を2回は受けない。同じ role に `read` と `read-write` を併せて渡せる（読むだけの object と書く object を分ける） |
| `users.roles[*].access` | `via = "s3"` では、`read-write` は `objects` と `object_prefixes` に名指した S3 の object の復号と鍵の生成、`read` は `objects` に名指した S3 の object の復号だけ。`via = "s3-replication"`（S3 の複製の role）では、`read` は `objects` と `object_prefixes` の下の複製元の object の復号だけ、`read-write` は複製先の object の暗号化と鍵の生成だけ。`via = "sns"` と `via = "logs"` は `read-write` だけを受ける |
| `users.roles[*].objects` | `via = "s3"` の role が暗号操作できる S3 の object の ARN（`arn:<partition>:s3:::<bucket>/<key>`）。`*`・`?` と、IAM の policy 変数の文字（`$`・`{`・`}`）を受けない。`via = "s3"` と `via = "s3-replication"` では `object_prefixes` と合わせて1件以上を要り、ほかの `via` では空にする。鍵と同じ partition の、鍵のアカウントと region の account regional namespace の Bucket（名前が `-<アカウント>-<region>-an` で終わる）の object だけを受ける（ARN が plan で決まれば plan で、決まらなければ apply で落ちる）。S3 の ARN はアカウントを持たないので、所有は Bucket の名前で読む（「保証しないもの」の `PLAN-KMS-12` の項と同じ前提）。`conftest/plan` を掛ける root の plan では、`PLAN-KMS-12` も同じ判定（region は文の `kms:ViaService` の S3 の region）で落とす |
| `users.roles[*].object_prefixes` | `via = "s3"`・`access = "read-write"` の role と、`via = "s3-replication"` の role が暗号操作できる object の接頭辞（`arn:<partition>:s3:::<bucket>/<prefix>`）。`<prefix>` は空か `/` で終わる区切りの列で、`/` で始めず、空の区切り（`//`）を作らず、`*`・`?`・`$`・`{`・`}` を受けない。module が末尾に `*` を付けて pattern にする。書く key が実行ごとに決まる Bucket に使う（[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定11）。Bucket の所有の判定は `objects` と同じ。`via = "s3"` の `access = "read"` とほかの `via` では空にする |
| `users.roles[*].log_groups` | `via = "logs"` のとき1件以上の CloudWatch Logs の Log Group の名前（ARN ではない。`users.services.logs` と同じ文字）。module が鍵と同じアカウントと region の ARN を組む。ほかの `via` では空にする |
| `users.roles[*].topics` | `via = "sns"` のとき1件以上の SNS の Topic の名前（ARN ではない。英数字・`_`・`-` の 1-256 文字で、FIFO の Topic を受けない）。module が鍵と同じアカウントと region の ARN を組む。`via = "s3"` では空にする |
| `users.services.logs` | 鍵で暗号化する CloudWatch Logs の Log Group の名前。module が鍵と同じアカウントと region の ARN を組む |
| `users.services.sns` | 鍵で暗号化する SNS の Topic の名前（`topic`）と、その Topic へ publish する同じアカウントの AWS のサービス（`publishers`。`budgets`・`cloudwatch`・`costalerts`・`events` から1つ以上）。同じ Topic を2回は受けない。`modules/sns` の `name`・`publishers` と同じ値を渡す |
| `users.services.cloudtrail` | 鍵で暗号化して配信する CloudTrail の trail の ARN。`*`・`?` を受けない。鍵と同じ partition だけを受け、鍵の外のアカウントの trail（組織の trail）も受ける |
| `users.services.config` | 鍵で暗号化して配信する AWS Config のアカウントの12桁の ID。鍵の外のアカウントも受ける |
| `users.services.guardduty` | 鍵で暗号化して finding を S3 へ export する GuardDuty の detector の ARN（`arn:<partition>:guardduty:<region>:<account>:detector/<ID>`。ID は英数字の 1-300 文字）。`*`・`?` を受けない。鍵と同じ partition だけを受け、鍵の外のアカウントと鍵の外の region の detector も受ける。同じ detector を2回は受けない。文の principal は `guardduty.amazonaws.com` で、opt-in のリージョンの GuardDuty が使う Regional の principal を組まないので、その detector は渡さない |
| `users.services.sqs` | 鍵で暗号化する SQS の標準の queue の名前（`queue`）と、その queue へ書く同じアカウントの AWS のサービス（`senders`。`events` の1つ）。`rules` は、その queue を dead-letter queue に持つ default の event bus の rule の名前で、既定は空。渡すと、rule と queue の ARN を要求元に名指す文（`SqsSenderEventsBySource`）を足す。同じ queue を2回は受けない。FIFO の queue は受けない |
| `users.permission_sets` | 鍵のアカウントの IAM Identity Center の permission set の role に、S3 の object の復号（`object_prefixes`）と、SQS を経た復号（`sqs = true`）だけを許す入力。`object_prefixes` を1件以上渡すか、`sqs` を `true` にする（両方でもよい）。`name` は permission set の名前（英数字と `+=,.@_-` の 1-32 文字）、`identity_center_region` は IAM Identity Center の region、`object_prefixes` は接頭辞（既定は空。形と Bucket の所有の判定は `users.roles[*].object_prefixes` と同じ）、`sqs` は既定が `false`。module は role の ARN を列挙せず、名前の pattern（`arn:<partition>:iam::<account>:role/aws-reserved/sso.amazonaws.com/<identity_center_region>/AWSReservedSSO_<name>_*`。`identity_center_region` が `us-east-1` のとき `<identity_center_region>/` を置かない）を組む。role の名前の接尾辞は割当の作り直しで変わる（IAM Identity Center User Guide「Referencing permission sets in resource policies」）。同じ名前を2回は受けない |
| `users.cross_account_s3_readers` | この鍵と別のアカウント（同じ partition）の IAM role（`arn`。ARN の完全一致）と、その role が S3 を経て復号できる object の接頭辞（`object_prefixes`。1件以上。`arn:<partition>:s3:::<bucket>/<prefix>/` で、`<prefix>` は空でない `/` で終わる区切りの列。Bucket の所有の判定は `users.roles` の `objects` と同じ）。鍵を読むだけの別のアカウントの role に使う。KMS は別のアカウントの主体に、Key Policy と主体のアカウントの IAM policy の両方の許可を求めるので、その role の IAM policy にも同じ許可を置く（[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定12 の但し書き）。同じアカウントの role は `users.roles` で渡し、ここでは受けない |
| `describe_key_accounts` | 鍵の外のアカウントの12桁の ID。既定は空。各アカウントの root に、alias（`alias/<name>`）を指した `kms:DescribeKey` だけを許す。相手のアカウントが alias の ARN から鍵の ARN を引くための入力で、暗号操作を許さない。鍵のアカウント自身は受けない（plan で落ちる） |

`users` は合わせて1件以上を要る。管理の委任は暗号操作を含まないので、利用者の無い鍵は誰も使えない。`describe_key_accounts` はこの数に入らない。

| 出力 | 使う側 |
| --- | --- |
| `key_arn` | 鍵を使う resource（S3 の暗号化と Bucket Policy の条件、backend の `kms_key_id`、Log Group の `kms_key_id`）。同じ apply で鍵を作って暗号化を始める消費者が既定の Key Policy の間に鍵を使わないよう、Key Policy の置き換えの後に決まる（`depends_on`） |
| `key_arn_for_iam` | `key_arn` と同じ値で、Key Policy の置き換えを待たない。鍵を使わず ARN だけを名指す場所（IAM の policy の Resource）にだけ使う。Key Policy が名指す role の IAM が鍵の ARN を要るとき、`key_arn` を使うと role → Key Policy → `key_arn` → role の IAM の循環になりうる |
| `alias_name` | 人の手順が鍵を名指す名前（`state-backend` の `state_key_alias_name`）。入力だけから決まるので、鍵より前に参照できる |
| `key_policy` | 呼び出す usecase のテスト。Key Policy の文書（JSON の文字列）を返し、渡した `users` から組まれた文を確かめるのに使う。権限の配線には使わない |

消費者は alias ではなく `key_arn` で鍵を指す（`security-tooling` の GuardDuty の finding の通知の dead-letter queue だけは、alias の名前で指す。理由は security-tooling/ADR-0103 決定4）。alias を管理できる主体は、alias の付け替えで暗号化先をすり替えられる（KMS「Default key policy」の Warning）。alias の名前は人の識別と、人の手順と init の運用機構（`scripts/tf-local` の `state-key`）が鍵の ARN を引くことに使う。名前を変える変更は、それを引く消費者の手順の変更を伴う。

### Key Policy の文書

文書は、テストが mock の下で中身を確かめられるよう `jsonencode` で組む。利用者が0件の種類の文は出さない。principal と Log Group は並べ替えて重複を除くので、入力の順序で文書は変わらない。`Resource` はすべて `"*"`（Key Policy ではこの鍵を指す）。

| Sid | Principal | Action | Condition |
| --- | --- | --- | --- |
| `AccountKeyAdministration` | アカウント（`arn:<partition>:iam::<account>:root`） | 鍵の管理の21 Action（`policy.tf` の `administration_actions`）。暗号操作と `kms:CreateGrant` を含まない | 無し |
| `RolesViaS3ReadWrite<n>` | `users.roles` のうち `via = "s3"`・`access = "read-write"` の role。1 role に1文で、`<n>` は ARN の昇順の 0 からの番号 | `kms:Decrypt`・`kms:GenerateDataKey` | `kms:ViaService = s3.<region>.amazonaws.com` と、`StringLike kms:EncryptionContext:aws:s3:arn` にその role の `objects` と、`object_prefixes` の末尾に `*` を付けた pattern（昇順）。`*` と `?` を含まない値は `StringLike` でも完全一致になる。固定の object と pattern を同じ演算子に置くのは、同じキーを2つの演算子に分けると両方を満たす要求が無くなるため。書き込むだけの object にも `kms:Decrypt` を許すのは、multipart の書き込みが `kms:GenerateDataKey` と `kms:Decrypt` の両方を要るため（Amazon S3 User Guide「Using server-side encryption with AWS KMS keys」の Permissions） |
| `RolesViaS3Read<n>` | `users.roles` のうち `via = "s3"`・`access = "read"` の role。1 role に1文で、`<n>` は ARN の昇順の 0 からの番号 | `kms:Decrypt` | `kms:ViaService = s3.<region>.amazonaws.com` と、`StringEquals kms:EncryptionContext:aws:s3:arn` にその role の `objects` |
| `PermissionSetsViaS3Read<n>` | `"*"`。`object_prefixes` を渡した `users.permission_sets` の1件に1文で、`<n>` はその中の名前の昇順の 0 からの番号 | `kms:Decrypt` | `StringEquals` の `kms:CallerAccount`（鍵のアカウント）と `kms:ViaService = s3.<region>.amazonaws.com`、`ArnLike aws:PrincipalArn` にその permission set の role の名前の pattern、`StringLike kms:EncryptionContext:aws:s3:arn` に `object_prefixes` の末尾に `*` を付けた pattern（昇順）。Principal を `*` にするのは、role の ARN を列挙できず、アカウントの root を Principal にすると IAM の側にも `kms:Decrypt` の Allow が要るため（KMS Developer Guide「Key policies」） |
| `CrossAccountRolesViaS3Read<n>` | `users.cross_account_s3_readers` の role。1 role に1文で、`<n>` は ARN の昇順の 0 からの番号 | `kms:Decrypt` | `kms:ViaService = s3.<region>.amazonaws.com` と、`StringLike kms:EncryptionContext:aws:s3:arn` にその role の `object_prefixes` の末尾に `*` を付けた pattern（昇順） |
| `PermissionSetsViaSqsRead<n>` | `"*"`。`sqs = true` の `users.permission_sets` の1件に1文で、`<n>` はその中の名前の昇順の 0 からの番号 | `kms:Decrypt` | `StringEquals` の `kms:CallerAccount`（鍵のアカウント）と `kms:ViaService = sqs.<region>.amazonaws.com`、`ArnLike aws:PrincipalArn` にその permission set の role の名前の pattern。queue では限らない |
| `RolesViaS3ReplicationRead<n>` | `users.roles` のうち `via = "s3-replication"`・`access = "read"` の role。1 role に1文で、`<n>` は ARN の昇順の 0 からの番号 | `kms:Decrypt` | `kms:ViaService = s3.<region>.amazonaws.com` と、`StringLike kms:EncryptionContext:aws:s3:arn` にその role の `objects` と、`object_prefixes` の末尾に `*` を付けた pattern（昇順）。複製の role は複製元の object を読むときに復号だけを要る（Amazon S3 User Guide「Troubleshooting replication」） |
| `RolesViaS3ReplicationWrite<n>` | `users.roles` のうち `via = "s3-replication"`・`access = "read-write"` の role。1 role に1文で、`<n>` は ARN の昇順の 0 からの番号 | `kms:Encrypt`・`kms:GenerateDataKey` | `RolesViaS3ReplicationRead<n>` と同じ形で、複製先の object。Action の組は Amazon S3 User Guide「Troubleshooting replication」の複製先の鍵の権限に依る。同じ User Guide の「Replicating encrypted objects」は `kms:GenerateDataKey` を挙げない |
| `RolesViaEcrGrant` | `users.roles` のうち `via = "ecr"`（`access = "grant"`）の role | `kms:CreateGrant` | `kms:ViaService = ecr.<region>.amazonaws.com` と `Bool kms:GrantIsForAWSResource = true`（[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 案D） |
| `RolesViaEcr` | 同上 | `kms:DescribeKey` | `kms:ViaService = ecr.<region>.amazonaws.com`（`kms:GrantIsForAWSResource` はこの Action に効かない） |
| `LogsService` | `logs.<region>.amazonaws.com` | `kms:Decrypt`・`kms:Describe*`・`kms:Encrypt`・`kms:GenerateDataKey*`・`kms:ReEncrypt*` | `ArnEquals kms:EncryptionContext:aws:logs:arn` に `users.services.logs` の Log Group の ARN（`:*` を付けない） |
| `RolesViaLogs<n>` | `users.roles` のうち `via = "logs"` の role。1 role に1文で、`<n>` は ARN の昇順の 0 からの番号 | `kms:Decrypt`・`kms:DescribeKey`・`kms:Encrypt`・`kms:GenerateDataKey`・`kms:GenerateDataKeyPair`・`kms:GenerateDataKeyPairWithoutPlaintext`・`kms:GenerateDataKeyWithoutPlaintext`・`kms:ReEncryptFrom`・`kms:ReEncryptTo` | `kms:ViaService = logs.<region>.amazonaws.com` と、`ArnEquals kms:EncryptionContext:aws:logs:arn` にその role の `log_groups` の Log Group の ARN |
| `RolesViaSns<n>` | `users.roles` のうち `via = "sns"` の role。1 role に1文で、`<n>` は ARN の昇順の 0 からの番号 | `kms:Decrypt`・`kms:GenerateDataKey*` | `kms:ViaService = sns.<region>.amazonaws.com` と、`StringEquals kms:EncryptionContext:aws:sns:topicArn` にその role の `topics` の Topic の ARN |
| `SnsPublisherBudgets` | `budgets.amazonaws.com`。`users.services.sns` のいずれかの `publishers` が `budgets` を含むとき | `kms:Decrypt`・`kms:GenerateDataKey*` | `StringEquals aws:SourceAccount` に鍵のアカウント |
| `SnsPublisherCloudWatch` | `cloudwatch.amazonaws.com`。同じく `cloudwatch` を含むとき | 同上 | 同上 |
| `SnsPublisherCostAlerts` | `costalerts.amazonaws.com`（Cost Anomaly Detection）。同じく `costalerts` を含むとき | 同上 | 同上 |
| `SnsPublisherEvents` | `events.amazonaws.com`。同じく `events` を含むとき | 同上 | `StringEquals kms:EncryptionContext:aws:sns:topicArn` に `events` を含む Topic の ARN |
| `SqsSenderEvents` | `events.amazonaws.com`。`users.services.sqs` のいずれかの `senders` が `events` を含むとき | `kms:Decrypt`・`kms:GenerateDataKey` | `StringEquals aws:SourceAccount` に鍵のアカウント |
| `SqsSenderEventsBySource` | `events.amazonaws.com`。`senders` が `events` を含み `rules` を渡した queue が在るとき | 同上 | `ArnEquals aws:SourceArn` に、`rules` を渡した queue の ARN と、その rule の ARN |
| `CloudTrailEncrypt` | `cloudtrail.amazonaws.com` | `kms:GenerateDataKey*` | `StringEquals` の `aws:SourceArn` と `kms:EncryptionContext:aws:cloudtrail:arn` に `users.services.cloudtrail` の ARN |
| `CloudTrailDescribeKey` | `cloudtrail.amazonaws.com` | `kms:DescribeKey` | `StringEquals aws:SourceArn` に `users.services.cloudtrail` の ARN |
| `ConfigService` | `config.amazonaws.com` | `kms:Decrypt`・`kms:GenerateDataKey` | `StringEquals aws:SourceAccount` に `users.services.config` のアカウント |
| `GuardDutyEncrypt` | `guardduty.amazonaws.com` | `kms:GenerateDataKey` | `StringEquals` の `aws:SourceArn` に `users.services.guardduty` の ARN、`aws:SourceAccount` にその ARN のアカウント（GuardDuty User Guide「Exporting generated findings to Amazon S3」の例の形） |
| `CrossAccountDescribeKey` | `describe_key_accounts` の各アカウントの root（`arn:<partition>:iam::<account>:root`。昇順の配列） | `kms:DescribeKey` | `StringEquals kms:RequestAlias` に `alias/<name>` |

`via` の語彙と、それぞれが許す Action:

| `via` | Action | 根拠 |
| --- | --- | --- |
| `s3` | `kms:GenerateDataKey`（書き込み）・`kms:Decrypt`（読み出し。multipart の書き込みも要る） | Amazon S3 User Guide「Using server-side encryption with AWS KMS keys」。Terraform の S3 backend の文書は `kms:Encrypt` も挙げるが、S3 の文書を採る（ADR-0207 決定3） |
| `sns` | `kms:GenerateDataKey*`・`kms:Decrypt`（暗号化した Topic への publish） | Amazon SNS Developer Guide「Managing Amazon SNS encryption keys and costs」。部分 wildcard の `kms:GenerateDataKey*` は文書の値のまま使う |
| `logs` | CloudWatch Logs User Guide の例の `kms:Encrypt`・`kms:ReEncrypt*`・`kms:Decrypt`・`kms:GenerateDataKey*`・`kms:Describe*` を、鍵の Resource を持つ9つに列挙したもの（暗号化した Log Group への書き込みと読み出し） | CloudWatch Logs User Guide「Encrypt log data in CloudWatch Logs using AWS KMS」の Step 3（customer managed key で暗号化した Log Group へ `PutLogEvents` する主体にも鍵の権限を求める） |
| `ecr` | `kms:CreateGrant`・`kms:DescribeKey`（repository の作成）。`access` は `grant` だけを受ける。push と pull の暗号操作は ECR が作る grant が持つ。repository の削除で ECR が送る grant の廃止（`kms:RetireGrant`）は Key Policy では効かず、消す主体の IAM の側に要るので、ここに置かない | Amazon ECR User Guide「Encryption at rest」、AWS KMS Developer Guide「Retiring and revoking grants」 |

SQS の文は2種類を持つ。`SqsSenderEvents` と `SqsSenderEventsBySource` は、EventBridge が暗号化した dead-letter queue へ書くための文である。EventBridge がこの要求に載せる要求元のキーは公式の文書で決まらないので、アカウントで限る文と、rule と queue の ARN で限る文を別の文にして、どちらのキーが載っても通る形にする。2つの文は「または」で効く。`SqsSenderEventsBySource` は、`aws:SourceAccount` を載せず、名指した ARN を `aws:SourceArn` に載せた要求も許す。名指す ARN は鍵のアカウントの rule と queue だけである。`rules` を渡しても、アカウントで限る文は狭まらない。`rules` に渡した rule が実在することと、その rule がその queue を dead-letter queue に持つことは、module は確かめない（呼び手が揃える）。`PermissionSetsViaSqsRead<n>` は、SQS が暗号化コンテキストを文書にしていないので queue では限らず、この鍵で暗号化したすべての queue の message の復号に及ぶ。queue ごとに読み手を分けるなら、鍵を分ける。

`kms:ViaService` は IAM の主体が AWS のサービスを経由して呼ぶ要求にだけ当たる条件で、role はこの鍵を直接は使えない。`via = "s3"` の文は、S3 が渡す暗号化コンテキスト `aws:s3:arn` で object を限る。Bucket Key を使う Bucket ではコンテキストが Bucket の ARN になるので、object では限れない（Amazon S3 User Guide「SSE-KMS」）。暗号化コンテキストに Bucket の ARN を置く文は `PLAN-KMS-12` が落とす。CloudWatch Logs の文はサービス principal に対する許可で、暗号化コンテキストで Log Group を名指して限る。CloudTrail の文は、組織の trail の `aws:SourceAccount` が trail を限らない管理アカウントを指すので、`aws:SourceArn` と暗号化コンテキストの trail の ARN の完全一致で限る（CloudTrail User Guide「Configure AWS KMS key policies for CloudTrail」の例はアカウント単位の wildcard）。Config の文は Config の文書のとおり `aws:SourceAccount` で限る。trail と Config のアカウントが鍵の外のアカウントのとき、`conftest/plan` の `PLAN-KMS-05` は `decl.json` の `kms_key_policy.cross_account_sources` に宣言した Key Policy でだけそれを受ける。SNS の文は、SNS が Topic の ARN を渡す暗号化コンテキスト `aws:sns:topicArn` で Topic を限る（Amazon SNS Developer Guide「Setting up Amazon SNS topic encryption」の Key Policy の例）。`kms:ViaService` はサービス principal の要求には当たらない（KMS の条件キーの文書）。EventBridge から暗号化した Topic へ送るとき、Key Policy の文には `aws:SourceAccount`・`aws:SourceArn`・`aws:SourceOrgID` の条件を置けない（Amazon SNS Developer Guide は、この3つを KMS の Key Policy に足せないと書く。Topic Policy の条件の話ではない）ので、`SnsPublisherEvents` は暗号化コンテキストだけで限る。Budgets と CloudWatch は `aws:SourceAccount` で限り、Topic では限らない。`CrossAccountDescribeKey` は、別のアカウントが鍵を key ARN か alias ARN でしか指せない（AWS KMS API Reference「DescribeKey」）ことを受け、`kms:RequestAlias` で alias の ARN を介した呼び出しに限る。相手のアカウントの誰に許すかは、そのアカウントの IAM が決める。

Key Policy の文書が 32768 文字（KMS の `PutKeyPolicy`）を超えると落ちる（role の ARN が plan で決まれば plan で、決まらなければ apply で）。

## まだ持たないもの

持つのは、`users.roles[*].via = "s3"`（`state-backend` の state の鍵）・`users.roles[*].via = "sns"`・`users.roles[*].via = "ecr"`（`image-registry` の repository の鍵）・`users.roles[*].via = "logs"`（`security-tooling` の Log Group の鍵）・`users.roles[*].via = "s3-replication"`（`audit-evidence` の証跡の鍵）・`users.services.logs`（CloudWatch Logs）・`users.services.sns`（SNS の Topic）・`users.services.sqs`（SQS の queue）・`users.services.cloudtrail`・`users.services.config`・`users.services.guardduty`（`audit-evidence` の証跡の鍵）である。`users.services.logs` は `network-foundation` と `audit-evidence` が、`via = "sns"` と `users.services.sns` は `ops-notification` が、`via = "ecr"` は `image-registry` が、`via = "logs"` は `security-tooling` が、`via = "s3-replication"` は `audit-evidence`（Config の受けの Bucket から保管庫への複製の role）が渡す。ほかは、それを使う消費者が着手するときに、同じ形（`via` の値か `users.services` の項と、その文）で足す。

| 足すもの | 足す消費者 |
| --- | --- |
| 他のアカウントへの許可と `aws_kms_grant` | data-refresh（#59）。方式（Key Policy か grant か）は未決 |
| us-east-1 など別の region の鍵 | その region の鍵を要る消費者が `internal/` に持つ。この module は呼ばれた provider の region に1本作り、`region` の入力を持たない（[ADR-0208](../../docs/adr/0208-us-east-1-resources-by-region-argument.md) 決定2）。Route 53 のクエリログと DNSSEC の鍵は `dns-zone` が、us-east-1 の通知の Topic の鍵は `ops-notification` が持つ |

## 保証しないもの

- 暗号操作は、Key Policy で名指した role とサービスだけに許す。IAM で `AdministratorAccess` を持つ人の主体も、そのままでは復号できない。名指されない主体が鍵で暗号化された object を読むには、委任された `kms:PutKeyPolicy` で文を足す必要があり、その変更は次の apply で戻る。bootstrap の途中の一時 IAM user もこれに当たる（段5 の後の扱いは `docs/setup/bootstrap.md` 段5 と `usecases/state-backend/README.md` の unsupported が持つ）
- Key Policy の Deny は持たない。鍵の管理（`kms:PutKeyPolicy` を含む）はアカウントへ委任しているので、どの主体が Key Policy を書き換えられるかは IAM が決める。書き込みを拒む Deny は、置くなら消費者の IAM の側に置く（ADR-0604 決定10）。deployment-identity は apply の role に、上の委任の Action のすべてを鍵の ARN に対する Deny で与える
- 入力から導いた値（鍵の属性、alias の名前、Key Policy の文書、validation と precondition）は `tests/` が mock の plan と apply で見る。Unit Test に属する（ADR-0501 決定9）。`aws_kms_key` の inline の `policy` を書かないことは、`conftest/plan` が見る。`state-backend` の reference の root の plan では `plan.input`（`PLAN-INPUT-09`）が、CI の plan と apply では `plan.stateful_protection`（`PLAN-STATE-08`）が見る（ADR-0402 決定17・18、ADR-0604 決定13）
- Key Policy の文書の security invariant は `conftest/plan` の `plan.kms_key_policy`（`PLAN-KMS-*`）が持ち、Key Policy を持つすべての reference の root の plan と、identity root の CI の plan と apply に掛かる（CI に掛ける root は `CI_POLICY_NAMESPACES` が決める）。`aws_kms_key_policy` は `conftest/plan/decl.json` の `required_documents` に在るので、Key Policy が入力から消えると Policy が落ちる
- アカウントへの委任の文を除く部分 wildcard の Action（`kms:Describe*` など）と、Key Policy の `Resource "*"` を見る検査は無い
- role の文の暗号化コンテキストのうち、`plan.kms_key_policy` が見るのは、SNS 経由の role の Topic の ARN（`PLAN-KMS-11`）と、S3 経由で暗号操作を許す文の object の ARN（`PLAN-KMS-12`）である。12 は、鍵の生成を許す文の `StringLike`・`ArnLike` の値に限り、Bucket を固定し `/` で区切った接頭辞の末尾に `*` を1つだけ持つ pattern を受ける。Bucket 全体（`<bucket>/*`）の pattern も受けるので、12 だけでは鍵の生成を許す文を Bucket の中の接頭辞へ限らない。state の鍵では暗号操作の principal の集合を `PLAN-SBW-06` が、CI の5つの role の object が IAM の object と一致することを `PLAN-SBW-10` が宣言と比べるが、ほかの鍵にそれを見る検査は無い
- `RolesViaS3ReadWrite<n>` の pattern は、接頭辞の下のどの object にも当たる。接頭辞の中の object を区別しない
- `PermissionSetsViaS3Read<n>` と `PermissionSetsViaSqsRead<n>` の `aws:PrincipalArn` の pattern は、鍵のアカウントで path が `/aws-reserved/sso.amazonaws.com/<identity_center_region>/` で名前が `AWSReservedSSO_<name>_` で始まる role のすべてに当たる。名前が `<name>_` で始まる別の permission set の role にも当たる。その path と名前を持つ role を引き受けた主体には、Key Policy は、その文のほかの条件も満たす要求に `kms:Decrypt` を許す。この module は、その role を誰が作成できるか、誰が引き受けられるかを制御しない
- `identity_center_region` が実際の IAM Identity Center の region と違えば、pattern はどの role にも当たらず、誰も読めない（fail closed）。一致を見る検査は無い
- 実在の permission set の role の ARN が pattern に当たり、復号できることは、どのテストも見ていない。確かめるのは、それを使う usecase の実環境の確認である
- Security Hub の KMS.5（KMS keys should not be publicly accessible）は、wildcard を含む条件を評価しない。`PermissionSetsViaS3Read<n>` と `PermissionSetsViaSqsRead<n>` は固定値の `kms:CallerAccount` を持つが、KMS.5 がこの文をどう判定するかは確かめていない
- object 単位で Bucket Key を有効にする書き込み（header `x-amz-server-side-encryption-bucket-key-enabled`）は、暗号化コンテキストが Bucket の ARN になり、`RolesViaS3Read<n>`・`RolesViaS3ReadWrite<n>` のどの文にも当たらず拒まれる。この header を拒む Bucket Policy は無い
- `PLAN-KMS-12` は、account regional namespace の Bucket（名前が `-<アカウント>-<region>-an` で終わる）をそのアカウントにしか作れないこと（Amazon S3 User Guide「[Namespaces for general purpose buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html)」）を前提に、Bucket の名前で所有を読む。この性質は実際の AWS で確かめていない。すべての `aws_s3_bucket` が `bucket_namespace = "account-regional"` を持つことは、`conftest/plan` の `plan.s3_bucket_namespace`（`PLAN-S3NS-*`）が reference の root の plan で見る。CI の実 plan、Policy を掛けない root の Bucket、Terraform の外で作った Bucket は見ない。名前の接尾辞と namespace が合うことは、どのテストも見ない。global namespace の Bucket の object を読む read の文は 12 が落とす
- 鍵は作成の時点では既定の Key Policy（アカウントへの `kms:*`）を持ち、alias の作成の後に `aws_kms_key_policy` が置き換える。alias は鍵の ARN を持たない消費者が鍵を名指す識別子（`alias_name`）なので、置き換えが落ちても alias の無い鍵を残さない順にしている。置き換えが落ちたときは、alias の付いた鍵が既定の Key Policy のまま次の apply まで残る。alias の作成が落ちたときは、alias の無い鍵が残る。この順序を見るテストは無い。`key_arn` の `depends_on` が消費者の resource を Key Policy の置き換えの後に作らせることも、mock の plan と apply には順序が現れないので、どのテストも見ていない。`aws_kms_key_policy` を destroy すると、Provider は既定の Key Policy を書き戻す（Provider の `aws_kms_key_policy` の NOTE）。destroy と、`moved` を伴わない address の変更（置換）は、`conftest/plan` の `plan.stateful_protection` が CI の plan と apply で拒む。CI の plan と apply が掛かるのは、CI の入口を持つ root だけである。`removed`（`destroy = false`）は state から外すだけで、鍵の側は変わらない
- `key_arn_for_iam` を鍵を使う resource に渡すことを拒む検査は無い。渡せば、その resource は既定の Key Policy の間に作られうる
- `plan.kms_key_policy` の Rego のテストが使う委任の文は、`policy.tf` の列挙を手で写したもので、一致は検査しない。この module の出力が `PLAN-KMS-*` を通ることは、`state-backend`・`audit-evidence`・`network-foundation`・`image-registry` の reference の root の plan が確かめる。CloudWatch Logs の文は `audit-evidence` と `network-foundation` が、CloudTrail・Config の文は `audit-evidence` が、ECR の文は `image-registry` が持つ
- CloudWatch Logs の文は、CloudWatch Logs の文書の例のとおり `kms:Describe*` を暗号化コンテキストの条件と同じ文に置く。KMS の文書は、`kms:EncryptionContext:*` の条件を受ける操作に `DescribeKey` を挙げておらず、それ以外の操作にこの条件を使うと拒否されるとする。この食い違いの下で CloudWatch Logs への配送と読み出しが通ることは、どのテストも見ていない。確かめるのは、Log Group を鍵で暗号化する消費者（`network-foundation`・`audit-evidence`）の sandbox での検証である
- 実際の AWS では、env の root の定期の drift の検出（`.github/workflows/terraform-drift.yaml`。対象の root は同 workflow の job が決める）が、Key Policy の読み戻しと宣言の差分を issue と通知に残す。差分が出ないことを保証する検査ではない。`via = "s3"` の文で S3 backend が state と lock file を、CI の role が plan と apply の全文を読み書きできることは、それを使う identity root の CI の plan と apply が、拒まれれば落ちることで見る。名指さない object が拒まれることは、どれも見ない
- 実際の AWS に対する確かめは、この module のテストには無く、消費者の検証が持つ。`via = "s3"` の鍵は、`state-backend` の複製の検証が sandbox で作って壊し、残存の検出と期待残存（削除の猶予中の鍵）の照合は、その検証と sandbox の掃除の CI が行う。複製の検証が見るのは次で、何をどう見るかは [`usecases/state-backend/README.md`](../../usecases/state-backend/README.md) の検証方法が持つ
  - 作成直後の role を Principal に置く `PutKeyPolicy` が、IAM の結果整合で落ちないこと（複製の apply）
  - lockout の安全チェックが、委任の文と、検証の role の IAM で通ること（複製の apply）
  - apply の直後の plan に差分が出ないこと（複製の apply の後の `terraform plan -detailed-exitcode`。単一の ARN を配列で宣言した Key Policy の Principal を含む。AWS の応答と宣言を直接は比べない）
  - `via = "s3"` の暗号化コンテキストの固定値の限定の下で、名指した state と lock file を書け、その object が指定の鍵の SSE-KMS で暗号化されること（複製の backend への書き込みと、書いた object の暗号化の読み取り。復号しての読み出しは直接確かめない）
- `via = "ecr"` の鍵は、`image-registry` の複製の検証が sandbox で作って壊す。見るのは次で、何をどう見るかは [`usecases/image-registry/README.md`](../../usecases/image-registry/README.md) の検証方法が持つ
  - 作り手の IAM の側に `kms:CreateGrant` が無い構成で、repository の作成の後に、repository ごとの grant が在ること（`grants`）。`RolesViaEcr` の `kms:DescribeKey` が使われたかは見ない
  - Key Policy に `kms:RetireGrant` が無く、repository を消す主体の IAM の側に ECR 経由の `kms:RetireGrant` が在る構成で、repository の削除の後に鍵の grant が残っていないこと（`grants-retired`）。どの主体のどの許可で廃止されたかは見ない
- 実際の AWS に対して、次はどのテストも確かめていない
  - lockout の安全チェックが、鍵を管理する CI の role の IAM で通ること。常駐の Key Policy を更新する identity root の CI の apply は、安全チェックに拒まれれば失敗する。更新の無い apply では、このチェックは走らない
  - role の作り直しで Key Policy の principal が一意 ID に置き換わったときの、読み戻しと drift の差分
  - `via = "s3"` の2つの Action と暗号化コンテキストの object の限定で、名指した object の外の読み書きが拒まれること。接頭辞の pattern の `StringLike` が S3 の暗号化コンテキストに期待どおり当たることと、`*` と `?` を含まない値が完全一致になること
  - 鍵を管理する role が、Provider が鍵・Key Policy・alias の作成・読み取りで呼ぶ API を、委任の21 Action と IAM で持てること。削除で呼ぶ API は、最初の消費者の管理 role が持たないので（deployment-identity/ADR-0201 の「与えないもの」）、その経路では確かめない
- SQS の文は、実際の AWS で確かめていない。確かめる消費者は、まだ居ない
  - `SqsSenderEvents` か `SqsSenderEventsBySource` の条件で、EventBridge から暗号化した dead-letter queue への書き込みが通ること。EventBridge が `aws:SourceAccount` か `aws:SourceArn` を載せると述べる文書は見つかっていない。どちらも載らなければ、書き込みは失敗する
  - `PermissionSetsViaSqsRead<n>` の条件で、permission set の role からの `sqs:ReceiveMessage` の復号が通ること
- SQS の文が `PLAN-KMS-*` を通ることは、Rego のテストの、`policy.tf` を手で写した文で見ている。module が出す文書を plan で見る reference の root は、SQS の入力を渡す最初の消費者が持つ（まだ無い）。`PermissionSetsViaSqsRead<n>` は Principal が `"*"` なので、`PLAN-KMS-01` が、宣言（`security_tooling.dlq_key_policy`・`dlq_key_root`・`dlq_reader_permission_set`）した root の鍵の、形がちょうどこの文に限って受ける。宣言の無い鍵でこの文を使うと `PLAN-KMS-01` が落とす
- SNS の文（`RolesViaSns<n>`・`SnsPublisher*`）が `PLAN-KMS-*` を通ることは、`ops-notification` の reference の root の plan が確かめる。Rego のテストの SNS の文は `policy.tf` を手で写したもので、一致は検査しない
- 次は実際の AWS で確かめていない。確かめるのは、最初の消費者（ops-notification）の sandbox での検証である
  - `SnsPublisherEvents` の暗号化コンテキストの条件で、EventBridge から暗号化した Topic への送信が通ること。一次資料の Key Policy の例は `sns.amazonaws.com` の文にこの条件を使うもので、EventBridge の送信に同じ暗号化コンテキストが載ることを述べる文書は見つかっていない
  - `RolesViaSns<n>` の `kms:ViaService` と暗号化コンテキストの条件で、role（EventBridge Scheduler の心拍など）からの publish が通ること
  - `SnsPublisherBudgets` の形で Budgets から暗号化した Topic への通知が通ること（AWS Cost Management の Key Policy の例は、文書の表示が欠けていて読めていない）
  - `SnsPublisherCostAlerts` の形で Cost Anomaly Detection から暗号化した Topic への通知が通ること
- 別のアカウントから alias の ARN で `DescribeKey` を呼んだ要求に `kms:RequestAlias` が載り、`CrossAccountDescribeKey` に当たることは、実際の AWS で確かめていない。確かめるのは、最初の消費者（`audit-evidence`）の鍵を Config の配信元のアカウントから引く実環境の確認である
- `aws` 以外の partition でのサービス principal と `kms:ViaService` の値は確かめていない
- Security の4つの道具のうち KICS の3件（鍵の inline の policy、IAM Access Analyzer、tag）は抑止している。理由と撤回条件は `main.tf` と `policy.tf` の先頭が持つ

## 版

- AWS Provider は `>= 6.68.0, < 7.0.0`。引数と既定値は v6.68.0 の Provider の文書で確かめた。`terraform test` を走らせたのは 6.72.0 だけである
- Terraform は `>= 1.7.0, < 2.0.0`。下限はテストが使う `mock_provider` の要求であり、実行して確かめたのは 1.17.2（`mise.toml`）だけである

## 公式実装の参照（ADR-0206 決定7・8）

参照日: 2026-11-07（SQS の文は 2026-12-08、SNS の文は 2026-11-19、AWS Provider v6.70.0 の文書。テストの実行は v6.73.0。`objects` の namespace と `object_prefixes` は 2026-11-21）

- AWS / HashiCorp が publisher の KMS の Registry module は見つからなかった（`https://registry.terraform.io/v1/modules/search?q=kms&provider=aws` の結果に namespace `aws-ia`・`hashicorp`・`aws`・`aws-samples` が無い）
- 参照した一次資料: AWS Provider v6.68.0 の `aws_kms_key`・`aws_kms_key_policy`・`aws_kms_alias`・`aws_partition`・`aws_region` の文書、AWS KMS Developer Guide（[Default key policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html)、[Least-privilege permissions](https://docs.aws.amazon.com/kms/latest/developerguide/least-privilege.html)、[AWS KMS condition keys](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html)）、AWS KMS API Reference（[CreateAlias](https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateAlias.html)、[DescribeKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html)、[PutKeyPolicy](https://docs.aws.amazon.com/kms/latest/APIReference/API_PutKeyPolicy.html)）、Amazon S3 User Guide（[SSE-KMS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)、[S3 Bucket Keys](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-key.html)）、Amazon CloudWatch Logs（[Encrypt log data using AWS KMS](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html)、[CreateLogGroup](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateLogGroup.html)）、Amazon SNS Developer Guide（[Managing Amazon SNS encryption keys and costs](https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html)、[Setting up Amazon SNS topic encryption](https://docs.aws.amazon.com/sns/latest/dg/sns-enable-encryption-for-topic.html)）、Amazon CloudWatch User Guide（[Notifying users on alarm changes](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Notify_Users_Alarm_Changes.html)）、AWS Cost Management（[Creating an Amazon SNS topic for budget notifications](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-sns-policy.html)。暗号化した Topic の Key Policy の例は表示が欠けていて読めていない。[Creating an Amazon SNS topic for anomaly notifications](https://docs.aws.amazon.com/cost-management/latest/userguide/ad-SNS.html)）、IAM User Guide（[Condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html)）、Terraform の [S3 backend](https://developer.hashicorp.com/terraform/language/backend/s3)、[AWS KMS の料金](https://aws.amazon.com/kms/pricing/)

採用した知見:

- permission set の role は ARN を列挙せず、`aws:PrincipalArn` の `ArnLike` で名前の pattern を名指す（IAM Identity Center User Guide「[Referencing permission sets in resource policies](https://docs.aws.amazon.com/singlesignon/latest/userguide/referencingpermissionsets.html)」。接尾辞は割当の作り直しで変わる）。Principal を `*` にする文には、固定値の条件 `kms:CallerAccount` と `kms:ViaService` を置く（KMS Developer Guide「Key policies」の「Do not set the Principal to an asterisk (*) … unless you use conditions」）
- Key Policy は `aws_kms_key_policy` で持ち、`aws_kms_key` の inline の `policy` と併用しない（Provider の NOTE。併用すると互いに上書きする）
- 自動 rotation を有効にし、周期 365 日を明示する（Provider の既定は無効。ADR-0207 決定5）
- サービス principal の許可は、要求元か暗号化コンテキストで限る。CloudWatch Logs は Log Group の ARN を `ArnEquals` で名指す（`:*` を付けない）
- 経由するサービスでの利用は `kms:ViaService` で限る
- S3 経由の role の object と接頭辞（read と read-write）は、鍵のアカウントと region の account regional namespace の Bucket に限る。その namespace にはそのアカウントしか Bucket を作れない（Amazon S3 User Guide「[Namespaces for general purpose buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html)」）。region を鍵の region に限るのは、SSE-KMS の鍵が Bucket と同じ region を要るため（Amazon S3 User Guide「Using server-side encryption with AWS KMS keys」）
- S3 経由の read-write の object も暗号化コンテキスト `aws:s3:arn` で限る。書く key が実行ごとに決まるときだけ、接頭辞の pattern を `StringLike` に置く（Amazon S3 User Guide「SSE-KMS」の Encryption context、IAM User Guide「Condition operators」の `StringLike`、[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定11）
- 書く object にも `kms:Decrypt` を許す。multipart の書き込みは `kms:GenerateDataKey` と `kms:Decrypt` の両方を要る（Amazon S3 User Guide「SSE-KMS」の Permissions）
- `kms:EncryptionContext:*` を `ForAllValues` で条件にしない（暗号化コンテキストの無い要求も通る）
- alias の名前に `alias/aws/` を使わない（AWS 管理鍵に予約）
- Cost Anomaly Detection（`costalerts.amazonaws.com`）の文は、AWS Cost Management User Guide「Creating an Amazon SNS topic for anomaly notifications」の Key Policy の例のとおり `aws:SourceAccount` だけで限る。例は `aws:SourceArn` を特定の subscription に限るときの任意の手段として挙げるだけで、送り手の subscription を鍵の側は知らないので置かない
- 暗号化した SNS の Topic へ publish する AWS のサービスには、そのサービス principal に `kms:GenerateDataKey*`・`kms:Decrypt` を許す。サービス principal の許可は `aws:SourceAccount` で限る。EventBridge はこの条件を受けないので、SNS が渡す暗号化コンテキストで Topic を限る
- 暗号化した SQS の queue へ書く AWS のサービスには、そのサービス principal に `kms:GenerateDataKey`・`kms:Decrypt` を許す（Amazon SQS Developer Guide「Amazon SQS Key management」、Amazon EventBridge User Guide「Troubleshooting Amazon EventBridge」の "My events are not delivered to the target Amazon SQS queue"）。サービス principal の許可は `aws:SourceArn` か `aws:SourceAccount` で限れる（Amazon SQS Developer Guide の同じ頁。"you can use the aws:SourceArn or aws:SourceAccount global condition keys to protect against the confused deputy scenario"。"When using SSE enabled Amazon SQS queues, the following services support aws:SourceArn" の一覧に CloudWatch Events が在る）
- queue を読む主体は、その queue の鍵の `kms:Decrypt` を要る（Amazon SQS Developer Guide の同じ頁）

採用しなかった知見と理由:

- EventBridge User Guide の、暗号化した SQS の queue の Key Policy の例（条件を持たない `events.amazonaws.com` の文）: 別のアカウントの EventBridge からの鍵の利用を限らない。条件を持つ2つの文にした。EventBridge が条件のキーを載せるかは確かめていない（「保証しないもの」）
- IAM Identity Center User Guide が KMS の鍵について勧める「IAM で作る backup の role」: 平時の読み手を permission set の role とする入力で、backup の role は module の外の判断である
- User Guide の例の、Principal にアカウントの root を置いて `aws:PrincipalArn` で絞る形: Key Policy では IAM の側にも暗号操作の Allow が要り、[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定12 に反する
- アカウントへの `kms:*` の委任（既定の Key Policy）: 鍵の実効的な境界が IAM へ移る。下の「公式推奨からの逸脱」
- console の key administrators の集合（`kms:Create*` など部分 wildcard）をアカウントへ委任する形: `kms:Create*` は `kms:CreateGrant` を含み、IAM で `kms:CreateGrant` を持つ主体が grant で暗号操作を得られる。部分 wildcard は AWS が API を足すと黙って広がる
- CloudWatch Logs の「Log Group ごとに別の鍵」: 鍵の単位は消費者が決める。この module は単位を決めない
- `aws_iam_policy_document`: mock の下で文書を確かめられない
- `deletion_window_in_days` を短くする: 猶予は保持の要件ではなく誤削除への備えであり、削除の猶予中の鍵は課金されない
- CloudWatch と Budgets の例の `ArnLike aws:SourceArn`（`alarm:*`・`budgets::<account>:*` のワイルドカード）: 下の「公式推奨からの逸脱」
- EventBridge の文を条件なしにする（SNS の文書の手順どおりの形）: 下の「公式推奨からの逸脱」

## 公式推奨からの逸脱（ADR-0207 決定11）

この module を使うすべてのユースケースが、次の逸脱を引き継ぐ。暗号操作を Key Policy に限る判断そのものは [ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定12 が持つ。

| 対象 | 理由 | 由来 | 影響（security / availability / cost） | 代替案 | 見直し条件 |
| --- | --- | --- | --- | --- | --- |
| アカウントへの委任を、既定の Key Policy の `kms:*` ではなく、鍵の管理の21 Action（暗号操作と `kms:CreateGrant` を含まない）にする | 暗号操作を Key Policy に限る理由は ADR-0301 案D。この module の分は、管理の Action を部分 wildcard ではなく列挙すること（ADR-0301 決定8 の Action wildcard の禁止にも当たらない） | ユースケースの制約ではなく、repository-wide/ADR-0301 決定12（記録は同 ADR の案D） | 原則の分は ADR-0301 案D。この module の分: security は、鍵を使う主体はすべて `users` で名指し、委任の文が暗号操作を含まないことは `PLAN-KMS-08` が見る。availability は、AWS が鍵の管理の API を足したとき、列挙を直すまでその操作を使えない | 原則の分は ADR-0301 案D。この module の分: console の key administrators の集合（部分 wildcard）の委任。採らない理由は「採用しなかった知見と理由」 | 原則の分は ADR-0301 の見直し条件。この module の分: AWS が鍵の管理の API を足したとき。AWS Provider の major 更新時（ADR-0206 決定12） |
| CloudWatch・Budgets の文の `aws:SourceArn` のワイルドカード（`ArnLike ...:alarm:*`・`arn:aws:budgets::<account>:*`）を置かず、`aws:SourceAccount` の固定値だけで限る | ワイルドカードの ARN は `aws:SourceAccount` と同じ範囲（アカウントのすべての alarm・budget）しか限らない。Topic Policy の側（`modules/sns`）と条件を揃える | ユースケースの制約ではなく、`modules/sns` の Topic Policy と同じ判断（`modules/sns/README.md`「公式推奨からの逸脱」） | security は、例と同じ範囲で変わらない。availability は、`aws:SourceAccount` を受けない経路があれば送信が拒まれる（未確認。上の「保証しないもの」） | 例のとおり `ArnLike aws:SourceArn` を足す | 送り手の alarm・budget を ARN で名指せる配線ができたとき。AWS が例を改めたとき |
| EventBridge の文に、手順に無い暗号化コンテキスト `kms:EncryptionContext:aws:sns:topicArn` の条件を置き、Topic を名指す | 条件の無い許可は、サービス principal の要求元を限らず、`PLAN-KMS-05` が落とす。EventBridge は `aws:SourceAccount`・`aws:SourceArn` を受けないので、SNS が渡す暗号化コンテキストで限る | ユースケースの制約ではなく、repository-wide/ADR-0301 決定12 と、この module の判断 | security は、名指した Topic の暗号操作だけに限る側へ強まる。availability は、EventBridge の送信にこの暗号化コンテキストが載らないなら拒まれる（未確認。上の「保証しないもの」）。cost は変わらない | 手順のとおり条件なしにする（ADR-0301 の例外を要する） | ops-notification の sandbox で EventBridge の送信が拒まれたとき。AWS が手順を改めたとき。AWS Provider の major 更新時（ADR-0206 決定12） |
| 暗号化した SQS の queue へ書く EventBridge の文に、Key Policy の例に無い条件（`aws:SourceAccount` の文と、`aws:SourceArn` の文）を置く | 条件の無い許可は、サービス principal の要求元を限らず、`PLAN-KMS-05` が落とす。Amazon SQS Developer Guide は、サービス principal の文を `aws:SourceArn` か `aws:SourceAccount` で限れると述べる | ユースケースの制約ではなく、repository-wide/ADR-0301 決定12 と、この module の判断 | security は、鍵のアカウントの EventBridge の要求に限る側へ強まる。availability は、EventBridge が dead-letter queue への書き込みにどちらのキーも載せないなら拒まれ、配送に失敗した event は queue に残らない（未確認。上の「保証しないもの」）。cost は変わらない | EventBridge User Guide の例のとおり条件なしにする（ADR-0301 の例外と、`PLAN-KMS-05` の例外を要する） | EventBridge から dead-letter queue への書き込みが、実環境で拒まれたと分かったとき。AWS が、EventBridge の載せる要求元のキーを文書にしたとき。AWS Provider の major 更新時（ADR-0206 決定12） |
