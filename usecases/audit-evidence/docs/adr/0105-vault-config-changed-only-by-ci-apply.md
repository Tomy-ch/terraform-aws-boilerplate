# ADR-0105: 保管庫の Bucket・鍵・配送・alarm は、log-archive の CI の apply の role の外から変えさせない

- Status: Accepted
- Date: 2026-12-02
- Scope: audit-evidence
- Related: audit-evidence/ADR-0102, audit-evidence/ADR-0201, audit-evidence/ADR-0301, organization-baseline/ADR-0101, account-baseline/ADR-0201, deployment-identity/ADR-0201, audit-evidence/ADR-0106

## Context

保管の Bucket Policy は object の削除・上書き・保持の変更を拒むが、Bucket Policy そのものの書き換えと削除、lifecycle・Object Lock の既定の保持・暗号化の設定の変更、鍵の停止と Key Policy の書き換え、サーバーアクセスログの配送の削除、配信の途絶の alarm の削除は拒まない（audit-evidence/ADR-0102 決定6）。log-archive のアカウントで S3・KMS・CloudWatch Logs・CloudWatch の管理の権限を持つ主体は、これらを変えて、まだ書かれていない証跡を守りの外に出すか、書き手の配信を止められる。既に書かれた版は COMPLIANCE の保持が守る（audit-evidence/ADR-0101）。

SCP の付け先は `organization-baseline` が持ち、何を拒むかは守る設定の持ち主が決める（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定5）。account-baseline/ADR-0201 (baseline-settings-changed-only-by-ci-apply) が同じ分け方で `deny-baseline-stop` の中身を持つ。

SCP は管理アカウントと service-linked role と AWS のサービスの主体に効かない。書き手（組織の trail・Config・CloudWatch Logs の配送）は AWS のサービスの主体として書くので、この SCP の対象にならない。break-glass の role を SCP の例外にするのは `deny-state-write` だけである（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定9）。どの SCP も `sts:AssumeRoot` の root のセッションの回復の Action を拒まない（同 決定8）。

このユースケースの構成物の名前は、すべて `<project>-<env>-audit` で始まる（Bucket・2つの鍵の alias・アクセスログの Log Group・delivery source と delivery destination・alarm）。鍵の ARN は作成まで決まらない。

## Decision

1. このユースケースの構成物を変える Action を、`organization-baseline` の SCP `protect-log-vault` で拒む。拒む Action と Resource は次のとおりとする。Resource の `<p>` は `<project>-log-archive-audit` で、env の token に `log-archive` を固定する。

   | 対象 | Action | Resource |
   | --- | --- | --- |
   | Bucket | `s3:AllowVendedLogDeliveryForResource`・`s3:DeleteBucket`・`s3:DeleteBucketPolicy`・`s3:DeleteBucketWebsite`・`s3:PutAccelerateConfiguration`・`s3:PutAnalyticsConfiguration`・`s3:PutBucketAcl`・`s3:PutBucketCORS`・`s3:PutBucketLogging`・`s3:PutBucketNotification`・`s3:PutBucketObjectLockConfiguration`・`s3:PutBucketOwnershipControls`・`s3:PutBucketPolicy`・`s3:PutBucketPublicAccessBlock`・`s3:PutBucketVersioning`・`s3:PutBucketWebsite`・`s3:PutEncryptionConfiguration`・`s3:PutIntelligentTieringConfiguration`・`s3:PutLifecycleConfiguration`・`s3:PutMetricsConfiguration`・`s3:PutReplicationConfiguration` | `arn:aws:s3:::<p>-*` |
   | 鍵 | `kms:CreateGrant`・`kms:DisableKey`・`kms:DisableKeyRotation`・`kms:PutKeyPolicy`・`kms:ScheduleKeyDeletion` | `arn:aws:kms:*:*:key/*`（条件 `ForAnyValue:StringLike` の `kms:ResourceAliases` を `alias/<p>*`） |
   | alias | `kms:CreateAlias`・`kms:DeleteAlias`・`kms:UpdateAlias` | `arn:aws:kms:*:*:alias/<p>*` |
   | 配送と Log Group | `logs:AssociateKmsKey`・`logs:CreateDelivery`・`logs:DeleteDataProtectionPolicy`・`logs:DeleteDelivery`・`logs:DeleteDeliveryDestination`・`logs:DeleteDeliveryDestinationPolicy`・`logs:DeleteDeliverySource`・`logs:DeleteLogGroup`・`logs:DeleteLogStream`・`logs:DeleteRetentionPolicy`・`logs:DisassociateKmsKey`・`logs:PutDeliveryDestination`・`logs:PutDeliveryDestinationPolicy`・`logs:PutDataProtectionPolicy`・`logs:PutDeliverySource`・`logs:PutLogGroupDeletionProtection`・`logs:PutRetentionPolicy`・`logs:PutSubscriptionFilter`・`logs:PutTransformer`・`logs:UpdateDeliveryConfiguration` | `delivery-destination:<p>*`・`delivery-source:<p>*`・`delivery:*`・`log-group:<p>*`（いずれも `arn:aws:logs:*:*:` の後） |
   | CloudWatch Logs の resource policy | `logs:DeleteResourcePolicy`・`logs:PutResourcePolicy` | `*`（条件 `StringEquals` の `aws:PrincipalAccount` を log-archive のアカウントの ID） |
   | alarm | `cloudwatch:DeleteAlarms`・`cloudwatch:DisableAlarmActions`・`cloudwatch:PutAlarmMuteRule`・`cloudwatch:PutLogAlarm`・`cloudwatch:PutMetricAlarm`・`cloudwatch:SetAlarmState` | `arn:aws:cloudwatch:*:*:alarm:<p>*` |
   | Bucket の inventory | `s3:PutInventoryConfiguration` | `arn:aws:s3:::<p>-*` |
   | 複製の role と Batch Replication の role | `iam:AttachRolePolicy`・`iam:DeleteRole`・`iam:DeleteRolePermissionsBoundary`・`iam:DeleteRolePolicy`・`iam:DetachRolePolicy`・`iam:PutRolePermissionsBoundary`・`iam:PutRolePolicy`・`iam:UpdateAssumeRolePolicy`・`iam:UpdateRole`・`iam:UpdateRoleDescription` | `arn:aws:iam::*:role/<p>-*` |
   | 複製の role の受け渡し | `iam:PassRole` | `arn:aws:iam::*:role/<p>-cfg-replication`・`arn:aws:iam::*:role/<p>-gd-replication` |

   S3 の設定の削除の API は、`DeleteBucketWebsite` のほかは対応する `Put` の Action を要する（Service Authorization Reference の S3 の operation と Action の対応）。tag・ABAC・grant の取り消し（`s3:PutBucketTagging`・`s3:PutBucketAbac`・`kms:TagResource`・`kms:UntagResource`・`kms:RevokeGrant`・`kms:RetireGrant` など）は拒まない。Bucket Policy と Key Policy は tag にも grant にも依らないので、これらで保管庫の守りは変わらない。

   Config の受けの Bucket と、複製の role と Batch Replication の role（audit-evidence/ADR-0106 決定1・4・8）の名前は `<p>-cfg-` で始まり、Bucket の行・inventory の行・role の行の Resource に入る。複製の alarm の名前も `<p>` で始め、alarm の行に入れる。`iam:PassRole` は、複製の role を別の Bucket の複製のルールへ渡して保管庫へ書かせることを拒むために入れる。Batch Replication の role の受け渡しは拒まない。人が job を作るときに渡し、その role は受けの Bucket の複製を始めることしかできない。
2. 例外は log-archive の CI の apply の role（`<project>-log-archive-ci-apply`）だけとし、`ArnNotLike` の `aws:PrincipalArn` で env を固定して名指す。このユースケースを apply するのはその role である。inventory の文だけは、Batch Replication の role（`<p>-cfg-batch-replication`・`<p>-gd-batch-replication`）も例外にする。S3 が生成する manifest の job は、その role に複製元の Bucket の `s3:PutInventoryConfiguration` を求める（Amazon S3 User Guide「Configuring an IAM role for S3 Batch Replication」）。その role の IAM の権限と boundary は受けの Bucket に限られ（audit-evidence/ADR-0106 決定8）、保管庫の inventory を書けない。
3. break-glass の role を例外にしない（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定9、`PLAN-ORG-05`）。保管庫の設定が壊れたときの回復は CI の apply の経路で行い、CI の経路が使えないときは break-glass で state と CI の経路を直してから CI の apply で戻す（account-baseline/ADR-0201 (baseline-settings-changed-only-by-ci-apply) 決定3 と同じ）。
4. 鍵は ARN を名前から組めないので、`kms:ResourceAliases` で保管庫の2つの鍵に限る。alias の作成・付け替え・削除を同じ SCP で拒むので、例外の外の主体は鍵から alias を外して条件を外せない。
5. CloudWatch Logs の resource policy の Action は resource-level 権限を持たない（Service Authorization Reference）。Resource を `*` にし、`aws:PrincipalAccount` で log-archive のアカウントの主体に限る。付け先の Security の OU の、security のアカウントの resource policy に当てないためである。
6. Bucket の文は、`Null` の `aws:AssumedRoot` を `true` に限る。`sts:AssumeRoot` の root のセッションによる Bucket Policy の解除（S3UnlockBucketPolicy）を拒まない（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定8、`PLAN-ORG-04`）。
7. organization-baseline/ADR-0101 (organizational-units-and-policies) 決定4 に従い、PolicyStaging に付けて始め、確かめた後で Security へ広げる。

## 検討した代替案

### 案A: break-glass の role も例外にする

CI の経路が使えないときにも break-glass で直せる。しかし break-glass は `AdministratorAccess` を持ち、保管庫を変えられる主体が1つ増える。break-glass を例外にする SCP を `deny-state-write` に限る決定と `PLAN-ORG-05` を変えることになる。

### 案B: 鍵を log-archive のすべての鍵（`key/*`）に拒む

alias の条件の伝わりの遅れ（下の保証しないこと）を持たない。しかし Security の OU に付けると security のアカウントの鍵にも当たる。避けるには付け先を log-archive のアカウントにする必要があり、organization-baseline/ADR-0101 (organizational-units-and-policies) 決定5 の付け先と違う。

### 案C: 鍵を `aws:ResourceTag` で限る

鍵に tag を付けない（deployment-identity/ADR-0201 (enumerated-permissions) の与えないもの）ので使えない。

### 案D: CloudWatch Logs の resource policy の Action を拒まない

security のアカウントに当てない。しかし log-archive で resource policy を書き換えれば、アクセスログの Log Group に別の主体が書けるか、配送が止まる。

### 評価

| 評価軸 | 案A | 案B | 案C | 案D | 採用案 |
| --- | --- | --- | --- | --- | --- |
| Security | 中（変えられる主体が増える） | 高 | — | 中 | 高 |
| Testability | 中 | 高 | — | 高 | 高（`PLAN-ORG-11`） |
| Contract Clarity | 低（例外の規則が2つになる） | 中 | — | 中 | 高 |
| Maintainability | 中 | 低（付け先が表と違う） | — | 高 | 中（構成物を足すと SCP も変える） |
| Scope Control | 中 | 低（security の鍵に当たる） | — | 高 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

- break-glass で、CI の経路を通さずに保管庫の設定を直すこと
- log-archive で、CI の apply の role の外から CloudWatch Logs の resource policy を書くこと

## 保証範囲

- 保証すること: `protect-log-vault` が決定1 の Action を決定1 の Resource について拒み、例外が log-archive の CI の apply の role だけで、inventory の文だけは Batch Replication の role も外すこと（`PLAN-ORG-11`）
- 保証しないこと: 管理アカウントの主体の操作。SCP は管理アカウントに効かない
- 保証しないこと: `sts:AssumeRoot` の root のセッションによる Bucket Policy の解除（決定6）
- 保証しないこと: 鍵に保管庫の alias が付いていない間と、alias の変更が鍵の認可に届くまでの最大5分（KMS Developer Guide「ABAC for AWS KMS」）の間の、例外の外の主体の鍵の操作。鍵の作成から alias が付くまで（module は鍵と Key Policy の後に alias を作る）と、鍵の置換（`PLAN-STATE-*` が CI の plan で止める）の途中が当たる。deployment-identity/ADR-0201 (enumerated-permissions) 決定13 が apply の role の Allow で `kms:ResourceAliases` を退けた理由と同じ性質である
- 保証しないこと: log-archive の CI の apply の role を書き換えられる主体（log-archive の apply-identity の role、break-glass の role）が、その role を経て保管庫を変えること
- 保証しないこと: log-archive で role を作れるか信頼を書き換えられる主体が、`<project>-log-archive-ci-apply` の名前の role を作って例外に入ること。例外は名前で当て、アカウントを問わない
- 保証しないこと: 配送の途絶の通知の Topic（`ops-notification`）を変えること。この SCP の対象にしない
- 保証しないこと: 保管庫の alarm を `ActionsSuppressor` に指す composite alarm を別の名前で作り、通知を抑えること。`cloudwatch:PutCompositeAlarm` の Resource は作る composite alarm 自身で、名前で限れない
- 保証しないこと: tag と ABAC と grant の取り消しを拒むこと（決定1）。Bucket Policy か Key Policy が tag か grant に依るようになったら、決定1 に足す
- 保証しないこと: SCP が実際に要求を拒むこと。実環境では、広げる前に PolicyStaging で試す3つの文（配送と Log Group・alarm・複製の role の変更）のほかは確かめない（検証方法）
- 保証しないこと: Config の受けの Bucket の版が、複製の前に消されないこと（audit-evidence/ADR-0106 の保証しないこと）
- 保証しないこと: 複製の role の受け渡しの拒否と、inventory の文の Batch Replication の role の例外が、実環境で効くこと。`PLAN-ORG-11` と Unit Test が文書を見るだけである（検証方法）
- 保証しないこと: Batch Replication の role が保管庫の inventory の設定を書けないこと。SCP はそれを拒まず、その role の IAM の権限と boundary が拒む

## 検証方法

- Unit Test: `usecases/organization-baseline/internal/organization/tests/organization.tftest.hcl` の `vault_scp` が、`protect-log-vault` の9つの文の Action・Resource・条件を、`vault_scp_project` が Resource と例外を project から組むことを固定する
- Policy Test（`make tf-policy`）: `PLAN-ORG-11` が、決定1 の Action と Resource の組のすべてを Deny の文が拒み、例外が inventory の文では log-archive の CI の apply の role と Batch Replication の role、ほかの文では CI の apply の role だけで、Resource と alias の project がその role の project と同じで、鍵の文が保管庫の alias に、resource policy の文が plan の log-archive のアカウントに、Bucket の文が `aws:AssumedRoot` の無い要求に限ることを見る。`PLAN-ORG-04`・`PLAN-ORG-05`・`PLAN-ORG-01` が、回復の Action・break-glass の例外・付け先を見る
- 実環境: Security へ広げる前に、PolicyStaging に sandbox を移して、`make setup-organization-baseline-staging-probe` で、CloudWatch Logs の配送と Log Group・alarm・複製の role の変更の文の拒否を、存在しない名前への要求で確かめる。ほかの6つの文は PolicyStaging では試さない。Bucket・inventory・鍵・alias の文は、保管庫の名前の仮の resource が在って初めて当たり、鍵の alias は PolicyStaging の中では付けられない（organization-baseline/ADR-0101 決定11）。resource policy の文（決定5）は log-archive のアカウントの主体にだけ当たる。複製の role の PassRole の文は、それだけに当たる要求が無い。`protect-log-vault` を Security へ広げた後、配信の途絶の alarm の評価（1時間）を経てから、log-archive の read-only の profile で `make setup-audit-evidence-writer-check` を実行し、その alarm が OK であることで、広げた後も書き手の配信が保管庫へ届いていることを確かめる。入口が読む組織の trail の object は key の辞書順で最初のもので、広げる前から在るので、広げた後の trail の配信はその alarm の行で見る。Config の配信と複製は、広げた時刻を `SINCE` に渡し、配信元ごとにその時刻以後の object と replica が在る行と、複製の失敗と滞りの alarm が ALARM でない行（Config の配信元が在るとき）で見る。試さない文の拒否そのものは実環境で確かめず、`PLAN-ORG-11` が文書を見る。複製の role の PassRole の文の Resource（`<p>-cfg-replication`・`<p>-gd-replication`）と、inventory の文の例外の Batch Replication の role（`<p>-cfg-batch-replication`・`<p>-gd-batch-replication`）は、Security へ広げた後も実環境では確かめず、`PLAN-ORG-11` と Unit Test が文書を見る。仮の resource を作っても、PassRole の拒否がどの文から出たかを分けられず、例外の role の許可は break-glass の要求では確かめられない。`make setup-audit-evidence-writer-check` は Config の受けの Bucket だけを読み、GuardDuty の受けの Bucket の配信と複製を見ないので、`gd` の2つの確かめにならない

## 影響

- このユースケースに構成物を足す変更は、それを変える Action を `protect-log-vault` に足し、`PLAN-ORG-11` と `vault_scp` を同じ変更で改める
- 構成物の名前の先頭（`<project>-<env>-audit`）か log-archive の CI の apply の role の名前を変える変更は、`protect-log-vault` の Resource と例外も改める
- Security の OU のアカウント（security を含む）で、CI の apply の role の外の主体は、`delivery:*` の削除と変更を拒まれる。delivery の ARN は名前を持たないからである

## 見直し条件

- break-glass を例外にする SCP の決定（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定9）が変わったとき
- AWS が CloudWatch Logs の resource policy の Action に resource-level 権限を足したとき
- delivery の ARN が名前を持つようになったとき
- `sts:AssumeRoot` の task policy が変わったとき
