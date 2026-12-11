# ADR-0201: 組織の検知を止める操作と隠す操作を、security の CI の apply の role の外に SCP で拒む

- Status: Accepted
- Date: 2026-12-06
- Scope: security-tooling
- Related: repository-wide/ADR-0301, repository-wide/ADR-0702, organization-baseline/ADR-0101, organization-baseline/ADR-0202, account-baseline/ADR-0201, audit-evidence/ADR-0105, deployment-identity/ADR-0201, security-tooling/ADR-0001, security-tooling/ADR-0101, security-tooling/ADR-0102

## Context

このユースケースは、組織の trail とその CloudWatch Logs への配送、break-glass と root の使用の通知を持ち（security-tooling/ADR-0101 (organization-trail)、security-tooling/ADR-0102 (break-glass-and-root-usage-alarms)）、GuardDuty・Inspector・Security Hub・Config の集約を security のアカウントの委任管理者で持つ予定である（security-tooling/ADR-0001 (security-account-delegated-admin)）。メンバーの中で権限を持つ主体は、これらを止めるか、filter・抑止の規則・transformer などの設定で検知を黙らせられる。Well-Architected の FND01-BP01・FND02-BP01 は、検知と統制の停止を SCP で拒むことを勧める。

SCP の付け先は `organization-baseline` が持ち、何を拒むかは守る設定の持ち主が決める（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定5）。account-baseline/ADR-0201 (baseline-settings-changed-only-by-ci-apply) と audit-evidence/ADR-0105 (vault-config-changed-only-by-ci-apply) が同じ分け方で中身を持つ。

AWS の仕様のうち、この決定が依る事実は次である。

- SCP は委任管理者のメンバーにも効き、管理アカウントと service-linked role には効かない（AWS Organizations User Guide）。
- 組織の trail は管理アカウントが所有し、委任管理者は作成・更新・削除ができ、ほかのメンバーは更新も削除もできない（CloudTrail User Guide「Organization delegated administrator」）。
- GuardDuty で停止・関連付けの解除・抑止の規則・trusted IP list の作成と変更ができないのは、委任管理者に関連付いたメンバーだけである。関連付けを外した後は、メンバーは自分で GuardDuty を無効にできる（GuardDuty User Guide「administrator_member_relationships」の表と脚注）。よって GuardDuty の拒否は、組織の設定で関連付いたメンバーについてはサービスの制限と重なる深い防御であり、関連付く前と関連付けを外したメンバーについては、この SCP だけが拒む。
- Security Hub は、どの設定の方式でも、メンバーが integration を無効にできる（Security Hub User Guide「Allowed actions by administrator and member accounts」）。
- security の CI の apply の role（`<project>-security-ci-apply`）は、trail の削除・logging の停止と鍵の予定削除を持たない（deployment-identity/ADR-0201 決定18）。

## Decision

1. 次の Action を、`organization-baseline` の SCP `deny-detection-stop` で拒む。文と、それが守る構成物は次のとおりとする。

   | 文（Sid） | Action | Resource | 守る構成物 | 構成物の実装 |
   | --- | --- | --- | --- | --- |
   | `DenyGuardDutyChange` | `guardduty:` `CreateDetector`・`CreateFilter`・`CreateIPSet`・`CreateTrustedEntitySet`・`DeleteDetector`・`DeleteMembers`・`DisassociateFromAdministratorAccount`・`DisassociateFromMasterAccount`・`DisassociateMembers`・`StopMonitoringMembers`・`UpdateDetector`・`UpdateFilter`・`UpdateIPSet`・`UpdateMalwareScanSettings`・`UpdateMemberDetectors`・`UpdateOrganizationConfiguration`・`UpdateTrustedEntitySet` | `*` | GuardDuty の detector・メンバー・組織の設定・抑止の規則・trusted IP と entity の list | 委任管理者の指定だけが在る。detector と組織の設定は GuardDuty を置く変更が置く |
   | `DenyInspectorChange` | `inspector2:` `CreateFilter`・`Disable`・`DisassociateMember`・`Enable`・`UpdateConfiguration`・`UpdateEc2DeepInspectionConfiguration`・`UpdateFilter`・`UpdateOrgEc2DeepInspectionConfiguration`・`UpdateOrganizationConfiguration` | `*` | Inspector の有効化・メンバー・組織の設定・抑止の filter | 委任管理者の指定と、scan type を配る有効化の policy（`organization-baseline`。security-tooling/ADR-0401）が在る。scan の設定と抑止の filter は置いていない |
   | `DenyMacieChange` | `macie2:` `BatchUpdateAutomatedDiscoveryAccounts`・`CreateAllowList`・`CreateFindingsFilter`・`DeleteMember`・`DisableMacie`・`DisassociateFromAdministratorAccount`・`DisassociateFromMasterAccount`・`DisassociateMember`・`EnableMacie`・`PutClassificationExportConfiguration`・`PutFindingsPublicationConfiguration`・`UpdateAllowList`・`UpdateAutomatedDiscoveryConfiguration`・`UpdateClassificationScope`・`UpdateFindingsFilter`・`UpdateMacieSession`・`UpdateMemberSession`・`UpdateOrganizationConfiguration`・`UpdateResourceProfile`・`UpdateResourceProfileDetections`・`UpdateSensitivityInspectionTemplate` | `*` | Macie の有効化と停止・メンバー・組織の設定・自動の機微データ検出・検出の範囲と抑止（findings filter・allow list・分類の範囲・感度の検査の template・Bucket の score と検出の種類）・finding の発行と結果の保存先の設定 | 置いていない（委任管理者の指定も無い） |
   | `DenySecurityHubChange` | `securityhub:` `BatchDisableStandards`・`BatchUpdateAutomationRules`・`BatchUpdateStandardsControlAssociations`・`CreateAutomationRule`・`CreateFindingAggregator`・`DeleteConfigurationPolicy`・`DeleteFindingAggregator`・`DeleteMembers`・`DisableImportFindingsForProduct`・`DisableSecurityHub`・`DisassociateFromAdministratorAccount`・`DisassociateFromMasterAccount`・`DisassociateMembers`・`EnableSecurityHub`・`StartConfigurationPolicyDisassociation`・`UpdateConfigurationPolicy`・`UpdateFindingAggregator`・`UpdateOrganizationConfiguration`・`UpdateSecurityControl`・`UpdateSecurityHubConfiguration`・`UpdateStandardsControl` | `*` | Security Hub の有効化・メンバー・組織の設定・集約・標準とコントロール・integration・automation rule | 委任管理者の指定だけが在る |
   | `DenyConfigAggregatorChange` | `config:DeleteConfigurationAggregator`・`config:PutConfigurationAggregator` | `*` | Config の集約（resource 型の ARN は ID を持ち、名前で限れない） | provider の region に在る（security-tooling/ADR-0302 (organization-config-aggregator)） |
   | `DenyOrganizationTrailStop` | `cloudtrail:DeleteTrail`・`cloudtrail:StopLogging` | `arn:aws:cloudtrail:*:*:trail/<project>-organization` | 組織の trail の停止と削除 | 在る |
   | `DenyOrganizationTrailChange` | `cloudtrail:PutEventSelectors`・`cloudtrail:PutInsightSelectors`・`cloudtrail:UpdateTrail` | 同上 | 組織の trail の記録の範囲と配信先 | 在る |
   | `DenyTrailLogChange` | `logs:` `AssociateKmsKey`・`DeleteDataProtectionPolicy`・`DeleteLogGroup`・`DeleteLogStream`・`DeleteMetricFilter`・`DeleteRetentionPolicy`・`DisassociateKmsKey`・`PutDataProtectionPolicy`・`PutLogGroupDeletionProtection`・`PutMetricFilter`・`PutRetentionPolicy`・`PutTransformer` | `arn:aws:logs:*:*:log-group:<p>*` | trail を受ける Log Group・その鍵・保持・metric filter・取り込んだ事象を書き換える transformer と data protection | 在る |
   | `DenyTrailAlarmChange` | `cloudwatch:DeleteAlarms`・`cloudwatch:DisableAlarmActions`・`cloudwatch:PutAlarmMuteRule`・`cloudwatch:PutMetricAlarm` | `arn:aws:cloudwatch:*:*:alarm:<p>*` | break-glass と root の使用の alarm | 在る |
   | `DenyTrailKeyChange` | `kms:DisableKey`・`kms:PutKeyPolicy`・`kms:ScheduleKeyDeletion` | `arn:aws:kms:*:*:key/*`。`kms:ResourceAliases` を `alias/<p>*` に限る | Log Group の鍵 | 在る |
   | `DenyTrailAliasChange` | `kms:DeleteAlias`・`kms:UpdateAlias` | `arn:aws:kms:*:*:alias/<p>*` | 鍵の alias（文 `DenyTrailKeyChange` の条件が依る） | 在る |
   | `DenyTrailRoleChange` | `iam:` `AttachRolePolicy`・`DeleteRole`・`DeleteRolePermissionsBoundary`・`DeleteRolePolicy`・`DetachRolePolicy`・`PutRolePermissionsBoundary`・`PutRolePolicy`・`UpdateAssumeRolePolicy` | `arn:aws:iam::*:role/<p>*`、`arn:aws:iam::*:role/<project>-security-sec-config-org` | CloudTrail が Log Group へ書くために引き受ける role と、Config が組織の aggregator のために引き受ける role | 在る |
   | `DenyGuardDutyNotificationChange` | `cloudwatch:DeleteAlarms`・`cloudwatch:DisableAlarmActions`・`cloudwatch:PutAlarmMuteRule`・`cloudwatch:PutMetricAlarm`、`events:DeleteRule`・`events:DisableRule`・`events:PutRule`・`events:PutTargets`・`events:RemoveTargets` | `arn:aws:cloudwatch:*:*:alarm:<project>-security-sec-guardduty-*`、`arn:aws:events:*:*:rule/<project>-security-sec-guardduty`・`arn:aws:events:*:*:rule/<project>-security-sec-guardduty-*` | GuardDuty の finding の通知の rule・target と、通知の経路を見る alarm | rule・target・alarm は、provider の region に在る（security-tooling/ADR-0103 (guardduty-finding-notification)） |
   | `DenyGuardDutyNotificationQueueChange` | `sqs:AddPermission`・`sqs:DeleteMessage`・`sqs:DeleteQueue`・`sqs:PurgeQueue`・`sqs:RemovePermission`・`sqs:SetQueueAttributes`・`sqs:StartMessageMoveTask` | `arn:aws:sqs:*:*:<project>-security-sec-guardduty-*` | 通知の rule の target の dead-letter queue（削除、属性と queue policy の変更、溜まった event の消去と、別の queue への移動） | provider の region に在る（同上） |
   | `DenyGuardDutyNotificationKeyChange` | `kms:DisableKey`・`kms:PutKeyPolicy`・`kms:ScheduleKeyDeletion` | `arn:aws:kms:*:*:key/*`。`kms:ResourceAliases` を `alias/<project>-security-sec-guardduty-*` に限る | 通知の dead-letter queue の鍵 | provider の region に在る（同上） |
   | `DenyGuardDutyNotificationAliasChange` | `kms:DeleteAlias`・`kms:UpdateAlias` | `arn:aws:kms:*:*:alias/<project>-security-sec-guardduty-*` | 鍵の alias（文 `DenyGuardDutyNotificationKeyChange` の条件が依る） | provider の region に在る（同上） |

   `<p>` は `<project>-security-sec-cloudtrail-logs` である。名前はこのユースケースの README の固定の名前に揃える。Config が引き受ける role の名前（`<project>-security-sec-config-org`）は、この表が決め、wildcard を付けずに名指す。role は security-tooling/ADR-0302 (organization-config-aggregator) がこの名前で置く。GuardDuty の通知の構成物の名前は、この表が決める。rule は `<project>-security-sec-guardduty` と、接頭辞 `<project>-security-sec-guardduty-` の名前、alarm は同じ接頭辞の名前である。dead-letter queue は同じ接頭辞の名前（`<project>-security-sec-guardduty-dlq`）で、その鍵の alias は `alias/<project>-security-sec-guardduty-dlq` である。構成物は security-tooling/ADR-0103 (guardduty-finding-notification) がこの名前で置き、rule は default の event bus に置く。この接頭辞は、このユースケースが通知の経路の rule・alarm・queue と、queue の鍵の alias に使う名前として決める。ほかの rule・alarm・queue・alias と、custom の event bus の名前には使わない（名前の約束で、検査は持たない）。文は、Resource に当たる ARN について、表の Action を security の CI の apply のほか（`DenyGuardDutyNotificationQueueChange` は、決定2 の root のセッションも除く）に拒む。rule の接頭辞は、名前がこの接頭辞で始まる custom の event bus の下の rule にも当たる。通知の経路でない資源も、ARN が当たれば対象に入る。要求が評価に載せる ARN が文の Resource に当たる限り、文が付く OU のどのアカウントでも、決定2 の例外のほかの主体は、その資源に表の Action を呼べない。決定2 の例外は、この SCP が拒まないというだけで、その主体に権限を与えるものではない。

2. 例外は、security のアカウントの CI の apply の role の ARN（`arn:aws:iam::<security のアカウントの ID>:role/<project>-security-ci-apply`）1つとし、`ArnNotLike` の `aws:PrincipalArn` で外す。アカウントの ID を ARN に入れ、名前だけでは当てない。Workloads・Sandbox の主体は同じ名前の role を作っても例外に入らず、そこではこの SCP が例外なしに効く。 `DenyGuardDutyNotificationQueueChange` だけは、これに加えて、`sts:AssumeRoot` の root のセッションを `Null` の `aws:AssumedRoot` で外す。`sqs:SetQueueAttributes` は、管理アカウントの主体が、閉め出された queue policy を解く回復の Action だからである（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定8、`PLAN-ORG-04`）。
3. `DenyOrganizationTrailStop` は例外を置かない。security の CI の apply の role はこの2つの Action を持たない。組織の trail を消すときは、管理アカウントの主体が消す。
4. 管理アカウントでだけ呼ぶ Action（委任管理者の指定と解除。`guardduty:DisableOrganizationAdminAccount`・`inspector2:DisableDelegatedAdminAccount`・`securityhub:DisableOrganizationAdminAccount`・`macie2:DisableOrganizationAdminAccount`・`cloudtrail:DeregisterOrganizationDelegatedAdmin`・`organizations:DeregisterDelegatedAdministrator`）は入れない。SCP は管理アカウントに効かず、入れると拒んでいると読める文が残る。
5. break-glass の role を例外にしない（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定9、`PLAN-ORG-05`）。Log Group の鍵を予定削除するときは、先に `DenyTrailKeyChange` を外す変更を昇格してから、人が予定削除する。
6. 検知の有効化（`guardduty:CreateDetector`・`inspector2:Enable`・`macie2:EnableMacie`・`securityhub:EnableSecurityHub`・`securityhub:CreateFindingAggregator`）も拒む。検知の有効化は、委任管理者の組織の設定、security の CI の apply、Organizations の有効化の policy（Inspector。security-tooling/ADR-0401）が行い、メンバーが自分で有効にする経路を置かない。メンバーの主体が有効にした設定は、`deny-detection-stop` の下では掃除の CI も break-glass も消せず、課金が残る。
7. `deny-detection-stop` は、organization-baseline/ADR-0101 (organizational-units-and-policies) 決定4 に従い PolicyStaging で試してから、Security・Workloads・Sandbox へ広げる。広げた後、Sandbox の GuardDuty の拒否（`deny-guardduty-stop`）を置き換える。付け替えは、付けてから外す順に、別の昇格で行う。
8. 守る構成物を足す変更（GuardDuty の publishing destination・threat list、Security Hub の新しい形など）は、その構成物を変える Action を同じ変更でこの SCP の文と `PLAN-ORG-12` に足し、確かめの入口（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定11）の一覧に、その Action の要求か打たない理由を足す。Macie の文は、Macie の構成物を置く変更より先に置く（PolicyStaging の試しを、ほかの文と同じ回にするため）。

## 検討した代替案

### 案A: 例外を名前だけで当てる（`arn:aws:iam::*:role/<project>-security-ci-apply`）

account-baseline/ADR-0201 と audit-evidence/ADR-0105 の形に揃う。しかし Workloads・Sandbox の主体が同じ名前の role を作れば、例外に入って GuardDuty と Security Hub を止められる。例外を持たない文を別に置くと、Security で security の CI の apply の要求も拒む。

### 案B: trail の5つの Action をすべて例外つきにする

security の CI の apply の role を誤って使うか書き換えれば、logging を止められる。その role はこの2つの Action を持たないので、例外にしても得るものが無い。

### 案C: 止める操作だけを拒み、隠す設定（filter・抑止の規則・transformer・mute rule など）を拒まない

Action は約30に減る。しかし抑止の規則や transformer で finding と metric filter を黙らせれば、止めたのと同じことが起き、検知が働いているように見える分だけ気づくのが遅れる。

### 案D: 有効化を拒まず、メンバーが有効にした設定は SCP を外す変更を昇格してから消す

有効化の Action を入れずに済む。しかし消すたびに外す昇格と戻す昇格が要り、その間 Sandbox に検知の拒否が無い。

### 評価

| 評価軸 | 案A | 案B | 案C | 案D | 採用案 |
| --- | --- | --- | --- | --- | --- |
| Security | 低（同じ名前の role で越えられる） | 中（role の誤用で logging を止められる） | 低（黙らせられる） | 中 | 高 |
| Testability | 高 | 高 | 高 | 中 | 高（`PLAN-ORG-12`、Unit Test） |
| Contract Clarity | 中 | 中 | 中 | 低（消す経路が昇格に依る） | 高 |
| Maintainability | 高 | 高 | 高（文が短い） | 低 | 中（守る構成物を足すたびに文を足す） |
| Scope Control | 中 | 中 | 中 | 中 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

- break-glass の role で、CI の経路を通さずに検知の設定を直すこと
- メンバーの主体が自分のアカウントで検知を有効にすること
- security の CI の apply の role で、組織の trail の logging を止めること

## 保証範囲

- 保証すること: `deny-detection-stop` が決定1 の Action と Resource の組をすべて拒み、例外が security のアカウントの CI の apply の role の ARN と、`DenyGuardDutyNotificationQueueChange` の root のセッションだけで、`DenyOrganizationTrailStop` が条件を持たないこと
- 保証しないこと: 管理アカウントの主体の操作。SCP は管理アカウントに効かない
- 保証しないこと: service-linked role と AWS のサービスの主体の操作。SCP はそれらに効かない
- 保証しないこと: security の CI の apply の role を誤って使うか、その role を書き換えられる主体（security の apply-identity の role、break-glass の role）が、その role を経て検知を止めること
- 保証しないこと: アカウント単位の CloudWatch Logs の policy（`logs:PutAccountPolicy`。transformer・data protection・subscription filter）。Resource で trail の Log Group に限れず、拒むと Workloads・Sandbox のアカウント単位の設定をすべて止める。Log Group 単位の transformer は、アカウント単位のものに優先する（CloudWatch Logs User Guide）
- 保証しないこと: subscription filter（`logs:PutSubscriptionFilter`）。事象の写しを別の宛先へ送るだけで、Log Group の事象と metric filter を変えない
- 保証しないこと: `DenyTrailKeyChange` が実環境で鍵の要求を拒むこと。鍵の ARN は作成まで決まらず、alias の付いた仮の鍵を作る要求は何かを変える（repository-wide/ADR-0702 決定27）ので、PolicyStaging でも広げた後も実環境では試さず、Policy Test と Unit Test の文の一致だけが見る。`DenyTrailAliasChange` が実環境で alias の要求を拒むことも同じである。その要求は alias と鍵の両方の resource を要し、存在しない alias への要求は鍵の ARN を持たない
- 保証しないこと: 組織の trail の Log Group の鍵の、rotation の無効化（`kms:DisableKeyRotation`）と grant の作成（`kms:CreateGrant`）。どちらも、trail の配送と Log Group の事象と alarm を止めず、隠さない。`DenyTrailKeyChange` が拒むのは、鍵を使えなくする操作（`kms:DisableKey`・`kms:PutKeyPolicy`・`kms:ScheduleKeyDeletion`）だけである
- 保証しないこと: GuardDuty の finding の書き出し先の作成・変更・削除（`guardduty:CreatePublishingDestination`・`UpdatePublishingDestination`・`DeletePublishingDestination`）。書き出し先は security-tooling/ADR-0104 (guardduty-finding-export) が持つが、この SCP は書き出し先の Action を拒む文を持たない
- 保証しないこと: 接頭辞 `<project>-security-sec-guardduty-` の rule・alarm・queue と、鍵の alias が、通知の経路の構成物だけであること。文は名前で拒むだけで、その名前の資源が何であるかを見ない
- 保証しないこと: mute rule（`cloudwatch:PutAlarmMuteRule`）による alarm の通知の抑止が、実環境で拒まれること。文は Action を含むが、要求が alarm の ARN を評価に載せるかは確かめていない（未確認）
- 保証しないこと: GuardDuty の finding の個別の archive と更新、Security Hub の finding の更新、alarm の状態の変更（`cloudwatch:SetAlarmState`）。人の triage と通知の経路の確認の操作である
- 保証しないこと: `ops-notification` の Topic の変更。Topic は `ops-notification` の持ち物である
- 保証しないこと: dead-letter queue の message を、ほかの受け取りから一時的に隠す操作（`sqs:ChangeMessageVisibility`。受け取り `sqs:ReceiveMessage` そのものも、queue の visibility timeout の間、受け取った message を隠す）。隠せるのは1回の受け取りにつき最長 12 時間で（Amazon SQS Developer Guide）、受け取りを繰り返せば隠し続けられる。message は消えず、queue の保持期間まで残る。溜まったことの知らせは、queue へ送られたことで出すので、隠しても止まらない
- 保証しないこと: `DenyGuardDutyNotificationQueueChange` が、実環境で要求を拒むこと。PolicyStaging の試しは `DenyGuardDutyNotificationQueueChange` を試さない（PolicyStaging に居るアカウントには queue が無く、存在しない queue への要求が SCP の評価まで届くことを確かめていない）。Policy Test と Unit Test の文の一致だけが見る
- 保証しないこと: `DenyGuardDutyNotificationKeyChange` が実環境で鍵の要求を拒むこと。`DenyTrailKeyChange` と同じ理由で、PolicyStaging でも広げた後も実環境では試さず、Policy Test と Unit Test の文の一致だけが見る。`DenyGuardDutyNotificationAliasChange` も同じである
- 保証しないこと: 通知の dead-letter queue の鍵の、rotation の無効化（`kms:DisableKeyRotation`）と grant の作成（`kms:CreateGrant`）。どちらも、queue への書き込みを止めず、隠さない
- 保証しないこと: 例外の経路（security の CI の apply が決定1 の Action を呼んで通ること）。確かめる検査は無く、広げた後の security の CI の apply の結果で分かる。決定1 の「構成物の実装」が「まだ無い」の行は、その構成物を置く変更の apply まで分からない

## 検証方法

- Unit Test: `usecases/organization-baseline/internal/organization/tests/organization.tftest.hcl` の `detection_scp` が、`deny-detection-stop` の文の Action・Resource・条件の完全一致と、例外の ARN が security のアカウントの ID を持つことを固定する。`detection_scp_project` が、Resource と例外が `project` から組まれることを見る。同じファイルの `policies` が、文書の大きさが上限の内であることを見る
- Policy Test（`make tf-policy`）: `PLAN-ORG-12` が、決定1 の Action と Resource の組のすべてを Deny の文が拒み、例外が plan の security のアカウントの ID を持つ CI の apply の role だけで（queue の文は、それに `Null` の `aws:AssumedRoot` を足した形だけで、ほかの文はこの条件を持たず）、`DenyOrganizationTrailStop` が条件を持たず、2つの鍵の文が `kms:ResourceAliases` で、それぞれ trail の鍵の alias と通知の dead-letter queue の鍵の alias のどちらか1つに限り、Resource `*` の文が GuardDuty・Inspector・Macie・Security Hub・Config の外の Action を拒まないことを見る。`PLAN-ORG-05` が break-glass を例外にしないことを、`PLAN-ORG-04` が `sts:AssumeRoot` の回復の Action を root のセッションに拒まないことを見る
- 実環境: PolicyStaging に sandbox を移した間に、`make setup-organization-baseline-staging-probe` が、拒まれなければ何も変えない要求で文ごとの拒否を確かめる。試さない文とその理由は、付け先を広げる Pull Request に書く（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定11）。例外の経路は、広げた後に security の CI の apply が決定1 の Action を呼んで通ることで分かる。拒まれたら CloudTrail で拒否の Action と主体を確かめ、例外を直す変更を先に通す。最終の付け先へ広げた後に文を足す・変える変更は、昇格の後に人が `make setup-organization-baseline-deny-probe` を sandbox の break-glass の role で打って確かめる。1つの Action の拒否を、同じ文の別の Action の拒否として扱わない。打たない Action は、理由とともに入口の出力に出る。鍵・alias・dead-letter queue の5つの文は、広げた後も打たない（保証しないこと）

## 未確認

Service Authorization Reference（2026-12-06 に取得。`sqs:` は 2026-12-08、`macie2:` は 2026-12-11）で、決定1 の Action がすべて在ることと resource 型を確かめた。次は確かめきれていない。PolicyStaging の試しでは、`DenyTrailAlarmChange` には `cloudwatch:DeleteAlarms` だけを、`DenyGuardDutyNotificationChange` には `cloudwatch:DeleteAlarms` と `events:DeleteRule` だけを打つ。`events:DeleteRule` は default bus の固定名の rule と接頭辞に一致する試行専用名の rule に各1件を打つ。それぞれの rule の ARN が評価に載ってこの SCP が要求を拒むかは、実環境で確かめる。下の mute rule、残る4つの `events:` の Action、`sqs:` の7つの Action は試しでは打たず、Policy Test が文書の形だけを見る。

- `cloudwatch:PutAlarmMuteRule` の必須の resource 型は `alarm-mute-rule` で、`alarm` は必須でない。mute rule の要求が alarm の ARN を評価に載せないなら、`DenyTrailAlarmChange` と `DenyGuardDutyNotificationChange` は mute rule による通知の抑止を拒まない
- `kms:DeleteAlias`・`kms:UpdateAlias` は alias と key の両方を必須の resource 型に持つ。存在しない alias への要求は鍵の ARN を持たないので、`DenyTrailAliasChange` は PolicyStaging では試さない
- `events:*` の5つの Action は、`rule-on-default-event-bus` と `rule-on-custom-event-bus` のどちらも必須の印を持たない。default bus の rule の ARN（`rule/<名前>`）が評価に載ることは、GuardDuty の通知を置く変更の apply までに確かめる
- `sqs:` の7つの Action は `queue` を必須の resource 型に持つ。存在しない queue への要求が、SCP の評価より先に「queue が無い」で返るかは確かめていない。`sqs:StartMessageMoveTask` の要求が評価に載せる queue の ARN が、移す元の queue であることも確かめていない
- alias の変更が鍵の認可に効くまで、最長5分掛かりうる（AWS KMS Developer Guide）。alias が付く前の鍵は、`DenyGuardDutyNotificationKeyChange` の条件に当たらない
- 各サービスの拒否の応答が、拒んだ policy の種類を載せるか

## 影響

- Security Hub を local configuration で使うと、メンバーの env の CI が自分のコントロールを無効にする要求（`UpdateStandardsControl`・`BatchUpdateStandardsControlAssociations`・`BatchDisableStandards`）を、`DenySecurityHubChange` が Workloads・Sandbox で拒む。この SCP は central configuration か declarative policy を前提にし、local configuration を採る変更は同じ変更で `DenySecurityHubChange` の例外か付け先を改める
- GuardDuty の組織の設定（auto-enable）がメンバーの detector をメンバーの主体で作るなら、`guardduty:CreateDetector` がそれを拒む。service-linked role で作るなら SCP は効かない。GuardDuty を置く変更は、作る主体を公式の文書で確かめ、メンバーの主体なら同じ変更でこの文を改める
- sandbox の掃除の CI の role は例外にしないので、掃除の対象から検知の設定を外す必要がある
- `DenyMacieChange` は、抑止（`ARCHIVE`）と保存した検索（`NOOP`）が共用する `macie2:CreateFindingsFilter` と `macie2:UpdateFindingsFilter` を区別しないため、Security・Workloads・Sandbox では、決定2 の例外を除き、保存した検索の作成と変更も拒む
- security の CI の apply の role の名前を変える変更は、この SCP の例外も改める
- 決定1 の名前を変える変更（このユースケースの固定の名前、GuardDuty の通知の名前）は、この SCP の Resource も改める
- dead-letter queue に溜まった event を消す操作と、別の queue へ移す操作は、決定2 の例外のほかの主体について、この SCP が拒む（実環境で拒むことは、保証範囲と未確認のとおり、確かめていない）。この SCP は `sqs:ReceiveMessage` を拒まない。人が読むには、別に権限が要る。読んだ event は queue に残り、queue の保持期間が過ぎたときに消える。溜まったことの知らせは、queue の深さではなく、queue へ送られたことで出す（GuardDuty の通知を置く決定が持つ）
- 通知の dead-letter queue の鍵を予定削除するときは、先に `DenyGuardDutyNotificationKeyChange` を外す変更を昇格してから、人が予定削除する（決定5 の Log Group の鍵と同じ）

## 見直し条件

- アカウント単位の CloudWatch Logs の policy を使うユースケースが無いと確かめられたとき（`logs:PutAccountPolicy` を拒む）
- Security Hub の設定の方式（central configuration・declarative policy・local configuration）を決めたとき
- 新しい Security Hub（V2 の API）を使うと決めたとき
- 未確認の resource 型が、文書か、GuardDuty の通知を置く変更の apply で違うと分かったとき
- AWS が SCP の評価の対象（管理アカウント、service-linked role）や、GuardDuty のメンバーの制限を変えたとき
