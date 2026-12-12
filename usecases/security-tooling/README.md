# security-tooling

組織の検知を、security のアカウントの委任管理者で持つユースケース（[`docs/v1.0-plan/scope.md`](../../docs/v1.0-plan/scope.md) 第7節）。**experimental** であり、昇格と削除の条件は [security-tooling/ADR-0001](docs/adr/0001-security-account-delegated-admin.md) が持つ。

## 解決する問題

組織のすべてのアカウントの API の記録を、記録される側の主体が止めにくい場所で受け、平時には起きない事象を人へ知らせる。

- CloudTrail の event history は90日で消える。組織の trail が無いと、それより古い監査の記録が組織のどこにも残らない。
- break-glass の user のサインイン、break-glass の role の引き受け、root の使用、`sts:AssumeRoot` の呼び出しは、必ず通知すると決まっている（[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定19）。その通知の経路が無い。
- GuardDuty の finding は、人がコンソールを開くまで誰にも知らされない。委任管理者の security のアカウントで、finding を人が読む場所へ送る経路が無い。
- GuardDuty は finding を 90 日しか持たない。それより長く残す場所が無い。
- 組織のアカウントの S3 の Bucket の、公開・暗号化・共有の状態と機微なデータの有無を、委任管理者の1か所で見る場所が無い（Amazon Macie）。
- 組織のアカウントの資源のうち、組織の外へ公開・共有されているものを、委任管理者の1か所で見る場所が無い。アカウントの analyzer は、そのアカウントの外へのアクセスを、そのアカウントの中でだけ示す（IAM Access Analyzer）。

## 持つもの

| 構成物 | 決定 | 実装 |
| --- | --- | --- |
| 組織の trail と、CloudWatch Logs への配送（Log Group・その鍵・CloudTrail が引き受ける role） | [security-tooling/ADR-0101](docs/adr/0101-organization-trail.md) | 在る |
| break-glass・root・`sts:AssumeRoot` の使用の metric filter と alarm（組織の trail の Log Group に置き、`ops-notification` の Topic へ送る） | [security-tooling/ADR-0102](docs/adr/0102-break-glass-and-root-usage-alarms.md) | 在る |
| GuardDuty の finding の通知（provider の region の EventBridge の rule が `ops-notification` の Topic へ送る。dead-letter queue・その鍵・配送の alarm 4つ） | [security-tooling/ADR-0103](docs/adr/0103-guardduty-finding-notification.md) | 在る |
| GuardDuty の finding の書き出し先（使うリージョンの委任管理者の detector に1つずつ。宛先は `audit-evidence` の保管庫と鍵） | [security-tooling/ADR-0104](docs/adr/0104-guardduty-finding-export.md) | 外している（内部 module だけが在り、root から呼ばない。[理由と戻す条件](#finding-の書き出しを外している理由と戻す条件)） |
| Config の組織の aggregator（provider の region に1つ。すべてのリージョンを集める）と、Config が引き受ける role | [security-tooling/ADR-0302](docs/adr/0302-organization-config-aggregator.md) | 在る |
| IAM Access Analyzer の組織の外部アクセスの analyzer（使うリージョンに1つずつ。委任管理者の security に置く） | [security-tooling/ADR-0303](docs/adr/0303-organization-access-analyzer.md) | 在る |
| 証跡の保管庫（`audit-evidence`）を読む調査用の role（読み取りと S3 を経た復号だけ。IAM Identity Center の permission set の role から引き受ける） | [security-tooling/ADR-0501](docs/adr/0501-audit-evidence-reader-role.md) | 在る |
| 組織の検知を止める操作と隠す操作の拒否の中身（`organization-baseline` の SCP `deny-detection-stop`。付け先は `organization-baseline` が持つ） | [security-tooling/ADR-0201](docs/adr/0201-detection-stop-denied-by-scp.md) | 在る |
| Inspector の scan type を、どのリージョンで有効にするかの中身（`organization-baseline` の有効化の policy `inspector-scans`。型・policy・付け先は `organization-baseline` が持つ） | [security-tooling/ADR-0401](docs/adr/0401-inspector-scan-types-by-organizations-policy.md) | 在る（このユースケースに resource は無い） |
| GuardDuty と保護プランを、どのリージョンで有効にするかの中身（`organization-baseline` の有効化の policy `guardduty-enablement`。型・policy・付け先は `organization-baseline` が持つ） | [security-tooling/ADR-0402](docs/adr/0402-guardduty-enablement-by-organization-policy.md) | 在る（このユースケースに resource は無い） |
| Macie の委任管理者の組織の設定（使うリージョンごとに、新しいアカウントで Macie を自動で有効にする）と、security 自身の Macie の session（委任管理者の指定が有効にしたものを、呼ぶ root が import で取り込む） | [security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md) | 在る |
| 既に在るメンバーアカウントを、Macie のメンバーにすること | [security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md) | 所有者の入口 `make setup-security-tooling-macie-members` が足す（Terraform は持たない。[理由](#macie-のメンバーを入口で足す理由)） |

Security Hub の構成物は、このユースケースに無い（委任管理者の指定は `organization-baseline` が持ち、有効化と設定は別の決定が持つ）。Inspector の scan の設定（scan mode、deep inspection の path、ECR の再スキャンの期間、抑止の filter）は既定のままで、このユースケースは resource を置かない（[security-tooling/ADR-0401](docs/adr/0401-inspector-scan-types-by-organizations-policy.md) 決定3）。finding は security のアカウントの Inspector に集まり、finding の通知は置いていない。GuardDuty の有効化は `organization-baseline` の有効化の policy が配り（[security-tooling/ADR-0402](docs/adr/0402-guardduty-enablement-by-organization-policy.md)）、finding の通知の rule はその detector の finding を受ける。組織の analyzer の finding は security のアカウントの IAM Access Analyzer に集まり、finding の通知は置いていない。これらを止める操作と隠す操作の拒否は、[security-tooling/ADR-0201](docs/adr/0201-detection-stop-denied-by-scp.md) が決めている。

## 実行形態とネットワーク境界

- AWS の上で動く処理は無い。CloudTrail が、AWS のサービスとして log-archive の Bucket と security の Log Group へ書く
- 外への egress は無い。配信先は `audit-evidence` の Bucket（log-archive のアカウント）と、このユースケースの Log Group（security のアカウント）だけである。alarm は CloudWatch が、同じアカウントの `ops-notification` の Topic へ送る
- GuardDuty の finding は、EventBridge が、同じアカウント・同じリージョンの `ops-notification` の Topic へ加工せずに送る。role は使わない。配送できなかった event を、EventBridge が同じリージョンの dead-letter queue へ書く構成である（実際に書けることは確かめていない。「mock では検出できない故障モード」）。event はリージョンを越えない
- GuardDuty の finding は、GuardDuty が、AWS のサービスとして、使うリージョンの detector から log-archive の保管庫へ書く。us-east-1 の finding は、リージョンを越えて provider の region の保管庫へ書かれる
- 組織の trail は、委任管理者の security のアカウントから作っても、所有者は管理アカウントになる（CloudTrail User Guide）。trail の ARN は管理アカウントの ID を持つ
- Macie は、AWS のサービスとして、使うリージョンのメンバーの S3 の Bucket の一覧と設定を読む。自動の機微データ検出により、分類の条件（対応する storage class と形式）を満たし、Macie が読める object は、標本の検査の対象になりうる。Macie の service-linked role に復号を許していない鍵で暗号化した object は、メタデータだけを読む。このユースケースは分類のジョブを置かず、自動の機微データ検出の状態と設定を変えない
- IAM Access Analyzer は、AWS のサービスとして、組織のすべてのアカウントの、使うリージョンの資源の resource-based policy を、各アカウントの service-linked role `AWSServiceRoleForAccessAnalyzer` で読む。組織の analyzer を作ると、その role を組織の各アカウントに作る（IAM User Guide）。finding は委任管理者の security のアカウントに残る

## 公開契約

| 入力 | 型 | 意味 |
| --- | --- | --- |
| `project` | `string`（英小文字で始まる、英小文字と数字の 1-35 文字） | 組織の trail の名前 `<project>-organization` と、security のアカウントに作る構成物の名前 `<project>-security-sec-cloudtrail-logs` と、組織の analyzer の名前 `<project>-organization-external` を組む。analyzer の名前は英字で始まるので、先頭を英小文字に限る（[security-tooling/ADR-0303](docs/adr/0303-organization-access-analyzer.md) 決定1） |
| `archive` | `object({ bucket_name, kms_key_arn })` | 組織の trail の配信先。`audit-evidence` の出力 `bucket_name` と `kms_key_arn` の値。`kms_key_arn` は key の ARN だけを受ける（CloudTrail は key の ARN を返すので、alias の ARN を渡すと plan に差分が残り続ける） |
| `permissions_boundary_arn` | `string`（customer managed policy の ARN） | このユースケースが作る role に付ける permissions boundary（`deployment-identity` の `permissions_boundary_arns["security-tooling"]`）。同じアカウントの policy でなければ plan で落ちる |
| `log_retention_days` | `number`（365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653） | 組織の trail を受ける Log Group の保持日数 |
| `notify_topic_arn` | `string`（SNS の標準の Topic の ARN） | break-glass・root・`sts:AssumeRoot` の使用の alarm と、GuardDuty の finding と、その配送の alarm の通知先。security のアカウントの `ops-notification` の出力 `topic_arn`。Log Group と同じリージョン・アカウントの Topic でなければ plan で落ちる |
| `dlq_reader_permission_set_name` | `string`（permission set の名前。英数字と `+=,.@_-` の 1-32 文字）。既定は `null` | GuardDuty の finding の通知の dead-letter queue の message を読める、IAM Identity Center の permission set の名前。その permission set の role に、SQS を経た復号だけを Key Policy で許す。`null` なら、この構成は人に復号の権限を与えない |
| `audit_reader_permission_set_name` | `string`（permission set の名前。英数字と `+=,.@_-` の 1-32 文字）。既定は `null` | 証跡の保管庫を読む調査用の role を引き受けてよい、IAM Identity Center の permission set の名前。その permission set の、このアカウントの role だけを trust に名指す。IAM Identity Center の region は provider の region と同じとして扱う。`null` なら調査用の role を作らない（[security-tooling/ADR-0501](docs/adr/0501-audit-evidence-reader-role.md)） |

`dlq_reader_permission_set_name` と `audit_reader_permission_set_name` のほかの入力は既定値を持たない。`env` は持たない（security のアカウントだけが呼ぶ。[security-tooling/ADR-0001](docs/adr/0001-security-account-delegated-admin.md) 決定1）。

固定の名前。ほかのユースケースと権限が名前から組んで指すので、変えるとその参照が切れる。

| 名前 | 値 | 使う側 |
| --- | --- | --- |
| 組織の trail の名前 | `<project>-organization` | `audit-evidence` の `writers.cloudtrail_organization_trail.trail_name`（Bucket Policy と Key Policy の `aws:SourceArn`）、`deployment-identity` の security の apply の role の trail の Resource、`organization-baseline` の SCP `deny-detection-stop` の trail の Resource |
| Log Group・鍵の alias・role の名前、metric filter と alarm の名前の接頭辞 | `<project>-security-sec-cloudtrail-logs`（alias は `alias/` を付ける。filter と alarm は `-<事象>` を付ける） | `deployment-identity` の security-tooling の組（接頭辞 `<project>-security-sec-`）が、role の書き込みと boundary の配送の範囲をこの接頭辞で限る。`organization-baseline` の SCP `deny-detection-stop` が、この接頭辞の Log Group・alarm・鍵の alias・role の変更を拒む |
| GuardDuty の finding の通知の rule の名前と、dead-letter queue・鍵の alias・alarm の名前の接頭辞 | `<project>-security-sec-guardduty`（queue は `-dlq`、alias は `alias/` と `-dlq`、alarm は `-failed`・`-dlq-sent`・`-dlq-failed`・`-success-rate` を付ける） | `organization-baseline` の SCP `deny-detection-stop` が、この名前と接頭辞の rule・alarm・queue・alias と、その alias の鍵の変更を拒む（[security-tooling/ADR-0201](docs/adr/0201-detection-stop-denied-by-scp.md) 決定1）。`deployment-identity` の security の apply の role が、rule と queue の書き込みをこの名前に限る（deployment-identity/ADR-0201 決定13） |
| Config の aggregator の名前と、Config が引き受ける role の名前 | `<project>-organization`、`<project>-security-sec-config-org` | `deployment-identity` の security の apply の role が、Config へ渡せる role をこの名前の1つに限る。`organization-baseline` の SCP `deny-detection-stop` が、この名前の role の変更を拒む（[security-tooling/ADR-0201](docs/adr/0201-detection-stop-denied-by-scp.md) 決定1）。aggregator の名前を変えると、aggregator は置換になり、`PLAN-STATE-01` で赤になる |
| IAM Access Analyzer の組織の analyzer の名前（使うリージョンのどれでも同じ） | `<project>-organization-external` | `deployment-identity` の security の CI の role が、作成と読み取りの Resource を、使うリージョンのこの名前の ARN に限る。名前を変えると、analyzer は置換になり、`PLAN-STATE-01` で赤になる |
| 証跡の保管庫を読む調査用の role の名前 | `<project>-security-sec-audit-reader` | `audit-evidence` が、security のアカウントの ID とこの名前から ARN を組んで、保管庫の Bucket Policy と証跡の鍵の Key Policy に名指す。`deployment-identity` の security-tooling の boundary が、この role の読み取りの上限を持つ |

| 出力 | 使う側 |
| --- | --- |
| `trail_arn` | 組織の trail の ARN（管理アカウントの ID を持つ）。購読する消費者はまだ無い |
| `log_group_arn` | 組織の trail を受ける Log Group の ARN（`:*` を除く）。購読する消費者はまだ無い |
| `audit_reader_role_arn` | 証跡の保管庫を読む調査用の role の ARN。`audit_reader_permission_set_name` が `null` のときは `null`。購読する消費者はまだ無い（`audit-evidence` は名前から組む） |
| `macie_regions` | Macie の組織の設定と、security の Macie の session を置くリージョンの集合（`modules/default-regions` の `used_by_partition` の、provider の partition の集合）。呼ぶ root（`env/security`）が、このリージョンごとに session を `import` で取り込む |

- `project` の先頭を英小文字に限る規則は、account-baseline の `project` と同じである。長さの上限は違う（security-tooling は35文字、account-baseline は234文字）。数字で始まる `project` を受けていた入力を狭める変更で、security-tooling が experimental であること（[security-tooling/ADR-0001](docs/adr/0001-security-account-delegated-admin.md)）を後方互換の根拠にする。木の `env/security` は両方に `tabp` を渡しており影響しない
- ログの所在: 組織のすべてのアカウントの管理イベントは、`log_group_arn` の Log Group と、`audit-evidence` の Bucket が持つ
- 基盤系アラームの通知先 Topic ARN: `notify_topic_arn` で受ける
- `ops-notification` の Topic Policy は、名前が `<project>-` で始まらない alarm と EventBridge の rule からの通知を拒む。alarm と rule の名前はその接頭辞で始まる（`conftest/plan` の `PLAN-ALARM-02` と `PLAN-SNSNAME-02` が同じ plan で見る）
- `dlq_reader_permission_set_name` に渡す permission set の名前を変える変更は、渡す側（`env/security`）を同じ変更で直す。直さなければ、読み手が誰にも当たらない（organization-baseline/ADR-0204 決定7）
- `audit_reader_permission_set_name` に渡す permission set の名前は、`organization-baseline` の permission set `audit_reader` の名前と同じにする。違えば、調査用の role を誰も引き受けられない
- 呼ぶ root は、security の Macie の session（`module.<呼び出しの名前>.module.macie.aws_macie2_account.this["<リージョン>"]`）を、`macie_regions` のリージョンごとに、ID `<security のアカウントの ID>@<リージョン>` の `import` で取り込む。取り込まないと、plan は session の作成（`EnableMacie`）になり、CI の apply の role はその権限を持たないので apply で落ちる

## supported / unsupported

supported:

- security のアカウントの workload root（`env/security/`）から1回だけ呼ぶ構成
- 管理イベントの読みと書きを全リージョンで記録する、組織の trail 1本（global の事象と log file validation を含む）
- `audit-evidence` の Bucket と鍵への配信と、このユースケースの鍵で暗号化した Log Group への配送
- provider の region の GuardDuty の finding のすべて（severity で絞らない）を、同じリージョンの `ops-notification` の Topic へ送る rule 1つと、その dead-letter queue（[security-tooling/ADR-0103](docs/adr/0103-guardduty-finding-notification.md)）
- 組織の aggregator 1つ（provider の region。すべてのリージョンを集める）と、Config が引き受ける role（[security-tooling/ADR-0302](docs/adr/0302-organization-config-aggregator.md)）
- 証跡の保管庫を、調査用の role 1つから読み取りだけで読むこと（[security-tooling/ADR-0501](docs/adr/0501-audit-evidence-reader-role.md)）
- 使うリージョンごとの、Macie の委任管理者の組織の設定（`auto_enable = true`）と、委任管理者の指定が有効にした security の Macie の session の取り込み（[security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md)）
- 既に在るメンバーアカウント（共有のアカウントの ID の一覧の security のほかのすべて）を、所有者の入口 `make setup-security-tooling-macie-members` で、使うリージョンごとに1回だけ Macie のメンバーに足すこと（同）
- 使うリージョンごとの、組織を対象にした IAM Access Analyzer の外部アクセスの analyzer 1つ（[security-tooling/ADR-0303](docs/adr/0303-organization-access-analyzer.md)）

unsupported:

- aggregator のリージョンを絞ること、アカウントを列挙する aggregator、aggregator と role の tag、aggregator のデータを読む入力と出力（同）
- 管理アカウントとほかのメンバーアカウントの root から呼ぶこと（[security-tooling/ADR-0001](docs/adr/0001-security-account-delegated-admin.md)）
- 組織を作らない構成（`organization-baseline` の unsupported に従う）
- data events（[security-tooling/ADR-0101](docs/adr/0101-organization-trail.md) 決定2）。足す変更は selector の書き込みの権限も足す
- CloudTrail Insights と、trail の SNS の通知。security の apply の role が持たない Action（`PutInsightSelectors`・SNS の通知の設定）を呼ぶ
- trail と Log Group の tag。security の apply の role は `cloudtrail:AddTags` を持たない
- Log Group の鍵を、ほかの Log Group と共有すること（CloudWatch Logs は Log Group ごとに別の鍵を勧める）
- provider の region のほかのリージョンの GuardDuty の finding の通知（[security-tooling/ADR-0103](docs/adr/0103-guardduty-finding-notification.md) の「公式推奨からの逸脱」）。別のリージョンの Topic と、`ops-notification` の us-east-1 の metric の alarm のための Topic（`us_east_1_topic_arn`）を通知先にすること
- GuardDuty の finding を severity や型で絞ること、event を加工して送ること（input transformer）
- このユースケースから Inspector の scan type を有効・無効にすること。`organization-baseline` の有効化の policy が持つ（[security-tooling/ADR-0401](docs/adr/0401-inspector-scan-types-by-organizations-policy.md)）。Inspector の scan の設定と抑止の filter を既定から変えること、Code Security と AMI の scan、管理アカウントの Inspector、Inspector の finding の通知
- dead-letter queue の message の送り直しと削除。人の入口は受け取るだけである（同 決定6）
- IAM Identity Center の region が provider の region と違う組織で、dead-letter queue の読み手か、調査用の role を引き受ける permission set を渡すこと。permission set の role の名前の pattern を provider の region で組むので、読み手が誰にも当たらない
- 調査用の role に、保持と legal hold の読み取りと、保管庫の書き込み・削除を許すこと（[security-tooling/ADR-0501](docs/adr/0501-audit-evidence-reader-role.md)）
- このユースケースから GuardDuty と保護プランを有効・無効にすること。`organization-baseline` の有効化の policy が持つ（[security-tooling/ADR-0402](docs/adr/0402-guardduty-enablement-by-organization-policy.md)）。委任管理者の組織の設定（auto-enable）、`RDS_DATA_RISK`・`AI_ANALYST`、Malware Protection for S3、detector の `finding_publishing_frequency` と tag
- GuardDuty の finding の書き出しの宛先を保管庫のほかにすること、prefix・tag・書き出しの頻度を変えること、使うリージョンの外の書き出し。`modules/default-regions` の `used_by_partition` が持たない partition（`aws` のほか）では plan を止める（[security-tooling/ADR-0104](docs/adr/0104-guardduty-finding-export.md)）
- AWS Config の組織のルールと conformance pack（[security-tooling/ADR-0301](docs/adr/0301-no-organization-config-rules.md)）。配布に要る委任の登録（`config-multiaccountsetup.amazonaws.com`）も持たない
- `modules/default-regions` の `used_by_partition` が持たない partition（`aws` のほか）。Macie を置くリージョンが決まらないので、plan を止める（[security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md)）
- Macie の session を、このユースケースから作ること・止めること・設定を変えること（`status`・`finding_publishing_frequency`）。CI の role は `EnableMacie`・`DisableMacie`・`UpdateMacieSession` を持たない。session の削除の plan は `PLAN-STATE-01` が落とす
- Macie の自動の機微データ検出の状態と設定（分類の範囲・感度の検査の template）を変えること。委任管理者の指定の後に在る `ENABLED`・`ALL` を受け入れ、確かめの入口が判定する（[security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md) 決定6・8）
- 証跡の鍵で暗号化した Config の受けの object の本文を、Macie で分類すること。Macie はその object のメタデータだけを読む（[security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md) の「公式推奨からの逸脱」の1つ目）
- Macie の分類のジョブ、custom data identifier、findings filter、allow list、分類の結果の書き出し先、findings の発行の設定。管理アカウントを Macie のメンバーにすること（[security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md) の「公式推奨からの逸脱」）
- Macie のメンバーを外すこと（`DisassociateMember`・`DeleteMember`）と、メンバーの session を止めること（`UpdateMemberSession`）。CI の role はその権限を持たない
- IAM Access Analyzer の組織の内部アクセスの analyzer（`ORGANIZATION_INTERNAL_ACCESS`）と未使用のアクセスの analyzer（`ORGANIZATION_UNUSED_ACCESS`）。どちらも課金される（IAM Access Analyzer の料金の頁）。[security-tooling/ADR-0303](docs/adr/0303-organization-access-analyzer.md) の「範囲に入れないもの」
- 組織の analyzer を使うリージョンの外に置くこと、archive rule、analyzer の tag、analyzer の finding の通知と書き出し。CI の role は、使うリージョンの外の analyzer と、`DeleteAnalyzer`・tag の書き込み・archive rule の Action を持たない（同）
- `modules/default-regions` の `used_by_partition` が持たない partition で、組織の analyzer を置くこと。Macie と同じく plan を止める

## 所有者

- 組織の trail の所有者は、AWS の仕様で管理アカウントである。このユースケースは、委任管理者の security のアカウントから作る
- 委任管理者の指定は `organization-baseline` が持つ。CloudTrail の信頼アクセスは、人の手順で有効にする（organization-baseline/ADR-0001 決定5）
- 証跡の保管庫（Bucket と鍵）は `audit-evidence` が持つ
- 通知の Topic は、security のアカウントの `ops-notification` が持つ
- dead-letter queue の message を読むのは、入力 `dlq_reader_permission_set_name` の permission set の人である。CI の role は message を読む・消す・移す Action を持たない（deployment-identity/ADR-0201 決定13）
- Config の委任管理者の指定は `organization-baseline` が持つ。Config の信頼アクセスは、人の手順で有効にする。aggregator のデータを読む人と CI は、まだ無い
- IAM Access Analyzer の委任管理者の指定は `organization-baseline` が持ち、信頼アクセスは人の手順で有効にする（`make setup-organization-baseline-service-access-check` が見る）。組織の analyzer を消すとき: CI の apply の role は `DeleteAnalyzer` を持たず、`aws_accessanalyzer_analyzer` は `plan.stateful_protection` の保護の型なので、削除と置換の plan は `PLAN-STATE-01` で赤になる。`deny-baseline-stop` は、Security の OU に付いている間、CI の apply の role の外の主体の `DeleteAnalyzer` を拒む（account-baseline/ADR-0201）。そのあいだに消すには、先に SCP の文を改める変更を昇格する
- aggregator を消すとき: CI の apply の role は aggregator の削除を持たない（deployment-identity/ADR-0201 決定18）。人が security の主体で消す。`deny-detection-stop` を Security の OU に付けた後は、security の CI の apply のほかの主体は消せないので、先に SCP の文を改める
- 消すとき: CI の apply の role は trail の削除・logging の停止と、鍵の予定削除を持たない（deployment-identity/ADR-0201 決定18）。trail は管理アカウントの主体が消す（`deny-detection-stop` は、Security の OU に付いている間、security の break-glass の role にも trail の削除を拒む。[security-tooling/ADR-0201](docs/adr/0201-detection-stop-denied-by-scp.md) 決定3）。Log Group は削除の保護を外す変更の後に消せる。鍵は、`deny-detection-stop` が Security の OU に付いているなら、その鍵の文を外す変更を昇格してから、人が予定削除する（同 決定5）。付け先は [organization-baseline/ADR-0101](../organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定5 と `usecases/organization-baseline/internal/organization/policies.tf` の `local.final_targets` が持つ。消しても、`audit-evidence` の Bucket に書かれた object は COMPLIANCE の保持の間残る

## 依存するユースケースと apply の順序

- ユースケース: `audit-evidence`（log-archive のアカウント）、`ops-notification`（security のアカウント）、`organization-baseline`（委任管理者の指定、アカウントの ID の一覧の共有）、`deployment-identity`（security のアカウントの apply の role と permissions boundary）
- 先に apply が要るもの: security の identity root（trail と Log Group と role の権限、GuardDuty の finding の通知の rule と queue の権限、finding の書き出し先の権限（書き出し先を root から呼ぶとき）、Config の aggregator の権限と Config への PassRole、boundary、log-archive の鍵の DescribeKey）、log-archive の workload root（`audit-evidence` の Key Policy が、trail を作る security のアカウントに alias の ARN からの DescribeKey を許す。書き出し先を root から呼ぶときは、保管庫の Bucket Policy と鍵の Key Policy が、`writers.guardduty` の detector の書き出しを許す）、CloudTrail と Config の信頼アクセス（人の手順 3.9）と、Config の委任管理者の指定（管理アカウントの identity root）
- IAM Access Analyzer: 次の順に行う。(1) 信頼アクセスを人の手順で有効にし、確かめる（`docs/setup/organization-baseline.md` の 3.9。委任管理者の登録は、信頼アクセスが有効でないと `SERVICE_ACCESS_NOT_ENABLED` で拒まれる）。(2) 管理アカウントの identity root で、Access Analyzer の委任管理者を security に指定する（`organization-baseline`）。(3) security の identity root で、security の CI の plan と apply の role に、使うリージョンの組織の analyzer の読み取りと作成の権限を足す。(4) security の workload root を apply する。security の workload root の中で、`account-baseline` のアカウントの analyzer と組織の analyzer の作成の順は決まっていない（依存を宣言していない）。security の CI の apply の role は、`account-baseline` の分として Access Analyzer の service-linked role の作成の権限を持つ
- Macie: 先に、管理アカウントの identity root で、使うリージョンごとに Macie の委任管理者を security に指定する（`organization-baseline`。指定が security の Macie を有効にする）。security の identity root で、security の CI の plan と apply の role に Macie の権限（組織の設定の読み書きと、session の読み取り）を足す。メンバーの作成は CI に与えない
- 判断 Issue: #473（このユースケース）、#610（break-glass と root の通知）

## 検証方法

| 層 | 見るもの |
| --- | --- |
| Unit | `tests/composition.tftest.hcl`: Log Group と鍵の名前、名前から組んだ Log Group の ARN が作られた Log Group の arn と一致すること、Key Policy の CloudWatch Logs と role の文が Log Group に限ること、5つの事象の alarm の宛先が入力 `notify_topic_arn` の Topic だけであること。`internal/cloudtrail-logs/tests/`: role の信頼と boundary、inline policy の完全一致。`internal/organization-trail/tests/`: trail の引数（組織・multi-region・global の事象・log file validation・配信先・`:*` 付きの Log Group）、selector・SNS・接頭辞・tag が無いこと。`tests/trail.tftest.hcl`: trail の名前 `<project>-organization` と `trail_arn`。`tests/validation.tftest.hcl`: 入力の境界と、alias の ARN を拒むこと。`internal/trail-log-group/tests/`: Log Group の値、5つの metric filter の文字列（root の使用は Security Hub の CloudWatch.1 と一致）と metric、alarm の閾値・周期・`treat_missing_data`・3つの action、別のアカウント・リージョン・partition の Topic と鍵、alias の ARN の鍵、規則に合わない名前を拒むこと。`internal/finding-notification/tests/`: rule（名前・default の event bus・event pattern の完全一致）、target（Topic・再試行・dead-letter queue の ARN、role と加工が無いこと）、queue（標準・保持 14 日・alias の鍵）と queue policy の文書の完全一致、alarm 4つの値と式、ARN が provider の region に従うこと、Topic が別の partition・リージョン・アカウントなら、鍵が別のリージョン・アカウントなら plan で落ちること。queue policy がこの queue に付くこと。`tests/notification.tftest.hcl`・`tests/notification_us_east_1.tftest.hcl`: 名前、dead-letter queue の鍵の Key Policy の、管理の委任のほかの文の完全一致（読み手を渡したとき。env が渡す名前と別の名前で見る）と、読み手を渡さないときの文の Sid と主体、provider の region が us-east-1 のときの形。`tests/validation.tftest.hcl` は `dlq_reader_permission_set_name` の既定と境界も見る。`internal/finding-export/tests/`: 書き出し先がリージョンごとに1つで、そのリージョンの detector・保管庫の ARN（prefix なし）・鍵・種類 `S3` を持ち tag を持たないこと、空の集合・リージョンの名前でない値・Bucket の名前でない値・alias の鍵・別の partition の鍵を拒むこと。`internal/audit-reader/tests/` と `tests/audit_reader.tftest.hcl`: 調査用の role の名前・boundary・セッションの上限・trust・inline policy の3文・排他の一覧と、`audit_reader_permission_set_name` が `null` のときに作らないこと。`internal/macie/tests/`: 組織の設定がリージョンごとに1つで `auto_enable = true` を持ち、session がリージョンごとに1つ在ること、1リージョンの集合、空の集合とリージョンの名前でない値を拒むこと。`tests/macie.tftest.hcl`: 組織の設定と session が出力 `macie_regions`（provider の region と us-east-1）のリージョンにちょうど1つずつ在ること、provider の region が us-east-1 なら us-east-1 だけになること、使うリージョンの集合を持たない partition で plan が止まること。`internal/access-analyzer/tests/`: analyzer がリージョンごとに1つで、同じ名前の `ORGANIZATION` で、configuration と tag を書かないこと、1リージョンの集合、空の集合・リージョンの名前でない値・規則に合わない名前を拒むこと。`tests/access_analyzer.tftest.hcl`: analyzer が使うリージョン（provider の region と us-east-1。Macie と同じ集合）にちょうど1つずつ、名前 `<project>-organization-external` で在ること、provider の region が us-east-1 なら us-east-1 だけになること、使うリージョンの集合を持たない partition で plan が止まること |
| Contract | `tests/macie.tftest.hcl`: 出力 `macie_regions` の値 |
| Policy | `plan.security_tooling`（`PLAN-SECTOOL-*`）が reference の plan と security の workload の実 plan で、宣言した Log Group・role・trail の存在と値を見る。`plan.security_tooling_alarms`（`PLAN-SECTOOL-07`）が、宣言した metric filter と alarm が在り、filter が宣言した Log Group に置かれ、alarm がその metric を見ること、その Log Group に宣言の外の filter が無いことを、`plan.metric_alarm_actions`（`PLAN-ALARM-01`）が alarm の3つの action が同じ Topic 1つだけを指すことを見る。`plan.security_tooling_notification`（`PLAN-SECTOOL-08`-`14`）が、宣言した rule・target・dead-letter queue・queue policy・鍵の alias・alarm 4つが在り、値が決定のとおりで、target の dead-letter queue と queue policy の要求元が名前から組んだ ARN と一致し、宣言した module の下に宣言の外の rule・target・queue・alarm が無いことと、dead-letter queue の鍵の Key Policy が、暗号操作を持たないアカウントへの委任1つのほかに、宣言した読み手の permission set の文・EventBridge をアカウントで限る文・この rule と queue の ARN で限る文の3つだけを持つこと（`PLAN-SECTOOL-14`。root が読み手の名前を渡し忘れた実 plan は、ここで落ちる）を見る。期待の partition・リージョン・アカウントと project は、通知の module の外の値（CloudTrail が引き受ける role の inline policy と Log Group の名前）から取る。`plan.workload_role_boundary` が role の boundary を見る。`plan.kms_key_policy` は Key Policy の形を reference の plan でだけ見る（security の workload の実 plan には掛けない。作成の plan で role の ARN が決まらないため）。dead-letter queue の鍵の読み手の文（Principal が `"*"`）は、宣言した root のこの鍵に限って `PLAN-KMS-01` が受ける。`plan.security_tooling_audit_reader`（`PLAN-SECTOOL-16`）が、調査用の role・trust・inline policy・排他の一覧の形と、`cross_account_key_readers` の宣言がその復号の文を名指すことを見る。`plan.iam_action_wildcard`（`PLAN-IAM-04`）が、宣言した復号の文だけを除いて IAM の暗号操作を落とす。`plan.stateful_protection`（`PLAN-STATE-01`）が、security の Macie の session（`aws_macie2_account`）と組織の analyzer（`aws_accessanalyzer_analyzer`）の削除と置換を落とす。`plan.deployment_identity_region_deny`（`PLAN-REGION-08`）が、CI の role の Allow が名指すリージョンを使うリージョンに限り、`PLAN-REGION-09` が、security の組織の analyzer の作成と読み取りの文がそれぞれ1つで、Condition を持たず、Resource が使うリージョンの、この instance の partition とアカウントのこの名前の ARN の集合にちょうど一致することと、ほかの Allow が、使うリージョンの同名 analyzer の ARN の外まで作成・読み取りを許していないことを見る（使うリージョンの集合を持たない partition では、2つの文が無いことを見る）。`plan.registry_scanning`（`PLAN-RSC-*`）は、type が `ACCOUNT` の analyzer だけを account-baseline の instance の目印にし、組織の analyzer を拾わない |
| Static | `conftest/hcl/root` の規則が、このユースケースを呼ぶ root を `env/security/` に限る。層の検査（`LY401`）が、Macie の組織の設定と session の型を、このユースケースの外に置かせない。層の検査（`LY203`）が、検証の fixture が呼べる自分の internal を、宣言の `fixture_internals` の `finding-notification` に限る |
| env | `env/security/tests/`: boundary の ARN の規則と送り側との一致、アカウントの ID の一覧の parameter の ARN、`audit-evidence` の鍵の alias の ARN。`ops-notification` の Topic の ARN を plan で決め、alarm の precondition（同じ partition・リージョン・アカウントの Topic）を通ること。us-east-1 の Topic へ配線を変えると、この plan が precondition で落ちる。dead-letter queue の読み手に渡す permission set の名前は、root の local の値だけを見る（usecase に渡していることは、Policy の `PLAN-SECTOOL-14` が実 plan で見る）。Macie の session を取り込む ID が、使うリージョンごとの `<このアカウントの ID>@<リージョン>` であること |
| Integration（sandbox） | GuardDuty の finding の通知の経路の作成と破棄。`terraform-test-sandbox.yaml` の `test-sandbox-security-tooling`（`make ci-test-sandbox-security-tooling`）が、検証の fixture（`tests/integration/replica/`）を検証の role で apply し、接頭辞 `itst` の複製（`internal/finding-notification` と、入力が名指す前提の Topic・その鍵と alias・dead-letter queue の鍵と alias）を作り、在ることと drift 0 を見る。検証の中身（`scripts/replica-probe-security-tooling/`）の `wiring` が、rule が有効で、event pattern が GuardDuty の finding のすべてに当たる形ちょうどであること、target が1つで、複製の Topic と dead-letter queue と再試行（86400 秒・185 回）を持つこと、queue が複製の alias で鍵を指し、その alias の参照先が複製の DLQ の鍵で、queue policy が複製の rule からの EventBridge の送信と TLS でない要求の Deny の2つだけであること、Topic が複製の鍵で暗号化されていること、4つの alarm の3つの action が複製の Topic だけであることを読み取りで確かめる。destroy の後、残りを期待残存の宣言（`scripts/replica-test/expected/security-tooling.json`。2つの鍵の削除の待ちだけ）と照らす。前提の Topic Policy と2つの Key Policy は `modules/sns`・`modules/kms` の写しで、写しが元の module に同じ入力を渡したときの文書と同じことは、fixture の `tests/policies.tftest.hcl` が mock で見る。fixture の output と宣言の名前の結び付きは `tests/plan.tftest.hcl` が見る |
| 実環境 | 昇格の条件（[security-tooling/ADR-0001](docs/adr/0001-security-account-delegated-admin.md) 決定6）。apply の後に人が、trail が logging で、配信と Log Group への配送の誤りが無く（`get-trail-status` の `LatestDeliveryError`・`LatestCloudWatchLogsDeliveryError`）、Bucket に object が在ることを確かめる。alarm は、人が security の break-glass の role から `make setup-security-tooling-alarm-notify` で1つを `set-alarm-state` で ALARM にし、security の Slack の channel まで届くことと（`docs/setup/security-tooling.md` の 3.9）、毎月の break-glass の試験（`docs/setup/organization-baseline.md` 3.6）でサインイン・引き受け・切り替えの alarm が鳴ることを、人が確かめる。GuardDuty の finding の通知は、経路を置いた後と毎月の break-glass の試験で、人が security の break-glass の role から sample finding を打ち（`make setup-security-tooling-sample-findings`）、Slack に届くことを見る（[security-tooling/ADR-0103](docs/adr/0103-guardduty-finding-notification.md) 決定7、`docs/setup/security-tooling.md` の 3.2）。入口が dead-letter queue の message を受け取るだけで消さないことと、alarm の入口が OK でない alarm を書き換えず、書き換えの後に OK へ戻るのを期限まで待つことと、入口ごとの書き込みの一覧は、`scripts/setup` の Go のテストが見る。Inspector の scan type ごとの状態は、`organization-baseline` の有効化の policy を付けた後に、人が `make setup-organization-baseline-inspector-check` で見る（`docs/setup/organization-baseline.md` の 3.16）。GuardDuty の finding の書き出しは外している（[理由と戻す条件](#finding-の書き出しを外している理由と戻す条件)）。戻した後の確かめの入口 `make setup-security-tooling-export-check` の判定と、書き込まないことは、`scripts/setup` の Go のテストが見る。Macie は、apply の後に人が `make setup-security-tooling-macie-members` で既に在るメンバーアカウントを足し（3.7）、`make setup-security-tooling-macie-check` で、使うリージョンごとの session・組織の設定・メンバーの状態と、自動の機微データ検出が `ENABLED` でメンバーへの自動の有効化が `ALL` であることを確かめる（`docs/setup/security-tooling.md` の 3.8）。足す入口の書き込みが `CreateMember` だけで、前提が崩れていれば書かず、メールを引数と出力に載せないことと、確かめの入口の判定と書き込まないことは、`scripts/setup` の Go のテストが見る。組織の analyzer は、apply の後に人が `make setup-security-tooling-access-analyzer-check` で、使うリージョンごとに type が `ORGANIZATION` の analyzer が宣言の名前の1つだけで `ACTIVE` であることを確かめる（`docs/setup/security-tooling.md` の 3.10）。入口の判定と、使うリージョンの外を読まないことと、書き込まないことは、`scripts/setup` の Go のテストが見る |

GuardDuty の finding の通知の実環境テスト（Integration Test）は、[ADR-0401](../../docs/adr/0401-testing-policy.md) 決定14 の、実行ごとに複製を作成・破棄する形を採る。見るのは、作成・在ること・drift 0・配線の読み取り・破棄・残存の照合までで、配送は見ない。複製は GuardDuty を呼ばず、finding も試しの event も作らず、Topic に購読を置かず、dead-letter queue の message を送りも受けもしない。複製の緑が保証しないもの:

- security のアカウントの実の Topic・その鍵・購読と、Chatbot・Slack までの配送（人が毎月確かめる。表の「実環境」の行）
- メンバーのアカウントの finding が、委任管理者の event bus に出て通知されること
- EventBridge が、顧客管理の鍵の dead-letter queue へ実際に書けること
- 写した Topic Policy・Key Policy と、security の実体の差。写しと元の module の一致は mock の test が見るが、実体（ops-notification の Topic は送り手が4つで、心拍の role の文を持ち、dead-letter queue の鍵は読み手の permission set の文を持ちうる）とは比べない
- 検証の job が Release の契機で走ること。job は schedule と手動の起動だけで走る（#816）

mock では検出できない故障モード:

- 委任管理者から作った組織の trail を、provider が作成の直後に読めないこと（下の失敗の表）
- CloudTrail が実際に Bucket と Log Group へ配信できること（Bucket Policy・Key Policy・RCP と SCP・role の鍵の権限）
- 委任管理者の配置で CloudTrail が付ける log stream の名前と、role を引き受けるときの `aws:SourceArn` の値
- `DescribeTrails` が返す Log Group の ARN の形（`:*` の有無）で、plan に差分が残るか
- metric filter が実際の事象に当たること。5つの文字列は、管理アカウントの event history から取った事象の形（break-glass の user の `userIdentity.arn`・`requestParameters.roleArn`・`additionalEventData.SwitchTo` が path `/break-glass/` を含む）に合わせ、CloudWatch Logs の `TestMetricFilter` で、その形の事象にだけ当たることを確かめた（2026-12-03）。CloudTrail の事象の形が変わると、filter は黙って当たらなくなる
- EventBridge が Topic へ publish できること、Topic から Slack まで届くこと（人の確かめだけが見る）
- EventBridge が、顧客管理の鍵の dead-letter queue へ書けること。EventBridge がその要求に載せる要求元のキーは公式の文書で決まらず、確かめる手段を持たない（[security-tooling/ADR-0103](docs/adr/0103-guardduty-finding-notification.md) の「保証しないこと」）
- dead-letter queue の2つの metric の名前の綴り（`Dlq` か `DLQ` か）と、finding の無い周期の成功の割合の式の値
- 読み手の permission set の role が、実際に message を読めること
- 委任管理者から aggregator を作れること、Config が role を引き受けられること（信頼の条件と boundary）、集まるアカウントとリージョンの範囲、recorder の無いアカウントの状態
- queue が、鍵の alias と Key Policy の後に作られること（queue の precondition が鍵の ARN を参照することに依る。検査は無い）
- 委任管理者の指定が、使うリージョンのそれぞれで security の Macie を有効にしていること（無いリージョンでは、session の import が plan で落ちる）
- Macie の組織の設定の `auto_enable` が、組織に新しく加わるアカウントで Macie を有効にすること
- security の Macie の session に引数を書かないこと。引数を書く変更は、Provider が `UpdateMacieSession` を呼び、apply が権限の不足で落ちる（検査は無い）
- 委任管理者の security から、CI の role の `CreateAnalyzer` だけで組織の analyzer を作れること（作成で、IAM Access Analyzer が呼び手の資格情報で Organizations を読むかは、公式の文書で決まらない）。security の apply の role には、ほかの構成物のために、条件付きの Access Analyzer の service-linked role の作成と、Organizations の `ListAccounts`・`ListAWSServiceAccessForOrganization`・`ListDelegatedAdministrators`・`DescribeOrganization` の Allow がある。最初の apply で作成が成功しても、確認できるのは、その時点の service-linked role・委任の設定・実効の権限の下で作成できたことまでで、使った個々の権限や、`CreateAnalyzer` 単独で足りることは特定できない。組織の各アカウントに service-linked role が作られ、analyzer が `ACTIVE` になること

## 失敗の表

| 事象 | 起きること | 戻し方 |
| --- | --- | --- |
| 最初の apply で、作成の直後の読み取りが `InvalidTrailNameException: ... Account number does not match caller's account` で落ちる（hashicorp/terraform-provider-aws#51505） | trail は作られて logging を始め、state には tainted で残る。security の workload root の plan は置換になり、`PLAN-STATE-01` で赤になる | CI が push する revert のブランチは使わない（戻すと trail・鍵・Log Group の削除の plan になる）。人がブランチを消す。trail を消さずに state から外す変更を昇格し、次に取り込み直す変更を昇格する。外す変更: trail の一式を入れた commit `f523e351`・`4085464a`・`ca8d3ece` を名指して revert する（`conftest/plan/README.md` の衝突は、trail の2行を落として解く）。入力 `archive` の宣言と validation と、それを渡す `env/security` と reference の側（log-archive の ID と鍵の読み）を外す。`removed { from = module.organization_trail` の `destroy = false` と、`stateful_protection.allow` に `module.security_tooling.module.organization_trail.aws_cloudtrail.this` を置く。戻す変更: 外す変更を revert し、`import`（同じ address へ、管理アカウントの ID を持つ trail の ARN で）を足し、`removed` と allow を消す |
| import で戻す変更の Read が落ちる | trail は state の外のまま logging を続ける | 外したままの状態へ戻し、CloudTrail の event history で拒否を確かめる。権限なら identity root で足してやり直す。権限でなく読めないなら、人が管理アカウントの主体で trail を消し、作成をやり直す（書かれた object は残る） |
| CreateTrail が `InsufficientDependencyServiceAccessPermissionException` などの権限で落ちる | trail は作られない | CloudTrail の event history で不足を確かめ、identity root で足して再実行する |
| apply は緑だが、`LatestCloudWatchLogsDeliveryError` が出る | Log Group へ届かない（Bucket には届く） | role の鍵の権限（Key Policy の `RolesViaLogs0` と boundary の `UseKeysViaLogs`）と、Log Group の鍵を確かめる |
| alarm `<project>-security-sec-guardduty-dlq-sent` が鳴る | この rule で、Topic へ配送できずに dead-letter queue へ送られた event が、その周期に1件以上在る（どの finding かは、alarm からは分からない） | 読み手の permission set の profile で `make setup-security-tooling-dlq-read` を打ち、message の属性（失敗の理由）と時刻を読む（[`docs/setup/security-tooling.md`](../../docs/setup/security-tooling.md) の 3.3）。message は消さない。経路を直した後、その期間の finding を GuardDuty で見る（送り直しの経路は持たない） |
| alarm `-failed` か `-success-rate` が鳴り、`-dlq-sent` が鳴らない | 配送に失敗し、event が dead-letter queue に残っていない場合が在る（再試行で届いたか、dead-letter queue へ書けなかった） | `make setup-security-tooling-notification-check` で、rule・target・queue の構成と、queue の message の数を読む（同 3.1）。`-dlq-failed` も鳴っていれば、dead-letter queue への書き込みが失敗している（原因は alarm からは分からない。Key Policy・queue policy・queue と鍵の有無を確かめる）。その期間の finding を GuardDuty で見る |
| Macie の session の import が `Cannot import non-existent remote object` で落ちる | security の workload root の plan が止まる | そのリージョンで、管理アカウントの identity root の Macie の委任管理者の指定が apply されているかを確かめる（指定が security の Macie を有効にする）。`make setup-security-tooling-macie-check` で session の状態を読む。指定の後も無いときは、CloudTrail の event history で `DisableMacie` を探す（`deny-detection-stop` が security の CI の apply のほかに拒む） |
| 組織の analyzer の作成が `AccessDeniedException` で落ちる | analyzer は作られない（そのリージョンの state に無い） | CloudTrail の event history で、拒まれた操作と主体を確かめる。Organizations の読み取りが拒まれたなら、その Action を security の CI の apply の role に足す変更を、決定の変更として諮る（落ちたことを理由に権限を足さない）。委任管理者の指定と信頼アクセスを `make setup-organization-baseline-delegated-admin-check`・`-service-access-check` で確かめる |
| 組織の analyzer が `DISABLED` か `FAILED` になる | finding が作られないか、更新されない | `make setup-security-tooling-access-analyzer-check` で、状態と `statusReason` の code を読む（[`docs/setup/security-tooling.md`](../../docs/setup/security-tooling.md) の 3.10）。`DISABLED` なら委任管理者の指定と信頼アクセスを確かめる。`FAILED` は作り直しを要する（IAM User Guide）。CI は削除を持たないので、人が消してから作成をやり直す（`deny-baseline-stop` が Security の OU に付いている間は、先に SCP の文を改める変更を昇格する） |
| 人がコンソールで selector を足す | 次の Read が `GetEventSelectors` の AccessDenied で落ち、drift の検出が赤になる | selector を外す。足すなら、権限と selector を足す変更を Pull Request で入れる |
| aggregator の最初の apply で、`PutConfigurationAggregator` が拒まれる（AWS に aggregator が無い） | role と inline policy と排他の一覧は作られ、aggregator だけが無い | CloudTrail の event history で、失敗した操作と主体を確かめる。委任の登録と信頼アクセス（`make setup-organization-baseline-delegated-admin-check`・`-service-access-check`）と、state の5つの address を照らす。IAM の反映の遅れなら、走らせ直す（Provider は Put を再試行しない）。確かめた不足だけを直す。落ちたことを理由に権限を足さない |
| aggregator の apply で、作成の直後の読み取りが落ちる（AWS に aggregator が在り、state に無いか tainted） | security の workload root の plan は作成か置換になり、置換は `PLAN-STATE-01` で赤になる | CI が push する revert のブランチは使わない。名前・アカウント・リージョン・state を照らす。state に無ければ、名前で import する変更を入れる。tainted なら、aggregator を消さずに state から外す変更を昇格し、次に取り込み直す変更を昇格する。role と inline policy と排他の一覧は、管理から外さない（role を外す plan は、`PLAN-WRB-01` が boundary を読めずに落とす）。外す変更: `internal/config-aggregator` から aggregator の resource と出力 `name` を外し、同じ module に `removed { from = aws_config_configuration_aggregator.this` の `destroy = false` を置く。aggregator を参照するもの（その module と usecase の `aggregator.tftest.hcl` の aggregator の run、`resource_order` の3行、Policy Test の aggregator の分 = 宣言 `security_tooling.aggregator`・package `plan.security_tooling_aggregator` とそのテスト・`.makefiles/terraform/operation/ci.mk` の名前空間・`conftest/plan/README.md` の2行）を、同じ変更で外す。`stateful_protection.allow` の `security-workload` に、address `module.security_tooling.module.config_aggregator.aws_config_configuration_aggregator.this` と理由を置く。戻す変更: 外す変更を revert し、`import`（同じ address へ、aggregator の名前で）を足し、`removed` と allow を消す。この手順は、実際に通したことが無い。外す変更の plan が、aggregator の `forget` の1件だけであることを、昇格の前に見る |
| apply は緑だが、aggregator の source の状態が失敗か、集まる範囲が足りない | 何も集まらないか、一部だけが集まる。role が7日を超えて無効なら、Config は組織のデータを消す | `make setup-security-tooling-aggregator-check` で、状態と失敗の error code と、集まった範囲を読む（[`docs/setup/security-tooling.md`](../../docs/setup/security-tooling.md) の 3.4）。role の信頼（`aws:SourceAccount` の条件）・inline policy・boundary を確かめる。Config が条件のキーを載せないと分かったら、[security-tooling/ADR-0302](docs/adr/0302-organization-config-aggregator.md) 決定2 を改める変更を入れる（決定の変更なので、承認を得てから）。同じ変更で、信頼の文・`PLAN-SECTOOL-15` の信頼の規則・Unit Test と Rego のテストを揃える。担当と、確かめ直す期日を置く。最初の `No changes.` は、集まっていることの証明にならない |

## finding の書き出しを外している理由と戻す条件

- 書き出し先は root から呼ばず、security の workload root に無い
- 知られている故障の形: 使うリージョンのどちらでも、書き出し先の作成（`CreatePublishingDestination`）が `BadRequestException` を文言なしで返す。GuardDuty の主体による保管庫の `GetBucketLocation` は通り、鍵の操作には至らない
- 原因の候補（どれかは確定していない）
  - [security-tooling/ADR-0104](docs/adr/0104-guardduty-finding-export.md) の公式推奨からの逸脱2つ（書き出しの前に folder を作らないこと、設定する主体に `s3:GetBucketLocation`・`s3:PutObject` を与えないこと）
  - Object Lock の既定の保持を持つ保管庫への書き込み（Amazon S3 User Guide は、保持の掛かる upload に `Content-MD5` か checksum の header を求める。同じ保管庫への Config の確かめの書き込みは受け付けられない。audit-evidence/ADR-0106）
- 呼ばない間も残すもの: 内部 module `internal/finding-export` とその Unit Test、人の入口 `make setup-security-tooling-export-check`（呼び出しが無い間は、アカウントと組織と共有の ID の一覧を読んだ後、宣言の読みで誤りとして止まり、GuardDuty は呼ばない）、security の CI の role の書き出し先の権限（`deployment-identity`）、log-archive の GuardDuty の受けの Bucket と、その Bucket Policy と証跡の鍵の Key Policy の GuardDuty の文（`writers.guardduty`）
- 戻す条件: 原因を確かめ、保管庫の Bucket Policy を弱めずに書ける宛先（Config と同じ受けの Bucket と複製の形。audit-evidence/ADR-0106）を log-archive へ当てた後に、宛先をそこへ向けて呼び出しを戻す。宛先を変えるので、ADR-0104 の改定を伴う

## Macie のメンバーを入口で足す理由

- 既に在るメンバーアカウントは、組織の設定の `auto_enable` では Macie のメンバーにならない。委任管理者がメンバーとして足す（Macie User Guide）
- AWS Provider の `aws_macie2_member` は `email` を必須かつ置換の引数に持ち、読み取りで `GetMember` の `email` を state へ写す。Amazon Macie API Reference は、AWS Organizations で関連づけたアカウントの `email` を null と書く。宣言の値と読み戻した値が合わず、plan が置換（`DeleteMember` と `CreateMember`）を出し続ける（hashicorp/terraform-provider-aws#26218）
- 置換を止めるには `email` を `lifecycle.ignore_changes` に置くことになり、[repository-wide/ADR-0601](../../docs/adr/0601-change-delivery-path.md) が `ignore_changes` に置ける組を限る一覧の外になる
- そのため Terraform はメンバーを持たず、security の CI の role に `CreateMember` を与えない。所有者が `make setup-security-tooling-macie-members`（`docs/setup/security-tooling.md` の 3.7）で1回足す。相手は共有のアカウントの ID の一覧の security のほかのすべてで、メールは管理アカウントの資格情報で組織のアカウントの一覧から読む。組織に新しく加わるアカウントは、組織の設定の `auto_enable` が覆う
- メンバーの状態は state にも drift の検出にも載らない。`make setup-security-tooling-macie-check` が、使うリージョンごとにすべての組が `Enabled` であることを見る

## 保証しないもの

- CloudWatch Logs の取り込みの料金。量は trail を置いてから、Log Group の `IncomingBytes` で確かめる
- 通知の速さ。CloudTrail から CloudWatch Logs への配送は平均で約5分遅れ、保証は無い（[security-tooling/ADR-0102](docs/adr/0102-break-glass-and-root-usage-alarms.md)「意図的に捨てるもの」）
- break-glass の user のサインインの失敗。失敗の `ConsoleLogin` は `userIdentity.arn` を持たないので、filter に当たらない
- break-glass の role でない role へのコンソールの切り替えと引き受け。通知は path `/break-glass/` の role に限る
- trail が配信先へ実際に届くこと（実環境の観測）
- 検知を止める操作の拒否が守らないもの（管理アカウントの主体、service-linked role、security の CI の apply の role の誤用、アカウント単位の CloudWatch Logs の policy、鍵の文の実環境での確かめ、trail の Log Group の鍵の rotation の無効化と grant の作成、GuardDuty の finding の書き出し先の作成・変更・削除）。一覧は [security-tooling/ADR-0201](docs/adr/0201-detection-stop-denied-by-scp.md) の保証範囲が持つ
- GuardDuty の finding の通知について: GuardDuty が有効であること、provider の region のほかのリージョンの finding の通知、EventBridge が dead-letter queue へ書けること、alarm の通知が人に届くこと（alarm は finding と同じ Topic に依る）、Topic が受け取った後の配送、経路が壊れていた間の通知の送り直し、通知がちょうど1回届くこと。一覧は [security-tooling/ADR-0103](docs/adr/0103-guardduty-finding-notification.md) の保証範囲が持つ
- GuardDuty の finding が保管庫へ書き出されること。書き出しを外している間、このユースケースは書き出し先を置かない
- Config の aggregator について: 委任管理者から、いまの登録のまま作れること、Config が role を引き受けられること、集まるアカウントとリージョンの範囲、集めたデータが残ること、`deny-detection-stop` を Security の OU に付けるまでの間に、security のほかの主体が role と aggregator を変えないこと。一覧は [security-tooling/ADR-0302](docs/adr/0302-organization-config-aggregator.md) の保証範囲が持つ
- IAM Access Analyzer の組織の analyzer について: 組織の各アカウントの資源の外部アクセスが finding になること、使うリージョンの外の資源の外部アクセス（そのリージョンには組織の analyzer を置かない）、finding が人に知らされること（通知は置かない）。一覧は [security-tooling/ADR-0303](docs/adr/0303-organization-access-analyzer.md) の保証範囲が持つ
- `audit-evidence` の trail の名前と、このユースケースの trail の名前の一致。両側を `<project>-organization` に固定するテストはそれぞれに在るが、2つの root の plan を突き合わせる検査は無い
- Macie について: 組織の設定が新しいアカウントで Macie を有効にすること、既に在るメンバーアカウントがメンバーであり続けること（入口で足した後は、確かめの入口だけが見る）、メンバーの Bucket の監視が動くこと、自動の機微データ検出が `ENABLED`・`ALL` であり続けること（確かめの入口を打ったときだけ分かる）、自動の機微データ検出が鍵の外の object を実際に検査すること、Macie の料金。一覧は [security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md) の保証範囲が持つ

## 公式実装の参照（[ADR-0206](../../docs/adr/0206-official-implementations-as-reference.md) 決定7・8）

参照日: 2026-12-03

- 参照した一次資料: [AWS SRA の Security Tooling のアカウント](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/security-tooling.html)、CloudTrail User Guide（[Organization trails](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html)、[Prepare for creating a trail for your organization](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-an-organizational-trail-prepare.html)、[Delegated administrator](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-delegated-administrator.html)、[Role policy document for CloudTrail to use CloudWatch Logs](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-required-policy-for-cloudwatch-logs.html)、[Concepts](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html)、[AWS console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)）、[CloudWatch Logs User Guide の KMS による暗号化](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html)、[IAM User Guide の CloudTrail との統合](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)、Amazon EventBridge User Guide（[CloudTrail の事象](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html)、[リージョン越え](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-cross-region.html)）、[Amazon SNS の鍵の管理](https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html)、[Security Hub の CloudTrail の control](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudtrail-controls.html)・[CloudWatch の control](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html)、[Service Authorization Reference の AWS KMS](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awskeymanagementservice.html)、hashicorp/terraform-provider-aws#51505
- AWS Provider 6.73.0（このリポジトリの lock の版）の `aws_cloudtrail` の schema と `internal/service/cloudtrail/trail.go`（作成・読み取り・更新で呼ぶ API）
- GuardDuty の finding の通知（参照日: 2026-12-08）: GuardDuty User Guide（[Processing GuardDuty findings with Amazon EventBridge](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_eventbridge.html)、[Getting started with GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_settingup.html)）、Amazon EventBridge User Guide（[Using dead-letter queues to process undelivered events](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-rule-dlq.html)、[Troubleshooting Amazon EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-troubleshooting.html)、[Monitoring Amazon EventBridge](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-monitoring.html)）、Amazon SQS Developer Guide（[Key management](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-key-management.html)）。AWS Provider 6.73.0 の `aws_cloudwatch_event_rule`・`aws_cloudwatch_event_target`・`aws_sqs_queue`・`aws_sqs_queue_policy`・`aws_cloudwatch_metric_alarm` の schema（`terraform validate` で引数の名前を確かめた）
- AWS Config のルールと conformance pack（参照日: 2026-12-08）: [AWS SRA の Security Tooling のアカウント](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/security-tooling.html)と、[その checklist](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/checklist.html)、AWS Config の FAQ
- GuardDuty の有効化（参照日: 2026-12-09・11）: AWS Organizations User Guide（[Amazon GuardDuty policies](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_guardduty.html)、[GuardDuty policy syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_guardduty_syntax.html)）、GuardDuty User Guide（[Managing accounts using organization policies](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-organization-policies.html)、[How organization policies work](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-organization-policies-how-it-works.html)）、GuardDuty API Reference（[GetDetector](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetDetector.html)、[DetectorFeatureConfigurationResult](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DetectorFeatureConfigurationResult.html)）、[AWS SRA の checklist](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/checklist.html) の Amazon GuardDuty の行、[Amazon GuardDuty pricing](https://aws.amazon.com/guardduty/pricing/)
- Inspector の有効化（参照日: 2026-12-09）: AWS Organizations User Guide（[Amazon Inspector policies](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_inspector.html)、[Amazon Inspector policy syntax and examples](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_inspector_syntax.html)）、Amazon Inspector User Guide（[Managing multiple accounts in Amazon Inspector with AWS Organizations](https://docs.aws.amazon.com/inspector/latest/user/managing-multiple-accounts.html)、[Understanding the delegated administrator account and member account in Amazon Inspector](https://docs.aws.amazon.com/inspector/latest/user/admin-member-relationship.html)、[Regions and endpoints](https://docs.aws.amazon.com/inspector/latest/user/inspector_regions.html)）、[AWS SRA の checklist](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/checklist.html) の Amazon Inspector の行
- GuardDuty の finding の書き出し（参照日: 2026-12-10）: GuardDuty User Guide（[Exporting generated findings to Amazon S3](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_exportfindings.html)）、GuardDuty API Reference（[CreatePublishingDestination](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_CreatePublishingDestination.html)、[DescribePublishingDestination](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DescribePublishingDestination.html)）、[Service Authorization Reference の Amazon GuardDuty](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonguardduty.html)、[AWS SRA の Security Tooling のアカウント](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/security-tooling.html)と[その checklist](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/checklist.html)。AWS Provider 6.73.0 の `internal/service/guardduty/publishing_destination.go`（作成の後に状態が `PUBLISHING` になるまで5分待つ。Read は tag を Describe の応答から取る）と `detector_data_source.go`（ListDetectors と GetDetector）
- Config の組織の aggregator（参照日: 2026-12-08・09）: [AWS SRA の Security Tooling のアカウント](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/security-tooling.html)と、[その checklist](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/checklist.html)、AWS Config Developer Guide（[aggregator を作る](https://docs.aws.amazon.com/config/latest/developerguide/aggregated-create.html)、[集約の困ったとき](https://docs.aws.amazon.com/config/latest/developerguide/aggregate-data-troubleshooting.html)）、AWS Config API Reference の `PutConfigurationAggregator`、[AWS managed policy reference の `AWSConfigRoleForOrganizations`](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSConfigRoleForOrganizations.html)、[Service Authorization Reference の AWS Config](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsconfig.html)。AWS Provider 6.73.0 の `aws_config_configuration_aggregator` の文書と `internal/service/configservice/configuration_aggregator.go`（作成と更新は Put の後に Describe。`name` の変更と、source の block を無い状態から足す変更（組織の source とアカウントの source の切り替え）が置換になる。再試行と待ちは無い）
- Macie（参照日: 2026-12-11）: Amazon Macie User Guide（[Managing multiple accounts with AWS Organizations](https://docs.aws.amazon.com/macie/latest/user/accounts-mgmt-ao.html)、[Administering accounts in an organization](https://docs.aws.amazon.com/macie/latest/user/accounts-mgmt-ao-administer.html)）、Amazon Macie API Reference（[Members](https://docs.aws.amazon.com/macie/latest/APIReference/members.html)、[Members id](https://docs.aws.amazon.com/macie/latest/APIReference/members-id.html)、[Admin configuration](https://docs.aws.amazon.com/macie/latest/APIReference/admin-configuration.html)、[Automated discovery configuration](https://docs.aws.amazon.com/macie/latest/APIReference/automated-discovery-configuration.html)）、自動の機微データ検出の Amazon Macie User Guide（参照日: 2026-12-12。[Enabling automated sensitive data discovery](https://docs.aws.amazon.com/macie/latest/user/discovery-asdd-account-enable.html)、[Configuring settings for automated sensitive data discovery](https://docs.aws.amazon.com/macie/latest/user/discovery-asdd-account-configure.html)、[Analyzing encrypted Amazon S3 objects](https://docs.aws.amazon.com/macie/latest/user/discovery-supported-encryption-types.html)）、[AWS SRA の Security Tooling のアカウント](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/security-tooling.html)。AWS Provider 6.73.0 の `internal/service/macie2/organization_configuration.go`（作成と更新は `UpdateOrganizationConfiguration`、読み取りは `DescribeOrganizationConfiguration`、削除は何もしない）、`account.go`（作成は `EnableMacie`、読み取りは `GetMacieSession`、更新は `UpdateMacieSession`、削除は `DisableMacie`。import は ID をそのまま渡す）、`member.go`（`email` は必須で置換の引数。読み取りが `GetMember` の `email` と、関係の状態から `invite` と `status` を写す）。hashicorp/terraform-provider-aws#26218・#26219
- IAM Access Analyzer の組織の analyzer（参照日: 2026-12-12）: IAM User Guide（[What is IAM Access Analyzer?](https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html)、[Getting started](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-getting-started.html)、[Create an external access analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-create-external.html)、[Delegated administrator for IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-delegated-administrator.html)、[Add a delegated administrator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-delegated-administrator-add.html)、[Using service-linked roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-using-service-linked-roles.html)、[AWS managed policies の `IAMAccessAnalyzerFullAccess`](https://docs.aws.amazon.com/IAM/latest/UserGuide/security-iam-awsmanpol.html)）、IAM Access Analyzer API Reference（[CreateAnalyzer](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CreateAnalyzer.html)、[AnalyzerSummary](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_AnalyzerSummary.html)）、[Service Authorization Reference の IAM Access Analyzer](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsiamaccessanalyzer.html)、[IAM Access Analyzer の料金](https://aws.amazon.com/iam/access-analyzer/pricing/)。AWS Provider 6.73.0 の `internal/service/accessanalyzer/analyzer.go`（作成は `CreateAnalyzer`。組織の作成は、文言 "You must create an organization" の `ValidationException` を最大10分再試行する。読み取りは `GetAnalyzer` で、tag もその応答から取る。更新は tag だけ。削除は `DeleteAnalyzer`。`analyzer_name`・`type`・`configuration` は置換の引数）と `service_package_gen.go`（Provider の `region` の引数を受ける）

採用した知見:

- 組織の trail を CloudTrail の委任管理者から管理する（SRA）。所有者は管理アカウントのまま（CloudTrail User Guide）
- 管理イベントの読み書きを記録する multi-region の trail（Security Hub CloudTrail.1）、保管時の暗号化（CloudTrail.2）、log file validation（CloudTrail.4）、CloudWatch Logs との統合（CloudTrail.5）。Log Group の保持は365日以上（CloudWatch.16）、鍵の rotation（KMS.4）
- customer managed key で暗号化した Log Group へ書く主体に鍵の権限を与える（CloudWatch Logs User Guide の Step 3）。Key Policy が role を名指し、`kms:ViaService` と Log Group の暗号化コンテキストで限る
- 組織の trail を作る主体の最小権限のうち、組織と CloudTrail の service-linked role の読み（CloudTrail User Guide「Prepare for creating a trail for your organization」）
- Log Group ごとに別の鍵（CloudWatch Logs User Guide）
- root の使用の metric filter と alarm（Security Hub CloudWatch.1。#610）
- 組織の aggregator を委任管理者（Security Tooling）に置き、すべてのリージョンを集める（SRA と、その checklist）。Config に、組織の読み取りの role を渡す。権限は、CLI の手順が示す4つの Action（Config Developer Guide）
- GuardDuty の finding を EventBridge の rule で SNS の Topic へ送る形と、event pattern（`source` と `detail-type`）（GuardDuty User Guide）
- GuardDuty の finding を、委任管理者の detector からリージョンごとに、Log Archive のアカウントの Bucket と customer managed key へ書き出す（SRA と、その checklist。GuardDuty User Guide）。同じ Bucket と鍵の組を、どのリージョンの書き出しにも使う（同 User Guide）
- target の dead-letter queue を、rule と同じリージョンの標準の queue に置き、queue policy で要求元を rule の ARN に限る（EventBridge User Guide）
- 暗号化した queue には顧客管理の鍵を使い、EventBridge に `kms:Decrypt`・`kms:GenerateDataKey` を許す（EventBridge User Guide「Troubleshooting」）。サービスの主体の文を `aws:SourceArn` か `aws:SourceAccount` で限る（SQS Developer Guide）
- Macie の委任管理者を security に置き、組織の設定で新しいアカウントを自動で有効にする（Macie User Guide、SRA）。委任管理者の指定が security の Macie を有効にするので、session は作らずに取り込む（Macie User Guide）
- 既に在る組織のアカウントを、委任管理者が招待なしに `CreateMember` でメンバーにする（Macie User Guide "The member account doesn't receive an invitation or other notification"）
- 組織の外部アクセスの analyzer を委任管理者が作り、使うリージョンのそれぞれに1つずつ置く（IAM User Guide「What is IAM Access Analyzer?」の "To monitor all resources in your AWS environment, you must create an external access analyzer to enable IAM Access Analyzer in each Region where you're using supported AWS resources."、「Delegated administrator」）。外部アクセスの analyzer は追加の料金が掛からない（料金の頁）
- 組織の analyzer の作成は `CreateAnalyzer` だけを呼び、読み取りは `GetAnalyzer` で tag も読む（Provider 6.73.0）。security の CI の role に、作成と読み取りの2つを、使うリージョンの analyzer の ARN に限って与える
- Inspector の scan type の有効・無効を Organizations の policy で配り、scan の設定と finding を委任管理者に残す（Inspector User Guide の2つの方式の分担）。EC2・ECR・Lambda standard を集合のすべてのリージョンで、Lambda code を提供の在るリージョンで有効にする（AWS SRA の checklist）。policy の key と、Lambda code を Lambda standard の中に書く形（Organizations User Guide の syntax の頁）

採用しなかった知見と理由:

- Amazon EventBridge の rule による通知: リージョンごとの rule と role と、`ops-notification` の鍵の契約の変更が要り、opt-in のリージョンが漏れる（[security-tooling/ADR-0102](docs/adr/0102-break-glass-and-root-usage-alarms.md)）
- Security Hub CloudWatch.2-14 の metric filter と alarm: [security-tooling/ADR-0102](docs/adr/0102-break-glass-and-root-usage-alarms.md) の「公式推奨からの逸脱」
- GuardDuty の finding の通知を、見張るリージョンごとに置くこと: [security-tooling/ADR-0103](docs/adr/0103-guardduty-finding-notification.md) の「公式推奨からの逸脱」
- 共通の組織の Config のルールと、conformance pack の一様な配布（SRA と、その checklist）: [security-tooling/ADR-0301](docs/adr/0301-no-organization-config-rules.md) の「公式推奨からの逸脱」
- aggregator の role に AWS の managed policy `AWSConfigRoleForOrganizations` を付けること（Config Developer Guide のコンソールの手順）と、同じ4つの Action の customer managed policy を作って付けること（同 CLI の手順）: 同じ4つの Action を inline policy に持つ。AWS の managed policy は使わず（[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定10）、security の CI の apply の role は policy を付ける権限を持たない（[security-tooling/ADR-0302](docs/adr/0302-organization-config-aggregator.md) 決定3）
- aggregator の role の信頼の例（条件を持たない。Config Developer Guide の CLI の例と、Provider の例）: 信頼を `aws:SourceAccount` でこのアカウントに限る。Config がこのキーを載せることは、文書で決まらない（同 決定2）
- Provider の文書の「組織の source は管理アカウントでサインインして作る」: AWS の API リファレンスは委任管理者を認める。AWS の文書に従う
- Code Security と AMI の scan、提供の無いリージョンの Lambda code scanning（AWS SRA の checklist）: [security-tooling/ADR-0401](docs/adr/0401-inspector-scan-types-by-organizations-policy.md) の「公式推奨からの逸脱」
- 委任管理者の組織の設定（新しいアカウントの自動の有効化）だけで有効にする方式: [security-tooling/ADR-0401](docs/adr/0401-inspector-scan-types-by-organizations-policy.md) の案A・案B
- `ALL_SUPPORTED` で書くこと（syntax の頁）: 委任管理者の指定の無いリージョンと、将来のリージョンまで宣言する（organization-baseline/ADR-0101 決定13）
- EventBridge の鍵の文の例（Condition を持たない）: 要求元を限らない Allow は `PLAN-KMS-05` が拒む。アカウントで限る文と、rule と queue の ARN で限る文の2つを置く。EventBridge がどちらのキーを載せるかは文書で決まらない
- GuardDuty の書き出しの前に folder を作ることと、書き出しを設定する主体に `s3:GetBucketLocation`・`s3:PutObject` を与えること（GuardDuty User Guide）: [security-tooling/ADR-0104](docs/adr/0104-guardduty-finding-export.md) の「公式推奨からの逸脱」
- dead-letter queue の送り直し（Lambda か SQS の消費者）: どちらも message を消す。SCP と CI の role の権限が、message の削除を持たない
- CloudTrail の role の例の log stream の名前（`<account>_CloudTrail_<region>*` と `<o-id>_*`）: 委任管理者の配置での名前が文書に無い。Log Group 1つの `log-stream:*` に限る。名前が分かったら、その形に狭める
- CloudTrail が引き受ける role の信頼の `aws:SourceArn`・`aws:SourceAccount` の条件: 公式の role の例と SRA は条件を持たず、委任管理者の配置で渡る値が文書に無い。ほかの service role（`ops-notification` の心拍、`modules/vpc` の flow logs）は条件を持つ。値が分かったら足す
- 管理アカウントを Macie のメンバーにすること、Macie の service-linked role に証跡と state の鍵の復号を許すこと（SRA）: [security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md) の「公式推奨からの逸脱」
- 既に在るメンバーアカウントを、Terraform（`aws_macie2_member`）で Macie のメンバーにすること: [Macie のメンバーを入口で足す理由](#macie-のメンバーを入口で足す理由)
- 組織の analyzer を作る主体に Organizations の読み取り（`IAMAccessAnalyzerFullAccess` の Organizations の文）と `iam:CreateServiceLinkedRole` を与えること: managed policy の説明は、Organizations の読み取りを組織の finding を見るためのものとし、Service Authorization Reference は `CreateAnalyzer` の依存の Action を挙げない。security の apply の role は、`account-baseline` の分として Access Analyzer の service-linked role の作成の権限を持つ（2つの analyzer の作成の順は決まっていない）。apply が拒まれたら、CloudTrail で確かめてから足す（[失敗の表](#失敗の表)）
- 組織の内部アクセスの analyzer と未使用のアクセスの analyzer（IAM User Guide）: 課金される。[security-tooling/ADR-0303](docs/adr/0303-organization-access-analyzer.md) の「範囲に入れないもの」
- 組織の analyzer を、組織のすべてのリージョンに置くこと: 全リージョンへの配置は採らない。組織の analyzer は使うリージョンに置く。リージョン外への要求には SCP の例外があり、その外の資源の外部アクセスは監視対象外とする（[security-tooling/ADR-0303](docs/adr/0303-organization-access-analyzer.md)）
- trail の `kms_key_id` に alias の ARN を渡すこと（API は受ける）: CloudTrail は key の ARN を返すので、plan に差分が残り続ける
- provider の文書の「`is_organization_trail` は管理アカウントでだけ作れる」: AWS の文書（Delegated administrator）は委任管理者からの作成を認める。AWS の文書に従う
- 組織の trail を作る主体の最小権限のうち4つ（信頼アクセスの有効化と無効化、service-linked role の作成、S3 の暗号化の設定）: deployment-identity/ADR-0201 の「公式推奨からの逸脱」

## 公式推奨からの逸脱（[ADR-0207](../../docs/adr/0207-default-value-policy.md) 決定11）

Inspector の Code Security の scan と、提供の無いリージョンの Lambda code scanning（AWS SRA の checklist）から外れる記録は、[security-tooling/ADR-0401](docs/adr/0401-inspector-scan-types-by-organizations-policy.md) の「公式推奨からの逸脱」が持つ。

- 外れる推奨: Security Hub CloudTrail.9（CloudTrail の trail に tag を付ける）
- 外れる理由: tag は共通の単一入力でだけ付ける（[ADR-0204](../../docs/adr/0204-no-generic-escape-hatch.md) 決定5）。その入力はまだ配線されていない。security の apply の role は `cloudtrail:AddTags` を持たない（deployment-identity/ADR-0201 決定18）
- 影響: tag による費用の配分と、tag を条件にする権限の制御ができない。security と availability への影響は無い
- 代替案: このユースケースに tag の入力を足す案。共通の単一入力の外で tag を付けることになり、採らない
- 見直し条件: tag の単一入力が配線されたとき

GuardDuty の finding の通知を、provider の region の1リージョンにだけ置くこと（GuardDuty User Guide は、通知の設定を、見張るリージョンごとに繰り返すと書く）の記録は、[security-tooling/ADR-0103](docs/adr/0103-guardduty-finding-notification.md) の「公式推奨からの逸脱」が持つ。

AWS Config の組織のルールと conformance pack を配らないこと（SRA は、共通の組織のルールを委任管理者から配ることを、checklist は conformance pack を一様に配ることを SHOULD とする）の記録は、[security-tooling/ADR-0301](docs/adr/0301-no-organization-config-rules.md) の「公式推奨からの逸脱」が持つ。

管理アカウントを Macie のメンバーにすること、Macie の service-linked role に state・出力・証跡の鍵の復号を許すこと（AWS SRA）から外れる記録は、[security-tooling/ADR-0403](docs/adr/0403-macie-organization-configuration.md) の「公式推奨からの逸脱」が持つ。
