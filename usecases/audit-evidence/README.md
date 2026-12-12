# audit-evidence

組織の監査の証跡（組織の trail と AWS Config の配信と GuardDuty の finding の書き出し）を、改変できない形で保管するユースケース。ログ保管（log-archive）のアカウントに、Object Lock を掛けた S3 Bucket（保管庫）と、証跡を暗号化する鍵と、Bucket の S3 サーバーアクセスログの受け口を1組だけ持つ。Config の配信と GuardDuty の finding の書き出しは、書き手ごとの Object Lock を持たない受けの Bucket で受け、同じリージョンの複製で保管庫へ運ぶ（[audit-evidence/ADR-0001](docs/adr/0001-log-archive-placement.md)・[ADR-0106](docs/adr/0106-config-landing-bucket-and-replication.md)）。**experimental** であり、昇格と削除の条件は同 ADR が持つ。

## 解決する問題

記録される側の主体（管理アカウントを含む）が、自分の記録を消すことも、鍵を止めて読めなくすることもできない場所に、証跡を保持の期間のあいだ残す（[`docs/v1.0-plan/scope.md`](../../docs/v1.0-plan/scope.md) 第10.1節）。書き手は AWS のサービスだけで、人と CI の主体は object を書かず、消さず、保持を変えない（[audit-evidence/ADR-0102](docs/adr/0102-archive-bucket-policy.md)）。

## 実行形態とネットワーク境界

- AWS の上で動く処理は無い。組織の trail は AWS のサービスとして保管庫に書き、Config と GuardDuty はそれぞれの受けの Bucket に書く。受けの Bucket から保管庫へは S3 の複製が、このユースケースの受けの Bucket ごとの複製の role で書く。GuardDuty の受けの Bucket の folder は、log-archive の CI の apply の role が Terraform で書く
- 外への egress は無い。Bucket は Public Access Block の4項目をすべて有効にし、ACL を無効にする（`BucketOwnerEnforced`）
- TLS でない要求は、Bucket Policy の Deny で拒否する
- サーバーアクセスログは CloudWatch Logs の配送で同じアカウントの Log Group へ送る（[audit-evidence/ADR-0104](docs/adr/0104-server-access-logs-to-cloudwatch.md)）

## 公開契約

| 入力 | 型 | 意味 |
| --- | --- | --- |
| `project` | `string`（英小文字と数字） | 名前の先頭に置くプロジェクトの token |
| `env` | `log-archive` / `sandbox` | 置くアカウントの env の token。log-archive は保持を COMPLIANCE で、sandbox は GOVERNANCE の1日で掛け、sandbox だけ destroy で object を消す（[audit-evidence/ADR-0101](docs/adr/0101-object-lock-retention.md)） |
| `retention_days` | `number`（365 以上 3653 以下の整数、既定値なし） | 証跡の各版をロックし、その後に失効させるまでの日数。log-archive では誰も短縮できない。sandbox では使わない |
| `writers` | `object({ cloudtrail_organization_trail = object({ trail_name, owner_account_id, creator_account_id, organization_id, region }), config_source_accounts = optional(set(string), []), guardduty = optional(object({ account_id, detectors = map(string) })) })` | 書き手。`cloudtrail_organization_trail` は組織の trail の名前・所有する管理アカウントの ID・trail を作るアカウントの ID・組織の ID・リージョンである。`creator_account_id` は trail を作るアカウント（委任管理者から作るときは委任管理者のアカウント）。そのアカウントの root に alias の ARN からの DescribeKey を許す。`config_source_accounts` は Config が配信するアカウントの ID で、1件以上のとき受けの Bucket と複製を置く。`guardduty` は finding を書き出す GuardDuty の委任管理者のアカウントの ID と、リージョンの名前から detector の ID への1件以上の map で、渡すと GuardDuty の受けの Bucket と複製を置き、その Bucket の `AWSLogs/<account_id>/GuardDuty/` への書き込みと鍵の暗号化を、その detector の ARN の完全一致で許し、GuardDuty の書き込みを証跡の鍵の SSE-KMS に限り、リージョンごとの folder（`AWSLogs/<account_id>/GuardDuty/<リージョン>/`）を置く。リージョンは既定で有効なもの（`modules/default-regions`）だけを受け、opt-in のリージョンは plan で落ちる（GuardDuty User Guide「Exporting generated findings to Amazon S3」は、opt-in のリージョンの GuardDuty の文の principal を Regional の endpoint にすると書き、module はそれを組まない）。証跡の鍵の ARN が GuardDuty の受けの Bucket の Bucket Policy に入るので、鍵を作る apply より後で渡す（鍵と同じ plan では Bucket Policy が plan で決まらず、`PLAN-AUDIT-07` が落ちる）。Bucket Policy と鍵の Key Policy の文は module が組む（[audit-evidence/ADR-0102](docs/adr/0102-archive-bucket-policy.md)・[ADR-0201](docs/adr/0201-archive-key-cross-account-services.md)） |
| `access_log_retention_days` | `number`（365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653） | サーバーアクセスログの Log Group の保持日数 |
| `notify_topic_arn` | `string`（SNS の Topic の ARN） | 配信の途絶の alarm と複製の alarm の通知先（`ops-notification` の Topic）。Bucket と同じアカウントとリージョンでなければ plan で落ちる（[audit-evidence/ADR-0301](docs/adr/0301-delivery-stall-alarm.md)・[audit-evidence/ADR-0106](docs/adr/0106-config-landing-bucket-and-replication.md)） |
| `permissions_boundary_arn` | `string`（customer managed policy の ARN） | 複製の role と Batch Replication の role に付ける permissions boundary。`deployment-identity` の `permissions_boundary_arns["audit-evidence"]`（`env` が `log-archive` の identity root だけが返す）。同じアカウントの policy でなければ plan で落ちる |
| `audit_reader_account_id` | `string`（12 桁のアカウントの ID）。既定は `null` | 証跡を読む調査用の role（`<project>-security-sec-audit-reader`。`security-tooling` の公開契約）を持つ security のアカウントの ID。role の ARN を名前から組み、保管庫の Bucket Policy に一覧と `AWSLogs/` の下の読み取りの2文を、証跡の鍵の Key Policy に S3 を経た `kms:Decrypt` の1文を、その ARN の完全一致で置く（[audit-evidence/ADR-0102](docs/adr/0102-archive-bucket-policy.md) 決定2・[ADR-0201](docs/adr/0201-archive-key-cross-account-services.md) 決定6）。`null` なら、調査用の role へのアカウントをまたぐ読み取りの許可を置かない。Key Policy は在る主体しか名指せないので、security の workload root がその role を作った後で渡す。鍵のアカウントと同じアカウントは plan で落ちる |

すべての入力は既定値を持たない（`writers` の `config_source_accounts` と `guardduty` を除く）。

固定の名前。次の4つは公開契約であり、ほかのアカウントの root が名前から組んで指すので、変えるとその参照が切れる。どちらも入力と provider のアカウント・region だけから決まり、作成の plan で読める（`tests/contract.tftest.hcl`・`tests/naming.tftest.hcl`）。

| 名前 | 値 | 使う側 |
| --- | --- | --- |
| 証跡の鍵の alias | `alias/<project>-<env>-audit`（出力 `kms_alias_name`） | Config の配信元のアカウントと組織の trail を作るアカウント（鍵のアカウント自身を除く）の root。alias の ARN `arn:<partition>:kms:<region>:<log-archive のアカウント>:alias/<project>-<env>-audit` への `kms:DescribeKey` で鍵の ARN を引く（[audit-evidence/ADR-0201](docs/adr/0201-archive-key-cross-account-services.md) 決定5） |
| 保管の Bucket の名前 | `<project>-<env>-audit-<account_id>-<region>-an`（出力 `bucket_name`・`bucket_arn`） | 組織の trail の `s3_bucket_name` |
| Config の受けの Bucket の名前 | `<project>-<env>-audit-cfg-<account_id>-<region>-an`（出力 `config_bucket_name`） | Config の delivery channel の `s3_bucket_name`（Config の配信元のアカウントの root が名前から組む） |
| GuardDuty の受けの Bucket の名前 | `<project>-<env>-audit-gd-<account_id>-<region>-an`（出力 `guardduty_bucket_name`） | GuardDuty の finding の書き出し先の宛先（GuardDuty の委任管理者のアカウントの root が名前から組む） |

Bucket の完全な名前が63文字を超えると plan で落ちる。`env = log-archive`・region が `ap-northeast-1` のとき、`project` は Config の受けの Bucket を置くとき（`config_source_accounts` が1件以上）10文字まで、GuardDuty の受けの Bucket だけを置くとき11文字まで、どちらも置かないとき14文字までになる。アクセスログの Log Group と鍵の alias は `<project>-<env>-audit-access-log`、受けの Bucket の delivery source は `<project>-<env>-audit-cfg-access-log`、複製の role は `<project>-<env>-audit-cfg-replication`、Batch Replication の role は `<project>-<env>-audit-cfg-batch-replication`、複製の alarm は `<project>-<env>-audit-cfg-replication-failed`・`-delayed` である。GuardDuty の受けの Bucket の分は、同じ規則で `cfg` を `gd` に替えた名前である。

| 出力 | 使う側 |
| --- | --- |
| `bucket_name` | 組織の trail の `s3_bucket_name`。保管の Bucket Policy の値から取るので、既定の保持と Bucket Policy の後に決まる。Bucket Policy が既定の保持の後に置かれることは `make resource-order-check` が見るが、出力が Bucket Policy の値を経ることは検査しない。usecase の中の受けの Bucket の複製のルールは、同じ内部の値を宛先に受ける。名前を組んで渡す別の root の書き手（security の組織の trail）はこの順序を待たないので、[手順書](../../docs/setup/audit-evidence.md) の書き手の前の確認に従う |
| `bucket_arn` | 組織の trail の S3 data events の対象から、この Bucket を除く（記録のループを避ける）。名前から組むので plan で決まる |
| `kms_key_arn` | 組織の trail の `kms_key_id`、Config の delivery channel の `s3_kms_key_arn`。Key Policy の後に決まる。trail は `kms_key_id` にこの鍵を必ず設定する。設定しないと、Bucket の既定の暗号化が S3 の暗号化コンテキストで鍵を使い、CloudTrail の文（trail の ARN の暗号化コンテキスト）に当たらず配信が落ちる |
| `kms_alias_name` | 証跡の鍵の alias の名前（`alias/<project>-<env>-audit`）。入力だけから決まる。Config の配信元のアカウントの root が、log-archive のアカウントの alias の ARN を組むのに使う |
| `access_log_group_arn` | Bucket の S3 サーバーアクセスログの所在（`docs/v1.0-plan/scope.md` 第9.3節の、出力契約に含めるログの所在）。購読する消費者はまだ無い |
| `config_bucket_name` | Config の delivery channel の `s3_bucket_name`。Config の配信元が無いときは `null`。Bucket Policy と複製のルールの後に決まる |
| `config_batch_replication_role_arn` | 複製に失敗した Config の版を運ぶ S3 Batch Replication の job に渡す role。Config の配信元が無いときは `null` |
| `guardduty_bucket_name` | GuardDuty の finding の書き出し先の宛先。`writers.guardduty` が無いときは `null`。Bucket Policy・複製のルール・folder の後に決まる |
| `guardduty_batch_replication_role_arn` | 複製に失敗した GuardDuty の finding の版を運ぶ S3 Batch Replication の job に渡す role。`writers.guardduty` が無いときは `null` |

- ログの所在: 保管庫と2つの受けの Bucket の S3 サーバーアクセスログは `access_log_group_arn` の Log Group が持つ。Bucket への API の呼び出しの記録は組織の trail が持つ
- 基盤系アラームの通知先 Topic ARN: `notify_topic_arn` で受ける

## supported / unsupported

supported:

- 組織の trail（管理アカウントが所有する1本）の配信の保管
- AWS Config の配信の保管（受けの Bucket で受け、アカウントごとの prefix で保管庫へ複製する）
- GuardDuty の finding の書き出しの保管（委任管理者のリージョンごとの detector が GuardDuty の受けの Bucket の `AWSLogs/<委任管理者のアカウント>/GuardDuty/` へ書き、保管庫へ複製する）
- 複製に失敗した Config と GuardDuty の版を、人が S3 Batch Replication の job で保管庫へ運ぶこと（`make setup-audit-evidence-config-replication-retry`・`make setup-audit-evidence-guardduty-replication-retry`。[`docs/setup/audit-evidence.md`](../../docs/setup/audit-evidence.md)）
- log-archive での COMPLIANCE の保持と、sandbox での GOVERNANCE の1日の保持
- Bucket の S3 サーバーアクセスログの CloudWatch Logs への配送
- 配信の途絶の通知

unsupported:

| 要求 | 理由 |
| --- | --- |
| log-archive と sandbox 以外のアカウントに置く | [audit-evidence/ADR-0001](docs/adr/0001-log-archive-placement.md) |
| 組織で複数の保管庫（複数の Bucket、複数のリージョン） | 同上 |
| リージョン間の複製 | [audit-evidence/ADR-0103](docs/adr/0103-deviations-replication-mfa-delete-notifications.md)。受けの Bucket から保管庫への同じリージョンの複製は Config の配信の経路で、DR ではない |
| 受けの Bucket の複製に S3 Replication Time Control を使うこと、Config と GuardDuty を1つの受けの Bucket で受けること | [audit-evidence/ADR-0106](docs/adr/0106-config-landing-bucket-and-replication.md) |
| storage class の移行 | 費用の最適化で一意の推奨が無く、調査の取り出しに遅延と最低保管期間が掛かる |
| legal hold と event hold | Bucket Policy が拒む（[audit-evidence/ADR-0102](docs/adr/0102-archive-bucket-policy.md)） |
| 書き手が object ごとに保持を指定すること | 既定の保持を超える指定と、別の mode の指定は Bucket Policy が拒む |
| ALB・VPC Flow Logs・CloudFront・WAF・Route 53 のログをこの Bucket へ寄せること | それぞれを出すユースケースの Log Group か Bucket が持つ（`docs/v1.0-plan/scope.md` 第9.3節）。ALB のアクセスログの宛先は SSE-S3 に限られる |
| trail と data events の selector を持つこと | 組織の trail（`security-tooling`）が持つ |
| Security Lake | v1.0 の範囲の外 |

未決:

- 調査用の role で証跡を読めることと、ほかの主体が読めないことを、実際の AWS で確かめる入口。どこも見ない。組織の trail のログ（CloudTrail が鍵で暗号化した object）と、Config・GuardDuty の replica（S3 の複製が暗号化した object）は、復号の暗号化コンテキストが別々に決まるので、分けて読む

## 所有者

| resource | 所有 |
| --- | --- |
| 受けの Bucket（Config と GuardDuty で1つずつ）と attachment、複製のルール、複製の role と Batch Replication の role、delivery source と delivery、複製の alarm、GuardDuty の folder | [`internal/landing`](internal/landing/)（書き手の種類を入力の `config_source_accounts` と `guardduty` のちょうど一方で受け、2回呼ぶ） |
| 保管の Bucket と attachment、delivery source と delivery、request metrics と alarm | [`internal/archive-bucket`](internal/archive-bucket/)（Object Lock は1つのユースケースだけが要る attachment なので、`modules/s3` ではなく Bucket ごとここに置く。[`modules/s3`](../../modules/s3/README.md)） |
| 証跡の鍵、アクセスログの鍵 | [`modules/kms`](../../modules/kms/README.md) を2回呼ぶ |
| アクセスログの Log Group、resource policy、delivery destination | [`modules/vended-log-group`](../../modules/vended-log-group/README.md) |
| 組織の trail、GuardDuty の finding の書き出し先、Config の delivery channel | このユースケースの外（`security-tooling`・`account-baseline`） |
| Bucket・鍵・配送・role の設定を変える操作の拒否 | 組織の SCP（`protect-log-vault`。中身は [audit-evidence/ADR-0105](docs/adr/0105-vault-config-changed-only-by-ci-apply.md)、付けるのは `organization-baseline`） |

## 依存するユースケースと判断 Issue

- 書き手: 組織の trail（#473、`security-tooling`）、Config（#22）、GuardDuty の finding の書き出し（#361、`security-tooling`）。trail の所有者と置き場が変わると `writers` の値が変わる
- GuardDuty の detector の ID は、ほかの値から組めないので `writers.guardduty.detectors` に値で渡す。detector が作り直されると ID が変わり、値を直して log-archive へ当てるまで、そのリージョンの書き出しは GuardDuty の受けの Bucket の Bucket Policy と Key Policy に当たらず落ちる
- 組織の trail の名前は `<project>-organization` とする（env の token を持たず、trail を作る root が管理アカウントでも security でも変わらない）。#473 はこの名前で作る。所有は管理アカウントで、`writers.cloudtrail_organization_trail` にこの名前と管理アカウントの ID を渡す。別の名前で作ると、Bucket Policy と Key Policy の `aws:SourceArn` に当たらず、直すまで trail の配信が落ちる
- 鍵を引く側（Config の配信元のアカウントと、組織の trail を作るアカウント）: その IAM は `kms:DescribeKey` を、log-archive のアカウントの provider の region の鍵の ARN の pattern（`arn:<partition>:kms:<region>:<log-archive のアカウント>:key/*`）に許し、alias の ARN（`kms_alias_name` から組む）で呼ぶ。Key Policy は `kms:RequestAlias` で alias を介した呼び出しに限るので、key ARN での呼び出しは拒まれる。alias は1つの鍵を指し続ける。鍵の置換は `PLAN-STATE-*` が CI の plan で止める
- 通知の Topic: `ops-notification`（#25）
- 証跡の読み手: security のアカウントの `security-tooling` の調査用の role（[security-tooling/ADR-0501](../security-tooling/docs/adr/0501-audit-evidence-reader-role.md)）。人がその role を引き受ける permission set は `organization-baseline` が持つ
- アカウント: log-archive のアカウント。log-archive の workload root（`env/log-archive/`）が呼ぶ
- GuardDuty の folder を書く主体: log-archive の CI の apply の role（名前 `<project>-<env>-ci-apply` は `deployment-identity` の公開契約）。folder の書き込みと読み取りの IAM の権限は `deployment-identity` が持つ

## 検証方法

| 層 | 何を確かめるか | 道具 |
| --- | --- | --- |
| Unit | env からの mode・日数・`force_destroy` の導出、Bucket の不変条件、Bucket Policy と lifecycle の文書の完全一致、delivery と alarm の値、入力の検査、受けの Bucket の設定・複製のルール・2つの role の policy・Bucket Policy・複製の alarm、Config の配信元が無いとき Config の受けの Bucket が0件であること、GuardDuty の受けの Bucket の Bucket Policy（folder を書く role の例外の対、GuardDuty の Allow 3文と Deny 2文）・folder・複製・alarm と Key Policy の文、`writers.guardduty` を渡さないときに GuardDuty の受けの Bucket とその文が無いこと、opt-in のリージョンの detector を受けないこと、保管庫が GuardDuty の文を持たず、複製を Config と GuardDuty の prefix の外で拒むこと、保管庫の Bucket Policy の読み手の2文と、Key Policy の読み手の文が、`audit_reader_account_id` から組んだ同じ role を名指すこと（渡さないときは無いこと） | `make tf-test`（`tests/`、`internal/archive-bucket/tests/`、`internal/landing/tests/`、`modules/kms/tests/`） |
| Contract | 9つの output の値と配線、固定の名前（alias と Bucket の名前の規則）が plan で決まること | `tests/contract.tftest.hcl` |
| Policy | `PLAN-AUDIT-00`-`06`（調査用の role の読み取りの2文の形と、Bucket Policy と Key Policy の読み手の一致、読み手の role が、照らす policy と独立した期待（reference は宣言の固定値、env は共有のアカウントの一覧の security）から組んだ ARN と一致すること、宣言した address と alarm、既定の保持と Bucket 全体に掛かる失効の一致、Allow の形、Deny の Action・Resource・Condition と例外の不在、Object Lock、trail と Config のアカウントの一致、GuardDuty の detector が GuardDuty の受けの Bucket の位置の読み取り・`s3:ListBucket`・書き込みと鍵の生成で一致し、どの GuardDuty の Allow も `aws:SourceArn` を持ち、Action が位置の読み取り・`s3:ListBucket`・書き込み・鍵の生成のどれか1つで、書き込みを許すときに証跡の鍵の SSE-KMS でない書き込みを拒む Deny 2文を持つこと、DescribeKey を許すアカウントが Config のアカウントを含み、ほかは1つまで、受けの Bucket が Object Lock を持たないこと、保管庫が Config と GuardDuty の Allow を持たず Config と GuardDuty の prefix の外の複製を拒むこと、受けの Bucket Policy の Allow の形、複製のルールの形）、`PLAN-AUDIT-07`（GuardDuty の受けの Bucket の Object Lock の不在、Allow の形（Principal が GuardDuty だけ、Action ごとに1文、Bucket に対する Allow の Resource が受けの Bucket の ARN）、folder を書く role の例外の対の形と folder の key、ほかの Deny が主体の例外を持たないこと、失効を 0 byte を超える object に限ること、中断した multipart upload の中止を、現行の版を失効させる規則に持たせず、大きさの filter を持つ規則に持たせないこと、複製のルールの形）、`PLAN-ALARM-01`、`PLAN-KMS-*`（宣言した Key Policy の、別のアカウントの調査用の role の S3 を経た `kms:Decrypt` の文の形（`PLAN-KMS-03`・`PLAN-KMS-12`）、宣言した鍵の外のアカウントの要求元と、`PLAN-KMS-13` の外のアカウントの DescribeKey の文の形を含む）、`PLAN-STATE-*`（Bucket・lifecycle・Object Lock の設定・鍵の削除と置換、lifecycle の失効の日数の短縮。保持の日数は失効と同じ入力から決まるので、保持の短縮はこの短縮として現れる。Object Lock の既定の保持だけを縮める変更は見ない）、`PLAN-ORG-11`（`protect-log-vault` の Action・Resource・例外。organization-baseline の reference の plan） | `make tf-policy`（reference の root の plan）。CI では log-archive の workload root の plan と apply に `plan.audit_evidence`・`plan.kms_key_policy`・`plan.resource_policy_exclusive`・`plan.metric_alarm_actions`・`plan.log_group` を掛ける |
| Static | 層の規則、型の分類、保管庫の Bucket Policy が `depends_on` に Object Lock の既定の保持の設定を持つこと（[audit-evidence/ADR-0101](docs/adr/0101-object-lock-retention.md) 決定2）、受けの Bucket の複製のルールが同じ Bucket の版管理・Public Access Block・Object Ownership・暗号化・Bucket Policy の設定を、失効のルールが複製のルールを `depends_on` に持つこと（[audit-evidence/ADR-0106](docs/adr/0106-config-landing-bucket-and-replication.md) 決定3。宣言は [`conftest/hcl/resource_order/`](../../conftest/hcl/resource_order/README.md)） | `make layer-check`、`make infra-code-gate`、`make resource-order-check` |
| 実環境の読み取り（log-archive） | 書き手の前: 保管庫の Object Lock の既定の保持、Bucket Policy の文の Sid と Effect、alarm の ALARM と3つの通知先、delivery。受けの Bucket の Object Lock の不在、Bucket Policy の文の Sid と Effect と Config の配信元ごとの文の数、複製のルール、複製の alarm の通知先。複製に失敗した版を運ぶ job の結果（`make setup-audit-evidence-config-replication-retry-check`）。管理アカウントからの alias の ARN の `DescribeKey` が通り、key の ARN では拒まれること。書き手の後: 組織の trail が配信した object の保持の mode と期限、宣言の配信元と受けの Bucket の Bucket Policy の配信の文の配信元の一致、配信元の env ごとの、Config が受けの Bucket に配信した object の在ることと、その保管庫の replica の在ることと保持の mode と期限の下限（`SINCE` を渡せば、その時刻以後の配信に限る）、複製の失敗と滞りの alarm が ALARM でないこと、配信の途絶の alarm の OK | 人が [`docs/setup/audit-evidence.md`](../../docs/setup/audit-evidence.md) の `make setup-audit-evidence-*` で行う |
| Integration（sandbox） | 下の故障モードのうち、複製が見ると書いたもの | `make ci-test-sandbox-audit-evidence`（workflow `terraform-test-sandbox.yaml` が1日1回の schedule と手動の起動で走らせる） |

複製のテストは、[ADR-0401](../../docs/adr/0401-testing-policy.md) 決定14 の既定（実行ごとに作成して破棄する）の形である。検証の fixture `tests/integration/replica/` を検証の driver（`scripts/replica-test`）が apply し、audit-evidence の検証の中身（`scripts/replica-probe-audit-evidence`）が確かめ、検証の driver が destroy し、残りを期待残存（`scripts/replica-test/expected/audit-evidence.json`）と照らす。複製は別の `project`（接頭辞 `itae`）で作り、常駐の構成物と名前・鍵・通知先を共有しない（通知先は実在しない Topic の ARN）。保管庫への書き手は、fixture が作る単独アカウントの trail（すべてのリージョンとグローバルサービスの event を記録する）で、Config は置かない。この trail は、保管庫へ配信する object を作るためだけに置き、検知に使わない。CloudWatch Logs と統合せず、配信ごとの SNS の通知も置かない。どちらも、検証の role が持たない権限（CloudTrail が引き受ける role の作成と受け渡し、SNS）を要る（Security の道具の所見は、fixture でこの理由を指して抑止する）。複製を作り消す権限は、検証の role（[deployment-identity/ADR-0201](../deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定23）が持つ。破棄の後の期待残存は2つの鍵（識別子 = 鍵の ARN、状態 `PendingDeletion`、期限 = 削除の予定日が30日後）。

mock では検出できない故障モードと、それを見るもの:

- Object Lock の Bucket の作成が account regional namespace で通ること、`object_lock_enabled` を変えたときに置換になるか —— 作成は複製の apply（Integration）。置換になるかは見ない（module が値を固定する）
- 組織の trail が Bucket Policy と Key Policy の条件（完全一致の暗号化コンテキストを含む）で配信できること —— 複製は、単独アカウントの trail の作成と、その trail が配信した object の版が保管庫に在ることを見る（Integration。配信を30秒おきに40回まで読み、届かなければ判定できないで終える）。組織の prefix の文は見ない。log-archive で人が `make setup-audit-evidence-writer-check` で
- Config がアカウントごとの文で受けの Bucket へ配信できること —— 複製は見ない（Config を置かない）。log-archive で人が同じ入口で
- 受けの Bucket から保管庫へ複製が届くこと（trust に条件を付けない複製の role と、Key Policy の Action の組で）。replica の retain-until-date の起点と所有、request metrics の `PutRequests` が replica を数えるか —— 複製は、複製のルール・2つの role・その role を名指す Key Policy の作成が通ることだけを見る（Integration）。受けの Bucket に object が流れないので、複製が届くことは見ない。log-archive で人が同じ入口で。`PutRequests` が replica を数えるかは、どこも見ない
- 複製の metrics が出て、複製の alarm が欠けた data を前の状態のまま読むこと —— 複製は alarm の作成だけを見る（Integration）。metrics と状態は、log-archive で人が同じ入口で
- S3 Batch Replication の job が、生成した manifest で `FAILED` の版を運ぶこと —— 複製は見ない。人が `make setup-audit-evidence-config-replication-retry-check`（GuardDuty の受けの Bucket は `make setup-audit-evidence-guardduty-replication-retry-check`）で、その入口が作った最新の job が `Complete` で、失敗した task が無く、運んだ版が1件以上在ることを読む。運んだ版の replica が保管庫に在ることは、入口は見ない
- 配信された object に既定の保持（mode と retain-until-date）が付くこと —— 複製は、fixture の trail が配信した版の保持が GOVERNANCE で、期限が最終更新から1日であることを見る（Integration）。COMPLIANCE・365日は、log-archive で人が同じ入口で
- 削除・サービスでない主体の書き込み・保持の延長・別の mode・hold が実 API で拒まれること —— 複製が、2つの Bucket へのサービスでない主体の書き込みと TLS でない要求（対照は https の同じ要求）、配信された版への legal hold の書き込み・保持の延長・版の削除・bypass を付けた版の削除・別の mode が、resource-based policy の明示の Deny で拒まれることを見る（Integration）。どの文が効いたかは見ない（文の Action と条件は Unit と Policy が持つ）。版を指定しない削除と、`PutObject` に hold の header を載せる経路は試さない
- lifecycle の失効が Bucket Policy の Deny に当たらず、保持の後に版と delete marker が消えること —— 見ない。保持と失効に日数が掛かり、実行ごとに作って消す複製と両立しない
- sandbox で `force_destroy` が GOVERNANCE の object を消せること（destroy する主体が `s3:BypassGovernanceRetention` を要る） —— 複製の destroy が、trail の配信した保持の中の版を残した保管庫を消せること（Integration）
- サーバーアクセスログが Log Group に届くこと —— 複製は、Log Group・配送元・配送先・配送の作成が通ることだけを見る（Integration）。届くことは、どこも見ない
- request metrics が出て、alarm が OK になること —— 複製は見ない。log-archive で人が同じ入口で
- detector が作り直されて ID が変わったとき、そのリージョンの GuardDuty の書き出しが止まること（`aws:SourceArn` を detector の ARN の完全一致で限る代償）—— どこも見ない。security の側の書き出しの設定の状態を人が読んで知り、`writers.guardduty.detectors` を直して log-archive へ当てる
- GuardDuty が、folder の在る GuardDuty の受けの Bucket へ書けること、folder が失効の filter の外で残ること —— どこも見ない。mock の plan は設定しない失効の filter の大きさにも 0 を入れるので、Unit Test は filter を区別できない（`PLAN-AUDIT-07` は実際の provider の plan で見る）。書けたかは、security の側の書き出しの設定の状態と、受けの Bucket のアクセスログと、保管庫の replica を人が読んで知る

## 保証しないもの

- sandbox の複製のテストが、Config の配信、受けの Bucket から保管庫への複製の流れ、複製の metrics、Batch Replication、組織の prefix への配信、COMPLIANCE の保持を確かめること。複製は Config を置かず、組織の trail を作れず、sandbox の保持は GOVERNANCE・1日である。log-archive の実環境の読み取りが持つ
- `object_lock_enabled` を変えたときに Bucket が置換になるか、`PutRequests` が replica を数えるか、lifecycle が保持の後に版と delete marker を消すこと、サーバーアクセスログが Log Group に届くこと。どのテストも見ない
- 複製のテストの、配送（delivery）そのものと Log Group の resource policy の残りの照合。期待残存の照合は、配送元・配送先・Log Group を数え、配送と resource policy を数えない
- 複製のテストの fixture の trail が在る間、sandbox のアカウントで Security Hub の CloudTrail.5（trail と CloudWatch Logs の統合）が FAILED にならないこと。fixture の trail は書き手のためだけに置き、CloudWatch Logs と統合しない
- 複製のテストが落ちた後の片付け。打ち切りや destroy の失敗で残った複製は、掃除の job が消さない。次の run の残存の照合が余剰として赤にし、人が消す。記録中の trail が残ると、消すまで保管庫への配信が続くことがある
- 複製のテストの、別の mode の拒否の確かめが、通ってしまったときに何も残さないこと。保管庫の Bucket Policy がその拒否を欠いていると、確かめの要求が配信された版を COMPLIANCE（期限は、その版のいまの期限のまま）に変え、その run の destroy が落ちる。確かめは、ほかの4つの拒否が効いているときだけ、最後に送る
- `PLAN-KMS-05` が、鍵の外のどのアカウントを受けてよいかを限ること。受けるアカウントは入力の値で、Policy は値の形だけを見る
- log-archive の Log Group の削除の保護を、usecase のテストが確かめること。入れ子の module の属性をテストから参照できない
- trail だけの配信の途絶を知らせること。Config の replica を `PutRequests` が数えるなら、replica が書き込んでいる間は alarm は鳴らない（数えるかは確かめていない）
- 受けの Bucket（Config と GuardDuty）の版が、保管庫へ複製される前に WORM であること。その間は多くが15分以内で、上限の SLA を持たない。Bucket Policy の Deny か複製のルールを外せる主体が、複製の前の版を消せる（[audit-evidence/ADR-0106](docs/adr/0106-config-landing-bucket-and-replication.md)）
- replica の保持の起点が source の作成の時刻であること。起点が複製の時刻なら、複製の遅れの分だけ現行の版が保持の切れる前に delete marker で隠れる。版は消えない
- `FAILED` の版が自動で保管庫へ届くこと。人が Batch Replication の job を作るまで受けの Bucket に残る。job は完了の report を保存しない
- `writers.guardduty.detectors` のリージョンを減らす変更が、そのままで apply できること。外したリージョンの folder の削除は Bucket Policy の削除の Deny に当たるので、その folder を `removed`（`destroy = false`）で管理から外す変更と一緒に当てる
- Batch Replication の role が保管庫の inventory の設定を書けないこと。`protect-log-vault` は inventory の文でその role を例外にし、その role の IAM の権限と boundary が拒む
- `writers.guardduty.detectors` のリージョンの集合が、security の側で書き出しを置くリージョンと一致すること。log-archive の root の配線のテストは、集合が使うリージョン（[ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md) 決定8）の写しの ap-northeast-1 と us-east-1 とちょうど一致することまでを見る。security の側の委任管理者の指定の集合とは突き合わせない
- GuardDuty の finding が保管庫に届くこと。書けることは確かめていない（上の故障モード）
- Config と GuardDuty が 0 byte の object を書かないこと。書けば、GuardDuty の受けの Bucket の 0 byte の object は失効しない（Config の受けの Bucket の lifecycle は変えていない）
- GuardDuty の folder を書く role（log-archive の CI の apply の role）が、folder の key のほかへ書けないこと。Bucket Policy の Deny が拒むが、その role は `protect-log-vault` の例外で Bucket Policy を書き換えられる
- 書き手が配信を始める前の静かさ。apply の後、組織の trail か Config が最初に書き込むまで、配信の途絶の alarm は ALARM のままである（遷移で1回通知する）
- 別のアカウントから alias の ARN で呼んだ `DescribeKey` に `kms:RequestAlias` が載り、Key Policy の文に当たること。どのテストも見ない。管理アカウントからの分は、人が書き手の前に `make setup-audit-evidence-describe-key-check` で確かめる

## 公式実装の参照（[ADR-0206](../../docs/adr/0206-official-implementations-as-reference.md) 決定7・8）

参照日: 2026-11-19

- AWS / HashiCorp が publisher の Registry module は見つからなかった（`https://registry.terraform.io/v1/modules/search` を `q` = `object-lock` / `cloudtrail` / `log-archive` / `audit`、`provider=aws` で引いた結果に、namespace `aws-ia`・`hashicorp`・`aws`・`aws-samples` が無い）
- 参照した一次資料: Amazon S3 User Guide の [Requirements and considerations for replication](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-requirements.html)・[What is replicated](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html)・[Setting up permissions for live replication](https://docs.aws.amazon.com/AmazonS3/latest/userguide/setting-repl-config-perm-overview.html)・[S3 Lifecycle and S3 Replication](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-and-other-bucket-config.html)・[Troubleshooting replication](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-troubleshoot.html)・[Metrics and dimensions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/metrics-dimensions.html)・[Configuring an IAM role for S3 Batch Replication](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-batch-replication-policies.html)、AWS Config Developer Guide の「Working with the delivery channel」（Object Lock の既定の保持を持つ Bucket へ配信しない）、AWS Provider 6.73.0 の `aws_s3_bucket_replication_configuration` の schema
- 参照した一次資料: [AWS SRA の Log Archive のアカウント](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/log-archive.html)、Amazon S3 User Guide（[Locking objects with Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)、[Object Lock considerations](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)、[Enabling server access logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-server-access-logging.html)）、[Service Authorization Reference の S3](https://servicereference.us-east-1.amazonaws.com/v1/s3/s3.json)（`s3:object-lock-*` の条件キー）、CloudTrail User Guide（[S3 bucket policy for CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html)、[KMS key policies for CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-kms-key-policy-for-cloudtrail.html)）、AWS Config Developer Guide の S3 Bucket と KMS key の権限、AWS KMS API Reference の [DescribeKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html)（別のアカウントの鍵は key ARN か alias ARN で指す。2026-12-02）、CloudWatch Logs API Reference の [PutDeliverySource](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutDeliverySource.html)、[Security Hub の S3 の control](https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html)・[CloudTrail の control](https://docs.aws.amazon.com/securityhub/latest/userguide/cloudtrail-controls.html)、AWS Provider 6.70.0 の `aws_s3_bucket`・`aws_s3_bucket_object_lock_configuration`・`aws_cloudwatch_log_delivery_source` の schema
- 参照した一次資料（GuardDuty の finding の書き出し。参照日: 2026-12-09）: GuardDuty User Guide の [Exporting generated findings to Amazon S3](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_exportfindings.html)、[AWS SRA の Security Tooling のアカウント](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/security-tooling.html)、GuardDuty API Reference の [GetDetector](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetDetector.html)

採用した知見:

- 専用のアカウントに改変できない保管を置く（SRA）。COMPLIANCE の既定の保持（Security Hub S3.15）
- customer managed key による SSE-KMS（SRA、Security Hub CloudTrail.2・S3.17）
- 組織の trail の書き込みの3文と、`aws:SourceArn` を管理アカウントの trail の ARN にすること（CloudTrail User Guide）
- GuardDuty の finding の書き出しを Log Archive のアカウントの中央の Bucket へ、customer managed key で暗号化して置くこと（SRA の Security Tooling のアカウント）。Bucket Policy の Allow 2文（`s3:GetBucketLocation` と `s3:PutObject`）と Key Policy の `kms:GenerateDataKey` の文を、`aws:SourceAccount` と detector の ARN の `aws:SourceArn` の完全一致で置くこと、GuardDuty の書き込みを SSE-KMS と保管庫の鍵に限る Deny 2文（Principal は GuardDuty だけなので、CloudTrail の digest の配信に当たらない）を置くこと（GuardDuty User Guide「Exporting generated findings to Amazon S3」）。この例の外で、GuardDuty が書き出し先の作成のときに打つ `HeadBucket` のため、Bucket Policy に `s3:ListBucket` の Allow 1文を同じ条件で足す（audit-evidence/ADR-0102 の公式推奨からの逸脱）
- 既定の保持の変更と、保持の上限は Bucket Policy の Deny で縛る（S3 User Guide「Object Lock considerations」の例）
- 複製は複製元と複製先の版管理を要り、複製先の既定の保持が保持を持たない replica に掛かる（S3 User Guide「Requirements and considerations for replication」「What is replicated」）。複製の失敗は Batch Replication でしか運べず、未複製の版は lifecycle が失効させない
- Bucket Policy の TLS の要求（Security Hub S3.5）、Public Access Block と ACL の無効化（S3.2・S3.3・S3.8・S3.12）、版管理（S3.14）、lifecycle（S3.10・S3.13）

採用しなかった知見と理由:

- リージョン間の複製（SRA「SHOULD be replicated」、Security Hub S3.7）、MFA delete（S3.20、CIS 2.1.2）、event notification（S3.11）: [audit-evidence/ADR-0103](docs/adr/0103-deviations-replication-mfa-delete-notifications.md)
- S3 宛てのサーバーアクセスログ（S3.9、CloudTrail.7）: [audit-evidence/ADR-0104](docs/adr/0104-server-access-logs-to-cloudwatch.md)
- CloudTrail の Key Policy の暗号化コンテキストのアカウント単位の wildcard: trail の ARN の完全一致にした（[audit-evidence/ADR-0201](docs/adr/0201-archive-key-cross-account-services.md)）
- SSE-KMS 以外の書き込みを拒む Deny: CloudTrail の digest の配信が壊れる（[audit-evidence/ADR-0102](docs/adr/0102-archive-bucket-policy.md)）
- Config を保管庫へ直接配信すること: Config は Object Lock の既定の保持を持つ Bucket へ配信できない。受けの Bucket と複製にした（[audit-evidence/ADR-0106](docs/adr/0106-config-landing-bucket-and-replication.md)）
- S3 Replication Time Control と、複製の role の trust の `aws:SourceArn`・`aws:SourceAccount` の条件: 前者は窓の上限を15分の SLA にするだけで窓を閉じず、後者は S3 が渡すという記述が無い。同じアカウントでしか role を複製のルールへ渡せない（同 ADR 決定4）

## 公式推奨からの逸脱（[ADR-0207](../../docs/adr/0207-default-value-policy.md) 決定11）

| 外れる対象 | 記録 |
| --- | --- |
| Security Hub S3.7・SRA の複製、S3.20・CIS 2.1.2、S3.11 | [audit-evidence/ADR-0103](docs/adr/0103-deviations-replication-mfa-delete-notifications.md) |
| Security Hub S3.9・CloudTrail.7 | [audit-evidence/ADR-0104](docs/adr/0104-server-access-logs-to-cloudwatch.md) |
