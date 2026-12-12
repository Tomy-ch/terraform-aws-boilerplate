# ADR-0106: Config の配信と GuardDuty の finding の書き出しは、書き手ごとの受けの Bucket で受け、同じリージョンの複製で保管庫へ運ぶ

- Status: Accepted
- Date: 2026-12-03
- Scope: audit-evidence
- Related: repository-wide/ADR-0207, repository-wide/ADR-0301, audit-evidence/ADR-0101, audit-evidence/ADR-0102, audit-evidence/ADR-0103, audit-evidence/ADR-0104, audit-evidence/ADR-0105, audit-evidence/ADR-0201, audit-evidence/ADR-0301, account-baseline/ADR-0102, deployment-identity/ADR-0201

## Context

AWS Config は、Object Lock の既定の保持を有効にした Bucket への配信を受けない（AWS Config Developer Guide「Working with the delivery channel」の Considerations）。保管庫は COMPLIANCE の既定の保持を持つ（audit-evidence/ADR-0101）。管理アカウントの delivery channel の作成は、すべてのリージョンで `InsufficientDeliveryPolicyException` で落ちた。保管庫のサーバーアクセスログでは、Config の確かめの object（`ConfigWritabilityCheckFile`）の PUT がすべて `400 InvalidRequest` で、`403` は無かった。

S3 の複製は、Object Lock を持たない Bucket から Object Lock の既定の保持を持つ Bucket へ運べる。保持を持たない object の replica には、宛先の既定の保持が掛かる（Amazon S3 User Guide「What is replicated with replication configurations」）。同じアカウントの複製は、複製の role の IAM の権限で書く（同「Setting up permissions for live replication」）。S3 Lifecycle は、複製が済んでいない版（`PENDING`・`FAILED`）を失効させない。`FAILED` の版は自動で再試行されず、S3 Batch Replication でしか運べない（同「S3 Lifecycle and S3 Replication」）。

GuardDuty User Guide「Exporting generated findings to Amazon S3」は Object Lock に触れない。書き出しの前に `AWSLogs/<account>/GuardDuty/<Region>` の folder を作り、GuardDuty は folder を作らないと書き、書き出しを設定する主体に `s3:GetBucketLocation`・`s3:PutObject` を求める。保管庫はサービスでない主体の書き込みを拒むので、保管庫に folder を置けない。書き出し先の作成を再試行したのと同じ秒に、受けの Bucket の key `AWSLogs/` への 0 byte の `REST.PUT.OBJECT` が 403 だった（audit-evidence/ADR-0102 の Context）。

## Decision

1. 書き手の種類ごとに、受けの Bucket を保管庫と同じアカウントとリージョンに1つ置く。Config の受けの Bucket は `writers.config_source_accounts` が空でないときに置き、名前を `<project>-<env>-audit-cfg-<account_id>-<region>-an` とする。GuardDuty の受けの Bucket は `writers.guardduty` が在るときに置き、名前を `<project>-<env>-audit-gd-<account_id>-<region>-an` とする。名前は公開契約とする。どちらも Object Lock を持たず、versioning を有効にする。書き手の種類を1つの Bucket に混ぜないのは、名前が受けるものを表し、一方の書き手の変更が他方の宛先に触れないようにするためである。
2. 受けの Bucket の暗号化は証跡の鍵の SSE-KMS とし、Bucket Key を使わない。
3. それぞれの受けの Bucket から保管庫へ、SSE-KMS の object を同じリージョンの複製の1ルールで運ぶ。複製の filter の prefix は、Config の受けの Bucket では `AWSLogs/`、GuardDuty の受けの Bucket では `AWSLogs/<委任管理者のアカウント>/GuardDuty/` とする。GuardDuty の受けの Bucket の key `AWSLogs/` は、保管庫が複製を受ける範囲（audit-evidence/ADR-0102 決定1）と複製の role が保管庫へ書ける範囲（決定4）の外にあるため、複製の対象から外す。replica の鍵は証跡の鍵とする。delete marker を複製しない。複製の metrics を有効にし、S3 Replication Time Control を使わない。同じ受けの Bucket への他の設定要求と複製の設定要求が重なるのを避けるため、Terraform では、版管理・Public Access Block・Object Ownership・暗号化・Bucket Policy の設定の後に複製のルールを作り、複製のルールの後に失効のルール（決定5）を作る。
4. 複製の role は受けの Bucket ごとにこのユースケースが持ち、名前を `<受けの Bucket の名前の前半>-replication`（`<project>-<env>-audit-cfg-replication`・`<project>-<env>-audit-gd-replication`）とする。IAM の権限は、その受けの Bucket の読み取りと、保管庫の、その書き手の prefix（Config は `AWSLogs/<Config のアカウント>/Config/*`、GuardDuty は `AWSLogs/<委任管理者のアカウント>/GuardDuty/*`）への `s3:ReplicateObject`・`s3:ReplicateTags` だけとする。鍵の暗号操作は IAM policy に書かず、証跡の鍵の Key Policy が role を名指して許す（repository-wide/ADR-0301 決定12、audit-evidence/ADR-0201 決定1）。role には deployment-identity の boundary を付ける。trust は `s3.amazonaws.com` で、条件を付けない（Amazon S3 User Guide「Setting up permissions for live replication」の例の形）。複製のルールに role を渡すには、同じアカウントで role への `iam:PassRole` が要る。
5. 受けの Bucket の現行の版を1日で失効させ、非現行の版を1日で消し、中断した multipart upload を消し、失効の後に残る期限切れの delete marker を消す。GuardDuty の受けの Bucket では、現行の版の失効と非現行の版の削除を定めるルールを、大きさが 0 byte を超える object に限る。決定9の folder はこのルールの対象外である。key `AWSLogs/` に 0 byte の object が書き込まれた場合も、その版は現行・非現行のいずれでもこのルールの対象外であり、書き込みが繰り返し成功すれば、受けの Bucket に残る 0 byte の版は増えうる。複製が済んでいない版は S3 が失効させない。失効は複製されず、保管庫の版は残る。
6. 受けの Bucket Policy は、Principal `"*"` の Deny（TLS でない要求、サービスでない主体の `s3:PutObject`、`s3:DeleteObject`・`s3:DeleteObjectVersion`）と、その書き手の Allow だけを持つ。Config の受けの Bucket は Config の Allow（audit-evidence/ADR-0102 決定2・4 の形）を持つ。GuardDuty の受けの Bucket は GuardDuty の Allow 2文と、Principal を GuardDuty に限った Deny 2文（同 決定1・2 の形）を持つ。GuardDuty の受けの Bucket のサービスでない主体の `s3:PutObject` の Deny は、決定9 の folder の key に限って、log-archive の CI の apply の role を例外にする。Config の受けの Bucket の Deny は例外を持たない。
7. 受けの Bucket ごとに、複製の失敗（`OperationsFailedReplication` の5分の合計が1以上）と滞り（`ReplicationLatency` の最大が1時間を超える）を、audit-evidence/ADR-0301 と同じ Topic へ知らせる alarm を置く。欠けた data は `ignore` として扱う（Amazon S3 User Guide「Metrics and dimensions」）。OK への遷移は `FAILED` の版の解消を意味しない。
8. `FAILED` の版を運ぶ S3 Batch Replication の role を受けの Bucket ごとにこのユースケースが持ち、名前を `<受けの Bucket の名前の前半>-batch-replication` とする。trust は `batchoperations.s3.amazonaws.com` とする。IAM の権限は、受けの Bucket の object への `s3:InitiateReplication` と、受けの Bucket への `s3:GetReplicationConfiguration`・`s3:PutInventoryConfiguration` だけとする（Amazon S3 User Guide「Configuring an IAM role for S3 Batch Replication」の生成した manifest の例から、manifest と完了の report の Bucket の文を除いた形）。複写は複製のルールの role（決定4）が行うので、鍵の権限を持たない。role には deployment-identity の boundary を付ける。job は、複製の状態が `FAILED` の版を対象に S3 が生成する manifest を使い、manifest と完了の report を保存しない。job の作成は人の手順とし、make の入口を持つ。
9. GuardDuty の受けの Bucket に、`writers.guardduty` のリージョンごとに folder（key `AWSLogs/<委任管理者のアカウント>/GuardDuty/<Region>/`、中身は空）を置く。書くのは log-archive の CI の apply の role で、証跡の鍵の Key Policy は、その role に S3 を経た鍵の生成と復号を、その key に限って許す（`modules/kms` の S3 を経た書き込みの文）。folder は複製で保管庫にも置かれる。

## 検討した代替案

### 案A: 保管庫の既定の保持を外し、書き手が object ごとに保持を付ける

CloudTrail は object ごとの保持を付けない。trail の証跡が保持を持たなくなる。

### 案B: Config の履歴を S3 では WORM にせず、Object Lock を持たない Bucket に置いて複製しない

Config は自身の履歴を `config_history_retention_days` の日数だけ持ち、その変更は SCP `deny-baseline-stop` が拒む。S3 の写しは保管庫の保持と削除の拒否の外に置かれる。Bucket・role・alarm・鍵の型が要らない。

### 案C: Config の配信を持たない

customer managed の recorder は delivery channel が無いと記録を始められない。

### 評価

| 評価軸 | 案A | 案B | 案C | 採用案 |
| --- | --- | --- | --- | --- |
| Security | 低（trail の保持が無くなる） | 中（S3 の写しが WORM でない） | 低 | 高（受けの Bucket の間を除く） |
| Testability | 中 | 高 | 高 | 中（複製は実環境でしか見えない） |
| Contract Clarity | 低 | 高 | 低 | 高 |
| Maintainability | 中 | 高 | 高 | 中（Bucket・role・alarm・鍵の型が増える） |
| Scope Control | 低 | 高 | 低 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

Config の履歴と GuardDuty の finding が、受けの Bucket に書かれてから保管庫に複製されるまでの間に WORM であること。その間は多くが15分以内で、S3 Replication Time Control を使わないので上限の SLA を持たない（Amazon S3 User Guide「Troubleshooting replication」）。

## 保証範囲

- 保証すること: 受けの Bucket が Object Lock を持たず、versioning と証跡の鍵の SSE-KMS を持つこと。受けの Bucket ごとに複製のルールが1つで、filter の prefix が決定3の値に一致し、replica の鍵が証跡の鍵で、delete marker を複製せず、metrics が有効であること。複製の role と Batch Replication の role の IAM の権限が決定4・8 の集合に一致し、KMS の Action を持たないこと。受けの Bucket Policy の文書が決定6 に一致すること。2つの alarm の閾値・欠けた data の扱い・Topic が決定7 に一致すること。GuardDuty の受けの Bucket の Bucket Policy の文書が決定6 に一致し、Deny の例外が folder の key と log-archive の CI の apply の role に限ること。folder の object が決定9 の key と空の中身に一致すること。GuardDuty の受けの Bucket の失効のルールが 0 byte の object を除くこと
- 保証しないこと: Config が 0 byte の object を書くか。GuardDuty による key `AWSLogs/` への書き込みが成功するか、いつ何回成功するか、受けの Bucket に何版残るか
- 保証しないこと: GuardDuty が folder の在る受けの Bucket へ書けること。最初の finding の後に人が確かめる
- 保証しないこと: 複製される前に、受けの Bucket の版が消されないこと。Bucket Policy の Deny か複製のルールを外せる主体（`protect-log-vault` の例外の、log-archive の CI の apply の role）が、複製の前の版を消せる
- 保証しないこと: replica の保持の起点が source の作成の時刻であること。起点が複製の時刻なら、保管庫の lifecycle（audit-evidence/ADR-0101 決定4）が保持の切れる前に delete marker を置き、複製の遅れの分だけ現行の版が隠れる。版は消えない
- 保証しないこと: 複製が実際に届くこと。どのテストも見ない。昇格の後に人が確かめる
- 保証しないこと: `FAILED` の版が自動で保管庫へ届くこと。人が決定8 の job を作るまで、`FAILED` の版は受けの Bucket に残り、費用が掛かり続ける。job は完了の report を保存しないので、版ごとの失敗の理由は残らない
- 保証しないこと: replica の所有と、`PutRequests`（audit-evidence/ADR-0301）が replica を数えるか。どのテストも見ない

## 検証方法

- Unit Test: `internal/landing/tests/` が、2つの受けの Bucket の Bucket の設定・複製のルール・role の policy・Bucket Policy・alarm と、GuardDuty の受けの Bucket の folder を mock の apply で確かめる。`config_source_accounts` が空のとき受けの Bucket が0件であることを確かめる
- Static Analysis（`make resource-order-check`）は、`conftest/hcl/resource_order/decl.json` の宣言に従い、`internal/landing/` の HCL を検査する。複製のルールの resource の `depends_on` が版管理・Public Access Block・Object Ownership・暗号化・Bucket Policy の各 resource を直接参照し、失効のルールの resource の `depends_on` が複製のルールの resource を直接参照することを確かめる（決定3）。AWS が実際に要求を受けた順序と、要求が拒否されないことは、この検査の対象外とする。
- Policy Test: `PLAN-AUDIT-*` に、受けの Bucket が Object Lock を持たないこと、複製のルールの形、Config の突き合わせを受けの Bucket で行うことを足す。`PLAN-AUDIT-07` は、GuardDuty の受けの Bucket の Deny の例外の形、失効のルールの filter、複製の filter の prefix が `AWSLogs/<委任管理者のアカウント>/GuardDuty/` に一致することを見る
- 実環境: log-archive の workload の昇格の後、受けの Bucket と複製のルールが在ることを、admin の workload の昇格の後、受けの Bucket に Config の object が届き、保管庫に replica が在ること（trust に条件を付けない形と鍵の Action の組で複製が通ること）、replica の retain-until-date の起点と所有、`PutRequests` が replica を数えるかを、人が確かめる。security の書き出し先の作成を再試行した後、GuardDuty の受けの Bucket で、key がちょうど `AWSLogs/` の object の版を人が調べ、確認時点の版数と各版の大きさを記録する。対象の版が無ければ0件と記録する。最初の finding の書き出し後、その finding の object が `AWSLogs/<委任管理者のアカウント>/GuardDuty/` の下にあり、その replica が保管庫にあることを人が確かめる
- 実環境（メンバー）: 配信元の workload を当てた後、書き手の後の確認（`make setup-audit-evidence-writer-check`、`docs/setup/audit-evidence.md` の 3）で、宣言した配信元（`config_source_envs`）の env ごとに、受けの Bucket の `AWSLogs/<アカウント>/Config/` の下に Config が配信した object（`ConfigHistory` か `ConfigSnapshot`）が在り、その replica が保管庫に在り既定の保持が付くことを確かめる。入口は、宣言の配信元と、受けの Bucket の Bucket Policy の配信の文の配信元が一致することも見る。`SINCE` を渡さなければ、いつの配信かは見ない

## 影響

account-baseline の `config_delivery.bucket_name` は受けの Bucket の名前を受ける。deployment-identity は、log-archive の apply の role に、複製のルールと複製の role と Batch Replication の role の権限と、このユースケースの boundary を持つ。organization-baseline の `protect-log-vault` は、複製の role への `iam:PassRole` を拒み、Batch Replication の role の受けの Bucket への `s3:PutInventoryConfiguration` を例外にする（audit-evidence/ADR-0105）。このユースケースは入力 `permissions_boundary_arn` を受ける。受けの Bucket の名前の token のため、`project` は ap-northeast-1 で10字までになる。

## 見直し条件

- AWS Config が Object Lock の既定の保持を持つ Bucket への配信を受けるようになったとき
- replica の保持の起点が複製の時刻だと分かったとき
- 複製の失敗が繰り返し起き、Batch Replication の job が人の手順で足りないと分かったとき
- GuardDuty の受けの Bucket で、key `AWSLogs/` の 0 byte の版数が繰り返しの確認で増え続けるとき
- finding の object が決定3の GuardDuty の複製 prefix の外で見つかったとき
- その prefix の中の版の複製状態が `FAILED` になったとき
