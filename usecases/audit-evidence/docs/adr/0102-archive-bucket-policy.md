# ADR-0102: 保管の Bucket Policy は、主体の例外を持たない Deny と、型付きの書き手のサービスへの Allow だけを持つ

- Status: Accepted
- Date: 2026-11-19
- Scope: audit-evidence
- Related: repository-wide/ADR-0204, repository-wide/ADR-0301, repository-wide/ADR-0402, audit-evidence/ADR-0101, audit-evidence/ADR-0201, audit-evidence/ADR-0106

## Context

証跡を書くのは、AWS のサービス（組織の trail と GuardDuty の finding の書き出し）と、Config の受けの Bucket から複製する同じアカウントの role（audit-evidence/ADR-0106）だけである。人と CI の主体は object を書かず、消さず、保持を変えない。Object Lock は版の削除を防ぐが、delete marker を置く削除、既定より長い保持の指定、legal hold と event hold による保持の延長は防がない（Amazon S3 User Guide「Object Lock considerations」）。

サービスへの Allow に要求元の条件が無いと、別のアカウントの trail や Config から書き込める（confused deputy）。組織の trail の `aws:SourceArn` は管理アカウントが所有する trail の ARN である（CloudTrail User Guide「Amazon S3 bucket policy for CloudTrail」）。Bucket Policy は自分自身の書き換えと削除を防げない。GuardDuty の書き出しの Bucket Policy の例は、`s3:GetBucketLocation` と `s3:PutObject` を、`aws:SourceAccount` と detector の ARN の `aws:SourceArn` で限る（GuardDuty User Guide「Exporting generated findings to Amazon S3」）。委任管理者のアカウントの書き出しは、同じリージョンのメンバーの finding も同じ先へ書く（同）。

## Decision

1. Bucket Policy の Deny は Principal `"*"` で、主体による例外（`aws:PrincipalArn` など）を持たない: TLS でない要求、サービスでない主体の `s3:PutObject`、`s3:DeleteObject`・`s3:DeleteObjectVersion`、既定の保持の日数を超える保持の指定、既定の mode 以外の mode の指定、legal hold と event hold。event hold の Deny は `s3:ReplicateObject` にも掛ける。複製（`s3:ReplicateObject`・`s3:ReplicateTags`・`s3:ReplicateDelete`）は、Config の配信元のアカウントの prefix（`AWSLogs/<アカウント>/Config/`）の外で拒む。保持と mode の条件キーは `s3:ReplicateObject` に無い（Service Authorization Reference）。replica が保持と mode を運べないことは、複製元の受けの Bucket が Object Lock を持たないことで保つ（audit-evidence/ADR-0106 決定1）。GuardDuty の書き込みを許すときは、Principal を `guardduty.amazonaws.com` に限った `s3:PutObject` の Deny 2文も置く: SSE-KMS でない書き込みと、証跡の鍵でない鍵の書き込み（GuardDuty User Guide「Exporting generated findings to Amazon S3」の例）。記録される側が鍵を持つ書き出しの先を拒むためである（audit-evidence/ADR-0201 の Context）。
2. Allow はサービス principal にだけ置き、要求元を固定の値（repository-wide/ADR-0402 決定20）で限る。組織の trail は `aws:SourceArn` を trail の ARN の完全一致で限る。GuardDuty は `s3:GetBucketLocation`（Bucket）と `s3:PutObject`（`AWSLogs/<委任管理者のアカウント>/GuardDuty/` の下）を、`aws:SourceAccount` を委任管理者のアカウントの ID で、`aws:SourceArn` を detector の ARN の完全一致で限る。Config の Allow は保管庫に置かず、受けの Bucket に置き、`aws:SourceAccount` をアカウントの ID で限る（audit-evidence/ADR-0106 決定6）。Config の複製の role（同 決定4）には Bucket Policy で許さず、同じアカウントの IAM の権限だけで書かせる。
3. 書き手は種類ごとの固定のキーを持つ型付きの入力 `writers` で受ける（`cloudtrail_organization_trail` は trail の名前・所有するアカウント・組織の ID・リージョン、`config_source_accounts` はアカウントの ID、`guardduty` は委任管理者のアカウントの ID とリージョンごとの detector の ID）。ARN と object の prefix は module が組む。新しい種類は、その書き手の要求を契約へ一般化するときに足す（repository-wide/ADR-0102 (use-case-centric-scope) 決定5）。
4. Config の書き込みの文は、受けの Bucket でアカウントごとに分け、あるアカウントの Config が他のアカウントの prefix に書けないようにする。
5. Principal `"*"` の、SSE-KMS 以外の書き込みを拒む Deny を置かない。CloudTrail の log file validation の digest の配信が壊れる（CloudTrail User Guide「Security best practices」）。決定1 の GuardDuty の Deny は Principal を GuardDuty に限るので、CloudTrail の書き込みに当たらない。
6. Bucket・鍵・配送の設定を変える操作の拒否は、Bucket Policy ではなく、組織の SCP（`protect-log-vault`）が持つ。

## 検討した代替案

### 案A: CI の apply の role を Deny の例外に名指す

role の ARN を root をまたいで受ける口が増え、その role を奪われると証跡を消せる。Bucket Policy は自分の削除を防げないので、設定の変更を防ぐ効果も無い。

### 案B: 書き手の ARN や policy の文を入力で受ける

値の意味が AWS の表現に依存する Generic Escape Hatch になる（repository-wide/ADR-0204 (no-generic-escape-hatch) 決定2）。

### 案C: Config の書き込みを1文で全アカウントへ許す

あるアカウントの Config が、他のアカウントの prefix に偽の記録を書ける。

### 評価

| 評価軸 | 案A | 案B | 案C | 採用案 |
| --- | --- | --- | --- | --- |
| Security | 中（例外の role が消せる） | 低 | 中 | 高 |
| Testability | 高 | 低 | 高 | 高 |
| Contract Clarity | 中 | 低 | 高 | 高 |
| Maintainability | 中 | 低 | 高 | 高 |
| Scope Control | 中 | 低 | 高 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

証跡の訴訟のための保全（legal hold）と、書き手が object ごとに保持を指定すること。

## 保証範囲

- 保証すること: Bucket Policy の文書が、入力から決まる Deny の9文と、GuardDuty の書き込みを許すときの GuardDuty の Deny 2文と、trail と GuardDuty の Allow の集合に一致すること。Allow がサービス principal だけで、要求元を固定の値で限ること。Deny が主体の例外を持たないこと。Bucket Policy と鍵の Key Policy が名指す trail が一致すること。受けの Bucket Policy と鍵の Key Policy が名指す Config のアカウントが一致すること。Bucket Policy と鍵の Key Policy が名指す GuardDuty の detector が一致すること
- 保証しないこと: Deny が実際の API で拒むこと。log-archive の CI の apply の role（`protect-log-vault` の例外）が Bucket Policy を書き換えること・消すことを防ぐこと。GuardDuty が、Object Lock の既定の保持を持つ保管庫へ書けること。GuardDuty User Guide は Object Lock に触れず、書き出しの前に folder を作ると書くが、保管庫はサービスでない主体の書き込みを拒む。Config は同じ保管庫へ書けなかった（audit-evidence/ADR-0106）

## 検証方法

- Unit Test: `internal/archive-bucket/tests/policy.tftest.hcl` が、Config と GuardDuty の有無と mode ごとに文書の完全一致を mock の apply で確かめる
- Policy Test: `PLAN-AUDIT-02`（Allow の形）、`PLAN-AUDIT-03`（Deny の存在・例外の不在・日数と mode の一致、GuardDuty の書き込みを許すときの GuardDuty の Deny 2文の形）、`PLAN-AUDIT-05`（trail の一致、GuardDuty の detector の Action ごとの一致と `aws:SourceArn` の在ること）
- Deny が実 API で拒むことは sandbox の検証で確かめる。どのテストも見ない

## 影響

人の調査で object を読む経路は、Bucket Policy には無い。読み手は鍵の Key Policy に名指されるまで復号できない。

GuardDuty の Deny は証跡の鍵の ARN を持つので、`writers.guardduty` は鍵を作る apply より後で渡す。鍵と同じ plan では Bucket Policy が plan で決まらず、`PLAN-AUDIT-03` が落ちる。

## 見直し条件

- 新しい書き手の種類を契約へ足すとき
- GuardDuty が保管庫へ書けないと分かったとき（受けの Bucket と複製の形（audit-evidence/ADR-0106）へ移す）
- legal hold を要る要求が出たとき
