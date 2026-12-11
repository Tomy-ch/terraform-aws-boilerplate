# ADR-0201: 証跡の鍵をこのユースケースが持ち、鍵の外のアカウントの trail と Config と GuardDuty に型付きで暗号化を許す

- Status: Accepted
- Date: 2026-11-19
- Scope: audit-evidence
- Related: repository-wide/ADR-0301, repository-wide/ADR-0402, audit-evidence/ADR-0102, audit-evidence/ADR-0106

## Context

組織の trail は管理アカウントが所有し、Config は各アカウントで動き、GuardDuty の finding は委任管理者のアカウントの detector が書き出す。どれも log-archive のアカウントの鍵で証跡を暗号化する（Security Hub の CloudTrail.2・S3.17、AWS SRA「All security log S3 buckets SHOULD use SSE-KMS with customer managed keys」、[AWS SRA best practices checklist](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/checklist.html)「GuardDuty findings MUST be exported to a central S3 bucket in the Log Archive account for retention and encrypted with a customer managed KMS key.」）。鍵を記録される側が持つと、鍵を止めて記録を読めなくできる。

CloudTrail の鍵の文は `kms:GenerateDataKey*` を `aws:SourceArn` と `kms:EncryptionContext:aws:cloudtrail:arn` で、`kms:DescribeKey` を `aws:SourceArn` で限る。組織の trail では `aws:SourceAccount` は管理アカウントを指し、trail を限らない（CloudTrail User Guide「Configure AWS KMS key policies for CloudTrail」）。Config の鍵の文は `aws:SourceAccount` で限る（AWS Config Developer Guide「Permissions for the KMS Key」）。GuardDuty の鍵の文は `kms:GenerateDataKey` を `aws:SourceAccount` と detector の ARN の `aws:SourceArn` で限る。鍵と Bucket は同じリージョンに置き、どのリージョンの finding も同じ鍵と Bucket で書き出せる（GuardDuty User Guide「Exporting generated findings to Amazon S3」）。

`conftest/plan` の `PLAN-KMS-05` は、サービス principal の要求元が鍵のアカウントの外を指すことを拒む。repository-wide/ADR-0301 (least-privilege-policy) 決定18 は、アカウントをまたぐ許可を、明示的なユースケースとして設計し、条件を型付きの契約で受けるときに許す。決定3 は、これをこのユースケースに当てたものである。

CloudWatch Logs は Log Group ごとに別の鍵を勧める（CloudWatch Logs User Guide「Encrypt log data using AWS KMS」）。

AWS KMS API Reference の DescribeKey は「To specify a KMS key in a different AWS account, you must use the key ARN or alias ARN.」とする。

## Decision

1. 証跡の鍵はこのユースケースが `modules/kms` で持つ。Key Policy の CloudTrail の文と Config の文と GuardDuty の文は `modules/kms` の `users.services.cloudtrail`（trail の ARN）と `users.services.config`（アカウントの ID）と `users.services.guardduty`（detector の ARN）が組む。Config の複製の role（audit-evidence/ADR-0106 決定4）の文は `users.roles` の `via = "s3-replication"` が組み、`kms:ViaService` を S3 に限る。復号の `kms:Decrypt` は暗号化コンテキスト `kms:EncryptionContext:aws:s3:arn` を受けの Bucket の `AWSLogs/` の下に、暗号化の `kms:Encrypt`・`kms:GenerateDataKey` は保管庫の `AWSLogs/<Config のアカウント>/Config/` の下に限る。Action の組は Amazon S3 User Guide「Troubleshooting replication」に依る。
2. CloudTrail の暗号化コンテキストの条件は、trail の ARN の完全一致にする。CloudTrail の文書の例（アカウント単位の wildcard）より狭い。
3. `conftest/plan/decl.json` の `kms_key_policy.cross_account_sources` に、鍵の外のアカウントの要求元を受ける Key Policy の address と、受けるサービスを宣言する。`PLAN-KMS-05` は、宣言した Key Policy の、宣言したサービスだけを principal に持つ文に限って、固定の値（repository-wide/ADR-0402 決定20）の、アカウントの ID か、アカウントの欄を持つ同じ partition の ARN を受ける。
4. アクセスログの Log Group は、証跡の鍵と別の鍵で暗号化する。
5. 証跡の鍵の Key Policy に、`writers.config_source_accounts` の各アカウントと、組織の trail を作るアカウント（`writers.cloudtrail_organization_trail.creator_account_id`）の root の ARN へ、`kms:DescribeKey` だけを、条件 `kms:RequestAlias` を鍵の alias の名前（`alias/<project>-<env>-audit`）に `StringEquals` で限って許す文を置く。鍵のアカウント自身は除く。Config の配信元のアカウントの root は delivery channel の `s3_kms_key_arn` に、trail を作るアカウントの root は trail の `kms_key_id` に渡す鍵の ARN を、固定の alias の ARN（`arn:<partition>:kms:<region>:<log-archive のアカウント>:alias/<project>-<env>-audit`）から引くためである。DescribeKey は鍵のメタデータを返すだけで、暗号操作と grant を含まない（repository-wide/ADR-0301 決定12 の対象外）。相手のアカウントの誰に許すかは、そのアカウントの IAM が決める。文は `modules/kms` の入力 `describe_key_accounts` が組む。`conftest/plan/decl.json` の `kms_key_policy.cross_account_describers` にこの Key Policy の address を宣言し、`PLAN-KMS-*` は、宣言した Key Policy の、他のアカウントの root だけを Principal に持ち、`kms:DescribeKey` だけを、`kms:RequestAlias` の条件だけで許す文の root を、アカウントへの委任の数え上げから除く。その形でない文は `PLAN-KMS-13` で落とす。alias の名前は公開契約であり、変えると Config の配信元の root が鍵を引けなくなる。鍵のアカウント自身は AccountKeyAdministration の root 委任が持つので、この文から除く。

6. 証跡の鍵の Key Policy に、入力 `audit_reader_account_id` のアカウントの調査用の role（`<project>-security-sec-audit-reader`。security-tooling/ADR-0501）へ、`kms:Decrypt` だけを、条件 `kms:ViaService` を S3 に、`kms:EncryptionContext:aws:s3:arn` を保管庫の `AWSLogs/` の下に限って許す文を置く。文は `modules/kms` の `users.cross_account_s3_readers` が組む。その role の IAM policy は同じ Action と条件を持つ（repository-wide/ADR-0301 決定12 の但し書き）。`conftest/plan/decl.json` の `kms_key_policy.cross_account_readers` にこの Key Policy の address を宣言し、`PLAN-KMS-03` は、宣言した Key Policy の、別のアカウントの role 1つに S3 を経た `kms:Decrypt` だけを許す形の文に限って、委任の外のアカウントの主体を受ける。`PLAN-KMS-12` は、その文の暗号化コンテキストに、保管庫の空でない接頭辞の pattern を受ける。

## 検討した代替案

### 案A: SSE-S3 にする

鍵の文も Policy の例外も要らないが、CloudTrail.2・S3.17・SRA から外れ、鍵の権限で読み手を絞れない。

### 案B: `PLAN-KMS-05` をすべての鍵で緩める

宣言の無い鍵でも、別のアカウントのサービスに暗号操作を開けるようになる。

### 案C: 鍵を `internal/` に置く

CloudTrail の文は `modules/kms` の README がこのユースケースと account-baseline の消費者のために予定している。鍵の宣言が2箇所になる。

### 評価

| 評価軸 | 案A | 案B | 案C | 採用案 |
| --- | --- | --- | --- | --- |
| Security | 低 | 低 | 高 | 高 |
| Testability | 高 | 高 | 中 | 高 |
| Contract Clarity | 高 | 低 | 中 | 高 |
| Maintainability | 高 | 中 | 低 | 中 |
| Scope Control | 中 | 低 | 中 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

Policy で、どの外のアカウントを受けてよいかを限ること。受けるアカウントは入力の値で、`PLAN-KMS-05` は値の形だけを見る。

## 保証範囲

- 保証すること: 証跡の鍵の Key Policy の CloudTrail の文と Config の文と GuardDuty の文が、入力の trail とアカウントと detector だけを要求元にすること。鍵の外のアカウントの主体の暗号操作が、宣言した Key Policy の、調査用の role 1つの S3 を経た `kms:Decrypt` に限られ、保管庫の Bucket Policy が読み取りを許す role と一致すること（`PLAN-KMS-03`・`PLAN-KMS-12`・`PLAN-AUDIT-05`）。宣言の外の Key Policy と、宣言の外のサービスを並べた文が、鍵の外のアカウントを受けないこと。Bucket Policy と Key Policy が名指す trail と GuardDuty の detector が一致すること。DescribeKey を許すアカウントが、`config_source_accounts` と `cloudtrail_organization_trail.creator_account_id` の和から鍵のアカウントを除いたものと一致すること（Unit Test）。Config のアカウントをすべて含み、ほかは1つまでであること（`PLAN-AUDIT-05`）
- 保証しないこと: 完全一致の暗号化コンテキストで組織の trail の配信が通ること。鍵の削除と無効化を防ぐこと（組織の SCP が持つ）

## 検証方法

- Unit Test: `modules/kms/tests/policy.tftest.hcl` の `cloudtrail_service`・`config_service`・`guardduty_service` が文書の完全一致を、`validation.tftest.hcl` が値の形を確かめる
- Policy Test: `PLAN-KMS-05` の `test_pass_declared_cross_account_sources`・`test_violation_cross_account_sources_not_declared`・`test_violation_declared_cross_account_sources_not_typed`・`test_violation_declared_cross_account_mixed_principal`、`PLAN-AUDIT-05`（trail と Config のアカウントと GuardDuty の detector の一致、DescribeKey を許すアカウントが Config のアカウントを含み、ほかは1つまで）
- Policy Test: `PLAN-KMS-03`（`cross_account_readers` の宣言と、読み手の文の形）、`PLAN-KMS-12`（読み手の文の object の接頭辞）
- Policy Test: `PLAN-KMS-13`（宣言した Key Policy の外のアカウントの DescribeKey の文の形）、`PLAN-AUDIT-05`（trail と Config のアカウントと GuardDuty の detector の一致、DescribeKey を許すアカウントが Config のアカウントを含み、ほかは1つまで）
- 配信が通ることは実環境で確かめる。どのテストも見ない

## 影響

log-archive のアカウントで鍵の管理の権限を持つ主体は、組織の SCP が入るまで、鍵を止めて証跡を読めなくできる。

## 見直し条件

- 完全一致の暗号化コンテキストで配信が落ちたとき（文書の例の形へ戻し、`PLAN-KMS-05` の値の形を見直す）
- Config の配信元が鍵の ARN を alias で受けられるようになったとき（決定5 の文を外す）
- 決定3 の宣言の様式を共有する二つ目のユースケースが現れたとき（root への昇格を見直す。repository-wide/ADR-0001 (adr-process-and-placement) 決定20）
