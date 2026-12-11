# ADR-0501: 証跡の保管庫を、security のアカウントの調査用の role 1つから、読み取りだけで読む

- Status: Accepted
- Date: 2026-12-11
- Scope: security-tooling
- Related: repository-wide/ADR-0207, repository-wide/ADR-0301, audit-evidence/ADR-0102, audit-evidence/ADR-0201, deployment-identity/ADR-0201, organization-baseline/ADR-0204, security-tooling/ADR-0001

## Context

`docs/v1.0-plan/scope.md` 第10.1節は、ログ保管のアカウントの出入りを「書き込みと、security の調査用の role からの読み取り（読み取りだけで、記録される）」に限る。AWS SRA の Security Tooling account の頁は "Security Tooling account access SHOULD default to read-only/audit roles." と書き、Log Archive account の頁は "You MUST define and enforce which principals can access operational log data in the Log Archive account." と書く。

別のアカウントの主体が S3 の object を読むには、Bucket の側と主体のアカウントの側の両方の許可が要る（Amazon S3 User Guide「How Amazon S3 authorizes a request for an object operation」: "If the requester is an IAM principal, the principal must have permission from the parent AWS account to which it belongs."）。鍵も同じである（AWS KMS Developer Guide「Allowing users in other accounts to use a KMS key」: "Neither the key policy nor the IAM policy alone is sufficient—you must change both."）。保管庫は S3 Bucket Key を使わないので、S3 を経た復号の暗号化コンテキストは object の ARN である（audit-evidence の `internal/archive-bucket`）。

IAM Identity Center の permission set の role の ARN は、割当の作り直しで接尾辞が変わる（IAM Identity Center User Guide「Referencing permission sets in resource policies」: "The suffix change in the new name and ARN for the role will cause any policies that reference the original name and ARN to be out-of-date"）。

組織の trail は管理の event だけを記録し、KMS の event は管理の event である（CloudTrail User Guide「Logging management events」: "Because AWS KMS events are treated as management events, and there can be a high volume of them,"）。S3 の object の読み取りは data event で、既定では記録されない（同「Logging data events」: "By default, trails and event data stores do not log data events."）。

## Decision

1. このユースケースは、調査用の role `<project>-security-sec-audit-reader` を1つ作る。inline policy は次の3文だけを持つ: 保管庫の Bucket の `s3:ListBucket`・`s3:ListBucketVersions`、保管庫の `AWSLogs/` の下の `s3:GetObject`・`s3:GetObjectVersion`、証跡の鍵の `kms:Decrypt`（条件 `kms:ViaService` を鍵のリージョンの S3 に、`kms:EncryptionContext:aws:s3:arn` を保管庫の `AWSLogs/` の下に限る）。Bucket の名前と鍵の ARN は入力 `archive`（audit-evidence の出力）から取る。復号の文は、audit-evidence の証跡の鍵の Key Policy がこの role を名指す文の写しである（repository-wide/ADR-0301 決定12 の但し書き）。permissions boundary は security-tooling の boundary（deployment-identity/ADR-0201 決定15）で、managed policy は付けない。
2. trust は、security のアカウントの root を Principal にし、`aws:PrincipalArn` を `ArnLike` で、入力 `audit_reader_permission_set_name` の permission set の role の pattern（`arn:<partition>:iam::<security のアカウント>:role/aws-reserved/sso.amazonaws.com/<region>/AWSReservedSSO_<名前>_*`。identity source が us-east-1 なら region の段を持たない）に限る。IAM Identity Center の region は provider の region と同じとして扱う。pattern は repository-wide/ADR-0301 決定11 の対象で、その記録は次のとおりである。
   - 覆うべき ARN: その permission set を security のアカウントに割り当てたときの role の ARN
   - pattern が覆うべき ARN の外に当てる範囲: security のアカウントの、同じ名前の permission set の role の、割当の作り直しの後の ARN
   - 列挙しない理由: 接尾辞が割当の作り直しで変わり、完全一致の ARN は作り直しで読み手を失う
3. role の名前は公開契約である。audit-evidence が、security のアカウントの ID とこの名前から ARN を組んで、保管庫の Bucket Policy と証跡の鍵の Key Policy に完全一致で名指す。変えると読み手が誰にも当たらない。`audit_reader_permission_set_name` が null なら role を作らない。
4. 読み取りの記録は、組織の trail の `kms:Decrypt`（管理の event）と、保管庫のサーバーアクセスログに頼る。S3 の data events は足さない。

## 検討した代替案

### 案A: security の permission set を、保管庫の Bucket Policy と Key Policy に pattern で名指す

引き受けの段が無い。しかし log-archive の2つの policy が、別のアカウントの permission set の role の pattern を名指すことになり、決定11 の記録が log-archive の側に要る。IAM の `kms:Decrypt` も permission set に要り、IAM Identity Center の permission set の閉じた一覧に inline の暗号操作が入る。

### 案B: log-archive の permission set に読ませる

log-archive の中で読むので、Bucket Policy も repository-wide/ADR-0301 決定12 も変わらない。しかし `scope.md` 第10.1節の「security の調査用の role からの読み取り」に反し、証跡の読み手が、log-archive にその permission set を割り当てた人の集合に固定される。

### 評価

| 評価軸 | 案A | 案B | 採用案 |
| --- | --- | --- | --- |
| Security | 中（log-archive が pattern を名指す） | 中（読み手を別に絞れない） | 高 |
| Testability | 中 | 高 | 高 |
| Contract Clarity | 中 | 中 | 高 |
| Maintainability | 中 | 高 | 中 |
| Scope Control | 中 | 低（`scope.md` に反する） | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

保持と legal hold の読み取り（`s3:GetObjectRetention`・`s3:GetObjectLegalHold`）。版の中身の読み取りに要らない。S3 の data events による object ごとの読み取りの記録。

## 保証範囲

- 保証すること: 調査用の role の inline policy が決定1 の3文だけであること、trust が決定2 の形の文1つであること、managed policy と宣言の外の inline policy が付かないこと（Unit Test、`PLAN-SECTOOL-16`）。復号の文の鍵が role と別のアカウントのもので（`PLAN-SECTOOL-16`）、`PLAN-IAM-04` の宣言した除外の形に当たること
- 保証しないこと: 人がこの role を引き受けられること（organization-baseline の permission set の inline policy が持つ）。保管庫の Bucket Policy と Key Policy がこの role を名指すこと（audit-evidence が持つ）。実際の AWS で読めること

## 検証方法

- Unit Test: `internal/audit-reader/tests/audit-reader.tftest.hcl` が role と trust と inline policy と排他の一覧の値を、`tests/audit_reader.tftest.hcl` が名前と、`audit_reader_permission_set_name` が null のときに作らないことを確かめる
- Policy Test: `PLAN-SECTOOL-16`（宣言の形と在ること、role・trust・inline policy・排他の一覧の形、復号の鍵が role と別のアカウントのものであること、`cross_account_key_readers` の宣言がこの文を名指すこと）、`PLAN-IAM-04`（宣言した除外の形）
- 実際の AWS で読めることは、audit-evidence の読み手の確認の入口で人が確かめる。どのテストも見ない

## 影響

security のアカウントで、この role を引き受けられる主体を変えられる主体（security の CI の apply の role）は、証跡を読める人を変えられる。security のアカウントを奪われると、証跡を読まれる。書き換えと削除は、保管庫の Bucket Policy の Deny と Object Lock が拒む。

## 見直し条件

- Security Lake など、購読者の形で読むと決めたとき
- IAM Identity Center の region が provider の region と違う組織を受けるとき
