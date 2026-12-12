# ADR-0102: 保管の Bucket Policy は、主体の例外を持たない Deny と、型付きの書き手のサービスへの Allow だけを持つ

- Status: Accepted
- Date: 2026-11-19
- Scope: audit-evidence
- Related: repository-wide/ADR-0204, repository-wide/ADR-0207, repository-wide/ADR-0301, repository-wide/ADR-0402, audit-evidence/ADR-0101, audit-evidence/ADR-0201, audit-evidence/ADR-0106

## Context

証跡を書くのは、AWS のサービス（組織の trail）と、受けの Bucket（Config の配信と GuardDuty の finding の書き出しを、書き手ごとに受ける）から複製する同じアカウントの role（audit-evidence/ADR-0106）だけである。人と CI の主体は object を書かず、消さず、保持を変えない。Object Lock は版の削除を防ぐが、delete marker を置く削除、既定より長い保持の指定、legal hold と event hold による保持の延長は防がない（Amazon S3 User Guide「Object Lock considerations」）。

サービスへの Allow に要求元の条件が無いと、別のアカウントの trail や Config から書き込める（confused deputy）。組織の trail の `aws:SourceArn` は管理アカウントが所有する trail の ARN である（CloudTrail User Guide「Amazon S3 bucket policy for CloudTrail」）。Bucket Policy は自分自身の書き換えと削除を防げない。

GuardDuty の書き出しの Bucket Policy の例は、`s3:GetBucketLocation` と `s3:PutObject` を、`aws:SourceAccount` と detector の ARN の `aws:SourceArn` で限る。委任管理者のアカウントの書き出しは、同じリージョンのメンバーの finding も同じ先へ書く。その例の Allow に `s3:ListBucket` は無い（GuardDuty User Guide「Exporting generated findings to Amazon S3」）。

2026-12-12、security の2リージョンで `CreatePublishingDestination` が `InvalidInputException` を返した。log-archive の受けの Bucket のアクセスログには、05:48:10Z に、`svc:guardduty.amazonaws.com` の `REST.GET.LOCATION` が 200、`REST.HEAD.BUCKET` が 403 `AccessDenied` の行があった。この試みで確認した記録に、`PutObject` と KMS の呼び出しは見当たらなかった。

他の Allow と同じ要求元の条件で GuardDuty に `s3:ListBucket` を許した後も、11:01Z と 11:06Z の再試行で、2リージョンの `CreatePublishingDestination` が同じ例外を返した。11:01:22Z は us-east-1 の作成要求と同じ秒で、確認したアクセスログにあった操作は `REST.GET.LOCATION` だけだった。11:01:28Z は ap-northeast-1 の作成要求と同じ秒で、`REST.HEAD.BUCKET` が 403 `AccessDenied` だった。11:06:04Z には、key `AWSLogs/` への 0 byte の `REST.PUT.OBJECT` が 403 `AccessDenied` だった。両リージョンの作成要求が同じ秒にあり、この行がどちらに対応するかは特定できない。確認したアクセスログからは、各作成要求に対応する S3 の操作をすべて特定できない。

当時の GuardDuty の `s3:PutObject` の Allow は `AWSLogs/<委任管理者のアカウント>/GuardDuty/*` に限られ、key `AWSLogs/` はその範囲外だった。同じ時間帯に確認した KMS の記録には、証跡の鍵への要求が拒否された記録は見当たらなかった。作成が落ちた原因は特定できていない。

## Decision

1. Bucket Policy の Deny は Principal `"*"` で、主体による例外（`aws:PrincipalArn` など）を持たない: TLS でない要求、サービスでない主体の `s3:PutObject`、`s3:DeleteObject`・`s3:DeleteObjectVersion`、既定の保持の日数を超える保持の指定、既定の mode 以外の mode の指定、legal hold と event hold。event hold の Deny は `s3:ReplicateObject` にも掛ける。複製（`s3:ReplicateObject`・`s3:ReplicateTags`・`s3:ReplicateDelete`）は、Config の配信元のアカウントの prefix（`AWSLogs/<アカウント>/Config/`）と、GuardDuty の委任管理者のアカウントの prefix（`AWSLogs/<アカウント>/GuardDuty/`）の外で拒む。保持と mode の条件キーは `s3:ReplicateObject` に無い（Service Authorization Reference）。replica が保持と mode を運べないことは、複製元の受けの Bucket が Object Lock を持たないことで保つ（audit-evidence/ADR-0106 決定1）。
2. Allow は、サービス principal と、入力 `audit_reader_account_id` のアカウントの調査用の role（`<project>-security-sec-audit-reader`。security-tooling/ADR-0501）の1つにだけ置く。サービス principal の Allow は、要求元を固定の値（repository-wide/ADR-0402 決定20）で限る。調査用の role の Allow は、Principal をその role の ARN の完全一致にし、`s3:ListBucket`・`s3:ListBucketVersions` を Bucket に、`s3:GetObject`・`s3:GetObjectVersion` を `AWSLogs/` の下に許す2文で、Condition を持たない。決定1 の Deny は、この role にも掛かる。別のアカウントの主体の読み取りには、Bucket Policy の許可と、主体のアカウントの IAM の許可の両方が要る（Amazon S3 User Guide「How Amazon S3 authorizes a request for an object operation」）。組織の trail は `aws:SourceArn` を trail の ARN の完全一致で限る。GuardDuty と Config の Allow は保管庫に置かず、それぞれの受けの Bucket に置く（audit-evidence/ADR-0106 決定6）。GuardDuty には、受けの Bucket の ARN に `s3:GetBucketLocation` を、受けの Bucket のすべての object（`arn:aws:s3:::<受けの Bucket>/*`）に `s3:PutObject` を、各1文で許す。再試行と同じ秒に観測した key `AWSLogs/` への PUT も、書き込みの Resource に含める。2文とも、`aws:SourceAccount` は委任管理者のアカウント ID、`aws:SourceArn` は宣言した detector の ARN のいずれかとの完全一致で限る。書き出し先の作成が失敗しても、この要求元の条件は外さない。Config は `aws:SourceAccount` をアカウントの ID で限る。GuardDuty の受けの Bucket には、Principal を `guardduty.amazonaws.com` に限った `s3:PutObject` の Deny 2文も置く: SSE-KMS でない書き込みと、証跡の鍵でない鍵の書き込み（GuardDuty User Guide「Exporting generated findings to Amazon S3」の例）。記録される側が鍵を持つ書き出しの先を拒むためである（audit-evidence/ADR-0201 の Context）。Config の複製の role（同 決定4）には Bucket Policy で許さず、同じアカウントの IAM の権限だけで書かせる。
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

- 保証すること: 保管庫の Bucket Policy の文書が、入力から決まる Deny の9文と、trail の Allow と、調査用の role の読み取りの2文（入力を渡したとき）に一致し、GuardDuty と Config の Allow を持たないこと。サービス principal の Allow が要求元を固定の値で限ること。サービスのほかの Allow が、Bucket のアカウントの外の `<project>-security-sec-audit-reader` の role 1つの、決まった形の読み取りの2文だけで、鍵の Key Policy が復号を許す別のアカウントの role と一致すること。Deny が主体の例外を持たないこと。Bucket Policy と鍵の Key Policy が名指す trail が一致すること。受けの Bucket Policy と鍵の Key Policy が名指す Config のアカウントが一致すること。GuardDuty の受けの Bucket の Bucket Policy と鍵の Key Policy が名指す GuardDuty の detector が一致すること
- 保証しないこと: Deny が実際の API で拒むこと。log-archive の CI の apply の role（`protect-log-vault` の例外）が Bucket Policy を書き換えること・消すことを防ぐこと

## 検証方法

- Unit Test: `internal/archive-bucket/tests/policy.tftest.hcl` が、Config と GuardDuty の有無と mode ごとに文書の完全一致を mock の apply で確かめる。GuardDuty の文は `internal/landing/tests/` が見る
- Policy Test: `PLAN-AUDIT-02`（Allow の形。調査用の role の読み取りの2文の形と、その2文が揃い同じ role を名指すこと）、`PLAN-AUDIT-03`（Deny の存在・例外の不在・日数と mode の一致、GuardDuty の受けの Bucket が GuardDuty の書き込みを許すときの GuardDuty の Deny 2文の形）、`PLAN-AUDIT-05`（調査用の role の、Bucket Policy と Key Policy の一致、trail の一致、GuardDuty の受けの Bucket と鍵の GuardDuty の detector の Action ごとの一致と `aws:SourceArn` の在ること）
- Deny が実 API で拒むことは sandbox の検証で確かめる。どのテストも見ない

## 影響

人の調査で object を読む経路は、security のアカウントの調査用の role の1つだけである（security-tooling/ADR-0501）。`audit_reader_account_id` が null のときは、調査用の role へのアカウントをまたぐ読み取りの許可を置かない。Key Policy は在る主体しか名指せない（AWS KMS API Reference「PutKeyPolicy」）ので、`audit_reader_account_id` は、security の workload root がその role を作った後で渡す。

GuardDuty の Deny は証跡の鍵の ARN を持つので、`writers.guardduty` は鍵を作る apply より後で渡す。鍵と同じ plan では GuardDuty の受けの Bucket の Bucket Policy が plan で決まらず、`PLAN-AUDIT-07` が落ちる。

## 見直し条件

- 決定2の Bucket Policy を反映した後も書き出し先の作成が失敗し、同じ時間帯に GuardDuty の service principal による S3 の要求の拒否を観測したとき。Resource と Deny を保ったまま、反映された Bucket Policy、要求の主体、取得できた要求元の情報と暗号化の header、同じ時間帯の KMS の記録を照らす。
- 作成の失敗と同じ時間帯に `REST.HEAD.BUCKET` の 403 を繰り返し観測し、その試みと対応づけられる `PutObject` が見当たらないとき。試みごとにリージョン、detector、CloudTrail と S3 のそれぞれの時刻と request ID を記録し、対応を特定できなかった行はその旨を残す。`HeadBucket` が作成に要るか、その要求に `aws:SourceAccount` と `aws:SourceArn` が含まれるかを AWS に確かめる。条件の無い `s3:ListBucket` は足さない。
- 新しい書き手の種類を契約へ足すとき
- legal hold を要る要求が出たとき
