# ADR-0201: endpoint policy で、機能の Action だけを、このアカウントの主体と資源に限って通す

- Status: Accepted
- Date: 2026-12-08
- Scope: private-aws-access
- Related: repository-wide/ADR-0301, repository-wide/ADR-0402, private-aws-access/ADR-0101

## Context

VPC Endpoint の endpoint policy は、権限を与えない。その endpoint を通る要求のうち、どれを通すかの上限を定める。endpoint policy を付けない endpoint と、endpoint policy を持てない service の endpoint は、すべての主体にすべての操作を通す。VPC の中で資格情報を得た主体は、その endpoint を通して、別のアカウントの資源へデータを書き出せる。

gateway 型の endpoint の policy は、`Principal` に `"*"` しか受けない。`{"AWS": "<アカウントの ID>"}` は、そのアカウントの root user だけを指す。主体を限るには条件キーを使う。

ECR は image の layer を、AWS のアカウントに在る S3 の Bucket（`prod-<region>-starport-layer-bucket`）から渡す。この Bucket は、このアカウントの資源ではない。

`aws_vpc_endpoint_policy` は、破棄と空の policy で、endpoint policy を既定の全許可へ戻す。

## Decision

1. どの endpoint にも endpoint policy を付ける。policy の文と条件を入力で受けない。
2. interface 型の endpoint の policy は、その service が属する機能（private-aws-access/ADR-0101 決定2）の Action だけを列挙して通す。Action の wildcard を使わない（repository-wide/ADR-0301 (least-privilege-policy) 決定8 を、endpoint policy にも当てる）。

    | 機能 | service | 通す Action |
    | --- | --- | --- |
    | `image_pull` | `ecr.api`・`ecr.dkr` | `ecr:GetAuthorizationToken`・`ecr:BatchCheckLayerAvailability`・`ecr:GetDownloadUrlForLayer`・`ecr:BatchGetImage` |
    | `log_write` | `logs` | `logs:CreateLogStream`・`logs:PutLogEvents` |
    | `secret_read` | `secretsmanager` | `secretsmanager:GetSecretValue` |

    ECR の2つの endpoint には同じ policy を付ける。

3. どの文も `Principal` を `"*"` とし、主体と資源を条件キーで限る。Allow の文は、`StringEquals` で `aws:PrincipalAccount` と `aws:ResourceAccount` の両方を、このアカウントの ID に限る。片方だけの条件、`...IfExists`、`StringLike`、`NotAction`・`NotResource`・`NotPrincipal` を使わない。
4. S3 の gateway 型の endpoint の policy は、ECR の layer の Bucket の object への `s3:GetObject` だけを、条件を付けずに通す。Bucket が AWS のアカウントに在るので、決定3 の条件を付けない。ほかの Bucket への要求は通さない。
5. endpoint policy は `aws_vpc_endpoint` の `policy` で書き、`aws_vpc_endpoint_policy` を置かない。endpoint の作成と同じ要求で付き、policy の resource の破棄で全許可へ戻らない。
6. 境界の単位はアカウントである。組織の ID を入力で受けない。組織の中の別のアカウントの資源へは、endpoint を通して届かない（repository-wide/ADR-0301 決定18）。
7. 資源の側の条件（`aws:ResourceAccount`）を外した文は、外すことを実環境で確かめた Action に限り、その Action を Policy の宣言（`principal_only_actions`）に足して書く。要求が拒まれたことだけを理由に足さない。宣言した Action を使う文が無くなったら、宣言から外す。

## 検討した代替案

### 案A: `Action` を `"*"` とし、主体と資源の条件だけで限る

AWS の data perimeter の例の形である。Action の集合を保守しなくてよい。代わりに、VPC の中の主体は、このアカウントの中で、その service のどの操作でも endpoint を通せる。endpoint が通す操作を、機能が要るものに限れない。

### 案B: 境界を組織の単位にする

組織の中の別のアカウントの資源への読み書きが、既定で通る。

### 案C: `Principal` に role の ARN を書く

gateway 型では書けない。interface 型でも、消費者の role を足すたびに endpoint policy を変えることになり、消費者の role の名前がこのユースケースの入力になる。

### 案D: S3 の gateway 型の endpoint を全許可にする

ECR の文書が、設定の手順として示す形である。VPC の中の主体が、どのアカウントの Bucket へも書き出せる。

## 意図的に捨てるもの

- VPC の中から、このアカウントの自分の Bucket を使うこと。使う消費者が現れたら、語彙に機能を足す
- 組織の中の別のアカウントの ECR・Secrets Manager・Log Group への、endpoint を通した到達
- 語彙に無い Action を、endpoint を通して呼ぶこと（`logs:CreateLogGroup`、`secretsmanager:DescribeSecret` など）

## 保証範囲

- endpoint ごとの文の集合は、Unit Test が完全一致で固定する。
- reference の構成で、どの Allow の文も決定3 か決定4 の形であること、`Principal` が `"*"` であること、endpoint が通す Action の集合が宣言と一致することは、Policy（`PLAN-PAA-01`・`02`・`03`・`07`）が見る。条件の値は、宣言したアカウントの ID と照らす。Action の wildcard は `PLAN-IAM-01` が見る。`principal_only_actions` に、どの文も使わない Action が残っていないことは `PLAN-PAA-00` が見る。
- 作成された endpoint に格納された policy が、決定2〜4 の文ちょうど1つであることは、sandbox の実環境テスト（`scripts/replica-probe-private-aws-access` の `policy` の段）が読み戻して見る。見るのは格納された文で、その文の下で要求が通るか拒まれるかは見ない。
- **決定3 の条件の下で、機能の操作が実際に通ることは保証しない。** とくに、資源を持たない `ecr:GetAuthorizationToken` の要求が `aws:ResourceAccount` の条件を満たすかは、AWS の文書から確かめられていない。VPC の中のクライアントからの実環境の確かめ（private-aws-access/ADR-0001 決定6 の2つ目の条件）が済むまで、このユースケースは experimental である。sandbox の実環境テストは、これを見ない。
- 暗号化した secret の読み取りが、KMS の endpoint なしで通ることは保証しない。同じく、VPC の中のクライアントからの実環境の確かめが見る。

## 検証方法

- `internal/interface-endpoints/tests/policy.tftest.hcl`、`internal/gateway-endpoint/tests/policy.tftest.hcl`。
- `conftest/plan/private_aws_access.rego` と `conftest/plan/iam_action_wildcard.rego`。
- sandbox の実環境テスト（`scripts/replica-probe-private-aws-access` の `policy` の段。格納された endpoint policy の読み戻し）。
- VPC の中のクライアントからの、許可した操作の成功と、語彙の外の操作の拒否の確かめは、まだ無い。VPC に workload を置く最初の消費者のユースケースを足す変更で取る。語彙の外の操作をどの主体で打つかは、その変更で決める。

## 影響

- 消費者の role が identity-based policy で持つ Action が語彙の外なら、endpoint を通した要求は拒まれる。語彙を足す変更が要る。
- endpoint policy の変更は、反映に数分かかる。

## 見直し条件

- 実環境テストで、決定3 の条件が機能の操作を拒んだとき（決定7 に従って宣言と文を直す）。
- 組織の中の別のアカウントの資源へ、VPC の中から届く要件が現れたとき（決定6）。
- AWS が、endpoint policy を持てない service を語彙の service に変えたとき。
