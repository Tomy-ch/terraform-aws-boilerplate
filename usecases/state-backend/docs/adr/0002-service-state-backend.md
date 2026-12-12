# ADR-0002: サービス基盤のリポジトリの state と出力の Bucket と鍵を、専用の internal module で払い出す

- Status: Accepted
- Date: 2026-12-12
- Scope: state-backend
- Related: repository-wide/ADR-0602, repository-wide/ADR-0604, repository-wide/ADR-0605, state-backend/ADR-0101, state-backend/ADR-0102, state-backend/ADR-0103, state-backend/ADR-0104, state-backend/ADR-0105, state-backend/ADR-0201, deployment-identity/ADR-0003

## Context

repository-wide/ADR-0604 (state-split-by-apply-role) 決定14-16 は、dev・stg・prd・sandbox の各 identity root が、サービス基盤のリポジトリのために state Bucket・plan の出力の Bucket・apply の出力の Bucket と、state の鍵・出力の鍵を払い出すと決める。

この usecase の今の構成は、本リポジトリの2つの root と5つの CI の role の ARN を入力で受け、3つの Bucket と2本の鍵を組み立てる。role 自体は `deployment-identity` が作る。bucket policy と Key Policy は、本リポジトリの固定の key（repository-wide/ADR-0604 (state-split-by-apply-role) 決定7）と、管理側の bootstrap の初回の例外（repository-wide/ADR-0602 (bootstrap-and-ci-authentication) 決定9）を前提にしている。

## Decision

1. dev・stg・prd・sandbox の identity root の本 usecase が、サービス基盤のリポジトリの state Bucket・plan の出力の Bucket・apply の出力の Bucket を1つずつと、state の鍵と出力の鍵を1本ずつ払い出す。管理・security・log-archive の identity root には置かない。
2. 払い出しは専用の internal module が持つ。本リポジトリの3つの Bucket と2本の鍵を組み立てる構成を、2回呼ぶ形をとらない。出力の Bucket には既存の `internal/plan-output` を使ってよい。
3. 払い出す Bucket と鍵には、state の暗号化と版の保持について state-backend/ADR-0101 (sse-kms-with-state-key)・ADR-0102 (no-mfa-delete-or-object-lock)・ADR-0103 (expire-noncurrent-state-versions)・ADR-0104 (state-object-write-deny) を、サーバーアクセスログについて state-backend/ADR-0105 (no-server-access-logs) を、出力の暗号化・保持・読み手について state-backend/ADR-0201 (plan-output-bucket) の該当する決定を当てる。本リポジトリの bootstrap の初回の例外と固定の key は当てない。
4. サービス基盤のリポジトリが使う state と lock の object の範囲を払い出しの契約に明示し、払い出した state Bucket の bucket policy で、書き手・対象・操作を組で限る。lock の解除の role は state の本体を書けず、版の削除もできない。払い出した出力の Bucket の object の削除を拒む。本リポジトリの CI の role に、払い出した Bucket の object の読み書きを許さない。
5. 名前で区別する対象は、Bucket の名前と鍵の alias とする。払い出す Bucket の名前と鍵の alias は、本リポジトリの Bucket の名前と鍵の alias と交わらない。
6. 既存の環境で払い出しの鍵を作る apply-identity の role の権限（deployment-identity/ADR-0201 (enumerated-permissions) 決定3 は、apply-identity の role に state の鍵と出力の鍵を作る権限を与えない）は、払い出しの鍵を作る時点までに有効にする。権限と鍵は同じ昇格に入れてよい（同 決定3）。

## 検討した代替案

### 案A: 本リポジトリの3つの Bucket と2本の鍵を組み立てる構成を、もう1回呼ぶ

コードを足さずに済む。ただしその構成は本リポジトリの5つの role の ARN、固定の key、bootstrap の初回の例外を前提にしており、サービス基盤のリポジトリの role の組と key の範囲に合わない。前提を入力の切り替えで抱えると、repository-wide/ADR-0102 (use-case-centric-scope) 決定15 の切り替えに当たる。

### 案B: 本リポジトリの state Bucket の中の key として分ける

Bucket と鍵が増えない。ただし本リポジトリの state の鍵の Key Policy と state Bucket の bucket policy に、サービス基盤のリポジトリの role を加えることになり、repository-wide/ADR-0604 (state-split-by-apply-role) 決定16 の境界が resource policy の key の条件だけに掛かる。

## 保証範囲

- 保証すること: なし。決定1-5 の検査は未配線で、払い出しを置く変更が作る（検証方法）
- 保証しないこと: サービス基盤のリポジトリの中の state の分け方と lock（repository-wide/ADR-0604 (state-split-by-apply-role) 決定14）

## 検証方法

- Policy Test（未配線）: 払い出した state Bucket の bucket policy が、書き手・対象・操作の組を決定4 のとおりに限り、lock の解除の role の state の本体への書き込みと版の削除を拒むこと。払い出した出力の Bucket の object の削除を拒むこと。本リポジトリの CI の role に払い出した Bucket の object の読み書きが無く、払い出した state の鍵と出力の鍵の Key Policy の暗号の操作の許可先に、本リポジトリの CI の role が無いこと（決定4、repository-wide/ADR-0604 (state-split-by-apply-role) 決定16）
- Unit Test（未配線）: 払い出しの資源を dev・stg・prd・sandbox の identity root だけが持つこと、Bucket の名前と鍵の alias が本リポジトリのものと交わらないこと、暗号化・版の保持・保持日数（決定1・3・5）

## 見直し条件

- サービス基盤のリポジトリが、state の範囲を払い出しの契約の外に広げる必要を持った場合
