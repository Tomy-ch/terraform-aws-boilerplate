# ADR-0003: サービス基盤のリポジトリの CI の role と boundary を、dev・stg・prd・sandbox の identity root で払い出す

- Status: Accepted
- Date: 2026-12-12
- Scope: deployment-identity
- Related: repository-wide/ADR-0301, repository-wide/ADR-0602, repository-wide/ADR-0604, repository-wide/ADR-0605, deployment-identity/ADR-0001, deployment-identity/ADR-0101, deployment-identity/ADR-0201, state-backend/ADR-0002, image-registry/ADR-0101

## Context

repository-wide/ADR-0604 (state-split-by-apply-role) 決定14 は、dev・stg・prd・sandbox のアカウントに、本リポジトリとは別にサービス資源を持つサービス基盤のリポジトリを apply させる。repository-wide/ADR-0602 (bootstrap-and-ci-authentication) 決定20-22 は、その CI の plan・apply・lock の解除の3つの role と、その boundary と、サービス基盤のリポジトリが作る role の用途ごとの boundary を、その env の identity root が払い出すと決める。

この usecase は各アカウントの identity root が呼び、本リポジトリの CI の role（deployment-identity/ADR-0001 (ci-roles-in-management-account) 決定1）と、その権限（deployment-identity/ADR-0201 (enumerated-permissions)）を持つ。deployment-identity/ADR-0201 (enumerated-permissions) 決定1 は CI の role に permissions boundary を課さず、決定14・15 は apply の role が作る role に usecase ごとの boundary を課す。

## Decision

1. dev・stg・prd・sandbox の identity root の本 usecase が、サービス基盤のリポジトリの CI の plan・apply・lock の解除の role を1組ずつ持つ。3つの role はサービス基盤のリポジトリ専用で、本リポジトリの CI の role（deployment-identity/ADR-0001 (ci-roles-in-management-account) 決定1）の登録簿に数えない。deployment-identity/ADR-0201 (enumerated-permissions) 決定1 の「CI の role に permissions boundary を課さない」は本リポジトリの CI の role に限り、3つの role には決定5 の boundary を課す。管理・security・log-archive の identity root には置かない。
2. 信頼条件は deployment-identity/ADR-0101 (trust-by-immutable-environment-subject) 決定1・2 の形とし、既存の OIDC provider を使う。environment 名は役割から固定して作り、入力にしない。リポジトリと所有者の名前と ID は型付きの入力で受け、ワイルドカードを含む値を受けない。
3. plan の role と apply の role の双方に、決定6 の parameter の読み取りと、必要な資源の読み取りを与える。plan の role の書き込みは、払い出した plan の出力の Bucket への `s3:PutObject` に限る。apply の role に、払い出した state Bucket の state と lock の object の読み書きと、サービス資源の変更の Action を与える。出力を書く role の鍵の生成と復号は、各出力の object に限って Key Policy で許す。lock の解除の role には、払い出しの契約で特定した lock の object の一覧・読み取り・削除と、その復号だけを与える。
4. サービス資源の Action は deployment-identity/ADR-0201 (enumerated-permissions) と同じく、Provider が呼ぶ API から導いた列挙で与える。用途を足すときは、本 usecase の変更で Action・Resource・払い出しの契約の版を更新し、対象の4つの env の identity root を先に昇格する。最初の列挙は `image-registry` に要る操作とし、registry 単位のスキャンの設定は含めない（`account-baseline` が持つ）。
5. 3つの role に付ける boundary を1つ置く。Allow の上限は明示の列挙とする。boundary は、本リポジトリの state Bucket・plan の出力の Bucket・apply の出力の Bucket とその object、state の鍵と出力の鍵の ARN を対象とする操作を、読み取りと復号を含めて拒否し、bootstrap の構成物・統制の構成物・アカウントの前提の構成物と本リポジトリの CI の role の変更を拒否する。サービス基盤のリポジトリが作る role には、用途ごとの boundary を付けさせる。push の role には、既存の `image-registry` 用の boundary（deployment-identity/ADR-0201 (enumerated-permissions) 決定15）を指定する。apply の role の role の作成・変更は、用途ごとの boundary の ARN を条件 `iam:PermissionsBoundary` に持ち、boundary の解除、別の用途の boundary への差し替え、boundary の policy の変更を許さない。CI の boundary と用途ごとの boundary を1枚にまとめない。
6. 認証の後の識別子を、repository-wide/ADR-0605 (cross-account-values-via-shared-parameter) 決定8 の parameter として本 usecase が持つ。
7. 新しく作る資源と、移管で引き継ぐ資源を分ける。サービス基盤のリポジトリが新しく作る資源の名前の規則は、払い出しの契約が固定する。本リポジトリから移管する既存の資源（ECR の repository、鍵とその alias、push の role）は名前を変えず、権限では ARN で特定する。接頭辞による一括の例外を作らない。

## 検討した代替案

### 案A: サービス資源の Action の列挙をサービス基盤のリポジトリが持ち、本リポジトリは boundary だけを持つ

用途を足すたびに本リポジトリを変えなくてよい。ただし CI の role の Allow を、サービス基盤のリポジトリが自分で広げられることになる。広げる経路を boundary だけで止めるには、boundary の Allow の上限が実質的に Action の全体になり、repository-wide/ADR-0301 (least-privilege-policy) 決定8 の、Allow の `*` と `service:*` の禁止を boundary の列挙で守る意味が薄れる。

### 案B: CI の boundary と、サービス基盤のリポジトリが作る role の boundary を1枚にする

boundary の数が減る。ただし push の role の上限が CI の role の上限まで広がり、deployment-identity/ADR-0201 (enumerated-permissions) 決定14・15 が usecase ごとに分けた上限を崩す。

### 案C: 移管する既存の資源に、接頭辞の一括の例外を作る

移管の後も接頭辞で資源を分けられる。ただし例外の範囲が、移管しない本リポジトリの資源にも当たりうる。ARN で特定すれば、移管した資源だけを対象にできる。

## 保証範囲

- 保証すること: なし。決定1-7 の検査は未配線で、reference の plan の Policy Test と Unit Test は払い出しを置く変更が、実際の role での拒否の確かめは両方のリポジトリを使う sandbox の受け入れが作る（検証方法）
- 保証しないこと: サービス基盤のリポジトリが、決定4 の列挙の内で作る資源の形と保護（サービス基盤のリポジトリが持つ）。boundary の拒否のほかの経路で、サービス基盤のリポジトリの CI の role が本リポジトリの state に届かないこと

## 検証方法

- Policy Test（未配線）: 3つの role の信頼条件の完全一致とワイルドカードの不在、各 role への boundary の付与、boundary の Allow の列挙と Deny、role の作成・変更が用途ごとの boundary の ARN を条件に持つこと。plan の role 自身の policy が許す変更系の Action が `s3:PutObject` だけで、その Resource が払い出した plan の出力の Bucket の中の object の ARN に限られること（決定2・3・5）
- Unit Test（未配線）: 3つの role と parameter を dev・stg・prd・sandbox の identity root だけが持つこと、parameter の値（決定6）。lock の解除の role の `s3:ListBucket` の Resource が払い出した state Bucket の ARN に限られ、`s3:prefix` が払い出しの契約の lock の object の key と `StringEquals` で完全一致し、読み取りと削除が払い出しの契約の lock の object の ARN に限られ、復号を Key Policy が暗号化コンテキストで同じ object に限ること（決定1・3・6）
- 実環境の受け入れ（未配線）: サービス基盤のリポジトリの実際の role で、本リポジトリの state の読み取りと統制の構成物の変更が拒まれること（決定5）

## 見直し条件

- 決定4 の列挙を足す変更の頻度が、サービス基盤のリポジトリの変更を妨げるようになった場合
- サービス基盤のリポジトリが IAM の role を作る用途が `image-registry` の push の role のほかに増えた場合（用途ごとの boundary の置き方）
