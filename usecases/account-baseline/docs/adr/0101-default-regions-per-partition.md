# ADR-0101: リージョンごとの設定を repository-wide/ADR-0209 の集合に置き、有効なリージョンが集合の外なら plan を止める

- Status: Accepted
- Date: 2026-11-24
- Scope: account-baseline
- Related: repository-wide/ADR-0204, repository-wide/ADR-0207, repository-wide/ADR-0208, repository-wide/ADR-0209, account-baseline/ADR-0001, account-baseline/ADR-0102, account-baseline/ADR-0105

## Context

リージョンごとの設定を置く集合と、その置き方（`for_each` と `region = each.key`）、CI の経路は repository-wide/ADR-0209 (default-regions-for-regional-controls) が持つ。決定1・2 は repository-wide/ADR-0209 決定2・3 の account-baseline への適用であり、account-baseline に固有の決定は決定3 以降である。

EC2.7・IAM.28・Config.1・EC2.172・SSM.6・SSM.7・EMR.2 はリージョンごとに評価する。AWS SRA は Config を「each member account and AWS Region that contains the resources」で有効にすることを求める。既定のリージョンより後のリージョンは opt-in で、有効にすると、アカウントで使えるリージョンが集合より広がる。

## Decision

1. リージョンごとの設定は、repository-wide/ADR-0209 (default-regions-for-regional-controls) の集合（`modules/default-regions` の出力）のすべてに、`for_each` と resource の `region = each.key` で置く。provider は1つのままにする。
2. `modules/default-regions` が key を持たない partition では、`data.aws_partition` の postcondition で plan を止める。
3. アカウントで有効なリージョンが集合の外を含むなら、`data.aws_regions`（引数なし）の postcondition で plan を止める。opt-in のリージョンが有効なアカウントには置けない。
4. opt-in のリージョンの有効化は、メンバーの OU に付ける SCP で拒む。SCP の付け先は `organization-baseline` が持つ。管理アカウントには SCP が効かないので、管理アカウントの opt-in のリージョンは、決定3 の事後の検出だけになる。
5. internal の module は、全リージョンへ置くリージョンごとの設定を `internal/regional-controls` に、アカウントに1つの設定を `internal/account-controls` にまとめ、集合を受けて `for_each` で展開する場所と、集合を受けない場所を module の境界で分ける。Config の記録は `env` で有無が変わり、置くリージョンが使うリージョンなので、`internal/config-recorder` に分ける（account-baseline/ADR-0102 (config-recorder-except-sandbox) 決定1・6）。ECR の registry のスキャンの設定も、`env` で有無が変わり、置くリージョンが使うリージョンなので、`internal/registry-scanning` に分ける（account-baseline/ADR-0105）。

## 検討した代替案

### 案A: provider のリージョンだけに置く

EC2.7・IAM.28・Config.1 ほかが、ほかのリージョンで外れる。外れることを repository-wide/ADR-0207 (default-value-policy) 決定11 の逸脱として記録することになる。使わないリージョンに作られた資源の暗号化・外部アクセス・構成の履歴を失う。

### 案B: `data.aws_regions` の名前を `for_each` に使う

repository-wide/ADR-0209 (default-regions-for-regional-controls) の案B と同じ理由で採らない。集合が plan で決まらず、opt-in のリージョンが黙って加わる。

### 案C: 組織の SCP が許すリージョンの集合を入力で受ける

リージョンを許可の一覧で絞る SCP は持たない（`organization-baseline` の SCP は拒否の一覧の方式）。既定のリージョンは無効にできないので、集合を絞っても、そこに資源を作られうることは変わらない。

### 評価

| 評価軸 | 案A | 案B | 案C | 採用案 |
| --- | --- | --- | --- | --- |
| Security | 低 | 中（集合が黙って変わる） | 中 | 高 |
| Testability | 高 | 低（集合が plan で決まらない） | 中 | 高 |
| Contract Clarity | 高 | 中 | 低（AWS の表現を入力に取る） | 高 |
| Maintainability | 高 | 低 | 中 | 中（17倍の instance） |
| Scope Control | 中 | 低 | 低 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

- opt-in のリージョンを使うこと
- aws の外の partition で使うこと

## 保証範囲

- 保証すること: reference の plan で、リージョンごとの設定が宣言した集合のリージョンに過不足なく在ること（Config の記録のリージョンは account-baseline/ADR-0102 が持つ）。partition が `aws` でなければ plan で落ちること。アカウントで有効なリージョンが集合の外を含めば plan で落ちること
- 保証しないこと: 管理アカウントで opt-in のリージョンが有効にされることを拒むこと。決定3 の検出は Terraform の評価であって CI のゲートの Policy ではなく、その plan を走らせない経路では効かない。集合のすべてのリージョンへの apply の role の権限と egress は repository-wide/ADR-0209 決定4・5 が持つ

## 検証方法

- Unit Test: `tests/contract.tftest.hcl` の `workload_account` が aws の集合（17、opt-in の `af-south-1` を含まない）が届くことを、`unsupported_partition` が aws の外の partition で plan が落ちることを確かめる。`internal/regional-controls/tests/` の `opt_in_region_enabled` が、集合の外の有効なリージョンで plan が落ちることを、`empty_regions` が空の集合を拒むことを確かめる
- Policy Test（`make tf-policy`）: `PLAN-ACB-01` が、account-baseline の reference の plan の usecase の instance ごとに、リージョンごとの型と、SSM の2つの設定のそれぞれが `conftest/plan/decl.json` の `default_regions.aws` に過不足なく在ることを見る（Config の型は account-baseline/ADR-0102 の検証方法）。region が plan で決まらない変更も落とす

## 影響

- 各リージョンの instance が集合の数だけ増え、apply の role の権限と CI の egress も集合のリージョンについて要る
- aws の17の集合の正は `modules/default-regions` で、写しのずれは次が落とす
  - `conftest/plan/decl.json` の `default_regions.aws`: module とずれると、reference の plan に置かれるリージョンと宣言が食い違い、`make tf-policy` の `PLAN-ACB-01` で落ちる
  - `tests/contract.tftest.hcl` の `workload_account`（件数17、`ap-northeast-1` を含み `af-south-1` を含まない）: 件数かこの2つの要素が変わると `make tf-test` で落ちる。件数を変えずにほかのリージョンを入れ替えることは、このテストでは落ちず、`PLAN-ACB-01` が落とす

## 見直し条件

- opt-in のリージョンを使う利用者が現れたとき
- aws の外の partition で使う利用者が現れたとき
