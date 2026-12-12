# default-regions

partition ごとの、AWS が既定で有効とするリージョン（opt-in でないもの）の集合を出力する一般 module（ADR-0102 決定12、[ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md)）。resource と provider を持たない。リージョンごとの安全側の設定を置く usecase と、それを apply する CI の role の権限が、同じ集合を読む。使うリージョン（呼ぶ側の provider のリージョンと us-east-1）の集合も出す。

## 持つもの

| 出力 | 値 | 使う側 |
| --- | --- | --- |
| `by_partition` | partition を key にした、既定で有効なリージョンの set。`aws` の17だけを持つ | `account-baseline`（Config の記録の外のリージョンごとの設定の `for_each` と `region = each.key`）、`deployment-identity`（CI の role の `aws:RequestedRegion` の Deny と `ec2:Region` の条件）、`organization-baseline`（対応する partition の確かめ）、`audit-evidence`（GuardDuty の書き出しのリージョンが opt-in でないことの確かめ） |
| `used_by_partition` | partition を key にした、使うリージョン（入力 `home_region` と us-east-1）の set。`aws` だけを持つ | `organization-baseline`（`deny-enable-region` の `DenyUnusedRegions` の `aws:RequestedRegion`、`organization_admin` の Deny、委任管理者の指定）、`account-baseline`（Config の記録）、`security-tooling`（GuardDuty の finding の書き出し先の `for_each`） |

入力は `home_region`（必須。呼ぶ側の provider のリージョン。`data.aws_region` の値を渡す）だけで、集合そのものは入力にしない。`make egress-check` は、`home_region` に渡した `data.aws_region.<name>.region` を root の aws の provider の region として解く

既定で有効なリージョンは、2019年3月20日より前に提供されたもので、無効にできない（AWS Account Management Reference Guide「Enable or disable AWS Regions in your account」）。集合は増えも減りもしないので、literal で持つ。

## 持たないもの

- `aws` の外の partition の集合。key を置かないので、読む usecase は plan を止めるか、文を置かない（ADR-0209 決定2・4）
- opt-in のリージョン（ADR-0209 の意図的に捨てるもの）
- 利用者の入力。集合を入力にしない（ADR-0204 決定2、ADR-0208 決定3）。`home_region` は利用者の入力ではなく、呼ぶ側の provider のリージョンである

## 写し

Terraform を読まない道具のための写しは次の3つに限る（ADR-0209 決定6）。

- `conftest/plan/decl.json` の `default_regions.aws`: account-baseline の reference の plan のリージョンとずれると `PLAN-ACB-01` が、CI の role の Deny（使うリージョンに限る service の外の Action）とずれると `PLAN-REGION-02` が落とす
- `conftest/plan/decl.json` の `organization_baseline.unused_regions.used_regions`: 使うリージョン（`used_by_partition`）の写し。SCP と Inspector の policy のリージョン（`PLAN-ORG-*`）、account-baseline の Config の型のリージョン（`PLAN-ACB-01`）、CI の role の Deny のうち使うリージョンに限る service の Action のもの（`PLAN-REGION-02`）とずれると落ちる
- `.github/egress.toml` の `region_set`: 集合に置く root を実行する job を宣言する変更が足す。置く region と宛先の region がずれると `make egress-check` が落とす

## 保証しないもの

- 集合が AWS の定義と一致すること。`tests/contract.tftest.hcl` は、テストに書いた17のリージョンとの完全一致を見るので、AWS の定義が変わってもテストは落ちない
- usecase が、この module を呼ばずに同じ集合を literal で書くことを拒むこと。レビューだけが見る

## 版

- Terraform は `>= 1.7.0, < 2.0.0`。provider を持たない

## 公式実装の参照（ADR-0206 決定7・8）

参照日: 2026-11-25

- 参照した一次資料: AWS Account Management Reference Guide「Enable or disable AWS Regions in your account」（既定で有効な17のリージョンの表と、opt-in のリージョンの表）
- AWS / HashiCorp が publisher の、リージョンの集合を持つ Registry module は探していない。集合は AWS の定義の写しで、機構を持たないためである
- AWS Provider v6.70.0: この module は provider を持たず、Provider の文書から取った知見は無い。集合を使う usecase（`account-baseline`・`deployment-identity`）が `for_each` と `region` の引数で使う版である

採用した知見:

- 集合は、2019年3月20日より前に提供された、既定で有効なリージョンとする。無効にできないので、どのアカウントでも有効である（同ガイド）
- 集合は増えも減りもしないので、literal で持つ

採用しなかった知見と理由:

- `data.aws_regions` で有効なリージョンを読むこと: 結果がアカウントの状態で変わり、plan の時点で API を呼ぶ。CI の role の権限と egress の宛先を、固定の集合で列挙できない（[ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md) 決定3）
- SSM の公開 parameter（`/aws/service/global-infrastructure/regions`）から集合を組むこと: opt-in のリージョンも含み、plan の時点で API を呼ぶ。同じ理由で採らない
