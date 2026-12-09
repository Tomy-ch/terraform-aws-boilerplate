# ADR-0301: AWS Config の組織のルールと conformance pack を配らない

- Status: Accepted
- Date: 2026-12-09
- Scope: security-tooling
- Related: repository-wide/ADR-0102, repository-wide/ADR-0207, repository-wide/ADR-0401, repository-wide/ADR-0402, repository-wide/ADR-0601, account-baseline/ADR-0102, security-tooling/ADR-0001, security-tooling/ADR-0201

## Context

AWS Config の記録（recorder と配信）は、sandbox のほかのアカウントの、使うリージョン（repository-wide/ADR-0209 決定8）に `account-baseline` が置く（account-baseline/ADR-0102 (config-recorder-except-sandbox)）。記録した構成を規則で評価するもの（Config のルール）は、このリポジトリに無い。

AWS は、評価を組織に配る形を2つ持つ。組織のルールと、組織の conformance pack である。どちらも、Config の委任管理者から、リージョンごとに配る。AWS Security Reference Architecture（SRA）の Security Tooling のアカウントの節は "The AWS Config delegated administrator SHOULD deploy a common set of organization Config rules to all accounts. Exclusions MAY be specified and SHOULD be documented." と書き、SRA の checklist は "AWS Config conformance packs SHOULD be deployed uniformly to all member accounts from the delegated administrator account." と書く。

同じ規則の評価は、Security Hub CSPM の標準も持つ。Security Hub CSPM は、標準の control ごとに、自分用の service-linked のルールを Config に作る。利用者が同じルールを置いていても、別に作る。AWS は2つの使い分けを次のように書く。

- AWS Config の FAQ: "Use AWS Security Hub CSPM when you want AWS security best-practice checks with findings management, investigation through Amazon Detective, and automated response through Amazon EventBridge. Use a managed conformance pack when you need to evaluate and report your resources against a specific compliance or governance framework, including frameworks that Security Hub CSPM doesn't offer. Use a custom conformance pack to assemble your own standard, which can mix security, operational, and cost checks."
- SRA の Security Tooling の節の、Security Hub CSPM の Design considerations: "If a compliance standard, such as PCI-DSS, is already present in Security Hub CSPM, the fully managed Security Hub CSPM service is the easiest way to operationalize it. However, if you want to assemble your own compliance or security standard, which might include security, operational, or cost optimization checks, AWS Config conformance packs offer a simplified customization process."

Config のルールが足せる評価は、3種類に分かれる。

| 種類 | 中身 | Security Hub CSPM の標準 |
| --- | --- | --- |
| A | 標準に在る規則（このリポジトリが control の ID で「従う」と記録しているもの） | Security Hub CSPM と、その標準と control が有効なアカウントとリージョンで、対象の resource が評価の前提を満たせば、評価する |
| B | このリポジトリの ADR から導く規則で、標準に無いもの（通知の行き先、配信元の集合、信頼の条件など） | 評価しない |
| C | AWS が sample として配る conformance pack の規則 | 一部が重なる。重なりの表は作っていない |

B を Config で評価するには、当たる managed のルールが在ればそれを使い、無ければ、Policy Test（Rego）で書いた規則を Guard で書き直した custom のルールにする。B の数と、managed のルールが当たる数は、数えていない。B を Config が評価できるか（記録する型と属性、Guard で読める範囲）も確かめていない。

このリポジトリは、規則への適合を、いまは次の3つで見ている。

- Terraform の変更は、Policy Test が plan で見る（repository-wide/ADR-0402 (policy-test-scope-and-verification)）
- 適用の後のずれは、宣言か state に在る resource について、定期の plan が見る（repository-wide/ADR-0601 (change-delivery-path) 決定12）。定期の plan は、1日1回の起動で、sandbox を除く昇格済みの root を対象にし、plan に現れて drift の判定の対象に残る差分を見る（発火側が所有する属性だけの更新は除く）。Policy Test は掛けないので、規則の評価のやり直しではない。plan の前か後に state の lock file が見つかった回は判定しない。plan の途中だけの apply との重なりは検出しない。定期の実行そのものは保証しない
- 人による変更のうち、SCP が列挙して拒む操作は、その SCP の付け先のアカウントで拒まれる。CI の role の権限は、その role にできる操作を限るだけで、人が使うほかの role を拒まない

Config のルールの結果は、評価の起きたアカウントとリージョンに出る。Security Hub CSPM が有効なリージョンでは、有効にした後に行われた managed と custom のルールの評価の所見を、同じリージョンの Security Hub CSPM が受け取る（Security Hub CSPM の service-linked のルールの評価は除く）。メンバーのアカウントの結果を security のアカウントの通知の Topic へ運ぶ配線は、このリポジトリに無い。

この ADR は、記録した構成を Config のルールと conformance pack で評価するかどうかを決める。組織に配る形と、その代わりにアカウントごとに置く形を扱う。Security Hub CSPM を有効にするかどうかと、Config の集約（aggregator）を置くかどうかは、この ADR は決めない。

## Decision

1. Config の組織のルール（managed・custom）と、組織の conformance pack を、配らない。
2. 種類 A を、Config の組織のルールとして重ねて置かない。種類 A が評価されるのは、Security Hub CSPM と、その標準と control が有効なアカウントとリージョンに限る。Security Hub CSPM を有効にする決定と、標準と control の選び方は、この ADR の外に在る。
3. 種類 B と C の評価を、Config で持たない。B は、Policy Test と、定期の plan と、SCP が見る範囲に留める。
4. 組織に配る形の代わりに、アカウントごとのルールと conformance pack（各 root が自分のアカウントに置く形）を採らない。メンバーが変えられる形になり、SRA の "Organization Config rules MUST be deployed from the delegated administrator account so that member accounts cannot modify them." の狙いから外れる。`account-baseline` は、Config のルールと conformance pack を unsupported に置いている。
5. 組織に配らないので、配布に要る委任の登録（`config-multiaccountsetup.amazonaws.com`）を、`organization-baseline` に求めない。集約のための登録（`config.amazonaws.com`）は、この決定の外に在る。

## 公式推奨からの逸脱

repository-wide/ADR-0207 (default-value-policy) 決定11 の記録。

- 外れる公式推奨: SRA の "The AWS Config delegated administrator SHOULD deploy a common set of organization Config rules to all accounts." と、SRA の checklist の "AWS Config conformance packs SHOULD be deployed uniformly to all member accounts from the delegated administrator account."
- 外れる理由: 種類 A を Config の組織のルールでも置くと、同じ control が有効で、対象の resource が評価の前提を満たすところでは、同じ規則の評価と所見が2系統になる（Context の、AWS の使い分けの2つの文）。種類 B は、managed のルールが当たらないものを、Rego と Guard の2つの言語で持つことになる。種類 C のうち CIS の sample は v1.4 までで、Security Hub CSPM では、標準として CIS の v5.0.0 を選べる。ほかの sample と標準の重なりは、確かめていない
- ユースケース上の制約: `security-tooling` は、組織の検知を security の委任管理者で持つ（security-tooling/ADR-0001 (security-account-delegated-admin)）。メンバーのアカウントの Config の結果を、security の通知の Topic へ運ぶ配線を持たない。配っても、このリポジトリの配線では、結果は security の通知の Topic に届かない
- 影響
  - security: 種類 B と、有効な標準の control が対象にしない resource は、Config のルールでは評価されない。宣言か state に在る resource の変更は、定期の plan が判定できた回に、drift の判定の対象に残る差分として分かる。検出までの時間は保証しない。次の plan の前に元へ戻された変更と、plan に差分として現れない変更は、分からない。Security Hub CSPM と、当たる標準と control が有効でないアカウントとリージョンでは、種類 A も実環境では評価されない
  - availability: この決定が変える稼働中の resource は無い
  - cost: Config のルールの評価の料金は、この決定では増えない
- 代替案: 「検討した代替案」の案S・案P・案A
- 見直し条件: 末尾の「見直し条件」の節

## 検討した代替案

### 案S: 種類 B から選んだ少数を、組織のルールで配る

独立に検出したい規則を選び、当たる managed のルールか、custom のルールで、使うリージョン（repository-wide/ADR-0209 決定8）に配る。配る先では Config の記録が有効であることが要るので、recorder の無い sandbox を除く。委任管理者から管理アカウントへ配るには、要る service-linked role が管理アカウントに無ければ、人が作る。委任の登録、信頼アクセス、security の CI の role の権限、SCP の文が要る。custom のルールは、加えて Guard の規則とそのテストが要る。Provider の文書は、組織の managed のルールを管理アカウントで作ると書き、AWS の API リファレンスは委任管理者を認める（食い違い。解いていない）。

### 案P: sample の conformance pack を配る

CIS か Well-Architected の Security Pillar の sample を、案S と同じ配り先に配る。Guard の規則は要らない。CIS の sample は v1.4 までで、Security Hub CSPM では、標準として CIS の v5.0.0 を選べる。

### 案A: アカウントごとのルール

`account-baseline` が、各 root でルールを置く。委任の登録が要らない。メンバーが変えられる（決定4）。

### 評価

| 観点 | 採用案 | 案S | 案P | 案A |
| --- | --- | --- | --- | --- |
| Security | 種類 B と、有効な標準の control が対象にしない resource を、Config のルールで評価しない | 選んだ規則を、変更の契機か周期で評価する。結果を security の通知の Topic へ運ぶ配線は無い | sample の範囲を評価する。結果を security の通知の Topic へ運ぶ配線は無い | 案S と同じ。メンバーがルールを変えられる |
| Testability | 足す検査は無い | 配布の状態を読む確かめが要る。custom のルールは、Guard の規則のテストも要る | 配布の状態を読む確かめが要る | 各 root の配線の検査が要る |
| Contract Clarity | 公開契約は変わらない | 配るルールの一覧が契約に入る | pack の名前と版が契約に入る | `account-baseline` の契約が変わる |
| Scope Control | 文書だけ | `organization-baseline`・`deployment-identity`・`security-tooling` に及ぶ | 案S と同じ | すべての env の root に及ぶ |
| 公式推奨との関係 | SRA の SHOULD 2つから外れる。使い分けの2つの文には沿う | 共通のルールの SHOULD に沿う。pack の SHOULD から外れる | pack の SHOULD に沿う。共通の組織のルールの SHOULD は別の項目で、pack を配ることで満たすかは確かめていない。使い分けの文には沿わない | 委任管理者から配る MUST の狙いから外れる |

## 意図的に捨てるもの

- 種類 B の規則の、Config のルールによる評価（変更の契機と周期）
- 宣言にも state にも無い resource に対する、このリポジトリが置く Config のルールによる評価
- Security Hub CSPM に無い枠組みへの、conformance pack による報告

## 保証範囲

- 保証すること: 無い。この ADR は構成物を置かない
- 保証しないこと
  - 種類 A が実環境で評価されていること。Security Hub CSPM の有効化と、標準と control の選び方に依る
  - 種類 B が、適用の後も規則に合っていること。定期の plan が見るのは、宣言か state に在る resource の、判定できた回の、drift の判定の対象に残る差分だけで、規則の評価ではない
  - 宣言にも state にも無い resource が規則に合っていること
  - 誰かが、アカウントの中で Config のルールや pack を置いていないこと。置くことを拒む SCP の文は無い

## 検証方法

- 構成物を置かないので、Unit Test と Policy Test は無い
- Config のルールと conformance pack の宣言を、木の全体で拒む検査は無い。HCL の規則 `IC010` は、分類の宣言（`conftest/hcl/infra_code/decl.json`）に無い型を拒むので、ルールと pack の型を足す変更は、分類の宣言の変更を伴う。分類に足せば、`IC010` では拒まれない。足す変更は、この ADR の変更を伴う
- 委任の登録は、`organization-baseline` の Unit Test が、既存の resource の key（サービスの主体）と登録先を完全一致で見る。配布用の主体を同じ宣言に足せば落ちる。別の resource として足す変更と、key を変えずに主体の引数だけを変える変更は見ない
- 実環境に、人が置いたルールや pack が無いことは、見ない

## 影響

- `account-baseline` の unsupported の「Config rule と conformance pack」の行は、この ADR を指す
- Security Hub CSPM の標準を有効にする決定は、種類 A の評価を、この ADR の代わりに負う

## 見直し条件

- Security Hub CSPM を置かないと決めたとき
- Security Hub CSPM の標準の control が、期待した違反を検出しなかったとき
- 種類 B の中に、定期の plan では要る検出の時間を満たせない規則か、その変更を拒む SCP が当たらない主体が変えうる規則が見つかったとき
- Security Hub CSPM に無い枠組みへの報告が要るとき
- メンバーのアカウントの Config の結果を、security のアカウントへ運ぶ経路ができたとき
