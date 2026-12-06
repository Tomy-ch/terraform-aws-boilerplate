# ADR-0104: sandbox にだけ、アカウントの ID を含む account alias を置く

- Status: Accepted
- Date: 2026-12-06
- Scope: account-baseline
- Related: repository-wide/ADR-0401, repository-wide/ADR-0602, account-baseline/ADR-0201, deployment-identity/ADR-0201

## Context

sandbox の実環境テストの余剰は、掃除の job が aws-nuke（ekristen 版）で消す（#76）。aws-nuke は、対象のアカウントに account alias が無いと実行を止める。アカウントの取り違えへの防御の1つとして、alias の確認を外さずに使う。

account alias はアカウントに1つしか置けず、AWS の全体で一意である。アカウントに1つの設定の持ち主は account-baseline である（account-baseline/ADR-0001）。

## Decision

1. account-baseline は、env が `sandbox` のときだけ account alias を置く。ほかの env には置かない。
2. 名前は `<project>-sandbox-<アカウントの ID>` とする。アカウントの ID を含めて、AWS の全体で一意にする。
3. alias は63文字までなので、`project` が42文字を超える sandbox の構成は plan で落とす（`internal/account-controls` の precondition）。
4. alias の作成と削除は、sandbox の CI の apply の role だけに許す（deployment-identity/ADR-0201 決定13）。組織の拒否（`deny-baseline-stop`）は、CI の apply の role の外の alias の作成と削除を拒む（account-baseline/ADR-0201 決定1）。

## 検討した代替案

### 案A: すべての env に alias を置く

掃除は sandbox でしか走らない。ほかの env に置く理由は道具の要求だけで、管理アカウントではサインインの URL が変わる。道具の都合を、使わない env へ焼き付けることになる。

### 案B: alias を env の root で直接持つ

アカウントに1つの設定の持ち主が2つになる。account-baseline/ADR-0001 と、層の宣言の `singletons` に反する。

### 案C: 掃除の側で alias の確認を外す（aws-nuke の `--no-alias-check`）

アカウントの取り違えへの防御が1つ減る。#76 の判断で退けた。

### 評価

| 評価軸 | 案A | 案B | 案C | 採用案 |
| --- | --- | --- | --- | --- |
| Security | 中 | 中 | 低 | 高 |
| Testability | 中 | 中 | 中 | 高 |
| Contract Clarity | 中 | 低 | 中 | 高 |
| Maintainability | 低（使わない env の設定） | 低（持ち主が2つ） | 中 | 高 |
| Scope Control | 低 | 低 | 中 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

sandbox の外のアカウントを alias で見分けること。サインインの URL を読みやすい名前にすること。

## 保証範囲

- 保証すること: sandbox でだけ alias を置き、名前が `<project>-sandbox-<アカウントの ID>` であること。42文字を超える `project` の sandbox の構成を plan で落とすこと。alias の作成と削除の権限が sandbox の CI の apply の role にだけ在ること。`deny-baseline-stop` が alias の作成と削除を拒むこと
- 保証しないこと: AWS の全体で名前が衝突しないこと（アカウントの ID を含めることで避けるが、検査は apply の時だけである）。既に別の alias を持つ sandbox のアカウントで、作成が通ること（apply が落ちる。人が既存の alias を確かめる）

## 検証方法

- Unit Test: `internal/account-controls/tests/account-controls.tftest.hcl` が、alias を置くこと・置かないこと・3文字と63文字の境界と、64文字・連続ハイフン・先頭と末尾のハイフンを落とすことを確かめる。`tests/contract.tftest.hcl` が、sandbox でだけ alias が在り、名前が規則どおりであること（42文字の project で63文字）を確かめる。sandbox の root が env sandbox で呼ぶことを見るテストは無い（出力を持たないため）
- Unit Test（deployment-identity）: `internal/github-oidc/tests/permissions.tftest.hcl` が、alias の権限が sandbox の role にだけ在ることを確かめる
- Policy Test（`make tf-policy`）: `PLAN-ORG-09` が `deny-baseline-stop` の拒む Action に alias の作成と削除が在ることを、`PLAN-AWP-01` が alias の書き込みを env が sandbox の instance にだけ許すことを、`PLAN-STATE-*` が alias の削除と置換を止めることを見る
