# ADR-0301: registry のスキャンの設定を持たず、repository 単位の scan on push だけを置く

- Status: Accepted
- Date: 2026-11-19
- Scope: image-registry
- Related: repository-wide/ADR-0102, repository-wide/ADR-0207, repository-wide/ADR-0401, repository-wide/ADR-0402

## Context

Security Hub の ECR.1 は push 時か継続のスキャンを、Inspector.2（FSBP）は Inspector の ECR のスキャン（ENHANCED）を求める。AWS はスキャンの設定を private registry 単位で置くことを推奨し、repository 単位の `PutImageScanningConfiguration` の非推奨化を予告している。registry のスキャンの設定はアカウント×リージョンに1つで、2つの宣言は互いに上書きし、destroy すると BASIC（規則なし）に戻る。Inspector の ECR のスキャンを有効にする操作も、同じ設定を ENHANCED に書き換える（Amazon Inspector User Guide「Activating a scan type」）。このユースケースは実環境テストで複製を作る区分にあり（repository-wide/ADR-0401 (testing-policy) 決定14）、検証の fixture はユースケースの root だけを呼ぶ（repository-wide/ADR-0102 (use-case-centric-scope) 決定12）。root がアカウントに1つの設定を持つと、複製が常駐の設定を上書きする。Trivy（AVD-AWS-0030）と Checkov（CKV_AWS_163）は repository 単位の `scan_on_push` だけを見る。

## Decision

1. このユースケースは registry のスキャンの設定を持たない。アカウントかリージョンに1つしか置けない設定は `account-baseline` が持つ（repository-wide/ADR-0102 (use-case-centric-scope) 決定16）。
2. repository 単位の `scan_on_push = true` を置く。道具の要求を値で満たすもので、抑止ではない。
3. このユースケースは create on push・pull through cache・replication を使わない。
4. Inspector の有効化はこのユースケースが持たない（scan type とリージョンは security-tooling/ADR-0401、有効・無効を配る policy は `organization-baseline`）。

## 検討した代替案

### 案A: このユースケースが registry のスキャンの設定を持つ

複製が常駐の設定を上書きする。複製から外すには、fixture が root を呼ばない形（層の規則に反する）か、root に設定を作らない入力（安全側の設定を外す口）が要る。Inspector の有効化とも書き手が重なる。

### 案B: `security-tooling` が持つ

`security-tooling` は委任管理者のアカウントで組織の側の検知を持つ。registry のスキャンの設定はアカウントごとの設定である。

設定の値の比較（BASIC、`SCAN_ON_PUSH`、filter）は、設定を持つ側の ADR が持つ。

## 保証範囲

- 保証すること: repository 単位の `scan_on_push` が `true` であること。このユースケースが registry のスキャンの設定を書かないこと
- 保証しないこと: このユースケースの repository が継続スキャンされること（registry のスキャンの設定と Inspector の有効化による）。ENHANCED の下で repository 単位の `scan_on_push` がどう扱われるか

## 検証方法

- 層の検査（`make layer-check` の `LY401`）: 宣言 `singletons` の `aws_ecr_registry_scanning_configuration` の持ち主が `account-baseline` で、このユースケースの下に置くと落ちる
- Security: Trivy AVD-AWS-0030、Checkov CKV_AWS_163

## 影響

このユースケースの repository が継続スキャンされるかは、registry のスキャンの設定に依る。

## 見直し条件

- AWS が repository 単位のスキャンの設定を廃止したとき（決定2 を外す）
