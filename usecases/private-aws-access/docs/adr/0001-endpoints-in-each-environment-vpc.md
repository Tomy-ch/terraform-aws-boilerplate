# ADR-0001: 各環境の VPC に AWS の service への VPC Endpoint を持ち、experimental で始める

- Status: Accepted
- Date: 2026-12-08
- Scope: private-aws-access
- Related: repository-wide/ADR-0102, repository-wide/ADR-0204, private-aws-access/ADR-0101, private-aws-access/ADR-0201

## Context

各環境のアカウントの VPC は `network-foundation` が持ち、どの Route Table も VPC の外への経路を持たない。VPC の中の workload が AWS の service の API（ECR、CloudWatch Logs、Secrets Manager など）を呼ぶには、VPC Endpoint が要る。VPC Endpoint は VPC に属し、同じ service の private DNS つきの interface 型の endpoint は、1つの VPC に持ち主が1つでなければならない。

このユースケースの出力を使う消費者（ECS を置くユースケースなど）は、まだ無い。入力 `ingress_from` と2つの出力の形は、実際の消費者の module とつないで確かめられていない。VPC の中から endpoint を通る通信も、まだ一度も通していない。

## Decision

1. VPC を持つ各環境のアカウント（dev・stg・prd・sandbox）で、AWS の service への interface 型と gateway 型の VPC Endpoint、その Security Group と ingress の規則、endpoint policy、endpoint の alarm を、このユースケースだけが持つ。
2. VPC・subnet・Route Table を持たない。`network-foundation` の出力（`vpc_id`・`private_subnet_ids`・`private_route_table_ids`）を、env から入力で受ける（repository-wide/ADR-0102 (use-case-centric-scope) 決定16）。data source で VPC を引かない。
3. endpoint を使う消費者は endpoint を作らない。消費者は自分の Security Group の ID と、使う機能を `ingress_from` に渡し、このユースケースの出力（機能ごとの Security Group の ID、S3 の prefix list の ID）を自分の Security Group の egress の規則の宛先に使う。
4. 消費者の Security Group とその egress の規則は、消費者の module が持つ。このユースケースは持たない。
5. tag を付けない。共通の tag の入力が配線されるまで、module ごとの tag の入力を作らない（repository-wide/ADR-0204 (no-generic-escape-hatch) 決定5）。
6. experimental で始める（repository-wide/ADR-0102 決定19）。stable へ昇格する条件は、次のすべてを満たすことである。

    - sandbox の実環境テストで、作成・設定の読み戻し・破棄・残存の照合が通る
    - VPC の中のクライアントから、許可した Security Group からは機能の操作が endpoint を通って成功し、許可していない Security Group からは届かないことを、実環境で確かめる
    - 最初の消費者の module が、`ingress_from` と2つの出力を、形を変えずに使える

7. 最初の消費者のユースケースを足す変更の時点と、v1.0.0 の版を切る時点の、早いほうで、決定6 の条件を判定する。満たせないときは、公開契約を直すか、このユースケースを削除する。直して続けるなら、次に判定する時点をこの決定に書き足す。時点を持たないまま experimental を続けない。昇格と削除は、どちらも人の判断を経る。削除は、このユースケースを範囲に含む計画（`docs/v1.0-plan/scope.md` 第7節）の変更を伴う。

## 検討した代替案

### 案A: 消費者のユースケースが自分の endpoint を持つ

同じ service の endpoint を2つの消費者が要るとき、持ち主が決まらない。private DNS つきの endpoint は VPC に1つしか置けないので、後から来た消費者の apply が落ちる。

### 案B: `network-foundation` が endpoint も持つ

どの service へ私設で届かせるかは、VPC に載る workload で決まる。VPC の持ち主が endpoint の集合と endpoint policy を持つと、workload を足すたびに VPC のユースケースを変えることになる。

### 案C: 一般 module `modules/vpc-endpoint` を置く

endpoint の集合、機能ごとの Security Group の分け方、endpoint policy の形は、このユースケースの設計であり、どのユースケースでも同じ形で成立する機構ではない（repository-wide/ADR-0102 決定15）。

### 案D: stable で始める

消費者の無い契約を、後方互換の保証の対象にすることになる。

## 意図的に捨てるもの

- 契約の後方互換の保証（experimental の間）
- 環境をまたいで endpoint を共有する構成（共有基盤用のアカウントを置かない）

## 保証範囲

- usecase の直下が resource と provider を持たないことは、層の検査が見る。
- このユースケースの下に、宣言の外の型の resource が無いことは、Policy（`PLAN-PAA-04`）が reference の plan で見る。
- experimental が外すのは公開契約の後方互換の保証だけである。型付きの入力、最小権限、Static Analysis・Contract Test・Policy Test・Unit Test は外さない（repository-wide/ADR-0102 決定20・21）。

## 検証方法

- `tests/contract.tftest.hcl`・`tests/validation.tftest.hcl`・`tests/composition.tftest.hcl` と、`internal/` の2つの module のテスト。
- 決定6 の条件は、実環境の観測で確かめる。どの mock のテストも見ない。1つ目の条件は、sandbox の実環境テスト（`terraform-test-sandbox.yaml` の job `test-sandbox-private-aws-access`）が見る。2つ目と3つ目の条件は、まだどの検査も見ない。VPC に workload を置く最初の消費者のユースケースを足す変更で確かめる。

## 影響

- VPC の中に workload を置くユースケースは、このユースケースの語彙に自分の機能が無ければ、語彙を足す変更をこのユースケースに入れる。
- env は、`network-foundation` の出力と、消費者の Security Group の ID と、`ops-notification` の Topic の ARN を、このユースケースへ渡す。

## 見直し条件

- 決定6 の条件を満たしたとき（stable へ昇格する）。
- 決定7 の時点で条件を満たせないとき。
- 共通の tag の入力が配線されたとき（決定5）。
