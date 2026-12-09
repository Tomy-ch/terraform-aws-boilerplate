# ADR-0101: endpoint の集合を、消費者が使う機能から導く

- Status: Accepted
- Date: 2026-12-08
- Scope: private-aws-access
- Related: repository-wide/ADR-0102, repository-wide/ADR-0201, repository-wide/ADR-0204, repository-wide/ADR-0207, repository-wide/ADR-0301, private-aws-access/ADR-0001, private-aws-access/ADR-0201

## Context

interface 型の endpoint は、service ごと・AZ ごとに ENI を持ち、時間で課金される。どの service の endpoint が要るかは、VPC に載る workload が何をするかで決まる。

AWS Security Hub の AWS Foundational Security Best Practices は、VPC ごとに interface 型の endpoint が在ることを求めるコントロールを持つ（EC2.10 = EC2、EC2.55 = ECR API、EC2.56 = Docker Registry、EC2.57 = Systems Manager、EC2.58 = Incident Manager Contacts、EC2.60 = Incident Manager）。これらのコントロールが見るのは endpoint が在るかどうかだけで、endpoint policy・Security Group・private DNS は見ない。

`aws_vpc_endpoint` は、Security Group・subnet・Route Table の関連付けと endpoint policy を、自分の引数でも、別の resource（3つの association 型と `aws_vpc_endpoint_policy`）でも書ける。Provider は、endpoint の引数に書いた関連付けの集合を、読み取りのたびに全体で突き合わせる。

## Decision

1. endpoint の集合を選ぶ入力を作らない。service の名前も、有効化の真偽値も受けない。集合は、入力 `ingress_from` の各消費者の `uses`（その消費者が使う機能）の和から導く。どの消費者も使わない機能の endpoint と Security Group は作らない。
2. 機能は、消費者の行為で名前を付けた閉じた語彙である。機能から、その機能が要る interface 型の service の集合と、endpoint policy が通す Action の集合が決まる。

    | 機能 | 消費者の行為 | interface 型の service | gateway 型 |
    | --- | --- | --- | --- |
    | `image_pull` | 同じアカウントの ECR から image を pull する | `ecr.api`・`ecr.dkr` | S3 |
    | `log_write` | 自分の Log Group の stream へログを書く | `logs` | 無い |
    | `secret_read` | 同じアカウントの Secrets Manager の secret を読む | `secretsmanager` | 無い |

    1つの機能は2つ以上の endpoint を束ねうる。1つの service は2つ以上の機能に属しうる。そのとき、その service の endpoint は、属する機能の Security Group をすべて付け、Action の和を通す。

3. S3 の gateway 型の endpoint は、`image_pull` を使う消費者が居るときだけ置く。ECR は image の layer を S3 から渡す。
4. Security Group は機能ごとに1つ作り、その機能の endpoint にだけ付ける。ingress の規則は、その機能を `uses` に挙げた消費者の Security Group からの 443/tcp だけである（repository-wide/ADR-0301 (least-privilege-policy) 決定14）。CIDR と prefix list の規則を持たない。egress の規則を持たない。
5. `aws_vpc_endpoint` の `security_group_ids`・`subnet_ids`・`route_table_ids` を、endpoint の引数で排他に持つ。3つの association 型を置かない（repository-wide/ADR-0102 (use-case-centric-scope) 決定18 のただし書き）。帯域外で足された関連付けが plan の差分に出る。作成の直後に VPC の既定の Security Group が付く間を作らない。
6. interface 型の endpoint は `private_dns_enabled = true` を明示する。Provider の既定は `false` であり、`ecr.dkr` は private DNS を必須とする。入力にしない。
7. endpoint policy を持てない service を、語彙に入れない。endpoint service が endpoint policy を持てることを、plan の `precondition` で確かめる。
8. AWS Security Hub の次のコントロールに従わない（repository-wide/ADR-0207 (default-value-policy) 決定11）。

    | 項目 | 中身 |
    | --- | --- |
    | 外れる推奨 | EC2.10・EC2.57・EC2.58・EC2.60（VPC ごとに EC2・Systems Manager・Incident Manager Contacts・Incident Manager の interface 型の endpoint を置く）。`image_pull` を使う消費者が居ない VPC では、EC2.55・EC2.56（ECR API・Docker Registry）にも従わない |
    | 外れる理由 | その service の API を VPC の中から呼ぶ消費者が居ない。コントロールは endpoint が在るかだけを見るので、すべてを拒む endpoint policy と、規則の無い Security Group を付けた endpoint でも満たせる。その endpoint は、誰も通れない経路と ENI を足すだけで、コントロールの目的（API への私設の到達）を与えない |
    | ユースケース上の制約 | endpoint が在ることと、そこへ届く消費者が居ることを一致させる（決定1） |
    | security への影響 | 無い。endpoint の無い service へは、VPC の外への経路が無い限り届かない。Security Hub を有効にした環境では、VPC ごとにこれらのコントロールの所見が出うる |
    | availability への影響 | 無い |
    | cost への影響 | 使われない interface 型の endpoint の時間課金が掛からない |
    | 代替案 | 案C（下） |

## 検討した代替案

### 案A: endpoint の集合を、このユースケースの中の固定の列挙にする

どの環境にも同じ endpoint が在ることを保証できる。代わりに、消費者の居ない VPC に、届く相手の無い endpoint を置く。消費者を足す変更は、どちらの案でもこのユースケースの語彙を変える。

### 案B: service の名前の集合か、有効化の真偽値の並びを入力で受ける

入力の値の意味が AWS の API の表現になる（repository-wide/ADR-0204 (no-generic-escape-hatch) 決定2）。endpoint が在ることと、そこへ届いてよい消費者が居ることが、別々の入力になる。

### 案C: コントロールを満たすためだけの endpoint を、すべてを拒む policy で置く

検査の文面だけを満たす。使われない経路と課金を足す。

### 案D: 3つの association 型で関連付けを書く

`aws_vpc_endpoint_security_group_association` は、既定の Security Group で作った後に付け替える形になる。帯域外で足された関連付けが plan の差分に出ない。

## 意図的に捨てるもの

- 環境によらず同じ endpoint の集合が在ること。集合の差は、env が渡した消費者の差からだけ生まれる
- Security Hub の決定8 のコントロールの充足

## 保証範囲

- endpoint と Security Group と規則の集合が `ingress_from` から導いたとおりであることは、Unit Test が集合の完全一致で固定する。
- reference の構成で、endpoint の集合・endpoint と Security Group の対応・規則の送信元が宣言と一致することは、Policy（`PLAN-PAA-00`・`05`・`06`）が両方向で突き合わせる。
- 3つの association 型と egress の規則がこのユースケースの下に無いことは、Policy（`PLAN-PAA-04`）と層の検査（`LY307`）が見る。
- stg と prd で同じ消費者を渡すことは保証しない。env の配線の変更が見る。

## 検証方法

- `internal/interface-endpoints/tests/endpoints.tftest.hcl`・`security_groups.tftest.hcl`、`internal/gateway-endpoint/tests/endpoint.tftest.hcl`、`tests/composition.tftest.hcl`。
- `conftest/plan/private_aws_access.rego`。
- 帯域外で変えた関連付け（Security Group の追加、subnet と Route Table の取り外し）が plan の差分に出て、その plan の apply で宣言どおりに戻ることは、sandbox の実環境テスト（`scripts/replica-probe-private-aws-access` の `oob-inject`・`oob-plan`・`oob-restore`・`oob-verify` の段）が、`logs` の interface 型と S3 の gateway 型の endpoint の1つずつで見る。mock のテストは見ない。帯域外で足した subnet と Route Table は、まだどの検査も見ない。

## 影響

- 消費者の居ない env に配線しても、何も作られない。
- `uses` は plan の時点で決まる値でなければならない。消費者の Security Group の ID は、apply まで決まらなくてよい。
- VPC の中から、語彙に無い service の API を呼ぶ workload は、語彙を足す変更が入るまで、その API に届かない。

## 見直し条件

- 決定8 のコントロールの service を VPC の中から呼ぶ消費者が現れたとき（語彙に機能を足し、その行を決定8 から外す）。
- Security Hub の標準が、VPC ごとの endpoint を求めるコントロールを足したか、見るものを変えたとき。
- 消費者を持たない env に endpoint を常設する要件が現れたとき（案A を見直す）。
- 機能が service の名前の言い換えばかりになったとき（語彙を消費者の行為の単位に組み直す）。
