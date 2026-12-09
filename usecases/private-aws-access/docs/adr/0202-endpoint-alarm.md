# ADR-0202: interface 型の endpoint ごとに PacketsDropped の alarm を置く

- Status: Accepted
- Date: 2026-12-08
- Scope: private-aws-access
- Related: repository-wide/ADR-0207, private-aws-access/ADR-0101

## Context

基盤系アラームの通知先（`ops-notification` が出力する SNS Topic の ARN）は、各ユースケースの入力契約に含める規則がある（`docs/v1.0-plan/scope.md` 第7節）。VPC の外への経路を持たない VPC では、endpoint が AWS の service への唯一の経路である。

interface 型の endpoint は、CloudWatch の namespace `AWS/PrivateLinkEndpoints` に metric を出す。`PacketsDropped` は endpoint が落とした packet の数で、AWS の文書は、その増加が endpoint か endpoint service の不調を示しうるとする。metric が報告されるのは、endpoint が通信を受けた1分だけである。gateway 型の endpoint は metric を出さない。endpoint policy と Security Group による拒否は、どの metric にも出ない。

alarm の閾値について、AWS の公式の推奨値は無い。

## Decision

1. 通知先の Topic の ARN を、入力 `notify_topic_arn` で受ける。Topic が endpoint と同じ partition・region・アカウントに在ることを、plan の `precondition` で確かめる。
2. interface 型の endpoint ごとに、`PacketsDropped` の alarm を1つ置く。次元は、その endpoint を指す `Endpoint Type`・`Service Name`・`VPC Endpoint Id`・`VPC Id` の組である。
3. alarm は、5分の合計が3回続けて 0 を超えたときに鳴る。この値は、このリポジトリの判断である（repository-wide/ADR-0207 (default-value-policy) 決定4）。単発の drop では鳴らさず、15分続く drop を不調として扱う。
4. metric の無い間は、閾値を超えていないものとして扱う（`notBreaching`）。通信の無い endpoint では metric が出ないのが平常である。
5. 3つの action（alarm・OK・データ不足）を、同じ Topic へ送る。
6. gateway 型の endpoint には alarm を置かない。

## 検討した代替案

### 案A: 通知先を受けず、alarm を持たない

endpoint の不調を、消費者の側のエラーでしか知れない。通知先の規則の除外の理由（通知に値する metric を出す resource を持たない）は、interface 型の endpoint には当たらない。

### 案B: 通信の途絶（`ActiveConnections` が 0）で鳴らす

消費者が動いていない時間帯と、不調の区別が付かない。

### 案C: 単発の drop で鳴らす

`PacketsDropped` は、不調でない drop も数えうる。鳴り続ける alarm は読まれなくなる。

## 意図的に捨てるもの

- 通信の途絶の検知
- endpoint policy と Security Group による拒否の検知（metric に出ない）
- gateway 型の endpoint の不調の検知

## 保証範囲

- alarm が interface 型の endpoint ごとに1つ在り、`PacketsDropped` の合計が 0 を超えたら鳴り、action が有効で、3つの action が同じ Topic であることは、Unit Test と Policy（`PLAN-PAA-08`、`plan.metric_alarm_actions`）が見る。評価の期間と回数は Unit Test だけが見る。
- alarm の次元が、その endpoint 自身の ID を指すことは、Unit Test が resource の参照との一致で、sandbox の実環境テスト（`scripts/replica-probe-private-aws-access` の `alarm` の段）が作成された endpoint の ID との一致で見る。endpoint の ID は作成まで決まらないので、Policy は次元のキーの集合までを見る。
- 閾値が実際の不調を捉えることは保証しない。観測で直す。

## 検証方法

- `internal/interface-endpoints/tests/alarm.tftest.hcl`。
- `conftest/plan/private_aws_access.rego`。
- sandbox の実環境テスト（`scripts/replica-probe-private-aws-access` の `alarm` の段）。

## 影響

- env は、`ops-notification` の `topic_arn` をこのユースケースへ渡す。
- 消費者の居ない env では、endpoint が無いので alarm も無い。

## 見直し条件

- 平常の `PacketsDropped` の値が観測で分かったとき（決定3 の閾値を直す）。
- AWS が、endpoint の拒否か途絶を示す metric を足したとき。
- AWS が、この metric の alarm の推奨値を示したとき。
