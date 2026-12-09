# Architecture Decision Records (private-aws-access)

`private-aws-access` ユースケースにだけ適用される設計判断。repository-wide の ADR は [`docs/adr/`](../../../../docs/adr/README.md) が持ち、配置と番号は [ADR-0001](../../../../docs/adr/0001-adr-process-and-placement.md) に従う。

## 一覧

### 00 配置

| ID | タイトル | Status |
| --- | --- | --- |
| [0001](0001-endpoints-in-each-environment-vpc.md) | 各環境の VPC に AWS の service への VPC Endpoint を持ち、experimental で始める | Accepted |

### 01 endpoint の集合と到達

| ID | タイトル | Status |
| --- | --- | --- |
| [0101](0101-endpoints-derived-from-consumer-capabilities.md) | endpoint の集合を、消費者が使う機能から導く | Accepted |

### 02 境界と観測

| ID | タイトル | Status |
| --- | --- | --- |
| [0201](0201-endpoint-policy-boundary.md) | endpoint policy で、機能の Action だけを、このアカウントの主体と資源に限って通す | Accepted |
| [0202](0202-endpoint-alarm.md) | interface 型の endpoint ごとに PacketsDropped の alarm を置く | Accepted |

### 03 検証

| ID | タイトル | Status |
| --- | --- | --- |
| [0301](0301-disposable-fixture-vpc-deviations.md) | 実環境テストの fixture の VPC は、既定の Security Group を管理下に置かず、Flow Logs を持たないまま使い捨てる | Accepted |
