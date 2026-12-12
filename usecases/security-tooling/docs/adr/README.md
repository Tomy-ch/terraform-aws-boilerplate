# Architecture Decision Records (security-tooling)

`security-tooling` ユースケースにだけ適用される設計判断。repository-wide の ADR は [`docs/adr/`](../../../../docs/adr/README.md) が持ち、配置と番号は [ADR-0001](../../../../docs/adr/0001-adr-process-and-placement.md) に従う。

## 一覧

### 00 配置

| ID | タイトル | Status |
| --- | --- | --- |
| [0001](0001-security-account-delegated-admin.md) | 組織の検知を security のアカウントの委任管理者で持ち、experimental で始める | Accepted |

### 01 組織の trail と通知

| ID | タイトル | Status |
| --- | --- | --- |
| [0101](0101-organization-trail.md) | 組織の trail を、管理イベントの読み書きを全リージョンで記録し、audit-evidence と CloudWatch Logs へ送る形で置く | Accepted |
| [0102](0102-break-glass-and-root-usage-alarms.md) | break-glass・root・`sts:AssumeRoot` の使用を、組織の trail の Log Group の metric filter と alarm で通知する | Accepted |
| [0103](0103-guardduty-finding-notification.md) | GuardDuty の finding を、provider の region の1リージョンで、`ops-notification` の Topic へ送る | Accepted |
| [0104](0104-guardduty-finding-export.md) | GuardDuty の finding を、使うリージョンの委任管理者の detector から、log-archive の保管庫へ書き出す | Accepted |

### 02 検知を止める操作の拒否

| ID | タイトル | Status |
| --- | --- | --- |
| [0201](0201-detection-stop-denied-by-scp.md) | 組織の検知を止める操作と隠す操作を、security の CI の apply の role の外に SCP で拒む | Accepted |

### 03 構成の評価と集約

| ID | タイトル | Status |
| --- | --- | --- |
| [0301](0301-no-organization-config-rules.md) | AWS Config の組織のルールと conformance pack を配らない | Accepted |
| [0302](0302-organization-config-aggregator.md) | AWS Config の組織の aggregator を、provider の region に1つ置き、すべてのリージョンを集める | Accepted |
| [0303](0303-organization-access-analyzer.md) | IAM Access Analyzer の組織の外部アクセスの analyzer を、委任管理者の security の、使うリージョンに1つずつ置く | Accepted |

### 04 検知の有効化

| ID | タイトル | Status |
| --- | --- | --- |
| [0401](0401-inspector-scan-types-by-organizations-policy.md) | Inspector の scan type の有効・無効を Organizations の policy で配り、scan の設定と finding を委任管理者に残す | Accepted |
| [0402](0402-guardduty-enablement-by-organization-policy.md) | GuardDuty と保護プランを、Organizations の GuardDuty policy で組織のすべてのアカウントの使うリージョンに有効にする | Accepted |
| [0403](0403-macie-organization-configuration.md) | Macie を、使うリージョンの委任管理者の組織の設定で新しいアカウントに有効にし、security の session を取り込んで持ち、既に在るメンバーは所有者の入口で1回足す | Accepted |

### 05 証跡の読み取り

| ID | タイトル | Status |
| --- | --- | --- |
| [0501](0501-audit-evidence-reader-role.md) | 証跡の保管庫を、security のアカウントの調査用の role 1つから、読み取りだけで読む | Accepted |
