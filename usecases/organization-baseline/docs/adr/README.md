# Architecture Decision Records (organization-baseline)

`organization-baseline` ユースケースにだけ適用される設計判断。repository-wide の ADR は [`docs/adr/`](../../../../docs/adr/README.md) が持ち、配置と番号は [ADR-0001](../../../../docs/adr/0001-adr-process-and-placement.md) に従う。

## 一覧

### 00 配置

| ID | タイトル | Status |
| --- | --- | --- |
| [0001](0001-governance-in-management-identity-root.md) | 統制を管理アカウントの identity root に置き、Identity Center と root の中央管理を委任しない | Accepted |

### 01 組織の構造と policy

| ID | タイトル | Status |
| --- | --- | --- |
| [0101](0101-organizational-units-and-policies.md) | OU の木と、SCP・RCP・declarative policy・有効化の policy の中身と付け先を内部で固定する | Accepted |
| [0102](0102-ec2-account-status-report.md) | EC2 の account status report の出力を専用の Bucket と鍵に置き、専用の role で始める | Accepted |

### 02 人の到達

| ID | タイトル | Status |
| --- | --- | --- |
| [0201](0201-break-glass.md) | break-glass を管理アカウントの IAM user と role で持つ | Accepted |
| [0202](0202-member-break-glass-via-stacksets.md) | メンバーアカウントの break-glass の role を、service-managed の StackSet で配る | Accepted |
| [0203](0203-member-bootstrap-read-role.md) | メンバーアカウントの立ち上げの plan に、StackSet で配る読み取りの role を使う | Accepted |
| [0204](0204-identity-center-permission-sets.md) | IAM Identity Center の permission set を閉じた一覧で持ち、管理アカウントへは USER、メンバーへは GROUP で割り当てる | Accepted |
