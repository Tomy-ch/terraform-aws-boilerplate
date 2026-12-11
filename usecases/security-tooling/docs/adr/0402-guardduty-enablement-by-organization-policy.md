# ADR-0402: GuardDuty と保護プランを、Organizations の GuardDuty policy で組織のすべてのアカウントの使うリージョンに有効にする

- Status: Accepted
- Date: 2026-12-11
- Scope: security-tooling
- Related: repository-wide/ADR-0102, repository-wide/ADR-0207, repository-wide/ADR-0209, repository-wide/ADR-0401, organization-baseline/ADR-0101, account-baseline/ADR-0101, account-baseline/ADR-0201, security-tooling/ADR-0001, security-tooling/ADR-0103, security-tooling/ADR-0201

## Context

GuardDuty の委任管理者は、使うリージョン（repository-wide/ADR-0209 決定8 の集合）で security のアカウントに指定している（security-tooling/ADR-0001 (security-account-delegated-admin)、repository-wide/ADR-0209 (default-regions-for-regional-controls)）。費用の掛かる検知と記録は、使うリージョンに置く（repository-wide/ADR-0209 決定1）。メンバーアカウントでは、使うリージョンの集合の外への要求を SCP が拒む（organization-baseline/ADR-0101 決定12）。ほかのアカウントの GuardDuty を有効にする決定は、まだ無い。

組織のアカウントで GuardDuty を有効にする仕組みは2つ在る。委任管理者の auto-enable の設定（リージョンごと）と、Organizations の GuardDuty policy（policy の型 `GUARDDUTY_POLICY`）である。GuardDuty User Guide は "After the GUARDDUTY_POLICY policy type is enabled, the Regional GuardDuty auto-enablement settings no longer apply, whether or not a policy is attached." と書く。2つは同時には使えない。

AWS Security Reference Architecture の checklist の Amazon GuardDuty の節は、"For multi-Region enablement, you SHOULD use AWS Organization Declarative policies for enablement" と、"GuardDuty detector MUST be automatically enabled for all new member accounts using organization auto-enable feature" と、"GuardDuty detector MUST be enabled for all Regions." と、"GuardDuty detector MUST be enabled for all member accounts and the management account." を並べて書く。

policy は、Root・OU・個別のアカウントに付けられる（Organizations User Guide「Amazon GuardDuty policies」）。管理アカウントについては、GuardDuty User Guide「Considerations and limitations」が "A policy can enable GuardDuty in the management account only if the service-linked role already exists there." と書く。policy を外しても、GuardDuty は有効のまま残る（同 "Detaching a policy does not disable GuardDuty."）。

policy の文書は、保護プランごとに `enabled`・`disabled` を、リージョンごとのブロックか `default` のブロックに書く。`default` は、GuardDuty が在るすべてのリージョンと、将来のリージョンに当たる（Organizations User Guide "Policies only apply to Regions where Amazon GuardDuty and its respective feature is available. New Regions are automatically included when using the default block in a policy."）。アカウントで有効でないリージョン（opt-in していないリージョン）に `default` が何をするかを書く文は、読んだ頁に無い。

この ADR は、どの仕組みで、どの保護プランを、どのリージョンとアカウントに有効にするかを決める。policy の型の有効化・作成・付け先の持ち方は、organization-baseline/ADR-0101 決定14 が持つ。

## Decision

1. GuardDuty の本体と保護プランの有効化は、Organizations の GuardDuty policy で持つ。委任管理者の auto-enable の設定は使わない。policy の型の有効化・作成・付けは `organization-baseline` が持ち（organization-baseline/ADR-0101 決定14）、この ADR は policy の中身と、有効にする範囲を決める。
2. 保護プランは、policy が書けるものをすべて有効にし、入力にしない。sandbox も同じ範囲とする。

   | policy のキー | 追加の構成 |
   | --- | --- |
   | `foundational` | — |
   | `s3_data_events` | — |
   | `eks_audit_logs` | — |
   | `ebs_malware_protection` | — |
   | `rds_login_events` | — |
   | `lambda_network_logs` | — |
   | `ai_protection` | — |
   | `runtime_monitoring` | `eks_addon_management`・`ec2_agent_management`・`ecs_fargate_agent_management` |

3. リージョンは、使うリージョン（repository-wide/ADR-0209 決定8 の集合）の、リージョンごとのブロックで書く。リージョンごとのブロックは `default` を継がないので、どのブロックにも決定2 の表のすべてを書く。`default` のブロックを置かない。`default` は、集合の外のリージョンと将来のリージョンに当たる。
4. 値は `@@assign` の `enabled` だけを書く。`disabled` を1つも書かない（`disabled` は、覆うアカウントで有効なものを止める）。子の policy の演算子を制限する指定（`@@operators_allowed_for_child_policies`）を置かない。子の policy を作って付けられる主体は親の policy も変えられ、付けは Policy Test が宣言と一致させる。
5. 有効にするアカウントは、OU（Security・Workloads・Sandbox）の下のすべてのアカウントと、管理アカウントとする。管理アカウントには、policy を直に付ける。管理アカウントに要る service-linked role と、付けの順は、organization-baseline/ADR-0101 決定14 が持つ。
6. detector を Terraform の resource として持たない。detector は、policy が有効にした結果として在る。`finding_publishing_frequency` と tag を決めない。
7. 無効化された・消えた detector を、人が直に直す常設の経路を持たない。SCP `deny-detection-stop` は、detector と組織の設定を変える Action を、security の CI の apply のほかに拒む（security-tooling/ADR-0201 (detection-stop-denied-by-scp)）。復旧のための例外を、その SCP に足さない。直すには、有効化の policy か、CI の role の権限と処理を変える変更を昇格する。

## 範囲に入れないもの

- `RDS_DATA_RISK`。policy の文書に書けず、委任管理者の組織の設定でだけ有効にできる
- `AI_ANALYST`。detector の単位の feature で、policy に書くキーが無い。一部のリージョンの detector にだけ現れる（2026-12-09 に読んだ）
- Malware Protection for S3。Bucket ごとの保護で、policy でも組織の設定でも配れない

## 公式推奨からの逸脱

repository-wide/ADR-0207 (default-value-policy) 決定11 の記録。

- 外れる公式推奨: AWS Security Reference Architecture の checklist の "GuardDuty detector MUST be automatically enabled for all new member accounts using organization auto-enable feature"
- 外れる理由: 同じ checklist が、複数のリージョンでの有効化に Organizations の policy を SHOULD とし、GuardDuty User Guide は、policy の型を有効にすると auto-enable の設定が当たらなくなると書く。2つの仕組みは同時には使えない。新しいアカウントが自動で有効になる、という結果は、OU に付けた policy で満たす
- ユースケース上の制約: リージョンごとの auto-enable の設定を、使うリージョンの数だけ持つ代わりに、文書1つで持つ
- 影響
  - security: 新しいアカウントは、OU に入った時点で policy を継ぐ。Root の直下に置かれたアカウントは覆われない（このリポジトリが作るアカウントは、作成の中で OU へ移る）。`RDS_DATA_RISK` は有効にならない
  - availability: workload の経路には入らない。agent の自動の管理（`runtime_monitoring` の追加の構成）が workload の資源に agent を置くことの影響は、確かめていない。policy の型を有効にした時点で、auto-enable の設定は当たらなくなる（有効にする前の値は、どのリージョンも未設定だった。2026-12-09 に読んだ）
  - cost: 仕組みによる差は確かめていない。料金は、解析した量に掛かる（Amazon GuardDuty pricing "GuardDuty prices are based on the volume of service logs, events, workloads, or data analyzed."）。基礎の検知は CloudTrail の管理イベントの数と、VPC Flow Logs・DNS の log の量。`s3_data_events` と `eks_audit_logs` は event・log の数。`runtime_monitoring` と `rds_login_events` は、守る対象の vCPU の数。`ebs_malware_protection` は、走査した EBS の量。`lambda_network_logs` と `ai_protection` は、頁の例が log・event の量で数える（課金の単位を名指す文は無い）。workload の無いアカウントとリージョンで量が出るのは、CloudTrail の管理イベントである（global のサービスの event を、どのリージョンの detector が数えるかは確かめていない）。資源も活動も無いアカウントの料金が無い、と書く文は頁に無い。新しいアカウントとリージョンごとに、保護プランごとの 30 日の無料の期間が在る（同）。額は見積もっていない
- 代替案: 「検討した代替案」の案A
- 見直し条件: 末尾の「見直し条件」の節

- 外れる公式推奨: AWS Security Reference Architecture の checklist の "GuardDuty detector MUST be enabled for all Regions."、AWS Security Hub の GuardDuty.1 の "It is highly recommended that you enable GuardDuty in all supported AWS Regions. Doing so allows GuardDuty to generate findings about unauthorized or unusual activity, even in Regions that you do not actively use."、Organizations User Guide の best practice "Rely on the `default` block to cover future Regions automatically"
- 外れる理由: 推奨の理由は、使わないリージョンでの不正な活動を見ることである。このリポジトリは、その活動そのものを拒む。使うリージョンの集合の外への要求は、メンバーアカウントでは SCP が拒み（organization-baseline/ADR-0101 決定12）、管理アカウントでは permission set の Deny が拒む。そのうえで、集合の外の検知の費用を払わない（repository-wide/ADR-0209）
- ユースケース上の制約: 使うリージョンは repository-wide/ADR-0209 決定8 の集合だけである
- 影響
  - security: SCP の例外の主体（CI の role、break-glass の role）、service-linked role、管理アカウントの break-glass と root が、集合の外のリージョンで動いても検知しない。集合の外のリージョンの finding は無い
  - availability: 変わらない
  - cost: 集合の外のリージョンの、アカウントごとの検知の料金が掛からない。額は見積もっていない
- 代替案: 「検討した代替案」の案B
- 見直し条件: 末尾の「見直し条件」の節

## 検討した代替案

### 案A: 委任管理者の auto-enable の設定で有効にする

SRA の MUST の字面に従う。設定はリージョンごとで、使うリージョンの数だけ security の workload root が持つ。保護プランも組織の設定で持つ。メンバーが設定を変えられないことは、SCP だけが保つ。SRA が複数のリージョンに SHOULD とする仕組みを使わない。採らなかった。

### 案B: `default` のブロック1つで書く

SRA・GuardDuty.1・Organizations User Guide の best practice の字面に従い、集合の外のリージョンと将来のリージョンにも当たる。集合の外では、SCP の例外の主体と管理アカウントの break-glass・root の活動も検知する。費用の掛かる検知を使うリージョンの集合に限る構成（repository-wide/ADR-0209）と合わず、集合の外の、資源の無いリージョンの検知の料金を、アカウントの数だけ払う。採らなかった。

### 案C: 管理アカウントを範囲に入れない

policy を OU にだけ付ける。管理アカウントは OU に無いので、有効にならない。SRA の "MUST be enabled for all member accounts and the management account" から外れる。GuardDuty の基礎の検知は CloudTrail の管理イベントを見るもので、管理アカウントは Organizations の操作と break-glass の主体を持つ。外れる理由を書けないので、採らなかった。

### 案D: 復旧のための例外を SCP に足す

人が detector を直に作り直せる。SCP を緩める向きで、検知を止める操作を拒む文に穴が開く。採らなかった。

## 保証範囲

- 保証すること
  - policy の文書が、決定2 の表のキーをすべて `enabled` で持ち、使うリージョンの集合と過不足の無いリージョンのブロックだけを持ち、`default` と `disabled` と演算子の制限を持たないこと（`organization-baseline` の Unit Test と Policy Test。reference の plan に掛かる）
- 保証しないこと
  - **policy を、管理アカウントの主体が作れること。** GuardDuty User Guide「How organization policies work」は "Only the delegated administrator account can create and manage GuardDuty policies." と書き、Organizations User Guide は "The management account or delegated administrator can perform these steps" と "Assign a delegated administrator (optional) for GuardDuty." と書く。2つの文は食い違う。最初の apply で分かる
  - policy が、付けた範囲のアカウントで実際に GuardDuty と保護プランを有効にすること。反映の時間。委任管理者自身（security）に当たること
  - 管理アカウントで有効になること（service-linked role が在ることに依る。organization-baseline/ADR-0101 決定14 の保証範囲）
  - policy が、無効化された・消えた detector を戻すこと
  - SCP `deny-detection-stop` が付いたアカウントで、policy による有効化が通ること。policy による有効化を行う主体と、SCP の関係を書く文は、読んだ頁に無い。sandbox で観測していない
  - 使うリージョンの集合の外での活動を検知すること（「公式推奨からの逸脱」の2つ目）
  - 使うリージョンの集合のすべてで、決定2 の保護プランが提供されていること
  - 初めて apply する環境で、通知（security-tooling/ADR-0103 (guardduty-finding-notification)）が有効化より先に在ること。通知が置かれる前の finding が、後から通知されること
  - GuardDuty が、どの操作を finding にするか（finding の型と操作の対応）
  - detector の `finding_publishing_frequency`・tag
  - 顧客管理の鍵や RCP の下の資源を、保護プランが走査できること
  - `runtime_monitoring` の追加の構成が、workload の資源（EKS の cluster・ECS の task・EC2 の instance）に agent を置くこと、その agent が要る権限と経路、agent が使う資源の量。workload を持つユースケースが置かれるまで、確かめる対象が無い。agent の自動の管理が VPC に作る endpoint と Security Group が、`network-foundation`・`private-aws-access` の VPC と、その sandbox の複製の破棄を止めないこと。計算資源を置くユースケースを足す変更が確かめる

## 検証方法

- 決定2・3・4: `organization-baseline` の Unit Test（`terraform test`、mock の plan）と Policy Test（reference の plan）が、policy の文書の形を見る
- 決定5: 付け先は、organization-baseline/ADR-0101 決定14 の検査が見る
- 実環境での効き目の確かめは、読み取りで行う（repository-wide/ADR-0401 (testing-policy) 決定14 の、サービスの有効な状態を配るポリシーの行）
- 実環境（人。読み取りだけ）: `make setup-organization-baseline-guardduty-check`（型・policy・付け先・覆うアカウント・実効の policy。管理アカウントの資格情報）、`make setup-organization-baseline-guardduty-member-check`（対象のアカウント自身の資格情報で、使うリージョンの detector・保護プラン・agent の管理・service-linked role）。policy のキーと、detector が返す feature の名前の対応は、読んだ頁に書かれていない。入口は対応を名前の一覧で持ち、違えば読んだ名前を出して ❌ になる
- mock では検出できない故障: policy が有効にしない、反映が遅れる、保護プランがリージョンで提供されていない、管理アカウントに role が無い。どれも、実環境の入口だけが見る

## 見直し条件

- GuardDuty の policy が `RDS_DATA_RISK` を書けるようになったとき
- `AI_ANALYST` が一般提供になり、policy か組織の設定で配れるようになったとき
- AWS が、policy を作れる主体、policy が当たる範囲（管理アカウント・委任管理者）、補正の動きを文書にしたとき
- Security Hub を置くとき（GuardDuty のコントロールの扱い）
- opt-in のリージョンを使うとき
- 使うリージョンの集合が変わるとき（repository-wide/ADR-0209）
