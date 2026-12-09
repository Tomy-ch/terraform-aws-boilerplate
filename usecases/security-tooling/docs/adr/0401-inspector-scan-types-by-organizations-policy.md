# ADR-0401: Inspector の scan type の有効・無効を Organizations の policy で配り、scan の設定と finding を委任管理者に残す

- Status: Accepted
- Date: 2026-12-09
- Scope: security-tooling
- Related: repository-wide/ADR-0102, repository-wide/ADR-0207, repository-wide/ADR-0209, repository-wide/ADR-0401, repository-wide/ADR-0701, organization-baseline/ADR-0101, security-tooling/ADR-0001, security-tooling/ADR-0201, image-registry/ADR-0301

## Context

Amazon Inspector を組織で有効にする方式は2つ在る。AWS Organizations の Amazon Inspector policy（scan type の有効・無効を、Root・OU・アカウントに付けた policy で配る）と、委任管理者のアカウントの組織の設定（メンバーの関連づけと、新しいアカウントの自動の有効化）である。Amazon Inspector User Guide「Managing multiple accounts in Amazon Inspector with AWS Organizations」は "These approaches can be used together." と書き、分担を "When organization policies are in place, they control resource type enablement (which scan types are enabled), while delegated administrators retain control over scan configuration settings such as scan modes and deep inspection paths." と書く。

policy を付けた範囲では、"the policy automatically enables Amazon Inspector for all member accounts within that scope" であり、"Accounts that join the organization—or move into an OU with an attached Amazon Inspector policy—automatically inherit the policy and have Amazon Inspector enabled and linked to the Amazon Inspector delegated administrator."（AWS Organizations User Guide「Amazon Inspector policies」）。policy が持つ scan type は、委任管理者もメンバーも変えられない: "API requests to enable or disable policy-managed scan types will fail"（Amazon Inspector User Guide「Understanding the delegated administrator account and member account in Amazon Inspector」）。

前提は "You must enable trusted access for AWS Organizations, have a delegated administrator for Amazon Inspector registered, and have service-linked roles available in all accounts."（AWS Organizations User Guide「Amazon Inspector policies」）である。Inspector の委任管理者は、使うリージョン（provider のリージョンと us-east-1）で security のアカウントに指定している（security-tooling/ADR-0001 (security-account-delegated-admin)、repository-wide/ADR-0209 (default-regions-for-regional-controls) 決定1・8）。

Lambda code scanning は、Inspector が提供するリージョンが限られる。Amazon Inspector User Guide「Regions and endpoints」の「Lambda code scanning Regions」の表は 10 リージョンを挙げ、repository-wide/ADR-0209 の 17 リージョンのうち 7 つが無い（確かめた日: 2026-12-09）。使うリージョンは provider のリージョンで変わるので、provider のリージョンがこの 7 つのどれかのとき、そのリージョンでは Lambda code scanning を置けない。

`image-registry` は、registry のスキャンを Inspector の ECR のスキャンに依る（image-registry/ADR-0301 (registry-scanning-owned-by-account-baseline)）。

## Decision

1. Inspector の scan type の有効・無効は、AWS Organizations の Amazon Inspector policy で配る。policy の型の有効化・文書の形・付け先は `organization-baseline` が持ち（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定13）、有効にする scan type とリージョンは、この ADR が決める。
2. 有効にする scan type とリージョンを次とする。scan type とリージョンの列挙を持つのは、この決定だけである（repository-wide/ADR-0701 (documentation-ownership-and-language) 決定1）。

   | scan type（policy の key） | 有効にするリージョン |
   | --- | --- |
   | EC2（`ec2_scanning`） | repository-wide/ADR-0209 決定8 の使うリージョンのすべて |
   | ECR（`ecr_scanning`） | 同上 |
   | Lambda standard（`lambda_standard_scanning`） | 同上 |
   | Lambda code（`lambda_standard_scanning.lambda_code_scanning`） | 使うリージョンのうち、Lambda code scanning を提供するもの（提供するリージョン: ap-northeast-1・ap-southeast-1・ap-southeast-2・eu-central-1・eu-north-1・eu-west-1・eu-west-2・us-east-1・us-east-2・us-west-2） |

   Code Security（`code_repository_scanning`）と AMI（`ami_scanning`）は、policy に書かない。有効にも無効にも固定しない。無効にするリージョンは、どの scan type にも書かない。
3. scan の設定（scan mode、deep inspection の path、ECR の再スキャンの期間）と抑止の filter は、既定のままとする。このユースケースは、Inspector の resource を置かない。委任管理者の組織の設定（新しいアカウントの自動の有効化）、メンバーの関連づけ、アカウントごとの有効化も置かない。
4. finding は、委任管理者である security のアカウントの Inspector に集まる。finding の通知は置かない。
5. scan を止める操作と、finding を隠す操作の拒否は、security-tooling/ADR-0201 (detection-stop-denied-by-scp) が持つ。
6. 管理アカウントは、範囲に入れない。

## 公式推奨からの逸脱

repository-wide/ADR-0207 (default-value-policy) 決定11 の記録。照らした先は、AWS Security Reference Architecture の checklist の Amazon Inspector の行である（確かめた日: 2026-12-09）。

- 外れる公式推奨
  - "Amazon Inspector code security scanning SHOULD be enabled." policy に書かない（決定2）
  - "Amazon Inspector Lambda code scanning SHOULD be enabled." のうち、使うリージョンが Inspector の提供しない 7 リージョン（us-west-1・ca-central-1・sa-east-1・eu-west-3・ap-northeast-2・ap-northeast-3・ap-south-1）のどれかを含むときの、そのリージョンの分。使うリージョンのすべてに置く方針（repository-wide/ADR-0209 決定1・7）からの例外としての記録は、organization-baseline/ADR-0101 決定13 の下が持つ
- 外れる理由
  - Code Security は、何を走査の対象にし、何に課金されるかを、このリポジトリが確かめていない。対象になるコードのリポジトリとの接続を、このリポジトリは持たない
  - Lambda code scanning は、7 リージョンで提供が無い
- ユースケース上の制約: `organization-baseline` は policy のリージョンを repository-wide/ADR-0209 決定8 の使うリージョンに固定し、利用者が scan type やリージョンを足し引きする口を持たない（organization-baseline/ADR-0101 決定2）
- 影響
  - security: コードのリポジトリの走査（SAST・IaC・SCA）が無い。使うリージョンのうち提供の無いリージョンでは、Lambda の関数のコードを Inspector が走査しない（依存パッケージは Lambda standard が使うリージョンのすべてで見る）
  - availability: 影響なし
  - cost: Code Security と、提供の無いリージョンの Lambda code scanning の課金が生じない
- 代替案: 「検討した代替案」の案C・案D
- 見直し条件: 末尾の「見直し条件」の節

同じ行のうち、外れないもの: "Amazon Inspector MUST be enabled for all member accounts."（最終の付け先はメンバーのすべてを覆う）、"Amazon Inspector MUST be automatically enabled for any new member account."（OU への付けで満たす。新しく加わったアカウントへの効き目は観測していない。organization-baseline/ADR-0101 の保証範囲）、"The Amazon Inspector delegated administrator MUST be set to the Security Tooling account."、"Amazon Inspector EC2 vulnerability scanning SHOULD be enabled."、"Amazon Inspector ECR image vulnerability scanning SHOULD be enabled."、"Amazon Inspector Lambda function and layers vulnerability scanning SHOULD be enabled."（3つとも、使うリージョンのすべてで有効にする。決定2。使うリージョンの外で有効にしないことは repository-wide/ADR-0209 の逸脱が持つ）。この行は member accounts を言い、管理アカウントを範囲に入れないこと（決定6）は外れない。

## 検討した代替案

### 案A: 委任管理者の組織の設定だけで有効にする

security のアカウントの CI が、組織の設定（自動の有効化）とメンバーの関連づけを置く。security の CI の apply の role に Inspector を有効にする権限が要り、その権限は security-tooling/ADR-0201 の SCP が拒む操作と重なる。メンバーと委任管理者は、後から scan type を止められる。

### 案B: policy と、委任管理者の組織の設定の両方を置く

policy が持つ scan type は、委任管理者の側から変えられない（Context）。同じ scan type を2か所に書くことになり、片方が効かない。

### 案C: Code Security と AMI も policy で有効にする

対象と課金を確かめないまま、メンバーのすべてで有効にすることになる。

### 案D: Lambda code scanning を、どのリージョンにも置かない

集合の一部だけに置く scan type は無くなるが、使うリージョンのうち提供の在るリージョンでの検出を捨てる。

### 評価

- 有効・無効を、メンバーと委任管理者が変えられない形で固定できるのは、policy だけである
- scan の設定を既定から変えないので、委任管理者の側に置くものが無い。案A・案B は、置く resource と権限を増やす
- 案C は、確かめていない費用を全アカウントに広げる。案D は、提供の在るリージョンの検出を捨てる

## 意図的に捨てるもの

- scan の設定と抑止の filter を、既定から変える口
- Code Security と AMI の scan
- 管理アカウントの Inspector
- Inspector の finding の通知

## 保証範囲

- 保証すること: policy の文書の scan type とリージョンが、決定2 と一致すること（`organization-baseline` の Unit Test と Policy Test。organization-baseline/ADR-0101 の検証方法）
- 保証しないこと: policy が、付けた範囲のアカウントとリージョンで、実際に Inspector を有効にすること。有効になるまでの時間。付けた後の確認は人が行う
- 保証しないこと: finding が security のアカウントに集まること（AWS のサービスの仕様に依る。確認の入口は finding の集約を読まない）
- 保証しないこと: 提供の無いリージョンの Lambda code scanning。管理アカウントの Inspector
- 保証しないこと: このユースケースが Inspector の resource を持たないこと（決定3 を見る検査は無い）
- 保証しないこと: Code Security と AMI の scan が無効であること。policy はこの2つを持たず、アカウントのいまの状態が残る

## 検証方法

- 文書の形: `organization-baseline` の Unit Test（policy の文書の完全一致）と Policy Test（`plan.organization_baseline_scp`）
- 実環境: 付けた後に、人が `make setup-organization-baseline-inspector-check` で、範囲のアカウントの実効の policy と、Inspector の API で読んだ scan type ごとの状態を見る（organization-baseline/ADR-0101 の検証方法）

## 影響

- security の CI の role に、Inspector の権限を足さない。security の root に差分は無い
- 範囲のアカウントで、Inspector の課金が、走査した資源の数に応じて生じる。sandbox も範囲に在る
- Inspector の ECR のスキャンを有効にする操作は、registry のスキャンの設定を ENHANCED に書き換える（image-registry/ADR-0301 の Context）。その設定の持ち主（`account-baseline`）が配線するときは、Inspector が先に置いた設定を取り込む
- メンバーと委任管理者は、policy が持つ scan type を、Inspector の API で止められない（Context）

## 見直し条件

- scan の設定を既定から変えると決めたとき（このユースケースに resource と権限を置く）
- Inspector が、Lambda code scanning を、提供の無い 7 リージョンで提供したとき
- コードのリポジトリを Inspector に接続すると決めたとき（Code Security）
- 組織の Security Hub を置くとき（Inspector のコントロールの、リージョンごとの扱い）
- 管理アカウントに workload を置くとき
- Inspector の policy が、scan の設定も持つようになったとき
