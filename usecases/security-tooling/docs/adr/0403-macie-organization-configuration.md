# ADR-0403: Macie を、使うリージョンの委任管理者の組織の設定で新しいアカウントに有効にし、security の session を取り込んで持ち、既に在るメンバーは所有者の入口で1回足す

- Status: Accepted
- Date: 2026-12-11
- Scope: security-tooling
- Related: repository-wide/ADR-0207, repository-wide/ADR-0209, repository-wide/ADR-0601, repository-wide/ADR-0604, repository-wide/ADR-0702, organization-baseline/ADR-0101, deployment-identity/ADR-0201, audit-evidence/ADR-0102, security-tooling/ADR-0001, security-tooling/ADR-0201

## Context

Amazon Macie の委任管理者は、使うリージョン（repository-wide/ADR-0209 決定8 の集合）ごとに、管理アカウントの identity root が security のアカウントに指定する（security-tooling/ADR-0001）。Macie User Guide は、指定が "also enables Macie in the current AWS Region for the designated administrator account." と書き、"You must designate the same Macie administrator account in each of those Regions." と書く。security の Macie の session は、このユースケースが作る前に、指定によって在る。

組織の設定（DescribeOrganizationConfiguration・UpdateOrganizationConfiguration）は `autoEnable` だけを持ち、"Specifies whether Amazon Macie is enabled automatically for accounts that are added to the organization." と定義される（Amazon Macie API Reference）。既に在るアカウントには効かない。Macie User Guide は "To enable and manage Macie for existing accounts, you must manually add the accounts as Macie member accounts." と書き、この操作を委任管理者だけに許す。組織のアカウントは招待なしにメンバーになる（"The member account doesn't receive an invitation or other notification that you established this relationship between your accounts."）。CreateMember は `account.accountId` と `account.email` を必須とする。

AWS Provider 6.73.0 の Macie の resource は、`aws_macie2_account`（作成 EnableMacie・読み取り GetMacieSession・更新 UpdateMacieSession・削除 DisableMacie）、`aws_macie2_organization_configuration`（作成と更新 UpdateOrganizationConfiguration、削除は何もしない）、`aws_macie2_member` などである。自動の機微データ検出を持つ resource は無い。`aws_macie2_member` は `email` を必須かつ置換の引数に持ち、読み取りで GetMember の `email` を state へ写す。Amazon Macie API Reference は GetMember の `email` を "This value is null if the account is associated with the administrator account through AWS Organizations." と定義する。宣言の値と読み戻した値が合わず、plan は置換（DeleteMember と CreateMember）を出し続ける（hashicorp/terraform-provider-aws#26218、open）。

SCP `deny-detection-stop` は、Macie を止める操作と設定を変える操作（メンバーの関連づけの解除と削除、session の更新を含む）を、security の CI の apply のほかに拒む（security-tooling/ADR-0201）。CreateMember は拒まない。

自動の機微データ検出（UpdateAutomatedDiscoveryConfiguration）の `autoEnableOrganizationMembers` の既定は `ALL` で、"enable it for all existing accounts and new member accounts" と定義される（Amazon Macie API Reference）。AWS は、新しい Macie の管理者アカウントでは自動の検出が既定で有効になると書く（"For new Macie admin accounts, automated sensitive data discovery is turned on by default."、AWS Security Blog）。security を委任管理者に指定した後、使うリージョンの両方で、status は ENABLED、`autoEnableOrganizationMembers` は `ALL` だった（`make setup-security-tooling-macie-check`）。Macie User Guide は `ALL` の間、メンバーごとの状態を変えられないと書く（"Cannot modify account states while auto-enable is set to ALL."）。

## Decision

1. このユースケースは、使うリージョンごとに、Macie の委任管理者の組織の設定を1つ持つ。委任管理者の指定は `organization-baseline` が持つ。
2. 組織の設定は `auto_enable = true` とし、入力にしない。組織に新しく加わるアカウントは、これで Macie のメンバーになる。
3. security 自身の Macie の session は、委任管理者の指定が有効にしたものを、使うリージョンごとに `aws_macie2_account` として持ち、呼ぶ root が `import`（ID `<security のアカウントの ID>@<リージョン>`）で取り込む。引数（`status`・`finding_publishing_frequency`）は書かない。CI の role に EnableMacie・DisableMacie・UpdateMacieSession を与えない。型を `stateful_protection.protected_types` に載せ、削除と置換を plan で落とす（repository-wide/ADR-0604 決定11）。
4. 既に在るメンバーアカウントは、所有者が書き込みの入口 `make setup-security-tooling-macie-members`（repository-wide/ADR-0702 決定27）で、使うリージョンごとに1回だけ Macie のメンバーに足す。これは repository-wide/ADR-0601 が宣言と変更の経路の例外として認める操作である。Terraform はメンバーを持たず、CI の role に CreateMember を与えない。
   - 相手は、共有のアカウントの ID の一覧の security のほかのすべてのアカウントと、宣言から読む使うリージョンの組とし、打ち込みでは受けない。
   - メールは、管理アカウントの資格情報で組織のアカウントの一覧から読み、引数と出力に載せず、所有者だけが読める一時ファイルで渡す。
   - 委任管理者と security の session を読み取りで確かめ、メンバーでない組だけを足す。期待する相手がほかの状態か、宣言の外のアカウントが関係の続く状態なら、書かずに止める。
   - 足した後にすべての組を読み直す。招待（CreateInvitations）は打たない。
   - メンバーの停止・関連づけの解除・削除の入口は置かない。
5. 管理アカウントは Macie のメンバーにしない（「公式推奨からの逸脱」の2つ目）。
6. 自動の機微データ検出、分類のジョブ、custom data identifier、findings filter、allow list、分類の結果の書き出し先、findings の発行の設定は、このユースケースに置かない。自動の機微データ検出は、委任管理者の指定の後に在る状態（status が ENABLED、新しいメンバーとすべてのメンバーへの自動の有効化が `ALL`）を公式の既定として受け入れる。このユースケースは、状態も、分類の範囲（除外する Bucket）と感度の検査の template も変えない。状態は宣言に載らず、決定8 の入口が判定する。
7. `modules/default-regions` の `used_by_partition` が持たない partition では、置くリージョンが決まらないので plan を止める。
8. 実環境の状態は、所有者が security の資格情報で、読み取りだけの入口 `make setup-security-tooling-macie-check` で確かめる（repository-wide/ADR-0702 決定26）。使うリージョンごとに、session が ENABLED で、組織の設定の autoEnable が true で、決定4 の相手のすべてがメンバーとして Enabled であることを判定する。自動の機微データ検出の status が ENABLED で、`autoEnableOrganizationMembers` が `ALL` であることも判定する。読めない項目は通さない。メンバーの状態と自動の機微データ検出の状態は state にも drift の検出にも載らないので、この入口が唯一の見張りである。

## 公式推奨からの逸脱

repository-wide/ADR-0207 (default-value-policy) 決定11 の記録。

- 外れる公式推奨: AWS SRA の "If S3 objects are encrypted with an AWS KMS key that you manage, you MUST add the Macie service-linked role as a key user to that KMS key"
- 外れる範囲: state と plan・apply の出力の鍵（すべてのアカウント）、ec2-report の鍵（管理アカウント）、証跡の保管庫と Config の受けと GuardDuty の受けの object のうち、Macie に復号を許していない証跡の鍵で暗号化したもの
- 外れる理由: state と出力は秘密を含みうる。鍵は CI の role ごとに object を名指して復号を限っている（state-backend の README、`PLAN-SBW-06`）。保管庫は長期の証跡で、読み手を限っている（audit-evidence/ADR-0102）。service-linked role には SCP が効かない。Config の受けは保管庫と同じ証跡の鍵を使い、その鍵の復号を Macie に許していない。受けは現行版の失効と非現行版の削除をそれぞれ1日に設定し、複製未完了の版は失効の対象から外れる。自動検出で特定の object が失効前に検査されることは保証できず、Macie の復号を S3 経由で受けの object だけに限れることも確かめられていない。このため、資源の設定に混じった機微情報を Config の受けの本文から見つける用途は持たない
- 影響
  - security: その object について Macie はメタデータだけを見る（"If Macie isn't allowed to use the applicable KMS key, Macie can only store and report metadata for the object."）
  - availability: 変わらない
  - cost: その object の本文の検査の料金は掛からない。自動の機微データ検出の object の監視の料金は、object の数に掛かる
- 代替案: すべての customer managed key に Macie の service-linked role を足す案。state と証跡の読み手の契約を崩すので採らない
- 見直し条件: 対象の外のデータに分類の要件が立ち、所見の閲覧と保存の経路まで含めて範囲を限れると確かめたとき。Config の受けの本文を分類する対象・期限・必要な網羅性が定まり、受けの object だけに復号を限れること、失効前にその分類要件を満たせること、所見と discovery result の閲覧・保存の範囲を確かめられたとき

- 外れる公式推奨: AWS SRA の "Macie is enabled in all accounts through AWS Organizations"、Security Hub の管理アカウントの Macie.1
- 外れる理由: 管理アカウントの Bucket は state と出力の3つと ec2-report の1つの4つで、1つ目の逸脱により本文を検査しない。入れるには、管理アカウントで Macie を先に有効にする権限と運用が要る（"you can't add the AWS Organizations management account as a member account unless Macie is already enabled for the account."）。そして SCP が効かない
- 影響
  - security: 管理アカウントの Bucket の公開・暗号化・共有の状態を、Macie では見ない
  - availability: 変わらない
  - cost: 管理アカウントの Macie の料金が掛からない
- 見直し条件: 管理アカウントに分類の対象の S3 のデータが置かれたとき。本文を読まなくても Macie の Bucket の監視を要する統制が決まったとき

## 検討した代替案

### 案A: 既に在るメンバーを `aws_macie2_member` と `lifecycle.ignore_changes = [email]` で持つ

宣言と drift の検出に載る形に見えるが、Provider の読み取りはメンバーの状態から `invite` と `status` を写すだけで、メンバーが外れても plan に差分は出ない。見張りは結局、確かめの入口に依る。

そのうえ次の費用が要る。

- `ignore_changes` に、発火側が所有するのではない、Provider の欠陥を理由にした組を足すこと（repository-wide/ADR-0601 の一覧の意味の変更）
- 作成のためのメールを plan で読むために、security の CI の role へ Organizations の DescribeAccount・ListParents を足すこと
- CI に CreateMember を与えること

採らなかった。

### 案C: 上流の Provider の修正を待つ

hashicorp/terraform-provider-aws#26218 は open のまま修正の見込みが無く、その間、既に在るアカウントは Macie のメンバーにならない。採らなかった。

### 案D: security の session を Terraform に持たず、入口で読むだけにする

state に載らず、session が止まったことが plan に現れない。採らなかった。

### 案E: security の session を Terraform で作る

指定が既に有効にしているので、作成は既存の session と衝突する。CI の role は EnableMacie を持たない（deployment-identity/ADR-0201）。採らなかった。

### 案F: 自動の機微データ検出を、人の書き込みの入口で無効にするか、範囲を絞る

無効にする（UpdateAutomatedDiscoveryConfiguration で `DISABLED`）と、Security Hub の Macie.2 が FAILED になり、公式の既定から外れる。節約は、object の監視の料金と、分類の条件を満たし Macie が読める object の本文の検査の料金である。逸脱の1つ目の鍵で暗号化した object は、もともと本文を検査しない。

範囲を絞る（UpdateClassificationScope で Bucket を除く、UpdateSensitivityInspectionTemplate で data identifier を選ぶ）なら、status の `ENABLED` と `ALL` は保て、決定8 の判定も通る。アカウントごとに外す（BatchUpdateAutomatedDiscoveryAccounts）には、先に `ALL` を `NEW` か `NONE` に変える必要があり、公式の既定から外れる。範囲を絞る要件は立っていない。

どちらの書き込みも Provider に resource が無く、宣言にも drift の検出にも載らない。`deny-detection-stop` を Security へ広げた後は、break-glass を含めて拒まれる（security-tooling/ADR-0201 決定5）。採らなかった。

## 保証範囲

- 保証すること
  - 使うリージョンごとに、組織の設定がちょうど1つ `auto_enable = true` で在り、session がちょうど1つ在ること（Unit Test）
  - 使うリージョンの集合を持たない partition で plan が止まること（Unit Test）
  - session の削除と置換が、CI の plan と apply で落ちること（`PLAN-STATE-01`）
  - 型をこのユースケースの外に置けないこと（`LY401`）
  - 足す入口について（`scripts/setup` の Go のテスト）
    - 書き込みが CreateMember だけであること
    - 前提が崩れているか、期待しない状態のメンバーが在れば書かないこと
    - Enabled の組を足さないこと
    - メールを引数と出力に載せないこと
    - 打ち込みが project の名前と違えば書かないこと
  - 確かめの入口が、すべての組が Enabled で、自動の機微データ検出が ENABLED かつ `ALL` のときだけ通ること（`scripts/setup` の Go のテスト）
- 保証しないこと
  - 指定が security の Macie を有効にしていること（無ければ import が plan で落ちる）
  - `auto_enable` が新しいアカウントで実際に Macie を有効にすること
  - 足した後に、メンバーがメンバーであり続けること（確かめの入口を打ったときだけ分かる）
  - CreateMember が、組織のアカウントのメールの値を検証するか
  - `list-members --only-associated false` が、組織のアカウントのうちメンバーでないものをどの状態で返すか
  - 自動の機微データ検出が ENABLED・`ALL` であり続けること（確かめの入口を打ったときだけ分かる）
  - 自動の機微データ検出が、鍵の外の Bucket の object を実際に標本として検査すること
  - session に引数を書かないこと（検査は無い。書けば apply が権限の不足で落ちる）
  - Macie の料金

## 検証方法

- 決定1・2・3・7: `usecases/security-tooling/internal/macie/tests/` と `usecases/security-tooling/tests/macie.tftest.hcl`（Unit Test。出力 `macie_regions` の Contract を含む）、`env/security/tests/`（取り込む ID）
- 決定3: `conftest/plan/decl.json` の `stateful_protection.protected_types`（`PLAN-STATE-01`）
- 決定4・8: `scripts/setup` の Go のテスト
- 実環境: M-1 の昇格と M-3b の apply の後に、所有者が `make setup-security-tooling-macie-members` を1回打ち、`make setup-security-tooling-macie-check` で確かめる
- mock では検出できない故障: 指定が無いリージョン、`auto_enable` の効き目、CreateMember の実際の応答、メンバーの状態、自動の検出の状態。入口だけが見る

## 見直し条件

- AWS Provider が、組織のメンバーの `email` を読み戻さないか、無視できる形になったとき（決定4 を Terraform の宣言へ移す）
- 逸脱の2つの見直し条件
- 固定できる版の AWS Provider（または awscc）が、委任管理者の自動の機微データ検出を読み取り・更新・import できるようになったとき（決定6・8 の状態を宣言へ移す）
- ワークロードが鍵の外の Bucket を足し、自動の機微データ検出の検査の料金が見込みを超えたとき（範囲を絞るかを、要求の3択分類から決める）
- 使うリージョンの集合が変わるとき（repository-wide/ADR-0209）
