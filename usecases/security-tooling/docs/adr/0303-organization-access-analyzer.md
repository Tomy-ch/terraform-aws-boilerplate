# ADR-0303: IAM Access Analyzer の組織の外部アクセスの analyzer を、委任管理者の security の、使うリージョンに1つずつ置く

- Status: Accepted
- Date: 2026-12-12
- Scope: security-tooling
- Related: repository-wide/ADR-0201, repository-wide/ADR-0204, repository-wide/ADR-0207, repository-wide/ADR-0208, repository-wide/ADR-0209, repository-wide/ADR-0401, account-baseline/ADR-0101, account-baseline/ADR-0201, deployment-identity/ADR-0201, organization-baseline/ADR-0101, security-tooling/ADR-0001, security-tooling/ADR-0201

## Context

IAM Access Analyzer の外部アクセスの analyzer は、信頼の範囲（zone of trust）の外の主体へ、資源の resource-based policy が許すアクセスを finding にする。信頼の範囲は、アカウントか組織である。`account-baseline` は、各アカウントの、repository-wide/ADR-0209 決定2 の集合のすべてのリージョンに、アカウントを信頼の範囲にする analyzer を置く（account-baseline/ADR-0101）。その finding はそのアカウントの中にだけ在り、組織の中の別のアカウントへの共有も finding になる。組織の外への公開と共有を、組織を通して1か所で引く手段は、このリポジトリに無い。

IAM User Guide は、組織を信頼の範囲にする analyzer を、管理アカウントか、IAM Access Analyzer の委任管理者が作ると書く（"The delegated administrator has permissions to create and manage analyzers within the organization."）。委任管理者は security のアカウントに指定している（`access-analyzer.amazonaws.com`。organization-baseline）。委任管理者が組織を離れるか、指定が外れると、その組織の analyzer は無効になり、finding も読めなくなる（"All analyzers in the account with the organization as the zone of trust move to a disabled state. The existing findings for these analyzers are also no longer accessible."）。組織の analyzer を作ると、IAM Access Analyzer は service-linked role `AWSServiceRoleForAccessAnalyzer` を組織の各アカウントに作る（"a service-linked role named `AWSServiceRoleForAccessAnalyzer` is created in each account of your organization."）。

IAM Access Analyzer はリージョンのサービスで、外部アクセスの analyzer は、置いたリージョンの資源だけを見る。IAM User Guide「What is IAM Access Analyzer?」は "To monitor all resources in your AWS environment, you must create an external access analyzer to enable IAM Access Analyzer in each Region where you're using supported AWS resources." と書く。IAM Access Analyzer API Reference の `CreateAnalyzer` は、組織あたり・リージョンあたり5つまでの analyzer を許す。

料金の頁は、外部アクセスの analyzer を "An external access analyzer creates public and cross-account access findings for AWS resources." "This is provided at no additional charge." と書く。内部アクセスの analyzer は "you pay per resource monitored per Region per month"、未使用のアクセスの analyzer は "you pay per IAM role or IAM user per month" と書く。

メンバーアカウントでは、`DenyUnusedRegions` が使うリージョンの外への要求を制限する。この文は `NotAction` の操作（`kms:*` など）、当該メンバーの CI の plan・apply role、v1.0.0 までの当該メンバーの break-glass role、および `sts:AssumeRoot` の特権セッションを拒否の対象から外す。この文だけから、リージョン外での作成・共有や finding の閲覧の実効権限は決まらない。

AWS Provider 6.73.0 の `aws_accessanalyzer_analyzer` は、作成で `CreateAnalyzer` を、読み取りで `GetAnalyzer` を呼び、tag も `GetAnalyzer` の応答から取る。更新は tag だけで、削除は `DeleteAnalyzer` を呼ぶ。`analyzer_name` と `type` は置換の引数である。

この ADR は、組織の analyzer をどこに、どの種類で置くかを決める。

## Decision

1. 組織を信頼の範囲にする外部アクセスの analyzer（`type` が `ORGANIZATION`）を、security のアカウントの、使うリージョン（repository-wide/ADR-0209 決定8 の集合）のそれぞれに1つずつ置く（同 決定1）。名前はどのリージョンでも `<project>-organization-external` とする。analyzer 名は英字で始まるため、`project` の先頭を account-baseline と同じく英小文字に限る。configuration・archive rule・tag を書かない（repository-wide/ADR-0204 (no-generic-escape-hatch) 決定5）。
2. 置くリージョンの集合は `modules/default-regions` の `used_by_partition` の、provider の partition の集合とする。集合を持たない partition では plan を止める（repository-wide/ADR-0209 決定3）。
3. security の CI の apply の role に、作成（`access-analyzer:CreateAnalyzer`）を、plan と apply の role に読み取り（`access-analyzer:GetAnalyzer`）を与える。Resource は、使うリージョンのこの名前の analyzer の ARN に限る。同じ Action を account-baseline の analyzer が集合のすべてのリージョンで使うので、Action を拒む Deny を置かない（repository-wide/ADR-0209 決定4）。削除・tag の書き込み・archive rule の Action は与えない（deployment-identity/ADR-0201 (enumerated-permissions) 決定13・18）。組織の analyzer 用の文は、apply に `CreateAnalyzer`、plan と apply に `GetAnalyzer` を与える。この用途で Organizations の読み取りや `iam:CreateServiceLinkedRole` は追加しない。
4. analyzer を、置換と削除から守る型（`plan.stateful_protection` の `aws_accessanalyzer_analyzer`）のまま扱う。消すときは人が消す。
5. analyzer の状態は、所有者の読み取りの入口 `make setup-security-tooling-access-analyzer-check` が、使うリージョンごとに見る。使うリージョンの外は読まない。

## 範囲に入れないもの

- 組織の内部アクセスの analyzer（`ORGANIZATION_INTERNAL_ACCESS`）と、組織の未使用のアクセスの analyzer（`ORGANIZATION_UNUSED_ACCESS`）。どちらも課金される（料金の頁）。置く変更は、費用の見積もりと、この ADR の改定を伴う
- 使うリージョンの外の組織の analyzer。そのリージョンの資源の外部アクセスは、この組織の analyzer の監視対象外とする。
- archive rule・finding の通知・finding の書き出し・analyzer の tag
- `account-baseline` のアカウントの analyzer の配置と範囲（account-baseline/ADR-0101 が持つ）

## 検討した代替案

### 案A: 組織の analyzer を、決定2 の集合（既定で有効な全リージョン）に置く

アカウントの analyzer と同じ範囲で、IAM User Guide の "each Region where you're using supported AWS resources" を、使わないリージョンにも当てる形である。この案では、SCP が要求を制限するリージョンにも組織の analyzer を置き、そのリージョンの対応資源を分析対象に加える。CI の role の Resource が集合の17リージョンに広がる。

### 案B: 組織の analyzer を置かない

アカウントの analyzer だけで、組織の外への公開と共有を、アカウントごとに引く。組織の中の共有も finding になり、組織の外へのものと区別するには、アカウントごとに読む。

### 案C: 管理アカウントに置く

IAM User Guide は管理アカウントにも作れると書く。security-tooling/ADR-0001 は、組織の検知を security の委任管理者で持つと決めている。

### 評価

| 観点 | 採用案 | 案A | 案B | 案C |
| --- | --- | --- | --- | --- |
| Security | 使うリージョンの組織の外への公開と共有を1か所で引く | 使うリージョンの外の対応資源も、組織を信頼の範囲とする分析の対象に含む。 | 組織の外へのものをアカウントごとに引く | 管理アカウントに検知の構成物が増える |
| Cost | 掛からない（料金の頁） | 掛からない | 掛からない | 掛からない |
| Testability | Unit Test・Policy Test・入口の Go のテスト | 同じ | 足す検査は無い | 管理アカウントの root に検査が要る |
| Scope Control | `security-tooling` と security の CI の role | CI の role の Resource が17リージョンに広がる | 無い | security-tooling/ADR-0001 に反する |

## 意図的に捨てるもの

- 使うリージョンの外の資源の外部アクセスの finding
- security の CI による、組織の analyzer の削除と置換
- 内部アクセスと未使用のアクセスの分析

## 保証範囲

- 保証すること（reference と env の plan と、入口の Go のテストの上の保証）
  - analyzer が使うリージョンのそれぞれにちょうど1つで、type が `ORGANIZATION` で、名前が `<project>-organization-external` で、configuration と tag を書かないこと（Unit Test）
  - security の CI の role の作成と読み取りの Resource が、使うリージョンのこの名前の analyzer の ARN だけで、削除と tag の書き込みを持たないこと（deployment-identity の Unit Test）。CI の role の Allow が名指すリージョンが使うリージョンに限られること（`PLAN-REGION-08`）。`PLAN-REGION-09`: 対象の security の policy がある plan で、管理用 policy 名から `project` を、workload policy の ARN から partition とアカウントを読む。読めなければ違反とする。対応 partition では、対象の作成用・読み取り用 policy ごとに、宣言した Sid の Allow がちょうど1文、Action が所定の1つ、Condition が無く、Resource がその partition・アカウント・名前の使うリージョン全件の ARN と重複なく一致することを検査する。検査対象 role の読み取れた policy では、同名 analyzer に当たりうる他の Allow についても、Action・Resource の wildcard と policy 変数を考慮し、対象 ARN 外を含む文を違反とする。非対応 partition では、対象 policy の宣言 Sid の Allow または同名 analyzer の作成・読み取りに当たる Allow を違反とする。`PLAN-REGION-10`: `deployment_identity.organization_analyzer` の宣言の形を検査する。`name_suffix` と `policy_suffix` は `^-[a-z0-9-]+$`、`statements` のキーは `security_tooling` と `security_tooling_read` の2つで、各値は文字列の `sid` と `action` だけを持つ。欠落・型違い・余分なキーを違反とする。
  - analyzer の削除と置換の plan が `PLAN-STATE-01` で落ちること
  - 入口が、使うリージョンの外を読まず、書き込まず、0件・2件以上・type の違い・`ACTIVE` でない状態・読めない一覧を `❌` にすること（`scripts/setup` の Go のテスト）
- 保証しないこと
  - security の apply role には、他の構成物のために、上記の条件付き SLR 作成と、Organizations の `ListAccounts`・`ListAWSServiceAccessForOrganization`・`ListDelegatedAdministrators`・`DescribeOrganization` の Allow がある。初回 apply で作成が成功した場合に確認できるのは、その時点の SLR・委任設定・実効権限の下で作成できたことまでである。成功だけでは、使用した個々の権限や `CreateAnalyzer` 単独での充足は特定できない
  - 組織の各アカウントに service-linked role が作られ、analyzer が `ACTIVE` になること（入口を打った時点の状態だけが分かる）
  - 組織の各アカウントの資源の外部アクセスが、実際に finding になること
  - 使うリージョンの外の資源の外部アクセス。`DenyUnusedRegions` の拒否対象から外れる要求による共有も含む。
  - finding が人に知らされること。通知は置かない
  - SCP が、security のアカウントで analyzer を守ること。`deny-baseline-stop` は CI の apply の role の外の `DeleteAnalyzer` を拒むが、CI の apply の role の誤用と、SCP の効かない主体は守らない

## 検証方法

| 決定 | Unit Test（`terraform test`、mock の plan） | Policy Test | plan の外 |
| --- | --- | --- | --- |
| 1 | `internal/access-analyzer/tests/`: リージョンごとに1つ、同じ名前の `ORGANIZATION`、configuration と tag が無いこと、名前の規則の境界。`tests/access_analyzer.tftest.hcl`: 使うリージョンにちょうど1つずつ、名前 `<project>-organization-external` | — | 実際に `ACTIVE` であることは、入口（決定5） |
| 2 | `tests/access_analyzer.tftest.hcl`: provider の region が東京・us-east-1・eu-west-1 のときの集合、集合を持たない partition で plan が止まること | — | — |
| 3 | deployment-identity の `permissions.tftest.hcl`: security の作成と読み取りの文の完全一致（使うリージョンの ARN）、provider の region が us-east-1 のときの ARN、使うリージョンを持たない partition と security でない env に文が無いこと、削除と tag の書き込みが無いこと | `PLAN-REGION-08`: CI の role の Allow が名指すリージョンが使うリージョンに限られる。`PLAN-REGION-09`: 対象の security の policy がある plan で、管理用 policy 名から `project` を、workload policy の ARN から partition とアカウントを読む。読めなければ違反とする。対応 partition では、対象の作成用・読み取り用 policy ごとに、宣言した Sid の Allow がちょうど1文、Action が所定の1つ、Condition が無く、Resource がその partition・アカウント・名前の使うリージョン全件の ARN と重複なく一致することを検査する。検査対象 role の読み取れた policy では、同名 analyzer に当たりうる他の Allow についても、Action・Resource の wildcard と policy 変数を考慮し、対象 ARN 外を含む文を違反とする。非対応 partition では、対象 policy の宣言 Sid の Allow または同名 analyzer の作成・読み取りに当たる Allow を違反とする。`PLAN-REGION-10`: `deployment_identity.organization_analyzer` の宣言の形を検査する。`name_suffix` と `policy_suffix` は `^-[a-z0-9-]+$`、`statements` のキーは `security_tooling` と `security_tooling_read` の2つで、各値は文字列の `sid` と `action` だけを持つ。欠落・型違い・余分なキーを違反とする。 | 実際の作成は最初の apply |
| 4 | — | `plan.stateful_protection` の保護の型の宣言 | — |
| 5 | — | — | `scripts/setup` の Go のテスト（判定、使うリージョンの外を読まないこと、書き込まないこと、宣言の形の崩れで止まること） |

- 実環境テスト（Integration Test）は置いていない。組織の analyzer は、組織と委任管理者の登録に依り、検証のアカウントに複製を作れない。repository-wide/ADR-0401 (testing-policy) 決定17 の様式で記録する
  - 置くのに要るもの（費用）: 検証の組織か、検証のアカウントへの委任の登録。検証の role に analyzer の作成と削除の権限
  - 検出できなくなる故障モードと、残る観測。**残る観測は、実環境テストの代わりにならない**

    | 故障モード | 残る観測 |
    | --- | --- |
    | 委任管理者の CI の role から作れないこと | security への最初の apply（CloudTrail の event history） |
    | analyzer が `DISABLED`・`FAILED` になること | 入口 `make setup-security-tooling-access-analyzer-check`（打った時点の状態だけ） |
    | 作成の後の drift | env の root の定期の drift の検出 |

## 影響

- security の CI の plan と apply の role は、使うリージョンの組織の analyzer の読み取りを、apply の role は作成を持つ（deployment-identity/ADR-0201 決定13）
- 組織の analyzer を消すか名前を変えるときは、人が security の主体で消す。`deny-baseline-stop` が Security の OU に付いている間は、先に SCP の文を改める

## 見直し条件

- 最初の apply が、Organizations の読み取りか service-linked role の作成の不足で落ちたとき（CloudTrail で確かめてから、その Action を足す）
- 内部アクセスか未使用のアクセスの分析が要るとき（費用を見積もる）
- 使うリージョンを増やすとき
- finding の通知か書き出しが要るとき
- 共通の tag の入力が配線されたとき
