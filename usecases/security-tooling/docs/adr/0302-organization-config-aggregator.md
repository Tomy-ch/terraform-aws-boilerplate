# ADR-0302: AWS Config の組織の aggregator を、provider の region に1つ置き、すべてのリージョンを集める

- Status: Accepted
- Date: 2026-12-09
- Scope: security-tooling
- Related: repository-wide/ADR-0201, repository-wide/ADR-0204, repository-wide/ADR-0207, repository-wide/ADR-0301, repository-wide/ADR-0401, account-baseline/ADR-0102, deployment-identity/ADR-0201, organization-baseline/ADR-0101, security-tooling/ADR-0001, security-tooling/ADR-0201, security-tooling/ADR-0301

## Context

AWS Config の記録（recorder と配信）は、sandbox のほかのアカウントの、使うリージョン（repository-wide/ADR-0209 決定8）に `account-baseline` が置く（account-baseline/ADR-0102 (config-recorder-except-sandbox)）。記録した構成と準拠の状態は、アカウントとリージョンごとに在り、1か所で引く手段は、このリポジトリに無い。

AWS Security Reference Architecture（SRA）の Security Tooling のアカウントの節は "The AWS Config delegated administrator account SHOULD also aggregate resource configuration and compliance data from all member accounts" と書き、SRA の checklist は "AWS Config MUST have an organization aggregator set up. The aggregator includes all Regions." と書く。Config の委任管理者は security のアカウントに指定している（`config.amazonaws.com`）。

組織の aggregator は、Config が組織のアカウントの一覧を読むための IAM の role を取る。AWS Config Developer Guide の aggregator を作る頁は、その role の権限の持ち方を2つ示す。

- コンソールの手順: "In the IAM console, attach the `AWSConfigRoleForOrganizations` managed policy to your IAM role."
- CLI の手順: "If have not attached a policy to your IAM role, attach the `AWSConfigRoleForOrganizations` managed policy or enter the following command"。続く command は、`organizations:ListAccounts`・`organizations:DescribeOrganization`・`organizations:ListAWSServiceAccessForOrganization`・`organizations:ListDelegatedAdministrators` の4つの Action を Resource `*` で許す customer managed policy を作る

AWS の managed policy `AWSConfigRoleForOrganizations` の Action も、同じ4つである。同じ頁の role の信頼の例は、`config.amazonaws.com` だけを信頼し、条件を持たない。

公式の文書の間に、食い違いが在る。AWS Config の API リファレンスは、委任管理者が `PutConfigurationAggregator` を呼べると書く（"If the caller is a registered delegated administrator, AWS Config calls `ListDelegatedAdministrators` API to verify whether the caller is a valid delegated administrator."）。AWS Provider の `aws_config_configuration_aggregator` の文書は "you must be signed in to the master account" と書く。この ADR は、AWS の文書に従う。

aggregator が role を引き受けるときに、`aws:SourceAccount` と `aws:SourceArn` を載せるかどうかは、公式の文書で決まらない。Developer Guide は、Config の一般論として2つのキーを勧め、recorder の role について値を書く。aggregator の例（CLI・CloudFormation・Provider）は、信頼に条件を持たない。

aggregator の削除は、集めたデータも消す（Service Authorization Reference: "delete the specified configuration aggregator and the aggregated data associated with the aggregator"）。Config は、role が7日を超えて無効なとき、組織のデータを消す（Developer Guide の Troubleshooting（aggregate-data-troubleshooting）の頁: "If the IAM role is invalid for more than 7 days, AWS Config deletes data for entire organization."）。

SCP `deny-detection-stop` は、aggregator の作成・更新と削除を、security の CI の apply のほかに拒む文を持つ（security-tooling/ADR-0201 (detection-stop-denied-by-scp)）。

この ADR は、aggregator をどこに、どの範囲で置き、Config に何を渡すかを決める。Config のルールと conformance pack は、security-tooling/ADR-0301 (no-organization-config-rules) が決めている。

## Decision

1. 組織の aggregator を、security のアカウントの provider の region に1つ置く。名前は `<project>-organization` とする。source は組織の1つで、すべてのリージョンを集める（`all_regions`）。リージョンを列挙せず、アカウントの source を持たない。tag を付けない（repository-wide/ADR-0204 (no-generic-escape-hatch) 決定5）。
2. Config が引き受ける role を1つ置く。名前は `<project>-security-sec-config-org` とする。`security-tooling` の permissions boundary を付ける（deployment-identity/ADR-0201 (enumerated-permissions) 決定14・15）。信頼は `config.amazonaws.com` だけとし、条件 `StringEquals` の `aws:SourceAccount` で、このアカウントの要求に限る（独自判断。repository-wide/ADR-0207 (default-value-policy) 決定3・4）。Config がこのキーを載せなければ、aggregator は role を引き受けられない。そのときは、理由をこの ADR に書いてから条件を外す。
3. role の権限は、組織の読み取りの4つの Action（`organizations:DescribeOrganization`・`organizations:ListAccounts`・`organizations:ListAWSServiceAccessForOrganization`・`organizations:ListDelegatedAdministrators`）とする。公式の CLI の手順が示す policy と同じ Action である。持ち方は inline policy とし、Resource `"*"` の Action ごとの文で書く（repository-wide/ADR-0301 (least-privilege-policy) 決定9）。AWS の managed policy を付けない（同 決定10）。公式の例の customer managed policy にもしない。security の CI の apply の role は、`security-tooling` の role に policy を付ける権限（`iam:AttachRolePolicy`）を持たず、`security-tooling` が作る role は inline policy だけを持つ形に揃えている。inline policy と managed policy は、排他の一覧で固定する。
4. aggregator は、role の inline policy と排他の一覧の後に作る。Provider は `PutConfigurationAggregator` を再試行しないので、順を宣言する。
5. aggregator を、置換と削除から守る型（`plan.stateful_protection`）とする。security の CI の apply の role は、aggregator の削除を持たない（deployment-identity/ADR-0201 (enumerated-permissions) 決定18）。
6. 公開の入力と出力を足さない。aggregator のデータを読む側は、このリポジトリに無い（repository-wide/ADR-0201 (public-interface-policy)）。

## 検討した代替案

### 案A: AWS の managed policy を付ける

公式のコンソールの手順の形である。AWS が Action を足せば追う。security の CI の apply の role に `iam:AttachRolePolicy` と、付けてよい policy の宣言（`PLAN-AWP-04`）が要る。AWS の managed policy は、service-linked role と、AWS が機能上その使用を求める場合に限って使う（repository-wide/ADR-0301 (least-privilege-policy) 決定10）。この policy の使用が機能上の必須だと書く文は、見つかっていない。

### 案B: customer managed policy を作って付ける

公式の CLI の手順の形で、repository-wide/ADR-0301 (least-privilege-policy) 決定10 の文言（AWS managed のほかは customer managed policy）にも合う。policy の resource と、付ける権限が増える。AWS が Action を足しても追わない点は、採用案と同じである。

### 案C: aggregator を置かない

SRA の checklist の MUST と、本文の SHOULD から外れる。Security Hub の集約は、resource の構成を運ばないので、代わりにならない。

### 評価

| 観点 | 採用案 | 案A | 案B | 案C |
| --- | --- | --- | --- | --- |
| Security | role の権限が、列挙した4つに固定される | AWS が足した Action が、変更なしに付く | 採用案と同じ | 構成と準拠の状態を1か所で引けない |
| Testability | inline policy の文を、Unit Test と Policy Test が完全一致で見る | 付けた policy の中身は、plan で見えない | policy の文を完全一致で見る | 足す検査は無い |
| Contract Clarity | 公開契約は変わらない | 同じ | 同じ | 同じ |
| Scope Control | `security-tooling` と、boundary の Allow | CI の role の権限と `PLAN-AWP-04` の宣言に及ぶ | 同左 | 文書だけ |
| 公式推奨との関係 | 公式の CLI の手順と同じ4つの Action。持ち方（inline）だけが、公式の例（customer managed policy）と違う | 公式のコンソールの手順の形 | 公式の CLI の手順の形 | MUST から外れる |

## 意図的に捨てるもの

- AWS が managed policy に足す Action への追随
- aggregator のデータを読む入口と、集約の上の問い合わせ（advanced query）の保存
- security の CI による、aggregator の削除と置換
- aggregator と role の tag

## 保証範囲

- 保証すること（どれも、reference と env の plan の上の保証である。Unit Test と Policy Test）
  - aggregator が1つで、source が組織の1つで、`all_regions` が真で、リージョンの列挙・アカウントの source・tag を持たないこと
  - aggregator が渡す role が、宣言した role であること（apply の後の plan で。作成の plan では、role の ARN が決まらないので、Unit Test の mock の apply が見る）
  - role の信頼が、`config.amazonaws.com` だけを、このアカウントの要求に限って許す文1つであること
  - role の inline policy が、組織の4つの読み取りだけで、inline policy と managed policy が排他の一覧で固定されていること
  - aggregator の置換と削除の plan が、`plan.stateful_protection` で落ちること
  - role の名前が、SCP `deny-detection-stop` の role を守る文の Resource に在ること（organization-baseline の `PLAN-ORG-12` と Unit Test。2つの対応は、名前の文字列の一致である）
- 保証しないこと
  - **委任管理者から、いまの登録（`config.amazonaws.com` の1つ）のまま、aggregator を作れること。** 公式の文書が食い違う（Context）。最初の apply まで分からない
  - **Config が、この role を引き受けられること。** `aws:SourceAccount` の条件に当たる値を Config が載せることは、確かめていない。当たらなければ、aggregator は作れても、何も集まらない
  - 集まるアカウントとリージョンの範囲。recorder の無いアカウント（sandbox）の状態。sandbox の検証の一時の recorder のデータが、いつ現れて、いつ消えるか
  - 集めたデータが残ること。role が7日を超えて無効なら、Config は組織のデータを消す
  - SCP が、security のアカウントで role と aggregator を守ること。`deny-detection-stop` の付け先は、いまは PolicyStaging だけである（security-tooling/ADR-0201 (detection-stop-denied-by-scp) の「保証しないこと」）。広げるまで、security のアカウントのほかの主体が、role の信頼・inline policy・boundary と、aggregator を変えうる
  - SCP `deny-detection-stop` の `DenyTrailRoleChange` が、Config が引き受ける role への操作を実際に拒むこと。PolicyStaging では、sandbox の break-glass の role から、拒まれなくても何も変えない要求で試す（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定11）。staging-probe は、Config の role 名と存在しない inline policy 名を指定して `iam:DeleteRolePolicy` を呼ぶ。応答が SCP による明示的な拒否を示した場合に限り、その要求の拒否を確認できる。資源が存在しないという応答だけでは判定できない。Policy Test と Unit Test は、`DenyTrailRoleChange` の `Resource` に Config の role 名が含まれることを文字列の一致で確かめる。
  - AWS が aggregator に要る Action を増やしたときに、role がそれを持つこと。role の権限は列挙した4つに固定で、AWS の managed policy の改訂を追わない。足りなくなれば、aggregator の source の状態が失敗になるか、集まる範囲が欠ける。知る手段は、人の確かめだけである
  - security の CI の apply の role が、provider の region のほかの aggregator を作らないこと。その role は、provider の region のどの aggregator も作成・更新できる（deployment-identity/ADR-0201 (enumerated-permissions) 決定13）。宣言の外の aggregator は、Policy Test が plan で落とす

## 検証方法

- 決定ごとの検査

  | 決定 | Unit Test（`terraform test`、mock の plan） | Policy Test（reference の plan と、security の workload の実 plan） | plan の外 |
  | --- | --- | --- | --- |
  | 1 | aggregator の名前、組織の source が1つ、`all_regions`、リージョンの列挙・アカウントの source・tag が無いこと。usecase が組む名前（`<project>-organization`） | `PLAN-SECTOOL-15`: 宣言した aggregator の存在、source の形、tag が無いこと、宣言の外の aggregator が入力に無いこと。aggregator が渡す role の ARN が、宣言した role の名前と、boundary の ARN のアカウントを持つこと（作成の plan で role の ARN が決まらないときは、参照先を見られない） | 実際に集まる範囲は、人の確かめ |
  | 2 | role の名前・boundary・信頼の文書の完全一致。`project` が 35 文字のときの名前。別のアカウントと partition の boundary を拒むこと | `PLAN-SECTOOL-15`: 信頼が `config.amazonaws.com` だけを、boundary の ARN のアカウントに限って許す文1つ。`plan.workload_role_boundary`: role の boundary | Config が引き受けられることは、人の確かめ |
  | 3 | inline policy の文書の完全一致。排他の一覧の2つ | `PLAN-SECTOOL-15`: inline policy が、4つの読み取りのちょうどを、Action ごとの Allow の文で持つ。排他の一覧が、その inline policy の1つと、managed policy 無し。宣言のほかの inline policy と managed policy を、この role に付ける resource が入力に無い | — |
  | 4 | — | — | `depends_on` の宣言を、HCL の規則（`conftest/hcl/resource_order` の `RO005`）が見る: aggregator が、inline policy と排他の一覧2つを `depends_on` に持つ。実際の AWS での作成の順は、見ない |
  | 5 | — | `plan.stateful_protection` の保護の型の宣言。CI の role が削除を持たないことは、deployment-identity の Unit Test が見る | — |
  | 6 | — | — | — |

- 実環境（人）: aggregator を置いた後に、security の read-only の主体で、aggregator がちょうど1つ在ること、source の状態が成功であること、集まったアカウントとリージョンの範囲を読む。読む入口は、aggregator と同じ時に入る別の変更が足す。それまでは、`aws configservice describe-configuration-aggregator-sources-status` を人が打つ。結果を Pull Request に書く
- 実環境テスト（Integration Test）は置いていない。組織の aggregator は、組織と委任管理者の登録に依り、検証のアカウントに複製を作れない。repository-wide/ADR-0401 (testing-policy) 決定17 の様式で記録する。
  - 置くのに要るもの（費用）: 検証の組織か、検証のアカウントへの委任の登録。検証の role に aggregator の作成と削除の権限
  - 検出できなくなる故障モードと、残る観測。**残る観測は、実環境テストの代わりにならない**

    | 故障モード | 残る観測 |
    | --- | --- |
    | 委任管理者から aggregator を作れないこと | security への最初の apply |
    | Config が role を引き受けられないこと（信頼の条件、boundary） | 人の確かめ（source の状態） |
    | 集まる範囲が欠けること | 人の確かめ |
    | 作成の後の drift | env の root の定期の drift の検出 |
    | role が無効になり、データが消えること | 人の確かめ（打った時点の状態だけ） |

## 影響

- security の CI の role は、aggregator の作成と更新・一覧・tag の読み取りと、Config が引き受ける role 1つの PassRole を持つ（deployment-identity/ADR-0201 (enumerated-permissions) 決定13・14）
- SCP `deny-detection-stop` の role を守る文は、Config が引き受ける role を、完全な名前で名指す（security-tooling/ADR-0201 (detection-stop-denied-by-scp) 決定1）
- aggregator を廃止するか、名前を変えるときは、人が security の主体で消す。`deny-detection-stop` を Security の OU に付けた後は、security の CI の apply のほかの主体は aggregator を消せないので、先に SCP の文を改める
- 最初の apply が落ちたときの見立てと戻し方は、README の失敗の表が持つ

## 見直し条件

- 最初の apply が、委任の登録の不足で落ちたとき（`config-multiaccountsetup.amazonaws.com` の登録を検討する）
- Config が `aws:SourceAccount` を載せないと分かったとき（条件を外す）。AWS が、aggregator が載せるキーの値を文書にしたとき（`aws:SourceArn` を足す）
- AWS が `AWSConfigRoleForOrganizations` の Action を変えたとき
- aggregator の source の状態が失敗になったとき
- aggregator のデータを読む利用者か、CI が現れたとき（入口と公開の出力を足す）
- 共通の tag の入力が配線されたとき
- 組織として使うリージョンを絞るとき
