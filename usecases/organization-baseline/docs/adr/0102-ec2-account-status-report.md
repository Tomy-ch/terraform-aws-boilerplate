# ADR-0102: EC2 の account status report の出力を専用の Bucket と鍵に置き、専用の role で始める

- Status: Accepted
- Date: 2026-12-06
- Scope: organization-baseline
- Related: repository-wide/ADR-0207, repository-wide/ADR-0301, repository-wide/ADR-0501, repository-wide/ADR-0702, organization-baseline/ADR-0001, organization-baseline/ADR-0101, organization-baseline/ADR-0201, organization-baseline/ADR-0204, deployment-identity/ADR-0201, security-tooling/ADR-0101, state-backend/ADR-0105, state-backend/ADR-0201

## Context

organization-baseline/ADR-0101 決定7 は、EC2 の declarative policy（`ec2-defaults`）の付け先を広げる前に、account status report で、付けると変わる属性を確かめるとする。report は `StartDeclarativePoliciesReport` が始め、組織の管理アカウントか EC2 の委任管理者だけが呼べ、要求と同じ region の S3 Bucket へ CSV を書き、組織で同時に1つしか走らず、数時間かかりうる（EC2 API Reference「StartDeclarativePoliciesReport」）。Bucket の object は無期限に残る（AWS Organizations User Guide「Generating the account status report for EC2 policies」）。

同 User Guide は、Bucket が呼び手と同じアカウントに在り、呼び手の identity policy が `s3:PutObject` を与えるなら Bucket Policy は要らないと述べる。Bucket Policy の例の `aws:CalledViaLast` の値は、EC2 API Reference（`report.declarative-policies-ec2.amazonaws.com`）と同 User Guide（`organizations.amazonaws.com`）で食い違う。API Reference は、service が呼び手の資格情報で書き込みを代わりに呼ぶと述べる。

`modules/s3` は書き手を固定の key で受け、wildcard を受けず、現行版を失効させない。report の key は report の ID と時刻を含み、事前に決まらない。`modules/s3` の README と state-backend/ADR-0201 決定3 は、現行版を失効させる消費者は usecase の `internal/` に Bucket を置くとする。

管理アカウントの人の到達は、IAM Identity Center の `organization_admin` の permission set の role である（organization-baseline/ADR-0204）。その role の ARN の接尾辞は、割当ごとに Identity Center が決め、作り直しで変わる（IAM Identity Center User Guide「Referencing permission sets」）。

## Decision

1. report の出力を、管理アカウントの専用の Bucket `<project>-ec2-report-<account>-<region>-an`（account regional namespace）に置く。`internal/ec2-report` に、`state-backend/internal/plan-output` と同じ不変条件で置く。Public Access Block をすべて有効にし、ACL を無効にし、版管理を有効にし、SSE-KMS（決定3 の鍵。Bucket Key を使わず、SSE-C を拒む）にする。Bucket Policy は Deny だけを持つ。TLS でない要求、report の role（決定4）の外の主体の `s3:PutObject`・`s3:ReplicateObject`、すべての主体の object の削除（`s3:DeleteObject`・`s3:DeleteObjectVersion`・`s3:ReplicateDelete`）を拒む。書き込みの許可は report の role の identity policy が持ち、Bucket Policy は Allow を持たない。`aws:CalledViaLast` の値に依る文を置かない（公式文書の食い違いを解かずに済む形を採る）。report の role の書き込みは Bucket のすべての key に及ぶ。report の書き込みで service が送る暗号化の header を文書が述べないので、header を求める Deny は置かない。header が在って `aws:kms` でない書き込みと、別の鍵を名指す書き込みと、`aws:kms` を名指して鍵を名指さない書き込み（S3 が `aws/s3` と既定の暗号化の鍵のどちらで暗号化するかは S3 User Guide の記述が食い違う（state-backend/ADR-0104）が、どちらでも report の鍵を名指さない）は拒む（header が無い書き込みは、既定の暗号化が report の鍵で暗号化する）。
2. lifecycle で、現行版を30日で失効させ、上書きされた版と失効した版をさらに30日で消し、失効した delete marker を除き、未完了の multipart upload を1日で破棄する。30日は、Organizations のコンソールが report を見せる期間に合わせる。判定の結果は Pull Request に写す（`docs/setup/organization-baseline.md` 3.15）ので、CSV は一時の出力である。日数は公開の入力にしない。
3. 専用の customer managed key（alias `alias/<project>-ec2-report`）で暗号化する。鍵は `modules/kms` を使わず、`internal/ec2-report` に置く。Key Policy はアカウントへ管理を委任しない。鍵の管理の Action（`modules/kms` の `administration_actions` と同じ21 Action）は、apply-identity の role（鍵の削除の `kms:ScheduleKeyDeletion` を除く）と break-glass の role に名指して許す。管理アカウントの plan の role には、plan の読み取り（`kms:DescribeKey`・`kms:GetKeyPolicy`・`kms:GetKeyRotationStatus`・`kms:ListResourceTags`）だけを名指して許す。委任が無いので、IAM の読み取りはこの鍵に届かない。暗号操作は IAM で与えず、Key Policy が report の role を名指して、S3 経由で Bucket の object に限り `kms:Decrypt`・`kms:GenerateDataKey` を許す（repository-wide/ADR-0301 決定12）。委任が無いので、IAM で KMS の管理の Action を持つ主体（apply の role、それが boundary つきで作る role、`organization_admin` の permission set の role）は、この鍵の設定を変えられない。新しいアカウントの bootstrap の段4 の実行者（path を持たない IAM user）は、段5 の最初の変更が外すまで、鍵の管理者として名指す。段4 の apply がこの鍵の Key Policy を置くので、lockout の安全検査が呼び手の名指しを求める（KMS API Reference「PutKeyPolicy」。Key Policy はアカウントやその主体に自動では権限を与えない: KMS Developer Guide「Default key policy」）。
4. report を始める role `<project>-ec2-report`（path `/ec2-report/`、最長1時間のセッション）を置く。信頼条件は、Principal を管理アカウントの root にし、`aws:PrincipalArn` を `ArnLike` で、管理アカウントの `organization_admin` の permission set の role の pattern（`role/aws-reserved/sso.amazonaws.com/<Identity Center の region>/AWSReservedSSO_<project>-organization-admin_*`。region が us-east-1 のとき region の段は無い）に限る。Principal に role の ARN を書かないのは、接尾辞が Identity Center の割当ごとに決まり、作り直しで信頼が壊れるためである。pattern は repository-wide/ADR-0301 決定11 の対象で、その根拠をこの決定に置く。permission set の名前は `_` を含められ（IAM Identity Center API Reference「CreatePermissionSet」の Name の pattern）、role の名前の接尾辞の形も文書が定めない（IAM Identity Center User Guide「Referencing permission sets…」は unique suffix とだけ述べ、末尾を `*` にした `ArnLike` を示す）。そのため、この pattern は、名前が `<project>-organization-admin_` で始まる別の permission set の role にも当たる。この repository が作る permission set は5つの固定の名前で、どれも `_` を含まない。ほかの permission set を作って割り当てられる主体は Identity Center の管理の権限を持ち、apply の role は `DenyGovernanceChange` で拒まれるので、当たりうる role を作れる主体は、`organization_admin` の割当と同等の権限を既に持つ。権限は1つの inline policy に列挙し、`aws_iam_role_policies_exclusive` と空の `aws_iam_role_policy_attachments_exclusive` で帯域外の付与を剥がす。
   - `ec2:StartDeclarativePoliciesReport`・`ec2:DescribeDeclarativePoliciesReports` は resource 型を持たないので、Resource `"*"` を Action ごとの別の文にする（repository-wide/ADR-0301 決定9。Service Authorization Reference）。`organizations:DescribeOrganization`・`ListAccounts`・`ListDelegatedAdministrators`・`ListAWSServiceAccessForOrganization`・`ListRoots` も同じ。4つの `ec2` の Action に、条件 `ec2:Region` を provider の region に限って付ける
   - `ec2:GetDeclarativePoliciesReportSummary`・`ec2:CancelDeclarativePoliciesReport` は、管理アカウントの provider の region の `declarative-policies-report/*` に限る。report の ID は始めるまで決まらない
   - 組織の木の読み取り（`organizations:DescribeAccount`・`DescribeOrganizationalUnit`・`ListChildren`・`ListOrganizationalUnitsForParent`・`ListAccountsForParent`）は、管理アカウントの `account/o-*/*`・`ou/o-*/ou-*`・`root/o-*/r-*` に限る。組織の ID は作る前に決まらないので pattern で書く（deployment-identity/ADR-0201 決定4 と同じ根拠）。`ListDelegatedAdministrators` に `organizations:ServicePrincipal` の条件を付けない。EC2 がどの値で呼ぶかを文書が述べないためである
   - S3 は、Bucket の object への `s3:PutObject`・`s3:GetObject` と、Bucket への `s3:ListBucket` に限る。読み取りは、make の入口が report の object の在ることを確かめ、人が CSV を読むためである
5. Bucket・鍵・role は、`deployment-identity` の出力 `ec2_report_manage_role_arn`（その作成と読み取りの policy を管理アカウントの apply-identity の role に付けた後に決まる）を入力 `ec2_report_manage_role_arn` で受け、Bucket と role の作成をその値の参照の後に置く（organization-baseline/ADR-0204 決定11 と同じ形）。plan の role は `deployment-identity` の出力 `plan_role_arn` を入力 `ec2_report_plan_role_arn` で受ける。鍵は `modules/kms` と同じ不変条件（対称、単一 region、365日の自動回転、30日の削除の猶予、lockout の安全チェックを外さない、inline の policy を持たない）で作る。Key Policy は、report の role と break-glass の role の作成の後に置く。break-glass の role の ARN は、その作成を待つ `internal/break-glass` の出力で受ける。KMS は存在しない principal を名指す Key Policy を拒むからである。Bucket の暗号化の設定は Key Policy の書き込みの後に置く。Bucket・role・鍵は `identity_center` の有無によらず作る。
6. 次の Security Hub のコントロールと KMS の既定の Key Policy から外れることを、公式推奨からの逸脱として記録する（repository-wide/ADR-0207 決定11）。
   - S3.9（サーバーアクセスログ）: 持たない。理由は state-backend/ADR-0105 決定2 と同じく、記録が、記録すべき主体に対して効かないことにある。Bucket と鍵を改変できる主体は、管理アカウントの apply-identity の role、`organization_admin` の permission set の role（AdministratorAccess）、管理アカウントの root で、いずれも同じアカウントに置く配送の構成物を止められる。組織の trail は管理イベントだけを記録し（security-tooling/ADR-0101）、S3 の data event を記録しないので、object の書き込みと読み取りの記録も無い（S3 User Guide「Logging Amazon S3 API calls using AWS CloudTrail」: CloudTrail は既定で data event を記録しない）。report は30日で消える一時の出力で、判定の正本は Pull Request に写した記録である（決定2）。影響: object の読み書き・拒否された要求・lifecycle による失効の記録が無い。代替案: 同じアカウントの Log Group か Bucket への配送（上の主体が止められる）。見直し条件: 配送の構成物を、上の主体が止められない場所に置けるようになったとき
   - S3.11（イベント通知）: 持たない。report の完了は `describe-declarative-policies-reports` の status で読み、make の入口が report の ID で取りに行く。影響: object の書き込みを知らせる仕組みが無い。代替案: SNS への通知（受け手が居ない）。見直し条件: 通知を受ける読み手を足したとき
   - S3.7（リージョン間の複製）: 持たない。30日で消える一時の出力で、正本は Pull Request に写した判定である（決定2）。影響: region の障害の間、report を読めない。代替案: 別の region の Bucket への複製（鍵と role が増える）。見直し条件: 保持を延ばす要件ができたとき
   - S3.15（Object Lock）: 持たない。report は30日で消し、object の削除は Bucket Policy が全員に拒む。影響: root と Bucket Policy を書き換えられる主体は object を消せる。代替案: GOVERNANCE の保持（失効との組み合わせを持つ前例が無い）。見直し条件: report を証跡として保持する要件ができたとき
   - S3.20（MFA delete）: 持たない。版の削除は Bucket Policy が全員に拒み、版は lifecycle が消す。MFA delete は root の資格情報でしか設定できない。影響: Bucket Policy を書き換えられる主体は版を消せる。代替案: root で MFA delete を有効にする（Terraform で持てない）。見直し条件: 版の削除を root の MFA に限る要件ができたとき
   - KMS の既定の Key Policy の、アカウントへの委任: 持たない。外れる対象: AWS Key Management Service Developer Guide の「Default key policy」の節「Allows access to the AWS account and enables IAM policies」。AWS はこの文を critical とし、アカウントの管理者に鍵の管理を許すことで鍵が管理不能になる危険を減らすとする。同じ節は、Key Policy が1つの主体にだけ鍵を許し、その主体を消すと、鍵は管理不能になり AWS Support が要ると述べる。理由: 委任があると、apply の role が作る boundary つきの role も IAM の Allow で鍵の Key Policy に届きうる。それを止める Deny は deployment-identity/ADR-0201 決定15 の boundary の上限（6,144 文字）に入らない。委任を外せば IAM の Allow はこの鍵に効かず、IAM の側の Deny に頼らずに守られる。管理者に apply-identity の role と break-glass の role の2つを名指すのは、片方が消えても管理を戻せるようにするためで、break-glass の role は apply の role の Deny（deployment-identity/ADR-0201 決定5 の `DenyBreakGlassChange`）で守られている。影響: 鍵の管理（Key Policy・回転・alias の変更）は CI の apply-identity の role か break-glass の role からしか行えず、人の AdministratorAccess のセッションと root は IAM では管理できない。名指した2つの role がどちらも消えると鍵は管理不能になり、戻すには AWS Support が要る。新しいアカウントの bootstrap の間（段5 の最初の変更まで）は、段4 の実行者の一時 IAM user も鍵を管理できる。report の role の暗号操作は変わらない。plan の role の読み取りも Key Policy の名指しに依り、その role を作り直すまで plan が鍵を読めない。apply-identity の role から鍵の削除を外すのは、通常の plan と apply が鍵を消さないためである。apply-identity の role は `kms:PutKeyPolicy` で自分の権限を広げられるので、CI の role が侵害されたときの削除は防がない。代替案: 鍵の Deny を apply の role の inline policy にだけ置く（boundary つきの role が鍵に届きうる弱みが残る）。見直し条件: boundary の Deny に report の鍵の Deny が入るようになったとき（上限が上がる、または Deny を詰められる）、または `modules/kms` がアカウントの代わりに名指しの管理者を受ける入力を持ったとき
   - 抑止: Checkov の CKV_AWS_18・CKV2_AWS_62・CKV_AWS_144 と KICS の f861041c を `internal/ec2-report/main.tf` で、SonarCloud の S6258 を `sonar-project.properties` で `internal/ec2-report/**` に限って抑止する。Checkov の CKV_AWS_18・CKV2_AWS_62・CKV_AWS_144、KICS の f861041c、SonarCloud の S6258 の理由の正本は本決定とする（repository-wide/ADR-0501 決定13）。ほかの抑止（SonarCloud の S6249、KICS の 7ebc9038・e38a8e0a・e592a0c5・4bc4dd4c、Semgrep の 1件）の理由は、その抑止を置いたファイルのコメントが持つ。
7. make の入口 `setup-organization-baseline-ec2-report`・`-check`・`-cancel`（`scripts/setup`）は、資格情報が report の role のセッションで、組織の管理アカウントであることを書き込みの前に確かめる。`-check` は、`setup-organization-baseline-ec2-report` が出した report の ID を受け、その report の Bucket と対象が一致しなければ落とす。最新の report を選ぶと、開始を打ち忘れたときに前回の `complete` を通すためである。判定の規則は手順書（`docs/setup/organization-baseline.md` 3.15）と `scripts/setup` の Go のテストが持つ。

## ネイティブ統合で解けない理由

Organizations のコンソールは report を始めて30日見せるが、出力先の Bucket と書き込みの権限は利用者が用意する。コンソールは report と `ec2-defaults` の値の突き合わせを行わない。

## 入出力

- 入力: `ec2_report_manage_role_arn`（`deployment-identity` の `ec2_report_manage_role_arn`）、`ec2_report_plan_role_arn`（`deployment-identity` の `plan_role_arn`）
- 出力: `ec2_report`（Bucket の名前と ARN、role の ARN、鍵の alias の名前。名前から組み plan で決まる）。`deployment-identity` が管理アカウントの apply-identity の権限と apply の role の Deny に使い、人が report の profile の `role_arn` に写す

## 失敗時の扱い

- report の書き込みが拒まれたとき（`-check` が object を見つけない）: Bucket Policy の書き手と TLS と暗号化の Deny、または Key Policy の名指しが原因の候補になる。組織の trail は S3 の data event を記録しないので、拒否された要求は記録に残らない。切り分けは人の判断に返し、Deny を弱める変更をその場で行わない
- report を始めた資格情報の失効の後に書き込みが通るかは、公式文書が述べない。落ちたら、連鎖の引き受けではセッションを1時間より延ばせないので、人の判断に返す
- `-check` の判定が ❌ のとき: 1-4 の行（status・アカウントの数・失敗したアカウント・object）は report をやり直す。属性の行は、付けると変わる属性で、扱いを付け先を広げる Pull Request に書く（手順書 3.15）

## 業務要件の変更で修正が必要にならない理由

report の対象（アカウントか OU）は入口の引数で、`ec2-defaults` の属性は `internal/organization/policies.tf` を入口が読む。付け先や属性が変わっても、Bucket・鍵・role は変わらない。

## 検討した代替案

### 案A: state-backend の Bucket に report を書かせる

state の Bucket と出力の Bucket は、書き手を CI の role に限る Deny と、`organization_admin` の Deny を持つ。report の書き手を足すと、bootstrap の構成物の Bucket Policy が統制の手順に依存する。

### 案B: make の入口が一時の Bucket を作って消す

入口が Bucket と Bucket Policy の書き込みの権限を持ち、Terraform の外に構成物が生まれる。消し損ねた Bucket は宣言の外に残る。

### 案C: `organization_admin` の role をそのまま書き手にする

Bucket の書き手と Key Policy の名指しに、wildcard の無い role の ARN が要る。SSO の role の ARN は割当の作成と同じ apply で読めず、作り直しで変わる。AdministratorAccess のセッションで数時間の手順を回すことにもなる。

### 案D: Bucket Policy の `aws:CalledViaLast` で書き込みを許す

公式文書の値が食い違い、同じアカウントでは User Guide が Bucket Policy を要らないとする。

### 評価

| 評価軸 | 案A | 案B | 案C | 案D | 採用案 |
| --- | --- | --- | --- | --- | --- |
| Security | 低（bootstrap の構成物の書き手が増える） | 中（入口が Bucket Policy を書ける） | 低（AdministratorAccess で回す） | 中（値が誤れば書けないか広すぎる） | 高 |
| Testability | 中 | 低（Terraform の外） | 中 | 低（値を確かめる手段が実環境だけ） | 高 |
| Contract Clarity | 低 | 低 | 中 | 中 | 高 |
| Maintainability | 低 | 低 | 中 | 中 | 中（Bucket・鍵・role と apply-identity の権限が増える） |
| Scope Control | 低 | 低 | 高 | 高 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

- report の無期限の保持（決定2）
- 決定6 の Security Hub のコントロールと KMS の既定の Key Policy への適合
- Identity Center より前（bootstrap の段1-5）に report を作ること。その間は誰も role を引き受けられない

## 保証範囲

- 保証すること: Bucket の設定（Public Access Block・ACL の無効・版管理・SSE-KMS・lifecycle）、Bucket Policy が Deny の6つの文だけであること、role の信頼が `organization_admin` の permission set の role の pattern に限る1つの文だけであること、role の inline policy の文、role の書き込み先と Bucket Policy の書き手と Key Policy の S3 経由の object が一致すること、Key Policy がアカウントの root を名指さず、管理を apply-identity の role（鍵の削除を除く）と break-glass の role に、読み取りを plan の role に、暗号操作を report の role と S3 経由と Bucket の object に限ること
- 保証しないこと: report の書き込みが identity policy だけで通ること、report の書き込みが開始の資格情報の失効の後も通ること、要約の属性の名前と値の対応（`scripts/setup` の表）が当たること。いずれも初回の実行で確かめる（手順書 3.15）

## 検証方法

- Unit Test: `internal/ec2-report/tests/` が Bucket・Bucket Policy・暗号化と Key Policy・role の信頼と inline policy と排他を固定する。`tests/contract.tftest.hcl` が出力 `ec2_report` を固定する
- Policy Test: `conftest/plan/organization_baseline_ec2_report.rego`（`PLAN-EC2R-*`）が信頼と書き込み先の一致と Key Policy の名指しの形を、`conftest/plan/resource_policy_exclusive.rego`（`PLAN-RPE-*`）が Bucket Policy と Key Policy が唯一であることと Bucket Policy の文の数を見る
- Go のテスト: `scripts/setup` の入口の前提の検査と判定
- 実環境: 手順書 3.15 の初回の実行で、report の object が在ることと要約の属性の対応を確かめる

## 影響

管理アカウントの identity root に Bucket・鍵・role が増える。管理アカウントの apply-identity の role は、その作成と設定の権限を要し、apply の role は、その変更を Deny で拒む。それらは `deployment-identity` の権限であり、deployment-identity/ADR-0201 決定3-5・7 が決める。

## 見直し条件

- `modules/s3` が、事前に決まらない key の書き手と現行版の失効を、入力による切り替えなしで持てるようになったとき
- report の key の形か `aws:CalledViaLast` の値が、公式文書で一つに決まったとき
- EC2 の委任管理者を置くと決めたとき
- 決定6 の各項目の見直し条件のいずれか
