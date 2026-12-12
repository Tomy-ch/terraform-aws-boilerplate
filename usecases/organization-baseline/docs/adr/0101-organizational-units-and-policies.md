# ADR-0101: OU の木と、SCP・RCP・declarative policy・有効化の policy の中身と付け先を内部で固定する

- Status: Accepted
- Date: 2026-11-19
- Scope: organization-baseline
- Related: repository-wide/ADR-0204, repository-wide/ADR-0207, repository-wide/ADR-0209, repository-wide/ADR-0301, repository-wide/ADR-0402, repository-wide/ADR-0602, repository-wide/ADR-0702, organization-baseline/ADR-0001, organization-baseline/ADR-0201, organization-baseline/ADR-0202, organization-baseline/ADR-0204, account-baseline/ADR-0201, security-tooling/ADR-0401, security-tooling/ADR-0402

## Context

OU は SCP・RCP・declarative policy を付ける単位であり、どのアカウントにどの禁止を掛けるかで分ける。AWS の whitepaper「Organizing Your AWS Environment Using Multiple Accounts」は Security・Infrastructure・Workloads（Prod・NonProd）・Sandbox・Policy Staging・Suspended などの OU を挙げ、要るものだけを作ればよいとする。SRA のチェックリストは Infrastructure の OU を MUST とし、Well-Architected（2026-11-16 の版）の FND02-BP06 は SCP と RCP でデータ境界を作ること、FND02-BP01・FND01-BP01 はメンバーの root と検知の停止を SCP で縛ることを勧める。

SCP と RCP は管理アカウントに効かない。SCP はメンバーの root にも効き、service-linked role には効かない。root に付けた policy はすべてのアカウントに効くので、AWS は新しい policy を root に付ける前に小さな範囲で試すことを勧める。

## Decision

1. OU の木を内部で固定する。Root の直下に Security・Workloads・Sandbox・PolicyStaging、Workloads の下に Prod・NonProd を置く。管理アカウントは OU に入れない。
2. policy の中身と付け先は内部で生成し、入力にしない（repository-wide/ADR-0204 (no-generic-escape-hatch) 決定1、repository-wide/ADR-0301 決定6）。`FullAWSAccess` と `RCPFullAWSAccess` に触らない（deny-list の方式）。
3. Root に付ける policy は、組織からの離脱とアカウントの閉鎖の拒否（`deny-leave-and-close`）だけとする。AWS が API で作った組織には付かない既定の統制と同じ文である。
4. 新しい policy は PolicyStaging の OU に付けて作り、確かめた後で最終の付け先へ広げる。広げる変更で PolicyStaging から外す。ただし最終の付け先に Sandbox を含む policy は、PolicyStaging にも付けたままにする。試しの間、PolicyStaging へ移した sandbox に、Sandbox の OU と同じ policy を効かせるためである。PolicyStaging に直接付く policy は付け先ごとの上限に数えられ、ほかの広げた policy を残すと次の policy を試せない。SCP は、広げる前に確かめる間だけ sandbox のアカウントを PolicyStaging へ移して効き目を見る。有効化の policy（決定13・14）はサービスの有効な状態を配る policy で、PolicyStaging では試さない。最終の付け先のうち Sandbox に先に付け、sandbox のアカウントの実効の policy が宣言と一致することと、サービスの側の状態が宣言どおりであることを、読み取りで確かめてから残りの付け先へ広げる（repository-wide/ADR-0401 決定14）。確かめるのはその時点の状態で、policy が状態を変えたことではない。RCP は resource の側に付くので PolicyStaging では本番の文を試せない。Policy Test で文書を見て、付けた直後に読み取りで確かめる。RCP を PolicyStaging から最終の付け先へ広げる変更は、他の変更と同じ昇格に混ぜない。混ぜると、RCP が止めた到達と他の変更が壊した到達を見分けられない。最終の付け先へ広げた後に SCP の文を足す・変える変更は、PolicyStaging では先に試せない。PolicyStaging の写しと最終の付け先は同じ policy で、文の変更はすべての付け先に同時に効く。sandbox に届く SCP の変更は、昇格の後に、sandbox を移さずに、決定11 の確かめの入口で確かめる。sandbox に届かない SCP の変更は、決定11 の末尾による。
5. SCP の一覧と最終の付け先を次とする。

   | policy | 拒むもの | 最終の付け先 |
   | --- | --- | --- |
   | `deny-leave-and-close` | 組織からの離脱、アカウントの閉鎖 | Root |
   | `deny-bootstrap-role` | `OrganizationAccountAccessRole` のすべての要求 | 立ち上げの中でない各メンバーアカウント |
   | `deny-state-write` | メンバーの state Bucket の object の書き込み。CI の apply 系と lock の解除の role と break-glass の role を除く（repository-wide/ADR-0602 決定11） | Security・Workloads・Sandbox |
   | `protect-governance-roles` | break-glass の role の変更。StackSets の実行の role（`stacksets-exec-*`）を除く（organization-baseline/ADR-0202）。IAM Identity Center の role（path `/aws-reserved/sso.amazonaws.com/`）と SAML provider（`saml-provider/AWSSSO_*`）の書き込み。例外を置かない | Security・Workloads・Sandbox |
   | `deny-root-user` | `aws:AssumedRoot` の無い root の要求 | Security・Workloads・Sandbox |
   | `deny-iam-user` | IAM user と長期の資格情報の作成 | Security・Workloads |
   | `deny-guardduty-stop` | GuardDuty の停止と削除 | Sandbox |
   | `deny-detection-stop` | 組織の検知を止める操作と隠す操作（組織の trail の停止・削除・変更、その CloudWatch Logs への配送の Log Group・鍵・alarm・role の変更、GuardDuty・Inspector・Macie・Security Hub・Config の集約の有効化・無効化・メンバーの外し・組織の設定・抑止の規則の変更、GuardDuty の通知の rule・通知の経路を見る alarm・dead-letter queue とその鍵の変更）。security の CI の apply の role を除く（trail の停止と削除は除かない。dead-letter queue の文は `sts:AssumeRoot` の root のセッションも除く） | Security・Workloads・Sandbox |
   | `deny-baseline-stop` | account-baseline のアカウント単位の安全側の設定の停止と変更（Config の recorder と delivery channel の停止と削除、Access Analyzer の analyzer の削除、EBS の既定の暗号化の無効化、アカウントの Public Access Block・VPC Block Public Access・EMR の block public access・SSM の設定・account alias の変更）。各アカウントの CI の apply の role を除く。Config の Action だけは、sandbox のアカウントの Config の検証の role も除く（account-baseline/ADR-0201 決定2） | Security・Workloads・Sandbox |
   | `protect-log-vault` | log-archive の証跡の保管庫（audit-evidence）の Bucket・鍵と alias・CloudWatch Logs の配送と Log Group・alarm・複製の role の変更。log-archive の CI の apply の role を除く（Bucket の inventory の設定は Batch Replication の role も除く） | Security |
   | `deny-enable-region` | opt-in のリージョンの有効化（account:EnableRegion）と、使うリージョン（repository-wide/ADR-0209）の外への要求。後者は、AWS の例の SCP の `NotAction` の Action と、メンバーの env の CI の plan・apply の role（その env のアカウントの ID で限る）と、`sts:AssumeRoot` の特権のセッションを除く | Security・Workloads・Sandbox |
   | `data-perimeter-prod-resources` | Prod の OU に在る resource への操作（role の引き受けを含む） | NonProd・Sandbox |

   IAM Identity Center の role と SAML provider の文は、出力の鍵の Key Policy が読み手を permission set の role の名前の pattern で名指すので（state-backend/ADR-0201 決定10）、その pattern に当たる role と、その role の信頼が指す SAML provider を、メンバーの主体に作らせず書き換えさせないためのものである。メンバーで Identity Center がそれらを置くのは service-linked role で、SCP を受けない。Action は、ほかの文と同じ書き込みの動詞（`iam:Attach*`・`Create*`・`Delete*`・`Detach*`・`PassRole`・`Put*`・`Tag*`・`Untag*`・`Update*`）に限り、`*` にしない。`*` は role の ARN を Resource に持つ引き受けの Action まで含むからである。

   アカウント単位の安全側の設定の停止の拒否と、opt-in のリージョンの有効化の拒否（Security・Workloads・Sandbox）の中身は `account-baseline` が決める。使うリージョンの集合と、その外への要求を拒むことは repository-wide/ADR-0209 が決め、この usecase が文の形を決める。組織の検知（組織の trail とその CloudWatch Logs への配送、GuardDuty とその通知、Inspector、Security Hub、Config の集約）を止める操作と有効にする操作の拒否（Security・Workloads・Sandbox）の中身は `security-tooling` が決める。監査ログの保管庫と鍵を守る拒否（Security）の中身は `audit-evidence` が決める。この usecase はそれらを付ける。

6. RCP の一覧と最終の付け先を次とする。どちらも S3・KMS・Secrets Manager の resource と role の引き受け（`sts:AssumeRole`）を対象とし、AWS のサービスの主体（`aws:PrincipalIsAWSService`）を外す。Web Identity と SAML の引き受けは対象にしない。GitHub の OIDC と Identity Center の到達がそれを使う。

   | policy | 拒むもの | 最終の付け先 |
   | --- | --- | --- |
   | `data-perimeter-org-principals` | 組織の外の主体 | Security・Workloads・Sandbox |
   | `data-perimeter-prod-principals` | Prod の OU の外の主体。role の引き受けだけは管理アカウントの主体に開ける | Prod |

7. EC2 の declarative policy（`ec2-defaults`）で、serial console の無効、AMI の公開共有の新規の拒否（`block_new_sharing`）、EBS snapshot の公開の拒否（`block_all_sharing`）、IMDSv2 の強制（`http_tokens = required`、hop の上限 2、`http_tokens_enforced = enabled`）を固定する。VPC Block Public Access、許す AMI、VPC の暗号化の制御、費用の配分は付けない。最終の付け先は Security・Workloads・Sandbox で、付ける前に人が account status report で影響を見る。ただし、新しい組織の立ち上げで作るアカウントは resource を持たないので、付けた後に report を取り、その後に `ec2-defaults` の値か付け先を変える変更の前の確かめに使う。付け先へは、段階に分けて付けてよい。
8. `deny-root-user` は、IAM の条件キーの文書が示す形（`ArnLike aws:PrincipalArn = arn:aws:iam::*:root` と `Null aws:AssumedRoot = true`）で書く。`sts:AssumeRoot` の特権のセッションは break-glass が使えないときの回復の経路（repository-wide/ADR-0301 決定19）であり、どの SCP も、その task policy（S3UnlockBucketPolicy・SQSUnlockQueuePolicy）の Action を root のセッションに拒まない。
9. break-glass の role を SCP の例外にするのは `deny-state-write` だけとする（repository-wide/ADR-0301 決定19）。
   v1.0.0 までは、決定12 の使うリージョンの外への要求の拒否でも、メンバーの env の break-glass の role を例外にする。所有者が手元から行うメンバーの workload root の plan・apply と、VPC Block Public Access の取り込み直し（`docs/setup/account-baseline.md` の 3.3）が、既定で有効な全リージョンの統制を break-glass の role で読むためである。例外は、名前とその env のアカウントの ID の両方で限る。 <!-- v1.0.0 で削除: #141 -->
10. `deny-state-write` の例外は、メンバーの env（security・log-archive・sandbox・dev・stg・prd）ごとの CI の apply 系と lock の解除の role の名前を、env を固定して名指す。名前の一部だけが一致する role を例外にしない。立ち上げの構成物の state は管理アカウントの state Bucket に置き（repository-wide/ADR-0604 決定6）、メンバーの state Bucket の object を初めて書くのは、取り込みの CI の apply-identity の role である。立ち上げで `OrganizationAccountAccessRole` が作るのは Bucket とその設定で、その object の書き込みは state Bucket の Bucket Policy の `DenyObjectWriteByOthers`（`modules/s3`）が拒み、`plan.state_backend_write_deny` がその形を見る。そのため `deny-state-write` は立ち上げを待たずに最終の付け先へ付け、作ったアカウントには、そのアカウントが付け先の OU に置かれた時から効く。
11. 決定4 で SCP の効き目を試す主体は、sandbox のアカウントの break-glass の role（organization-baseline/ADR-0202）とする。この role は `AdministratorAccess` を持つので、試す要求の拒否は IAM の不許可ではなく SCP の拒否として応答に出る。SCP の例外になるのは `deny-state-write` だけなので（決定9）、ほかの SCP の文を試せる。sandbox で Identity Center から入れる permission set は、SCP の文が拒む Action（IAM・Config・GuardDuty・CloudWatch Logs など）を許さないので（organization-baseline/ADR-0204 決定1）、拒否が SCP によるものか IAM の不許可かを分けられない。CI の apply の role は GitHub の OIDC からだけ引き受けられ、人が引き受ける role ではなく、`deny-baseline-stop` の例外でもある（account-baseline/ADR-0201 決定2）。どちらも試しの主体にしない。試す要求は、拒まれなければ何も変えない形に限る（repository-wide/ADR-0702 決定27）。`protect-governance-roles` の IAM Identity Center の role の文は、実環境では試さない。存在しない role は対象の path を持たず、その path を指定する `iam:CreateRole` は、拒まれなければ role を作るためである。試しは break-glass の使用なので、使った日と目的を Pull Request に書く。`deny-detection-stop` の、鍵と alias の文（組織の trail の Log Group の鍵と、通知の dead-letter queue の鍵）と、dead-letter queue の文は、PolicyStaging でも広げた後も実環境では試さず、Policy Test（`PLAN-ORG-12`）と Unit Test の文の一致だけが見る（security-tooling/ADR-0201 (detection-stop-denied-by-scp)）。保管庫の名前の仮の resource が在って初めて当たる SCP の文（鍵の alias は PolicyStaging の中では付けられず、仮の鍵を用意できない）は、PolicyStaging では試さず、最終の付け先へ広げた後に、到達の断を見る alarm が評価を経て OK であることを読み取りで確かめ、その後の断は alarm の通知で見る。通らなければ外す変更を昇格する。resource を持つアカウントの組織の path（`aws:ResourceOrgPaths`）で別の OU の resource を拒む SCP の文（`data-perimeter-prod-resources`）も、PolicyStaging では試さない。Prod の OU には、この文が無ければ sandbox の主体が届く resource を置いていないので、拒まれなければ何も変えない要求は存在しない resource を名指す形になるが、存在しない resource でこの key が要求の文脈に入るかを AWS の文書は述べない。key が無ければ `ForAnyValue` の Deny は効かない。また、アカウントを跨ぐ要求の拒否の応答は、拒んだ policy の種類を1つしか載せず、どれを載せるかを文書にしていない。そのため、resource の側の暗黙の拒否が返ったときに、SCP が効かなかったのか、応答が別の種類を載せたのかを分けられない。最終の付け先へ広げた後は、止めてはならない経路が止まらないことを、付け先を変えた apply の後に走った dev・stg の CI の plan と apply と、sandbox の `sandbox-apply` の成功で確かめる。拒否そのものは確かめない。通らなければ外す変更を昇格する。`deny-state-write` の文も PolicyStaging では試さない（例外が試しの主体を含む）。最終の付け先へ広げた後は、付け先を変えた apply の後に走った security・log-archive・dev・stg・prd の CI の apply と、sandbox の `sandbox-apply` の成功で、止めてはならない書き込みが止まらないことを確かめる。拒否そのものは確かめない。通らなければ外す変更を昇格する。`sandbox-apply` が state の書き込みで落ちて外す変更を昇格できないときは、管理アカウントの人が、その SCP の付け先から `deny-state-write` を手で外す（管理アカウントの主体は SCP を受けない）。その後に、外す変更を昇格して宣言を揃える。確かめの入口は2つで、要求の定義（policy・Sid・Action・要求が名指す名前・前提の読み取り・打たない理由）を共有する。`staging-probe` は PolicyStaging で試している SCP を受け持つ。`deny-probe` は、sandbox に届くそのほかの SCP を受け持つ。最終の付け先に Sandbox を含む SCP と、Root に付く `deny-leave-and-close` と、メンバーごとに付く `deny-bootstrap-role` である。どちらの入口も、受け持つ SCP の文と Action のそれぞれについて、要求か打たない理由を持つ。Resource・条件・例外を変える変更は、変えた値に当たる要求か、打てない理由を持つ。欠けていれば、入口は要求を打たずに止まる。入口が受け持つ SCP の文を足す・変える変更は、同じ変更で入口の一覧を直す。ほかの SCP の文でも同じ拒否が出うる要求は、合格に数えない。最終の付け先に Sandbox を含まない SCP（`protect-log-vault`・`deny-iam-user`）は、広げた後の文の変更を実環境では試さない。文書の一致と、影響を受ける正規の経路の結果で見る。差分の無い apply の成功は、例外の経路が通った証拠にしない。試しの主体を、その OU のアカウントの break-glass に替えても、log-archive の主体にだけ当たる条件と、Batch Replication の role の例外は試せないためである。
    v1.0.0 までは、決定9 の但し書きにより、使うリージョンの外への要求の拒否の文はこの role で試せない。 <!-- v1.0.0 で削除: #141 -->
12. 使うリージョンの外への要求の拒否は、AWS の例の SCP（aws-samples/service-control-policy-examples の「Deny access to AWS based on the requested AWS Region」）の形で書く。`Effect` は Deny、`NotAction` は例の一覧のまま、`Resource` は `"*"`、条件は `StringNotEquals aws:RequestedRegion`（使うリージョン）と `ArnNotLike aws:PrincipalArn`（例外）に、決定8 のための `Null aws:AssumedRoot = "true"` を足す。例外は、既定で有効な全リージョンの統制を読み書きするメンバーの env の CI の plan・apply の role で、名前とその env のアカウントの ID の両方で限る。break-glass の role は例外にしない（決定9・11）。PolicyStaging で試す間は、この文を別の SCP `deny-unused-regions` に置き、最終の付け先へ広げる変更で `deny-enable-region` へ移して `deny-unused-regions` を消す。別の SCP のまま広げると、最終の付け先に Sandbox を含むので PolicyStaging に写しが残り、PolicyStaging の SCP が上限に達して次の policy を試せない（決定4）。
    v1.0.0 までは、メンバーの env の break-glass の role を例外に足す（決定9 の但し書き）。 <!-- v1.0.0 で削除: #141 -->
13. Amazon Inspector の有効化の policy（`inspector-scans`）で、Inspector の scan を有効にする。有効にする scan type と、scan type ごとのリージョンは security-tooling/ADR-0401 が決め、この ADR は再掲しない。リージョンは repository-wide/ADR-0209 決定8 の使うリージョンの内に限る。`disable_in_regions` は空とし、`ALL_SUPPORTED` と、子の policy の演算子の制限（`@@operators_allowed_for_child_policies`）は使わない。最終の付け先は Security・Workloads・Sandbox とし、決定4 により PolicyStaging にも付けたままにする。付けは Inspector の委任管理者の指定の後に行う。管理アカウントには付けない。
14. Amazon GuardDuty の有効化の policy（`guardduty-enablement`）で、GuardDuty と保護プランを有効にする。有効にする保護プランとリージョンは security-tooling/ADR-0402 が決め、この ADR は再掲しない。リージョンは repository-wide/ADR-0209 決定8 の使うリージョンの内に限り、リージョンごとのブロックで書き、`default` のブロックを置かない。`disabled` と、子の policy の演算子の制限（`@@operators_allowed_for_child_policies`）は使わない。最終の付け先は Security・Workloads・Sandbox とし、決定4 により PolicyStaging にも付けたままにする。管理アカウントには直に付け、付ける前に、管理アカウントに GuardDuty の service-linked role を同じ root で置く（role が無ければ、policy は管理アカウントで GuardDuty を有効にしない）。付けは GuardDuty の委任管理者の指定の後に行う。

## 公式推奨からの逸脱

repository-wide/ADR-0207 (default-value-policy) 決定11 の記録。

- 外れる公式推奨: AWS の例の SCP「Deny access to AWS based on the requested AWS Region」の条件の形
- 外れる理由: 例の条件は `sts:AssumeRoot` の特権のセッションも拒み、使うリージョンの外で回復の Action（決定8）を拒む。`Null aws:AssumedRoot = "true"` を足して外す
- ユースケース上の制約: どの SCP も回復の Action を root のセッションに拒まない（決定8）
- 影響
  - security: root のセッションは、使うリージョンの外でも、task policy が許す Action だけを打てる
  - availability: 変わらない
  - cost: 変わらない
- 代替案: 例の条件のまま（決定8 を破る）
- 見直し条件: AWS が、AssumeRoot のセッションを SCP の評価で別に扱うと文書にしたとき

`NotAction` の一覧は例のままで、`config:*`・`kms:*`・`sts:*` を含む。例がそれらを外す理由は原文に無い。

決定13 は、使うリージョンの一部だけに書く scan type を持ちうる。repository-wide/ADR-0209 (default-regions-for-regional-controls) 決定7 が、この usecase の ADR に、repository-wide/ADR-0207 (default-value-policy) 決定11 の形の記録を求める。AWS の公式推奨（AWS Security Reference Architecture の checklist の Lambda code scanning の行）から外れる分の記録は、security-tooling/ADR-0401 の「公式推奨からの逸脱」が持つ。

- 外れるもの: repository-wide/ADR-0209 決定1 の規則（費用の掛かる検知を、使うリージョンのすべてに置く）。`inspector-scans` は、Lambda code scanning を、使うリージョンのうち Inspector が提供するものだけに書く。provider のリージョンが提供の無いリージョンのときに当たる。どのリージョンかは security-tooling/ADR-0401 決定2 が持つ
- 外れる理由: Inspector が、提供の無いリージョンで Lambda code scanning を提供しない（security-tooling/ADR-0401 の Context）
- ユースケース上の制約: このユースケースは policy のリージョンを使うリージョンに固定し、利用者がリージョンを足し引きする口を持たない（決定2）。提供されないリージョンを policy に書いたときの動きを AWS の文書は述べず、実環境では試さない（壊す向きの試しになる）。提供されるリージョンだけに書くほかに、使うリージョンの全部へ置く形が無い
- 影響
  - security: 提供の無いリージョンでは、Lambda の関数のコードを Inspector が走査しない（依存パッケージは、Lambda standard scanning が使うリージョンのすべてで見る）
  - availability: 影響なし
  - cost: 提供の無いリージョンの分の課金は生じない
- 代替案
  - 提供の無いリージョンも一覧に書く: 動きが文書に無く、試さない
  - Lambda code scanning をどのリージョンにも書かない: 集合の一部だけに書く scan type は無くなるが、提供の在るリージョンでの検出を捨てる（security-tooling/ADR-0401 の案D）
  - 提供の無いリージョンで Lambda の利用を拒む統制: このリポジトリの範囲に無い
- 見直し条件: Inspector が Lambda code scanning を、提供の無いリージョンで提供したとき（末尾の「見直し条件」の節）

## 検討した代替案

### 案A: Infrastructure の OU を作る（SRA のチェックリストの形）

共有のネットワークや ECR を置く専用のアカウントが無く、空の OU を抱える。OU は後から足し、アカウントを移せる。

### 案B: allow-list の SCP（`FullAWSAccess` を外し、使うサービスを列挙する）を併用する

使うサービスを usecase が増えるたびに SCP へ足すことになり、足し忘れが CI と人の作業を止める。deny-list で拒むものを列挙する方が、拒んでいることを Policy Test で見られる。

### 案C: policy を Root に付けてすべてのアカウントに効かせる

試験なしに Root へ付けると、誤りが組織のすべてのアカウントを止める。Sandbox の掃除を妨げる拒否と、Workloads に掛ける拒否を分けられない。

### 案D: VPC Block Public Access を declarative policy で固定する

インターネットゲートウェイを要るユースケース（公開の ALB など）が在り、除外の設計が先に要る。

### 評価

| 評価軸 | 案A | 案B | 案C | 案D | 採用案 |
| --- | --- | --- | --- | --- | --- |
| Security | 同 | 高 | 中（試さずに全体へ） | 高 | 高 |
| Testability | 同 | 低（拒むものが列挙されない） | 低 | 中 | 高（PolicyStaging と Policy Test） |
| Contract Clarity | 低（空の OU） | 低 | 中 | 中 | 高 |
| Maintainability | 中 | 低（usecase ごとに SCP を変える） | 中 | 低（除外の管理） | 高 |
| Scope Control | 低 | 低 | 中 | 低 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

- 利用者が SCP・RCP・declarative policy・有効化の policy を足し引きする口
- 使っていないサービスを SCP で丸ごと拒むこと
- Prod の外の主体に、管理アカウントからの role の引き受けを拒むこと

## 保証範囲

- 保証すること: policy の文書の形、reference の plan で、Root と各 OU と管理アカウントへの付け先が宣言と一致すること（`plan.organization_baseline_scp`）
- 保証すること: どの SCP も、`sts:AssumeRoot` の回復の Action を root のセッションに拒まないこと（同）
- 保証しないこと: SCP・RCP が実際に要求を拒むこと（AWS の仕様。ライブで逆流を試さない）。付けた直後の確認は人が行う
- 保証しないこと: 管理アカウントの主体の操作。SCP と RCP は管理アカウントに効かない
- 保証しないこと: service-linked role の操作。SCP と RCP は service-linked role に効かない
- 保証しないこと: 使うリージョンの外で、CI の plan・apply の role、service-linked role、管理アカウントの主体が動くこと。例の `NotAction` の Action（global のサービスと、`config:*`・`kms:*` など）が使うリージョンの外で打たれること
- 保証しないこと: メンバーの中で CI の role を変えられる主体（メンバーの apply-identity の role、break-glass の role）が、CI の role を書き換えて state へ書くこと
- 保証すること: `inspector-scans` の文書の scan type とリージョンが宣言と一致すること、policy の型が組織で有効な型に在ること、宣言に無い Inspector の型の policy が plan に無いこと（`plan.organization_baseline_scp`）。usecase の root が使うリージョンを `default-regions` の `used_by_partition` から渡すこと（Contract Test）
- 保証すること: `guardduty-enablement` の文書が、宣言の保護プランと agent の管理を、使うリージョンのブロックごとにすべて `@@assign` の `enabled` で持ち、`default` のブロックを持たないこと、宣言に無い GuardDuty の型の policy が plan に無いこと（`plan.organization_baseline_scp`）。usecase の root が使うリージョンを `default-regions` の `used_by_partition` から渡すこと（Contract Test）
- 保証しないこと: 最終の付け先に Sandbox を含まない SCP（`protect-log-vault`・`deny-iam-user`）の、広げた後に足した・変えた文が、実環境で要求を拒むこと。文書の一致と、影響を受ける正規の経路の結果だけが見る（決定11）
- 保証しないこと: 有効化の policy が状態を変えたという因果。付ける前から有効だったアカウントでは、確認が見るのは状態の一致だけである。新しく組織に加わったアカウントと、OU へ移ったアカウントへの効き目は、付けた後の確認が観測しない
- 保証しないこと: メンバーの service-linked role（有効化の policy が当たる前提）
- 保証しないこと: `deny-detection-stop` の下で、有効化の policy がサービスを有効にできること。付けた時点の sandbox には、この SCP が効いていなかった。policy による有効化を行う主体を、AWS の文書は述べない
- 保証しないこと: 新しい組織を一から立てるとき、信頼アクセスと委任管理者の指定の前に、型の有効化を AWS が受け入れること
- 保証しないこと: 管理アカウントの Inspector。この policy は OU に付き、管理アカウントは OU に入れない
- 保証しないこと: 管理アカウントに role を置いた直後の付けで、GuardDuty が role を見つけること（IAM の反映の遅れ）
- 保証しないこと: メンバーと委任管理者が、policy の持つ scan type を止める操作を拒まれること（AWS の仕様。拒まれなければ止まる要求なので、実環境で試さない）。型を無効にしたときと、policy を外したときの動き

## 検証方法

- Unit Test: `internal/organization/tests/organization.tftest.hcl` が OU の木、policy の一覧と種類、文書、付け先、文書の大きさを固定する
- Policy Test: `conftest/plan/organization_baseline_scp.rego`（`PLAN-ORG-*`）が、mock の plan の組織・Root・OU の値から組んだ path と ID で、文書と付け先を見る。実 plan には掛けない
- Policy Test: `PLAN-ORG-09` が、`deny-baseline-stop` が account-baseline の設定を止める・変える Action のすべてを Resource `*` について拒み、例外が、メンバーの env の CI の apply の role と、Config の Action の文に限って sandbox のアカウントを固定した Config の検証の role だけであることと、`deny-enable-region` が `account:EnableRegion` を条件なしに拒むことを見る。拒む Action の一覧の正本は account-baseline/ADR-0201 (baseline-settings-changed-only-by-ci-apply) で、Unit Test も同じ一覧を固定する
- Policy Test: `PLAN-ORG-12` が、`deny-detection-stop` が security-tooling/ADR-0201 (detection-stop-denied-by-scp) 決定1 の Action と Resource の組のすべてを拒み、例外が security のアカウントの CI の apply の role の ARN と、dead-letter queue の文の root のセッションだけで、trail の停止と削除の文が条件を持たないことを見る。拒む Action の一覧の正本は security-tooling/ADR-0201 (detection-stop-denied-by-scp) で、Unit Test も同じ一覧を固定する
- Policy Test: `PLAN-ORG-04` が、`NotAction` を、文の形のすべてを専用の規則が閉じる文（使うリージョンの外への要求の拒否。`deny-enable-region` の `NotAction` の文）にだけ許し、その文が `Action` と `NotResource` を持たない Resource `"*"` の Deny であることを見る。拒む範囲は一覧に当たらない Action と読み、回復の Action を root のセッションに拒まないことも同じ規則で見る
- Policy Test: `PLAN-ORG-15` が、使うリージョンの外への要求の拒否の文（`deny-enable-region` の `NotAction` の文）が1つで、`deny-enable-region` の文がそれと opt-in のリージョンの有効化の拒否の2つだけで、key が Sid・Effect・NotAction・Resource・Condition だけで、`NotAction` が宣言（AWS の例の一覧）と件数まで一致し、条件が使うリージョン・12の例外（宣言のアカウントの ID と policy の名前の project）・`Null aws:AssumedRoot` の3つだけであることを見る
  - v1.0.0 までは、例外にメンバーの env の break-glass の role の6つ（名前とアカウントの ID）を足し、18 とする。 <!-- v1.0.0 で削除: #141 -->
- 実環境: 最終の付け先へ広げた後の、sandbox に届く SCP の文は、人が `make setup-organization-baseline-deny-probe` を決定11 の主体で打って確かめる。要求を打つのは決定11 の一覧で要求を持つ文と Action で、ほかは打たない理由を出力に残す。入口は決定11 の一覧の漏れ、古い要求、変えた値に当たらない一覧、見分けられない重なりを、要求を打つ前に落とす。打つ要求の行と、打たない文・Action とその理由を、文を変えた変更の Pull Request に書く。使うリージョンの外への要求の拒否も、この入口の一覧に要求か打たない理由として置く。止めてはならない経路が止まらないことは、3.7 の到達の確かめ（portal・break-glass・`sandbox-apply`）で見る
- 実環境: PolicyStaging に sandbox を移した間に、`make setup-organization-baseline-staging-placement-check` が配置を、`make setup-organization-baseline-staging-probe` が決定11 の主体で SCP の文ごとの拒否を確かめる。付け先を広げる Pull Request に、両方の `✅`・`❌` の行と、試さない文と policy の一覧（理由つき）を書く。`protect-governance-roles` の IAM Identity Center の role の文は、`PLAN-ORG-16` が Resource と Action の集合が決定5 のとおりで条件のない Deny であることを、Unit Test が文の完全一致を確かめる。この文と、決定11 で試さないほかの文（保管庫の仮の resource が要る文、resource を持つアカウントの組織の path で拒む文、`deny-state-write` の文、`deny-detection-stop` の鍵・alias・dead-letter queue の文）の拒否は、実環境では確かめず、文書の形を `plan.organization_baseline_scp` が見る（組織の path で拒む文は、`PLAN-ORG-07` が、Effect が Deny、Action と Resource が `*` で NotResource が無く、条件が `ForAnyValue:StringLike` の `aws:ResourceOrgPaths` による Prod の OU の path だけであることを見る。`deny-state-write` の文は、`PLAN-ORG-05` が例外の主体をメンバーの env の CI の apply 系と lock の解除の role と break-glass の role に限ることを見る）。組織の path で拒む文については、存在しない resource で `aws:ResourceOrgPaths` が要求の文脈に入るかを AWS の文書が述べないことが、検査の限界である。到達は、break-glass は probe がその role のセッションで動いたことで、Identity Center は人が AWS access portal から sandbox の permission set に入って確かめる。GitHub の OIDC の到達は、sandbox の identity root の取り込みの後に、昇格の Pull Request の sandbox-apply が緑になることで確かめる
- 有効化の policy: Unit Test（文書の完全一致と付け先）、Contract Test（リージョンの集合を差し替える run）、`plan.organization_baseline_scp`（`PLAN-ORG-13`・`PLAN-ORG-14`）、`conftest/hcl/resource_order`（付けが委任管理者の指定に明示の依存を持つこと。管理アカウントへの GuardDuty の policy の付けは、GuardDuty の service-linked role にも明示の依存を持つこと）。実環境は、Inspector は `make setup-organization-baseline-inspector-check` で、範囲のアカウントの実効の policy と、Inspector の API で読んだ scan type ごとの状態を、scan type ごとに分けて見る。GuardDuty は `make setup-organization-baseline-guardduty-check` で付け先（管理アカウントへの直の付けを含む）・覆うアカウント・実効の policy（管理アカウントを含む）を、`make setup-organization-baseline-guardduty-member-check` で対象のアカウント（管理アカウントを含む）自身の detector と保護プランを見る。範囲が空のときは成功で終えない。付けた後に確認が通るまで待つ上限は、手順書が持つ

## 影響

policy を足す、付け先を広げる変更は、この usecase の変更になる。付け先を広げる変更は、PolicyStaging で確かめた結果を Pull Request に書いてから merge する。

## 見直し条件

- 共有のネットワークや ECR のアカウントを作ると決めたとき（Infrastructure の OU）
- 閉じる運用が始まったとき（Suspended の OU）
- 使うリージョンの集合を変えるとき（repository-wide/ADR-0209）
- dev と stg に掛けたい禁止が分かれたとき
- 公開の経路を持つユースケースが VPC Block Public Access の除外を設計したとき
- AWS が SCP・RCP の評価の対象（管理アカウント、service-linked role、AssumeRoot のセッション）を変えたとき
- AWS が、存在しない resource を名指す要求で `aws:ResourceOrgPaths` が要求の文脈に入るかを文書にしたとき、または Prod の OU に sandbox の主体を許す resource を置くとき（決定11 の組織の path で拒む文の拒否を識別できる試しを組めるか見直す）
- Inspector が Lambda code scanning を、提供の無いリージョンで提供したとき
- Inspector の policy の quota を AWS が公開したとき
