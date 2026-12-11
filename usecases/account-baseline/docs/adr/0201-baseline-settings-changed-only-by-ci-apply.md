# ADR-0201: アカウント単位の安全側の設定は、CI の apply の role の外から止めさせず、opt-in のリージョンは誰にも有効にさせない

- Status: Accepted
- Date: 2026-11-24
- Scope: account-baseline
- Related: repository-wide/ADR-0101, account-baseline/ADR-0101, organization-baseline/ADR-0101

## Context

このユースケースが置く設定は、アカウントかリージョンに1つしか置けず、メンバーの中で権限を持つ主体なら誰でも止められる。止めた後の apply が戻すまで、Security Hub の EC2.7・IAM.28・Config.1・S3.1・EC2.172・SSM.6・SSM.7・EMR.2・ECR.1・Inspector.2 は外れたままになる。Well-Architected の FND01-BP01・FND02-BP01 は、検知と統制の停止を SCP で拒むことを勧める。

SCP の付け先は `organization-baseline` が持つ（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定5）。何を拒むかは、守る設定の持ち主が決める。組織の trail・GuardDuty・Inspector・Security Hub・Config の集約は `security-tooling` が（security-tooling/ADR-0201 (detection-stop-denied-by-scp)）、監査ログの保管庫と鍵は `audit-evidence` が持ち、このユースケースが決めるのは自分の設定の分である。

account-baseline/ADR-0101 (default-regions-per-partition) 決定4 は、リージョンの集合を閉じるために opt-in のリージョンの有効化を SCP で拒むとした。

SCP は管理アカウントに効かない。break-glass の role を SCP の例外にするのは `deny-state-write` だけである（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定9）。

## Decision

1. このユースケースの設定を止める・変える Action を、`organization-baseline` の SCP `deny-baseline-stop` で拒む。拒む Action と、それが守る設定は次のとおりとする。

   | Action | 守る設定 |
   | --- | --- |
   | `config:StopConfigurationRecorder`・`config:DeleteConfigurationRecorder`・`config:PutConfigurationRecorder` | Config の recorder（停止、削除、記録の範囲と role の変更） |
   | `config:DeleteDeliveryChannel`・`config:PutDeliveryChannel` | Config の delivery channel（削除、配信先の変更） |
   | `config:DeleteRetentionConfiguration`・`config:PutRetentionConfiguration` | Config の構成の履歴の保持日数 |
   | `access-analyzer:DeleteAnalyzer` | 外部アクセスの analyzer |
   | `access-analyzer:CreateArchiveRule`・`access-analyzer:UpdateArchiveRule` | analyzer の検出（archive rule で検出を隠すこと） |
   | `ec2:DisableEbsEncryptionByDefault` | EBS の既定の暗号化 |
   | `ec2:ModifyVpcBlockPublicAccessOptions`・`ec2:CreateVpcBlockPublicAccessExclusion`・`ec2:ModifyVpcBlockPublicAccessExclusion` | VPC Block Public Access（向きの変更と、例外の作成と変更） |
   | `s3:PutAccountPublicAccessBlock` | アカウントの S3 Public Access Block |
   | `elasticmapreduce:PutBlockPublicAccessConfiguration` | EMR の block public access |
   | `ssm:UpdateServiceSetting`・`ssm:ResetServiceSetting` | SSM document の公開共有と Automation のログの出力先 |
   | `iam:CreateAccountAlias`・`iam:DeleteAccountAlias` | account alias（名前の変更と削除。account-baseline/ADR-0104） |
   | `ecr:PutRegistryScanningConfiguration` | ECR の registry のスキャンの設定（BASIC への変更、規則と filter の変更、削除。account-baseline/ADR-0105） |

2. `deny-baseline-stop` の例外は、メンバーの env（security・log-archive・sandbox・dev・stg・prd）ごとの CI の apply の role（`<project>-<env>-ci-apply`）とし、名前を env を固定して名指す。このユースケースを apply するのはその role であり、設定を戻す経路もそれである。加えて、Config の7つの Action に限り、sandbox のアカウントの Config の検証の role（`<project>-sandbox-ci-integration-config`。deployment-identity/ADR-0201 決定25）を、アカウントを固定して例外にする。sandbox は Config を常駐させず（account-baseline/ADR-0102 決定6）、この role が Config の検証の fixture を作り、壊す。Config のほかの Action（EBS・PAB・account alias ほか）の例外には入れない。そのために、`deny-baseline-stop` の文を、Config の Action とそのほかに分ける。
3. break-glass の role を `deny-baseline-stop` の例外にしない。break-glass を例外にする SCP を `deny-state-write` に限る決定（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定9）と、それを守る `PLAN-ORG-05` に揃える。設定が壊れたときの回復は、CI の apply の経路で行う。CI の経路が使えないときは、break-glass で state と CI の経路を直してから、CI の apply で戻す。
4. opt-in のリージョンの有効化（`account:EnableRegion`）を、`organization-baseline` の SCP `deny-enable-region` で、例外なしに拒む。opt-in のリージョンを使うときは、account-baseline/ADR-0101 (default-regions-per-partition) の集合を変える変更と同じ変更で、この SCP の文を改める。CI の apply の role にも開けると、集合を変える前にリージョンが有効になり、account-baseline/ADR-0101 (default-regions-per-partition) 決定3 の検出でそのアカウントの plan が止まる。
5. どちらの SCP も、organization-baseline/ADR-0101 (organizational-units-and-policies) 決定4 に従い PolicyStaging に付けて始め、確かめた後で Security・Workloads・Sandbox へ広げる。Sandbox にも付けるのは、sandbox も Config の外の設定を常駐させるからである。
6. 管理アカウントには SCP が効かない。管理アカウントの設定の停止と opt-in のリージョンの有効化は、どちらの SCP も拒めない。opt-in のリージョンは account-baseline/ADR-0101 (default-regions-per-partition) 決定3 の plan の検出だけが事後に見る。

## 検討した代替案

### 案A: break-glass の role も例外にする

CI の経路が使えないときにも、break-glass で設定を直せる。しかし break-glass は `AdministratorAccess` を持ち、例外にすると設定を止められる主体が1つ増える。break-glass を例外にする SCP を `deny-state-write` に限る決定と `PLAN-ORG-05` を変えることになる。

### 案B: `deny-enable-region` に CI の apply の role の例外を置く

リージョンを足す変更が SCP を書き換えずに済む。しかし apply の role で集合の外のリージョンを有効にすると、そのアカウントの plan が account-baseline/ADR-0101 (default-regions-per-partition) 決定3 の検出で止まり、集合を変える変更と有効化の順序が守られない。

### 案C: 設定の中身ごとに SCP を分ける（Config・analyzer・EBS などで1つずつ）

例外が違うのは Config の Action だけで、その違いは1つの SCP の中で文を分ければ書ける（決定2）。SCP を分けても読む文書が増えるだけである。付け先ごとに直接付けられる SCP の数の上限（10。AWS Organizations の quota の文書）にも早く届く。

### 評価

| 評価軸 | 案A | 案B | 案C | 採用案 |
| --- | --- | --- | --- | --- |
| Security | 中（止められる主体が増える） | 中 | 高 | 高 |
| Testability | 中 | 中 | 中 | 高（`PLAN-ORG-05`・`PLAN-ORG-09`） |
| Contract Clarity | 低（例外の規則が2つになる） | 低 | 中 | 高 |
| Maintainability | 中 | 高 | 低（付け先の上限） | 中（リージョンを足すと SCP も変える） |
| Scope Control | 中 | 低 | 中 | 高 |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

- break-glass で、CI の経路を通さずにこのユースケースの設定を直すこと
- メンバーで opt-in のリージョンを有効にすること

## 保証範囲

- 保証すること: `deny-baseline-stop` が決定1 の Action を拒み、例外が、Config の7つの Action ではメンバーの env の CI の apply の role と、sandbox のアカウントを固定した Config の検証の role（決定2）だけで、そのほかの Action ではメンバーの env の CI の apply の role だけであること。`deny-enable-region` が `account:EnableRegion` を条件なしに拒むこと
- 保証しないこと: 管理アカウントでの設定の停止と opt-in のリージョンの有効化。SCP は管理アカウントに効かない
- 保証しないこと: CI の apply の role を書き換えられる主体（メンバーの apply-identity の role、break-glass の role）が、その role を経て設定を止めること
- 保証しないこと: メンバーで role を作れるか信頼を書き換えられる主体が、`<project>-<env>-ci-apply` の名前の role を作って例外に入ること。例外は名前で当て、アカウントと env の組を問わない
- 保証しないこと: sandbox で role を作れるか書き換えられる主体（sandbox の apply-identity の role、break-glass の role）が、`<project>-sandbox-ci-integration-config` の名前の role を作るか書き換えて、Config の7つの Action の例外に入ること。例外は role の ARN で当て、その role が在るか、誰が引き受けられるかを見ない
- 保証しないこと: 代替の連絡先と password policy の変更を拒むこと。決定1 の Action に含めない
- 保証しないこと: SCP が実際に要求を拒むことを、変更のたびに確かめること。実環境では、付け先を広げる前の、PolicyStaging に sandbox を移した間の人の確認と、人が確かめの入口を打ったときだけが見る（検証方法）
- 保証しないこと: 確かめの入口が打たない Action（作成・無効化・既定へ戻す Action と、拒まれなければ何も変えない形を文書で確かめられなかった Action）を、実環境で拒むこと。その Action は Unit Test と Policy Test が文書で見るだけである

## 検証方法

- Unit Test: `usecases/organization-baseline/internal/organization/tests/organization.tftest.hcl` の `baseline_scps` が、`deny-baseline-stop` の2つの文（Config の7つの Action の文と、そのほかの Action の文）を、sandbox のアカウントの ID をほかのアカウントと別にして固定し、`deny-enable-region` の `DenyEnableRegion` の文を固定する
- Policy Test（`make tf-policy`）: `PLAN-ORG-09` が、`deny-baseline-stop` が Config の7つの Action の文と、そのほかの Action の文の2つだけを持ち、それぞれの文の key が決まった形（`Sid`・`Effect`・`Action`・`Resource`・`Condition`）で、決定1 の Action のすべてを、どの Action も一方の文だけで、Resource `*` について拒むことを見る。例外が `ArnNotLike` の `aws:PrincipalArn` だけで、そのほかの文ではメンバーの env の CI の apply の role に、Config の文ではそれに sandbox の Config の検証の role を足したものに一致し、その role の ARN のアカウントが plan の sandbox のアカウントの ID であることを見る。`deny-enable-region` が条件なしに拒むことを見る。`PLAN-ORG-05` が、break-glass の role を例外にする SCP が `deny-state-write` だけであることを見る。`PLAN-ORG-01` が付け先を見る
- 実環境（付け先を広げる変更）: PolicyStaging に sandbox を移した間に、sandbox の break-glass の role で決定1 の Action と `account:EnableRegion` が拒まれることを人が確かめ、結果を Pull Request に記録する。CI の apply の role の例外は、Unit Test と Policy Test が文書で見る。実環境では確かめない。例外が欠けていれば、その後に決定1 の Action を呼ぶ CI の apply が拒まれ、その run の失敗で気づく
- 実環境（`deny-baseline-stop` の文を変える変更）: 付け先を変えずに文を変える変更は、同じ policy のままでは PolicyStaging で先に試せない。文の変更は、PolicyStaging の写しを含むすべての付け先に同時に効く。Unit Test と Policy Test で文書を見る。昇格の後の実環境では、例外が残っていることを確かめない。拒否そのものは、人が確かめの入口を打ったときにだけ見る。例外が欠けていれば、その後に決定1 の Action を呼ぶメンバーの CI の apply か sandbox の `sandbox-apply` が拒まれ、その run の失敗で気づく。
- 実環境（確かめの入口）: 人が `make setup-organization-baseline-deny-probe` を、sandbox の break-glass の role の資格情報で打つ。入口は sandbox に届く SCP を受け持ち（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定11）、`deny-baseline-stop` については、決定1 の Action のそれぞれについて、拒まれなければ何も変えない要求を打つか、打たない理由を持つ。打つ要求は、存在しない名前への削除・停止と、Terraform の宣言の値とちょうど同じと読み取りで確かめた設定への、宣言の値の put に限る。応答が SCP の明示の拒否で、拒まれた Action と操作が要求と一致し、主体が IAM では許されていて、要求のリージョンが使うリージョンの内のときだけ、その要求を合格とする。決定1 の Action を足す変更は、同じ変更で入口の一覧に、要求か打たない理由を足す。足さなければ、入口は何も打たずに止まる。決定1 の文を変える変更は、その昇格で管理アカウントの identity の apply（SCP の更新）が成功した後に、この入口を打つ（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定4）。打たない Action と、例外の経路は、この入口では見ない（保証しないこと）

## 未確認

AWS の公式の文書で次を確かめきれていない。PolicyStaging での確認で拒まれることを見る。

- アカウントの Public Access Block を消す操作（`DeletePublicAccessBlock`）に要る権限。`s3:PutAccountPublicAccessBlock` が要ることは、設定の操作（`PutPublicAccessBlock`）についてだけ文書で確かめた。消す操作に別の Action が要るなら、決定1 は削除を拒まない
- Inspector の有効化が ECR の registry のスキャンの設定を書く主体。Organizations User Guide の SCP の頁は「SCPs do not affect any service-linked role.」と書くので、書き手が Inspector の service-linked role（`AWSServiceRoleForAmazonInspector2`）なら、`deny-baseline-stop` は有効化を妨げない。その role の permission policy に `ecr:PutRegistryScanningConfiguration` が在ることは、Inspector の service-linked role の頁が policy を載せないので確かめていない。書き手が有効化を呼んだ主体なら、`deny-baseline-stop` が効いた後の有効化（新しいメンバー、Inspector の有効化のやり直し）は ENHANCED を書けない。所有者の読み取り（`make setup-organization-baseline-inspector-member-status`）で見えるのは有効化の後の設定と service-linked role の有無までで、書き手は見えない。PolicyStaging での確認も、この項を確かめない（account-baseline/ADR-0105）

確かめたもの: config・access-analyzer・ec2（`DisableEbsEncryptionByDefault`・`CreateVpcBlockPublicAccessExclusion`。`ModifyVpcBlockPublicAccessOptions`・`ModifyVpcBlockPublicAccessExclusion` は VPC の IAM のポリシーの例）・elasticmapreduce・ssm・account の Action は、Service Authorization Reference と各 API の文書で確かめた。

## 影響

- このユースケースに設定を足す変更は、その設定を止める Action を `deny-baseline-stop` に足し、`PLAN-ORG-09` と `baseline_scps` の一覧と、確かめの入口の一覧（要求か打たない理由）を同じ変更で改める
- メンバーの CI の apply の role の名前を変える変更は、`deny-baseline-stop` の例外も改める
- sandbox の掃除の CI（#76）の role は例外にしないので、掃除の設定は常駐の設定を対象から外す必要がある
- EBS の既定の暗号化の鍵を CMK にする変更は、`ec2:ModifyEbsDefaultKmsKeyId`・`ec2:ResetEbsDefaultKmsKeyId` を決定1 に足す

## 見直し条件

- opt-in のリージョンを使う利用者が現れたとき（account-baseline/ADR-0101 (default-regions-per-partition) の見直しと同時）
- break-glass を例外にする SCP の決定（organization-baseline/ADR-0101 (organizational-units-and-policies) 決定9）が変わったとき
- 未確認の Action 名が文書か PolicyStaging の確認で違うと分かったとき
- 付け先ごとの SCP の数が上限に近づいたとき
