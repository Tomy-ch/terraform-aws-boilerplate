# account-baseline 手順書

## 1. 設定の概要

アカウントごとに、アカウントとリージョンに1つしか置けない安全側の設定を常駐させる（[`usecases/account-baseline/README.md`](../../usecases/account-baseline/README.md)）。設定は、そのアカウントの workload root が account-baseline を呼び、CI が apply して作る。人が行うのは、その root が account-baseline を呼ぶ変更の merge より前の2つである。

1. AWS Config を置くアカウントで、apply の作成を止めるものが無いことを確かめる
2. セキュリティの代替の連絡先を、Terraform の外の parameter に置く。連絡先は個人の情報なので、リポジトリには置かない

| 実施者 | 担当 |
| --- | --- |
| そのアカウントの profile を持つ人 | 配線の前の確認と、parameter を置くこと |
| リポジトリの管理者 | root が account-baseline を呼ぶ Pull Request と、apply の後の plan の確認 |

各アカウント（admin・security・log-archive・sandbox・dev・stg・prd）のそれぞれで、そのアカウントの profile で行う。メンバーアカウントへの割当は書き込みの権限を持たないので、メンバーでの 3.2 は、そのアカウントの break-glass の role の profile で行い、使ったことを記録する（[`member-bootstrap.md`](member-bootstrap.md) の 3.5）。この手順書の make の入口は、region を `ENV` の workload root（`env/<ENV>`）の provider の region から読む。その root が無い env では動かない。

そのアカウントの identity root が、workload root より先に apply されていること。CI の plan と apply の role が parameter を読む権限は、identity root の `deployment-identity` が持つ（`usecases/account-baseline/README.md` の「依存するユースケースと判断 Issue」）。

## 2. 設定完了後の状態

- Config を置くアカウントで、Config の service-linked role（`AWSServiceRoleForConfig`）が無く、使うリージョン（provider のリージョンと us-east-1）のそれぞれに configuration recorder と delivery channel が無い。どれも account-baseline の apply が作る
- parameter `/<project>/account-baseline/security-contact` が、そのアカウントの workload root の provider の region に、型 String で在る。値は key `name`・`title`・`email_address`・`phone_number` だけを持つ JSON の object で、それぞれが account-baseline の variable `security_contact` の validation に通る

## 3. 手順

### 3.1 配線の前に、Config の作成を止めるものが無いことを確かめる

1. 次の入口が、1回で2つを確かめ、すべての項目を `✅`・`❌` で出す。1つでも NG なら NG で終わる

   ```sh
   make setup-account-baseline-preflight-check PROFILE=<そのアカウントの profile> ENV=<env>
   ```

   - Config の service-linked role が無いこと。account-baseline はこの role を作るので、在れば作成が落ちる
   - Config を置くリージョン（使うリージョン: env の root の provider のリージョンと us-east-1）のそれぞれに、configuration recorder と delivery channel が無いこと。Security Hub の central configuration や Control Tower などが先に作っていれば、作成が落ちる

   Config を置くリージョンと env は、入口が `usecases/account-baseline` の Terraform（module `config_recorder` の `regions` が引く `modules/default-regions` の `used_by_partition` と、`count`）と、make が渡す env の root の provider のリージョンから毎回読む。sandbox では account-baseline が Config を置かないので、この入口は対象の外として失敗で終わる。sandbox ではこの手順を飛ばす

2. NG なら配線しない。何が作ったかを確かめ、扱いを決めてから 1 をやり直す。recorder と delivery channel はリージョンに1つしか置けず、account-baseline は既存のものを取り込まない（[`usecases/account-baseline/README.md`](../../usecases/account-baseline/README.md) の故障モードの表）

### 3.2 代替の連絡先の parameter を置く

1. 次の入口で、parameter `/<project>/account-baseline/security-contact` を置く。sandbox を含むすべてのアカウントで行う

   ```sh
   make setup-account-baseline-security-contact PROFILE=<そのアカウントの profile> ENV=<env>
   ```

   - 4つの値（氏名・役職・メール・電話番号）を、表示せずに2回ずつ打ち込む。2回が一致しないか、account-baseline の variable `security_contact` の validation（入口が `usecases/account-baseline/variables.tf` から毎回読む）に通らなければ、書かずに終わる。そのときのメッセージは key だけを名指し、値を出さない
   - 書く前に、置くか置き直すかと、変わる key を示し、project の名前の打ち込みを求める。値は示さない
   - 置いた後に読み直し、打ち込んだ値と一致することを確かめる
   - 既に打ち込んだとおりなら書かない。型が String でない parameter が在れば、書かずに終わる。置き直すかは人が決める

2. 連絡先を変えるときも、1 をやり直す。parameter が在れば、変わる key を示して置き直す。workload root の次の apply が、アカウントの代替の連絡先を置き直す

値は parameter にだけ置く。リポジトリ、Pull Request、issue、CI のログに書かない。入口は値を出力にもエラーにも出さず、aws へは引数でなく、所有者だけが読める一時ファイルで渡す。

型は String とする。CI の plan と apply の role は、この parameter を `ssm:GetParameter` で読む（`deployment-identity`）。env の root は値を account-baseline の `security_contact` へ渡し、variable は `sensitive` なので plan の表示には出ないが、Terraform の state には平文で残る。state の保護は state の Bucket と鍵が持つ（[`usecases/state-backend/README.md`](../../usecases/state-backend/README.md)）。

### 3.3 VPC Block Public Access の作成が taint されたときに、state を取り込み直す <!-- v1.0.0 で削除: #141 -->

初めて VPC Block Public Access を設定するアカウントとリージョンでは、AWS 側の設定は進むのに、provider の待ちが作成を失敗にして taint することがある。apply の診断の行は `kind=bpa-default-state` で、その後の `回復:` の行が、この節の入口と region を名指す。原因と回復の要否の判断は [`usecases/account-baseline/README.md`](../../usecases/account-baseline/README.md) の故障モードの表が持つ。 <!-- v1.0.0 で削除: #141 -->

メンバーのアカウントでは、使うリージョンの外への要求を SCP（`deny-enable-region`）が拒む。break-glass の role はその例外なので（organization-baseline/ADR-0101 決定9 の但し書き）、使うリージョンの外のリージョンもこの入口で取り込み直せる。 <!-- v1.0.0 で削除: #141 -->

1. CI の apply を走らせ直さない。taint された resource の replace は、削除の側で provider の既定のリージョンの設定を外す。replace は `PLAN-STATE-*` が止める <!-- v1.0.0 で削除: #141 -->
2. その env の CI の apply が走っていないことを確かめ、デプロイブランチか線に含まれる commit を checkout してから、`回復:` の行が名指す入口を、そのアカウントの break-glass の role の profile（[`organization-baseline.md`](organization-baseline.md) の 3.14）で実行する <!-- v1.0.0 で削除: #141 -->

   ```sh
   make local-bpa-reimport-<env> REGIONS=<region>,<region>
   ```

   - 呼び出し元と作業ツリーと HEAD を、手元の apply の入口（`make local-plan-<env>-*`）と同じく確かめてから init する
   - 名指した region のそれぞれで、AWS 側の設定が宣言の mode（`block-bidirectional`）で `update-complete` であることを読み取りで確かめる。1つでも違えば state に触らずに止まる。反映を待ってからやり直す
   - region のそれぞれで、resource が state に在れば外し、`<region>@<region>` で import する。region を付けない import は provider の既定のリージョンを state に書く
   - 取り込んだ state の id と region がその region で、mode が宣言のとおりであることを確かめる
3. CI の apply を走らせ直す前に、workload root の plan で、取り込み直した resource の replace が消え、残りの変更が、止まった apply が作るはずだった resource の作成だけであることを確かめる。admin・security・log-archive は `make local-plan-<env>-workload` で、手元の plan の入口を持たない dev・stg・prd は drift の run（`gh workflow run terraform-drift.yaml`）の `drift-<env>-workload` の job summary で見る <!-- v1.0.0 で削除: #141 -->
   - drift の run では、job の成否ではなく job summary の中身で読む。変わる resource の一覧は、plan の変更の行と、state と読み直した実態の差の行を、分けずに並べる。plan の側の件数は plan の要約の行が持つ。一覧に VPC Block Public Access の replace の行が無く、plan の要約が `No changes.` か作成だけであればよい <!-- v1.0.0 で削除: #141 -->
   - 初めての apply の直後は、作成したときの state と読み直した実態の差（属性の名前が付いた `update` の行。`tags` や `recording_group` など）で判定が drift になり、job が赤になることがある。同じ resource に plan の変更の行が無ければ、この差は宣言との差ではなく、手順4 の apply が state を書き直すと消える <!-- v1.0.0 で削除: #141 -->
4. CI の apply を、手順3で確かめた木と同じ commit で走らせ直す。失敗した apply の run を走らせ直すか、その commit を昇格する。別の commit を昇格するなら、その昇格の Pull Request の plan で手順3を確かめ直す。成功した後に drift の run を起こし、その env の `drift-<env>-workload` の job が成功で、判定が clean（0 件）であることを確かめる <!-- v1.0.0 で削除: #141 -->

途中で落ちても、2 をやり直せばよい。state から外したが import できていない region は、import だけをする。 <!-- v1.0.0 で削除: #141 -->

### 3.4 sandbox の VPC Block Public Access の作成が taint されたときに、置き換える

初めての作成が taint される事情は 3.3 と同じである。sandbox の state は break-glass の role に書き込みを許さず（[`usecases/state-backend/README.md`](../../usecases/state-backend/README.md) の `break_glass_role_arn`）、手元の取り込み直しの入口を持たない。sandbox では、Pull Request の sandbox の apply の経路で、taint された resource を置き換える。provider の不具合 [#50838](https://github.com/hashicorp/terraform-provider-aws/issues/50838) が閉じ、直した版へ provider を上げたら、この節ごと消す。

1. `conftest/plan/decl.json` の `stateful_protection.allow` の `sandbox-workload` に、taint された region の VPC Block Public Access の address だけを、理由を添えて足す Pull Request を作り、線へ merge する。ほかの address を名指さない
2. sandbox はデプロイブランチを持たない。線からいずれかの env のデプロイブランチへの昇格の Pull Request で、CI がその head の木を sandbox へ apply する（[ADR-0601](../adr/0601-change-delivery-path.md) 決定4）。次の昇格の Pull Request の sandbox の apply が、taint された resource を置き換える
3. 置き換えの後、すぐに `stateful_protection.allow` の `sandbox-workload` の項目を外す Pull Request を作り、線へ merge する。許可を残したままの sandbox の plan は、当てる削除の無い許可として `PLAN-STATE-02` が落とすので、以後の sandbox の apply が止まる
4. 許可を外した後の昇格の Pull Request の、sandbox への apply の plan で、その region の VPC Block Public Access の差分が0件であることを確かめる。置き換えの削除の側が provider の既定のリージョンの設定を外すので（#50838）、既定のリージョンの差分も0件であることを確かめる。差分が残れば、その apply が置き直す

### 3.5 deny-baseline-stop が拒むことを、sandbox で確かめる

`deny-baseline-stop`（[account-baseline/ADR-0201](../../usecases/account-baseline/docs/adr/0201-baseline-settings-changed-only-by-ci-apply.md) 決定1）が、例外に入らない主体の要求を実際に拒むことを確かめる。所有者が、sandbox の break-glass の role の profile（[`organization-baseline.md`](organization-baseline.md) の 3.7 手順2 と同じ形）で行う。break-glass の使用なので通知が届く。使った日と目的を、確かめた結果と一緒に Pull Request に書く。

```sh
make setup-account-baseline-deny-probe PROFILE=<sandbox の break-glass の role の profile>
```

- 打つ要求は、拒まれなければ何も変えない形だけである。存在しない名前への削除・停止と、Terraform の宣言の値とちょうど同じと読み取りで確かめた設定への同じ値の put である
- 打つ前に、sandbox の apply と検証の job（`terraform-apply-sandbox.yaml`・`terraform-test-sandbox.yaml`）が走っていないことを確かめる。前提の読み取りと要求の間に設定が変わると、同じ値の put がその変更を上書きする
- 全体の前提は打つ前に読み取りで確かめ、崩れていれば1つも打たない。最後に project の名前の打ち込みを求め、標準入力が端末でなければ打たない
  - 資格情報が、ACTIVE の sandbox のアカウントの break-glass の role のセッションで、そのアカウントの ID が、管理アカウントが組織へ共有するアカウントの ID の parameter の `sandbox` の ID と一致する（[organization-baseline 手順書](organization-baseline.md) の 3.7 手順2 と同じ確かめ）
  - region が組織の使うリージョン（organization-baseline を呼ぶ `env/admin/identity` の provider のリージョンと us-east-1）の内にある
  - role に permissions boundary と inline policy が無く、付く managed policy が AdministratorAccess だけである
  - 一覧が `deny-baseline-stop` の宣言と合う。Action のそれぞれが試す要求か試さない理由を持ち、文の Resource・Condition の値のそれぞれを試す要求が確かめるか理由が覆い、例外の主体（CI の apply の role など）のそれぞれが、拒まれないことを試さない理由を持つ
- 行ごとの前提（試す名前が無いこと、設定が宣言の値とちょうど同じであること）が崩れているか読めなければ、その行だけを打たずに `❌` にし、ほかの行は続ける
- 終了コードは次のとおりである。受け入れは終了コードでなく行ごとの `✅` で読む。ほかの変更が足した行が判定できずに `❌` のまま残ると、受け入れる行が `✅` でも 1 で終わる
  - 0: すべての行が `✅`
  - 1: `❌` の行が在るか、全体の前提（資格情報・region・role）が崩れた
  - 2: 宣言を読めないか一覧が宣言と合わない、端末でないか打ち込みが違う、aws を起動できないか全体の前提の読み取りが失敗した
- 行と、それを受け入れる変更:

  | 行（Action） | 受け入れる変更 |
  | --- | --- |
  | `config:StopConfigurationRecorder`・`config:DeleteConfigurationRecorder`・`config:DeleteDeliveryChannel`・`config:DeleteRetentionConfiguration`・`s3:PutAccountPublicAccessBlock`・`elasticmapreduce:PutBlockPublicAccessConfiguration`・`ssm:UpdateServiceSetting`・`iam:DeleteAccountAlias` | #22 |
  | `ecr:PutRegistryScanningConfiguration` | #1235 |

- 打たない Action は、理由とともに「# 試さない Action」の下に出る
