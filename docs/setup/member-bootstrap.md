# メンバーアカウントの立ち上げ 手順書

## 1. 設定の概要

メンバーアカウント（第1波は security・log-archive、第2波は dev・stg・prd、第3波は sandbox）に、その identity root の前提（`state-backend` と `deployment-identity`）を置く。resource は管理アカウントの identity root（`env/admin/identity`）が、立ち上げの中のアカウントへの provider で作り、admin への昇格で CI の apply-identity の role が apply する（[organization-baseline/ADR-0203](../../usecases/organization-baseline/docs/adr/0203-member-bootstrap-read-role.md)、[deployment-identity/ADR-0201](../../usecases/deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定22）。

立ち上げの中のアカウントが在る間だけ、`env/admin/identity/providers.tf` がそのアカウントの provider と、引き受ける role を選ぶ仕組みを持つ。立ち上げの中のアカウントが無い間は、provider も仕組みも無い。新しいアカウントを立ち上げる変更が、次の規則で戻す。

- メンバーの provider は、呼び出し元の session の発行元（`aws_iam_session_context` の `issuer_arn`）が apply-identity の role の ARN と完全に一致するときだけ `OrganizationAccountAccessRole` を、それ以外の session（名前の近い role、path の違う role、発行元の無い主体を含む）では立ち上げの読み取りの role（`/bootstrap/<project>-bootstrap-read`）を引き受ける。分岐は `tests/bootstrap-providers.tftest.hcl` で固定する
- 引き受けた session の名前は `tabp-<env>-bootstrap-<apply|local|plan>` である。CloudTrail で、メンバーでの操作が CI の apply・手元の apply・plan のどれによるものかを見分ける
- v1.0.0 まで、発行元が管理アカウントの break-glass の role の ARN と完全に一致する session（[`organization-baseline.md`](organization-baseline.md) の 3.14 の手元の apply）でも `OrganizationAccountAccessRole` を引き受ける。立ち上げの作成と閉じる変更を、昇格を待たずに手元から当てるためである <!-- v1.0.0 で削除: #141 -->
- 立ち上げの中のアカウントは、`env/admin/identity/main.tf` の `bootstrapping` にあるものだけである。外したアカウントでは、SCP（`deny-bootstrap-role`）と管理アカウントの IAM の Allow の両方から引き受けが消える
- メンバーアカウントの identity root（`env/<env>/identity`）は、立ち上げで作った構成物を `import` block で取り込む。env のデプロイブランチ（`<branch>`）への昇格の merge で、その root の apply の job（`terraform-apply-<env>.yaml`）が取り込みを apply する
- 立ち上げの module が `env/admin/identity` に在る間は、新しいリポジトリの bootstrap の段2-4 を行えない（[ADR-0602](../adr/0602-bootstrap-and-ci-authentication.md) 決定8、[`bootstrap.md`](bootstrap.md) の 2-5）。`make bootstrap-check-account` が、その間の木を NG にする

| 実施者 | 担当 |
| --- | --- |
| リポジトリの管理者 | environment・デプロイブランチ・保護設定の適用、昇格の Pull Request |
| 管理アカウントの管理者の資格情報（`organization_admin` の permission set か、それに代わるもの）を持つ人 | environment の secret `AWS_ACCOUNT_ID` の設定 |
| そのメンバーアカウントの break-glass の role（`/break-glass/<project>-break-glass`）へ切り替えられる人 | workload root の書き込みの人手の作業（3.5） |

[`organization-baseline.md`](organization-baseline.md) の 3.8 でアカウントを作り、3.5 の break-glass の role の確認を終えた後に行う。

## 2. 設定完了後の状態

- 各メンバーアカウントに、state Bucket・state の鍵・plan と apply の出力の Bucket・出力の鍵・GitHub の OIDC provider・CI の5つの role が在る
- environment `<env>-plan`・`<env>-apply`・`<env>-apply-identity`・`<env>-unlock-identity`・`<env>-unlock` が在り、それぞれに secret `AWS_ACCOUNT_ID`（そのメンバーアカウントの ID）が在る
- env のデプロイブランチ `<branch>` が在り、ruleset が保護する。`<branch>` は `.github/settings/branches.json` が env に対応づける名前で、security・log-archive は env と同じ、dev・stg・prd は `develop`・`staging`・`production` である
- 各メンバーアカウントの workload root（`env/<env>`）が `ops-notification` を置き、通知が管理アカウントと同じ Slack の channel に届く

## 3. 手順

### 3.1 立ち上げの Pull Request の merge の前

`env/admin/identity` にメンバーの `state-backend`・`deployment-identity` を足し、`.github/settings/` に environment とデプロイブランチを足す Pull Request は、`conftest/plan/decl.json` の `state_backend.instances` の `admin-identity` に、そのアカウントの2つの module の接頭辞と `creating`（理由）も足す。作成の plan では鍵の ARN が決まらず、`plan.state_backend_write_deny` が state Bucket の Bucket Policy と CI の role の IAM を読めないので、`creating` の間はその判定だけを止める（[`conftest/plan/README.md`](../../conftest/plan/README.md)）。

その Pull Request の merge の前に、リポジトリの管理者が次を行う。`<env>` は立ち上げる env のそれぞれである。`repo-settings-check` は `env/` の下の `deployment-identity` の呼び出しから env を数えるので、environment とデプロイブランチの `env` の宣言は、メンバーの module を足すこの Pull Request に入る。

1. `make apply-environments` で、宣言した environment を作る
2. `make deploy-branch-exists DEPLOY_ENV=<env>` で、デプロイブランチが在るかを確かめる。無ければ `make create-deploy-branch DEPLOY_ENV=<env>` で作る（在れば失敗する）。`release_base` のブランチ（`production`）は env を持つので初期化では作られず、ここで作るまで `make tag-*`・`make branch-*` は落ちる
3. `make apply-branch-protection` で、デプロイブランチを ruleset の保護に入れる。実態の承認者数を手で下げているなら、適用の後に下げ直す（[`.github/settings/README.md`](../../.github/settings/README.md) の「実態の承認者数だけを下げる」）
4. 管理アカウントの資格情報で、各 environment に secret `AWS_ACCOUNT_ID` を置く。値は組織の `<project>-<env>` のアカウントの ID で、組織の一覧から読んで gh の標準入力へ渡すので、画面にも引数にも出ない。既に在る secret は書かず、置き直すときだけ `REPLACE=1` を付ける

   ```bash
   make setup-organization-baseline-member-env-secrets PROFILE=<管理アカウントの profile> ENVIRONMENTS=<env>-plan,<env>-apply,<env>-apply-identity,<env>-unlock-identity,<env>-unlock REPO=<owner>/<リポジトリ>
   ```

5. `make repo-settings-drift` で、宣言と実態に承認者数の例外（同じ節）のほかにずれが無いことを確かめ、その出力を Pull Request に書く

検証の器の env（`.github/settings/branches.json` の `validation`。sandbox）は、デプロイブランチを持たず、その identity root（`env/<env>/identity`）が在るときだけ environment を求める（[`.github/settings/README.md`](../../.github/settings/README.md) の「branches.json」）。立ち上げの Pull Request は environment を足さず、上の 1-5 は行わない。environment と secret は、`env/<env>/identity` を足す Pull Request の merge の前に用意する。ruleset の `sandbox-apply` は、3.3 の検証の器の env の読み替えの手順4 の条件（一度緑になり、判定の入口が env を持つデプロイブランチのすべてに届いたこと）を満たした後に当てる（[`.github/workflows/README.md`](../../.github/workflows/README.md) の「sandbox の apply の job」）。

### 3.2 admin への昇格の後

1. 昇格の apply の job が成功したことを確かめる
2. `make setup-organization-baseline-stack-instances-check PROFILE=<管理アカウントの profile>` で、立ち上げの読み取りの StackSet の stack instance が、立ち上げの中のアカウントで `CURRENT` であることを確かめる
3. すぐに、`state_backend.instances` からそのアカウントの `creating` を外す Pull Request を作る。apply が途中で落ち、鍵を作り終えたアカウントと作っていないアカウントが混じったら、作り終えたアカウントの `creating` だけを先に外してから、残りを当て直す（作り終えた鍵に `creating` が残ると、当て直しの plan も下の理由で落ちる）。作成を終えた鍵に `creating` が残ると、すべての Pull Request の `plan-admin-identity` が `PLAN-SBW-11` で落ちる。その Pull Request の CI の `plan-admin-identity` が、変更を示さず、`plan.state_backend_write_deny` をすべて通ることを確かめ、Pull Request に書く

### 3.3 メンバーアカウントの identity root への取り込み

`env/<env>/identity` を足す Pull Request の CI の `plan-<env>-identity` が、取り込み（import）だけを示すことを確かめる。add と destroy は0、update は state の鍵（`module.state_backend.module.kms.aws_kms_key.this`）と出力の鍵（`module.state_backend.module.output_kms.aws_kms_key.this`）の2件だけである。v1.0.0 までの手元の apply の例外を持つ root（dev・stg・prd）では、加えて state Bucket の Bucket Policy（`module.state_backend.module.s3.aws_s3_bucket_policy.this`）と state の鍵の Key Policy（`module.state_backend.module.kms.aws_kms_key_policy.this`）の2件が、break-glass の role の例外を足す update として出る <!-- v1.0.0 で削除: #141 -->
import が読み戻さない属性（`deletion_window_in_days` と `bypass_policy_lockout_safety_check`）を state に書くだけで、API を呼ばない（AWS Provider の source で確かめた見込み）。そのほかの update が出たら、merge せず原因を調べる。件数と address を Pull Request に書く（読み方は [bootstrap 手順書](bootstrap.md#昇格の-pull-request-の-plan-を読む) の「昇格の Pull Request の plan を読む」）。add が1件でもあれば merge しない。とくに鍵の取り込みが欠けると、新しい鍵ができる。CI の段 `ci-bootstrap-close` が次を機械で止める（[ADR-0604](../adr/0604-state-split-by-apply-role.md) 決定6）。管理アカウントの `plan-admin-identity` は、管理アカウントの state のそのメンバーの構成物が `env/<env>/identity` の `import` block に書かれていなければ落ちる（resource の block の単位。`for_each` の import の instance の一部の欠けは見ない）。メンバーの identity root の plan と apply の入口は、state が構成物を1件も持たない間（取り込みの前）、作成か削除を含む plan で落ちる。取り込みの apply が途中で落ちて state が構成物の一部を持つと、残りの作成はこれでは止まらない。この件数の確認は、それらが見ない update の中身を読むために行う。

その Pull Request の merge の後に、次を行う。`<env>` は立ち上げる env のそれぞれである。

1. リポジトリの管理者が `make apply-branch-protection` で、`deploy-<branch>` の ruleset に `plan-<env>-identity` を足す。実態の承認者数を手で下げているなら、適用の後に下げ直す（[`.github/settings/README.md`](../../.github/settings/README.md) の「実態の承認者数だけを下げる」）
2. `make repo-settings-drift` で、宣言と実態に承認者数の例外（同じ節）のほかにずれが無いことを確かめ、その出力を昇格の Pull Request に書く
3. release から `<branch>` への昇格の Pull Request で、`plan-<env>-identity` が上と同じ件数を示すことを確かめてから merge する。merge の後の `apply-<env>-identity` の job が成功したことを確かめる
4. 次の Pull Request の CI の `plan-<env>-identity` が変更なしを示すことを確かめ、Pull Request に書く。立ち上げを閉じる Pull Request の CI も同じことを求める（3.4）
5. lock の解除を一度試す。[bootstrap 手順書](bootstrap.md#lock-の解除を用意して試す) の段5 の手順6 と同じ順で行い、`admin` を `<env>` に、workflow を `terraform-lock-hold-<env>.yaml`・`terraform-unlock-<env>.yaml`・`terraform-apply-<env>.yaml` に、job を `hold-<env>-identity`・`unlock-<env>-identity` に読み替える。run の URL を、立ち上げを閉じる Pull Request に書く
   1. `gh run list --workflow terraform-apply-<env>.yaml --branch <branch> --limit 5` で、走っている apply の run と待っている run が無いことを確かめる
   2. `gh workflow run terraform-lock-hold-<env>.yaml --ref <branch>` の run が緑で、`hold-<env>-identity` のログに lock の ID と `Terraform Unlock が消せるのは <時刻> より後` の行が出ることを確かめる
   3. その時刻を過ぎるまで待つ。待たずに起動すると、`Terraform Unlock` は新しすぎる lock として外さずに落ちる
   4. `gh workflow run terraform-unlock-<env>.yaml --ref <branch>` の run が緑で、`unlock-<env>-identity` のログに 2 と同じ lock の ID が出ることを確かめる。段5 の手順6 の 3（一時 IAM user で lock file を見る）は行わず、この ID の一致で lock が外れたことを確かめる
   5. `<branch>` の最新の apply の run を「Re-run all jobs」で再実行し、緑で plan の要約が `No changes.` であることを確かめる。3 の間に lock で落ちた run があれば、それも再実行する

検証の器の env（sandbox）は Pull Request の plan もデプロイブランチも lock を残す job も持たないので、上の手順を次に読み替える。取り込みは、release から env を持つデプロイブランチへの昇格の Pull Request の `sandbox-apply` が行う（[`.github/workflows/README.md`](../../.github/workflows/README.md) の「sandbox の apply の job」）。

1. `env/sandbox/identity` を足す Pull Request の merge の前に、その Pull Request のブランチで `make apply-environments` を、続けて `make setup-organization-baseline-member-env-secrets PROFILE=<管理アカウントの profile> ENVIRONMENTS=sandbox-apply,sandbox-apply-identity,sandbox-unlock,sandbox-unlock-identity,sandbox-integration,sandbox-integration-config,sandbox-cleanup REPO=<owner>/<リポジトリ>` を行う。validation の deploy の系統のリポジトリの secret `SLACK_WEBHOOK_URL_DEPLOY_VALIDATION` が無ければ、sandbox の apply の成功と失敗は通知されない（[`.github/workflows/README.md`](../../.github/workflows/README.md) の「通知の起動条件」）。Pull Request の CI の `plan-admin-identity` が、管理アカウントの state の sandbox の構成物がすべて `env/sandbox/identity` の `import` block に在ることを示すことを確かめる
2. merge の後の最初の昇格の Pull Request で、`sandbox-apply` の `apply-sandbox-identity` が取り込みだけ（add と destroy は0、update は state の鍵と出力の鍵の2件）を示して緑になることを確かめ、件数と address をその Pull Request に書く。この時点では `sandbox-apply` はまだ required ではなく、落ちても昇格は止まらない
3. 次の昇格の Pull Request の `sandbox-apply` が `No changes.` で緑になることを確かめ、その run の URL を立ち上げを閉じる Pull Request に書く
4. 2 で `sandbox-apply` が一度緑になり、かつ env を持つデプロイブランチのすべてに判定の入口 `ci-needs-judge` を持つ木が昇格で届いた後に、リポジトリの管理者が `make apply-branch-protection` で `deploy-*` の ruleset に `sandbox-apply` を足す。緑になる前に足すと、初回の失敗がすべての昇格を止める。判定の job は Pull Request の base（デプロイブランチ）の木で走るので、入口の無いデプロイブランチへの昇格では `sandbox-apply` が `No rule to make target 'ci-needs-judge'` で落ち、その昇格を merge できない。届いたことは、ブランチごとに次で確かめる（`❌` のブランチがあれば、まだ足さない）

   ```sh
   git fetch origin
   for b in $(jq -r '.deploy[] | select(.env) | .branch' .github/settings/branches.json); do git grep -q '^ci-needs-judge:' "origin/$b" -- .makefiles && echo "$b: ✅" || echo "$b: ❌"; done
   ```

5. `make repo-settings-drift` で、宣言と実態に承認者数の例外のほかにずれが無いことを確かめ、その出力を立ち上げを閉じる Pull Request に書く。4 の前は、宣言の `sandbox-apply` が実態に無いという差が出る
6. lock を残す job は無いので、lock の解除は lock の無い状態で試す。sandbox の apply が走っていないときに、env を持つデプロイブランチから `gh workflow run terraform-unlock-sandbox.yaml --ref <branch>` を起動し、`unlock-sandbox-identity` と `unlock-sandbox-workload` が成功して「Remove a stale state lock」に「✅ lock はありません。何も消しません」が出ることを確かめ、run の URL を立ち上げを閉じる Pull Request に書く。古い lock の読み取りと削除は、lock が残る障害が起きるまで sandbox の role では試せない（[`.github/workflows/README.md`](../../.github/workflows/README.md) の「sandbox の apply の job」の保証しないこと）。apply が lock を残したら、35 分の後に、env を持つデプロイブランチから `gh workflow run terraform-unlock-sandbox.yaml --ref <branch>` で外す。lock の解除の workflow は起動するブランチの木に要るので、最初の昇格の apply が残した lock は、その昇格を merge して木がデプロイブランチに届いてから外す（2 のとおり、この時点の失敗は昇格を止めない）

取り込みの apply から立ち上げを閉じるまで、同じ構成物を管理アカウントとメンバーアカウントの両方の state が持つ。この間に `usecases/state-backend`・`usecases/deployment-identity`・`modules/s3`・`modules/kms` を変える Pull Request を release へ merge すると、先に昇格した側の apply が当て、他方の plan と drift に差分が出る。この間は、それらを変える Pull Request を merge しない。merge したなら、admin とメンバーの両方へ昇格してから閉じる。

v1.0.0 までの手元の apply の例外を持つ root（dev・stg・prd）では、取り込みの apply がメンバーの state Bucket の Bucket Policy と state の鍵の Key Policy に break-glass の role の例外を足し、管理アカウントの state は同じ2つを例外なしで持ち続ける。この間の `plan-admin-identity` と drift はその2件ずつの update を示す。この間は、立ち上げを閉じる apply のほかに管理アカウントの identity root を当てない（昇格も手元の apply も）。当てると例外が外れ、メンバーの plan が変更ありになって、閉じる Pull Request の検査（3.4）が落ちる。前の段落の両方への昇格も、管理アカウントを先にし、メンバーを後にする。当ててしまったら、メンバーへ release を昇格し直して例外を戻してから閉じる <!-- v1.0.0 で削除: #141 -->

### 3.4 立ち上げを閉じる

3.3 の5（lock の解除の試行）の後に行う。3.3 の4（メンバーの identity root の plan が変更なし）は、この Pull Request の CI が求める（[ADR-0604](../adr/0604-state-split-by-apply-role.md) 決定6）。

- 管理アカウントの identity root に `removed` block があると、メンバーの identity root の plan の入口の段 `ci-bootstrap-close` が、そのメンバーの plan が変更なしで、取り込んだ `module.state_backend`・`module.deployment_identity`（添字を付けずに呼ぶ）の resource を持つことを求める。満たさなければ、リリース線の gate が `call-terraform-plan-<env>` で落ちる
- 検証の器の env（`.github/settings/branches.json` の `validation`。sandbox）は Pull Request の plan を持たない。その env を手放す `removed` block には、管理アカウントの plan の入口の同じ段が、その env の identity root と、管理アカウントのデプロイブランチの ruleset（`.github/settings/rulesets/deploy-<branch>.json`）の required の `sandbox-apply` と、`ci.mk` の `ci-apply-<env>-identity` を求める。順序は、管理アカウントのデプロイブランチへの昇格の Pull Request の `sandbox-apply` が、apply の前に sandbox の plan が変更なしで取り込んだ module の resource を持つことで判定する。この Pull Request は手元から当てず（`local-plan-admin-identity` が落とす）、昇格で当てる。merge の前に、`make repo-settings-drift` の差分が0であること（宣言した ruleset が実態に当たっていること）と、sandbox への2回目の apply が変更なしだった run を、この Pull Request に書く
- 管理アカウントの plan の入口の同じ段は、手放す env のメンバーの plan が gate に数えられることを求める。`removed` block のファイルを変えたリリース線宛の Pull Request で gate が走らせる（`.github/settings/checks.json` と `.github/settings/branches.json`）、`plan_env` がその env の required の検査があり、`.makefiles/terraform/operation/ci.mk` に `ci-plan-<env>-identity` があること
- 管理アカウントの plan の入口の同じ段は、`removed` block の有無を問わず、メンバーの構成物（`module.<ユースケース>_<env>` の下）の削除と置換と、`moved` block でその module の外へ移すこと（メンバー同士の module の間も含む）を1件でも含む plan を落とす。手放しは `removed` block の管理からの除外（forget）であり、削除ではない。下の 1 で `removed` block に替えるはずの module が1つでも消えるだけだと、その module の resource は削除として plan に出る。管理アカウントの apply の入口（`ci-apply-admin-identity`）も、当てる直前の plan に同じ削除と移動の判定を掛ける（取り込みと順序は plan の入口だけが見る）
- `removed` block の `from` は `module.<ユースケース>_<env>`（`-` は `_`）の module 1つ、`destroy` は `false` にする。管理アカウントの identity root のほかの形の `removed` block は、段が読めずに落とす
- `removed` block がある間（この Pull Request の merge から、3 の後片付けの merge まで）は、そのメンバーの identity root に差分を出す Pull Request と、そのメンバーへの昇格の Pull Request も、同じ段で落ちる。release にそのメンバーへ昇格していない identity root の変更があれば、先に昇格してから閉じる。閉じた後に詰んだら、admin へ昇格する前ならこの Pull Request を revert し、apply の後なら 3 の後片付けを先に merge する

1. 1つの Pull Request で、`env/admin/identity` の次を同時に変える。`bootstrapping` から外すだけでは、provider と module が外したアカウントの ID を読めず、identity root の plan が落ちる
   - `bootstrapping` からそのアカウントの env を外す
   - そのアカウントの `module.state_backend_<env>`・`module.deployment_identity_<env>` を、`removed` block（`destroy = false`）に替える
   - そのアカウントの provider から `assume_role` を外し、alias だけを残す。`removed` の管理からの除外にも、state に記録した元の provider の設定が要る。除外はメンバーの API を呼ばないので、引き受けは要らない
   - 立ち上げの中のアカウントが無くなるなら、立ち上げの provider の仕組み（`env/admin/identity/providers.tf` の `bootstrap_role_arns`・`bootstrap_session_names` と、`main.tf` の `member_break_glass_arns`）を使う先が無くなる。TFLint が未使用と報告するこの3つに、未使用の検出の抑止を、理由と、3 の後片付けで消すことを添えて付ける。`tests/bootstrap-providers.tftest.hcl` は、organization-baseline の出力を差し替えて立ち上げの中のアカウントを置き、分岐を見続ける
   - `conftest/plan/decl.json` の `state_backend.instances` の `admin-identity` から、そのアカウントの要素を消す。配列が空になるなら `admin-identity` のキーごと、`instances` が空になるなら `instances` ごと消す
   - `conftest/plan/decl.json` の `stateful_protection.allow` の `admin-identity`（形は [`conftest/plan/README.md`](../../conftest/plan/README.md) の `stateful_protection` の行）に、`removed` にした保護の型の resource の address と理由を足す。管理からの除外は、許可の宣言が無いと Policy Test（`plan.stateful_protection`）が落とす。閉じ終えた後の変更で、その項目を取り除く
   - `docs/setup/scripts/check-plan-bootstrapping.expected` から、そのアカウントの行を消す。立ち上げの中のアカウントが無くなれば、ファイルごと消す。[`scripts/check-plan.expected`](scripts/check-plan.expected) には、そのアカウントへの `deny-bootstrap-role` の付与（`aws_organizations_policy_attachment.this["deny-bootstrap-role/<env>"]`）を足す
2. その Pull Request の CI の `plan-admin-identity` が、そのアカウントの resource の削除を示さないことを確かめ、Pull Request に書く（削除と置換が出れば、上の段が落とす）
3. その Pull Request を admin へ昇格して apply した後、すぐに `removed` block、そのアカウントの provider と TFLint の抑止、`stateful_protection.allow` の `admin-identity` の項目を消す Pull Request を作る。最後のアカウントを閉じたときは、立ち上げの provider の仕組み（`providers.tf` の locals の `bootstrap_session_kind`・`bootstrap_role`・`bootstrap_role_arns`・`bootstrap_session_names` と、それが読む data source の `aws_caller_identity`・`aws_partition`・`aws_iam_session_context`、`main.tf` の `member_break_glass_arns`）と `tests/bootstrap-providers.tftest.hcl` も消す。新しいメンバーアカウントを立ち上げる変更が、仕組みとテストを戻す（[organization-baseline/ADR-0203](../../usecases/organization-baseline/docs/adr/0203-member-bootstrap-read-role.md)、[deployment-identity/ADR-0201](../../usecases/deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定22）。apply で管理からの除外が済むと、許可の宣言の address が state から無くなり、すべての Pull Request の `plan-admin-identity` が `PLAN-STATE-11` で落ちる。その Pull Request の CI の `plan-admin-identity` が変更なしを示すことを確かめ、Pull Request に書く
4. 1 の Pull Request の admin への昇格の apply の後に、外したアカウントで `OrganizationAccountAccessRole` を引き受けても API が拒まれることを確かめ、Pull Request に書く。break-glass の user は、group の policy が break-glass の role の引き受けだけを許すので、`OrganizationAccountAccessRole` を直に引き受けられない。そのため、管理アカウントの break-glass の role（`/break-glass/<project>-break-glass`。AdministratorAccess を持つ）を経由する。アカウントの ID は [organization-baseline 手順書](organization-baseline.md) の 1 の調べ方で確かめる
   1. 管理アカウントに break-glass の user でコンソールにサインインし、MFA を使う。「ロールの切り替え」で、管理アカウントの `break-glass/<project>-break-glass` へ切り替える
   2. そのセッションで CloudShell を開き、外したアカウントの `OrganizationAccountAccessRole` を引き受ける。引き受けは管理アカウントの側の呼び出しなので、SCP が掛からず通る

      ```sh
      eval "$(aws sts assume-role --role-arn arn:aws:iam::<アカウントの ID>:role/OrganizationAccountAccessRole --role-session-name bootstrap-close-check --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text | awk '{print "export AWS_ACCESS_KEY_ID="$1" AWS_SECRET_ACCESS_KEY="$2" AWS_SESSION_TOKEN="$3}')"
      ```

   3. `aws sts get-caller-identity --query Arn --output text` が `assumed-role/OrganizationAccountAccessRole/bootstrap-close-check` を返すことを確かめる。`GetCallerIdentity` は SCP で拒めないので、引き受けたことの確かめになる
   4. `aws iam list-account-aliases` が `AccessDenied` で拒まれ、文言に `with an explicit deny in a service control policy` が在ることを確かめる。拒むのは `deny-bootstrap-role` である
   5. `unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN` で資格情報を消す。Pull Request には 4 の文言の1行を、アカウントの ID を伏せて書く

### 3.5 workload root の経路

メンバーアカウントの workload root（`env/<env>`）は `ops-notification` を呼ぶ。`chat.slack` は `env/admin/main.tf` と同じ workspace と channel を指し、通知は管理アカウントと同じ channel に届く。channel の用意と ID の控え（[`ops-notification.md`](ops-notification.md) の 3.1・3.3）は、管理アカウントで済んでいるので行わない。`<env>` は `security` と `log-archive` と `dev` と `stg` と `prd` と `sandbox` のそれぞれで、`<branch>` はその env のデプロイブランチ（`.github/settings/branches.json`。dev・stg・prd は `develop`・`staging`・`production`）である。sandbox は下の手順を節の末尾のとおりに読み替える。dev・stg・prd は dev → stg → prd の順に1つずつ昇格し、前の env の手順7-9 を確かめてから次の env の昇格を開く。この順は手順で守り、強制する検査は無い。

メンバーアカウントへの割当は書き込みの権限を持たないので、そのアカウントでの書き込みの人手の作業は、そのアカウントの break-glass の role で行う。break-glass の role へは、[`organization-baseline.md`](organization-baseline.md) の 3.6 の手順1・2 で切り替える（CLI の profile は同 3.10）。使うたびに、使った日・アカウント・目的を記録し、同 3.6 の手順5 の出力と一緒に残す。break-glass の role で行うのは次に限る。

- Chatbot への Slack の workspace の認可（下の手順1。アカウントごとに1回）
- 購読の張り直し（`make setup-ops-notification-resubscribe`。下の手順8）
- v1.0.0 まで、workspace の確かめ（`make setup-ops-notification-workspace-check`。下の手順2）。Chatbot は us-west-2 に在り、workspace-check が呼ぶ Chatbot の API を、メンバーへの割当の profile では SCP が拒む <!-- v1.0.0 で削除: #141 -->
- account-baseline の代替の連絡先の parameter を置くこと（[`account-baseline.md`](account-baseline.md) の 3.2。アカウントごとに、workload root が account-baseline を呼ぶ変更の merge の前に1回と、連絡先を変えるとき）
- v1.0.0 まで、所有者が identity root と workload root を手元から plan して apply すること（[`organization-baseline.md`](organization-baseline.md) の 3.14） <!-- v1.0.0 で削除: #141 -->
- 鍵と Topic の人手の削除。CI の apply の role はそれらの削除の権限を持たず、`plan.stateful_protection` も削除の plan を落とす。戻すときは、`conftest/plan/decl.json` の `stateful_protection.allow` に address と理由を足す Pull Request を経てから消す（鍵は削除の予約で、30日待つ）

workload root を足す Pull Request の release への merge の前に行う。

1. そのメンバーアカウントの break-glass の role で、Chatbot に Slack の workspace を認可する（[`ops-notification.md`](ops-notification.md) の 3.2）。workspace は管理アカウントと同じものを選ぶ。使ったことを記録する
2. workspace と Chatbot の service-linked role を確かめる。workspace-check が出す team ID が、`env/<env>/main.tf` の `chat.slack` の `team_id` と同じであること。2つの入口は region を `env/<env>` の provider から読むので、`env/<env>` が在る木（workload root を足す Pull Request の branch）で走らせる。`ops-notification` は Chatbot の service-linked role を data source で読むので、手順1・2 はその Pull Request の CI の plan より前に済ませる（role が無いと `<env>-workload` の plan が落ちる）

   ```sh
   make setup-ops-notification-workspace-check PROFILE=<そのアカウントの profile> ENV=<env>
   make setup-ops-notification-chatbot-role-check PROFILE=<そのアカウントの profile> ENV=<env>
   ```

   v1.0.0 まで、workspace-check の `PROFILE` には、そのアカウントの break-glass の role の profile を渡す（[`ops-notification.md`](ops-notification.md) の 3.2）。 <!-- v1.0.0 で削除: #141 -->

その Pull Request の release への merge の後に、リポジトリの管理者が次を行う。

3. `<env>-apply`・`<env>-unlock` に secret `AWS_ACCOUNT_ID` が在ることを確かめる。無ければ 3.1 の手順4 の入口で置く（既に在る secret は書かない）

   ```bash
   make setup-organization-baseline-member-env-secrets PROFILE=<管理アカウントの profile> ENVIRONMENTS=<env>-apply,<env>-unlock REPO=<owner>/<リポジトリ>
   ```

4. `make apply-branch-protection` で、`deploy-<branch>` の ruleset に `plan-<env>-workload` を足す。`<branch>` への昇格の Pull Request より前に行う。適用の前に開いた昇格は `plan-<env>-workload` が赤でも merge でき、その merge が apply を起動する。この順を強制する検査は無いので、昇格の Pull Request を開いたら `gh pr checks <番号> --required` の一覧に `plan-<env>-workload` が在ることを確かめ、その出力を Pull Request に書く
5. `make repo-settings-drift` で、宣言と実態にずれが無いことを確かめ、その出力を昇格の Pull Request に書く

`<branch>` への昇格で、次を行う。

6. 昇格の Pull Request の `plan-<env>-workload` が、`ops-notification` の作成だけを示すことを確かめてから merge する
7. merge の後に、`apply-<env>-identity` と `apply-<env>-workload` がこの順に成功したことを確かめる
8. 2つの Topic の購読を確かめる（[`ops-notification.md`](ops-notification.md) の 3.4 の手順1）。購読の無い Topic があれば、break-glass の role の profile で張り直し、使ったことを記録する

   ```sh
   make setup-ops-notification-subscriptions-check PROFILE=<そのアカウントの profile> ENV=<env>
   make setup-ops-notification-resubscribe PROFILE=<break-glass の role の profile> ENV=<env>
   ```

9. 次の 9時（Asia/Tokyo）に、channel にそのアカウントの心拍が2通届くことを確かめ、結果を Pull Request に書く。管理アカウントの心拍とは、本文の `env:` で区別する
10. lock の解除を一度試す。`gh workflow run terraform-lock-hold-<env>.yaml --ref <branch>` の run が終わった後に `gh workflow run terraform-unlock-<env>.yaml --ref <branch>` を走らせ、`hold-<env>-workload`・`unlock-<env>-workload` が成功し、次の apply の run が変更なしで成功することを確かめる
11. 次の drift の run で、`drift-<env>-workload` が drift なしで終わることを確かめる

検証の器の env（sandbox）は Pull Request の plan もデプロイブランチも lock を残す job も持たず、workload root は昇格の Pull Request の `sandbox-apply` が merge の前に当てる（[`.github/workflows/README.md`](../../.github/workflows/README.md) の「sandbox の apply の job」）。上の手順を次に読み替える。

- 手順1・2 は、`env/sandbox` を足す Pull Request の merge の前に行う。`sandbox-apply` が required になった後は、`apply-sandbox-workload` が落ちるとどの昇格も merge できない
- 手順3 の environment は `sandbox-apply`・`sandbox-unlock` で、3.3 の検証の器の env の読み替えの手順1 で secret を置いてある。在ることだけを確かめる
- 手順4・5 は行わない。required の context は `sandbox-apply` のままで、判定の job が workload root の apply の job も待つ
- 手順6・7 は、merge の後の最初の昇格の Pull Request で、`apply-sandbox-identity` に続いて `apply-sandbox-workload` が成功し、その apply の job のログで作成が `ops-notification` の resource だけで destroy が0であることを merge の前に確かめ、件数をその Pull Request に書く
- 手順8・9 はそのまま行う
- 手順10・11 は行わない。lock を残す job も drift の job も無い。apply が lock を残したら、3.3 の読み替えの手順6 と同じく `gh workflow run terraform-unlock-sandbox.yaml --ref <branch>` で外す
