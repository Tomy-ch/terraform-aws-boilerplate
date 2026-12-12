# GitHub Actions Workflows

CI の workflow 定義。Pull Request を止めるゲート、供給網のクールダウン、秘密と誤設定の走査、
そしてリリース昇格の境界で効くゲートに分かれる。

道具の割当は [ADR-0501](../../docs/adr/0501-development-tooling-composition.md) 決定4 が、
検査の定義は `.makefiles/` が持つ。ここが持つのは**起動の条件と、GitHub Actions 固有の制約**だけである。

## 起動の方針

| 群 | いつ走るか | 何をするか |
| --- | --- | --- |
| Pull Request の gate | 線と env を持たないデプロイブランチ宛の Pull Request | `pr-gate.yaml` が、その Pull Request で走るべき検査を呼び、lint / テスト / 宣言と実体のずれで merge を止める |
| 線の検証 | 線への push | `line-verify.yaml` が、木だけで決まる検査を path で絞らずにすべて走らせる。デプロイブランチへの昇格はその成功を待つ |
| デプロイブランチへの経路 | env を持つデプロイブランチ宛の Pull Request | `deploy-gate.yaml` が、デプロイブランチへ入る commit の出所と、env の plan を報告する |
| 供給網のクールダウン | Pull Request（gate が呼ぶ）と週次 | 公開直後のバージョンの採用を窓で止め、バイパスの期限を回収する |
| 走査 | Pull Request（gate が呼ぶ）と週次（`<x>-schedule.yaml`） | 秘密・誤設定・依存の脆弱性・workflow 自身の穴を報告する |
| リポジトリの衛生 | Pull Request（gate が呼ぶ） | 綴りと `.editorconfig` の宣言とのずれで merge を止める |
| 供給網の衛生の報告 | 週次と既定ブランチ（線のどれか）への push | OpenSSF Scorecard の所見を code scanning へ送る。何も止めない |
| 上流の報告 | 週次と手動 | 宣言より新しい版や、手で写した一覧と上流とのずれを issue へ書く。何も止めない |
| apply | env を持つデプロイブランチへの push | その env のアカウントの identity root と workload root を、この順に apply する。失敗を通知し、失敗を戻す revert のブランチを用意する |
| lock の解除 | 人が手動で起動する | apply の job の timeout を超えて残った state の lock を外す |
| lock を残す | 人が手動で起動する | lock の解除を障害の前に試すために、apply と同じ role で state の lock を取り、外さずに残す |
| drift の検出 | 毎日と手動 | env ごとのアカウントの identity root と workload root を、デプロイブランチの先頭の木で plan し、drift を issue と通知に残す。適用しない |
| リリース昇格のゲート | デプロイブランチ宛の Pull Request | 修正版の無い脆弱性も含めて落とす |

ブランチの名前は [`branches.json`](../settings/branches.json) から `make repo-settings-apply` が生成し、
`repo-settings-check` がずれを落とす。apply の起動条件（`on.push.branches`）は、job の `environment:` の env の
デプロイブランチ1つになる。ほかの workflow は、生成する行の末尾に印 `# branch-set: <集合>` を置く。

| 集合 | 展開 | 置ける行 |
| --- | --- | --- |
| `ruleset` | デプロイブランチと各線（`<接頭辞>**`）。ruleset が保護する集合と同じ | `branches:` |
| `deploy` | デプロイブランチ | `branches:`、`contains(fromJSON('[...]'), <ref>)` を持つ `if:` |
| `lines` | 各線（`<接頭辞>**`） | `branches:`、`(startsWith(<ref>, '<接頭辞>') \|\| ...)` を持つ `if:` |
| `gate` | env を持たないデプロイブランチと各線（`<接頭辞>**`）。線の ruleset（`lines`）の対象と同じ | `branches:` |
| `deploy-env` | env を持つデプロイブランチ。その ruleset（`deploy-<branch>`）の対象を合わせたものと同じ | `branches:` |

印の無い `branches:` / `branches-ignore:` の一覧（apply の workflow のものを除く）と、ブランチの名前か ref を値に持つ
値（`github` と `inputs` の下の値と、それを関数や演算で加工した値）を式の中で作った文字列と比べる式（印の行で生成した
項を除く）と、式として読めない式は、`repo-settings-check` が落とす。見分ける規則は検査が持つ（[`scripts/README.md`](../../scripts/README.md)
の `repo-settings/` の行）。`env:` や step・job の出力へ移した値の比較と、シェルの中の比較は見ない。

## Pull Request の gate

線と env を持たないデプロイブランチ（印 `# branch-set: gate`）宛の Pull Request の検査は、`pr-gate.yaml` が1つの run で呼び、job `gate` が1つの context で
判定する（ADR-0603 決定17・18）。線と env を持たないデプロイブランチの ruleset（`lines`）が required とするのは
`gate` だけである。どの検査をどの path で走らせるかは [`checks.json`](../settings/checks.json) が持つ（キーの意味は
[`.github/settings/README.md`](../settings/README.md) の「checks.json」）。判定は `scripts/ci-gate` が持つ。

- **走らせる条件は gate だけが持つ。** job `changes`（`make ci-changes`）が、宣言と Pull Request の差分（base と
  head の merge-base から head まで）から走るべき検査を決め、検査ごとの job `call-<name>` がそれに当たるものだけを
  reusable workflow として呼ぶ。呼ばれる workflow は `workflow_call` で起動し、走らせるかどうかを自分で決めない
- **宣言は base の commit から読む。** `changes` と `gate` は、`checks.json` と `branches.json` を Pull Request の
  base の commit の木から読み、両方に在る検査を base の値で判定する。Pull Request の木で判定すると、その Pull Request
  が宣言を1行変えるだけで自分の検査を省ける
- **検査の増減だけは Pull Request の木の宣言から読む。** Pull Request の木の `checks.json` にだけ在る検査（足した
  検査）は、その値で走らせて判定し、`needs` に在ることを求める。base にだけ在る検査（外した検査）はその Pull Request
  では判定せず、`needs` に無くてよく、表に「宣言から外した」と載せる。どちらの宣言にも無い `call-<name>` が `needs` に
  在れば失敗する。外したことは宣言の差分に現れ、code owner の review が受け止める（ADR-0603 の保証しないこと）
- **gate は走るべき検査を決め直す。** job `gate`（`make ci-gate`）は、走るべき検査を `changes` と同じ規則で決め直し、
  `changes` の出力と照らす。走るべき検査の `success` と、走るべきでない検査の `skipped` か `success` だけを合格とし、
  `changes` が成功しなかったこと、`needs` の job の集合が宣言と食い違うことも失敗とする。`required` が `false` の
  検査は判定の表に載せるが、合否に数えない。合否に数える検査が1件も無ければ失敗する。表は job summary に全件を出す
- **`changes` が成功しなければ、検査は省かれない。** `call-<name>` の `if:` は
  `!cancelled() && (needs.changes.result != 'success' || ...)` で、判定に届かなかった `changes` は検査を呼ばせる。
  そのとき gate は失敗する
- **gate は取り消されても判定を報告する。** job `gate` の `if:` は `always()` で、取り消された run では失敗を報告する
- **`edited` でも起動する。** 判定は base に依るので、base の付け替えで走り直す。title だけの編集を job の `if:` で飛ばすと、`gate` が skipped（成功と数える）になり失敗した `gate` を上書きできるので、飛ばさない。同じ SHA に `gate` の check が並ぶことは受け入れる（ADR-0603 の保証しないこと）

### 線の検証

`line-verify.yaml` は、線（印 `# branch-set: lines`）への push ごとに、その commit の木に対して、`checks.json` の
検査のうち `scope` が `tree` で `required` が `true`、`plan_env` を持たないものを path で絞らずにすべて呼ぶ。job
`line-gate`（`make ci-line-gate`）が1つの context で報告する（ADR-0603 決定37・38）。宣言は push した commit の
木から読む。

- 合格は、呼んだ検査がすべて `success` のときだけである。push 以外のイベントと、線でない ref では失敗する
- env を持つデプロイブランチの ruleset（`deploy-<branch>`）は `line-gate` を required とし、`gate` を required と
  しない。昇格の Pull Request の head は線の先頭の commit で、その push の `line-gate` を待つ。線の先頭に
  ならなかった commit は `line-gate` を持たず、デプロイブランチへ入らない
- plan は呼ばない。AWS の状態に依って木だけでは決まらず、Pull Request でだけ走る（「plan の job」）
- `line-verify.yaml` は push だけで起動し、push を path で絞らない。job の id `line-gate` はこの workflow の外に
  置かない —— skip された job の check は、同じ commit の同じ名前の required の context を成功として満たす

### デプロイブランチへの経路

`deploy-gate.yaml` は、env を持つデプロイブランチ（印 `# branch-set: deploy-env`）宛の Pull Request で起動し、その
ruleset（`deploy-<branch>`）が直接 required とする context を、native の job で報告する。reusable workflow の中の
job の context には caller の名前が前に付き、required の名前と合わない。昇格の Pull Request はコードの検査を
走らせ直さず、線の検証の `line-gate` を待つ（「線の検証」）。

| job | 報告するもの |
| --- | --- |
| `deploy-source-check` | デプロイブランチへ入る commit の出所（ADR-0603 決定31。判定の内容は「apply の job」）。base が env を持つデプロイブランチでなければ「対象外」と出力して成功する |
| `plan-admin-identity`・`plan-admin-workload` | env `admin` の plan（「plan の job」） |
| `plan-<env>-identity`（`<env>` は `security`・`log-archive`・`dev`・`stg`・`prd`）・`plan-<env>-workload`（同じ `<env>`） | メンバーアカウントの env の plan（「plan の job」） |

- `deploy-source-check` は Pull Request の base の commit を checkout し（`ref: github.event.pull_request.base.sha`、
  `fetch-depth: 0`）、そこにある宣言と `scripts/repo-settings` で判定する。Pull Request は検査のコードと宣言を
  書き換えられない。job の定義そのものは Pull Request の側のもので、書き換えうる。`deploy-gate.yaml` と
  `scripts/repo-settings/` は code owner の対象に置く（ADR-0603 の保証しないこと）
- 判定は base に依るので、`deploy-gate.yaml` は `pull_request` の `edited`（base の付け替えを含む）でも起動する。
  env を持つデプロイブランチへ base を付け替えた Pull Request で、付け替えた後の base で判定する。`types` が
  `opened`・`synchronize`・`reopened`・`edited` を含むことは `make required-check-lint` が見る
- `call-trivy-release-gate` は `trivy-release-gate.yaml` を条件なしで呼ぶ。起動の `branches:` が base を env を持つ
  デプロイブランチに限るためである。env を持たないデプロイブランチ宛の Pull Request では、gate が `checks.json` の
  `bases` に従って呼ぶ

### 直接 required とする context は必ず報告される

ruleset が直接 required とする context は、merge の前に**報告されなければならない。** GitHub は報告の無い check を
「該当しない」とは読まず、待ち続ける —— その Pull Request は恒久的に merge 可能にならない。そこで、その context を
報告する workflow の `pull_request` に `paths:` を置かず、`branches:` は印 `# branch-set: <集合>` で `branches.json`
から生成した一覧に限る（ADR-0603 決定16）。`line-gate` は push で報告する。

`make required-check-lint` が、`rulesets/` の宣言と `checks.json` を入力に次を見る（ADR-0603 決定19・20。規則の
全体は [`scripts/README.md`](../../scripts/README.md) の `required-check-lint/` の行）。

- 直接 required とする各 context を報告する job がちょうど1つあり、reusable workflow を呼ばず、`name:` を持たず、
  その workflow が `workflow_call` を持たず、`pull_request` が上の形であること。`branches:` を置くなら、その印の
  集合は context を required とする ruleset の対象と同じもの（`lines` は `gate`、`deploy-<branch>` は `deploy-env`）
  であること。`deploy-<branch>` の ruleset が required とする context の workflow は、`pull_request` の `types` に
  `opened`・`synchronize`・`reopened`・`edited` を持つこと
- 線の ruleset の required が `gate` の1つだけであること
- `pr-gate.yaml` と `line-verify.yaml` の `call-<name>` の job の集合が、それぞれが呼ぶべき宣言の検査と両方向で
  一致し、`gate`・`line-gate` の `needs` がそれらをすべて持ち、`if:` が `always()` であること
- `gate`・`line-gate`・`changes` の job の steps に、`make ci-gate`・`make ci-line-gate`・`make ci-changes`
  （`RUNNER_MODE=host`）をそのまま起動する step がちょうど1つあり、その step と job が `continue-on-error` を、
  step が `if:` を持たず、判定の step が env の `NEEDS` に `${{ toJSON(needs) }}` を受け取ること
- `call-<name>` の job が `with:` を持たず、`secrets:` は呼ばれる側の `workflow_call.secrets` の名前へ
  `${{ secrets.<名前> }}` を渡す形に限ること。`pr-gate.yaml` では `needs: changes` と、自分の名前を
  `contains(fromJSON(needs.changes.outputs.run), '<name>')` で見る決まった形の `if:` を持ち、`line-verify.yaml`
  では `if:` を持たないこと
- `checks.json` が名指す workflow が、下の「gate が呼ぶ workflow」の形であること
- `line-verify.yaml` が push だけで起動し、job の id `gate`・`line-gate` がそれぞれの workflow の外に無く、
  `call-<name>` の id が required の context と同じ名前でないこと
- sandbox への apply の context `sandbox-apply` を報告する判定の job が、同じ workflow の apply の job
  （`make ci-apply-*`）を `needs` に過不足なく持ち、`if:` が `always()` で、`make ci-needs-judge`（`RUNNER_MODE=host`）
  だけを起動する step が env の `NEEDS` に `${{ toJSON(needs) }}` を受け取ること。判定の step より前の `run:` は、
  egress の生成した step と、`go-modules` の action と同じ download の step（「Go のモジュールの取得」）だけで
  あること。同じ workflow に apply の job が無いことも落とす（「sandbox の apply の job」）

### gate が呼ぶ workflow

`checks.json` が名指す workflow は、`pr-gate.yaml`・`line-verify.yaml`・`<x>-schedule.yaml` から `workflow_call` で
呼ばれる。走らせるかどうかは呼び手が決め、呼ばれた workflow は自身の条件で skip しない（ADR-0603 決定16・17・19）。

- **`pull_request` で起動しない。** Pull Request の検査は gate の run の中で走り、検査ごとの run を持たない。
  `push`（保護ブランチへの merge の後の code scanning など）と `schedule` の起動は、その workflow 自身が持ってよい
- **job の `if:` は値がちょうど `always()` のものだけを置ける。** 呼ばれた workflow が job を自身の条件で skip
  すると、検査しないまま呼び出しが成功で終わる。`always()` は job を走らせる側の条件で、skip を作らない
  - `sonarcloud.yaml` の `report` がこれを持つ。走査の失敗も Pull Request へ書くためで、イベントは Pull Request へ書く step の `if:` で見る <!-- sample:line -->
- **concurrency を持たない。** 呼ばれた workflow の concurrency の group は呼び手の `github` で評価されるので、
  呼び手か、同じ ref のほかの呼び手（線への push の `line-verify.yaml` と、同じ workflow 自身の `push` の起動）と
  取り消しの group を共有しうる。呼ばれた run の取り消しは呼び手の group が担う。単独の `push`・`schedule` の
  run は、同じ ref の後の run に取り消されない

形は `make required-check-lint` が見る。

## Terraform を実行する job

### インフラ内コードの検出への依存

`terraform` を AWS credentials 付きで実行する job は、インフラ内コードの検出の成功に依存させる
（ADR-0601 決定9、ADR-0103）。`needs:` は workflow をまたげないので、その job を置く workflow の中に
`make infra-code-gate` を走らせる job を置き、`needs:` で依存する。job の `if:` を持つなら
`needs.<id>.result == 'success'` を含め、status の関数（`always()`・`!cancelled()` など）・論理和・否定を置かない
—— 置くと、検出が落ちても credentials を伴う job が走る。gate が呼ぶ workflow の job は `if:` を持たず、`needs`
の暗黙の成功の条件で待つ。検出の job は、その workflow の中で path で絞らない。判定を変える入力
（宣言、Rego、ADR、code owner の宣言）が広いためである。gate が呼ぶ workflow の中の検出は、gate がその workflow を
呼んだときに走る。

### plan の job

plan の job は、environment `admin-plan` の下で OIDC により plan の role を assume し（ADR-0602 決定14）、管理アカウントの
identity root と workload root を plan する。置き場は2つある。

| job | 起動 | 判定 |
| --- | --- | --- |
| `terraform-plan.yaml` の `admin-identity`・`admin-workload` | gate が `call-terraform-plan-admin` で呼ぶ（`checks.json` の `terraform-plan-admin`）。`plan_env` が `admin` なので、base が `admin` の `from` の線で、変更したファイルが `paths` に当たる Pull Request でだけ走る | gate の合否に数える |
| `deploy-gate.yaml` の `plan-admin-identity`・`plan-admin-workload` | env を持つデプロイブランチ宛の Pull Request。path で絞らない —— AWS の側の状態は、どのファイルを変えたかと無関係に plan を変える | `deploy-admin` の ruleset が直接 required とする（`checks.json` の `terraform-plan-admin` の `contexts`） |
| `terraform-plan-<env>.yaml` の `<env>-identity`（`<env>` は `security`・`log-archive`・`dev`・`stg`・`prd`）・`<env>-workload`（同じ `<env>`） | gate が `call-terraform-plan-<env>` で呼ぶ（`checks.json` の `terraform-plan-<env>`）。`plan_env` が `<env>` なので、base が `<env>` の `from` の線で、変更したファイルが `paths` に当たる Pull Request でだけ走る | gate の合否に数える |
| `deploy-gate.yaml` の `plan-<env>-identity`・`plan-<env>-workload` | env を持つデプロイブランチ宛の Pull Request（admin と同じ理由） | `deploy-<env>` の ruleset が直接 required とする（`checks.json` の `terraform-plan-<env>` の `contexts`） |

線の検証は plan を呼ばない（「線の検証」）。

- **identity root の plan は、立ち上げを閉じる順序も判定する（ADR-0604 決定6）。** 段 `ci-bootstrap-close` が
  checkout した木の管理アカウントの identity root の `removed` block を読む。メンバーの plan は、その env を手放す
  `removed` block があれば、変更なしで、取り込んだ module の resource を持つことを求める。管理アカウントの plan は、
  手放す env のメンバーの plan が gate に数えられることを求める。リリース線へ立ち上げを閉じる Pull Request を
  merge できるかは、同じ run の `call-terraform-plan-<env>` が決める

- **公開されるログに plan の全文を出さない。** 全文は plan の出力の Bucket へ置き、ログと job summary
  には終了コード・件数・object の key・SHA-256・版 ID と、全文から導いた値のうち許可の文法
  （`scripts/lib/publicdiag`）に当たるものだけを出す（ADR-0602 決定13、`.makefiles/terraform/operation/ci.mk`）。
  失敗の診断（AWS の service・operation・error code・拒否された Action、条件の失敗のファイルと行）、変わる
  resource の address、Policy の違反の規則の ID と件数がそれに当たり、違反の文は全文へ置く。全文は、
  init・plan・apply の `-json` の stream と、plan の人の読む差分（`terraform show`）を順に持つ。identity root の plan の、CI の role の policy の
  文書の評価（`scripts/bootstrap-check` の `plan-permissions`）も、区分ごとの件数と期待と違う行の要約だけを出し、aws の
  失敗は許可の文法に当たる欄だけを出して、aws の error の文は全文へ置く
- **失敗の診断は、ログと job summary の診断の行から読む。** 原因が AWS の message にだけ在る失敗は全文を、拒否と
  権限の反映の遅れは `make ci-trail`（CloudTrail）を読む（類型ごとの手段は `docs/setup/bootstrap.md` の表）。`make ci-trail` は
  人の手元の入口で、主体は CloudTrail を読むだけの IAM Identity Center の permission set である。permission set が
  配線されるまでは、CloudTrail を読むだけの IAM user で走らせ、root の資格情報では走らせない
  （`docs/setup/bootstrap.md` の「CloudTrail で拒否を引く」）
- **全文は、ログの版 ID で読み、SHA-256 を確かめる。** plan の role は `pr/*`・`branch/*` のどの key にも
  書けるので、版を指定せずに読んだ最新の版は、別の run が書いたものでありうる（ADR-0602 の保証しないこと）。
  `aws s3api get-object --bucket <Bucket> --key <key> --version-id <版 ID> plan.txt` の後、
  `openssl dgst -sha256 -binary plan.txt | base64` がログの sha256 と一致することを確かめる。全文は state の鍵で
  暗号化されており、読む主体には Key Policy による復号が要る。Key Policy が復号を許すのは CI の role だけなので、
  人がこの手順を実行できる主体は無い（`usecases/state-backend/README.md` の unsupported）
- **AWS のアカウント ID は environment `admin-plan` の secret `AWS_ACCOUNT_ID` に置く。** 宣言
  （`environments.json`）は secret を持たないので、管理者が置く。無ければ拒否の step で失敗する
- **fork・Dependabot の Pull Request では、資格情報を取る前の step で失敗する。** skip にしない
  （ADR-0602 決定14）。Copilot coding agent の Pull Request は、人が workflow の実行を承認したときだけ走る。
  この承認を省くリポジトリの設定を有効にしないこと（設定を突き合わせる検査は無い）
- **plan の role を assume した後、plan の前に、apply 系の role の assume が拒否されることを確かめる。**
  `make ci-assume-denied` が同じ job の OIDC token で、`pull_request` で起動する種別のほかのすべての role
  （`scripts/lib/cientry` の `DeniedRoles` が登録簿から求める）を assume し、
  すべてが STS の `AccessDenied` でなければ落ちる。資格情報は置かない。plan の job のこの step は skip できず、
  欠ければ `make oidc-job-lint` が落ちる。失敗した assume は run ごとに CloudTrail に残る（session 名は `gha-denied-` で始まる）
- **リリース線宛の plan は、管理アカウントの今の状態に対する差分である。** 管理アカウントへ当たっているのは
  デプロイブランチ `admin` の木なので、リリース線へ merge されてまだ `admin` へ昇格していない変更も差分に出る
  （ADR-0603 決定13）。その差分は、リリース線の Pull Request が足す変更より大きいことがある
- job の形（environment、取る role、起動条件、拒否の step、拒否の確認、terraform の経路、`run:` と `env:` に置けるもの）は
  `make oidc-job-lint` が見る。拒否の step の本文はシェルなので字面からは選べず、code owner のレビューが持つ
- **plan の job を持つ workflow の起動は、`workflow_call` だけか、`deploy-gate.yaml` の `pull_request` だけである。**
  `id-token: write` を渡して reusable workflow を呼ぶ job（`call-terraform-plan-admin`）は、このリポジトリの
  `./.github/workflows/` の下の、`workflow_call` だけで起動する workflow を呼び、permissions を `contents: read` と
  `id-token: write` に限る。呼ばれた側の job は、それ自身として plan の job の規則を受ける（`make oidc-job-lint`）

### apply の job

`terraform-apply.yaml` の `apply-admin-identity` と `apply-admin-workload` は、管理アカウント（env `admin`）のデプロイブランチ
`admin` への push で起動し、OIDC により role を assume して（ADR-0602 決定14）、管理アカウントの root を apply する。
`apply-admin-identity` は environment `admin-apply-identity` の下で apply-identity の role を取って identity root を、
`apply-admin-workload` は environment `admin-apply` の下で apply の role を取って workload root を apply する。path で絞らない。
メンバーアカウントの root は、env ごとの `terraform-apply-<env>.yaml` の `apply-<env>-identity` と `apply-<env>-workload` が、
env のデプロイブランチへの push で、それぞれ environment `<env>-apply-identity` と `<env>-apply` の下で同じ形に apply する
（`<env>` は `security`・`log-archive`・`dev`・`stg`・`prd`）。デプロイブランチの名前は
`branches.json` が env に対応づける（`security`・`log-archive` は env と同じ、`dev`・`stg`・`prd` は `develop`・`staging`・`production`）。
`on.push.branches` は `branches.json` から `make repo-settings-apply` が生成し、`make repo-settings-check` が
ずれを落とす（[`.github/settings/README.md`](../settings/README.md) の「branches.json」）。

- **管理アカウントへ apply するのは `admin` だけである**（ADR-0601 決定4）。リリース線（`release/*`）と
  hotfix の線（`hotfix/*`）は変更を集める線で、その push は apply を起動しない。1つの state に複数の
  ブランチが apply すると、遅れたブランチの push が古い構成を apply し直す。environment `admin-apply-identity`
  と `admin-apply` の deployment branch policy は `admin` だけを許す
- **変更は昇格で当てる。** 変更はまずリリース線へ merge し、そのリリース線から `admin` への Pull Request を
  merge すると apply が走る。`admin` 宛の Pull Request では `deploy-gate.yaml` の出所の検査と plan が走る。`admin` は Pull Request の
  merge でだけ進む（ruleset）
- **`admin` へ入れてよい commit は、ブランチ名ではなく到達性で決まる。** `deploy-admin` の ruleset が required とする
  `deploy-source-check`（`deploy-gate.yaml`）が、次をすべて満たす Pull Request だけを通す（ADR-0603 決定31）。head のブランチ名は見ない —— 保護パターンに
  当たるブランチは書き込み権限で作れるが、デフォルトブランチを変えられるのは管理者だけである
  - デフォルトブランチが `admin` の `from` の線（`release/`）のどれかであり、デプロイブランチ自身でない
  - head の commit が `origin/<デフォルトブランチ>` の祖先である
  - `git merge-tree --write-tree <base> <head>` が衝突せず、その木が head の木と一致する

  これにより `admin` の木は、常にリリース線でレビューされた commit の木と一致する。feature のブランチと
  hotfix の線からは `admin` へ入れられない
- **昇格は、線の検証が成功した commit だけを運ぶ。** `deploy-admin` の ruleset は `deploy-source-check`・plan・
  `line-gate` を required とし（検証の器の env の root が在れば `sandbox-apply` も。「sandbox の apply の job」）、
  `gate` を required としない。昇格の Pull Request はコードの検査を走らせ直さず、
  head の commit の `line-gate`（「線の検証」）を待つ（ADR-0601 決定10）
- **止めるときは、`admin` 宛の Pull Request を merge しない。** 後続の apply は `admin` への merge でだけ起きる
  （ADR-0601 決定19）。デフォルトブランチは動かさない
- **昇格は開くときに承認し、緑ならすぐ merge する。** どのデプロイブランチでも同じである。CI が緑で、plan の行と
  変わる resource の一覧が本文の見込みと一致すれば、すぐ merge する。merge の前に止めるのは ADR-0601 決定10 の
  場合だけである。リリース線への merge は止めない。昇格の Pull Request の CI の間に merge すると、head が進んで
  その CI が走り直すだけで、確かめていない木は入らない（`deploy-source-check`、ADR-0603 決定31）。リリース線への
  merge は次の昇格まで実環境に当たらず、apply の失敗は後続の apply で直る（ADR-0601 決定19）ので、apply の
  終わりも待たない
- **hotfix の間は、どのデプロイブランチへも昇格できない。** `scripts/release` がデフォルトブランチを `hotfix/*` へ
  移すと、デフォルトブランチが `from` の線でないので `deploy-source-check` が落ちる。hotfix を閉じたら、管理者が
  デフォルトブランチをリリース線へ戻し（`gh repo edit --default-branch release/vX.Y.Z`）、hotfix の修正を
  リリース線へ merge してから昇格する。デフォルトブランチの戻し忘れは `deploy-source-check` が昇格の時点で
  落とすが、修正をリリース線へ merge したことはどの検査も見ない
- **タグは、`production` の apply の成功の後に人が打つ。** 成功は、`terraform-apply-prd.yaml` の run の
  `apply-prd-identity` と `apply-prd-workload` の両方の成功を言う。`make tag-*` は apply の成否を確かめない
- **Pull Request の plan を持ち越さない。** job が push の commit で plan し直し、その plan に Policy
  （identity root は `plan.stateful_protection`・`plan.kms_key_policy`・`plan.resource_policy_exclusive`・`plan.s3_bucket_namespace`・
  `plan.state_backend_write_deny`、workload root は root ごとに `ci.mk` の `POLICY_NAMESPACES_<ENV>_WORKLOAD` が並べるもの。どの root にも `plan.stateful_protection`・`plan.s3_bucket_namespace` が掛かる。ほかの Policy が workload root の実 plan に掛からない理由は `usecases/ops-notification/README.md` の
  保証しないもの）を掛け、通った plan だけを apply する（ADR-0601 決定6、ADR-0604 決定11、
  `.makefiles/terraform/operation/ci.mk` の `CI_APPLY`）。plan は lock を取る。変更の無い plan も apply する
- **古い commit を apply しない。** 再実行は元の run の commit と payload を使うので、job の `if:` は古い
  run を止めない。資格情報を取る前の step（`refuse-stale`）が、起動したブランチの先頭の commit を
  `git ls-remote` で取り直し、run の commit と違えば失敗する。先頭を1つに決められなくても失敗する。lint
  （`make oidc-job-lint`）は、その step の `run:` がこの並びの行だけから成り、REST API を呼ぶ道具（`gh`・
  `curl`・`wget`・`api.github.com`）を字面に持たないことを見る —— REST の上限は PR の CI と分け合う。
  並びの形は `scripts/README.md` の `oidc-job-lint/` の行が持つ。どのブランチから起動できるかは environment が限る
- **concurrency は workflow 全体に1つ置き、実行中の apply を止めない。** 待っている run は後から来た
  run に置き換わるので、線の途中の commit は apply されず、最新の commit だけが apply される
- **公開されるログに terraform の出力を出さない。** ログには plan と apply の終了コード・件数と、全文を置いた
  object の key・SHA-256・版 ID と、許可の文法に当たる診断の行だけを出し、job summary には件数と apply の成否と
  同じ key・SHA-256・版 ID と診断の行だけを出す（plan の job と同じ。失敗の経路でも job summary を書く）。apply の全文は、identity root なら plan の全文と同じ Bucket の
  `apply/` の下へ apply-identity の role が置き、workload root なら apply の出力の Bucket へ apply の role が
  置く（ADR-0602 決定13）。Bucket の名前と key を得た後は、plan・Policy・apply の
  どこで失敗しても全文を置いてから失敗する。apply には job の `timeout-minutes` より短い時間
  （`scripts/tf-local` の `applyTimeout`）で SIGINT を送り、terraform がそれで止まれば全文を置いてから失敗する。
  job の cancel か `timeout-minutes` の到達で止まったときと、置き場への書き込みが失敗したときは、全文を置けない
- **AWS のアカウント ID は environment `admin-apply-identity` と `admin-apply` の secret `AWS_ACCOUNT_ID` に置く。**
  無ければ拒否の step で失敗する。置いてから「Re-run failed jobs」で再実行する（先頭の commit のままなら通る）
- 検出の job は `apply-infra-code-gate` として、この workflow に置く。`terraform-gates.yaml` の
  `infra-code-gate` と同名にすると、必須 context を報告する job が2つになる（`make required-check-lint`）
- **apply する木で、resource の作成の順序と層の規則と root の構成を確かめる。** `apply-resource-order-check` が
  `make resource-order-check`（[`conftest/hcl/resource_order/`](../../conftest/hcl/resource_order/README.md)）を、
  `apply-layer-check` が `make layer-check`（[`conftest/hcl/layer/`](../../conftest/hcl/layer/README.md)）を、
  `apply-root-check` が `make root-check`（[`conftest/hcl/root/`](../../conftest/hcl/root/README.md)）を
  走らせ、apply の job はその成功を `needs` と `if:` で待つ。Pull Request では gate が呼ぶ `terraform-gates.yaml`（`checks.json` で `required` が `true`）の
  `tf-lint` が同じ検査を走らせ、その配線が外れれば `make oidc-job-lint` が落ちる。ただし必須検査は base の
  更新を要求しないので、merge された木は検査されていないことがある。資格情報を取る job が `needs` に置ける job は、次に限る（`make oidc-job-lint`）。`revert-plan` の `needs` には
  検査の job を置かない —— revert は apply の job の結果だけで決まり、検査が落ちた apply の job は `skipped` で終わる
  - 検出の job と、この3つの検査の job。どれも決めた make だけを走らせ、skip も失敗の無視もできない形に限る
  - workload root の apply の job に限り、同じ workflow で同じ env の identity root の apply の job。待つ側の `if:` は、
    その `result == 'success'` を含む。identity root の apply が apply の role の権限と permissions boundary を書き、
    workload root の apply がそれを使うので、同じ run の中で順に当てる
- **root ごとに、plan・apply・lock の解除・lock を残す job を1つずつ置く。** root は `env/<env>/identity/`（identity root）と
  `env/<env>/`（workload root）に限り（ADR-0604 決定5）、それぞれに Pull Request で起動する plan の job が1つ以上、
  apply の job と lock の解除の job と lock を残す job がちょうど1つずつ要る。make の入口は `ci-<種別>-<env>-<root>`
  （種別は `scripts/lib/cientry` の登録簿の種別、`<root>` は `identity` か `workload`）。root を足す変更は、同じ変更でその job を足す。
  検証の器の env（sandbox）の root は例外で、Pull Request の plan と lock を残す job を置かない（「sandbox の apply」の節）
  配置と job の過不足は `make oidc-job-lint` が、root が呼ぶ usecase と backend の設定（key が ADR-0604 決定7 の値で、
  lock file を使う）は `make root-check` が落とす
- **env ごとに、apply の workflow と lock の解除の workflow と lock を残す workflow を1つずつ置く。** 1つの workflow が複数の env の apply を
  持つと、`on.push.branches` を1つのデプロイブランチに決められない（`make repo-settings-check`）。同じ env の
  identity root と workload root の apply の job は同じ workflow に置く。lock の解除の job と lock を残す job も、それぞれ env ごとの
  workflow にまとめる（sandbox は lock を残す workflow を持たない）。workflow のファイル名は変えない —— `apply-revert` は最後に成功した run を workflow の
  ファイル名で引くので、改名はその履歴を断つ。env `admin` の workflow は env の無い名前（`terraform-apply.yaml` など）の
  まま置き、ほかの env の workflow は `terraform-{plan,apply,unlock,lock-hold}-<env>.yaml` と名付ける
- **workload root の apply の全文は、apply の出力の Bucket に置く。** identity root の全文は plan の出力の
  Bucket の `apply/` に置く。apply の role は plan の出力の Bucket に書けない（`scripts/tf-local` の `ci-prepare` が選ぶ）
- job の形（environment、取る role、起動条件、検出・順序の検査・層の検査への依存、拒否の step、terraform の経路、concurrency、
  `run:` と `env:` に置けるもの）は
  `make oidc-job-lint` が、apply の入口が plan の失敗・終了コードと JSON の食い違い・Policy の違反と評価の欠け
  のどれでも apply を呼ばずに非ゼロで終わることは、`scripts/tf-local` の段のテストが偽物の
  terraform・aws・conftest で段を順に起動して見る

保証しないこと:

- **Pull Request の plan と、apply の plan が同じであること。** 必須検査は base の更新を要求しない
  （ruleset の宣言の `strict_required_status_checks_policy: false`）ので、merge された木は
  最後に plan された木と違いうる。apply の job の plan と Policy が最後の関門である
- **新しいリリース線を、そのまま `admin` へ昇格できること。** 新しい線は `production` から切る。`admin` が
  新しい線に無い変更を持つと（古い線をリリースする前に新しい線を切った、など）、merge の結果の木が head の木と
  一致せず、`deploy-source-check` が落ちる。回復は、古い線を新しい線へ merge する Pull Request（base merge）で
  その変更の履歴を新しい線へ入れることである。その変更が要らなければ、続けて新しい線の上で revert する。
  そのうえで昇格する
- **GitHub の merge の結果が、`deploy-source-check` が `git merge-tree` で求めた木と一致すること。** 必須検査は
  base の更新を要求しないので、検査の後に `admin` かデフォルトブランチが進むこともある。違えば、apply の失敗の
  revert の判定が `admin` の先頭とその第2親の木の不一致として検出し、revert を用意しない

### sandbox の apply の job

検証の器の env（`branches.json` の `validation.env`。sandbox。ADR-0601 決定4 の例外）は、デプロイブランチを持たない。
env を持つデプロイブランチへ線（`release/`・`hotfix/`）から入る Pull Request の時点で、その head の commit の木を
sandbox へ apply し、その成功を merge の条件にする（ADR-0601 決定3・4・6、ADR-0602 決定14、ADR-0603 決定33）。

identity root（`env/sandbox/identity/`）と workload root（`env/sandbox/`）の apply と lock の解除を、
`terraform-apply-sandbox.yaml`・`terraform-unlock-sandbox.yaml` が持つ。下の形の検査の規則は、実物とテストの
fixture（`scripts/lib/sandboxfixture`）の両方に対して動く。

形は次のとおりである。

- **起動は env を持つデプロイブランチ宛の Pull Request だけである。** `on.pull_request` の `branches:` は印
  `# branch-set: deploy-env`、`types` は `opened`・`synchronize`・`reopened`・`edited` で、`paths:` を置かない。
  head の branch は、apply の job の `if:` の `(startsWith(github.head_ref, ...) || ...)` の群（行末の印
  `# branch-set: lines`）で線に限る。群は `make repo-settings-apply` が生成し、群の外の項は手で書く
- **environment は Pull Request の ref だけを許す。** apply の job の environment（`sandbox-apply-identity`・
  `sandbox-apply`）の `deploy_from` は `pull-requests`（`refs/pull/*/merge` だけ）で、`validation.env` の名前から
  `repo-settings-check` が要求する。apply の workflow の `on.push.branches` の生成には数えない
- **apply する木は Pull Request の head の commit である。** apply の job と、`needs` の検出・順序・層・root の
  検査の job は `ref: ${{ github.event.pull_request.head.sha }}` を checkout する。出所の検査の job
  （`sandbox-source-check`）は base の commit で `make deploy-source-check` を走らせ、head が `from` の線から
  来たことを確かめる。その job の `run:` は、`make deploy-source-check` と、`go-modules` の action と同じ download の
  step（「Go のモジュールの取得」）だけである。`from` が `release/` だけの間は、`hotfix/` の head はここで落ちる
- **拒否は資格情報より前の step の失敗にする。** `refuse-untrusted` は fork（`head.repo.id`）と、
  `github.actor` と Pull Request を開いた主体（`pull_request.user.login`）の Dependabot を拒む。`refuse-stale` は
  head の commit（`pull_request.head.sha`）を、`git ls-remote` で取り直した head の branch（`github.head_ref`）の
  先頭と比べる
- **identity root と workload root を同じ run で identity → workload の順に当てる。** concurrency は
  workflow 全体に字面の group で1つ置き、`cancel-in-progress: false` とする。job には置かない
- **required の context は判定の job `sandbox-apply` が報告する。** `if: ${{ always() }}`、`needs` は同じ workflow の
  apply の job のすべてで、`make ci-needs-judge` がすべての成功を判定する。apply の job を直接 required にすると、
  `if:` が偽の skip と needs 先の失敗の skip が成功として数えられる。判定の job は Pull Request の base の commit を
  checkout して `make ci-needs-judge` を走らせるので、base のデプロイブランチの木に `ci-needs-judge` の入口が無ければ
  `No rule to make target` で落ちる。`sandbox-apply` を required にするのは、env を持つデプロイブランチのすべてに
  その入口を持つ木が昇格で届いた後である
- **revert・Pull Request の plan・drift・lock を残す job を置かない。** sandbox には戻す先のデプロイブランチも、
  比べるデプロイブランチの木も無い。apply の role は Pull Request の起動でだけ引き受けるので、手動の起動で lock を
  取る job も作れない（ADR-0604 決定8）。sandbox の state は最後に当てた Pull Request の木である。plan の
  environment（`sandbox-plan`）は宣言だけ在り、assume する job は無い

- **残った lock は env を持つデプロイブランチから外す。** `terraform-unlock-sandbox.yaml` の lock の解除の job は、
  ほかの env と同じく `workflow_dispatch` だけで起動し、`refuse-stale` で起動したブランチの先頭に限る。environment
  （`sandbox-unlock-identity`・`sandbox-unlock`）の `deploy_from` は `deploy-env-branches` で、env を持つデプロイ
  ブランチ（sandbox への apply を起動する Pull Request の base）だけを許す（ADR-0602 決定14）。デプロイブランチは
  Pull Request の merge でだけ進むので、起動する workflow はレビューを経た定義である。concurrency の group は
  sandbox の apply と分ける

`make oidc-job-lint` が apply の job の形と、sandbox の root の網羅（apply 1、lock の解除 1、Pull Request の plan 0、
drift 0、lock を残す job 0）と、lock の解除の job だけが `deploy-env-branches` の environment を使うことを見る。`make required-check-lint` が判定の job の形を
見る（「直接 required とする context は必ず報告される」）。

保証しないこと:

- **同じリポジトリの Pull Request は、sandbox の apply の role を assume できる。** environment は
  `refs/pull/*/merge` だけを見るので、base と head の名前を問わず、同じリポジトリのどの Pull Request の run も
  通る。workflow は Pull Request の側のものなので、拒否の step と `needs` を外した job を書ける。
  `make oidc-job-lint` の規則は merge された木のずれにしか効かない（ADR-0602 の保証しないこと。決定14）
- **後の run に押し出された run の扱い。** 待機中に同じ group の後の run に置き換わった run は、job が作られず
  context が報告されないと見込むが、確かめていない。実行中の run を手で取り消したとき、判定の job が `always()` で
  走って失敗を報告することも確かめていない
- **同じ head の複数の Pull Request。** 1つの線から複数のデプロイブランチへ昇格すると、同じ head の commit で
  複数の run が起動する。check は commit に付くので、1つの run の `sandbox-apply` の結果が複数の Pull Request の
  required の判定に使われうる。どの run の結果が使われるかは確かめていない
- **人の再実行での `github.actor` の値。** `refuse-untrusted` は `github.actor` と `pull_request.user.login` の
  両方を見るので、どちらの値でも Dependabot を拒む
- **lock を残す job による事前の評価。** sandbox の lock の解除の role は、lock が残る障害が起きるまで実物で
  評価されない（ADR-0604 決定8）

### sandbox の検証の job

`terraform-test-sandbox.yaml` の `test-sandbox-<use-case>`（`test-sandbox-state-backend`・`test-sandbox-audit-evidence`・
`test-sandbox-private-aws-access`・`test-sandbox-image-registry`・`test-sandbox-account-baseline`・`test-sandbox-security-tooling`）は、検証の器の env（sandbox）で use case の実環境テストの複製（ADR-0401 決定14）を作り、
照らし、消す。手順は `make ci-test-sandbox-<use-case>`（`ci-test-<env>-<use-case>`）が持ち、検証の fixture
（`usecases/<use-case>/tests/integration/replica`）を検証の driver（`scripts/replica-test`）が apply し、destroy し、残りを
期待残存の宣言と照らす。apply と destroy の間に、use case の検証の中身（`scripts/replica-probe-<use-case>`）が、宣言の
`probes` の段を実行し、宣言が `post_probes` を持てば、最後の destroy と残存の照合の間に、その段を実行する。宣言が `pre_probes` を持てば、apply の前にその段を実行し、通らなければ何も作らずに止まる。段の順と引数は、検証の入口（`scripts/replica-run`）が宣言と検証の中身の段の登録から組み、
make の入口はそれを1回呼ぶ。use case ごとの job は並んで走る。複製の接頭辞が use case ごとに違うので、複製は重ならない。
audit-evidence と private-aws-access と image-registry と account-baseline と security-tooling は、掃除の job を持たない。期待残存の宣言が、複製を消す種類を持たないからである。
打ち切りや失敗で残った複製は、次の run の残存の照合が余剰として数えて赤にし、人が消す（audit-evidence は、記録中の trail が残ると、消すまで保管庫への配信が続くことがある）。

sandbox の apply の job と分けるのは、複製の作成と破棄が env への apply ではないからである。sandbox の apply は
Pull Request の木を env の state へ当て、検証は複製を local の state で作って消す。複製を作り消す権限は apply 系の role に
持たせず、検証の role（`<project>-sandbox-ci-integration`）だけが持つ（ADR-0602 決定13）。apply の group で直列にすると、
検証の run が sandbox の apply の run を押し出しうる（ADR-0601 決定4）。

形は次のとおりである。

- **起動は1日1回の schedule と入力の無い `workflow_dispatch` だけである。** 検証の role の起動として ADR-0602 決定14 が
  許すのはこの2つである。`push`・`pull_request` を置かない
- **デフォルトブランチ以外からの起動は、資格情報より前の step の失敗にする。** environment `sandbox-integration` の
  `deploy_from` は `protected`（保護ブランチ）で、デフォルトブランチへの限定は持たない。drift の job と同じ
  `refuse-off-default` の step が、起動のイベントと、`git ls-remote --symref` で取ったデフォルトブランチを見る
- **検証の role と environment は apply 系の job と別である。** role は `integration`、environment は
  `sandbox-integration` で、`repo-settings-check` が sandbox の environment の1つとして要求する。account-baseline の
  job だけは、Config の検証の role `integration-config` と environment `sandbox-integration-config` を使う
  （deployment-identity/ADR-0201 決定25）
- **terraform は資格情報の後の `make ci-test-*` 1回だけで走る。** `needs` は検出の job（`test-infra-code-gate`）で、
  `make ci-assume-denied` を置かない。plan の role を取らないからである
- **concurrency は workflow 全体に字面の group `terraform-test-sandbox` で置き、`cancel-in-progress: false` とする。**
  実行中の検証を取り消すと、destroy の前で止まって複製が残る。group は sandbox の apply（`terraform-apply-sandbox`）とも、
  ほかの種別の job とも違う
- **失敗は `notify-failure` が validation の系統へ通知する。** 検証の job と検出の job と掃除の job の `failure` と
  `cancelled` で送る

`make oidc-job-lint` が検証の job の形（role、environment の `deploy_from`、起動と1日1回の schedule と手動の起動、
`refuse-off-default`、入口の数と位置、検証の job と待つ job と入口の step が skip されないこと、concurrency の group が
ほかの種別の job の group と違うこと）を見る。
`make egress-check` が、検証の fixture の型が呼ぶ宛先を検証の job の許可リストが持つことを見る。

保証しないこと:

- **定期の実行が走ること。** GitHub の schedule は高負荷で遅れ、落とされることがあり、public のリポジトリでは 60 日の
  無活動で無効になる（GitHub の文書の「Events that trigger workflows」）。欠けた回の分は、次の回がそのときのデフォルト
  ブランチの木で検証し直す
- **schedule の run の OIDC token の `sub` が environment の形になること。** drift の job と同じ前提である（「drift の
  job」の保証しないこと）
- **線の切り替えの間の木。** 検証はデフォルトブランチの木を試す。新しい線を切った後、デフォルトブランチが1つ前の線に
  留まる間は、新しい線に入った変更は試されない
- **alias を持たない鍵の保護。** 検証の role の Deny は、常駐の鍵を `alias/<project>-*` の alias で見分ける。その alias を
  持たない鍵（alias の作成の前に止まった apply の鍵と、リポジトリの外で作られた鍵）には、検証の role が tag を付け、
  Key Policy を書き換え、削除を予定できる（ADR-0602 の保証しないこと。決定13）
- **merge の条件。** 検証の job は required の検査ではない。失敗しても Pull Request の merge と昇格は止まらない
- **打ち切られた run の後始末。** job が timeout か runner の障害で打ち切られると、destroy まで届かず複製が残る。
  残った複製は、次の run の掃除の job が余剰として数える（下の「掃除」）。掃除の job を持たない use case
  （`private-aws-access`・`image-registry`・`account-baseline`・`security-tooling`）の複製は、次の run の検証の job の残存の段が、過去の run の余剰として NG にし、人が消す

#### 掃除

同じ workflow の最後の job `cleanup-sandbox-state-backend` は、期待残存の照合（ADR-0401 決定16）が余剰とした複製を消す。
掃除の job を持つのは、期待残存の宣言に消す種類（消し方が `none` でない種類）を持つ use case だけである。
`private-aws-access` と `image-registry` と `account-baseline` と `security-tooling` は、どの種類の消し方も `none` で、掃除の role がその複製を消す権限を持たないので、掃除の job と
入口（`ci-cleanup-*`）を持たない（`make replica-decl-check` が、消す種類を宣言する use case の集合と掃除の入口の集合の
一致を見る）。掃除の job は、同じ workflow のすべての検証の job を待つ（`make oidc-job-lint`）。
手順は `make ci-cleanup-sandbox-state-backend`（`ci-cleanup-<env>-<use-case>`）が持ち、次の段を順に起動する。

1. 照合（`scripts/replica-test leftovers`）が、run を問わず宣言の接頭辞と tag の複製を、所有の根拠を確かめた消してよい
   余剰と、消さない余剰に分ける
2. 掃除の driver（`scripts/sandbox-cleanup`）の `guard` がアカウントを確かめる
3. `nuke -mode dry-run` が、消してよい余剰の識別子だけを対象にした aws-nuke の設定を組んで dry-run で起動し、aws-nuke が
   消すとした集合を余剰の集合と照らす
4. `nuke -mode remove` が、同じ設定で aws-nuke を削除の mode で起動し、余剰の Bucket・role・alias を消す
5. `schedule-keys` が、余剰の鍵の削除を30日で予約する
6. 削除の後の照合（`scripts/replica-test postcheck`）が、照合と同じ列挙と分類をやり直し、余剰の残りを数える

- **消す対象は照合の余剰だけである。** aws-nuke の対象の型は S3 の Bucket・IAM の role・KMS の alias で、識別子の完全一致で
  限る。照合の外のもの（常駐の構成物、宣言の接頭辞を持たない資源、期待残存の鍵）は対象にしない。KMS の鍵は aws-nuke の
  対象に入れず、`schedule-keys` が鍵ごとに状態・管理者・multi-Region を読み直し、顧客管理の単一リージョンの Enabled か
  Disabled の鍵だけを予約する。既に削除待ちの鍵は予約し直さない。予約の直前に鍵の tag を読み直し、run の tag の値が複製の
  run の形で、usecase の tag の値が期待残存の宣言の usecase であることを確かめる。照らす値は、照合が宣言から写して作業
  ファイルに書き、`guard` が SHA-256 で結んだものである。合わない鍵、tag を読めない鍵、ページの続きが在る鍵は予約せず、
  `schedule-keys` を 2 にする
- **削除は、同じ入力で集合の一致を確かめた dry-run の後にだけ起動する。** `nuke -mode remove` は、`guard` と dry-run の
  結果が 0 で、確認の記録と余剰から組み直した設定が dry-run の設定のファイルとバイト列で同じときだけ aws-nuke を起動し、
  Bucket・role・alias の余剰が0件なら起動しない。削除の flag を組むのはこの mode だけである。`make oidc-job-lint` はどの
  workflow にも `--no-dry-run` と `--no-alias-check`（`-` が1つの形も）を書かないことと、aws-nuke の名前をコメントの行と
  mise の道具の指定（`aqua:ekristen/aws-nuke`）のほかに書かないこと —— aws-nuke を起動するのは掃除の driver だけであること
  —— を見る。掃除の driver は、aws-nuke の設定を変える `AWS_NUKE_` の環境変数が在れば何も起動しない
- **削除の結果は、aws-nuke の出力の終わりの形で読む。** すべて消えた形（`Nuke complete` の行と終了 0）は 0、消せないものが
  残った形（失敗の行と fatal の `failed` と終了 1）は 1 にし、型ごとの消した数と消せなかった数と、理由の error の code
  だけを出す。知らない行・終わりの形の崩れ・余剰の外の識別子を消そうとした行は 2 にする。aws-nuke（v3.69.1）の削除の
  mode の行の形と終了コードは、固定した版の source から写した。終わりの形は、最後の `Removal requested` の行（最後の周の
  数）が、待つ資源0で、失敗・消えた・残した数が終わりの形の数と同じことも求める。失敗の形は、失敗の印の後が「失敗した
  資源の行・その理由の行」の組の並びと、最後の fatal の1行であることを順序で読む（libnuke v1.3.0 の `handleFailure`）
- **dry-run の集合に在って削除の起動の列挙に現れない余剰は 2 にする。** aws-nuke の S3Bucket の列挙は
  `GetBucketTagging` に失敗した Bucket を log を出さずに一覧から落とすので、dry-run の後に消えたのか、列挙から落ちたのか
  区別できない。`schedule-keys` はその run では鍵を予約しない
- **削除の待ちは周の数で打ち切る。** `nuke -mode remove` は aws-nuke に `--max-wait-retries 36 --run-sleep-delay 5s` を
  渡す。消えるのを待つ周が 36 を超えると aws-nuke は fatal で止まり、掃除の driver は 2 にする。待ちの眠りの上限は3分で、
  job の timeout（30分）の内に `schedule-keys`・削除の後の照合・`verdict` まで走る。S3 の Bucket を空にする処理（Remove の
  中で版と object を消す）と、消せない資源の周（aws-nuke が3周で打ち切る）は、この上限の外にある
- **鍵の予約は、削除が 0 で終わらなかった run と、余剰の Bucket が残っている run では行わない。** `schedule-keys` は `guard`
  と削除の結果がどちらも 0 のときだけ起動する。削除が消せないものを残した（1）run では、残ったものが Bucket か role か
  alias かを区別できず、消せなかった Bucket がその鍵を使いうるので予約しない（鍵の課金は次の run の掃除まで続く）。このとき `schedule-keys`
  は前提の欠けとして 2 を書くので、`verdict` は 2 になる。鍵ごとに、予約の直前に `kms list-aliases --key-id` で
  鍵を参照する alias が残っていないことを確かめ、残っていれば（照合の接頭辞の外の alias を含む。KMS は鍵の削除で参照する
  alias も消す）その鍵を予約せずに 2 にする。照合が
  消さない余剰とした Bucket が在れば、その Bucket が鍵を使いうるので、どの鍵も予約せずに 2 にする。予約の
  前に `s3api list-buckets` を読み、複製の run の接頭辞で始まる Bucket が1つでも在れば（照合の余剰に無かった複製の Bucket
  も、その鍵を使いうる）、どの鍵も読まず予約もせずに 2 にする（一覧の失敗・
  拒否・読めない応答も 2）—— aws-nuke の削除の段は再列挙に見えない資源を消えたと数え、S3Bucket の列挙は `GetBucketTagging`
  に失敗した Bucket を黙って落とすので、削除の結果が 0 でも Bucket が残りうる。予約する鍵が1本以上在れば、余剰の Bucket が0件でも一覧を読む
- **消えたことは、aws-nuke の自己申告ではなく削除の後の照合で確かめる。** `postcheck` は掃除の role の読み取りだけで、
  消してよい余剰も消さない余剰も残っていないことと、照合が余剰とした鍵がどれも削除待ちで予定日が期待残存の宣言の窓の
  内側にあることを確かめる。消した直後の一覧の遅れのために、10 秒おきに 6 回まで読み直す。読み直しの後に、照合が余剰とした
  鍵ごとに `kms list-aliases --key-id` を1回読み、その鍵を参照する alias が在れば NG にする（予約の前の確認と予約の要求の
  間に付いた alias は、待機の満了で一緒に消える。alias は待っても消えないので読み直さない）。予約した鍵は、次の run の照合で
  期待残存（run ごとに宣言の本数まで、予定日の前の削除待ち）として読まれる
- **検証が落ちても走るが、検出が落ちた run では走らない。** job の `if:` はちょうど
  `${{ always() && needs.test-infra-code-gate.result == 'success' }}` で、`needs` は検出の job と同じ workflow のすべての
  検証の job である。検出が成功しなかった run では、掃除の role の資格情報を取らない（ADR-0602 決定14）
- **role と environment は検証の job と別である。** role は `cleanup`（`<project>-sandbox-ci-cleanup`。作成の権限を持たない）、
  environment は `sandbox-cleanup`（`deploy_from` は `protected`）で、起動と `refuse-off-default` と concurrency の group は
  検証の job と同じである。同じ group なので、掃除は次の run の検証と重ならない
- **アカウントの取り違えは資格情報の後、aws-nuke の前に止める。** `guard` が、呼び出し元のアカウント・管理アカウントが共有
  するアカウントの ID の一覧の sandbox・environment の secret `AWS_ACCOUNT_ID` の三者の一致と、account alias を確かめる
- **alias の参照先は aws-nuke の前に確かめる。** aws-nuke の `KMSAlias` の行は参照先の鍵を持たないので、aws-nuke の出力の
  照らし合わせは alias の名前しか比べない。`guard` が `kms list-aliases` を読み、余剰の alias のいまの参照先が照合の確かめた
  参照先と同じでなければ job を赤にし、`nuke` を走らせない
- **前の段が落ちた起動では後の段を起動しない。** 照合は最初に前の起動の余剰の作業ファイルを消し、照合と削除の後の照合の
  結果を2で置き直す。後の段は入口で前の段の結果を読み、起動できる値でなければ何も起動せずに 2 を書く。make は `|| true` で
  すべての段と `verdict` を走らせるだけで、終了コードを計算しない
- **結果は掃除の job の成否に出る。** 照合の消さない余剰、アカウントの不一致、dry-run の消す集合と余剰の集合の違い、消せ
  なかった資源、予約できない鍵、削除の後の残りは job を赤にし、`notify-failure` が通知する。公開のログには型・状態・件数
  だけを出す

残った資源の特定: 公開のログは件数しか出さないので、所有者は手元から
`make leftovers-report-sandbox-state-backend PROFILE=<sandbox を読める profile>` を走らせる。照合と同じ列挙と分類を
読み取りだけで行い、消してよい余剰（種類ごとの識別子と、alias の参照先）と消さない余剰の識別子と理由（名前の形・run の tag・
予定日の経過・run ごとの本数の超過・alias の参照先・宣言の消し方が `none` の種類）を `tmp/leftovers-report/sandbox-state-backend/leftovers-report.json`（置き場は 0700、報告は 0600）に
書き、端末には件数と報告の path だけを出す。報告の中身は会話・issue・Pull Request へ写さない。報告は、呼び出し元の
アカウントの account alias が `<project>-sandbox-<アカウントの ID>` の1つだけのときだけ列挙し、列挙の前に前の報告を消し、
列挙と分類がすべて通ったときだけ書く。multi-Region の鍵は、掃除の driver が予約しないので、状態を問わず消さない余剰に
数える。

止め方: environment `sandbox-cleanup` は保護設定ごと維持し、消さない。role の信頼条件は OIDC の token の `sub` が含む
リポジトリと environment の名前で限る（ADR-0602 決定14）ので、消した後に同じ名前の environment が保護設定なしで作られると、
その environment の job が role の信頼条件を満たしうる。

- **通常の停止。** workflow ごと止めるには `gh workflow disable terraform-test-sandbox.yaml` を使う。掃除の job だけを
  止めるには、environment `sandbox-cleanup` の secret `AWS_ACCOUNT_ID` を消す（`refuse-off-default` が資格情報の前に
  落とす）。どちらも、走っている job と発行済みの session は止めない
- **進行中の job。** 走っている掃除の job は、`gh run cancel` では止まらないことがある —— job の `if:` が `always()` を
  含むので、GitHub は cancel の時点で走っている job の条件を評価し直して真と読み、止めない。止めるには force-cancel
  （`gh api -X POST repos/<owner>/<repo>/actions/runs/<run の ID>/force-cancel`）を使う。止めても、aws-nuke と aws が
  既に送って受け付けられた削除と鍵の削除の予約は戻らない（予約の取り消しは下の「保証しないこと」）。残りは次の run の
  掃除が照合からやり直す
- **role の引き受けそのものを止める（break-glass）。** 人が identity root の IAM の、掃除の role の信頼条件を変える

`postcheck` が予約した鍵を参照する alias を通知したら、待機の内に所有者の資格情報で `aws kms cancel-key-deletion` を行う
（掃除の role はその権限を持たない）。

保証しないこと:

- **余剰がすべて消えること。** 掃除の role は Object Lock の保持の迂回も role の policy の付け外しも持たない
  （deployment-identity/ADR-0201 決定24）ので、保持中の object を持つ Bucket と policy を持つ role は残りうる。消せなかった
  資源は削除の後の照合が赤にし、人が `make leftovers-report-sandbox-state-backend` で特定して消す
- **予約した鍵の取り消し。** 掃除の role は `kms:CancelKeyDeletion` を持たない。取り消しは、その権限を持つ別の主体が30日の
  待機の間に行う
- **削除の途中で打ち切られた run の後始末。** job が timeout か session の期限で打ち切られると、一部だけ消えた状態が残る。
  残りは次の run の掃除が照合からやり直す
- **aws-nuke の版を上げた後の形。** 出力の形と型の API は版で変わる。版を上げる変更は、固定した版の source と照らし直し、
  merge の後の手動の起動で確かめる（Pull Request の上では走らない）

### lock の解除の job

`terraform-unlock.yaml` の `unlock-admin-identity` と `unlock-admin-workload` は、人が `workflow_dispatch` で起動する。
メンバーアカウントの root の lock は、`terraform-unlock-<env>.yaml` の `unlock-<env>-identity` と `unlock-<env>-workload` が、
それぞれ environment `<env>-unlock-identity` と `<env>-unlock` の下で同じ形に外す。起動するブランチは env のデプロイブランチ `<branch>` である（`gh workflow run terraform-unlock-<env>.yaml --ref <branch>`）。
`unlock-admin-identity` は environment `admin-unlock-identity` の下で unlock-identity の role を assume して、管理アカウントの
identity root の state に残った lock file（`identity/terraform.tfstate.tflock`）を外す。`unlock-admin-workload` は
environment `admin-unlock` の下で unlock の role を assume して、workload root の lock file（`workload/terraform.tfstate.tflock`）を
外す。1回の起動で両方の root を見て、lock の無い root では何もしない。apply の job が timeout・cancel・
ランナーの障害で止まると lock file が残り、以後の apply は lock の取得で落ちる。書き込みの拒否
（ADR-0604 決定9）が入り、bootstrap の一時 IAM user の例外が外れた後は、state Bucket に書ける IAM の主体は CI の role だけなので、人はこの job で外す。

- **unlock-identity と unlock の role は、それぞれの root の lock file を外すことしかできない。** 持つのは、prefix を lock file の
  key に限った state Bucket の一覧と、lock file の読み取りと削除だけである。復号は、state の鍵の Key Policy が
  同じ lock file の object に限って許す。`s3:PutObject` と `s3:DeleteObjectVersion` は持たない
  （deployment-identity/ADR-0201 決定9・11）。environment は apply の environment と分け、デプロイブランチ
  `admin` だけを許す（ADR-0602 決定13-14）
- **apply の concurrency の group に入らない。** この workflow は自分の group を `cancel-in-progress: false`
  で持つ。apply の run を待たせも取り消しもせず、lock の解除の run どうしは直列になる。apply に対する安全性は
  次の3つが担う
  - **閾値**: 消すのは、apply の job の `timeout-minutes` に余裕を足した時間より古い lock だけである。apply の
    job はその時間を超えて走らないので、走っている apply の lock は閾値に届かない。古さは S3 が記録した
    lock file の `LastModified` で測る。閾値は `scripts/tf-local` の定数で、apply の job の
    `timeout-minutes` とのずれは tf-local のテストが見る
  - **読んだ版の条件**: 読んで判定した版だけを、その ETag を条件にした削除（`delete-object --if-match`）で
    消す。判定の後に lock file が置き換わっていれば、削除は失敗する。`ci-unlock` がこの形で消すことは
    `scripts/tf-local` の段のテストが見る
  - **Terraform の lock の取得**: Terraform v1.17.1（版は `mise.toml`。`scripts/tf-local` の `lockFormatTerraform`
    との一致は tf-local のテストが見る）の S3 backend は、lock file を `If-None-Match: *` の
    条件付きの書き込みで作る（`lockWithFile`）。lock file が在る間は apply の lock の取得が失敗するので、
    2つの apply が同時に lock を持つことは無い。この性質を見る検査はリポジトリに無い

  group が同じ root の apply の job の group と違うことは、`make oidc-job-lint` が workflow をまたいで照合する
- **新しい lock は消さない。** ID などを出して失敗する。lock が無ければ何も消さずに成功する
- **CI のランナーが apply の job か lock を残す job で取った lock だけを消す。** apply の job は plan で lock を取ってから apply
  し、lock を残す job は plan で lock を取って止まるので、`Operation` が `OperationTypePlan` と `OperationTypeApply` の lock を消す。`Who` が `runner@` で
  始まらない lock と、`Operation` がそのどちらでもない lock は、古くても ID などを出して失敗する（ADR-0604 決定8）。人の手元の apply の
  lock は、その apply を実行した人が `terraform force-unlock` で外す
- **版を指定せずに消す。** 版管理の下で delete marker になり、消した lock の版は lifecycle の日数
  （state-backend/ADR-0103）まで残る。ログに消した lock の版 ID と delete marker の版 ID を出すので、
  run のログから版を辿れる。版 ID の無い（版管理の外の）lock は消さずに失敗する
- **terraform は呼ばない。** `terraform force-unlock` は init を要し、lock の ID を lock file から読むので
  ID の照合が自己参照になり、削除に条件を付けない
- **ログに出すのは lock の ID・Operation・Who・Version・Created・LastModified・経過分と版 ID だけである。**
  `Path`（Bucket 名がアカウント ID を含む）と `Info` は出さない。`Who` は GitHub-hosted runner の利用者
  （`runner@` で始まる）のときだけそのまま出し、それ以外は伏せる —— 人の手元の利用者名とホスト名を
  公開のログに出さない
- **自動では起動しない。** 残った lock は apply が途中で止まった信号であり、外す前に人が止まった run の
  ログを見る。push でも起動しない —— merge のたびに lock を消す経路になる
- **外した後、lock で落ちた apply の run を「Re-run failed jobs」で再実行する。** `admin` の先頭の
  commit のままなら `refuse-stale` を通る
- **`admin` から起動する**（`gh workflow run terraform-unlock.yaml --ref admin`）。hotfix の間も同じである。
  古い commit の拒否（`refuse-stale`）と検出への依存（`unlock-infra-code-gate`）は、apply の job と同じで
  ある。job の `if:` は ref で絞らず、起動できるブランチは environment `admin-unlock-identity` と `admin-unlock` が `admin` だけに
  限る。`admin` 以外から起動した run を environment が失敗にするか skip にするかを、GitHub の文書は述べていない
- **AWS のアカウント ID は environment `admin-unlock-identity` と `admin-unlock` の secret `AWS_ACCOUNT_ID` に置く。** 無ければ
  拒否の step で失敗する
- 通知は持たない。人が起動し、結果を画面で見る
- 許す AWS の宛先は `aws-state` クラス（STS と S3）だけである。egress の `root` はこの job も名指すが、
  型の宛先は `ci-unlock-*` だけを呼ぶ job に求めない（「ランナーの封じ込め」節）
- job の形は `make oidc-job-lint` が、`ci-unlock` が lock の無いとき以外は lock を消すか非ゼロで終わり、
  新しい lock・置き換わった lock・読めない lock・人の手元の apply の lock を消さないことは `scripts/tf-local` の段のテストが
  偽物の aws で見る

保証しないこと:

- **CI のランナーの plan と apply の lock が、apply の job か lock を残す job のものであること。** `Who` と `Operation` は lock の
  書き手が書く値で、`runner@` で始まる利用者がそれらの job の外で取った plan と apply の lock も、閾値を超えれば消す
- **読めない lock file を外すこと。** 中身を Terraform の lock として読めない lock file と、版 ID の無い
  lock file は、消さずに失敗する。一時 IAM user の書き込みが拒否された後は、
  それを外す手順がこのリポジトリに無い（ADR-0602 決定9）
- **起動できる人を絞ること。** write 権限を持つ人なら起動できる。environment の reviewer は置かない ——
  障害のときに人が1人しか居なくても外せるようにする。実行されるのは `admin` の先頭の workflow と
  コードだけで、できることは閾値を超えた lock file 1つを消すことに限られる

### lock を残す job

メンバーアカウントの root では、`terraform-lock-hold-<env>.yaml` の `hold-<env>-identity` と `hold-<env>-workload` が、
それぞれ environment `<env>-apply-identity` と `<env>-apply` の下で同じ形に lock を残す。起動するブランチは `<env>` である。

`terraform-lock-hold.yaml` の `hold-admin-identity` と `hold-admin-workload` は、人が `workflow_dispatch` で起動し、
それぞれの root の apply の job と同じ environment と role（identity root は `admin-apply-identity` と apply-identity、workload root は
`admin-apply` と apply）を取って、管理アカウントの root の state に lock を取り、外さずに残す。1回の起動で両方の root に lock を
残すので、閾値を過ぎて外すまで、両方の root の apply が止まる。lock の解除の role の権限（lock file の一覧・読み取り・削除と、その復号）は
lock が残る障害が起きるまで使われないので、bootstrap の段5 でこの job が残した lock を `Terraform Unlock` で外し、
障害の前に一度実物で評価する（ADR-0604 決定8）。Actions の画面で apply の run を取り消しても lock は残らない ——
terraform は取り消しの信号（SIGINT・SIGTERM）で lock を外してから止まる。

- **lock は terraform 自身に取らせる。** `CI_HOLD`（`.makefiles/terraform/operation/ci.mk`）は init の後、lock が
  無いことを確かめてから、lock を取る `terraform plan`（`-parallelism=1`）を裏で起動する。plan の全文に lock を
  取った後の行（resource の `Refreshing state...` か data source の `Reading...`）が現れたら SIGKILL で止める。
  lock file は Terraform の S3 backend が書くので、`Terraform Unlock` が相手にするのは障害で残る lock と同じ形の
  lock である。待つ判定は `scripts/tf-local` の `ci-hold-plan` が持つ
- **残った lock を確かめてから成功する。** 止めた後に lock file の一覧を取り直し、lock が残っていて、`Who` が
  `runner@`・`Operation` が `OperationTypePlan` の、lock の解除が消す形であることを `tf-local ci-hold-verify` で確かめる。
  ログに lock の説明と、`Terraform Unlock` が消せるようになる時刻（`LastModified` に閾値を足した時刻）を出す。
  plan が行を出す前に終わった、止めた後に lock が無い、消せない形の lock が残った、のどれでも失敗する。どの段で
  終わっても、裏の terraform は `ci-hold-plan` が止める
- **起動の前に lock が無いことを確かめる。** 前の apply が残した lock を、この job が残した lock と取り違えない。
  lock が在れば plan を起動せずに失敗する
- **apply しない。** state と AWS の resource を変えず、plan の出力も保存しない。plan の全文はランナーの外に出さない
- **apply の concurrency の group に入る。** workflow 全体の group を、apply の job と字面で同じ
  `terraform-apply-admin` にし、`cancel-in-progress: false` で持つ。apply と並んで走って lock を奪い合わず、
  実行中の apply の後ろで待つ。ただし GitHub は、同じ group で待っている run を後から来た run で置き換える。
  apply の run が待っている間にこの job を起動すると、その apply の run は走らずに取り消され、通知も出ない。
  起動の前に、`admin` で走っている apply の run と待っている run が無いことを確かめる（`docs/setup/bootstrap.md` 段5 手順6）
- **lock を残している間、その root の apply は lock の取得で落ちる。** 落ちた apply は通知され、lock の失敗は
  revert しない（「apply の失敗の revert」）。`Terraform Unlock` が消せるのは閾値を超えた後なので、それまでは
  apply が止まる。外した後、`admin` の先頭の commit の apply の run を再実行する
- **`timeout-minutes` は閾値の apply の job の時間を超えない。** この job が閾値より長く生きると、生きている
  plan が持つ lock を lock の解除が消しうる。`make ci-hold-*` を走らせる job の `timeout-minutes` が
  `scripts/tf-local` の閾値以下であることは、tf-local のテストが見る
- **lock を残す workflow に、ほかの CI の入口を持つ job を置かない。** lock の解除の workflow にも lock を残す job を
  置かない。同じ run の中で、lock を残す処理と apply か lock の解除が並んで走る（`make oidc-job-lint`）
- **`admin` から起動する**（`gh workflow run terraform-lock-hold.yaml --ref admin`）。古い commit の拒否
  （`refuse-stale`）と検出への依存（`hold-infra-code-gate`）は apply の job と同じである。順序・層・root の
  検査には依存しない —— apply しないからである
- **AWS のアカウント ID は environment `admin-apply-identity` と `admin-apply` の secret `AWS_ACCOUNT_ID` を読む。** apply の job と
  同じ secret である
- 通知は持たない。人が起動し、結果を画面で見る
- 許す AWS の宛先は、その root の apply の job と同じクラスである。`ci-hold-*` は terraform を
  呼ぶ入口なので、egress の `root` に名指され、型の宛先を求められる（「ランナーの封じ込め」節）
- job の形（role・environment・concurrency の group の apply の job との一致、起動条件、拒否の step、入口）は
  `make oidc-job-lint` が、lock を残す入口の段が apply も削除も書き込みもせず、lock を確かめるまで成功しないことは
  `scripts/tf-local` の段のテストが偽物の terraform と aws で見る

保証しないこと:

- **plan が lock を持つ時間が、待つ判定と SIGKILL に間に合うこと。** plan が lock を取った後の行を出してから
  終わるまでの間に止められなければ、lock は残らず job は失敗する。起動し直せば足りるが、繰り返し失敗するなら
  root の plan が速すぎる
- **SIGKILL で止めた terraform の provider のプロセスが、すぐに止まること。** 片付けはランナーの job の終わりに
  任せる

### drift の job

`terraform-drift.yaml` の `drift-admin-identity` と `drift-admin-workload` は、毎日の schedule と入力の無い
`workflow_dispatch` で起動し、environment `admin-plan` の下で plan の role を取って、管理アカウントの identity root と
workload root を plan し、drift を検出する（ADR-0601 決定12）。検出は通知であり、適用も自動修復もしない（同 決定13・14）。
メンバーアカウントの root は、同じ workflow の `drift-target-<env>`・`drift-infra-code-gate-<env>`・`drift-<env>-identity`・
`drift-<env>-workload` が、environment `<env>-plan` の下で同じ形に見る。
新しい role も environment も持たない —— plan の role の信頼条件は environment の名前で job を限り、event と ref を見ない
（ADR-0602 決定14）。

- **plan する木は、デプロイブランチ `admin` の先頭の commit である。** AWS に当たっているのはデプロイブランチの木なので、
  schedule が走るデフォルトブランチの木を plan すると、昇格していない変更がいつも差分に出て drift と区別できない。
  資格情報を持たない `drift-target-admin` が `make ci-target-drift` で先頭の commit を git から取り（ブランチの名前は
  `branches.json` から導く）、検出の job `drift-infra-code-gate-admin` と drift の job は、その commit を checkout する
  （ADR-0601 決定9 を同じ commit で満たす）。手動の起動もデフォルトブランチから行い、plan する木は起動した ref ではなく
  デプロイブランチの先頭である
- **昇格の前の root は判定しない。** 昇格は root の単位で見る。`drift-target-admin` は、デフォルトブランチの木の drift の
  入口ごとに、デプロイブランチの木の `ci.mk` が同じ入口を持つかを `promoted-<env>-<root>` に出し、持たない root（入口を
  足した変更が merge されてから昇格するまで）の drift の job は走らない。報告は昇格の前の root を除いた集合で判定し、
  昇格の前の root の件数を job summary に出す。昇格済みの root が1つも無い回だけ、issue を動かさず通知もしない。
  木の job と検出の job の失敗は、昇格の済みに依らず失敗である
- **判定は1回の `terraform plan -detailed-exitcode` と、plan の JSON の2つの欄による**（ADR-0501 決定4）。
  `resource_changes`（宣言との差）が1件でもあるか終了コードが 2 なら drift、`resource_drift`（前回の state と refresh した
  実態の差）は、変わった最上位の属性がすべて ADR-0601 決定20 の一覧の組（resource type と属性）である項目だけを外し、
  残りがあれば drift とする。一覧は ADR の表から `scripts/lib/ownedattrs` が読み、読めなければ判定しない。
  削除・置換は一覧の resource type でも外さない。`check` block（ADR-0601 決定23）の結果は読まない。plan は lock を
  取らず（ADR-0604 決定8）、Policy も掛けない —— 適用の判断をしないからである
- **apply と重なった回は判定しない。** plan の前と後に state の lock file の有無を見て、在れば未確定とする。apply の
  途中の実態を drift と取り違えて issue を開かないためである。未確定は失敗として通知し、issue は動かさない
- **結果は3値で、肯定側から読む。** drift の job は GITHUB_OUTPUT の `result` に `clean`・`drift`・`inconclusive` を書き、
  `drift` と `inconclusive` では job を赤にする。報告の job `report` は `result == 'clean'` で成功した job だけを
  clean と読み、`drift` で落ちた job を drift と読む。それ以外（空の result、skip、取り消し、検出の job や木の job の失敗）は
  すべて失敗である。drift を赤にするのは、outputs が届かなかった回を、緑のまま黙って消さずに失敗の通知へ倒すためである
- **issue に出すのは root ごとの件数と run の URL だけである。** issue「Terraform Drift Report」は drift がある間は開き、
  無くなったら閉じる。本文には、drift の集合の SHA-256 の印も置き、次の回が集合の変化を見分ける。前回の報告として読むのは、
  題名が同じで、`GITHUB_TOKEN` で作られ（作者が `app/github-actions`）、本文が upsert-report-issue の印で始まる開いた issue だけで
  ある（`gh issue list --author` と `ci-drift-report` の両方で確かめる）。誰でも開ける issue の本文の印で通知を止めさせない。
  開いた issue の一覧が `--limit` の件数に達した回は、前回の報告を見落としうるので報告の job が落ちる。変わる resource の
  address（plan の job と同じく `lib/publicdiag` が、role の名前・リージョン・整数の index のほかの key を伏せる）と
  変わった最上位の属性の名前は、drift の job の job summary にだけ書く。属性の値はどこにも書かない。plan が失敗した回の
  job summary には、plan の job と同じく許可の文法の欄だけの診断を書く。plan の全文は plan の job と同じく plan の出力の
  Bucket の `branch/admin/` の下に置き、ログには key・SHA-256・版 ID と診断の行だけを出す
- **通知は critical の deploy の系統へ、drift の集合が変わったときだけ送る。** 新しく出たとき・変わったとき・解消したときに
  `notify-drift` が検出のモードで送り、同じ集合が続く間は送らない。失敗・取り消し・未確定は毎回 `notify-failure` が送る。
  報告の job が走らなかった run（取り消し）も失敗として送る
- **印は通知が届いた後に書く。** `report` は issue を、印を前回のまま保った本文で書く（新しく開く issue は印を持たない。
  解消した回は issue を閉じない）。`notify-drift` が成功した後にだけ、`mark-report` が印を今回の集合の値にする（解消した
  回は閉じる）。通知が届かなかった回は印が前回のまま残り、次の回も同じ集合を通知する
- **apply の concurrency の group に入らない。** workflow 全体の group は `terraform-drift`（`cancel-in-progress: false`）で、
  apply・lock の解除・lock を残す workflow の group と違う。同じ group では、待っている drift の run と apply の run が互いを
  取り消しうる
- **AWS のアカウント ID は environment `admin-plan` の secret `AWS_ACCOUNT_ID` を読む。** plan の job と同じ secret である。
  資格情報を取る前の `refuse-off-default` が、起動が schedule か手動であることと、ref がデフォルトブランチであることを
  確かめ、違えば失敗する。`*-plan` の environment は承認者と待機時間を持たない（`make repo-settings-check` が実態を突き合わせる）。
  持たせると定期の job が承認待ちで止まる
- 許す AWS の宛先は、その root の plan の job と同じクラスである。`ci-drift-*` は terraform を呼ぶ入口なので、egress の
  `root` に名指され、型の宛先を求められる（「ランナーの封じ込め」節）
- root を足す変更は、その root の drift の job（`make ci-drift-<env>-<root>`）と、その系統の通知の宣言を同じ変更に含める。
  `make oidc-job-lint` の root の網羅が、root ごとに drift の job がちょうど1つあることを求める
- job の形（起動条件と1日1回の schedule、environment と role、拒否の step、拒否の確認、待つ job、checkout する
  commit、`if:`、concurrency の group、報告と2つの通知と印を書く job の存在と `if:`）は `make oidc-job-lint` が、判定と、値を出さないことは `scripts/tf-local` の
  段のテストが偽物の terraform と aws で見る

保証しないこと:

- **drift の定期実行が走ること。** GitHub の schedule は高負荷で遅れ、落とされることがあり、public のリポジトリでは
  60 日の無活動で無効になる（GitHub の文書の「Events that trigger workflows」）。欠けた回は次の回が拾う。無効になったときは
  push で起動する見張りも同時に止まるので、GitHub の中に見張りを置いても失敗の形が移るだけである。気づき方は、issue の
  更新と run の一覧である
- **Terraform の外で作られ、宣言にも state にも無い resource を検出すること**（import 漏れを含む）。plan はそれを扱わない
  （ADR-0601 の保証しないこと）
- **plan の間だけ走って終わった apply と重なったこと。** lock file は plan の前と後にしか見ないので、その間に始まって
  終わった apply は見えない。その回の drift は、次の回が apply の後の実態で確かめ直す
- **schedule の run の OIDC token の `sub` が environment の形になること。** GitHub の文書は environment を参照する job の
  `sub` を environment の形とし、例は `workflow_dispatch` である。schedule は名指されていない
- **リポジトリが private のとき、`drift-target-admin` がデプロイブランチを取れること。** checkout は資格情報を残さず
  （`persist-credentials: false`）、この job の git は認証を持たない
- **書く issue が前回の報告であること。** upsert-report-issue は開いた issue を題名だけで選ぶ（ほかの報告の workflow と同じ
  既存の流儀）。同じ題名の issue を別の主体が先に開けば、報告と印はその issue に書かれうる。前回の報告として読む側は、上の
  作者と印で絞る
- **`mark-report` が落ちた回に、そのことが通知されること。** 印が前回のまま残るので、次の回が同じ集合をもう一度通知する

### apply の失敗の revert

`terraform-apply.yaml` の apply の job が commit の宣言を AWS に対して評価した後に失敗すると、`revert-plan` が、
最後に成功した apply の commit へ宣言を戻す revert のブランチを用意するかを決め、`revert-push` がそれを push する。
Pull Request は人が通知の URL から開き、通常の経路（リリース線への検査・review・merge と、`admin` への昇格と
apply）で戻す。CI は Pull Request を
作らず、merge もしない。前の commit を apply し直すことはしない。決定は ADR-0601 決定17-19 が持ち、ここは
その運用の細則を持つ。

- **戻すのは、commit の中身が原因でありうる失敗だけである。** apply の入口（`.makefiles/terraform/operation/ci.mk` の `CI_APPLY` が起動する
  `scripts/tf-local` の段）が失敗した段を apply の job の outputs の `failure` に書き、`scripts/apply-revert` が読む。plan・Policy・apply・
  apply の打ち切りは戻す。init までの準備、plan と apply の lock の取得、apply が終わった後（全文の置き場への
  書き込みを含む）の失敗と、`refuse-stale` の拒否・資格情報の失敗・検出・順序の検査・層の検査の失敗（どれも apply の step に
  届かない）は戻さない。先に失敗した段は、その後に全文を置けなくても書き換えない。
  apply の step の結果か失敗の段を受け取れなければ、対象外と読まずに `revert-plan` が失敗する
- **戻す範囲は、最後に成功した apply の commit から失敗した commit までの first-parent の merge のすべてである。**
  待っている run は後から来た run に置き換わるので、1回の apply が複数の merge を含みうる。最後に成功した commit は、
  同じデプロイブランチ（`admin`）への push で起動した run のうち、apply の job が成功した最も新しい run の commit で、Actions の
  run と job の記録から読む（environment の deployment は `deployments: write` を持つ主体が API で作れるので読まない）。
  直近の 100 件に無い、祖先でない、first-parent の鎖が届かない、merge でない commit を挟む、木が同じ、一時の
  worktree で範囲を revert すると衝突するか木が一致しない —— いずれも用意せず、理由を通知する。
  木が同じなら失敗の原因は commit の中身に無く、revert を merge した後の apply が失敗しても次の revert は作られない
- **revert は `admin` の上では作らず、失敗した merge が運んだリリース線の commit の上で作り、デフォルトブランチへ
  向ける**（ADR-0601 決定17）。`admin` の先頭 `H` は昇格の merge で、その第2親 `H^2` が運んだリリース線の
  commit である。`revert-plan` は、デフォルトブランチが `admin` の `from` の線であること、`H^2` が
  `origin/<デフォルトブランチ>` の祖先であること、`H^2` の木が `H` の木と一致することを確かめる
  （`deploy-source-check` と同じ判定）。そのうえで範囲の merge を `H^2` の上で新しい順に `-m 1` で revert し、
  木が最後に成功した commit の木と一致することを見る。どれかが成り立たなければ用意せず、理由を通知する ——
  hotfix の間に失敗した apply もこれに当たり、hotfix を閉じた後に人が用意する。通知の URL が開く Pull Request の
  宛先はデフォルトブランチで、merge した revert は昇格で `admin` へ運ぶ。リリース線の先頭が `H^2` より進んで
  いれば revert の Pull Request が衝突しうるので、人が Pull Request の上で解く
- **`admin` の最初の apply が失敗したときは、revert を用意しない。** 成功した apply の run が無いので、
  `revert-plan` は理由を通知する。人は、リリース線で直して昇格するか、リリース線の先頭の上で
  `git revert -m 1 <失敗した admin の merge>` を行う Pull Request を開き、merge してから昇格する
- **identity root の apply が、同じ apply で足した権限の反映の遅れで落ちたときは、revert を使わずに再実行する。**
  role や Bucket を足す変更は、apply-identity の inline policy を書いてから作るが、その書き込みが IAM の評価へ
  反映される前に作成が評価されると `AccessDenied` で落ちる（usecases/deployment-identity/README.md の検証方法）。
  失敗の段は `apply` なので revert のブランチが用意されて通知が来るが、その Pull Request は開かない。run の画面の
  「Re-run failed jobs」で再実行し（`admin` の先頭が同じ commit なら `refuse-stale` を通る）、緑になったら
  用意された `revert/apply-<run>` のブランチを消す。再実行も同じ `AccessDenied` で落ちるなら反映の遅れではないので、
  止まって通知の revert を使うかを判断する
- **判定は `revert-plan` が持ち、書き込みの token を持つのは `revert-push` だけである。** `revert-plan` は
  `contents: read` と `actions: read` で、範囲を一時の worktree で実際に revert して木の一致を確かめ、同じ名前の
  ブランチの有無も見る。`revert-push` は `contents: write` だけを持ち、道具を導入せず、決まった commit を `revert-plan` が確かめたのと
  同じ順で1回の `git revert` に渡し、`--force` を付けずに push する。token は gh の credential helper が
  `GH_TOKEN` から push の1回にだけ渡す。job の形は `make contents-write-lint` が、revert の範囲・順序・`-m 1` は
  `scripts/apply-revert` のテストが `revert-plan` の側で見る。push の入口（`apply-revert.mk`）は git と gh を
  決まった順に呼ぶだけで、テストを持たない（ADR-0702 決定25）
- **ブランチの名前は `branches.json` の `revert` の接頭辞と run の番号から決める**（`revert/apply-<run>`）。
  同じ run の再実行は同じ名前になり、同じ木のブランチが在れば push せずに通知だけを出す。宣言は `repo-settings` と
  `apply-revert` が同じ読み手（`scripts/lib/branchdecl`）で読み、接頭辞が無いか `lines` と重なれば、どちらも落ちる
- **`.github/workflows/` を戻す範囲は CI が push できない。** `GITHUB_TOKEN` は workflows の権限を持てない。
  通知が載せる `make apply-revert REVERT_HEAD=… REVERT_COMMITS='…' REVERT_BRANCH=…` を手元で
  そのまま実行すると、手元の資格情報で同じ revert を push する
- **後続の apply は止めない。** revert が merge される前に別の昇格が入っても、その apply は走る。apply は `admin` の
  先頭の木全体を当てるので、成功すれば Git と実環境は一致し、用意した revert は要らなくなる。失敗すれば次の
  revert が最後に成功した commit から計算し直され、前の revert を含む。止めたいときは、`admin` 宛の Pull Request を
  merge しない
- **通知は失敗の通知と別に届く。** `notify-revert` が critical の deploy の系統へ、Pull Request を開く URL か、
  手元のコマンドか、用意しなかった理由を、検出のモードで送る。失敗の通知（`notify-failure`）は revert の job を
  待たない。revert の対象でない失敗では送らない
- **root を足したら、その apply の job を revert の判定へ足す。** `revert-plan` の `needs`・`if:` の
  `needs.<job>.result == 'failure'`・step の `APPLY_REVERT_RESULTS`（job ごとの result・apply の step の結果・失敗の段）に
  足し、`notify-failure` の `needs` と、その job の成功を通知する job を足す。`APPLY_REVERT_WORKFLOW` は
  その workflow 自身のファイル名である。過不足は `make oidc-job-lint` が workflow ごとに落とす。最後に成功した
  commit は、名指したすべての apply の job が成功した run の commit になる。skipped の job（identity root の
  apply が失敗して待っていた workload root の job など）は戻す対象なしに数え、ほかの job の失敗で判定する。
  revert は commit 単位なので、片方の root だけが失敗しても、成功した側の変更も戻す
- 古い revert のブランチは自動では消えない。後の apply が成功したら、人が消す

保証しないこと:

- **revert の apply が成功すること。** revert が stateful な resource の削除を含めば `plan.stateful_protection` で
  落ちうる。Bucket Policy が CI の role を拒んだ場合（`docs/setup/bootstrap.md` の診断の節）も同じ理由で落ちる
- **`GITHUB_TOKEN` が `.github/workflows/` を変える push を拒むこと。** 権限の一覧に workflows が無いことまでは
  文書で確かめたが、拒否そのものは公式の文書に無い。拒まれなければ、`revert-push` が push するだけである
- **人が URL から開いた Pull Request で、必須検査が承認待ちにならずに走ること。** `GITHUB_TOKEN` が起こした
  イベントの run は承認を要するが、Pull Request を開くのは人である。この経路を通した実例はまだ無い
- **失敗した job の outputs が後続の job へ渡ること。** 渡らなければ apply の step の結果が空になり、`revert-plan`
  が失敗して通知へ出る。黙って働かなくはならない
- **apply の job を足した後の最初の run が失敗したときに、revert のブランチを用意すること。** 最後に成功した commit は、
  名指したすべての apply の job が成功した run から探すので、足した job が一度も成功していなければ戻す先が無く、
  用意しなかった理由を通知する。その run の失敗は、通知の後に人が直す
- **`contents: write` の token がタグと保護されていないブランチへ書けないこと。** 書けるのは `revert-push` の間だけで、
  走るのは `admin` に merge された木の `make ci-revert-push` だけである

## 結果コメント

Pull Request のコメントは、**検査が報告すべきことを持っているときにだけ作られる。** 通った検査が
1つずつコメントを残すと、誰も訊いていないことが並び、言うことのある1件が埋まる。

判定は `upsert-pr-comment` の `status` が運ぶ。コメントの作成を抑えるのは文字列 `success` だけで、
それ以外の値 —— 打ち切られた job が残す空文字を含めて —— はコメントを作る。

**沈黙は修正の報告にならない。** `success` が抑えるのは*作成*であって更新ではない。前の push で
落ちた検査は、自分の赤いコメントを緑の結果でその場に上書きする。読み手は、失敗が報告された場所で
それが解決したことを知る —— 不在に気づくことによってではなく。

**判定は肯定側から導く。** 手前のステップが `status` を出すならそれを渡し、綺麗な状態が件数や
フラグで表されるなら、その値そのものを検査する（`steps.<id>.outputs.count == '0' && 'success' || 'findings'`）。
所見の側を検査してはならない。差が出るのは**生成側のステップが走らなかったとき**である ——
出力は空になり、それは綺麗な値ではないので、検査は黙らずに報告する。逆に書くと、途中で終わった
run がすべて合格に見える。

## ジョブの打ち切り

job は判定に到達しないまま止まりうる —— timeout、cancel、ランナーの障害。そのとき Pull Request に
何が見えるかは、走っていた道具の性質ではなく、job とコメントステップの宣言の仕方から決まる。
**そしてここでの既定はすべて間違った側である。** `make actions-cutoff-lint` が下の規則を課す。

**`upsert-pr-comment` を呼ぶステップは、cancel の後でも到達可能でなければならない。**
Actions は、状態検査関数を含まない `if:` へ暗黙の `success() &&` を前置する。打ち切られた job は
コメントステップを skip し、Pull Request には何の痕跡も残らない —— 一方 `Fail if …` は通常
`always()` を持つので check は赤くなる。**理由の読めない赤は、どちらの半分よりも悪い。**
条件には `always()` か `cancelled()` が要る。`failure()` は資格を持たない —— cancel された job で
false になる。

**body ファイルの不在は、ステップの失敗ではなく打ち切りとして報告する。** 早くに打ち切られた job は
ファイルを書くステップまで到達しないので、不在はまさにコメントが生き延びるべき場合の通常の形である。
`upsert-pr-comment` は打ち切りの通知を出し、呼び出し側の見出しを差し替える —— job が走らなかったと
述べる本文を、呼び出し側が設定したどの題も説明できない。

**不在は検査の半分でしかないので、呼び出し側は打ち切り用の見出しも渡す。** 多くの検査ステップは
出力を `tee` で body ファイルへ流し、`title` を終了コードから後で設定する。検査の途中で打ち切られた
job は**書きかけのファイル**を残し、action はそれを完成したものと区別できない。呼び出し側が
`${{ steps.<id>.outputs.title || '## ⚠️ <check>: CUT OFF (no result produced)' }}` でもう半分を運ぶ。
GitHub の式の罠に注意 —— `cond && '' || X` は常に `X` になる。空文字が falsy なので、見出しは
truthy 側へ置く。

**すべての job が `timeout-minutes` を持つ。** 無ければ GitHub の既定 360 分まで走り、1つのハングが
ランナーを6時間押さえる。値は実測の最大 × 3 を 5 分単位へ切り上げ、下限 10 分。完了した run が
まだ無い job は 15 分。

| job | 分 | 式から外れる理由 |
| --- | --- | --- |
| `go-test.yaml:go-test` | 20 | 実測 約5分 |
| `terraform-gates.yaml:tf-validate-test` | 45 | 実測 約15分。15 分で打ち切られた run があり、その所要は実測に含まない |
| `terraform-gates.yaml:tf-policy-rego`、`terraform-gates.yaml:tf-policy-plan` | 45 | Rego のテストと plan を1つの job で走らせていたときの実測 約14分 |
| `terraform-gates.yaml:tf-policy` | 15 | 完了した run がまだ無い（shard の報告を集めるだけの job） |
| `terraform-gates.yaml:tf-lint` | 15 | 実測 約4分 |
| `terraform-gates.yaml:tf-fmt-check`、`terraform-gates.yaml:infra-code-gate` | 10 | 実測 3分未満 |
| `notify.yaml:notify`、`tool-outdated-report.yaml:report`、`partitions-drift-report.yaml:report` | 15 | 実測できる完了 run が無い |
| `md-lint.yaml:adr-lint`、`md-lint.yaml:skill-lint`、`md-lint.yaml:ref-record-lint`、`go-test.yaml:test-mapping` | 15 | 同上（新設） |
| `go-lint.yaml:go-lint`、`go-lint.yaml:go-fmt-check` | 15 | 同上（新設） |
| `deploy-gate.yaml:detect-infra-code`、`terraform-plan.yaml:detect-infra-code`、`terraform-apply.yaml:apply-infra-code-gate`、`terraform-apply.yaml:apply-resource-order-check`、`terraform-apply.yaml:apply-layer-check`、`terraform-apply.yaml:apply-root-check` | 15 | 同上（新設） |
| `terraform-unlock.yaml` の3 job | 15 | 同上（新設）。apply の job と違い terraform を呼ばない |
| `terraform-apply.yaml:revert-plan`、`terraform-apply.yaml:revert-push` | 15 | 同上（新設）。terraform を呼ばない |
| `deploy-gate.yaml` の plan の2 job、`terraform-plan.yaml` の plan の2 job、`terraform-apply.yaml` の apply の2 job、`terraform-drift.yaml` の drift の2 job | 30 | AWS の API を呼ぶ。role の session（3600 秒）より短く置く |
| `terraform-{plan,apply,unlock,lock-hold}-<env>.yaml`・`deploy-gate.yaml`・`terraform-drift.yaml` のメンバーアカウントの env の job | admin の同じ役割の job と同じ | 同上 |
| `terraform-test-sandbox.yaml:test-sandbox-state-backend` | 45 | 実測 約4分。打ち切られると destroy まで届かず複製が残るので、式より長く、検証の role の session（3600 秒）より短く置く |
| `terraform-test-sandbox.yaml:test-sandbox-audit-evidence` | 55 | 実測できる完了 run が無い（新設）。書き手の trail の配信を30秒おきに40回まで読む（待ちは合わせて19分30秒と、読み取りの時間）。打ち切られると destroy まで届かず複製が残るので、待ちに apply と destroy の分を足し、検証の role の session（3600 秒）より短く置く |
| `terraform-test-sandbox.yaml:test-sandbox-private-aws-access` | 45 | 完了 run の実測が無い。帯域外の関連付けの段の読み直し（最長5分）と、subnet の追加と取り外し、その戻しに伴う ENI の作成と削除の待ちを含む。打ち切られると destroy まで届かず複製が残るので、検証の role の session（3600 秒）より短く置く |
| `terraform-test-sandbox.yaml:test-sandbox-image-registry` | 45 | 完了 run の実測が無い（新設）。destroy の後に、鍵の grant の廃止を15秒おきに10回まで読む（待ちは合わせて2分15秒）。打ち切られると destroy まで届かず複製が残るので、ほかの検証の job と同じに置き、検証の role の session（3600 秒）より短くする |
| `terraform-test-sandbox.yaml:test-sandbox-security-tooling` | 45 | 完了 run の実測が無い（新設）。検証の中身は待たずに読み取りを6回打つだけで、時間の多くは2つの鍵と、rule・queue・Topic・alarm の作成と破棄である。打ち切られると destroy まで届かず複製が残るので、ほかの検証の job と同じに置き、検証の role の session（3600 秒）より短くする |
| `terraform-test-sandbox.yaml:cleanup-sandbox-state-backend` | 30 | 削除を含む完了 run の実測が無い。aws-nuke の削除の待ち（周ごとに5秒、待つ周は 36 周で打ち切り、失敗の打ち切りまで約3周）と削除の後の照合の読み直し（最長 50 秒）を含む。掃除の role の session（3600 秒）より短く置く |
| `terraform-drift.yaml:drift-target-admin`、`terraform-drift.yaml:drift-infra-code-gate-admin`、`terraform-drift.yaml:report`、`terraform-drift.yaml:mark-report` | 15 | 実測できる完了 run が無い（新設） |
| `sonarcloud.yaml` の2 job、`sample-remove-check.yaml:sample-remove-check` | 15 | 同上（新設） <!-- sample:line --> |
| `checkov.yaml:checkov`、`kics.yaml:kics`、`semgrep.yaml:semgrep`、`trivy-secret.yaml:trivy-secret` | 15 | 実測できる完了 run が無い（新設） |
| `secret-scan.yaml` | 15 | 実測は Pull Request のみ。週次（`secret-scan-schedule.yaml` が呼ぶ）は履歴全体を走査し、完了 run が無い |
| `hygiene.yaml` の2 job、`scorecard.yaml:scorecard` | 15 | 実測できる完了 run が無い（新設） |
| `repo-settings.yaml:repo-settings-check`、`deploy-gate.yaml:deploy-source-check` | 15 | 同上（新設） |
| `api-budget.yaml:api-budget` | 15 | 同上（新設） |

限界に触れ始めた job は実測を追い越している。数字を小突かず、測り直して式を当て直す。
再利用可能 workflow を呼ぶ job は `timeout-minutes` を持てない（キーが無効）ので、検査は除外し、
上限は呼ばれる側の job が持つ。

3つの規則が1つの検査に同居しているのは、これが3つの方針ではないからである —— 上限の無い job が
打ち切りを生み、2つのコメント規則がそれを読めるものにする。どれか1つだけ直しても Pull Request は
何も良くならない。

## 通知の起動条件

通知は受け手ごとに5つの系統に分かれる。deploy の3つは、環境の役割（`docs/v1.0-plan/scope.md` 第10節）で分ける。

| 系統 | 送るもの |
| --- | --- |
| セキュリティ | 走査の定期実行（`govulncheck-schedule.yaml`・`secret-scan-schedule.yaml`・`trivy-fs-schedule.yaml`・`trivy-secret-schedule.yaml`・`zizmor-schedule.yaml`）と `scorecard.yaml` の失敗と検出 |
| critical の deploy | 管理アカウント（admin）・security・log-archive と本番（prd）の apply の成功と失敗と、drift の検出の変化と失敗 |
| promotion の deploy | 本番へ上がる途中の段（dev・stg）の apply の成功と失敗。drift は env を問わず critical へ送る |
| validation の deploy | 検証の器（sandbox）の apply の成功と失敗と、検証の job と掃除の job（`terraform-test-sandbox.yaml`）の失敗 |
| 保守 | 上流の報告（`partitions-drift-report.yaml`）の失敗 |

critical は、壊れると他の環境へ響く環境である。本番は利用者へ、管理アカウントは state backend と CI の
role を通じて、security と log-archive は組織全体の検出と監査の証跡を通じて、すべての環境へ響く。env を足すときは、その役割に合う系統へ割り当てる。

系統ごとの secret の名前と、`notify.yaml` を呼ぶ job の系統は
[`.github/notify-channels.toml`](../notify-channels.toml) が宣言する。`make notify-channel-lint`（`make actions-lint`
に含まれる）が、`notify.yaml` を呼ぶすべての job がその系統の secret を渡していることを確かめ、宣言に無い
呼び出しと、呼び出しの無い宣言を落とす。

- **系統は、呼び出し側が `notify.yaml` の `slack-webhook-url` へ渡す secret で選ぶ。** Incoming Webhook は
  URL ごとに宛先のチャンネルが決まるので、`notify.yaml` の secret の入力は1つである。通知の job は
  environment を持たないので、secret はリポジトリの secret である
- **secret が未設定の系統は、notice を出して配信を省く。別の系統へ代わりに送らない** —— `notify.yaml` は
  代わりの宛先を持たず、critical の通知が別の系統の宛先へ届く取り違えは起きない
- **deploy は成功も通知する。走査は成功を通知しない** —— deploy の成功は何がいつ適用されたかの記録であり、
  走査の成功は何も起きなかったことの報告にすぎない。変更の無い apply も成功として通知し、plan の件数の行
  （`No changes.` か `Plan: …`）を載せて変更の有無を見分けられるようにする。件数の行は apply の job の
  outputs で渡り、terraform の出力は含まない

走査の定期実行（週次）は、検査の workflow `<x>.yaml` を `workflow_call` で呼ぶ `<x>-schedule.yaml` が持つ。検査の
workflow は通知を持たず、`<x>-schedule.yaml` が、呼んだ job の結果（呼ばれた workflow が job ごとの status を出力する
ならそれ、空なら呼んだ job 全体の result）が `failure` または `cancelled` のとき、schedule の起動に限って
`notify.yaml` を呼ぶ。Pull Request の失敗は作者に見えている。**スケジュールの失敗は誰にも見えない** —— それが
通知の存在理由である。`cancelled` を含めるのは、timeout やランナー障害で殺された job が `failure`
ではなくそちらを報告するため。

報告のみの走査は所見があっても job が緑のままなので、failure モードは決して発火しない。それらは
検出モードで `notify.yaml` を呼び、実行者・ref・commit と所見そのものを名指しする。どのモードも
webhook の secret が未設定なら配信を省いて run を緑のままにする —— 作られたばかりのリポジトリが、
送れない通知で落とされることはない。

どの起動条件で検出通知を出すかは、正しい受け手が誰かから決まる。脆弱性の走査ではスケジュール実行
だけである。Pull Request では所見は既に、それを持ち込んだ作者宛のコメントに在る。**週次の所見は、
止まっているコードに対して新しく公開された勧告であり、放っておくと誰にも届かない。**

| workflow | 発火条件 | 起動 |
| --- | --- | --- |
| `trivy-fs-schedule.yaml` | 修正版のある CRITICAL / HIGH / MEDIUM | schedule |
| `govulncheck-schedule.yaml` | 運用機構（`scripts/`）の Go のコードの呼び出し経路が届く既知脆弱性 | schedule |

`tool-outdated-report.yaml` は `notify.yaml` を呼ばず、宣言より新しい版が上流に在ることを issue へ書く。
`partitions-drift-report.yaml` は、写しと上流のずれと、上流と比べられなかったことを issue へ書き、比べられなかった回は
job も落とす。issue へ書く前の段（setup・egress・checkout）で落ちた回は issue に現れないので、スケジュールの失敗を
保守の系統へ通知する。

`terraform-drift.yaml` は、drift の集合が前回の issue の印と変わったときに検出のモードで、失敗・取り消し・未確定のときに
failure モードで、critical の deploy の系統へ送る（「drift の job」）。印は検出の通知が届いた後にだけ今回の値にするので、
届かなかった通知は次の回にもう一度送られる。drift は管理アカウントの実態が Git からずれたことで、
apply の失敗と同じ受け手が直す。

`terraform-apply.yaml` は push で起動するが、スケジュールと同じ理由で failure モードを持つ —— merge の後の
失敗は誰にも見えず、merge したのに apply されない状態を黙って作る。検出・順序の検査・層の検査の job が落ちると
apply の job は `skipped` で終わるので、検査と apply のどの job の `failure` / `cancelled` でも通知する。通知が名指す
job は、workload root の apply が失敗か取り消しならそれ、次に identity root の apply が走ったならそれ、どちらも走らなければ
成功しなかった検査の job（検出の job を先に見る）である。
apply の job が `success` で終わったときは、apply の job ごとの `notify-success-<env>-<root>` が成功のモードで通知する。revert の結果は
`notify-revert` が検出のモードで別に送る（「apply の失敗の revert」）。`terraform-unlock.yaml` は
通知を持たない —— 人が起動し、結果を画面で見ている。

秘密の走査（gitleaks / trufflehog / Trivy secret）と `zizmor`（high）は所見で job を落とすので、
failure モードが既に届けている。`scorecard.yaml` は failure モードだけを持つ —— 所見の届け先は
code scanning の alert である。`trivy-license` は誰もまだ問題だと合意していないライセンスを報告するため、
意図的に繋いでいない。

## Go のクールダウン

Go には `min-release-age` に相当するものが無い。`go get` に「新しすぎる版を拒む」と言わせる手段は
存在しない。これが道具とゲートの関係を反転させる —— pnpm は解決時に拒むので resolver がゲートだが、
ここでは**検査がゲートそのもの**であり、報告だけに留めると窓はどこにも存在しなくなる。

`go-cooldown.yaml` は Pull Request でゲートし、対象は変更が追加・更新した require だけである。
`go.mod` に既に在るものは据え置かれ、窓はこれから先に効く —— 継承した状態にすべてのブランチを
人質に取らせない。落とすのは**直接**の require だけ。間接の版は MVS が選び、直接依存自身の下限より
上に置かれうる。そこを下げることは Pull Request にできないので、落とせば手当のできない赤になる。

窓は **7日**（`scripts/go-cooldown/main.go` の `defaultWindowDays`）。Go module は install script を
持たない —— `go mod download` は何も実行しない —— ので、公開直後の版が install 時に機械を取る類は
存在しない。窓が買うのは、悪意あるコードがビルドされ出荷されるまでの時間である。

緊急の迂回は [`go-cooldown-bypass.toml`](../go-cooldown-bypass.toml) が持ち、全エントリが期限を持つ
（[ADR-0702](../../docs/adr/0702-repository-operations-substrate.md) 決定18）。期限は `go.mod` が
変わらなくても訪れる。**だからスケジュール実行が要る** —— Pull Request の gate が落とすバイパスの違反は、
変更が触れた require に掛かるエントリと、変更が足すか書き換えたエントリのものに限る。日付が進んだだけの
期限切れで全 Pull Request を落とさないためである（[ADR-0603](../../docs/adr/0603-branch-protection-and-required-checks.md)
決定11）。それを落とすのはスケジュール実行の audit である。

## ランナーの封じ込め

このディレクトリのすべての job は、最初の step で `bullfrogsec/bullfrog` を `egress-policy: block`・
`dns-policy: allowed-domains-only`・`enable-sudo: false` で、自分の `allowed-domains` とともに開始する。
最初の step（`id: harden-runner`、`continue-on-error: true`）が落ちたときだけ、2番目の step（回復）が
準備をし、同じ設定の3番目の step（`id: harden-runner-retry`）がやり直す。3番目が落ちれば job は落ちる。
bullfrog は agent の取得とパッケージの導入を再試行せず、配布元の一時的なエラーで必須の job を落とすためである。
回復は次を行う。

- `apt-get update` を上限つきで走らせる。bullfrog は `apt-get update` をせずに `apt-get install` するので、
  索引に無いパッケージは何度やり直しても入らない
- apt の取得元の一覧（`/etc/apt/apt-mirrors.txt`）へ、一覧に無い別のクラウドの公式のミラーを最優先で加える。
  runner の一覧のミラーがそろって .deb を返さない障害（2026-12-01 の AWS 上の runner）に備える。取った .deb は
  apt が索引の hash と照合する
- bullfrog が取る版の agent が取れるかを、間を広げて確かめる。取れた後に再試行へ進む。取ったものは書きも
  実行もしない

回復の step は `continue-on-error: true` と `timeout-minutes: 2` を持ち、失敗しても止まっても再試行へ進む。
job を落とすかは再試行が決める。本文の字面と理由は `scripts/lib/harden` が持つ。
再試行が成功するのは、agent が準備の印（`/var/run/bullfrog/agent-ready`）を書いたときだけである。本体が
agent を起動した後で落ちた場合、回復は sudo が無いことを見て何もせずに終わり、再試行は sudo を外された後の導入で落ちうる —— 安全側に落ちるが、
遅れて起動した agent の印で成功する経路は失う。どちらでも、通信制限の無いまま job が進むことはない
（v0.11.1 の `action/src/main.ts` で確かめた。版を上げる Pull Request は確かめ直す。ADR-0702 決定23）。

**status の関数（`always()`・`failure()`・`cancelled()`）を持つ step は、bullfrog の成功を条件の先頭に持つ。**
status の関数は暗黙の `success()` を外すので、本体と再試行が2つとも落ちた job でも走り、そのとき通信制限は
無い。`if:` は `(steps.harden-runner.outcome == 'success' || steps.harden-runner-retry.outcome == 'success') && always()` のように、この条件と `&&` で始め、その後ろで `||` を使うなら括弧で囲む
（`&&` より弱く結ぶので、先頭の条件を迂回する）。`make egress-check` がこの形を求め、`make egress-apply` は
書き換えない（式は人が書く）。status の関数は step の `if:` の式の中にだけ書く —— `- if:` の書き出し、引用符で囲んだキー、
フロースタイル、`run:` の中に現れると、読めない形として落ちる。YAML のアンカーとエイリアスも同じ理由で使わない。job の `if:` は別の job を決めるもので、その job の bullfrog が守るので対象外である。
外向きの接続と名前解決を一覧に照らし、それ以外を拒む —— 侵害された action や道具のダウンロードが、
その job に用の無い宛先へ持ち出せない。sudo を外すのは、sudo が残る job では step の中から通信制限
そのものを外せるからである。決定と受け入れた限界は [ADR-0702](../../docs/adr/0702-repository-operations-substrate.md)
決定20-23 が持つ。

このステップは**すべての job にインラインで置かれる。これは好みではなく制約である。**
ローカルの composite action（`uses: ./.github/actions/*`）はリポジトリを checkout して初めて解決され、
bullfrog は checkout の**前**に走らなければならない —— checkout 自体が外向きの呼び出しであり、
それを守ることが目的だからである。括り出すと、塞ぐために置いた窓が開く。

**固定されていないのは一覧の出所の方である。** [`.github/egress.toml`](../egress.toml) が SSOT で、
`make egress-apply` が各 job の先頭の3つの step を本体の `uses:` を写して丸ごと書き、`make egress-check` がずれで
落ちる。bullfrog の step が `name` / `id` / `continue-on-error` / `if` / `uses` / `with` 以外のキーを持つこと、3つの step が
job の先頭に並んでいないこと、本体と再試行の間が生成した回復の step と一字一句同じでないこと（`make egress-apply` は、生成した `name:` を持つ旧い字面の回復を書き直す）、steps を持つ job に bullfrog が無いこと、steps を読み取れない job（`steps:` は4桁、step は
6桁のハイフンで始める）も、同じ検査が拒む。拒む条件の一覧は
[`scripts/README.md`](../../scripts/README.md) の `egress/` の行が持つ。

**job は宛先ではなく能力のクラスを宣言する。** job が何に到達するかは、その job が*何をするか*から
決まり、job 自身の素性からは決まらない —— 実行は `make` から docker、コンテナ内の `mise` へ降りるので、
必要な宛先は YAML から見えない。

| クラス | 宛先 | 当たるもの |
| --- | --- | --- |
| `base` | GitHub API / web / codeload、`objects` / `raw` / `release-assets.githubusercontent.com`、`*.actions.githubusercontent.com`、結果と cache の置き場のうち bullfrog の agent が既定で許さない番号の `productionresultssa<N>.blob.core.windows.net`（足し方は宣言のコメント）。IP は `127.0.0.100`（理由と外す条件は宣言のコメント。IP はドメインの判定を経ずに通すので、宣言の検査が `127.0.0.0/8` の外を拒む） | **すべての job に暗黙に適用される。** `classes` に書かない |
| `mise` | mise 自身の配布元と、`mise.toml` が解決するすべての backend —— aqua / GitHub releases、Go の toolchain と module proxy、node の配布元、npm レジストリ（npm の道具を lockfile から入れる pnpm と、`npm:` の宣言の公開時刻を引く tool-cooldown が使う）、Terraform Registry（provider の公開時刻と一覧を引く tool-cooldown の job が `extra` で足す）、および Sigstore（mise が artifact attestation を検証する） | 道具を導入するすべての job。`setup-go` で Go を入れて `scripts/` の道具を建てる gate・線の検証・`deploy-source-check` の job も、このクラスを宣言する |
| `go` | mise が Go の版の一覧を引く先、Go の toolchain の配布元、module proxy（`mise` の部分集合） | Go だけを入れて `scripts/` の道具をビルドし、他の道具を入れない job（Checkov / KICS / Semgrep） |
| `terraform` | Terraform Registry と provider の配布元 | Terraform を実行する job（[ADR-0205](../../docs/adr/0205-module-dependency-policy.md) により外部 module は引かない） |
| `trivy` | 脆弱性 DB と checks バンドルの OCI の配布元 | Trivy を実行する job |
| `docker-hub` | Docker Hub の registry・認証・layer の配布元（R2 と S3 は Docker Hub の Bucket のホストだけ） | 上流のイメージで道具を実行する job（Checkov / KICS / Semgrep）、docker/tools のイメージを組む job（Versions Check） |
| `deps-dev` | deps.dev（パッケージの供給網の情報） | 依存を評価する job（Dependency Review、Scorecard） |
| `aws-state` | STS・S3 の endpoint（region と wildcard の理由は宣言のコメント） | OIDC で role を assume し、state の Bucket に触れる job（lock の解除の job） |
| `aws` | `aws-state` に加えて IAM・KMS・S3 Control の endpoint | Terraform で AWS の API を呼ぶ job |
| `aws-notify` | `aws` に加えて SNS・EventBridge Scheduler・Chatbot の endpoint | 通知の構成物を持つ workload root を Terraform で扱う job |
| `aws-governance` | `aws` に加えて GuardDuty・Inspector・Security Hub・Macie（`default-regions` の集合の各 region）と CloudTrail の endpoint | 委任管理者の指定を持つ identity root を Terraform で扱う job（identity root の plan・apply・lock を残す job） |
| `aws-cost` | `aws` に加えて Budgets・Cost Explorer の endpoint | 費用の監視の構成物を持つ workload root を Terraform で扱う job |
| `aws-audit` | `aws` に加えて CloudWatch Logs・monitoring の endpoint | 証跡の保管庫を持つ workload root を Terraform で扱う job |
| `aws-trail` | `aws` に加えて CloudWatch Logs・monitoring・CloudTrail・EventBridge・SQS の endpoint と、GuardDuty と Macie（`used-regions` の各 region）の endpoint | 組織の trail と、それを受ける Log Group と、GuardDuty の finding の通知の rule と dead-letter queue と、GuardDuty の finding の書き出し先と、Macie の組織の設定と security の session を持つ workload root（security）を Terraform で扱う job |
| `aws-baseline` | `aws` に加えて IAM Access Analyzer・EC2・EMR・SSM（`default-regions` の集合の各 region）と Config・ECR の API（`used-regions` の各 region）と Account の endpoint | アカウントとリージョンの安全側の設定（account-baseline）を持つ workload root を Terraform で扱う job |

1つの job に固有のものは、その job の `extra` へ置く —— 走査のデータ源、通知先の `hooks.slack.com`。
2つ目の job の `extra` に現れた宛先は、クラスへ移す。

**クラスは意図的に粗い。** 細かく割れば allowlist は締まるが、分類の判断が増える。**そして間違った
クラスに置かれた job こそ、この仕組みが取り除こうとしている失敗である。** 必要より少し広いクラスも、
その外側はすべて拒む。

宛先はポートを付けないドメイン名で書く。bullfrog は port で絞らないので、ポート付きは宣言の検査が
拒む。`*.example.com` は apex を含まない。宛先を足すには `.github/egress.toml` を編集し（能力から
導かれるならクラスへ、そうでなければ job の `extra` へ）、`make egress-apply` を実行して生成された
`with:` を commit する。インラインの `with:` を手で編集しない —— `make egress-check` が拒む。

**Terraform を実行する job の AWS の宛先は、Terraform の設定から突き合わせる。** 宣言の `root` が
CI の実行する root とそれを実行する job を、`type` が resource / data source の型の呼ぶ宛先を持つ。
`make egress-check` は root から相対パスの module を辿って型を集め、どの `type` にも当たらない型と、
`type` の宛先を持たない job と、`type` の宛先を許すのにどの root にも名指されていない job で落ちる。
job が実際に実行する root は、job が呼ぶ CI の入口 `make ci-<種別>-*`（種別は `scripts/lib/cientry` の登録簿の種別）を
`.makefiles/terraform/operation/ci.mk` の呼び出しの引数から読み（配置は ADR-0604 決定5）、`root` の名指しと食い違えば落ちる。
`type` の宛先を求めるのは、その root で Terraform を実行する種別（登録簿の `Terraform`）の入口を呼ぶ job だけである ——
Terraform を実行しない種別の入口だけを呼ぶ job には求めない。区別は呼ぶ入口から導くので、lock の解除の job が
Terraform を実行する種別の入口も呼べば、その job は型の宛先を求められる。root を名指す job のどれも Terraform を
実行する種別の入口を呼ばなければ落ちる。region を含む
`type` の宛先の region の集合が、その `type` に当たる型のブロックを置く region の集合（ブロックの `region`
引数のリテラル。持たないブロックは、辿る aws の provider のただ 1 つの `region`）と一致しなければ落ち、
ブロックの `region` 引数（`action` は `config` の中）が region の形のリテラルでなくても、`action` の `region` を
読めない形（`config` の外の `region`、2 つ以上の `config`、dynamic の `config`）でも落ちる。`region = each.key` だけは、
ブロックの `for_each` を module の呼び出しの文脈で解いた集合の各 region として読み、解けない形・空の集合・region の形でない
要素で落ちる（解ける形は `scripts/README.md` の `egress/` の行）。region の集合の宛先は、宣言の `region_set` の集合と
宛先の `{<set>}` で書く（`[region_set.<name>]` の `regions = ["us-east-1", ...]` と、宛先の `"ec2.{<name>}.amazonaws.com"`。
1つの宛先に `{}` は1つで、どの宛先も使わない集合は落ちる）。`usecases/*/reference` の root も辿り、ブロックの `region` を解けなければ落ちる（宛先は求めない）。
AWS が region を固定した global のサービスの宛先は、`scripts/egress` の閉じた一覧が突き合わせから外す。job の外（`jobs:` より前の `env:` など）に入口の名前が在っても落ちる。
新しい AWS のサービスの型を足す変更は、その `type` と、クラスへの宛先の追加を同じ変更に含める。
Terraform を実行する job を足す変更は、その root の `root` の宣言を同じ変更に含める。接頭辞の `type` は、
当たる型がすべて同じ宛先を呼ぶと言える範囲に限る —— 同じサービス名の下で別の endpoint を呼ぶ型
（S3 の directory bucket など）は、型名で別に宣言する。宛先が欠けると、Provider は遮断された呼び出しを再試行し続け、
job は理由を出さずに時間切れになる —— plan が通っても apply で初めて呼ぶ API があるので、plan の
成功はこの欠落を示さない。backend や資格情報の交換のように型を経ない呼び出し、`ci.mk` の入口を経ずに
terraform を実行する job、workflow の行に現れない入口の呼び出し（composite action の中など）は、
この突き合わせの外にある。

塞がれた宛先は、run の job summary に bullfrog が出す接続ごとの判定の表に現れる。job のログからは
理由の見えない失敗に当たったとき読むのはそこで、直し方はクラスか `extra` を広げることであって、
`audit` へ落とすことではない。

## ランナーの版

`runs-on:` が名指しする label は [`.github/runners-pin.toml`](../runners-pin.toml) が SSOT で、
`make pin-runners-apply` が各 workflow へ書き込み、`make pin-runners-check` がずれで落ちる。
label を手で書き換えない —— check が拒む。

**何を固定し何を固定しないかは [ADR-0505](../../docs/adr/0505-ci-runner-label-pinning.md) が所有する。**
止まるのは OS の版が入れ替わることだけで、同じ label の下でのイメージ更新は止まらない。

## 共有 composite action

再利用する composite action は [`.github/actions/`](../actions/) に置く。

| action | 役割 |
| --- | --- |
| `setup-mise` | digest を検証してから pin された mise を導入し、呼び出し側が名指しした道具を入れる |
| `go-modules` | `scripts/go.sum` を鍵に Go のモジュールの cache を復元し、再試行つきで取得して検証し、外れたときだけ保存する |
| `upsert-pr-comment` | マーカーによる PR コメントの upsert（既存を検出 → 更新 / 作成）。`status: success` は既存を更新するが新規は作らない |
| `notify-detail` | 走査の Markdown 要約を所見の行だけへ削る。検出通知が、PR コメント向けの散文を運ばずに所見を名指しできる |
| `upsert-report-issue` | 定期の報告を、title を同一性の鍵にした1件の issue へ書く。呼び出し側が `open`（作成・更新）・`close`・`keep`（何もしない）を選ぶ |

### mise の導入

mise を要する workflow は [`setup-mise`](../actions/setup-mise/action.yaml) を使う。action は pin された
mise のバイナリをリトライ付きでファイルへ落とし、版と digest でキャッシュし、実行の前に毎回 SHA256 を
検証する。**復元されたというだけでキャッシュを信用しない** —— 不一致は捨てて取り直し、2度目の
不一致で job を落とす。

道具の版は [`mise.toml`](../../mise.toml) に残る。呼び出し側が渡すのは、必要な道具の指定だけである。
action は道具を `MISE_LOCKED` で [`mise.lock`](../../mise.lock) の取得元と照合値からだけ入れ、版と取得元を
GitHub API に問い合わせない —— 問い合わせると、並ぶ Pull Request の CI が `GITHUB_TOKEN` の API の上限を
分け合い、上限に当たった job が落ちる（ADR-0503 決定2）。lock に無い道具と宣言と違う版は入れずに落ちる。
取得物が照合で落ちたときは、間を広げて最大4回試す。照合は試すたびに効く。 <!-- mise 2026.12.0 で削除: #694 -->
版を変えたら `make mise-lock` で lock を書き直す。lock と宣言のずれは `make versions-check` が落とす。
`make actions-mise-pin-lint` が、action の版・digest・キャッシュキーの三点の不一致を拒む。mise 自身を
更新するときは、`mise.toml` の `min_version` を上げて `make pin-mise-resolve` を走らせる —— action と
`docker/tools/Dockerfile` の版と照合値を書き、宣言とのずれは `make pin-mise-check` が落とす。

### Go のモジュールの取得

`scripts/` の Go の道具を建てる job は、make より前に [`go-modules`](../actions/go-modules/action.yaml) を通る。
mise で Go を入れる job は、`setup-mise` が `tools` に `go` を語として含むときにそれを呼ぶので、workflow には
書かない。`actions/setup-go` を使う job は、その直後に `cache: "false"` で呼ぶ —— cache は setup-go が持つ。

action は次の順に進む。

1. `scripts/go.sum` の hash を鍵に、module の cache を復元する。`restore-keys` は持たない —— Go は module を
   消さないので、近い鍵から復元して保存すると、`go.sum` が変わるたびに cache が膨らむ
2. `go -C scripts mod download` を、間を空けて最大4回試し、すべて落ちたら job を落とす。proxy.golang.org の
   一時エラーを吸収するためで、download は cache に在る module も `go.sum` と突き合わせる
3. `go -C scripts mod verify` で、cache の zip と展開先が download の時点から書き換わっていないことを見る。
   verify は `go.sum` を読まないので、2 の後でなければ連鎖が閉じない
4. 復元が外れたときだけ保存する。保存は make より前に行い、job のコードが触れた後の内容を保存しない

base の commit を checkout する job（`deploy-gate.yaml` の `deploy-source-check` と、sandbox の apply の出所の検査の
job と判定の job）は、その木に action が在るとは限らない。これらの job だけは 2 と同じ再試行を inline の `run:` で
持つ。env の名前と値と本文が action と同じであることは検査が見る。出所の検査の job と判定の job の `run:` を閉じた
集合に限る検査も、この step だけはちょうど同じときに認める（`scripts/lib/gomodules`）。`make go-modules-lint` が、action の順と
中身、`setup-mise` からの呼び出し、`actions/setup-go` を使う job の呼び出しと、この例外の形を見る。

### キャッシュの安全性

キャッシュはブランチ単位である —— run が復元するのは自分の ref のものと既定ブランチのものだけ ——
ので、Pull Request の run が、後の `release/*` の push が復元するキャッシュを書くことはできない。
だから通常の CI ではキャッシュを有効にしたままにする。

汚染が可能になるのは、**信用できない PR のコードが信用された scope で実行され、その間にキャッシュが
保存されるとき**である。`pull_request_target` と `workflow_run` は base ref の scope で走るので、そこで
PR の head を checkout する workflow は、特権のある run が読む場所にキャッシュを残す。この2つを
組み合わせない。信用できないコードを扱う workflow はキャッシュを切る。

復元したキャッシュは、固定値と突き合わせてから使う（ADR-0103 決定11）。mise のバイナリは digest で、Go の
module は `go.sum` で突き合わせる（[Go のモジュールの取得](#go-のモジュールの取得)）。

### PR コメントのフェンス

**攻撃者が内容を左右できるテキストを囲むフェンスは、そのテキストから長さを決める。固定しない。**
`upsert-pr-comment` は本文中で最長のバッククォート連続より1つ長いフェンスを計算するが、それは
`details-summary` を渡した経路でのみである。その入力が無ければ本文は素通しになる —— 呼び出し側の
いくつかは、描画されることを意図した Markdown（見出し・表・自前の `<details>`）を書くからである。

素通しの経路で本文の一部を自分でフェンスする呼び出し側は、そのフェンスを自分で所有する。固定の
3連バッククォートは、ソース行を再現する本文なら何でも閉じられる —— Pull Request の作者が書いた
ファイルを引用する linter は、3連バッククォートをブロックの内側へ落とし、以降が bot の名前で
生きた Markdown として描画される。

**同じ規則がインラインのコードスパンにも掛かる。**長さ1のフェンスに過ぎないためである。path が
効く場合で、保持できないバイトは NUL と `/` だけなので、バッククォート・`@`・リンク記法はすべて
使える。呼び出し側は、リポジトリ由来の path をスパンにも裸の Markdown にも置かず、一覧そのものから
取った長さで一覧全体をフェンスする。

呼び出し側は本文を action の `max-length` 未満に保つ必要もある。**これはフェンスの付与より前に
適用される** —— そこで切られた本文は閉じフェンスを失う。

`make pr-comment-fence-lint` は機械的に判定できる部分を見るが、本文が攻撃者由来かどうかは判定できない。
**規則の方が linter より広い。**

## 補足

- **PR へコメントする job に secret を渡さない。** secret のマスクが覆うのは、ランナーが job の出力を
  ログへ取り込む経路だけである。ステップが `tee` でファイルへ書いたバイトはそこを通らず、
  `upsert-pr-comment` は本文をまさにそのファイルから読む。ログでマスクされて見えた値が、公開された
  コメントへ生のまま着地する。`make pr-comment-secret-lint` が、この action を使う job へ
  `GITHUB_TOKEN` 以外が渡されたときに落ちる。検査は直接の `secrets` 参照だけを読むので、
  `needs.<job>.outputs` 経由なら迂回できる —— **保つのは linter ではなく規則である。**
- **`upsert-pr-comment` は自分のコメントを、bot の作者と先頭のマーカーで突き合わせる。** 公開リポジトリ
  では誰でもマーカーを持つコメントを投稿でき、ここの workflow はすべて同じ bot でコメントするので、
  マーカーも作者も単独ではコメントを識別しない。action が書いた本文は必ずマーカーで始まり、
  仕込まれたものはそうならない。`github-token` は bot として投稿するトークンでなければならない ——
  PAT はユーザとして投稿し、その コメントを action は決して見つけられず、毎回新しいコメントを残す。
- **`run:` の本文へ補間された式はコードであり、それを見るのは zizmor だけである。** `${{ }}` は
  シェルが何かを解釈する前に置換されるので、引用符の無い `github.event.*` はコマンドを終わらせて
  攻撃者のものを始める。shellcheck 系のゲートはこれに構造的に盲目である（理由は
  [`scripts/README.md`](../../scripts/README.md) の `actions-shellcheck` の行）。式を `env:` へ束ね、
  シェルでは `"$VAR"` として読む —— 値はそこへデータとして届く。
- zizmor の audit への例外は `.github/zizmor.yml` に置く。`ignore` はファイル単位であり、同じ audit に
  当たる**新しい** workflow は落ちる。エントリは恒久の allowlist として残さず、元の所見が直った時点で
  消す（[ADR-0501](../../docs/adr/0501-development-tooling-composition.md) 決定13）。
- **GitHub は 60 日 commit の無いスケジュール workflow を自動で無効にし、それを黙って行う。**
  生かし続けることはこのテンプレートの範囲外である —— keepalive の job は用意しない。静かになった
  リポジトリは、Actions タブから再有効化することになると思っておくこと。
- テンプレートから作られたリポジトリは、すべての workflow が `disabled_fork` 状態で始まり、何も
  走らない。`make enable-workflows` が列挙して有効化する。冪等で、再実行してよい。
- `trivy-fs.yaml` は check を落とさない。所見は修正版の有無にかかわらず code scanning と PR コメントへ
  書かれ、止める判定はリリース昇格のゲートが持つ。**昇格が既知の脆弱性を黙って出荷することも、
  通常の Pull Request が自分の持ち込んでいない脆弱性に人質を取られることも、どちらも起こさない。**
- `govulncheck.yaml` も check を落とさない。
