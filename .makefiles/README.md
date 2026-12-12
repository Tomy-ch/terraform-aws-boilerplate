# .makefiles

## 役割

`make` のターゲットの定義。リポジトリ直下の `Makefile` が、ここの `.mk` を `include` して組み上げる。

make が持つのは、運用機構（`scripts/`）と道具を呼び出す**順序**と、軽い条件分岐だけである。判定・計算・
繰り返しと処理のスクリプトは運用機構の Go が持ち、テストも Go が持つ
（[0702](../docs/adr/0702-repository-operations-substrate.md) 決定24・25）。
各ツールが何を検査するかは [`scripts/README.md`](../scripts/README.md) が持つ。ここはその起動だけを持つ。

**ターゲットの一覧はここが持たない。** 一覧は `make help` が出す —— この文書が一覧を写せば、
次にターゲットが増えた日に片方だけが古くなる。ここが持つのは、一覧から読めないことだけである。

## 命名規約

規約（検査は持たず、`.mk` を足す Pull Request のレビューが見る）:

- **レシピは道具を順に呼ぶことと、軽い条件分岐だけを持つ。** 処理のスクリプトとテストを `.mk` に
  書かない。処理を持った時点で、その機構を丸ごと運用機構の Go へ置き換える（0702 決定25）。
- **canary も make のターゲットにしない。** 検査が落ちるべき入力で落ちることは、検査の Go が本走査の前に同じ起動の中で
  確かめる（0702 決定25）。
- **`.mk` を足したら、同じ変更で `Makefile` か、それを使う `.mk` に `include` を足す。** どこからも
  `include` されない `.mk` は何も定義しない。
- 一覧に出すターゲットは `.PHONY: <名前> ## <説明>` の1行で宣言する。この形でない行は `make help` に
  出ない（下の「補足」）。
- 宣言を各所へ書き込むターゲットと、そのずれを落とすターゲットは `-apply` と `-check` の対にする
  （0702 決定10・11）。

## 補足

### `make help` に出る条件

`help` は `.PHONY: <名前> ## <説明>` という形の行だけを集める。

- `## <説明>` を持たない `.PHONY` はターゲットとして機能するが、一覧には出ない（`help` 自身がそう）
- `.PHONY` の**直下に続く** `##` のブロックは `help` が読まない。あれは読み手のための散文である

だから「このターゲットは在るか」の答えは `.mk` を読むことではなく、`make help` を叩くことである。

### 検査の起動

検査の定義は1箇所に置き、実行環境の差は起動の前置きだけで表す（[0503](../docs/adr/0503-tool-execution-form.md) 決定8-9）。
前置きは `runner.mk` が組み立て、`RUNNER_MODE`（既定 `container`、CI は `host`）で切り替わる。

| 形 | 何を起動するか | 使う場面 |
| --- | --- | --- |
| `$(GO_TOOL)` | Go 側のツールランナー | `mise.toml` が pin した Go 製の既製品（golangci-lint、trivy、hadolint ほか） |
| `$(NODE_TOOL)` | npm 側のツールランナー。host では `docker/tools/node` の lockfile を frozen で入れてから、入れた先の道具を起動する（`scripts/node-tools` の `exec`） | markdownlint-cli2、commitlint |
| `$(call RUN_SCRIPT,<名前>,<引数>)` | `scripts/<名前>` をビルドして起動 | このリポジトリが書いた検査 |
| `$(call RUN_SCRIPT_HOST,<名前>,<引数>)` | 同上、ただしコンテナを経由しない | **提供段のコンテナに無い前提を要するもの** —— version manager 自身を入力にする、イメージの mise 本体の写しを書き直す（コンテナの経路は起動の前にイメージを組み、写しの mise が mise.toml の下限に満たないとそこで落ちる）、`docker` を呼ぶ（上流がイメージとして配布する道具 —— Checkov / KICS / Semgrep CE —— は `scripts/iac-scan` が mount せずに起動する。ADR-0503 決定4・7）、`git` / `gh` がホストの資格情報を使う |
| 前置きなし（`terraform` を直接） | ホストの terraform | Terraform 側の検査（ADR-0503 決定4・5）。TFLint だけは `$(GO_TOOL)` を経由する |

最後の1つが要る理由は呼び出し側ごとに違い、いずれも「ツールランナーが提供できない前提」に帰着する
—— 提供段に version manager を残さない形でイメージを組んでいる（[0503](../docs/adr/0503-tool-execution-form.md) 決定11）、
イメージの mise 本体が下限に満たないとツールランナーを組めない、ツールランナーに `docker` が入っていない、`git` / `gh` がホストの資格情報を使う。**どれに当たるかは
呼び出し元の `.mk` のコメントが持つ。**

**この表は検査の起動を尽くす。操作系はここに入らない** —— 領域ごとの節の `github/operation/` と
`terraform/operation/` を見よ。

`RUN_SCRIPT` がビルドしてから起動するのは、`scripts/` がモジュールルートで `go -C scripts run` が
作業ディレクトリをそこへ移す一方、各ツールはリポジトリ直下を基準にパスを解決するためである。

### ローカルのフックとの関係

`.lefthook.yaml` は `make <target>` を呼ぶだけで、検査を定義しない。権威は CI にあり、フックは
速いフィードバックのために在る（[0501](../docs/adr/0501-development-tooling-composition.md) 決定26）。
**フックでのみ成立する検査を作らない**（[0702](../docs/adr/0702-repository-operations-substrate.md) 決定19）。

## 領域ごとの節

### `docker/`

Dockerfile と compose の検査、image digest の固定。

### `github/`

workflow と action の検査、commit message、egress の SSOT、action と runner の固定、ベースブランチの解決。commit message の範囲の判定は `scripts/commit-range` が持つ。

### `github/operation/`

リリースブランチ・リリースタグ・リポジトリ初期化と、apply の失敗を戻す revert のブランチの操作と、Pull Request の plan の件数の読み出し（`pr-plan`。判定は `scripts/pr-plan` が持つ）。
取り消しの効かない操作をホストの資格情報で行うので、`RELEASE_TOOL` / `REPO_SETUP` は `RUN_SCRIPT_HOST` で
起動し、`RUNNER_MODE` を経由しない。理由は各 `.mk` のコメントが持つ。

### `github/setting/`

ブランチ保護・ラベル・リポジトリ設定の適用と、Pull Request の gate と線の検証の判定の入口（`ci-changes`・`ci-gate`・
`ci-line-gate`）と、needs のすべての成功の判定の入口（`ci-needs-judge`。sandbox への apply の判定の job が使う）。
保護設定の判定と GitHub への書き込みは `scripts/repo-settings` が、gate と線の検証と needs の判定は `scripts/ci-gate` が持つ。

### `go/`

運用機構（`scripts/`）の Go の整形・Lint・テスト。整形の検査の判定と canary は `scripts/gofmt-gate` が持つ。

### `hygiene/`

綴りと `.editorconfig` の一致、editorconfig-checker の無効化の印の形。判定と canary は `scripts/typos-gate`・`scripts/editorconfig-gate`・`scripts/editorconfig-directive-lint` が持つ。

### `markdown/`

Markdown の体裁、ADR の構造、スキルの参照の実在。

### `security/`

secret scan、脆弱性・設定の走査、供給網のクールダウン。

### `terraform/`

Terraform 側の検査（fmt / validate / TFLint / `terraform test` / Policy Test、インフラ内コードの検出、
bootstrap の plan の期待値と identity root の一致）と、その検査自体の検査。Policy Test の opa と conftest は
`$(GO_TOOL)` を経由する。

### `terraform/operation/`

Terraform を動かす入口。`local.mk` は人の手元（AWS へのログイン、env の root の init と plan）、`ci.mk` は
CI（OIDC で role を assume しての plan と apply）。

検査の起動の表の外にあり、ホストの terraform と AWS CLI を人か CI の role の資格情報で起動する。
`TF_ENV`（資格情報を外す）を経由しない。`local.mk` の init と plan は、`scripts/tf-local` の段
（`local-prepare` が aws で init の値を算出し、`local-init` と `local-plan` が terraform を起動する）を順に起動する。
`ci.mk` の資格情報・plan・apply・lock の解除・lock を残す入口も、`scripts/tf-local` の段（`ci-*`）を順に
起動する。aws・terraform・conftest は段が起動し、make は段の順序だけを持つ。`ci-plan-admin-identity` だけは、Policy の段の後に
`scripts/bootstrap-check` を build し、段 `ci-permissions` がそれを起動して、plan の CI の role の policy の文書を
`bootstrap-check plan-permissions` で評価する。段が要るかは make ではなく `tf-local ci-prepare` が入口の値
（plan・admin・identity）から決め、段が走らなければ `ci-finish` が落とす。identity root の plan の入口
（`ci-plan-<env>-identity`）と apply の入口（`ci-apply-<env>-identity`）は、
その後に段 `ci-bootstrap-close` を起動して、立ち上げを閉じる順序を判定する。段が要るかは同じく `tf-local ci-prepare` が
入口の値（plan か apply・env・identity）から決め、apply の入口はその段を通った plan だけを当てる。Policy の後に足す段は、入口の target が
`CI_AFTER_POLICY` に macro の名前の並びで与える。

`local-plan-<env>-*` と `local-apply-<env>-*`（env は `admin`・`security`・`log-archive` と、identity root だけの
`dev`・`stg`・`prd`）は、v1.0.0 まで所有者（人）だけが、
昇格を待たずにそのアカウントの root を、そのアカウントの break-glass の role の session（profile `<project>-<env>-breakglass`）で
手元から plan して apply する入口で、エージェントは起動しない。`local-check-<env>` は `ci-prepare -mode local` だけを起動し、
profile がその session になり、そのアカウントの state Bucket と鍵を引けることを、state と lock に触れずに確かめる。plan の入口は CI の apply の
入口の前と同じ検査を前提に置き、`scripts/tf-local` の `ci-*` の段を `-mode local` で使い、`local-tree`・`local-seal` を足す。
apply の入口は `local-caller`・`local-verify`・`local-apply` を起動する。Policy の名前空間は `ci.mk` の
`POLICY_NAMESPACES_<ENV>_*` を CI の入口と共有する。 <!-- v1.0.0 で削除: #141 -->

`bootstrap-check-plan` は、保存した plan を `terraform show -json` で読み、`scripts/bootstrap-check` へ標準入力で
渡して段2-4 の期待値と突き合わせる。plan のパスと標準入力がホストのものなので `RUN_SCRIPT_HOST` で起動し、
`terraform show` は `env -i` で起動して資格情報を渡さない。`PARTIAL` は make の引数でだけ渡せる。
`bootstrap-check-account` は、`aws-login` と同じく `tf-local env-unset` の変数を外し、bootstrap の profile と
identity root の region で `scripts/bootstrap-check account` を起動し、木の根の `TF_BASE` を `-tf-base` で渡す。bootstrap の profile は
`TF_BOOTSTRAP_PROFILE` で、段1-4 にだけ意味を持つ入口（`aws-login`・`init-admin-identity`・`plan-admin-identity`・
`bootstrap-check-account`・`setup/bootstrap.mk`）が使う。Terraform を起動する入口の profile（`TF_LOCAL_PROFILE`）に共通の既定は無い。
`init-admin-identity`・`plan-admin-identity` は `TF_BOOTSTRAP_PROFILE` を既定に使い、CI の各入口は対応する role と同じ名前の profile を
置く（その1行は `scripts/lib/cientry` が検査する）。この2つの入口で `TF_LOCAL_PROFILE` を空にして起動すると、`tf-local` が `-profile` の空で拒む。段をまたぐ入口（`bootstrap-verify`・`ci-trail`・`sso-login`）は
既定の profile を持たず、`PROFILE` を字面のまま渡す。空なら運用機構が aws を起動せずに失敗する（ADR-0702 決定26）。
`bootstrap-verify` は `scripts/bootstrap-check verify` を起動し、`STAGE` と、空でなければ `BOOTSTRAP_EXECUTOR`・`POLICY_SOURCE` を渡す。`POLICY_SOURCE=reference` のときは、`make tf-policy` の出力の置き場（`-out`）も `-reference-dir` で渡す。
aws の起動は bootstrap-check が持つ。
`check-plan-expected` は、`env/admin/identity` の run `check_plan` の mock の plan を、`check-plan.expected` に在るだけの `check-plan-*.expected`（条件つきの期待値）を足したものと `scripts/bootstrap-check plan -mock` で突き合わせる。

### `setup/`

手順書の、人が実行する確認と手順の実行の入口。手順書ごとに `.mk` を1つ置き、入口の名前は
`setup-<手順書>-<手順>` と、読み取りだけの `-check` とする。`local.mk` の `bootstrap-check-account` と同じく
`tf-local env-unset` の変数を外し、`PROFILE`（`bootstrap.mk` は bootstrap の profile）と identity root の region で
`scripts/setup` を起動する。`ops-notification.mk`・`dns-zone.mk`・`account-baseline.mk`・`finops.mk` は各アカウントで行う手順で、region は `ENV` の
workload root（`env/<ENV>`）の provider の region とし、`ENV` を `-env` にも渡す。`finops.mk` は `-usecase` に、アカウントの確かめに使う Topic の名前を持つ `usecases/ops-notification` を渡す。`audit-evidence.mk` は log-archive の保管庫と Config の受けの Bucket の読み取りだけの確認と、複製に失敗した版を運ぶ job の作成で、
region と確認の `-usecase` を log-archive の workload root（`env/log-archive`）とし、`PROFILE` を入口ごとに log-archive か管理アカウントの profile にする。
人が渡す値（organization-baseline の `PROFILE`・`ORG_PROFILE`・`DENY_PROFILES`・`MEMBER_ENV`・`OU`・`REPORT_ID`・`IDC_USER`・`ENVIRONMENTS`・`REPO`、bootstrap の `ENVIRONMENTS`・`REPO`、
ops-notification・account-baseline・finops の `PROFILE`・`ENV`、dns-zone の `PROFILE`・`ENV`・`ZONE`、audit-evidence の `PROFILE`・`SINCE`）はレシピの本文に埋めず、
`literal_value` で字面のまま環境変数にして渡す。
`security-tooling.mk` は security のアカウントで行う手順で、region と `-usecase` を security の workload root（`env/security`）と `usecases/security-tooling` に固定し、`PROFILE` を受ける（`notification-check` は security を読める profile、`sample-findings` と `alarm-notify` は security の break-glass の role の profile、`dlq-read` は読み手の permission set の profile）。`macie-members` は加えて管理アカウントの `ORG_PROFILE` を、`alarm-notify` は省ける `KIND` を受ける。
organization-baseline の 3.7 の入口は、`staging-placement-check` が管理アカウントの profile を受け、`staging-probe` は sandbox の break-glass の role の profile を `PROFILE` で、配置を読む管理アカウントの profile を `ORG_PROFILE` で受ける。3.18 の `deny-probe` も同じ2つを受ける。
3.15 の `ec2-report`・`-check`・`-cancel` は、管理アカウントの account status report の role（`<project>-ec2-report`）の profile を受ける。
`ec2-report` と `-check` は `MEMBER_ENV` か `OU` のちょうど1つを、`-check` は加えて `ec2-report` が出した ReportId を `REPORT_ID` で受ける。
3.15 の手順3 の `ec2-impact` は、`MEMBER_ENV` のメンバーアカウントの read-only の permission set の profile を `PROFILE` で、資格情報のアカウントの ID を組織から引く account status report の role の profile を `ORG_PROFILE` で、`MEMBER_ENV` と受ける。
3.15 の手順5 の `ec2-defaults-check` は、`ec2-impact` と同じ `PROFILE`・`ORG_PROFILE`・`MEMBER_ENV` を受け、`IDS` を受けない。
3.12 の手順9 の `output-read-check` は、`MEMBER_ENV` のアカウントの `terraform-plan` の permission set の一時の profile を `PROFILE` で、全文を読めないことを確かめる相手の profile をコンマ区切りの `DENY_PROFILES` で受け、region を `MEMBER_ENV` の identity root（`env/<MEMBER_ENV>/identity`）の provider の region にする。
`IDS` と `REPLACE` は `1` のときだけ効く。書き込みの前の確かめ・差分・確認の入力と aws・gh の起動は `scripts/setup` が持つ
（0702 決定26・27）。端末からの入力を読むので、ホストで起動する。

### 直下

`runner.mk`（起動の前置き）、`versions.mk`（版の写しの反映と照合）、`host-tools.mk`（ホストへの道具の導入）。
