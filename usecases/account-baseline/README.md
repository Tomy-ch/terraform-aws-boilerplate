# account-baseline

アカウントかリージョンに1つしか置けない安全側の設定を、全アカウントの workload root から置くユースケース。組織の側の検知は持たない（[account-baseline/ADR-0001](docs/adr/0001-workload-root-in-every-account.md)）。**experimental** であり、昇格と削除の条件は同 ADR が持つ。

## 解決する問題

Security Hub の AWS Foundational Security Best Practices（FSBP）と CIS AWS Foundations Benchmark には、resource ではなくアカウントかアカウント×リージョンを単位に評価するコントロールがある。対応する設定はアカウントかリージョンに1つしか置けず、2つの宣言は互いに上書きする。このユースケースは、それらの設定の唯一の持ち主として、7つのアカウント（`docs/v1.0-plan/scope.md` 第10.1節）に同じ値で置く。

## 実行形態とネットワーク境界

- AWS の上で動く処理は無い。アカウントとリージョンの設定だけを持つ
- 外への egress は無い。AWS Config は、AWS のサービスとして log-archive のアカウントの `audit-evidence` の Config の受けの Bucket へ配信する
- リージョンごとの設定は、partition ごとの既定で有効な全リージョン（aws では17）に置く。provider は1つで、resource の `region` 引数で置く（[account-baseline/ADR-0101](docs/adr/0101-default-regions-per-partition.md)）。Config の記録は、使うリージョン（provider のリージョンと us-east-1）だけに置く（[account-baseline/ADR-0102](docs/adr/0102-config-recorder-except-sandbox.md)）

## 公開契約

| 入力 | 型 | 意味 |
| --- | --- | --- |
| `project` | `string`（英小文字で始まり、英小文字と数字だけ、234文字以内） | 名前の先頭に置くプロジェクトの token |
| `env` | `admin` / `security` / `log-archive` / `sandbox` / `dev` / `stg` / `prd` | 置くアカウントの env の token。`sandbox` では AWS Config を置かず、`admin` では IAM の password policy と ECR の registry のスキャンの設定を置かない |
| `config_delivery` | `object({ bucket_name = string, kms_key_arn = string })` | Config の配信先。log-archive の `audit-evidence` の `config_bucket_name`（Config の受けの Bucket）と `kms_key_arn`。鍵は単一リージョンの鍵の ARN だけを受け、alias と multi-Region key（`mrk-`）を受けない。`sandbox` では `null` を渡し、`sandbox` の外では `null` を受けない |
| `config_history_retention_days` | `number`（30 以上 2557 以下の整数） | Config の構成の履歴を保持する日数。`sandbox` では `null` を渡し、`sandbox` の外では `null` を受けない |
| `security_contact` | `object({ name, title, email_address, phone_number })`（すべて `string`、`sensitive`） | セキュリティの代替の連絡先。長さと形は PutAlternateContact の API の制約に合わせる。`name` は1文字以上64文字以内、`title` は1文字以上50文字以内、`email_address` は254文字以内のメールアドレス、`phone_number` は `+` と数字で始まる国際形式で25文字以内 |

すべての入力は既定値を持たない。`sandbox` の外で `config_delivery` か `config_history_retention_days` が `null` なら、plan で落ちる。リージョン、Config の記録の範囲と頻度、各設定の値は入力にしない。

名前: Access Analyzer の analyzer は `<project>-<env>-external`、Config の recorder と delivery channel は `<project>-<env>`、sandbox の account alias は `<project>-sandbox-<アカウントの ID>` である。account alias は63文字までなので、sandbox では `project` が42文字を超えると plan で落ちる（[account-baseline/ADR-0104](docs/adr/0104-account-alias-in-sandbox.md)）。

出力は無い。

- ログの所在: 無い。Config の配信物は `audit-evidence` の Config の受けの Bucket が受け、保管庫へ複製する（audit-evidence/ADR-0106）。設定の変更の記録は組織の trail が持つ
- 基盤系アラームの通知先 Topic ARN: 受けない。通知に値する metric を出す resource を持たない（`docs/v1.0-plan/scope.md` 第7節）

## 持つもの

| 設定 | 単位 | 値 | 対応するコントロール | 置かない env |
| --- | --- | --- | --- | --- |
| S3 Public Access Block | アカウント | 4項目とも `true` | S3.1 | - |
| セキュリティの代替の連絡先 | アカウント | `security_contact` | Account.1 | - |
| IAM の password policy | アカウント | 長さ14以上、大文字・小文字・数字・記号、再利用の防止24、90日。`organization-baseline` の break-glass と同じ値 | IAM.7・15・16 | `admin` |
| EBS の既定の暗号化 | リージョン | 有効 | EC2.7 | - |
| IAM Access Analyzer | リージョン | type `ACCOUNT` の外部アクセスの analyzer | IAM.28 | - |
| AWS Config の記録 | アカウント（SLR）とリージョン（recorder・delivery channel・status・retention） | 使うリージョン（provider のリージョンと us-east-1。[ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md) 決定8）だけに置き、すべての resource を `CONTINUOUS` で記録。グローバルな resource は provider のリージョンだけ（[account-baseline/ADR-0102](docs/adr/0102-config-recorder-except-sandbox.md)） | Config.1 | `sandbox` |
| VPC Block Public Access | リージョン | `block-bidirectional` | EC2.172 | - |
| SSM document の公開共有 | リージョン | `Disable` | SSM.7 | - |
| SSM Automation のログの出力先 | リージョン | `CloudWatch` | SSM.6 | - |
| EMR の block public access | リージョン | 有効。公開を許す port は 22 だけ | EMR.2 | - |
| ECR の registry のスキャンの設定 | リージョン | 使うリージョンだけに置く。`ENHANCED`、規則1つ（`CONTINUOUS_SCAN`、filter `*`）（[account-baseline/ADR-0105](docs/adr/0105-registry-scanning-in-member-used-regions.md)） | ECR.1・Inspector.2 | `admin` |
| account alias | アカウント | `<project>-sandbox-<アカウントの ID>`。掃除の道具（aws-nuke）が対象のアカウントを alias で確かめるため（[account-baseline/ADR-0104](docs/adr/0104-account-alias-in-sandbox.md)） | - | `sandbox` の外のすべて |

service-linked role は、Config のものだけを持つ（[account-baseline/ADR-0103](docs/adr/0103-service-linked-roles-by-arn-reference.md)）。

## supported / unsupported

supported:

- 7つのアカウントの workload root から1つずつ呼ぶ構成
- aws の partition の、既定で有効な17のリージョンだけが有効なアカウント
- `sandbox` で Config を置かない構成と、`admin` で password policy と ECR の registry のスキャンの設定を置かない構成
- Inspector の ECR のスキャンが有効になった後に、メンバーの workload root を apply する順序（[account-baseline/ADR-0105](docs/adr/0105-registry-scanning-in-member-used-regions.md) 決定4）

unsupported:

| 要求 | 理由 |
| --- | --- |
| 組織の側の検知（組織の trail、GuardDuty、Config の集約、組織の analyzer、Inspector、Security Hub、検知の通知） | 委任管理者で持つ `security-tooling`（#473）の責務。検知の有効・無効をアカウントとリージョンへ配る Organizations の policy は `organization-baseline` が持ち、その中身は `security-tooling` が決める（[account-baseline/ADR-0001](docs/adr/0001-workload-root-in-every-account.md)） |
| Macie（Security Hub の Macie.1・2） | アカウント単位の安全側の設定ではなく、データの検知である。持つかどうかは `security-tooling`（#473）で決める |
| AWS Support の role（Security Hub の IAM.18） | 人の到達の経路は `organization-baseline` が持つ。`support` の permission set の割当が、割り当てたアカウントで満たす（[organization-baseline/ADR-0204](../organization-baseline/docs/adr/0204-identity-center-permission-sets.md)） |
| Access Analyzer の unused access の analyzer | Security Hub のコントロールに無く、有料で、要求する利用者が無い（[ADR-0102](../../docs/adr/0102-use-case-centric-scope.md) 決定6） |
| Config rule と conformance pack | アカウントごとのルールと pack は置かない。組織に配る形も、`security-tooling` は持たない（[security-tooling/ADR-0301](../security-tooling/docs/adr/0301-no-organization-config-rules.md)） |
| EBS の既定の暗号化の鍵を customer managed key にすること | 公式推奨に一意の値が無い。一般 module は region を受けない（[ADR-0208](../../docs/adr/0208-us-east-1-resources-by-region-argument.md) 決定2） |
| Config の配信先の鍵に multi-Region key（`mrk-`）を使うこと | `audit-evidence` の鍵は単一リージョンの鍵である。`config_delivery.kms_key_arn` の検査は、鍵の ID が UUID の形の ARN だけを受ける |
| aws の外の partition | 集合を持たない。plan で落ちる（[account-baseline/ADR-0101](docs/adr/0101-default-regions-per-partition.md)） |
| opt-in のリージョンが有効なアカウント | 同上 |
| VPC Block Public Access の例外（exclusion） | 例外は Internet Gateway を通す subnet の持ち主の判断で、このユースケースは両向きを止める形だけを持つ |
| Config の記録の範囲と頻度を選ぶこと | 公式推奨で一意に決まるので固定する（[account-baseline/ADR-0102](docs/adr/0102-config-recorder-except-sandbox.md)） |
| `env` によらず Config や password policy の有無を選ぶこと | 機能のフラグを置かない（[ADR-0204](../../docs/adr/0204-no-generic-escape-hatch.md)） |
| 1つのアカウントに複数の env を置く構成 | `docs/v1.0-plan/scope.md` 第10.1節 |

## 所有者

| resource | 所有 |
| --- | --- |
| S3 Public Access Block、代替の連絡先、password policy | [`internal/account-controls`](internal/account-controls/) |
| EBS の既定の暗号化、analyzer、VPC Block Public Access、SSM の2つのサービス設定、EMR の block public access | [`internal/regional-controls`](internal/regional-controls/) |
| Config の SLR・recorder・delivery channel・status・retention | [`internal/config-recorder`](internal/config-recorder/) |
| ECR の registry のスキャンの設定 | [`internal/registry-scanning`](internal/registry-scanning/) |
| Inspector の有効化 | `security-tooling` が決め、`organization-baseline` の Organizations の policy が配る |
| 管理アカウントの password policy | `organization-baseline` の break-glass |
| Config の配信先の Bucket と鍵、その Bucket Policy と Key Policy | `audit-evidence` |
| AWS Chatbot の service-linked role | `deployment-identity`（#472） |
| 設定の停止と変更を拒む SCP（`deny-baseline-stop`）、opt-in のリージョンの有効化を拒む SCP（`deny-enable-region` の `DenyEnableRegion`。同じ SCP の使うリージョンの外への要求の拒否は organization-baseline/ADR-0101 決定12 が持つ） | 中身の正本はこのユースケースの [account-baseline/ADR-0201](docs/adr/0201-baseline-settings-changed-only-by-ci-apply.md)。付け先は `organization-baseline` |

一般 module は呼ばない。

## 依存するユースケースと判断 Issue

- `audit-evidence`: `config_bucket_name` と `kms_key_arn` を `config_delivery` に受ける。`audit-evidence` の `writers.config_source_accounts` に、`sandbox` の外の各アカウントの ID が要る
- `deployment-identity`: 各アカウントの apply の role が、このユースケースの resource を作る権限を持つ。管理は `<project>-<env>-ci-apply-workload-2`、読み取りは `<project>-<env>-ci-apply-workload-read`（plan の role にも付く）に置く。env の root がこのユースケースへ渡す値（代替の連絡先の parameter と Config の配信先の鍵）の読み取りは `<project>-<env>-ci-apply-workload-read-2`（plan の role にも付く）に置く。リージョンごとの Action は、`aws:RequestedRegion` の Deny で、Config の Action は使うリージョン（`modules/default-regions` の `used_by_partition`）の外を、ほかは repository-wide/ADR-0209 の集合（同 `by_partition`）の外を拒む。アカウントに1つの設定（S3 の Public Access Block・代替の連絡先・password policy）と service-linked role は、リージョンで限らない。password policy の更新は、`DenyGovernanceChange` が管理アカウントでだけ拒む（[deployment-identity/ADR-0201](../deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定5・13・17）
- 呼ぶ env の root: 各アカウントの workload root（`env/<env>/`）。配線済みは管理アカウントの `env/admin/` と、security・log-archive・dev・stg・prd・sandbox の `env/security/`・`env/log-archive/`・`env/dev/`・`env/stg/`・`env/prd/`・`env/sandbox/` である。sandbox の root は `config_delivery` と `config_history_retention_days` に `null` を渡す。log-archive の外の root は Config の配信先を、log-archive のアカウントの ID と audit-evidence の固定の名前から組み、鍵の ARN を alias の ARN から `kms:DescribeKey` で引く。log-archive の root は、同じ root の `audit-evidence` の出力 `config_bucket_name` と `kms_key_arn` を渡す。出力は Bucket Policy と Key Policy の後に決まるので、配信元を広げる更新が delivery channel の作成より先に走る。代替の連絡先は、人が置く parameter `/<project>/account-baseline/security-contact` から読む（[`docs/setup/account-baseline.md`](../../docs/setup/account-baseline.md)）
- リージョンの集合: `modules/default-regions`（[ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md)）
- 全リージョンの egress の宣言: `.github/egress.toml` の class `aws-baseline`（`region_set` の `default-regions` の各 region。ECR の API は使うリージョン）。account-baseline を呼ぶ root の job に付ける。class の単位なので、ECR の宛先は管理アカウントの job にも開く
- 判断 Issue: #86（sandbox の Config を常駐させない）、#98（常駐層の完了条件）、#472（Chatbot の SLR の持ち主）

## 検証方法

区分は「アカウントかリージョンに1つしか置けない安全側の設定を常駐させる」（[ADR-0401](../../docs/adr/0401-testing-policy.md) 決定14、`docs/v1.0-plan/scope.md` 第11.1節）。常駐させる設定は破棄せず、Policy Test、拒まれるべき操作が拒まれることの確認、drift 0 の3つで代える。sandbox に置かない Config はこの区分に当たらず、`internal/config-recorder` を sandbox で作成・破棄する。

| 層 | 何を確かめるか | 道具 |
| --- | --- | --- |
| Unit | `internal/account-controls` の PAB の4項目・代替の連絡先・password policy の値と有無、`internal/regional-controls` の各リージョンの6つの設定の値と件数・集合の外の有効なリージョンで plan が落ちること・空の集合の拒否、`internal/config-recorder` の SLR・記録の範囲・home だけのグローバルな記録・配信先・status・保持日数・provider のリージョンが集合の外にあるときに recorder の precondition で plan が落ちること・空の集合の拒否、`internal/registry-scanning` の使うリージョンごとに1つと値（`ENHANCED`・`CONTINUOUS_SCAN`・filter `*`）と空の集合の拒否 | `make tf-test`（`internal/*/tests/`） |
| Contract | env ごとの合成（Config と password policy と ECR の registry のスキャンの設定の件数。`admin` は registry のスキャンの設定が0、ほかは使うリージョンの数で、home が東京の外でも集合が追う）、aws の集合が届くこと、`config_delivery` の届き先、aws の外の partition で plan が落ちること、入力の検査（`project` の形と234文字の境界、代替の連絡先の長さと形の境界） | `tests/contract.tftest.hcl`、`tests/validation.tftest.hcl` |
| Policy | `PLAN-ACB-00`-`06`（宣言の形とキーの集合、見る型の変更の存在、単一の型が層の宣言の `singletons` に持ち主 `account-baseline` として在ること、リージョンごとの型と、Config の型を1つでも持つ instance の Config の型と、SSM の2つの設定のそれぞれが宣言のリージョンに過不足なく在ること、設定の値・recorder の `role_arn`・status、グローバルな記録が1つのリージョン、PAB の4項目、password policy の値が `organization-baseline` の break-glass と一致すること）。01-04 の形の検査は account-baseline の reference の plan にだけ掛ける。`PLAN-RSC-*`（`plan.registry_scanning`）が、reference の plan と、メンバーの6つの workload root の実 plan で、ECR の registry のスキャンの設定が `admin` では0、ほかでは使うリージョンのそれぞれにちょうど1つ在り、値が `ENHANCED`・`CONTINUOUS_SCAN`・filter `*` の規則1つであることを見る。`PLAN-ORG-09` が、`deny-baseline-stop` の Action に `ecr:PutRegistryScanningConfiguration` が在ることを見る | `make tf-policy`（reference の root の mock の plan）。`PLAN-RSC-*` の実 plan の分は、メンバーの workload root の CI の plan（`ci-policy`） |
| Policy（削除の保護） | `PLAN-STATE-*`（`stateful_protection.protected_types` の15型。PAB・代替の連絡先・password policy・account alias・EBS の既定の暗号化・analyzer・SSM のサービス設定・EMR の block public access・VPC Block Public Access・ECR の registry のスキャンの設定・SLR・recorder・delivery channel・recorder の status・retention の削除と置換）。reference の plan は作成しか持たないので、ここでは効かない。型が宣言から外れることは `conftest/plan/stateful_protection_test.rego` が落とす | CI の実 plan（`plan.stateful_protection`）。account-baseline を呼ぶ root（`env/admin/`・`env/security/`・`env/log-archive/`・`env/dev/`・`env/stg/`・`env/prd/`・`env/sandbox/`）の plan にだけ効く |
| Static | 層の規則（アカウントかリージョンに1つの型を、ほかのユースケース・env・一般 module が宣言しないこと（`LY401`）を含む）、型の分類 | `make layer-check`、`make infra-code-gate` |
| Integration（sandbox） | 拒まれるべき操作が拒まれること、drift 0、`internal/config-recorder` の作成と破棄 | `internal/config-recorder` の作成と破棄は、`terraform-test-sandbox.yaml` の `test-sandbox-account-baseline`（`make ci-test-sandbox-account-baseline`）が、検証の fixture（`tests/integration/replica/`）を Config の検証の role で作り、検証の中身（`scripts/replica-probe-account-baseline/`）で確かめ、消し、期待残存の宣言（`scripts/replica-test/expected/account-baseline.json`）と照らす。作る前の段は、使うリージョンに利用者の recorder（サービスが作る recorder は数えない）・delivery channel・retention configuration とアカウントに service-linked role が無いことを読み取りで確かめ、在れば何も作らずに止まる（前の run の残りは人が消す）。destroy の後の段は、retention configuration と service-linked role が残っていないことを見る。sandbox に常駐の Config が無いことを前提にする。拒まれるべき操作は、所有者が `make setup-organization-baseline-deny-probe` を sandbox の break-glass の role（と配置を読む管理アカウントの profile）で打ち、`deny-baseline-stop` が拒むことを行ごとに確かめる（[`docs/setup/account-baseline.md`](../../docs/setup/account-baseline.md) の 3.5、入口は sandbox に効く SCP のすべてを受け持つ）。受け入れは終了コードでなく行ごとの `✅` で読む。作成・無効化・既定へ戻す Action と、EC2 の Action（応答が SCP の拒否と判定できない）は打たない。drift 0 は、sandbox の workload root の apply の plan が差分を出さないことで見る |

KICS の e592a0c5（IAM Access Analyzer）は、analyzer を宣言しない `internal/account-controls/main.tf` と `internal/config-recorder/main.tf` と `internal/registry-scanning/main.tf` で抑止する。KICS はファイルごとに analyzer の宣言を求める。理由と撤回の条件は各ファイルの先頭が持つ。

破棄しない形と mock で検出できない故障モード（[ADR-0401](../../docs/adr/0401-testing-policy.md) 決定17）:

| 故障モード | 起きたときの症状 | 代わりに検出するもの |
| --- | --- | --- |
| 公開の ACL の要求や暗号化を指定しない EBS volume が、実際には拒まれないか暗号化されない | 設定は在るが効かない | apply の後の人の確認（未実施） |
| 所有者が今の registry のスキャンの設定を読んでから最初の apply が PUT するまでに、値が変わる | 最初の apply が、前の値を plan に出さずに宣言の値へ揃える | 無い。昇格の直前と再試行の直前に読み直して狭める（`make setup-organization-baseline-inspector-member-status`） |
| CI の apply の role の、値を変える registry のスキャンの設定の PUT が、組織の Inspector の policy の下で拒まれるか、呼び手の `inspector2:Enable` を要る | ずれを apply が直せず、apply が落ちる | apply の失敗。最初の apply で分かるのは、同じ値の PUT が通ることまで |
| Inspector の有効化の書き手が SCP の対象で、`deny-baseline-stop` が registry のスキャンの設定の書き込みを拒む | 新しいメンバーか、Inspector を有効にし直したアカウントで、ENHANCED にならない | `make setup-organization-baseline-inspector-check` の Inspector.2 の行と、`inspector-member-status` |
| Inspector を無効にしてから有効にし直した後の registry のスキャンの設定の値 | 次の plan に差分が出る。apply が宣言の値へ戻す | 定期の plan（sandbox は次の `sandbox-apply`） |
| 組織の Inspector の policy の下で、メンバーの主体が filter を狭められる | 当たらない repository がスキャンされない | `deny-baseline-stop` が CI の apply の role の外を拒む。拒否の実際の確かめは account-baseline/ADR-0201 の検証方法 |
| Config の SLR が既に在るアカウントで、SLR の作成が失敗する | apply が落ちる | 配線の前の人の確認（`make setup-account-baseline-preflight-check`） |
| 既存の代替の連絡先と password policy に対する作成が、上書きでなく失敗する | apply が落ちる | apply の失敗 |
| SLR の主体での、別のアカウントの Bucket と鍵への配信が拒まれる | Config の配信が届かない | 無い。`audit-evidence` の配信の途絶の alarm は、組織の trail が書き込んでいる間は鳴らない。複製の alarm は受けの Bucket に届いた版の複製しか見ない |
| 実 API が読み戻す設定の値が宣言と違う | plan が毎回差分を出す | 配線の後の plan |
| SSM の `setting_id` を `/ssm/...` の形で書いたのに、実 API が ARN の形で読み戻す | plan が毎回差分を出す | 配線の後の plan |
| 初めて VPC Block Public Access を設定するアカウントとリージョンで、設定の直後の読み取りが `default-state` を返し、provider の待ちが作成を失敗にする（[hashicorp/terraform-provider-aws#49517](https://redirect.github.com/hashicorp/terraform-provider-aws/issues/49517)・[#50832](https://redirect.github.com/hashicorp/terraform-provider-aws/issues/50832)） | 設定は宣言どおりに入るが、resource が taint され、state の region が provider の既定のリージョンになる。replace の削除の側は既定のリージョンの設定を外す（[#50838](https://redirect.github.com/hashicorp/terraform-provider-aws/issues/50838)） | apply の診断の `kind=bpa-default-state`。replace は `PLAN-STATE-*` が止め、state は [`docs/setup/account-baseline.md`](../../docs/setup/account-baseline.md) の 3.3 で取り込み直す。sandbox は手元の入口を持たず、同じ文書の 3.4 で、許可の宣言を足した Pull Request の apply で置き換える。#49517 と #50832 が閉じ、直した版へ provider を上げたら、回復の入口（`make local-bpa-reimport-<env>`）と診断の分類を消す |
| 別の経路（Security Hub の central configuration、Control Tower など）が先に recorder か delivery channel を作っている | 作成が止まり、apply が落ちる | 配線の前の人の確認（`make setup-account-baseline-preflight-check`。使うリージョンの recorder と delivery channel） |
| mock の SLR の ARN は手書きで、実 provider の値の形と一致することを確かめていない | `PLAN-ACB-02` の `role_arn` の検査が、実際の値と違う形を見て通る | 無い。どの層も見ていない |
| opt-in のリージョンの判定を、mock の `aws_regions` の値でしか確かめていない | 実 provider の `aws_regions` が返す集合が mock と違えば、有効な opt-in のリージョンを見逃す | 無い |
| 適用の後にアカウントで opt-in のリージョンを有効にする | `aws_regions` の postcondition で、destroy の plan も止まる | plan の失敗 |
| EMR の block public access・SSM の2つの設定・VPC Block Public Access・analyzer が、実際には効かない | 設定は在るが効かない | apply の後の人の確認（未実施） |

## 保証しないもの

- `PLAN-ACB-*` が見る設定を弱める変更を、CI の実 plan で見ること。`PLAN-ACB-*` は reference の mock の plan にだけ掛かる（ECR の registry のスキャンの設定は `PLAN-RSC-*` がメンバーの実 plan でも見る）。CI の実 plan に掛かる Policy（[`conftest/plan/README.md`](../../conftest/plan/README.md) が列挙する）に `plan.account_baseline` は無い
- CI の実 plan を通らない apply で、設定の削除と置換を止めること。`plan.stateful_protection` は CI の実 plan にだけ掛かる
- 管理アカウントでの設定の停止と変更を拒むこと。SCP は管理アカウントに効かない（[account-baseline/ADR-0201](docs/adr/0201-baseline-settings-changed-only-by-ci-apply.md) 決定6）
- 管理アカウントで opt-in のリージョンが有効にされることを拒むこと。管理アカウントには SCP が効かず、有効なリージョンの検出は plan の postcondition だけである
- SSM Automation が作る既定の Log Group（`/aws/ssm/automation/executeScript`）の暗号化と保持日数。出力先を CloudWatch にする設定だけを持つ
- 実際の AWS で、apply の role の `aws:RequestedRegion` の Deny が集合の外の要求を拒むこと（[ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md) の保証しないこと）
- S3 Public Access Block・EMR の block public access・VPC Block Public Access を、CI の apply の role が外さないこと。これらの削除は作成と同じ Action で行うので、権限で分けられない（同 決定13）
- `project` の上限（234文字）で組んだ255文字の analyzer の名前を、AWS が実際に受けること。入力の検査の境界は `tests/validation.tftest.hcl` が確かめる
- Security Hub のコントロールの判定そのもの。Security Hub はこのユースケースが有効にしない
- repository が実際に継続スキャンされること。registry のスキャンの設定の値までを持ち、Inspector の有効化とスキャンの実行は持たない
- ECR の registry のスキャンの設定を、CI の apply の role が BASIC に戻さないこと。削除は作成と同じ `ecr:PutRegistryScanningConfiguration` で行うので、権限で分けられない

## 公式実装の参照（[ADR-0206](../../docs/adr/0206-official-implementations-as-reference.md) 決定7・8）

参照日: 2026-11-24

- AWS / HashiCorp が publisher の Registry module は見つからなかった（`https://registry.terraform.io/v1/modules/search` を `q` = `account-baseline` / `config-recorder` / `access-analyzer` / `ebs-encryption` / `security-baseline`、`provider=aws` で引いた結果に、namespace `aws`・`aws-ia`・`aws-samples`・`hashicorp` が無い）
- 参照した一次資料: AWS SRA（管理アカウント、Security Tooling のアカウント、Log Archive のアカウント、application の節）、Security Hub の FSBP と CIS AWS Foundations Benchmark（v3.0.0・v5.0.0）の対象の一覧、Security Hub の account・config・ec2・emr・iam・macie・s3・ssm のコントロールの頁、AWS のリージョンの管理の文書（既定で有効なリージョン）、Systems Manager User Guide の document の共有と Automation のログ、AWS Provider 6.70.0 の schema（`terraform providers schema -json`）

採用した知見:

- アカウント単位の S3 Public Access Block の4項目と、EBS の既定の暗号化を、全アカウント・全リージョンで有効にする（SRA、S3.1、EC2.7）
- Config を sandbox の外の全アカウントの使うリージョンで記録し、SLR を使い、グローバルな resource は1つのリージョンでだけ記録する（SRA、Config.1。CIS 3.3 から外れる分は「公式推奨からの逸脱」）
- 外部アクセスの analyzer をアカウントごとに置く。組織の analyzer は IAM.28 に数えられない（IAM.28）
- 代替の連絡先（Account.1）、password policy（IAM.7・15・16）、VPC Block Public Access（EC2.172）、document の公開共有の無効化（SSM.7）、Automation のログの CloudWatch Logs への出力（SSM.6）、EMR の block public access（EMR.2）
- 既定のリージョンは無効にできず、opt-in のリージョンだけが集合を広げる（リージョンの管理の文書）
- ECR の registry のスキャンの設定を、Inspector が有効な範囲（管理アカウントの外、使うリージョン）に、ENHANCED・継続スキャン・全 repository で置く（Amazon Inspector User Guide「Scanning Amazon ECR container images」、Amazon ECR User Guide「Enhanced scanning」、Security Hub の ECR.1・Inspector.2。参照日 2026-12-10。[account-baseline/ADR-0105](docs/adr/0105-registry-scanning-in-member-used-regions.md)）

採用しなかった知見と理由:

- 自前の IAM role と `aws:PrincipalOrgID` による Config の配信（Config の文書）: Config.1 の SLR の検査で外れる（[account-baseline/ADR-0102](docs/adr/0102-config-recorder-except-sandbox.md)）
- 組織の trail・GuardDuty・Inspector・Security Hub・Config の集約・組織の analyzer を委任管理者で持つこと（SRA）: `security-tooling` の責務
- sandbox の Config（Config.1、CIS 3.3、SRA）: 下の逸脱
- Macie.1・2、IAM.18、unused access の analyzer、Config rule と conformance pack、EBS の既定の鍵: 上の unsupported

## 公式推奨からの逸脱（[ADR-0207](../../docs/adr/0207-default-value-policy.md) 決定11）

| 外れる対象 | 記録 |
| --- | --- |
| Security Hub の Config.1・CIS AWS Foundations Benchmark 3.3・SRA の Config の有効化（sandbox だけ） | [account-baseline/ADR-0102](docs/adr/0102-config-recorder-except-sandbox.md) |
| CIS AWS Foundations Benchmark 3.3 の Config の有効化（sandbox の外のアカウントの、使うリージョンの外の 15 リージョン） | [account-baseline/ADR-0102](docs/adr/0102-config-recorder-except-sandbox.md)、[ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md) |

## 版

- AWS Provider は `>= 6.68.0, < 7.0.0`。reference の lock の版は `providers/` の正本が持つ。引数名は 6.70.0 の schema で確かめた
- Terraform は `>= 1.7.0, < 2.0.0`
