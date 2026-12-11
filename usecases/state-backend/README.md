# state-backend

Terraform の state を置く S3 Bucket と、CI の plan と apply の出力を置く S3 Bucket と、workload root の apply の出力を置く S3 Bucket を、1つのアカウントに1つずつ持つユースケース。bootstrap の構成物であり（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定1）、各 env の identity root から呼ばれる（[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定3・5）。

## 解決する問題

state は、そのアカウントを変更できる主体だけが書ける場所に、版を残して置かなければならない。state backend は Terraform より先に存在する必要があるので、bootstrap の段1 で AWS CLI が作り、段2 で Terraform が取り込む（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定4-8）。このユースケースは、取り込んだ後の Bucket を Terraform の Desired State に置き、以後の変更を CI の apply-identity の role に限る。

CI の plan と apply の全文は公開されるログに出さず、state Bucket と分けた Bucket へ plan の role と apply-identity の role が書く（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定13）。その Bucket もこのユースケースが持ち、保持日数を過ぎた版を lifecycle で消す（[state-backend/ADR-0201](docs/adr/0201-plan-output-bucket.md)）。workload root の apply の全文は、apply の role が plan の出力の Bucket と分けた apply の出力の Bucket へ書く。この Bucket も同じ形で持つ（[state-backend/ADR-0201](docs/adr/0201-plan-output-bucket.md) 決定7）。2つの出力の Bucket は state の鍵と分けた出力の鍵で暗号化し、出力の鍵の Key Policy が、書き手の CI の role と、人の読み手の IAM Identity Center の permission set の role を名指す（同 決定5・10）。

## 実行形態とネットワーク境界

- Terraform の S3 backend が、CI のランナーと bootstrap の実行者の手元から、AWS の公開 API の endpoint で読み書きする。AWS の上で動く処理は無い
- 外への egress は無い。3つの Bucket は、どれも Public Access Block の4項目をすべて有効にし、ACL を無効にする（`BucketOwnerEnforced`）
- TLS でない要求は、Bucket Policy の Deny で拒否する
- state Bucket の object の書き込みは、Bucket Policy の Deny で CI の apply の2つの role と lock の解除の2つの role に限り、各 role を自分の key と操作に閉じ込める。state の鍵以外で暗号化する書き込みも拒否する（[state-backend/ADR-0104](docs/adr/0104-state-object-write-deny.md)）
- 出力の2つの Bucket の object の書き込みは、Bucket Policy の Deny で宣言した書き手（role と key の接頭辞の組）に限り、出力の鍵以外で暗号化する書き込みと、すべての主体の object と版の削除を拒否する（[state-backend/ADR-0201](docs/adr/0201-plan-output-bucket.md) 決定8）

## 公開契約

| 入力 | 型 | 意味 |
| --- | --- | --- |
| `project` | `string`（英小文字と数字） | 名前の先頭に置くプロジェクトの token |
| `env` | `dev` / `stg` / `prd` / `sandbox` / `admin` / `security` / `log-archive` | Bucket を置くアカウントの env の token（[scope.md 第3節](../../docs/v1.0-plan/scope.md)） |
| `state_noncurrent_version_retention_days` | `number`（1以上の整数、既定値なし） | 上書きされた state の版を残す日数。この日数を過ぎた版は消え、その版へは戻せない。現行版は失効させない（[state-backend/ADR-0103](docs/adr/0103-expire-noncurrent-state-versions.md)） |
| `plan_output_retention_days` | `number`（1以上の整数、既定7） | plan の出力を残す日数。現行版はこの日数で失効し、上書きされた版と失効した版はさらにこの日数で消える |
| `ci_role_arns` | `object({ plan, apply, apply_identity, unlock_identity, unlock })`（IAM role の ARN、5つは互いに別の role、既定値なし） | CI の role。state の鍵の Key Policy は、`plan`（CI の plan）に2つの root の state の復号を、`apply_identity`（identity root の apply）に identity root の state と lock file の復号と鍵の生成を、`apply`（workload root の apply）に workload root の state と lock file の復号と鍵の生成を（書き込むだけの object にも復号を許すのは、multipart の書き込みが鍵の生成と復号の両方を要るため。Amazon S3 User Guide「Using server-side encryption with AWS KMS keys」）、`unlock_identity`（identity root の lock を外す role）に identity root の lock file（`<state Bucket の ARN>/identity/terraform.tfstate.tflock`）の復号だけを、`unlock`（workload root の lock を外す role）に workload root の lock file（`<state Bucket の ARN>/workload/terraform.tfstate.tflock`）の復号だけを、暗号化コンテキスト `aws:s3:arn` で限って許す（[state-backend/ADR-0201](docs/adr/0201-plan-output-bucket.md) 決定9）。出力の2つの Bucket の object は、出力の鍵の Key Policy が `plan` に plan の出力の Bucket の `pr/`・`branch/` の下を、`apply_identity` に `apply/` の下を、`apply` に apply の出力の Bucket の object を、復号と鍵の生成で許す（同 決定10）。state Bucket の Bucket Policy は、`apply` に workload root の state と lock file の書き込みを、`apply_identity` に identity root の state と lock file の書き込みを、`unlock_identity` と `unlock` にそれぞれの root の lock file の削除だけを許し、ほかの主体の object の書き込みを拒否する。plan の出力の Bucket の Bucket Policy は `plan` に `pr/`・`branch/` の、`apply_identity` に `apply/` の書き込みを、apply の出力の Bucket の Bucket Policy は `apply` に書き込みを許し、ほかの書き込みとすべての主体の削除を拒否する（同 決定8）。鍵と同じアカウントの role でなければ、`modules/kms` の precondition が落とす。ARN が plan で決まるときは plan で、同じ apply で作る role を渡すときは apply で落ちる |
| `output_reader_permission_set_name` | `string`（permission set の名前、英数字と `+=,.@_-` の 1-32 文字、既定値なし） | plan と apply の出力の読み手にする IAM Identity Center の permission set（`organization-baseline` の `terraform_plan`）の名前。出力の鍵の Key Policy が、このアカウントのその permission set の role に、2つの出力の Bucket の object の S3 を経た復号だけを許す（[state-backend/ADR-0201](docs/adr/0201-plan-output-bucket.md) 決定10）。IAM Identity Center の region は provider の region と同じとする |
| `bootstrap_executor_user_name` | `string`（path を持たない IAM user の名前、既定 `null`） | 新しいアカウントの bootstrap で段4 の apply を実行する IAM user。値が在れば、この user は state Bucket の identity root の state と lock file に書き込め、暗号化の方式の header の拒否の例外にも入る。段3 で入れ、段5 の最初の変更で `null` に戻す（[`docs/setup/bootstrap.md`](../../docs/setup/bootstrap.md)、[state-backend/ADR-0104](docs/adr/0104-state-object-write-deny.md) 決定7） |
| `break_glass_role_arn` | `string`（IAM role の ARN、`env` が `admin`・`security`・`log-archive`・`dev`・`stg`・`prd` のときだけ、`ci_role_arns` と別の role、既定 `null`） | state Bucket と同じアカウントの break-glass の role。値が在れば、この role は identity root と workload root の state と lock file の4つの key に書き込め（`s3:PutObject`・`s3:DeleteObject`）、state の鍵で同じ4つの object の復号と鍵の生成ができる。出力の Bucket の object には許さない。v1.0.0 まで、所有者が管理アカウントと security・log-archive の2つの root と dev・stg・prd の identity root を手元から apply して昇格の待ちを縮めるための一時の例外で、[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定11（state への書き込みを CI の role に限る）と食い違うことを所有者が承知のうえで置く。v1.0.0 で入力ごと消す <!-- v1.0.0 で削除: #141 --> |

`state_noncurrent_version_retention_days` と `ci_role_arns` は既定値を持たない必須入力で、足したことは利用者の入力の変更を要する破壊的変更である（[ADR-0202](../../docs/adr/0202-internal-topology-as-implementation-detail.md) 決定4）。`ci_role_arns` の必須の属性 `unlock` の追加と、必須入力 `output_reader_permission_set_name` の追加も、同じく破壊的変更である。

state Bucket の完全な名前は `<project>-<env>-tfstate-<account_id>-<region>-an`、plan の出力の Bucket は `<project>-<env>-tfplan-<account_id>-<region>-an`、apply の出力の Bucket は `<project>-<env>-tfapply-<account_id>-<region>-an` で、63文字を超えると plan で落ちる。region が `ap-northeast-1` のとき、`project` は `env = sandbox` で16文字、`env = log-archive` で12文字までになる。長さの超過と、S3 が予約している接頭辞（`project = "sthree"` のとき `sthree-`）は、`modules/s3` と `internal/plan-output` が内部の入力 `name` の誤りとして plan で落とす。

| 出力 | 使う側 |
| --- | --- |
| `bucket_name` | identity root と workload root の backend の `bucket`、段2 の `import` block の id |
| `bucket_arn` | [`deployment-identity`](../deployment-identity/README.md)。CI の role の IAM で、S3 の Action の Resource を state Bucket とその key に絞る |
| `state_key_arn` | [`deployment-identity`](../deployment-identity/README.md)。CI の role の鍵の権限と、apply の role の鍵の Deny の Resource を、この鍵に絞る。`modules/kms` の `key_arn_for_iam` を返し、Key Policy の置き換えを待たない。Key Policy が名指す role の作成が、この ARN を Resource に持つ apply-identity の inline policy の書き込みの後に来るため（[deployment-identity/ADR-0201](../deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定4）。鍵を使う resource には渡さない |
| `state_key_alias_name` | bootstrap の手順が鍵を名指す名前（`alias/<project>-<env>-tfstate`）。手順と `env/admin/identity/tests/imports.tftest.hcl` と `scripts/tf-local`（`local-prepare` と `ci-prepare` が alias の一覧からこの名前で鍵の ARN を引く）がそれぞれ同じ値を写し、テストはこの出力を `imports.tftest.hcl` の直書きで固定し、`scripts/tf-local` のテストは自分の写しをその直書きと突き合わせる（手順との一致は検査しない）。`modules/kms` の `alias_name` を返し、入力だけから決まるので、鍵を作る前から参照できる |
| `output_key_arn` | [`deployment-identity`](../deployment-identity/README.md) と [`organization-baseline`](../organization-baseline/README.md)。CI の role の出力の鍵の権限と、apply の role と `organization_admin` の鍵の Deny の Resource を、この鍵に絞る。`modules/kms` の `key_arn_for_iam` を返し、Key Policy の置き換えを待たない |
| `output_key_alias_name` | 人と段4 の確認が出力の鍵を名指す名前（`alias/<project>-<env>-tfoutput`） |
| `plan_output_bucket_name` | 人が確かめるときの参照。CI の plan と apply の job は、同じ名前を `scripts/tf-local` の `bucket -kind tfplan` で組む（規則の一致は `tf-local` のテストが見る） |
| `plan_output_bucket_arn` | [`deployment-identity`](../deployment-identity/README.md)。plan の role の書き込みと、Bucket の設定の Resource を絞る |
| `apply_output_bucket_arn` | [`deployment-identity`](../deployment-identity/README.md)。workload root の apply の出力の Bucket の作成と設定と、apply の role の書き込みの Resource を絞る。Bucket の resource の属性を返す |

- ログの所在: 3つの Bucket は S3 サーバーアクセスログを持たない（[state-backend/ADR-0105](docs/adr/0105-no-server-access-logs.md)）。API の呼び出し（管理イベント）は組織の trail（`security-tooling`）が記録し、`audit-evidence` が保管する。object の読み書き（data events）は、trail に selector を足す変更が入るまで記録しない（security-tooling/ADR-0101 決定2）
- 基盤系アラームの通知先 Topic ARN: 受けない。フェーズ0 の `state-backend` は対象外である（[scope.md 第7節](../../docs/v1.0-plan/scope.md)）

## 段ごとに持つもの

| 段 | 持つもの | 状態 |
| --- | --- | --- |
| 段1・段2 | Bucket、Public Access Block、`BucketOwnerEnforced`、版管理。`env/admin/identity/` の `import` block。既定の暗号化は取り込まず、段4 の apply までは AWS の既定（SSE-S3 と SSE-C の拒否）が掛かる | 本ディレクトリと [`docs/setup/bootstrap.md`](../../docs/setup/bootstrap.md) |
| 段3-4 | TLS を要求し、object の書き込みを CI の role と key と操作の組に限り、state の鍵以外の暗号化を拒否する Bucket Policy（[state-backend/ADR-0104](docs/adr/0104-state-object-write-deny.md)）。新しいアカウントでは段4 の実行者を `bootstrap_executor_user_name` で例外に入れる | `modules/s3`。state Bucket に入るのは段4 の apply で、その Pull Request の merge の前に、CI の plan（`deploy-gate.yaml` の `plan-admin-identity`。線宛は gate が呼ぶ `terraform-plan.yaml` の `admin-identity`）が変更なしを示す |
| 段4 | plan の出力の Bucket（state Bucket と同じ不変条件と、lifecycle） | `internal/plan-output`。段1 の CLI では作らず、段2 の plan に追加として現れる |
| 段4 | apply の出力の Bucket（plan の出力の Bucket と同じ module） | `internal/plan-output`。段1 の CLI では作らず、段2 の plan に追加として現れる。既存のアカウントでは CI の apply-identity が作る |
| 段4 | state Bucket の lifecycle（上書きされた版を保持日数で消す） | `modules/s3`。段1 の CLI では作らず、段2 の plan に追加として現れる |
| 段4 | state の鍵（CMK、Key Policy、alias） | `modules/kms`。段1 の CLI では作らず、段2 の plan に追加として現れる |
| 段4 | 出力の鍵（CMK、Key Policy、alias。2つの出力の Bucket で1つ） | `modules/kms`。段1 の CLI では作らず、段2 の plan に追加として現れる |
| 段4 | 3つの Bucket の既定の暗号化（state Bucket は state の鍵、2つの出力の Bucket は出力の鍵による SSE-KMS、Bucket Key を使わない、SSE-C の拒否）。backend は init で鍵の ARN を渡す | `modules/s3` と `internal/plan-output`。state Bucket の分は段2 の plan に追加として現れる（[state-backend/ADR-0101](docs/adr/0101-sse-kms-with-state-key.md)）。鍵ができる前の段2-4 の init は鍵を渡さず、state は SSE-S3 で書かれる。段5 で state を書き換える最初の CI の apply が SSE-KMS で書き直す |
| 段5 | 段4 の実行者の書き込みの例外を外す（`bootstrap_executor_user_name` を `null` に戻す） | CI の apply（`terraform-apply.yaml`）が apply する |

lock は S3 backend の lock file（`<key>.tflock`）で取る（[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定8）。DynamoDB の table を持たない。CI の apply が途中で止まって残った lock は、CI の lock の解除の job が外す（[`.github/workflows/README.md`](../../.github/workflows/README.md) の「lock の解除の job」）。書き込みの拒否が入った後は、lock file を消せる主体は CI の apply の role と lock の解除の role だけである。

## supported / unsupported

supported:

- 1つのアカウントに1つの state Bucket を置き、identity root と workload root の state をそれぞれ1つの key で置く構成（[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定2・7）
- 1つのアカウントに1つの plan の出力の Bucket を置き、そのアカウントの root の CI の plan と apply の全文を保持日数のあいだ残す構成
- 1つのアカウントに1つの apply の出力の Bucket を置き、そのアカウントの workload root の CI の apply の全文を保持日数のあいだ残す構成
- メンバーアカウントで、管理アカウントの identity root が、立ち上げの中のアカウント（`organization-baseline` の `bootstrapping`）への provider で呼ぶ構成（[メンバーアカウントの立ち上げ 手順書](../../docs/setup/member-bootstrap.md)）
- メンバーアカウントの identity root（`env/<env>/identity`）が、管理アカウントの identity root が作った構成物を `import` block で取り込んで呼ぶ構成（同手順書の 3.3）
- 人が、そのアカウントの `output_reader_permission_set_name` の permission set の role で、plan と apply の出力の全文を読むこと（[`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) 3.12）。state と lock file は読めない（state の鍵の Key Policy はその role を名指さない）

unsupported:

- 1つのアカウントに複数の env を置く構成と、Organizations に属さない単独のアカウントで使うこと（`docs/v1.0-plan/scope.md` 第10.1節、[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定1）
- 管理アカウントの root による bucket policy の削除を防ぐこと。root の封印は組織の運用とする（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定11）
- bucket policy で締め出したときに回復する手順。回復を行う人の経路は `organization-baseline` の break-glass（[organization-baseline/ADR-0201](../organization-baseline/docs/adr/0201-break-glass.md)）である（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定9、[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定19）
- 段5 の後のアカウントで、段4 の手順をそのまま回復に使うこと。state と lock file は state の鍵で暗号化され、Key Policy に名指されない主体（一時 IAM user を含む）は state を読めない。回復には Key Policy を書き換える必要があり、その手順は提供しない（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定9、[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定19、[state-backend/ADR-0101](docs/adr/0101-sse-kms-with-state-key.md)）
- state Bucket のリージョン間の複製（リージョン障害への state の備え）。Checkov の CKV_AWS_144 は、この判断を理由に `modules/s3/main.tf` で抑止している
- plan と apply の出力を保持日数より長く残すこと
- 3つの Bucket への要求ごとの記録（S3 サーバーアクセスログ）と、改変を即座に知らせること。改変の検知はこのユースケースの外（GuardDuty、フェーズ1、#256）に委ね、どの改変を検知するかは保証しない（[state-backend/ADR-0105](docs/adr/0105-no-server-access-logs.md)）
- `output_reader_permission_set_name` の permission set の role のほかの人の主体が、plan と apply の出力の全文を読むこと。アカウントへの管理の委任は暗号操作と `kms:CreateGrant` を含まないので、root も Key Policy を書き換えずには復号できない。その書き換えは break-glass の role で行えるが、平時の読み手の経路にしない（[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定19）
- IAM Identity Center の region が provider の region と違う構成。出力の鍵の読み手の pattern は provider の region の path を名指すので、誰も読めない（fail closed）
- 保持日数を過ぎた state の版へ戻すこと（[state-backend/ADR-0103](docs/adr/0103-expire-noncurrent-state-versions.md)）

未決:

- 1つのアカウントに複数の env を置く構成。サポートするかを決めるときに、root と key をあわせて決める（[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定1）

## 所有者

- state Bucket はこのユースケースが所有する。同じアカウントの identity root と workload root が、backend として共有する
- plan の出力の Bucket もこのユースケースが所有する。書くのは `deployment-identity` の plan の role（`pr/*`・`branch/*`）と apply-identity の role（`apply/*`。apply の出力）だけである
- apply の出力の Bucket もこのユースケースが所有する。書くのは `deployment-identity` の apply の role（workload root の apply の出力）だけである
- state の鍵（CMK）も、このユースケースが所有する

## 依存するユースケースと判断 Issue

- ユースケース: `deployment-identity` の `plan_role_arn`・`apply_role_arn`・`apply_identity_role_arn`・`unlock_identity_role_arn`・`unlock_role_arn` を `ci_role_arns` に受ける。`deployment-identity` はこのユースケースの `bucket_arn`・`plan_output_bucket_arn`・`apply_output_bucket_arn`・`state_key_arn` を受ける。どちらの向きも resource の ARN を渡すだけで、role と Bucket は互いに依存しない
- 判断 Issue: #130（管理アカウントの作成前提）、#96（state Bucket のアカウント配置）、#98（常駐層の完了条件）、#93（層検査の入力形式と道具）、#83（state の分割粒度）。いずれも閉じている
- plan の role は plan の出力を書くのに鍵の `kms:GenerateDataKey` を要り、それを IAM ではなく Key Policy が許すので、Key Policy に名指す。apply の role も、workload root の state と apply の出力を暗号化するのに要るので、Key Policy に名指す。どの role も、`deployment-identity` の IAM が S3 で読み書きを許す object に限って名指す
- CI の role は state の alias を作れないので、state の鍵の作り直しは CI では行えない（[deployment-identity/ADR-0201](../deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定3）

## 検証方法

- Unit Test（mock の plan）: `tests/naming.tftest.hcl` が名前の組み立てと入力の検査を、`tests/contract.tftest.hcl` が公開 output と `state_noncurrent_version_retention_days`・`plan_output_retention_days`・`ci_role_arns`・`bootstrap_executor_user_name` の検査と配線（`modules/s3` の `object_writers` へ渡る role と key と操作と、出力の2つの Bucket の `writers` へ渡る role と key の接頭辞を含む。state Bucket の Bucket Policy の文書は `modules/s3/tests/policy.tftest.hcl` と Policy Test が、出力の2つの Bucket の Bucket Policy の文書は `internal/plan-output/tests/policy.tftest.hcl` が見る）を、`reference/tests/plan.tftest.hcl` と `env/admin/identity/tests/imports.tftest.hcl` が reference と管理アカウントの root の Bucket 名と alias を確かめる。Bucket の属性の値（既定の暗号化の鍵と Bucket Key を含む）と lifecycle の規則は `modules/s3/tests/` と `internal/plan-output/tests/` が、鍵の属性と Key Policy の文書は `modules/kms/tests/` が見る。state Bucket の既定の暗号化が state の鍵を、2つの出力の Bucket の既定の暗号化が出力の鍵を名指すことと、出力の鍵の Key Policy の文書（書き手の3文と、permission set の読み手の1文）と、state の鍵の Key Policy が出力の2つの Bucket の object を名指さないことは `tests/contract.tftest.hcl` が、backend に渡す鍵の ARN の組み立ては `scripts/tf-local` の `state-key` のテストが見る
- テストが見ないもの: `ci_role_arns` の `plan` と `apply` と `apply_identity` が `modules/kms` の `users` に渡ること、管理アカウントの root で `ci_role_arns` に渡る role が役割どおりであること（テストは子 module の入力を観測できない）。CI の plan が示す `aws_kms_key_policy` の文書の `RolesViaS3Read<n>`・`RolesViaS3ReadWrite<n>` の Principal と object が役割どおりであることと、merge の後の `get-key-policy` を、人が確かめる（CI の `plan.kms_key_policy` は文書の形を見るが、どの role かは見ない。merge の後の読み戻しは `make bootstrap-verify PROFILE=tabp-bootstrap STAGE=stage4` の Key Policy の項）。CI の5つの role の文の object が、その role の IAM の `s3:GetObject`・`s3:PutObject` の Resource と一致することは、Policy Test（`PLAN-SBW-10`）が reference の plan で見る。`PLAN-SBW-10` は CI の実 plan には掛けない。managed policy の S3 の Allow は読まない。出力の Bucket の key の接頭辞（`pr/`・`branch/`・`apply/`、apply の出力の Bucket の全体）は、このユースケースの `main.tf`（Bucket Policy の書き手。Key Policy も同じ宣言から組む）、`deployment-identity` の IAM、`scripts/tf-local` の `planKey`・`applyKey` がそれぞれ写す。`tests/contract.tftest.hcl` と `scripts/tf-local` のテストがそれぞれの写しを文字列で固定する。`planKey`・`applyKey` が組む key が `deployment-identity` の IAM の Resource の pattern に当たることは `scripts/tf-local` のテスト（`Test_planKey`・`Test_applyKey`）が、`backend.tf` の state の key と `conftest/plan/decl.json` の `state_backend.roots` の一致は `Test_lockKey` が見る。このユースケースの `main.tf` の接頭辞と IAM の接頭辞の一致は `PLAN-SBW-10` が見る。`unlock_identity` と `unlock` の文の Principal と、復号を限る lock file の object が IAM の削除の Resource と一致することは、Policy Test（`plan.deployment_identity_unlock_role`）が reference の plan で見る。lock file の key は、このユースケースの `main.tf`（Key Policy と Bucket Policy）、`deployment-identity` の IAM、`conftest/plan/decl.json`（`unlock_role.lock_key`・`workload_unlock_role.lock_key`）、各 root の `backend.tf` がそれぞれ写す。2つの root の state の key は、このユースケースの `main.tf`（Bucket Policy）、`deployment-identity` の IAM、`conftest/plan/decl.json`（`state_backend.roots`）、各 root の `backend.tf` がそれぞれ写す。IAM の object が state の Bucket の ARN と宣言の key から成ることと、Key Policy の復号の object が IAM の object と同じことは、同じ Policy Test が見る。`backend.tf` の key と宣言の key の一致は、`scripts/tf-local` のテスト（`Test_lockKey`）が見る
- テストが見ないもの（出力の鍵）: 実在の permission set の role の ARN が `aws:PrincipalArn` の pattern に当たり、全文を読めること（実環境の確認は [`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) 3.12 の手順9 の `make setup-organization-baseline-output-read-check`。読み手が最新の全文を取り出せ、read-only の role と、管理アカウントでは organization_admin の role が拒まれ、読み手が identity root の state を拒まれることを見る）。管理アカウントに、pattern に当たる path と名前の role を `iam:CreateRole` で作れる主体が在るか（管理アカウントの主体は SCP を受けない。メンバーの SCP は [organization-baseline/ADR-0101](../organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定5）。Security Hub の KMS.5 が読み手の文をどう判定するか
- Static Analysis（`make layer-check`）: [ADR-0102](../../docs/adr/0102-use-case-centric-scope.md) 決定14・16・17・18 の層の規則（決定16 は `LY401`）と、[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定21 の attachment の参照（`LY309`）を、HCL のソースで確かめる。規則と宣言は [`conftest/hcl/layer/`](../../conftest/hcl/layer/README.md)。宣言の `singletons` は Policy Test の `PLAN-ACB-00`・`PLAN-ACB-06` も読む
- Static Analysis（`make root-check`）: [ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定2-4 の root が呼ぶ usecase の構成と、決定7・8 の backend 設定を、HCL のソースで確かめる。このユースケースを bootstrap の構成物を持つ usecase として宣言するのは [`conftest/hcl/root/decl.json`](../../conftest/hcl/root/decl.json)
- 段2 の突合: 人が実 AWS で `terraform plan` を実行し、取り込んだ resource に変更と破棄が0件で、追加が段1 で作らないものだけであることを確かめる（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定8）。plan の取り込みと追加の一覧は、`make bootstrap-check-plan` が期待値（`docs/setup/scripts/check-plan.expected`）と突き合わせる。期待値が管理アカウントの identity root の HCL の import と追加の address と一致することは、CI の `make check-plan-expected` が mock の plan で見る。期待値が `modules/s3` の resource のうち段1 の CLI が作るもの（既定の暗号化を除く）をすべて覆っていること、`import` block の id が正しいこと、取り込んだ resource に変更が無いことを見る自動の検査は無く、この plan だけが見る
- 実環境テストの形: [ADR-0401](../../docs/adr/0401-testing-policy.md) 決定14 の「常駐する実体を持つが、同じ構成の複製を作れる」に当たる。実行ごとに sandbox へ複製を作り、apply→検証→destroy して、期待残存との照合で余剰0件を確かめる。複製は常駐する Bucket と backend・名前・鍵を共有しない

複製のテストは、検証の fixture `tests/integration/replica/` を検証の driver（`scripts/replica-test`）が apply し、state-backend の検証の中身（`scripts/replica-probe-state-backend`）が、複製の state Bucket を backend に fixture `backend-write/` を apply して確かめ、検証の driver が destroy し、残りを期待残存（`scripts/replica-test/expected/state-backend.json`）と照らす。入口は `make ci-test-sandbox-state-backend` で、workflow `terraform-test-sandbox.yaml` が1日1回の schedule と手動の起動で走らせる。1日1回では削除待ちの鍵が定常で約30本残るが、削除の予定に入った鍵に料金は掛からない（[AWS KMS の料金](https://aws.amazon.com/kms/pricing/)）。

故障モードと、それを見るもの:

- account regional namespace の Bucket の作成が、実 API で通らないこと —— 複製の apply（Integration）
- 実 provider が `import` block の id を受け付けないこと、取り込んだ後の read が宣言と異なる値を返すこと —— 複製は取り込みを行わないので見ない。人が行う段2 の plan と、メンバーアカウントの identity root の取り込みの apply が見る
- `force_destroy = false` の Bucket が、版の付いた object と delete marker を残したまま destroy を止めること —— 複製の1回目の destroy が Bucket を消せずに失敗することを確かめ、版を空にしてからの2回目の destroy が通ることを確かめる（E2E）
- TLS でない要求が、実 API で Bucket Policy に拒否されること —— 複製の state Bucket への http の `list-objects-v2` が resource-based policy の明示の Deny で拒まれ、https の同じ要求が通ること（E2E）。SSE-KMS の object の put と get は、S3 が Bucket Policy の評価より前に TLS でないことを理由に拒むので、この確かめに使わない（Amazon S3 User Guide「[Specifying SSE-KMS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/specifying-kms-encryption.html)」）
- 新しく作るときに、Bucket Policy の作成が Public Access Block の設定と競合して失敗すること —— 複製の apply（Integration）
- 実 API が読み戻した Bucket Policy が宣言と違い、plan が毎回差分を出すこと —— 複製の apply の後の `terraform plan -detailed-exitcode`
- 3つの Bucket の lifecycle が、実 API で日数どおりに版と delete marker を消すこと —— 見ない。S3 は失効を日単位で非同期に行い、実行ごとに作って消す複製と両立しない
- 作成直後の role を名指す Key Policy の書き込みが、IAM の結果整合で失敗すること —— 複製の apply が、同じ apply で作る空の role を Key Policy に名指す（Integration）
- Key Policy の object の限定（暗号化コンテキスト `aws:s3:arn` の固定値と接頭辞の pattern の `StringLike`）が S3 の実際の暗号化コンテキストと食い違い、CI の role が state・lock file・plan と apply の全文を読み書きできないこと —— `apply` の席の固定値（state と lock file）は、複製の backend へ検証の role が state と lock file を書く確かめが覆う（E2E）。`apply` の席の接頭辞の pattern（apply の出力の Bucket）と、ほかの4つの席は見ない。複製の出力の Bucket へ書く確かめは無く、ほかの4つの席の IAM を持つ主体を検証の job が持たない。誤った文書を apply した apply-identity の CI の apply は、`PutKeyPolicy` の後の state の書き込みで落ちうる。その後は plan の role も apply の role も state を復号できず、文書を直す昇格の plan と apply も通らない。この状態から回復する手順は、このユースケースが提供しない（unsupported の、段5 の後のアカウントの回復と同じ）
- 鍵の destroy の後も、削除の猶予（30日）のあいだ鍵が残ること —— 照合が、run の tag を持つ鍵を削除待ちで削除の予定日が猶予どおりのときだけ期待残存として受ける
- Bucket Policy の書き込みの拒否が、実 API で `aws:PrincipalArn` の例外どおりに評価されること —— 例外の role（`apply` の席の検証の role）が通ることと、席の外の key への書き込みが resource-based policy の明示の Deny で拒まれることは E2E が見る。席に無い主体が拒まれることは、人が `docs/setup/bootstrap.md` 段5 の、存在しない key への `delete-object` で一度だけ見る
- multipart の部分の upload と完了の要求で、S3 が暗号化の条件キー（`s3:x-amz-server-side-encryption-aws-kms-key-id`）を埋めるか、どの形で埋めるか —— 複製の state Bucket への5MiB の part の multipart の upload と完了が通ること（E2E）
- 新しいアカウントの段4 の apply の途中で既定の暗号化が SSE-KMS に変わっても、鍵を渡さない backend の state と lock file の書き込みが SSE-S3 で通ること、切り替えの前に SSE-S3 で書かれた object を CI の role がそのまま読めること —— 見ない。段4 の書き込みの例外は IAM user しか受けず、検証の job が IAM user を作ることは [ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定12 と相容れない。複製は作成時から SSE-KMS である。管理アカウントでは、切り替えの apply の後の plan が見る
- init が鍵の ARN を渡す backend の書き込みが、Bucket の既定と同じ鍵で暗号化されること —— 複製の backend へ書いた state の現在の版と lock file の版が、複製の state の鍵の SSE-KMS であること（E2E）

複製は常駐の Bucket と次の点で違い、その差の分は複製のテストが見ない: 複製の plan に `plan.kms_key_policy`・`plan.state_backend_write_deny` を掛けない。複製の resource は run の tag を持つ。検証の role の S3 の IAM は、常駐の apply の role より広い。Key Policy の席の主体は、`apply` が検証の role で、ほかの4つが空の role である。

Policy Test（`make tf-policy`）は `reference/tests/policy-input.tftest.hcl` の plan に対して、3つの Bucket の Bucket Policy の Allow の Action の wildcard の不在と、state の鍵の Key Policy の規則（`plan.kms_key_policy`）と、`unlock_identity` と `unlock` への復号がそれぞれの root の lock file の object に限られること（`plan.deployment_identity_unlock_role`。`deployment-identity` の reference の plan と結合して読む）と、state Bucket の書き込みの拒否と暗号化の拒否の形と、state の鍵の暗号操作を許す role の集合と、`plan`・`apply_identity`・`apply` の Key Policy の object が IAM の S3 の object と一致すること（`plan.state_backend_write_deny`。同じく結合して読む）を確かめる。CI の plan と apply は、実際の plan に `plan.stateful_protection` を掛け、3つの Bucket と lifecycle の削除と置換、lifecycle が版を消す日数の短縮を、許可の宣言なしには落とす（[state-backend/ADR-0103](docs/adr/0103-expire-noncurrent-state-versions.md) 決定7）。3つの Bucket と state の鍵が、別の resource と同じ設定を書く引数（`aws_s3_bucket` の非推奨の inline 引数と `aws_kms_key` の `policy`）を書かないことは、reference の plan で `plan.input`（`PLAN-INPUT-09`）が、CI の plan と apply で `plan.stateful_protection`（`PLAN-STATE-08`）が見る（[ADR-0402](../../docs/adr/0402-policy-test-scope-and-verification.md) 決定17・18、[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定13）。同じ plan に、3つの Bucket の Bucket Policy と Key Policy が宣言した1つだけであることと、出力の2つの Bucket の Bucket Policy の文の数が宣言と一致すること（Bucket と同じ plan で作るときを除き、文書が plan で決まらなければ落とす）を見る `plan.resource_policy_exclusive`（reference の plan にも掛かる）と、`plan.kms_key_policy` も掛け、state の鍵の Key Policy の形（委任・`kms:ViaService`・アカウント）を見て、Key Policy が無いか plan で決まらなければ落とす。reference はメンバーの形の instance（`module.state_backend_security`、env `security` と `module.state_backend_log_archive`、env `log-archive` と、env `sandbox`・`dev`・`stg`・`prd` の `module.state_backend_<env>`）も持ち、`plan.kms_key_policy`・`plan.resource_policy_exclusive`・`plan.state_backend_write_deny` はそれらの instance も見る。object lock と `mfa` の不在を見る Policy は無い（#210）。

## 公式実装の参照（[ADR-0206](../../docs/adr/0206-official-implementations-as-reference.md) 決定7・8）

参照日: 2026-10-25（lifecycle と backup の項は 2026-11-08、state の暗号化の項は 2026-11-12、S3 サーバーアクセスログの項は 2026-11-14、出力の鍵の項は 2026-12-05）

- AWS / HashiCorp が publisher の state backend の Registry module は見つからなかった（`https://registry.terraform.io/v1/modules/search` を `q` = `tfstate` / `backend` / `state-backend` / `s3-backend`、`provider=aws` で引いた結果に、namespace `aws-ia`・`hashicorp`・`aws`・`aws-samples` が無い）
- 参照した一次資料: [S3 backend](https://developer.hashicorp.com/terraform/language/backend/s3)、[import block](https://developer.hashicorp.com/terraform/language/block/import)、AWS Provider 6.70.0 の `aws_s3_bucket` 系の文書と schema、AWS CLI 2.36.40 の `s3api` reference、[AWS Prescriptive Guidance の Backend best practices](https://docs.aws.amazon.com/prescriptive-guidance/latest/terraform-aws-provider-best-practices/backend.html)、[Security Hub の S3 の control](https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html)（S3.9・S3.10）、[S3 Lifecycle の設定例](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-configuration-examples.html)。state の暗号化の項は、Terraform v1.16.6 の S3 backend の source（`internal/backend/remote-state/s3/client.go`・`backend.go`・`validate.go`。`encrypt` と `kms_key_id` の扱い）と、Amazon S3 User Guide（[Using SSE-KMS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)、[Specifying SSE-KMS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/specifying-kms-encryption.html)、[Setting default encryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html)、[S3 Bucket Keys](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-key.html)）、Amazon S3 API Reference の [PutBucketEncryption](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketEncryption.html)

採用した知見:

- 出力の読み手の permission set の role を ARN で列挙せず、`aws:PrincipalArn` の名前の pattern で名指す（IAM Identity Center User Guide「[Referencing permission sets in resource policies](https://docs.aws.amazon.com/singlesignon/latest/userguide/referencingpermissionsets.html)」。role の名前の接尾辞は割当の作り直しで変わる）。Principal を `*` にする文に固定値の `kms:CallerAccount` を置く（KMS Developer Guide「Key policies」）。形は `modules/kms` の `users.permission_sets` が持つ
- 出力の鍵を2つの出力の Bucket で1つにする。読み手は同じ permission set で、書き手の分離は Key Policy の暗号化コンテキストの object と Bucket Policy が持つ
- lock を S3 backend の lock file で取る（DynamoDB による lock は deprecated）
- `import` block で取り込み、`terraform import` コマンドを使わない（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定6）
- backend の `bucket` を部分構成で渡す。名前にアカウント ID が入るので、派生したリポジトリが backend の block を書き換えずに済む
- 版管理を持つ Bucket に lifecycle を置き、上書きされた版を保持日数で消す（Security Hub S3.10。[state-backend/ADR-0103](docs/adr/0103-expire-noncurrent-state-versions.md)）
- backend は `encrypt = true` のまま `kms_key_id` に鍵の ARN を部分構成で渡す。`encrypt` が真で `kms_key_id` が無い backend は state と lock file の書き込みに SSE-S3 を明示し、S3 は要求の header を Bucket の既定より優先する。鍵は alias ではなく ARN で名指す（S3 の Setting default encryption）（[state-backend/ADR-0101](docs/adr/0101-sse-kms-with-state-key.md)）

採用しなかった知見と理由:

- DynamoDB の lock table: deprecated であり、[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定8 が lock file を採る
- MFA delete と Object Lock: [state-backend/ADR-0102](docs/adr/0102-no-mfa-delete-or-object-lock.md)
- AWS Backup による state Bucket の backup（AWS Prescriptive Guidance の Backend best practices が版管理とあわせて推奨する）: AWS Backup は独立したユースケースにせず、関係するユースケースの内部で扱う（[scope.md 第8節](../../docs/v1.0-plan/scope.md)）。このユースケースの回復点は、版管理と保持日数のあいだ上書きされた版を残す lifecycle（[state-backend/ADR-0103](docs/adr/0103-expire-noncurrent-state-versions.md)）が担う。backup を足すかは `backup-restore`（#66）が決める
- resource identity での import: Terraform 1.12 以上を要し、Bucket 名の id で足りる
- backend の `allowed_account_ids`: アカウント ID をリポジトリに書くことになる
- S3 サーバーアクセスログ（Security Hub S3.9）: [state-backend/ADR-0105](docs/adr/0105-no-server-access-logs.md)
- `encrypt = false` で Bucket の既定の暗号化に任せる、`backend.tf` に alias を literal で書く、AWS 管理鍵（`aws/s3`）、S3 Bucket Key: [state-backend/ADR-0101](docs/adr/0101-sse-kms-with-state-key.md) の検討した代替案
- 切り替えの前に SSE-S3 で書かれた state の版を copy-object で書き直す: 実環境への手での変更になる。旧版は lifecycle の日数で消える（[state-backend/ADR-0103](docs/adr/0103-expire-noncurrent-state-versions.md)）

## 公式推奨からの逸脱（[ADR-0207](../../docs/adr/0207-default-value-policy.md) 決定11）

記録は use-case ADR が持ち、一般 module に由来する逸脱はその module の `README.md` が持つ（[ADR-0207](../../docs/adr/0207-default-value-policy.md) 決定11）。一覧は [`docs/adr/README.md`](docs/adr/README.md)。

- 管理アカウント自身の state Bucket を管理アカウントに置く: [state-backend/ADR-0001](docs/adr/0001-management-account-placement.md)
- 新しいアカウントの段1 から、段5 で state を書き換える最初の CI の apply まで、state を SSE-S3 で書き、段4 の apply まで既定の暗号化を AWS の既定に頼る: [state-backend/ADR-0101](docs/adr/0101-sse-kms-with-state-key.md)
- MFA delete と Object Lock を掛けない: [state-backend/ADR-0102](docs/adr/0102-no-mfa-delete-or-object-lock.md)
- 3つの Bucket に S3 サーバーアクセスログを持たせない: [state-backend/ADR-0105](docs/adr/0105-no-server-access-logs.md)
- **KMS.3（削除予定の鍵）が sandbox の複製の destroy の後に Finding を出す。** 期待残存の鍵である（上の「検証方法」）
- state の鍵の Key Policy が、アカウントへの委任から暗号操作を外す: [`modules/kms`](../../modules/kms/README.md) の「公式推奨からの逸脱」

## 版

- Terraform は `>= 1.7.0, < 2.0.0`。下限はテストが使う `mock_provider` と `override_resource` の要求であり、実行して確かめたのは 1.17.2（`mise.toml`）だけである。identity root は `>= 1.15.0`（[`docs/setup/bootstrap.md`](../../docs/setup/bootstrap.md) の `aws login` の条件）
- AWS Provider は `>= 6.68.0, < 7.0.0`。reference と identity root の lock の版は `providers/` の正本が持つ
