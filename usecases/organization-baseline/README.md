# organization-baseline

AWS Organizations の組織と OU、SCP・RCP・declarative policy・有効化の policy、root の資格情報の中央管理、break-glass、IAM Identity Center の permission set と割当を、管理アカウントに持つユースケース。統制の構成物であり（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定1）、管理アカウントの identity root だけが呼ぶ（[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定3、[organization-baseline/ADR-0001](docs/adr/0001-governance-in-management-identity-root.md)）。

## 解決する問題

環境の境界をアカウントで分け（[scope.md 第10.1節](../../docs/v1.0-plan/scope.md)）、メンバーアカウントの中の主体（root と CI の role を含む）が外せない禁止を、組織の側から掛ける。人の通常の到達経路（IAM Identity Center）が使えないときの緊急の経路（break-glass）を持つ（[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定19）。

## 実行形態とネットワーク境界

- AWS の上で動く処理は無い。管理アカウントの CI の apply-identity の role が、Organizations・IAM・Systems Manager・AWS RAM・IAM Identity Center の API を呼ぶ。最初の作成だけは、bootstrap の段4 の一時 IAM user が呼ぶ（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定1・9）
- Organizations の API は global の endpoint（`organizations.us-east-1.amazonaws.com`）を、IAM は `iam.amazonaws.com` を、Systems Manager と RAM は provider のリージョンの endpoint を呼ぶ
- 委任管理者の指定は、GuardDuty・Inspector・Security Hub・Macie の API を [repository-wide/ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md) の使うリージョン（provider のリージョンと us-east-1）の各リージョンの endpoint で、CloudTrail の API を provider のリージョンの endpoint で呼ぶ。IAM Identity Center の permission set と割当は、SSO Admin の API を provider のリージョンの endpoint で呼ぶ。宛先は `.github/egress.toml` の `aws-governance` が持つ
- 外への egress は無い

## 公開契約

| 入力 | 型 | 意味 |
| --- | --- | --- |
| `project` | `string`（英小文字と数字、13文字以内） | policy の名前 `<project>-<policy>`、break-glass の role の名前 `<project>-break-glass`、permission set の名前 `<project>-<キー>` の先頭。SCP はメンバーの state Bucket と CI の role を `deployment-identity`・`state-backend` と同じ token で名指すので、それらと同じ値を渡す。最も長い permission set の名前 `<project>-organization-admin` を IAM Identity Center の上限の32文字に収める。名前はすべての resource に在り後から変えられないので、`identity_center` が null の間も同じ上限を掛ける（[organization-baseline/ADR-0204](docs/adr/0204-identity-center-permission-sets.md) 決定2） |
| `bootstrapping` | `set(string)`（`security`・`log-archive`・`dev`・`stg`・`prd`・`sandbox` のいずれか。既定 `[]`） | 立ち上げ中のメンバーアカウントの env。ここに無いアカウントでは、`OrganizationAccountAccessRole` と立ち上げの読み取りの role の使用を SCP（`deny-bootstrap-role`）が拒む。管理アカウントの identity root が、メンバーの `state-backend`・`deployment-identity` を作り終えるまで入れておき、外す PR で立ち上げを閉じる |
| `bootstrap_read_principal_arn` | `string`（wildcard を含まない IAM role の ARN） | メンバーの立ち上げの読み取りの role（`<project>-bootstrap-read`）を引き受けてよい、管理アカウントの role。管理アカウントの identity root が `deployment-identity` の plan の role の ARN を渡す（[organization-baseline/ADR-0203](docs/adr/0203-member-bootstrap-read-role.md)） |
| `identity_center` | `object({ management_assignments = list(object({ permission_set, user })), member_assignments = optional(list(object({ account, permission_set, group })), []) })`（既定 `null`） | IAM Identity Center の割当。Identity Center を有効にする前（bootstrap の段1-5）は null にし、null のとき permission set・付与・割当を作らない。`permission_set` は閉じた一覧のキー（`read_only`・`terraform_plan`・`billing`・`support`・`organization_admin`・`audit_reader`）、`user`・`group` は人が付けた label（英小文字で始まる32文字以内。人の名前とメールを使わない）、`account` はメンバーアカウントの env。管理アカウントへは USER、メンバーへは GROUP で割り当てる。`organization_admin` はメンバーへ割り当てられず、`management_assignments` に1つ以上要る（null にできない）。`audit_reader` は security のアカウントへの GROUP にだけ割り当てられる。同じ割当を2回書けない（[organization-baseline/ADR-0204](docs/adr/0204-identity-center-permission-sets.md)） |
| `identity_center_manage_role_arn` | `string`（管理アカウントの IAM の role の ARN。既定 `null`） | permission set を作る管理アカウントの CI の role（`deployment-identity` の `identity_center_manage_role_arn`）。permission set の作成を、この値が決まった後（その role に Identity Center の書き込みの権限を付けた後）に行う。`identity_center` が null でないときは null にできず、組織の管理アカウントの role でなければ plan が落ちる（[organization-baseline/ADR-0204](docs/adr/0204-identity-center-permission-sets.md) 決定11） |
| `ec2_report_manage_role_arn` | `string`（IAM の role の ARN。null を受けない） | EC2 の account status report の Bucket・鍵・role を作る管理アカウントの CI の role（`deployment-identity` の `ec2_report_manage_role_arn`）。Bucket・鍵・role の作成を、この値が決まった後（その role に作成の権限を付けた後）に行う。report の鍵の Key Policy が、この role（鍵の削除を除く）と break-glass の role に鍵の管理を許す（[organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md) 決定5） |
| `ec2_report_plan_role_arn` | `string`（IAM の role の ARN。null を受けない） | 管理アカウントの CI の plan の role（`deployment-identity` の `plan_role_arn`）。report の鍵の Key Policy が、この role に鍵の読み取りだけを許す。アカウントへの委任が無いので、IAM の読み取りは鍵に届かない（[organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md) 決定3） |
| `bootstrap_executor_user_name` | `string`（path を持たない IAM user の名前、既定 `null`） | 新しいアカウントの bootstrap で段4 の apply を実行する IAM user。値が在れば、report の鍵の Key Policy がこの user に鍵の管理（21 Action）を許す。段4 の apply が Key Policy を置くので、lockout の安全検査が呼び手の名指しを求めるためである。`state-backend` の同じ名前の入力と同じ値（管理アカウントの identity root の1つの local）を渡し、段5 の最初の変更で `null` に戻す（[organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md) 決定3、[`docs/setup/bootstrap.md`](../../docs/setup/bootstrap.md)） |
| `state_bucket_arn`・`plan_output_bucket_arn`・`apply_output_bucket_arn` | `string`（S3 Bucket の ARN。Bucket 名は63文字以内） | 管理アカウントの state・plan の出力・apply の出力の Bucket（`state-backend` の出力）。`organization_admin` の permission set に、これらと object の書き込みを拒ませる |
| `state_key_arn` | `string`（KMS の鍵の ARN。alias を受けない） | 管理アカウントの state の鍵（`state-backend` の出力）。`organization_admin` の permission set に、この鍵の変更と暗号操作を拒ませる |
| `output_key_arn` | `string`（KMS の鍵の ARN。alias を受けない） | 管理アカウントの plan と apply の出力の鍵（`state-backend` の出力）。`organization_admin` の permission set に、この鍵の変更と暗号操作を拒ませる |

| 出力 | 使う側 |
| --- | --- |
| `break_glass_arns` | 管理アカウントの break-glass の IAM user 2つ・group・role の ARN。管理アカウントの identity root が `deployment-identity` へ渡し、apply の role にこれらの変更を拒ませる |
| `account_ids` | メンバーアカウントの env から ID への map。管理アカウントの identity root の中で、アカウントを名指す usecase が使う |
| `account_ids_parameter_arn` | `account_ids` を JSON で持つ parameter の ARN。メンバーの root は state を読めないので、この parameter を ARN で読む（[ADR-0605](../../docs/adr/0605-cross-account-values-via-shared-parameter.md)） |
| `bootstrapping_account_ids` | `bootstrapping` に入れたメンバーアカウントの env から ID への map。管理アカウントの identity root が、立ち上げの provider の引き受け先に使い、`deployment-identity` の `bootstrap_member_account_ids` へ渡して、引き受けをこのアカウントに限る |
| `bootstrap_read_role` | メンバーへ配る立ち上げの読み取りの role の名前と path（`object({ name, path })`）。管理アカウントの identity root が `deployment-identity` へ渡し、その role を配る StackSet の権限と、plan の role の引き受けの Resource にさせる |
| `member_break_glass_role` | メンバーへ配る break-glass の role の名前と path（`object({ name, path })`）。管理アカウントの identity root が、立ち上げの中のメンバーの `deployment-identity` に渡す break-glass の ARN を組む |
| `break_glass_role_arn` | 管理アカウントの break-glass の role の ARN。名前から組むので plan の時点で決まり、それを名指す policy は role の作成を待つ。管理アカウントの identity root が `state-backend` の `break_glass_role_arn` に渡す。v1.0.0 まで、所有者が管理アカウントの2つの root を手元から apply するための一時の output で、v1.0.0 で消す <!-- v1.0.0 で削除: #141 --> |
| `identity_center_instance_arn` | IAM Identity Center のインスタンスの ARN（`string`。`identity_center` が null なら null）。`deployment-identity` が Identity Center の権限の Resource を組む。permission set の ARN・identity store の ID・主体の ID は出さない |
| `ec2_report` | EC2 の account status report の出力の Bucket の名前と ARN、report を始める role の ARN、鍵の alias の名前（`object({ bucket_name, bucket_arn, role_arn, key_alias_name })`）。名前から組むので plan で決まる。管理アカウントの identity root が `deployment-identity` へ渡し、apply-identity の権限と apply の role の Deny にさせる。人が report の profile の `role_arn` に写す |

- メンバーアカウントのメールは入力に取らない。管理アカウントの SSM の String の parameter `/<project>/organization-baseline/member-account-emails`（JSON の object。env からメールへ）を読む。人が置く（[`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md)）。key の集合が対応表と一致しないか、値がメールの形でなければ plan が落ちる
- Identity Center の割当の主体の ID は入力に取らない。`identity_center` が null でないとき、管理アカウントの SSM の String の parameter `/<project>/organization-baseline/identity-center-principals`（JSON の object。`users` と `groups` のそれぞれに label から Identity Store の ID へ）を読む。人が置く（[`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) の 3.3）。key が `users` と `groups` だけでないか、label か ID の形が `users`・`groups` のそれぞれで違うか、同じ label が両方に在るか、割当が名指す label が無ければ plan が落ちる。provider のリージョンに Identity Center のインスタンスがちょうど1つ無くても plan が落ちる

- ログの所在: 無い。Organizations と IAM の API の記録は CloudTrail が持ち、その配置は `security-tooling` と `audit-evidence` が持つ
- 基盤系アラームの通知先 Topic ARN: 受けない。break-glass の user のサインイン、break-glass の role の引き受け、root の使用、`sts:AssumeRoot` の呼び出しの通知は `security-tooling` と `ops-notification` が持つ

## 持つもの

- 組織（all features。SCP・RCP・EC2 の declarative policy・GuardDuty と Inspector の policy を有効にする）と、IAM の信頼アクセス、root の資格情報の中央管理（`RootCredentialsManagement`・`RootSessions`）
- OU の木: Root の直下に Security・Workloads・Sandbox・PolicyStaging、Workloads の下に Prod・NonProd（[organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md)）
- SCP 12個・RCP 2つ・EC2 の declarative policy 1つ・有効化の policy 2つ（Inspector・GuardDuty）と、その付け先。Root には組織からの離脱とアカウントの閉鎖の拒否だけを付け、立ち上げを終えたメンバーアカウントには `deny-bootstrap-role` を直接付け、管理アカウントには GuardDuty の有効化の policy だけを直接付け（下の行）、ほかの policy は、PolicyStaging で試している `deny-detection-stop` を除いて、最終の付け先に付ける。新しい SCP・declarative policy は PolicyStaging に付けて試し、確かめた後で最終の付け先へ広げる。有効化の policy は PolicyStaging で試さず、最終の付け先のうち Sandbox に先に付ける（PolicyStaging への付けは試しではなく、Sandbox の写しである）。広げた policy とその OU の付け先は `internal/organization/policies.tf` の `local.final_targets` が、管理アカウントへの直の付けは同じファイルの `aws_organizations_policy_attachment.management` が、PolicyStaging で試している policy は同じファイルの `local.attachments` の PolicyStaging の一覧が持ち、試している policy は `deny-detection-stop` である。最終の付け先は [organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) 決定5-7 が持ち、広げた policy は、最終の付け先に Sandbox を含むもの（試しの間の sandbox に効かせる）を除いて PolicyStaging から外す（同 決定4）。PolicyStaging に直接付く SCP は、外さない既定の `FullAWSAccess` を含めて9で、付け先ごとの上限は10である（[AWS Organizations の quota](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html)。`internal/organization/tests/organization.tftest.hcl` の `attachments` が、すべての付け先の SCP と、外せない `RCPFullAWSAccess` を含めて5の RCP の上限を見る）。最終の付け先に Sandbox を含む SCP（決定5 の表の8つ）は広げても PolicyStaging に残るので、すべてを広げた後も PolicyStaging の SCP は `FullAWSAccess` を含めて9で、同時に試せる SCP は1つまでである
- 管理アカウントの break-glass の IAM user 2つ、group とその policy、break-glass の role（`AdministratorAccess`）、IAM の password policy（[organization-baseline/ADR-0201](docs/adr/0201-break-glass.md)）
- group の policy の `aws login` の2文（同じ端末の流れの `oauth2/public-client/localhost` に限る。[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定19 の期間だけ） <!-- v1.0.0 で削除: #141 -->
- メンバーアカウント security と log-archive（Security OU）、dev と stg（NonProd OU）、prd（Prod OU）、sandbox（Sandbox OU）。env と OU の対応表は `internal/organization/accounts.tf` の1つの local が持つ。`OrganizationAccountAccessRole`・請求情報への IAM の到達・閉じない削除は書かず、AWS と Provider の既定に任せる（Provider の Read はこの3つを state に書かないので、書くと import の後に作り直しの差分が出る）。名前は `<project>-<env>` で変えない
- 立ち上げを終えたメンバーアカウントに付ける `deny-bootstrap-role`（アカウントごと）
- アカウントの ID の一覧の parameter（`/<project>/organization-baseline/account-ids`、advanced tier の String。env から ID への JSON）と、それを組織へ読み取りだけで共有する AWS RAM の共有（`<project>-account-ids`、組織の外の principal を許さない）。RAM の組織との共有の有効化は持たず、人が行う（[`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) 3.11、[ADR-0605](../../docs/adr/0605-cross-account-values-via-shared-parameter.md)）
- セキュリティのサービス（GuardDuty・Inspector・Security Hub・Amazon Macie・CloudTrail・AWS Config・IAM Access Analyzer）の委任管理者を security のアカウントにする指定（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定1）。GuardDuty・Inspector・Security Hub・Macie はリージョンごとで、[repository-wide/ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md) の使うリージョン（provider のリージョンと us-east-1）の各リージョンに置く（同 決定1）。CloudTrail は CloudTrail の API で、Config と Access Analyzer は Organizations の API で登録する。委任管理者の側の設定（組織の trail、GuardDuty の組織の設定など）は `security-tooling`（#473）が持つ
- Inspector の有効化の policy（`inspector-scans`）。scan type の有効・無効を Organizations の policy で配る。型・文書の形・付け先はこのユースケースが持ち（[organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) 決定13）、有効にする scan type とリージョンは [security-tooling/ADR-0401](../security-tooling/docs/adr/0401-inspector-scan-types-by-organizations-policy.md) が決める。付け先は Security・Workloads・Sandbox で、最終の付け先に Sandbox を含むので PolicyStaging にも付く（同 決定4）。付けた後の状態は、読み取りで確かめる（手順は [`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) の 3.16）
- GuardDuty の有効化の policy（`guardduty-enablement`）。GuardDuty と保護プランを Organizations の policy で有効にする。型・文書の形・付け先はこのユースケースが持ち（[organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) 決定14）、有効にする保護プランとリージョンは [security-tooling/ADR-0402](../security-tooling/docs/adr/0402-guardduty-enablement-by-organization-policy.md) が決める。付け先は Security・Workloads・Sandbox の OU と管理アカウントで、最終の付け先に Sandbox を含むので PolicyStaging にも付く。管理アカウントには直に付け、その前に管理アカウントに GuardDuty の service-linked role（`AWSServiceRoleForAmazonGuardDuty`。description と tag を書かず、`prevent_destroy`）を置く（同 決定4・14）。付けた後の状態は、読み取りで確かめる（手順は [`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) の 3.17）
- メンバーアカウントの break-glass の role を配る CloudFormation の StackSet（service-managed、自動展開）と、組織の Root を対象にした stack instance（[organization-baseline/ADR-0202](docs/adr/0202-member-break-glass-via-stacksets.md)）
- メンバーアカウントの立ち上げの読み取りの role（`<project>-bootstrap-read`、path `/bootstrap/`）を配る StackSet と stack instance（同じ形。[organization-baseline/ADR-0203](docs/adr/0203-member-bootstrap-read-role.md)）
- `identity_center` が null でないとき、IAM Identity Center の permission set 6つ（閉じた一覧）、その AWS managed policy の排他の付与、`organization_admin` の Deny だけの inline policy（`sts:AssumeRoot` と、管理アカウントの CI の role と policy・OIDC provider・3つの Bucket・state の鍵の書き込みと、使うリージョン（provider のリージョンと us-east-1）の外への要求を拒む。後者はメンバーの SCP と同じ AWS の例の `NotAction` とリージョンの条件で、SCP の例外の条件（`ArnNotLike`・`Null`）は持たない）、`audit_reader` の inline policy（security のアカウントの調査用の role `<project>-security-sec-audit-reader` への `sts:AssumeRole` の Allow 1文。[security-tooling/ADR-0501](../security-tooling/docs/adr/0501-audit-evidence-reader-role.md)）、管理アカウントへの USER の割当、メンバーアカウントへの GROUP の割当（[organization-baseline/ADR-0204](docs/adr/0204-identity-center-permission-sets.md)）。インスタンスは人が有効にし、data source で読む

- EC2 の account status report の出力の Bucket（`<project>-ec2-report-<account>-<region>-an`。版管理、30日で失効、SSE-KMS、Deny だけの Bucket Policy）と専用の鍵（`alias/<project>-ec2-report`。Key Policy はアカウントへ管理を委任せず、管理を apply-identity の role（鍵の削除を除く）と break-glass の role に、読み取りを plan の role に、暗号操作を report の role に名指す）と、report を始める role（`<project>-ec2-report`、path `/ec2-report/`。管理アカウントの `organization_admin` の permission set の role だけが引き受ける）。`identity_center` の有無によらず作る（[organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md)）

組織、OU、メンバーアカウント、break-glass の IAM user と role、StackSet と stack instance、permission set に `prevent_destroy` を付ける。組織、OU、メンバーアカウント、IAM user、StackSet と stack instance、permission set は `conftest/plan/decl.json` の `stateful_protection.protected_types` に載り、CI の plan と apply が削除・置換・管理からの除外を落とす（[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md) 決定11）。

## supported / unsupported

supported:

- 管理アカウントが1つの組織で、7つのアカウント（管理・security・log-archive・sandbox・dev・stg・prd）を持つ構成（[scope.md 第10.1節](../../docs/v1.0-plan/scope.md)）
- 組織をこの usecase の apply で作る構成

unsupported:

- 同一アカウント構成（1つのアカウントに複数の環境の役割を持たせる構成と、組織を作らない構成。#99）
- 既に組織を持つ管理アカウント。組織を `import` で取り込む手順は持たない
- IAM Identity Center を provider のリージョン（`ap-northeast-1`）のほかで有効にした組織
- Identity Center の管理、root の資格情報の中央管理の委任（[organization-baseline/ADR-0001](docs/adr/0001-governance-in-management-identity-root.md)）
- 利用者が SCP・RCP・declarative policy・有効化の policy の中身や付け先を入力で変えること
- account status report の保持の日数を入力で変えること。Identity Center を有効にする前（bootstrap の段1-5）に report を作ること。その間は report の role を引き受けられる主体が無い（[organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md)）
- 信頼アクセスの一覧を Terraform で持つこと。各サービスの側で有効化する。CloudTrail・Config・Access Analyzer の信頼アクセスは委任管理者の指定より前に、EC2 の信頼アクセスは EC2 の declarative policy の account status report の前に、人が有効にする（[`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) の 3.9）
- `aws` のほかの partition。委任管理者を置くリージョンの集合（repository-wide/ADR-0209）を持たないので、plan を止める
- ユーザーとグループと membership を Terraform で持つこと。IdP か Identity Center の directory が持つ
- Identity Center の構成（identity source・MFA・セッションの既定）を Terraform で持つこと。人の手順が持つ（[`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) の 3.3）
- permission set の一覧・中身・セッションを入力で変えること。管理アカウントへ group で割り当てること（[organization-baseline/ADR-0204](docs/adr/0204-identity-center-permission-sets.md) 決定1・4）
- 主体の ID を plan から隠すこと。parameter の値は plan の JSON と state に平文で入る。どちらも暗号化した Bucket にだけ置く
- 管理アカウントの root による変更。SCP が効かない（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定11）
- メンバーアカウントの名前の変更。apply-identity の role に `account:PutAccountName` を与えないので、名前が変わる変更は apply で拒まれる
- メンバーアカウントのメールを Terraform で変えること。メールの変更は作り直しになり、`prevent_destroy` が止める。AWS の側で変えてから parameter を合わせる（[`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md)）
- メールを plan から隠すこと。parameter の値は plan の JSON に平文で入る。plan の JSON は暗号化した tfplan の Bucket にだけ置く

## 所有者

- この usecase: 組織・OU・policy とその付け先、root の中央管理、管理アカウントの break-glass と password policy、メンバーアカウントの break-glass の role を配る StackSet、IAM Identity Center の permission set と割当（`support` の割当が、割り当てたアカウントで Security Hub の IAM.18 を満たす）
- `account-baseline`: アカウント単位の安全側の設定の停止の拒否（`deny-baseline-stop`）と、opt-in のリージョンの有効化の拒否（`deny-enable-region` の `DenyEnableRegion`）の中身（Security・Workloads・Sandbox。[account-baseline/ADR-0201](../account-baseline/docs/adr/0201-baseline-settings-changed-only-by-ci-apply.md)）。付け先はこの usecase が持つ。アカウントの代替の連絡先（Security Hub の Account.1）。メンバーアカウントの password policy（IAM.7・15・16）。メンバーの apply の role がそれを書く。deployment-identity の `DenyGovernanceChange` は password policy の更新を管理アカウントでだけ拒む（deployment-identity/ADR-0201 決定5）
- `security-tooling`: 組織の検知（組織の trail とその CloudWatch Logs への配送、GuardDuty とその通知、Inspector、Security Hub、Config の集約）を止める操作・隠す操作・有効にする操作の拒否（`deny-detection-stop`）の中身（Security・Workloads・Sandbox。[security-tooling/ADR-0201](../security-tooling/docs/adr/0201-detection-stop-denied-by-scp.md)）。付け先はこの usecase が持つ
- `audit-evidence`: 監査ログの保管庫と鍵を守る拒否（Security。`protect-log-vault`）の中身（[audit-evidence/ADR-0105](../audit-evidence/docs/adr/0105-vault-config-changed-only-by-ci-apply.md)）

## 依存するユースケースと判断 Issue

- `deployment-identity`: 管理アカウントの apply-identity の role に、この usecase の resource を変える権限と、apply の role にそれを拒ませる Deny が要る。初回は bootstrap の段4 が、権限とこの usecase の resource を同じ apply で作る（[ADR-0602](../../docs/adr/0602-bootstrap-and-ci-authentication.md) 決定1）。以後、この usecase の resource を足す変更は、その権限の変更と同じ昇格でよい（deployment-identity/ADR-0201 の影響）
- `deployment-identity`（Identity Center）: 管理アカウントの apply-identity の role に permission set・付与・割当の書き込みと、管理アカウントへの割当で Identity Center が呼び手の資格情報で作る IAM role への書き込みが、plan の role にその読み取りが要る。`identity_center_instance_arn` がその Resource を組む。plan の role には、主体の parameter の読み取りも要る（`identity_center_instance_arn` によらず置かれる）
- `deployment-identity`（account status report）: 管理アカウントの apply-identity の role に report の Bucket・鍵・role の作成と設定が、plan の role にその読み取り（鍵は Key Policy の名指し）が、apply の role にその変更を拒む Deny が要る。`ec2_report` がその Resource を組み、`ec2_report_manage_role_arn` が作成を付与の後に置く（[deployment-identity/ADR-0201](../deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定3-5・7）
- 判断 Issue: #21（7つのアカウント、OU、break-glass、Identity Center、データ境界の決定）、#99、#142、#156、#128

## 検証方法

区分は「破棄すると認証や組織の構造を失う」（[scope.md 第11.1節](../../docs/v1.0-plan/scope.md)、[ADR-0401](../../docs/adr/0401-testing-policy.md) 決定14）。sandbox での apply と destroy、残存検出を行わない。代わりに次を行う。

- Unit Test（`terraform test` + `mock_provider`）: `internal/organization` が OU の木、policy の文書と付け先、文書の大きさ、メンバーアカウントの名前・メール・置く OU と立ち上げの SCP の付け先を、`internal/break-glass` が user・group・role・password policy と、メンバーの role を配る StackSet を、`internal/bootstrap-access` が立ち上げの読み取りの role を配る StackSet を、`internal/account-ids` がアカウントの ID の一覧の parameter と共有を、`internal/access` が permission set・排他の付与・inline policy の文と長さ・割当と、インスタンスと主体の parameter の検査を、`internal/ec2-report` が account status report の Bucket・Bucket Policy・鍵の Key Policy・role の信頼と inline policy を固定する。`tests/` が入力の検査と出力の配線を固定する
- Policy Test: `plan.organization_baseline_scp`（`PLAN-ORG-*`）と `plan.organization_baseline_break_glass`（`PLAN-BG-*`）と `plan.organization_baseline_bootstrap_read`（`PLAN-BR-*`）と `plan.organization_baseline_access`（`PLAN-IDC-*`）と `plan.organization_baseline_ec2_report`（`PLAN-EC2R-*`）と `plan.iam_role_attachment_pairing`（`PLAN-ATTACH-*`）が、reference の mock の plan で見る。実 plan には掛けない。共有が組織の外の principal を許さないことは `plan.ram_resource_share`（`PLAN-RAM-01`）が見る
- HCL の検査: `conftest/hcl/resource_order/decl.json` が、割当が inline policy と排他の付与の後に作られることと、policy の付けが GuardDuty と Inspector の委任管理者の指定の後に、管理アカウントへの GuardDuty の policy の付けが GuardDuty の service-linked role と委任管理者の指定の後に作られること（`depends_on`。IAM の反映の完了は見ない）を見る
- 拒まれるべき操作が拒まれることを人が確かめる（下の手順。PolicyStaging で試している SCP は `make setup-organization-baseline-staging-probe`、通常の配置の sandbox に効く SCP は `make setup-organization-baseline-deny-probe`。要求と打たない理由の一覧は2つの入口で共有する）。結果を Pull Request に記録し、行わなかったものは行わなかったと書く
- drift が0であること: 昇格の後の次の plan が変更を示さないこと

人が行う手順は [`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) が持つ。break-glass を実際に使えることは、45日より短い間隔（毎月）で人が確かめる。

破棄しない形で検出できなくなる故障モード（[ADR-0401](../../docs/adr/0401-testing-policy.md) 決定17）:

| 故障モード | 起きたときの症状 | 代わりに検出するもの |
| --- | --- | --- |
| root の中央管理の有効化が、アカウントの作成より後になる | 既存のメンバーに root の資格情報が残る | `depends_on` と、人の確認（`aws iam list-organizations-features`） |
| アカウントの作成が途中で失敗し、アカウントは在るが state に無い | 再実行がメールの重複で落ちる | 人が手順書の回復（`import` block の Pull Request）で取り込む |
| 新しいアカウントへの break-glass の StackSet の自動展開が失敗する | 新しいアカウントへ break-glass で入れない | 昇格の後の人の確認（stack instance が `CURRENT`、引き受け） |
| 立ち上げの読み取りの role の読み取りが、立ち上げの plan に足りない | 立ち上げの CI の plan が `AccessDenied` で落ちる（書き込みには広がらない） | `PLAN-BR-04`（plan の role の読みとの突き合わせ）と `PLAN-BR-07`（reference のメンバーの形の instance の構成物の ARN ごとの、Action と Resource の組）と、最初の立ち上げの CI の plan |
| `aws:PrincipalArn` の条件が、assumed-role のセッションや root のセッションに一致しない | SCP が拒まない、または回復の経路を拒む | Policy Test は文書の形までしか見ない。PolicyStaging での人の確認 |
| 実 API が読み戻した policy の文書が宣言と違う | plan が毎回差分を出す | 昇格の後の plan |
| RCP が想定しない AWS のサービスの経路を止める | 配送や連携が止まる | 付けた直後の読み取りの確認（RCP は PolicyStaging では本番の文を試せない。organization-baseline/ADR-0101 決定4） |
| declarative policy が既存の EC2 の設定と衝突する | 起動や API が拒まれる | 付ける前の account status report |
| account status report の書き込みが Bucket Policy か Key Policy に拒まれる | `make setup-organization-baseline-ec2-report-check` が report の object を見つけない | 初回の実行。組織の trail は S3 の data event を記録しないので、拒否は記録に残らない（[organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md) の失敗時の扱い） |
| 管理アカウントへの割当で、Identity Center が呼び手の資格情報で行う IAM の操作が、CI の role に与えた権限の外になる | 初回の apply が `AccessDenied` で落ち、permission set は在るのに割当が無い | 昇格の後の CloudTrail（拒否の Action と Resource）。再実行で割当が作られる |
| 割当の provision が失敗し、割当が tainted で残る | 次の plan が割当の作り直しを示す | 割当は保護の型でないので、次の apply が作り直す |
| permission set の作成の直後の読み戻しが拒まれ、tainted で残る | `prevent_destroy` が次の plan を止める | 作ったばかりで割当も付与も無いので、permission set を消せる人の資格情報で AWS の側から消し、失敗した job を走らせ直す。refresh が state から外し、apply が作り直す。`organization_admin` が在るときは、その資格情報で tainted を外してもよい（[`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) 3.3） |
| `organization_admin` の Deny が、人の誤操作でなく意図した変更を止める | bootstrap の構成物を `organization_admin` で直せない | 直すのは CI の経路か break-glass の role である（[organization-baseline/ADR-0204](docs/adr/0204-identity-center-permission-sets.md) の意図的に捨てるもの） |

| RAM の組織との共有が無効なまま、共有の宛先を作る | 昇格の apply が共有の宛先の作成で落ちる（宛先は state に残らない） | 昇格の前の人の手順（[`docs/setup/organization-baseline.md`](../../docs/setup/organization-baseline.md) 3.11）と `make setup-organization-baseline-ram-sharing-check` |
| メンバーアカウントから共有の parameter が見えない | メンバーの root の plan が parameter の読み取りで落ちる | メンバーの root の最初の CI の plan |

## 公式実装の参照（[ADR-0206](../../docs/adr/0206-official-implementations-as-reference.md) 決定7・8）

参照日: 2026-11-19（break-glass の role の attachment の項は 2026-11-20、Identity Center の項と `aws login` の項は 2026-11-27、account status report の項は 2026-12-06、`deny-baseline-stop` の文を分ける項と、それが拒む access-analyzer の Action の項は 2026-12-08、使うリージョンの外への要求の拒否の項は 2026-12-09、Amazon Macie の委任管理者の項は 2026-12-11、GuardDuty の service-linked role と管理アカウントへの GuardDuty の policy の付けの項は 2026-12-12）

- AWS / HashiCorp が publisher の Registry module: `aws`・`aws-ia`・`hashicorp` の namespace の一覧から引いた。account status report は Registry の検索（`declarative policies`・`declarative policy`・`account status report`）で該当が無かった
- account status report の一次資料: EC2 API Reference（`StartDeclarativePoliciesReport`・`GetDeclarativePoliciesReportSummary`・`DeclarativePoliciesReport`・`AttributeSummary`・`RegionalSummary`）、AWS Organizations User Guide「Generating the account status report for EC2 policies」、Service Authorization Reference（EC2・Organizations）
- 参照した一次資料: AWS Provider v6.70.0 の文書と source（`organizations_organization`・`organizations_aws_service_access`・`iam_organizations_features`・`organizations_policy`）、AWS Provider v6.73.0 の `aws_iam_role`・`aws_iam_role_policy_attachment`・`aws_iam_role_policy_attachments_exclusive` の文書と `internal/service/iam/role.go`、AWS Organizations User Guide（管理アカウントのベストプラクティス、SCP、RCP、declarative policy、既定の統制、信頼アクセス、クォータ）、IAM User Guide（root の中央管理、`aws:AssumedRoot`）、whitepaper「Organizing Your AWS Environment Using Multiple Accounts」、AWS Security Reference Architecture、Well-Architected Framework（2026-11-16 の版。FND01・FND02・FND05）、Security Hub の標準（FSBP、CIS AWS Foundations Benchmark v3.0.0・v5.0.0）、AWS Provider v6.73.0 の `ssoadmin_permission_set`・`ssoadmin_managed_policy_attachments_exclusive`・`ssoadmin_permission_set_inline_policy`・`ssoadmin_account_assignment`・`data.ssoadmin_instances` の schema と source、IAM Identity Center User Guide（Delegated administration の Best practices、Referencing permission sets、Identity-based policy examples、Quotas）、`aws-ia/iam-identity-center` v1.0.4 の `main.tf`・`data.tf`

採用した知見:

- `aws_service_access_principals` は `Optional` で `Computed` でないので書かず、変更を無視する。IAM の信頼アクセスだけ `aws_organizations_aws_service_access` で持つ。policy の `type` に `RESOURCE_CONTROL_POLICY`・`DECLARATIVE_POLICY_EC2`（AWS Provider v6.70.0 の文書と source）
- Root への `DenyLeaveOrganizationAndCloseAccount` と同じ文、新しい policy を Root に試験なしに付けない、信頼アクセスをサービスの側で有効化する、SCP の文書は10,240文字・RCP は5,120文字まで（AWS Organizations User Guide）
- `deny-root-user` を `Null aws:AssumedRoot` の形で書く（IAM User Guide）
- OU の木（Security・Workloads（Prod・NonProd）・Sandbox・Policy Staging）、break-glass を管理アカウントの IAM user で持つ形（whitepaper）
- Security Tooling・Log Archive のアカウントの分離（SRA）
- メンバーの root と IAM user を SCP で縛る、データ境界の SCP と RCP、検知の停止の拒否（Well-Architected Framework）
- break-glass の role に `AdministratorAccess` を `aws_iam_role_policy_attachment` で付け、排他の resource を併用して同じ ARN を載せる（AWS Provider v6.73.0、[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定21）
- IAM.2（group で権限を与える）、IAM.7・IAM.15・IAM.16（password policy）（Security Hub の標準）
- `aws login` の権限を `signin:AuthorizeOAuth2Access` と `signin:CreateOAuth2Token` の2つにし、Resource を resource type `oauth2-public-client-localhost`（`arn:${Partition}:signin:${Region}:${Account}:oauth2/public-client/localhost`）に限る。`signin:OAuthGrantType` は `CreateOAuth2Token` にだけ在る条件キーなので、文を分ける（AWS CLI User Guide の `aws login`、Service Authorization Reference の AWS Sign-In、AWS Sign-In condition keys reference） <!-- v1.0.0 で削除: #141 -->
- `aws-ia/iam-identity-center` を permission set と割当の形の参照先とする（Registry module）。インスタンスを `data.aws_ssoadmin_instances` で読む形を採る
- 共有する parameter を advanced tier にし、AWS RAM で組織を宛先に共有する。共有の宛先は読み取りだけの既定の permission を受ける（Systems Manager User Guide「Working with shared parameters」、2026-11-27 参照）
- 管理アカウントへは USER だけを割り当てる、少なくとも1つの割当を残す（IAM Identity Center User Guide。[organization-baseline/ADR-0204](docs/adr/0204-identity-center-permission-sets.md) 決定4・6）
- メンバーへは group で割り当てる（Well-Architected FND02-BP03）
- permission set の inline policy は空白を除いて 10,240 文字まで（IAM Identity Center User Guide の Quotas）
- `principal_id` の形（AWS Provider v6.73.0 の `account_assignment.go`）を、主体の parameter の検査に使う

- account status report の出力を、呼び手と同じアカウントの Bucket に identity policy だけで書く形と、書き込みに `s3:PutObject` と鍵の生成が要ること（AWS Organizations User Guide。鍵は Key Policy が名指す。[organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md) 決定1・3）
- `ec2:StartDeclarativePoliciesReport`・`ec2:DescribeDeclarativePoliciesReports` を Resource `"*"` で、要約の読み取りと取り消しを `declarative-policies-report` の resource で与える（Service Authorization Reference）
- `deny-baseline-stop` を1つの SCP のまま2つの文に分け、Config の Action の文にだけ sandbox の Config の検証の role の例外を足す（[account-baseline/ADR-0201](../account-baseline/docs/adr/0201-baseline-settings-changed-only-by-ci-apply.md) 決定2）。明示の Deny は1つでも当たれば Deny になるので、同じ Action を両方の文に置かない（IAM User Guide「How AWS enforcement code logic evaluates requests to allow or deny access」）。否定の演算子に並べた値は NOR で評価され、ARN の演算子は ARN を成分ごとに比べるので、アカウントの欄を ID に固定した値は、ほかのアカウントの同じ名前の role に当たらない（同「Conditions with multiple context keys or values」「IAM JSON policy elements: Condition operators」）。`aws:PrincipalArn` には role の ARN を書き、引き受けたセッションの ARN を書かない（同「AWS global condition context keys」）。Config の7つの Action の名前（Service Authorization Reference の AWS Config）。SCP の文の変更は付いているすべてのアカウントに直ちに効き、SCP は権限を与えない（AWS Organizations User Guide「Updating organization policies with AWS Organizations」「Service control policies (SCPs)」）
- 条件キーの ARN は ID に変換されず、同じ名前で作り直した role にも当たる（IAM User Guide「AWS JSON policy elements: Principal」）。例外が role の在る無しと引き受けられる主体を見ないことを、[account-baseline/ADR-0201](../account-baseline/docs/adr/0201-baseline-settings-changed-only-by-ci-apply.md) の保証しないことに書く
- `deny-baseline-stop` が拒む `access-analyzer:DeleteAnalyzer`・`access-analyzer:CreateArchiveRule`・`access-analyzer:UpdateArchiveRule` は、IAM の Action として載っている（Service Authorization Reference「Actions, resources, and condition keys for AWS IAM Access Analyzer」の Actions の表。service prefix は `access-analyzer`、どれも Access level は Write）
- 使うリージョンの外への要求を拒む SCP の形（`Effect: Deny`・`NotAction` で global のサービスを外す・`Resource: "*"`・`StringNotEquals aws:RequestedRegion`・`ArnNotLike aws:PrincipalARN` の例外）と `NotAction` の一覧（aws-samples/service-control-policy-examples の `Region-controls/Deny-access-to-AWS-based-on-the-requested-AWS-region.json`、commit `d6e8a4312360`。42件を原文と照らして一致。AWS Organizations User Guide の SCP の例の頁は、この repository を案内する）。一覧は `config:*`・`kms:*`・`sts:*` を含む。それらを外す理由は原文に無い
- AWS Control Tower の Region deny の control も、IAM・AWS Organizations などの global のサービスを外す（AWS Control Tower User Guide「Region deny」）
- Amazon Macie の委任管理者を、管理アカウントからリージョンごとに、すべてのリージョンで同じアカウントへ指定する。指定が Organizations の信頼アクセスを有効にするので、人の手順を挟まない。指定は、委任管理者のアカウントのそのリージョンで Macie そのものも有効にする（どちらも Amazon Macie User Guide の、組織の委任管理者の指定の頁）。指定と解除は管理アカウントだけが行える（同）。AWS Provider v6.73.0 の `aws_macie2_organization_admin_account`（`admin_account_id`）で持つ
- 管理アカウントで GuardDuty を有効にするのは、管理アカウントに `AWSServiceRoleForAmazonGuardDuty` が在るときだけである（Amazon GuardDuty User Guide「Considerations and limitations」）。そこで、管理アカウントへの GuardDuty の policy の付けを、同じ root で作る service-linked role への明示の依存の後に置く（[organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) 決定14）。role 名と path（`aws-service-role/guardduty.amazonaws.com/`）は Amazon GuardDuty User Guide「Service-linked role permissions for GuardDuty」による。GuardDuty の policy は Root・OU・アカウントに付けられる（AWS Organizations User Guide「Amazon GuardDuty policies」）。AWS Provider v6.73.0 の `aws_iam_service_linked_role`（`aws_service_name`）と `aws_organizations_policy_attachment` で持つ

採用しなかった知見と理由:

- service-linked role の作成の権限の例の `StringLike`（Amazon GuardDuty User Guide「Service-linked role permissions for GuardDuty」）: 値に wildcard が無いので、CI の権限は `StringEquals` にした（[deployment-identity/ADR-0201](../deployment-identity/docs/adr/0201-enumerated-permissions.md)）。同じ例の `iam:PutRolePolicy`・`iam:DeleteRolePolicy`・`guardduty:*` は、Provider の作成・読み取りが呼ばないので与えない
- 例外の違う Action を別の SCP に分ける形: 付け先ごとに直接付けられる SCP は10までで（AWS Organizations User Guide「Quotas and service limits for AWS Organizations」）、例外の違いは文を分ければ書ける（[account-baseline/ADR-0201](../account-baseline/docs/adr/0201-baseline-settings-changed-only-by-ci-apply.md) 案C）
- Config の検証の role の ARN のアカウントの欄を、CI の apply の role と同じ `*` にする形: その名前の role を持つすべてのメンバーで Config の Action の例外になる。sandbox のアカウントの ID に固定する（[account-baseline/ADR-0201](../account-baseline/docs/adr/0201-baseline-settings-changed-only-by-ci-apply.md) 決定2）
- EC2 API Reference の Bucket Policy の例の `aws:CalledViaLast` の Allow: 値が AWS Organizations User Guide の例と食い違い、同じアカウントの Bucket では Bucket Policy が要らない（[organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md) 案D）
- report を Bucket に無期限に残す既定: 30日で失効させる（同 決定2）
- `aws_service_access_principals` の一覧: 併用で互いに上書きする
- `PutResourcePolicy` による parameter の共有: 標準の共有への昇格の手順が別に要り、AWS も RAM を勧める（Systems Manager User Guide「Working with shared parameters」）
- 共有の permission の明示（`permission_arns`）: 既定の permission が読み取りだけで、名前の ARN を文書で確かめられなかった
- allow-list の SCP: [organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) 案B
- Infrastructure・Suspended の OU（whitepaper）: 要るまで作らない
- Identity Center と root の中央管理の委任、Infrastructure の OU（SRA）: [organization-baseline/ADR-0001](docs/adr/0001-governance-in-management-identity-root.md)、[organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md)
- 専用の非常用アカウント（FND05-BP02）: [organization-baseline/ADR-0201](docs/adr/0201-break-glass.md)
- `force_detach_policies`: role の削除だけに効く。role は `prevent_destroy`
- `aws-ia/control_tower_account_factory`: AWS Control Tower を前提とする。この usecase は Control Tower を使わない
- 使うリージョンの外への要求を拒む SCP の例の、条件の形そのまま: `sts:AssumeRoot` の特権のセッションの回復の Action を、使うリージョンの外で拒む（[organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) 決定8）。`Null aws:AssumedRoot = true` を足し、下の逸脱に書く
- 同じ例の、特権の role 1つの例外: メンバーの workload の CI の plan と apply の role を例外にする。既定で有効な全リージョンの統制を読み書きする（[ADR-0209](../../docs/adr/0209-default-regions-for-regional-controls.md)）。break-glass の role は例外にしない（[organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) 決定9・11）
  - v1.0.0 までは、メンバーの env の break-glass の role も例外にする（同 決定9 の但し書き）。所有者の手元の plan・apply と VPC Block Public Access の取り込み直しのため <!-- v1.0.0 で削除: #141 -->
- Registry module を依存として使うこと: [ADR-0205](../../docs/adr/0205-module-dependency-policy.md)
- `aws-ia/iam-identity-center` の、user と group を `aws_identitystore_*` で持つ形と、managed policy を付与ごとの `aws_ssoadmin_managed_policy_attachment` で割当の後に付ける形: [organization-baseline/ADR-0204](docs/adr/0204-identity-center-permission-sets.md) の案A・案E と決定9
- 管理アカウント専用の permission set（IAM Identity Center User Guide）: 下の逸脱
- 管理アカウントへの一時的な昇格の仕組み（IAM Identity Center User Guide の「consider temporary elevated access」）: 管理アカウントへ入るのは1人で、`organization_admin` のセッションを1時間に限る。要求する利用者が無い（[ADR-0102](../../docs/adr/0102-use-case-centric-scope.md) 決定6）
- Identity Center の構成の管理と permission set の管理を別の permission set に分けること（同 User Guide）: permission set の管理は CI だけが行い、構成は人の `organization_admin` が行う。1人の運用なので permission set は分けない
- `signin:MaxSigninSessionDuration` で sign-in のセッションの長さを限る Deny: 要求を拒むのか長さを縮めるのかが文書から一意に読めない。role の `MaxSessionDuration`（1時間）と `aws logout` に頼る <!-- v1.0.0 で削除: #141 -->
- `signin:OAuthRedirectUri` の限定: CLI が使う redirect URI の形を文書で確かめていない <!-- v1.0.0 で削除: #141 -->
- managed policy `SignInLocalDevelopmentAccess`: Resource を `localhost` の client に限れない <!-- v1.0.0 で削除: #141 -->

## 公式推奨からの逸脱（[ADR-0207](../../docs/adr/0207-default-value-policy.md) 決定11）

| 外れる対象 | 記録 |
| --- | --- |
| SRA: Identity Center と root の中央管理の委任、identity source を企業の IdP に限ること、Identity Center の multi-Region | [organization-baseline/ADR-0001](docs/adr/0001-governance-in-management-identity-root.md) |
| AWS Organizations: 信頼アクセスをサービスの側で有効化する（IAM だけ Terraform で持つ） | [organization-baseline/ADR-0001](docs/adr/0001-governance-in-management-identity-root.md) 決定5 |
| SRA: Infrastructure の OU。allow-list の SCP の併用 | [organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) |
| Well-Architected FND05-BP02: 専用の非常用アカウント。SRA: IAM user を使わない | [organization-baseline/ADR-0201](docs/adr/0201-break-glass.md) |
| FSBP CloudFormation.4: 立ち上げの読み取りの role の StackSet の stack が service role を持たない | [organization-baseline/ADR-0203](docs/adr/0203-member-bootstrap-read-role.md) 決定7 |
| IAM Identity Center User Guide: 管理アカウント専用の permission set | [organization-baseline/ADR-0204](docs/adr/0204-identity-center-permission-sets.md) 決定10 |
| Security Hub S3.9・S3.11・S3.7・S3.15・S3.20: account status report の Bucket のサーバーアクセスログ・イベント通知・リージョン間の複製・Object Lock・MFA delete | [organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md) 決定6 |
| AWS KMS Developer Guide「Default key policy」: account status report の鍵の Key Policy のアカウントへの委任 | [organization-baseline/ADR-0102](docs/adr/0102-ec2-account-status-report.md) 決定3・6 |
| aws-samples の SCP の例「Deny access to AWS based on the requested AWS Region」: 条件に `Null aws:AssumedRoot = true` を足し、`sts:AssumeRoot` の特権のセッションを外す | [organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) 決定12 |
| repository-wide/ADR-0209 決定1: Inspector の Lambda code scanning を、使うリージョンのうち提供の在るものだけに書く | [organization-baseline/ADR-0101](docs/adr/0101-organizational-units-and-policies.md) の「公式推奨からの逸脱」。AWS SRA から外れる分は [security-tooling/ADR-0401](../security-tooling/docs/adr/0401-inspector-scan-types-by-organizations-policy.md) |

## 版

- Terraform: `>= 1.7.0, < 2.0.0`
- AWS Provider: `>= 6.68.0, < 7.0.0`（reference の lock の版は `providers/` の正本が持つ）
