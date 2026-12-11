# organization-baseline 手順書

## 1. 設定の概要

管理アカウントに AWS Organizations の組織と OU、SCP・RCP・declarative policy、root の資格情報の中央管理、break-glass、IAM Identity Center の permission set と割当を置く（[`usecases/organization-baseline/README.md`](../../usecases/organization-baseline/README.md)）。resource は bootstrap の段4 が管理アカウントの identity root の apply で作り（[ADR-0602](../adr/0602-bootstrap-and-ci-authentication.md) 決定1）、以後の変更は CI の apply-identity の role が apply する。人が行うのは、Terraform が持たない有効化と資格情報の設定、apply の後の確認である。

| 実施者 | 担当 |
| --- | --- |
| リポジトリの管理者 | 昇格の Pull Request |
| 管理アカウントの管理者の資格情報（`organization_admin` の permission set か、それに代わるもの）を持つ人。`organization_admin` の割当が作られるまでは、break-glass の role（3.4 が済み、3.6 の試験が45日以内のもの）か、それが使えなければ root | Identity Center の有効化の後の作業、break-glass の資格情報の設定、apply の後の確認、定期の試験の忘れの確認 |
| break-glass の資格情報を持つ人 | 定期の試験、policy を広げる前の PolicyStaging での試し（3.7 手順2） |

[`bootstrap.md`](bootstrap.md) の段5 が終わった後に、3.2 から行う。

確認と手順の実行は `make setup-organization-baseline-<入口> PROFILE=<管理アカウントの profile>` で行う（入口は `make help`）。3.7 の `staging-probe` と 3.18 の `deny-probe` は、sandbox のアカウントの break-glass の role の profile を `PROFILE` に、管理アカウントの profile を `ORG_PROFILE` に渡す。3.15 の `ec2-report`・`-check`・`-cancel` は、account status report の role の profile を、`ec2-impact` と `ec2-defaults-check` は対象のメンバーアカウントの `<project>-read-only` の permission set の profile を `PROFILE` に、account status report の role の profile を `ORG_PROFILE` に渡す。3.16 の `inspector-status` と `inspector-check` は security のアカウントの `<project>-read-only` の profile を `PROFILE` に、管理アカウントの profile を `ORG_PROFILE` に、`inspector-member-status` は対象のメンバーアカウントの `<project>-read-only` の profile を `PROFILE` に渡す。`inspector-status` と `inspector-member-status` は判定の記号を出さない観測である。3.17 の `guardduty-check` は管理アカウントの profile を、`guardduty-member-check` は対象のアカウント（メンバーか管理アカウント）の `<project>-read-only` の profile を `PROFILE` に渡す。確認は読み取りだけを行い、項目ごとに `✅`・`❌` を出し、`❌` があれば 0 以外で終わる。書き込む入口は、今の状態と差分を示し、project の名前の入力を受けてから書き込み、確かめ直す。

メンバーアカウントの ID は、`make setup-organization-baseline-member-accounts-check PROFILE=<管理アカウントの profile> IDS=1` で調べる。この出力はアカウントの ID を伏せないので、Pull Request と記録に貼らない。

## 2. 設定完了後の状態

- 管理アカウントが組織の管理アカウントで、Security・Workloads（Prod・NonProd）・Sandbox・PolicyStaging の OU が在る
- Root には組織からの離脱とアカウントの閉鎖の拒否だけが付き、立ち上げを終えたメンバーアカウントには `deny-bootstrap-role` が直接付き、管理アカウントには GuardDuty の有効化の policy だけが直接付き、ほかの policy は、PolicyStaging で試している `deny-detection-stop` を除いて、最終の付け先（`usecases/organization-baseline/internal/organization/policies.tf` の `local.final_targets`。[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定5-7）に付いている。そのうち最終の付け先に Sandbox を含むものは、PolicyStaging にも付いている。PolicyStaging で試している policy（同じファイルの `local.attachments` の PolicyStaging の一覧）は `deny-detection-stop` である
- Inspector の有効化の policy（`inspector-scans`。型は `INSPECTOR_POLICY`）が Security・Workloads・Sandbox に付き（最終の付け先に Sandbox を含むので、PolicyStaging にも付く）、付け先の OU の下に置く宣言のメンバー（security・log-archive・dev・stg・prd・sandbox）の Inspector の EC2・ECR・Lambda standard の scan が宣言のリージョンで、Lambda code の scan が宣言のリージョンのうち提供の在るリージョンで有効である（3.16）
- GuardDuty の有効化の policy（`guardduty-enablement`。型は `GUARDDUTY_POLICY`）が Security・Workloads・Sandbox に付き（PolicyStaging にも付く）、管理アカウントに直に付き、管理アカウントに GuardDuty の service-linked role が在り、付け先の OU の下に置く宣言のメンバー（security・log-archive・dev・stg・prd・sandbox）と管理アカウントの GuardDuty が、使うリージョンのそれぞれで、宣言の保護プランと Runtime Monitoring の agent の管理を有効にしている（3.17）
- root の資格情報の中央管理が有効で、この後に作るメンバーアカウントは root の資格情報を持たない
- 管理アカウントに break-glass の IAM user が2つ在り、それぞれにパスワードと FIDO の MFA（セキュリティキーかパスキー）が設定されている
- 管理アカウントの password policy が、14文字以上・24世代の再利用の禁止・4種の文字を求める
- メンバーアカウント security と log-archive が Security OU に、dev と stg が NonProd OU に、prd が Prod OU に、sandbox が Sandbox OU に在り、それぞれに break-glass の role が StackSet で置かれている
- IAM Identity Center の permission set（`<project>-read-only`・`-terraform-plan`・`-billing`・`-support`・`-organization-admin`・`-audit-reader`）が在り、管理アカウントへは user で、メンバーアカウントへは group で割り当てられている。`audit_reader` は security のアカウントへだけ割り当てられている。`organization_admin` のセッションは `sts:AssumeRoot` と bootstrap の構成物の書き込みを拒まれる
- RAM の組織との共有が有効で、アカウントの ID の一覧の parameter（`/<project>/organization-baseline/account-ids`）が組織へ読み取りだけで共有されている

## 3. 手順

### 管理アカウントの資格情報

この手順書の `PROFILE=<管理アカウントの profile>` と `--profile <管理アカウントの profile>` には、時期と操作に応じて次を渡す。root は break-glass と同じく、この手順書の作業に使わない。

| 時期 | 読み取り（`-check` の入口と、読むだけの `aws`） | 書き込み（ほかの `setup-` の入口と、書く `aws`） |
| --- | --- | --- |
| bootstrap の段1-5（一時 IAM user が在る間） | 一時 IAM user の profile（[bootstrap 手順書](bootstrap.md#2-0b-aws-login-用のプロファイルを作る) の 2-0b） | 同じ |
| 一時 IAM user を消した後、3.3 の手順7 の昇格の前 | break-glass の role の profile（break-glass の user で `aws login` した profile を `source_profile` に、管理アカウントの break-glass の role を `role_arn` に持つ profile）。break-glass の使用なので、使った日と目的を Pull Request に書く（3.6 の毎月の試験の記録とは別） | 同じ <!-- v1.0.0 で削除: #141 --> |
| 3.3 の手順7 の昇格の後 | `<project>-read-only` の permission set の profile（3.12） | `organization_admin` の一時の profile（下） |

#### organization_admin の一時の profile

`organization_admin` は日常の profile にしない（[organization-baseline/ADR-0204](../../usecases/organization-baseline/docs/adr/0204-identity-center-permission-sets.md) 決定7）。書き込む作業のたびに、AWS access portal の短期の資格情報から一時の profile を置き、終えたら消す。

- `aws configure sso` で `organization_admin` の profile を作らない。`<project>-read-only` の profile と同じ SSO のセッションを使うので、毎日の `aws sso login` だけで `organization_admin` の資格情報も取れるようになる。例外は 3.12 の手順9 の拒否の確かめだけで、そこでは [SSO の一時の profile](#sso-の一時の-profile) の `<project>-org-admin-temp-sso` を置き、確かめを終えたら消す。書き込む作業には使わない
- ポータルの環境変数を貼ったシェルでは、`make` の `setup-` の入口は動かない。入口は資格情報の環境変数を外し、`PROFILE=` の profile だけを使う

1. AWS access portal で、管理アカウントの `<project>-organization-admin` の「Access keys」を開き、`~/.aws/credentials` に貼る形の節（Option 2）を写す
2. `~/.aws/credentials` に貼り、先頭の `[...]` の行を `[<project>-org-admin-temp]` に替える。名前はこの固定の名前にする。消し忘れを手順5 で見つけるためである
3. 入口に `PROFILE=<project>-org-admin-temp` を渡す。`aws` を直に打つ手順では `--profile <project>-org-admin-temp` を付ける。資格情報は permission set のセッションの長さで切れるので、切れたら手順1・2 をやり直す
4. 終えたら、`~/.aws/credentials` から `[<project>-org-admin-temp]` の節を消す。名前を替え忘れた節や、やり直しで残った前の節（ポータルの既定の `[<アカウント ID>_<permission set>]` の名前）も消す。ポータルからサインアウトしても、貼った資格情報はセッションの長さが過ぎるまで使えるので、節を消すことが後始末の本体である
5. `aws configure list-profiles | grep -E '^[0-9]{12}_|org-admin-temp'` が何も出さないことを確かめる

#### account status report の role の profile

3.15 の入口は、`organization_admin` の一時の profile から、report を始める role（`<project>-ec2-report`。管理アカウントの `organization_admin` の permission set の role だけが引き受ける）へ切り替えた profile で動く。`~/.aws/config` に次の profile を1回置く。role の ARN は `env/admin/identity` の出力 `ec2_report_role_arn` である（[organization-baseline/ADR-0102](../../usecases/organization-baseline/docs/adr/0102-ec2-account-status-report.md)）。

- profile の名前: `<project>-ec2-report`
- `role_arn`: `arn:aws:iam::<管理アカウントの ID>:role/ec2-report/<project>-ec2-report`
- `source_profile`: `<project>-org-admin-temp`
- `region`: identity root の provider の region

role の引き受けは連鎖なので、セッションは1時間を超えず、元の `<project>-org-admin-temp` の資格情報が切れれば引き受け直せない。切れたら、上の手順1・2 で `<project>-org-admin-temp` を貼り直す。後始末は上の手順4・5 と同じで、この profile の節は残してよい（資格情報を持たない）。

### 3.1 段4 の前: 組織が無いことを確かめる

この usecase は組織を作る。既に組織を持つ管理アカウントは unsupported である。組織と break-glass の IAM user・group・role がまだ無いことは、`bootstrap.md` の段2 と段4 の `make bootstrap-verify PROFILE=tabp-bootstrap STAGE=before-apply` が確かめる。

段4 の apply はメンバーアカウントも作る。段4 の前に 3.8 の手順1-3 を行う。parameter が無いと、段4 の plan が落ちる。

### 3.2 段5 の後: 組織と policy を確かめる

`make setup-organization-baseline-organization-check PROFILE=<管理アカウントの profile>` で、組織の機能（`FeatureSet`）、Root で有効な policy の種類、Root の直下の OU、IAM の組織の機能（root の資格情報の中央管理）が、`usecases/organization-baseline` の宣言と一致することを確かめる。

次の CI の plan が変更を示さないことを確かめる。

組織で細粒度の Billing の Action が有効であることを確かめる（[deployment-identity/ADR-0201](../../usecases/deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定20）。この組織は段4 で作ったので、AWS の文書では有効のはずである（[Migrating access control for AWS Billing](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/migrate-granularaccess-whatis.html)）。コンソールの上の検索に **Bulk Policy Migrator** と入れ、**Manage new IAM actions** の **Migrate accounts** タブに、移行の残っているアカウントが無いことを見る（[Confirming your migration](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/migrate-granularaccess-console.html#migrate-console-complete)）。残っていれば、finops を置く前に止めて、ADR-0201 決定20 の見直しを起こす。

### 3.3 Identity Center を有効にする

手順1-3 はコンソールで行う。組織のインスタンスは API で作れない（CreateInstance は管理アカウントでは拒まれる）。identity source と MFA の設定も、AWS の文書はコンソールの操作としてだけ説明する。

1. 管理アカウントのコンソールで、リージョンを `ap-northeast-1` にして IAM Identity Center を有効にする。組織のインスタンスとし、鍵は AWS owned key のままにする
   - 「インスタンス設定」は「単一リージョン」を選ぶ。「マルチリージョン」と「カスタム」は選ばない（[organization-baseline/ADR-0001](../../usecases/organization-baseline/docs/adr/0001-governance-in-management-identity-root.md) 決定4。multi-Region は customer managed key を要する）
   - `make setup-organization-baseline-identity-center-check PROFILE=<管理アカウントの profile>` で、組織の管理アカウントのインスタンスが `ACTIVE` でただ1つ在ることを確かめる
2. identity source を選ぶ。外部 IdP を SAML 2.0 でつなぎ、SCIM でユーザーとグループを送ることを勧める（AWS Well-Architected FND02-BP03、SRA）。IdP を持たなければ Identity Center の directory を使う
   - 「設定」→「アイデンティティソース」タブ →「アクション」→「アイデンティティソースを変更」で選び、確認の画面で `ACCEPT` と入力する。有効にした直後の identity source は「Identity Center ディレクトリ」である
   - 現在の値が「Identity Center ディレクトリ」以外（外部 ID プロバイダーや Active Directory を以前につないだ組織）で directory へ戻すときは、同じ操作で「Identity Center ディレクトリ」を選ぶ。IAM Identity Center User Guide の「Change your identity source」と「Considerations for changing your identity source」は、次のように述べる
     - ユーザー・グループ・メンバーシップ・割当は残る。ただし同じ文書は、構成によっては割当と permission set の IAM role が消えうるとも警告する。確認の画面の説明を読んでから `ACCEPT` を入力する
     - 外部 ID プロバイダーから戻す場合、Identity Center にパスワードを持たなかったユーザーは、管理者がパスワードのリセットを強制するまでサインインできない
     - Active Directory から戻す場合、`d-xxxxxxxxxx.awsapps.com/start` の URL とその別名は使えなくなる。MFA の設定は残る
   - 組織として管理している IdP（独自ドメインの Google Workspace、Microsoft Entra ID、Okta など）があれば「外部 ID プロバイダー」を選ぶ。個人の Gmail や Microsoft アカウントは SAML の IdP にならない
   - 「Active Directory」は AWS Managed Microsoft AD か AD Connector を要し、常に費用がかかるので選ばない
   - 同じメニューの「AWS アクセスポータル URL をカスタマイズ」は任意である。サブドメインは一度決めると変えられない
3. すべてのサインインで MFA を必須にする。フィッシングに強い方式（FIDO2・passkey）を勧める。外部 IdP なら IdP の側で強制する
   - 「設定」→「認証」タブ →「多要素認証」の「設定」で選ぶ
   - MFA を求めるタイミング: 「サインインごと（常時オン）」
   - 使える MFA のタイプ: 「セキュリティキーと組み込みの認証子」。セキュリティキーも passkey も持たない間は「認証アプリ」も許してよい
   - MFA デバイスを持たないユーザー: 「サインイン時に MFA デバイスの登録を求める」
4. 管理アカウントへ入る人の user をコンソールで作る。API（`identitystore create-user`）で作った user には招待のメールが届かず、パスワードの設定に別の手順が要るので、コンソールの「ユーザーを追加」で作る
   - user は組織全体で1人につき1回だけ作る。どのアカウントへ入れるかは permission set の割当が決めるので、user の名前に環境の接尾辞（`-admin`・`-dev` など）を付けない
   - 「ユーザーを追加」では、ユーザー名・メールアドレス・名・姓・表示名だけを入れる。任意の「お問い合わせ方法」「ジョブ関連情報」「アドレス」「環境設定」「追加の属性」（日本語のコンソールでの表記）は空のままにする。追加の属性は属性で権限を分ける ABAC のためのもので、この構成は使わない。CIS AWS Foundations Benchmark 1.1・1.2 の連絡先は AWS アカウントの代替連絡先で、[`bootstrap.md`](bootstrap.md#2-1-連絡先を登録する) の 2-1 で登録する
   - 招待のメールから AWS access portal でパスワードと MFA を登録し、サインインできることを確かめる。割り当てたアカウントが無い間、ポータルには何も表示されない
   - `make setup-organization-baseline-identity-center-user-check PROFILE=<管理アカウントの profile> IDC_USER=<user 名>` で user が在ることを確かめる（ID は手順6 の入口が名前から引く）。同じ出力が、すべての user の名前が環境の接尾辞（`-admin` とメンバーアカウントの env）で終わらないことを確かめる
5. メンバーアカウントへ入る人の group と、証跡の保管庫を読む人の group をコンソールの「グループを作成」で作り、手順4 の user を入れる。group の名前にも環境の接尾辞を付けない。group の ID は手順6 の入口が名前から引く
6. 割当の主体の parameter を置く。ID は repository・Pull Request・issue に書かない
   - user と group に label を付ける。label は `env/admin/identity/main.tf` の `identity_center` が user と group を名指す識別子で、英小文字で始まり英小文字・数字・ハイフンだけの32文字以内にする。resource の address と公開の CI のログに載るので、人の名前とメールを使わない（[organization-baseline/ADR-0204](../../usecases/organization-baseline/docs/adr/0204-identity-center-permission-sets.md) 決定8）。同じ label を user と group の両方に付けない
   - `env/admin/identity/main.tf` の `locals` の `identity_center` は、管理アカウントへ入る user の label を `owner`、メンバーアカウントへ入る group の label を `operators`、security のアカウントで証跡の保管庫を読む group の label を `auditors`（permission set `audit_reader`。[organization-baseline/ADR-0204](../../usecases/organization-baseline/docs/adr/0204-identity-center-permission-sets.md) 決定12）として書いてある。ほかの label を使うなら、手順7 の同じ Pull Request で `env/admin/identity/main.tf` の label を直す
   - 次の入口で置く。user 名と group 名から ID を引き、今の値との差を示し、project の名前の入力を受けてから置き直し、読み直して確かめる。label と名前は `,` で区切って並べられる。`,` を含む名前は渡せない。入力に無い label は parameter から消える。user・group を足すとき、label を変えるときも、すべての label を渡して同じ入口で置き直す。形が違うか、割当が名指す label が無ければ、次の plan が落ちる。`identity_center` が既に入っている環境で割当の label を足す Pull Request は、その plan の前にこの入口で、すべての label に新しい label を加えて置き直す

     ```bash
     make setup-organization-baseline-identity-center-principals PROFILE=<管理アカウントの profile> IDC_USERS=owner=<user 名> IDC_GROUPS=operators=<group 名>,auditors=<group 名>
     ```

     この出力は ID を伏せないので、Pull Request と issue に貼らない

7. [bootstrap 手順書](bootstrap.md#段2-plan-で突合する) の段2 の最初の plan の前に `false` にした、`env/admin/identity/main.tf` の `locals` の `identity_center_enabled` を `true` に戻す Pull Request を出す。割当は label で書き、管理アカウントへは user、メンバーアカウントへは group で入れる。`identity_center` が null の間は permission set を作らない。`organization_admin` の割当は1つ以上要る。昇格の apply は、CI の apply-identity の role に Identity Center の書き込みの権限を付けてから permission set を作る（[organization-baseline/ADR-0204](../../usecases/organization-baseline/docs/adr/0204-identity-center-permission-sets.md) 決定11）。IAM の反映の遅れで `sso:CreatePermissionSet` が拒まれたら、失敗した job を走らせ直す。作成の直後の読み戻しが拒まれて permission set が tainted で残ると、次の plan は `prevent_destroy` で止まる。作ったばかりの permission set には割当も付与も無いので、permission set を消せる人の資格情報で IAM Identity Center のコンソールから、plan が置換を示す permission set を消し、失敗した job を走らせ直す。`organization_admin` が在るときは、代わりにその資格情報で `env/admin/identity` を `terraform init` し、`terraform untaint 'module.organization_baseline.module.access[0].aws_ssoadmin_permission_set.this["<key>"]'` で tainted を外してから走らせ直してもよい。昇格の後に 3.10 を行う

### 3.4 break-glass の資格情報を設定する

管理アカウントの管理者の資格情報で行う。メンバーアカウントを作る変更より前に終える。break-glass の user（`usecases/organization-baseline` の宣言の user）が apply で作られていなければ、書き込む入口は書き込まずに止まり、確認の入口は `❌` を出す。

1. `make setup-organization-baseline-break-glass-login PROFILE=<管理アカウントの profile>` で、パスワードの無い user に、コンソールのパスワードを置く。パスワードは表示されない打ち込みで2回入れ、引数と shell の履歴に残らない。password policy に合わなければ AWS が拒む（アクセスキーは作らない。group の policy が拒む）
2. それぞれに、フィッシングに強い MFA（FIDO）を登録する。TOTP（認証アプリの仮想 MFA と、ハードウェアの TOTP の装置）は使わない
   - コンソールの IAM →「Users」→ break-glass の user →「Security credentials」→「Assign MFA device」で、種類に「Passkey or security key」を選んで登録する。AWS の API では FIDO の装置を登録できないので、コンソールで行う
   - FIDO のセキュリティキー（物理の鍵）を強く勧める。パスワードと別の場所に保管できる
   - 次点として、その端末にだけ置くパスキーを使ってよい。クラウドで同期するパスキーは、同期先のアカウントが break-glass の資格情報への経路になるので使わない
3. `make setup-organization-baseline-break-glass-check PROFILE=<管理アカウントの profile>` で、`/break-glass/` の下の user が宣言の user と一致し、それぞれにパスワードと FIDO の MFA だけが在って TOTP とアクセスキーが無く、password policy が宣言の値であることを確かめ、出力を Pull Request に書く
4. パスワードと MFA の装置を、別々の安全な場所に保管する
5. 3.6 の試験を1回行う

### 3.5 StackSets の信頼アクセスを有効にする

このリポジトリを新しく使う管理アカウントでは、組織の作成と StackSet の作成が同じ apply に入る。その apply は、信頼アクセスが無いために StackSet の作成で止まる（組織と他の resource は作られ、StackSet は state に残らない）。止まったら次の手順で信頼アクセスを有効にし、同じ apply をやり直す（[bootstrap 手順書](bootstrap.md) の段4 の手順7）。

メンバーアカウントへ break-glass の role を配る変更（CloudFormation の StackSet を作る変更）の merge より前に行う。`deployment-identity` に StackSets の権限を足す変更が昇格した後でよい。StackSet は、組織への信頼アクセスが無いと作れない。

1. `make setup-organization-baseline-stacksets-access PROFILE=<管理アカウントの profile>` を実行する。今の状態と差分を示し、project の名前の入力を受けてから有効にし、確かめ直す。既に有効なら何もしない
2. `make setup-organization-baseline-stacksets-access-check PROFILE=<管理アカウントの profile>` の出力を Pull Request に書く（信頼アクセスが `ENABLED` で、`AWSServiceRoleForCloudFormationStackSetsOrgAdmin` が在る）

メンバーアカウントを作る変更が昇格した後に、次を確かめる。

1. `make setup-organization-baseline-stack-instances-check PROFILE=<管理アカウントの profile>` で、project の StackSet のすべての stack instance が `CURRENT` であることを確かめる
2. 3.6 の試験で、メンバーアカウントの break-glass の role へも切り替えられることを確かめ、結果を Pull Request に書く

StackSet か stack instance の作成で昇格の apply が失敗したときは、失敗した resource が state に残ったかで直し方が分かれる。`prevent_destroy` を持つ resource が tainted で残ると、次の plan は作り直しを求めて止まる。CI の role は削除の権限を持たないので、tainted は人が外す。apply は人が行わず、CI の経路でやり直す。

1. 原因を見る。作成の API が拒まれたなら CloudTrail に `AccessDenied` が残り（[段5 の CI の apply が失敗した](bootstrap.md#cloudtrail-で拒否を引く) の `make ci-trail PROFILE=<読み取り専用の主体の profile>` で引く）、resource は state に入らない。API が通って操作が失敗したなら、CloudFormation の「StackSets」で失敗した StackSet の「オペレーション」に失敗した操作とアカウントの理由が残り、resource は tainted で state に残る
2. 作成の API が拒まれたとき（resource は state に無い）
   1. 拒否が、同じ apply の権限の更新の直後なら、IAM の反映の遅れである。失敗した job を走らせ直す（[bootstrap 手順書](bootstrap.md#段5-の-ci-の-apply-が失敗した) の `AccessDenied` の行）
   2. 走らせ直しも拒まれるなら、権限の不足である。権限を直す Pull Request を昇格する。resource は state に無いので、同じ apply で作られる
3. 操作が失敗したとき（tainted で残る）: 先に tainted を外してから直す
   1. `organization_admin` の資格情報で `env/admin/identity` を `terraform init` し、失敗した resource の tainted を外す（`terraform untaint 'module.organization_baseline.module.break_glass.aws_cloudformation_stack_instances.this'`。StackSet が失敗したなら `aws_cloudformation_stack_set.this` も。立ち上げの読み取りの StackSet なら `module.bootstrap_access` の同じ2つ）
   2. 原因を Pull Request で直して昇格する。コードの変更が要らなければ、この手順は無い
   3. 失敗したアカウントへ配り直す。tainted を外した state は作成が済んだ形で残るので、昇格の apply は配り直さない。`organization_admin` の資格情報で CloudFormation の「StackSets」の失敗した StackSet（`<project>-break-glass` か `<project>-bootstrap-read`）を開き、「アクション」の「StackSet の詳細を編集」を、テンプレートとパラメータを変えずに最後まで進めて送る。失敗の後の instance の状態は `OUTDATED` で、この操作がその作成をやり直す（[Retrying failed stack creation or update operations](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-troubleshooting.html)）。テンプレートを変えないので、Terraform の宣言とずれない
   4. すべてのメンバーアカウントの stack instance が `CURRENT` であることを、`make setup-organization-baseline-stack-instances-check PROFILE=<管理アカウントの profile>` で確かめる。残っていれば、原因を見て手順3.3 を繰り返す。role の用意に失敗したアカウントの instance は、失敗ではなく飛ばされた（skipped）として残る
4. どちらも、昇格の前に CI の plan が作り直しを示さないことを確かめる

### 3.6 break-glass を試す（毎月）

45日より短い間隔で行い、Identity Center の `organization_admin` の割当を作った後にも1回行う。CIS AWS Foundations Benchmark は、45日使われていない資格情報を無効にするよう求める。試験を忘れていないかは、`make setup-organization-baseline-break-glass-usage-check PROFILE=<管理アカウントの profile>` で確かめる。break-glass の user の最後のサインインか、管理アカウントの break-glass の role の最後の引き受けが45日以上前か、記録が無ければ `❌` を出す（Security Hub の IAM.22 と同じ境界）。メンバーアカウントの role は見ない。

1. break-glass の user でコンソールにサインインし、MFA を使う
2. 管理アカウントの break-glass の role（`/break-glass/<project>-break-glass`）へ切り替えられることを確かめる。メンバーアカウントが在れば、security のアカウントの同じ名前の role へも切り替える（手順4 が、その role を使う）。ほかのメンバーアカウントの role へ切り替える手順も、同じである
3. security のアカウントの `ops-notification` の Slack の channel に、サインインと role の切り替えの alarm（`<project>-security-sec-cloudtrail-logs-break-glass-sign-in`・`-break-glass-switch-role`）の ALARM が届き、数分後に OK が届くことを確かめる。CloudTrail から CloudWatch Logs への配送の遅れで、届くまで5分から10分ほどかかる。CLI で role を引き受けたときは `-break-glass-assume-role` が鳴る。通知は事象の種類だけを持つので、誰がどのアカウントで使ったかは CloudTrail（security のアカウントの Log Group `<project>-security-sec-cloudtrail-logs`）で読む。届かなければ手順5 の記録に書く
4. security のアカウントの break-glass の role の profile で、GuardDuty の sample finding を1つ作り、手順3 と同じ channel に finding の通知が1通届くことを確かめる（[`security-tooling.md`](security-tooling.md) の 3.2）。profile は、3.7 の手順2 と同じ形で、break-glass の user の profile を `source_profile` に、security のアカウントの break-glass の role を `role_arn` に持つ。入口は、資格情報のアカウントが ACTIVE の security のアカウントでなければ作らずに止まり、project の名前の入力を求めてから、型を1つだけ名指して作る。コンソールの「Generate sample findings」は使わない（全部の型を作り、そのすべてが通知される）。届かなければ、`make setup-security-tooling-notification-check PROFILE=<security の profile>` で rule・dead-letter queue・alarm を読み、手順5 の記録に書く

   ```sh
   make setup-security-tooling-sample-findings PROFILE=<security の break-glass の role の profile>
   ```

5. 試した日と結果を、`make setup-organization-baseline-break-glass-usage-check PROFILE=<管理アカウントの profile>` の出力と一緒に記録する

### 3.7 policy を広げる前に PolicyStaging で試す

PolicyStaging に付けた policy の付け先を広げる変更の前に行う。

1. sandbox のアカウントを PolicyStaging へ移す変更を昇格する。PolicyStaging で試している policy（`local.attachments` の PolicyStaging の一覧）に EC2 の declarative policy が在るときは、移すと sandbox にその値が新しく置かれるので、昇格の前に sandbox について account status report を見る（3.15）。最終の付け先に Sandbox を含む policy の写しは、sandbox に既に効いているので当たらない。昇格の後、管理アカウントの profile で、sandbox の親が PolicyStaging で、PolicyStaging に直接付く、組織で有効にした型（`usecases/organization-baseline/internal/organization/main.tf` の `enabled_policy_types`）の policy（AWS の管理の policy を除く）が `usecases/organization-baseline/internal/organization/policies.tf` の `local.attachments` の PolicyStaging の一覧と、`local.final_targets` のうち最終の付け先に Sandbox を含む policy を合わせたものと一致することを確かめる。後者は、移している間の sandbox に Sandbox の OU と同じ policy を効かせるためのもので、2 の入口は試さない

   ```sh
   make setup-organization-baseline-staging-placement-check PROFILE=<管理アカウントの profile>
   ```

2. 1 の確認が `✅` になった後に、sandbox の break-glass の role の profile で、PolicyStaging の SCP の文が拒むべき要求を打つ。要求と打たない理由の一覧は 3.18 の入口と共有で、文の宣言の Action の項目ごとに、打つ要求か打たない理由のちょうど一方を持つ。打つ前に、管理アカウントの profile で、管理アカウントの組織の sandbox が試しの資格情報のアカウントであることと、1 と同じ配置（sandbox の親が PolicyStaging、Root で有効な policy の種類、PolicyStaging に直接付く policy）に加えて、Root と sandbox のアカウントに直接付く policy が宣言と一致することを確かめ直し、崩れているか読めなければ1つも打たずに 0 以外で終わる。資格情報が ACTIVE の sandbox のアカウントの break-glass の role のセッションで、そのアカウントの ID が、管理アカウントが組織へ共有するアカウントの ID の parameter の `sandbox` の ID と一致しなければ、1つも打たずに止まる。アカウントの名前は組織をまたいで一意でないので、ID で照らす。ID は出さない
   - profile は、3.6 と同じく break-glass の user の profile を `source_profile` に、sandbox のアカウントの break-glass の role を `role_arn` に持つ。break-glass の使用なので、security の通知が届く。使った日と目的を Pull Request に書く
   - 要求はどれも、拒まれなければ何も変えない形（存在しない名前を名指す要求や読み取り。deny-detection-stop の文は、sandbox に無い名前の detector の filter・Inspector の filter・Macie の findings filter・Security Hub の集約・Config の集約・trail・Log Group・alarm・role（CloudTrail の role の名前の形をした名前と、Config が引き受ける role の名前。どちらも無い inline policy を名指す）・default の event bus の rule を名指す）である。Macie の findings filter は、要求と同じ ID の filter が無いことを直前に読み取り（ID は UUID の形。公式の原文は形を述べず、Macie が有効な sandbox で、UUID の形は `ResourceNotFoundException`、hyphen の無い 32 桁の hex は `ValidationException` を返した。2026-12-12 の観測）、確かめられなければ要求を打たず、試していないと出す。Macie が有効でないアカウントでは、その読み取りが `An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: Macie is not enabled.` を返す（2026-12-11 に、sandbox の `<project>-read-only` の profile で、使うリージョンの2つで同じ文を観測した）。入口は、読み取りが `GetFindingsFilter` の `ResourceNotFoundException` のときと、失敗の最初の行（空白だけの行を除く）がこの文とちょうど一致するとき（前後の空白と、行の頭の aws CLI の前置き `aws: [ERROR]:` の有無は許す）だけ filter が無いと読む。権限不足の AccessDeniedException と、ほかの失敗では打たない。対象の名前が在るなど、その前提が崩れているか読めなければ、打たずに `❌` を出す。前提の読み取りの失敗を対象が無いことの根拠にするのは、失敗の error code と操作の名前が、無いことを示すものとちょうど一致するときだけである。Security Hub の集約は、sandbox で Security Hub が有効でないとき（集約の読み取りが `InvalidAccessException` で、`describe-hub` の失敗の最初の行（空白だけの行を除く）が、sandbox のアカウントが Security Hub CSPM に入っていないことを示す aws CLI の文とちょうど一致する。前後の空白、行の頭の前置き `aws: [ERROR]:`、末尾の句点の有無は許す）も、集約は在りえないので無いと読んで打つ。Security Hub が有効なのに集約を読めなければ、打たずに `❌` を出す
   - 拒否の code（`AccessDenied`・`AccessDeniedException`）と操作の名前が一致し、応答が載せる拒まれた Action が要求の Action で、policy の種類が SCP の明示の拒否のときだけ `✅` にする。policy の種類を載せない拒否、拒まれなかった要求、拒否でない失敗は `❌` にする。どの付け先の SCP が拒んだかは応答に無いので、`✅` は 1 の配置と合わせて読む
   - 試さない文と policy を、理由を添えて出す。試す一覧が `policies.tf` の文と合わなければ（PolicyStaging の SCP の文が、試す要求と試さない理由のどちらも持たない、試す要求の Action か名前が文に当たらない、試す文の Resource・NotResource・Condition の値が、試す要求にも値を名指す理由にも覆われない、例外の主体が拒まれないことを試さない理由が無いなど）、1つも打たずに 2 で終わる
   - PolicyStaging で試している SCP の文が無いとき（どの文も試さない理由を持つか、PolicyStaging に SCP が付かないとき）は、要求を1つも打たず、資格情報が sandbox の break-glass の role のセッションであることと、アカウントが ACTIVE の sandbox で、parameter の `sandbox` のアカウントであることの `✅`・`❌` の行と、試さない文と policy の一覧を出し、「PolicyStaging の SCP の拒否を試す要求はありません」で 2 で終わる。前提の行と一覧は、3 と 5 に使う。前提が `❌` のときも 2 で終わり、最後の行に前提が成り立たないことを添える。アカウントの情報か parameter を読めなければ、その行を `❌` にし、読み取りの失敗を最後の行に出して 2 で終わる

   ```sh
   make setup-organization-baseline-staging-probe PROFILE=<sandbox の break-glass の role の profile> ORG_PROFILE=<管理アカウントの profile>
   ```

3. Identity Center の到達は、人が AWS access portal から sandbox の permission set に入って確かめる。break-glass の到達は、2 の入口がその role のセッションで動いたことで確かめる。GitHub の OIDC の到達は、sandbox の identity root の取り込みの後に、昇格の Pull Request の `sandbox-apply` が緑になることで確かめる（[member-bootstrap 手順書](member-bootstrap.md) の 3.3）。見るのは、1 の確認の後から 4 の昇格の apply の前までに走った `sandbox-apply` である。sandbox を移す変更を運ぶ昇格の Pull Request の `sandbox-apply` は、移す apply より前に走るので数えない。4 の変更を運ぶ昇格の Pull Request の `sandbox-apply` は、1 の確認の後に走ったものに限り数える（先に走っていれば、1 の確認の後に走らせ直す）
4. sandbox のアカウントを Sandbox へ戻す変更を昇格する
5. 1 と 2 の `✅`・`❌` の行、2 が出す試さない文と policy の一覧、3 の結果を、付け先を広げる Pull Request に書く

resource を持つアカウントの組織の path で別の OU の resource を拒む SCP の文（`data-perimeter-prod-resources`）は、PolicyStaging では試さない。最終の付け先へ広げた後に、付け先を変えた apply の後に走った dev・stg の CI の plan と apply と、sandbox の `sandbox-apply` が成功することを確かめ、通らなければ外す変更を昇格する。確かめた run を付け先を広げた Pull Request に書く。付け先を変えた apply の後にそれらの run が無いうちは、確かめは済んでいない（[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定11）。state Bucket の object の書き込みを拒む SCP の文（`deny-state-write`）も、例外が試しの主体を含むので PolicyStaging では試さない。最終の付け先へ広げた後に、付け先を変えた apply の後に走った security・log-archive・dev・stg・prd の CI の apply と、sandbox の `sandbox-apply` が成功することを確かめ、通らなければ外す変更を昇格する。確かめた run を付け先を広げた Pull Request に書く。付け先を変えた apply の後にそれらの run が無いうちは、確かめは済んでいない（同 決定11）。`sandbox-apply` が state の書き込みで落ち、外す変更の昇格がその `sandbox-apply` に塞がれたときに限り、最後の手段として、管理アカウントの人が、付いているすべての付け先（Security・Workloads・Sandbox・PolicyStaging）から `deny-state-write` を手で外す（管理アカウントの主体は SCP を受けない）。外す変更の Pull Request を先に開いておき、手で外してからその昇格の apply までの間に、ほかの変更を管理アカウントへ昇格しない（宣言が付け直す）。外した後、何をどの付け先から外したかを CloudTrail の記録（`DetachPolicy`。Organizations の記録は us-east-1 に在る）で確かめて Pull Request に書き、外す変更を昇格して宣言を揃える。deny-detection-stop の鍵と alias の文（`DenyTrailKeyChange`・`DenyTrailAliasChange`・`DenyGuardDutyNotificationKeyChange`・`DenyGuardDutyNotificationAliasChange`）も PolicyStaging では試さない。鍵の文は alias の付いた仮の鍵が要り、alias の文は鍵の ARN を持つ要求にだけ当たるからである。dead-letter queue の文（`DenyGuardDutyNotificationQueueChange`）も試さない。PolicyStaging に居るアカウントには queue が無く、存在しない queue への要求が SCP の評価まで届くことを確かめていないからである。これらの文の拒否は広げた後も実環境では試さず、Policy Test（`PLAN-ORG-12`）が文書を見る（[security-tooling/ADR-0201](../../usecases/security-tooling/docs/adr/0201-detection-stop-denied-by-scp.md)）。declarative policy は、付ける前に account status report で影響を見る（3.15。3.9 の EC2 の信頼アクセスが前提）。RCP は PolicyStaging では本番の文を試せないので、付けた直後に読み取りで確かめ、通らなければ外す変更を昇格する。広げた policy の付け先を外す変更では、その policy の PolicyStaging の付けが、変更の前後で在るかを見る。最終の付け先に Sandbox を含む policy は、広げた後も PolicyStaging に `<policy>/policy-staging-sandbox` の key で付いている。その policy を `local.final_targets` から消して PolicyStaging で試す一覧へ戻すと、同じ付けの key が `<policy>/policy-staging` に変わる。このときは、広げたときの `moved`（`<policy>/policy-staging` から `<policy>/policy-staging-sandbox` へ）が在ればそれを消し、逆向きの `moved`（`<policy>/policy-staging-sandbox` から `<policy>/policy-staging` へ）を置いて、付けを壊して作り直さずに移す。両方の向きを同時に置かない。最終の付け先に Sandbox を残して、ほかの付け先だけを外す変更では、key は変わらないので `moved` を足さない。最終の付け先から Sandbox だけを外す変更では、PolicyStaging の付けは削除になる。最終の付け先に Sandbox を含まない policy を試す一覧へ戻す変更では、PolicyStaging の付けは作成になる。どちらも `moved` を足さない。どの変更でも、plan で、同じ policy の PolicyStaging の付けに、作成と削除が対で出ないことを確かめる。

`protect-log-vault` の付け先を広げる変更の後は、昇格の apply から配信の途絶の alarm の評価（1時間）を経た後に、広げた時刻を `SINCE` に UTC で渡して、[audit-evidence 手順書](audit-evidence.md) 3節の書き手の後の確認を行う。その時刻以後の Config の object か replica がまだ無いことだけを示す `❌` は、取り外しの根拠にせず、時間を置いて実行し直す（同 3節。Config の履歴は6時間ごとに届く）。ほかの行に `❌` があるか alarm が鳴れば、`protect-log-vault` を外す変更を昇格する（[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定11）。

### 3.8 メンバーアカウントを作る

メンバーアカウントを作る変更（[organization-baseline の README](../../usecases/organization-baseline/README.md) の対応表に行を足す変更）は取り消せない。手順1-3 は、その変更の merge より前に行う。

1. 各アカウントのメールを用意し、受信できること（グループの受信箱へ届くこと）を確かめる。メールは他の AWS アカウントで使われていないものにする
2. `make setup-organization-baseline-account-quota-check PROFILE=<管理アカウントの profile>` で、AWS Organizations のアカウント数の上限が、在るアカウントと作るアカウントの計以上であることを確かめる
3. `make setup-organization-baseline-member-emails PROFILE=<管理アカウントの profile>` で、メールの parameter を置く。env の一覧は対応表から取り、env ごとにメールを入力させ、形・env の間の重複・組織のほかのアカウントとの重複を確かめてから、project の名前の入力を受けて置く。その後に `make setup-organization-baseline-member-emails-check PROFILE=<管理アカウントの profile>` の出力を Pull Request に書く
4. 変更を昇格した後、次を確かめて Pull Request に書く
   1. `make setup-organization-baseline-member-accounts-check PROFILE=<管理アカウントの profile>` で、作ったアカウントが対応表の OU の直下に `ACTIVE` で在り、組織へ共有するアカウントの ID の parameter の env ごとの ID がそのアカウントを指す。parameter が対応表に無い env を持つか、読めなければ `❌` になる。ID は `IDS=1` のときだけ出す
   2. 3.5 の「メンバーアカウントを作る変更が昇格した後」の2つ（stack instance が `CURRENT`、break-glass の role への切り替え）
   3. 次の CI の plan が変更を示さない

作成の途中で apply が落ち、アカウントは在るが state に無いとき（plan がそのアカウントを作ろうとし、apply がメールの重複で落ちる）は、作り直さずに取り込む。

1. `make setup-organization-baseline-member-accounts-check PROFILE=<管理アカウントの profile> IDS=1` で、そのアカウントの ID を確かめる（この出力はアカウントの ID を伏せないので、Pull Request に貼らない）。そのアカウントは state に無く、parameter にも無いので、parameter の行は取り込みが昇格するまで `❌` になる。ID の行を使う
2. `env/admin/identity` に `import` block（`to = module.organization_baseline.module.organization.aws_organizations_account.this["<env>"]`、`id = "<アカウントの ID>"`）を足す Pull Request を作り、CI の plan で、アカウントが import 1 で作り直しも変更も無いことと、ほかの差分が、落ちた apply が作れなかったその env の分（その env を足す parameter（`module.organization_baseline.module.account_ids.aws_ssm_parameter.this`）の更新、その env への policy の付けの作成など）だけであることを確かめて昇格する。公開のログは付けの key を伏せるので、ほかの差分がその env の分であることは、3.12 の「plan と apply の全文を読む」で plan の全文を開き、落ちた apply の対象と照らして確かめる
3. 取り込んだ後、`import` block を消す Pull Request を作る

メールを変えるときは、`make setup-organization-baseline-member-email-update PROFILE=<管理アカウントの profile> MEMBER_ENV=<env>` を実行する。AWS の側で先に変え（新しいメールに届く確認コードを入力する）、その後に parameter を同じ値に合わせる。parameter だけを変えると、plan が作り直しを求め、`prevent_destroy` で止まる。`make setup-organization-baseline-member-emails` は、在るアカウントのメールを変える入力を拒む。

アカウントは `env/admin/identity/main.tf` の `bootstrapping` に入れずに作る。作る変更で入れると、CI の plan の role の policy に、まだ ID の決まらないアカウントへの引き受けが入り、作成の plan で文書が決まらず Policy Test が落ちる。作ったアカウントには作成の時から `deny-bootstrap-role` が付き、`OrganizationAccountAccessRole` と立ち上げの読み取りの role が使えない。

立ち上げるアカウントは、作った後の別の Pull Request で `bootstrapping` に足して開く。立ち上げと、立ち上げを閉じる手順は [メンバーアカウントの立ち上げ 手順書](member-bootstrap.md) が持つ。

### 3.9 サービスの信頼アクセスを有効にする

CloudTrail・AWS Config・IAM Access Analyzer の分はセキュリティのサービスの委任管理者を security のアカウントに指定する変更の merge より前に、EC2 の分は EC2 の declarative policy の account status report を作る前に要る。どちらか早い方の前に、まとめて1回行う。新しく使う管理アカウントでは、段4 の apply が組織を作った後に、3.5 と一緒に行う（[ADR-0602](../adr/0602-bootstrap-and-ci-authentication.md) 決定1）。CloudTrail・AWS Config・IAM Access Analyzer の委任管理者の登録は、信頼アクセスが有効でないと拒まれる（Organizations の `SERVICE_ACCESS_NOT_ENABLED`）。GuardDuty・Inspector・Security Hub・Amazon Macie は、指定の API が信頼アクセスを有効にするので、ここでは行わない。Amazon Macie の指定は、security のアカウントの各リージョンで Macie そのものも有効にする（Amazon Macie User Guide の、組織の委任管理者の指定の頁）。EC2 の信頼アクセスは、EC2 の declarative policy（`ec2-defaults`）を付ける前に見る account status report（[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定7）の作成に要る（Amazon EC2 API Reference「StartDeclarativePoliciesReport」）。policy の種類の有効化（木の `enabled_policy_types`）は、信頼アクセスを含まない（AWS Organizations User Guide の EC2 の declarative policy の始め方）。

1. `make setup-organization-baseline-service-access PROFILE=<管理アカウントの profile>` を実行する。CloudTrail・AWS Config・IAM Access Analyzer・EC2 の信頼アクセスのうち無効なものを差分として示し、project の名前の入力を受けてから有効にし、確かめ直す。既にすべて有効なら何もしない
2. `make setup-organization-baseline-service-access-check PROFILE=<管理アカウントの profile>` の出力を Pull Request に書く（4つの信頼アクセスが有効である）

指定の変更が昇格した後に、`make setup-organization-baseline-delegated-admin-check PROFILE=<管理アカウントの profile>` の出力を Pull Request に書く（サービスの主体のそれぞれで、委任管理者が security のアカウントだけである）。

Amazon Inspector を Organizations の policy で配る変更の前に、`make setup-organization-baseline-inspector-preflight-check PROFILE=<管理アカウントの profile>` の出力を Pull Request に書く。`inspector2.amazonaws.com` の信頼アクセスが有効で、委任管理者が Organizations でも、宣言のリージョンのそれぞれの Inspector でも security のアカウントだけで、管理アカウントに `AWSServiceRoleForAmazonInspector2` が在ることを確かめる。組織の resource-based policy の有無と、Root での `INSPECTOR_POLICY` の状態は、判定せずに出す。

### 3.10 break-glass の CLI の経路を試す <!-- v1.0.0 で削除: #141 -->

break-glass の user の `aws login` のセッションから、break-glass の role を AWS CLI で引き受けられるかを確かめる（[ADR-0301](../adr/0301-least-privilege-policy.md) 決定19 の `aws login` の期間）。group の `aws login` の権限を足す変更が昇格した後に1回行い、結果を Pull Request か issue に記録する。この試験は break-glass の使用であり、3.6 の毎月の試験を兼ねてよい。 <!-- v1.0.0 で削除: #141 -->

1. コンソールに break-glass の user で FIDO を使ってサインインしておく <!-- v1.0.0 で削除: #141 -->
2. `aws login --profile <break-glass の user の profile> --region <管理アカウントの provider の region>` を実行し、ブラウザで break-glass の user のセッションを選ぶ。AccessDenied なら、CloudTrail の errorMessage を記録して止まる <!-- v1.0.0 で削除: #141 -->
3. `aws sts assume-role --profile <break-glass の user の profile> --role-arn <管理アカウントの break-glass の role の ARN> --role-session-name <project>-breakglass-mfa-check --duration-seconds 900 --query AssumedRoleUser.Arn` が assumed-role の ARN を返すことを確かめる。role の信頼条件が MFA を要るので、成功すればセッションが MFA の印を持つ。資格情報を画面に出さないよう、`--query` で ARN だけを出す <!-- v1.0.0 で削除: #141 -->
4. `role_arn` と `source_profile`（break-glass の user の profile）を持つ profile を置き、`aws sts get-caller-identity --profile <その profile>` が assumed-role の ARN を返すかを確かめる。落ちたら、`source_profile` の代わりに `credential_process = aws configure export-credentials --profile <break-glass の user の profile> --format process` を持つ profile を試す。terraform から使う profile（3.14）は、最初からこの形を挟む <!-- v1.0.0 で削除: #141 -->
5. `aws logout --profile <break-glass の user の profile>` を実行する <!-- v1.0.0 で削除: #141 -->
6. CloudTrail の Event history で、3 と 4 の AssumeRole の `userIdentity.sessionContext.attributes.mfaAuthenticated` を読み、記録に添える <!-- v1.0.0 で削除: #141 -->

### 3.11 RAM の組織との共有を有効にする

アカウントの ID の一覧を組織へ共有する変更（`organization-baseline` の `account_ids_parameter_arn` を足す変更）の昇格より前に、1回行う。新しく使う管理アカウントでは、段4 の apply が組織を作った後に、3.5 と一緒に行う（[bootstrap 手順書](bootstrap.md) の段4 の手順7）。RAM の組織との共有が有効でないと、組織を共有の宛先にできない（[repository-wide/ADR-0605](../adr/0605-cross-account-values-via-shared-parameter.md)）。

1. `make setup-organization-baseline-ram-sharing PROFILE=<管理アカウントの profile>` を実行する。今の状態と差分を示し、project の名前の入力を受けてから有効にし、確かめ直す。既に有効なら何もしない
2. `make setup-organization-baseline-ram-sharing-check PROFILE=<管理アカウントの profile>` の出力を Pull Request に書く（`ram.amazonaws.com` の信頼アクセスが有効で、`AWSServiceRoleForResourceAccessManager` が在る）

### 3.12 昇格の後: Identity Center から入る

3.3 の手順7 の変更が昇格した後に行い、結果を Pull Request に書く。アカウント ID・user ID・group ID・AWS access portal の URL は書かない。

日常の入口は次のとおりにする（[organization-baseline/ADR-0204](../../usecases/organization-baseline/docs/adr/0204-identity-center-permission-sets.md) 決定7）。

- 手元の端末の日常の profile は `<project>-read-only` の permission set で作る
- `<project>-organization-admin` は日常の profile にしない。要る作業のときだけ AWS access portal から入り、終えたらサインアウトする
- `<project>-terraform-plan` の profile を日常の端末に置かない。plan と apply の全文を読むときだけ、下の [SSO の一時の profile](#sso-の一時の-profile) を置き、読み終えたら消す
- 管理アカウントの root を日常に使わない。`make aws-login` の profile（`tabp-bootstrap`）と、それを既定に使う段2-4 の入口（`make init-admin-identity`・`make plan-admin-identity`）は bootstrap にだけ使う。日常に plan を読むときは、CI の plan の全文を下の「plan と apply の全文を読む」で読む

日常の profile は次で作る。値は AWS access portal の設定（「設定」の「AWS access portal URL」と、Identity Center の region）から取る。

1. `aws configure sso --profile <project>-read-only` を実行し、SSO session name に `<project>`、start URL に `<start URL>`、region に Identity Center の region を入れる。ブラウザで許可した後、アカウントに管理アカウント（`<アカウントID>`）、role に `<project>-read-only` を選ぶ
2. 次の日からは `make sso-login PROFILE=<project>-read-only` で入り直す
3. `make bootstrap-verify`・`make ci-trail` の `PROFILE=` には、この profile を渡す

確かめること:

1. AWS access portal で、管理アカウントに `<project>-organization-admin`・`<project>-read-only` などが見え、入れることを確かめる
2. `organization_admin` のセッション（[organization_admin の一時の profile](#organization_admin-の一時の-profile)）で `aws sts assume-root --target-principal <メンバーアカウントの ID> --task-policy-arn arn=arn:aws:iam::aws:policy/root-task/IAMAuditRootUserCredentials` が、`explicit deny in an identity-based policy` で拒まれることを確かめる
3. `organization_admin` のセッションで、state Bucket の `aws s3api get-bucket-policy` と state の鍵の `aws kms describe-key` が通ることを確かめる（読みは拒まない）
4. メンバーアカウントへ、group の割当の `<project>-read-only` で入れることを確かめる
5. `make setup-organization-baseline-identity-center-check PROFILE=<project>-read-only` が `✅` だけを出すことを確かめる
6. 次の CI の plan が変更を示さないことを確かめる
7. 3.6 の試験を1回行う
8. `make bootstrap-verify PROFILE=<project>-read-only STAGE=iam-users` が `NG 0 件` を出すことを確かめる（[bootstrap 手順書](bootstrap.md#一時-iam-user-の削除)。CloudTrail を読む暫定の IAM user を作っていたなら、先に消す）
9. アカウントごとに、次の入口が `✅` だけを出すことを確かめる。先に、下の [SSO の一時の profile](#sso-の一時の-profile) で、そのアカウントの `<project>-terraform-plan-temp` を置く。管理アカウントでは、同じ節で `<project>-org-admin-temp-sso` も置き、`DENY_PROFILES` にコンマで続ける

   ```sh
   # メンバーアカウント
   make setup-organization-baseline-output-read-check PROFILE=<project>-terraform-plan-temp DENY_PROFILES=<そのアカウントの read-only の profile> MEMBER_ENV=<env>
   # 管理アカウント
   make setup-organization-baseline-output-read-check PROFILE=<project>-terraform-plan-temp DENY_PROFILES=<project>-read-only,<project>-org-admin-temp-sso MEMBER_ENV=admin
   ```

   `PROFILE` と `DENY_PROFILES` は、どれも `MEMBER_ENV` のアカウントの role の profile にする。上の日常の profile（`<project>-read-only`）は管理アカウントのものなので、メンバーアカウントでは、そのアカウントの `<project>-read-only` で作った profile を渡す（3.15 の手順3 と同じ profile。無ければ、日常の profile と同じ `aws configure sso --profile <名前>` で、アカウントにそのメンバーアカウント、role に `<project>-read-only` を選んで作る）

   - 入口は、そのアカウントの CI の入口が全文を置く先（plan の `pr/`、drift の `branch/`、apply の `apply/`。identity root と workload root のそれぞれ）ごとに、最新の全文を選ぶ。sandbox は plan と drift の入口を持たないので、apply の2つだけを見る
   - 全文を `<project>-terraform-plan` の role が取り出せ、出力の鍵で暗号化されていること。同じ全文を `DENY_PROFILES` の role が読むと `AccessDenied` になること。`<project>-terraform-plan` の role が、state Bucket の identity root の state を読むと `AccessDenied` になること
   - `PROFILE` が `<project>-terraform-plan` の role でないとき、`DENY_PROFILES` に `<project>-read-only`（管理アカウントでは `<project>-organization-admin` も）の role が無いときは、S3 を読まずに終わる
   - `object が在る` の行が `❌` なら、その入口の run（出力の鍵を当てた後のもの。当てる前の版は state の鍵で暗号化されたまま残り、`取り出せる` の行が `❌` になる）を待ってやり直す
   - 最後の行が `❌ 確認に通らない項目があります` なら、確かめは終わっていて、上の `❌` の行が通らなかった項目である。最後の行がそれ以外の `❌` の診断（aws の失敗、読めない応答、宣言の読みの失敗）なら、そこで止まっていて、先に `✅` の行が出ていても確かめは終わっていない（資格情報の期限、profile の名前、網を見てやり直す）

   入口は読み取りだけを行い、全文を手元のファイルに書かない。Bucket の名前・アカウントの ID・key は入口が組み、出力に出さない。入口が見るのは、最新の全文を取り出せることと拒まれることまでで、取り出した中身が、ログが名指す run の全文であることは見ない。資格情報のアカウントは、Bucket の名前（env とアカウントを含む）が在ることでだけ確かめる。終えたら、[SSO の一時の profile](#sso-の一時の-profile) の手順3・4 のとおりに `<project>-terraform-plan-temp` を消す。管理アカウントでは `<project>-org-admin-temp-sso` も消す。結果は env の名前と成否だけを Pull Request に書く

#### plan と apply の全文を読む

CI の plan と apply の全文は、出力の鍵の Key Policy が読み手に名指す `<project>-terraform-plan` の permission set の role で読む（[state-backend/ADR-0201](../../usecases/state-backend/docs/adr/0201-plan-output-bucket.md) 決定10）。Key Policy は role の名前の pattern（`AWSReservedSSO_<project>-terraform-plan_*`）で名指すので、名前が `<project>-terraform-plan_` で始まる別の permission set を作って割り当てれば、その role も読める（同 決定10 の但し書き）。`<project>-terraform-plan` は日常の profile にしない（[organization-baseline/ADR-0204](../../usecases/organization-baseline/docs/adr/0204-identity-center-permission-sets.md) 決定7）。

特定の run の全文を人が読むときの手順である（失敗の診断、plan の差分の読み直し）。読めることと読めないことの確かめは、上の手順9 の入口で行う。

1. 読む run のログから、`全文: key=<key> sha256=<値>` の行を探す。Bucket は、plan の job（`pr/`・`branch/`・`apply/` の key）なら plan の出力の Bucket（`<project>-<env>-tfplan-<アカウントID>-<region>-an`）、workload root の apply の job なら apply の出力の Bucket（`<project>-<env>-tfapply-<アカウントID>-<region>-an`）である
2. 下の [SSO の一時の profile](#sso-の一時の-profile) の手順1・2 で、そのアカウントの `<project>-terraform-plan-temp` を置く
3. `aws s3api get-object --bucket <Bucket> --key <key> --expected-bucket-owner <アカウントID> --profile <project>-terraform-plan-temp tmp/full-output.txt` で読む
4. `openssl dgst -sha256 -binary tmp/full-output.txt | base64` が、ログの `sha256=` の値と同じであることを確かめる
5. 読み終えたら `tmp/full-output.txt` を消し、下の [SSO の一時の profile](#sso-の一時の-profile) の手順3・4 のとおりに `<project>-terraform-plan-temp` を消す

出力の鍵以外の鍵で暗号化された object は、この profile でも読めない。

#### SSO の一時の profile

手順9 の確かめと「plan と apply の全文を読む」で使う一時の profile は、日常の profile と同じ SSO のセッション（`<project>`）から、`~/.aws/config` に置く。置いたままにすると、毎日の `aws sso login` だけでその role の資格情報が取れるようになるので、使い終えたら節ごと消す（[organization-baseline/ADR-0204](../../usecases/organization-baseline/docs/adr/0204-identity-center-permission-sets.md) 決定7）。

| profile の名前 | role | 使う所 |
| --- | --- | --- |
| `<project>-terraform-plan-temp` | `<project>-terraform-plan` | 手順9 の `PROFILE`、「plan と apply の全文を読む」 |
| `<project>-org-admin-temp-sso` | `<project>-organization-admin` | 管理アカウントの手順9 の `DENY_PROFILES` だけ |

`make` の入口は `AWS_CONFIG_FILE`・`AWS_SHARED_CREDENTIALS_FILE` を外して動くので、別の設定ファイルには置けない。下の手順は、その2つの環境変数を外したシェルで打つ（外さないと、`aws configure set` と確かめが入口と違うファイルを見る）。

1. 同じ名前の節が `~/.aws/config` と `~/.aws/credentials` に無いことを確かめる。在れば、前の後始末の残りなので先に消す
2. `aws sso login` 済みの端末で、名前・role ごとに次を打つ。`<アカウントID>` は、そのアカウントの `<project>-read-only` の profile の `aws configure get sso_account_id --profile <その profile>` の値である。管理アカウントの `<project>-org-admin-temp-sso` は、`<アカウントID>` に管理アカウントを入れる

   ```sh
   aws configure set sso_session <project> --profile <名前>
   aws configure set sso_account_id <アカウントID> --profile <名前>
   aws configure set sso_role_name <role> --profile <名前>
   aws configure set region <identity root の provider の region> --profile <名前>
   ```

   別のアカウントへ移るときは、`sso_account_id` だけを打ち直す
3. 終えたら、`~/.aws/config` から `[profile <名前>]` の節を消す（`aws` に節を消すコマンドは無い）。SSO から取った role の資格情報は `~/.aws/cli/cache` に残り、permission set のセッションの長さが過ぎるまで使えるので、`~/.aws/cli/cache` の file もすべて消す（ほかの profile の分は、次の呼び出しで取り直す）
4. `aws configure list-profiles | grep -E '^[0-9]{12}_|terraform-plan-temp|org-admin-temp'` が何も出さないことを確かめる。ポータルの既定の名前（`<アカウント ID>_<permission set>`）の節が出たら、前の Access keys の写しの残りなので消す

### 3.13 Identity Center の user が MFA を失ったとき

管理アカウントへ入る Identity Center の user が1人で、その MFA の装置を失うと、`organization_admin` で入れなくなる。

1. break-glass の role でコンソールに入る（3.6 の手順1・2）
2. IAM Identity Center の「ユーザー」→ その user →「MFA デバイス」で、失った装置を削除する
3. user が次のサインインで MFA の装置を登録し直す（3.3 の手順3 の「サインイン時に MFA デバイスの登録を求める」）
4. break-glass を使ったことを記録し、3.6 の手順5 の出力と一緒に残す

### 3.14 管理アカウントと security・log-archive の root と dev・stg・prd の identity root を手元から apply する <!-- v1.0.0 で削除: #141 -->

v1.0.0 まで、所有者は、管理アカウント（`admin`）と `security`・`log-archive` のそれぞれの identity root と workload root と、`dev`・`stg`・`prd` の identity root を、昇格を待たずに手元から apply してよい。dev・stg・prd の workload root の plan と apply の入口は無く、在るのは VPC Block Public Access を state に取り込み直す入口（[`account-baseline.md`](account-baseline.md) の 3.3）だけである。dev・stg・prd の state の例外は、その identity root の取り込み（[`member-bootstrap.md`](member-bootstrap.md) の 3.3）の CI の apply が当て、入口はその後から使える。使うのは、そのアカウントの break-glass の role のセッションで、state Bucket と state の鍵はその role に2つの root の state と lock file の4つだけを許す（`state-backend` の `break_glass_role_arn`）。エージェントはこの入口を起動しない（[AGENTS.md](../../AGENTS.md) のトリップワイヤ 8）。 <!-- v1.0.0 で削除: #141 -->

メンバーのアカウント（security・log-archive・dev・stg・prd・sandbox）の break-glass の role は、使うリージョンの外への要求の拒否（`deny-enable-region`）の例外である（organization-baseline/ADR-0101 決定9 の但し書き）。そのため、既定で有効な全リージョンの統制を読む手元の plan・apply と、VPC Block Public Access の取り込み直し（`account-baseline.md` の 3.3）は、この role で通る。 <!-- v1.0.0 で削除: #141 -->

当てられるのは、origin のリリース線かデプロイブランチから到達できる commit（merge 済みの木）だけで、作業ツリーに commit していない変更か、git が無視する Terraform の入力（`*.tfvars`・`override.tf` など）があれば入口が落とす。古い commit も到達できれば通るが、それは実環境を戻す差分になるので、plan の要約で確かめる。手元で当てた変更は、昇格までデプロイブランチの宣言とずれるので、その間 drift の検出が issue を開くことがある。昇格の CI の apply が No changes になれば揃う。 <!-- v1.0.0 で削除: #141 -->

1. 3.10 の手順1-2 のとおり、break-glass の user で `aws login` する。`source_profile` に `aws login` の profile を直接置くと terraform init が落ちるので、その profile の資格情報を AWS CLI に出させる profile `<break-glass の user の profile>-process` を1つ置く <!-- v1.0.0 で削除: #141 -->
   - `credential_process`: `aws configure export-credentials --profile <break-glass の user の profile> --format process` <!-- v1.0.0 で削除: #141 -->
2. 当てる env ごとに、次を持つ profile `<project>-<env>-breakglass`（`local.mk` の `TF_LOCAL_BREAKGLASS_PROFILE`）を置く <!-- v1.0.0 で削除: #141 -->
   - `role_arn`: その env のアカウントの break-glass の role（`arn:aws:iam::<その env のアカウント ID>:role/break-glass/<project>-break-glass`）。管理アカウントのほかの role は StackSet が配り、break-glass の user を直接信頼する。管理アカウントの role から引き受けるのではない <!-- v1.0.0 で削除: #141 -->
   - `source_profile`: 1 の `<break-glass の user の profile>-process` <!-- v1.0.0 で削除: #141 -->
   - `role_session_name`: `<project>-<env>-local-apply`（CloudTrail で手元の apply の呼び出しを見分ける） <!-- v1.0.0 で削除: #141 -->
3. `make local-check-<env>` で、profile がその env のアカウントの break-glass の role のセッションになり、そのアカウントの state Bucket と鍵を引けることを確かめる。別のアカウントの role を指していれば、ここで落ちる <!-- v1.0.0 で削除: #141 -->
4. GitHub Actions で、その env の CI の apply（admin は `terraform-apply`、ほかは `terraform-apply-<env>`）が走っていないことを確かめる。重なると、後から lock を取りに来た側が落ちる <!-- v1.0.0 で削除: #141 -->
5. 当てる commit を checkout し、`make local-plan-<env>-identity`（workload root は `make local-plan-<env>-workload`）を実行する。CI の apply の前と同じ4つの検査（`infra-code-gate`・`resource-order-check`・`layer-check`・`root-check`）、木と呼び出し元の確かめ、plan、CI の apply と同じ Policy を順に通し、追加・変更・破棄の件数と変わる resource を表示する。plan の全文は `tmp/local/` にだけ残る。全文はアカウント ID と policy の全文を含むので、会話・issue・Pull Request へ写さない <!-- v1.0.0 で削除: #141 -->
6. 表示を読み、当ててよければ `make local-apply-<env>-identity`（workload root は `make local-apply-<env>-workload`）を実行する。5 で保存した plan だけを当てる。commit・作業ツリー・plan のファイルが 5 から変わっていれば当てない。同じ plan は2度当たらない <!-- v1.0.0 で削除: #141 -->
7. apply が途中で落ちて lock が残ったら、`LOCK_ID` を、端末に出た全文の置き場（`tmp/local/apply/` の下）の Lock Info から ID だけ拾い、`env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN -u TF_DATA_DIR AWS_PROFILE=<project>-<env>-breakglass terraform -chdir=<root の dir> force-unlock <LOCK_ID>` を実行する（root の dir は identity root が `env/<env>/identity`、workload root が `env/<env>`。5 の init が残した backend の設定を使う）。その後に 5 からやり直す <!-- v1.0.0 で削除: #141 -->
8. `aws logout --profile <break-glass の user の profile>` を実行する <!-- v1.0.0 で削除: #141 -->
9. 使った日・アカウント・目的を記録し、3.6 の手順5 の出力と一緒に残す。break-glass の user のサインインと role の引き受けは、security の Slack の channel に通知される（3.6 の手順3） <!-- v1.0.0 で削除: #141 -->
10. 当てた commit を、いつもの昇格でデプロイブランチへ運ぶ。昇格の CI の plan と apply が No changes になることを確かめる <!-- v1.0.0 で削除: #141 -->

SCP の `deny-baseline-stop`・`protect-log-vault` が Security の OU に付いた後は、break-glass の role によるそれらの resource の変更は拒まれる（AccessDenied）。その変更は CI の経路で当てる。 <!-- v1.0.0 で削除: #141 -->

### 3.15 EC2 の declarative policy を付ける前に account status report を見る

`ec2-defaults`（EC2 の declarative policy）の付け先を広げる変更の前に、広げる先ごとに行う（[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定7）。新しい組織の立ち上げでは、段4 の apply が付け先のアカウントを作るのと同じ変更で `ec2-defaults` を付けるので、付けた後に行う（同 決定7。作ったアカウントは resource を持たない）。report は組織で同時に1つしか走らず、数時間かかりうるので、広げる先が複数なら1つずつ順に行う。前提は、3.9 で `ec2.amazonaws.com` の信頼アクセスが有効であることと、`env/admin/identity` の apply が report の Bucket・鍵・role を作り終えていること（[organization-baseline/ADR-0102](../../usecases/organization-baseline/docs/adr/0102-ec2-account-status-report.md)）である。profile は上の「account status report の role の profile」を使う。

1. report を始める。対象は、メンバーアカウントの env（`MEMBER_ENV`）か、Root の直下の OU の名前（`OU`）のちょうど1つである。入口は、資格情報が管理アカウントの report の role のセッションであること、`ec2.amazonaws.com` の信頼アクセスが有効であること、走っている report が組織に無いことを確かめ、対象と出力先の Bucket を示し、project の名前の入力を受けてから始める。始めた report の `ReportId` を出す

   ```sh
   make setup-organization-baseline-ec2-report PROFILE=<project>-ec2-report MEMBER_ENV=<env>
   make setup-organization-baseline-ec2-report PROFILE=<project>-ec2-report OU=<Root の直下の OU 名>
   ```

2. 1 と同じ対象と、1 が出した `ReportId` を渡して、終わりを待ち、要約を `ec2-defaults` と突き合わせる。入口は report が `running` の間は60秒ごとに読み直し、約24時間（読み直しの回数と間隔の積）を過ぎても `running` なら `❌` で止まる（`-cancel` で止めて始め直す）。資格情報が切れたら `❌` で止まるので、`<project>-org-admin-temp` を貼り直して同じコマンドを打ち直す。report は AWS の側で進み、打ち直しても始め直さない

   ```sh
   make setup-organization-baseline-ec2-report-check PROFILE=<project>-ec2-report MEMBER_ENV=<env> REPORT_ID=<1 が出した ReportId>
   ```

   見出しに report の ID・開始と終了の時刻・status と、要約のすべての属性の名前と最も多い値を出し、次の行に `✅`・`❌` を出す。

   - report の status が `complete` で、出力先の Bucket と対象が 1 と一致する
   - 対象のアカウントの数が、アカウントなら1、OU なら配下（入れ子の OU を含む）の ACTIVE のアカウントの数と一致し、属性を取れなかったアカウントが無い
   - Bucket に、その report の CSV（key の最後の段が `ec2_<対象の ID>_<ReportId>_` で始まり `.csv` で終わる、空でない object）が在る
   - `ec2-defaults` が値を課す項目（その項目の値を課さない値 —— `http_tokens`・`http_tokens_enforced` の `no_preference`、`http_put_response_hop_limit` の `-1` —— の項目を除く）のそれぞれで、その項目の属性が要約にちょうど1つ在り、最も多い値が JSON の object として読め、その項目の key を持ち、key の値が `ec2-defaults` の値に対応する値と型も含めて等しい
   - 同じ項目のそれぞれで、属性の最も多い値と揃うアカウントの数（`NumberOfMatchedAccounts`）が report のアカウントの数と一致し、それと違う値を持つアカウントの数（`NumberOfUnmatchedAccounts`）が0で、region ごとの要約が1つ以上在り、そのどれもが region の名前を持ち、揃うアカウントの数が report のアカウントの数と一致し、違う値を持つアカウントの数が0である（数が欠けていれば `❌`）

   要約の `AttributeName` は policy の最上位の属性の名前（`serial_console_access`・`instance_metadata_defaults` など）で、最も多い値は、その設定を読む EC2 API（`GetSerialConsoleAccessStatus`・`GetImageBlockPublicAccessState`・`GetSnapshotBlockPublicAccessState`・`GetInstanceMetadataDefaults` の `AccountLevel`）の応答の field を、CLI が出す PascalCase の名前（`HttpTokens`・`HttpPutResponseHopLimit`・`HttpTokensEnforced` など。EC2 API Reference の `InstanceMetadataDefaultsResponse` ほか）で key に持つ JSON の object である。入口の表は、policy の項目（`<属性>.<項目>`）ごとに、その key と、policy の値に対応する JSON の値を持つ（例: `serial_console_access.status` の `disabled` は `SerialConsoleAccessEnabled` の `false`、`instance_metadata_defaults.http_put_response_hop_limit` の `2` は `HttpPutResponseHopLimit` の数 `2`）。key が無いのはアカウントに既定が無いことで、付けるとその値が置かれるので、変わるものとして `❌` にする。ただし `instance_metadata_defaults.http_tokens_enforced`（`HttpTokensEnforced`）だけは、要約に key が無ければ `❌` にせず、「判定しない（report の要約が … を返さない）」の行を出す。`ec2-defaults` を付けた後の report の実測で、アカウントの設定を直に読むと課した値（`enabled`）なのに、要約の `instance_metadata_defaults` は `HttpTokens` と `HttpPutResponseHopLimit` だけを持っていた。要約が返す key を公式文書は述べない。key が在れば、ほかの項目と同じに判定する。数は書かれたとおりに比べ、`2.0` や `2e0` を `2` と等しくしない。揃いは要約の属性ごとに数えられるので、同じ属性のうち `ec2-defaults` が値を課さない項目だけが違うアカウントが在っても、その属性の項目は揃って `❌` になる。この対応と、`NumberOfMatchedAccounts` が report のアカウントの数と一致すれば揃っているという読み方は、実測と API Reference から立てた仮説で、公式文書は述べない。

   `ec2-defaults` が値を課さない属性（項目のすべてが値を課さない値の属性を含む）は「判定しない」と出し、`❌` にしない。表の項目の値が、表の対応にも、その項目の値を課さない値にも無ければ（例: `serial_console_access.status` や `http_put_response_hop_limit` の `no_preference`）、入口は AWS を呼ぶ前に止まる。期待する属性が「要約に見つからない」か、key が無いのに対象のアカウントに既定が在ると分かっているときは、見出しに出た名前と値で `scripts/setup` の表を直す Pull Request を、付け先を広げる前に出す。上の `http_tokens_enforced` の「判定しない」の行は、表に既に入れた例外で、これに当たらない。

3. 2 の `❌` を次のとおり扱う
   - status・アカウントの数・取れなかったアカウント・CSV の行の `❌` は、report が判定に使えない。原因を直して 1 からやり直す。CSV が無いときは、Bucket Policy の書き手と TLS の Deny、または Key Policy の名指しが原因の候補になる。組織の trail は S3 の data event を記録しないので、拒否された要求は記録に残らない。切り分けは所有者の判断に返す（Deny を弱める変更をその場で行わない）。Bucket Policy は、暗号化の header が在って `aws:kms` でない書き込みと、鍵の指定（`x-amz-server-side-encryption-aws-kms-key-id`）が report の鍵の ARN でない書き込みと、`aws:kms` を名指して鍵を指定しない書き込みを拒む（header が無い書き込みは通る）。report の書き込みが送る header の形を文書は述べないので、初回の実行で CSV が無ければ、report の role の profile で同じ形の書き込み（例: `aws s3api put-object --bucket <Bucket> --key probe.txt --body <空でないファイル> --server-side-encryption aws:kms --ssekms-key-id <鍵の alias か ID>`）が拒まれ、鍵の ARN を渡すと通ることで、鍵の指定の形が原因かを確かめる。書いた object は削除できず、lifecycle が30日で消す
   - 属性が「要約に見つからない」「要約に2つ以上在る」、最も多い値を「JSON の object として読めない」の `❌` は、要約が判定に使えない。付けると変わるかは分からないものとして扱い、見出しに出た要約の生の形を確かめ、表を直すか応答の形を所有者の判断に返す。付け先は広げない
   - 最も多い値が `ec2-defaults` の値と違う行と、key が無い行の `❌` は、付けるとその項目が変わることを示し、揃いの行の `❌` はアカウントの間で揃っていないことを示す。「判定しない（report の要約が … を返さない）」の行は、その項目のいまの値を要約から読めないことを示すので、`❌` と同じに扱い、付けると困る resource を次の入口で読む。変わって困る resource が在るかを、report の対象のアカウントごとに次の入口で読む。profile は、そのメンバーアカウントの `<project>-read-only` の permission set の profile（AWS access portal から入れる。作り方は [audit-evidence 手順書](audit-evidence.md) の前提の log-archive の profile と同じで、アカウントにそのメンバーアカウントを選ぶ）を `PROFILE` に、1・2 と同じ account status report の role の profile を `ORG_PROFILE` に渡す。入口は、`ORG_PROFILE` で組織から ACTIVE の `<project>-<MEMBER_ENV>` を引いてその ID を取り、`PROFILE` の資格情報のアカウント（`sts get-caller-identity`）がその ID でないか、資格情報のアカウントの名前が `<project>-<MEMBER_ENV>` でないか ACTIVE でなければ、リージョンも resource も読まずに止まる。名前だけでは、別の組織の同じ名前のアカウントと区別できないからである。ID は `IDS=1` でも出さず、一致したかだけを出す。読むだけで、AWS の状態を変えない

     ```sh
     make setup-organization-baseline-ec2-impact PROFILE=<そのアカウントの read-only の profile> ORG_PROFILE=<project>-ec2-report MEMBER_ENV=<env>
     ```

     入口は、アカウントで使えるリージョン（opt-in が要らないものと opt-in したもの）のうち、使うリージョン（provider の region と us-east-1）で、`ec2-defaults` が課す値ごとに次を読む。値を課さない項目の分は読まない。instance と起動テンプレートは、既定で一覧から隠れる managed resource も含めて読む。使えるリージョンに使うリージョンが1つも無ければ `❌`、読み取りが拒まれるか応答を読めなければ、範囲を縮めずにエラーで止まる。使うリージョンの外は読まず、名指して出す。メンバーでは、使うリージョンの外の人の要求を SCP（`deny-enable-region`）が拒むためである。そのリージョンの、付けると変わって困る resource は未判定で、`✅` の判定に入らない（手順2 の report の要約は値だけを見て、resource を見ない）。未判定のリージョンが在るまま付け先を広げるかは、所有者が判断する。ID は `IDS=1` のときだけ出し、それ以外はリージョンごとの件数を出す

     | 項目と値 | 読むもの | `❌` | 注記（`❌` にしない） |
     | --- | --- | --- | --- |
     | `snapshot_block_public_access` の `block_all_sharing` | 自分の公開の snapshot | 1件以上（付けると非公開になる） | — |
     | `snapshot_block_public_access` の `block_new_sharing` | 同じ | — | 件数（在るものは公開のまま残る） |
     | `image_block_public_access` の `block_new_sharing` | 自分の公開の AMI | — | 件数（在るものは公開のまま残る） |
     | `http_tokens_enforced` の `enabled` | 起動テンプレートの既定と最新の版と、Auto Scaling group が番号で名指す版（group の起動テンプレートと、MixedInstancesPolicy の起動テンプレートとその overrides）、Auto Scaling の起動設定 | `HttpTokens` が `optional` の版と、`HttpTokens` が `optional` か指定の無い起動設定（Auto Scaling は指定が無ければ `optional` にする）が1件以上（付けるとそれでの起動が失敗する）。`http_tokens` に `required` を課さないときは、`HttpTokens` の指定の無い版も（アカウントか AMI の既定に従って `optional` になりえて、起動が失敗しうる） | `http_tokens` に `required` を課すときの、`HttpTokens` の指定の無い版の件数（アカウントの既定に従い `required` になる） |
     | `http_tokens` の `required` | 実行中・起動中・停止中・停止しかけの instance で `HttpTokens` が `optional` のものと、実行中と起動中のものの CloudWatch の `MetadataNoToken`（AWS/EC2、instance ごと）の直近35日の1時間ごとの合計 | 合計が 0 より大きい instance が1件以上（IMDSv1 を使っている。同じ設定で新しく起動する instance、たとえば Auto Scaling の置き換えが IMDSv1 を使えなくなる）と、合計が 0 で直近35日の始まりより後に起動した instance が1件以上（観測しきれず、IMDSv1 を使うかを判定できない。停止と起動で起動の時刻が新しくなったものも含む） | 合計が 0 で、直近35日の始まりより前から起動していた instance と、停止中か停止しかけの instance の件数 |

     35日は、月に1回の job が IMDSv1 を使うことを拾うよう、1か月に余裕を足した期間である。CloudWatch は1時間の粒度の値を455日残すので、この期間はどれも読める。期間は、入口を打った時刻を UTC の時の頭へ切り上げた時刻で終わり、その35日前に始まり、出力の行に両端を出す。`http_put_response_hop_limit`（既定を変えるだけで、明示した設定は変わらない）と `serial_console_access`（アカウントの設定そのもので、使っているかを resource から読めない）は読まない。

     2 で `serial_console_access` の行が `❌`（付けると serial console が使えなくなる）なら、付け先を広げる前に、そのアカウントの復旧の手順が serial console に頼るかを所有者に確かめ、答えを Pull Request に書く。

     入口が読めないもの:

     - 停止中の instance が、次に起動したときに IMDSv1 を使うか
     - 起動の要求そのものが `HttpTokens` を `optional` と明示する起動（起動テンプレートを使い、`RunInstances` でその値を上書きするものを含む）。入口は読まない。直近90日の分は、同じ `PROFILE` で CloudTrail の Event history をリージョンごとに引ける（コンソールの Event history で Event name を `RunInstances` に絞るか、`aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=RunInstances --region <region> --profile <PROFILE>`）。`requestParameters` の `metadataOptions` を見る

     `❌` が在れば、付け先を広げる前に、その resource を直すか、付けると困ることを所有者の判断に返す。アカウントごとの値は、Bucket の CSV を読んで確かめる。最も多い値が `{}`（既定が無い）でも揃わないアカウントが在れば、少数のアカウントの値は要約に出ないので、CSV で読む
4. 2 の出力（見出しと `✅`・`❌` の行）と、3 の `ec2-impact` の出力（ID を伏せたもの）と、3 で確かめた属性ごとの扱いを、付け先を広げる Pull Request に書く。report の CSV は30日で消える
5. 付けた後（付け先を広げる変更の apply の後）に、広げた先のメンバーアカウントごとに、課した値と管理主体を確かめる。profile と `MEMBER_ENV` は 3 の `ec2-impact` と同じで、資格情報のアカウントの確かめ方も同じである。読むだけで、AWS の状態を変えない

   ```sh
   make setup-organization-baseline-ec2-defaults-check PROFILE=<そのアカウントの read-only の profile> ORG_PROFILE=<project>-ec2-report MEMBER_ENV=<env>
   ```

   入口は、アカウントで使えるリージョンのうち使うリージョンで、`ec2-defaults` が値を課す項目（2 と同じく、値を課さない値の項目を除く）のそれぞれについて、アカウントの設定を EC2 API（`GetSerialConsoleAccessStatus`・`GetImageBlockPublicAccessState`・`GetSnapshotBlockPublicAccessState`・`GetInstanceMetadataDefaults` の `AccountLevel`）で読み、リージョンと項目ごとに1行を出す。行は、読んだ値・期待する値・`ManagedBy` を持つ。値を課さない項目は判定せず、見出し「判定しない項目」の下に出す。最後に、判定した組の数（リージョンの数 × 課す項目の数）と `❌` の数を出す。使うリージョンの外は読まず、名指して出す（手順3 と同じ）。そのリージョンの値は、管理アカウントの `ec2-report-check` の要約（リージョンごと）が見る。

   - `✅`: 値が `ec2-defaults` の値に対応する値と型も含めて等しく、`ManagedBy` が `declarative-policy` である。`ManagedBy` が示すのは管理主体の種類までで、どの policy かは示さない
   - 項目の `❌`: 値が違うか、`ManagedBy` が `account` である。アカウントの既定を持たないことを表す値（`HttpTokens`・`HttpTokensEnforced` の `no-preference`、`HttpPutResponseHopLimit` の `-1`）もここに入る。入口は残りの項目とリージョンも判定し、`# 判定した組: …、❌ N` の行まで出す（その後ろに、確認に通らない項目が在ることを言う `❌` の行が1つ続く）。その設定を declarative policy が課した値で管理していないことを示すので、付け先（[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定7）と apply の結果を確かめる。付けてから反映されるまでの時間は確かめていないので、apply の直後なら時間を置いて打ち直す
   - 判定できずに止まる: `policies.tf` の `ec2-defaults` の宣言を読めない・形が入口の対応と合わない・値を課す項目が1つも無い、資格情報のアカウントが `MEMBER_ENV` のアカウントでない、使えるリージョンが1つも無い、リージョンの名前が重複する、読み取りが拒まれた、応答に値の field か `ManagedBy`（IMDS は `AccountLevel`）が無い・`null`・型が違う、値か `ManagedBy` が入口の知らない値である、のどれかで、最初の1つで止まる。理由（操作か、リージョンと項目）を言う `❌` で始まる行を1つだけ最後に出し、`# 判定した組` の行を出さない。この行は項目の判定ではなく、そこまでに出た `✅` と `❌` の行は、残りを判定していないので結果として使わない

   項目の `❌` と、判定できずに止まったことは、終了コードではなく出力で見分ける。`make` は、入口が 0 以外で終われば、どちらも同じ終了コードで終わる。`# 判定した組` の行が在れば項目の `❌` で、無ければ判定できずに止まっている。

   応答の field の名前（2 の表の key と `ManagedBy`、IMDS の `AccountLevel`）と `ManagedBy` の値（`account`・`declarative-policy`）は、EC2 API Reference の応答の element を CLI が出す PascalCase の名前で読むという仮説で、実環境の応答とはまだ照らしていない。既定を持たないことを表す値は `ModifyInstanceMetadataDefaults` の要求の値で、`GetInstanceMetadataDefaults` の応答がその値を返すかも照らしていない。policy が効く前の `AccountLevel` が、課した項目の field そのものを持たないときは、入口は項目の `❌` にせず、判定できずに止まる。止まった行の field の名前が実際の応答と合わなければ、`scripts/setup` の対応を直す Pull Request を出す。出力（ID を持たない）は、付け先を広げた Pull Request に書く
6. 付け先を広げた後に、付け先を変えた apply の後に走った、広げた先のアカウントの CI の apply（sandbox は `sandbox-apply`）が、`ec2-defaults` の課す設定の変更で落ちていないことを見る。変更の無い apply の成功は、何も示さない。課した値は 5 の入口で見る。落ちた run が在れば、付け先を広げた Pull Request に書き、付け先を外す変更を昇格する（PolicyStaging の付けの扱いは 3.7 の末尾）

走っている report を止めるときは、確認の入力の後に止める入口を使う。止めた report は 2 で `❌` になる。

```sh
make setup-organization-baseline-ec2-report-cancel PROFILE=<project>-ec2-report
```

### 3.16 Inspector の有効化の policy を付けた後に確かめる

Inspector の有効化の policy（`inspector-scans`）は、サービスの有効な状態を配る policy で、PolicyStaging では試さない。最終の付け先のうち Sandbox に先に付け、sandbox の実効の policy とサービスの側の状態を読み取りで確かめてから、残りの付け先へ広げる（[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定4・13、[ADR-0401](../adr/0401-testing-policy.md) 決定14）。確かめるのはその時点の状態で、policy が状態を変えたことではない。どの入口も読み取りだけで、AWS の状態を変えない。

下の 1 と 2 は、既存の組織に付ける変更の前に行う。新しい組織を一から立てるときは、組織・メンバー・委任管理者の指定・付けが bootstrap の段4 の同じ apply で作られるので、1 と 2 を挟めない。3.12 で security と sandbox の `<project>-read-only` の permission set の profile が使えるようになってから、4 から行う。5 の待つ上限は、その profile が使えるようになった時から数える。6 に書くものは、4 の出力と、初めて `✅` になった時刻と、付けた後の registry のスキャンの設定だけである。基準の観測が無いので、「前から有効だった組」と「有効に変わった組」は分けず、registry のスキャンの設定の前後も比べない。

1. 付ける変更を昇格する前に、3.9 の `inspector-preflight-check` が `✅` であることを確かめる。信頼アクセス・委任管理者・管理アカウントの service-linked role の行が `✅` でなければ、昇格しない
2. 付ける変更を昇格する前に、基準を観測する。判定の記号は出ない。出力を、付ける変更の Pull Request に貼る

   ```sh
   make setup-organization-baseline-inspector-status PROFILE=<security の read-only の profile> ORG_PROFILE=<管理アカウントの profile>
   make setup-organization-baseline-inspector-member-status PROFILE=<sandbox の read-only の profile> MEMBER_ENV=sandbox
   ```

   - `inspector-status` は、Root での `INSPECTOR_POLICY` の状態、型が有効ならアカウントごとの実効の policy の有無、委任管理者から読んだリージョンごとの自動の有効化の設定、関連づけと scan type ごとの状態を出す。状態をアカウントごとに読めなかったときは「状態を読めない」と出し、無効とは読まない。自動の有効化に `true` が在れば、誰が置いたかを所有者に訊く
   - `inspector-member-status` は、`AWSServiceRoleForAmazonInspector2` の有無と、リージョンごとの registry のスキャンの設定の種類と、規則ごとの頻度と filter を出す。規則の頻度か filter の値か種類が欠けた応答では止まる。資格情報が `MEMBER_ENV` の ACTIVE のアカウントでなければ、何も読まずに止まる
   - sandbox が既に有効でも止めない。前から有効だった組として記録する。状態を読めなかった組は、「前から有効だった」にも「有効に変わった」にも数えない
3. 付ける変更を昇格する。admin の identity の apply が権限で落ちたら止め、CloudTrail で拒まれた操作を確かめる。apply の終わりの時刻を記録する
4. 付けた後に確かめる。`❌` なら時間を置いて打ち直す

   ```sh
   make setup-organization-baseline-staging-placement-check PROFILE=<管理アカウントの profile>
   make setup-organization-baseline-inspector-check PROFILE=<security の read-only の profile> ORG_PROFILE=<管理アカウントの profile>
   make setup-organization-baseline-inspector-member-status PROFILE=<sandbox の read-only の profile> MEMBER_ENV=sandbox
   ```

   - `staging-placement-check` は、sandbox が PolicyStaging に居ないので配置の行が `❌` になる。見るのは、PolicyStaging に直接付く policy の行に `inspector-scans` の写しが入り、Root で ENABLED の型が宣言の `enabled_policy_types` と一致する行である
   - `inspector-check` は、付け先の行が `❌` なら、覆うアカウント・置き場・実効の policy・関連づけ・状態の行を判定せずに終える。3.7 の試しで sandbox が PolicyStaging に居る間は、写しの付けで範囲と実効の policy は `✅` になり、置き場の行（宣言の OU の直下に在る）だけが `❌` になる
   - `inspector-check` は、宣言（`policies.tf` の `inspector_scan_types`・`inspector_code_unavailable_regions`・`final_targets` と、委任管理者の指定のリージョンの集合）を literal として読めなければ、AWS を1つも呼ばずに止まる。付け先の下に置くメンバーが無ければ、対象 0 件として止まる
   - `✅` の条件: Root で `INSPECTOR_POLICY` が ENABLED、policy の付け先が宣言（最終の付け先に Sandbox を含むときは PolicyStaging を足す）と、OU の ID と型で一致、policy が覆うアカウントが宣言のメンバーと一致、範囲のメンバーのそれぞれが宣言の OU の直下に在る、範囲のアカウントの実効の policy が宣言と一致、範囲の一般のメンバーが宣言のリージョンのすべてで委任管理者に関連づく（委任管理者本人は、リージョンのすべてで委任管理者の指定が本人であることで見る）、範囲の外のアカウントと管理アカウントに実効の Inspector の policy が無い、の行と、コントロールごとの4行（Inspector.1 の EC2、Inspector.2 の ECR、Inspector.4 の Lambda standard、Inspector.3 の Lambda code）。4行は、範囲のアカウントのすべてが、宣言のリージョンのすべて（Lambda code は提供の無いリージョンを引いたもの）で ENABLED のとき `✅` になる。コントロールの名前は、Security Hub のそのコントロールが見る状態を指す。入口は Security Hub の finding を読まない
   - 範囲の一般のメンバーが委任管理者に関連づいていないか、範囲の委任管理者本人の指定が宣言どおりでなければ、その行が `❌` になり、scan type の状態は読まずに終える（関連づいていないメンバーの状態は、委任管理者から読めない）。付けた直後の反映の途中でも起きうるので、時間を置いて打ち直す
   - 判定せずに出すもの: Lambda code の提供の無いリージョンの状態（リージョンの例外の記録。[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) の「公式推奨からの逸脱」）、範囲の外のアカウントの状態
   - 判定できずに止まる: 範囲のアカウントの状態の欄が無い・知らない値・アカウントごとの失敗、応答が要求したアカウントを欠く、祖先が Root に着かない、読み取りが拒まれた。実効の policy の「無い」は、失敗の error code が `EffectivePolicyNotFoundException` のときと、成功の応答の内容が key を1つも持たない `{}` のとき（policy の当たらないアカウントで返る形）だけそう読み、ほかの失敗と、内容が空の文字列・`{}` でない読めない形のときは、どのアカウントで止まったかを名前で出して止まる
5. 待つ上限は、付ける変更の apply の終わりから **24 時間**とする。この数に根拠は無い。有効になるまでの時間を AWS の文書は述べない。この組織で Inspector の policy の付け先を広げた回は、apply の終わりから約 2.5 時間後に打った1回目で、すべて `✅` だった（それより早くは打っていない）。1回の観測なので、上限の根拠にはしない。1日あれば翌日の打ち直しを1回挟める切りのよい長さとして置いた。上限を過ぎても `✅` にならなければ、付け先を広げる変更を保留し、sandbox の CloudTrail で Inspector と IAM の service-linked role の操作を読む。付けは外さない。外しても有効な状態は戻らず、外した後は policy が状態を管理しない
6. 付け先を広げる Pull Request に書くもの: 2 と 4 の出力（行を落とさずに。ID は出ない）、apply の終わりの時刻と、`inspector-check` が初めて `✅` になった時刻、基準と並べた「無効から有効に変わった組」と「前から有効だった組」、registry のスキャンの設定の前後
7. 付け先を広げる変更を昇格した後に、4 の `inspector-check` を打ち直す。範囲は付け先の OU の下に置く宣言のメンバーのすべてになり、範囲の外のアカウントの行は無くなる（管理アカウントは、実効の policy が無いことを別の行で見る）。委任管理者のアカウント（security）は、関連づけの行ではなく、リージョンのすべてで委任管理者の指定が本人であることの行で見る。`❌` なら時間を置いて打ち直す。待つ上限は、広げる変更の apply の終わりから 5 と同じ 24 時間とする。過ぎても `✅` にならなければ、`❌` の行で調べる先を分ける。Root の型・付け先・覆うアカウント・置き場の行なら、管理アカウントの Organizations の設定と CloudTrail を、関連づけ・委任管理者の指定・scan type の行なら、行に出たアカウントとリージョンの CloudTrail で Inspector と IAM の service-linked role の操作を読む。付けは外さない。広げた先のアカウントの基準は観測しない（2 の `inspector-status` は、関連づいていないメンバーの状態を「状態を読めない」と出し、基準にならない）。出力と、apply の終わりの時刻と、初めて `✅` になった時刻を、広げた Pull Request に書く

メンバーと委任管理者が、policy の持つ scan type を止める操作を拒まれることは試さない。拒まれなければ実際に止まる要求で、何も変えない形にできない（[ADR-0702](../adr/0702-repository-operations-substrate.md) 決定27）。止める操作を SCP が拒むことは、`deny-detection-stop`（[security-tooling/ADR-0201](../../usecases/security-tooling/docs/adr/0201-detection-stop-denied-by-scp.md)）の試しが見る。sandbox には `deny-detection-stop` が付いていないので、この SCP の下で policy がサービスを有効にできるかは、両方が同じアカウントに効いた最初の時点の `inspector-check` で見る。

### 3.17 GuardDuty の有効化の policy を付けた後に確かめる

GuardDuty の有効化の policy（`guardduty-enablement`）は、Inspector の policy と同じく、サービスの有効な状態を配る policy で、PolicyStaging では試さない。最終の付け先のうち Sandbox に先に付け、sandbox の実効の policy と detector の状態を読み取りで確かめてから、残りの付け先（Security・Workloads の OU と、直に付ける管理アカウント）へ広げる（[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定4・14、[security-tooling/ADR-0402](../../usecases/security-tooling/docs/adr/0402-guardduty-enablement-by-organization-policy.md)）。管理アカウントへの付けの前に、同じ apply が管理アカウントに GuardDuty の service-linked role を置く。どの入口も読み取りだけで、AWS の状態を変えない。型を組織で有効にした時点で、委任管理者のリージョンごとの自動の有効化の設定は当たらなくなる（policy を付ける前でも）。

経路は2つある。

- 既存の組織で付け先を変える変更（Sandbox に先に付ける変更と、残りの付け先へ広げる変更）: 1 から行う
- 新しい組織を一から立てるとき: 組織・メンバー・委任管理者の指定・管理アカウントの service-linked role・すべての付けが bootstrap の段4 の同じ apply で作られるので、1 を挟めない。対象のアカウントの read-only の profile が使えるようになってから（メンバーは 3.12 の後）、3 から行う。4 の待つ上限は、そのアカウントの profile が使えるようになった時から数え、5 に書くのは 3 の出力と、アカウントごとに初めて `✅` になった時刻だけである

確かめる対象のアカウントは、付け先の OU の下に置く宣言のメンバー（広げた後は security・log-archive・dev・stg・prd・sandbox）と、管理アカウントである。Sandbox に先に付ける変更では、sandbox だけである。

1. 付ける変更を昇格する前に、基準を観測する。組織の側の `guardduty-check` は、Root で `GUARDDUTY_POLICY` が有効でなければ Root の行で終わり、policy が無ければ 0 件の誤りで止まる。初めて付けるときは、その出力をそのまま基準として記録する。型が有効で policy が在るときは、付け先の行で付け先の不足を確かめる（付けていない付け先は `❌` になる）。アカウントの側の `guardduty-member-check` の結果は、`✅` でも `❌` でも昇格の前の基準として記録する（GuardDuty が既に有効なアカウントでは、付ける前から `✅` になりうる）。出力を、付ける変更の Pull Request に貼る

   ```sh
   make setup-organization-baseline-guardduty-check PROFILE=<管理アカウントの profile>
   make setup-organization-baseline-guardduty-member-check PROFILE=<対象のアカウントの read-only の profile> MEMBER_ENV=<env。管理アカウントは admin>
   ```

2. 付ける変更を昇格する。admin の identity の apply が落ちたら止め、CloudTrail で拒まれた操作（`CreatePolicy`・`AttachPolicy`・`CreateServiceLinkedRole`・`GetRole`）を確かめる。`CreatePolicy` が拒まれたら、policy を作れる主体が委任管理者だけである見込みで、止めて返す（security-tooling/ADR-0402 の保証範囲）。apply の終わりの時刻を記録する。apply の後の admin の identity の plan で、GuardDuty の service-linked role に差分が無いことを確かめる。差分が出たら属性ごとに読む。CI の role は、その role の更新・tag・削除を持たない
3. 付けた後に、1 の入口を対象のアカウントのそれぞれで打ち直す。`❌` なら時間を置いて打ち直す
   - `guardduty-check` は、資格情報が組織の管理アカウントでなければ、何も判定せずに止まる。付け先の行が `❌` なら、覆うアカウントと実効の policy の行は判定せずに終える。宣言（`policies.tf` の `guardduty_features`・`guardduty_runtime_agents`・`final_targets` と、委任管理者の指定のリージョンの集合）を literal として読めなければ、AWS を1つも呼ばずに止まる。管理アカウントへの直の付けは、宣言の付け先に常に足す（organization-baseline/ADR-0101 決定14）
   - `guardduty-check` の `✅` の条件: Root で `GUARDDUTY_POLICY` が ENABLED、policy の付け先が宣言（最終の付け先に Sandbox を含むときは PolicyStaging を足す）の OU と ID と型（ORGANIZATIONAL_UNIT）で、管理アカウントと ID と型（ACCOUNT）で一致、OU の付け先が覆うアカウントが宣言のメンバーと一致、範囲のメンバーのそれぞれが宣言の OU の直下に在る、範囲のメンバーと管理アカウントの実効の policy が、使うリージョンのブロックだけを持ち、どのブロックも宣言の保護プランと agent の管理をすべて `enabled` で持つ、範囲の外のメンバーに実効の GuardDuty の policy が無い
   - `guardduty-member-check` は、メンバーでは資格情報のアカウントの ID が、組織へ共有したアカウントの ID の parameter の `MEMBER_ENV` の ID と違うか、`MEMBER_ENV=admin` では資格情報のアカウントが組織の管理アカウントでないか、その管理アカウントに組織へ共有するアカウントの ID の parameter が無いか、その parameter に宣言のメンバーの env がすべては無いか、アカウントが ACTIVE でなければ、GuardDuty を読まずに止まる。`guardduty-check` も、アカウントを名前でなく同じ parameter の ID で env に対応づける。使うリージョンだけを読み、ほかのリージョンは読まない（メンバーの人の主体は、使うリージョンの外への要求を SCP に拒まれる。管理アカウントでは、宣言したリージョンだけを読む）
   - `guardduty-member-check` の `✅` の条件: 使うリージョンのそれぞれで detector がちょうど1つ在って ENABLED、基礎の検知（`CLOUD_TRAIL`・`DNS_LOGS`・`FLOW_LOGS`）と宣言の保護プランと Runtime Monitoring の agent の管理が ENABLED、`AWSServiceRoleForAmazonGuardDuty` が在る（role の path は見ない）。`MEMBER_ENV=admin` の確かめは、同じ project の名前と構成の parameter を持つ別の組織の管理アカウントを、メンバーの確かめと同じく区別しない。policy の保護プランの key と、detector が返す feature の名前の対応は、AWS の文書に書かれていない。入口は名前の対応表を持ち、外れていれば、その保護プランの行が `❌` になり、読んだ名前が出る。そのときは対応表を直す変更を足す
   - 判定せずに出すもの: feature ごとの `ManagedBy` と、宣言に無い feature（`AI_ANALYST` など）
4. 待つ上限は、付ける変更の apply の終わりから **24 時間**とする（3.16 の 5 と同じ考え。GuardDuty でこの組織が測った値は無い）。新しい組織の経路では、上の経路の説明のとおりアカウントごとに数える。上限を過ぎても `✅` にならないアカウントとリージョンがあれば、それを書いて次の付け先へ広げる変更を保留し、そのアカウントの CloudTrail で GuardDuty と IAM の service-linked role の操作を読む。付けは外さない。外しても GuardDuty は有効のまま残る（GuardDuty User Guide）
5. 付け先を変える Pull Request に書くもの: 1 と 3 の出力（行を落とさずに）、apply の終わりの時刻と、アカウントごとに初めて `✅` になった時刻。Sandbox に先に付けた回の記録と、残りの付け先へ広げた回の記録は分けて書く

sandbox を PolicyStaging へ移している間（3.7）は、policy は PolicyStaging の写しの付けで sandbox に効き続ける。その間に `guardduty-check` を打つと、sandbox の実効の policy（写しから継いだもの）を見られる。sandbox が宣言の OU（Sandbox）に居ないので、置き場の行は `❌` になる。`guardduty-member-check` が見るのは、その時点の detector と保護プランの値だけである。policy を外しても有効な状態は残るので、`✅` でも、`deny-detection-stop` の下で policy が有効にしたことは示さない。

### 3.18 sandbox に効く SCP が拒むことを、通常の配置で確かめる

最終の付け先に Sandbox を含む SCP と、Root に付く SCP と、メンバーアカウントごとに付く SCP（sandbox が `bootstrapping` に無いとき）の文が、例外に入らない主体の要求を実際に拒むことを確かめる（organization-baseline/ADR-0101 決定11）。所有者が、sandbox の break-glass の role の profile（3.7 手順2 と同じ形）で行う。break-glass の使用なので通知が届く。使った日と目的を、確かめた結果と一緒に Pull Request に書く。打つのは、文を変えた変更の昇格で、管理アカウントの identity の apply（SCP の更新）が成功した後である。

```sh
make setup-organization-baseline-deny-probe PROFILE=<sandbox の break-glass の role の profile> ORG_PROFILE=<管理アカウントの profile>
```

- 要求と打たない理由の一覧は 3.7 の入口と共有である。どちらの入口がどの SCP を受け持つかは一覧に書かず、`local.attachments` と `local.final_targets` から引く。`deny-detection-stop` を最終の付け先へ広げる変更は、一覧を書き換えずにこの入口の受け持ちへ移る
- 打つ要求は、拒まれなければ何も変えない形だけである。存在しない名前への削除・停止と、`deny-baseline-stop` の、account-baseline の Terraform の宣言の値とちょうど同じと読み取りで確かめた設定への同じ値の put である
- 打つ前に、sandbox の apply と検証の job（`terraform-apply-sandbox.yaml`・`terraform-test-sandbox.yaml`）が走っていないことを確かめる。前提の読み取りと要求の間に設定が変わると、同じ値の put がその変更を上書きする
- 全体の前提は打つ前に読み取りで確かめ、崩れていれば1つも打たない。最後に project の名前の打ち込みを求め、標準入力が端末でなければ打たない
  - 資格情報が、ACTIVE の sandbox のアカウントの break-glass の role のセッションで、そのアカウントの ID が、管理アカウントが組織へ共有するアカウントの ID の parameter の `sandbox` の ID と一致する（3.7 手順2 と同じ確かめ）
  - 管理アカウントの profile で読んだ組織の sandbox が試しの資格情報のアカウントで、その親が Sandbox の OU で、Root で有効な policy の種類と、Root・Sandbox の OU・sandbox のアカウントに直接付く policy（AWS の管理の policy を除く）が宣言と一致する
  - sandbox が `env/admin/identity` の `bootstrapping` に無い（立ち上げ中は通常の配置の前提の外なので止まる）
  - region が組織の使うリージョン（organization-baseline を呼ぶ `env/admin/identity` の provider のリージョンと us-east-1）の内にある
  - role に permissions boundary と inline policy が無く、付く managed policy が AdministratorAccess だけである
  - 一覧が宣言と合う。受け持ちの文の Action の項目のそれぞれが、打つ要求か打たない理由（相手の文が同じ配置で効く間だけ効く重なりの理由を含む）のちょうど一方を持ち、打つワイルドカードの項目はほかの一致する Action を打たない理由を持ち、打つ要求を持たない文は文全体の理由を持つ。打つ文の Resource・NotResource・Condition の値のそれぞれを、要求が確かめるか、値を名指す理由が覆い、例外の主体のそれぞれが、拒まれないことを試さない理由を持つ。打つ要求の名前に当たる、同じ配置で効くほかの文は、打つ前の確かめで当たらないと決まる理由を持つ
- 行ごとの前提（試す名前が無いこと、設定が宣言の値とちょうど同じであること）が崩れているか読めなければ、その行だけを打たずに `❌` にし、ほかの行は続ける
- 拒否の code（`AccessDenied`・`AccessDeniedException`）と操作の名前が一致し、応答が載せる拒まれた Action が要求の Action で、policy の種類が SCP の明示の拒否のときだけ `✅` にする。RCP の拒否、policy の種類を載せない拒否、拒まれなかった要求、拒否でない失敗は `❌` にする
- 終了コードは次のとおりである。受け入れは終了コードでなく行ごとの `✅` で読む
  - 0: すべての行が `✅`
  - 1: `❌` の行が在るか、全体の前提（資格情報・配置・region・role）が崩れた
  - 2: 宣言を読めないか一覧が宣言と合わない、端末でないか打ち込みが違う、aws を起動できないか全体の前提の読み取りが失敗した
- 打たない文と Action の項目は、理由とともに「# 試さないもの」の下に出る。打つ要求の行と、打たないものの一覧を、文を変えた変更の Pull Request に書く
