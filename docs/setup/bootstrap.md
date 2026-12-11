# bootstrap 手順書

## 1. 設定の概要

管理アカウントに、Terraform の state の置き場（`state-backend`）と、CI が AWS に入るための role（`deployment-identity`）を作る。これらは CI 自身では作れないので、最初の一度だけ人が作る。同じ apply で、管理アカウントの identity root が持つ統制の構成物（`organization-baseline` の組織・OU・SCP などと break-glass）も作る（[ADR-0602](../adr/0602-bootstrap-and-ci-authentication.md) 決定1）。Chatbot の service-linked role（`AWSServiceRoleForAWSChatbot`）も、同じ apply（段4）で identity root が作る（[deployment-identity/ADR-0002](../../usecases/deployment-identity/docs/adr/0002-account-prerequisite-service-linked-roles.md) 決定1）。その後の設定は [organization-baseline 手順書](organization-baseline.md) が持つ。

| 実施者 | 担当 |
| --- | --- |
| root の持ち主 | アカウントの準備の一部と、最後の一時 IAM user の削除 |
| 一時 IAM user | それ以外の AWS 側の作業（bootstrap の間だけ使い、最後に削除する） |
| リポジトリの管理者 | GitHub の environment と secret |

管理アカウントを作った直後に行う。段の順序と例外は [ADR-0602](../adr/0602-bootstrap-and-ci-authentication.md) が定める。

> **注意**: 段5 の後は、一時 IAM user は state を読めない。この手順を障害からの回復には使えない（[`usecases/state-backend/README.md`](../../usecases/state-backend/README.md) の unsupported）。

## 2. 設定完了後の状態

- identity root への変更は、リリース線へ merge し、デプロイブランチ `admin` へ昇格したときに CI が apply する。人は apply しない
- state は state Bucket（`tabp-admin-tfstate-<アカウントID>-ap-northeast-1-an`）に暗号化して保存され、書き込めるのは CI だけである（加えて、所有者が手元から当てる break-glass の role が2つの root の state と lock file に書ける。[organization-baseline の手順書](organization-baseline.md) の 3.14 <!-- v1.0.0 で削除: #141 -->）
- CI はアクセスキーを持たず、GitHub の OIDC で AWS に入る
- 残った lock は GitHub Actions の `Terraform Unlock` で外す
- アカウントは Paid plan で、連絡先・Cost Explorer・Cost Anomaly Detection が設定済みである
- Cost Anomaly Detection の既存の AWS services monitor とその email の subscription が、tag `tabp:bootstrap` を持つ（`make bootstrap-check-account` が確かめる）。CI の apply の role の inline policy は、この tag を持つ monitor と subscription の変更・削除を拒む Deny を置く（[deployment-identity/ADR-0201](../../usecases/deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定13）
- root は MFA を2台以上持ち、アクセスキーを持たない。IAM user は break-glass の2つだけである

## 3. やること

完了条件は、その作業で実現した状態である。確認のコマンド（`make bootstrap-check-*` と `make bootstrap-verify`）は、どれも読むだけで何も変えない。

| 作業 | 内容 | 実施者 | 完了条件 |
| --- | --- | --- | --- |
| [事前準備](#事前準備) | MFA デバイスなどを揃える | 人 | 5点が揃っている |
| [アカウントの準備](#アカウントの準備)（1-0 〜 2-4） | アカウントの初期設定、一時 IAM user、`aws login`、連絡先、Cost Explorer、既存の異常検知への tag | root、一時 IAM user | `make bootstrap-check-account` が `NG 0 件`、かつ[目で見る3点](#2-3-アカウントの準備を確かめる)を満たす |
| [段1](#段1-state-bucket-を作る) | state Bucket を CLI で作る | 一時 IAM user | `make bootstrap-verify PROFILE=tabp-bootstrap STAGE=stage1` が `NG 0 件` |
| [段2](#段2-plan-で突合する) | Terraform に取り込み、plan を期待値と照合する | 一時 IAM user | `make bootstrap-check-plan` が `不足 0 件、余剰 0 件`、`make bootstrap-verify PROFILE=tabp-bootstrap STAGE=before-apply` が `NG 0 件` |
| [段3](#段3-入力の値を用意する) | 自分のリポジトリの値を入れ、Pull Request を開く | 一時 IAM user | `sub` が immutable 形式、Pull Request の commit で `make bootstrap-check-plan` が一致 |
| [段4](#段4-ローカルから-apply-する) | Pull Request の commit を手元から apply し、merge する | 一時 IAM user、管理者 | plan が `No changes.`、`make bootstrap-verify` の `stage4` と `permissions` が `NG 0 件`、CI の plan が変更なし、記録が Pull Request に在る |
| [段5](#段5-ci-の-apply-に移る) | 以後の変更を CI に apply させる | 管理者、CI | [段5 の成功条件](#段5-の成功条件)をすべて満たす |
| [削除](#一時-iam-user-の削除) | 一時 IAM user を消す | root | Credential report の IAM user が break-glass の2つだけ、root はアクセスキー無しで MFA が有効 |

- 上から順に行う。前の作業の完了条件を満たすまで次へ進まない
- 2-2 の結果と 2-4 は翌日以降に揃う。待つ間に段1 へ進んでよい。2-4 は、管理アカウントの workload root に finops を置く apply より前に済ませる
- 一時 IAM user は段5 の成功まで削除しない
- 段5 の後、[organization-baseline 手順書](organization-baseline.md) の 3.2 以降を行う
- メンバーアカウントの `state-backend`・`deployment-identity` は、[メンバーアカウントの立ち上げ 手順書](member-bootstrap.md) が置く

## 4. 手順

コンソールの表記は英語 UI 基準である。

### 事前準備

- [ ] MFA デバイス2台（例: セキュリティキー2本、またはセキュリティキー1本＋認証アプリ）。root と一時 IAM user で別の MFA を使うなら、その分も
- [ ] root のメールアドレスとパスワード（パスワードマネージャー）
- [ ] 一時 IAM user 用に生成した強いパスワード
- [ ] AWS CLI 2.32.0 以上（`aws --version`）
- [ ] 今後も受信できる電話番号（primary contact に登録する）

### アカウントの準備

1-0 から 1-5 を root で続けて行い、2-0a 以降を一時 IAM user で行う。設定が正しいかは、最後の 2-3 でまとめて確かめる。1-0 から 1-5 はコンソールで行う。root はアクセスキーを持たない（1-4 で消す）ので、CLI から root の資格情報を使えない。

#### 1-0. Paid Plan に移行する（root）

作成時に Paid plan を選んでいれば不要。

1. [AWS コンソール](https://console.aws.amazon.com/) で「Root user」を選び、root でサインインする
2. [Upgrade plan](https://console.aws.amazon.com/billing/home?#/freetier/upgrade) を開き、「Upgrade account」を押す

#### 1-1. root の MFA を2台以上登録する（root）

1. 右上のアカウント名 →「Security credentials」→「Assign MFA device」で1台目を登録する
2. 同じ手順で2台目を登録する（再認証を求められたら1台目で認証する）

#### 1-2. Billing への IAM アクセスを有効にする（root）

1. 右上のアカウント名 →「Account」を開く（[Billing の Account ページ](https://console.aws.amazon.com/billing/home#/account)）
2. 「IAM user and role access to Billing information」の「Edit」→「Activate IAM Access」にチェック →「Update」

#### 1-3. 一時 IAM user を作る（root）

| 項目 | 設定 |
| --- | --- |
| ユーザー名 | 一時用と分かる名前（段3 で使うので控える） |
| path | 指定しない |
| ポリシー（直接アタッチ） | AdministratorAccess と SignInLocalDevelopmentAccess の2つだけ |
| コンソールアクセス | 有効（Custom password） |
| MFA | 登録する |
| アクセスキー | 作らない |

この user に AWS managed policy を付けることは [ADR-0301](../adr/0301-least-privilege-policy.md) 決定8・10 の対象外とし、bootstrap の後に削除する。

1. IAM コンソール →「Users」→「Create user」
2. ユーザー名を入力し、「Provide user access to the AWS Management Console」→「I want to create an IAM user」→「Custom password」を選んでパスワードを入力する
3. 「Attach policies directly」で上表の2つにチェックし、「Create user」を押す
4. 表示されたサインイン URL を控える
5. ユーザーの「Security credentials」タブで MFA を登録する（2-0a で本人が登録してもよい）

#### 1-4. root のアクセスキーを消す（root）

右上のアカウント名 →「Security credentials」の「Access keys」にキーがあれば、「Actions」→「Deactivate」→「Delete」で削除する。

#### 1-5. root からサインアウトする（root）

右上のアカウント名 →「Sign out」。root のパスワードと MFA デバイスは別々の場所に保管する。

#### 2-0a. 初回サインイン

1-3 で控えた URL から一時 IAM user でサインインする。MFA が未登録なら「Security credentials」→「Assign MFA device」で登録し、MFA 付きで入り直す。

#### 2-0b. aws login 用のプロファイルを作る

| 対象 | 必要バージョン |
| --- | --- |
| AWS CLI | 2.32.0 以上 |
| Terraform | 1.15.0 以上 |

1. `aws --version` と `terraform version` で上表を満たすことを確かめる
2. `env | grep AWS_` で `AWS_ACCESS_KEY_ID` と `AWS_SECRET_ACCESS_KEY` が設定されていないことを確かめる（設定されていると `AWS_PROFILE` より優先される）
3. `make aws-login` を実行し、リージョンに `ap-northeast-1` を入力する
4. ブラウザで一時 IAM user のセッションを選ぶ。**root のセッションは選ばない**

`~/.aws/config` に次のブロックが作られていれば完了。認証情報が失効したら（最長12時間）、`make aws-login` を再実行する。

```ini
[profile tabp-bootstrap]
login_session = arn:aws:iam::<アカウントID>:user/<一時IAMユーザー名>
region = ap-northeast-1
```

Terraform は `make` のターゲットか、本書のコマンドどおりに実行する。どちらも、資格情報や terraform の振る舞いを変える環境変数を外し（一覧の正本は `scripts/tf-local` の `env-unset`）、`TF_CLI_CONFIG_FILE=/dev/null` で CLI の設定を読ませない（`dev_overrides` が lock の hash の検証なしに provider を差し替えるのを防ぐ）。AWS CLI を直接打つときは `AWS_PROFILE=tabp-bootstrap` を付ける。

#### 2-0c. 1日の作業の終わりに

```bash
aws logout --profile tabp-bootstrap
```

#### 2-1. 連絡先を登録する

`make setup-bootstrap-contacts` で、次を入力して置く。今の連絡先と違うものだけを書き、project の名前の入力を受けてから書き、読み直して確かめる。入力した値は引数に載せず、所有者だけが読める一時ファイルで aws へ渡す。

- 主の連絡先: 氏名・住所・電話番号（root の MFA を失ったときの本人確認に使われるので、電話番号は正確に。`+` と国番号から、空白を含めない）
- 代替連絡先: Billing / Operations / Security の3種。2つ目からは、氏名を空にすると1つ前と同じになる

#### 2-2. Cost Explorer を有効にする

Billing and Cost Management コンソール →「Cost Explorer」→「Launch Cost Explorer」を押す。Cost Explorer は API で有効にできない（AWS の文書）ので、コンソールで行う。

#### 2-3. アカウントの準備を確かめる

1. 次を実行する

   ```bash
   make bootstrap-check-account
   ```

   `呼び出しが失敗` と添えられた NG は、添えられたエラーを見て資格情報（`make aws-login`）を確かめる。それ以外の NG は、対応する作業（行頭の番号）をやり直す。2-2 の行が NG なら、翌日に再実行する。2-4 の行は、2-4 を行うまで NG になる。2-4 の行のほかが ok なら 2-4 へ進む。

2. コマンドで見られない次の3点を、コンソールで確かめる
   - root の「Security credentials」の MFA の一覧に2台以上ある（1-1）
   - 一時 IAM user で Billing and Cost Management の画面が開ける（1-2）
   - 翌日以降、Cost Explorer に当月のデータが表示され、Cost Anomaly Detection の通知先メールが意図したアドレスである（2-2）

#### 2-4. 既存の異常検知に tag を付ける

2-2 で AWS が作った AWS services monitor とその email の subscription に tag `tabp:bootstrap` を付ける。CI の apply の role の inline policy は、この tag を持つ monitor と subscription の変更・削除を拒む Deny を置く（[deployment-identity/ADR-0201](../../usecases/deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定13）。2-3 の `make bootstrap-check-account` で 2-2 の行が ok になってから行う。

1. `make setup-bootstrap-anomaly-tag` で tag を付ける。monitor と subscription がそれぞれちょうど1つでなければ、書かずに止まる。tag の key は project の値から組む

2. 確かめる

   ```bash
   make bootstrap-check-account
   ```

   最後の行が `NG 0 件` なら完了

#### 2-5. メンバーアカウントのメールを置く

段4 の apply は、メンバーアカウント（security・log-archive・dev・stg・prd・sandbox）も作る。`env/admin/identity` が立ち上げの中のメンバーアカウントの module を呼んでいる間（[メンバーアカウントの立ち上げ 手順書](member-bootstrap.md)）は、新しいアカウントの段2-4 を行えない。その provider がまだ無いアカウントの ID を読むためである（[ADR-0602](../adr/0602-bootstrap-and-ci-authentication.md) 決定8）。`make bootstrap-check-account` の最後の確認の行（`段2-4 の前提 …`）が、木がその間でないことを確かめる。段2 の plan はそのメールを管理アカウントの parameter から読むので、parameter が無いと落ちる。[organization-baseline 手順書](organization-baseline.md#38-メンバーアカウントを作る) の手順1-3 を行う。

### 段1. state Bucket を作る

以下は bash で実行する（fish などを使っているなら、先に `bash` を起動する）。

> **重要**: タグを付けない。暗号化・Bucket Policy・lifecycle も CLI で設定しない（段4 で Terraform が作る）。

1. 変数を用意する。このブロックは段2 から段5 でも使う。シェルを開き直したら再実行する

   ```bash
   export AWS_PROFILE=tabp-bootstrap
   REGION=ap-northeast-1
   ACCOUNT_ID=$(aws sts get-caller-identity --region "$REGION" --query Account --output text)
   if [[ $ACCOUNT_ID =~ ^[0-9]{12}$ ]]; then BUCKET="tabp-admin-tfstate-${ACCOUNT_ID}-${REGION}-an"; echo "$BUCKET"; else unset BUCKET; echo "ACCOUNT_ID が12桁ではありません: '$ACCOUNT_ID'" >&2; fi
   unset_env=$(env | grep -oE '^((AWS_|TF_CLI_ARGS|TF_VAR_|TF_LOG)[A-Za-z0-9_]*|TF_WORKSPACE|TF_DATA_DIR|TF_CLI_CONFIG_FILE|TF_REATTACH_PROVIDERS|ACTIONS_ID_TOKEN_REQUEST_URL|ACTIONS_ID_TOKEN_REQUEST_TOKEN)=' | sed 's/=$//; s/^/-u /')
   ```

   Bucket 名が表示されれば次へ。エラーが出たら `make aws-login` をやり直し、このブロックを再実行する。

2. Bucket を作り、Public Access Block と版管理を設定する

   ```bash
   aws s3api create-bucket --bucket "$BUCKET" --region "$REGION" \
     --bucket-namespace account-regional \
     --create-bucket-configuration "LocationConstraint=${REGION}" \
     --object-ownership BucketOwnerEnforced
   aws s3api put-public-access-block --bucket "$BUCKET" --expected-bucket-owner "$ACCOUNT_ID" \
     --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
   aws s3api put-bucket-versioning --bucket "$BUCKET" --expected-bucket-owner "$ACCOUNT_ID" \
     --versioning-configuration Status=Enabled
   ```

3. 確かめる

   ```bash
   make bootstrap-verify PROFILE=tabp-bootstrap STAGE=stage1
   ```

   最後の行が `NG 0 件` なら完了。NG があれば[トラブルシューティング](#段1-で-ng-が出た)へ。

### 段2. plan で突合する

> **重要**: 段2 では apply しない。

最初の plan の前に、`env/admin/identity/main.tf` の `locals` の `identity_center_enabled` を `false` にして（`module "organization_baseline"` の `identity_center` が `null` になる）commit する。ほかの行は変えない。`identity_center` が null の間は、渡す値も null になる。この commit は段3 の Pull Request に含める。IAM Identity Center は組織の後でしか有効にできず、`identity_center` があると段2-4 の plan が Identity Center のインスタンスを読めずに落ちる。Identity Center は段5 の後に [organization-baseline 手順書](organization-baseline.md#33-identity-center-を有効にする) の 3.3 で有効にし、その手順7 で戻す。

1. init する。段2 から段4 の `make` には `TF_LOCAL_MISSING_STATE_KEY=sse-s3` を付ける

   ```bash
   TF_LOCAL_MISSING_STATE_KEY=sse-s3 make init-admin-identity
   ```

2. plan を保存し、期待値と照合して、plan のファイルを消す。[段1 の手順1](#段1-state-bucket-を作る) のブロックを実行したシェルで行う

   ```bash
   : "${unset_env:?段1 の手順1 のブロックを先に実行する}" &&
     rm -f tmp/plan/admin-identity.tfplan &&
     (umask 077 && mkdir -p tmp/plan && env $unset_env AWS_PROFILE=tabp-bootstrap TF_CLI_CONFIG_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true CHECKPOINT_DISABLE=1 \
       terraform -chdir=env/admin/identity plan -lock=false -input=false -out="$PWD/tmp/plan/admin-identity.tfplan") &&
     make bootstrap-check-plan PLAN=tmp/plan/admin-identity.tfplan
   rm -f tmp/plan/admin-identity.tfplan
   ```

   最後の行が `# 結果: 不足 0 件、余剰 0 件` で、`# commit:` の行に `未コミットの変更あり` が無ければ次へ。期待値は [`check-plan.expected`](scripts/check-plan.expected) に在る。NG の行があれば[トラブルシューティング](#段2-の-plan-が一致しない)へ。

   > **重要**: `make bootstrap-check-plan` を実際の plan で初めて使うときは、plan の出力（`terraform plan` が表示したもの）の取り込みと追加の一覧を、`check-plan.expected` とも目で照合する。両者の判定が食い違ったら、止まって Pull Request に記録する。

3. 段4 で作るものがまだ無いことを確かめる

   ```bash
   make bootstrap-verify PROFILE=tabp-bootstrap STAGE=before-apply
   ```

   最後の行が `NG 0 件` で、終了コードが 0 なら完了。NG があれば、**誰がなぜ置いたかを確かめるまで段3 へ進まない**。

4. `make bootstrap-check-plan` の出力を Pull Request に載せる（アカウント ID は伏せてある。ただし `terraform show` 自身のエラーの行は伏せられていないので、貼る前に確かめる）

### 段3. 入力の値を用意する

`env/<env>/identity/main.tf` を編集する。

1. `github` の4つの値を、自分のリポジトリのものにする。ID は次で得る

   ```bash
   gh api repos/<owner>/<repo> --jq '.owner.id, .id'
   ```

2. OIDC の `sub` の形式を確かめる

   ```bash
   gh api repos/<owner>/<repo>/actions/oidc/customization/sub
   ```

   `use_immutable_subject` が `true` で、`sub_claim_prefix` が `repo:<owner>@<owner_id>/<repo>@<repo_id>` であること。`false` なら**先へ進まない**（[`usecases/deployment-identity/README.md`](../../usecases/deployment-identity/README.md) の unsupported）。

3. `env/admin/identity/main.tf` の `locals` の `bootstrap_executor_user_name` を `"<一時 IAM user の名前>"` にする。同じ値が `module "state_backend"` と `module "organization_baseline"` に渡る。段5 の最初の変更で `null` に戻す（[state-backend/ADR-0104](../../usecases/state-backend/docs/adr/0104-state-object-write-deny.md) 決定7、[organization-baseline/ADR-0102](../../usecases/organization-baseline/docs/adr/0102-ec2-account-status-report.md) 決定3）

4. 条件つきの期待値のファイルのうち、条件が成り立たないものを消す。`make check-plan-expected` は、在るものすべてを [`scripts/check-plan.expected`](scripts/check-plan.expected) に足して読む
   - `module "organization_baseline"` の入力 `identity_center` が `null` なら、[`scripts/check-plan-identity-center.expected`](scripts/check-plan-identity-center.expected)

5. この変更を commit して Pull Request を開き、その commit で段2 の手順1・2 をやり直す。`make bootstrap-check-plan` が一致し、`# commit:` の行がその commit を示せば完了

### 段4. ローカルから apply する

段4 は ADR-0602 決定9・10 の例外である。apply は段3 の Pull Request の commit から行い、記録を Pull Request に残す。以下は段1 と同じ bash で実行する。

#### 適用前の準備

**事前に管理者が行うこと**: デフォルトブランチを checkout した手元で、次を順に行う。

- デフォルトブランチがリリース線（`release/` で始まる）であることを確かめる。`make setup-repo` が最初のリリース線を作ってデフォルトにしている。`admin` はデフォルトブランチの先頭から作られ、デフォルトブランチがリリース線でない間は `admin` へ昇格できない

  ```bash
  gh repo view --json defaultBranchRef --jq .defaultBranchRef.name
  ```

- environment を宣言から適用する。apply 系と lock の解除の environment は、デプロイブランチ `admin` だけを許す。次の `admin` の作成より前に行う

  ```bash
  make apply-environments
  ```

- デプロイブランチ `admin` を、デフォルトブランチの先頭から作る。既に在れば失敗する。`admin` が無い間は、その名前のブランチを作った主体が apply 系の environment に届くので、段4 の apply より前に作る

  ```bash
  make create-deploy-branch DEPLOY_ENV=admin
  ```

  作成の push は `terraform-apply.yaml` を起動する。その run は、`apply-admin-identity` の `Refuse stale commits` の step で secret の不在により落ちる（apply 系の secret は段5 で置き、CI の role は段4 の apply まで無い）。この赤は想定どおりである。**この run を再実行しない**。再実行は作成の時点の commit を apply しようとする。`admin` の最初の apply は、段5 でリリース線から `admin` への最初の Pull Request を merge した run が行う

- `admin-plan` に secret `AWS_ACCOUNT_ID`（値は管理アカウントの ID）を置く。一時 IAM user の資格情報（`make aws-login`）で、管理アカウントの ID を読んで gh の標準入力へ渡す。値は画面にも引数にも出ない。`REPO` は secret を置くこのリポジトリ（`<owner>/<リポジトリ>`）で、確認の前に宛先として出る。既に在る secret は書かず、置き直すときだけ `REPLACE=1` を付ける

  ```bash
  make setup-bootstrap-env-secrets ENVIRONMENTS=admin-plan REPO=<owner>/<リポジトリ>
  ```

1. Pull Request の head を checkout する。`git status` が空であることを確かめ、`git rev-parse HEAD` を控える

2. [段1 の手順1](#段1-state-bucket-を作る) のブロックを実行する

3. 作るものがまだ無く、デプロイブランチ `admin` が在ることを確かめる

   ```bash
   make bootstrap-verify PROFILE=tabp-bootstrap STAGE=before-apply
   make deploy-branch-exists DEPLOY_ENV=admin
   ```

   `bootstrap-verify` が `NG 0 件` で終了コード 0、`deploy-branch-exists` が終了コード 0 なら次へ。`bootstrap-verify` に NG があれば**止まり**、誰がなぜ作ったかを確かめる。`import` で取り込まない。ただし、[トラブルシューティング](#トラブルシューティング)の Chatbot と GuardDuty の service-linked role の行のとおり、取得に成功して期待の ARN と path を確かめた role を取り込む commit を積んだ後は、その行の NG で、今回の理由が `エラーが返らなかった` のものだけが残ってよい。ほかの理由（`NoSuchEntity ではないエラー` など）なら止まる。GuardDuty の role は、加えて段2 の plan で取り込みだけで更新が 0 件であることを確かめてから進む。`deploy-branch-exists` が失敗すれば apply せず、[適用前の準備](#適用前の準備)の `admin` の作成に戻る。

#### plan と承認

4. init し、plan を保存して期待値と照合する

   ```bash
   : "${unset_env:?段1 の手順1 のブロックを先に実行する}" &&
     rm -f tmp/plan/admin-identity.tfplan &&
     env $unset_env AWS_PROFILE=tabp-bootstrap TF_CLI_CONFIG_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true CHECKPOINT_DISABLE=1 \
       terraform -chdir=env/admin/identity init -input=false -lockfile=readonly -backend-config="bucket=${BUCKET}" &&
     (umask 077 && mkdir -p tmp/plan && env $unset_env AWS_PROFILE=tabp-bootstrap TF_CLI_CONFIG_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true CHECKPOINT_DISABLE=1 \
       terraform -chdir=env/admin/identity plan -lock=false -input=false -out="$PWD/tmp/plan/admin-identity.tfplan") &&
     make bootstrap-check-plan PLAN=tmp/plan/admin-identity.tfplan
   ```

   `不足 0 件、余剰 0 件` で、`# commit:` の行が手順1 で控えた commit を示し `未コミットの変更あり` が無ければ、その出力を Pull Request に載せて次へ（ADR-0602 決定10）。どれかが違えば apply せず、`rm -f tmp/plan/admin-identity.tfplan` で plan のファイルを消して原因を直す。

5. 次をすべて満たすことを確かめる。満たさなければ **apply せず**、`rm -f tmp/plan/admin-identity.tfplan` で plan のファイルを消す
   - 手順1 の commit で、plan 以外の required check が成功している
   - 保護設定が承認者を要求しているなら、承認を得ている

#### apply と検証

6. apply の直前に、もう一度確かめる

   ```bash
   make bootstrap-verify PROFILE=tabp-bootstrap STAGE=before-apply
   ```

   `NG 0 件` で終了コード 0 なら次へ。NG があれば止まる（やり直しの途中なら[トラブルシューティング](#段4-の-apply-が失敗した)へ）。取り込みの commit を積んだ Chatbot と GuardDuty の service-linked role の行の NG で、今回の理由が `エラーが返らなかった` のものだけは残ってよい。ほかの理由なら止まる。そのときは、その role ごとに、その address が state に在るかで分けて確かめてから次へ（段4 の apply が取り込みの前に落ちたか後に落ちたかは問わない）。state に在るかは、手順4 と同じ環境の設定（`env $unset_env AWS_PROFILE=tabp-bootstrap TF_CLI_CONFIG_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true CHECKPOINT_DISABLE=1`）で `terraform -chdir=env/admin/identity state show '<address>'` を打って確かめる。state に無ければ、この段の plan で、その role が `import` だけで、GuardDuty の role に更新が 0 件であること。state に在れば、`state show` の `arn` と `path` が期待の ARN と path で、この段の plan にその role の変更が無いこと。

7. apply し、plan のファイルを消す。apply には `-lock=false` を付けない（lock を取る。ADR-0604 決定8）

   ```bash
   env $unset_env AWS_PROFILE=tabp-bootstrap TF_CLI_CONFIG_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true CHECKPOINT_DISABLE=1 \
     terraform -chdir=env/admin/identity apply -input=false "$PWD/tmp/plan/admin-identity.tfplan"
   rm -f "$PWD/tmp/plan/admin-identity.tfplan"
   ```

   失敗したら[トラブルシューティング](#段4-の-apply-が失敗した)へ。

   この apply は、StackSet（`aws_cloudformation_stack_set`）の作成と、アカウントの ID の一覧の組織への共有（`aws_ram_principal_association`）で止まる。組織への信頼アクセスと RAM の組織との共有は組織ができた後でないと有効にできず、それが無いと StackSet を作れず、組織を共有の宛先にできないためである。組織と他の resource は作られ、StackSet と共有の宛先は state に残らない。同じ理由で、CloudTrail・AWS Config・IAM Access Analyzer の委任管理者の登録も、信頼アクセスが無いことで落ちる。止まったら [organization-baseline 手順書](organization-baseline.md) の 3.5 と 3.9 で信頼アクセスを、3.11 で RAM の組織との共有を有効にし、[トラブルシューティング](#段4-の-apply-が失敗した)に従って手順4 からやり直す。

8. 作られたものを確かめる。1行目は backend の設定の控えだけを消す（state は消えない）。`TF_LOCAL_MISSING_STATE_KEY` は付けない

   ```bash
   rm -f env/admin/identity/.terraform/terraform.tfstate
   make plan-admin-identity
   make bootstrap-verify PROFILE=tabp-bootstrap STAGE=stage4 BOOTSTRAP_EXECUTOR=<一時 IAM user の名前>
   ```

   段3 で `bootstrap_executor_user_name` を `null` のままにしたなら、3行目は `BOOTSTRAP_EXECUTOR=` を付けずに実行する。

   plan が `No changes.` を示し、`make bootstrap-verify PROFILE=tabp-bootstrap STAGE=stage4` が `NG 0 件` で終了コード 0 なら次へ。どちらかが違えば、出力を Pull Request に記録して**止まる**。

9. role の権限を確かめる

   ```bash
   make bootstrap-verify PROFILE=tabp-bootstrap STAGE=permissions
   ```

   `NG 0 件` で終了コード 0 なら次へ。結果の行に `（確かめていない区分 k）` が付くときは、出力の注記が名指す policy を作って付ける apply の後に、もう一度実行する。NG があれば、出力を Pull Request に記録して**止まる**。確かめる権限は [deployment-identity/ADR-0201](../../usecases/deployment-identity/docs/adr/0201-enumerated-permissions.md)、この確認で検出できないものは [`usecases/deployment-identity/README.md`](../../usecases/deployment-identity/README.md) にある。

#### 記録と merge

10. 実行の記録を Pull Request の本文に書く: 実行者（一時 IAM user）、日時、対象アカウント、適用した commit、手順8・9 の出力。アカウント ID は伏せる

11. Pull Request の CI の plan（リリース線宛では、gate が `call-terraform-plan-admin` で呼ぶ `terraform-plan.yaml` の `admin-identity`）が変更なしを示してから merge する。変更なしでなければ merge しない

### 段5. CI の apply に移る

段4 の後の変更は、リリース線へ merge し、リリース線からデプロイブランチ `admin` への Pull Request（昇格）を merge すると、CI（`terraform-apply.yaml` の `apply-admin-identity`）が apply する。リリース線への merge だけでは apply しない。**人は apply しない。** job の規則は [`.github/workflows/README.md`](../../.github/workflows/README.md) の「apply の job」にある。一時 IAM user のコマンドは、[段1 の手順1](#段1-state-bucket-を作る) のブロックを実行してから使う。

段5 は3つの工程から成る。

| 工程 | 手順 | 完了条件 |
| --- | --- | --- |
| [CI の apply を有効にする](#ci-の-apply-を有効にする) | 1・2 | リリース線から `admin` への最初の Pull Request の merge の run が緑で、`apply-admin-identity` が `No changes.` |
| [段5 の変更を適用する](#段5-の変更を適用する) | 3・4 | 各変更の後の再実行が `No changes.` |
| [lock の解除を用意して試す](#lock-の解除を用意して試す) | 5・6 | `Terraform Lock Hold` が残した lock を `Terraform Unlock` が外し、その後の apply の run が緑で `No changes.` |

> **重要**: 一時 IAM user の書き込みを拒否する変更（段3 の `bootstrap_executor_user_name` を `null` に戻す変更。state Bucket の書き込みの例外と、EC2 の account status report の鍵の管理者の名指しが外れる。入れていないアカウントでは、書き込みの拒否を入れる変更）は、手順5・6 を済ませてから `admin` へ昇格する。

#### CI の apply を有効にする

1. 管理者が、デフォルトブランチを checkout した手元で、次を順に行う
   1. environment を宣言から適用し直す。段4 の[適用前の準備](#適用前の準備)で適用済みで、その後に宣言が変わっていれば実態を宣言へ揃える

      ```bash
      make apply-environments
      ```

   2. secret を置く（値は管理アカウントの ID）。`admin-apply` と `admin-unlock` は workload root の apply と lock の解除の job が読む

      ```bash
      make setup-bootstrap-env-secrets ENVIRONMENTS=admin-apply-identity,admin-apply,admin-unlock REPO=<owner>/<リポジトリ>
      ```

   3. 管理アカウントで Slack の workspace を認可し、team ID と channel ID を `env/admin/main.tf` に書いた変更をリリース線へ merge しておく。最初の run が workload root を apply するからである。手順は [`ops-notification.md`](ops-notification.md)

2. リリース線から `admin` への最初の Pull Request を開き、`deploy-source-check`・plan・`line-gate` を含む必須検査が緑になってから merge する（[段5 の変更を適用する](#段5-の変更を適用する)の手順3 の 2 と同じ操作）。その merge の run を `admin` の最初の run とし、次をすべて確かめる。段4 の準備で `admin` を作った push の run（secret の不在で落ちたもの）はこれに当たらない。run の URL を issue に残す（アカウント ID を載せない）
   - `apply-infra-code-gate`・`apply-resource-order-check`・`apply-layer-check`・`apply-root-check`・`apply-admin-identity`・`apply-admin-workload` が緑
   - `apply-admin-identity` のログの plan の要約が `No changes.`。`apply-admin-workload` は workload root の resource を作る
   - Policy の違反が無い
   - `OIDC の sub` の行が、`apply-admin-identity` では `:environment:admin-apply-identity`、`apply-admin-workload` では `:environment:admin-apply` で終わる

#### 段5 の変更を適用する

対象は [`usecases/state-backend/README.md`](../../usecases/state-backend/README.md) の段5 の行の変更である。

3. 変更を1つずつ当てる。1つごとに次を行う
   1. 変更の Pull Request をリリース線へ merge する
   2. リリース線から `admin` への Pull Request を開く。`deploy-source-check`・plan・`line-gate` を含む必須検査が緑になってから merge し、`admin` の CI の apply が緑になるのを待つ

      ```bash
      gh pr create --base admin --head release/vX.Y.Z --fill
      ```

   3. 次の昇格の前に、その `admin` の apply の run を Actions の画面で「Re-run all jobs」する
   4. 再実行のログの plan の要約が `No changes.` であることを確かめ、run の URL を Pull Request に記録する

   `No changes.` でなければ、要約と run の URL を Pull Request に記録して**止まる**。

   > **重要**: 手順4 で `No changes.` を確かめる前に、次の変更を昇格しない。

4. 権限を足す変更では、足した Action と期待の判定を、同じ変更で `scripts/bootstrap-check` の `permissionSections` に足す。Condition を持つ Action は、条件キーを `simCtx` の context で与える。一覧を受ける条件キー（Service Authorization Reference の型が `ArrayOfString`）は、`ctxList` で `stringList` として与える。CI の `plan-admin-identity` は同じ表で Pull Request の plan の文書を評価し、ここでは付いた policy を評価する。apply の後に実行する

   ```bash
   make bootstrap-verify PROFILE=tabp-bootstrap STAGE=permissions
   ```

   `NG 0 件` で終了コード 0 であることを確かめ、出力を Pull Request に記録する。

   出力の2つの Bucket の Bucket Policy（[state-backend/ADR-0201](../../usecases/state-backend/docs/adr/0201-plan-output-bucket.md) 決定8）を変える変更では、`admin` への Pull Request を merge する**前に**、その commit で `make tf-policy` を実行してから、reference の plan の文書を実アカウントの role で評価する。誤った文書を apply すると、plan の job が全文を置けず、それを直す昇格も merge できない。apply の後は `POLICY_SOURCE` を渡さずに実行し、Bucket に付いた文書を評価する

   ```bash
   make bootstrap-verify PROFILE=tabp-bootstrap STAGE=output-policy POLICY_SOURCE=reference
   ```

   reference の plan は、`make tf-policy` の出力の置き場から読む。そこの `plans.txt` に state-backend の plan が無ければ（`make tf-policy` を走らせていないか、state-backend の plan が落ちた）、評価せずに NG にする。

   `NG 0 件` で終了コード 0 であることを確かめ、出力を Pull Request に記録する。違えば merge しない。

#### 昇格の Pull Request の plan を読む

昇格の Pull Request の plan の件数と変わる resource は、次の入口で読む。`<PR>` は Pull Request の番号、`<check>` は plan の検査の名前（`plan-admin-identity`・`plan-<env>-identity` など）である。検査の job のログから、`変わる resource（<件数> 件）:` の行と、address と操作（`create`・`update`・`replace` など）の行と、`Plan: <n> to import, <n> to add, <n> to change, <n> to destroy.` の行を出す。変更が無ければ `変わる resource はありません` と `No changes.` の2行である。行が見つからなければ失敗で終わる。

```bash
make pr-plan PR=<PR> CHECK=<check>
```

#### lock の解除を用意して試す

5. lock の解除の workflow（`terraform-unlock.yaml`）を足す Pull Request を **merge する前に**、管理者がそのブランチを checkout した手元で実行する

   ```bash
   make apply-environments
   make setup-bootstrap-env-secrets ENVIRONMENTS=admin-unlock-identity REPO=<owner>/<リポジトリ>
   ```

   `make repo-settings-drift` で、宣言と実態が一致することを確かめてもよい。

6. `Terraform Lock Hold` で identity root と workload root に lock を1つずつ残し、`Terraform Unlock` で外す。Actions の画面で apply の run を取り消しても lock は残らない（terraform は取り消しの信号で lock を外してから止まる）
   1. `admin` で走っている `Terraform Apply` の run と、待っている run が無いことを確かめる。待っている apply の run は、次の起動に置き換えられて走らず、通知も出ない

      ```bash
      gh run list --workflow terraform-apply.yaml --branch admin --limit 5
      ```

   2. `Terraform Lock Hold` を `admin` から起動し、次をすべて確かめる

      ```bash
      gh workflow run terraform-lock-hold.yaml --ref admin
      ```

      - run が緑
      - `hold-admin-identity` と `hold-admin-workload` のログに、lock の ID・`Operation=OperationTypePlan`・版 ID と、`Terraform Unlock が消せるのは <時刻> より後` の行が出る
      - `OIDC の sub` の行が、`hold-admin-identity` では `:environment:admin-apply-identity`、`hold-admin-workload` では `:environment:admin-apply` で終わる
   3. 一時 IAM user で lock file が在ることを確かめる

      ```bash
      aws s3api list-objects-v2 --bucket "$BUCKET" --expected-bucket-owner "$ACCOUNT_ID" --prefix identity/terraform.tfstate.tflock
      aws s3api list-objects-v2 --bucket "$BUCKET" --expected-bucket-owner "$ACCOUNT_ID" --prefix workload/terraform.tfstate.tflock
      ```

   4. 2 のログの遅い方の時刻を過ぎるまで待つ。その間に `admin` の apply が起動すると、lock の取得で落ちて通知が届く
   5. `Terraform Unlock` を `admin` から起動し、次をすべて確かめる

      ```bash
      gh workflow run terraform-unlock.yaml --ref admin
      ```

      - run が緑
      - `unlock-admin-identity` と `unlock-admin-workload` のログに、2 と同じ lock の ID・経過分・消した lock の版 ID・delete marker の版 ID が出る
      - `OIDC の sub` の行が、`unlock-admin-identity` では `:environment:admin-unlock-identity`、`unlock-admin-workload` では `:environment:admin-unlock` で終わる
      - 3 のコマンドが lock file を返さない
   6. `admin` の最新の apply の run を「Re-run all jobs」で再実行し、緑で plan の要約が `No changes.` であることを確かめる。4 の間に lock で落ちた run があれば、それも再実行する。`admin` の先頭の commit の apply が緑であることを確かめる
   7. 結果と run の URL を Pull Request に記録する（アカウント ID を載せない）

   2 が `lock が残りませんでした` か `lock を取った後の行を出さずに終わりました` で落ちたら、3 で lock が無いことを確かめてから 2 を起動し直す。2 が lock を取った後の段で落ちたら、3 で lock の有無を確かめ、在れば 4 へ進む。5 が失敗したら、[一時 IAM user で lock file を消し](#一時-iam-user-で-lock-file-を消す)、Pull Request に記録して**止まる**。

#### 段5 の成功条件

次をすべて満たせば段5 は成功である。満たさないものがあれば、出力を Pull Request に記録して**止まる**。

| # | 実現している状態 | 確かめ方 |
| --- | --- | --- |
| 1 | 段5 の変更がすべて適用され、それぞれの後の plan が変更なし | 手順3 |
| 2 | 書き込みを拒否する前に、`Terraform Unlock` が lock を外せた | 手順6 |
| 3 | 3つの Bucket と state が state の鍵で暗号化され、Bucket Policy の例外に IAM user が無い | 段5 の変更の apply の後に `make bootstrap-verify PROFILE=tabp-bootstrap STAGE=stage5` が `NG 0 件` で終了コード 0 |
| 4 | 一時 IAM user の書き込みが Bucket Policy で拒まれる | 下のコマンド |
| 5 | 書き込みの拒否の下で、`Terraform Unlock` が lock の無い状態を読める | 下の確認 |

条件4: 書き込みの拒否の後、一時 IAM user で次を実行する（存在しない key なので何も消えない）。`AccessDenied` が返り、メッセージが `with an explicit deny in a resource-based policy` で終わること。`put-object` で代えない。

```sh
aws s3api delete-object --bucket "$BUCKET" --expected-bucket-owner "$ACCOUNT_ID" --key "verify/$(date -u +%Y%m%dT%H%M%SZ)"
```

条件5: 書き込みの拒否の後、`Terraform Unlock` を `admin` から起動する（`gh workflow run terraform-unlock.yaml --ref admin`）。緑で、ログが `✅ lock はありません` を示し、`OIDC の sub` の行が `:environment:admin-unlock-identity` で終わること。run の URL を Pull Request に記録する（アカウント ID を載せない）。

### 一時 IAM user の削除

> **注意**: 段5 が成功するまで削除しない。削除するまでは、一時 IAM user が Bucket Policy の書き込みの拒否を外せる。この削除で、bootstrap の実行者に書き込みの権限が残らない状態になる（ADR-0602 決定11）。

一時 IAM user に自分自身を削除させない。途中で止まったとき、続きを行える主体が残らない。

1. 手元で `aws logout --all` を実行する
2. `~/.aws/config` から `[profile tabp-bootstrap]` のブロックを削除する
3. **root で**サインインし、IAM コンソール →「Users」で一時 IAM user を「Delete」する
4. IAM コンソール →「Credential report」を取得する
5. root からサインアウトする

Credential report の IAM user が break-glass の2つ（`break-glass-1`・`break-glass-2`）だけで、root の行でアクセスキーが無く MFA が有効で、`~/.aws/credentials` にこのアカウントのアクセスキーが無ければ完了。この後、管理アカウントの root を日常の手元の入口に使わない。日常の入口は [organization-baseline 手順書](organization-baseline.md) の 3.12 が持つ。

IAM Identity Center を有効にした後（[organization-baseline.md](organization-baseline.md) 3.12）に、同じ状態を `make bootstrap-verify PROFILE=<project>-read-only STAGE=iam-users` でも確かめる。呼び出し元が IAM user でも root でもなく、IAM user が break-glass の2つだけで、root とどの user にもアクセスキーが無く、割り当ての無い仮想 MFA が無ければ `NG 0 件` になる。削除はこの確認を待たない。

## トラブルシューティング

| 症状 | 対処 |
| --- | --- |
| `ACCOUNT_ID が12桁ではありません`、`アカウント ID が12桁ではありません`、`一時 IAM user の資格情報ではありません`、`AWS_PROFILE が空です` | `make aws-login` をやり直し、`make` のターゲットから実行する。`make bootstrap-verify`・`make ci-trail`・`make sso-login` には `PROFILE=` を付ける（既定の profile を持たない） |
| `環境に profile を迂回する資格情報の指定が在ります` | 名指された環境変数を外すか、`make bootstrap-check-account`・`make bootstrap-verify` から実行する（make が外す） |
| `make bootstrap-verify` の NG に `（呼び出しが失敗: …）`・`（応答を読めない）`・`（state の鍵の ARN を読めない）` などの理由が添えられている | 確認の前提を読めていない。理由のエラーを見て資格情報と段の順序を確かめ、やり直す。理由の無い NG は、期待と実環境が違う |
| `make bootstrap-check-account` に NG がある | `段2-4 の前提` の行で、理由が `bootstrapping に立ち上げの中のアカウントが` か `provider … が module の出力` なら、リポジトリを切った木が、メンバーアカウントの立ち上げの間の木である。立ち上げを閉じた後の木から切り直す（[ADR-0602](../adr/0602-bootstrap-and-ci-authentication.md) 決定8）。`bootstrapping が、リストの直書きではない` なら、その式の値を読む。空の集合なら `[]` と直書きにする。要素の在る集合なら立ち上げの間の木なので、上と同じく切り直す。集合でない値なら、式の誤りなので直す。`module が1つではない（0 個` なら、`organization-baseline` の呼び出しが無いか、その `source` が `../../../usecases/organization-baseline` を指していない。2個以上なら、理由が列挙する module のうち1つだけを残す。ほかの理由（読めない、HCL として読めない、読まない形のファイル、同じ名前の local、木の外を経る source）なら、理由が名指すファイルを直す。`呼び出しが失敗` と添えられていれば、そのエラーを見て資格情報を確かめる。それ以外は行頭の番号の作業をやり直す。2-2 だけなら翌日に再実行する。2-4 だけなら 2-4 を行う |
| 2-4 で ARN が1つずつ表示されない、`make bootstrap-check-account` の 2-4 の行が `1つではない` を添える | AWS services monitor が無いか、ほかの SERVICE の monitor か、同じ monitor の subscription がほかに在る。どの monitor と subscription に tag を付けるかを決めずに止まり、コンソールの Cost Anomaly Detection の「Cost monitors」と「Alert subscriptions」の一覧を Pull Request に記録する |
| 段1 の `make bootstrap-verify PROFILE=tabp-bootstrap STAGE=stage1` に NG がある、Bucket の名前や namespace を誤った | [段1 で NG が出た](#段1-で-ng-が出た) |
| Terraform が `aws login` の認証情報を読めない | [aws login の認証情報を読めない](#aws-login-の認証情報を読めない) |
| `make bootstrap-check-plan` に NG がある | [段2 の plan が一致しない](#段2-の-plan-が一致しない) |
| `make bootstrap-check-plan` が `検証できません` で終わる | 示された理由を見る。init が済んでいなければ段2 の手順1 から、plan が失敗していれば原因を直して段2 の手順2 をやり直す |
| `make bootstrap-verify PROFILE=tabp-bootstrap STAGE=before-apply` の `Chatbot の service-linked role がまだ無い` が NG | 段4 より前に Chatbot を使い、AWS が role を作っている。そのままでは段4 の apply が名前の重複で落ちる。role を消さず、`env/admin/identity/imports.tf` に `import` block（`to` は `module.deployment_identity.module.service_linked_roles.aws_iam_service_linked_role.chatbot[0]`、`id` は `arn:aws:iam::<アカウントID>:role/aws-service-role/management.chatbot.amazonaws.com/AWSServiceRoleForAWSChatbot`）を足し、[`scripts/check-plan.expected`](scripts/check-plan.expected) の同じ address の行を `add` から `import` に替える commit を Pull Request に積んで、段2 からやり直す。この行の NG だけは残ってよい。段4 の apply の後、`import` block と期待値の行を戻す変更を別の Pull Request で merge する（[deployment-identity/ADR-0002](../../usecases/deployment-identity/docs/adr/0002-account-prerequisite-service-linked-roles.md) 決定4） |
| `make bootstrap-verify PROFILE=tabp-bootstrap STAGE=before-apply` の `GuardDuty の service-linked role が無い` が NG で、理由が `NoSuchEntity ではないエラー` | role が在るかを読めていない。在ると読まず、取り込まない。理由のエラーコードが `AccessDenied` なら、段4 の実行者の profile の `iam:GetRole` の権限を確かめて直す。ほかのコード（`Throttling` など）なら、表示された原因に応じて直す。理由が `NoSuchEntity ではないエラー` だけでコードが出ないとき（標準エラーは表示されない）は、段4 と同じ profile で `aws iam get-role --role-name AWSServiceRoleForAmazonGuardDuty --profile tabp-bootstrap` を打ち直して標準エラーを確かめ、その原因を直す。そのうえで `STAGE=before-apply` を打ち直す |
| `make bootstrap-verify PROFILE=tabp-bootstrap STAGE=before-apply` の `GuardDuty の service-linked role が無い` が NG で、理由が `エラーが返らなかった` | 段4 より前に管理アカウントで GuardDuty を有効にし、AWS が role を作っている。そのままでは段4 の apply が名前の重複で落ちる。role を消さない。先に `aws iam get-role --role-name AWSServiceRoleForAmazonGuardDuty --profile tabp-bootstrap` が成功し、`Role.Path` が `/aws-service-role/guardduty.amazonaws.com/` で、`Role.Arn` が管理アカウントの `role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty` であることを確かめる。違えば取り込まず、誰がなぜ作ったかを確かめる。確かめたら、`env/admin/identity` に `data "aws_partition" "current" {}` と `data "aws_caller_identity" "current" {}` を置き（`env/dev/identity/providers.tf` と同じ形）、`env/admin/identity/imports.tf` に `import` block（`to` は `module.organization_baseline.module.organization.aws_iam_service_linked_role.guardduty`、`id` は `"arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty"`。アカウントの ID を書かない）を足し、`env/admin/identity/tests/imports.tftest.hcl` に取り込み先の override を足し、[`scripts/check-plan.expected`](scripts/check-plan.expected) の同じ address の行を `add` から `import` に替える commit を Pull Request に積んで、段2 からやり直す。段2 の plan で、その role が取り込みだけで、更新が 0 件であることを確かめる。更新が出たら、下の行へ進み、段4 へ進まない。段2・段4 の `STAGE=before-apply` は、この行の NG だけが残ってよい。段4 の apply の後、data source・`import` block・override・期待値の行を戻す変更を別の Pull Request で merge する（[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) 決定14） |
| 上の行の取り込みの plan で、GuardDuty の service-linked role に更新（description か tag）が出る | Read は既に在る role の description と tag を state に読み、宣言はどちらも書かない。CI の role はその role の更新・tag を持たない。宣言に description や tag を足して合わせない（`internal/organization` の Unit Test が tag を持たないことを固定している）。apply せずに止まり、差分の属性と値を記録して、既に在る role の値を宣言の形へ戻すか、宣言を変える変更（ADR を伴う）にするかを所有者が決める。戻したら段2 の plan を取り直し、取り込みだけで更新が 0 件になってから段4 へ進む |
| 段2・段4 で `unset_env` について「段1 の手順1 のブロックを先に実行する」と出る | 段1 の手順1 のブロックを実行し、同じシェルでやり直す |
| 段4 の apply が失敗した、lock が残った | [段4 の apply が失敗した](#段4-の-apply-が失敗した) |
| 段5 の CI の apply が失敗した | [段5 の CI の apply が失敗した](#段5-の-ci-の-apply-が失敗した) |
| 段5 で lock が残った | [段5 で lock が残った](#段5-で-lock-が残った) |
| 段5 の手順3 で再実行が `No changes.` にならない | 要約と run の URL を Pull Request に記録して止まる。再実行は差分を既に適用している |
| 段5 の手順3 の再実行が古い commit を理由に落ちた | 次の昇格の Pull Request の CI の plan が、その変更だけを示すことで代える |
| `admin` への昇格の Pull Request で `deploy-source-check` が落ちた | [段5 の CI の apply が失敗した](#段5-の-ci-の-apply-が失敗した) |
| `deploy-source-check` が `No rule to make target 'deploy-source-check'` で落ちた | この job は base の commit のコードで判定するので、base がまだこの検査を持たない。検査を足す変更を取り込む Pull Request でだけ起きる。ruleset の required にこの context が無ければ merge は止まらず、merge してよい。required にこの context が在るか、base に `make deploy-source-check` が在るのに出たなら止まる |

### 段1 で NG が出た

- Public Access Block・所有権・版管理の NG: 段1 の手順2 の `put-public-access-block` と `put-bucket-versioning` をやり直す。すべて `ok` になるまで段2 へ進まない
- 暗号化の行（`AES256` と `SSE-C` の拒否）の NG: **段2 へ進まず、出力を Pull Request に記録して止まる**（[state-backend/ADR-0101](../../usecases/state-backend/docs/adr/0101-sse-kms-with-state-key.md) の見直し条件）
- 名前や namespace の誤り: 空のうちに `aws s3api delete-bucket --bucket "$BUCKET"` で消し、段1 をやり直す

### aws login の認証情報を読めない

次を持つ別のプロファイルを作り、`AWS_PROFILE` にそちらを指定する。`make` には `TF_LOCAL_PROFILE=<別のプロファイル>` を付ける（段2 の手順1 の `make init-admin-identity` など。`make` の変数はコマンドラインで上書きできる）。本書のブロックに `AWS_PROFILE=tabp-bootstrap` と書いてあるものは、`tabp-bootstrap` を別のプロファイルの名前に替えて実行する。

```ini
credential_process = aws configure export-credentials --profile tabp-bootstrap --format process
```

### 段2 の plan が一致しない

`make bootstrap-check-plan` は、期待値に在って plan に無いものを `不足`、plan に在って期待値に無いもの（取り込んだ resource の `change`、`destroy` を含む）を `余剰` として示す。

- Terraform の宣言と段1 の Bucket のどちらが誤っているかを見る
- 宣言を直すときも、**安全側の値を弱めて差分を消さない**（ADR-0501 決定14）
- 段1 の誤りなら、Bucket を消して段1 からやり直す
- 期待値が identity root の import と追加の address と一致することは、CI の `make check-plan-expected` が mock の plan で見ている。その commit でこの検査が通っているのに一致しなければ、原因は実 AWS の側（段1 の Bucket）か、mock と実 provider の違いである。止まって Pull Request に記録する

### 段4 の apply が失敗した

| 症状 | 対処 |
| --- | --- |
| lock が残った | 他に apply が走っていないことを確かめ、`terraform force-unlock <ID>` で外す |
| `MalformedPolicyDocumentException` | commit を変えずに手順4 からやり直す |
| `EntityAlreadyExists` | 手順3 に戻る |
| StackSet の作成が、組織への信頼アクセスが無いことで失敗した | [organization-baseline 手順書](organization-baseline.md) の 3.5 を行い、commit を変えずに手順4 からやり直す |
| 委任管理者の登録が `SERVICE_ACCESS_NOT_ENABLED` で失敗した | [organization-baseline 手順書](organization-baseline.md) の 3.9 を行い、commit を変えずに手順4 からやり直す |
| 共有の宛先（`aws_ram_principal_association`）の作成が、RAM の組織との共有が無効なことで失敗した | [organization-baseline 手順書](organization-baseline.md) の 3.11 を行い、commit を変えずに手順4 からやり直す |
| 組織の作成の中で、policy の種類（`INSPECTOR_POLICY`・`GUARDDUTY_POLICY`）の有効化が失敗した | やり直さずに止まり、エラーの全文と `terraform state list` の組織の行を Pull Request に記録して所有者に返す。組織の resource は、型を有効にする前に Inspector と GuardDuty の信頼アクセスと委任管理者の指定が無いまま作られる。AWS がその順の有効化を拒むかは確かめていない（[organization-baseline/ADR-0101](../../usecases/organization-baseline/docs/adr/0101-organizational-units-and-policies.md) の保証範囲）。同じ commit でやり直しても同じ所で落ち、再開の手順はまだ無い |
| その他のエラー | 原因を直した commit を同じ Pull Request に足し、手順4 からやり直す。記録も取り直す |
| やり直しの手順6 で `before-apply` が NG を返す（Bucket Policy・lifecycle・state の鍵の alias・組織・break-glass の user・group・role など） | `terraform state list` で、前の apply が作ったものとして state に在るかを見る。在れば手順4 の plan の差分で確かめたことにする。無ければ、誰がなぜ置いたかを確かめるまで止まる |

やり直しの手順4 では、前の apply が作ったものが state に入っているので、`make bootstrap-check-plan` は不足を示す。手順4 のブロックの `make bootstrap-check-plan PLAN=tmp/plan/admin-identity.tfplan` に `PARTIAL=-partial` を足して実行する。apply 済みのものは `済み` として示され、最後の行が `余剰 0 件` なら次へ進んでよい。余剰があれば止まる。

### 段5 の CI の apply が失敗した

失敗は critical の deploy の通知（`notify.yaml`）で届く。原因は、run の失敗した step のログと job summary の診断の行（AWS の service・operation・error code・拒否された Action、条件の失敗のファイルと行）から読む（人は state を読めない。plan と apply の出力の全文は、`<project>-terraform-plan` の permission set で読める。[organization-baseline.md](organization-baseline.md) 3.12 の「plan と apply の全文を読む」）。

| 症状 | 対処 |
| --- | --- |
| 拒否の step が secret の不在で落ちた | secret を置き、「Re-run failed jobs」で再実行する。段4 の[適用前の準備](#適用前の準備)で `admin` を作った push の run は再実行しない |
| `admin` の最初の apply が落ちた | 成功した apply が無いので、revert のブランチは用意されない。原因を直す変更をリリース線へ merge して昇格する。戻すなら、リリース線の先頭の上で `git revert -m 1 <失敗した admin の merge>` を行う Pull Request を merge してから昇格する |
| 昇格の Pull Request で `deploy-source-check` が落ちた | ログの理由を見る。デフォルトブランチがリリース線でない（hotfix の間、最初のリリース線を切る前）なら、デフォルトブランチがリリース線に戻ってから昇格する。到達できない・木が一致しないなら、[`.github/workflows/README.md`](../../.github/workflows/README.md) の「apply の job」に従う |
| `AccessDenied` で落ち、同じ apply が apply-identity の権限を変えている | `make ci-trail PROFILE=<読み取り専用の主体の profile> RUN=<run ID> ATTEMPT=<n>`（下の「CloudTrail で拒否を引く」）で、拒否の時刻が、同じ apply の権限の更新（`PutRolePolicy`・`CreatePolicyVersion`・`AttachRolePolicy`）の成功の直後であれば、IAM の反映の遅れである。「Re-run failed jobs」で走らせ直し、緑になったら、用意された revert のブランチを消す。走らせ直しも同じ `AccessDenied` で落ちるなら、権限の不足である。直す変更を昇格する |
| 書き込みの拒否を入れる変更か、段3 の値を外す変更の apply が落ちた | 下の診断を行う |
| 出力の鍵を足す apply が鍵の作成の後で落ち、次の plan が出力の鍵（`module.state_backend.module.output_kms.aws_kms_key.this`）の置換を示して `PLAN-STATE-01` で止まる（state に taint されて残った） | 所有者が [organization-baseline 手順書](organization-baseline.md) の 3.14 の手順1-5 を行う。手順5 は Policy の段で `PLAN-STATE-01` に落ちるが、その前の init が backend の設定を残す。`PLAN-STATE-01` の行が名指す置換がその鍵の address だけであることを確かめる。`env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN -u TF_DATA_DIR AWS_PROFILE=<project>-<env>-breakglass terraform -chdir=env/<env>/identity untaint 'module.state_backend.module.output_kms.aws_kms_key.this'` で taint を外し、CI の apply を「Re-run failed jobs」で走らせ直す。鍵を作り直さないので、残った鍵とその alias・Key Policy は次の apply が整える <!-- v1.0.0 で削除: #141 --> |

診断: 一時 IAM user で次を読む。

```bash
aws s3api get-bucket-policy --bucket "$BUCKET" --expected-bucket-owner "$ACCOUNT_ID"
aws s3api list-objects-v2 --bucket "$BUCKET" --expected-bucket-owner "$ACCOUNT_ID" --prefix identity/terraform.tfstate.tflock
```

- 1つ目を宣言（`modules/s3/policy.tf` と `usecases/state-backend/main.tf`）と比べ、2つ目で lock の残存を見る
- Bucket Policy の例外が CI の role か state の鍵の ARN と食い違っていたら、回復手順は無い（ADR-0602 決定9）。Pull Request に記録して**止まる**

#### CloudTrail で拒否を引く

ログと job summary の診断の行で足りないときは、`make ci-trail PROFILE=<読み取り専用の主体の profile> RUN=<run ID> ATTEMPT=<n>` を実行する。run ID と attempt は、失敗した run の URL（`/actions/runs/<run ID>/attempts/<n>`）から取る。その run の CI の role の session が AWS で拒まれた・失敗した呼び出しを、root の region と us-east-1 と ADR-0209 のリージョンの集合で引き、1件ずつ出す（`scripts/ci-trail`）。CI がメンバーへ引き受けた role の呼び出しは、`MEMBER_PROFILE=<メンバーの profile>` で、使うリージョン（root の region と us-east-1）だけで引く。メンバーでは、使うリージョンの外の人の要求を SCP（`deny-enable-region`）が拒む。そのため、入口は、メンバーの key を引かなかったリージョンと、session の key を引けなかった使うリージョンの外のリージョン（`PROFILE` がメンバーの profile のとき）を名指して出す。例外の CI の role の、そのリージョンでの失敗は、この手順では読めない。既定では24時間前からの event を探す。それより前の run は、`SINCE=<期間>`（Go の期間の形。例 `72h`）で探す期間を延ばす。CloudTrail の event history は90日を過ぎた event を引けない。

| 失敗の類型 | 手段 |
| --- | --- |
| IAM の拒否（`AccessDenied`） | 診断の行（拒否された Action と理由の種類）。足りなければ `make ci-trail` |
| IAM の拒否を伴わない API の error（`BadRequestException`・`InvalidRequest` など） | 診断の行は error code までで、原因は AWS の message にある。全文を読む（[organization-baseline.md](organization-baseline.md) の「plan と apply の全文を読む」）。`make ci-trail` の `RAW=1` の errorMessage は空のことがある |
| identity root の plan の、CI の role の文書の評価（`ci-permissions` の段）の aws の失敗 | 診断の欄（読めた error code・operation と、伏せた欄の数）。aws の error の文は、stderr が空でなく全文へ足せたとき全文の末尾にある |
| 権限の反映の遅れ | `make ci-trail` の拒否の時刻を、同じ apply の権限の更新の成功の時刻と比べる |
| 構成の条件の失敗、Terraform の error | 診断の行のファイルと行 |
| 待ちの打ち切り、StackSets の中の失敗 | 診断の行の分類。StackSets はコンソールの「StackSets」のオペレーション |
| init と prepare の失敗、打ち切り、全文の置き場への書き込みの失敗 | ログの診断の行。全文は残らない |

引く主体は、CloudTrail を読むだけの主体である。`make ci-trail` は root の資格情報を拒み、主体の profile を `PROFILE=` で受ける。IAM Identity Center の permission set が配線された後は、`<project>-read-only` の permission set の profile（[organization-baseline.md](organization-baseline.md) 3.12）を渡す。配線されるまでは、管理アカウントに IAM user を1つ作り、`cloudtrail:LookupEvents`（Resource `"*"`）だけを許す inline policy を付け、アクセスキーを `aws configure --profile <その profile>` で手元に置く。permission set が配線され、`<project>-read-only` の profile で `make ci-trail` が引けることを確かめたら、その IAM user を次の順で消す。消す呼び出しには、`<project>-organization-admin` の一時の profile（[organization-baseline.md](organization-baseline.md#organization_admin-の一時の-profile)）を `--profile <一時の profile>` で渡す。user は、アクセスキーか inline policy が残っていると消せない（`DeleteConflict`）。

1. `aws iam list-access-keys --profile <一時の profile> --user-name <その user>` が返すキーを、1つずつ `aws iam delete-access-key --profile <一時の profile> --user-name <その user> --access-key-id <キーの ID>` で消す
2. `aws iam list-user-policies --profile <一時の profile> --user-name <その user>` が返す inline policy を、1つずつ `aws iam delete-user-policy --profile <一時の profile> --user-name <その user> --policy-name <policy の名前>` で消す
3. `aws iam delete-user --profile <一時の profile> --user-name <その user>` で user を消す。`DeleteConflict` で拒まれたら、エラーが名指す残りを消してからやり直す
4. 手元の `~/.aws/credentials` から、消した user の profile の節（`[<その profile>]`）と一時の profile の節を消す。`~/.aws/config` に `[profile <その profile>]` の節が在れば、それも消す。同じ名前で SSO の profile を作るなら、その前に消す。同じ名前の profile が2つのファイルに別の資格情報を持つと、どちらが使われるかは確かめていない。`aws configure list-profiles` に2つの名前が残っていないことを確かめる
5. `make bootstrap-verify PROFILE=<project>-read-only STAGE=iam-users` が `NG 0 件` を出すことを確かめる

写してよいのは既定の出力（許可の文法に当たる欄だけの行。[ADR-0602](../adr/0602-bootstrap-and-ci-authentication.md) 決定13）に限る。`RAW=1` は errorMessage をそのまま出すので、人の端末だけで読み、エージェントは使わず、会話・issue・Pull Request へ写さない。保証しないこと: event history への反映は遅れることがあり、90日を過ぎた event は引けない。メンバーの経路は、メンバーを引ける主体が IAM Identity Center で配線されるまで、実 API で確かめていない。メンバーの role からさらに引き受けた role の呼び出しは追わない。

### 段5 で lock が残った

| lock を残したもの | 対処 |
| --- | --- |
| CI の apply | `Terraform Unlock` を `admin` から起動し（`gh workflow run terraform-unlock.yaml --ref admin`）、落ちた apply の run を「Re-run failed jobs」で再実行する。新しすぎる lock では失敗するので、時間を置いて起動し直す（[`.github/workflows/README.md`](../../.github/workflows/README.md) の「lock の解除の job」） |
| `Terraform Lock Hold` | run のログの `Terraform Unlock が消せるのは <時刻> より後` の時刻を過ぎてから、`Terraform Unlock` を `admin` から起動する（`gh workflow run terraform-unlock.yaml --ref admin`） |
| 人の手元の apply | 実行した人が `terraform force-unlock <ID>` で外す |
| `Terraform Unlock` で外れない | 一時 IAM user の書き込みの拒否の前なら、[一時 IAM user で lock file を消す](#一時-iam-user-で-lock-file-を消す)。拒否の後は、人は消せない |

### 一時 IAM user で lock file を消す

一時 IAM user の書き込みが拒否される前に限る。

> **重要**: apply の run が走っていないことを Actions の画面で確かめてから消す。

```bash
aws s3api delete-object --bucket "$BUCKET" --expected-bucket-owner "$ACCOUNT_ID" --key identity/terraform.tfstate.tflock
```

## この文書の保守

- アカウントの準備（1-0 から 2-4）の作業や番号を変える変更は、`scripts/bootstrap-check` の `accountChecks` を同じ変更で更新する。ずれると、確認は古い手順を確かめて通るか、行頭の番号が手順と食い違う
- identity root の resource を足すか消す変更は、[`scripts/check-plan.expected`](scripts/check-plan.expected) を同じ変更で更新する。段2-4 の実 plan に現れない、条件つきの resource は、mock の突き合わせだけが読む条件ごとのファイルに書く（立ち上げの中のメンバーアカウントの module は `scripts/check-plan-bootstrapping.expected`。立ち上げの中のアカウントが無い間はファイルも無い。IAM Identity Center の permission set と割当と、それに要る CI の policy は [`scripts/check-plan-identity-center.expected`](scripts/check-plan-identity-center.expected)）。条件を足すときは `check-plan-<条件>.expected` を足し、段3 の手順4 に消す条件を書く。ずれは CI の `make check-plan-expected` が落とし、足りない行と余る行を `NG` で示す
- identity root が作る IAM の user・group・role・policy の名前を変えるか足す変更は、`scripts/bootstrap-check` の `beforeApplySteps` を同じ変更で更新する。名前がずれると、その確認は無いものを確かめて通る
- apply-identity の権限を足す変更は、`scripts/bootstrap-check` の `permissionSections` を同じ変更で更新する（段5 の手順4）。表は CI の `plan-admin-identity` の、plan の文書の評価にも使われる
- state の鍵の Key Policy の `users` を変える変更は、`scripts/bootstrap-check` の `keyPolicy` と、その文の数を同じ変更で更新する
- 出力の2つの Bucket の Bucket Policy を変える変更は、`scripts/bootstrap-check` の `outputPolicyRows` の期待を同じ変更で更新する

## 参考資料

- [Tasks that require root user credentials（IAM User Guide）](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html#root-user-tasks)
- [Multi-factor authentication for AWS account root user（IAM User Guide）](https://docs.aws.amazon.com/IAM/latest/UserGuide/enable-mfa-for-root.html)
- [AWS Multi-factor authentication in IAM（IAM User Guide）](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html)
- [Choosing a plan（AWS Billing）](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/free-tier-plans.html)
- [Overview of managing access permissions（AWS Billing）](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/control-access-billing.html)
- [Getting set up with Billing](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/billing-getting-started.html)
- [SignInLocalDevelopmentAccess（AWS managed policy）](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SignInLocalDevelopmentAccess.html)
- [Login for AWS local development using console credentials（AWS CLI）](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html)
- [Enabling Cost Explorer](https://docs.aws.amazon.com/cost-management/latest/userguide/ce-enable.html)
