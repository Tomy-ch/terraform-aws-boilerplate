# ops-migrate 手順書

## 1. 設定の概要

Terraform の宣言の外の AWS の書き込み（[ADR-0606](../adr/0606-out-of-band-aws-operations.md)）を、CI の経路（`ops-migrate-<env>.yaml`）で起動できる状態にし、dev で最初の plan から照合までを実際の要求で通す。workflow の形と再実行の扱いは [`.github/workflows/README.md`](../../.github/workflows/README.md) の「ops-migrate の job」が持つ。

在る workflow は `ops-migrate-dev.yaml` だけである。dev は、デプロイブランチ `develop` への merge を承認とし、environment の承認と `approve` の行を持たない（ADR-0606 決定12）。stg・prd ほかの env は、apply の承認と `approve` の行の再確認を受ける。ほかの6つの env の workflow は、この手順書の 3.4 の確かめが済み、ADR-0606 が Accepted になった後に足す。それまで、ほかの env の ops の environment は宣言だけが在り、それを使う workflow が無いので、role は引き受けられない。

| 実施者 | 担当 |
| --- | --- |
| 所有者 | environment の適用と突合、secret の配置、workflow の起動と、承認者を持つ env での承認 |
| log-archive の読み取りの profile を持つ人 | 記録の Bucket と鍵の値を読んで secret に置く入口の起動 |
| 管理アカウントの profile を持つ人 | ops の environment の `AWS_ACCOUNT_ID` の配置 |

エージェントは、この手順書の入口も workflow も起動しない（[AGENTS.md](../../AGENTS.md) のトリップワイヤ 8）。

前提:

- [`ops-ledger.md`](ops-ledger.md) の 3.3（段2）までが済んでいること。記録の Bucket と鍵が log-archive に在り、各 env の ops-migrate の role の IAM policy が鍵の完全な ARN を名指す
- 手元の `gh` が、対象のリポジトリの管理者として認証されていること（environment と secret を書く）
- 手元の端末に、log-archive のアカウントの `<project>-read-only` の profile と、管理アカウントの profile が在ること

## 2. 設定完了後の状態

- GitHub の environment `<env>-ops-plan`・`-ops-apply`・`-ops-verify` が6つの env に在り、`-ops-approve` が dev を除く5つの env に在る。dev を除く env の `-ops-apply` と `-ops-approve` の承認者がリポジトリの所有者1人で、`dev-ops-apply` は承認者を持たない。`make repo-settings-drift` の、ADR-0603 決定7 の例外（承認者数の要件）の外のずれが0件である
- dev の ops の environment に、secret `AWS_ACCOUNT_ID`・`OPS_LEDGER_BUCKET`（plan・apply・照合）と `OPS_LEDGER_KEY_ARN`（照合）が在る
- dev で、受け入れの移行のファイルの plan・apply・verify が通り、3.4 の性質を確かめている

## 3. 手順

### 3.1 environment を適用して突き合わせる

承認の environment と承認者を足す変更の merge の前に、その変更の head を checkout した作業ツリーで行う。merge の後に行うと、workflow が先に在り、承認者の無い environment が使われうる。3.2 も同じ作業ツリーで行う。

merge までの間、ほかの checkout（承認者を宣言していない版）から `make apply-environments` を打たない。宣言に承認者の無い environment は、承認者を空にして上書きされる。

1. environment を適用する

   ```sh
   make apply-environments
   ```

   承認者の記号 `repository-owner` は、リポジトリの所有者の ID に解いて置く。所有者が個人のアカウントでなければ止まる。

2. 突き合わせる。出力の「ADR-0603 決定7 の例外（承認者数の要件）に当たるずれ」の外のずれが0件で、ops の environment の行が1件も無いことを確かめる。そうでなければ merge しない

   ```sh
   make repo-settings-drift
   ```

   実態の承認者数だけを下げているリポジトリ（[`.github/settings/README.md`](../../.github/settings/README.md) の「実態の承認者数だけを下げる」）では、例外もずれに数えて失敗で終わるので、終了コードではなく、例外の外のずれで判断する。

env を、デプロイブランチの merge を承認とする形へ移す変更（`<env>-ops-apply` の承認者と `<env>-ops-approve` を宣言から外す）は、逆の順で行う。

1. その env の進行中の移行の照合（verify）を、先に済ませる。照合は、manifest の制御ファイルの digest と、checkout の `ops/control.json` の digest が違えば止まる。移行のためのルールを外す後片付けの変更は、照合の後に merge する
2. その変更を merge し、その env のデプロイブランチへ昇格する。approve の job を持たない workflow が先にデプロイブランチに在るようにする。先に environment を消すと、前の workflow がそれを参照しうる
3. 2 の後に、`make apply-environments` で `<env>-ops-apply` の承認者を外す
4. `make apply-environments` は、宣言から外した environment を消さない。`<env>-ops-approve` は、リポジトリの設定画面の Environments から消す
5. `make repo-settings-drift` で、3 と同じ判断で、例外の外のずれが0件で、ops の environment の行が1件も無いことを確かめる

記録の形が変わる版をまたぐとき、前の版の binary は新しい版の承認の記録を読めない（未知の項目を拒む）。照合は、apply と同じ版か後の版の binary で、その移行の plan と同じ `ops/control.json` の木から起動する。

### 3.2 secret を置く

1. dev の ops の environment に、dev のアカウントの ID を置く

   ```sh
   make setup-organization-baseline-member-env-secrets PROFILE=<管理アカウントの profile> ENVIRONMENTS=dev-ops-plan,dev-ops-apply,dev-ops-verify REPO=<owner>/<リポジトリ>
   ```

2. 記録の Bucket の名前と鍵の ARN を置く。入口は、log-archive の資格情報で、Bucket の名前を命名の規則から、鍵の ARN を alias が指す Enabled の鍵から読み、値を出力にも引数にも出さずに `gh secret set` の標準入力で渡す。Bucket は3つの environment に、鍵の ARN は照合の environment にだけ置く

   ```sh
   make setup-ops-ledger-env-secrets PROFILE=<log-archive の read-only の profile> ENVIRONMENTS=dev-ops-plan,dev-ops-apply,dev-ops-verify REPO=<owner>/<リポジトリ>
   ```

   在る secret は書かない。置き直すときは `REPLACE=1` を足す。alias が無い、鍵が Enabled でない、鍵が資格情報のアカウントのものでないときは、何も書かずに止まる。

### 3.3 merge して昇格する

1. 変更を merge し、dev のデプロイブランチ `develop` へ昇格する
2. dev の ops の environment は、`develop` だけを許す。起動はそのブランチから行う

### 3.4 dev で最初の plan から照合までを通す

受け入れの移行のファイル（`ops/` の下の JSON。制御ファイル `ops/control.json` を除く）は、次を満たすものにする。

- 書き込みの行を1つ以上持つ。中身と、それに当たる `ops/control.json` の dev に限った `allow` のルールは所有者が決める。移行のファイルは0行を受けず、行は書き込みの操作に限るので、読み取りだけでは受け入れを通せない。dev の plan は、`approve` のルールに当たる行で止まる。env を限らない `approve` に当たる操作を dev で通すときは、`allow` を dev に、`approve` を承認者を持つ env に限って、2つのルールに分ける（`ops-migrate check` は、env の重なる `allow` と `approve` を拒む）
- 行の操作は、ops-migrate の型付きの操作の表（`scripts/ops-migrate/op.go`）に在るものに限る
- その書き込みの権限（dev の ops-apply の role の inline policy の Action と対象）は、この段では無い。[deployment-identity/ADR-0201](../../usecases/deployment-identity/docs/adr/0201-enumerated-permissions.md) 決定24 のとおり、その移行のファイルを足す変更が、権限も足す。受け入れの Pull Request は、移行のファイルと、`ops/control.json` のルールと、その権限を一緒に持つ

例（表に在る型だけを使う。このリポジトリの受け入れの形）:

1. 所有者が、ops-migrate の外（break-glass の role など）で、使い捨ての SNS の Topic `<project>-dev-ops-accept` を、dev の home の region に先に作る。名前は、Terraform が持つどの名前とも重ならないものにする。どの usecase の名前の接頭辞（例: `<project>-dev-ops-notification`）とも、どちら向きにも前方一致させない。削除の権限は Topic の完全な ARN に限るので権限は広がらないが、名前の取り違えで Terraform の資源を消すことを防ぐ。日付を付けないのは、apply か verify が落ちて作り直すときに、権限とルールを変える Pull Request を要らなくするためである
2. 受け入れの移行のファイル（`ops/0001-ops-accept-delete-topic.json`）は、`sns delete-topic --topic-arn arn:aws:sns:<region>:${account_id}:<project>-dev-ops-accept` の1行を持つ。`${account_id}` は plan が plan の session のアカウントに置き換えるので、アカウントの ID をリポジトリに書かない
3. 受け入れの Pull Request が、次を一緒に足す
   - dev の identity root の deployment-identity の入力 `ops_topic_deletions` に、その Topic の名前。dev の ops-apply の role に、その Topic の完全な ARN への `sns:DeleteTopic` が入る
   - `ops/control.json` の、その行に当たる `allow` のルール（`phase` は `apply`、`env` は `dev`、`expires` は受け入れの窓）
   - 同じ Topic の `sns get-topic-attributes` を `phase` `apply` で許すルール。apply は書き込みの直前に前提を読み直し、その読み取りを `apply` の phase で照らす。`phase` を省いたルールは `plan` にだけ効く

apply か verify が落ちて Topic が残ったときは、所有者が break-glass の role で消すか、同じ名前で作り直して同じ移行のファイルで起動し直す。どちらにするかは所有者が決める。

受け入れの後は、`ops_topic_deletions` を空に戻し、`ops/control.json` の受け入れの2つのルールを外す Pull Request で、削除の権限を外す。ルールは `expires` を過ぎると `make ops-migrate-check` が落とすので、その前に外す。

1. plan を起動する

   ```sh
   gh workflow run ops-migrate-dev.yaml --ref develop -f mode=plan -f migration=ops/<移行のファイル> -f regions=<region>[,<region>...]
   ```

   job のログの `manifest_key=`・`manifest_digest=`・`manifest_version_id=`・`execution_id=` の行を控える。dev では `approve_line_digests=` は空である。

2. apply を起動する。dev は environment の承認を待たない。apply は、自分の run の題と、OIDC の token の `environment`・`ref`・`sha`・`actor` を照らして記録する

   ```sh
   gh workflow run ops-migrate-dev.yaml --ref develop -f mode=apply -f execution_id=<execution_id> -f manifest_key=<manifest_key> -f digest=<manifest_digest> -f version_id=<manifest_version_id>
   ```

   apply の run の re-run は拒まれる。途中で止まったときは、同じ入力で新しく起動する。

3. apply の終わりから15分以上たってから、照合を起動する。照合待ちで落ちたら、同じ入力で起動し直す

   ```sh
   gh workflow run ops-migrate-dev.yaml --ref <同じブランチ> -f mode=verify -f execution_id=<execution_id> -f manifest_key=<manifest_key>
   ```

4. この起動で、次の4つの性質を確かめる。どれかが成り立たなければ、ほかの env の workflow を足さない

   - plan が、`:` を含む manifest の key（`<env>/<plan の role の ID>:<実行 ID>/manifest.json`）に書けたこと（[`ops-ledger.md`](ops-ledger.md) の 3.5）
   - 別のアカウントの plan の role の要求で、記録の Bucket の Bucket Policy の `${aws:userid}` が、その session の値に置き換わったこと（同上）
   - 照合の結果に、記録の鍵の KMS の event が所見として残らないこと。S3 が呼んだ event の `userIdentity.invokedBy` が `s3.amazonaws.com` で、鍵の ARN と暗号化コンテキストを持つ
   - apply が、plan と同じ binary の digest で通ったこと（digest が違えば apply は照合の誤りで止まる）

承認者を持つ env の経路（apply の承認、`approve` の行の再確認、`actions: read` の `GITHUB_TOKEN` での承認の読み取り）は、その env の workflow を足した後の最初の起動で、`approve` の行を持つ移行のファイルで確かめる。prd より前に stg で確かめる（ADR-0606 の検証方法）。

## 4. トラブルシューティング

| 症状 | 対処 |
| --- | --- |
| `make apply-environments` が、所有者が個人のアカウントでないと止まる | 承認者の記号は個人の所有者だけを解く（ADR-0603 決定46）。組織の所有するリポジトリでは使えない |
| job が environment の保護で始まらない | 起動したブランチが、その env のデプロイブランチでない。そのブランチから起動し直す |
| dev の plan が、`approve` のルールに当たる行で止まる | dev は `approve` の行を持たない。その操作を dev で通すなら、`allow` を dev に、`approve` を承認者を持つ env に限った2つのルールに分ける（3.4） |
| dev の apply が、OIDC の claim（`environment`・`ref`・`sha`・`actor`）で止まる | `develop` から、`dev-ops-apply` の job で起動していない。`--ref develop` で起動し直す |
| apply が「apply の run の再実行は受けません」で止まる | re-run した。同じ入力で新しく dispatch する |
| verify が照合待ちで落ちる | CloudTrail の配信を待っている。時間をおいて、同じ入力で起動し直す |
| apply か verify が `OPS_LEDGER_*` か `AWS_ACCOUNT_ID` の空で落ちる | 3.2 をやり直す |
