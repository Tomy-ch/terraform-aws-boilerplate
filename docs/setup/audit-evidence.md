# audit-evidence 手順書

## 1. 設定の概要

log-archive のアカウントの証跡の保管庫（[`usecases/audit-evidence/README.md`](../../usecases/audit-evidence/README.md)）は、log-archive の workload root（`env/log-archive`）を CI が apply して作る。人が行うのは、Plan と Unit Test が見られない実 API の応答の確認である。書き手（組織の trail と Config）が配信を始める前と後に1回ずつ行う。

| 実施者 | 担当 |
| --- | --- |
| リポジトリの管理者 | 書き手の前と後の確認、結果の Pull Request への記録 |

前提:

- log-archive の workload root が apply されていること
- 手元の端末に、IAM Identity Center の `<project>-read-only` の permission set の profile が、管理アカウントと log-archive のアカウントの2つ在ること。管理アカウントの profile は [`organization-baseline.md`](organization-baseline.md) の 3.12 で作る。log-archive の profile は、`aws configure sso` を管理アカウントと同じ SSO の session で実行し、アカウントに log-archive、role に `<project>-read-only` を選んで作る
- この手順書の make の入口は読み取りだけで、profile（`PROFILE`）を受け、region を log-archive の workload root の provider の region から読む

## 2. 書き手の前の確認

組織の trail（#473）と管理アカウントの Config の配信（#22）を有効にする変更の前に行い、結果をその変更の着手の条件にする。

1. log-archive の profile で、保管庫を確かめる。入口は次を1行ずつ `✅`・`❌` で出す
   - Object Lock が有効で、既定の保持が COMPLIANCE・`env/log-archive/main.tf` の `retention_days` の日数であること
   - Bucket Policy の文の Sid と Effect が、`usecases/audit-evidence/internal/archive-bucket/policy.tf` の文と一致し、Config の配信元ごとの文が `env/log-archive/main.tf` の `config_source_envs` の数だけ在ること。文の Action・Principal・Condition は見ない（plan の Policy Test が見る）
   - 配信の途絶の alarm がただ1つで ALARM（書き手の配信の前なので）、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも ops-notification の Topic だけであること。apply の直後は、最初の評価（1時間）まで INSUFFICIENT_DATA でありうるので、そのときは時間を置いて実行し直す
   - アクセスログの delivery がただ1つで、Log Group へ送ること

   ```sh
   make setup-audit-evidence-vault-check PROFILE=<log-archive の read-only の profile>
   ```

2. 管理アカウントの profile で、証跡の鍵の `DescribeKey` を確かめる。資格情報が組織の管理アカウントのものでなければ確かめずに止まる。組織の `<project>-log-archive` のアカウントの鍵を、alias の ARN で引けば通り、key の ARN で引けば `AccessDeniedException` で拒まれること（Key Policy の `kms:RequestAlias`。[audit-evidence/ADR-0201](../../usecases/audit-evidence/docs/adr/0201-archive-key-cross-account-services.md)）を出す。拒否が Key Policy によるものか IAM によるものかは区別しない（alias の ARN で通るので、IAM が `kms:DescribeKey` を許していることは確かめている）

   ```sh
   make setup-audit-evidence-describe-key-check PROFILE=<管理アカウントの read-only の profile>
   ```

どちらも、すべて `✅` なら 0、`❌` が在るか資格情報が前提に合わなければ 1、aws の失敗、読めない応答、Terraform の宣言を読めないときは 2 で終わる。出力の12桁の数字は伏せる。結果は `✅`・`❌` の行を、書き手を有効にする Pull Request に写す。aws の失敗の行は、aws のエラーの文が SSO のセッション名（利用者の名前）を含みうるので写さず、Pull Request には失敗した操作の名前だけを書く。

## 3. 書き手の後の確認

組織の trail（#473）を有効にする変更を security へ昇格する apply の後、trail の最初の object が保管庫に届いてから行う（届くまで数分から十数分かかる）。log-archive の profile で、入口は次を1行ずつ `✅`・`❌` で出す。

- 組織の trail が配信した object が、`AWSLogs/<組織の ID>/` の下に在ること（key の辞書順で最初の1つを読む）。無ければ `❌` で、object の保持の行は出さない。届いていないなら時間を置いて実行し直す
- その object に保持が付き、mode が COMPLIANCE で、期限が object の作成から `env/log-archive/main.tf` の `retention_days` の日数（差が1時間未満）であること
- 配信の途絶の alarm がただ1つで OK であり、ALARM・OK・INSUFFICIENT_DATA の通知先がどれも ops-notification の Topic だけであること。alarm は1時間ごとに評価するので、最初の配信から1時間の評価を経るまでは ALARM のままでありうる。そのときは時間を置いて実行し直す

```sh
make setup-audit-evidence-writer-check PROFILE=<log-archive の read-only の profile>
```

終了コード、12桁の数字の伏せ、結果の写し方は2節と同じである。結果は組織の trail を有効にした issue に写す。Config（#22）の配信の確認は、Config を有効にする変更で足す。
