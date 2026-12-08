# finops 手順書

## 1. 設定の概要

アカウントごとに、月次の予算と費用の異常検知を常駐させる（[`usecases/finops/README.md`](../../usecases/finops/README.md)）。設定は、そのアカウントの workload root が finops を呼び、CI が apply して作る。人が行うのは、メンバーアカウントの root が finops を呼ぶ変更を apply するより前の、確認1つである。

| 実施者 | 担当 |
| --- | --- |
| そのアカウントの読み取りの profile を持つ人 | 配線の前の確認 |
| リポジトリの管理者 | root が finops を呼ぶ Pull Request |

finops を配線するメンバーアカウント（security・log-archive・sandbox・dev・stg・prd）のそれぞれで、そのアカウントの読み取りの profile で行う。管理アカウントは対象にしない。管理アカウントは、bootstrap の構成物の AWS services monitor と subscription を持つのが正しい（[`bootstrap.md`](bootstrap.md) の 2-4、finops/ADR-0001 決定4）。

そのアカウントの workload root が、ops-notification を呼んで apply されていること。finops の通知の宛先は同じアカウントの ops-notification の Topic で、この手順書の入口も、その Topic で見ているアカウントを確かめる。入口は、region を `ENV` の workload root（`env/<ENV>`）の provider の region から読む。その root が無い env では動かない。

## 2. 設定完了後の状態

- finops を配線するメンバーアカウントに、配線の前の時点で、anomaly monitor と anomaly subscription と予算が1つも無い。どれも、この後の finops の apply が作る

## 3. 手順

### 3.1 配線の前に、anomaly monitor と subscription と予算が無いことを確かめる

sandbox の apply は、昇格の Pull Request を開いた時点で走る。sandbox では、その Pull Request を開く前に行う。ほかのメンバーアカウントでは、そのデプロイブランチへの merge の前に行う。

1. 次の入口が、すべての項目を `✅`・`❌` で出す。1つでも NG なら NG で終わる

   ```sh
   make setup-finops-preflight-check PROFILE=<そのアカウントの読み取りの profile> ENV=<env>
   ```

   - 資格情報のアカウントに、その env の ops-notification の Topic が在ること。空の一覧はどのアカウントでも返るので、env の名前を持つ Topic で、見ているアカウントを確かめる。無ければ、anomaly と予算の一覧を読まずに NG で終わる
   - anomaly monitor が無いこと。メンバーアカウントの AWS managed monitor は1つまでで、在れば finops の monitor の作成が落ちる。手で作った custom monitor も、配線の前に知るべき残りとして数える
   - anomaly subscription が無いこと
   - 予算が無いこと。同じ名前の予算が在れば finops の予算の作成が落ちる。手で作った別の名前の予算も、配線の前に知るべき残りとして数える

   アカウントの確かめは、その env の名前の Topic が資格情報のアカウントに在ることまでである。同じ project と env の名前の Topic を持つ別のアカウント（作り直す前の古いアカウントなど）の profile を渡した取り違えは、入口では見分けられない。

   入口は読み取りだけを行う。Topic の名前は、入口が `usecases/ops-notification` の Terraform から毎回読む。出力は件数と monitor の種類だけで、アカウントの ID・ARN・名前を出さない。予算の無いアカウントでは、aws CLI は予算の一覧を何も出力せずに終了コード 0 で終わる。入口は `--query` で一覧と続きの token の2つを取り出し、aws CLI が `null` で出す一覧（応答に無い field）を0件として読む。何も出力されなかったときは、0件にせず失敗にする。aws CLI は、知らない field だけの応答と JSON として読めない本文にも同じ `null` を出すので、入口はそれらを予算が無い応答から分けられない。

2. 見出しの行（`# env <env> のアカウントの…`）と項目の行が出ず、入口が `❌` で始まる診断の1行だけを出して終わったときは、確かめられていない。`ENV` に管理アカウント（`admin`）を渡したときは、診断が対象の外と述べる。workload root（`env/<ENV>`）の無い名前を渡したときは、入口は region を読めずに、その root の `backend.tf` が無いという診断で止まる。一覧を読めないか解釈できないときは、資格情報の期限、読み取りの権限（`sns:GetTopicAttributes`・`ce:GetAnomalyMonitors`・`ce:GetAnomalySubscriptions`・`budgets:ViewBudget`）、そのアカウントで Cost Explorer を使えることを見てから、1 をやり直す

3. NG なら配線しない。Topic の行が NG なら、profile が別のアカウントのものか、ops-notification がまだ apply されていない。monitor か subscription か予算の行が NG なら、何が作ったかを確かめ、消すか残すかを決めてから 1 をやり直す。finops は既存の monitor と subscription と予算を取り込まない
