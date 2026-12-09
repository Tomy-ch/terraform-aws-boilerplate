# security-tooling 手順書

## 1. 設定の概要

security のアカウントの GuardDuty の finding を、`ops-notification` の Slack の channel へ届ける経路を、人が確かめる（[`usecases/security-tooling/README.md`](../../usecases/security-tooling/README.md)、[security-tooling/ADR-0103](../../usecases/security-tooling/docs/adr/0103-guardduty-finding-notification.md)）。rule・dead-letter queue・鍵・alarm は、security の workload root を CI が apply して作る。人が行うのは、apply の後の確かめと、毎月の到達の確かめと、通知が届かなかったときの読み取りである。

| 実施者 | 担当 |
| --- | --- |
| security のアカウントを読める人（`read_only` の permission set） | 構成物の確認（3.1） |
| break-glass を使える人 | sample finding による到達の確かめ（3.2） |
| `terraform_plan` の permission set を持つ人 | dead-letter queue の message の読み取り（3.3） |

この手順書の make の入口は、region を security の workload root（`env/security`）の provider の region から読む。通知の経路は、その1リージョンにだけ在る。ほかのリージョンの finding は通知されない。

## 2. 設定完了後の状態

- security の provider の region に、rule `<project>-security-sec-guardduty` と、その dead-letter queue・鍵・配送の alarm 4つが在る
- sample finding を作ると、security の Slack の channel に1通届く
- 配送の alarm は、どれも ALARM でない

## 3. 手順

### 3.1 構成物を確かめる

security の workload root の apply の後と、通知が届かないと疑うときに行う。読み取りだけである。

```sh
make setup-security-tooling-notification-check PROFILE=<security の profile>
```

- dead-letter queue が在り、鍵 `alias/<project>-security-sec-guardduty-dlq` で暗号化され、その alias が有効な顧客管理の鍵を指すこと
- rule が default の event bus に ENABLED で在り、event pattern が GuardDuty の finding のすべてで、target が、queue と同じアカウントとリージョンの `ops-notification` の Topic の1つで、role と event の加工を持たず、dead-letter queue がその queue であること
- 配送の alarm 4つ（`-failed`・`-dlq-sent`・`-dlq-failed`・`-success-rate`）が在り、それぞれがこの rule の metric を見て（`-success-rate` は、式と、式の変数が指す metric も）、ALARM・OK・INSUFFICIENT_DATA の action がそれぞれその Topic の1件で、action が有効で、ALARM でないこと

見ないもの: 鍵の Key Policy と queue policy の中身（EventBridge が実際に書けるか）、alarm の閾値・周期・統計、Topic から先の配送。dead-letter queue が無いときは、target と alarm の宛先を名前だけで比べ、その行に、アカウントとリージョンを確かめていないと出す（queue が無いこと自体が `❌` になる）。

どれかが違えば `❌` を出して NG で終わる。合否に数えないものを2つ出す。

- dead-letter queue に入っている message の数。0 でなければ 3.3 で読む
- CloudWatch に在る rule の metric の名前。alarm が見る名前（`FailedInvocations`・`InvocationsSentToDlq`・`InvocationsFailedToBeSentToDlq`・`SuccessfulInvocationAttempts`・`InvocationAttempts`）と綴りを比べる。metric は値が出るまで一覧に現れないので、`InvocationsSentToDlq` と `InvocationsFailedToBeSentToDlq` は、配送に失敗した event が出るまで現れない。alarm が見る名前が一覧に無く、綴りだけが違う名前（例: `…ToDLQ`）が現れたら、その alarm は実物の metric を見ていない見込みである。alarm の metric の名前を直す変更を Pull Request で入れる。その変更は、Terraform の metric の名前と、この入口が持つ名前（`scripts/setup/sectool.go` の `findingCountMetrics`）の両方を直す

### 3.2 sample finding で到達を確かめる

経路を置いた直後に1回と、毎月の break-glass の試験（[`organization-baseline.md`](organization-baseline.md) の 3.6 の手順4）で行う。security のアカウントで sample finding を作れる人の主体は、break-glass の role だけである。使った日と目的を記録する。

```sh
make setup-security-tooling-sample-findings PROFILE=<security の break-glass の role の profile>
```

- profile は、break-glass の user の profile を `source_profile` に、security のアカウントの break-glass の role を `role_arn` に持つ（`organization-baseline.md` の 3.7 の手順2 と同じ形）
- 入口は、資格情報のアカウントが ACTIVE の `<project>-security` でなければ、作らずに止まる。主体の名前とアカウント ID の末尾を出し、project の名前の入力を求めてから、provider の region の detector に、型を1つだけ名指して作る
- コンソールの「Generate sample findings」は使わない。全部の型の sample finding を作り、そのすべてが通知される
- security の Slack の channel に、finding の通知が1通届くことを見る。届かなければ 3.1 を行い、alarm と dead-letter queue の message の数を読む
- 入口が確かめるのは、作成の要求が成功したことまでである。届いたことは、人が Slack で見る
- 入口は、資格情報の role が break-glass の role であることは確かめない。出した主体の名前を、打ち込みの前に人が見る

### 3.3 dead-letter queue の message を読む

alarm `<project>-security-sec-guardduty-dlq-sent` が鳴ったときと、3.1 が message の数を 0 でないと出したときに行う。message は、保持の 14 日が過ぎると消える。

```sh
make setup-security-tooling-dlq-read PROFILE=<security の terraform_plan の permission set の profile>
```

- 読めるのは、`env/security` が `dlq_reader_permission_set_name` に渡した permission set（`<project>-terraform-plan`）の role だけである。鍵の Key Policy が、その role にだけ SQS を経た復号を許す。profile は、`organization-baseline.md` の 3.12 の一時の profile の手順で作り、読み終えたら消す
- 入口は、message の数を出し、0 なら受け取らずに終わる。受け取れる message の数（`ApproximateNumberOfMessages`）を読めなければ、受け取らずに失敗で終わる。0 でなければ、project の名前の入力を求めてから、10 件まで受け取る
- **消さない。** 受け取った message は、visibility timeout（30 秒）のあいだ、ほかの受け取りから隠れる。続けて打つと、隠れている message は出ない
- 出すのは、queue に入った時刻、EventBridge が付けた失敗の理由（`ERROR_CODE`・`ERROR_MESSAGE` など）、finding の ID・型・event の時刻である。message から出す値は、表示できない文字を空白に替え、12 桁の数字を伏せ、300 文字で切って出す。finding の本文の全部は出さない。finding そのものは、GuardDuty に 90 日残る
- 送り直しの経路は無い。経路を直した後に、message の時刻から取りこぼした期間を読み、その期間の finding を GuardDuty のコンソールで見る

### 3.4 Config の aggregator を確かめる

security の workload root に aggregator を置いた apply の後と、集まっていないと疑うときに行う。読み取りだけである。

```sh
make setup-security-tooling-aggregator-check PROFILE=<security の profile>
```

- 資格情報が ACTIVE の `<project>-security` のものでなければ、aggregator を読まずに止まる
- provider の region に、aggregator `<project>-organization` がちょうど1つ在り、ほかの aggregator が無いこと
- その source が組織の1つで、すべてのリージョンを集め、Config に渡している role が、このアカウントの `<project>-security-sec-config-org` であること（ARN の全体を比べる）
- source の状態の行が1つ以上在り、どの行も `SUCCEEDED` であること。成功でない行は、リージョンと状態と error code を出す。英字と下線だけの1〜64文字の語と、リージョンの名前の形でない値は、出さずに印に替える
- Config の記録を置く env（`account-baseline` の宣言で、sandbox のほか）のアカウントごとに、resource が1件以上集まっていること。期待の env とリージョンは `account-baseline` の宣言から導き（リージョンは使うリージョンで、各 env の root の provider のリージョンと us-east-1。env によって違うか、root の provider のリージョンを読めなければ、aggregator を読まずに 2 で終わる）、env のアカウントの ID は、組織が共有する対応表から引く。記録を置く env が対応表に無いか、対応表が宣言に無い env を持つか、2つの env が同じアカウントに解ければ、aggregator を読まずに 2 で終わる
- アカウントごとの数にも、データの在る宣言のアカウントが現れること
- 宣言の外のアカウントのデータが無いこと。sandbox のデータは、行として出すだけである（由来は、この確認では判定しない）

どれかが違えば `❌` を出して NG で終わる。合否に数えないものを3つ出す。

- source の種類（`ORGANIZATION`・`ACCOUNT`）ごとの、状態の行の数。行の粒度は AWS が決める
- アカウント × リージョンの組のうち、resource の数が正の組の数。欠けた組は合否に使わない（resource が0件のリージョンを AWS がどう返すかは、確かめていない）
- 宣言の外のリージョンのデータが在るアカウント

見ないもの: role の信頼と inline policy の中身（Policy Test が plan で見る）、集まった構成の中身と鮮度、準拠の状態、リージョンごとの記録の状態（`account-baseline` の確かめが見る）。アカウントの ID は出さない。

aggregator を置いた直後は、まだ集まっていないことが在る。`❌` のときは、時間を置いて打ち直し、それでも `❌` なら、[`usecases/security-tooling/README.md`](../../usecases/security-tooling/README.md) の失敗の表を見る。role が7日を超えて無効だと、Config は組織のデータを消す。

## 4. 確かめていないこと

- aggregator の source の状態の行の粒度（組織に1つか、リージョンごとか）と、`SourceId` の中身。3.4 は、行の数を決め打ちにしない
- recorder の無いアカウント（sandbox）が、aggregator の状態や結果にどう現れるか
- aggregator を置いてから、データが集まるまでの時間

- break-glass の role でない主体が sample finding を作ろうとしたときに、AWS が拒むこと（security に割り当てる permission set は、GuardDuty の書き込みを持たない見込みである）

- EventBridge が、顧客管理の鍵の dead-letter queue へ実際に書けること。書けなければ、配送に失敗した event は queue に残らず、alarm `-dlq-failed` に依る
- 読み手の permission set の role が、実際に message を読めること（3.3 を、message が在るときに1回行うまで）
