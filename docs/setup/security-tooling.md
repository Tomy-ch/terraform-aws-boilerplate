# security-tooling 手順書

## 1. 設定の概要

security のアカウントの GuardDuty の finding を、`ops-notification` の Slack の channel へ届ける経路を、人が確かめる（[`usecases/security-tooling/README.md`](../../usecases/security-tooling/README.md)、[security-tooling/ADR-0103](../../usecases/security-tooling/docs/adr/0103-guardduty-finding-notification.md)）。rule・dead-letter queue・鍵・alarm は、security の workload root を CI が apply して作る。人が行うのは、apply の後の確かめと、毎月の到達の確かめと、通知が届かなかったときの読み取りである。

| 実施者 | 担当 |
| --- | --- |
| security のアカウントを読める人（`read_only` の permission set） | 構成物の確認（3.1） |
| break-glass を使える人 | sample finding による到達の確かめ（3.2） |
| `terraform_plan` の permission set を持つ人 | dead-letter queue の message の読み取り（3.3） |
| security のアカウントを読める人と、log-archive のアカウントを読める人 | finding の書き出し先の状態と、保管庫の object の確かめ（3.6） |
| security の break-glass を使える人と、管理アカウントを読める人 | 既に在るメンバーアカウントを Macie のメンバーに足す（3.7） |
| security のアカウントを読める人 | Macie の session・組織の設定・メンバーの状態・自動の機微データ検出の確かめ（3.8） |
| break-glass を使える人 | 使用の alarm が Slack まで届くことの確かめ（3.9） |
| security のアカウントを読める人 | IAM Access Analyzer の組織の外部アクセスの analyzer の確かめ（3.10） |

この手順書の make の入口は、region を security の workload root（`env/security`）の provider の region から読む。通知の経路は、その1リージョンにだけ在る。ほかのリージョンの finding は通知されない。

## 2. 設定完了後の状態

- security の provider の region に、rule `<project>-security-sec-guardduty` と、その dead-letter queue・鍵・配送の alarm 4つが在る
- sample finding を作ると、security の Slack の channel に1通届く
- 配送の alarm は、どれも ALARM でない
- 使うリージョンの finding の書き出し先が、GuardDuty の受けの Bucket へ書き出せている（`PUBLISHING`）
- 使うリージョンのそれぞれで、security の Macie の session が `ENABLED` で、委任管理者の組織の設定の `autoEnable` が `true` で、共有のアカウントの ID の一覧の security のほかのアカウントが Macie のメンバーとして `Enabled` で、自動の機微データ検出の `status` が `ENABLED`、メンバーへの自動の有効化（`autoEnableOrganizationMembers`）が `ALL` である（3.7・3.8）
- 使うリージョンのそれぞれに、IAM Access Analyzer の type が `ORGANIZATION` の analyzer が、宣言の名前 `<project>-organization-external` の1つだけ在り、状態が `ACTIVE` である（3.10）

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

### 3.5 使うリージョンの外の GuardDuty と Security Hub を止める

GuardDuty・Inspector・Security Hub の委任管理者の指定を使うリージョン（provider の region と us-east-1。repository-wide/ADR-0209 決定1・8）へ絞る変更（#1024）の昇格の apply の後に、1回だけ行う。指定を外したリージョンにも、security のアカウントの detector と hub は残るので、人が止める。次の2つの変更の昇格より前に行う。どちらも、Security の OU に付いた後は break-glass の role にも効く。

- `deny-detection-stop` を Security の OU へ広げる変更（GuardDuty と Security Hub を止める操作を拒む。security-tooling/ADR-0201）
- 使うリージョンの外への要求の拒否を Security の OU へ広げる変更（そのリージョンの読み取りから拒む。organization-baseline/ADR-0101 決定12）

この2つが入った後に、この節の入口が止まるのは次のとおりである。

- 止める入口（`retired-regions-disable`）の detector の削除と Security Hub の無効化は、`deny-detection-stop` が拒む
- 読み取り（`retired-regions-check` と、止める入口の読み直し）は、使うリージョンの外への要求の拒否が拒む
- v1.0.0 までは、security の break-glass の role はその例外なので（organization-baseline/ADR-0101 決定9 の但し書き）、この role の profile なら読み取りは通る <!-- v1.0.0 で削除: #141 -->

break-glass の role を使うので、使った日と目的を記録する。

```sh
make setup-security-tooling-retired-regions-disable PROFILE=<security の break-glass の role の profile>
```

- 入口は、資格情報のアカウントが ACTIVE の `<project>-security` でなければ、何も読まずに止まる。資格情報の role が break-glass の role であることは確かめない。出した主体の名前を、打ち込みの前に人が見る
- 使うリージョンの外のリージョン（`modules/default-regions` の既定のリージョンから、provider の region と us-east-1 を除いたもの）ごとに、detector と、その finding の数と、Security Hub が有効かを読んで出す。1つでも読めなければ、何も書かずに止まる。どこにも detector も hub も無ければ、打ち込みも書き込みもせずに通る
- project の名前の入力を求めてから、detector を消す直前にその finding の数を読み直し、0 件のときだけ消す（finding と設定は戻せない。GuardDuty User Guide）。有効な hub は無効にする。**消すのは、確認の前に finding が 0 件だった detector だけで、読み直して 1 件以上か、読み直せなければ消さずに `❌` を出す。** 確認の前に finding の在った detector は、後で 0 件と読めても消さない。 その finding を GuardDuty のコンソールで読んでから、消すかを決める。読み直してから消すまでの間に出た finding は防げない
- 書き込みが拒まれたリージョンは `❌` を出して、ほかのリージョンへ進む。最後に、止めたリージョンを読み直し、残っていれば `❌` を出す。すべて `✅` になるまで打ち直してよい
- **finding の在る detector が `❌` で残ったとき。** 入口はその detector を消さないので、3.5 は終わらない。所有者は、そのリージョンの GuardDuty のコンソールで finding を読む。使うリージョンの外では資源も活動も無いはずなので、finding は sample finding か、使うリージョンの外での活動の跡である。活動の跡なら、消す前にインシデントとして扱い、finding を書き出して残す（消すと戻らない）。残す要が無いと決めたら、そのリージョンのコンソールの Settings から GuardDuty を無効にする（入口は finding の在る detector を消さないので、ここだけは人がコンソールで行う）。その後、読み取りだけの入口で `✅` になったことを確かめる
- 読み取りだけで状態を見るときは、次の入口を使う

```sh
make setup-security-tooling-retired-regions-check PROFILE=<security の profile>
```

### 3.6 GuardDuty の finding の書き出し先を確かめる

security の workload root へ finding の書き出し先を当てる昇格の apply の後と、alarm や監査の前に、security のアカウントの資格情報で行う（security-tooling/ADR-0104）。書き出し先を当てる前に、log-archive の workload root に GuardDuty の受けの Bucket と folder が在ることを、log-archive の read-only の profile で確かめておく（どちらも 404 でなく読めること）。受けの Bucket の Bucket Policy（`aws s3api get-bucket-policy`）に、GuardDuty の Allow の `AWSGuardDutyGetBucketLocation`・`AWSGuardDutyWrite` の2文が在り、`AWSGuardDutyGetBucketLocation` の Resource が受けの Bucket の ARN、`AWSGuardDutyWrite` の Resource がその ARN に `/*` を付けた値であることと、複製のルール（`aws s3api get-bucket-replication`）の filter の prefix が `AWSLogs/<security のアカウント>/GuardDuty/` であることも読む（audit-evidence/ADR-0102 決定2、ADR-0106 決定3）。書き出し先の作成を再試行した後は、成否にかかわらず、log-archive の read-only の profile で、受けの Bucket の key がちょうど `AWSLogs/` の object の版（`aws s3api list-object-versions`）の数と各版の大きさを記録する。版が無ければ0件と記録する（audit-evidence/ADR-0106 の検証方法）。

```sh
aws s3api head-object --profile <log-archive の read-only の profile> --bucket <project>-log-archive-audit-gd-<log-archive のアカウント>-<region>-an --key AWSLogs/<security のアカウント>/GuardDuty/<region>/
aws s3api head-object --profile <log-archive の read-only の profile> --bucket <project>-log-archive-audit-gd-<log-archive のアカウント>-<region>-an --key AWSLogs/<security のアカウント>/GuardDuty/us-east-1/
```

```sh
make setup-security-tooling-export-check PROFILE=<security の profile>
```

- 入口は、資格情報のアカウントが ACTIVE の `<project>-security` でなければ、何も読まずに止まる
- 組織の読み取りと、管理アカウントが共有するアカウントの ID の一覧から log-archive のアカウントの ID を読み、GuardDuty の受けの Bucket の ARN（`<project>-log-archive-audit-gd-<log-archive のアカウント>-<provider の region>-an`）を組む。一覧に log-archive が無ければ、書き出し先を読まずに止まる
- 使うリージョン（provider の region と us-east-1）ごとに、detector と書き出し先がちょうど1つずつ在り、書き出し先の状態が `PUBLISHING` で、宛先がその受けの Bucket の ARN と一致することを読む。外れたリージョンは `❌` で、宛先と状態と、書き出せなくなった時刻を出す
- 状態が `PUBLISHING` でも、保管庫に object が届いたことにはならない。書き出し先を置いた（作り直した）時刻より後に生まれたか更新された finding が出た後に、log-archive のアカウントの資格情報で、GuardDuty の受けの Bucket のアクセスログ（Log Group `<project>-log-archive-audit-access-log`）で GuardDuty の主体の `REST.PUT.OBJECT` が 200 であることと、その要求の key と同じ key の、その要求の時刻より後に作られた replica が保管庫に在ること（`aws s3api head-object` の `ReplicationStatus` が `REPLICA` で、`LastModified` が要求の時刻より後）を人が読む。同じ key の版が複数在って今回の要求と版を対応づけられなければ、配送は未確認とする。それより前の object は、いまの書き出し先からの配送の証拠にならない。finding が無い間は object も無いので、配送は未確認と記録する（sample finding は作らない。保管庫の既定の保持の間、消せないため）
- 状態が `UNABLE_TO_PUBLISH_FIX_DESTINATION_PROPERTY` のときは、GuardDuty の受けの Bucket のアクセスログで GuardDuty の主体の要求の status を読み、受けの Bucket の Bucket Policy と証跡の鍵の Key Policy に、そのリージョンの detector の ARN が在るか（log-archive の `writers.guardduty`）を確かめる。保管庫の Bucket Policy は変えない
- 受けの Bucket に object が在って保管庫に replica が無ければ、受けの Bucket の object の複製の状態（`aws s3api head-object` の `ReplicationStatus`）を読む。`PENDING` なら複製を待つ（多くは15分以内）。`FAILED` なら複製の失敗で、`make setup-audit-evidence-guardduty-replication-retry` で運ぶ（[audit-evidence の手順書](audit-evidence.md) の 4）

### 3.7 既に在るメンバーアカウントを Macie のメンバーに足す

security の workload root へ Macie を当てる昇格の apply の後に、1回行う（security-tooling/ADR-0403）。組織の設定の `autoEnable` は、組織に新しく加わるアカウントだけを有効にし、既に在るアカウントはメンバーにしない（Macie User Guide）。Terraform はメンバーを持たない（[security-tooling の README](../../usecases/security-tooling/README.md#macie-のメンバーを入口で足す理由)）。

前提:

- 管理アカウントの identity root で、使うリージョンのそれぞれに Macie の委任管理者を security に指定し、その昇格の apply が終わっている
- security の workload root の、Macie の組織の設定と session の取り込みの昇格の apply が終わっている（入口は、使うリージョンのそれぞれで組織の設定の `autoEnable` が `true` であることを読み、そうでなければ書かずに止まる）

```sh
make setup-security-tooling-macie-members PROFILE=<security の break-glass の role の profile> ORG_PROFILE=<管理アカウントの profile>
```

- 入口は、`PROFILE` の資格情報のアカウントが ACTIVE の `<project>-security` でなければ、何も読まずに止まる。主体とアカウントを出す。資格情報のアカウントの ID が、共有のアカウントの ID の一覧の security の ID と違っても止まる
- `ORG_PROFILE` の資格情報が組織の管理アカウントのもので、partition が `aws` でなければ止まる
- 足す相手は、管理アカウントが共有するアカウントの ID の一覧の、security のほかのすべてのアカウントと、`usecases/security-tooling` の Macie の module の宣言から読む使うリージョンの組である。相手もリージョンも、打ち込みでは受けない
- メールは、管理アカウントの資格情報で組織のアカウントの一覧から読む。相手が一覧に無いか、名前が `<project>-<env>` でないか、ACTIVE でないか、メールが無ければ止まる。メールは画面にも引数にも出さず、所有者だけが読める一時ファイルで aws へ渡し、起動の後に消す
- リージョンごとに、Macie の委任管理者がちょうど ENABLED の security であること（管理アカウントの資格情報）と、security の Macie の session が `ENABLED` で、組織の設定の `autoEnable` が `true` であることを読む。崩れているか読めなければ書かずに止まる
- メンバーの一覧（関係の無くなったものを含む）を読み、組ごとに `済み`（`Enabled`）と `足す`（一覧に無い）を出す。期待する相手がほかの状態（`Paused`・`Removed`・`Invited` など）か、宣言の外のアカウントが関係の終わった状態（`Removed`・`Resigned`・`EmailVerificationFailed`）のほかなら `❌` を出し、何も書かずに止まる。関係の終わった宣言の外のアカウントは `判定しない:` の行に出す。その状態を読んでから、どうするかを決める
- すべて `Enabled` なら、何も書かずに `✅` で終わる。足すものが在れば、project の名前の打ち込みを受けてから、`足す` の組だけを `CreateMember` で足す（招待はしない）。書き込みの操作はこれだけである
- 足し終えたら、すべての組を読み直し、`Enabled` でない組を `❌` で出す
- 途中で失敗したら、そこで止め、足した組と `残り:` の組を出す。打ち直すと、読み取りからやり直し、足した組は `済み` になる
- 足したメンバーを外す入口は無い。`DisassociateMember`・`DeleteMember` は `deny-detection-stop` が拒む（security-tooling/ADR-0201）

### 3.8 Macie を確かめる

3.7 の後と、監査の前に、security のアカウントの資格情報で行う（security-tooling/ADR-0403）。読み取りだけである。

```sh
make setup-security-tooling-macie-check PROFILE=<security の profile>
```

- 入口は、資格情報のアカウントが ACTIVE の `<project>-security` でなければ、何も読まずに止まる
- 組織の読み取りと、管理アカウントが共有するアカウントの ID の一覧から、security のほかのアカウントを Macie のメンバーとして期待する。資格情報のアカウントの ID が一覧の security の ID と違えば、Macie を読まずに止まる。一覧に security のほかのアカウントが無ければ、Macie を読まずに止まる
- 使うリージョン（provider の region と us-east-1）は、`usecases/security-tooling` の Macie の module の宣言から読む。宣言が読めなければ、Macie を読まずに止まる
- 使うリージョンごとに、security の Macie の session が `ENABLED` で、組織の設定の `autoEnable` が `true` で、期待するメンバーのそれぞれの関係の状態が `Enabled` であることを読む。外れた項目と、読めなかった項目は `❌` で、ほかの項目とリージョンへ進む。メンバーの行の `❌` には、3.7 の入口を添える
- 使うリージョンごとに、自動の機微データ検出の `status` が `ENABLED` で、メンバーへの自動の有効化（`autoEnableOrganizationMembers`）が `ALL` であることも読む（security-tooling/ADR-0403 決定8）。`ALL` の間はメンバーごとの状態を変えられないので、メンバーまで有効であることをこの行で見る。外れた値と、読めなかった設定は `❌` になる

### 3.9 使用の alarm が Slack まで届くことを確かめる

security の workload root を置いた後に1回、security のアカウントの break-glass の role の資格情報で行う（security-tooling/ADR-0102、ADR-0001 決定6 の昇格の条件）。使った日と目的を記録する。

```sh
make setup-security-tooling-alarm-notify PROFILE=<security の break-glass の role の profile>
```

- profile は 3.2 と同じ形である。入口は、資格情報の role が break-glass の role であることは確かめない。出した主体の名前を、打ち込みの前に人が見る
- alarm の名前は、`usecases/security-tooling` の Log Group の名前と、`internal/trail-log-group` の metric filter の種類（`locals` の `patterns` の key）から組む。名前の配線（module に渡す名前、metric filter と alarm の `for_each` と名前）が決めた形でなければ、CloudWatch の alarm を読まずに、状態も書き換えずに止まる。既定は宣言の先頭の種類（`root-usage`）で、`KIND=<種類>` で別の種類を選べる。5つの alarm は同じ Topic を宛先に持つので、1つで経路を確かめられる
- break-glass の role を引き受けると、その事象で `break-glass-assume-role` などの alarm が鳴りうる。鳴っている alarm は選ばない
- 入口は、資格情報のアカウントが ACTIVE の `<project>-security` でなければ、書かずに止まる。その alarm が無いか、provider の region に無いか、`OK` でないか、action が無効か、ALARM・OK・INSUFFICIENT_DATA の宛先のどれかが同じアカウントの security の `ops-notification` の Topic の1件でなければ、書かずに止まる。`ALARM` なら、実際の事象かもしれないので、先に CloudTrail で読む
- 主体の名前とアカウント ID の末尾を出し、project の名前の入力を求める。打ち込みの後にもう一度同じ形を確かめ、alarm の ARN が打ち込みの前と同じであることを確かめてから、その alarm の状態を `ALARM` にする（`set-alarm-state`）。security の Slack の channel に、選んだ alarm の名前の ALARM の通知が1通届くことを見る。同じ channel には、ほかの使用の alarm の通知も届きうるので、名前で見分ける
- 手で変えた状態は、次の評価で metric の値から決め直される。事象が無ければ `OK` に戻るが、事象が続けば `ALARM` のままになる。入口は、書いてから alarm の1回の評価の長さ（宣言の `period` × `evaluation_periods`）の5倍の期限まで、15秒ごとに状態を読み直す。書く直前より状態の時刻が新しい `OK` が期限までに読めれば `✅` を出す。そのとき、選んだ alarm の名前の OK の通知も1通届くことを見る。期限までに読めなければ、状態を出して NG で終わる
- 入口が確かめるのは、書き換えの要求が成功したことと、`OK` に戻ったことまでである。届いたことは、人が Slack で見る。事象に filter が当たることは、毎月の break-glass の試験（[`organization-baseline.md`](organization-baseline.md) の 3.6）で確かめる

### 3.10 IAM Access Analyzer の組織の analyzer を確かめる

security の workload root の apply の後と、監査の前に、security のアカウントの資格情報で行う（[security-tooling/ADR-0303](../../usecases/security-tooling/docs/adr/0303-organization-access-analyzer.md)）。読み取りだけである。

```sh
make setup-security-tooling-access-analyzer-check PROFILE=<security の profile>
```

- 入口は、資格情報のアカウントが ACTIVE の `<project>-security` でなければ、何も読まずに止まる
- analyzer の名前と使うリージョン（provider の region と us-east-1）は、`usecases/security-tooling` の analyzer の module の宣言から読む。宣言が読めないか、type が `ORGANIZATION` の literal でないか、リージョンの集合が使うリージョン（`used_by_partition`）でなければ、analyzer の一覧を読まずに止まる。使うリージョンの外は読まない
- 使うリージョンごとに、type が `ORGANIZATION` の analyzer の一覧を読み、ちょうど1つで、名前が宣言の名前で、type が `ORGANIZATION` で、状態が `ACTIVE` であることを見る。0件・2件以上・名前の違い・type の違い・`ACTIVE` でない状態と、読めなかった一覧は `❌` で、ほかのリージョンへ進む。宣言の外の analyzer の名前は出さない。状態が `ACTIVE` でなければ、`statusReason` の code を添える
- `DISABLED` は、委任管理者の指定か信頼アクセスが外れたときに現れる（IAM User Guide）。`make setup-organization-baseline-delegated-admin-check`・`-service-access-check` で、管理アカウントの側を確かめる。`FAILED` は、メンバーアカウントの service-linked role を作れなかったときに現れる（IAM Access Analyzer API Reference）

## 4. 確かめていないこと

- 組織の analyzer が、メンバーアカウントの資源の外部アクセスを実際に finding にすること。3.10 は analyzer の状態だけを見る

- aggregator の source の状態の行の粒度（組織に1つか、リージョンごとか）と、`SourceId` の中身。3.4 は、行の数を決め打ちにしない
- recorder の無いアカウント（sandbox）が、aggregator の状態や結果にどう現れるか
- aggregator を置いてから、データが集まるまでの時間

- break-glass の role でない主体が sample finding を作ろうとしたときに、AWS が拒むこと（security に割り当てる permission set は、GuardDuty の書き込みを持たない見込みである）
- break-glass の role でない主体が alarm の状態を書き換えようとしたときに、AWS が拒むこと（security に割り当てる permission set は、`cloudwatch:SetAlarmState` を持たない見込みである）
- 3.9 の期限（1回の評価の長さの5倍）の中で、書き換えた状態が `OK` に戻ること。3.9 を実際に1回行うまで分からない

- EventBridge が、顧客管理の鍵の dead-letter queue へ実際に書けること。書けなければ、配送に失敗した event は queue に残らず、alarm `-dlq-failed` に依る
- 読み手の permission set の role が、実際に message を読めること（3.3 を、message が在るときに1回行うまで）

- 委任管理者の指定を外したリージョンで、security の detector と hub が残ること、Security Hub を指定の解除の後に無効にできること。Security Hub が有効でないリージョンの `describe-hub` が error code `InvalidAccessException` を返すこと（3.5 の入口はこの code とちょうど一致する失敗だけを「有効でない」と読む。違う code なら読み取りの失敗として止まる）
- GuardDuty が、folder の在る GuardDuty の受けの Bucket へ finding を書けること。3.6 が状態と、最初の finding の後のアクセスログと replica を読むまで分からない
- 書き出し先の作成のときに、GuardDuty が呼び手の資格情報で受けの Bucket を確かめるか。security の CI の role は受けの Bucket への `s3:GetBucketLocation`・`s3:PutObject` を持つが、受けの Bucket の Bucket Policy はその role を許さないので、確かめるならその要求は拒まれる（作成の結果への影響は未確認）
- `get-findings-statistics` の `COUNT_BY_SEVERITY` が、archived の finding を数えるか（数えなければ、archived の finding だけを持つ detector を 0 件と読んで消す）
