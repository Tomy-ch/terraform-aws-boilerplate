# ADR-0103: GuardDuty の finding を、provider の region の1リージョンで、`ops-notification` の Topic へ送る

- Status: Accepted
- Date: 2026-12-08
- Scope: security-tooling
- Related: repository-wide/ADR-0102, repository-wide/ADR-0207, repository-wide/ADR-0209, repository-wide/ADR-0301, repository-wide/ADR-0401, ops-notification/ADR-0101, organization-baseline/ADR-0202, organization-baseline/ADR-0204, security-tooling/ADR-0001, security-tooling/ADR-0102, security-tooling/ADR-0201, deployment-identity/ADR-0201

## Context

GuardDuty の finding は、リージョンごとに生まれる。委任管理者のアカウントの EventBridge の default の event bus には、そのリージョンの、メンバーのアカウントの finding の event も出る（GuardDuty User Guide「Processing GuardDuty findings with Amazon EventBridge」）。finding は GuardDuty に 90 日残る（同）。

GuardDuty User Guide「Getting started with GuardDuty」は、finding の通知の設定を手順に含め、"any of the configuration procedures you follow on this page must be repeated in each Region that you want to monitor with GuardDuty" と書く。GuardDuty の委任管理者は、使うリージョン（provider の region と us-east-1）で security のアカウントに指定している（repository-wide/ADR-0209 (default-regions-for-regional-controls)）。GuardDuty の有効化そのものは、この ADR は決めない。

通知の経路をリージョンごとに置くには、制約が在る。CloudWatch の alarm は別のリージョンの metric を見られない。EventBridge の dead-letter queue は、rule と同じリージョンの標準の queue に限る（EventBridge User Guide「Using dead-letter queues to process undelivered events」）。provider の region のほかのリージョンに通知を置くには、リージョンをまたぐ転送か、リージョンごとの Topic が要り、どちらも、経路そのものの故障を知らせる仕組みをリージョンごとに伴う。

このリポジトリが業務の workload を置くリージョンは、provider の region である。us-east-1 には `ops-notification` の通知の Topic などが在るが、業務の workload を us-east-1 に置く env は無い。

SCP `deny-detection-stop` は、通知の rule・alarm・dead-letter queue と、その鍵と alias の変更の Action を、security の CI の apply のほか（dead-letter queue の文は、`sts:AssumeRoot` の root のセッションも除く）に拒む文を持つ（security-tooling/ADR-0201 (detection-stop-denied-by-scp)）。

この ADR は、どのリージョンの finding を、どの経路で通知し、経路の故障を何で知るかを決める。

## Decision

1. provider の region の default の event bus に、rule を1つ置く。ほかのリージョンには置かない。event pattern は GuardDuty の finding のすべて（`source` が `aws.guardduty`、`detail-type` が `GuardDuty Finding`）で、severity で絞らず、入力にもしない。絞ると、絞った severity の finding は、この経路では通知されない（独自判断。repository-wide/ADR-0207 (default-value-policy) 決定3・4）。
2. rule の target は、同じリージョンの `ops-notification` の Topic 1つとし、event を加工せずに送る（input transformer を置かない）。送り手は EventBridge の service principal で、role を使わない（ops-notification/ADR-0101 (fixed-publishers)）。再試行は、既定の値（event の最長の経過 86,400 秒、再試行の上限 185 回）を明示して置く。
3. target に dead-letter queue を置く。標準の queue とし、名前は `<project>-security-sec-guardduty-dlq` とする。queue policy の Allow は、この rule の ARN を要求元とする EventBridge の `sqs:SendMessage` の1つとし、TLS でない要求を Deny する。保持期間は 14 日（上限）とする。深さの alarm を置かないので長く残しても誤報は増えず、人が読むまでの猶予が連休を挟んでも残る（独自判断）。
4. dead-letter queue を、顧客管理の鍵で暗号化する。鍵は `modules/kms` で作り、alias は `alias/<project>-security-sec-guardduty-dlq` とする。queue は鍵を alias の名前で指す（鍵の ARN は作成の plan で決まらず、Policy Test が値で見られない。alias の付け替えは、SCP `deny-detection-stop` が security の CI の apply のほかに拒む）。Key Policy は、アカウントへの管理の委任と、次の文だけを持つ。
   - EventBridge に `kms:Decrypt`・`kms:GenerateDataKey`。文は2つで、1つは要求のアカウント（`aws:SourceAccount`）がこのアカウントであることを、もう1つは要求元（`aws:SourceArn`）がこの rule か dead-letter queue の ARN であることを条件にする。どちらかに当たれば通る。EventBridge がどちらのキーを載せるかは、公式の文書で決まらない
   - 入力 `dlq_reader_permission_set_name` を渡したとき、その IAM Identity Center の permission set の role に、SQS を経た `kms:Decrypt`。暗号操作を IAM policy で与えない（repository-wide/ADR-0301 (least-privilege-policy) 決定12）。渡さなければ、この構成は人に復号の権限を与えない
5. 配送を rule の単位で監視する。namespace `AWS/Events`、dimension `RuleName` の metric で、次の4つの alarm を置く。周期は 300 秒、評価は 1 回、欠測は `notBreaching`、ALARM・OK・INSUFFICIENT_DATA の action は同じ Topic とする（値は独自判断）。
   - `-failed`: `FailedInvocations` の合計が 1 以上
   - `-dlq-sent`: `InvocationsSentToDlq` の合計が 1 以上。dead-letter queue に入ったことは、queue の深さではなく、これで知らせる。入った message は消さないので、深さの alarm は1通で鳴り続け、2通目を知らせない
   - `-dlq-failed`: `InvocationsFailedToBeSentToDlq` の合計が 1 以上
   - `-success-rate`: 配送の試行のうち成功した割合（`100 * SuccessfulInvocationAttempts / InvocationAttempts`。どちらも合計）が 100 未満。再試行で後から成功した失敗も、その周期の点が比べられれば拾う
6. dead-letter queue の message を人が読む入口を置く（`make setup-security-tooling-dlq-read`）。入口は `sqs:ReceiveMessage` だけを打ち、消さない。**送り直しの経路は持たない。** 公式の頁が挙げる送り直しの手は、どちらも message を消す。SCP `deny-detection-stop` は message の削除・消去・移動の Action を拒む文を持ち、CI の role にもその Action を与えない（deployment-identity/ADR-0201 (enumerated-permissions) 決定13）。経路を直した後は、message の時刻から取りこぼした期間を読み、その期間の finding を GuardDuty で見る。
7. 経路が Slack まで届くことは、人が、security の break-glass の role から sample finding を打って確かめる（`make setup-security-tooling-sample-findings`）。この手順が使う主体は、security の break-glass の role である。Identity Center の permission set のうち security に割り当てるものの managed policy は `ReadOnlyAccess`・`Billing`・`AWSSupportAccess` で（organization-baseline/ADR-0204 (identity-center-permission-sets) 決定1）、break-glass の role は `AdministratorAccess` を持つ（organization-baseline/ADR-0202 (member-break-glass-via-stacksets) 決定4）。この確かめを、毎月の break-glass の試験（`docs/setup/organization-baseline.md` 3.6）に重ねる。試験で切り替えるメンバーを security にし、その role の profile で入口を打つ。GuardDuty の detector が無い間は、確かめは行えない。CI の role に `guardduty:CreateSampleFindings` を与えない。
8. 名前は security-tooling/ADR-0201 (detection-stop-denied-by-scp) 決定1 の表の名前と接頭辞に置く。

## 公式推奨からの逸脱

repository-wide/ADR-0207 (default-value-policy) 決定11 の記録。

- 外れる公式推奨: GuardDuty User Guide「Getting started with GuardDuty」が、finding の通知の設定を手順に含め、その頁の手順を、見張るリージョンごとに繰り返すと書くこと。通知は provider の region にだけ置く。外れるのは、委任管理者を指定している使うリージョンのうち、provider の region でない us-east-1 である（provider の region が us-east-1 なら、外れるリージョンは無い）
- 外れる理由: us-east-1 は、global のサービスの要求が向かうので使うリージョンに入れたリージョンで、このリポジトリが業務の workload を置くリージョンではない。費用の掛かる検知は使うリージョンに置く（repository-wide/ADR-0209 (default-regions-for-regional-controls) 決定1）。通知の経路は、それと別に、要るかで判断した。使うリージョンの外では GuardDuty を有効にしない（同 決定1・9）
- ユースケース上の制約: 通知の経路をほかのリージョンに置くには、リージョンをまたぐ転送か、リージョンごとの Topic が要り、どちらも、経路そのものの故障を知らせる仕組みを伴う（Context）。us-east-1 の Topic は、EventBridge を送り手に持たない（ops-notification/ADR-0101 (fixed-publishers) 決定1）
- 影響
  - security: provider の region が us-east-1 でないとき、us-east-1 で出た finding は、通知されない。委任管理者のアカウントの us-east-1 の GuardDuty に 90 日残り、人がそのリージョンを開いたときにだけ分かる
  - availability: provider の region が us-east-1 でないとき、通知は、us-east-1 では使えない。provider の region の通知も、alarm の通知も、同じ1つの Topic に依る
  - cost: provider の region が us-east-1 でないとき、us-east-1 の rule・queue・鍵・alarm と、転送か Topic の分が減る（額は確かめていない）
- 代替案: 「検討した代替案」の案A・案B・案C
- 見直し条件: 末尾の「見直し条件」の節

## 検討した代替案

通知を置くリージョンの範囲について、3つを比べた。dead-letter queue の暗号化と、実環境テストの範囲は、範囲と独立の選択なので、下に分けて書く。

### 案A: 使うリージョンの us-east-1 から provider の region の bus へ転送する

各リージョンに rule と、転送の role を置く。転送の切断を知らせる仕組みが要る。alarm は別のリージョンの metric を見られないので、リージョンごとに alarm と通知先を置くか、心拍を provider の region で数える。

### 案B: 使うリージョンのそれぞれに Topic を置く

`ops-notification` の Topic と鍵を使うリージョンに置き、各リージョンの rule がその Topic へ送る。Chatbot の構成をリージョンごとに要るかは確かめていない。

### 案C: us-east-1 にも置く

`ops-notification` の us-east-1 の Topic の送り手に EventBridge を足す変更（ops-notification/ADR-0101 (fixed-publishers) の変更）と、us-east-1 の rule・queue・鍵・alarm の組を伴う。global のサービスに由来する finding が us-east-1 で生成されることは、確かめていない。

### 評価

| 観点 | 採用案 | 案A | 案B | 案C |
| --- | --- | --- | --- | --- |
| Security | provider の region のほかの finding が通知されない | すべてのリージョンを通知する。転送の role（IAM）が増える | すべてのリージョンを通知する | provider の region と us-east-1 のほかの finding が通知されない |
| Testability | 1組を mock の plan で固定する | 転送と、その切断の検知を、リージョンをまたいで確かめる手段が要る | 使うリージョンの組が同じ形であることを固定する | 2組。us-east-1 の組は別の module になる |
| Contract Clarity | 入力は Topic と、読み手の permission set | 同じ。転送の role の boundary が要る | `ops-notification` の公開契約が変わる | `ops-notification` の公開契約が変わる |
| Scope Control | security-tooling と、security の CI の role の権限（入っている）と、Policy Test の例外（入っている） | 加えて、転送の role と、CI の role の IAM の書き込みの権限と boundary | `ops-notification` に及ぶ | `ops-notification` と、us-east-1 の分の CI の role の権限に及ぶ |
| 公式推奨との関係 | provider の region のほかで外れる | 沿う | 沿う | provider の region と us-east-1 のほかで外れる |

### dead-letter queue の暗号化

SQS の管理の鍵を使う形は、鍵の資源が要らず、人が読むのに鍵の権限が要らない。復号を、queue を読む IAM の権限と別に絞れない。SQS の管理の鍵の queue に EventBridge が書けることを述べる文は見つかっていない。顧客管理の鍵を採った。

### 実環境テストの範囲

複製の経路に試しの finding を流して配送まで見る形は、常駐の detector に試しの finding を書かせ、本物の通知へ流れうる操作を、定期の CI の合否に使うことになる。複製は、作成・在ること・drift 0・配線の読み取り・破棄・残存の照合までを見て、配送を見ない。配送は、人の毎月の確かめ（決定7）が見る。複製の fixture は `internal/finding-notification` だけを呼び（repository-wide/ADR-0102 (use-case-centric-scope) 決定12 のただし書き。security-tooling は Macie の型の `singletons` の持ち主である）、通知先の Topic とその鍵、dead-letter queue の鍵と alias を前提の resource として持つ。

## 意図的に捨てるもの

- us-east-1（provider の region でないとき）の finding の通知
- リージョンをまたぐ転送、転送の role、経路の心拍
- dead-letter queue の message の送り直し
- 配送が働くことの、CI による繰り返しの確かめ（検証方法。複製の実環境テストは、作成・配線・破棄までを見る）

## 保証範囲

- 保証すること（最後の項のほかは、reference と env の plan の上の保証である。Unit Test と Policy Test）
  - rule・target・dead-letter queue が1つずつで、rule が default の event bus に在り、event pattern が決定1 の形であること
  - target が、同じリージョン・同じアカウントの Topic 1つを向き、role と input transformer を持たず、dead-letter queue がこの queue の ARN であること
  - queue が標準で、保持期間が 14 日で、鍵を alias の名前で指すこと。queue policy の Allow が決定3 の1つで、TLS でない要求の Deny を持つこと
  - Key Policy の文が決定4 のとおりで、読み手の文が、入力を渡したときにだけ在ること
  - alarm が4つで、metric・式・閾値・周期・評価・欠測・action が決定5 のとおりであること
  - 名前が、security-tooling/ADR-0201 (detection-stop-denied-by-scp) 決定1 の表の名前と接頭辞に入ること（Unit Test が名前を固定する。SCP の側の名前は、organization-baseline の `PLAN-ORG-12` が見る。2つの対応は、名前の文字列の一致である）
  - sandbox の複製で、経路の作成・drift 0・破棄が実際の Provider と AWS の API で通り、破棄の後の残りが2つの鍵の削除の待ちだけであること。複製の配線が、検証方法の実環境テストの項に挙げた形であること（rule の状態と event pattern、target が1つで複製の Topic と dead-letter queue と再試行の値を持つこと、queue の鍵の alias とその参照先と queue policy、Topic の鍵、4つの alarm の3つの action）。queue の保持期間と visibility timeout、alarm の metric・式・閾値・周期・評価・欠測は、上の Unit Test と Policy Test の保証であり、複製は読まない（実環境テスト。security の実体の保証ではない）
- 保証しないこと
  - GuardDuty が有効であること。この ADR は有効化を決めず、detector が無ければ rule に当たる event は無い
  - provider の region のほかのリージョンの finding の通知（公式推奨からの逸脱）。global のサービスに由来する finding が provider の region で生成されること
  - **EventBridge が、顧客管理の鍵の dead-letter queue へ書けること。** EventBridge がその要求に、Key Policy の条件に当たる値を載せることは、確かめていない。当たらなければ、配送に失敗した event は queue に残らない。知らせは `-dlq-failed` の alarm に依り、その alarm は次の2項に依る。event が残らず、人にも知らされない場合が在りうる。確かめる手段を持たない
  - dead-letter queue の2つの metric の名前の綴り。公式の頁の間で `Dlq` と `DLQ` が食い違う。誤っていれば、その alarm は欠測のまま鳴らない。event が dead-letter queue へ送られるまで、実物の名前は分からない
  - alarm の通知が人に届くこと。alarm は、finding と同じ Topic へ送る。Topic・その鍵・購読が壊れたときは、alarm も同じ経路を失う
  - Topic が publish を受け取った後の配送（Chatbot の購読、描画、Slack）。この区間の失敗は dead-letter queue に残らず、配送の alarm にも出ない
  - SCP が、実環境で dead-letter queue・鍵・alias への要求を拒むこと（security-tooling/ADR-0201 (detection-stop-denied-by-scp) の「保証しないこと」）。queue policy の Allow のほかの経路（同じアカウントの IAM の Allow）で queue に書けないこと
  - 経路が壊れていた間の通知が、直った後に送り直されること
  - dead-letter queue の message が、保持期間が切れるまで残ること（CI の apply の role は queue を消せる。`sts:AssumeRoot` の root のセッションは SCP の例外である）。人が保持期間の内に読むこと
  - 読み手の permission set の role が、実環境で message を読めること（人の確かめだけが見る）。読み手の pattern は、名前が `<名前>_` で始まる別の permission set の role にも当たる（`modules/kms` の README）
  - 通知がちょうど1回届くこと。後続の発生の通知の速さ。抑止の規則で自動 archive された finding（EventBridge に出ない）。メンバーのアカウントの finding が通知されること（人の確かめは security 自身の sample finding である）
  - `-success-rate` が、失敗の在った周期に必ず鳴ること、finding の無い周期に鳴らないこと
  - 新しい環境で、検知の有効化より先に通知が置かれていること
  - 複製が写した前提（通知先の Topic の Topic Policy と鍵の Key Policy、dead-letter queue の鍵の Key Policy）と、security の実体の差。写しが `modules/sns`・`modules/kms` に同じ入力を渡したときの文書と同じことは mock の test が見るが、実体（`ops-notification` の Topic は送り手が4つで心拍の role の文を持ち、dead-letter queue の鍵は読み手の permission set の文を持ちうる）とは比べない
  - 実環境テストが Release の契機で走ること（repository-wide/ADR-0401 (testing-policy) 決定8。検証の job は schedule と手動の起動だけで走る。#816）

## 検証方法

- 決定ごとの検査

  | 決定 | Unit Test（`terraform test`、mock の plan） | Policy Test（reference の plan） | plan の外 |
  | --- | --- | --- | --- |
  | 1 | rule が1つで、event bus の引数が無く（default）、event pattern が決定1 の JSON とちょうど一致する | `PLAN-SECTOOL-09`: 宣言した rule の名前、default の event bus、`ENABLED`、時刻の式と role が無いこと、event pattern | ほかのリージョンに置かないことは、module が `region` の引数を持たないことで決まる（検査は無い） |
  | 2 | target が1つで、`arn` が入力の Topic、`role_arn`・`input`・`input_path`・`input_transformer` が無く、再試行の2つの値が決定2 の値 | `PLAN-SECTOOL-10`: その rule の target が宣言した1つだけで、`arn` が、通知の module の外の値から組んだ `<project>-security-ops-notification` の Topic の ARN と一致し、role と event の加工が無く、再試行が決定2 の値。Topic が同じ partition・リージョン・アカウントであることは precondition も見る | 実際に届くことは、人の確かめ（決定7） |
  | 3 | queue が標準で、保持期間が 1,209,600 秒。queue policy の文書が、Allow 1つ（主体・Action・Resource・要求元の rule の ARN）と Deny 1つ（TLS でない要求）とちょうど一致する | `PLAN-SECTOOL-10`・`11`: target の dead-letter queue が、名前から組んだ queue の ARN の1つ。queue の種類・保持期間・visibility timeout。queue policy の Allow と Deny の形と、queue policy がその queue に付くこと（作成の plan では `configuration` の参照で見る）。queue が policy と redrive の設定を引数で持たないことは、層の検査（`conftest/hcl/layer`）が見る | 実際に書けることは、見ない |
  | 4 | queue の鍵の引数が alias の名前。Key Policy の文書が、A の答えの文と、読み手の文（入力を渡したとき）とちょうど一致する。入力を渡さないとき、読み手の文が無い | `PLAN-SECTOOL-11`: queue の鍵の引数と、鍵の alias の名前。`PLAN-SECTOOL-14`: Key Policy が、暗号操作を持たないアカウントへの委任1つのほかに、宣言した読み手の permission set の文と、EventBridge の2つの文の、3つだけを持つこと（実 plan でも見る。root が読み手の名前を渡し忘れた plan は落ちる）。`PLAN-KMS-*`: Key Policy の文の形（読み手の文は、宣言した root のこの鍵に限って `PLAN-KMS-01` が受ける）。入力を渡した reference の plan でだけ見る | 実際に復号できることは、人の確かめ（`dlq-read`） |
  | 5 | alarm が4つで、名前、namespace、metric の名前、dimension、統計、周期、評価の回数、比べ方と閾値、欠測の扱い、`-success-rate` の式、3つの action がちょうど一致する | `PLAN-SECTOOL-12`: 4つの alarm の名前・metric・dimension・統計・周期・閾値・比べ方・欠測の扱い・式・3つの action（Topic 1つ）。`PLAN-ALARM-01`（3つの action が1件ずつで、同じ ARN） | metric の名前が実物と合うことは、見ない |
  | 6 | — | — | 入口が `sqs:ReceiveMessage` だけを打つことは、入口の Go のテスト（入口ごとの書き込みの一覧）が見る。CI の role が message を読む・消す・移す Action を持たないことは、deployment-identity の Unit Test が見る |
  | 7 | — | — | 人の確かめ。CI の role が `guardduty:CreateSampleFindings` を持たないことは、deployment-identity の Unit Test が見る（events と sqs のほかの Action が無いこと。GuardDuty の Action の一覧は別の文で固定されている） |
  | 8 | 名前の完全一致 | `PLAN-SECTOOL-09`-`12` の名前の完全一致と、`PLAN-SECTOOL-13`（宣言した module の下の rule・target・queue・queue policy・queue の redrive の設定・alarm が、宣言と同じ集合） | SCP の文の名前は organization-baseline の検査が見る |
  | 公開の入力 | Contract Test（`dlq_reader_permission_set_name` の型・既定・validation） | — | — |

- Policy Test は、reference の plan と、security の workload の実 plan に掛かる（`plan.kms_key_policy` は reference の plan だけ）。期待の partition・リージョン・アカウントと project は、通知の module の外の値（CloudTrail が引き受ける role の inline policy と、trail の Log Group の名前）から取る
- target が queue policy の後に作られることは、`depends_on` の宣言で見る（`conftest/hcl/resource_order`）。queue が鍵の alias と Key Policy の後に作られることは、queue の precondition が鍵の ARN を参照することに依り、検査は無い。実際の AWS での作成と破棄の順は、見ない
- 実環境（人）: 経路を置いた後と、毎月の break-glass の試験で、`make setup-security-tooling-notification-check` で構成物を読み、`make setup-security-tooling-sample-findings` で sample finding を打ち、Slack に届くことを見る。`make setup-security-tooling-dlq-read` を読み手の role で打ち、読めて、message が消えないことを見る（message が在るとき）。結果を Pull Request か試験の記録に書く。3つの入口は、通知の経路と同じ時に入る別の変更が足す
- 実環境テスト（Integration Test）は、repository-wide/ADR-0401 (testing-policy) 決定14 の表の第1行の形（実行ごとに複製を作成・破棄する）を採る。`terraform-test-sandbox.yaml` の `test-sandbox-security-tooling`（`make ci-test-sandbox-security-tooling`）が、検証の fixture（`tests/integration/replica/`）を sandbox の検証の role で apply し、在ることと drift 0 を見て、検証の中身（`scripts/replica-probe-security-tooling` の `wiring`）で次を読み取りで確かめ、destroy し、残りを期待残存の宣言（`scripts/replica-test/expected/security-tooling.json`）と照らす。
  - rule が default の event bus で有効で、event pattern が決定1 の形ちょうどで、role と時刻の式を持たないこと
  - target が1つで、複製の Topic を向き、dead-letter queue が複製の queue で、再試行が決定2 の値で、role と event の加工を持たないこと
  - queue が複製の alias で鍵を指し、その alias の参照先が複製の DLQ の鍵で、queue policy が決定3 の2つの文だけであること。Topic が複製の Topic の鍵で暗号化されていること
  - 4つの alarm の3つの action が、どれも複製の Topic 1つだけであること

  複製は GuardDuty を呼ばず、finding も試しの event も作らず、Topic に購読を置かず、dead-letter queue の message を送りも受けもしない。前提の Topic Policy と2つの Key Policy は `modules/sns`・`modules/kms` の写しで、写しが元の module に同じ入力を渡したときの文書と同じことは、fixture の `tests/policies.tftest.hcl`（mock）が見る。
- 配送を見ないことで検出できない故障モードと、残る観測。**残る観測は、実環境テストの代わりにならない**（人が月に1回、成功の経路を1通だけ見る）

  | 故障モード | 残る観測 |
  | --- | --- |
  | Provider と AWS の API の組み合わせの誤り（作成の順、破棄の順） | 複製の実環境テスト（毎日）。security の実体の作成の順（queue の precondition に依る順）は、複製の fixture の順（`depends_on`）と同じではない |
  | 作成の後の drift | 複製の実環境テストの drift 0（毎日）と、env の root の定期の drift の検出 |
  | 破棄の失敗と残存 | 複製の実環境テストの残存の照合（毎日）。security の実体は破棄しない |
  | EventBridge が Topic へ publish できること | 人の確かめ（毎月） |
  | EventBridge が、顧客管理の鍵の dead-letter queue へ書けること | 何も見ない（複製は message を送らない。sample finding は成功の経路だけを通る。`dlq-read` は、既に message が在るときの読み手の確かめである） |
  | メンバーのアカウントの finding が通知されること | 何も見ない（人の確かめは security 自身の sample finding である） |
  | 後の変更で経路が壊れたこと | 配線の形の崩れは、複製の実環境テスト（毎日）。配送の崩れは、人の確かめ（毎月）と、その間の配送の alarm だけである。finding が届かないことは、finding が無いことと区別できない |
  | security の実体が、写した前提（Topic Policy・Key Policy）と違うこと | 何も見ない。写しと元の module の一致は mock の test が見る |

## 影響

- security の CI の role は、rule・target・dead-letter queue の権限を持つ（deployment-identity/ADR-0201 (enumerated-permissions) 決定13）
- finding の通知は、Chatbot の描画が載せるなら、アカウントの ID と resource の ARN を Slack へ運ぶ
- GuardDuty のコンソールの「Generate sample findings」は、全部の型の sample finding を作る。event pattern は絞らないので、そのすべてが rule に当たる。手順書は、コンソールで押さず、入口を使うと書く
- security-tooling の公開の入力が1つ増える（`dlq_reader_permission_set_name`）
- 毎月の break-glass の試験の手順に、security の break-glass の role の profile で sample finding を打つ手順が要る。いまの 3.6 は、コンソールで、管理アカウントと、メンバーのうち1つの role へ切り替える手順である。CLI でメンバーの break-glass の role を使う先例は、3.7 の `staging-probe`（sandbox）に在る

## 見直し条件

- us-east-1 に業務の workload を置く env が現れたとき
- provider の region のほかに、業務の workload を置く usecase が現れたとき
- Security Hub のリージョンをまたぐ集約を採るとき
- 組織として使うリージョンを SCP で絞るとき
- provider の region のほかのリージョンで finding が出たと分かったとき
- 常駐の detector と本物の通知を刺激せずに、複製の rule にだけ当たる event を作れると分かったとき（実環境テストを配送まで広げる）
- `ops-notification` の Topic か、dead-letter queue の鍵の入力の形が変わり、複製の前提の写しが security の実体の形から離れたとき
- security-tooling が `singletons` の持ち主でなくなり、fixture が `internal/finding-notification` を呼べなくなったとき（repository-wide/ADR-0102 (use-case-centric-scope) 決定12）
- dead-letter queue への書き込みか、Topic への publish が、実環境で失敗したと分かったとき
- AWS が、EventBridge が dead-letter queue への書き込みに載せる要求元のキーを文書にしたとき
- 通知がほかの警報を埋もれさせたとき
- finding を自動で処理する消費者を置くとき
