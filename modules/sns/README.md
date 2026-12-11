# sns

暗号化した SNS の Topic と、その Topic Policy を持つ一般 module（ADR-0102 決定12・15）。呼び出し1回が、Topic 1つと Topic Policy 1文書を作る。Topic へ publish できるのは同じアカウントの AWS のサービスと、IAM で `sns:Publish` を与えた同じアカウントの role だけで、他のアカウントからの publish の口を持たない。

## 持つもの

| resource | 値 |
| --- | --- |
| `aws_sns_topic` | 標準の Topic（FIFO ではない）、customer managed key での暗号化、署名 v2（SHA256）、`tracing_config = "PassThrough"`。inline の `policy`・`delivery_policy`・`display_name`・配送状況のログの role・tag を持たない |
| `aws_sns_topic_policy` | 下の文書 |

| 入力 | 意味 |
| --- | --- |
| `name` | Topic の名前。英数字・`_`・`-` だけで 1-256 文字（FIFO の `.fifo` を受けない）。前半 `<project>-<env>-<purpose>` は呼び出す usecase が組み、その形は usecase のテストで固定する |
| `kms_key_arn` | 暗号化に使う鍵の ARN。鍵の ARN だけを受け、alias の ARN・`alias/aws/sns`・多リージョンの鍵を受けない。Topic と同じ partition・リージョン・アカウントの鍵だけを受ける（鍵の ARN が plan で決まれば plan で、決まらなければ apply で落ちる） |
| `publishers` | Topic へ publish する同じアカウントの AWS のサービス。`budgets`・`cloudwatch`・`costalerts`・`events` から選ぶ。空を受ける（role だけが publish する Topic） |
| `publisher_name_prefix` | Topic へ通知できる送り手（CloudWatch の alarm、EventBridge の rule、Budgets の budget）の名前の接頭辞（呼び出す usecase は `<project>-` を渡す）。英数字・`_`・`-` だけで `-` で終わる 63 文字以下（rule の名前の上限 64 文字に、接頭辞のほかの1文字以上を残す）。`publishers` に `budgets`・`cloudwatch`・`events` のどれかを含むときは必須で、含まないときは渡さない（precondition）。`costalerts` は名前で限らない。Policy Test は、Topic の名前の先頭の要素（`<project>`）に `-` を続けた値を求める |

| 出力 | 使う側 |
| --- | --- |
| `topic_arn` | 送り手（alarm の通知先、EventBridge の rule と Scheduler の target、Budgets と Cost Anomaly Detection の通知先）、購読する側、role の IAM の `sns:Publish` の Resource。partition・リージョン・アカウントと `name` から組むので、作成の plan でも値が決まる（`conftest/plan` が作成の plan で宛先を読める）。送り手が既定の Topic Policy の間に Topic を使わないよう、Topic Policy の置き換えの後に決まる（`depends_on`） |

鍵の Key Policy は `modules/kms` が持つ。呼び出す usecase は、同じ `name` と `publishers` を `modules/kms` の `users.services.sns` へ、publish する role を `users.roles[*]`（`via = "sns"`、`topics` に `name`）へ渡す。Topic の暗号化に要る鍵の許可は、Topic を暗号化する SNS ではなく、publish する側（サービス principal と role）に要る（Amazon SNS Developer Guide「Managing Amazon SNS encryption keys and costs」）。

### Topic Policy の文書

文書は、テストが mock の下で中身を確かめられるよう `jsonencode` で組む。`Resource` は module が `name` から組む Topic の ARN で、plan で決まる。`publishers` に無いサービスの文は出さない。

| Sid | Effect | Principal | Action | Condition |
| --- | --- | --- | --- | --- |
| `DenyInsecureTransport` | Deny | `"*"` | `sns:Publish` | `Bool aws:SecureTransport = "false"` |
| `DenyBudgetsPublishFromOtherBudgets`（`budgets` を含むとき） | Deny | `budgets.amazonaws.com` | `sns:Publish` | `ArnNotLike aws:SourceArn = arn:<partition>:budgets::<account>:budget/<publisher_name_prefix>*`（Topic と同じアカウント。budget の ARN はリージョンを持たない） |
| `DenyCloudWatchPublishFromOtherAlarms`（`cloudwatch` を含むとき） | Deny | `cloudwatch.amazonaws.com` | `sns:Publish` | `ArnNotLike aws:SourceArn = arn:<partition>:cloudwatch:<region>:<account>:alarm:<publisher_name_prefix>*`（Topic と同じリージョンとアカウント） |
| `DenyEventsPublishFromOtherRules`（`events` を含むとき） | Deny | `events.amazonaws.com` | `sns:Publish` | `ArnNotLike aws:SourceArn = arn:<partition>:events:<region>:<account>:rule/<publisher_name_prefix>*`（Topic と同じリージョンとアカウント） |
| `AllowBudgetsPublish` | Allow | `budgets.amazonaws.com` | `sns:Publish` | `StringEquals aws:SourceAccount` に Topic のアカウント |
| `AllowCloudWatchPublish` | Allow | `cloudwatch.amazonaws.com` | 同上 | 同上 |
| `AllowCostAlertsPublish` | Allow | `costalerts.amazonaws.com`（Cost Anomaly Detection） | 同上 | 同上 |
| `AllowEventsPublish` | Allow | `events.amazonaws.com` | 同上 | 同上 |

IAM の role の `sns:Publish` は Topic Policy に書かない。同じアカウントの IAM の主体は、identity policy の許可だけで publish できる。Topic Policy の Allow は、サービス principal だけになる。

## まだ持たないもの

ほかは、それを使う消費者が着手するときに、同じ形（入力の値か属性と、その文）で足す。

| 足すもの | 足す消費者 |
| --- | --- |
| SQS 宛の subscription と、その DLQ（`redrive_policy`） | realtime-delivery（#41）・email-delivery（#42） |
| SES の configuration set からの publish | email-delivery（#42） |
| `sms-voice` と platform application の送信 | sms-push-delivery（#44） |
| email・https の subscription | 要る消費者。未確認の subscription は destroy で AWS に残り（AWS Provider の `aws_sns_topic_subscription` の NOTE）、届くことと購読が続くことを検査する手段を持たない |
| 配送状況のログ（`*_failure_feedback_role_arn` と、その role） | 要る消費者。経路の死活は ops-notification の毎日の心拍が見る |
| us-east-1 など別の region の Topic | その region の Topic を要る消費者が `internal/` に持つ。この module は呼ばれた provider の region に Topic を作り、`region` の入力を持たない（[ADR-0208](../../docs/adr/0208-us-east-1-resources-by-region-argument.md) 決定2）。us-east-1 の通知の Topic は `ops-notification` が持つ |

## 持たないもの

- message data protection policy（`aws_sns_topic_data_protection_policy`）: 2026-04-30 から新規の顧客に提供されない（Amazon SNS「message data protection availability change」）。通知の本文に機微な値を載せないことは、送り手の責務である
- 他のアカウントからの publish: Topic は各アカウントに置き、アカウントを越えて送らない
- FIFO の Topic

## 保証しないもの

- 入力から導いた値（Topic の固定値、Topic Policy の文書、validation と precondition、出力）は `tests/` が mock の plan と apply で見る。Unit Test に属する（ADR-0501 決定9）。`aws_sns_topic` の inline の `policy` を書かないことは、mock の plan で値が決まらないのでテストが見ていない
- Topic Policy の文書の security invariant（TLS の Deny、Allow の Principal がサービス principal であること、Allow の Action が `sns:Publish` だけであること、条件が自アカウントの固定値であること、Topic ごとに Topic Policy が1つであること、CloudWatch・EventBridge・Budgets のそれぞれを許すなら、Topic の名前の先頭の要素（project）に `-` を続けた接頭辞の外の alarm・rule・budget を拒む Deny を、その送り手の主体の Deny としてちょうど1つ持つこと（`PLAN-SNS-06`））は、`conftest/plan` の `plan.sns_topic_policy`（`PLAN-SNS-*`）が `ops-notification` の reference の root の plan で見る。inline の `policy` を書かないことは `plan.input`（`PLAN-INPUT-09`）が、Topic の削除と置換を拒むことは `plan.stateful_protection` が見る
- Topic Policy と鍵の Key Policy が同じ送り手を名指すことは、module の境界の外（呼び出す usecase が同じ値を両方へ渡す）である。`ops-notification` の分は `plan.ops_notification`（`PLAN-NOTIFY-01`）が見る
- Topic へ通知する alarm の名前が Deny の接頭辞で始まることは、`plan.metric_alarm_actions`（`PLAN-ALARM-02`）が、その名前空間を掛ける workload root（security・log-archive）の実 plan で、同じ plan に Topic Policy が在る alarm について見る。同じ plan に宛先の Topic が在る（作成の plan では名前で見分ける）のに、その Topic Policy から CloudWatch の Deny の接頭辞を読めなければ落とす。ほかの root の alarm と、Topic を別の root に持つ alarm は見ない
- Topic へ通知する budget の名前と、Topic を宛先に持つ EventBridge の target の rule の名前が、それぞれの送り手の Deny の接頭辞で始まることは、`plan.sns_sender_names`（`PLAN-SNSNAME-01`・`02`）が、同じ plan に Topic Policy が在る budget と target について、すべての workload root の CI の実 plan で見る。照らすのは同じ plan のファイルの Topic Policy だけで、同じ plan に宛先の Topic が在るのに、その Topic Policy からその送り手の Deny の接頭辞を読めなければ落とす。Topic を別の root に持つ送り手は見ない。Deny の `rule/<prefix>*` の `*` は `/` をまたぐので、Topic Policy だけでは別の event bus の rule（`rule/<bus>/<name>`）の名前を限れない。同じ plan の target を default の bus に限るのは `PLAN-SNSNAME-02` である
- `aws_sns_topic_policy` を destroy すると、Provider は既定の Topic Policy（`Principal {"AWS":"*"}` と `AWS:SourceOwner` で `SNS:Publish`・`SNS:Subscribe`・`SNS:SetTopicAttributes` などを許す文書）を書き戻す（AWS Provider の `internal/service/sns/topic_policy.go`）。Topic の作成から Topic Policy の置き換えまでの間も、Topic は既定の Topic Policy を持つ。`topic_arn` の `depends_on` が送り手を置き換えの後に作らせることは、mock の plan と apply には順序が現れないので、どのテストも見ていない
- 次は実際の AWS で確かめていない。最初の消費者（ops-notification）の sandbox での検証で確かめる
  - CloudWatch・EventBridge・Budgets・Cost Anomaly Detection と、EventBridge Scheduler の role からの publish が、Topic Policy と鍵の Key Policy で拒まれないこと
  - TLS でない publish が拒まれること
  - Security Hub の SNS.4 が、この Topic Policy を公開アクセスを許さないと判定すること。固定値だけの条件は非公開とみなされる（AWS Config `sns-topic-no-public-access`）が、Deny の `Principal "*"` の扱いは文書から読み切れていない
- CloudWatch の Deny が見るのは alarm の名前だけである。接頭辞で始まる名前の alarm を作れる主体は、Topic へ通知できる。名前が ASCII でない alarm は、公式の文書が `aws:SourceArn` を使わず `aws:SourceAccount` だけで限るよう述べる場合で、この Deny に拒まれうる（Amazon CloudWatch User Guide「Notifying users on alarm changes」の Preventing confused deputy security issues）
- CloudWatch が publish の要求に alarm の ARN を `aws:SourceArn` として載せることは、文書の字面（"The value of aws:SourceArn must be the ARN of the alarm that is sending notifications."）だけで、実際の AWS では確かめていない。載らなければ、否定の演算子が真になり、Deny が正しい alarm の通知まで拒む。`ops-notification` の sandbox の検証が、接頭辞の内の alarm が届き、外の alarm が拒まれることを見る（#956）
- Budgets と EventBridge が publish の要求に `aws:SourceArn` を載せることと、その形（`arn:<partition>:budgets::<account>:budget/<name>` と `arn:<partition>:events:<region>:<account>:rule/<name>`）は、どちらの文書も示していない。sandbox で暗号化しない試しの Topic へ送って確かめた（#956）。暗号化した Topic（Key Policy は modules/kms の形）へ送るときも同じに載り、接頭辞の内の送り手が届き、外の送り手が拒まれることを、sandbox で確かめた（#956）。載らなければ、否定の演算子が真になり、Deny が正しい通知まで拒む
- Deny が見るのは budget と rule の名前だけである。接頭辞で始まる名前の budget や rule を作れる主体は、Topic へ通知できる
- Security Hub の SNS.4 が、CloudWatch の Deny（`ArnNotLike` のワイルドカード）を持つ Topic Policy を公開アクセスを許さないと判定すること。SNS.4 は "doesn't evaluate policy conditions that use wildcard characters or variables" と書き、Allow の条件は固定値のままだが、Deny の扱いは文書から読み切れていない。security への昇格の後に、security の ops-notification の Topic の SNS.4 の所見を読んで確かめる
- `aws` 以外の partition でのサービス principal の値は確かめていない
- Security の4つの道具の所見と、その抑止の理由と撤回条件は、`main.tf` と `policy.tf` の先頭が持つ

## 版

- AWS Provider は `>= 6.68.0, < 7.0.0`。引数は v6.70.0 の Provider の文書と schema で確かめた。テストを実行して確かめたのは v6.73.0（`.terraform.lock.hcl`）だけである
- Terraform は `>= 1.7.0, < 2.0.0`。下限はテストが使う `mock_provider` の要求であり、実行して確かめたのは 1.17.2（`mise.toml`）だけである

## 公式実装の参照（ADR-0206 決定7・8）

参照日: 2026-11-19、AWS Provider v6.70.0

- AWS / HashiCorp が publisher の SNS の Registry module は見つからなかった（`https://registry.terraform.io/v1/modules/search?q=sns&provider=aws&limit=50` の結果に namespace `aws-ia`・`hashicorp`・`aws`・`aws-samples` が無い）
- 参照した一次資料: AWS Provider v6.70.0 の `aws_sns_topic`・`aws_sns_topic_policy`・`aws_sns_topic_subscription` の文書と `internal/service/sns/topic_policy.go`、Amazon SNS Developer Guide（[Managing Amazon SNS encryption keys and costs](https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html)、[Setting up Amazon SNS topic encryption](https://docs.aws.amazon.com/sns/latest/dg/sns-enable-encryption-for-topic.html)、[Amazon SNS security best practices](https://docs.aws.amazon.com/sns/latest/dg/sns-security-best-practices.html)、[Verifying the signatures of Amazon SNS messages](https://docs.aws.amazon.com/sns/latest/dg/sns-verify-signature-of-message.html)、[Amazon SNS message data protection availability change](https://docs.aws.amazon.com/sns/latest/dg/sns-message-data-protection-availability-change.html)）、Amazon CloudWatch User Guide（[Notifying users on alarm changes](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Notify_Users_Alarm_Changes.html)）、Amazon EventBridge User Guide（[Using resource-based policies](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html)）、AWS Cost Management（[Creating an Amazon SNS topic for budget notifications](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-sns-policy.html)、[Creating an Amazon SNS topic for anomaly notifications](https://docs.aws.amazon.com/cost-management/latest/userguide/ad-SNS.html)）、AWS Security Hub（[controls for Amazon SNS](https://docs.aws.amazon.com/securityhub/latest/userguide/sns-controls.html)）、AWS Config（[sns-topic-no-public-access](https://docs.aws.amazon.com/config/latest/developerguide/sns-topic-no-public-access.html)）

照らした Security Hub のコントロール:

| コントロール | この module の扱い |
| --- | --- |
| SNS.4（AWS Foundational Security Best Practices。Topic Policy が公開アクセスを許さない） | `Principal "*"` の Allow を出さず、Allow の条件を固定値だけにする |
| SNS.1（KMS での保存時の暗号化。AWS 管理鍵でも満たす） | customer managed key を必須にする。コントロールより強い側である |
| SNS.3（tag） | tag を持たない。tag は共通の単一入力でだけ付ける（ADR-0204 決定5）。SNS.3 は AWS Foundational Security Best Practices の標準に入らない。CIS AWS Foundations Benchmark の SNS の項目は確かめていない |

採用した知見:

- AWS のサービスが publish する Topic は customer managed key で暗号化し、publish する側に `kms:GenerateDataKey*`・`kms:Decrypt` を許す（鍵の側は `modules/kms`）
- TLS でない publish を拒む Deny（Amazon SNS security best practices の例と同じ形）
- 署名 v2（SHA256）。API の既定は v1（SHA1）
- `Principal "*"` の Allow を置かない。サービス principal の許可は `aws:SourceAccount` で限る（`aws:SourceOwner` は使わない）
- Topic Policy は `aws_sns_topic_policy` で持ち、inline の `policy` と併用しない
- CloudWatch・EventBridge・Budgets の送り手を、名前が `publisher_name_prefix` で始まる alarm・rule・budget に限る。限定は Allow でなく、`ArnNotLike aws:SourceArn` の Deny で持つ（下の「公式推奨からの逸脱」）
- Cost Anomaly Detection（`costalerts.amazonaws.com`）は、AWS Cost Management User Guide の例のとおり `aws:SourceAccount` だけで限る。特定の subscription に限る `aws:SourceArn` は、送り手の subscription を Topic の側が知らないので置かない

採用しなかった知見と理由:

- CloudWatch と Budgets の例の `ArnLike aws:SourceArn` のワイルドカード: 下の「公式推奨からの逸脱」
- EventBridge の例の、条件の無い Allow: 下の「公式推奨からの逸脱」
- `alias/aws/sns`（AWS 管理鍵）: Key Policy を変えられず、AWS のサービスの publisher に鍵の許可を与えられない
- `aws_iam_policy_document`: mock の下で文書を確かめられない
- TLS の Deny を `sns:*` に広げる: 公式の例は `sns:Publish` で、広げる根拠を一次資料で持てない

## 公式推奨からの逸脱（ADR-0207 決定11）

この module を使うすべてのユースケースが、次の逸脱を引き継ぐ。

| 対象 | 理由 | 由来 | 影響（security / availability / cost） | 代替案 | 見直し条件 |
| --- | --- | --- | --- | --- | --- |
| CloudWatch の Allow に、例の `ArnLike aws:SourceArn`（`arn:<partition>:cloudwatch:<region>:<account>:alarm:*`）を置かず、`aws:SourceAccount` の固定値だけで許す。alarm の名前の限定は、`ArnNotLike aws:SourceArn`（`…:alarm:<publisher_name_prefix>*`）の Deny で持つ | 例のワイルドカードの ARN は `aws:SourceAccount` と同じ範囲（アカウントのすべての alarm）しか限らない。Security Hub SNS.4 の規則（AWS Config `sns-topic-no-public-access`）は、固定値だけで許す policy を非公開とみなし、ワイルドカードを含む条件をそうみなさない。名前で限ると検証の複製（`it…`）の alarm からの偽の通知を拒めるが、Allow の条件に置くと SNS.4 が PASSED にならないので、Deny に置く（#956） | ユースケースの制約ではなく、この module の判断。鍵の側の同じ判断は `modules/kms/README.md` が持つ | security は、例より強まる（接頭辞の外の alarm を拒む）。availability は、CloudWatch が `aws:SourceArn` を載せないなら、Deny が正しい通知まで拒む（上の「保証しないもの」）。cost は変わらない | 例のとおり Allow に `ArnLike aws:SourceArn` を置く（SNS.4 が PASSED にならない）。Deny を置かない（複製の alarm からの偽の通知を拒めない） | sandbox の検証で、CloudWatch の通知が `aws:SourceArn` で拒まれたとき。SNS.4 が Deny を持つ Topic Policy を FAILED にしたとき。AWS が例か SNS.4 の規則を改めたとき。AWS Provider の major 更新時（ADR-0206 決定12） |
| Budgets の Allow に、例の `ArnLike aws:SourceArn`（`arn:<partition>:budgets::<account>:*`）を置かず、`aws:SourceAccount` の固定値だけで限る。budget の名前の限定は、`ArnNotLike aws:SourceArn`（`…:budget/<publisher_name_prefix>*`）の Deny で持つ | ワイルドカードの ARN は `aws:SourceAccount` と同じ範囲（アカウントのすべての budget）しか限らない。SNS.4 は、ワイルドカードを含む条件の Allow を非公開とみなさない。文書は budget の名前を含む ARN の形を示さないので、sandbox で載る値を確かめてから Deny を置いた（#956） | ユースケースの制約ではなく、この module の判断。鍵の側の同じ判断は `modules/kms/README.md` が持つ | security は、例より強まる（接頭辞の外の budget を拒む）。availability は、Budgets が `aws:SourceArn` を載せないなら、Deny が正しい通知まで拒む（上の「保証しないもの」）。cost は変わらない | 例のとおり `ArnLike aws:SourceArn` を足す（SNS.4 が PASSED にならない）。Deny を置かない（接頭辞の外の budget からの通知を拒めない） | sandbox の検証で、Budgets の通知が `aws:SourceArn` で拒まれたとき。AWS が例か SNS.4 の規則を改めたとき。AWS Provider の major 更新時（ADR-0206 決定12） |
| EventBridge の Allow に、例に無い `aws:SourceAccount` の固定値の条件を置き、rule の名前の限定を `ArnNotLike aws:SourceArn`（`…:rule/<publisher_name_prefix>*`）の Deny で持つ | 例の条件の無い Allow は、サービス principal の要求元を限らない。Security Hub SNS.4 の規則（AWS Config `sns-topic-no-public-access`）は、条件の無いサービス principal の Allow を公開とみなしうる。rule の名前で限ると、接頭辞の外の rule からの通知を拒める。載る値は sandbox で確かめた（#956） | ユースケースの制約ではなく、この module の判断 | security は、要求元を自分のアカウントの、接頭辞の内の rule に限る側へ強まる。availability は、EventBridge の送信が `aws:SourceAccount` か `aws:SourceArn` を載せないなら拒まれる（上の「保証しないもの」）。cost は変わらない | 例のとおり条件の無い Allow にする。Deny を置かない（接頭辞の外の rule からの通知を拒めない） | sandbox の検証で、EventBridge の送信が `aws:SourceAccount` か `aws:SourceArn` で拒まれたとき。AWS が例を改めたとき。AWS Provider の major 更新時（ADR-0206 決定12） |
