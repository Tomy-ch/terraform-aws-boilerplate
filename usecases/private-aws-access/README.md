# private-aws-access

各環境のアカウント（dev・stg・prd・sandbox）の VPC に、AWS の service への VPC Endpoint と、その Security Group・endpoint policy・alarm を持つユースケース。VPC は持たず、`network-foundation` の出力を入力で受ける（[private-aws-access/ADR-0001](docs/adr/0001-endpoints-in-each-environment-vpc.md)）。**experimental** であり、昇格と削除の条件は同 ADR の決定6・7 が持つ。

## 解決する問題

`network-foundation` の VPC は、VPC の外への経路を持たない。VPC の中の workload が ECR から image を pull し、CloudWatch Logs へログを書き、Secrets Manager の secret を読むには、VPC Endpoint が要る。endpoint policy を付けない endpoint は、すべての主体にすべての操作を通すので、VPC の中で資格情報を得た主体が、別のアカウントの資源へデータを書き出せる。private DNS つきの interface 型の endpoint は、1つの VPC に同じ service のものを2つ置けないので、持ち主が1つでなければならない。このユースケースが endpoint を1つの持ち主として持ち、届いてよい消費者と通してよい操作を限る。

## 実行形態とネットワーク境界

- AWS の上で動く処理は無い。資源は Terraform が作る
- **外部 egress を足さない。** NAT Gateway・Internet Gateway・経路を持たない。足すのは、AWS の service への endpoint だけである
- interface 型の endpoint へ届けるのは、`ingress_from` に渡した消費者の Security Group からの 443/tcp だけである。規則は、その消費者が使う機能の endpoint にだけ開く（[private-aws-access/ADR-0101](docs/adr/0101-endpoints-derived-from-consumer-capabilities.md) 決定4）
- endpoint は、機能の Action だけを、このアカウントの主体からこのアカウントの資源への要求に限って通す（[private-aws-access/ADR-0201](docs/adr/0201-endpoint-policy-boundary.md)）
- S3 の gateway 型の endpoint は、ECR の layer の Bucket の読み取りだけを通す。gateway 型には Security Group が無いので、どの消費者が S3 へ出られるかは、消費者の Security Group の egress の規則が決める

## 公開契約

| 入力 | 型 | 意味 |
| --- | --- | --- |
| `project` | `string` | 資源の名前の先頭。英小文字と数字で 42 文字以下 |
| `env` | `string` | `dev` / `stg` / `prd` / `sandbox` |
| `vpc_id` | `string` | endpoint を置く VPC の ID。`network-foundation` の `vpc_id` |
| `subnet_ids` | `list(string)` | interface 型の endpoint の ENI を置く subnet の ID。`network-foundation` の `private_subnet_ids`。2 個から 4 個、重ねない |
| `route_table_ids` | `list(string)` | S3 の gateway 型の endpoint の経路を持たせる Route Table の ID。`network-foundation` の `private_route_table_ids` を欠かさずに渡す。1 個以上、重ねない |
| `ingress_from` | `map(object({ security_group_id = string, uses = set(string) }))` | endpoint へ届いてよい消費者。キーは消費者の名前（英小文字で始まる、英小文字・数字・アンダースコアの 32 文字以下）。`security_group_id` は消費者ごとに別の Security Group、`uses` はその消費者が使う機能（下の語彙から 1 つ以上）。消費者が居なければ `{}` |
| `notify_topic_arn` | `string` | endpoint の alarm を通知する SNS の Topic の ARN。endpoint と同じアカウント・region の標準の Topic（`ops-notification` の `topic_arn`） |

どの入力も既定値を持たない。`uses` は plan の時点で決まる値にする。決まらないと、endpoint の集合を plan で決められず、plan が失敗する。`security_group_id` は apply まで決まらなくてよい。

| 機能（`uses` の語彙） | 消費者の行為 | 作る endpoint |
| --- | --- | --- |
| `image_pull` | 同じアカウントの ECR から image を pull する | interface 型の `ecr.api`・`ecr.dkr`、S3 の gateway 型 |
| `log_write` | 自分の Log Group の stream へログを書く | interface 型の `logs` |
| `secret_read` | 同じアカウントの Secrets Manager の secret を読む | interface 型の `secretsmanager` |

endpoint は、どれかの消費者が使う機能の分だけ作る。service の名前、有効化の真偽値、CIDR、endpoint policy の文、組織の ID、private DNS の有無、tag は受けない。

| 出力 | 型 | 使う側 |
| --- | --- | --- |
| `endpoint_security_group_ids` | `map(string)` | 消費者の Security Group の egress の規則の宛先。キーは、どれかの消費者が使う機能 |
| `s3_prefix_list_id` | `string` | `image_pull` を使う消費者の Security Group の egress の規則の宛先。`image_pull` を使う消費者が居なければ `null` |

ログの所在は出力に持たない。このユースケースは Log Group を持たない。endpoint の ENI を通る通信は `network-foundation` の VPC Flow Logs（その出力 `flow_logs_log_group_arn`）に残る。endpoint を通った API の呼び出しのうち、管理イベントは組織の trail（`security-tooling`）に残る。データイベント（S3 の object の読み取りなど）は、組織の trail が記録しないので残らない。

## 持つもの

| 構成 | 中身 |
| --- | --- |
| `internal/interface-endpoints` | 機能ごとの Security Group（`<project>-<env>-vpce-<機能>`）と ingress の規則、interface 型の endpoint と endpoint policy、endpoint ごとの `PacketsDropped` の alarm（`<project>-<env>-vpce-<service>-packets-dropped`。[private-aws-access/ADR-0202](docs/adr/0202-endpoint-alarm.md)） |
| `internal/gateway-endpoint` | S3 の gateway 型の endpoint と endpoint policy、Route Table への関連付け |

## まだ持たないもの

責務外ではなく、消費者の着手で足すもの。足す変更は、語彙に機能を足し、その機能の service と Action を ADR と Policy の宣言に足す。

| まだ持たないもの | 足す変更 |
| --- | --- |
| Session Manager の機能（`ssm`・`ssmmessages`・`ec2messages`） | `operator-access`（#28） |
| VPC の中から EC2 の API を呼ぶ機能（`ec2`） | VPC の中に EC2 か EKS を置くユースケース |
| VPC の中から自分の Bucket を使う機能（S3 の gateway 型の endpoint policy の文） | VPC の中から S3 を使う最初のユースケース |
| DynamoDB の gateway 型の endpoint | VPC の中から DynamoDB を使う最初のユースケース |
| Parameter Store の値を secret として読む機能、VPC の中から KMS を直に呼ぶ機能 | それを使う最初のユースケース |
| `sts`・`sqs`・`sns`・`events`・`scheduler`・`monitoring`・`xray` の endpoint | それを VPC の中から呼ぶ最初のユースケース |
| endpoint の ID の出力 | 消費者の資源の policy を `aws:SourceVpce` で限る設計を採る最初のユースケース |
| 同じ組織の別のアカウントが出す PrivateLink の service への endpoint | 持ち主が決まっていない。最初に要るユースケースが現れたときに決める |
| env への配線 | dev・stg・prd の workload root が `network-foundation` と最初の消費者を呼ぶ変更 |

## supported / unsupported

| 区分 | 項目 |
| --- | --- |
| supported | `network-foundation` の VPC の private の tier に、機能の語彙から導いた interface 型の endpoint と、S3 の gateway 型の endpoint を置く構成 |
| unsupported | endpoint の集合を env が選ぶ入力（service の名前、有効化の真偽値）。集合は消費者が使う機能から導く（[private-aws-access/ADR-0101](docs/adr/0101-endpoints-derived-from-consumer-capabilities.md) 決定1） |
| unsupported | CIDR か prefix list での endpoint への到達の許可、endpoint policy の文か条件の指定 |
| unsupported | 同じ組織の別のアカウントの資源（ECR・Secrets Manager・Log Group）への、endpoint を通した到達（[private-aws-access/ADR-0201](docs/adr/0201-endpoint-policy-boundary.md) 決定6） |
| unsupported | S3 と DynamoDB の interface 型の endpoint、オンプレミスや別の VPC から endpoint の名前を解決して使う構成 |
| unsupported | 別のリージョンの service への、endpoint を通した到達。gateway 型は同じリージョンの S3 だけに届く |
| unsupported | ECR の pull through cache。初回の pull が VPC の外への経路を要る |
| unsupported | IPv6 と dualstack の endpoint（`network-foundation` が IPv4 だけ） |
| unsupported | Gateway Load Balancer 型・Resource 型・Service Network 型の endpoint |
| unsupported | アカウントの構成の外（組織の外）の PrivateLink の service への endpoint |

## 所有者

| 資源 | 持ち主 |
| --- | --- |
| AWS の service への interface 型・gateway 型の VPC Endpoint、その Security Group と ingress の規則、endpoint policy、gateway 型の Route Table への関連付け、endpoint の alarm | このユースケース |
| VPC、subnet、Route Table、経路、既定の Security Group、VPC Flow Logs | `network-foundation` |
| 消費者の Security Group と、その egress の規則（endpoint の Security Group への 443、S3 の prefix list への 443） | 消費者の module |
| NAT Gateway、Network Firewall とその endpoint、DNS Firewall | `controlled-external-egress`（#27） |
| AWS の service が自分で作る endpoint と ENI（GuardDuty の Runtime Monitoring など） | どのユースケースも持たない |
| alarm の通知先の Topic | `ops-notification` |

## 依存するユースケースと判断 Issue

- 依存するユースケース: `network-foundation`（`vpc_id`・`private_subnet_ids`・`private_route_table_ids`）、`ops-notification`（`topic_arn`）。どちらも、同じ workload root の中で env が出力を入力へ渡す（[ADR-0604](../../docs/adr/0604-state-split-by-apply-role.md)）
- 判断: #94（共有基盤の持ち主）、#83（state の分割）

## 検証方法

| 層 | 道具 | 何を見るか |
| --- | --- | --- |
| Unit | `internal/interface-endpoints/tests/`、`internal/gateway-endpoint/tests/`、`tests/composition.tftest.hcl`、`tests/integration/replica/tests/plan.tftest.hcl` | 消費者と機能から導いた endpoint・Security Group・規則の集合の完全一致、endpoint policy の文の完全一致、private DNS、alarm の形、endpoint policy を持てない service と別のアカウントの Topic の拒否、名前、消費者の Security Group の ID が apply まで決まらないまま plan が通ること |
| Contract | `tests/contract.tftest.hcl`、`tests/validation.tftest.hcl` | 出力の配線と型とキー、入力の許容値の境界 |
| Policy | `conftest/plan/private_aws_access.rego`（入力は `reference/tests/policy-input.tftest.hcl` の plan） | reference の構成の endpoint・Security Group・規則・alarm が宣言と両方向で一致すること、Allow の文の条件が宣言のアカウントを指すこと、宣言の外の型が無いこと |
| Integration | sandbox の実環境テスト（fixture は `tests/integration/replica/`、宣言は `scripts/replica-test/expected/private-aws-access.json`、中身は `scripts/replica-probe-private-aws-access/`。`terraform-test-sandbox.yaml` の定時と手動の起動） | 作成、endpoint の状態・private DNS・関連付けの読み戻し、格納された endpoint policy、alarm の次元の endpoint の ID、apply の直後の plan の差分 0、帯域外で変えた関連付けが plan に出て apply で戻ること、破棄、残存 0 |
| E2E | まだ無い | VPC の中からの到達（下の「保証しないもの」） |

## 保証しないもの

- このユースケースを呼ぶ env の root は、まだ無い。作成と破棄は、sandbox の実環境テストが、reference と同じ消費者の構成（`app`・`batch`）の1つの形だけで見る
- **endpoint policy の条件の下で、機能の操作（pull・ログの書き込み・secret の読み取り）が実際に通ること。** 資源を持たない `ecr:GetAuthorizationToken` の要求が `aws:ResourceAccount` の条件を満たすかは、AWS の文書から確かめられていない。暗号化した secret の読み取りが KMS の endpoint なしで通ることも同じである
- 許可した Security Group からだけ endpoint に届き、ほかからは届かないこと（実物の通信では確かめていない）
- 帯域外で足した subnet・Route Table の関連付けが、次の plan の差分に出ること。実環境テストが見るのは、Security Group の追加と、subnet・Route Table の取り外しである
- endpoint の Security Group に帯域外で足された規則が、次の plan の差分に出ること。Security Group は規則を inline で持たないので、Provider は足された規則を差分にしない
- `subnet_ids` が同じ VPC の、AZ ごとに1つの、private の tier の subnet であること。`route_table_ids` が private の tier の Route Table の全部であること。入力の検査は個数と重複だけを見る。一部の Route Table を渡し忘れると、その subnet からは layer を取得できない
- stg と prd で同じ機能の endpoint が在ること。集合は env が渡した消費者から導く
- endpoint の不調のうち、通信の途絶と、endpoint policy・Security Group による拒否を通知すること。alarm が見るのは落とされた packet だけである
- GuardDuty の Runtime Monitoring が同じ VPC に作る endpoint との、private DNS の衝突の有無と、その endpoint が在る VPC の destroy（実環境テストの VPC には workload が無い）
- Policy が掛かるのは reference の plan だけである。env の plan に掛けるかは、env への配線の変更が決める
- `terraform test` は子の module の resource を assert から参照できないので、このユースケースの直下のテストは子の module の出力だけを見る。resource の中身は、子の module のテストと Policy が見る

## 公式実装の参照（[ADR-0206](../../docs/adr/0206-official-implementations-as-reference.md) 決定7・8）

参照日: 2026-12-08

- AWS Security Hub の EC2 のコントロール（EC2.10・EC2.55・EC2.56・EC2.57・EC2.58・EC2.60）
- AWS PrivateLink Guide の「Control access to VPC endpoints using endpoint policies」「Gateway endpoints for Amazon S3」「CloudWatch metrics for AWS PrivateLink」
- Amazon ECR User Guide の「Amazon ECR interface VPC endpoints」、Amazon ECS Developer Guide の「Amazon ECS task execution IAM role」、AWS Managed Policy Reference の `AmazonECSTaskExecutionRolePolicy`
- IAM User Guide の「AWS global condition context keys」
- AWS Provider v6.73.0 の `aws_vpc_endpoint`・`aws_vpc_endpoint_policy`・3つの association 型・`aws_vpc_security_group_ingress_rule`・`aws_vpc_endpoint_service` の文書と、`internal/service/ec2/` の `vpc_endpoint.go`・`vpc_endpoint_policy.go`・`vpc_route_table.go`
- aws-samples の `data-perimeter-policy-examples` の `vpc_endpoint_policies/`（単独の根拠にしていない）
- 検証の fixture（`tests/integration/replica/`）: AWS Security Hub の EC2.2・EC2.6・EC2.15・SNS.1

AWS が publisher の Terraform Registry の module の endpoint の実装は、参照していない。

採用した知見:

- endpoint policy を必ず付ける。既定の policy は全許可である（PrivateLink Guide）
- gateway 型の `Principal` は `"*"` とし、主体を条件キーで限る（PrivateLink Guide）
- 主体の側と資源の側の両方を条件で限る（data perimeter の例、IAM User Guide）
- ECR の2つの endpoint に同じ policy を付ける。`ecr.dkr` の private DNS を有効にする（ECR User Guide）
- S3 の gateway 型の policy を、ECR の layer の Bucket の `s3:GetObject` の1文にする（ECR User Guide の「Minimum Amazon S3 Bucket Permissions for Amazon ECR」）
- 機能の Action を、Fargate の task execution role が要る Action に合わせる（`AmazonECSTaskExecutionRolePolicy`、ECS Developer Guide）
- S3 は gateway 型で持つ（PrivateLink Guide。VPC の中からの到達に追加の料金が掛からない）
- 検証の fixture の subnet は、公開 IP を自動で割り当てない（EC2.15）。Topic は KMS の鍵で暗号化する（SNS.1）

採用しなかった知見と理由:

- ECR と ECS の文書の「endpoint の Security Group は、private subnet の CIDR からの 443 を許す」: Security Group の参照なら、送信元を subnet の全体ではなく、許可した消費者に絞れる（[ADR-0301](../../docs/adr/0301-least-privilege-policy.md) 決定14）
- ECR の文書の「S3 の gateway 型の endpoint は全許可でよい」: [private-aws-access/ADR-0201](docs/adr/0201-endpoint-policy-boundary.md) 案D
- data perimeter の例の `Action` の `"*"` と、組織の単位の条件: 同 案A・案B
- data perimeter の例の、AWS の service の主体（`aws:PrincipalIsAWSService`）と AWS 所有の Bucket の一覧の文: それを要る呼び出しを VPC の中から行う消費者が居ない
- `aws_vpc_endpoint_policy` と3つの association 型: [private-aws-access/ADR-0101](docs/adr/0101-endpoints-derived-from-consumer-capabilities.md) 案D、[ADR-0201](docs/adr/0201-endpoint-policy-boundary.md) 決定5
- Security Hub の EC2.10・EC2.57・EC2.58・EC2.60: 下の逸脱
- Security Hub の EC2.2・EC2.6（検証の fixture の VPC）: 下の逸脱

## 公式推奨からの逸脱（[ADR-0207](../../docs/adr/0207-default-value-policy.md) 決定11）

AWS Security Hub の EC2.10・EC2.57・EC2.58・EC2.60 に従わない。`image_pull` を使う消費者が居ない VPC では、EC2.55・EC2.56 にも従わない。その service を VPC の中から呼ぶ消費者が居ない endpoint を、コントロールを満たすためだけに置かない。記録は [private-aws-access/ADR-0101](docs/adr/0101-endpoints-derived-from-consumer-capabilities.md) 決定8 が持つ。

検証の fixture（`tests/integration/replica/`）の VPC は、AWS Security Hub の EC2.2・EC2.6 に従わない。既定の Security Group を Terraform の管理下に置かず、Flow Logs を置かない。この VPC は1回の run の間だけ在り、ENI を持つ計算資源を載せない。記録は [private-aws-access/ADR-0301](docs/adr/0301-disposable-fixture-vpc-deviations.md) が持つ。

alarm の閾値は、AWS の推奨値が無いので、このリポジトリの判断である（[private-aws-access/ADR-0202](docs/adr/0202-endpoint-alarm.md) 決定3）。

## 版

- AWS Provider は `>= 6.68.0, < 7.0.0`。`terraform test` は v6.73.0 で走らせた。reference の lock の版は `providers/` の正本が持つ
- Terraform は `>= 1.7.0, < 2.0.0`
