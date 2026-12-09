# ADR-0301: 実環境テストの fixture の VPC は、既定の Security Group を管理下に置かず、Flow Logs を持たないまま使い捨てる

- Status: Accepted
- Date: 2026-12-09
- Scope: private-aws-access
- Related: repository-wide/ADR-0102, repository-wide/ADR-0207, repository-wide/ADR-0401, deployment-identity/ADR-0201, private-aws-access/ADR-0101

## Context

このユースケースの実環境テスト（repository-wide/ADR-0401 (testing-policy) 決定14）は、検証の fixture（`tests/integration/replica/`）が sandbox に複製を作り、読み戻し、破棄する。ユースケースは VPC を持たないので、fixture が VPC・subnet・Route Table・消費者の役の Security Group・通知先の Topic を前提として直に持つ（repository-wide/ADR-0102 (use-case-centric-scope) 決定12 の「入力が名指す前提の resource」）。

fixture の VPC は、Security Hub の2つのコントロールに当たる。

- EC2.2「VPC default security groups should not allow inbound or outbound traffic」（重さ High）。VPC を作ると、AWS は既定の Security Group を一緒に作る。その既定の規則は、同じ Security Group からの inbound と、すべての outbound を許す。コントロールの直し方は「remove all inbound and outbound rules from the default security groups」である。
- EC2.6「VPC flow logging should be enabled in all VPCs」（重さ Medium）。

もう1つ、Control Tower の service-managed standard に残る EC2.22「Unused Amazon EC2 security groups should be removed」に、消費者の役の Security Group（ENI に付かない）が当たる。EC2.22 は 2023-09-20 に AWS Foundational Security Best Practices から外れている。

検証の role（deployment-identity/ADR-0201 (enumerated-permissions) 決定23）は、EC2 の資源の作成を要求の tag の対で、変更と削除を資源の tag の対で限る。作成の時のほかの `ec2:CreateTags` を持たない。

## Decision

1. fixture の VPC の既定の Security Group を、Terraform の管理下に置かない（`aws_default_security_group` を置かない）。規則は AWS の既定のまま残る。
2. fixture の VPC に Flow Logs を置かない。
3. fixture の VPC に、ENI を持つ計算資源（instance・Task・Lambda）を置かない。endpoint には、ユースケースが作る機能ごとの Security Group だけが付く（private-aws-access/ADR-0101 決定4・5）。
4. fixture の VPC は、1回の run の間だけ在る。run の終わりに破棄し、残れば残存の照合（repository-wide/ADR-0401 決定16）が赤にする。
5. 決定1・2 は、公式推奨からの逸脱である（repository-wide/ADR-0207 (default-value-policy) 決定11）。

    | 項目 | 中身 |
    | --- | --- |
    | 外れる推奨 | Security Hub EC2.2、EC2.6。Control Tower の標準を有効にした環境では EC2.22 |
    | 外れる理由 | EC2.2: 既定の Security Group の規則を消すには、VPC が暗黙に作った資源への `ec2:RevokeSecurityGroupIngress`・`RevokeSecurityGroupEgress` が要る。既定の Security Group が VPC の作成の tag を継ぐかは AWS の文書に無く、継がなければ、検証の role の資源の tag の条件の外になる。EC2.6: fixture は入力が名指す前提だけを持てる。Flow Logs とその宛先を、このユースケースの入力は名指さない。EC2.22: 消費者の役の Security Group は、`ingress_from` の送信元として在ることが目的で、ENI に付ける主体を fixture は持てない（決定3） |
    | ユースケース上の制約 | fixture の VPC は workload を載せない。外部への経路を持たない（Route Table は `route = []`、Internet Gateway と NAT を置かない） |
    | 影響（security / availability / cost） | security: 既定の Security Group を使う ENI が無い（決定3。endpoint の作成は Security Group を名指すので、既定のものは付かない。`endpoints` の段が、endpoint に付いた Security Group の集合を実物で見る）。Flow Logs が無いので、run の間の通信の記録は残らない。通信を出す主体は居ない。Security Hub を有効にした sandbox では、run の間（上限は検証の job の `timeout-minutes`）だけ、fixture の VPC と既定の Security Group に所見が出うる。Control Tower の標準では、消費者の役の Security Group 2つにも出うる。破棄で資源が消えれば所見も消える。availability・cost: 影響は無い |
    | 代替案 | 下の案A〜案C |
    | 見直し条件 | 下の「見直し条件」 |

## 検討した代替案

### 案A: 既定の Security Group を管理下に置く

`aws_default_security_group` は、既に在る Security Group を取り込み、規則を取り消し、tag を付ける。検証の role に、tag の条件の外の Security Group の規則の取り消しと、既に在る資源への `ec2:CreateTags` を足すことになる。常駐の VPC の既定の Security Group にも届く権限になり、安全側を弱める。

### 案B: Flow Logs を置く

repository-wide/ADR-0102 決定12 の書き換えと、Log Group・role・配送の権限が要る。fixture は一般 module（`modules/vpc`）を呼べない（層の検査 `LY203`・`LY207`）。

### 案C: 消費者の役の Security Group を ENI に付ける

計算資源か ENI を fixture が持つことになり、決定3 に反する。

## 意図的に捨てるもの

- fixture の VPC での、Security Hub の EC2.2・EC2.6 の充足（Control Tower の標準では EC2.22 も）
- run の間の、fixture の VPC の通信の記録

## 保証範囲

- endpoint に、機能ごとの Security Group だけが付いていること（既定の Security Group が付いていないこと）は、sandbox の実環境テスト（`scripts/replica-probe-private-aws-access` の `endpoints` の段）が見る。
- fixture が `aws_default_security_group`・`aws_flow_log`・計算資源を持たないことを見る検査は無い。fixture の変更のレビューが見る。
- 既定の Security Group を使う ENI が無いことは、決定3 からの推論で、実物では観測しない。

## 検証方法

- sandbox の実環境テスト（`endpoints` の段、残存の照合）。
- KICS の query「VPC FlowLogs Disabled」の抑止（fixture の `main.tf` の先頭。理由と撤回の条件つき）。
- Checkov の CKV2_AWS_11・CKV2_AWS_12・CKV2_AWS_5 の抑止（fixture の `main.tf` の各 resource）と、Trivy の AWS-0178 の抑止（`.trivyignore.yaml`。paths は fixture の `main.tf` だけ）。どれも理由と撤回の条件つき。

## 影響

- README の「公式推奨からの逸脱」に1段落を足す。
- Security Hub を有効にした sandbox の運用者は、run の間の所見を、この ADR に照らして読む。

## 見直し条件

- 到達の検証が、fixture にクライアントを置く形になったとき。
- 既定の Security Group が VPC の作成の tag を継ぐことが実環境で分かったとき（継ぐなら、検証の role の資源の tag の条件の内で規則を消せる）。
- fixture が外部への経路を持つとき。
