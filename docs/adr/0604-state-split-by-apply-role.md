# ADR-0604: state を apply する role ごとに分け、env ごとに identity と workload の2つの root とする

- Status: Accepted
- Date: 2026-10-22
- Scope: repository-wide
- Related: ADR-0102, ADR-0205, ADR-0301, ADR-0401, ADR-0402, ADR-0601, ADR-0602, ADR-0605

## Context

Terraform は、1つの root の中でだけ resource と module の出力をつなぐ。root をまたぐ受け渡しは remote state か SSM Parameter になり、依存の順序も Terraform ではなく apply の手順が持つ。ADR-0102 決定16 は、usecase の間の受け渡しを「env が送り側の output を受け側の `variable` へ渡す」形を主とし、root をまたぐ形をその代わりとして置く。

一方、1回の apply は CI が assume した1つの role で走る（ADR-0602 決定12）。ADR-0602 決定13 は、各アカウントの role を plan / apply / apply-identity と lock の解除の role に分け、bootstrap の構成物（同 決定1）を apply-identity だけに変更させる。bootstrap の構成物を他の usecase と同じ root に置くと、他の usecase の apply が、IAM と state backend を書き換えられる role で走る。

state を細かく分ける利点は、誤った apply と state の破損の範囲を狭めることである。ただし role の組がアカウントごとに固定である以上、IAM の上での範囲は分割しても狭まらない。plan の role は state をすべて読むので（ADR-0602 決定13）、state に入る秘密値の読み手も狭まらない。分割の費用は、root をまたぐ受け渡しと、apply の順序と、途中で失敗したときの組合せである。

各アカウントは自分の state Bucket を持つ。管理アカウントの Bucket には、管理アカウントの state を置く。

## Decision

### env とアカウント

1. 本 ADR は、1つの env が1つのアカウントに対応する構成を対象とする。1つのアカウントに複数の env を置く構成はサポートしない（`docs/v1.0-plan/scope.md` 第10.1節）ので、その root と key を定めない。

### root の単位

2. 1つの env の root を、identity root と workload root の2つとする。これ以外の root を env に置かない。
3. identity root は、bootstrap の構成物と統制の構成物（ADR-0602 決定1）を持つ usecase だけを呼び、apply-identity の role で apply する。統制の構成物を持つ usecase（`organization-baseline`）を呼ぶのは、管理アカウントの identity root だけである。アカウントの前提の構成物（ADR-0602 決定1）も identity root が持ち、bootstrap の構成物を持つ usecase に置く。それを前提にする workload root の usecase と同じ apply で作ると成り立たないからである。それを前提にする workload root の usecase は、その構成物を作らず、識別子を入力で受けず、AWS が決める名前で存在を plan の中で読み、無ければ plan で失敗させる。これは ADR-0102 決定16 の、名前を AWS が決める構成物の例外に当たる。
4. workload root は、identity root が呼ぶもの以外のすべての usecase を呼び、apply の role で apply する。identity root と workload root の間の受け渡しは、root をまたぐ受け渡し（ADR-0102 決定16）である。
5. workload root は `env/<env>/` の直下の `*.tf` とし、identity root は `env/<env>/identity/` の直下の `*.tf` とする。provider の依存の lock（`.terraform.lock.hcl`）は root ごとに持つ（ADR-0205 決定9）。
6. 管理アカウントの identity root は、メンバーアカウントを立ち上げる間に限り、そのメンバーアカウントの bootstrap の構成物とアカウントの前提の構成物も呼ぶ。その state は管理アカウントの Bucket に置く。立ち上げの後、メンバーアカウントの identity root が `import` block で取り込み、管理アカウントの identity root は `removed` block（`destroy = false`）で手放す。取り込みは、state を書く前に plan で突合する（ADR-0602 決定6・8）。管理アカウントの identity root に、メンバーアカウントの bootstrap の構成物を手放す `removed` block を足す変更は、そのメンバーの identity root の CI の plan が変更なしと取り込んだ構成物の存在を示さない限り、リリース線の gate を通らない。管理アカウントの identity root の plan の入口は、メンバーアカウントの identity root が在る間、管理アカウントの state が持つそのメンバーの bootstrap の構成物の resource が、メンバーの identity root の `import` block の取り込み先にすべて書かれていることを求める。管理アカウントの identity root の plan の入口と apply の入口は、管理アカウントの state が持つメンバーアカウントの bootstrap の構成物の resource の削除（置換を含む）と、`moved` block による別の名前の module への移動を含む plan で失敗する。手放しは `removed` block（`destroy = false`）による管理からの除外であり、削除ではない。検証の器の env（ADR-0601 決定4 の例外）は Pull Request の plan を持たない（決定8）。その env の構成物を手放す `removed` block を足す変更は、リリース線の gate では、その env の identity root の存在と、管理アカウントのデプロイブランチの ruleset の宣言が sandbox への apply（ADR-0603 決定33）を required とすることを求められる。その sandbox への apply は、その env の identity root の apply の前の plan が、変更なしと取り込んだ構成物の存在を示さない限り、apply せずに失敗する。手放しは管理アカウントのデプロイブランチへの merge の後に当たるので、宣言した ruleset が実態に当たっている限り、順序はその Pull Request の required が保証する。メンバーアカウントの identity root の state がその bootstrap の構成物を持たないとき、その root の plan と apply の入口は、作成と削除を含む plan で失敗する。この経路は ADR-0602 決定9 の cross-account access であり、ADR-0301 決定18 に従う。メンバーアカウントの bootstrap の構成物を、管理アカウントの identity root の apply は、apply-identity の role がそのアカウントの `OrganizationAccountAccessRole` を引き受けて変更する。plan は、plan の role が、そのアカウントにだけ置く立ち上げ用の読み取りの role を引き受けて読む。読み取りの role は統制の構成物として管理アカウントから配り、信頼条件を管理アカウントの plan の role に限り、変更系の権限を持たない。plan の role に `OrganizationAccountAccessRole` を引き受けさせない（ADR-0602 決定13）。どちらの role の引き受けも、立ち上げの中のアカウントに限って IAM で許し、立ち上げの中でないメンバーアカウントでは SCP で拒む。

### state と lock

7. 各 root の state は、そのアカウントの state Bucket に、root ごとに固定した1つの key で置く。identity root は `identity/terraform.tfstate`、workload root は `workload/terraform.tfstate` とする。CLI の workspace を使わない。backend は state を暗号化する設定（`encrypt = true`）とし、鍵の指定（`kms_key_id`）はソースに書かず init で渡す。
8. lock は、S3 backend が state の key の隣に置く lock file（`<key>.tflock`）で取る。plan の role は state にも lock file にも書き込まない（ADR-0602 決定13）。したがって plan は lock を取らずに実行する。apply は lock を取る（ADR-0601 決定16）。apply が途中で止まって残った lock file を CI から消すのは、lock の解除の role（ADR-0602 決定13）だけとする。消してよいのは、apply の job の実行時間の上限を超えて残った lock だけであり、読んだ版と同じ版であることを条件に消す。lock の解除の実行は、apply の実行を待たせず、取り消さない。消すのは、CI のランナーが apply の job か lock を残す job で取った lock だけである。

   lock の解除の role の権限は、lock が残る障害が起きるまで使われない。障害の前に実物で一度評価できるように、root ごとに、lock を残す job を1つ置く。lock を残す job は、その root の apply の job と同じ role・environment・concurrency の group で、その root の lock を取る。state と AWS の resource を変えず、apply せず、lock を外さずに終わる。起動は手動の起動だけとする（ADR-0602 決定14）。sandbox（ADR-0601 決定4 の例外）の root には置かない。sandbox の apply の role は Pull Request の起動でだけ引き受ける（ADR-0602 決定14）ので、手動の起動で lock を取れない。sandbox の lock の解除の role は、lock が残る障害が起きるまで実物で評価されない。

### 書き込みの分離

9. 各 apply の role は、自分が apply する root の key と lock file だけに書き込める。lock の解除の role は、対応する root の lock file を消すことだけができる。それ以外の key と lock file への書き込みは、state Bucket の bucket policy で拒否する。拒否は role の ARN で書く。
10. apply の role と lock の解除の role は、state Bucket と、state の暗号化に使う鍵の設定を変更する有効な権限を持たない。対象は bucket policy、版管理、暗号化、lifecycle、object の版の削除、鍵の key policy である。これらを変更できるのは apply-identity の role だけとする。apply の role は、統制の構成物（ADR-0602 決定1）を変更する有効な権限も持たない。

### stateful な resource の保護

11. identity root と workload root の plan に、保護の対象として宣言した型の resource の削除、置換、または管理からの除外（`removed` block の `destroy = false`）が含まれる場合、Policy Test で失敗させる。対象の型の宣言は、その Policy Test が持つ（ADR-0402）。state Bucket の型を必ず含める。この Policy Test は、Pull Request の plan と、apply の job が apply する plan の両方に掛ける。apply の job は、失敗したら apply しない。
12. 意図した削除、置換、管理からの除外は、対象の address と理由を、許可の宣言に足すことで明示する。許可の宣言は root ごとに持つ。許可の宣言のうち、その root の plan のどの削除・置換・管理からの除外にも当たらない項目は、Policy Test で失敗させる。Policy Test は、保護の対象の型ごとに、削除と同じく取り返しのつかない属性の変更（例: 版を消す日数の短縮）を宣言してよい。その変更も、対象の address と理由を root ごとの許可の宣言に足すことで明示し、どの変更にも当たらない項目を Policy Test で失敗させる。どの属性の変更を宣言するかとその理由は、その型を持つユースケースの ADR が持つ。
13. ADR-0402 決定17 が宣言する引数を書く変更を、許可の宣言によらず、決定11 の Policy Test で失敗させる。書く変更は次のとおりとする。
    - 作成と置換: plan で決まった値が、書かないときの値でない
    - 更新: plan で決まった値が変更の前の値と異なる、または値が plan で決まらない

### サービス基盤のリポジトリとの境界

14. dev・stg・prd・sandbox の各 identity root は、サービス基盤のリポジトリ（本リポジトリとは別に、それらのアカウントのサービス資源を持つリポジトリ）のために、state Bucket・plan の出力の Bucket・apply の出力の Bucket を1つずつと、state の鍵と出力の鍵を1本ずつ払い出す。本リポジトリ（管理基盤のリポジトリ）の2つの root と固定の key は決定2-13 に従う。サービス基盤のリポジトリの root の構成と state の分け方は、サービス基盤のリポジトリが決める。
15. 払い出す Bucket と鍵は bootstrap の構成物（ADR-0602 (bootstrap-and-ci-authentication) 決定1）として identity root が持ち、apply-identity の role で apply する。サービス基盤のリポジトリの state と plan と apply の出力は、払い出した Bucket と鍵に置き、本リポジトリの state Bucket と state の鍵（決定7）と、plan と apply の出力の Bucket と出力の鍵（ADR-0602 (bootstrap-and-ci-authentication) 決定13）を使わない。
16. サービス基盤のリポジトリの CI の3つの role（ADR-0602 (bootstrap-and-ci-authentication) 決定20）に付ける boundary は、本リポジトリの state Bucket・plan の出力の Bucket・apply の出力の Bucket とその object、state の鍵と出力の鍵の ARN を対象とする操作を明示的に拒否する。本リポジトリの鍵の Key Policy は、サービス基盤のリポジトリの CI に暗号の操作を許さない。逆向きにも、本リポジトリの CI の role に、払い出した Bucket の object の読み書きと払い出した鍵の復号を与えない。CI のうち、払い出した Bucket と鍵の設定を管理するのは、本リポジトリの apply-identity の role とする。
17. 検証の器の env（sandbox。ADR-0601 (change-delivery-path) 決定4 の例外）では、両方のリポジトリの実環境テストが同じ排他を取得してから複製を作り、期待残存の照合（ADR-0401 (testing-policy) 決定16）と掃除が終わってから解放する。この排他は state の lock file（決定8）と別にする。排他の方式は本 ADR で定めない。

## 検討した代替案

### 案A: ライフサイクル単位で分ける

workload root を foundation / network / data / app などに分ける。data 系を app と同じ apply から外せる。ただし層をまたぐ受け渡しが remote state か SSM になり、ADR-0102 決定16 の主な形が層の境界で使えなくなる。usecase を足すたびに、どの層に入れるかの判断が要る。data 系の保護は決定11-12 でも取れる。

### 案B: usecase ごとに root を分ける

誤った apply と state の破損の範囲が最も狭い。ただし usecase の間の受け渡しがすべて root をまたぎ、apply の順序を usecase の依存関係から組み立てる必要がある。env が usecase を組み合わせるという ADR-0102 決定12 の形が、Terraform から apply の手順へ移る。

### 案C: 機構の単位で分ける

DNS / CDN / Server などの root に分ける。1つの usecase は複数の機構を持つので、env が usecase だけを呼ぶ限り成立しない（ADR-0102 決定11）。成立させるには usecase を機構の単位で作り直すことになり、ADR-0102 が採らなかったサービス単位の形になる。証明書と alias record のように、機構の間で循環する受け渡しも生じる。

### 案D: env を1つの root にする

受け渡しも順序も最も単純になる。ただし bootstrap の構成物を、apply の role で apply することになる。apply の role に IAM と state backend を書き換える権限を与えるか、apply-identity の role で workload を apply するかのどちらかになり、ADR-0602 決定13 が role を分けた意味が消える。

### 案E: 管理アカウントに、統制の構成物だけを持つ3つ目の root を置く

identity root を bootstrap の構成物に限ったまま、統制を workload からも切り離せる。ただし root と、それを当てる role と environment が1組増える。apply-identity の role はもともと CI の role を作り変えられるので、統制を別の role に分けても、到達できる範囲の分離はほとんど得られない。

### 評価

| 評価軸 | 案A: ライフサイクル | 案B: usecase | 案C: 機構 | 案D: env で1つ | 採用案: identity と workload |
| --- | --- | --- | --- | --- | --- |
| Security | 中（role は増えない） | 中（role は増えない） | 中 | 低（role の分離が消える） | 高 |
| Testability | 中（層をまたぐ受け渡しの検証が要る） | 低（順序の組合せが多い） | 低 | 高 | 高 |
| Contract Clarity | 中 | 低（受け渡しがすべて root をまたぐ） | 低（usecase が分割される） | 高 | 高 |
| Maintainability | 中（層の割り当てが要る） | 低 | 低 | 高 | 高 |
| Scope Control | 中 | 中 | 低 | 高 | 高 |

評価軸の定義は ADR-0101 を参照する。

## 意図的に捨てるもの

- 誤った apply と state の破損を、env の workload より狭い範囲に閉じること
- 管理アカウントの identity root の plan と apply を、bootstrap の構成物に限ること
- workload の中の変更を、並行して apply すること
- サービス基盤のリポジトリの state を、本リポジトリの state Bucket の中の key として分けること（決定14-15）

## 保証範囲

- 保証すること:
  - IAM principal である apply の role のセッションが、identity root の state と lock file と state Bucket の ARN を対象とする要求で読み取り以外の Action を、state Bucket のすべての object の版の削除を、state の鍵の ARN を対象とする要求でその Key Policy がアカウントへ委任する Action を、許されないこと（明示の Deny の優先と、apply の role の権限の与え方を持つ use-case の Policy Test が reference の plan で見る拒否から導く。前提と除外は ADR-0602 の保証範囲）
  - 保護の対象として宣言した型の resource の削除、置換、管理からの除外と、宣言した取り返しのつかない属性の変更が、許可の宣言なしに、plan を経る apply へ進まないこと
  - 決定13 の書く変更が、plan を経る apply へ進まないこと（決定13）
  - メンバーアカウントの bootstrap の構成物の resource の削除と置換が、型を問わず、管理アカウントの identity root の Pull Request の plan の入口と apply の入口の両方を通らないこと（決定6。module の名前が `<ユースケース>_<env>` の形であることに依る）
- 保証しないこと:
  - 管理アカウントの root による state Bucket への書き込みと、bucket policy の削除（ADR-0602 決定11）
  - apply の role が作るか渡す別の主体による、identity root の state の書き換えと、state Bucket と state の鍵の設定の変更。state Bucket の ARN を通らない要求（S3 の access point 等）による変更（ADR-0602 の保証範囲）
  - workload root の中での、誤った apply の影響の局所化
  - workload root が大きくなったときの plan の時間と、apply のロックの待ち
  - 宣言していない型の resource の削除と置換。plan を経ない操作（`terraform destroy` 等）による削除
  - 対象の Bucket が plan で決まらない lifecycle を作るときに、同じ Bucket の既存の lifecycle と突き合わせること
  - 宣言した引数に、実体から読み戻す値と同じ値を書くこと（差分が出ない）と、作成と置換で plan で決まらない値を書くこと。後者は、書かない引数も作成では plan で決まらないので区別できず、apply の後は前者として残る。module が書く引数は、reference の plan で書かないときの値でなければ ADR-0402 決定18 の Policy Test が落とす
  - 検証の器の env の構成物の手放しの順序を、宣言した ruleset が実態に適用される前に保証すること（ADR-0603 決定30 により、適用は人が行う）
  - 管理アカウントの identity root の state にだけ在り、メンバーアカウントの identity root の設定に無い構成物のうち、resource の block の単位で import block に書かれたものの instance の欠けと、メンバーアカウントの identity root を足す前のもの。手放すと、どちらの state も持たない（メンバーの設定に在って取り込みが漏れた構成物は、作成として plan に出るので検査が止める）
  - 決定14-16 の払い出しと拒否。その検査は未配線で、払い出しを置く変更が作る（検証方法）。検査が見るのは reference の plan の policy・対象の ARN・role への付与であり、サービス基盤のリポジトリの CI の role が、boundary の拒否のほかの経路で本リポジトリの state に届かないことは保証しない
  - サービス基盤のリポジトリの root の構成、state の分け方、lock、stateful な resource の保護（決定14。サービス基盤のリポジトリが持つ）
  - 決定17 の排他。方式を置く変更までは成り立たない

## 検証方法

- Static Analysis（`make root-check`）: 次の2つを検査する（決定3・4）
  - `env/<env>/identity/` が bootstrap の構成物か統制の構成物を持つ usecase 以外を呼ばないこと。統制の構成物を持つ usecase を、管理アカウント以外の identity root が呼ばないこと
  - `env/<env>/` の直下がそれらの usecase を呼ばないこと
- Static Analysis（`make root-check`）: 各 root の backend の key が決定7 の値であり、lock file を使う設定であること（決定7・8）
- Unit Test（`scripts/tf-local`）: plan の入口が lock を取らず、apply の入口と lock を残す入口が取ること。lock を残す入口が apply しないこと（決定8）
- Unit Test（`scripts/tf-local`）: lock の解除が消す lock の経過時間の閾値が、apply の job の `timeout-minutes` を超えること。削除が、読んだ版の ETag を条件にすること。CI のランナー以外が取った lock を消さないこと（決定8）
- Static Analysis（`make oidc-job-lint`）: lock の解除の job が、同じ root の apply の job と異なる concurrency の group を持ち、実行中の run を取り消さないこと（決定8）
- Static Analysis（`make oidc-job-lint`）: `env/` の下で `*.tf` を持つディレクトリ（`.terraform` の下を除く）が決定5 の配置にだけ在り、その各 root に、その root を plan する job が1つ以上、apply する job と lock の解除の job と lock を残す job が1つずつあること。sandbox（ADR-0601 決定4 の例外）の root は、plan する job と lock を残す job を持たないこと（決定2-5・8）
- Static Analysis（`make oidc-job-lint`）: lock を残す job が、同じ root の apply の job と同じ role・environment・concurrency の group を持ち、実行中の run を取り消さず、起動が入力の無い手動の起動だけで、terraform を lock を残す入口でだけ走らせること（決定8）
- Static Analysis（`make oidc-job-lint`）: apply・lock の解除・lock を残す job が取る role が、走らせる入口の root に対応すること（identity root は `apply-identity`・`unlock-identity`、workload root は `apply`・`unlock`）（決定3・4・8）
- Static Analysis: apply の job が、apply する plan に決定11-13 の Policy Test を掛け、その成功を apply の条件にしていること（決定11）
- Policy Test（`plan.state_backend_write_deny`）: state Bucket の bucket policy が、各 apply の role の ARN について、もう一方の root の key と lock file への書き込みを拒否し、lock の解除の role の ARN について、対応する root の lock file の削除のほかの書き込みを拒否すること（決定9）
- Policy Test（apply の role と lock の解除の role の権限の与え方を持つ use-case の Policy Test）: reference の plan で、apply の role が、state Bucket と identity root の state と lock file の ARN への読み取り以外の Action と、state Bucket のすべての object への `s3:DeleteObjectVersion` と、state の鍵の Key Policy がアカウントへ委任する Action を、条件なしで拒まれること。lock の解除の role の Allow が、対応する root の lock file の一覧・読み取り・削除に限られること（決定10）
- Policy Test: identity root と workload root の plan が、許可の宣言に無い、対象の型の resource の削除、置換、管理からの除外と、宣言した取り返しのつかない属性の変更を含まないこと。各 root の許可の宣言に、その root の plan のどれにも当たらない項目が無いこと。決定13 の書く変更を含まないこと（決定11-13）。違反する入力と違反しない入力の両方で検証する（ADR-0402）
- Policy Test（アカウントの前提の構成物を持つ use-case の Policy Test。検査の形はその use-case の ADR が持つ）: reference の plan で、宣言した前提の構成物が identity root の bootstrap の usecase の下にだけ在り、workload root の usecase の下に無いこと（決定3）
- Unit Test（前提の構成物を読む workload root の usecase）: 前提の構成物の data source の postcondition が、別の実体で plan を落とすこと（決定3）
- Unit Test（`scripts/lib/bootstrapclose`・`scripts/tf-local`）: 管理アカウントの identity root にそのメンバーの bootstrap の構成物を手放す `removed` block が在るとき、メンバーアカウントの identity root の plan の入口が、変更を含む plan、取り込んだ module の resource を持たない plan、`destroy = false` でない `removed` block、管理アカウントの identity root を読めないこと、`removed` block の数が独立に数えた数と違うことで失敗すること。管理アカウントの identity root の plan の入口が、`removed` block が名指す env のメンバーの plan が gate に数えられないとき失敗すること。管理アカウントの identity root の plan の入口が、メンバーの identity root が在り、管理アカウントの state のそのメンバーの bootstrap の resource のどれかに `import` block が無いとき失敗すること。検証の器の env を名指す `removed` block について、その env の identity root が無いか、管理アカウントのデプロイブランチの ruleset の宣言が sandbox への apply を required としないか、その env の identity root の apply の入口が無いとき失敗すること。検証の器の env の identity root の apply の入口が、変更を含む plan と取り込んだ module の resource を持たない plan で、apply せずに失敗すること。管理アカウントの identity root の plan の入口と apply の入口が、名前が `<ユースケース>_` で始まる module の resource の削除か置換か、別の名前の module への移動を含む plan で失敗すること（決定6）
- Unit Test（`scripts/tf-local`）: メンバーアカウントの identity root の state が bootstrap の構成物を持たないとき、plan と apply の入口が作成か削除を含む plan で失敗し、apply しないこと（決定6）

- Policy Test（払い出しを持つ use-case の Policy Test。未配線）: reference の plan で、サービス基盤のリポジトリの CI の3つの role に付ける boundary が、本リポジトリの3つの Bucket とその object、2つの鍵の ARN を対象とする操作を拒否し、その boundary が3つの role に付くこと。本リポジトリの CI の role の権限に、払い出した Bucket の object の読み書きと払い出した鍵の復号が無く、払い出した state の鍵と出力の鍵の Key Policy の暗号の操作の許可先に、本リポジトリの CI の role が無いこと。本リポジトリの state の鍵と出力の鍵の Key Policy が、サービス基盤のリポジトリの CI の role に暗号の操作を許さないこと（決定16）
- Unit Test（払い出しを持つ use-case。未配線）: 払い出しの資源を dev・stg・prd・sandbox の identity root だけが持ち、管理・security・log-archive の identity root が持たないこと。7つの identity root が同じ usecase を呼ぶので、root ごとに資源の有無を見る（決定14-15）
- 実環境の受け入れ（未配線）: 共有の排他について、同時に起動して一方だけが取得できることと、中断から戻しても後の実行の排他を消さないこと。サービス基盤のリポジトリの実際の role で、本リポジトリの state の読み取りと統制の構成物の変更が拒まれること（決定16-17）

## 影響

- state Bucket は、2つの key と lock file ごとの書き込みの拒否と、lock の解除の role に lock file の削除だけを許す拒否を、bucket policy に持つ。
- workload root の plan と apply は、env の workload 全体を対象にする。変更が1つの usecase に閉じていても、env の workload 全体をロックする。
- plan は lock を取らないので、apply と並行して走ると、apply の途中の state を読むことがある。apply は merge された commit で lock を取って実行するので（ADR-0601 決定6・16）、lock を取らない plan の結果は apply の内容を決めない。
- lock を残す job を起動すると、その root の apply は、lock を外すまで（lock の解除が消せるのは apply の job の実行時間の上限を超えた後）止まる。起動できるのは、その env のデプロイブランチで workflow を手動で起動できる主体である。
- stateful な resource を意図して削除するには、許可の宣言に address と理由を足す変更を通す。削除が済んだ後の変更で、その項目を取り除く。

## 見直し条件

- workload root の plan の時間や apply のロックの待ちが、変更の経路を妨げるようになった場合
- 決定11-13 で防げない、stateful な resource の事故が起きた場合
- apply の role を usecase ごとや層ごとに分けると決めた場合
- 1つのアカウントに複数の env を置く構成を、サポートの対象にすると決めた場合
- 管理基盤だけの配布と昇格を要件から外し、同じ主体が両方のリポジトリの変更を承認し適用すると決めた場合（1つのリポジトリにまとめる要否を見直す）
