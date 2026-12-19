# ADR-0606: Terraform の外の AWS の書き込みを、承認した manifest だけで行い、記録する

- Status: Proposed
- Date: 2026-12-16
- Scope: repository-wide
- Related: ADR-0101, ADR-0204, ADR-0301, ADR-0401, ADR-0501, ADR-0504, ADR-0601, ADR-0602, ADR-0604, ADR-0701, ADR-0702, state-backend/ADR-0104, audit-evidence/ADR-0102

## Context

インフラの正となる状態は、Git の Terraform の宣言である（ADR-0601 (change-delivery-path) 決定1）。それでも、AWS の API を直接呼ぶほかない書き込みが残る。

- Terraform が作らない資源（AWS が作る既定の VPC）
- state から外した資源の後始末（鍵の削除の予約、Topic の削除）
- 一回限りの操作（backfill の job の起動）
- CI の role では行えない回復（ADR-0602 (bootstrap-and-ci-authentication) 決定9）

いまは、`scripts/setup` の書き込みの入口（ADR-0702 (repository-operations-substrate) 決定26・27）と、人の手元の shell の2つで行っている。

手元の shell の作業は、誰が・どの承認で・何を打ち・AWS が何を返したかを残さない。手作業の37本を読んで分類した。shell の分岐・ループ・jq・待ちを持たずに1行1命令で書けるのは8本で、AWS の書き込みは0本だった。分岐と値の受け渡しは、実行の前に展開しなければ、承認の対象を固定できない。

`scripts/setup` の入口は、規律（前提の読み取り・差分・人の確認・閉じた書き込みの一覧・読み直し）を持つ。一方で、承認の記録と、行ごとの結果と、AWS の側の証跡との照合を持たない。

AWS CLI は、shell を通さなくても、引数と環境から任意の解釈を受ける。

- option の名前の省略と重複
- `--name=value`
- `--cli-input-json`
- 値の `file://`
- alias の `!` の shell
- 設定の `credential_process`

`--debug` の stderr は、要求 ID と一緒に session token を出す。

保証は、実行する主体の権限で決まる。break-glass の role は `AdministratorAccess` を持つ（ADR-0301 (least-privilege-policy) 決定19）。その主体は、どの機構も通らずに要求できる。

## Decision

### 範囲

1. Terraform の宣言の外の AWS の書き込みは、`ops-migrate`（運用機構。ADR-0702 (repository-operations-substrate) 決定1）の plan と apply で行う。対象は、どの root の宣言にも無い資源と、`removed` で state から外した資源に限る。
   - 移行のファイルは、対象が宣言の外である根拠を必須の欄に持つ（state から外した Pull Request、または Terraform が作らない理由）。
   - 移行のファイルは、リポジトリの `ops/` の下に置く（制御ファイルを除く）。plan は、その下の正規化した相対 path だけを受ける。
   - 移行のファイルの行は、書き込みの操作の argv をそのまま書く。値の要素の中の `${account_id}` だけは、plan が plan の session のアカウント（STS が返した、引き受けた role の session の ARN のアカウント）に置き換える。値でない要素（サービス・操作・option の名前）の `$` と、値の中の `${account_id}` の外の `$` は受けない。
   - Terraform の宣言で持てる資源の変更と、drift の解消（ADR-0601 (change-delivery-path) 決定13）に使わない。
2. `scripts/setup` の入口（ADR-0702 (repository-operations-substrate) 決定26・27）は、この ADR の対象外とする。`scripts/setup` の書き込みの入口をこの機構へ移すときは、入口ごとにこの ADR と ADR-0702 (repository-operations-substrate) を改める。

### plan と manifest

3. plan は読み取りだけを行い、承認の単位である manifest を作る。
   - manifest の行は、型付きの操作と、その操作から機構が一通りに生成した argv（表示と照合の形）の組とする。
   - 分岐・ループ・値の受け渡しは、plan の planner（機構の Go の閉じた一覧）が展開する。
   - plan の時点で確定できない先（AWS が返す識別子、次の分岐、待ちの後の状態）は、その manifest に含めない。待ちは manifest の境界とし、待ちの後の作業は次の plan で作る。
4. manifest は、型と配列の境界を保つ、鍵の順と空白を固定した JSON とし、承認の対象をその SHA-256 とする。manifest は次を含む。
   - 一回限りの実行 ID
   - リポジトリと commit
   - 移行のファイルの path と SHA-256
   - env・account・partition・region と、照合（決定17）で CloudTrail を引くリージョンの集合（region を含む）
   - 期待する role の ARN
   - 機構の binary の digest
   - 制御ファイルの digest
   - 作成と失効の時刻
   - plan の session（session の ARN・AssumedRoleId・access key の ID・窓）
   - 行（argv は決定1 の置き換えの後のもの）
   資格情報を含めない。承認の digest と、制御ファイルの照合（決定6・9）は、置き換えの後の argv に当てる。
5. 各行は、前提（書き込みの直前に読み直す読み取りの条件）と、再開の型（決定14）と、公開してよい要約（`scripts/lib/publicdiag` の文法に合うもの）を持つ。

### 実行

6. apply は、承認した digest の manifest だけを実行する。
   - 行ごとに、型付きの操作から argv を生成し直し、manifest の argv との完全一致を確かめる。
   - 制御ファイルの照合をやり直す。
   - 書き込みの直前に、その行の前提を読み直す。前提が崩れていれば、行を増減せず止める。
   - 失効の時刻は、各書き込みの直前に評価する。
7. AWS の呼び出しは Go SDK で行う。機構は外部のプログラムを起動しない。
   - SDK は、機構が組んだ設定だけを使う：資格情報、region、再試行とページングの回数を機構が数える設定。
   - 共有の設定ファイルと credentials のファイルと、`credential_process` を読まない。
   - 資格情報を受ける段（決定19）だけは、人の設定を読む。
   - SDK の依存は `scripts/go.mod` で固定し、ADR-0501 (development-tooling-composition) 決定3 と ADR-0702 (repository-operations-substrate) 決定8・9 の検討を経る。
8. 再試行とページングによって、1つの行は複数の AWS の要求になりうる。機構は、行ごとの要求を数えて記録する。

### 制御ファイル

9. 各行の生成した argv を、制御ファイルのルールに照らす。
   - 制御ファイルは JSON で、ルールの並びを持つ。
   - 上から照らし、最初に当たった終端のルールで決める。どの終端のルールにも当たらない行は拒否する。
   - アクション
     - 終端：`allow`、`deny`、`approve`（許すが、行ごとの追加の確認を要する）
     - 非終端：`count`（当たったことを記録して次のルールへ進む）
   - 既定は `deny` で、変えられない。
10. ルールの項目
    - 必須
      - `id`：英小文字・数字・ハイフンで、重複しない
      - `match`：argv の要素の並び
      - `action`
      - `reason`：空白だけでない文字列
    - 任意
      - `phase`：`plan` か `apply`。省けば `plan` だけに効く
      - `env`：空でない env の名前の配列
      - `expires`：UTC の瞬間。その瞬間を含まない
    - `match` の要素：literal、`re:` で始まる要素（Go の regexp で要素の全体に当てる）、`*`（ちょうど1要素）、`**`（0個以上。`deny` と `count` だけ）。
    - `allow` と `approve` は argv の全体に一致する。
    - 先頭の2要素（サービスと操作）は literal とする（`deny` の `re:` を除く）。
    - `phase` は、その要求を実行する段を指す。plan が実行する読み取りは `phase: plan` のルールに、apply が実行する行（書き込みと、書き込みの直前の前提の読み直し）は `phase: apply` のルールに照らす。
    - 書き込みを許すルールは `phase: apply` を明示する。`plan` の段で許すのは、読み取りの閉じた一覧の操作だけとする。
11. 制御ファイルより前に、機構の Go が持つ組み込みの拒否を当てる。制御ファイルで上書きできない。
    - 引数の外への道
      - `--cli-input-json`・`--cli-input-yaml`
      - 値の、URI の scheme と `://` で始まるもの（`file://`・`fileb://`・`http://`・`https://` を含む）
      - endpoint・profile・debug・CA・署名の省略の option
      - そのほかのグローバルの option
    - AWS の中で任意の実行か権限の昇格になる操作（一覧は機構の Go が持つ）
    - ASCII でない文字・制御文字・NUL を含む値（型で名指して許すものを除く）
    - 組み込みの拒否は、決定1 の置き換えの後の argv に当てる。
    - 一覧の変更は、機構の Go と、この ADR の変更として行う。

### 承認と保証

12. CI の経路
    - plan は、読み取りだけを許す用途の role で、environment `<env>-ops-plan` で実行する。apply は、書き込みの用途の role で、environment `<env>-ops-apply` で実行する。照合（決定17）は、照合の用途の role で、environment `<env>-ops-verify` で実行する。`approve` の行の再確認は、承認者を持つ env だけで、資格情報を持たない job が、承認者を持つ environment `<env>-ops-approve` で受ける。3つの role の信頼条件は、それぞれの environment で限る（ADR-0602 (bootstrap-and-ci-authentication) 決定14）。承認者を持つ env では、承認の前に、apply の role を引き受けられない。session は RoleSessionName を実行 ID とし、apply は返った assumed-role の session の名前が実行 ID であることを確かめる（AssumeRoleWithWebIdentity は要求で SourceIdentity を設定できない）。4つの environment を使う workflow は、env ごとに1つで、起動は workflow_dispatch に限り（workflow の起動条件）、plan・apply・verify と、承認者を持つ env では approve を、起動の入力の mode ごとに別の run として行う。4つの environment に入れる ref は宣言したブランチに限る（environment の deployment branch policy）。ADR-0602 (bootstrap-and-ci-authentication) 決定14 の割当（信頼条件は environment、ref は deployment branch policy、起動の event は workflow の起動条件）に従う。
    - 承認の形は env ごとに決める。デプロイブランチの merge を承認とする env は、`<env>-ops-apply` に承認者を置かず、`<env>-ops-approve` を持たない。その env へ変更が入るのは、デプロイブランチへの Pull Request の merge だけであり（ADR-0603 (branch-protection-and-required-checks) 決定1-7 の保護と突合）、その merge を、移行のファイルと制御ファイルの承認とする。ほかの env は承認者を持ち、apply の承認と、`approve` の行の再確認を受ける。いまは dev だけを、デプロイブランチの merge を承認とする env とする。env の集合は、CI の入口の登録簿（`scripts/lib/cientry`）が1か所で持つ。apply・宣言の検査・workflow の検査が、この集合を読む。environment の承認者の有無からは決めない。承認者を宣言から消すだけで、その env の apply が承認なしで通る形を作らないためである。
    - デプロイブランチの merge を承認とする env の apply は、environment の承認を読まない。代わりに、STS に渡した OIDC の token について、次を確かめる。
      - `environment` が `<env>-ops-apply` である。
      - `ref` が、その env のデプロイブランチである（分岐のパターンの単一宣言から引く）。
      - `sha` と `actor` がある。

      確かめた後、`ref`・`sha`・起動者（`actor`）と run の ID を、承認の記録に置く。記録は根拠の種類（デプロイブランチ）を持つ。承認者を持つ env の apply と、その試行の記録を読む照合と再開は、この種類の記録を拒む。機構は、Pull Request を引かない。記録の `sha` から、merge と Pull Request を後から辿れる。
    - デプロイブランチの merge を承認とする env の plan は、`approve` のルールに当たる行を拒み、manifest を置かない。`check` は、env をその env だけに限った `approve` のルールを拒む。その env で操作を許すときは、`allow` をその env に、`approve` を承認者を持つ env に限り、両者の env を交差させない。制御ファイルの意味を、env で黙って変えないためである。
    - plan の role は、読み取りのほかに、証跡の Bucket の、自分の session の manifest の key への `s3:PutObject` と、その書き込みに要る証跡の鍵の暗号操作（データ鍵の生成）だけを持つ（ADR-0602 (bootstrap-and-ci-authentication) 決定13 の、plan の出力の書き込みと同じ形。鍵が別のアカウントに在るときは、Key Policy と主体の側の IAM の両方で許す。ADR-0301 (least-privilege-policy) 決定12）。ほかの変更系の権限を持たない。manifest の key は `<env>/<plan の role の ID>:<実行 ID>/manifest.json` とし、証跡の Bucket の Bucket Policy と plan の role の IAM policy の Allow の Resource を `<env>/${aws:userid}/manifest.json` で限る（assumed-role の session の `aws:userid` は `<role の ID>:<session の名前>`。ops-ledger/ADR-0102 (ledger-bucket-policy) 決定3）。plan は STS の応答の AssumedRoleId から key を組んで出す。
    - environment の承認者は、宣言（`.github/settings/environments.json`）と、その適用と実態の照合が持つ（ADR-0603 (branch-protection-and-required-checks) 決定46）。所有者1人の運用では、承認者を持つ env の `<env>-ops-apply` と `<env>-ops-approve` の承認者は所有者本人で、自己レビューの防止は有効にしない（有効にすると誰も承認できない）。この承認は二者承認ではなく、決定15 の「本人による再確認」と同じ扱いとする。両 environment の承認者の ID と、自己レビューの防止の設定と、管理者による迂回の禁止を、宣言と実態で照らす。
    - 承認の記録（承認者を持つ env では、environment の承認を受けた run の ID と承認者、`approve` の行の再確認の記録。デプロイブランチの merge を承認とする env では、run の ID と、上の `ref`・`sha`・起動者）を、manifest の digest と版 ID の組に結び付けて証跡の Bucket に置く。apply は、書き込みの前に、その記録が、同じ digest と版 ID の組に対する、その env の形の承認であることを確かめる。承認者を持つ env では、`<env>-ops-apply` の承認であり、`approve` の行のすべての再確認を含むことを確かめる。違う組の記録と、再確認の欠けた記録を拒む。入力の digest と Bucket の中身が一致するだけでは、承認済みとしない。
    - 承認は、GitHub の run の題（workflow の run-name）と承認で、manifest の digest と版 ID の組に結び付ける。apply は、承認の記録を組む前に、GitHub の REST で次をすべて確かめる。1つでも違えば、記録に触れずに止まる。
      - STS に渡した OIDC の token の run と repository が起動の入力と一致し、`run_attempt` が 1 である（apply の run の再実行を受けない。再開は新しい起動で行う）。
      - 自分の run が実行中で、題が `ops-apply <env> <実行 ID> <digest> <版 ID>` にちょうど当たる。承認者を持つ env では、`<env>-ops-apply` の承認を受けている。
      - `approve` の行があれば、再確認の run が、自分と別の、同じ repository の success で終わった run で、題が `ops-approve <env> <実行 ID> <digest> <版 ID> <行の digest>...`（行の digest の集合が `approve` の行とちょうど一致）に当たり、`<env>-ops-approve` の承認を受けている。
    - manifest の本体は、plan が証跡の Bucket に置く（決定16）。所有者は、plan の公開の出力（決定18）の manifest の key・digest・版 ID・実行 ID・`approve` の行の digest を、次の起動の入力で渡す。workflow の artifact と job の出力は使わない。apply と照合は、読んだ manifest の plan の session の AssumedRoleId と起動の実行 ID から key（`<env>/<AssumedRoleId>/manifest.json`）を組み直し、渡された key と違えば何も実行しない。apply は key を版 ID で、照合は唯一の版で読む。
    - apply の role は、書く前に manifest と試行の記録を読むので、証跡の Bucket の自分の env の記録の版の一覧（`s3:ListBucketVersions`）と、版 ID を添えた読み取り（`s3:GetObjectVersion`）と、その復号を持つ（ops-ledger/ADR-0102 決定3、ops-ledger/ADR-0201 (ledger-key) 決定2）。
    - apply は、書き込みの前に、次をすべて確かめる。1つでも違えば、何も実行しない。
      - 証跡の Bucket から版 ID で読んだ manifest の digest が、起動の入力の digest と一致する。
      - 資格情報の主体・account・partition・region が、manifest の値と一致する。
      - 実行している機構の binary の digest と、読み込んだ制御ファイルの digest が、manifest の値と一致する。
      - 実行 ID の扱いが決定14 の初回か再開に当たる。
    - 承認者を持つ env では、`approve` の行を含む manifest は、environment `<env>-ops-approve` で、その行の digest を入力に含めて再確認を受ける。
    - 用途の role の権限は、許可リストの操作の和に限り、決定11 の組み込みの拒否の操作を含めない。記録先・その鍵・trail・role 自身の権限を変える権限を持たない。
13. 保証は、実行の場所で分ける。
    - CI の経路は、承認した manifest の行だけが、その role で実行されることを保証する。
    - デプロイブランチの merge を承認とする env の「承認した manifest」は、次の2つで決まる manifest である。
      - デプロイブランチの run の plan が置いたこと（`<env>-ops-plan` の deployment branch policy がデプロイブランチに限る）
      - apply の run の題が名指したこと

      apply の claim が示すのは、そのブランチの apply の run が、その manifest を実行したことまでである。
    - 手元の経路（決定19）は、その保証を持たない。独立した証跡（CloudTrail）の照合（決定17）で、承認行の無い要求を検出し、説明できることを保証する。
    - 真の境界は IAM の権限であり、機構と制御ファイルは、監査と誤操作の防止の層である。
14. 行ごとの実行の順
    1. 意図を記録する。記録できなければ送らない。
    2. AWS へ送る。
    3. 結果を別の object として追記する。
    - 送った後に応答か記録を失った行は「結果不明」とし、後続を止める。
    - 初回と再開
      - apply の起動は、実行 ID の下（`<env>/<実行 ID>/`。manifest の key とは接頭辞が分かれる）に `attempt-<k>` を `If-None-Match: *` で書いて取る（k は記録の最後の試行の次）。2つの起動が同じ k を取ろうとすれば、1つだけが通る。
      - 試行の開始の記録に、その試行の主体（session の ARN と access key の ID）、開始の時刻、資格情報の失効の時刻を、AWS へ送る前に書く。試行の終わりに、終了の時刻を書く。
      - 初回は k が1の起動である。再開は、前の試行の記録が在る起動である。
      - 再開は、前のすべての試行が、終了を記録したか、資格情報の失効の時刻を過ぎて、もう送れないときに限る。どちらでもなければ、何も送らずに終える。
      - 再開では、結果の在る行を飛ばし、意図だけが在る行を、下の再開の型で扱う。
    - 再開は、planner が操作ごとに宣言した型で行う。
      - `token`：承認の時に固定した冪等のトークンで、同じ要求を送り直す
      - `postcondition`：事後の状態から達成を一意に判定できるとき、読み取りで達成を確かめて記録する
      - `replan`：自動では送り直さず、残りを再計画・再承認する
    - AWS がエラーを返した行で、その manifest は終わる。
15. 所有者1人の運用では、`approve` の追加の確認は二者承認ではない。「本人による再確認」として、対象・影響・その行の digest に結び付けて記録する。デプロイブランチの merge を承認とする env は、`approve` の行を持たない（決定12）。

### 記録と照合

16. 記録は、log-archive のアカウントの専用の証跡の Bucket に置く。その Bucket は、新しいユースケース `ops-ledger` が持つ。
    - Object Lock の COMPLIANCE と版を持つ。
    - 書き込みは `If-None-Match: *` を Bucket Policy で強制する。
    - 記録は版 ID を添えて読み、最新版だけを読まない。key の衝突を成功とみなさず、既存の内容を照らす。
    - state Bucket と、audit-evidence の保管庫には置かない。
17. 照合（verify）は、CloudTrail の管理 event を、試行ごとの主体の session と時刻の窓（決定14 の試行の開始の記録の時刻から、終了の時刻か、それが無ければ資格情報の失効の時刻まで）で引き、両方向で行う。plan の session も同じ形で記録して引く。plan の session の要求は、承認行ではなく、plan の段で許した読み取り（`phase: plan` のルール）と照らし、当たらない要求を「承認行の無い要求」として挙げる。
    - 承認行に対応する要求
    - AWS にあって承認行の無い要求
    状態は、一致・要求 ID の欠け・照合待ち（配信の前）・候補が複数・承認行の無い要求に分ける。時刻の近さだけで一致と決めない。記録の Put（S3 の data event）の照合は、この ADR の対象外とする。照合は manifest のリージョンの集合のすべてで引き、行・読み取りに対応付けるのは manifest の region の event に限る。apply が送る前提と事後の読み取りは、送る前に意図を、応答の後に要求 ID を記録する（エラーの応答も、要求 ID を得たものは記録する）。照合は、その読み取りを要求 ID でだけ対応付ける。要求 ID の無い意図だけの読み取りは、どの event にも当てず、配信の猶予の内は照合待ち、猶予の後は要求 ID の欠けとする。
    - 記録の読み書きで S3 が呼ぶ記録の鍵の KMS の event（`invokedBy` が S3 で、鍵が記録の鍵で、暗号化コンテキストの object が照合する実行の記録に当たるもの）は、照合から除く。除くのは、試行の session の access key・event の名前・暗号化コンテキストの object の組ごとに1件までとする。機構は、1つの session で1つの記録の object を高々1回書き（`If-None-Match`）、高々1回読むので、2件目からは機構の外の要求として照らす。
18. 公開の出力（job のログと要約、Pull Request）には、各行の公開してよい要約と、照合の状態の数と、次の起動に渡す値（manifest の key・digest・版 ID、実行 ID、`approve` の行の digest）だけを出す。argv の全体・AWS のエラーの文・応答は、証跡の Bucket にだけ置く。

### 手元の経路

19. 手元の経路の対象は、決定1 の範囲（宣言の外の資源）のうち、次のどちらかに当たる作業に限る。主体は、そのアカウントの break-glass の role（ADR-0301 (least-privilege-policy) 決定19）に限る。
    - CI の用途の role では SCP に拒まれ、break-glass の role が ADR-0301 (least-privilege-policy) 決定19 の SCP の例外の中で行える作業
    - そのアカウントのどの CI の role も引き受けられない間に行う作業
    ADR-0602 (bootstrap-and-ci-authentication) 決定9 の回復の対象（bootstrap の構成物。宣言の中に在る）は、この経路の対象にしない。その回復は、同 決定9 の手元の apply で行う。
    - 機械で判定する条件：apply は、資格情報の主体が、そのアカウントの break-glass の role であることを確かめてから実行する。主体が違えば何も実行しない。
    - 人が根拠を確かめて記録する条件：plan は、契機（上のどちらか）と、その根拠（CI の用途の role の要求が SCP で拒まれた CloudTrail の event か、どの CI の role も引き受けられないことの記録）を manifest に書く。所有者は、apply の確認の打ち込みで、その根拠を確かめたことを記録する。根拠の正しさは、機械では判定しない。
    - break-glass の role の引き受けは、ADR-0301 (least-privilege-policy) 決定19 のとおり通知される。引き受けた session の中の各要求は通知されない。それは決定17 の照合が挙げる。
    - 資格情報は2つの段に分ける。1つ目の起動が人の profile から短命の資格情報を得る。2つ目の起動が、人の設定を読まずに、承認した manifest を実行する。
    - 標準入力が端末でなければ書かない（ADR-0702 (repository-operations-substrate) 決定27 と同じ）。
    - `approve` の行の直前に、その行の digest の先頭と project の名前の打ち込みを求める。
    - 記録と照合は CI の経路と同じとする。break-glass の role を証跡の Bucket の書き手（ops-ledger の入力 `writers` の `apply`）に足すのは、この経路を作る変更である。
20. エージェントは、この機構の plan と apply を起動しない（AGENTS.md のトリップワイヤ8 と同じ理由。plan も実環境を読む）。

## 検討した代替案

### 案A: 生の AWS CLI の argv を、shell を通さず実行する

手作業の AWS の書き込みは、1行1命令にそのまま載らなかった（0本）。CLI は、省略・重複・入力ファイル・alias・`credential_process` を解釈し、同じ要求を別の字面で書ける。`--debug` 以外で要求 ID を出さず、`--debug` は session token を出す。採らない。

### 案B: 型付きの操作から CLI の argv を生成し、apply で生成し直して一致を確かめる

argv を人が読める形のまま実行できる。それでも、CLI の子のプロセスの環境（HOME・設定・環境変数）を塞ぐ検証と、要求 ID を取れない問題が残る。SDK を正本にして、argv は表示と照合の形にする方を採る。

### 案C: 記録を state Bucket の別の接頭辞に置く

state Bucket は role ごとの key だけの書き込みを許し（state-backend/ADR-0104 (state-object-write-deny)）、Object Lock を採らない（state-backend/ADR-0102 (no-mfa-delete-or-object-lock)）。`If-None-Match` は delete marker の後に通る。state の復旧と証跡の保全を、同じ Bucket で別々に検証できない。採らない。

### 案D: DynamoDB と Lambda

承認は GitHub か人の起動に頼るので、監査性を足さない。排他の道具を、Terraform の state の排他に使う S3 の lock file（ADR-0604 (state-split-by-apply-role) 決定8）と二重にする。権限を持つ主体が常に在る。採らない。

### 案E: 作らずに、`scripts/setup` の入口を足し続ける

規律は保てるが、承認の記録・行ごとの結果・AWS の側の照合を持たない。採らない（入口そのものは決定2 のとおり残す）。

### 案F: 引数の外への道と任意の実行の API を、制御ファイルの既定の deny にする

上に `allow` を1行書けば外れる。それを落とす検査が要り、同じ一覧を宣言で二重に持つことになる。採らない。

### 案G: `approve` を二者承認とする

所有者1人では、同じ人が承認を2回押すだけになる。名前を二者承認にしても、判断の主体は1人である。採らない。

### 評価

| 評価軸 | 案A | 案C | 案D | 案E | 採用案 |
| --- | --- | --- | --- | --- | --- |
| Security | 低（CLI の解釈で迂回できる） | 中（state Bucket の拒否を緩める） | 中（常駐の主体） | 中（承認の記録が無い） | 高（SDK・組み込みの拒否・専用の role・COMPLIANCE） |
| Testability | 低 | 中 | 低 | 中 | 高（芯は AWS 無しでテストでき、採用の試験を dev で行う） |
| Contract Clarity | 低 | 中 | 中 | 中 | 高（manifest の digest が承認の対象） |
| Maintainability | 中 | 中 | 低 | 中（入口ごとに Go） | 中（planner と操作ごとに Go） |
| Scope Control | 低 | 中 | 低 | 高 | 高（対象を宣言の外に限る） |

評価軸の定義は repository-wide/ADR-0101 (architecture-principles) を参照する。

## 意図的に捨てるもの

- 手元の shell の自由（任意のコマンドを打って結果を見ながら進める作業）
- plan の時点で先が決まらない作業を、1回の承認で終えること（待ちと、AWS が返す識別子は、承認の境界になる）
- 手元の経路での「承認した列だけ」の保証（検出と説明に置き換える）
- 二者承認

## 保証範囲

- 保証すること
  - CI の経路では、承認した digest の manifest の行だけが、生成し直した argv と一致し、制御ファイルと組み込みの拒否を通った操作として、用途の role で実行されること
  - AWS へ送る前に、各行の意図が、書き換えと削除のできない記録として残ること（Object Lock の保持の期間の間。期間は `ops-ledger` の ADR が定める）
  - 結果を記録できた行の結果が、同じく残ること
  - 結果不明の行で後続が止まること
  - 試行ごとに記録した主体の session と時刻の窓の中で、承認行の無い要求が、CloudTrail の管理 event の照合で挙がること（配信された event に限る）
- 保証しないこと
  - 手元の経路で、承認した列の外の要求が実行されないこと（検出と説明だけを保証する）
  - AWS が受理した後に止まった行の、結果の記録（その行は「結果不明」として意図だけが残る）
  - 照合の窓の外の要求と、manifest の主体の session でない要求の検出
  - 保持の期間を過ぎた記録
  - 組み込みの拒否の一覧が、任意の実行と権限の昇格のすべての API を覆うこと（既定の拒否と、操作を literal で名指す `match` と、role の権限で補う）
  - CloudTrail の `requestID` と SDK の応答の要求 ID の一致（一致しない行は別の状態として記録する）
  - 記録の Put の、AWS の側の照合
  - 二者承認
  - デプロイブランチの merge を承認とする env で、Pull Request の承認者と、Pull Request で見た内容と実行の一致。機構はこれを照らさない。承認の根拠は、デプロイブランチの保護（Pull Request の merge だけ）と、run の `ref`・`sha` の記録である。起動者は workflow を起動した人であり、merge した人でも承認者でもない。
  - plan の role を引き受けられる主体が、ほかの実行 ID を session の名前にして先に manifest を置き、その実行 ID の plan を失敗させること（先取り）。plan の role を引き受けられるのは、デプロイブランチの workflow_dispatch の `<env>-ops-plan` の job だけである。先に置かれた manifest は `If-None-Match` と Object Lock が上書きを拒むので、後の plan は失敗し、置き換えは起きない。承認は manifest の digest と版 ID の組に結び付くので、先に置かれた manifest は、その組の承認なしには実行されない
  - 実際の要求で、`:` を含む manifest の key への書き込みが通ることと、別のアカウントの plan の role の要求で、証跡の Bucket の Bucket Policy の `${aws:userid}` が置き換わること。所有者の手元の入口では確かめられない（plan の role は GitHub の OIDC だけを信頼し、ほかの主体は証跡の Bucket の書き手でない）。dev の workflow での最初の plan から照合までで確かめる。それまで、workflow は dev のものだけを置き、ほかの env の workflow を足さない（「影響」の apply の順）
  - workflow を足す前の env の経路を、workflow の有無のほかの仕組みで閉じること。守りは workflow の有無で決まり、environment の deployment branch policy（デプロイブランチに限る）が、merge されていない workflow の job の environment への入場を拒むので、その job は role を引き受けられない（role の信頼条件は environment で限る）
  - 終了コードでの、結果不明と照合待ちの区別。CI の入口（make）を通すと、どちらも同じ失敗の終了コードになる。どちらかはログで読む
  - `actions: read` の `GITHUB_TOKEN` で、run の承認の一覧を読めること。GitHub の文書は read の権限で読めると述べるが、`GITHUB_TOKEN` の権限との対応を述べていない。承認者を持つ env の最初の apply で確かめる

## 検証方法

決定ごとに、検出する層を対応させる。

| 決定 | 検証 |
| --- | --- |
| 1 | Unit Test：移行のファイルの根拠の欄が空なら `check` と plan が落ちる。根拠の中身の正しさ（対象が本当に宣言の外か）は、移行のファイルを足す Pull Request のレビューが見る（機械の検査を持たない）。移行のファイルの path が `ops/` の下の正規化した相対 path でないか、制御ファイルなら plan が落ちる。移行のファイルの `${account_id}` が plan の session のアカウントに置き換わって manifest に入り、値でない要素の `$` と、値の中のほかの `$` で plan が落ちる |
| 2 | 対象外の機構を定める決定で、検査を持たない。`scripts/setup` の入口を移すときは、決定2 のとおり ADR を改める |
| 3・5 | Unit Test：planner が作る行が型付きの操作だけで、前提・再開の型・公開の要約を欠けば落ちる |
| 4 | Unit Test：manifest の符号化が決定的で、要素の境界の違う argv が別の digest になる |
| 6 | Unit Test：argv の生成し直しの不一致、制御ファイルの照合の不一致、前提の変化、失効の過ぎた manifest で、書き込みを1つも送らない |
| 7・8 | Unit Test：機構が外部のプログラムを起動しないこと（起動の口を持たない）、SDK が共有の設定ファイルを読まないこと、1つの行の要求の数を記録すること |
| 9・10 | Unit Test：同じ読み取りの操作が、`phase: plan` のルールだけで許されているとき、plan の段では許され、apply の段（書き込みの直前の読み直し）では拒まれる。逆も同じ。`ops-migrate check` の各条件の落ちる例と通る例（未知の項目、重複した JSON の鍵、必須の欠け、空の `reason`、期限切れ、正規表現の解釈の失敗、`match` の形、死んだルール、`allow` と `approve` の部分的な重なり、規則0件、デプロイブランチの merge を承認とする env だけに限った `approve` のルール）。デプロイブランチの merge を承認とする env の plan が、`approve` に当たる行で manifest を置かないこと。plan の段で書き込みの操作を拒むこと。`check` の入力は制御ファイルの path で、同じ起動の中で、本走査の前に落ちるべき制御ファイルの canary を当てる（ADR-0702 (repository-operations-substrate) 決定25）。静的な検査として、`make ops-migrate-check` を CI の必須検査（`terraform-gates.yaml`）で走らせる（ADR-0702 (repository-operations-substrate) 決定5・19） |
| 11 | Unit Test：組み込みの拒否の一覧の各要素が、制御ファイルの `allow` に当たっても拒まれる |
| 12 | Policy Test（`plan.deployment_identity_ops_roles` の `PLAN-OPS-*`、identity root の reference の plan）：3つの用途の role の Allow の Action が、role ごとに宣言した閉じた集合に含まれること（許す形で照らす）。plan の role の変更系の権限が、証跡の Bucket の自分の session の manifest の key への `s3:PutObject` と、証跡の鍵のデータ鍵の生成だけであること。`terraform test`（deployment-identity の `internal/github-oidc` の `ops.tftest.hcl`）：3つの role の信頼条件が、それぞれの environment に限られること。`make repo-settings-check`・`make repo-settings-drift`：`<env>-ops-apply` と `<env>-ops-approve` の承認者の ID・自己レビューの防止の設定・管理者による迂回の禁止と、4つの environment の deployment branch policy が、宣言と一致すること（ADR-0603 (branch-protection-and-required-checks) 決定46）。`make oidc-job-lint`：ops の job の起動条件が workflow_dispatch だけで、environment が入口の role と一致し、`approve` の行の再確認の job が id-token と CI の入口を持たないこと。Unit Test（`scripts/ops-migrate`）：apply の run の題・状態・`<env>-ops-apply` の承認、再確認の run の題・状態・`<env>-ops-approve` の承認、OIDC の token の `run_attempt` のどれかが違えば、承認の記録を置かず書き込みを送らない。デプロイブランチの merge を承認とする env では、environment の承認を読まずに通ること、claim の `environment`・`ref`・`sha`・`actor` のどれかが欠けるか違えば、承認の記録を置かず書き込みを送らないこと。承認者を持つ env（stg と prd）では、apply の承認が無い、`approve` の行の再確認が無い、根拠の種類がデプロイブランチの記録がある、のどれでも書き込みを送らないこと。`make repo-settings-check`：その env の `<env>-ops-apply` に承認者が無く、`<env>-ops-approve` が無いこと。`make oidc-job-lint`：その env の workflow が approve の job を持たず、ほかの env の workflow が持つこと |
| 13 | 決定12・14・17・19 の検査の組で見る（CI の経路の保証は決定12 の検査、手元の経路の検出は決定17 の照合）。保証の書き分けそのものは、検査を持たない |
| 12・14 | Unit Test：apply の書き込みの前の照合（manifest の digest、主体・account・partition・region、binary と制御ファイルの digest）のどれかが違えば、書き込みを送らない。`attempt-<k>` を同時に取る2つの起動の片方だけが進む。前の試行が終了も失効もしていないとき、次の k の起動が何も送らずに終える。承認の記録が無い manifest、違う digest か版 ID の組の承認の記録、`approve` の行の再確認が欠けた記録で、apply が書き込みを送らない |
| 14 | Unit Test：再開の各型（`token` は同じトークンで送り直す、`postcondition` は送らずに読み取りで確かめる、`replan` は送らずに止まる）と、結果不明の停止 |
| 15・19 | Unit Test：手元の経路で、標準入力が端末でなければ書かない。`approve` の行の打ち込みが合わなければ送らない。主体が break-glass の role でなければ送らない |
| 16 | `ops-ledger` のテストと Policy Test（log-archive の workload root の mock の plan に `plan.env_ops_ledger` の `PLAN-OPL-*`）：Object Lock の COMPLIANCE と日数、`s3:if-none-match` の強制、削除の拒否、plan の role の書き込みの Allow が自分の session の manifest（`${aws:userid}`）に限られること |
| 17 | Unit Test：照合の状態の分け方（一致・要求 ID の欠け・照合待ち・候補が複数・承認行の無い要求）を、偽の CloudTrail の event で。初回と再開の両方の試行の session を引くこと、窓の境界の event、記録の無い session の event を除くこと。plan の session の、`phase: plan` のルールに当たらない要求を挙げること。要求 ID の無い意図だけの読み取りを、どの event にも当てず、照合待ちか要求 ID の欠けにすること。S3 が呼んだ記録の鍵の KMS の event を、session の access key・event の名前・暗号化コンテキストの object の組ごとに1件だけ除き、2件目を承認行の無い要求にすること |
| 18 | Unit Test：公開の出力が、公開してよい要約と照合の状態の数のほかを含めば落ちる（`scripts/lib/publicdiag` の文法）。plan の出力が、manifest の key・digest・版 ID・実行 ID・`approve` の行の digest の行を持つこと |
| 20 | 人の規律（AGENTS.md のトリップワイヤ8）。機械の検査を持たない |

受け入れの試験（dev、手動の起動）：受け入れの移行のファイルで、plan・apply・verify を通す。

- 受け入れの移行のファイルは、書き込みの行を1つ以上持つ。中身と、それに当たる制御ファイルの dev に限った `allow` のルールは、所有者が決める。行の操作は、機構の型付きの操作の表に在るものに限る。
- その書き込みの権限（dev の ops-apply の role の inline policy の Action と対象）は、CI の経路を入れる変更の時点では無い。deployment-identity/ADR-0201 決定24 のとおり、その移行のファイルを足す変更が権限も足し、受け入れの Pull Request は、移行のファイルと制御ファイルのルールと権限を一緒に持つ。
- 例：所有者が、機構の外（break-glass の role など）で、Terraform の名前と重ならない使い捨ての SNS の Topic を先に作る。受け入れの移行のファイルは、その Topic の `sns delete-topic` の1行を持ち、その行が制御ファイルの dev に限った `allow` のルールに当たる。受け入れの Pull Request は、dev の ops-apply の role に、その Topic の ARN ちょうどへの `sns:DeleteTopic` を足す。
- apply か verify が落ちて対象が残ったときは、所有者が break-glass の role で消すか、次の移行のファイルで消す。どちらにするかは所有者が決める。

承認者を持つ env の経路（apply の承認、`approve` の行の再確認、`actions: read` の `GITHUB_TOKEN` での承認の読み取り）は、その env の workflow を足した後の最初の起動で、`approve` の行を持つ移行のファイルで確かめる。prd より前に stg で確かめる。

採用の試験（dev、手動の起動）：AWS が受理した直後にプロセスを止め、同じ承認で再開して、次を確かめる。

- 副作用を重ねないこと（`token` の型は同じトークンで送り直してよく、`postcondition` と `replan` の型は送り直さない）
- 未確定の行を特定できること
- verify が、機構を通らない要求を「承認行の無い要求」として挙げること

## 影響

- ADR-0601 (change-delivery-path) 決定11 の閉じた一覧に、この経路を足す。
- ADR-0702 (repository-operations-substrate) 決定1・24・26・27 に、この機構の扱いを足す。決定1：運用機構の対象に含める。決定24：SDK を使い、外部の道具を起動しない。決定26・27：手順の実行との関係と、CI での書き込み。ADR-0602 (bootstrap-and-ci-authentication) 決定13・14 に、ops の3つの role と、その environment と起動条件を足す。ADR-0603 (branch-protection-and-required-checks) 決定46 に、environment の承認者を足す。
- ADR-0601 (change-delivery-path)・ADR-0602 (bootstrap-and-ci-authentication)・ADR-0603 (branch-protection-and-required-checks)・ADR-0702 (repository-operations-substrate) の改めは、CI の経路を入れる変更で行う。この ADR の Accepted は、dev の実際の要求での確かめ（下の apply の順の最後）の後の、ADR だけの変更で行う。
- `scripts/go.mod` に AWS SDK for Go v2 の依存が入る。go-cooldown の窓と脆弱性の走査の対象になる。
- log-archive のアカウントに、証跡の Bucket と鍵を持つユースケース `ops-ledger` が増える。apply の順：各 env の identity root が用途の role を作る（段1）。log-archive の workload root が、CI の昇格の apply で `ops-ledger` を作る（手元の apply は SCP で止まる。ops-ledger/ADR-0105 決定4）。log-archive の外の identity root が証跡の鍵の文を置く段2 の変更で、CI の入口の登録簿も、用途の role の assume の拒否を確かめ始める。CI の経路を入れる変更（6つの env の environment と承認者の宣言と、dev の workflow）は、段2 の前後を問わない。dev での最初の plan は、段2 の apply の後に起動する。その merge の前に、所有者が environment を適用して実態と照らす。merge の後、dev で最初の plan から照合までを、受け入れの移行のファイル（「検証方法」の受け入れの試験）の実際の要求で通し、保証しないことに挙げた実際の要求の性質を確かめる。ほかの5つの env の workflow は、その確かめと、この ADR の Accepted の後に足す。順の決定は deployment-identity/ADR-0201 決定24 と ops-ledger/ADR-0105 決定4 が持つ。手順は `docs/setup/ops-migrate.md` が持つ。
- identity root（deployment-identity）に、env ごとの用途の role と boundary が増える。
- GitHub の environment が env ごとに4つ増え（`<env>-ops-plan`・`<env>-ops-apply`・`<env>-ops-approve`・`<env>-ops-verify`。デプロイブランチの merge を承認とする env は `<env>-ops-approve` を除く3つ。`.github/settings/environments.json`）、env ごとの workflow（`ops-migrate-<env>.yaml`）が増える。environment の承認者を宣言して適用するため、ADR-0603 (branch-protection-and-required-checks) 決定46 と、repository の設定の道具を改める。
- 手順書は、この機構の make の入口を名指す。

## 見直し条件

- 所有者のほかに承認できる人が加わったとき（決定15 を二者承認へ）
- 結果不明の停止か、照合の「承認行の無い要求」が、平時に繰り返し起きるとき
- 組み込みの拒否の一覧の外に、任意の実行か権限の昇格になる操作が見つかったとき
- 記録の Put の独立の照合が要るとき（data event の費用と配信先の除外）
- 承認者を持つ経路のテストが CI で十分に固定されたとき、または stg を塞ぐ方向が決まったとき（stg を、デプロイブランチの merge を承認とする env に加えるか）
- デプロイブランチの merge に、所有者のほかの承認者が要る運用になったとき（dev の承認の根拠に、Pull Request の承認を含めるか）
- `scripts/setup` の書き込みの入口を、この機構へ移すとき
- Terraform が、いまこの機構で行う操作を宣言として持てるようになったとき
