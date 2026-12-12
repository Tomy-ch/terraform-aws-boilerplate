# ADR-0602: bootstrapをCLIとimportで立ち上げ、CI認証をOIDCとする

- Status: Accepted
- Date: 2026-10-21
- Scope: repository-wide
- Related: ADR-0102, ADR-0202, ADR-0301, ADR-0501, ADR-0601, ADR-0402, ADR-0603, ADR-0604, ADR-0605

## Context

ADR-0601（変更経路をGitに限定し、applyをmerge後のCI/CDで行う）は変更経路を Git に限定し、apply を merge 後の CI/CD に置いた。しかしこの経路そのものが、次の2つを前提にしている。

- Terraform state を保存する backend が存在すること
- CI が AWS を操作する権限を持つこと

いずれも本リポジトリが作る対象であり、作る前には経路が成立しない。state backend については純粋な循環（backend が無ければ state を保存できず、state が無ければ backend を Terraform で作れない）が存在する。

CI の権限については循環の性質が異なる。backend さえあれば、人のローカル権限から Terraform で作成できる。つまり CLI で作らなければならない理由は無い。

一方で、CI の信頼条件は本構成で最も危険な単一のオブジェクトである。GitHub Actions の OIDC claim による限定を誤ると、当該リポジトリ以外からも role を assume できる。この形の誤りは、権限の広さではなく信頼の広さとして現れるため、権限の最小化では防げない。したがって、この構成が**実在する前に検査を通過している**ことが、他のどの構成よりも重要になる。

また、AWS CLI で作成した構成をそのまま Terraform 管理外に置くと、その構成に対して ADR-0601 決定1（Git が Desired State）が成立しない。state backend と CI の権限は、drift 検出の対象から外してよい構成ではない。

### 契機・回復・裏打ちの範囲

信頼条件の形、例外の契機、権限による裏打ちの3点は、素朴な形では他の決定または前提と両立しない。

- **信頼条件を ref と event で限定する形（plan は pull_request、apply はデプロイブランチの ref）は、role ごとに信頼条件の形を分け、ブランチの名前を AWS 側の宣言へ写す。**
  定期的な plan（drift 検出）は `pull_request` の契機を持たないため、plan の role には第3の形が要る。
  デプロイブランチの名前は分岐のパターンの単一宣言（ADR-0603 決定1）が持ち、信頼条件へ写すと
  宣言が2箇所になる（同 決定3）。
- **例外を初回の1回限りとする形は、信頼条件の誤りから回復する経路を持たない。** CI role の変更は ADR-0601 の
  経路で行う（決定9 の「以後」）。誤った信頼条件が merge されると、以後どの CI role も assume できず、
  ADR-0601 の経路そのものが失われる。この状態からの回復は初回の契機に当たらない。
- **権限による裏打ちは、すべての主体には及ばない。** bucket policy や key policy による拒否は
  IAM principal に効くが、AWS Organizations の management account の root には SCP が効かず、
  root は bucket policy を削除できる。裏打ちの範囲を決定として書かなければ、保証の外にある主体が見えない。
- **plan の出力は、公開リポジトリでは誰でも読める場所に出る。** GitHub Actions の実行ログは公開され、
  artifact はログインした誰でも取得できる。`terraform plan` の全文には、アカウント ID、ARN、resource の
  構成、秘密の値が載りうる。全文を非公開の置き場に書くには、書く主体が要る。plan の job は Pull Request の
  コードを実行するため、別の job へ全文を渡すと、その受け渡しが再び公開の経路を通る。

## Decision

### 対象

1. bootstrap を「CI が Terraform を実行できるようになるまでに必要な構成」と定義し、対象を次の3つに限る。

   - Terraform の state backend
   - GitHub Actions から AWS を操作するための OIDC provider と IAM role
   - plan と apply の出力の置き場（決定13）

   bootstrap とは別に、**統制の構成物**を「CI と人の到達と権限を、組織として縛る仕組み」と定義し、対象を次に限る。統制の構成物は管理アカウントにだけ在る。

   - AWS Organizations の組織、OU、メンバーアカウントとその OU への配置
   - AWS Organizations の policy（SCP、RCP、declarative policy、サービスの有効化の policy）とその付け先
   - root の資格情報の中央管理
   - break-glass の IAM user と role（ADR-0301 決定19）
   - IAM Identity Center の permission set とその割当
   - メンバーアカウントを立ち上げる間の、`OrganizationAccountAccessRole` と立ち上げ用の読み取りの role の引き受けの許可と拒否（ADR-0604 決定6）
   - セキュリティのサービス（GuardDuty、CloudTrail、AWS Config、IAM Access Analyzer、Amazon Inspector、Security Hub、Amazon Macie）の委任管理者の指定と、その信頼アクセスの前提

   統制の構成物は bootstrap の構成物ではない。CI が Terraform を実行できるようになるまでに要らないからである。ただし管理アカウントの identity root は、統制の構成物も持つ（ADR-0604 決定3）。そのため、管理アカウントで初めて CI 実行基盤を用意するときの段4 の apply（決定9 の1つ目の契機）に限り、その root が宣言する統制の構成物も作る。回復の契機（決定9 の2つ目）の apply では、統制の構成物を変更しない。それ以外の統制の構成物の変更は、常に ADR-0601 の経路で行う。

   bootstrap と統制のほかに、**アカウントの前提の構成物**を「workload root の use-case が存在を前提にし、その use-case と同じ apply で作ると成り立たない、アカウントに1つの構成物」と定義し、対象を AWS が名前を決める service-linked role に限る。use-case が自分の resource の引数に ARN を渡すために同じ apply で作る service-linked role は、これに当たらない。どの service-linked role がこれに当たるかは、それを持つ use-case の ADR が列挙する。前提の構成物は bootstrap の構成物でも統制の構成物でもない。CI が Terraform を実行できるようになるまでに要らないからである。ただし identity root は前提の構成物も持つ（ADR-0604 決定3）。そのため、当該アカウントで初めて CI 実行基盤を用意するときの段4 の apply（決定9 の1つ目の契機）に限り、その root が宣言する前提の構成物も作る。段4 の対象から外すと、段4 の後の Pull Request の head に対する CI の plan が前提の構成物の追加を示し、決定10 の merge の条件が成り立たないからである。回復の契機（決定9 の2つ目）の apply では、前提の構成物を変更しない。それ以外の前提の構成物の変更は、常に ADR-0601 の経路で行う。

2. bootstrap の構成物も use-case として `usecases/` 配下へ置く（ADR-0102）。bootstrap であることを理由に、型付き契約（ADR-0203）・Generic Escape Hatch の禁止（ADR-0204）・最小権限（ADR-0301）・テスト（ADR-0401）のいずれも免除しない。
3. bootstrap 層であることは、適用の契機が異なることのみを意味する。公開契約とテストの要件は他のユースケースと同一とする。

### 順序

4. 次の順序で立ち上げる。

   1. AWS CLI で state backend の実体を作成する
   2. 同じ構成を表す Terraform を書き、`import` block で取り込む。`terraform plan` が取り込んだ resource に変更を示さなくなるまで Terraform 側を修正する
   3. OIDC provider と IAM role の use-case を書く
   4. 人のローカル権限で apply する（決定9・10 の例外。回復の契機でも同じ手順を踏む）
   5. 以後、CI が OIDC で role を assume して実行する

5. 段1 が CLI であるのは、state backend が存在しない時点では Terraform が state を保存できないためである。**この理由が成立しない構成物を CLI で作成しない。** OIDC provider と IAM role は段2 の完了後に Terraform で作成できるため、CLI の対象としない。
6. 段2 で `terraform import` コマンドを用いない。`import` block を用い、state を書く前に plan で突合する。config と実物の不一致を、state を書いたあとの plan で発見する経路を採らない。
7. CLI の手順と `import` block を同一の変更で提供する。片方のみを変更しない。
8. 段2 の完了条件を「`terraform plan` が、取り込んだ resource に変更も破棄も示さず、追加が段1 で CLI が作成しない構成物（決定5）に限られること」とする。この条件の充足をもって、CLI が作成した実体と Terraform の宣言が一致したとみなす。新しいリポジトリの段2-4 は、管理アカウントの identity root が立ち上げの中のメンバーアカウントを持たない木（ADR-0604 決定6 の、立ち上げの間でない木）で行う。立ち上げの間の木では、メンバーの provider の引き受け先が、段4 の apply が作るアカウントの ID に依るためである。

### ADR-0601 決定2-6 の例外

9. 段4 のローカルからの apply を、ADR-0601 決定2-6 の例外とする。外れるのは、Review と Merge の後に apply
   する順序（決定2）、Pull Request の時点で apply しないこと（決定3）、デプロイブランチへの merge 後に
   CI/CD が apply すること（決定4）、人がローカル環境から本番環境へ直接 apply しないこと（決定5）、apply
   対象が merge された commit と一致すること（決定6）である。例外の範囲を次に限る。

   - 対象: 本 ADR 決定1 が定める bootstrap の構成物。管理アカウントの1つ目の契機に限り、決定1 の但し書きが定める統制の構成物を含む。いずれのアカウントでも1つ目の契機に限り、決定1 が定めるアカウントの前提の構成物を含む
   - 契機: 次のいずれか
     - 当該 AWS アカウントで初めて CI 実行基盤を用意するとき、1回限り。**既に CI 実行基盤を持つ
       別のアカウントの CI から当該アカウントの bootstrap の構成物を作れる場合は、この契機に当たらない。**
       その経路は cross-account access であり、ADR-0301 決定18 に従って明示的なユースケースとして設計する
     - 当該 AWS アカウントのいずれの CI role も assume できなくなった状態から回復するとき
   - 以後: 同じ構成の変更は ADR-0601 の経路で行う

   回復には、決定11 の拒否を解除できる主体の資格情報が要る。state の鍵が state を暗号化した後は、その鍵の
   Key Policy が名指す主体の資格情報も要る。回復を行う人の到達経路は、ADR-0301 決定19 の break-glass
   とする。break-glass の role は、鍵の管理の委任を通じて Key Policy を、IAM を通じて bucket policy を
   書き換えられる。決定11 の拒否と state の鍵の Key Policy を解く手順は本リポジトリが提供せず、
   当該 use-case の unsupported 一覧へ記載する。

10. 例外の apply は、Pull Request のブランチ上の commit から行い、その Pull Request を apply の後に merge する。
    いずれの契機でも、apply の前は CI が role を assume できず、plan が required check を満たさないため
    （ADR-0603 決定12・14）、merge を先に行えない。次を条件とする。

    - apply の前に、その commit に対するローカルの plan の結果を Pull Request に記録する。plan 以外の
      required check がその commit で成功しており、保護設定が承認者を要求している場合はその承認を得ている
    - 例外を実行した記録（実行者、日時、対象アカウント、適用した commit）を、その Pull Request の本文に残す。
      記録を残さない実行を認めない
    - merge の前に、Pull Request の head に対する CI の plan が変更なしを示すこと。apply の後に commit を
      足した場合も、この条件で判定する。apply した構成と merge される構成の一致を、この plan が担う
11. bootstrap の完了後、state backend への書き込みを CI の role に限定する。bootstrap 実行者の書き込み権限を残さない。ADR-0601 決定5 を、手順ではなく権限として裏打ちする。

    裏打ちの範囲を次に限る。

    - IAM principal に対しては、state Bucket の bucket policy で、CI の apply 系の role と lock の解除の role 以外による object の書き込みを拒否し、それらの role の書き込みを ADR-0604 決定9 の key と操作に限る。state の鍵の key policy は、鍵の生成と復号を CI の role にだけ許し、拒否の文を持たない。bucket policy は state の鍵以外での `s3:PutObject` を拒否する
    - AWS Organizations の member account では、加えて SCP と root 資格情報の中央管理で、root を含めて拒否する。これらは統制の構成物（決定1）であり、apply の role では変更できない（決定13）
    - **management account の root は本決定の保証の外とする。** SCP が効かず、resource-based policy を
      削除できるためである。この判断を当該 use-case の unsupported 一覧へ記載する

### CI 認証

12. CI から AWS への認証を、OIDC による role の assume とする。長期のアクセスキーを CI の secret として保持しない。
13. plan を行う role と apply を行う role を分ける。plan の role に変更系の権限を与えない。ただし、plan の
    出力を置く Bucket への `s3:PutObject` だけは与える。立ち上げの中のメンバーアカウントの、変更系の権限を
    持たない読み取りの role への `sts:AssumeRole` も与える（ADR-0604 決定6）。この Bucket は state Bucket と分け、plan の role に
    object の削除の権限を与えず、版管理を有効にする。plan の出力の全文は、公開されるログ・Pull Request の
    コメント・artifact に出さない。全文と、CI が起動する道具の出力から導いた値を公開の面（run のログ・job summary・
    job の outputs と、それを読む通知と Pull Request）へ出すときは、許可の文法に当たる値だけを出し、当たらない値は
    伏せてその件数を出す。許可の文法は、AWS と Terraform が定める閉じた語彙か、属性の値・識別子・自由文を受けない
    形だけから成り、resource の address の key にも掛ける。文法の正本は `scripts/lib/publicdiag` の宣言であり、
    本決定は語を列挙しない。apply の出力の全文も同じ扱いとし、同じ Bucket の、plan の role が書けない
    key へ apply-identity の role が書く。apply-identity の role に、その Bucket の object の削除の権限を
    与えない。workload root の apply の出力の全文は、apply の role が、plan の出力の Bucket と分けた apply の
    出力の Bucket へ書く。apply の role は plan の出力の Bucket に書けない。apply の出力の Bucket の object は、
    どの主体も削除できない（management account の root の扱いは決定11 に従う）。plan の role は state の読み取りと
    復号を持つ。plan に必要だからである。plan と apply の出力の2つの Bucket は、state の鍵と分けた出力の鍵で
    暗号化する。出力の鍵の Key Policy は、書き手の role にそれぞれが書く object の鍵の生成と復号を、IAM Identity
    Center の permission set `terraform_plan`（organization-baseline/ADR-0204）の role に2つの Bucket の object の
    復号だけを許す（state-backend/ADR-0201 決定10）。state の鍵の読み手は CI の role のままとする。
    したがって plan の role を assume できる主体は state を読める。state に置く秘密の扱いは、当該 use-case
    の ADR が決定する。

    apply を行う role を、さらに2つに分ける。bootstrap の構成物と統制の構成物とアカウントの前提の構成物
    （決定1）を変更する apply-identity の role と、それ以外を変更する apply の role である。apply の role に、
    bootstrap の構成物と統制の構成物を変更する権限を与えない。アカウントの前提の構成物については、apply の
    role に作成のほかの変更の権限を与えない。作成の権限を残すかは、その構成物を持つ use-case の ADR が、
    理由と撤回の条件とともに決める。統制の構成物を apply-identity の role が持つのは、それが apply の
    role を含む CI と人を縛る仕組みであり、縛られる側が外せないようにするためである。apply-identity の role は
    CI の role をもともと作り変えられるので、統制の構成物の権限を足しても、到達できる範囲は増えない。
    前提の構成物（service-linked role）の permissions policy は AWS が持ち、利用者は書き換えられないので、
    apply-identity の role がそれを作っても、到達できる範囲は増えない。
    apply-identity の role は、本 ADR が apply の role に課す条件（決定14-16）にすべて従い、
    apply の role とは別の environment を持つ。

    apply が途中で止まって state に残った lock を外すために、lock の解除の role を apply 系の role とは
    別に置く。lock の解除の role が持つのは、対応する root の lock file の一覧・読み取り・削除と、その
    lock file の復号だけである。state の key、state backend と鍵の設定、bootstrap の構成物を変更する権限は
    与えない。lock の解除の role は、本 ADR が apply の role に課す条件（決定14-16）に従い、apply 系の role
    とは別の environment を持つ。

    apply 系の role を、apply のほかには、lock を残す job（ADR-0604 決定8）にだけ使う。この job は apply せず、
    state と AWS の resource を変えない。lock の解除の role の権限を、lock が残る障害の前に実物で評価するために
    置く。

    検証の器（sandbox。ADR-0601 決定4）の env にだけ、検証の role を apply 系の role とは別に置く。実環境テストの
    複製（ADR-0401 決定14）を作り、消すためである。検証の role が作り消すのは、名前の接頭辞と実行の識別子の tag で
    限った複製だけとし、state Bucket と plan と apply の出力の Bucket には書かない。bootstrap の構成物、統制の構成物、
    アカウントの前提の構成物と、その env の常駐の構成物を変更する権限を与えない。これを、常駐の名前の接頭辞
    （`<project>-`）を持つ S3 の Bucket と IAM の role と policy への Deny と、その接頭辞の alias を持つ鍵の管理と、
    その alias の付け外しへの Deny で裏打ちする。権限の列挙は当該 use-case の ADR が持つ（決定16）。検証の role は、
    本 ADR が apply の role に課す条件（決定14-16）のうち起動条件を除くものに従い、apply 系の role とは別の environment を持つ。
    検証の器の env にだけ、アカウントかリージョンに1つしか置けない設定を作って消す検証の role を、上の検証の role とは
    別に置いてよい。その設定を検証の器に常駐させないと決めた usecase（ADR-0401 決定14）の、作成と破棄を確かめるためである。
    この role が作り消すのは、その usecase の ADR が列挙した型だけとし、名前を付けられる資源は名前の接頭辞で、付けられない
    資源は、名前を付けた資源との順か実行の識別子の tag で、その実行のものと決まるものに限る。決まらないものは消さず、検証を
    失敗で終える。決まらないものを消すのは所有者であり、この role にも掃除の role にも、そのための権限を足さない。組織の
    ポリシーの例外に入れるときは、アカウントとその設定の Action に限る。権限の列挙は当該 use-case の ADR が持つ（決定16）。
    上の検証の role と掃除の role には、この設定の権限を与えない。この role は、常駐の構成物への Deny と、決定14 の
    environment と起動条件について、上の検証の role と同じ条件に従い、上の検証の role とも別の environment を持つ。
    検証の器の env にだけ、掃除の role を apply 系の role と検証の role とは別に置く。実環境テストの複製の期待残存の照合
    （ADR-0401 決定16）が余剰とした resource を消すためである。掃除の role は、削除と、削除の手順が要る設定の変更と、
    鍵の削除の予約と、読み取りと、アカウントの取り違えを防ぐ確認の読み取りだけを持ち、resource の作成、IAM の role と
    policy の作成と付け外しと受け渡し、account alias の変更の権限を持たない。消せるのは、複製の名前の接頭辞か、鍵では
    実行の識別子の tag で限った resource のうち、削除の前に型ごとの所有の根拠を確かめたものだけとし、常駐の構成物への
    Deny は検証の role と同じ形で裏打ちする。権限の列挙は当該 use-case の ADR が持つ（決定16）。
14. 各 role の信頼条件を、GitHub Actions の OIDC claim のうち **environment** によって限定する。ref と
    event による限定（`ref:` / `pull_request` 形式の `sub`）を用いない。ref の限定は environment の
    deployment branch policy が、event の限定は workflow の起動条件が担う。

    - 信頼条件は `aud` と、`sub` が含むリポジトリと environment 名を、当該リポジトリの固定値との完全一致で
      限定する。加えて、リポジトリと所有者の変更されない識別子（ID）を表す claim でも限定する。用いる
      claim と AWS の条件キーは、実装の前に一次資料で確かめ、当該 use-case の ADR に記録する（ADR-0501 決定21）
    - role ごとに environment を分ける。plan の role の environment は保護ブランチと Pull Request を許し、
      apply の role と lock の解除の role の environment は、その env のデプロイブランチ（ADR-0601 決定4）
      だけを許す。deployment branch policy が Pull Request の ref をどう扱うかは、実装の前に一次資料で
      確かめ、当該 use-case の ADR に記録する。例外として、sandbox（ADR-0601 決定4 の例外）の apply の
      role と apply-identity の role の environment は、Pull Request の ref を許す。sandbox への apply が
      Pull Request の時点で走るためである。deployment branch policy は Pull Request の head と base を区別しない
      ので、head が線で base がデプロイブランチであることは job の条件と ADR-0603 決定31 の検査で見る。
      sandbox の lock の解除の role の environment は、env を持つデプロイブランチ（sandbox への apply を起動する
      Pull Request の base）だけを許す。sandbox はデプロイブランチを持たず、デプロイブランチは Pull Request の
      merge でだけ進むためである。検証の role の environment は、保護ブランチを許す。起動をデフォルトブランチに
      限るのは、下の起動条件と job の条件である。
    - fork からの Pull Request では、plan の job と sandbox の apply の job を role の assume の前に失敗させる。
      skip にしない（ADR-0603 決定17 により skip は成功として数えられる）。この限定は deployment branch
      policy に頼らず、job の条件で行う
    - environment の宣言（名前、deployment branch policy、管理者による保護の迂回の可否）を、保護設定の
      宣言（ADR-0603 決定4）の一部としてリポジトリへ置き、適用と突合の対象とする（同 決定4-7）
    - deployment branch policy のパターンは、分岐のパターンの単一宣言（ADR-0603 決定1）から
      生成する。environment の宣言にパターンを直接書かない（同 決定3）
    - environment の管理者による保護の迂回を無効とする。これは ADR-0603 決定22 が禁じるブランチの保護規則の
      bypass とは別の設定である
    - apply の role を assume する job の起動条件を、デプロイブランチへの push と手動の起動に限る。lock の
      解除の role を assume する job の起動条件は、手動の起動だけとする。lock を残す job（ADR-0604 決定8）の起動条件は、手動の起動だけとする。いずれの手動の起動も ref や commit を
      入力に取らず、起動したブランチの最新の commit だけを対象とする。environment は同じ ref から起動された
      event を区別しないためである。sandbox の apply の role を assume する job の起動条件は、Pull Request
      だけとする。手動の起動を持たない。検証の role を assume する job の起動条件は、schedule と入力の無い手動の
      起動だけとし、デフォルトブランチ以外からの起動を、資格情報を取る前に失敗させる。掃除の role を assume する job は、
      検証の role の job と同じ workflow の中で、その workflow のすべての検証の job の後に走る。検証の job が失敗しても
      走るが、資格情報より前の検出の job が成功したときに限る。起動条件は検証の role の job と同じとし、environment は
      保護ブランチを許す。

15. 信頼条件にワイルドカードを用いない。この禁止を、当該 use-case の Policy Test の invariant として実装する（ADR-0402 決定6）。
16. apply の role が持つ権限の与え方（Action の列挙か permissions boundary か）は、当該 use-case の ADR が決定する。ADR-0301 決定8（Action wildcard の禁止）はこの role にも適用されるため、`*` による解決を採らない。

### 本 ADR で決定しない事項

17. state のロック方式は本 ADR の対象外とし、ADR-0604 が決める。ADR-0601 決定16 が要求するのは排他制御が成立することのみである。
18. state の分割単位は本 ADR の対象外とし、ADR-0604 が決める。環境の表現方法は ADR-0102 決定11-12 が決める。

### 発火側の認証

19. サービス基盤の CI の3つの role（決定20-21）を除き、本リポジトリの外のリポジトリの CI（発火側）が AWS を操作するための role にも、決定12 と決定15 を適用し、信頼条件を決定14 の第1項の形（`aud`、`sub` が含むリポジトリと environment 名、リポジトリと所有者の変わらない ID の完全一致）で限定する。限定に使うリポジトリ・所有者・ID・environment 名は、その role を持つ use-case が型付きの入力として受け、ワイルドカードを含む値を受けない。イメージ等を発行する発火側の role は bootstrap の構成物ではなく（決定1）、発行の対象の資源を所有する workload root の use-case が持つ。サービス基盤のリポジトリの root を plan・apply する CI の role は決定20 に従う。発火側の environment の宣言と保護は発火側のリポジトリが持ち、本リポジトリは宣言せず突合しない（決定14 の第2項以降を適用しない）。

### サービス基盤の CI の認証

20. サービス基盤のリポジトリ（ADR-0604 (state-split-by-apply-role) 決定14）の CI が、そのリポジトリの root を plan・apply し、lock を外すための plan・apply・lock の解除の3つの role を、その env の identity root が払い出す。3つの role は既存の GitHub Actions の OIDC provider を使い、それぞれ別の environment に結び付ける。決定12・15・16 をこの role にも当てる。plan の role に変更系の権限を与えず、書き込みは払い出した plan の出力の Bucket への `s3:PutObject` に限る。出力の暗号の操作と全文の公開の制限には決定13 を当てる。
21. 3つの role の信頼条件は、`aud`、immutable 形式の `sub`、リポジトリと所有者の ID を `StringEquals` の完全一致で限る。リポジトリと所有者の名前と ID は、その role を持つ use-case が型付きの入力として受け、ワイルドカードを含む値を受けない。environment 名は役割から固定して作り、入力にしない。environment の宣言と保護、その突合はサービス基盤のリポジトリが持ち、本リポジトリは宣言せず突合しない（決定14 の第2項以降を本リポジトリの側で適用しない）。
22. 3つの role に付ける boundary と、サービス基盤のリポジトリが作る role の用途ごとの boundary は、その env の identity root が持つ。サービス基盤の apply の role は、所定の用途の boundary を付けた role だけを作成・変更でき、boundary の解除、別の用途の boundary への差し替え、boundary の policy そのものの変更はできない。3つの role の boundary は、本リポジトリの state と plan と apply の出力に、読み取りと復号を含めた拒否を置き、bootstrap の構成物・統制の構成物・アカウントの前提の構成物（決定1）と本リポジトリの CI の role に、変更の拒否を置く。払い出した backend への正規のデータの操作は決定20 に従う。
23. サービス基盤のリポジトリが検証の器の env で行う検証と掃除に用いる主体と権限は、共有の排他（ADR-0604 (state-split-by-apply-role) 決定17）を受け入れる変更で定める。サービス基盤への apply の権限だけを根拠に、掃除の権限を与えない。

## 検討した代替案

### 案A: bootstrap の構成物を Terraform 管理外に置く

手順は最も単純で、循環も発生しない。ただし state backend と CI の権限に対して ADR-0601 決定1 が成立せず、drift 検出の対象外になる。最も権限の強い構成が、唯一検査されない構成になる。

### 案B: OIDC provider と IAM role も CLI で作成し、import する

bootstrap の手段が CLI に統一される。ただし信頼条件の JSON が、実在する前に一度も検査を通らない。CLI が流し込む JSON を Conftest で検査することは可能だが、その JSON の構造は plan の出力とは異なるため、同一の invariant に対して Policy を2本持つことになる。ADR-0402 決定3 が Security の道具との間で避けている検査の重複を、Policy の内側に作ることになる。

### 案C: 長期のアクセスキーを CI の secret として保持する

配線が単純で、OIDC provider の作成が不要になる。ただし失効期限を持たない資格情報がリポジトリの設定に存在し続ける。漏洩時の影響範囲が、契機や ref によらず全操作に及ぶ。

### 案D: 信頼条件を ref と event で限定する

GitHub 側に environment の宣言を持たずに済む。ただしデプロイブランチの名前を信頼条件へ写すので、
分岐のパターンの宣言が AWS 側にも置かれ、片方だけが変わりうる（ADR-0603 決定3）。定期的な plan は
`pull_request` の契機を持たず、plan の role を assume するには第3の形の信頼条件が要る。
event を区別できないことは採用案と同じであり、どちらも workflow の起動条件で補う（決定14）。

### 案E: 回復をローカル apply の例外に含めない

例外が1回限りに保たれる。ただし誤った信頼条件が merge された時点で、ADR-0601 の経路に戻る手段が
ローカル apply の例外の範囲内に存在しなくなる。回復は記録の義務（決定10）を負わない操作として、範囲の外で行われる。

### 案F: plan の出力を、Pull Request のコードを実行しない別の job が書く

plan の role は変更系の権限を一切持たずに済む。ただし plan の全文を job の間で受け渡す必要があり、
公開リポジトリでは artifact をログインした誰でも取得できる。全文を公開しないという目的が、受け渡しの
経路で崩れる。

### 案G: bootstrap の定義を広げ、統制の構成物を含める（決定1・13 に対して）

区分が1つで済む。ただし統制の構成物が bootstrap の構成物と同じ扱いになり、回復の契機を含むすべてのローカルからの apply の例外へ広がる。統制の構成物は CI が動き出す前に要らないので、初回に root がまとめて作る分を除けば、例外で手当てする理由が無い。

### 案H: 定義を変えず、apply の role の有効な権限から統制の構成物の変更を外すだけにする（決定13 に対して）

定義の変更が要らない。ただし統制の構成物を当てる role がどこにも無くなり、結局どこかの role に権限を持たせる判断が残る。

### 案I: 管理アカウントの統制を保証の外とし、そのまま記録する（決定11・13 に対して）

変更が要らない。ただし member account の state の書き込みの拒否（決定11）が、管理アカウントの workload root のコードと apply の role の判断に左右される。apply の role が、自分を含む CI を縛る仕組みを外せる。

### 案J: アカウントの前提の構成物を段4 の対象から外し、CI の apply-identity だけが作る（決定1・9 に対して）

決定9 の例外の対象が bootstrap と統制の構成物のままで済む。ただし identity root の一部だけを段4 で apply するには、`-target` か、アカウントごとに段4 の後に切り替える入力（判断を保留した暫定の設定口。ADR-0204 決定4）か、3つ目の root（ADR-0604 決定2 が許さない）が要る。どれを採っても、段4 の後の Pull Request の head に対する CI の plan が前提の構成物の追加を示し、決定10 の merge の条件が成り立たない。

### 評価

| 評価軸 | 案A: 管理外 | 案B: 全て CLI + import | 案C: 長期キー | 案D: ref で限定 | 案E: 回復を例外にしない | 案F: 別の job が書く | 採用案 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Security | 低（最強の構成が未検査） | 中（信頼条件が未検査で実在する） | 低（無期限の資格情報） | 中（ブランチの名前を AWS 側にも写し、片方だけが変わりうる） | 低（ADR-0601 の経路を失う） | 低（受け渡しで全文が公開される） | 高 |
| Testability | 低 | 中（Policy が二重になる） | 中 | 中（期待値が信頼条件の形ごとに要る） | 中 | 中 | 高 |
| Contract Clarity | 低 | 中 | 中 | 中（宣言が2箇所になる） | 中 | 中 | 高 |
| Scope Control | 中 | 中 | 高 | 中 | 高 | 中 | 中（GitHub 側の宣言が増える） |
| Reproducibility | 低（手順のみ） | 中 | 中 | 中 | 低（範囲外の操作） | 中 | 高（plan による突合） |
| 手順の単純さ | 高 | 中 | 高 | 中 | 高 | 中 | 低（意図的） |

## 意図的に捨てるもの

- bootstrap を単一の手段で完結させること
- 人のローカルからの実行を一度も行わないこと
- CI の資格情報を設定画面のみで完結させること
- ローカル apply の例外が、アカウントごとに1回で終わること
- 統制の構成物を一度もローカルから作らないこと。管理アカウントの初回の段4 は、identity root が宣言する組織・SCP・break-glass を一時 IAM user で作る（決定1）
- 信頼条件を AWS 側の宣言だけで読めること。契機の限定は GitHub の environment の宣言と合わせて読む
- plan の role が書き込みを一切持たないこと。plan の出力の置き場への `s3:PutObject` だけを持つ
- plan と apply の全文を Pull Request の画面や run のログで読めること。全文は、出力の鍵の Key Policy が復号を許す主体（CI の書き手の role と、`terraform_plan` の permission set の role）だけが AWS の認証を経て読む（決定13）
- 全文から導いた値を、公開の面へ一切出さないこと。許可の文法に当たる値は出す（決定13）。公開の側へ寄せる、安全側を弱める判断であり、出さないものは属性の値・識別子・自由文である
- plan と apply の全文を1つの Bucket にまとめること。plan の出力の Bucket は bootstrap の構成物であり（決定1）、apply の role はそこへ書けないので、workload root の apply の全文は apply の出力の Bucket に分けて置く（決定13）
- サービス基盤のリポジトリの environment の保護を、本リポジトリの宣言と突合で見ること（決定21）

## 保証範囲

- 保証すること: bootstrap の構成物が Terraform の管理下にあり、以後の変更が ADR-0601 の経路に乗ること。CI が長期の資格情報を保持しないこと。apply の role のセッションが、bootstrap の構成物（決定1）のうち state の鍵・出力の鍵とそれぞれの alias を除く resource の ARN を対象とする要求で読み取り以外の Action を、state Bucket のすべての object の版の削除を、state の鍵と出力の鍵の ARN を対象とする要求でその Key Policy がアカウントへ委任する Action を、許されないこと。これは、明示の Deny がほかのどの policy の Allow にも勝つという AWS の評価の規則と、apply の role の権限の与え方を持つ use-case（決定16）の Policy Test が見る拒否から導く。Policy Test が見るのは use-case の reference の plan であって、env の root が作る role ではない。CI role を assume できるのが当該リポジトリの、宣言された environment の job に限られること。その environment の deployment branch policy が宣言と一致すること（突合の検査が通っている限り）。lock の解除の role の権限が、対応する root の lock file の一覧・読み取り・削除と、その lock file の復号に限られること
- 保証すること: apply の role のセッションが、統制の構成物（決定1）を変更する Action を許されないこと。apply の role の権限の与え方を持つ use-case の Policy Test が、reference の plan で見る
- 保証しないこと: 段1 の CLI 実行そのものの再現性。これは段2 の plan による突合で事後的に確認される。同一リポジトリへ Pull Request を開ける主体が、workflow を書き換えて plan の role を assume すること（その role は plan の出力の置き場への書き込みのほかに変更系を持たないが、state を読める。決定13）。その主体が plan の出力の置き場へ偽の出力を書くこと（版管理により上書き前の版は残り、削除はできない。決定13）。management account の root による state backend への書き込みと resource-based policy の削除（決定11）と、そのほかの bootstrap の構成物の変更。member account での SCP と root 資格情報の中央管理による拒否が、それを持つ use-case の外で機能すること（決定11）。回復の契機に用いる人の資格情報の発行と管理（決定9）。発火側の environment が保護されていること。発火側のリポジトリで environment の deployment branch policy と承認を誰が設定するかは、本リポジトリの外にある（決定19）。apply の role が作るか渡す別の主体（作った role、サービスへ渡す role、S3 Batch Operations の job 等）による bootstrap の構成物の変更。bootstrap の構成物の ARN を通らない要求（S3 の access point 等）による変更。Resource "*" でしか与えられない Action（アカウントの Public Access Block の設定等）による変更。apply の role の policy が帯域外で外されるか足されている間の権限。AWS が読み取りの動詞の名前で変更系の Action を足すこと。env の root が reference と違う値を渡すこと。Policy Test の宣言（bootstrap の構成物を持つ use-case の一覧と、その resource の型の分類）が正しいこと（宣言の変更のレビューに依る。alias の作成・削除・付け替えが鍵の ARN への権限を要することを含む）。apply の job が打ち切られたときに、apply の全文を置き終えること（決定13）。apply-identity の role が、plan の出力の Bucket の設定（lifecycle・版管理・Bucket Policy）か自分の権限を変えて、apply の全文を消すこと（決定13。その変更は Pull Request のレビューを経る）。書き込み権限を持つ主体が、同じリポジトリのブランチから Pull Request を開き（base と head の名前を問わない）、その Pull Request の workflow を書き換えて sandbox の apply の role を assume し、sandbox を変更すること（決定14。environment は Pull Request の ref を許し、job の条件と ADR-0603 決定31 の検査の配線は Pull Request の側の workflow の定義で書き換えられる。sandbox の apply の role の権限は sandbox のアカウントに閉じる）。デフォルトブランチでない保護ブランチの workflow の定義が、job の条件を外して検証の role を assume すること（決定14。environment は保護ブランチを許し、デフォルトブランチへの限定は job の条件が持つ。その定義の変更は Pull Request のレビューを経る）。検証の role が、常駐の名前の接頭辞の alias を持たない鍵（alias の作成の前に止まった apply の鍵と、リポジトリの外で作られた鍵）に tag を付け、Key Policy を書き換え、削除を予定すること（決定13。Deny は常駐の鍵を alias で見分ける）。許可の文法に当たる値が、受け取り手にとって機微な語を含まないこと（文法は値の形を限るのであって、意味を限らない。決定13）。AWS・Terraform・provider・aws CLI の出力の文の形が、文法の正本が前提にする形のままであること（形が変われば、その値は伏せた件数に数えられる）。人やエージェントが手元で読んだ値を公開の面へ写すとき、許可の文法の粒度に留めること（手順書が規則を持ち、検査は無い）

- 保証しないこと: 決定20-22 の信頼条件・boundary・払い出し。その検査は未配線で、払い出しを置く変更が作る（検証方法）。サービス基盤のリポジトリの environment の保護と deployment branch policy（決定21。サービス基盤のリポジトリが持つ）

## 検証方法

- Static Analysis: CI の workflow が長期のアクセスキーを参照していないこと（決定12）
- Static Analysis: plan を行う job と apply を行う job が、異なる role を assume すること（決定13）
- Static Analysis: plan を行う job が artifact を上げず、Pull Request へ plan の全文をコメントしないこと（決定13）
- Unit Test（`scripts/lib/publicdiag` と `scripts/tf-local`）: 公開の面へ出す各行が、合成の入力と、固定の種から乱数で組んだ敵対的な入力のどちらに対しても、行頭から行末まで許可の文法に当たり、12桁の数字と `@` を含まないこと。全文の error の行の数が、出した診断の行と、JSON として読めなかった error の行の和に一致し、合わなければそのことを公開の面に出すこと（決定13）
- Policy Test: plan の role の変更系の Action が、plan の出力の置き場への `s3:PutObject` に限られること（決定13）
- Static Analysis: role を assume する job が `environment` を宣言していること（決定14）
- Static Analysis: plan を行う job と apply を行う job が、異なる `environment` を宣言すること（決定14）
- Static Analysis: apply-identity の role を assume する job が、apply の role を assume する job と異なる role と `environment` を宣言すること（決定13-14）
- Static Analysis（`make oidc-job-lint`）: lock の解除の role を assume する job が、apply 系の job と異なる role と `environment` を宣言し、起動が入力の無い手動の起動だけであること（決定13-14）
- Policy Test: lock の解除の role の Allow が、対応する root の lock file の一覧・読み取り・削除に限られ、その復号を Key Policy が同じ lock file の object に限って許すこと（決定13）
- Policy Test（apply-identity の role の権限の与え方を持つ use-case の Policy Test。検査の形はその use-case の ADR が持つ）: apply-identity の role の、plan の出力の置き場の object に届く Allow が、plan の role が書けない key への `s3:PutObject` だけであること（決定13）
- Policy Test（apply の role の権限の与え方を持つ use-case の Policy Test。検査の形はその use-case の ADR が持つ）: reference の plan で、apply の role が、bootstrap の構成物（決定1）のうち state の鍵・出力の鍵とそれぞれの alias を除く resource の ARN ごとに読み取り以外の Action を、state Bucket のすべての object の版の削除を、state の鍵と出力の鍵の Key Policy がアカウントへ委任する Action を、条件なしで拒まれること。bootstrap の構成物を持つ use-case の下の resource が、宣言ですべて分類されていること（決定13）
- Static Analysis（`make oidc-job-lint`）: 検証の role を assume する job が、apply 系の job と異なる role と `environment` を宣言し、起動が schedule と入力の無い手動の起動だけで、デフォルトブランチ以外からの起動を資格情報を取る前に失敗させること（決定13-14）
- Policy Test（検証の role の権限の与え方を持つ use-case の Policy Test。検査の形はその use-case の ADR が持つ）: 検証の role と、1つしか置けない設定を作って消す検証の role が、常駐の名前の接頭辞を持つ S3 の Bucket と IAM の role と policy と、その接頭辞の alias の付け外しを条件なしの Deny で、その alias を持つ鍵の管理を `kms:ResourceAliases` の条件の Deny で拒まれること（決定13）。Deny が実際の要求で効くことは、検証の role について、検証の driver の否定の確認が実物で見る
- Static Analysis: apply の role を assume する job の起動条件が、デプロイブランチへの push と手動の起動に限られ、手動の起動が ref や commit を入力に取らないこと。lock を残す job の起動が、入力の無い手動の起動だけであること（決定13-14）
- Static Analysis: plan の role を assume する job が、fork からの Pull Request で assume の前に失敗する条件を持つこと（決定14）
- Policy Test: 信頼条件にワイルドカードが存在しないこと（決定15、ADR-0402）
- Policy Test: 信頼条件の `sub` が environment 形式であり、ref 形式と event 形式を含まないこと（決定14）
- Policy Test: 信頼条件が `aud`、リポジトリ、environment 名、リポジトリと所有者の ID を完全一致で限定していること（決定14）
- 運用機構（`make repo-settings-check`、ADR-0501 決定5）: environment 名が environment の宣言に存在すること（決定14）
- Policy Test（`plan.state_backend_write_deny`）: state Bucket の bucket policy が、CI の apply 系の role と lock の解除の role 以外の主体による object の書き込みを、role の ARN の完全一致を例外として拒否し、state の鍵以外での `s3:PutObject` を拒否すること。state の鍵の key policy が、鍵の生成と復号を CI の role にだけ許し、拒否の文を持たないこと（決定11）。出力の鍵の key policy の Principal `*` の文が、`terraform_plan` の permission set の role の名前の pattern に限った復号だけの1文であること（`plan.kms_key_policy` の `PLAN-KMS-01`・`PLAN-KMS-15`。決定13）（bootstrap の実行者の例外の除去は `docs/setup/bootstrap.md` 段5 の成功条件が見る。Policy Test は env の root を入力にしない）
- 突合: environment の宣言と GitHub 上の実態が一致すること、deployment branch policy のパターンが分岐のパターンの単一宣言から生成されたものと一致すること、apply 系と lock の解除の environment が、その env のデプロイブランチだけを許すこと。sandbox の apply の environment が Pull Request の ref だけを、sandbox の lock の解除の environment が env を持つデプロイブランチだけを、検証の environment が保護ブランチを許すこと（決定14、ADR-0603 決定4-7）
- Policy Test（apply の role の権限の与え方を持つ use-case の Policy Test）: reference の plan で、apply の role が、統制の構成物の変更（Organizations の組織・OU・アカウント・policy とその付け先、root の資格情報の中央管理、break-glass の IAM user と role、Identity Center の permission set と割当）を、条件なしで拒まれること（決定13）
- Contract Test: bootstrap の use-case の公開 variable / output の schema
- Policy Test（発火側の role を持つ use-case の Policy Test）: 発火側の role の信頼条件が、決定14 の第1項の形を完全一致で持ち、ワイルドカードを含まないこと（決定19）
- Policy Test（`deployment-identity` の Policy Test。未配線）: 決定20 の3つの role の信頼条件が決定21 の完全一致でワイルドカードを含まないこと、各 role への boundary の付与、boundary の Allow と Deny、role の作成・変更が用途ごとの boundary の ARN を条件に持つこと（決定20-22）
- 運用機構（`make check-plan-expected`）: 段2-4 の期待値（`docs/setup/scripts/check-plan.expected`）と、条件ごとの期待値（`docs/setup/scripts/check-plan-*.expected` の在るもの。立ち上げの中のメンバーアカウントの分と、IAM Identity Center の分）を合わせたものが、管理アカウントの identity root の mock の plan と、import と追加の address の集合で一致すること（決定1・8）。実 plan との突合は段2 の手順が持ち、`check-plan.expected` だけを読む
- 運用機構（`make bootstrap-check-account`）: 管理アカウントの identity root の木が、立ち上げの中のメンバーアカウントを持たないこと（`organization-baseline` の `bootstrapping` が空で、どの provider も module の出力を参照しないこと）（決定8）
- 手順: 段2 の完了条件（決定8）は、それ自体が検証である。plan が決定8 の条件を満たさない限り段3 へ進まない

決定9 の契機の判定と、回復の契機の plan が統制の構成物とアカウントの前提の構成物に変更を示さないこと（決定1）と、決定10 の apply 前の条件と記録の存在は、機械判定できない。例外の commit を含む Pull Request のレビューで扱う。決定10 の merge 前の条件は、required check の plan が担う（ADR-0603 決定12）。決定11 のうち member account の SCP と root 資格情報の中央管理の中身は、`organization-baseline` の Policy Test が見る。本 ADR が見るのは、apply の role がそれらを変更できないことである。

## 影響

- bootstrap は2つの use-case として実装され、他のユースケースと同じテスト要件を負う。
- ADR-0601 決定2-6 に、範囲と契機が限定された例外が1つ存在することになる。その契機は初回と回復の2つである。
- 別アカウントの CI から bootstrap の構成物を作れるアカウントでは、初回の例外を使わない。そのための cross-account の経路は、明示的なユースケースとして設計される（ADR-0301 決定18）。
- 保護設定の宣言に environment が加わり、ADR-0603 の適用と突合の対象が広がる。
- 管理アカウントの identity root が、組織全体（OU、アカウント、SCP、Identity Center）を持つ。その plan と apply は、bootstrap の構成物に加えて組織の統制を対象にする。
- 管理アカウントの初回の段4 の apply は、統制の構成物（組織・SCP・break-glass）も一時 IAM user で作る。段4 の後、アカウントには break-glass の IAM user が2つ残る。
- apply-identity の role に、統制の構成物の変更の権限が加わる。その与え方は `deployment-identity` の ADR が持つ。
- apply の role の権限設計（決定16）が、当該 use-case の最大の設計課題になる。ADR-0301 決定8 のもとでは wildcard による解決が採れない。
- workload root の use-case が、本リポジトリの外のリポジトリを信頼する role を持つ。その role は apply の role が作る（決定19）。
- dev・stg・prd・sandbox の identity root が、サービス基盤のリポジトリを信頼する3つの role と、その boundary と用途ごとの boundary を持つ（決定20-22）。

## 見直し条件

- AWS アカウントを新規に用意する頻度が上がり、段1-4 の手順が運用上の障害になった場合
- Terraform が state backend 自体の作成を扱える機構を提供した場合
- GitHub Actions 以外の CI を採用する場合（決定14 の claim の形が変わる）
- GitHub が environment 形式の `sub` を廃止または変更した場合
- 回復の契機（決定9）による例外の実行が観測された場合。信頼条件の誤りを merge 前に止める検査の不足を示す
- アカウントの前提の構成物に、service-linked role でない種類が要るようになった場合（決定1 の対象の限定）
- IAM Identity Center が permission set の role の path か名前の形（`/aws-reserved/sso.amazonaws.com/<region>/AWSReservedSSO_<名前>_<接尾辞>`）を変えたとき。出力の鍵の読み手の名指し方（決定13）を見直す
