# Codex reviewer（`/impl-review` と `/test-review` の共通手順）

`/impl-review` と `/test-review` は、Claude の finder（`adversarial-reviewer`）に加えて、Codex CLI を
**追加の finder** として1つ走らせる。本書はその共通の手順を持つ。どの観点を渡すかだけが各スキルの
本体にあり、それ以外はここが唯一の持ち主である —— 2つのスキルへ写さない。

## なぜ足すか

Step 0 で Claude のどのモデルを選んでも、finder・verifier・実装者は同じ会社の学習を共有し、見落とし
の癖が重なりうる。**実装者と別の会社のモデルを finder に加えて、偏りの重なりを減らす。** Codex は
finder であって判定者ではない —— その指摘は Claude の finder の指摘と同じく `review-verifier` を通し、
そのまま採らない。

## 1. 前提の確認

```sh
command -v codex
```

見つからなければ Codex の段を飛ばし、報告の `Codex:` の行に「未実行（codex が PATH に無い）」と書く。
**自分で install しない**（`AGENTS.md` *道具の導入*）—— 不在は報告すべき所見である。Claude の finder
だけで続ける。

## 2. Codex を走らせるか、どのモデルか

Codex は **commit 済みの head だけ**を読む（§3）。作業ツリーの差分は読めない。

- **既定のスコープが作業ツリーの差分なら、Codex のモデルの質問を出さない。** 代わりに、最初の質問の
  前に1行で「Codex は commit 済みの内容だけを読む。Codex も走らせるなら commit してから起動し直す」と
  案内する。そのまま作業ツリーの差分で進めた回は、報告に「未実行（作業ツリーの差分。commit してから
  走らせ直す）」と書く。別のスコープが選ばれたら、起動の前にモデルを確かめる。
- ブランチの比較や特定のパスでも、対象のファイルに未コミットの変更があれば
  （`git status --porcelain -- <対象>` が空でない）、木はその変更を含まない。古い内容を黙って読ませず、
  同じく未実行として報告する。

呼び出し側が `--codex-model <model>` で明示したら、それに従い、質問しない。明示が無ければ、各スキルの
最初の質問（スコープを確かめる段）に Codex のモデルの質問を並べ、**変更の中身から推奨を1つ選び、
理由を添えて**先頭の選択肢に置く。推奨は既定のスコープの差分（`git diff --stat` と変更の中身）から
出す。別のスコープが選ばれて判定が変わるなら、起動の前に一言で確かめ直す。

| 推奨 | 当たる変更 |
| --- | --- |
| `gpt-6.2-astra`（高い） | IAM・Key Policy・Bucket Policy・SCP など権限の変更 / 検査（rego・`scripts/` の Go の検査）の免除や判定の変更 / 複数のアカウントやユースケースの境界にまたがる変更 / ADR の決定の変更を伴うもの / 差分が大きいもの |
| `gpt-6.2-sol`（低い） | 文書だけ / コメントや命名 / 1つの module の中で閉じた小さな直し / テストの追加だけ |

**迷ったら `gpt-6.2-astra` を推す。** 見落としの費用の方が、重いモデルの費用より大きい。高い側の目安に
1つでも当たれば、低い側に当たる部分があっても高い側を推す。

**`/test-review` では、テストが固定する対象（subject）の区分で決める。** 変更がテストだけでも、そのテストが
権限や検査の判定を固定しているなら、高い側の目安に当たる。「テストの追加だけ」で低い側に寄せるのは、
固定する対象がどの高い側の目安にも当たらないときに限る。

```text
質問: Codex（別の会社のモデル）をどのモデルで実行しますか？
選択肢:
  - <推奨のモデル>（推奨: <目安のどれに当たったかを1文で>）
  - <もう一方のモデル>
```

選んだモデルと、推奨の理由（または呼び出し側の指定であること）を報告に出す。

## 3. Codex に読ませる木

`tmp/` は gitignore されており、伏せていない値（plan の出力、ログ）が残りうる。git の worktree も
避ける —— その `.git` は元のリポジトリを指し、stash・未 push の ref・元の `tmp/` へ辿れる。Codex には
**対象の head の追跡物だけを `git archive` で取り出した、`.git` の無い木**を読ませる。base との差分は
木の中で取れないので、取り出すときにファイルへ書いておく。

**残余のリスク: 読み取りを技術的に止めるものは無い。** `-s read-only` は書き込みを止めるが、読み取りは
ファイルシステム全体に届く。読む範囲を守らせるのは指示（§4 の規則）だけであり、木を分けるのは、指示
どおりに読めば秘密に当たらないようにするためである。

Bash の呼び出しの間でシェル変数は残らない。準備は**1回の Bash** で行い、出力した絶対パスを、以後の
呼び出し（§5・§7）と指示（§4）へ**文字列のまま書き込む**。`<skill>`・`<BASE>`・`<見出し>` は呼び出し
の前に埋める。

```sh
set -eu
REPO=$(git rev-parse --show-toplevel)
HEAD_SHA=$(git rev-parse HEAD)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/codex-review.XXXXXX")
echo "WORK=$WORK"
mkdir "$WORK/tree"
git -C "$REPO" archive "$HEAD_SHA" | tar -x -C "$WORK/tree"
if [ -e "$WORK/tree/tmp" ]; then echo "head が tmp/ を追跡している" >&2; exit 1; fi
git -C "$REPO" diff "origin/<BASE>...$HEAD_SHA" > "$WORK/diff.patch"
mkdir -p "$REPO/tmp/skills/reviews/codex"
RUN_DIR=$(mktemp -d "$REPO/tmp/skills/reviews/codex/<skill>.XXXXXX")
echo "RUN_DIR=$RUN_DIR"; echo "HEAD_SHA=$HEAD_SHA"
section() { awk -v h="$2" 'index($0, h) == 1 { p = 1; print; next } p && /^## / { exit } p' "$1"; }
section "$REPO/.claude/skills/<skill>/SKILL.md" '<見出し>' > "$RUN_DIR/lens.md"
if [ ! -s "$RUN_DIR/lens.md" ]; then echo "観点の節を抜き出せない" >&2; exit 1; fi
```

- 木と差分はリポジトリの外（`$TMPDIR`）に置く。祖先のディレクトリにも `tmp/` と `.git` が無い。
- 特定のパスのスコープでは `diff.patch` を作らず、§4 でパスの一覧を渡す。
- 抜き出す節が複数なら（`/test-review`）、`section` を節ごとに呼んで `lens.md` へ追記する。
- **終了コードが 0 でなければ起動しない。** 木の `tmp/`（誤って commit されたもの —— gitignore は
  未追跡のファイルを除くだけである）や、抜き出せない節（見出しが変わった）で止まる。§7 で木を消し、
  報告に「未実行（<標準エラーの1行>）」と書く。
- 準備の中では消さない。変数で指した削除は Claude Code の安全検査に止められる —— 消すのは §7 で、
  準備が出力したパスを文字列で書く。そのため `WORK` は作った直後に出力する。
- 指示・結果・ログは**回ごとの** `RUN_DIR` に置く（gitignore 済み）。固定のパスにすると、並行した2つの
  回が互いの指示や結果を上書きし、ある回の集計に別の回の指摘が混ざる。
- `.gitattributes` の `export-ignore` は `git archive` の木から落ちる。置くなら、その分を Codex が
  読めないことになる。

## 4. 指示のファイル

指示は3つのファイルを順に繋いだものである。準備が `lens.md` を作り、残りの2つは Write で
`RUN_DIR` に書く。

1. `head.md` —— 下の `前置き`、対象、変更の意図
   - 対象: ブランチの比較なら「差分は `<WORK>/diff.patch`」、特定のパスならそのパスの一覧。スキルが
     スコープから対象を絞ったなら（`/test-review` の対象の `*_test.go` とその subject）、**その一覧も
     渡し、一覧の外を見させない** —— 差分の全体を渡すだけでは、スキルが外した範囲の指摘が戻ってくる。
   - 変更の意図: PR の題と本文、commit の件名から1-3文。「実装者の主張」として添える。
2. `lens.md` —— 各スキルの本体の該当の節を、**写さずに抜き出したもの**（§3）。どの節かは各スキルが
   指定する。定義の正本は本体であり、ここに要約を書けば2つ目の定義になる。
3. `tail.md` —— 下の `規則` と、各スキルが指定する「失敗の筋書き」の一文

前置き:

```text
あなたは独立したレビュアーです。実装者は別のモデルであり、その説明・コメント・commit message を
信用せず、コードと文書から自分で確かめてください。いまの作業ディレクトリは、レビュー対象の head を
取り出した木です（.git はありません）。規約の正本は木の直下の AGENTS.md と docs/adr/README.md です。
変更が触れる ADR は docs/adr/ と usecases/<use-case>/docs/adr/ から開いて読んでください。

この後に、このリポジトリのレビュースキルが定める観点の節を、そのまま埋めます。subagent の起動や
モデルの指定など段取りの記述は無視し、観点の定義として使ってください。
```

規則:

```text
規則:
- ファイルを一切変更しないでください。コマンドは読み取りだけにしてください。
- 読んでよいのは、この木と、上で指定した差分のファイルだけです。tmp/、.git、木の外のファイルは
  読まないでください。git stash、git log --all など、元のリポジトリへ辿る git のコマンドも
  使わないでください。
- 各指摘に、重大度（high / medium / low）、場所（path:行）、根拠（何を読んでそう判断したか）、
  失敗の筋書き（下に指定する形）を書いてください。
- 確かめきれないものは「未確認」と明記してください。
- 好みや言い回しの指摘は出さないでください。
- 出力は日本語で、番号付きの指摘の一覧だけを返してください。指摘が無ければ「指摘なし」とだけ
  書いてください。
```

## 5. 起動

`codex exec review --base` は独自の指示と同時に使えない（codex-cli 0.174.0 で確かめた）。`codex exec`
を使い、差分の在りかは指示に書く。§3 が出力したパスと、§2 で決めたモデルを文字列で埋める。

```sh
cd <WORK>/tree && cat <RUN_DIR>/head.md <RUN_DIR>/lens.md <RUN_DIR>/tail.md > <RUN_DIR>/prompt.md \
  && perl -e 'alarm 900; exec @ARGV' codex exec -m <model> -s read-only -c approval_policy='"never"' \
       -o <RUN_DIR>/out.md - < <RUN_DIR>/prompt.md > <RUN_DIR>/log.txt 2>&1; echo "codex exit=$?"
```

- Claude の finder を起動するのと**同じメッセージで**、Bash の `run_in_background` で起動する。
  Codex は並行に走り、finder の段を遅らせない。verifier の段へ進む前に、完了の通知を待つ。
- **15 分（`alarm 900`）で止まる。** `perl` の `alarm` は `exec` の後も残り、時間が来ると SIGALRM で
  codex を終わらせる。`codex exit=142` が時間切れである。`perl` は macOS に標準で在る。
- 終了コードが 0 でも 142 でもない、または結果のファイルが無い・空なら「失敗（exit <n>、ログ <path>）」と
  報告する。
- 結果が番号付きの指摘の一覧でも「指摘なし」でもない（「差分を取得できませんでした」など）なら、
  それも失敗である。**調べられなかった回を「完了・指摘 0 件」と数えない。**
- 失敗・時間切れのときは、**Claude の finder の結果だけで続ける。黙って落とさない** —— 報告の
  `Codex:` の行が、その回に何が欠けたかを述べる。

## 6. 指摘の扱い

1. 結果のファイルを番号ごとに1件の finding へ分け、由来を `Codex` と記す。「指摘なし」なら 0 件。
   §4 で渡した対象の一覧の外を指す指摘は落とし、件数を「範囲外」として報告に残す。
2. 各スキルの観点（レンズ）のどれに当たるかを割り当てる。報告の並びと重大度の体系は各スキルのもの
   を使う —— Codex の high / medium / low は、割り当て先の体系へ読み替える材料である。
3. Claude の finder の指摘と同じ dedup に掛ける。同じ事実を両方が挙げたら1件に畳み、由来を `両方`
   と記す。**独立した2つの finder が同じ欠陥に達したことは、確度を上げる証拠である。**
4. `review-verifier` へ、Claude の finder の指摘と**同じ扱い**で渡す（同じモデル、同じ懐疑の規則）。
   Codex が「未確認」とした指摘も渡す —— 確かめるのは verifier の仕事である。
5. CONFIRMED / PLAUSIBLE / REFUTED の扱いは各スキルの規則どおり。Codex 由来だからといって基準を
   緩めも厳しくもしない。

## 7. 片付け

成否に関わらず、木を消す。**先に、止まったことを確かめる** —— 時間切れで codex 本体が終わっても、
それが起動したコマンドが木の中で走り続けていることがある。

```sh
pgrep -fl "<RUN_DIR>/out.md"; lsof +D <WORK>/tree
```

どちらも何も出さないなら消す。何か出たら消さず、プロセスとパスを報告する。

```sh
rm -rf <WORK>
```

指示・結果・ログは `RUN_DIR` に残る（gitignore 済み）。

## 8. 報告に載せるもの

各スキルの報告の頭に、次を足す。

```text
Codex: <model>（<推奨の理由 / 呼び出し側の指定>） / 完了・指摘 <n> 件（範囲外 <k> 件を除く） | 未実行（<理由>） | 失敗（<理由>） | 時間切れ
finder の由来: Claude のレンズ <a> 件 / Codex <b> 件 / 両方 <c> 件（dedup 後）
verifier の判定（由来別）: CONFIRMED Claude <x>・Codex <y>・両方 <z> / PLAUSIBLE ... / REFUTED ...
```

各 finding には `由来: <レンズ名> / Codex / 両方` を添える。由来を分けて数えるのは、Codex の段が
見返りを生んでいるか —— Claude だけでは出なかった CONFIRMED があるか —— を、回を重ねて判断できる
ようにするためである。
