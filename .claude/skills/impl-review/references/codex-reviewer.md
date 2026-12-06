# Codex reviewer（`/impl-review` と `/test-review` の Codex の段）

`/impl-review` と `/test-review` は、Claude の finder（`adversarial-reviewer`）に加えて、Codex CLI を
**追加の finder** として1つ走らせる。走らせ方（前提の確認、モデルの目安、木の取り出し、読む範囲、起動と
時間切れ、片付け）は `.claude/skills/impl-review/references/codex-run.md` が持つ。本書が持つのは、
レビューに固有の部分 —— いつ走らせるか、差分と観点の渡し方、指摘の扱い、報告 —— である。どの観点の
節を渡すかだけが各スキルの本体にある。2つのスキルへ写さない。

## なぜ足すか

Step 0 で Claude のどのモデルを選んでも、finder・verifier・実装者は同じ会社の学習を共有し、見落とし
の癖が重なりうる。**実装者と別の会社のモデルを finder に加えて、偏りの重なりを減らす。** Codex は
finder であって判定者ではない —— その指摘は Claude の finder の指摘と同じく `review-verifier` を通し、
そのまま採らない。

## 1. いつ走らせ、モデルをいつ訊くか

Codex は **commit 済みの head だけ**を読む（`codex-run.md` §3）。作業ツリーの差分は読めない。

- **モデルは、Codex が走るスコープに対して1回だけ訊く。** `--codex-model <model>` / `none` が渡されて
  いれば訊かない（`codex-run.md` §2）。`codex` が PATH に無ければ訊かない（同 §1）。
- 既定のスコープで Codex が走るなら（ブランチの比較、特定のパス）、スコープの質問と同じ
  `AskUserQuestion` にモデルの質問を並べる。推奨はその既定のスコープの差分から出す。別のスコープが
  選ばれて目安の判定が変わったら、起動の前に訊き直す。
- **既定のスコープが作業ツリーの差分なら、モデルの質問を並べない。** 最初の質問の前に1行で
  「Codex は commit 済みの内容だけを読む。Codex も走らせるなら commit してから起動し直す」と案内する。
  Codex が走るスコープが選ばれたときに限り、起動の前にモデルを訊く。作業ツリーの差分のまま進めた回は、
  報告に「未実行（作業ツリーの差分。commit してから走らせ直す）」と書く。
- ブランチの比較や特定のパスでも、対象のファイルに未コミットの変更があれば
  （`git status --porcelain -- <対象>` が空でない）、木はその変更を含まない。古い内容を黙って読ませず、
  同じく未実行として報告する。
- **`/test-review` では、テストが固定する対象（subject）の区分で推奨を決める。** 変更がテストだけでも、
  そのテストが権限や検査の判定を固定しているなら、`codex-run.md` §2 の高い側の目安に当たる。
  「テストの追加だけ」で低い側に寄せるのは、固定する対象がどの高い側の目安にも当たらないときに限る。

## 2. 差分と観点の用意

`<HEAD_SHA>` は、スコープを確かめた時点の `git rev-parse HEAD` で確定する。Claude の finder に渡す差分も
この SHA までにする —— 両者が同じ版を見るためである。

1. `codex-run.md` §3 の準備を走らせる（`<name>` はスキル名）。`WORK` と `RUN_DIR` が出力される。
2. `RUN_DIR` に `head.md` と `tail.md` を Write で書く（§3）。
3. 次の準備を1回の Bash で走らせる。`<BASE>`・`<対象>`・`<見出し>` と、1 が出力したパスを埋める。

```sh
set -euo pipefail
REPO=$(git rev-parse --show-toplevel)
HEAD_SHA='<HEAD_SHA>'; WORK='<WORK>'; RUN_DIR='<RUN_DIR>'
git -C "$REPO" diff -z --name-only "origin/<BASE>...$HEAD_SHA" > "$RUN_DIR/changed.txt"
if grep -zEq '(^|/)tmp/' "$RUN_DIR/changed.txt"; then echo "差分が tmp/ に触れている" >&2; exit 1; fi
git -C "$REPO" diff "origin/<BASE>...$HEAD_SHA" -- <対象> > "$WORK/diff.patch"
section() { awk -v h="$2" 'index($0, h) == 1 { p = 1; print; next } p && /^## / { exit } p' "$1"; }
: > "$RUN_DIR/lens.md"
for h in '<見出し>' '<見出し>'; do
  section "$WORK/tree/.claude/skills/<skill>/SKILL.md" "$h" > "$RUN_DIR/lens.part"
  if [ ! -s "$RUN_DIR/lens.part" ]; then echo "観点の節を抜き出せない: $h" >&2; exit 1; fi
  cat "$RUN_DIR/lens.part" >> "$RUN_DIR/lens.md"
done
cat "$RUN_DIR/head.md" "$RUN_DIR/lens.md" "$RUN_DIR/tail.md" > "$RUN_DIR/prompt.md"
```

- **差分が `tmp/` に触れていたら起動しない。** base に誤って commit され head で消された値は、木には
  無くても、差分の削除行として平文で渡る。`codex-run.md` §6 で木を消し、未実行として報告する。
- `<対象>` は、スキルがスコープから絞った対象である。`/test-review` は対象のテストファイルとその
  subject に絞る —— 差分の全体を渡すと、一覧の外の値も読ませることになる。`/impl-review` は `.`
  （差分の全体）。特定のパスのスコープでは `diff.patch` を作らず、`head.md` にパスの一覧を書く。
- 観点は、取り出した木の中の `SKILL.md`、つまり `<HEAD_SHA>` の版から抜き出す。元の作業ツリーの
  未コミットの変更を混ぜない。
- **節は1つずつ、空でないことを確かめる。** 見出しが1つ改名されると、他の節が `lens.md` を非空に
  したまま、その観点が欠ける。どの見出しを渡すかは各スキルが指定する（1つなら `for` の語も1つ）。
- 終了コードが 0 でなければ起動しない。`codex-run.md` §6 で木を消し、「未実行（<標準エラーの1行>）」
  と報告する。

## 3. 指示のファイル

`prompt.md` は `head.md`・`lens.md`・`tail.md` を順に繋いだものである。

1. `head.md` —— 下の `前置き`、対象、変更の意図
   - 対象: ブランチの比較なら「差分は `<WORK>/diff.patch`」、特定のパスならそのパスの一覧。スキルが
     スコープから対象を絞ったなら（`/test-review` の対象のテストファイルとその subject）、**その一覧も
     渡し、一覧の外を見させない。**
   - 変更の意図: PR の題と本文、commit の件名から1-3文。「実装者の主張」として添える。
2. `lens.md` —— 各スキルの本体の該当の節を、**写さずに抜き出したもの**（§2）。定義の正本は本体であり、
   ここに要約を書けば2つ目の定義になる。
3. `tail.md` —— `codex-run.md` §4 の2項、下の `出力の規則`、各スキルが指定する「失敗の筋書き」の一文

前置き:

```text
あなたは独立したレビュアーです。実装者は別のモデルであり、その説明・コメント・commit message を
信用せず、コードと文書から自分で確かめてください。いまの作業ディレクトリは、レビュー対象の head を
取り出した木です（.git はありません）。規約の正本は木の直下の AGENTS.md と docs/adr/README.md です。
変更が触れる ADR は docs/adr/ と usecases/<use-case>/docs/adr/ から開いて読んでください。

この後に、このリポジトリのレビュースキルが定める観点の節を、そのまま埋めます。subagent の起動や
モデルの指定など段取りの記述は無視し、観点の定義として使ってください。
```

出力の規則:

```text
- 各指摘に、重大度（high / medium / low）、場所（path:行）、根拠（何を読んでそう判断したか）、
  失敗の筋書き（下に指定する形）を書いてください。
- 確かめきれないものは「未確認」と明記してください。
- 好みや言い回しの指摘は出さないでください。
- 出力は日本語で、番号付きの指摘の一覧だけを返してください。指摘が無ければ「指摘なし」とだけ
  書いてください。
```

送る前の走査・起動・判定・片付けは `codex-run.md` §5・§6 に従う。走査に掛けるのは `prompt.md`（変更の
意図に PR の本文を写すため）と、作ったなら `<WORK>/diff.patch`（`<差分のファイル>` に並べる）である。
§5 の判定の「求めた形」は、番号付きの指摘の一覧か「指摘なし」である（「差分を取得できませんでした」は
失敗）。起動は、Claude の finder を起動するのと**同じメッセージで**行い、verifier の段へ進む前に完了を待つ。失敗・時間切れのときは、**Claude の finder の
結果だけで続ける。黙って落とさない** —— 報告の `Codex:` の行が、その回に何が欠けたかを述べる。

## 4. 指摘の扱い

1. 結果のファイルを番号ごとに1件の finding へ分け、由来を `Codex` と記す。「指摘なし」なら 0 件。
   §3 で渡した対象の外を指す指摘は落とし、件数を「範囲外」として報告に残す。
2. 各スキルの観点（レンズ）のどれに当たるかを割り当てる。報告の並びと重大度の体系は各スキルのもの
   を使う —— Codex の high / medium / low は、割り当て先の体系へ読み替える材料である。
3. Claude の finder の指摘と同じ dedup に掛ける。同じ事実を両方が挙げたら1件に畳み、由来を `両方`
   と記す。**独立した2つの finder が同じ欠陥に達したことは、確度を上げる証拠である。**
4. `review-verifier` へ、Claude の finder の指摘と**同じ扱い**で渡す（同じモデル、同じ懐疑の規則）。
   Codex が「未確認」とした指摘も渡す —— 確かめるのは verifier の仕事である。
5. CONFIRMED / PLAUSIBLE / REFUTED の扱いは各スキルの規則どおり。Codex 由来だからといって基準を
   緩めも厳しくもしない。

## 5. 報告に載せるもの

各スキルの報告の頭に、次を足す。

```text
Codex: <model>（<推奨の理由 / 呼び出し側の指定>） / 完了・指摘 <n> 件（範囲外 <k> 件を除く） | 未実行（<理由>） | 失敗（<理由>） | 時間切れ
finder の由来: Claude のレンズ <a> 件 / Codex <b> 件 / 両方 <c> 件（dedup 後）
verifier の判定（由来別）: CONFIRMED Claude <x>・Codex <y>・両方 <z> / PLAUSIBLE ... / REFUTED ...
```

各 finding には `由来: <レンズ名> / Codex / 両方` を添える。由来を分けて数えるのは、Codex の段が
見返りを生んでいるか —— Claude だけでは出なかった CONFIRMED があるか —— を、回を重ねて判断できる
ようにするためである。
