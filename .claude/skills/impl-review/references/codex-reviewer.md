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

## 2. モデルの選択（難易度で選ぶ）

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

```text
質問: Codex（別の会社のモデル）をどのモデルで実行しますか？
選択肢:
  - <推奨のモデル>（推奨: <目安のどれに当たったかを1文で>）
  - <もう一方のモデル>
```

選んだモデルと、推奨の理由（または呼び出し側の指定であること）を報告に出す。

## 3. Codex に読ませる木

`tmp/` は gitignore されており、伏せていない値（plan の出力、ログ）が残りうる。Codex にはそれを含まない
木を読ませる —— **対象の head を、`tmp/` の無い新しい worktree として取り出す。** read-only の sandbox
は書き込みを止めるが読み取りは止めない。読む範囲を守らせるのは指示（§4）であり、木を分けるのは、
指示どおりに読んでも秘密に当たらないようにするためである。

Codex は **commit 済みの head だけ**を読む。対象のファイルに未コミットの変更があれば（スコープが作業
ツリーの差分のとき、または `git status --porcelain -- <対象>` が空でないとき）、取り出した木はその
変更を含まない。黙って古い内容を読ませず、段を飛ばして「未実行（対象に未コミットの変更がある。
commit してから走らせ直せば読める）」と報告する。

```sh
REPO=$(git rev-parse --show-toplevel)
HEAD_SHA=$(git rev-parse HEAD)
TREE_PARENT=$(mktemp -d "${TMPDIR:-/tmp}/codex-review.XXXXXX")
TREE="$TREE_PARENT/tree"
git worktree add --detach "$TREE" "$HEAD_SHA"
OUT_DIR="$REPO/tmp/skills/reviews/codex"
mkdir -p "$OUT_DIR"
```

木はリポジトリの外（`$TMPDIR`）に置く。祖先のディレクトリにも `tmp/` が無い。worktree は ref を
共有するので、木の中でも `origin/<BASE>` が解決する。

## 4. 指示のファイル

指示は `$OUT_DIR/<skill>-prompt.md` に組み立てる。順に4つの部分から成る。

1. **前置き**（下の `前置き`）
2. **対象と差分の取り方** —— ブランチの比較なら `git diff origin/<BASE>...HEAD`、特定のパスなら
   そのパスの一覧。変更の意図（PR の題と本文、commit の件名から1-3文）を「実装者の主張」として添える。
3. **観点** —— 各スキルの本体の該当の節を、**写さずに抜き出して**埋める。どの節かは各スキルが
   指定する。定義の正本は本体であり、ここに要約を書けば2つ目の定義になる。
4. **規則**（下の `規則`）と、各スキルが指定する「失敗の筋書き」の一文

節の抜き出し（見出しの行から、次の `##` の見出しの手前まで）:

```sh
section() { awk -v h="$2" 'index($0, h) == 1 { p = 1; print; next } p && /^## / { exit } p' "$1"; }
section "$REPO/.claude/skills/impl-review/SKILL.md" '## Step 2 —'
```

抜き出した結果が空なら、見出しが変わっている。空の観点で Codex を走らせず、段を止めて報告する。

前置き:

```text
あなたは独立したレビュアーです。実装者は別のモデルであり、その説明・コメント・commit message を
信用せず、コードと文書から自分で確かめてください。規約の正本はリポジトリ直下の AGENTS.md と
docs/adr/README.md です。変更が触れる ADR は docs/adr/ と usecases/<use-case>/docs/adr/ から
開いて読んでください。

この後に、このリポジトリのレビュースキルが定める観点の節を、そのまま埋めます。subagent の起動や
モデルの指定など段取りの記述は無視し、観点の定義として使ってください。
```

規則:

```text
規則:
- ファイルを一切変更しないでください。コマンドは読み取りだけにしてください。
- tmp/ と、この worktree の外のファイルは読まないでください。
- 各指摘に、重大度（high / medium / low）、場所（path:行）、根拠（何を読んでそう判断したか）、
  失敗の筋書き（下に指定する形）を書いてください。
- 確かめきれないものは「未確認」と明記してください。
- 好みや言い回しの指摘は出さないでください。
- 出力は日本語で、番号付きの指摘の一覧だけを返してください。指摘が無ければ「指摘なし」とだけ
  書いてください。
```

## 5. 起動

`codex exec review --base` は独自の指示と同時に使えない（codex-cli 0.174.0 で確かめた）。`codex exec`
を使い、差分の取り方は指示に書く。

```sh
cd "$TREE" && codex exec -m "$CODEX_MODEL" -s read-only -c approval_policy='"never"' \
  -o "$OUT_DIR/<skill>-out.md" - < "$OUT_DIR/<skill>-prompt.md" > "$OUT_DIR/<skill>-log.txt" 2>&1
```

- Claude の finder を起動するのと**同じメッセージで**、Bash の `run_in_background` で起動する。
  Codex は並行に走り、finder の段を遅らせない。
- verifier の段へ進む前に、完了を待つ。**起動から 15 分で終わらなければ止め**、「時間切れ」と報告する。
- 終了コードが 0 でない、または結果のファイルが無い・空なら「失敗（exit <n>、ログ <path>）」と報告する。
- 失敗・時間切れのときは、**Claude の finder の結果だけで続ける。黙って落とさない** —— 報告の
  `Codex:` の行が、その回に何が欠けたかを述べる。

## 6. 指摘の扱い

1. 結果のファイルを番号ごとに1件の finding へ分け、由来を `Codex` と記す。「指摘なし」なら 0 件。
2. 各スキルの観点（レンズ）のどれに当たるかを割り当てる。報告の並びと重大度の体系は各スキルのもの
   を使う —— Codex の high / medium / low は、割り当て先の体系へ読み替える材料である。
3. Claude の finder の指摘と同じ dedup に掛ける。同じ事実を両方が挙げたら1件に畳み、由来を `両方`
   と記す。**独立した2つの finder が同じ欠陥に達したことは、確度を上げる証拠である。**
4. `review-verifier` へ、Claude の finder の指摘と**同じ扱い**で渡す（同じモデル、同じ懐疑の規則）。
   Codex が「未確認」とした指摘も渡す —— 確かめるのは verifier の仕事である。
5. CONFIRMED / PLAUSIBLE / REFUTED の扱いは各スキルの規則どおり。Codex 由来だからといって基準を
   緩めも厳しくもしない。

## 7. 片付け

成否に関わらず、木を消す。

```sh
git -C "$REPO" worktree remove "$TREE" && rmdir "$TREE_PARENT"
```

`--force` を付けない。消せないなら、read-only で走ったはずの Codex が木を変えたことになる —— 消さずに
パスを報告する。指示・結果・ログは `$OUT_DIR` に残る（gitignore 済み）。

## 8. 報告に載せるもの

各スキルの報告の頭に、次を足す。

```text
Codex: <model>（<推奨の理由 / 呼び出し側の指定>） / 完了・指摘 <n> 件 | 未実行（<理由>） | 失敗（<理由>） | 時間切れ
finder の由来: Claude のレンズ <a> 件 / Codex <b> 件 / 両方 <c> 件（dedup 後）
verifier の判定（由来別）: CONFIRMED Claude <x>・Codex <y>・両方 <z> / PLAUSIBLE ... / REFUTED ...
```

各 finding には `由来: <レンズ名> / Codex / 両方` を添える。由来を分けて数えるのは、Codex の段が
見返りを生んでいるか —— Claude だけでは出なかった CONFIRMED があるか —— を、回を重ねて判断できる
ようにするためである。
