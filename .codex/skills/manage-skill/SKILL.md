---
name: manage-skill
description: >-
  Create, edit, evaluate and optimize repository Codex skills. Use before editing a skill, turning a repeated workflow into one, evaluating invocation cases or fixing stale or long descriptions (「スキルを修正して」). Excludes canonical documents, generated files and other agent settings.
---

# Manage Skill

対象名と依頼（新設・更新・評価・起動条件の最適化）を入力から確定する。

This skill authors and maintains skills under `.codex/skills/` for **this** repository. It is a
thin wrapper: the *methodology* (draft → test → review → improve → optionally optimize the
description) comes from Anthropic's official `skill-creator` skill, and this file layers the
repository's own conventions on top so the produced skill fits in alongside `commit`, `repo-ops`,
`impl-review`, and the rest.

## When to Use

Use this skill when the user wants to:

- Create a new Codex skill, or turn a repeated workflow from the current
  conversation into one.
- Update, modify, improve, refactor, rename, extend, or fix an existing skill under
  `.codex/skills/` — this is the entry point for any such change, used before hand-editing a
  `SKILL.md`.
- Optimize a skill's `description` for better triggering, compress one that has grown into a
  restatement of the body, or normalize one that has gone stale against it.
- Run evals/benchmarks on a skill.

Do NOT use it for:

- 正典となる文書の編集（`docs/**`、`README.md`、ADR）—— 所有は
  [ADR-0701](../../../docs/adr/0701-documentation-ownership-and-language.md) 決定2 が持ち、
  Accepted ADR の本文は `AGENTS.md` の *保護された文書* が守る。
- 他の AI ツールの設定（.cursor/、.gemini/、.github/copilot-instructions.md）—— `AGENTS.md`
  *エージェント設定ファイルの保護* の範囲外。

## Scope note (AGENTS.md)

`AGENTS.md` は `.codex/**` を「指示なしに触らない」側へ置いている。**このスキルの起動がその明示の
指示である** —— ただし `.codex/skills/**` に限り、この実行の間に限る。`AGENTS.md` が保護する経路は
ここでも保護される: `AGENTS.md` 本体、Accepted ADR の本文、`LICENSE`、生成物（terraform-docs の
生成区間、`.terraform.lock.hcl`、`*-pin.toml`、workflow のインラインブロック）へは触れない。

## Step 0 — Load the official methodology (do this first)

公式の `skill-creator` が *how* の正本である。このリポジトリは**プラグインを宣言していない**ので、
まず実在するかをパスで確かめる。

```bash
ls ~/.claude/plugins/marketplaces/*/plugins/skill-creator/skills/skill-creator/SKILL.md
```

見つかればその `SKILL.md` を全文読む。**Creating a skill** / **Running and evaluating test cases** /
**Improving the skill** / **Description Optimization** / blind comparison / packaging の手順を確認する。環境に依存しない同梱物は、そのディレクトリから使う。

- `scripts/` —— `aggregate_benchmark`、`package_skill` ほか。
- `eval-viewer/generate_review.py` —— レビューのビューア。HTML を手書きしない。
- `agents/`（`grader.md` / `comparator.md` / `analyzer.md`）と `references/schemas.md`。

**見つからなければ、入れない。** `AGENTS.md` *道具の導入* は「自分の判断で install しない」と述べて
おり、プラグインの導入はエージェント連携の install に当たる（プロジェクト規模の指示ファイルを書き込む）。
不在はユーザーへ**報告すべき所見**である。そのうえで、要約した方法論（draft → test → review →
improve）で続けてよいかを訊く。**「公式の手順に従った」と書かない** —— 読めなかったものに従うことは
できない。

## The repository overlay (this is what the wrapper adds)

公式の手順に従いつつ、食い違うところではこちらを優先する。従わないスキルはこのリポジトリに嵌まらない。

### 1. Placement and structure

- 新しいスキルは `.codex/skills/<name>/SKILL.md`。`<name>` は kebab-case で `name:` frontmatter と
  一致させる。**先に隣を見る** —— `commit` / `repo-ops` / `how-to` / `tool-map` / `impl-review` の
  形を確かめ、近い複製を足すより既存を編集・拡張する方を選ぶ。
- 同梱物（`scripts/` / `references/` / `assets/`）は公式の構成に従う。`SKILL.md` は 500 行程度に
  収め、詳細は `references/` へ出して明示的に指し示す。

### 2. Frontmatter conventions (match the existing skills)

- `name`: kebab-case、ディレクトリ名と同一。
- `description`: **1つの密な段落**、英語。公式の "pushy" な誘導方針に従う（何をするか、具体的に
  いつ使うか、そして**いつ使わないか**と、その主題を持つ兄弟スキルの名前）。密度と調子は `commit` /
  `repo-ops` の description に合わせる。
- **`description` の採用基準は「網羅」ではなく「起動の判断」である。** すべてのスキルの
  `description` は、呼ばれるかどうかに関わらず毎セッションの冒頭へ読み込まれる。だから1行が
  席を得るのは、**このスキルを呼ぶかどうかの判断を助けるとき**だけである。入れてよいのは5つ:
  何をするか、いつ使うか（日本語のトリガー語を含む）、いつ使わないかと代わりに誰が持つか、
  呼ぶ側が既に満たしているべき前提、ユーザーが名指しするであろうフラグ。残りは本体へ置く ——
  本体はスキルが実際に走るまで何の費用も生まない。内部の機構（subagent 名、既定モデル、
  fan-out の形、段の構成）、強制する規則、検証に使うコマンド、出力の形式、その理由づけ。
- **`description` から行を消す前に、本体が既にそれを持っているかを確かめる。** 両者がずれるのは
  まさに、片方にしか書かれていない事実があるときである。移動のつもりの削除は、指示の黙った消失になる。
- **腐った `description` は、そのスキルへ触れたついでに正す** —— スキルが走っている間に読まれない
  唯一の部分であり、嘘をついても何も落ちず、どのゲートも捕まえない。名指ししている兄弟スキル、
  レンズ、モード、フラグ、パス —— 本体と突き合わせ、同じ編集の中で直す。別件にしない。
- 上の2つは**掃き出しとしても効く** —— `.codex/skills/*/SKILL.md` 全体に対して同じ基準で走らせてよい。
- frontmatter はこの2項目に限る。引数は本文に記す。同じディレクトリの
  `agents/openai.yaml` に interface.display_name、short_description、default_prompt を置き、
  default_prompt は対象のスキルをドル記号付きで呼ぶ。
- 両環境で共用できる同梱物は Claude 側の実ファイルを指し、Codex 固有のものだけを同梱する。

### 3. Language rules

- `SKILL.md` の本体は**英語と日本語が混在してよい**。既存のスキルがそうなっている —— 輸入した骨格が
  英語で、このリポジトリの判断を述べる部分が日本語である。**書き換えるためだけに全訳しない。**
- ただしスキルの*実行時の振る舞い*は [ADR-0701](../../../docs/adr/0701-documentation-ownership-and-language.md)
  決定6-11 に従う: スキルが生成する利用者向けの出力（応答、コードコメント、`description`、
  commit message、Pull Request、文書）は**日本語**である。スキルを書くとき、その要求を指示の中へ焼く。
- **訳文ペア（`SKILL.ja.md`）を作らない**（ADR-0701 決定7）。正本は1ファイルである。

### 4. 存在しないものを名指ししない

このリポジトリで最も起きやすいスキルの壊れ方である。**スキルは検査を持たない散文であり、名指しした
先が消えても何も赤くならない。**

- **`make` の target は `make help` に在るものだけを書く。** 無い target を書くことは、嘘をつくことと
  区別できない（`how-to` が同じ規律を持つ）。何が未配線かは `AGENTS.md` *現在の配線状態* が持つ。
  **スキルへ写さず、そこを指す** —— 写しは配線が進んでも動かない。
- **`.codex/skills/` に無いスキルを ドル記号付きの名前 で指さない。** 輸入や新設でスキルが増えるなら、
  参照を足すのは**その回**である。
- **未配線の道具を、存在するものとして書かない**（ADR-0701 決定13）。
- **ADR の番号と決定番号は、引く前に開く。** 番号は identity ではなく順序であり、詰められることが
  ある（ADR-0001 決定5-9）。

新設・更新のたびに、名指しした先が実在することを**機械で**確かめる。読み返すだけでは見つからない。

- `make skill-lint` —— `make` target / スキル参照 / パス。`.codex/skills/**` の Markdown が
  inline code span で名指しした参照と節、および両環境のスキル・役と Codex のファイル対を検査する。フェンスの中は例示なので見ない。
- `make adr-lint` —— ADR の番号と slug。`docs/adr/` の**外**から指すパス形式のリンクも見る。

どちらも exit code で確かめる。出力を眺めて「通ったようだ」と書かない。

**抑止の仕組みは置いていない。** 行単位で検査を黙らせるマーカは持たず、通らない行を通すための口は無い。存在しないものを述べたい文は珍しくない
——「この target は在って当然に見えるが存在しない」、他の AI ツールの設定を対象外として挙げる
一覧、特定のスキルではなく slash command 一般を指す語。**そういう対象はコードスパンに入れずに書く。**

```text
悪い: `make terraform-test` は存在しない   ← 検査は名指しと読む。文意は読めない
良い: make terraform-test は存在しない
```

口を作らないのは、**抑止が溜まる**からである。対象が消えてもマーカは残り、何も赤くならないので
誰も気づかない。口の無い規則のほうが守られる。

**フェンスは口ではなく、例示の置き場所である。** コマンドをコマンドの形で見せたいなら、
フェンス（```）で囲む。フェンスの中は検査しない —— そこに在るのは参照ではなく例示だからで、
この区別は `lib/mdscan` が持つ設計そのものである。
**囲まずにバッククォートだけで書くことは、`how-to` が警告している失敗そのもの**である ——
それらしいコマンドは、記録されたコマンドと見分けがつかない。

### 5. Eval artifacts stay out of version control

公式の手順は `<skill-name>-workspace/` に反復・評価のディレクトリ、ベンチマーク、ビューアの出力を
書く。スキルの隣に置くと、追跡下の `.codex/skills/**` の中へ落ちる。**場所を上書きする**:
gitignore された `tmp/` の下（例 `tmp/skills/manage-skill/<skill-name>-workspace/`）へ置く。
評価の実行結果、ベンチマーク、フィードバックの JSON、ビューアの HTML を commit しない。

### 6. Reuse repo patterns when they fit the skill's shape

- 読み取り専用の分析をレンズごとに並行で走らせるなら、**統合役 + subagent** の形を写す
  （`impl-review` / `test-review` が `adversarial-reviewer` を並行で起動し、`review-verifier` で
  検証し、統合役が単一スレッドで報告を組む）。新しい agent type を作る前に、既存
  （`adversarial-reviewer` / `review-verifier` / `comment-reviewer` / `arch-verifier` /
  `impl-verifier`）で足りないかを見る。役は `.codex/agents/` の定義を使い、委任できないときは同じ指示をその場で実行する。
- 決定的な多段の流れをユーザーの選択で分岐させるなら、Codex の対話で選択肢を示して回答を待つ
  （`commit` / `submit-pr` が手本）。
- **正本は実行時に読む** —— `scripts/README.md` の Test Strategy 節、`docs/adr/README.md`、
  `usecases/<use-case>/README.md`。規則をスキルへ写さない。写した瞬間に、正本が動いてもこちらは動かなくなる。

## Creating a new skill

公式の **Creating a skill** の流れ（Capture Intent → Interview → Write SKILL.md → Test Cases）を
走らせ、そのうえで overlay を当てる —— 置き場所、frontmatter と description の密度、`tmp/` 配下の
評価ワークスペース、そして §4 の走査。

## Updating an existing skill

- どのスキルかを確定する（`.codex/skills/<name>/`）。`name` とディレクトリは変えない。
- インストールされたプラグインのスキルと違い、リポジトリのスキルはその場で書ける ——
  一時ディレクトリへ写す手順は要らない。
- 評価の基準線として、編集前のスキルを公式の手順どおり `tmp/` へスナップショットする。
- 編集後、§4 の走査を必ず走らせる。**description を本体と突き合わせて正す**（§2）。

## Run it once on a real problem before calling it done

スキルは指示書であり、その著者は唯一それを監査できない読者である —— 指示書が落としている文脈を
著者は頭の中に持っているので、読みながら穴を埋めてしまい、穴そのものは見えない。草稿を読み返しても、
レビューへ出しても、この手順が捕まえる失敗は表に出てこない。

**答えを自分がまだ知らない実際の問題**を1つ取り、手順を飛ばさずにスキルを通す。答えを知らないことが
効く —— 知っている問題では、記憶から実行を完成させてしまい、欠けている欄は名乗り出ない。

そして、**契約に欄が無いのに何かを書いた場所**と、**契約が要求しているのに書けなかった場所**を
すべて記録する。それが欠陥である。読んでいる間には1つも見えない:

- 必須の判定はあるのに、その根拠を置く場所が無く、実行が欄を発明した
- ある状態（`UNDEFINED`）に対して、隣の欄が何を言うべきかの規則が無い
- 分析から軸を1つ落とす実行モードがあるのに、その軸を落としたと書く場所が無い

**同じ形の穴が複数のスキルに出たら、個別に当てずに欄を揃える。** 繰り返す穴は、欠けている規約である。
3通りに直せば、1つの家族として読めない3つの契約ができる。

これはスキルの検証であって、その出力の品質の検証ではない。後者は公式の評価ループが測るもので、
2つは別の問いに答えている。

## Evaluating / optimizing

公式の test-run、benchmark、viewer を使い、評価成果物は §5 の場所へ置く。起動条件は
このセッションのモデルで代表例と除外例を評価する。Claude CLI に依存する最適化器の
スコアを Codex の結果として使わない。

## Definition of Done

- 公式の `skill-creator` を読んだ、または**不在を報告し**、要約した方法論で進めることの承認を得た。
- `.codex/skills/<name>/SKILL.md` が在る。kebab の `name` = ディレクトリ名、密な英語の "pushy" な
  `description`。
- `description` が §2 の採用基準を通る —— 起動の判断を助けない行が無く、本体が支えない主張が無く、
  本体が持っていない事実を消していない。
- **§4 の走査を走らせた** —— `make skill-lint` と `make adr-lint` が、どちらも exit code 0 で返った。
- 評価の成果物を commit していない（ワークスペースは gitignore された `tmp/` の下）。
- 保護された経路へ触れていない。変更は `.codex/skills/**` に限られている。
- 答えを知らない実際の問題で1度通し、契約に欄が無かった場所・埋められなかった欄をすべて直した。
- ユーザーが出力を確認し、納得している（公式のループ）。
- `make md-lint` が通る。
- 新設・実質変更したスキルや役が片側専用でなければ、検証後に Claude セッションでの同期を
  follow-up に記す。受け手として実行中なら結果を返して終了する。同期の方向は
  `.claude/skills/sync-ai/SKILL.md` が定める。片側専用なら理由を添えて
  `scripts/skill-lint/` の例外宣言へ載せる。
