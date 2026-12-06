---
name: sync-ai
description: >-
  Port skills and agent roles between Claude Code (`.claude/skills/<name>/`, `.claude/agents/<name>.md`) and
  Codex CLI (`.codex/skills/<name>/`, `.codex/agents/<name>.toml`) as a one-way semantic port, never a raw copy —
  one side is authoritative for the run, a transfer contract is written under `tmp/`, and the receiving side
  authors the target in its own idioms: `/manage-skill` for Claude, a headless Codex started by
  `make sync-ai-handoff` for Codex. Several units may travel in one contract to save Codex runs. Use it after
  creating or materially changing a skill or agent role that is not Claude-only (`/manage-skill` calls for it), and
  on 「Codex に移して」「Codex 側と揃えて」「sync-ai」. Do NOT use it for code or documentation sync, for automatic
  two-way merges, or to install `codex`.
---

# Sync AI

スキルと役を、**片方向の意味の移植**として揃える。ディレクトリの写しではない。移す元はその回に
限って正であり、受け取る側はそれぞれの環境の流儀のまま保つ。**どちらの側も相手のディレクトリを
書かない** —— 受け取る側を迂回した移植は、正しい場所に間違った流儀のファイルを置く。それを防ぐのが
このスキルの仕事である。

なぜ写しにしないか、何を検査するかは [`.codex/README.md`](../../../.codex/README.md) が持つ。

## Contract

| | |
| --- | --- |
| **Owns** | 移す単位と方向の確定、移植の契約の作成、受け取る側への受け渡し、結果の突き合わせ |
| **Never** | 相手の環境のディレクトリを自分で書く / 双方向の自動の統合 / `codex` の install |
| **Starts when** | Claude 専用でないスキル・役を足したか、中身を変えたとき |
| **Stops when** | 両側が同時に変わっていて、どちらを正にするかを人が決める必要があるとき |

## このスキルが届かないところ

当てはまるものは毎回の報告に書く。

- **Codex からは起動できない。** 受け渡しは Claude → Codex（`make sync-ai-handoff`）だけである。
  Codex → Claude は、Claude のセッションが Codex 側を移す元として読むことで行う。
- **`codex` は、このリポジトリの何も install しない。** PATH に無ければ受け渡しは exit 4 で止まり、
  それを所見として報告する（AGENTS.md *道具の導入*）。
- **本文の対応は検査されない。** `make skill-lint` が見るのは両側の存在と参照の実在までである。

## Step 0. 単位と方向を確定する

単位（スキルか役、1つ以上）と方向を `AskUserQuestion` で確かめる。引数に値があれば、黙って採らずに
推奨の選択肢として先頭に置く。

```text
移す元: .claude/skills/<name>/ → 受け取る側: .codex/skills/<name>/
移す元: .claude/agents/<name>.md → 受け取る側: .codex/agents/<name>.toml
移す元: .codex/skills/<name>/ → 受け取る側: .claude/skills/<name>/
```

方向をファイルの更新時刻から推さない。前回揃えた後に両側が変わっていたら、止めてどちらを正にするか訊く。

移す元の単位を丸ごと読む —— `SKILL.md`、`agents/openai.yaml`、`references/`・`prompts/`・`scripts/`。
受け取る側が在れば、それも読む。

**束ねてよい。** Codex への受け渡しは1回ごとに費用が掛かる。同じ方向の単位は1つの契約にまとめ、
単位ごとの節に分ける。

## Step 1. 移植の契約を書く

各単位について、目的・起動する場合としない場合・入力・承認・副作用・検証・同梱の資源を抜き出し、
それぞれを **移す / 読み替える / 落とす** に分ける。仕組みは写さずに読み替える —— Claude の
`AskUserQuestion`・`Agent`（subagent の型とモデルの指定）・`Skill` は、そのまま Codex へ届けない。
Codex の仕組みを Claude の書き方にもしない。

- 同梱の資源のうち、どちらの環境でも同じに使えるもの（観点の定義、参照の表）は、写さずに
  `.claude/skills/<name>/` の側をパスで指させる。写せば2つ目の定義になる。
- 受け取る側が守る規約（言語、frontmatter のキー、ファイルの配置）を契約に書く。Codex のスキルは
  `SKILL.md`（`name` と `description` の frontmatter）と `agents/openai.yaml` の対である。
- 役（`.codex/agents/<name>.toml`）は `name`・`description`・`developer_instructions` を持つ。
- 移す元が差分で済む回（既に揃っていた単位の更新）は、その差分と移す元の全文の両方を渡す ——
  受け取る側が既に古くずれていれば、差分だけでは直らない。

契約は `tmp/skills/sync-ai/<名前>-contract.md` に書く。このスキルが書くのはこのファイルだけである。

Codex への契約は、**何も訊けない**受け取り手に渡る。受け取り手が出しそうな問いは、契約の中で決めるか、
その判断を受け取り手に任せると明記する。曖昧さはここでユーザーと解く。

## Step 2. 受け取る側へ渡す

**Claude が受け取る側**（`.claude/skills/<name>/`）なら、契約を添えて `/manage-skill` を起動する。

**Codex が受け取る側**なら、起動の前に `AskUserQuestion` で確かめる —— 作業ツリーへ書く、費用の掛かる
別のエージェントを走らせるからである。そのうえで:

```sh
make sync-ai-handoff CONTRACT=tmp/skills/sync-ai/<名前>-contract.md TARGETS=".codex/skills/<name> .codex/agents/<name>.toml"
```

起動の形（sandbox、書いてよいパス、前置き、lease）は `scripts/sync-ai/` が1箇所で持つ。フラグを
変える前にそこを読む。**再帰を止めるのは前置きではなく lease である** —— 受け取り手がもう一度
受け渡そうとしても、lease が掛かっているので断られる。

| exit | 意味 | すること |
| --- | --- | --- |
| 0 | Codex が終わり、対象のどれかが変わった | Step 3 へ |
| 2 | 契約が無い・読めない、引数の誤り | パスを直す |
| 3 | lease が掛かっている | 再帰の試み（守りが働いた）か、前の回が殺されたか。出力が名指す方を確かめる |
| 4 | `codex` が PATH に無い | 止めて所見として報告する。install しない |
| 5 | Codex は成功したが、どの対象も変わっていない | 出力をそのまま報告する |
| 6 | 対象の外が変わった（`.gitignore` が無視しないファイルのどれか）。変更は戻されず作業ツリーに残る | 出力が名指すファイルをそのまま報告し、Step 3 で戻す |
| 7 | `-timeout` を過ぎて Codex を止めた | 出力をそのまま報告する |
| 8 | Codex 自身が失敗した（Codex の終了コードは stderr にある） | 出力をそのまま報告する |
| 1 | それ以外の失敗（シグナルを受けて Codex を止めたことを含む） | 出力をそのまま報告する |

移す元を消さない。commit しない。他のスキルを変えない。

## Step 3. 確かめて報告する

受け取り手の要約は主張であって証拠ではない。対象のディレクトリの `git status` と `git diff` を読んで
判断する。**成功と言いながら何も書いていない受け渡し**を最初に疑う。

exit 6 のとき、`scripts/sync-ai/` は対象の外の変更を戻さない。変更は作業ツリーに残っている。作業ツリー全体の
`git status` と `git diff` で出力が名指すファイルを確かめ、人が戻す。戻すまで、その作業ツリーで次の受け渡しも
commit もしない。

- 移す元の振る舞いが保たれ、受け取る側が自分の環境に在る仕組みだけを使っているか。
- `make skill-lint` が通るか。
- 受け取り手が逆方向の同期を求めても、**この回では始めない。** ユーザーに確かめる —— 自分から
  始めた往復は、内側からはループの最初の1回と見分けがつかない。

日本語で報告する: 方向、移す元の commit か差分の基準、移す / 読み替える / 落とすの判断、変わった
ファイル、受け取る側で表せなかった意図、当てはまった「届かないところ」。

## 変更してよい範囲

このスキル自身が書くのは `tmp/skills/sync-ai/` だけである。受け取る側のディレクトリを書くのは受け取り手
（`/manage-skill` か、`scripts/sync-ai/` が起動した Codex）である。`AGENTS.md`・Accepted ADR の本文・
`LICENSE` は、どの段でも保護されたままである。
