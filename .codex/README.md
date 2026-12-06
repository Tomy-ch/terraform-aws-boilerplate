# `.codex/`

このリポジトリで Codex CLI が読む設定を置く。リポジトリの規約は [AGENTS.md](../AGENTS.md)、Codex だけに
当たる実行の詳細は [CODEX.md](../CODEX.md) が持ち、ここには置き場と仕組みだけを書く。

## 置き場

| パス | 中身 |
| --- | --- |
| `config.toml` | sandbox・承認・資格情報の環境変数の除外・AGENTS.md の読み込みの上限 |
| `hooks.json`、`hooks/` | セッションの開始で CODEX.md を渡す hook |
| `rules/` | Codex が走らせないコマンド。`make-targets.rules` は `make codex-rules-apply` の生成物で、手で編集しない |
| `skills/<名前>/` | スキル。`SKILL.md` と `agents/openai.yaml` の対 |
| `agents/<名前>.toml` | 読み取り専用の役（finder・verifier など）。スキルが並行の作業を任せる先 |
| `worktrees/` | 作業用の worktree（gitignore 済み） |

## 読まれる条件

`config.toml`・`hooks.json`・`rules/` は、所有者がこのプロジェクトを信頼（trust）したときだけ読まれる。
hook は、変わるたびに `/hooks` で信頼し直すまで走らない。信頼はパスごとなので、worktree のパスで
初めて起動したときにも求められることがある。どの設定とスキルが読まれたかは、API を呼ばない
`codex debug prompt-input` の出力で確かめられる。

## Claude Code との対応

`.codex/skills/<名前>/` と `.codex/agents/<名前>.toml` は、`.claude/skills/<名前>/` と
`.claude/agents/<名前>.md` を**意味で移した**ものであり、写しではない。Claude 専用の仕組み（質問の道具、
subagent の型、モデルの指定）は Codex の仕組みへ読み替える。移すのは `/sync-ai` で、受け取る側が自分で
書く —— Codex 側は `make sync-ai-handoff` が起動する Codex が書き、Claude は書かない。

本文の対応は検査しない。意味の移植は恒久的な差を持つからである。`make skill-lint` が見るのは、両側に
同じ名前のスキルと役が在ること、Codex のスキルが `SKILL.md` と `agents/openai.yaml` を持つこと、
名指しした `make` のターゲット・パス・スキル・節が実在すること、Codex の宣言（`SKILL.md` の frontmatter、`agents/openai.yaml`、役の TOML）が必須の中身を持つことである。片側だけに置くものは、
`scripts/skill-lint/` の例外の宣言に理由を添えて載せる。

## 読み取り専用の段としての Codex

`/impl-review`・`/test-review` のレビューと `/impl-issue` の計画の段は、Codex を `codex exec` で読み取り専用に
走らせる。共通の手順（モデルの選び方、`git archive` で取り出した木、送る前の秘密と12桁の数字の走査、起動、
片付け）は `.claude/skills/impl-review/references/codex-run.md`、レビューで何を読ませ何を返させるかは
`.claude/skills/impl-review/references/codex-reviewer.md` が持つ。本書と CODEX.md はそれを再掲しない。

## 残るリスク

sandbox・rules・環境変数の除外は事故を減らす歯止めであり、次の経路は塞いでいない。守るのは CODEX.md の
指示と、サーバ側の宣言（ruleset）・CI である。

- **読み取りと外部への送信。** sandbox は読み取りを止めず、network も開いている。`tmp/` と資格情報の
  ファイル（`~/.aws/`、`~/.config/gh/` など）を読まないこと、値を外へ送らないことは、指示だけが守る。
- **ホストの認証の仕組み。** 環境変数を外しても、`git push` は credential helper を、許可された `make` の
  入口のいくつか（GitHub の設定を読む `repo-settings-drift` など）はホストの `gh` の認証を使う。
- **rules の一致の外の書き方。** rules はコマンドの先頭からの字句の一致で判定する。止めない書き方がある:
  - 後ろへ置いた引数（`git push origin x --force`、`gh api <path> -X POST`、`gh api graphql -f query=...`）
  - 字句が変わる option や代入を前へ置く形（`terraform -chdir=<dir> apply`、`make VAR=x <target>`、
    `make -C . <target>`、2つ目以降に並べた target、`git --git-dir=<dir>`、`git -c<key>=<value>`、
    `gh --repo=<repo>`、`gh -R<repo>`、`gh api --method=POST`、`gh api -XPOST`）
  - 値を `=` で付けた force（`git push --force-with-lease=<ref>:<sha>`）
  - refspec の `+<ref>`・`:<ref>`
  - 同じ効果の別のコマンド（`find -delete`、スクリプト言語からの呼び出し）
- **読み取り専用の役。** `.codex/agents/*.toml` の役は読み取り専用を指示でしか守らない。役のファイルに
  `sandbox_mode` を書いても親の設定（workspace-write）は上書きされない（codex-cli 0.174.0 で、子の役が
  作業ツリーへ書けることを確かめた）。

## Claude Code への依存

`$full-verify` の背景の経路は、Claude 側の `.claude/skills/full-verify/scripts/run.sh` を通して
`claude -p` を起動する。`claude` が無い・許されないときは、セッションの中の経路で同じ検証を行う。
