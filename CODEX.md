# Codex の運用

Codex CLI だけに当たる実行の詳細を置く。リポジトリの規約は [AGENTS.md](AGENTS.md) が持ち、本書は
それを補うだけで上書きしない。食い違ったら AGENTS.md が勝つ。設定の置き場と由来は
[.codex/README.md](.codex/README.md) が持つ。

## 始め方

- 作業の前に `git fetch origin` し、`make -s base-branch` が答えるリリース線から作業ブランチを切る。
  リリース線・デプロイブランチの上で直接作業しない。
- 作業は `.codex/worktrees/<名前>/` の worktree で行う。既に割り当てられた worktree があれば、そこで続ける。
- 手順を持つスキルがある操作は、スキルを使う（AGENTS.md *作業手順* 6）。commit は `$commit`、
  Pull Request の作成と更新は `$submit-pr`、レビューは `$impl-review`・`$test-review`。

## してよいこと・しないこと

- 依頼の範囲の中の、リポジトリの中で戻せる作業（読む、書く、生成、整形、検査、commit、作業ブランチへの
  通常の push、Pull Request の作成）は、1つずつ確認を取らずに進める。依頼の完了の条件を満たすまで続け、
  途中の1手で手を止めない。
- 止めて人へ返すのは AGENTS.md *手を止めてよい場所* の一覧だけである。
- 実環境（AWS・GitHub の設定・秘密）に触れない。`.codex/rules/` は、該当する `make` の入口、`terraform`
  の書き込み、`aws`、`gh` の設定・秘密・merge・workflow の起動・API の書き込み・リリースの公開・PR を閉じることと
  レビューを、主な書き方について止める。
  rules は事故を止める歯止めであって保証ではない —— 止まらない書き方があり（`.codex/README.md`）、
  rules が通したことは、してよいことの根拠にならない。規則の正本は AGENTS.md である。
- 削除をしない。消すべきファイルがあれば、理由を添えて報告する。
- 道具を install しない（AGENTS.md *道具の導入*）。無い道具は報告する。

## 検査

- 全体の lint と test を手元で回さない。変更したところに対応する検査だけを手元で走らせ、全体は
  Pull Request の CI で判定する。
- push の前に `make secret-scan trufflehog-scan RUNNER_MODE=host` を走らせる。

## 秘密

- `tmp/` は gitignore されており、plan の出力やログなど伏せていない値が残りうる。その中身を Pull
  Request・issue・commit message・外部の道具へ写さない。
- 資格情報の環境変数は外してある（`.codex/config.toml` の `shell_environment_policy`）。資格情報の
  ファイル（`~/.aws/`、`~/.config/gh/` など）は読めてしまうが、読まない。外部へ値を送らない。

## 読み取り専用の段として呼ばれたとき

`/impl-review`・`/test-review`・`/impl-issue` から `codex exec` で読み取り専用に呼ばれたときは、渡された
指示の規則（読み取りだけ、指定された木と差分だけを読む）に従う。本書の「してよいこと」は当たらない。
手順の正本は `.claude/skills/impl-review/references/codex-run.md` である。
