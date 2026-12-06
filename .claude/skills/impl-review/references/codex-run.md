# Codex を走らせる（共通の手順）

Codex CLI（実装者と別の会社のモデル）を、読み取り専用の段として1回走らせる手順である。前提の確認、
モデルの選択、読ませる木の取り出し、読む範囲の規則、起動と時間切れ、片付けを持つ。**何を読ませ、
何を返させるかは呼び出し側が持つ** —— レビュー（`/impl-review`・`/test-review`）は
`.claude/skills/impl-review/references/codex-reviewer.md`、計画の段は `/impl-issue` の本体が持つ。

## 1. 前提の確認

```sh
command -v codex
```

見つからなければ Codex の段を飛ばし、呼び出し側の報告に「未実行（codex が PATH に無い）」と書く。
**自分で install しない**（`AGENTS.md` *道具の導入*）—— 不在は報告すべき所見である。

## 2. モデルの選択（難易度で選ぶ）

- 呼び出し側が `--codex-model <model>` で明示したら、それに従い、質問しない。
- `--codex-model none` なら Codex を使わず、質問しない。報告には「未実行（呼び出し側が使わないと指定）」
  と書く。
- 明示が無ければ、**変更の中身から推奨を1つ選び、理由を添えて**先頭の選択肢に置いて訊く。いつ訊くかは
  呼び出し側が持つ。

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

## 3. 読ませる木

`tmp/` は gitignore されており、伏せていない値（plan の出力、ログ）が残りうる。git の worktree も避ける
—— その `.git` は元のリポジトリを指し、stash・未 push の ref・元の `tmp/` へ辿れる。Codex には
**確定した head の追跡物だけを `git archive` で取り出した、`.git` の無い木**を読ませる。

Bash の呼び出しの間でシェル変数は残らない。準備は**1回の Bash** で行い、出力した絶対パスを、以後の
呼び出しと指示へ**文字列のまま、単引用符で囲んで**書き込む。`<HEAD_SHA>` は呼び出し側が確定した
commit の SHA（`HEAD` を取り直さない —— 準備の間に commit が積まれると、Claude と Codex が別の版を
見ることになる）、`<name>` は呼び出し側の名前（`impl-review` など）である。

```sh
set -euo pipefail
REPO=$(git rev-parse --show-toplevel)
HEAD_SHA='<HEAD_SHA>'
git -C "$REPO" cat-file -e "$HEAD_SHA^{commit}"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/codex-run.XXXXXX")
echo "WORK=$WORK"
git -C "$REPO" ls-tree -r -z --name-only "$HEAD_SHA" > "$WORK/files.txt"
if grep -zEq '(^|/)tmp/' "$WORK/files.txt"; then echo "head が tmp/ を追跡している" >&2; exit 1; fi
mkdir "$WORK/tree"
git -C "$REPO" archive "$HEAD_SHA" | tar -x -C "$WORK/tree"
if git -C "$WORK/tree" rev-parse --git-dir > /dev/null 2>&1; then echo "木から git のリポジトリへ辿れる" >&2; exit 1; fi
mkdir -p "$REPO/tmp/skills/reviews/codex"
RUN_DIR=$(mktemp -d "$REPO/tmp/skills/reviews/codex/<name>.XXXXXX")
echo "RUN_DIR=$RUN_DIR"
```

- **終了コードが 0 でなければ起動しない。** §6 で木を消し、報告に「未実行（<標準エラーの1行>）」と書く。
  止まるのは次のとき:
  - 追跡された `tmp/` が木のどこかに在る。gitignore は未追跡のファイルを除くだけで、誤って commit
    された `tmp/` は木に展開される。一覧は `-z` で読む —— 既定の出力は非 ASCII のパスを `"tmp/\…"` の
    ように引用符で囲み、行頭が `"` になって検査をすり抜ける。
  - 木から git のリポジトリへ辿れる（`TMPDIR` がリポジトリの中を指している）。祖先の `.git` から
    元のリポジトリが読める。
  - `git archive` が途中で落ちた（`pipefail` が拾う）。
- 準備の中では消さない。変数で指した削除は Claude Code の安全検査に止められる。消すのは §6 で、
  準備が出力したパスを文字列で書く。そのため `WORK` は作った直後に出力する。
- 指示・結果・ログは**回ごとの** `RUN_DIR` に置く（gitignore 済み）。固定のパスにすると、並行した
  2つの回が互いの指示や結果を上書きする。
- `.gitattributes` の `export-ignore` は `git archive` の木から落ちる。置くなら、その分を Codex は
  読めない。

**残余のリスク: 読み取りを技術的に止めるものは無い。** `-s read-only` は書き込みを止めるが、読み取りは
ファイルシステム全体に届く。読む範囲を守らせるのは指示（§4）だけであり、木を分けるのは、指示どおりに
読めば秘密に当たらないようにするためである。

## 4. 読む範囲の規則

呼び出し側の指示に、必ずこの2項を入れる。

```text
- ファイルを一切変更しないでください。コマンドは読み取りだけにしてください。
- 読んでよいのは、いまの作業ディレクトリ（.git の無い木）と、この指示が名指しした木の外のファイル
  だけです。tmp/、.git、それ以外の木の外のファイルは読まないでください。git stash、git log --all
  など、元のリポジトリへ辿る git のコマンドも使わないでください。
```

## 5. 起動

指示は `RUN_DIR` の `prompt.md` に置く（組み立ては呼び出し側）。§3 が出力したパス、§2 で決めた
モデル、時間切れの秒数を単引用符で囲んで埋める。

### 送る前の走査

木は追跡物だけだが、指示と、木の外から写して読ませるファイル（`/impl-issue` の issue の本文など）は、issue の
本文や PR の本文のように**リポジトリの検査を通っていない文字列**を含みうる。起動の前に、それらを秘密の
走査と12桁の数字（AWS のアカウント ID の疑い）の検出に掛ける。`<読ませるファイル>` は、指示が名指しした
木の外のファイルを並べる（無ければ書かない）。`<差分のファイル>` はレビューの `diff.patch` で、秘密の走査
だけに掛ける（無ければ書かない）。

```sh
set -euo pipefail
REPO=$(git rev-parse --show-toplevel)
command -v gitleaks > /dev/null
for f in '<RUN_DIR>/prompt.md' <読ませるファイル> <差分のファイル>; do
  gitleaks dir --no-banner --redact --exit-code 1 --ignore-gitleaks-allow --config "$REPO/.gitleaks.toml" "$f" || { echo "秘密の走査が検出したか、走査が失敗した: $f" >&2; exit 1; }
done
for f in '<RUN_DIR>/prompt.md' <読ませるファイル>; do
  rc=0; grep -Eq '(^|[^0-9])[0-9]{12}([^0-9]|$)' "$f" || rc=$?
  case $rc in
    0) echo "12桁の数字が在る: $f" >&2; exit 1 ;;
    1) ;;
    *) echo "12桁の数字の検出が失敗した: $f" >&2; exit 1 ;;
  esac
done
```

- **終了コードが 0 でなければ起動しない。** 検出も、`gitleaks` の不在も、走査の失敗も同じく止める ——
  確かめられなかったものを送らない。§6 で木を消し、報告に「未実行（<標準エラーの1行>）」と書く。何を
  伏せるべきかの判断は人に返す（呼び出し側が、その回の報告で検出を述べる）。
- `--redact` で、検出した値そのものは出力に出さない。
- `--ignore-gitleaks-allow` で、行に置いた `gitleaks:allow` の印を無効にする（[ADR-0302](../../../../docs/adr/0302-secret-leak-detection.md) 決定9）。
  issue の本文は誰でも書けるので、印の付いた行をそのまま送らない。
- `grep` は不一致（1）と読み取りの失敗（2 以上）を分けて読む。`if` の条件に置くと失敗が不一致に紛れ、
  確かめられなかったファイルを送る。
- 差分のファイルも秘密の走査に掛ける。レビューは commit の直後、push の前の走査（`make secret-scan`）
  より先に走るので、まだ origin に無い内容はどの走査も通っていない。木のうちその内容は差分に在る。
  12桁の検出は掛けない —— 追跡物はテストの固定値として12桁の ID を持ち、木も同じ値を持つ。

### 起動のコマンド

```sh
cd '<WORK>/tree' && perl -e 'my $t = shift; $t =~ /^[1-9][0-9]*$/ or die "時間切れの秒数が不正: $t\n"; my $p = fork // die; if (!$p) { setpgrp(0, 0); exec @ARGV or die } $SIG{ALRM} = sub { kill "TERM", -$p; sleep 5; kill "KILL", -$p; exit 142 }; alarm $t; waitpid($p, 0); my $s = $?; alarm 0; kill "TERM", -$p; exit($s & 127 ? 128 + ($s & 127) : $s >> 8)' \
  '<秒>' codex exec --skip-git-repo-check -m '<model>' -s read-only -c approval_policy='"never"' \
  -o '<RUN_DIR>/out.md' - < '<RUN_DIR>/prompt.md' > '<RUN_DIR>/log.txt' 2>&1; rc=$?; echo "codex exit=$rc"; exit $rc
```

- `--skip-git-repo-check` が要る。木には `.git` が無い。codex-cli 0.174.0 の `codex exec --help` は
  この flag を「Allow running Codex outside a Git repository」と説明している。
- `codex exec review --base` は独自の指示と同時に使えない（codex-cli 0.174.0 で確かめた）。指示を
  渡すのは `codex exec` の標準入力である。
- `perl` は codex を**新しいプロセスグループ**で起動し、`<秒>` が過ぎたらグループごと止める。
  codex 本体だけを止めると、それが起動したコマンドが木の中に残る。正常に終わったときも、グループに
  残ったものを止める。`perl` は macOS に標準で在る。
- `<秒>` は時間切れの秒数で、呼び出し側が決める。指定が無ければ `900`（15 分）。正の整数でなければ
  `perl` は codex を起動せずに 255 で終わり、下の表では失敗に当たる。
- Bash の `run_in_background` で起動し、完了の通知を待つ。

判定は終了コードと結果で一意に決める。

| `codex exit` | `out.md` | 判定 |
| --- | --- | --- |
| 142 | 問わない | 時間切れ |
| 0 | 呼び出し側が求めた形 | 完了 |
| 0 | 無い・空・求めた形でない | 失敗 |
| それ以外 | 問わない | 失敗 |

失敗と時間切れは、ログのパスを添えて報告する。**調べられなかった回を「完了」と数えない。** その後に
何をするか（Claude だけで続ける、Claude で走らせ直す）は呼び出し側が持つ。

## 6. 片付け

成否に関わらず、木を消す。先に、止まったことを確かめる。

```sh
pgrep -fl '<RUN_DIR>'; lsof +D '<WORK>/tree'
```

どちらも何も出さないなら消す。何か出たら消さず、プロセスとパスを報告する。

```sh
rm -rf '<WORK>'
```

指示・結果・ログは `RUN_DIR` に残る（gitignore 済み）。
