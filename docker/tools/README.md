# Tools コンテナ

検査の道具を、利用者の環境に依らず同じ依存で走らせるための入れ物。

**これは配送物ではない。** このリポジトリが配送するのは Terraform の構成であって、コンテナではない。
版の出所は [`mise.toml`](../../mise.toml) だけで、このディレクトリは版を1つも持たない
（[ADR-0503](../../docs/adr/0503-tool-execution-form.md) 決定1・決定2）。

## ビルドターゲット

| ターゲット | ベースイメージ | 担当範囲 |
| --- | --- | --- |
| `go_tools_builder` | `golang:*-bookworm` | 版と照合値を固定した mise 本体を導入し、`mise.toml` が宣言する道具をビルドする段。mise 本体の版と照合値は `make pin-mise-resolve` が `mise.toml` の `min_version` から書く写しである |
| `go_tools` | `golang:*-bookworm` | ビルド済みの道具だけを持つ提供段。mise 本体と install のキャッシュを残さない |
| `node_tools_builder` | `node:*-alpine` | pnpm を照合して導入し、道具を lockfile どおりに入れる段 |
| `node_tools` | `node:*-alpine` | 入れた道具だけを持つ提供段。pnpm と curl を残さない |

段を分けるのは、提供段に version manager 本体と install のキャッシュを残さないためである
（ADR-0503 決定11）。ベースイメージは digest で固定する（同 決定10）—— tag だけの参照は、
付け替えられた時点で別のイメージを黙って引く。digest の SSOT は
[`docker/images-pin.toml`](../images-pin.toml) で、`make pin-images-check` がずれを見る。

**ベースイメージが提供するランタイムの版が `mise.toml` の宣言とずれていれば、ビルドがその場で落ちる**
（同 決定3）。3つの実行経路（ホスト / CI / コンテナ）の版が黙って割れるのを、ビルドの時点で止める。

## 入っている道具

版はいずれも `mise.toml` が持つ。ここに書き写さない —— 第二の出所になる。

| 段 | 道具 |
| --- | --- |
| `go_tools` | `terraform` を除く mise 管理の道具 —— `tflint` / `trivy` / `gitleaks` / `trufflehog` / `typos` / `editorconfig-checker` / `zizmor` / `conftest` / `opa` / `actionlint` / `shellcheck` / `hadolint` / `golangci-lint` / `govulncheck` / `lefthook` |
| `node_tools` | `markdownlint-cli2` / `@commitlint/cli` |

**`terraform` はここに居ない。** 人と CI が最も頻繁に叩く単一の静的バイナリであり、資格情報の
受け渡しに境界を増やさないため、mise がホストへ入れたものを直接実行する（ADR-0503 決定5）。

**Checkov / KICS / Semgrep CE もここに居ない。** 上流がイメージとして配布する道具であり、そのイメージで
実行する。版は `docker-compose.yaml` の `image:` の tag が、digest は `docker/images-pin.toml` が持つ
（ADR-0503 決定4・10、ADR-0501 決定19）。

`node_tools` は mise を持たず、install は pnpm が行う —— mise は宣言された node が mise 経由で
入っていることを要求し、ベースイメージの node を認めないためである。**この段は `mise.toml` を
読まない。** 宣言を読む実装は [`scripts/lib/misetoml`](../../scripts/README.md) だけに置き、
この段が使う値はすべて写しとして置く。

| 写し | 書く入口 | 守る入口 |
| --- | --- | --- |
| [`node/package.json`](node/package.json) の道具の版 | `make versions-apply` | `make versions-check` |
| [`node/pnpm-workspace.yaml`](node/pnpm-workspace.yaml) の供給網の窓と、窓から外す直接の依存の一覧 | `make versions-apply` | `make versions-check` |
| [`node/pnpm-lock.yaml`](node/pnpm-lock.yaml)（推移的な依存の版と integrity） | `make node-tools-lock` | `make node-tools-lock-check`（宣言との整合）、`make node-tools-image-check`（integrity の照合） |
| Dockerfile の pnpm の版と配布物の sha256 | `make pin-pnpm-resolve` | `make pin-pnpm-check`（版と形）、`make node-tools-image-check`（照合） |

pnpm は単体のバイナリを GitHub Release から取り、sha256 を照合してから置く。道具は lockfile を
frozen で入れる（ADR-0503 決定17・18）。install 時の script の実行は
[`node/pnpm-workspace.yaml`](node/pnpm-workspace.yaml) が宣言し、宣言は空である ——
script を持つ依存が現れた時点で install が落ちる。

lockfile の生成と照合はホストの pnpm で行う。このイメージは lockfile から組まれるので、
lockfile がずれた時点でイメージ自体が組めなくなるためである。pnpm は `make host-tools-install`
が入れる。

### 抑止している脆弱性

lockfile の推移的な依存の脆弱性のうち、修正版が無く許容しているものの理由の正本である
（ADR-0501 決定13）。抑止は報告した道具ごとに置き、各抑止はここを指す。

| ID | 対象 | 抑止の箇所 |
| --- | --- | --- |
| CVE-2026-112366（GHSA-fc5q-39xc-vjpf） | picomatch（`markdownlint-cli2` → `micromatch` → `picomatch`） | `.trivyignore.yaml`、`.github/workflows/dependency-review.yaml` の `allow-ghsas` |

- **なぜ許容できるか:** picomatch の ReDoS は、glob のパターンを攻撃者が渡せることを要する。
  `markdownlint-cli2` が受け取る glob はリポジトリの Makefile と設定が持ち、それを書き換えられる者は
  既に CI でコードを実行できる。
- **撤回条件:** 修正版が公開されたら `pnpm -C docker/tools/node update --lockfile-only picomatch` で
  上げ、両方の抑止を外す。`.trivyignore.yaml` の `expired_at` が過ぎると `make trivy-fs-release` が
  再び落ち、見直しを強いる。

## docker-compose サービス

| サービス | 段 | 用途 |
| --- | --- | --- |
| `go_tool_runner` | `go_tools` | `$(GO_TOOL)` が前置きとして呼ぶ |
| `node_tool_runner` | `node_tools` | `$(NODE_TOOL)` が前置きとして呼ぶ |

`go_tool_runner` は、Go の module の cache（`/tmp/go-mod`）と build の cache（`/tmp/go-build`）を、名前付きの volume で `docker compose run --rm` の間に持ち越す。volume は compose の project（既定は checkout のディレクトリ名）ごとに分かれ、同じ名前のディレクトリの checkout どうしは共有する。別の利用者（UID）と共有すると cache に書けずに落ちうるので、分けるときは `COMPOSE_PROJECT_NAME` を変える。コンテナは起動のたびに、cache が在れば `go mod verify` で展開済みの中身を取得の時のハッシュと照らしてからコマンドを起動する。cache が空なら照らさないので、go を使わない道具は通信なしで起動できる。cache に無い依存があると（依存を足した checkout で前の volume を使うときなど）、`verify` がそれを取りに行くので通信が要り、通信できなければ go を使わない道具も起動の前に落ちる。そのときは通信できる状態で一度打つか、volume を消す。テストの成功は `GOFLAGS=-count=1` で再利用させない。volume を作り直すときは `docker compose down -v` で消す。置き場の権限はイメージが持ち、volume は最初に付けたイメージの置き場から作られる。make はコンテナを起動する前にイメージを組み直す（`docker compose build` が通ってから `docker compose run --rm -T`）ので、Dockerfile を変えた後も前のイメージの置き場から volume を作らない。前のイメージで作られた volume は、空なら、組み直したイメージで次に付けたときに置き場の権限を受け取る。ビルドのキャッシュが無いと、組み直しが道具を取り直すので通信が要る（go を使わない道具も、そのときは起動の前に落ちる）。

## 実行方法

**直接は叩かない。** `make` のターゲットが `RUNNER_MODE` に応じて前置きを切り替える
（ADR-0503 決定8・決定9）。

```sh
make md-lint                    # RUNNER_MODE=container（既定）—— コンテナで実行
make md-lint RUNNER_MODE=host   # ホストで実行。npm の道具はこの lockfile から docker/tools/node へ入れる
```

検査の定義は `.makefiles/` が1箇所で持ち、実行環境の差は前置きだけで表す。**同じ検査に対して
実行環境ごとの定義を作らない。**

## 道具を追加する場合

1. `mise.toml` の `[tools]` へ版を宣言する（そこが唯一の出所である）。
2. `Dockerfile` の当該段が、その道具を含む形になっているかを確かめる。
3. 供給網のクールダウンが掛かる（`make tool-cooldown-gate`）。公開直後の版は窓に入る。

この install 群は `MISE_LOCKED` で `mise.lock` の取得元と照合値からだけ入れ、版と取得元を GitHub API に
問い合わせない（ADR-0503 決定2）。lock に無い道具と宣言と違う版は入れずに落ちる。トークンを渡すときは
build 引数ではなく secret で渡す（ADR-0503 決定12）—— build 引数はイメージの履歴に残る。
