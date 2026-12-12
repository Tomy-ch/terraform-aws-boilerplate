## 版のずれ検出。存在理由と検出条件は scripts/versions/main.go の package doc
## （ADR-0501 決定19）を見よ。

.PHONY: versions-apply ## mise.toml の版を Dockerfile / go.mod の写しへ反映
.PHONY: versions-check ## 写しと mise.lock が mise.toml 通りか検証（書き換えなし・CI/hook用）
.PHONY: mise-lock ## mise.toml の版から mise.lock を書き直す（上流の API を引くので手元で走らせる）
.PHONY: pin-mise-resolve ## mise.toml の min_version の mise 本体の版と配布物の sha256 を Dockerfile と setup-mise へ書く
.PHONY: pin-mise-check ## Dockerfile と setup-mise の mise 本体の版と照合値が宣言どおりか検証（書き換えなし・CI/hook用）

## イメージの入力（Dockerfile の写し）を書き直すので、コンテナを経由しない。コンテナの経路は起動の前にイメージを
## 組み直し、写しが宣言からずれているとビルドが落ちて、直す入口まで届かない。
versions-apply:
	@$(call RUN_SCRIPT_HOST,versions,apply)

versions-check:
	@$(call RUN_SCRIPT,versions,check)
	@$(call RUN_SCRIPT,versions,lock-check)

mise-lock:
	@$(call RUN_SCRIPT_HOST,versions,lock)

## versions-apply と同じく、コンテナを経由しない。
pin-mise-resolve:
	@$(call RUN_SCRIPT_HOST,pin-mise,resolve)

pin-mise-check:
	@$(call RUN_SCRIPT,pin-mise,check)
