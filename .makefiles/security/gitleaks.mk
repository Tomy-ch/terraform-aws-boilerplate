## 秘密の混入の検査（gitleaks）
##
## 走査対象は commit と履歴であり、作業ツリーのファイルではない。
##
## 起点は sh -c の位置引数で渡す。RUN_SCRIPT の $(2) は単一引用符の内側に入る。
.PHONY: secret-scan ## push 予定の commit 範囲に秘密が無いことを検査
secret-scan: export RANGE_FROM = $(call literal_value,COMMITLINT_FROM)
secret-scan:
	@$(call RUN_SCRIPT,secret-scan,"$$@") secret-scan gitleaks-range -from "$$RANGE_FROM"

.PHONY: secret-scan-line ## HEAD から届く履歴を走査（線への push。ADR-0302 決定6）
secret-scan-line:
	@$(call RUN_SCRIPT,secret-scan,gitleaks-line)

.PHONY: secret-scan-history ## 全履歴を走査（検出ルールの更新で過去が対象になるため定期実行する）
secret-scan-history:
	@$(call RUN_SCRIPT,secret-scan,gitleaks-history)

## fingerprint の commit を照らす履歴は、線への push では HEAD から届く履歴、Pull Request と定期では全 ref。
## 一覧は実行ごとの一時ディレクトリに置き、同じ作業ツリーで2つの入口が並んでも互いの一覧を読まない。
define secret_suppression_lint
	@set -eu; mkdir -p tmp; d=$$(mktemp -d tmp/secret-suppression-lint.XXXXXX); trap 'rm -f "$$d/tracked" "$$d/commits"; rmdir "$$d"' EXIT; \
	git -c core.quotepath=false ls-files > "$$d/tracked"; \
	git rev-list $(1) > "$$d/commits"; \
	$(call RUN_SCRIPT,secret-suppression-lint,"$$@") secret-suppression-lint -tracked "$$d/tracked" -commits "$$d/commits"
endef

.PHONY: secret-suppression-lint ## 秘密の走査の抑止が、理由つきの fingerprint・path 単位であることを検査
secret-suppression-lint:
	$(call secret_suppression_lint,--all)

.PHONY: secret-suppression-lint-line ## secret-suppression-lint を、fingerprint の commit を HEAD から届く履歴と照らして検査
secret-suppression-lint-line:
	$(call secret_suppression_lint,HEAD)
