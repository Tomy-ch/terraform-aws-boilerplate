# Codex CLI の設定を支える入口。何をどこに置くかは .codex/README.md が持つ。

# Codex のログインはホストに在るので、ホストで走らせる。
.PHONY: sync-ai-handoff ## sync-ai の移植の契約を Codex へ非対話で渡し、対象の変更を報告する（CONTRACT=<tmp/skills/sync-ai/ の下の契約> TARGETS="<.codex/skills/<name> か .codex/agents/<file>> ..."、モデルは MODEL=、上限は TIMEOUT=<Go の期間>）
sync-ai-handoff:
	@$(call RUN_SCRIPT_HOST_ARGS,sync-ai) -contract "$(CONTRACT)"$(foreach t,$(TARGETS), -target "$(t)")$(if $(MODEL), -model "$(MODEL)")$(if $(TIMEOUT), -timeout "$(TIMEOUT)")

.PHONY: codex-rules-apply ## Codex に走らせない make target の rules（.codex/rules/make-targets.rules）を宣言から生成
codex-rules-apply:
	@$(call RUN_SCRIPT,codex-rules,apply)

.PHONY: codex-rules-check ## .codex/rules/make-targets.rules が make target の宣言どおりか検証（書き換えなし）
codex-rules-check:
	@$(call RUN_SCRIPT,codex-rules,check)
