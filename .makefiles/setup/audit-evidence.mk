## audit-evidence の手順書（docs/setup/audit-evidence.md）の、人が実行する確認
## （.makefiles/README.md の `setup/`、ADR-0702 決定26・27）。読み取りだけで、log-archive の保管庫を書き手の前と後に確かめる。
## scripts/setup を起動するので、ホストで起動する（ADR-0504 決定1・3）。

# 保管庫を呼ぶ workload root。region はその provider の region で、retention_days はその module の字面から読む。
SETUP_AUDIT_ROOT = env/log-archive

# PROFILE は人が渡す値（.makefiles/README.md の `setup/`）。
setup-audit-evidence-%: export SETUP_PROFILE = $(call literal_value,PROFILE)

# $(1)=入口、$(2)=入口に固有の引数
define SETUP_AUDIT_RUN
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/$(SETUP_AUDIT_ROOT)")); env $$unset_env AWS_PROFILE="$$SETUP_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,setup) $(1) -project $(TF_LOCAL_PROJECT) -region "$$region"$(2)
endef

.PHONY: setup-audit-evidence-vault-check ## 書き手の前の確認: 保管庫の Object Lock の既定の保持・Bucket Policy の文・配信の途絶の alarm・アクセスログの delivery（PROFILE=<log-archive の read-only の profile>）
setup-audit-evidence-vault-check:
	$(call SETUP_AUDIT_RUN,audit-vault-check, -usecase "$(SETUP_AUDIT_ROOT)")

.PHONY: setup-audit-evidence-describe-key-check ## 書き手の前の確認: 管理アカウントから証跡の鍵の DescribeKey が alias の ARN では通り、key の ARN では拒まれる（PROFILE=<管理アカウントの read-only の profile>）
setup-audit-evidence-describe-key-check:
	$(call SETUP_AUDIT_RUN,audit-describe-key-check,)

.PHONY: setup-audit-evidence-writer-check ## 書き手の後の確認: 組織の trail が配信した object の保持が既定の保持で、配信の途絶の alarm が OK（PROFILE=<log-archive の read-only の profile>）
setup-audit-evidence-writer-check:
	$(call SETUP_AUDIT_RUN,audit-writer-check, -usecase "$(SETUP_AUDIT_ROOT)")
