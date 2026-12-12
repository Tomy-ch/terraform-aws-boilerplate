## audit-evidence の手順書（docs/setup/audit-evidence.md）の、人が実行する確認と手順の実行
## （.makefiles/README.md の `setup/`、ADR-0702 決定26・27）。確認は log-archive の保管庫と Config の受けの Bucket を
## 読み取りだけで書き手の前と後に確かめ、手順の実行は複製に失敗した版を運ぶ S3 Batch Replication の job を作る。
## scripts/setup を起動するので、ホストで起動する（ADR-0504 決定1・3）。

# 保管庫を呼ぶ workload root。region はその provider の region で、retention_days はその module の字面から読む。
SETUP_AUDIT_ROOT = env/log-archive

# PROFILE と SINCE は人が渡す値（.makefiles/README.md の `setup/`）。SINCE は省ける。
setup-audit-evidence-%: export SETUP_PROFILE = $(call literal_value,PROFILE)
setup-audit-evidence-%: export SETUP_SINCE = $(call literal_value,SINCE)

# $(1)=入口、$(2)=入口に固有の引数
define SETUP_AUDIT_RUN
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/$(SETUP_AUDIT_ROOT)")); env $$unset_env AWS_PROFILE="$$SETUP_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,setup) $(1) -project $(TF_LOCAL_PROJECT) -region "$$region"$(2)
endef

.PHONY: setup-audit-evidence-vault-check ## 書き手の前の確認: 保管庫の Object Lock の既定の保持・Bucket Policy の文・配信の途絶の alarm・アクセスログの delivery と、Config と GuardDuty の受けの Bucket の Object Lock・Bucket Policy の文・複製のルール・複製の alarm、GuardDuty の folder（PROFILE=<log-archive の read-only の profile>）
setup-audit-evidence-vault-check:
	$(call SETUP_AUDIT_RUN,audit-vault-check, -usecase "$(SETUP_AUDIT_ROOT)")

.PHONY: setup-audit-evidence-describe-key-check ## 書き手の前の確認: 管理アカウントから証跡の鍵の DescribeKey が alias の ARN では通り、key の ARN では拒まれる（PROFILE=<管理アカウントの read-only の profile>）
setup-audit-evidence-describe-key-check:
	$(call SETUP_AUDIT_RUN,audit-describe-key-check,)

.PHONY: setup-audit-evidence-writer-check ## 書き手の後の確認: 組織の trail が配信した object の保持と、Config の配信元の env ごとの、受けの Bucket に配信した object と保管庫の replica の保持（COMPLIANCE で期限が作成から retention_days の日数以上）、宣言と Bucket Policy の配信元の一致、複製の失敗と滞りの alarm が ALARM でなく、配信の途絶の alarm が OK（PROFILE=<log-archive の read-only の profile>、Config の配信を時刻以後に限るなら SINCE=<UTC の時刻>）
setup-audit-evidence-writer-check:
	$(call SETUP_AUDIT_RUN,audit-writer-check, -usecase "$(SETUP_AUDIT_ROOT)" -since "$$SETUP_SINCE")

.PHONY: setup-audit-evidence-config-replication-retry ## 複製の失敗の後: 受けの Bucket の複製の状態が FAILED の版を保管庫へ運ぶ S3 Batch Replication の job を作る（PROFILE=<log-archive の break-glass の role の profile>）
setup-audit-evidence-config-replication-retry:
	$(call SETUP_AUDIT_RUN,audit-config-replication-retry,)

.PHONY: setup-audit-evidence-config-replication-retry-check ## 複製の失敗の後: config-replication-retry が作った最新の job が Complete で、失敗した task が無く、運んだ版が在る（PROFILE=<log-archive の read-only の profile>）
setup-audit-evidence-config-replication-retry-check:
	$(call SETUP_AUDIT_RUN,audit-config-replication-retry-check,)

.PHONY: setup-audit-evidence-guardduty-replication-retry ## GuardDuty の受けの Bucket の複製の失敗の後: 複製の状態が FAILED の版を保管庫へ運ぶ S3 Batch Replication の job を作る（PROFILE=<log-archive の break-glass の role の profile>）
setup-audit-evidence-guardduty-replication-retry:
	$(call SETUP_AUDIT_RUN,audit-guardduty-replication-retry,)

.PHONY: setup-audit-evidence-guardduty-replication-retry-check ## GuardDuty の受けの Bucket の複製の失敗の後: guardduty-replication-retry が作った最新の job が Complete で、失敗した task が無く、運んだ版が在る（PROFILE=<log-archive の read-only の profile>）
setup-audit-evidence-guardduty-replication-retry-check:
	$(call SETUP_AUDIT_RUN,audit-guardduty-replication-retry-check,)
