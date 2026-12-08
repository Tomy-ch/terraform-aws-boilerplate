## security-tooling の手順書（docs/setup/security-tooling.md）の、人が実行する確認と手順の実行
## （.makefiles/README.md の `setup/`、ADR-0702 決定26・27）。security のアカウントの profile で行う。
## 端末からの入力を読むので、ホストで起動する（ADR-0504 決定1・3）。

SETUP_SECTOOL_USECASE = usecases/security-tooling

# PROFILE は人が渡す値（.makefiles/README.md の `setup/`）。region は security の workload root（env/security）の provider の region。
setup-security-tooling-%: export SETUP_PROFILE = $(call literal_value,PROFILE)

# $(1)=入口
define SETUP_SECTOOL_RUN
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/security")); env $$unset_env AWS_PROFILE="$$SETUP_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,setup) $(1) -project $(TF_LOCAL_PROJECT) -region "$$region" -usecase "$(SETUP_SECTOOL_USECASE)"
endef

.PHONY: setup-security-tooling-notification-check ## 3.1: GuardDuty の finding の通知の rule・target・dead-letter queue・鍵・alarm が在り、alarm が ALARM でない（PROFILE=<security の profile>）
setup-security-tooling-notification-check:
	$(call SETUP_SECTOOL_RUN,sectool-notification-check)

.PHONY: setup-security-tooling-sample-findings ## 3.2: sample finding を1つ作り、Slack に届くことを人が見る（PROFILE=<security の break-glass の role の profile>）
setup-security-tooling-sample-findings:
	$(call SETUP_SECTOOL_RUN,sectool-sample-findings)

.PHONY: setup-security-tooling-dlq-read ## 3.3: dead-letter queue の message を受け取り、失敗の理由と finding の ID を出す。消さない（PROFILE=<読み手の permission set の profile>）
setup-security-tooling-dlq-read:
	$(call SETUP_SECTOOL_RUN,sectool-dlq-read)
