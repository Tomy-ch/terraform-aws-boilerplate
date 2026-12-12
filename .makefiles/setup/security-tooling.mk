## docs/setup/security-tooling.md の入口（.makefiles/README.md の `setup/`、ADR-0702 決定26・27）。
## 端末からの入力を読むので、ホストで起動する（ADR-0504 決定1・3）。

SETUP_SECTOOL_USECASE = usecases/security-tooling

# region は security の workload root（env/security）の provider の region。
setup-security-tooling-%: export SETUP_PROFILE = $(call literal_value,PROFILE)
setup-security-tooling-%: export SETUP_ORG_PROFILE = $(call literal_value,ORG_PROFILE)
setup-security-tooling-%: export SETUP_KIND = $(call literal_value,KIND)

define SETUP_SECTOOL_RUN
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/security")); env $$unset_env AWS_PROFILE="$$SETUP_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,setup) $(1) -project $(TF_LOCAL_PROJECT) -region "$$region" -usecase "$(SETUP_SECTOOL_USECASE)"$(2)
endef

.PHONY: setup-security-tooling-notification-check ## 3.1: GuardDuty の finding の通知の rule・target・dead-letter queue・鍵・alarm の構成を、読み取りで確かめる（PROFILE=<security の profile>）
setup-security-tooling-notification-check:
	$(call SETUP_SECTOOL_RUN,sectool-notification-check)

.PHONY: setup-security-tooling-aggregator-check ## 3.4: Config の組織の aggregator の構成・source の状態・集まったデータの範囲を、読み取りで確かめる（PROFILE=<security の profile>）
setup-security-tooling-aggregator-check:
	$(call SETUP_SECTOOL_RUN,sectool-aggregator-check)

.PHONY: setup-security-tooling-sample-findings ## 3.2: sample finding を1つ作り、Slack に届くことを人が見る（PROFILE=<security の break-glass の role の profile>）
setup-security-tooling-sample-findings:
	$(call SETUP_SECTOOL_RUN,sectool-sample-findings)

.PHONY: setup-security-tooling-alarm-notify ## 3.9: 使用の alarm を1つ ALARM にし、Slack に届くことを人が見て、OK に戻ったことを確かめる（PROFILE=<security の break-glass の role の profile>、種類を選ぶなら KIND=<種類>）
setup-security-tooling-alarm-notify:
	$(call SETUP_SECTOOL_RUN,sectool-alarm-notify, -kind "$$SETUP_KIND")

.PHONY: setup-security-tooling-dlq-read ## 3.3: dead-letter queue の message を受け取り、失敗の理由と finding の ID を出す。消さない（PROFILE=<読み手の permission set の profile>）
setup-security-tooling-dlq-read:
	$(call SETUP_SECTOOL_RUN,sectool-dlq-read)

.PHONY: setup-security-tooling-export-check ## 3.6: 使うリージョンの GuardDuty の finding の書き出し先が、宛先の GuardDuty の受けの Bucket へ PUBLISHING であることを、読み取りで確かめる（PROFILE=<security の profile>）
setup-security-tooling-export-check:
	$(call SETUP_SECTOOL_RUN,sectool-export-check)

.PHONY: setup-security-tooling-macie-check ## 3.8: 使うリージョンのそれぞれで、Macie の session・組織の設定・メンバーの状態と、自動の機微データ検出が ENABLED かつ ALL であることを、読み取りで確かめる（PROFILE=<security の profile>）
setup-security-tooling-macie-check:
	$(call SETUP_SECTOOL_RUN,sectool-macie-check)

.PHONY: setup-security-tooling-access-analyzer-check ## 3.10: 使うリージョンのそれぞれで、組織の外部アクセスの analyzer が宣言の名前の1つだけで ACTIVE であることを、読み取りで確かめる（PROFILE=<security の profile>）
setup-security-tooling-access-analyzer-check:
	$(call SETUP_SECTOOL_RUN,sectool-access-analyzer-check)

.PHONY: setup-security-tooling-macie-members ## 3.7: 使うリージョンで Macie のメンバーでない、共有の ID の一覧の security のほかのアカウントを、メンバーに足す（PROFILE=<security の break-glass の role の profile>、ORG_PROFILE=<管理アカウントの profile>）
setup-security-tooling-macie-members:
	$(call SETUP_SECTOOL_RUN,sectool-macie-members, -org-profile "$$SETUP_ORG_PROFILE")

.PHONY: setup-security-tooling-retired-regions-check ## 3.5: 使うリージョンの外に GuardDuty の detector と Security Hub が無いことを、読み取りで確かめる（PROFILE=<security の profile>）
setup-security-tooling-retired-regions-check:
	$(call SETUP_SECTOOL_RUN,sectool-retired-regions-check)

.PHONY: setup-security-tooling-retired-regions-disable ## 3.5: 使うリージョンの外の finding の無い GuardDuty の detector を消し、Security Hub を無効にする（PROFILE=<security の break-glass の role の profile>）
setup-security-tooling-retired-regions-disable:
	$(call SETUP_SECTOOL_RUN,sectool-retired-regions-disable)
