## finops の手順書（docs/setup/finops.md）の、人が実行する確認（.makefiles/README.md の `setup/`、ADR-0702 決定26・27）。
## finops を配線するメンバーアカウントで、そのアカウントの profile で行う。scripts/setup を起動するので、ホストで起動する
## （ADR-0504 決定1・3）。

# アカウントの確かめに使う Topic の名前を持つユースケース。
SETUP_FINOPS_TOPIC_USECASE = usecases/ops-notification

setup-finops-%: export SETUP_PROFILE = $(call literal_value,PROFILE)
setup-finops-%: export SETUP_ENV = $(call literal_value,ENV)

# $(1)=入口
define SETUP_FINOPS_RUN
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/$$SETUP_ENV")); env $$unset_env AWS_PROFILE="$$SETUP_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,setup) $(1) -project $(TF_LOCAL_PROJECT) -region "$$region" -env "$$SETUP_ENV" -usecase "$(SETUP_FINOPS_TOPIC_USECASE)"
endef

.PHONY: setup-finops-anomaly-preflight-check ## 配線の前: そのアカウントに env の ops-notification の Topic が在り、anomaly monitor と subscription が無い（PROFILE=<そのアカウントの read-only の profile> ENV=<メンバーの env>）
setup-finops-anomaly-preflight-check:
	$(call SETUP_FINOPS_RUN,finops-anomaly-preflight-check)
