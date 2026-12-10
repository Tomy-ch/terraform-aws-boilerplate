## account-baseline の手順書（docs/setup/account-baseline.md）の、人が実行する確認と手順の実行
## （.makefiles/README.md の `setup/`、ADR-0702 決定26・27）。各アカウントで、そのアカウントの profile で行う。
## 端末からの入力を読むので、ホストで起動する（ADR-0504 決定1・3）。

SETUP_ACCOUNT_BASELINE_USECASE = usecases/account-baseline

setup-account-baseline-%: export SETUP_PROFILE = $(call literal_value,PROFILE)
setup-account-baseline-%: export SETUP_ENV = $(call literal_value,ENV)

# $(1)=入口
define SETUP_ACCOUNT_BASELINE_RUN
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/$$SETUP_ENV")); env $$unset_env AWS_PROFILE="$$SETUP_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,setup) $(1) -project $(TF_LOCAL_PROJECT) -region "$$region" -env "$$SETUP_ENV" -usecase "$(SETUP_ACCOUNT_BASELINE_USECASE)"
endef

.PHONY: setup-account-baseline-preflight-check ## 配線の前: Config の service-linked role が無く、Config を置く使うリージョン（provider のリージョンと us-east-1）のそれぞれに recorder と delivery channel が無い（PROFILE=<そのアカウントの profile> ENV=<env>）
setup-account-baseline-preflight-check:
	$(call SETUP_ACCOUNT_BASELINE_RUN,account-baseline-preflight-check)

.PHONY: setup-account-baseline-security-contact ## 配線の前: 代替の連絡先の parameter を、伏せて打ち込んだ値で置く（PROFILE=<profile> ENV=<env>）
setup-account-baseline-security-contact:
	$(call SETUP_ACCOUNT_BASELINE_RUN,account-baseline-security-contact)

.PHONY: setup-account-baseline-deny-probe ## sandbox の break-glass の role の profile で、deny-baseline-stop が拒むべき要求を、拒まれなければ何も変えない形で1つずつ打ち、SCP の明示の拒否で拒まれたかを行ごとに出す（PROFILE=<sandbox の break-glass の role の profile>。env は sandbox に固定）
setup-account-baseline-deny-probe: export SETUP_ENV = sandbox
setup-account-baseline-deny-probe:
	$(call SETUP_ACCOUNT_BASELINE_RUN,account-baseline-deny-probe)
