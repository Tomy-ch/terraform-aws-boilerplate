## 人が手元から Terraform を動かす入口
##
## gates.mk の検査と違い、ホストの ~/.aws の profile の資格情報を使う（ADR-0504 決定1）。段1-4 の入口は bootstrap の
## profile（TF_BOOTSTRAP_PROFILE）を使い、段をまたぐ確認の入口は PROFILE= を受ける（ADR-0702 決定26）。
## 呼び出し元の環境変数の資格情報は使わない。apply と、-target を通せる
## 口は持たない（ADR-0601 決定3-5、ADR-0202 決定7）。root を足す変更が、その root の init / plan を足す。
## 例外として、v1.0.0 まで所有者（人）だけが、昇格を待たずに、そのアカウントの break-glass の role の session で plan して apply する入口
## （local-plan-*・local-apply-*・local-check-*・local-bpa-reimport-*）を持つ。エージェントは起動しない。 v1.0.0 で削除: #141
##
## 段の間の値は tmp/local/ の state のファイルで渡す（段の分担は ADR-0702 決定3・24・25）。

AWS_BIN ?= aws
TF_PLAN_LOG_DIR ?= tmp/plan
TF_LOCAL_STATE_DIR = tmp/local
TF_LOCAL_PROJECT := tabp
TF_BOOTSTRAP_PROFILE := tabp-bootstrap
# 既定を持たない。段2-4 の入口と ci.mk の CI の入口が、入口ごとに置く（CI の入口の1行は scripts/lib/cientry が強制する）。
# 置かずに tf-local へ渡すと、tf-local が -profile の空で拒む。
TF_LOCAL_PROFILE :=
# state の鍵の alias が無いときに init を失敗させる（fail）か、鍵を渡さずに SSE-S3 で書く（sse-s3）か。
# sse-s3 は段2-4 で人が明示して選び、Bucket の既定が AES256 のときだけ効く（docs/setup/bootstrap.md）。
TF_LOCAL_MISSING_STATE_KEY ?= fail
TF_LOCAL = $(call RUN_SCRIPT_HOST,tf-local,$(1))

# $(1)=env $(2)=identity|workload（ADR-0604 決定5）
define TF_LOCAL_INIT
@$(call TF_LOCAL,local-prepare -project $(TF_LOCAL_PROJECT) -profile $(TF_LOCAL_PROFILE) -env $(1) -root $(2) -base "$(TF_BASE)" -missing $(TF_LOCAL_MISSING_STATE_KEY) -out "$(TF_LOCAL_STATE_DIR)/$(1)-$(2).json")
@$(call TF_LOCAL,local-init -profile $(TF_LOCAL_PROFILE) -state "$(TF_LOCAL_STATE_DIR)/$(1)-$(2).json")
endef

# plan は lock を取らない（ADR-0604 決定8）。log はアカウント ID を含むので、tf-local が所有者だけが読める権限で
# 毎回作り直す。
define TF_LOCAL_PLAN
@mkdir -p "$(TF_PLAN_LOG_DIR)"
@$(call TF_LOCAL,plan-header) > "$(TF_PLAN_LOG_DIR)/$(1)-$(2).header"
@$(call TF_LOCAL,local-plan -profile $(TF_LOCAL_PROFILE) -env $(1) -root $(2) -base "$(TF_BASE)" -header "$(TF_PLAN_LOG_DIR)/$(1)-$(2).header" -log "$(TF_PLAN_LOG_DIR)/$(1)-$(2).log")
endef

.PHONY: aws-login ## bootstrap のプロファイル（tabp-bootstrap）で aws login する
aws-login:
	@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); env $$unset_env $(AWS_BIN) login --profile $(TF_BOOTSTRAP_PROFILE)

.PHONY: init-admin-identity ## 段2-4: 管理アカウントの identity root を state Bucket の backend で init する（要 make aws-login）
init-admin-identity: TF_LOCAL_PROFILE := $(TF_BOOTSTRAP_PROFILE)
init-admin-identity:
	$(call TF_LOCAL_INIT,admin,identity)

.PHONY: plan-admin-identity ## 段2-4: 管理アカウントの identity root を lock を取らずに plan し、出力を tmp/plan/ に残す（要 make aws-login）
plan-admin-identity: TF_LOCAL_PROFILE := $(TF_BOOTSTRAP_PROFILE)
plan-admin-identity: init-admin-identity
	$(call TF_LOCAL_PLAN,admin,identity)

.PHONY: bootstrap-check-account ## アカウントの準備（1-0 から 2-4）を一時 IAM user の資格情報で読んで確かめる（要 make aws-login）
bootstrap-check-account:
	@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/admin/identity")); env $$unset_env AWS_PROFILE=$(TF_BOOTSTRAP_PROFILE) AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,bootstrap-check) account -project $(TF_LOCAL_PROJECT) -region "$$region"

# 人が渡す profile はレシピの本文に埋めず、字面のまま環境変数で渡す。空なら運用機構が aws を起動せずに失敗する。
sso-login bootstrap-verify ci-trail leftovers-report-%: export LOCAL_PROFILE = $(call literal_value,PROFILE)

.PHONY: sso-login ## IAM Identity Center の profile で aws sso login する（PROFILE=<profile>）
sso-login:
	@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); env $$unset_env $(call RUN_SCRIPT_HOST_ARGS,tf-local) sso-login -profile "$$LOCAL_PROFILE"

# STAGE・BOOTSTRAP_EXECUTOR・POLICY_SOURCE と、下の RUN・ATTEMPT・MEMBER_PROFILE・RAW・SINCE・PARTIAL は、環境変数から取らず、
# コマンドラインで渡されたときだけ値を持つ。
STAGE :=
BOOTSTRAP_EXECUTOR :=
POLICY_SOURCE :=

.PHONY: bootstrap-verify ## bootstrap の段の確認を実環境を読んで行う（PROFILE=<profile> STAGE=<stage1|before-apply|stage4|permissions|stage5|output-policy|iam-users>、段4 は BOOTSTRAP_EXECUTOR=、output-policy は POLICY_SOURCE=）
bootstrap-verify:
	@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/admin/identity")); env $$unset_env AWS_PROFILE="$$LOCAL_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,bootstrap-check) verify -stage "$(STAGE)" -project $(TF_LOCAL_PROJECT) -region "$$region"$(if $(BOOTSTRAP_EXECUTOR), -executor "$(BOOTSTRAP_EXECUTOR)")$(if $(POLICY_SOURCE), -policy-source "$(POLICY_SOURCE)")$(if $(filter reference,$(POLICY_SOURCE)), -reference-dir "$(TF_POLICY_INPUT)/run")

# ci-trail は root の資格情報を拒むので、読み取り専用の主体の profile を PROFILE= で渡す（docs/setup/bootstrap.md の
# 「CloudTrail で拒否を引く」）。RAW=1 の出力は人の端末だけで読む（会話・issue・Pull Request へ写すのは既定の出力だけ）。
RUN :=
ATTEMPT :=
MEMBER_PROFILE :=
RAW :=
# 空なら -since を渡さず、ci-trail の既定（24時間）で引く。
SINCE :=

.PHONY: ci-trail ## CI の run が AWS で拒まれた・失敗した呼び出しを CloudTrail から引く（PROFILE=<読み取り専用の主体の profile> RUN=<run ID> ATTEMPT=<n>、24時間より前の run は SINCE=<Go の期間。例 72h>、メンバーは MEMBER_PROFILE=）
ci-trail:
	@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/admin/identity")); env $$unset_env AWS_PROFILE="$$LOCAL_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,ci-trail) -run "$(RUN)" -attempt "$(ATTEMPT)" -root-region "$$region" -regions-file "$(TF_BASE)/modules/default-regions/outputs.tf"$(if $(SINCE), -since "$(SINCE)")$(if $(MEMBER_PROFILE), -member-profile "$(MEMBER_PROFILE)")$(if $(filter 1,$(RAW)), -raw)

# 実環境テストの複製の残留を特定する報告（ADR-0401 決定16）。掃除の job の照合と同じ列挙と分類を、所有者が sandbox を読める
# profile の読み取りだけで行い、識別子と理由は報告の置き場（0700）の報告（0600）にだけ書く。端末には件数と報告の path
# だけを出す。$(1)=env $(2)=use case
LEFTOVERS_REPORT_DIR = tmp/leftovers-report
define LEFTOVERS_REPORT
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/$(1)")); env $$unset_env AWS_PROFILE="$$LOCAL_PROFILE" AWS_EC2_METADATA_DISABLED=true $(call RUN_SCRIPT_HOST_ARGS,replica-test) leftovers-report -decl $(call CI_TEST_DECL,$(2)) -region "$$region" -out "$(abspath $(LEFTOVERS_REPORT_DIR)/$(1)-$(2))" -resident $(TF_LOCAL_PROJECT)
endef

.PHONY: leftovers-report-sandbox-state-backend ## [所有者] sandbox の state-backend の実環境テストの複製の残留の識別子と理由を、読み取りだけで tmp/leftovers-report/ の非公開の報告へ書く（PROFILE=<sandbox を読める所有者の profile>）
leftovers-report-sandbox-state-backend:
	$(call LEFTOVERS_REPORT,sandbox,state-backend)

# terraform show は AWS を呼ばないので、環境変数は引き継がず、
# terraform が動くのに要る PATH と HOME だけを渡す。
# bootstrap-check へはホストの terraform の出力を標準入力で渡し、plan のパスはホストの絶対パスなので、
# RUN_SCRIPT_HOST で起動する。
PARTIAL :=
BOOTSTRAP_CHECK_OUT = tmp/bootstrap-check

.PHONY: bootstrap-check-plan ## 保存した plan を段2-4 の期待値と突き合わせる（PLAN=<plan のファイル>、段4 のやり直しは PARTIAL=-partial）
bootstrap-check-plan: SHELL := /bin/bash
bootstrap-check-plan:
	@umask 077; mkdir -p "$(BOOTSTRAP_CHECK_OUT)"
	@umask 077; $(call TF_LOCAL,plan-header) > "$(BOOTSTRAP_CHECK_OUT)/header.txt"
	@set -o pipefail; env -i PATH="$$PATH" HOME="$$HOME" TF_CLI_CONFIG_FILE=/dev/null CHECKPOINT_DISABLE=1 $(TF_BIN) -chdir="$(TF_BASE)/env/admin/identity" show -json "$(abspath $(PLAN))" | $(call RUN_SCRIPT_HOST,bootstrap-check,plan $(PARTIAL) -header-file "$(BOOTSTRAP_CHECK_OUT)/header.txt" -)

# profile は所有者が、aws login の session から env のアカウントの break-glass の role を引き受けるように置く。その role でないか、
# そのアカウントに env の state Bucket が無ければ init の前に落ちる。 v1.0.0 で削除: #141
# $(1)=env
TF_LOCAL_BREAKGLASS_PROFILE = $(TF_LOCAL_PROJECT)-$(1)-breakglass
TF_LOCAL_APPLY_DIR = $(TF_LOCAL_STATE_DIR)/apply
TF_LOCAL_APPLY_STATE = $(TF_LOCAL_APPLY_DIR)/$(1)-$(2).json

# $(1)=env $(2)=root $(3)=Policy の名前空間。 v1.0.0 で削除: #141
define TF_LOCAL_APPLY_PLAN
@umask 077; mkdir -p "$(TF_LOCAL_APPLY_DIR)"
@umask 077; $(call TF_LOCAL,plan-header) > "$(TF_LOCAL_APPLY_DIR)/$(1)-$(2).header"
@$(call TF_LOCAL,ci-prepare -mode local -project $(TF_LOCAL_PROJECT) -env $(1) -root $(2) -profile $(call TF_LOCAL_BREAKGLASS_PROFILE,$(1)) -base "$(TF_BASE)" -header "$(TF_LOCAL_APPLY_DIR)/$(1)-$(2).header" -state "$(call TF_LOCAL_APPLY_STATE,$(1),$(2))")
@$(call TF_LOCAL,local-tree -state "$(call TF_LOCAL_APPLY_STATE,$(1),$(2))")
@$(call TF_LOCAL,ci-init -state "$(call TF_LOCAL_APPLY_STATE,$(1),$(2))")
@$(call TF_LOCAL,ci-plan -state "$(call TF_LOCAL_APPLY_STATE,$(1),$(2))")
@$(call TF_LOCAL,ci-policy -state "$(call TF_LOCAL_APPLY_STATE,$(1),$(2))" -work $(TF_LOCAL_APPLY_DIR)/policy -policy $(POLICY_PLAN_DIR) -decl $(POLICY_PLAN_DECL) -layer $(POLICY_LAYER_DECL) $(foreach ns,$(3),-namespace $(ns)))
@$(call TF_LOCAL,local-seal -state "$(call TF_LOCAL_APPLY_STATE,$(1),$(2))")
endef

# $(1)=env $(2)=root。local-apply は apply を起動する前に state を消す。 v1.0.0 で削除: #141
define TF_LOCAL_APPLY
@$(call TF_LOCAL,local-caller -state "$(call TF_LOCAL_APPLY_STATE,$(1),$(2))")
@$(call TF_LOCAL,local-verify -state "$(call TF_LOCAL_APPLY_STATE,$(1),$(2))")
@$(call TF_LOCAL,local-apply -state "$(call TF_LOCAL_APPLY_STATE,$(1),$(2))")
endef

# $(1)=env。state も lock も触らない。 v1.0.0 で削除: #141
define TF_LOCAL_CHECK
@umask 077; mkdir -p "$(TF_LOCAL_APPLY_DIR)"
@umask 077; $(call TF_LOCAL,plan-header) > "$(TF_LOCAL_APPLY_DIR)/check-$(1).header"
@$(call TF_LOCAL,ci-prepare -mode local -project $(TF_LOCAL_PROJECT) -env $(1) -root identity -profile $(call TF_LOCAL_BREAKGLASS_PROFILE,$(1)) -base "$(TF_BASE)" -header "$(TF_LOCAL_APPLY_DIR)/check-$(1).header" -state "$(TF_LOCAL_APPLY_DIR)/check-$(1).json")
endef

# v1.0.0 で削除: #141
.PHONY: local-check-admin ## [所有者] profile <project>-admin-breakglass が admin の break-glass の role の session になり、state Bucket と鍵を引けることを確かめる
local-check-admin:
	$(call TF_LOCAL_CHECK,admin)

# v1.0.0 で削除: #141
.PHONY: local-plan-admin-identity ## [所有者] admin の identity root を break-glass の role で lock を取って plan し、Policy を通った plan を手元に残す
local-plan-admin-identity: infra-code-gate resource-order-check layer-check root-check
	$(call TF_LOCAL_APPLY_PLAN,admin,identity,$(POLICY_NAMESPACES_ADMIN_IDENTITY))

# v1.0.0 で削除: #141
.PHONY: local-apply-admin-identity ## [所有者] local-plan-admin-identity が残した plan を、HEAD・作業ツリー・呼び出し元を確かめ直して apply する
local-apply-admin-identity:
	$(call TF_LOCAL_APPLY,admin,identity)

# v1.0.0 で削除: #141
.PHONY: local-plan-admin-workload ## [所有者] admin の workload root を break-glass の role で lock を取って plan し、Policy を通った plan を手元に残す
local-plan-admin-workload: infra-code-gate resource-order-check layer-check root-check
	$(call TF_LOCAL_APPLY_PLAN,admin,workload,$(POLICY_NAMESPACES_ADMIN_WORKLOAD))

# v1.0.0 で削除: #141
.PHONY: local-apply-admin-workload ## [所有者] local-plan-admin-workload が残した plan を、HEAD・作業ツリー・呼び出し元を確かめ直して apply する
local-apply-admin-workload:
	$(call TF_LOCAL_APPLY,admin,workload)

# v1.0.0 で削除: #141
.PHONY: local-check-security ## [所有者] profile <project>-security-breakglass が security の break-glass の role の session になり、state Bucket と鍵を引けることを確かめる
local-check-security:
	$(call TF_LOCAL_CHECK,security)

# v1.0.0 で削除: #141
.PHONY: local-plan-security-identity ## [所有者] security の identity root を break-glass の role で lock を取って plan し、Policy を通った plan を手元に残す
local-plan-security-identity: infra-code-gate resource-order-check layer-check root-check
	$(call TF_LOCAL_APPLY_PLAN,security,identity,$(POLICY_NAMESPACES_SECURITY_IDENTITY))

# v1.0.0 で削除: #141
.PHONY: local-apply-security-identity ## [所有者] local-plan-security-identity が残した plan を、HEAD・作業ツリー・呼び出し元を確かめ直して apply する
local-apply-security-identity:
	$(call TF_LOCAL_APPLY,security,identity)

# v1.0.0 で削除: #141
.PHONY: local-plan-security-workload ## [所有者] security の workload root を break-glass の role で lock を取って plan し、Policy を通った plan を手元に残す
local-plan-security-workload: infra-code-gate resource-order-check layer-check root-check
	$(call TF_LOCAL_APPLY_PLAN,security,workload,$(POLICY_NAMESPACES_SECURITY_WORKLOAD))

# v1.0.0 で削除: #141
.PHONY: local-apply-security-workload ## [所有者] local-plan-security-workload が残した plan を、HEAD・作業ツリー・呼び出し元を確かめ直して apply する
local-apply-security-workload:
	$(call TF_LOCAL_APPLY,security,workload)

# v1.0.0 で削除: #141
.PHONY: local-check-log-archive ## [所有者] profile <project>-log-archive-breakglass が log-archive の break-glass の role の session になり、state Bucket と鍵を引けることを確かめる
local-check-log-archive:
	$(call TF_LOCAL_CHECK,log-archive)

# v1.0.0 で削除: #141
.PHONY: local-plan-log-archive-identity ## [所有者] log-archive の identity root を break-glass の role で lock を取って plan し、Policy を通った plan を手元に残す
local-plan-log-archive-identity: infra-code-gate resource-order-check layer-check root-check
	$(call TF_LOCAL_APPLY_PLAN,log-archive,identity,$(POLICY_NAMESPACES_LOG_ARCHIVE_IDENTITY))

# v1.0.0 で削除: #141
.PHONY: local-apply-log-archive-identity ## [所有者] local-plan-log-archive-identity が残した plan を、HEAD・作業ツリー・呼び出し元を確かめ直して apply する
local-apply-log-archive-identity:
	$(call TF_LOCAL_APPLY,log-archive,identity)

# v1.0.0 で削除: #141
.PHONY: local-plan-log-archive-workload ## [所有者] log-archive の workload root を break-glass の role で lock を取って plan し、Policy を通った plan を手元に残す
local-plan-log-archive-workload: infra-code-gate resource-order-check layer-check root-check
	$(call TF_LOCAL_APPLY_PLAN,log-archive,workload,$(POLICY_NAMESPACES_LOG_ARCHIVE_WORKLOAD))

# v1.0.0 で削除: #141
.PHONY: local-apply-log-archive-workload ## [所有者] local-plan-log-archive-workload が残した plan を、HEAD・作業ツリー・呼び出し元を確かめ直して apply する
local-apply-log-archive-workload:
	$(call TF_LOCAL_APPLY,log-archive,workload)

# v1.0.0 で削除: #141
.PHONY: local-check-dev ## [所有者] profile <project>-dev-breakglass が dev の break-glass の role の session になり、state Bucket と鍵を引けることを確かめる
local-check-dev:
	$(call TF_LOCAL_CHECK,dev)

# v1.0.0 で削除: #141
.PHONY: local-plan-dev-identity ## [所有者] dev の identity root を break-glass の role で lock を取って plan し、Policy を通った plan を手元に残す
local-plan-dev-identity: infra-code-gate resource-order-check layer-check root-check
	$(call TF_LOCAL_APPLY_PLAN,dev,identity,$(POLICY_NAMESPACES_DEV_IDENTITY))

# v1.0.0 で削除: #141
.PHONY: local-apply-dev-identity ## [所有者] local-plan-dev-identity が残した plan を、HEAD・作業ツリー・呼び出し元を確かめ直して apply する
local-apply-dev-identity:
	$(call TF_LOCAL_APPLY,dev,identity)

# v1.0.0 で削除: #141
.PHONY: local-check-stg ## [所有者] profile <project>-stg-breakglass が stg の break-glass の role の session になり、state Bucket と鍵を引けることを確かめる
local-check-stg:
	$(call TF_LOCAL_CHECK,stg)

# v1.0.0 で削除: #141
.PHONY: local-plan-stg-identity ## [所有者] stg の identity root を break-glass の role で lock を取って plan し、Policy を通った plan を手元に残す
local-plan-stg-identity: infra-code-gate resource-order-check layer-check root-check
	$(call TF_LOCAL_APPLY_PLAN,stg,identity,$(POLICY_NAMESPACES_STG_IDENTITY))

# v1.0.0 で削除: #141
.PHONY: local-apply-stg-identity ## [所有者] local-plan-stg-identity が残した plan を、HEAD・作業ツリー・呼び出し元を確かめ直して apply する
local-apply-stg-identity:
	$(call TF_LOCAL_APPLY,stg,identity)

# v1.0.0 で削除: #141
.PHONY: local-check-prd ## [所有者] profile <project>-prd-breakglass が prd の break-glass の role の session になり、state Bucket と鍵を引けることを確かめる
local-check-prd:
	$(call TF_LOCAL_CHECK,prd)

# v1.0.0 で削除: #141
.PHONY: local-plan-prd-identity ## [所有者] prd の identity root を break-glass の role で lock を取って plan し、Policy を通った plan を手元に残す
local-plan-prd-identity: infra-code-gate resource-order-check layer-check root-check
	$(call TF_LOCAL_APPLY_PLAN,prd,identity,$(POLICY_NAMESPACES_PRD_IDENTITY))

# v1.0.0 で削除: #141
.PHONY: local-apply-prd-identity ## [所有者] local-plan-prd-identity が残した plan を、HEAD・作業ツリー・呼び出し元を確かめ直して apply する
local-apply-prd-identity:
	$(call TF_LOCAL_APPLY,prd,identity)

# VPC BPA の create が provider の待ちの競合で taint されたときに、apply を走らせ直さずに state だけを取り込み直す入口
# （docs/setup/account-baseline.md 3.3）。取り込む region は REGIONS= で渡し、環境変数から取らない。 v1.0.0 で削除: #141
REGIONS :=
local-bpa-reimport-%: export LOCAL_BPA_REGIONS = $(call literal_value,REGIONS)
TF_LOCAL_BPA_STATE = $(TF_LOCAL_APPLY_DIR)/bpa-$(1).json

# $(1)=env。AWS 側の設定を読み取りで確かめてから state に触る。 v1.0.0 で削除: #141
define TF_LOCAL_BPA_REIMPORT
@umask 077; mkdir -p "$(TF_LOCAL_APPLY_DIR)"
@umask 077; $(call TF_LOCAL,plan-header) > "$(TF_LOCAL_APPLY_DIR)/bpa-$(1).header"
@$(call TF_LOCAL,ci-prepare -mode local -project $(TF_LOCAL_PROJECT) -env $(1) -root workload -profile $(call TF_LOCAL_BREAKGLASS_PROFILE,$(1)) -base "$(TF_BASE)" -header "$(TF_LOCAL_APPLY_DIR)/bpa-$(1).header" -state "$(call TF_LOCAL_BPA_STATE,$(1))")
@$(call TF_LOCAL,local-tree -state "$(call TF_LOCAL_BPA_STATE,$(1))")
@$(call TF_LOCAL,ci-init -state "$(call TF_LOCAL_BPA_STATE,$(1))")
@$(call RUN_SCRIPT_HOST_ARGS,tf-local) local-bpa-check -state "$(call TF_LOCAL_BPA_STATE,$(1))" -regions "$$LOCAL_BPA_REGIONS"
@$(call TF_LOCAL,local-bpa-import -state "$(call TF_LOCAL_BPA_STATE,$(1))")
@$(call TF_LOCAL,local-bpa-show -state "$(call TF_LOCAL_BPA_STATE,$(1))")
endef

# v1.0.0 で削除: #141
.PHONY: local-bpa-reimport-admin ## [所有者] admin の workload root の VPC BPA を、AWS 側が宣言の mode で update-complete であることを確かめてから state に取り込み直す（REGIONS=<region,...>）
local-bpa-reimport-admin:
	$(call TF_LOCAL_BPA_REIMPORT,admin)

# v1.0.0 で削除: #141
.PHONY: local-bpa-reimport-security ## [所有者] security の workload root の VPC BPA を、AWS 側が宣言の mode で update-complete であることを確かめてから state に取り込み直す（REGIONS=<region,...>）
local-bpa-reimport-security:
	$(call TF_LOCAL_BPA_REIMPORT,security)

# v1.0.0 で削除: #141
.PHONY: local-bpa-reimport-log-archive ## [所有者] log-archive の workload root の VPC BPA を、AWS 側が宣言の mode で update-complete であることを確かめてから state に取り込み直す（REGIONS=<region,...>）
local-bpa-reimport-log-archive:
	$(call TF_LOCAL_BPA_REIMPORT,log-archive)

# v1.0.0 で削除: #141
.PHONY: local-bpa-reimport-dev ## [所有者] dev の workload root の VPC BPA を、AWS 側が宣言の mode で update-complete であることを確かめてから state に取り込み直す（REGIONS=<region,...>）
local-bpa-reimport-dev:
	$(call TF_LOCAL_BPA_REIMPORT,dev)

# v1.0.0 で削除: #141
.PHONY: local-bpa-reimport-stg ## [所有者] stg の workload root の VPC BPA を、AWS 側が宣言の mode で update-complete であることを確かめてから state に取り込み直す（REGIONS=<region,...>）
local-bpa-reimport-stg:
	$(call TF_LOCAL_BPA_REIMPORT,stg)

# v1.0.0 で削除: #141
.PHONY: local-bpa-reimport-prd ## [所有者] prd の workload root の VPC BPA を、AWS 側が宣言の mode で update-complete であることを確かめてから state に取り込み直す（REGIONS=<region,...>）
local-bpa-reimport-prd:
	$(call TF_LOCAL_BPA_REIMPORT,prd)
