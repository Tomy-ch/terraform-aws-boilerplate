## CI が Terraform を動かす入口（.github/workflows/deploy-gate.yaml と terraform-plan.yaml・terraform-plan-<env>.yaml の plan と、
## terraform-apply.yaml・terraform-apply-<env>.yaml の apply と、terraform-drift.yaml の drift の検出）と、state に残った lock を
## 外す入口（terraform-unlock.yaml・terraform-unlock-<env>.yaml）と、lock を外さずに残す入口（terraform-lock-hold.yaml・
## terraform-lock-hold-<env>.yaml）。<env> はメンバーアカウントの identity root と workload root の env。加えて、検証の器の env で
## use case の実環境テストの複製を作り、照らし、消す検証の入口（ci-test-<env>-<use-case>。ADR-0401 決定14、ADR-0602 決定13）と、
## 期待残存の照合が余剰とした複製を消す掃除の入口（ci-cleanup-<env>-<use-case>。ADR-0401 決定16、ADR-0602 決定13）
##
## ここは scripts/tf-local と、検証の入口では scripts/replica-test の段を、掃除の入口では scripts/replica-test の照合と
## scripts/sandbox-cleanup の段を起動する順序だけを持つ。段は1回の起動で1つの目的の道具だけを固定の引数で起動し、
## 値の算出と判定を持ち、段の間の値は CI_STATE のファイルで運ぶ（ADR-0702 決定3・24）。資格情報は ci-credentials が
## OIDC の token で role を1回だけ assume し、使い捨てのランナーの ~/.aws の profile に置く。後の段は AWS_* を外した
## 環境で、その profile だけを使う。plan と apply には、入口の CI_POLICY_NAMESPACES の Policy を掛ける。
## 公開されるログに terraform の出力を出さない。全文は plan と apply の出力の Bucket に置き、ログと job summary に出す値は
## 許可の文法に当たるものに限る（ADR-0602 決定13、.github/workflows/README.md）。
##
## 入力は環境変数で受ける。CI_ACCOUNT_ID（environment の secret）と CI_PR（Pull Request の番号）と CI_NEEDS（drift の報告の
## job が受ける needs の JSON）は workflow が渡し、
## GITHUB_RUN_ID・GITHUB_RUN_ATTEMPT・RUNNER_TEMP・GITHUB_STEP_SUMMARY・GITHUB_OUTPUT と OIDC の要求先は
## GitHub Actions が渡す。

CI_PLAN_DIR ?= $(if $(RUNNER_TEMP),$(RUNNER_TEMP),tmp)/ci-plan
# drift の報告の入力（開いている issue の一覧。workflow の step が gh で書く）と、issue の本文の置き場。
CI_DRIFT_ISSUES ?= $(if $(RUNNER_TEMP),$(RUNNER_TEMP),tmp)/drift-issues.json
CI_DRIFT_BODY ?= $(CI_PLAN_DIR)/drift-report.md
CI_ROLE ?= plan
# $(1)=env $(2)=役割。role 名と同じ形にする（tf-local ci-credentials が置く profile の名前）。
CI_PROFILE = $(TF_LOCAL_PROJECT)-$(1)-ci-$(2)

# root ごとに plan に掛ける Policy の名前空間。plan と apply の入口が同じ一覧を使う。
POLICY_NAMESPACES_ADMIN_IDENTITY := plan.stateful_protection plan.kms_key_policy plan.resource_policy_exclusive plan.s3_bucket_namespace plan.state_backend_write_deny
POLICY_NAMESPACES_ADMIN_WORKLOAD := plan.stateful_protection plan.s3_bucket_namespace
POLICY_NAMESPACES_SECURITY_IDENTITY := plan.stateful_protection plan.kms_key_policy plan.resource_policy_exclusive plan.s3_bucket_namespace plan.state_backend_write_deny
POLICY_NAMESPACES_SECURITY_WORKLOAD := plan.stateful_protection plan.s3_bucket_namespace plan.security_tooling plan.security_tooling_trail plan.security_tooling_alarms plan.security_tooling_notification plan.metric_alarm_actions plan.workload_role_boundary
POLICY_NAMESPACES_LOG_ARCHIVE_IDENTITY := plan.stateful_protection plan.kms_key_policy plan.resource_policy_exclusive plan.s3_bucket_namespace plan.state_backend_write_deny
POLICY_NAMESPACES_LOG_ARCHIVE_WORKLOAD := plan.stateful_protection plan.s3_bucket_namespace plan.kms_key_policy plan.resource_policy_exclusive plan.audit_evidence plan.metric_alarm_actions plan.log_group
POLICY_NAMESPACES_DEV_IDENTITY := plan.stateful_protection plan.kms_key_policy plan.resource_policy_exclusive plan.s3_bucket_namespace plan.state_backend_write_deny
POLICY_NAMESPACES_DEV_WORKLOAD := plan.stateful_protection plan.s3_bucket_namespace plan.kms_key_policy plan.resource_policy_exclusive
POLICY_NAMESPACES_STG_IDENTITY := plan.stateful_protection plan.kms_key_policy plan.resource_policy_exclusive plan.s3_bucket_namespace plan.state_backend_write_deny
POLICY_NAMESPACES_STG_WORKLOAD := plan.stateful_protection plan.s3_bucket_namespace plan.kms_key_policy plan.resource_policy_exclusive
POLICY_NAMESPACES_PRD_IDENTITY := plan.stateful_protection plan.kms_key_policy plan.resource_policy_exclusive plan.s3_bucket_namespace plan.state_backend_write_deny
POLICY_NAMESPACES_PRD_WORKLOAD := plan.stateful_protection plan.s3_bucket_namespace plan.kms_key_policy plan.resource_policy_exclusive
POLICY_NAMESPACES_SANDBOX_IDENTITY := plan.stateful_protection plan.kms_key_policy plan.resource_policy_exclusive plan.s3_bucket_namespace plan.state_backend_write_deny
POLICY_NAMESPACES_SANDBOX_WORKLOAD := plan.stateful_protection plan.s3_bucket_namespace

# 段の state のファイル。root の名前（$(1)-$(2)）は、decl.json の allow の鍵と同じになる。$(1)=env $(2)=root
CI_STATE = $(CI_PLAN_DIR)/$(1)-$(2).json

# plan と apply の入口の段（tf-local の ci-*）。prepare と init が落ちればそこで止まる。それより後の段は `-` で続け、
# 前の段の失敗を state で知って何もしない。upload は必ず走り、finish が state の判定で落とす。
# CI_AFTER_POLICY は、Policy の後に足す段の macro の名前の並び（入口の target が与える。空なら足さない）。
# $(1)=plan|apply $(2)=env $(3)=root
define CI_STEPS_PLAN
@mkdir -p "$(CI_PLAN_DIR)"
-@$(call TF_LOCAL,plan-header) > "$(CI_PLAN_DIR)/$(2)-$(3).header"
@$(call TF_LOCAL,ci-prepare -mode $(1) -project $(TF_LOCAL_PROJECT) -env $(2) -root $(3) -profile $(TF_LOCAL_PROFILE) -base $(TF_BASE) -header "$(CI_PLAN_DIR)/$(2)-$(3).header" -state "$(call CI_STATE,$(2),$(3))")
@$(call TF_LOCAL,ci-init -state "$(call CI_STATE,$(2),$(3))")
-@$(call TF_LOCAL,ci-plan -state "$(call CI_STATE,$(2),$(3))")
-@$(call TF_LOCAL,ci-policy -state "$(call CI_STATE,$(2),$(3))" -work tmp/ci-policy -policy $(POLICY_PLAN_DIR) -decl $(POLICY_PLAN_DECL) -layer $(POLICY_LAYER_DECL) $(foreach ns,$(CI_POLICY_NAMESPACES),-namespace $(ns)))$(foreach m,$(CI_AFTER_POLICY),$(call $(m),$(2),$(3)))
endef

# $(1)=env $(2)=root。CI の role の権限を評価する段（tf-local の ci-permissions）。段が要るかは prepare が入口の値から
# 決めて state に残し、finish がそれで落とす。bootstrap-check を build できなければ、ci-permissions の段が失敗として残る。
# 先頭の空行は、Policy の段の行の後に改行を置くためのもの。
define CI_PERMISSIONS

-@$(call BUILD_SCRIPT_HOST,bootstrap-check)
-@$(call TF_LOCAL,ci-permissions -state "$(call CI_STATE,$(1),$(2))" -work tmp/ci-permissions -decl $(POLICY_PLAN_DECL))
endef

# $(1)=env $(2)=root。立ち上げを閉じる順序の段（tf-local の ci-bootstrap-close。ADR-0604 決定6）。木の
# 管理アカウントの identity root の removed block に、メンバーの plan と、手放す env のメンバーの plan が gate に数えられる
# ことを照らし、管理アカウントの plan では取り込みの書き漏れ、メンバーの plan では取り込みの前の作成と削除も見る。
# identity root の plan の入口と、メンバーの identity root の apply の入口が持つ。段が要るかは prepare が入口の値から
# 決めて state に残し、apply はその段を通った plan だけを当て、finish がそれで落とす。
define CI_BOOTSTRAP_CLOSE

-@$(call TF_LOCAL,ci-bootstrap-close -state "$(call CI_STATE,$(1),$(2))")
endef

define CI_STEPS_FINISH
-@$(call TF_LOCAL,ci-upload -state "$(call CI_STATE,$(1),$(2))")
@$(call TF_LOCAL,ci-finish -state "$(call CI_STATE,$(1),$(2))")
endef

# $(1)=env $(2)=root。plan は lock を取らず、全文を plan の出力の Bucket に置く。
define CI_PLAN
$(call CI_STEPS_PLAN,plan,$(1),$(2))
$(call CI_STEPS_FINISH,$(1),$(2))
endef

# $(1)=env $(2)=root。apply する commit で plan し直し、Policy を通った plan だけを apply する（ADR-0601 決定6、
# ADR-0604 決定11）。変更の無い plan も apply し、経路と lock の取得を毎回同じにする。
define CI_APPLY
$(call CI_STEPS_PLAN,apply,$(1),$(2))
-@$(call TF_LOCAL,ci-apply -state "$(call CI_STATE,$(1),$(2))")
$(call CI_STEPS_FINISH,$(1),$(2))
endef

# $(1)=env $(2)=root。drift の検出（ADR-0601 決定12）。ci-drift-lock を ci-plan の前と後に置き、lock file が在れば apply と
# 重なったとして判定しない。lock と Policy を使わない理由は .github/workflows/README.md の「drift の job」。
define CI_DRIFT
@mkdir -p "$(CI_PLAN_DIR)"
-@$(call TF_LOCAL,plan-header) > "$(CI_PLAN_DIR)/$(1)-$(2).header"
@$(call TF_LOCAL,ci-prepare -mode drift -project $(TF_LOCAL_PROJECT) -env $(1) -root $(2) -profile $(TF_LOCAL_PROFILE) -base $(TF_BASE) -header "$(CI_PLAN_DIR)/$(1)-$(2).header" -state "$(call CI_STATE,$(1),$(2))")
@$(call TF_LOCAL,ci-init -state "$(call CI_STATE,$(1),$(2))")
-@$(call TF_LOCAL,ci-drift-lock -at before -state "$(call CI_STATE,$(1),$(2))")
-@$(call TF_LOCAL,ci-plan -state "$(call CI_STATE,$(1),$(2))")
-@$(call TF_LOCAL,ci-drift-lock -at after -state "$(call CI_STATE,$(1),$(2))")
-@$(call TF_LOCAL,ci-drift -state "$(call CI_STATE,$(1),$(2))")
$(call CI_STEPS_FINISH,$(1),$(2))
endef

# $(1)=env $(2)=root。apply の job の timeout を超えて残った lock だけを、読んだ版の ETag を条件に消す。
# terraform は呼ばない。
define CI_UNLOCK
@$(call TF_LOCAL,ci-unlock -project $(TF_LOCAL_PROJECT) -env $(1) -root $(2) -profile $(TF_LOCAL_PROFILE) -base $(TF_BASE))
endef

# 検証の入口の作業の置き場（replica-test の -work。絶対パス）。$(1)=env $(2)=use case
CI_TEST_WORK = $(abspath $(CI_PLAN_DIR)/test-$(1)-$(2))
CI_TEST_DECL = scripts/replica-test/expected/$(1).json

# $(1)=env $(2)=use case。state-backend の検証の中身（scripts/replica-probe-state-backend）の段。検証の入口の本体が、drift と destroy の
# 間で呼ぶ。段の名前は、宣言（scripts/replica-test/expected/<use case>.json）の probes と同じ字面で、同じ順に書く。
# usecase を足すときは、同じ形の CI_TEST_PROBES_<use case> と、binary（scripts/replica-probe-<use case>）を足す。段の行と宣言の probes の
# 一致は make replica-decl-check が見る（1行に段を1つだけ呼び、$$common に flag・"$$run" と "$$region"・make の変数・abspath・字面の語だけを続け、
# 失敗を `|| true;` で受ける形のほかは読めない行にする）。binary が無ければ、検証の入口の本体はビルドで止まる。
# 消した後の状態を見る段は、同じ形の CI_TEST_POST_PROBES_<use case> に置く。持たない usecase は define を置かない（make は定義の無い名前を
# 空に展開する）。
define CI_TEST_PROBES_state-backend
$$pb backend-write $$common -fixture $(abspath usecases/$(2)/tests/integration/backend-write) || true; \
	$$pb e2e $$common -region "$$region" || true; \
	$$pb deny $$common -region "$$region" -resident $(TF_LOCAL_PROJECT) || true;
endef

# $(1)=env $(2)=use case。audit-evidence の検証の中身（scripts/replica-probe-audit-evidence）の段。
define CI_TEST_PROBES_audit-evidence
$$pb retention $$common -region "$$region" || true; \
	$$pb delivery $$common -region "$$region" || true; \
	$$pb deny $$common -region "$$region" -resident $(TF_LOCAL_PROJECT) || true;
endef

# $(2)=use case。oob-plan と oob-restore は、複製を作った fixture を、driver の apply が置いた state と TF_DATA_DIR で plan し直す。
define CI_TEST_PROBES_private-aws-access
$$pb endpoints $$common -region "$$region" || true; \
	$$pb policy $$common -region "$$region" || true; \
	$$pb alarm $$common -region "$$region" || true; \
	$$pb deny $$common -region "$$region" -resident $(TF_LOCAL_PROJECT) || true; \
	$$pb oob-inject $$common -region "$$region" || true; \
	$$pb oob-plan $$common -fixture $(abspath usecases/$(2)/tests/integration/replica) || true; \
	$$pb oob-restore $$common -fixture $(abspath usecases/$(2)/tests/integration/replica) || true; \
	$$pb oob-verify $$common -region "$$region" || true;
endef

# $(1)=env $(2)=use case。project は前の run の段の結果を置き直し、落ちれば何も作らずに止める。apply 以降はどの段が落ちても destroy と residue まで走らせ、
# 段ごとの終了コード（各段が作業の置き場へ書く）の判定は verdict が持つ。
# 段は AWS_* を外した環境で、入口の profile だけを使う（ADR-0702 決定24・26）。
# 本文は make replica-decl-check が字面ごと照らす。変えるときは scripts/replica-test の recipeBody も同じ字面に変える。この define の名前は、
# 定義の1行と入口の呼び出しのほかに書かない（本文の外では、コメントを含め、`$(call CI_TEST,` のほかの形で書くと、同じ検査が落とす）。
# 検証の role の ARN は、profile の名前が role の名前と同じであることから組む（tf-local ci-credentials と同じ形）。
define CI_TEST
@mkdir -p "$(call CI_TEST_WORK,$(1),$(2))"
@$(call BUILD_SCRIPT_HOST,replica-test)
@$(call BUILD_SCRIPT_HOST,replica-probe-$(2))
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/$(1)")); \
	run=$$(./$(SCRIPT_BIN)/replica-test project -decl "$(call CI_TEST_DECL,$(2))" -work "$(call CI_TEST_WORK,$(1),$(2))"); \
	rt="env $$unset_env AWS_PROFILE=$(TF_LOCAL_PROFILE) AWS_EC2_METADATA_DISABLED=true ./$(SCRIPT_BIN)/replica-test"; \
	pb="env $$unset_env AWS_PROFILE=$(TF_LOCAL_PROFILE) AWS_EC2_METADATA_DISABLED=true ./$(SCRIPT_BIN)/replica-probe-$(2)"; \
	common="-decl $(call CI_TEST_DECL,$(2)) -run $$run -work $(call CI_TEST_WORK,$(1),$(2))"; \
	fixture="-fixture $(abspath usecases/$(2)/tests/integration/replica)"; \
	role="-role-arn arn:aws:iam::$$CI_ACCOUNT_ID:role/$(TF_LOCAL_PROFILE)"; \
	$$rt apply $$common -region "$$region" $$fixture -lock $(abspath usecases/$(2)/reference/.terraform.lock.hcl) $$role || true; \
	$$rt present $$common -region "$$region" || true; \
	$$rt drift $$common -region "$$region" $$fixture $$role || true; \
	$(call CI_TEST_PROBES_$(2),$(1),$(2)) \
	$$rt destroy $$common -region "$$region" $$fixture $$role -expect not-empty || true; \
	$$rt empty-versions $$common -region "$$region" || true; \
	$$rt destroy $$common -region "$$region" $$fixture $$role -expect clean || true; \
	$(call CI_TEST_POST_PROBES_$(2),$(1),$(2)) \
	$$rt residue $$common -region "$$region" || true; \
	./$(SCRIPT_BIN)/replica-test verdict -decl "$(call CI_TEST_DECL,$(2))" -work $(call CI_TEST_WORK,$(1),$(2))
endef

# 掃除の入口の作業の置き場（replica-test leftovers・postcheck と sandbox-cleanup の -work。絶対パス）。検証の入口の置き場とは分ける。
# $(1)=env $(2)=use case
CI_CLEANUP_WORK = $(abspath $(CI_PLAN_DIR)/cleanup-$(1)-$(2))

# $(1)=env $(2)=use case。段の順序と判定は .github/workflows/README.md の「掃除」。どの段が落ちても verdict まで走らせ、
# 段を起動してよいかは各段が入口で前の段の結果を読んで決める。
# 段は AWS_* を外した環境で、入口の profile だけを使う（ADR-0702 決定24・26）。期待するアカウントは environment の secret。
define CI_CLEANUP
@mkdir -p "$(call CI_CLEANUP_WORK,$(1),$(2))"
@$(call BUILD_SCRIPT_HOST,replica-test)
@$(call BUILD_SCRIPT_HOST,sandbox-cleanup)
@set -eu; unset_env=$$($(call TF_LOCAL,env-unset)); region=$$($(call TF_LOCAL,region "$(TF_BASE)/env/$(1)")); \
	work="$(call CI_CLEANUP_WORK,$(1),$(2))"; \
	rt="env $$unset_env AWS_PROFILE=$(TF_LOCAL_PROFILE) AWS_EC2_METADATA_DISABLED=true ./$(SCRIPT_BIN)/replica-test"; \
	sc="env $$unset_env AWS_EC2_METADATA_DISABLED=true ./$(SCRIPT_BIN)/sandbox-cleanup"; \
	$$rt leftovers -decl $(call CI_TEST_DECL,$(2)) -region "$$region" -work "$$work" || true; \
	$$sc guard -region "$$region" -profile $(TF_LOCAL_PROFILE) -work "$$work" -project $(TF_LOCAL_PROJECT) -expected-account "$$CI_ACCOUNT_ID" || true; \
	$$sc nuke -mode dry-run -profile $(TF_LOCAL_PROFILE) -work "$$work" -aws-nuke aws-nuke || true; \
	$$sc nuke -mode remove -profile $(TF_LOCAL_PROFILE) -work "$$work" -aws-nuke aws-nuke || true; \
	$$sc schedule-keys -profile $(TF_LOCAL_PROFILE) -work "$$work" || true; \
	$$rt postcheck -decl $(call CI_TEST_DECL,$(2)) -region "$$region" -work "$$work" || true; \
	./$(SCRIPT_BIN)/sandbox-cleanup verdict -work "$$work"
endef

# $(1)=env $(2)=root。lock の解除を障害の前に試すために、apply の role で root の lock を取り、外さずに残す
# （ADR-0604 決定8）。どの段が落ちても、そこで止まる。
define CI_HOLD
@mkdir -p "$(CI_PLAN_DIR)"
-@$(call TF_LOCAL,plan-header) > "$(CI_PLAN_DIR)/$(1)-$(2).header"
@$(call TF_LOCAL,ci-prepare -mode hold -project $(TF_LOCAL_PROJECT) -env $(1) -root $(2) -profile $(TF_LOCAL_PROFILE) -base $(TF_BASE) -header "$(CI_PLAN_DIR)/$(1)-$(2).header" -state "$(call CI_STATE,$(1),$(2))")
@$(call TF_LOCAL,ci-init -state "$(call CI_STATE,$(1),$(2))")
@$(call TF_LOCAL,ci-hold-absent -state "$(call CI_STATE,$(1),$(2))")
@$(call TF_LOCAL,ci-hold-plan -state "$(call CI_STATE,$(1),$(2))")
@$(call TF_LOCAL,ci-hold-verify -state "$(call CI_STATE,$(1),$(2))")
endef

.PHONY: ci-aws-credentials ## [CI] OIDC で CI_ENV の CI_ROLE の role を assume し、profile に資格情報を置く
ci-aws-credentials:
	@$(if $(CI_ENV),,$(error CI_ENV が空です))$(call TF_LOCAL,ci-credentials -project $(TF_LOCAL_PROJECT) -env $(CI_ENV) -role $(CI_ROLE) -base $(TF_BASE) -work tmp/ci-assume)

.PHONY: ci-assume-denied ## [CI] CI_ENV の plan の job の OIDC token で、pull_request で起動しない種別の role の assume がすべて拒否されることを確かめる
ci-assume-denied:
	@$(if $(CI_ENV),,$(error CI_ENV が空です))$(call TF_LOCAL,ci-assume-denied -project $(TF_LOCAL_PROJECT) -env $(CI_ENV) -base $(TF_BASE) -work tmp/ci-assume)

.PHONY: ci-target-drift ## [CI] CI_ENV のデプロイブランチの先頭の commit と、その木が drift の入口を持つか（昇格の済み）を GITHUB_OUTPUT に書く
ci-target-drift:
	@$(if $(CI_ENV),,$(error CI_ENV が空です))$(call TF_LOCAL,ci-drift-target -env $(CI_ENV))

.PHONY: ci-report-drift ## [CI] drift の job の結果（CI_NEEDS）と開いている issue から、issue の本文・開閉・通知を決める
ci-report-drift:
	@$(call TF_LOCAL,ci-drift-report -issues "$(CI_DRIFT_ISSUES)" -body "$(CI_DRIFT_BODY)")

.PHONY: ci-plan-admin-identity ## [CI] 管理アカウントの identity root を plan し、全文を plan の出力の Bucket に置く
ci-plan-admin-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_ADMIN_IDENTITY)
ci-plan-admin-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,plan)
ci-plan-admin-identity: CI_AFTER_POLICY := CI_PERMISSIONS CI_BOOTSTRAP_CLOSE
ci-plan-admin-identity:
	@$(call CI_PLAN,admin,identity)

.PHONY: ci-apply-admin-identity ## [CI] 管理アカウントの identity root を plan し直し、Policy を通った plan を apply する
ci-apply-admin-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_ADMIN_IDENTITY)
ci-apply-admin-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,apply-identity)
ci-apply-admin-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-apply-admin-identity:
	@$(call CI_APPLY,admin,identity)

.PHONY: ci-unlock-admin-identity ## [CI] 管理アカウントの identity root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-admin-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,unlock-identity)
ci-unlock-admin-identity:
	@$(call CI_UNLOCK,admin,identity)

.PHONY: ci-hold-admin-identity ## [CI] 管理アカウントの identity root の state に lock を取り、外さずに残す（bootstrap 段5 の lock の解除の試行）
ci-hold-admin-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,apply-identity)
ci-hold-admin-identity:
	@$(call CI_HOLD,admin,identity)

.PHONY: ci-plan-admin-workload ## [CI] 管理アカウントの workload root を plan し、全文を plan の出力の Bucket に置く
ci-plan-admin-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_ADMIN_WORKLOAD)
ci-plan-admin-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,plan)
ci-plan-admin-workload:
	@$(call CI_PLAN,admin,workload)

.PHONY: ci-apply-admin-workload ## [CI] 管理アカウントの workload root を plan し直し、Policy を通った plan を apply する
ci-apply-admin-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_ADMIN_WORKLOAD)
ci-apply-admin-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,apply)
ci-apply-admin-workload:
	@$(call CI_APPLY,admin,workload)

.PHONY: ci-unlock-admin-workload ## [CI] 管理アカウントの workload root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-admin-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,unlock)
ci-unlock-admin-workload:
	@$(call CI_UNLOCK,admin,workload)

.PHONY: ci-hold-admin-workload ## [CI] 管理アカウントの workload root の state に lock を取り、外さずに残す（bootstrap 段5 の lock の解除の試行）
ci-hold-admin-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,apply)
ci-hold-admin-workload:
	@$(call CI_HOLD,admin,workload)

.PHONY: ci-drift-admin-identity ## [CI] 管理アカウントの identity root をデプロイブランチの木で plan し、drift を判定する
ci-drift-admin-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,plan)
ci-drift-admin-identity:
	@$(call CI_DRIFT,admin,identity)

.PHONY: ci-drift-admin-workload ## [CI] 管理アカウントの workload root をデプロイブランチの木で plan し、drift を判定する
ci-drift-admin-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,admin,plan)
ci-drift-admin-workload:
	@$(call CI_DRIFT,admin,workload)

.PHONY: ci-plan-security-identity ## [CI] security アカウントの identity root を plan し、全文を plan の出力の Bucket に置く
ci-plan-security-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_SECURITY_IDENTITY)
ci-plan-security-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,plan)
ci-plan-security-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-plan-security-identity:
	@$(call CI_PLAN,security,identity)

.PHONY: ci-apply-security-identity ## [CI] security アカウントの identity root を plan し直し、Policy を通った plan を apply する
ci-apply-security-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_SECURITY_IDENTITY)
ci-apply-security-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,apply-identity)
ci-apply-security-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-apply-security-identity:
	@$(call CI_APPLY,security,identity)

.PHONY: ci-unlock-security-identity ## [CI] security アカウントの identity root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-security-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,unlock-identity)
ci-unlock-security-identity:
	@$(call CI_UNLOCK,security,identity)

.PHONY: ci-hold-security-identity ## [CI] security アカウントの identity root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-security-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,apply-identity)
ci-hold-security-identity:
	@$(call CI_HOLD,security,identity)

.PHONY: ci-drift-security-identity ## [CI] security アカウントの identity root をデプロイブランチの木で plan し、drift を判定する
ci-drift-security-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,plan)
ci-drift-security-identity:
	@$(call CI_DRIFT,security,identity)

.PHONY: ci-plan-security-workload ## [CI] security アカウントの workload root を plan し、全文を plan の出力の Bucket に置く
ci-plan-security-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_SECURITY_WORKLOAD)
ci-plan-security-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,plan)
ci-plan-security-workload:
	@$(call CI_PLAN,security,workload)

.PHONY: ci-apply-security-workload ## [CI] security アカウントの workload root を plan し直し、Policy を通った plan を apply する
ci-apply-security-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_SECURITY_WORKLOAD)
ci-apply-security-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,apply)
ci-apply-security-workload:
	@$(call CI_APPLY,security,workload)

.PHONY: ci-unlock-security-workload ## [CI] security アカウントの workload root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-security-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,unlock)
ci-unlock-security-workload:
	@$(call CI_UNLOCK,security,workload)

.PHONY: ci-hold-security-workload ## [CI] security アカウントの workload root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-security-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,apply)
ci-hold-security-workload:
	@$(call CI_HOLD,security,workload)

.PHONY: ci-drift-security-workload ## [CI] security アカウントの workload root をデプロイブランチの木で plan し、drift を判定する
ci-drift-security-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,security,plan)
ci-drift-security-workload:
	@$(call CI_DRIFT,security,workload)

.PHONY: ci-plan-log-archive-identity ## [CI] log-archive アカウントの identity root を plan し、全文を plan の出力の Bucket に置く
ci-plan-log-archive-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_LOG_ARCHIVE_IDENTITY)
ci-plan-log-archive-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,plan)
ci-plan-log-archive-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-plan-log-archive-identity:
	@$(call CI_PLAN,log-archive,identity)

.PHONY: ci-apply-log-archive-identity ## [CI] log-archive アカウントの identity root を plan し直し、Policy を通った plan を apply する
ci-apply-log-archive-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_LOG_ARCHIVE_IDENTITY)
ci-apply-log-archive-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,apply-identity)
ci-apply-log-archive-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-apply-log-archive-identity:
	@$(call CI_APPLY,log-archive,identity)

.PHONY: ci-unlock-log-archive-identity ## [CI] log-archive アカウントの identity root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-log-archive-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,unlock-identity)
ci-unlock-log-archive-identity:
	@$(call CI_UNLOCK,log-archive,identity)

.PHONY: ci-hold-log-archive-identity ## [CI] log-archive アカウントの identity root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-log-archive-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,apply-identity)
ci-hold-log-archive-identity:
	@$(call CI_HOLD,log-archive,identity)

.PHONY: ci-drift-log-archive-identity ## [CI] log-archive アカウントの identity root をデプロイブランチの木で plan し、drift を判定する
ci-drift-log-archive-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,plan)
ci-drift-log-archive-identity:
	@$(call CI_DRIFT,log-archive,identity)

.PHONY: ci-plan-log-archive-workload ## [CI] log-archive アカウントの workload root を plan し、全文を plan の出力の Bucket に置く
ci-plan-log-archive-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_LOG_ARCHIVE_WORKLOAD)
ci-plan-log-archive-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,plan)
ci-plan-log-archive-workload:
	@$(call CI_PLAN,log-archive,workload)

.PHONY: ci-apply-log-archive-workload ## [CI] log-archive アカウントの workload root を plan し直し、Policy を通った plan を apply する
ci-apply-log-archive-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_LOG_ARCHIVE_WORKLOAD)
ci-apply-log-archive-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,apply)
ci-apply-log-archive-workload:
	@$(call CI_APPLY,log-archive,workload)

.PHONY: ci-unlock-log-archive-workload ## [CI] log-archive アカウントの workload root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-log-archive-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,unlock)
ci-unlock-log-archive-workload:
	@$(call CI_UNLOCK,log-archive,workload)

.PHONY: ci-hold-log-archive-workload ## [CI] log-archive アカウントの workload root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-log-archive-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,apply)
ci-hold-log-archive-workload:
	@$(call CI_HOLD,log-archive,workload)

.PHONY: ci-drift-log-archive-workload ## [CI] log-archive アカウントの workload root をデプロイブランチの木で plan し、drift を判定する
ci-drift-log-archive-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,log-archive,plan)
ci-drift-log-archive-workload:
	@$(call CI_DRIFT,log-archive,workload)

.PHONY: ci-plan-dev-identity ## [CI] dev アカウントの identity root を plan し、全文を plan の出力の Bucket に置く
ci-plan-dev-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_DEV_IDENTITY)
ci-plan-dev-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,plan)
ci-plan-dev-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-plan-dev-identity:
	@$(call CI_PLAN,dev,identity)

.PHONY: ci-apply-dev-identity ## [CI] dev アカウントの identity root を plan し直し、Policy を通った plan を apply する
ci-apply-dev-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_DEV_IDENTITY)
ci-apply-dev-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,apply-identity)
ci-apply-dev-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-apply-dev-identity:
	@$(call CI_APPLY,dev,identity)

.PHONY: ci-unlock-dev-identity ## [CI] dev アカウントの identity root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-dev-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,unlock-identity)
ci-unlock-dev-identity:
	@$(call CI_UNLOCK,dev,identity)

.PHONY: ci-hold-dev-identity ## [CI] dev アカウントの identity root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-dev-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,apply-identity)
ci-hold-dev-identity:
	@$(call CI_HOLD,dev,identity)

.PHONY: ci-drift-dev-identity ## [CI] dev アカウントの identity root をデプロイブランチの木で plan し、drift を判定する
ci-drift-dev-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,plan)
ci-drift-dev-identity:
	@$(call CI_DRIFT,dev,identity)

.PHONY: ci-plan-dev-workload ## [CI] dev アカウントの workload root を plan し、全文を plan の出力の Bucket に置く
ci-plan-dev-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_DEV_WORKLOAD)
ci-plan-dev-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,plan)
ci-plan-dev-workload:
	@$(call CI_PLAN,dev,workload)

.PHONY: ci-apply-dev-workload ## [CI] dev アカウントの workload root を plan し直し、Policy を通った plan を apply する
ci-apply-dev-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_DEV_WORKLOAD)
ci-apply-dev-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,apply)
ci-apply-dev-workload:
	@$(call CI_APPLY,dev,workload)

.PHONY: ci-unlock-dev-workload ## [CI] dev アカウントの workload root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-dev-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,unlock)
ci-unlock-dev-workload:
	@$(call CI_UNLOCK,dev,workload)

.PHONY: ci-hold-dev-workload ## [CI] dev アカウントの workload root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-dev-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,apply)
ci-hold-dev-workload:
	@$(call CI_HOLD,dev,workload)

.PHONY: ci-drift-dev-workload ## [CI] dev アカウントの workload root をデプロイブランチの木で plan し、drift を判定する
ci-drift-dev-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,dev,plan)
ci-drift-dev-workload:
	@$(call CI_DRIFT,dev,workload)

.PHONY: ci-plan-stg-identity ## [CI] stg アカウントの identity root を plan し、全文を plan の出力の Bucket に置く
ci-plan-stg-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_STG_IDENTITY)
ci-plan-stg-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,plan)
ci-plan-stg-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-plan-stg-identity:
	@$(call CI_PLAN,stg,identity)

.PHONY: ci-apply-stg-identity ## [CI] stg アカウントの identity root を plan し直し、Policy を通った plan を apply する
ci-apply-stg-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_STG_IDENTITY)
ci-apply-stg-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,apply-identity)
ci-apply-stg-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-apply-stg-identity:
	@$(call CI_APPLY,stg,identity)

.PHONY: ci-unlock-stg-identity ## [CI] stg アカウントの identity root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-stg-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,unlock-identity)
ci-unlock-stg-identity:
	@$(call CI_UNLOCK,stg,identity)

.PHONY: ci-hold-stg-identity ## [CI] stg アカウントの identity root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-stg-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,apply-identity)
ci-hold-stg-identity:
	@$(call CI_HOLD,stg,identity)

.PHONY: ci-drift-stg-identity ## [CI] stg アカウントの identity root をデプロイブランチの木で plan し、drift を判定する
ci-drift-stg-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,plan)
ci-drift-stg-identity:
	@$(call CI_DRIFT,stg,identity)

.PHONY: ci-plan-stg-workload ## [CI] stg アカウントの workload root を plan し、全文を plan の出力の Bucket に置く
ci-plan-stg-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_STG_WORKLOAD)
ci-plan-stg-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,plan)
ci-plan-stg-workload:
	@$(call CI_PLAN,stg,workload)

.PHONY: ci-apply-stg-workload ## [CI] stg アカウントの workload root を plan し直し、Policy を通った plan を apply する
ci-apply-stg-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_STG_WORKLOAD)
ci-apply-stg-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,apply)
ci-apply-stg-workload:
	@$(call CI_APPLY,stg,workload)

.PHONY: ci-unlock-stg-workload ## [CI] stg アカウントの workload root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-stg-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,unlock)
ci-unlock-stg-workload:
	@$(call CI_UNLOCK,stg,workload)

.PHONY: ci-hold-stg-workload ## [CI] stg アカウントの workload root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-stg-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,apply)
ci-hold-stg-workload:
	@$(call CI_HOLD,stg,workload)

.PHONY: ci-drift-stg-workload ## [CI] stg アカウントの workload root をデプロイブランチの木で plan し、drift を判定する
ci-drift-stg-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,stg,plan)
ci-drift-stg-workload:
	@$(call CI_DRIFT,stg,workload)

.PHONY: ci-plan-prd-identity ## [CI] prd アカウントの identity root を plan し、全文を plan の出力の Bucket に置く
ci-plan-prd-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_PRD_IDENTITY)
ci-plan-prd-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,plan)
ci-plan-prd-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-plan-prd-identity:
	@$(call CI_PLAN,prd,identity)

.PHONY: ci-apply-prd-identity ## [CI] prd アカウントの identity root を plan し直し、Policy を通った plan を apply する
ci-apply-prd-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_PRD_IDENTITY)
ci-apply-prd-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,apply-identity)
ci-apply-prd-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-apply-prd-identity:
	@$(call CI_APPLY,prd,identity)

.PHONY: ci-unlock-prd-identity ## [CI] prd アカウントの identity root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-prd-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,unlock-identity)
ci-unlock-prd-identity:
	@$(call CI_UNLOCK,prd,identity)

.PHONY: ci-hold-prd-identity ## [CI] prd アカウントの identity root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-prd-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,apply-identity)
ci-hold-prd-identity:
	@$(call CI_HOLD,prd,identity)

.PHONY: ci-drift-prd-identity ## [CI] prd アカウントの identity root をデプロイブランチの木で plan し、drift を判定する
ci-drift-prd-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,plan)
ci-drift-prd-identity:
	@$(call CI_DRIFT,prd,identity)

.PHONY: ci-plan-prd-workload ## [CI] prd アカウントの workload root を plan し、全文を plan の出力の Bucket に置く
ci-plan-prd-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_PRD_WORKLOAD)
ci-plan-prd-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,plan)
ci-plan-prd-workload:
	@$(call CI_PLAN,prd,workload)

.PHONY: ci-apply-prd-workload ## [CI] prd アカウントの workload root を plan し直し、Policy を通った plan を apply する
ci-apply-prd-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_PRD_WORKLOAD)
ci-apply-prd-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,apply)
ci-apply-prd-workload:
	@$(call CI_APPLY,prd,workload)

.PHONY: ci-unlock-prd-workload ## [CI] prd アカウントの workload root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-prd-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,unlock)
ci-unlock-prd-workload:
	@$(call CI_UNLOCK,prd,workload)

.PHONY: ci-hold-prd-workload ## [CI] prd アカウントの workload root の state に lock を取り、外さずに残す（lock の解除の試行）
ci-hold-prd-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,apply)
ci-hold-prd-workload:
	@$(call CI_HOLD,prd,workload)

.PHONY: ci-drift-prd-workload ## [CI] prd アカウントの workload root をデプロイブランチの木で plan し、drift を判定する
ci-drift-prd-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,prd,plan)
ci-drift-prd-workload:
	@$(call CI_DRIFT,prd,workload)

# sandbox は Pull Request の plan と drift と lock を残す入口を持たない（ADR-0601 決定4、ADR-0604 決定8）。apply は
# デプロイブランチへの昇格の Pull Request の上で走る。
.PHONY: ci-apply-sandbox-identity ## [CI] sandbox アカウントの identity root を plan し直し、Policy を通った plan を apply する
ci-apply-sandbox-identity: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_SANDBOX_IDENTITY)
ci-apply-sandbox-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,sandbox,apply-identity)
ci-apply-sandbox-identity: CI_AFTER_POLICY := CI_BOOTSTRAP_CLOSE
ci-apply-sandbox-identity:
	@$(call CI_APPLY,sandbox,identity)

.PHONY: ci-unlock-sandbox-identity ## [CI] sandbox アカウントの identity root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-sandbox-identity: TF_LOCAL_PROFILE := $(call CI_PROFILE,sandbox,unlock-identity)
ci-unlock-sandbox-identity:
	@$(call CI_UNLOCK,sandbox,identity)

.PHONY: ci-apply-sandbox-workload ## [CI] sandbox アカウントの workload root を plan し直し、Policy を通った plan を apply する
ci-apply-sandbox-workload: CI_POLICY_NAMESPACES := $(POLICY_NAMESPACES_SANDBOX_WORKLOAD)
ci-apply-sandbox-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,sandbox,apply)
ci-apply-sandbox-workload:
	@$(call CI_APPLY,sandbox,workload)

.PHONY: ci-unlock-sandbox-workload ## [CI] sandbox アカウントの workload root の state に、apply の job の timeout を超えて残った lock を外す
ci-unlock-sandbox-workload: TF_LOCAL_PROFILE := $(call CI_PROFILE,sandbox,unlock)
ci-unlock-sandbox-workload:
	@$(call CI_UNLOCK,sandbox,workload)

# 検証の入口は検証の器の env にだけ置く（ADR-0602 決定13・14）。
.PHONY: ci-test-sandbox-state-backend ## [CI] sandbox アカウントで state-backend の実環境テストの複製を作り、照らし、消す
ci-test-sandbox-state-backend: TF_LOCAL_PROFILE := $(call CI_PROFILE,sandbox,integration)
ci-test-sandbox-state-backend:
	@$(call CI_TEST,sandbox,state-backend)

.PHONY: ci-test-sandbox-audit-evidence ## [CI] sandbox アカウントで audit-evidence の実環境テストの複製を作り、照らし、消す
ci-test-sandbox-audit-evidence: TF_LOCAL_PROFILE := $(call CI_PROFILE,sandbox,integration)
ci-test-sandbox-audit-evidence:
	@$(call CI_TEST,sandbox,audit-evidence)

.PHONY: ci-test-sandbox-private-aws-access ## [CI] sandbox アカウントで private-aws-access の実環境テストの複製を作り、照らし、消す
ci-test-sandbox-private-aws-access: TF_LOCAL_PROFILE := $(call CI_PROFILE,sandbox,integration)
ci-test-sandbox-private-aws-access:
	@$(call CI_TEST,sandbox,private-aws-access)

.PHONY: ci-test-sandbox-image-registry ## [CI] sandbox アカウントで image-registry の実環境テストの複製を作り、照らし、消す
ci-test-sandbox-image-registry: TF_LOCAL_PROFILE := $(call CI_PROFILE,sandbox,integration)
ci-test-sandbox-image-registry:
	@$(call CI_TEST,sandbox,image-registry)

.PHONY: ci-cleanup-sandbox-state-backend ## [CI] sandbox アカウントで、state-backend の期待残存の照合が余剰とした複製を aws-nuke の dry-run に照らしてから消し、鍵の削除を予約し、残りを照らし直す
ci-cleanup-sandbox-state-backend: TF_LOCAL_PROFILE := $(call CI_PROFILE,sandbox,cleanup)
ci-cleanup-sandbox-state-backend:
	@$(call CI_CLEANUP,sandbox,state-backend)
