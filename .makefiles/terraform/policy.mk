## Policy Test（ADR-0402、ADR-0501 決定4・8）
##
## 入力の作り方は conftest/plan/README.md の「入力」。terraform はホストで、opa と conftest はツールランナーで実行する。
## Rego の形の検査、opa と Conftest の内蔵の OPA の版の突き合わせ、Rego のテストの件数の突き合わせ、reference の
## root ごとの plan の取得と取り出しは scripts/tf-policy が、非推奨の書ける引数の取り出しは scripts/provider-schema が、
## 適用の結果の評価の数の突き合わせは tf-local policy-result が持つ。ここが持つのは段を起動する順だけである
## （ADR-0702 決定24・25）。opa と Conftest の終了コードは捨て、合否は結果を読む段が決める。
## Rego のテストは opa test で走らせる。conftest verify は、ケースごとの上限（OPA の既定の 5s）を選べない。
##
## init は gates.mk の tf-init を共有するので、tf-validate / tf-test と1回の make で一緒に呼ぶ。

POLICY_PLAN_DIR = conftest/plan
POLICY_PLAN_DECL = conftest/plan/decl.json
# ADR-0402 決定17 の引数の一部は、ADR-0102 決定18 の宣言（層の検査の宣言）から導く（conftest/plan/README.md の「入力」）。
POLICY_LAYER_DECL = conftest/hcl/layer/decl.json
CONFTEST_BIN ?= conftest
OPA_BIN ?= opa
# Rego のテストのケースごとの上限（opa test --timeout）。暴走した評価を、job の打ち切りより前に、どのテストかを
# 名指して落とすための値で、最も重いケースより1桁以上大きく置く（余裕は verify-result が出す遅いケースの時間で読む）。
# 上げても違反のテストが通るようにはならない。
POLICY_TEST_TIMEOUT = 60s
# opa と conftest はツールランナーの中で走り、リポジトリは /app に mount される。パスは相対で渡す。tf-policy plan の -out は
# リポジトリ直下の tmp/ の下に限るので、走査の基点（TF_BASE）とは切り離す。
TF_POLICY_INPUT = tmp/tf-policy
# canary は tf-policy plan が本走査の前に同じ起動の中で走らせる（ADR-0702 決定25）。実物の terraform・opa・Conftest・
# mock provider で段を通しで走らせ、terraform・opa・Conftest はホストの PATH のものを起動する。provider-schema は
# ビルドした置き場を PATH の先頭に置いて起動させる。aws の fixture は state-backend の reference の版の AWS Provider を使う。
TF_POLICY_CANARY_DIR = tmp/tf-policy-canary
TF_POLICY_CANARY_FLAGS = -canary-data "$(abspath $(TF_POLICY_CANARY_DIR))/data" -canary-work "$(TF_POLICY_CANARY_DIR)/work" \
	-policy $(POLICY_PLAN_DIR) -decl $(POLICY_PLAN_DECL) -layer $(POLICY_LAYER_DECL) -reference usecases/state-backend/reference

.PHONY: tf-policy ## Policy Test を実行（Rego のテストと、reference の plan への適用）
# Rego のテストは tf-init の結果を読まないので、init と並行に走らせる。単独で呼んだときは子の make を -j2 で起動する。
# ほかのゴールと一緒に呼ぶときは、tf-init を tf-validate・tf-test と1回で共有するため、親の make の依存のままにする。
ifeq ($(strip $(MAKECMDGOALS)),tf-policy)
tf-policy:
	@$(MAKE) --no-print-directory -j2 tf-policy-plan
else
tf-policy: tf-policy-plan
endif

.PHONY: policy-rego-prep
policy-rego-prep:
	@$(call RUN_SCRIPT,tf-policy,rego-check -policy $(POLICY_PLAN_DIR))
	@mkdir -p $(TF_POLICY_INPUT)
	-@$(GO_TOOL) $(CONFTEST_BIN) --version > $(TF_POLICY_INPUT)/conftest-version.txt
	-@$(GO_TOOL) $(OPA_BIN) version > $(TF_POLICY_INPUT)/opa-version.txt
	@$(call RUN_SCRIPT,tf-policy,opa-parity -conftest $(TF_POLICY_INPUT)/conftest-version.txt -opa $(TF_POLICY_INPUT)/opa-version.txt)

.PHONY: tf-policy-rego
tf-policy-rego: policy-rego-prep
	-@$(GO_TOOL) $(OPA_BIN) test $(POLICY_PLAN_DIR) $(POLICY_LAYER_DECL) -f json --timeout $(POLICY_TEST_TIMEOUT) > $(TF_POLICY_INPUT)/verify.json
	@$(call RUN_SCRIPT,tf-policy,verify-result -policy $(POLICY_PLAN_DIR) -report $(TF_POLICY_INPUT)/verify.json)

# CI は Rego のテストを shard に分けて別の runner で走らせ、tf-policy の job で報告を集めて突き合わせる。opa test は CPU で
# 律速し、1つの runner の中で分けても速くならないため。手元の tf-policy は分けずに1本で走らせる。
# CI の2つの入口は terraform を走らせない job から呼ぶので、名前を tf- の外に置く。前提を含めて起動するコマンドの形は
# policy-rego-entry-check が限る（判定は tf-policy entry-check）。
TF_POLICY_SHARD ?=
TF_POLICY_REPORTS = $(TF_POLICY_INPUT)/reports

.PHONY: policy-rego-shard ## Rego のテストの1つの shard を走らせ、報告を書く（TF_POLICY_SHARD=<番号>/<本数>。CI 用）
policy-rego-shard: policy-rego-prep
	@$(call RUN_SCRIPT,tf-policy,rego-shard -policy $(POLICY_PLAN_DIR) -shard $(TF_POLICY_SHARD) -out $(TF_POLICY_INPUT)/run.txt)
	@mkdir -p $(TF_POLICY_REPORTS)
	-@$(GO_TOOL) $(OPA_BIN) test $(POLICY_PLAN_DIR) $(POLICY_LAYER_DECL) -f json --timeout $(POLICY_TEST_TIMEOUT) \
		--run "$$(cat $(TF_POLICY_INPUT)/run.txt)" > $(TF_POLICY_REPORTS)/verify-$(subst /,-of-,$(TF_POLICY_SHARD)).json

POLICY_REGO_ENTRIES = $(TF_POLICY_INPUT)/entries

.PHONY: policy-rego-entry-check ## CI の Rego の入口が、前提を含めて許した形のコマンドだけを起動するかを検査（TF_POLICY_SHARD はその job の値。CI 用）
policy-rego-entry-check:
	@mkdir -p $(POLICY_REGO_ENTRIES)
	@$(MAKE) --no-print-directory -n policy-rego-shard RUNNER_MODE=host TF_POLICY_SHARD=$(or $(TF_POLICY_SHARD),1/1) > $(POLICY_REGO_ENTRIES)/policy-rego-shard.txt
	@$(MAKE) --no-print-directory -n policy-rego-verify RUNNER_MODE=host > $(POLICY_REGO_ENTRIES)/policy-rego-verify.txt
	@$(call RUN_SCRIPT,tf-policy,entry-check -dir $(POLICY_REGO_ENTRIES) -makefile .makefiles/terraform/policy.mk -makefile .makefiles/runner.mk)

.PHONY: policy-rego-verify ## shard ごとの Rego のテストの報告を集め、宣言と名前で突き合わせる（CI 用）
policy-rego-verify:
	@$(call RUN_SCRIPT,tf-policy,verify-result -policy $(POLICY_PLAN_DIR) -report-dir $(TF_POLICY_REPORTS))

# reference の plan への適用。手元の tf-policy-plan は Rego のテストと init の両方の後に走らせる（-j2 で Rego のテストと
# 並べると、ホストとツールランナーが同じ tmp/bin の道具を建て合う）。CI は Rego のテストを別の job で走らせ、tf-policy-eval
# を呼ぶ。
define TF_POLICY_EVAL
	@$(call BUILD_SCRIPT_HOST,provider-schema)
	@PATH="$(CURDIR)/$(SCRIPT_BIN):$$PATH" $(call RUN_SCRIPT_HOST,tf-policy,plan -base "$(TF_BASE)" -data "$(TF_GATES_DATA)" -out "$(TF_POLICY_INPUT)/run" $(TF_POLICY_CANARY_FLAGS))
	@$(call RUN_SCRIPT,tf-policy,extract -out "$(TF_POLICY_INPUT)/run" -decl $(POLICY_PLAN_DECL))
	@$(call RUN_SCRIPT,provider-schema,plan-deprecated -out "$(TF_POLICY_INPUT)/provider-schema.json" -list "$(TF_POLICY_INPUT)/run/plans.txt")
	-@$(GO_TOOL) $(CONFTEST_BIN) test --combine --all-namespaces --no-color -o json --policy $(POLICY_PLAN_DIR) --data $(POLICY_PLAN_DECL) --data $(POLICY_LAYER_DECL) \
		--data "$(TF_POLICY_INPUT)/provider-schema.json" "$(TF_POLICY_INPUT)/run/inputs" > "$(TF_POLICY_INPUT)/result.json"
	@$(call RUN_SCRIPT,tf-local,policy-result -policy $(POLICY_PLAN_DIR) $(TF_POLICY_INPUT)/result.json)
endef

.PHONY: tf-policy-plan
tf-policy-plan: tf-policy-rego tf-init
	$(TF_POLICY_EVAL)

.PHONY: tf-policy-eval ## reference の plan に Policy を適用する（Rego のテストを除く。CI 用）
tf-policy-eval: tf-init
	$(TF_POLICY_EVAL)
