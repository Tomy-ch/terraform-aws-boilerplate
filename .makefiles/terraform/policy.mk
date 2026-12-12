## Policy Test（ADR-0402、ADR-0501 決定4・8）
##
## 入力の作り方は conftest/plan/README.md の「入力」。terraform はホストで、opa と conftest はツールランナーで実行する。
## Rego のテスト（形の検査、opa と Conftest の内蔵の OPA の版の突き合わせ、opa test の起動と判定）は scripts/policy-rego
## が、reference の root ごとの plan の取得と取り出しは scripts/tf-policy が、非推奨の書ける引数の取り出しは
## scripts/provider-schema が、適用の結果の評価の数の突き合わせは tf-local policy-result が持つ。ここが持つのは段を
## 起動する順だけである（ADR-0702 決定24・25）。Conftest の終了コードは捨て、合否は結果を読む段が決める。
## CI は Rego のテストを shard に分けて別の runner で走らせ、同じ policy-rego を直接呼ぶ（terraform-gates.yaml）。
## 手元も CI も、policy-rego の前に policy-rego-check を走らせる。
##
## init は gates.mk の tf-init を共有するので、tf-validate / tf-test と1回の make で一緒に呼ぶ。

POLICY_PLAN_DIR = conftest/plan
POLICY_PLAN_DECL = conftest/plan/decl.json
# ADR-0402 決定17 の引数の一部は、ADR-0102 決定18 の宣言（層の検査の宣言）から導く（conftest/plan/README.md の「入力」）。
POLICY_LAYER_DECL = conftest/hcl/layer/decl.json
# opa と conftest はツールランナーの中で走り、リポジトリは /app に mount される。パスは相対で渡す。tf-policy plan の -out は
# リポジトリ直下の tmp/ の下に限るので、走査の基点（TF_BASE）とは切り離す。
TF_POLICY_INPUT = tmp/tf-policy
# Rego のテスト（policy-rego）は Policy の木と層の宣言を自分の定数で読む。適用だけが別の置き場を見ないよう、上書きを止める。
# 値はちょうどこの1語ずつ（空・2つ並べた値・何かを付け足した値も止める。決めた字面を取り除いて何かが残れば止める）。
# 止め自身もコマンドラインから空にできないよう override で置く。
override POLICY_PATHS_GUARD = $(if $(subst |conftest/plan|conftest/hcl/layer/decl.json|,,|$(POLICY_PLAN_DIR)|$(POLICY_LAYER_DECL)|),$(error POLICY_PLAN_DIR と POLICY_LAYER_DECL は上書きできません（policy-rego が読む置き場とずれる）))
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

.PHONY: tf-policy-rego
tf-policy-rego:
	@$(POLICY_PATHS_GUARD)$(call RUN_SCRIPT,policy-rego-check,)
	@$(call RUN_SCRIPT,policy-rego,shard -shard 1/1)

# reference の plan への適用。手元の tf-policy-plan は Rego のテストと init の両方の後に走らせる（-j2 で Rego のテストと
# 並べると、ホストとツールランナーが同じ tmp/bin の道具を建て合う）。CI は Rego のテストを別の job で走らせ、tf-policy-eval
# を呼ぶ。
# コマンドラインから空にされて、plan の後半が飛ばないよう override で置く。
override define TF_POLICY_EVAL
	@$(POLICY_PATHS_GUARD)$(call BUILD_SCRIPT_HOST,provider-schema)
	@PATH="$(CURDIR)/$(SCRIPT_BIN):$$PATH" $(call RUN_SCRIPT_HOST,tf-policy,plan -base "$(TF_BASE)" -data "$(TF_GATES_DATA)" -out "$(TF_POLICY_INPUT)/run" $(TF_POLICY_CANARY_FLAGS))
	@$(call RUN_SCRIPT,tf-policy,extract -out "$(TF_POLICY_INPUT)/run" -decl $(POLICY_PLAN_DECL))
	@$(call RUN_SCRIPT,provider-schema,plan-deprecated -out "$(TF_POLICY_INPUT)/provider-schema.json" -list "$(TF_POLICY_INPUT)/run/plans.txt")
	-@$(GO_TOOL) conftest test --combine --all-namespaces --no-color -o json --policy $(POLICY_PLAN_DIR) --data $(POLICY_PLAN_DECL) --data $(POLICY_LAYER_DECL) \
		--data "$(TF_POLICY_INPUT)/provider-schema.json" "$(TF_POLICY_INPUT)/run/inputs" > "$(TF_POLICY_INPUT)/result.json"
	@$(call RUN_SCRIPT,tf-local,policy-result -policy $(POLICY_PLAN_DIR) $(TF_POLICY_INPUT)/result.json)
endef

.PHONY: tf-policy-plan
tf-policy-plan: tf-policy-rego tf-init
	$(TF_POLICY_EVAL)

.PHONY: tf-policy-eval ## reference の plan に Policy を適用する（Rego のテストを除く。CI 用）
tf-policy-eval: tf-init
	$(TF_POLICY_EVAL)
