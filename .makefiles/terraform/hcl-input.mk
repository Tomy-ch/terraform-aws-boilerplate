## conftest/hcl の検査が共有する道具の起動（ADR-0501 決定5）
##
## ここが持つのは起動の順序だけである。Conftest の入力の JSON は scripts/hcl-input が、それと突き合わせる独立の
## 経路の数え（find の一覧・行頭の数え・fixture の件数。ADR-0702 決定15）は scripts/hcl-tally が、Rego のテストの
## 合否は infra-code-gate rego-tests が、opa と Conftest の内蔵の OPA の版の突き合わせは tf-policy opa-parity が持つ。
## どの root を走査し、Conftest をどう起動するかは各検査の make が持つ。

comma := ,
space := $(subst ,, )
CONFTEST_BIN ?= conftest
OPA_BIN ?= opa

# HCL_TALLY は、$(1) の下の root $(3) を数え、$(2) に found.txt・hcl-counts.json（と、$(4) のフラグに従い
# files.json）を書く。
HCL_TALLY = $(call RUN_SCRIPT,hcl-tally,inputs -base "$(1)" -out "$(2)" $(4) $(3))

# HCL_INPUT は、$(1) の下の root $(3) から Conftest の入力 $(2)/hcl-input.json を作る。読んだファイルの集合は
# HCL_TALLY の found.txt と突き合わせる。
HCL_INPUT = $(call RUN_SCRIPT,hcl-input,-base "$(1)" -listed "$(2)/found.txt" -out "$(2)/hcl-input.json" $(3))

# Rego のテストのケースごとの上限（opa test --timeout）。暴走した評価を、job の打ち切りより前に、どのテストかを
# 名指して落とすための値で、最も重いケースより1桁以上大きく置く。上げても違反のテストが通るようにはならない。
HCL_TEST_TIMEOUT = 60s

# HCL_VERIFY は、Rego のテストを走らせる。$(1) は出力の置き場、$(2) は Rego の置き場、$(3) は fixture の txtar の
# 置き場、$(4) は検出が評価する名前空間。opa の終了コードは捨て、合否は rego-tests が結果から決める。
# conftest verify は使わない —— ケースごとの上限（OPA の既定の 5s）を選べず、通ったテストの名前は、評価の trace を
# すべてメモリに持つ --report でしか出ない。opa は検出の Conftest の内蔵の OPA と同じ版であることを先に見る。
# opa test は置き場の下の .json を data に読む。検査の宣言（decl.json）は読ませず、テストが with で与える
# （検出は --data で宣言を渡す）。
define HCL_VERIFY
@mkdir -p $(1)
@$(call RUN_SCRIPT,hcl-input,fixtures -out $(1)/fixtures.json $(3))
@$(call RUN_SCRIPT,hcl-tally,fixtures -json $(1)/fixtures.json $(3))
-@$(GO_TOOL) $(CONFTEST_BIN) --version > $(1)/conftest-version.txt
-@$(GO_TOOL) $(OPA_BIN) version > $(1)/opa-version.txt
@$(call RUN_SCRIPT,tf-policy,opa-parity -conftest $(1)/conftest-version.txt -opa $(1)/opa-version.txt)
-@$(GO_TOOL) $(OPA_BIN) test $(2) $(1)/fixtures.json -f json --timeout $(HCL_TEST_TIMEOUT) --ignore decl.json > $(1)/verify.json
@$(call RUN_SCRIPT,infra-code-gate,rego-tests -policy $(subst $(space),$(comma),$(strip $(2))) -report $(1)/verify.json -namespaces $(4))
endef
