## Pull Request の plan の検査の、変わる resource と件数の行（docs/setup/bootstrap.md の「昇格の Pull Request の plan を読む」）
##
## 判定は scripts/pr-plan が持つ。ホストの gh の認証情報で読むので、RUNNER_MODE を経由しない。
.PHONY: pr-plan ## Pull Request（PR=）の plan の検査（CHECK=）の job のログから、変わる resource と件数の行を出す（読み取りのみ）

# PR と CHECK は人が渡す値。レシピの本文に埋めず、字面のまま環境変数で渡す。
pr-plan: export PR_PLAN_PR = $(call literal_value,PR)
pr-plan: export PR_PLAN_CHECK = $(call literal_value,CHECK)
pr-plan:
	@$(call RUN_SCRIPT_HOST,pr-plan,-pr "$$PR_PLAN_PR" -check "$$PR_PLAN_CHECK")
