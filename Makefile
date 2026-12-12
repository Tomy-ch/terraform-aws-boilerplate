.DEFAULT_GOAL := help

# 実行基盤と道具の版
include .makefiles/runner.mk
include .makefiles/versions.mk
include .makefiles/host-tools.mk

# GitHub関連
include .makefiles/github/operation/release-branch.mk
include .makefiles/github/operation/release-tag.mk
include .makefiles/github/operation/apply-revert.mk
include .makefiles/github/operation/pr-plan.mk
include .makefiles/github/setting/github.mk
include .makefiles/github/setting/repo-settings.mk
include .makefiles/github/setting/label-setting.mk
include .makefiles/github/base-branch.mk
include .makefiles/github/lint.mk
include .makefiles/github/commitlint.mk
include .makefiles/github/pin.mk
include .makefiles/github/egress.mk
include .makefiles/github/workflows.mk
include .makefiles/github/operation/sample-remove.mk # sample:line
# Go言語関連
include .makefiles/go/fmt.mk
include .makefiles/go/golangci-lint.mk
include .makefiles/go/test.mk
# Markdown関連
include .makefiles/markdown/lint.mk
include .makefiles/agents/codex.mk

# リポジトリの衛生
include .makefiles/hygiene/editorconfig.mk
include .makefiles/hygiene/typos.mk

# セキュリティ関連
include .makefiles/security/trivy.mk
include .makefiles/security/checkov.mk
include .makefiles/security/kics.mk
include .makefiles/security/semgrep.mk
include .makefiles/security/gitleaks.mk
include .makefiles/security/trufflehog.mk
include .makefiles/security/go-cooldown.mk
include .makefiles/security/govulncheck.mk
include .makefiles/security/tool-cooldown.mk
include .makefiles/security/zizmor.mk
# Terraform関連
include .makefiles/terraform/gates.mk
include .makefiles/terraform/infra-code.mk
include .makefiles/terraform/resource-order.mk
include .makefiles/terraform/layer.mk
include .makefiles/terraform/root.mk
include .makefiles/terraform/policy-timeout.mk
include .makefiles/terraform/policy.mk
include .makefiles/terraform/check-plan.mk
include .makefiles/terraform/partitions-drift.mk
include .makefiles/terraform/operation/local.mk
include .makefiles/terraform/operation/ci.mk
# 手順書の人の手順
include .makefiles/setup/bootstrap.mk
include .makefiles/setup/organization-baseline.mk
include .makefiles/setup/ops-notification.mk
include .makefiles/setup/dns-zone.mk
include .makefiles/setup/audit-evidence.mk
include .makefiles/setup/account-baseline.mk
include .makefiles/setup/finops.mk
include .makefiles/setup/security-tooling.mk
# Docker関連
include .makefiles/docker/lint.mk
include .makefiles/docker/pin.mk
include .makefiles/docker/node-tools.mk

# GitHub関連
include .makefiles/github/operation/setup-repository.mk

.PHONY: help
help:
	@grep -hE '^\.PHONY: [a-zA-Z0-9_-]+ ##' $(MAKEFILE_LIST) | sed 's/^\.PHONY: //' | awk -F' ## ' '{printf "  \033[36m%-24s\033[0m %s\n", $$1, $$2}' | sort
