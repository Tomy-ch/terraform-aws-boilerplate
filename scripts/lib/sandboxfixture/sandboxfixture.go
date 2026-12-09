// Package sandboxfixture は、sandbox の apply の経路（ADR-0601 決定3・4、ADR-0602 決定14、ADR-0603 決定33）の読み手
// —— repo-settings・oidc-job-lint・required-check-lint —— のテストが共有する木を持ち、テストの一時ディレクトリへ
// 書きます。3つの読み手がそれぞれ自分の fixture で緑でも、3つを同時に満たす workflow が書けることは示せないので、
// 同じ木を読ませる。
//
// 木は、env を持つデプロイブランチ admin と、branches.json の validation が名指す検証の器の env sandbox を持つ。
// sandbox の apply の workflow（[SandboxWorkflow]）は、repo-settings が生成した行（印 `# branch-set:` の行と
// deploy-admin.json）を生成したとおりに持つ。admin の root は、repo-settings が env を持つデプロイブランチの env を
// deployment-identity に求めるために在り、admin の apply・plan・lock の経路は持たない —— oidc-job-lint のテストは
// [AdminIdentityRoot] を外して読む。sandbox の lock の解除の workflow（[SandboxUnlockWorkflow]）は、env を持つ
// デプロイブランチからの手動の起動で lock を外す（ADR-0602 決定14）。sandbox の root に lock を残す job は置かない
// （ADR-0604 決定8）。
//
// workflow を YAML のファイルとして置かず Go の文字列で持つのは、.github/workflows を探す走査器に拾わせないためである。
package sandboxfixture

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/gomodules"
)

// 木の中の位置（リポジトリの直下からの path）。
const (
	BranchesFile     = ".github/settings/branches.json"
	EnvironmentsFile = ".github/settings/environments.json"
	ChecksFile       = ".github/settings/checks.json"
	SandboxWorkflow  = ".github/workflows/terraform-apply-sandbox.yaml"
	// SandboxUnlockWorkflow は、sandbox の root の lock を外す workflow。
	SandboxUnlockWorkflow = ".github/workflows/terraform-unlock-sandbox.yaml"
	AdminIdentityRoot     = "env/admin/identity/main.tf"
	SandboxIdentityRoot   = "env/sandbox/identity/main.tf"
	SandboxWorkloadRoot   = "env/sandbox/main.tf"
	// GoModulesAction は、出所の検査と判定の job が inline で持つ download の step の正本（lib/gomodules）。
	GoModulesAction = gomodules.ActionFile
	RulesetsDir     = ".github/settings/rulesets"
	WorkflowsDir    = ".github/workflows"
)

// Tree は、fixture の木（リポジトリの直下からの path と内容）である。
type Tree map[string]string

// editorconfig-checker-disable -- raw string の fixture は埋め込んだ YAML・JSON・HCL の字下げを持つ。撤回: fixture を外部ファイルへ移したとき

// DownloadStep は、出所の検査と判定の job が inline で持つ、go-modules の action の download と同じ step（job の steps の
// 字下げ）。
const DownloadStep = `      - name: Download Go modules
        shell: bash
        env:
          ATTEMPTS: "4"
          DELAY_SECONDS: "15"
        run: |
          set -euo pipefail
          for attempt in $(seq 1 "$ATTEMPTS"); do
            if go -C scripts mod download; then
              exit 0
            fi
            if [ "$attempt" -lt "$ATTEMPTS" ]; then
              wait=$((DELAY_SECONDS * attempt))
              echo "go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s"
              sleep "$wait"
            fi
          done
          echo "::error::go mod download failed ${ATTEMPTS} times"
          exit 1
`

var files = Tree{
	BranchesFile: `{
  "deploy": [
    { "branch": "admin", "env": "admin", "from": ["release/"] },
    { "branch": "production", "release_base": true }
  ],
  "lines": { "release": "release/", "hotfix": "hotfix/" },
  "line_version": "v<major>.<minor>.<patch>",
  "revert": "revert/",
  "validation": { "env": "sandbox" }
}
`,
	EnvironmentsFile: `[
  { "name": "admin-plan", "deploy_from": "protected-and-pull-requests", "can_admins_bypass": false },
  { "name": "admin-apply", "deploy_from": "deploy-branch", "can_admins_bypass": false },
  { "name": "admin-apply-identity", "deploy_from": "deploy-branch", "can_admins_bypass": false },
  { "name": "admin-unlock-identity", "deploy_from": "deploy-branch", "can_admins_bypass": false },
  { "name": "admin-unlock", "deploy_from": "deploy-branch", "can_admins_bypass": false },
  { "name": "sandbox-plan", "deploy_from": "protected-and-pull-requests", "can_admins_bypass": false },
  { "name": "sandbox-apply", "deploy_from": "pull-requests", "can_admins_bypass": false },
  { "name": "sandbox-apply-identity", "deploy_from": "pull-requests", "can_admins_bypass": false },
  { "name": "sandbox-unlock-identity", "deploy_from": "deploy-env-branches", "can_admins_bypass": false },
  { "name": "sandbox-unlock", "deploy_from": "deploy-env-branches", "can_admins_bypass": false },
  { "name": "sandbox-integration", "deploy_from": "protected", "can_admins_bypass": false },
  { "name": "sandbox-integration-config", "deploy_from": "protected", "can_admins_bypass": false },
  { "name": "sandbox-cleanup", "deploy_from": "protected", "can_admins_bypass": false }
]
`,
	GoModulesAction: `name: Go modules
description: Restore the Go module cache keyed on scripts/go.sum, download the modules with retries, verify them, and save the cache on a miss

inputs:
  cache:
    required: false
    default: "true"
    description: Whether to restore and save the module cache here; "false" for jobs whose actions/setup-go already caches it

runs:
  using: composite
  steps:
    - name: Resolve the module cache path
      id: paths
      shell: bash
      run: |
        set -euo pipefail
        # go.sum が無いと hashFiles が空になり、どの go.sum とも同じ鍵に縮む。
        if [ ! -f scripts/go.sum ]; then
          echo "::error::scripts/go.sum not found; the module cache key needs it"
          exit 1
        fi
        echo "modcache=$(go env GOMODCACHE)" >> "$GITHUB_OUTPUT"

    - name: Restore Go module cache
      id: restore
      if: inputs.cache == 'true'
      uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
      with:
        path: ${{ steps.paths.outputs.modcache }}
        key: gomod-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('scripts/go.sum') }}

    - name: Download Go modules
      shell: bash
      env:
        ATTEMPTS: "4"
        DELAY_SECONDS: "15"
      run: |
        set -euo pipefail
        # download は cache に在る module も go.sum と突き合わせる。下の verify は go.sum を読まない。
        for attempt in $(seq 1 "$ATTEMPTS"); do
          if go -C scripts mod download; then
            exit 0
          fi
          if [ "$attempt" -lt "$ATTEMPTS" ]; then
            wait=$((DELAY_SECONDS * attempt))
            echo "go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s"
            sleep "$wait"
          fi
        done
        echo "::error::go mod download failed ${ATTEMPTS} times"
        exit 1

    - name: Verify Go modules
      shell: bash
      run: go -C scripts mod verify

    - name: Save Go module cache
      if: inputs.cache == 'true' && steps.restore.outputs.cache-hit != 'true'
      uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
      with:
        path: ${{ steps.paths.outputs.modcache }}
        key: gomod-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('scripts/go.sum') }}
`,
	ChecksFile: `{"checks": [
  {"name": "gates", "workflow": "gates.yaml", "paths": [], "scope": "tree", "required": true}
]}
`,
	".github/settings/private-vulnerability-reporting.json": `{"enabled": true}
`,
	".github/settings/labels.json": `[{"name": "dependencies", "color": "0366d6"}, {"name": "go", "color": "16e2e2"}]
`,
	".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: "gomod"
    cooldown:
      default-days: 7
    labels:
      - "dependencies"
      - "go"
  - package-ecosystem: "docker-compose"
    cooldown:
      default-days: 14
  - package-ecosystem: "github-actions"
    cooldown:
      default-days: 14
  - package-ecosystem: "docker"
    cooldown:
      default-days: 14
`,
	".github/settings/rulesets/common.json": `{
  "name": "common",
  "target": "branch",
  "source_type": "Repository",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "exclude": [],
      "include": [
        "refs/heads/admin",
        "refs/heads/production",
        "refs/heads/release/**/*",
        "refs/heads/hotfix/**/*"
      ]
    }
  },
  "rules": [
    {
      "type": "deletion"
    },
    {
      "type": "non_fast_forward"
    },
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 1,
        "require_code_owner_review": true,
        "required_review_thread_resolution": true,
        "allowed_merge_methods": [
          "merge"
        ]
      }
    }
  ],
  "bypass_actors": []
}
`,
	".github/settings/rulesets/lines.json": `{
  "name": "lines",
  "target": "branch",
  "source_type": "Repository",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "exclude": [],
      "include": [
        "refs/heads/production",
        "refs/heads/release/**/*",
        "refs/heads/hotfix/**/*"
      ]
    }
  },
  "rules": [
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": false,
        "do_not_enforce_on_create": false,
        "required_status_checks": [
          {
            "context": "gate",
            "integration_id": 15368
          }
        ]
      }
    }
  ],
  "bypass_actors": []
}
`,
	".github/settings/rulesets/deploy-admin.json": `{
  "name": "deploy-admin",
  "target": "branch",
  "source_type": "Repository",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "exclude": [],
      "include": [
        "refs/heads/admin"
      ]
    }
  },
  "rules": [
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": false,
        "do_not_enforce_on_create": false,
        "required_status_checks": [
          {
            "context": "deploy-source-check",
            "integration_id": 15368
          },
          {
            "context": "sandbox-apply",
            "integration_id": 15368
          },
          {
            "context": "line-gate",
            "integration_id": 15368
          }
        ]
      }
    }
  ],
  "bypass_actors": []
}
`,
	SandboxWorkflow: `name: Terraform Apply sandbox

on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
    branches: # branch-set: deploy-env
      - 'admin'

permissions:
  contents: read

concurrency:
  group: terraform-apply-sandbox
  cancel-in-progress: false

jobs:
  sandbox-source-check:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          persist-credentials: false
      - uses: actions/setup-go@0000000000000000000000000000000000000000
        with:
          go-version-file: scripts/go.mod
          cache: false
` + DownloadStep + `      - name: Check the source of the deploy branch
        env:
          BASE_REF: ${{ github.base_ref }}
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}
        run: make deploy-source-check RUNNER_MODE=host

  sandbox-infra-code-gate:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - run: make -k infra-code-gate RUNNER_MODE=host

  sandbox-resource-order-check:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - run: make -k resource-order-check RUNNER_MODE=host

  sandbox-layer-check:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - run: make -k layer-check RUNNER_MODE=host

  sandbox-root-check:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - run: make -k root-check RUNNER_MODE=host

  apply-sandbox-identity:
    needs: [sandbox-source-check, sandbox-infra-code-gate, sandbox-resource-order-check, sandbox-layer-check, sandbox-root-check]
    if: ${{ needs.sandbox-source-check.result == 'success' && needs.sandbox-infra-code-gate.result == 'success' && needs.sandbox-resource-order-check.result == 'success' && needs.sandbox-layer-check.result == 'success' && needs.sandbox-root-check.result == 'success' && (startsWith(github.head_ref, 'release/') || startsWith(github.head_ref, 'hotfix/')) }} # branch-set: lines
    runs-on: ubuntu-24.04
    environment: sandbox-apply-identity
    permissions:
      contents: read
      id-token: write
    steps:
      - name: Refuse untrusted Pull Requests
        id: refuse-untrusted
        env:
          HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}
          REPO_ID: ${{ github.repository_id }}
          ACTOR: ${{ github.actor }}
          AUTHOR: ${{ github.event.pull_request.user.login }}
        run: |
          test "$HEAD_REPO_ID" = "$REPO_ID" || exit 1
          test "$ACTOR" != "dependabot[bot]" || exit 1
          test "$AUTHOR" != "dependabot[bot]" || exit 1
      - name: Refuse stale commits
        id: refuse-stale
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          REF: ${{ github.head_ref }}
          SHA: ${{ github.event.pull_request.head.sha }}
        run: |
          auth=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)
          test -n "$auth" || exit 1
          echo "::add-mask::$auth"
          head=$(git -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $auth" ls-remote "https://github.com/$REPO.git" "refs/heads/$REF" \
            | awk -v ref="refs/heads/$REF" '$2 == ref { n++; sha = $1 } END { if (n != 1) exit 1; print sha }') \
            || exit 1
          test "$SHA" = "$head" || exit 1
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - name: Assume the apply-identity role
        run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=apply-identity RUNNER_MODE=host
      - name: Apply the identity root
        run: make ci-apply-sandbox-identity RUNNER_MODE=host

  apply-sandbox-workload:
    needs: [sandbox-source-check, sandbox-infra-code-gate, sandbox-resource-order-check, sandbox-layer-check, sandbox-root-check, apply-sandbox-identity]
    if: ${{ needs.sandbox-source-check.result == 'success' && needs.sandbox-infra-code-gate.result == 'success' && needs.sandbox-resource-order-check.result == 'success' && needs.sandbox-layer-check.result == 'success' && needs.sandbox-root-check.result == 'success' && needs.apply-sandbox-identity.result == 'success' && (startsWith(github.head_ref, 'release/') || startsWith(github.head_ref, 'hotfix/')) }} # branch-set: lines
    runs-on: ubuntu-24.04
    environment: sandbox-apply
    permissions:
      contents: read
      id-token: write
    steps:
      - name: Refuse untrusted Pull Requests
        id: refuse-untrusted
        env:
          HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}
          REPO_ID: ${{ github.repository_id }}
          ACTOR: ${{ github.actor }}
          AUTHOR: ${{ github.event.pull_request.user.login }}
        run: |
          test "$HEAD_REPO_ID" = "$REPO_ID" || exit 1
          test "$ACTOR" != "dependabot[bot]" || exit 1
          test "$AUTHOR" != "dependabot[bot]" || exit 1
      - name: Refuse stale commits
        id: refuse-stale
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          REF: ${{ github.head_ref }}
          SHA: ${{ github.event.pull_request.head.sha }}
        run: |
          auth=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)
          test -n "$auth" || exit 1
          echo "::add-mask::$auth"
          head=$(git -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $auth" ls-remote "https://github.com/$REPO.git" "refs/heads/$REF" \
            | awk -v ref="refs/heads/$REF" '$2 == ref { n++; sha = $1 } END { if (n != 1) exit 1; print sha }') \
            || exit 1
          test "$SHA" = "$head" || exit 1
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - name: Assume the apply role
        run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=apply RUNNER_MODE=host
      - name: Apply the workload root
        run: make ci-apply-sandbox-workload RUNNER_MODE=host

  sandbox-apply:
    needs: [apply-sandbox-identity, apply-sandbox-workload]
    if: ${{ always() }}
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          persist-credentials: false
      - uses: actions/setup-go@0000000000000000000000000000000000000000
        with:
          go-version-file: scripts/go.mod
          cache: false
` + DownloadStep + `      - name: Judge the sandbox apply
        env:
          NEEDS: ${{ toJSON(needs) }}
        run: make ci-needs-judge RUNNER_MODE=host
`,
	".github/workflows/terraform-apply.yaml": `name: Terraform Apply

on:
  push:
    branches:
      - admin

permissions:
  contents: read

jobs:
  apply-admin-identity:
    runs-on: ubuntu-24.04
    environment: admin-apply-identity
    steps:
      - run: echo admin
`,
	".github/workflows/gates.yaml": `name: Terraform Gates

on:
  workflow_call:

permissions:
  contents: read

jobs:
  tf-lint:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - name: Check the resource order
        run: make resource-order-check RUNNER_MODE=host
      - name: Check the layer rules
        run: make layer-check RUNNER_MODE=host
      - name: Check the root composition and backend settings
        run: make root-check RUNNER_MODE=host
`,
	".github/workflows/pr-gate.yaml": `name: PR Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
    branches: # branch-set: gate
      - 'production'
      - 'release/**'
      - 'hotfix/**'

permissions:
  contents: read

jobs:
  changes:
    runs-on: ubuntu-24.04
    steps:
      - name: Decide the checks
        id: changes
        run: make ci-changes RUNNER_MODE=host
  call-gates:
    needs: changes
    if: ${{ !cancelled() && (needs.changes.result != 'success' || contains(fromJSON(needs.changes.outputs.run), 'gates')) }}
    uses: ./.github/workflows/gates.yaml
  gate:
    needs: [changes, call-gates]
    if: ${{ always() }}
    runs-on: ubuntu-24.04
    steps:
      - name: Judge the checks
        env:
          NEEDS: ${{ toJSON(needs) }}
        run: make ci-gate RUNNER_MODE=host
`,
	".github/workflows/line-verify.yaml": `name: Line Verify

on:
  push:
    branches: # branch-set: lines
      - 'release/**'
      - 'hotfix/**'

permissions:
  contents: read

jobs:
  call-gates:
    uses: ./.github/workflows/gates.yaml
  line-gate:
    needs: [call-gates]
    if: ${{ always() }}
    runs-on: ubuntu-24.04
    steps:
      - name: Judge the line
        env:
          NEEDS: ${{ toJSON(needs) }}
        run: make ci-line-gate RUNNER_MODE=host
`,
	".github/workflows/deploy-gate.yaml": `name: Deploy Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
    branches: # branch-set: deploy-env
      - 'admin'

permissions:
  contents: read

jobs:
  deploy-source-check:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - name: Check the source of the deploy branch
        run: make deploy-source-check RUNNER_MODE=host
`,
	SandboxUnlockWorkflow: `name: Terraform Unlock sandbox

on:
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: terraform-unlock-sandbox
  cancel-in-progress: false

jobs:
  unlock-infra-code-gate:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - name: Detect infrastructure code
        run: make -k infra-code-gate RUNNER_MODE=host

  unlock-sandbox-identity:
    needs: unlock-infra-code-gate
    if: ${{ needs.unlock-infra-code-gate.result == 'success' }}
    runs-on: ubuntu-24.04
    environment: sandbox-unlock-identity
    permissions:
      contents: read
      id-token: write
    steps:
      - name: Refuse stale commits
        id: refuse-stale
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          REF: ${{ github.ref_name }}
          SHA: ${{ github.sha }}
        run: |
          auth=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)
          test -n "$auth" || exit 1
          echo "::add-mask::$auth"
          head=$(git -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $auth" ls-remote "https://github.com/$REPO.git" "refs/heads/$REF" \
            | awk -v ref="refs/heads/$REF" '$2 == ref { n++; sha = $1 } END { if (n != 1) exit 1; print sha }') \
            || exit 1
          test "$SHA" = "$head" || exit 1
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          persist-credentials: false
      - name: Assume the lock-release role
        run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=unlock-identity RUNNER_MODE=host
      - name: Release the lock
        run: make ci-unlock-sandbox-identity RUNNER_MODE=host

  unlock-sandbox-workload:
    needs: unlock-infra-code-gate
    if: ${{ needs.unlock-infra-code-gate.result == 'success' }}
    runs-on: ubuntu-24.04
    environment: sandbox-unlock
    permissions:
      contents: read
      id-token: write
    steps:
      - name: Refuse stale commits
        id: refuse-stale
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          REF: ${{ github.ref_name }}
          SHA: ${{ github.sha }}
        run: |
          auth=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)
          test -n "$auth" || exit 1
          echo "::add-mask::$auth"
          head=$(git -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $auth" ls-remote "https://github.com/$REPO.git" "refs/heads/$REF" \
            | awk -v ref="refs/heads/$REF" '$2 == ref { n++; sha = $1 } END { if (n != 1) exit 1; print sha }') \
            || exit 1
          test "$SHA" = "$head" || exit 1
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          persist-credentials: false
      - name: Assume the lock-release role
        run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=unlock RUNNER_MODE=host
      - name: Release the lock
        run: make ci-unlock-sandbox-workload RUNNER_MODE=host
`,
	AdminIdentityRoot: `module "deployment_identity" {
  source = "../../../usecases/deployment-identity"
  env    = "admin"
}
`,
	SandboxIdentityRoot: `module "deployment_identity" {
  source = "../../../usecases/deployment-identity"
  env    = "sandbox"
}
`,
	SandboxWorkloadRoot: `terraform {
  required_version = ">= 1.0"
}
`,
}

// editorconfig-checker-enable

// New は、sandbox の木の写しを返します。写しを変えても、ほかの呼び出しの木は変わらない。
func New() Tree {
	return maps.Clone(files)
}

// Write は、tree を t の一時ディレクトリへ書き、その path を返します。書けなければ t を失敗させる。
func Write(t testing.TB, tree Tree) string {
	t.Helper()

	root := t.TempDir()
	for name, body := range tree {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatalf("%s のディレクトリを作れません: %v", name, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("%s を書けません: %v", name, err)
		}
	}

	return root
}

// Replace は、path の内容の from をすべて to に置き換えた木の写しを返します。path が無いか、from が無ければ t を
// 失敗させる —— 置き換え元が見つからずに木が黙って元のままになると、違反を作ったはずのテストが緑の木を読む。
func (tr Tree) Replace(t testing.TB, path, from, to string) Tree {
	t.Helper()

	body, ok := tr[path]
	if !ok {
		t.Fatalf("木に %s がありません", path)

		return tr
	}
	if !strings.Contains(body, from) {
		t.Fatalf("%s に置き換え元 %q がありません", path, from)

		return tr
	}
	out := maps.Clone(tr)
	out[path] = strings.ReplaceAll(body, from, to)

	return out
}

// Without は、path を除いた木の写しを返します。path が無ければ t を失敗させる。
func (tr Tree) Without(t testing.TB, path string) Tree {
	t.Helper()

	if _, ok := tr[path]; !ok {
		t.Fatalf("木に %s がありません", path)

		return tr
	}
	out := maps.Clone(tr)
	delete(out, path)

	return out
}

// Download は、fixture の go-modules の action から download の step の正本を読む。
func Download(t testing.TB) gomodules.Download {
	t.Helper()
	d, err := gomodules.Read(filepath.Join(Write(t, New()), GoModulesAction))
	if err != nil {
		t.Fatalf("fixture の go-modules の action を読めません: %v", err)
	}
	return d
}
