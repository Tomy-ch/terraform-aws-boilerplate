package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/branchdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/checksdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/gomodules"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/harden"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/lintreport"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/sandboxfixture"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/testenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workflow"
	"gopkg.in/yaml.v3"
)

// untrustedEnv・untrustedRun と staleEnv・staleRun は、拒否の step の env: と run: の決まった形。
const (
	untrustedEnv = "        env:\n          HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}\n          REPO_ID: ${{ github.repository_id }}\n          ACTOR: ${{ github.actor }}"
	staleEnv     = "        env:\n          GH_TOKEN: ${{ github.token }}\n          REPO: ${{ github.repository }}\n          REF: ${{ github.ref_name }}\n          SHA: ${{ github.sha }}"
	untrustedRun = "        run: |\n          test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1\n          test \"$ACTOR\" != \"dependabot[bot]\" || exit 1"
	staleRun     = "        run: |\n" +
		"          auth=$(printf 'x-access-token:%s' \"$GH_TOKEN\" | base64 -w0)\n" +
		"          test -n \"$auth\" || exit 1\n" +
		"          echo \"::add-mask::$auth\"\n" +
		"          head=$(git -c \"http.https://github.com/.extraheader=AUTHORIZATION: basic $auth\" ls-remote \"https://github.com/$REPO.git\" \"refs/heads/$REF\" \\\n" +
		"            | awk -v ref=\"refs/heads/$REF\" '$2 == ref { n++; sha = $1 } END { if (n != 1) exit 1; print sha }') \\\n" +
		"            || exit 1\n" +
		"          test \"$SHA\" = \"$head\" || exit 1"
)

// offDefaultEnv と offDefaultRun は、drift の job の refuse-off-default の step の env: と run: の決まった形。
const (
	offDefaultEnv = "        env:\n          GH_TOKEN: ${{ github.token }}\n          REPO: ${{ github.repository }}\n          REF: ${{ github.ref }}\n          ACCOUNT_ID: ${{ secrets.AWS_ACCOUNT_ID }}"
	offDefaultRun = "        run: |\n" +
		"          case \"$GITHUB_EVENT_NAME\" in schedule | workflow_dispatch) ;; *) echo \"❌ $GITHUB_EVENT_NAME では検出しません\"; exit 1 ;; esac\n" +
		"          auth=$(printf 'x-access-token:%s' \"$GH_TOKEN\" | base64 -w0)\n" +
		"          test -n \"$auth\" || exit 1\n" +
		"          echo \"::add-mask::$auth\"\n" +
		"          default=$(git -c \"http.https://github.com/.extraheader=AUTHORIZATION: basic $auth\" ls-remote --symref \"https://github.com/$REPO.git\" HEAD \\\n" +
		"            | awk '$1 == \"ref:\" && $3 == \"HEAD\" { n++; ref = $2 } END { if (n != 1) exit 1; print ref }') \\\n" +
		"            || exit 1\n" +
		"          test \"$REF\" = \"$default\" || exit 1\n" +
		"          test -n \"$ACCOUNT_ID\" || exit 1"
)

const envDecl = `[{"name":"admin-plan"},{"name":"admin-apply"},{"name":"admin-apply-identity"},{"name":"admin-unlock-identity"},{"name":"admin-unlock"}]`

var envs = environments{
	names:      []string{"admin-plan", "admin-apply", "admin-apply-identity", "admin-unlock-identity", "admin-unlock"},
	deployFrom: map[string]string{"admin-plan": "", "admin-apply": "", "admin-apply-identity": "", "admin-unlock-identity": "", "admin-unlock": ""},
}

var planPerms = []string{"contents: read", "id-token: write"}

var planWorkflow = strings.Join([]string{
	"name: Terraform Gates",
	"",
	"on:",
	"  pull_request:",
	"",
	"permissions:",
	"  contents: read",
	"",
	"jobs:",
	"  infra-code-gate:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - run: make infra-code-gate",
	"",
	"  plan-admin-identity:",
	"    needs: infra-code-gate",
	"    runs-on: ubuntu-24.04",
	"    environment: admin-plan",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - name: Refuse untrusted Pull Requests",
	"        id: refuse-untrusted",
	untrustedEnv,
	untrustedRun,
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - uses: ./.github/actions/setup-mise",
	"        with:",
	"          tools: aqua:hashicorp/terraform",
	"      - name: Run terraform plan through make",
	"        run: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan RUNNER_MODE=host",
	"      - name: Confirm the apply-family roles refuse this job",
	"        env:",
	"          CI_ACCOUNT_ID: x",
	"        run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host",
	"      - run: make ci-plan-admin-identity RUNNER_MODE=host",
	"",
}, "\n")

var applyWorkflow = strings.Join([]string{
	"name: Terraform Apply",
	"",
	"on:",
	"  push:",
	"    branches: ['release/*']",
	"",
	"permissions:",
	"  contents: read",
	"",
	"concurrency:",
	"  group: terraform-apply-admin",
	"  cancel-in-progress: false",
	"",
	"jobs:",
	"  apply-infra-code-gate:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - run: make infra-code-gate RUNNER_MODE=host",
	"",
	"  apply-resource-order-check:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - run: make resource-order-check RUNNER_MODE=host",
	"",
	"  apply-layer-check:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - run: make layer-check RUNNER_MODE=host",
	"",
	"  apply-root-check:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - run: make root-check RUNNER_MODE=host",
	"",
	"  apply-admin-identity:",
	"    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check]",
	"    if: ${{ needs.apply-infra-code-gate.result == 'success' && needs.apply-resource-order-check.result == 'success' && needs.apply-layer-check.result == 'success' && needs.apply-root-check.result == 'success' && github.ref_name == github.event.repository.default_branch }}",
	"    runs-on: ubuntu-24.04",
	"    environment:",
	"      name: admin-apply-identity",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - name: Refuse stale commits",
	"        id: refuse-stale",
	staleEnv,
	staleRun,
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - run: make ci-aws-credentials CI_ENV=admin CI_ROLE=apply-identity RUNNER_MODE=host",
	"      - run: make ci-apply-admin-identity RUNNER_MODE=host",
	"",
	revertJobs,
}, "\n")

// revertJobs は、applyWorkflow の apply の job の失敗を戻す判定と、通知の job。apply.yml に置く前提で
// workflow の名前を書く。
var revertJobs = strings.Join([]string{
	"  revert-plan:",
	"    needs: [apply-admin-identity]",
	"    if: ${{ always() && needs.apply-admin-identity.result == 'failure' }}",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"      actions: read",
	"    steps:",
	"      - name: Decide the revert",
	"        env:",
	"          APPLY_REVERT_WORKFLOW: apply.yml",
	"          APPLY_REVERT_RESULTS: >-",
	"            apply-admin-identity=${{ needs.apply-admin-identity.result }}:${{ needs.apply-admin-identity.outputs.apply-outcome }}:${{ needs.apply-admin-identity.outputs.failure }}",
	"        run: make ci-revert-plan RUNNER_MODE=host",
	"",
	"  notify-failure:",
	"    needs: [apply-infra-code-gate, apply-resource-order-check, apply-admin-identity]",
	"    if: ${{ always() && contains(fromJSON('[\"failure\", \"cancelled\"]'), needs.apply-admin-identity.result) }}",
	"    uses: ./.github/workflows/notify.yaml",
	"",
	"  notify-success:",
	"    needs: [apply-admin-identity]",
	"    if: ${{ needs.apply-admin-identity.result == 'success' }}",
	"    uses: ./.github/workflows/notify.yaml",
	"",
}, "\n")

// replaced は、置き換え元が無くて fixture が黙って元のままになることを防ぎます。
func replaced(t *testing.T, src, from, to string) string {
	t.Helper()

	out := strings.Replace(src, from, to, 1)
	require.NotEqual(t, src, out, "置き換え元が見つからない")

	return out
}

const (
	wfConcurrency = "concurrency:\n  group: terraform-apply-admin\n  cancel-in-progress: false\n"
	applyEnv      = "    environment:\n      name: admin-apply-identity\n"
)

func jobConcurrency(cancel string) string {
	return "    concurrency:\n      group: x\n      cancel-in-progress: " + cancel + "\n"
}

func infoOf(source string) workflowInfo {
	split := workflow.SplitJobs(source)
	on, onLine := triggers(split.Preamble)

	return workflowInfo{file: deployGateFile, on: on, onLine: onLine, preamble: split.Preamble, jobs: split.Jobs}
}

func credOf(job workflow.Job) workflow.Line {
	for _, l := range job.Lines {
		if credentials.MatchString(l.Text) {
			return l
		}
	}

	return workflow.Line{}
}

func formatted(line int, format string, args ...any) lintreport.Finding {
	return lintreport.Finding{Line: line, Message: fmt.Sprintf(format, args...)}
}

func repoWith(t *testing.T, workflows map[string]string, decl string) (string, string) {
	t.Helper()

	dir := t.TempDir()
	wf := filepath.Join(dir, "workflows")
	require.NoError(t, os.MkdirAll(wf, 0o750))
	for name, content := range workflows {
		require.NoError(t, os.WriteFile(filepath.Join(wf, name), []byte(content), 0o600))
	}
	if _, ok := workflows["gates.yaml"]; !ok {
		require.NoError(t, os.WriteFile(filepath.Join(wf, "gates.yaml"), []byte(gatesWorkflow), 0o600))
	}
	envFile := filepath.Join(dir, "environments.json")
	require.NoError(t, os.WriteFile(envFile, []byte(decl), 0o600))
	require.NoError(t, os.WriteFile(checksOf(envFile), []byte(checksDecl), 0o600))
	require.NoError(t, os.WriteFile(branchesOf(envFile), []byte(branchesDecl), 0o600))

	return wf, envFile
}

func checksOf(envFile string) string {
	return filepath.Join(filepath.Dir(envFile), "checks.json")
}

func branchesOf(envFile string) string {
	return filepath.Join(filepath.Dir(envFile), "branches.json")
}

// branchesDecl は、repoWith が既定で置く分岐の宣言。検証の器の env を名指さない。
const branchesDecl = `{"deploy": [{"branch": "admin", "env": "admin", "from": ["release/"]}, {"branch": "production", "release_base": true}], "lines": {"release": "release/", "hotfix": "hotfix/"}, "line_version": "v<major>.<minor>.<patch>", "revert": "revert/"}`

const checksDecl = "{\"checks\": [\n" +
	"  {\"name\": \"gates\", \"workflow\": \"gates.yaml\", \"paths\": [], \"scope\": \"tree\", \"required\": true},\n" +
	"  {\"name\": \"other\", \"workflow\": \"other.yaml\", \"paths\": [], \"scope\": \"change\", \"required\": false}\n" +
	"]}"

// gatesWorkflow は、Pull Request の必須検査として順序の検査・層の検査・root の検査を走らせる、gate が呼ぶ workflow。
// repoWith が既定で置く。
var gatesWorkflow = strings.Join([]string{
	"name: Terraform Gates",
	"on:",
	"  workflow_call:",
	"permissions:",
	"  contents: read",
	"jobs:",
	"  tf-lint:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - name: Run TFLint",
	"        env:",
	"          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
	"        run: make tf-lint RUNNER_MODE=host",
	"      - name: Check the resource order",
	"        run: make resource-order-check RUNNER_MODE=host",
	"      - name: Check the layer rules",
	"        run: make layer-check RUNNER_MODE=host",
	"      - name: Check the root composition and backend settings",
	"        run: make root-check RUNNER_MODE=host",
	"",
}, "\n")

func jobOf(t *testing.T, source, id string) workflow.Job {
	t.Helper()

	for _, j := range workflow.SplitJobs(source).Jobs {
		if j.ID == id {
			return j
		}
	}
	require.FailNow(t, "job が無い", id)

	return workflow.Job{}
}

func messages(findings []lintreport.Finding) string {
	var b strings.Builder
	for _, f := range findings {
		b.WriteString(f.Message + "\n")
	}

	return b.String()
}

func lines(texts ...string) []workflow.Line {
	out := make([]workflow.Line, 0, len(texts))
	for i, t := range texts {
		out = append(out, workflow.Line{Number: i + 1, Text: t})
	}

	return out
}

// sandboxRun は、sandbox の木（lib/sandboxfixture）を書いて oidc-job-lint を走らせ、出力と結果を返します。admin の root は
// この木の外の経路（admin の plan・apply・lock）を要るので外す。roots が偽なら root の網羅を見ない。
func sandboxRun(t *testing.T, tree sandboxfixture.Tree, roots bool) (string, error) {
	t.Helper()

	root := sandboxfixture.Write(t, tree.Without(t, sandboxfixture.AdminIdentityRoot))
	rootsDir := ""
	if roots {
		rootsDir = filepath.Join(root, "env")
	}
	var out bytes.Buffer
	err := run(filepath.Join(root, sandboxfixture.WorkflowsDir), filepath.Join(root, sandboxfixture.EnvironmentsFile),
		filepath.Join(root, sandboxfixture.ChecksFile), filepath.Join(root, sandboxfixture.BranchesFile), rootsDir, &out)

	return out.String(), err
}

// sandboxEnvs は、sandbox の木の environment の宣言と検証の器の env。
var sandboxEnvs = environments{
	names:      []string{"sandbox-plan", "sandbox-apply", "sandbox-apply-identity", "sandbox-unlock-identity", "sandbox-unlock"},
	deployFrom: map[string]string{"sandbox-plan": "protected-and-pull-requests", "sandbox-apply": deployFromPullRequests, "sandbox-apply-identity": deployFromPullRequests, "sandbox-unlock-identity": "deploy-branch", "sandbox-unlock": "deploy-branch"},
	validation: "sandbox",
}

// sandboxInfo は、sandbox の木の apply の workflow（src）の workflowInfo。
func sandboxInfo(src string) workflowInfo {
	split := workflow.SplitJobs(src)
	on, onLine := triggers(split.Preamble)

	return workflowInfo{file: "terraform-apply-sandbox.yaml", on: on, onLine: onLine, preamble: split.Preamble, jobs: split.Jobs, envs: sandboxEnvs}
}

// sandboxSource は、sandbox の木の apply の workflow の from を to に置き換えた本文を返します。
func sandboxSource(t *testing.T, from, to string) string {
	t.Helper()

	return sandboxfixture.New().Replace(t, sandboxfixture.SandboxWorkflow, from, to)[sandboxfixture.SandboxWorkflow]
}

const sandboxIdentityEnv = "    environment: sandbox-apply-identity\n"

func Test_run(t *testing.T) {
	t.Parallel()

	// 3つの読み手が共有する sandbox の木。repo-settings と required-check-lint のテストも同じ木を読む。
	t.Run("sandbox の木", func(t *testing.T) {
		t.Parallel()

		t.Run("go-modules の action が在るのに読めなければ、判定せずに読めないで落ちる", func(t *testing.T) {
			t.Parallel()
			tree := sandboxfixture.New()
			tree[sandboxfixture.GoModulesAction] = "runs: [\n"
			_, err := sandboxRun(t, tree, false)
			require.ErrorIs(t, err, gomodules.ErrUnreadable)
		})

		t.Run("go-modules の action の正本が環境を替える形を持てば、判定せずに落ちる", func(t *testing.T) {
			t.Parallel()
			_, err := sandboxRun(t, sandboxfixture.New().Replace(t, sandboxfixture.GoModulesAction, "        set -euo pipefail\n        # download", "        set -euo pipefail\n        echo X=1 >> \"$GITHUB_ENV\"\n        # download"), false)
			require.ErrorIs(t, err, gomodules.ErrUnsafe)
		})

		t.Run("go-modules の action が無ければ、出所の検査の job の download の step も run: として落ちる", func(t *testing.T) {
			t.Parallel()
			out, err := sandboxRun(t, sandboxfixture.New().Without(t, sandboxfixture.GoModulesAction), false)
			require.ErrorIs(t, err, errViolations)
			assert.Contains(t, out, "の run: は make deploy-source-check だけ")
		})

		t.Run("workflow の規則をすべて満たす", func(t *testing.T) {
			t.Parallel()
			out, err := sandboxRun(t, sandboxfixture.New(), false)
			require.NoError(t, err)
			assert.Contains(t, out, "job 4 件")
		})

		t.Run("root の網羅は sandbox の root に apply と lock の解除の job を1つずつ持ち、lock を残す job を持たずに違反0件", func(t *testing.T) {
			t.Parallel()
			out, err := sandboxRun(t, sandboxfixture.New(), true)
			require.NoError(t, err)
			assert.Contains(t, out, "root 2 件")
		})

		t.Run("sandbox の lock の解除の workflow が無ければ違反", func(t *testing.T) {
			t.Parallel()
			out, err := sandboxRun(t, sandboxfixture.New().Without(t, sandboxfixture.SandboxUnlockWorkflow), true)
			require.ErrorIs(t, err, errViolations)
			for _, root := range []string{"sandbox-identity", "sandbox-workload"} {
				assert.Contains(t, out, "root "+root+" の lock を外す job が 0 件です")
			}
			assert.NotContains(t, out, "lock を残す job")
		})

		for name, c := range map[string]struct{ from, to, want string }{
			"lock の解除の environment をその env のデプロイブランチの種類にする": {"\"sandbox-unlock\", \"deploy_from\": \"deploy-env-branches\"", "\"sandbox-unlock\", \"deploy_from\": \"deploy-branch\"", "検証の器の env の lock の解除の job は deploy_from が deploy-env-branches の environment を使い"},
			"apply の environment を deploy-env-branches にする": {"\"sandbox-apply\", \"deploy_from\": \"pull-requests\"", "\"sandbox-apply\", \"deploy_from\": \"deploy-env-branches\"", "検証の器の env の lock の解除の job は deploy_from が deploy-env-branches の environment を使い"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				out, err := sandboxRun(t, sandboxfixture.New().Replace(t, sandboxfixture.EnvironmentsFile, c.from, c.to), false)
				require.ErrorIs(t, err, errViolations)
				assert.Contains(t, out, c.want)
			})
		}

		t.Run("sandbox の root が在るのに sandbox の apply の job が無ければ違反", func(t *testing.T) {
			t.Parallel()
			out, err := sandboxRun(t, sandboxfixture.New().Without(t, sandboxfixture.SandboxWorkflow), true)
			require.ErrorIs(t, err, errViolations)
			assert.Contains(t, out, "root sandbox-identity を apply する job が 0 件です")
			assert.Contains(t, out, "root sandbox-workload を apply する job が 0 件です")
		})

		for name, c := range map[string]struct {
			file, from, to, want string
		}{
			"refuse-stale を外す":                                  {sandboxfixture.SandboxWorkflow, "id: refuse-stale", "id: refuse-old", "id が refuse-stale の step"},
			"refuse-untrusted を外す":                              {sandboxfixture.SandboxWorkflow, "id: refuse-untrusted", "id: refuse-other", "id が refuse-untrusted の step"},
			"refuse-stale が push の commit と比べる":                 {sandboxfixture.SandboxWorkflow, "          SHA: ${{ github.event.pull_request.head.sha }}", "          SHA: ${{ github.sha }}", "SHA: ${{ github.event.pull_request.head.sha }}"},
			"refuse-untrusted が Pull Request を開いた主体を見ない":        {sandboxfixture.SandboxWorkflow, "          AUTHOR: ${{ github.event.pull_request.user.login }}\n", "", "AUTHOR: ${{ github.event.pull_request.user.login }}"},
			"if: の印を書き換える":                                      {sandboxfixture.SandboxWorkflow, "}} # branch-set: lines", "}} # branch-set: deploy", "印 `# branch-set: lines`"},
			"if: の生成した群の外に || を置く":                              {sandboxfixture.SandboxWorkflow, "&& (startsWith(github.head_ref", "|| (startsWith(github.head_ref", "status の関数・|| ・!"},
			"needs から出所の検査を外す":                                  {sandboxfixture.SandboxWorkflow, "needs: [sandbox-source-check, sandbox-infra-code-gate", "needs: [sandbox-infra-code-gate", "make deploy-source-check を走らせる job"},
			"workflow_dispatch でも起動する":                          {sandboxfixture.SandboxWorkflow, "on:\n  pull_request:", "on:\n  workflow_dispatch:\n  pull_request:", "起動は pull_request だけ"},
			"branches の印が deploy-env でない":                       {sandboxfixture.SandboxWorkflow, "branches: # branch-set: deploy-env", "branches: # branch-set: gate", "印 `# branch-set: deploy-env` で branches.json"},
			"pull_request に paths を置く":                          {sandboxfixture.SandboxWorkflow, "    branches: # branch-set: deploy-env", "    paths:\n      - 'env/**'\n    branches: # branch-set: deploy-env", "paths と branches-ignore を置かないで"},
			"実行中の apply を取り消す":                                  {sandboxfixture.SandboxWorkflow, "cancel-in-progress: false", "cancel-in-progress: true", "字面の group で cancel-in-progress: false"},
			"job に concurrency を置く":                             {sandboxfixture.SandboxWorkflow, sandboxIdentityEnv, sandboxIdentityEnv + "    concurrency:\n      group: x\n      cancel-in-progress: false\n", "job に concurrency を置かないで"},
			"apply する木を base の commit で checkout する":            {sandboxfixture.SandboxWorkflow, "ref: ${{ github.event.pull_request.head.sha }}", "ref: ${{ github.event.pull_request.base.sha }}", "ref: ${{ github.event.pull_request.head.sha }} を置いて"},
			"出所の検査を head の commit で checkout する":                {sandboxfixture.SandboxWorkflow, "ref: ${{ github.event.pull_request.base.sha }}\n          persist-credentials: false\n      - uses: actions/setup-go@0000000000000000000000000000000000000000\n        with:\n          go-version-file: scripts/go.mod\n          cache: false\n      - name: Download Go modules\n        shell: bash\n        env:\n          ATTEMPTS: \"4\"\n          DELAY_SECONDS: \"15\"\n        run: |\n          set -euo pipefail\n          for attempt in $(seq 1 \"$ATTEMPTS\"); do\n            if go -C scripts mod download; then\n              exit 0\n            fi\n            if [ \"$attempt\" -lt \"$ATTEMPTS\" ]; then\n              wait=$((DELAY_SECONDS * attempt))\n              echo \"go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s\"\n              sleep \"$wait\"\n            fi\n          done\n          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 1\n      - name: Check the source", "ref: ${{ github.event.pull_request.head.sha }}\n          persist-credentials: false\n      - uses: actions/setup-go@0000000000000000000000000000000000000000\n        with:\n          go-version-file: scripts/go.mod\n          cache: false\n      - name: Download Go modules\n        shell: bash\n        env:\n          ATTEMPTS: \"4\"\n          DELAY_SECONDS: \"15\"\n        run: |\n          set -euo pipefail\n          for attempt in $(seq 1 \"$ATTEMPTS\"); do\n            if go -C scripts mod download; then\n              exit 0\n            fi\n            if [ \"$attempt\" -lt \"$ATTEMPTS\" ]; then\n              wait=$((DELAY_SECONDS * attempt))\n              echo \"go mod download failed (attempt ${attempt}/${ATTEMPTS}); retrying in ${wait}s\"\n              sleep \"$wait\"\n            fi\n          done\n          echo \"::error::go mod download failed ${ATTEMPTS} times\"\n          exit 1\n      - name: Check the source", "ref: ${{ github.event.pull_request.base.sha }} を置いて"},
			"出所の検査の env に入口が読まない名前を置く":                          {sandboxfixture.SandboxWorkflow, "          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}\n", "          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}\n          OTHER: x\n", "この step の env: に置けるのは BASE_REF"},
			"revert-plan を置く":                                   {sandboxfixture.SandboxWorkflow, "        run: make ci-needs-judge RUNNER_MODE=host\n", "        run: make ci-needs-judge RUNNER_MODE=host\n  revert-plan:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo x\n", "revert-plan を置かないで"},
			"sandbox の apply の environment が pull-requests でない": {sandboxfixture.EnvironmentsFile, "{ \"name\": \"sandbox-apply\", \"deploy_from\": \"pull-requests\"", "{ \"name\": \"sandbox-apply\", \"deploy_from\": \"deploy-branch\"", "検証の器の env（branches.json の validation）の apply の job は"},
			"validation が sandbox を名指さない":                       {sandboxfixture.BranchesFile, ",\n  \"validation\": { \"env\": \"sandbox\" }", "", "検証の器の env（branches.json の validation）の apply の job は"},
			"pull-requests の environment で lock を残す":            {sandboxfixture.SandboxWorkflow, "run: make ci-apply-sandbox-identity RUNNER_MODE=host", "run: make ci-hold-sandbox-identity RUNNER_MODE=host", "apply の job のほかは使えません"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				out, err := sandboxRun(t, sandboxfixture.New().Replace(t, c.file, c.from, c.to), false)
				require.ErrorIs(t, err, errViolations)
				assert.Contains(t, out, c.want)
			})
		}
	})

	t.Run("job の外に入口の行しか無い workflow だけなら、対象0件より先に違反で失敗する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{"p.yaml": "on:\n  push:\nx: make ci-apply-a\n"}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "job の行として読めません")
	})

	t.Run("入口の job が id-token を欠く workflow だけなら、対象0件より先に違反で失敗する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: strings.Replace(planWorkflow, "      id-token: write\n", "", 1)}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "job plan-admin-identity は CI の入口")
	})

	t.Run("plan と apply の job が規則を満たせば成功する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow}, envDecl)
		var out bytes.Buffer
		require.NoError(t, run(wf, env, checksOf(env), branchesOf(env), "", &out))
		assert.Contains(t, out.String(), "job 2 件")
	})

	t.Run("apply の失敗を戻す配線が欠ければ違反で失敗する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": replaced(t, applyWorkflow, "  revert-plan:\n", "  revert-gone:\n")}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "revert-plan の job がありません")
	})

	t.Run("id-token: write を渡して呼ぶ workflow が push でも起動すれば違反で失敗する", func(t *testing.T) {
		t.Parallel()

		callee := strings.Replace(planWorkflow, "on:\n  pull_request:\n", "on:\n  workflow_call:\n  push:\n", 1)
		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "pr-call.yaml": callerWorkflow, "plan.yaml": callee}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "id-token: write を渡して呼ぶ ./.github/workflows/plan.yaml の起動は workflow_call だけにしてください（push, workflow_call）")
	})

	t.Run("id-token: write を渡して呼ぶ workflow が無ければ違反で失敗する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "pr-call.yaml": callerWorkflow}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "呼び出し先 ./.github/workflows/plan.yaml が "+wf+" にありません")
	})

	t.Run("対象の job が無ければ errNoTarget", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{"x.yaml": "on: push\njobs:\n  a:\n    steps:\n      - run: echo\n"}, envDecl)
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &bytes.Buffer{}), errNoTarget)
	})

	t.Run("workflow を読めなければ失敗する", func(t *testing.T) {
		t.Parallel()
		testenv.RequireNonRoot(t, "特権実行では権限の無いファイルも読めるため検証できない")

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow}, envDecl)
		require.NoError(t, os.Chmod(filepath.Join(wf, "apply.yml"), 0))
		err := run(wf, env, checksOf(env), branchesOf(env), "", &bytes.Buffer{})
		require.ErrorIs(t, err, fs.ErrPermission)
		assert.Contains(t, err.Error(), "apply.yml の読み取り")
	})

	t.Run("workflow が1つも無ければ errNoTarget", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, nil, envDecl)
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &bytes.Buffer{}), errNoTarget)
	})

	t.Run("対象が無くても違反があれば違反を報告する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{"x.yaml": "on: push\npermissions:\n  id-token: write\njobs:\n  a:\n    steps:\n      - run: echo\n"}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "workflow 全体の permissions に id-token")
	})

	t.Run("違反があれば一覧を出して errViolations", func(t *testing.T) {
		t.Parallel()

		bad := strings.Replace(planWorkflow, "    needs: infra-code-gate\n", "", 1)
		wf, env := repoWith(t, map[string]string{deployGateFile: bad}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "make infra-code-gate を走らせる job")
	})

	t.Run("workflow のディレクトリが無ければ失敗する", func(t *testing.T) {
		t.Parallel()

		_, env := repoWith(t, nil, envDecl)
		err := run(filepath.Join(t.TempDir(), "missing"), env, checksOf(env), branchesOf(env), "", &bytes.Buffer{})
		require.Error(t, err)
		require.NotErrorIs(t, err, errNoTarget)
	})

	t.Run("environments.json を読めなければ失敗する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow}, envDecl)
		require.ErrorIs(t, run(wf, filepath.Join(t.TempDir(), "missing.json"), checksOf(env), branchesOf(env), "", &bytes.Buffer{}), errEnvDecl)
	})

	t.Run("Pull Request の必須検査が順序の検査を走らせなければ失敗する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow, "gates.yaml": strings.Replace(gatesWorkflow, "        run: make resource-order-check RUNNER_MODE=host\n", "        run: echo\n", 1)}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "make resource-order-check を走らせるものがありません")
	})

	t.Run("2つの検査を走らせる必須検査の job の job 単位の違反は1件だけ報告する", func(t *testing.T) {
		t.Parallel()

		gates := replaced(t, gatesWorkflow, "  tf-lint:\n", "  tf-lint:\n    env:\n      X: y\n")
		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow, "gates.yaml": gates}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Equal(t, 1, strings.Count(out.String(), "必須検査の job に env: を置かないでください"))
	})

	t.Run("検査ごとに違う step の違反は両方とも報告する", func(t *testing.T) {
		t.Parallel()

		gates := replaced(t, gatesWorkflow, "        run: make resource-order-check RUNNER_MODE=host\n", "        run: make resource-order-check RUNNER_MODE=host\n        if: false\n")
		gates = replaced(t, gates, "        run: make layer-check RUNNER_MODE=host\n", "        run: make layer-check RUNNER_MODE=host\n        if: false\n")
		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow, "gates.yaml": gates}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "順序の検査の step に if:")
		assert.Contains(t, out.String(), "層の検査の step に if:")
	})

	t.Run("Pull Request の必須検査が層の検査を走らせなければ失敗する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow, "gates.yaml": strings.Replace(gatesWorkflow, "        run: make layer-check RUNNER_MODE=host\n", "        run: echo\n", 1)}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "make layer-check を走らせるものがありません")
	})

	t.Run("分岐の宣言を読めなければ失敗する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow}, envDecl)
		require.ErrorIs(t, run(wf, env, checksOf(env), filepath.Join(t.TempDir(), "missing.json"), "", &bytes.Buffer{}), fs.ErrNotExist)
	})

	for name, decl := range map[string]string{
		"分岐の宣言を解釈できなければ失敗する":                         "nope",
		"分岐の宣言の validation がデプロイブランチの env と重なれば失敗する": strings.TrimSuffix(branchesDecl, "}") + `, "validation": {"env": "admin"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow}, envDecl)
			require.NoError(t, os.WriteFile(branchesOf(env), []byte(decl), 0o600))
			require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &bytes.Buffer{}), branchdecl.ErrDeclaration)
		})
	}

	t.Run("検査の宣言を読めなければ失敗する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow}, envDecl)
		require.ErrorIs(t, run(wf, env, filepath.Join(t.TempDir(), "missing.json"), branchesOf(env), "", &bytes.Buffer{}), checksdecl.ErrDecl)
	})

	for name, c := range map[string]struct {
		decl string
		want error
	}{
		"検査の宣言を解釈できなければ失敗する":              {"nope", checksdecl.ErrDecl},
		"検査の宣言に検査が無ければ0件で失敗する":            {`{"checks": []}`, checksdecl.ErrNoChecks},
		"検査の宣言に required の検査が無ければ0件で失敗する": {`{"checks": [{"name": "gates", "workflow": "gates.yaml", "paths": [], "scope": "tree", "required": false}]}`, checksdecl.ErrNoChecks},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow}, envDecl)
			require.NoError(t, os.WriteFile(checksOf(env), []byte(c.decl), 0o600))
			require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &bytes.Buffer{}), c.want)
		})
	}

	for name, c := range map[string]struct {
		decl  string
		files map[string]string
		want  string
	}{
		"検査を走らせる job が required でない検査の workflow にだけ在る": {
			`{"checks": [{"name": "gates", "workflow": "other.yaml", "paths": [], "scope": "tree", "required": true}, {"name": "x", "workflow": "gates.yaml", "paths": [], "scope": "tree", "required": false}]}`,
			map[string]string{"other.yaml": "on:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n"},
			"make resource-order-check を走らせるものがありません",
		},
		"検査を走らせる job が検査の宣言に無い、pull_request で起動する workflow にだけ在る": {
			`{"checks": [{"name": "gates", "workflow": "other.yaml", "paths": [], "scope": "tree", "required": true}]}`,
			map[string]string{"other.yaml": "on:\n  workflow_call:\njobs:\n  a:\n    runs-on: x\n", "gates.yaml": strings.Replace(gatesWorkflow, "  workflow_call:\n", "  pull_request:\n", 1)},
			"make resource-order-check を走らせるものがありません",
		},
		"required の検査の workflow が workflow_call を持たない": {
			checksDecl,
			map[string]string{"gates.yaml": strings.Replace(gatesWorkflow, "  workflow_call:\n", "  pull_request:\n", 1)},
			"required の検査の workflow に workflow_call がありません",
		},
		"検査を走らせる job が if: を持つ": {
			checksDecl,
			map[string]string{"gates.yaml": strings.Replace(gatesWorkflow, "  tf-lint:\n", "  tf-lint:\n    if: ${{ !cancelled() && needs.changes.outputs.relevant != 'false' }}\n", 1)},
			"必須検査の job に if: を置かないでください",
		},
		"required の検査の workflow が workflow の dir に無い": {
			`{"checks": [{"name": "gates", "workflow": "gates.yaml", "paths": [], "scope": "tree", "required": true}, {"name": "missing", "workflow": "missing.yaml", "paths": [], "scope": "tree", "required": true}]}`,
			nil,
			"required の検査の workflow `missing.yaml` が",
		},
	} {
		t.Run(name+"なら違反で失敗する", func(t *testing.T) {
			t.Parallel()

			files := map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow}
			maps.Copy(files, c.files)
			wf, env := repoWith(t, files, envDecl)
			require.NoError(t, os.WriteFile(checksOf(env), []byte(c.decl), 0o600))
			var out bytes.Buffer
			require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
			assert.Contains(t, out.String(), c.want)
		})
	}

	t.Run("別の workflow の検出の job は needs に数えない", func(t *testing.T) {
		t.Parallel()

		apply := replaced(t, applyWorkflow, "    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check]\n", "    needs: [infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check]\n")
		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": apply}, envDecl)
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
		assert.Contains(t, out.String(), "make infra-code-gate を走らせる job")
	})
}

func Test_checkCanonical(t *testing.T) {
	t.Parallel()

	t.Run("行の検査が読む形の workflow は違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkCanonical(planWorkflow))
		assert.Empty(t, checkCanonical(applyWorkflow))
		assert.Empty(t, checkCanonical(sandboxfixture.New()[sandboxfixture.SandboxWorkflow]))
	})

	entry := "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n"
	for name, c := range map[string]struct{ from, to, want string }{
		"入口の step の if: をエスケープする":  {entry, entry + "        \"\\x69f\": false\n", "引用符やブロックで書かず"},
		"入口の step の if: を明示のキーで書く": {entry, entry + "        ? if\n        : false\n", "名前の直後に : を置いて"},
		"入口の step の if: にタグを付ける":   {entry, entry + "        !!str if: false\n", "引用符やブロックで書かず"},
		"入口の step の if: にアンカーを付ける": {entry, entry + "        &a if: false\n", "タグやアンカーを付けずに"},
		"入口の step の if: を引用符で書く":   {entry, entry + "        \"if\": false\n", "引用符やブロックで書かず"},
		"資格情報の後に run: をエスケープして置く":  {entry, entry + "      - \"\\x72un\": curl x\n", "引用符やブロックで書かず"},
		"資格情報の後に uses: をエスケープして置く": {entry, entry + "      - \"\\x75ses\": evil/x@v1\n", "引用符やブロックで書かず"},
		"step の env: をエスケープする":     {entry, entry + "        \"\\x65nv\":\n          BASH_ENV: /tmp/x\n", "引用符やブロックで書かず"},
		"step の env: の名前をエスケープする":  {entry, entry + "        env:\n          \"\\x50ATH\": /tmp\n", "引用符やブロックで書かず"},
		"job の env: をエスケープする":      {"    runs-on: ubuntu-24.04\n    environment: admin-plan\n", "    runs-on: ubuntu-24.04\n    \"\\x65nv\":\n      X: y\n    environment: admin-plan\n", "引用符やブロックで書かず"},
		"workflow の env: をエスケープする": {"permissions:\n  contents: read\n", "permissions:\n  contents: read\n\"\\x65nv\":\n  PATH: /tmp\n", "引用符やブロックで書かず"},
		"step のキーを深い桁に置く":          {entry, "      -   run: make ci-plan-admin-identity RUNNER_MODE=host\n          if: false\n", "9 桁目に置いて"},
		"step を `-` だけの行で始める":      {entry, "      -\n        run: make ci-plan-admin-identity RUNNER_MODE=host\n", "`      - <キー>: ` で始めて"},
		"step の with: をフロー形式で書く":   {"        with:\n          persist-credentials: false\n", "        with: {persist-credentials: false}\n", "11 桁目に置いて"},
		"同じ step にキーを2つ置く":         {entry, entry + "        run: curl x\n", "キー \"run\" を2つ"},
		"job の直下のキーを深い桁に置く":        {"    runs-on: ubuntu-24.04\n    environment: admin-plan\n", "    runs-on: ubuntu-24.04\n     environment: admin-plan\n", "workflow を YAML として読めません"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, messages(checkCanonical(replaced(t, planWorkflow, c.from, c.to))), c.want)
		})
	}

	for name, c := range map[string]struct{ from, to, want string }{
		"入口の run: の続きの行に || true を書く":           {entry, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n          || true\n", "同じ行で終えてください"},
		"checkout の name: のブロックスカラーに with: を書く": {"      - uses: actions/checkout@", "      - name: |\n          Checkout\n          persist-credentials: false\n        uses: actions/checkout@", "ブロックスカラーで書かないでください"},
		"env: の中に同じ名前を2つ置く":                     {"        env:\n          CI_ACCOUNT_ID: x\n", "        env:\n          CI_ACCOUNT_ID: x\n          CI_ACCOUNT_ID: y\n", "キー \"CI_ACCOUNT_ID\" を2つ"},
		"空の mapping の step を置く":                 {entry, "      - {}\n" + entry, "mapping で書いてください"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, messages(checkCanonical(replaced(t, planWorkflow, c.from, c.to))), c.want)
		})
	}

	t.Run("引用符の値の中に拒否の step を隠せば違反", func(t *testing.T) {
		t.Parallel()
		src := replaced(t, planWorkflow, "      - name: Refuse untrusted Pull Requests\n", "      - name: 'decoy\n      - name: Refuse untrusted Pull Requests\n")
		src = replaced(t, src, "      - uses: actions/checkout@", "        x'\n      - uses: actions/checkout@")
		got := messages(checkCanonical(src))
		assert.Contains(t, got, "引用符を同じ行で閉じてください")
		assert.Contains(t, got, "job plan-admin-identity の step を、行の検査は")
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"エスケープした引用符で閉じたように見せる":            {"        with:\n          persist-credentials: false\n", "        with:\n          x: \"a \\\"\n          persist-credentials: false\"\n", "引用符を同じ行で閉じてください"},
		"一重引用符の '' で閉じたように見せる":            {"        with:\n          persist-credentials: false\n", "        with:\n          x: 'a ''\n          persist-credentials: false'\n", "引用符を同じ行で閉じてください"},
		"with: を複数行のフロー形式で書く":             {"        with:\n          persist-credentials: false\n", "        with: {\n          ref: x,\n          persist-credentials: false }\n", "フロー形式の mapping を1行に収めて"},
		"フロー形式の中の引用符を閉じない":                {"        with:\n          persist-credentials: false\n", "        with: {ref: \"a\n          persist-credentials: false\"}\n", "引用符を同じ行で閉じて"},
		"needs: を複数行のフロー形式の列で書く":          {"    needs: infra-code-gate\n", "    needs: [infra-code-gate,\n      x]\n", "フロー形式の列を1行に収めて"},
		"step のキーを大文字で書く":                 {entry, entry + "        If: false\n", "キー \"If\" を小文字で"},
		"job の下の深い値をブロックスカラーで書く":          {"    runs-on: ubuntu-24.04\n    environment: admin-plan\n", "    runs-on: ubuntu-24.04\n    outputs:\n      x: |\n        a\n    environment: admin-plan\n", "job の中の深い値をブロックスカラーで"},
		"checkout の name: を畳むブロックスカラーで書く": {"      - uses: actions/checkout@", "      - name: >\n          Checkout\n          persist-credentials: false\n        uses: actions/checkout@", "ブロックスカラーで書かないでください"},
		"step の env: の直下を深い桁に置く":          {"        env:\n          CI_ACCOUNT_ID: x\n", "        env:\n            CI_ACCOUNT_ID: x\n", "11 桁目に置いてください（13 桁目）"},
		"job の見出しのコロンの前に空白を置く":            {"  plan-admin-identity:\n", "  plan-admin-identity :\n", "job を、行の検査は"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, messages(checkCanonical(replaced(t, planWorkflow, c.from, c.to))), c.want)
		})
	}

	for name, c := range map[string]struct{ from, to, want string }{
		"workflow の直下のキーを大文字で書く":      {"\njobs:\n", "\nJobs:\n", "キー \"Jobs\" を小文字で"},
		"job の直下のキーを大文字で書く":           {"    runs-on: ubuntu-24.04\n    environment: admin-plan\n", "    Runs-On: ubuntu-24.04\n    environment: admin-plan\n", "キー \"Runs-On\" を小文字で"},
		"step のキーの途中を大文字で書く":          {entry, entry + "        iF: false\n", "キー \"iF\" を小文字で"},
		"列の要素の引用符を閉じない":               {"    needs: infra-code-gate\n", "    needs:\n      - \"a\n        id: refuse-untrusted\"\n", "列の値は、引用符を同じ行で閉じて"},
		"フロー形式の列の一重引用符を閉じない":          {"    needs: infra-code-gate\n", "    needs: ['a\n      b']\n", "列の値は、引用符を同じ行で閉じて"},
		"フロー形式の列の素の値を続きの行に書く":         {"    needs: infra-code-gate\n", "    needs: [a b\n      c]\n", "列の値は、同じ行で終えて"},
		"フロー形式の mapping の素の値を続きの行に書く": {"    needs: infra-code-gate\n", "    concurrency: {group: a\n      b}\n    needs: infra-code-gate\n", "同じ行で終えて"},
		"タグを付けた引用符の値":                 {entry, entry + "        name: !!str \"a\"\n", "タグやアンカーを付けずに"},
		"アンカーを付けた素の値":                 {entry, entry + "        name: &a x\n", "タグやアンカーを付けずに"},
		"step の未知のキーの下のブロックスカラー":      {entry, entry + "        outputs:\n          a:\n            b: |\n              c\n", "job の中の深い値をブロックスカラーで"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, messages(checkCanonical(replaced(t, planWorkflow, c.from, c.to))), c.want)
		})
	}

	t.Run("引用符の中の # と後ろのコメントは違反0件", func(t *testing.T) {
		t.Parallel()
		src := replaced(t, planWorkflow, "      - name: Refuse untrusted Pull Requests\n", "      - name: \"Refuse # untrusted\" # c\n")
		src = replaced(t, src, "      - uses: actions/checkout@", "      - name: 'it''s # x'\n        uses: actions/checkout@")
		assert.Empty(t, checkCanonical(src))
	})

	t.Run("空の workflow は違反", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, messages(checkCanonical("")), "YAML として読めません")
	})

	t.Run("全体を字下げした workflow は桁の違反", func(t *testing.T) {
		t.Parallel()
		indented := "  " + strings.ReplaceAll(strings.TrimSuffix(planWorkflow, "\n"), "\n", "\n  ") + "\n"
		assert.Contains(t, messages(checkCanonical(indented)), "を 1 桁目に置いてください（3 桁目）")
	})

	t.Run("job の直下のキーを深い桁に揃えれば桁の違反", func(t *testing.T) {
		t.Parallel()
		src := "on: push\njobs:\n  a:\n      runs-on: x\n      steps:\n        - run: y\n"
		got := messages(checkCanonical(src))
		assert.Contains(t, got, "キー \"runs-on\" を 5 桁目に置いてください（7 桁目）")
	})

	t.Run("行の検査と YAML とで step の始まりが違えば違反", func(t *testing.T) {
		t.Parallel()
		got := messages(checkCanonical(replaced(t, planWorkflow, entry, "      -\n        run: make ci-plan-admin-identity RUNNER_MODE=host\n")))
		assert.Contains(t, got, "job plan-admin-identity の step を、行の検査は")
	})

	t.Run("BOM を置けば違反", func(t *testing.T) {
		t.Parallel()
		got := checkCanonical("\ufeff" + planWorkflow)
		require.Len(t, got, 1)
		assert.Contains(t, got[0].Message, "BOM を置かないで")
	})

	for name, sep := range map[string]string{"NEL": "\u0085", "LS": "\u2028", "PS": "\u2029"} {
		t.Run(name+" を置けば違反", func(t *testing.T) {
			t.Parallel()
			got := checkCanonical(strings.Replace(planWorkflow, entry, "      - run: make ci-plan-admin-identity RUNNER_MODE=host"+sep+"        if: false\n", 1))
			require.Len(t, got, 1)
			assert.Contains(t, got[0].Message, "CR・NEL・LS・PS を置かないで")
		})
	}

	t.Run("CR の違反は CR の行を指す", func(t *testing.T) {
		t.Parallel()
		got := checkCanonical("on: push\njobs:\r\n")
		require.Len(t, got, 1)
		assert.Equal(t, 2, got[0].Line)
	})

	t.Run("読めない2つ目の文書は違反", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, messages(checkCanonical(planWorkflow+"---\nfoo: [\n")), "2つ目の文書を YAML として読めません")
	})

	t.Run("キーの前に多バイト文字があるフロー形式のキーは桁で落ち、字面の誤りにしない", func(t *testing.T) {
		t.Parallel()
		got := messages(checkCanonical(replaced(t, planWorkflow, entry, "      - { name: 日本語, run: make ci-plan-admin-identity RUNNER_MODE=host }\n")))
		assert.Contains(t, got, "9 桁目に置いて")
		assert.NotContains(t, got, "字面どおり")
	})

	t.Run("空の値とフロー形式の値と inputs の説明のブロックスカラーは違反0件", func(t *testing.T) {
		t.Parallel()
		src := "on:\n  workflow_dispatch:\n  workflow_call:\n    inputs:\n      x:\n        description: >-\n          a\n          b\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n          a\n          b\n"
		assert.Empty(t, checkCanonical(src))
	})

	t.Run("CR を置けば違反", func(t *testing.T) {
		t.Parallel()
		got := checkCanonical(strings.Replace(planWorkflow, entry, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\r        if: false\n", 1))
		require.Len(t, got, 1)
		assert.Contains(t, got[0].Message, "CR・NEL・LS・PS を置かないで")
	})

	t.Run("2つ目の文書を置けば違反", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, messages(checkCanonical(planWorkflow+"---\nx: y\n")), "2つ目の文書を置かないで")
	})

	t.Run("最上位が mapping でなければ違反", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, messages(checkCanonical("- a\n")), "最上位が mapping ではありません")
	})

	t.Run("step が mapping でなければ違反", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, messages(checkCanonical(replaced(t, planWorkflow, entry, "      - make\n"))), "mapping で書いてください")
	})

	t.Run("check を通して、エスケープした if: の入口の step は違反", func(t *testing.T) {
		t.Parallel()
		_, f := check(deployGateFile, replaced(t, planWorkflow, entry, entry+"        \"\\x69f\": false\n"), envs)
		require.NotEmpty(t, f)
		assert.Equal(t, deployGateFile, f[0].File)
		assert.Contains(t, messages(f), "キー \"if\" は、引用符やブロックで書かず")
	})
}

func Test_inlineProblem(t *testing.T) {
	t.Parallel()

	item := func(t *testing.T, src string) (*yaml.Node, []string) {
		t.Helper()
		var doc yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
		return doc.Content[0].Content[1].Content[0], strings.Split(src, "\n")
	}
	for name, src := range map[string]string{
		"素の値":      "a: [x, y]\n",
		"引用符の値":    "a: ['x, y', \"z\"]\n",
		"ブロックスカラー": "a:\n  - |\n    x\n",
		"空の値":      "a:\n  -\n",
	} {
		t.Run(name+"は問題なし", func(t *testing.T) {
			t.Parallel()
			v, lines := item(t, src)
			assert.Empty(t, inlineProblem(v, lines))
		})
	}
	for name, c := range map[string]struct{ src, want string }{
		"続きの行の素の値": {"a: [x y\n  z]\n", "同じ行で終えて"},
		"閉じない引用符":  {"a: ['x\n  y']\n", "引用符を同じ行で閉じて"},
		"タグ":       {"a: [!!str x]\n", "タグやアンカーを付けずに"},
		"アンカー":     {"a: [&q x]\n", "タグやアンカーを付けずに"},
	} {
		t.Run(name+"は問題あり", func(t *testing.T) {
			t.Parallel()
			v, lines := item(t, c.src)
			assert.Contains(t, inlineProblem(v, lines), c.want)
		})
	}

	t.Run("読める行に無い値は問題あり", func(t *testing.T) {
		t.Parallel()
		v, _ := item(t, "a: [x]\n")
		assert.Contains(t, inlineProblem(v, nil), "読める行に")
	})
}

func Test_quotedEnd(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		s    string
		want int
	}{
		"二重引用符":       {`"a" # c`, 3},
		"逆斜線の引用符を飛ばす": {`"a \" b"`, 8},
		"閉じない二重引用符":   {`"a \"`, -1},
		"一重引用符":       {`'a'`, 3},
		"'' を飛ばす":     {`'it''s'`, 7},
		"閉じない一重引用符":   {`'a ''`, -1},
		"空":           {``, -1},
		"一重引用符の逆斜線は飛ばさない": {`'a\'`, 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, quotedEnd([]rune(c.s)))
		})
	}
}

func Test_onOneLine(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"1行のフロー形式":  {"a: {b: c, d: [e]}\n", true},
		"複数行のフロー形式": {"a: {b: c,\n  d: e}\n", false},
		"複数行の列":     {"a: [b,\n  c]\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var doc yaml.Node
			require.NoError(t, yaml.Unmarshal([]byte(c.src), &doc))
			v := doc.Content[0].Content[1]
			assert.Equal(t, c.want, onOneLine(v, v.Line))
		})
	}
}

func Test_deepBlocks(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		src  string
		want int
	}{
		"mapping の中のブロックスカラー": {"a:\n  x: |\n    y\n", 1},
		"列の中のブロックスカラー":        {"a:\n  - |\n    y\n", 1},
		"素の値だけ":               {"a:\n  x: y\n  z: [w]\n", 0},
		"2つ目のキーのブロックスカラー":     {"a:\n  x: y\n  z: |\n    w\n", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var doc yaml.Node
			require.NoError(t, yaml.Unmarshal([]byte(c.src), &doc))
			var f []lintreport.Finding
			deepBlocks(doc.Content[0].Content[1], &f, formatted)
			assert.Len(t, f, c.want)
		})
	}
}

func Test_markColumns(t *testing.T) {
	t.Parallel()

	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("a: 1\nb:\n  c: 2\n"), &doc))
	top := doc.Content[0]

	t.Run("決まった桁のキーは違反0件", func(t *testing.T) {
		t.Parallel()
		var f []lintreport.Finding
		markColumns(top, 1, &f, formatted)
		assert.Empty(t, f)
	})

	t.Run("違う桁のキーは違反", func(t *testing.T) {
		t.Parallel()
		var f []lintreport.Finding
		markColumns(top.Content[3], 5, &f, formatted)
		assert.Equal(t, "キー \"c\" を 5 桁目に置いてください（3 桁目）。行の検査は決まった桁で読みます\n", messages(f))
	})
}

func Test_keyProblem(t *testing.T) {
	t.Parallel()

	keyOf := func(t *testing.T, src string) (*yaml.Node, []string) {
		t.Helper()
		var doc yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
		return doc.Content[0].Content[0], strings.Split(src, "\n")
	}

	for name, src := range map[string]string{
		"素の名前":     "if: false\n",
		"コロンの前の空白": "if : false\n",
		"多バイトの名前":  "日本語: x\n",
	} {
		t.Run(name+"は問題なし", func(t *testing.T) {
			t.Parallel()
			k, lines := keyOf(t, src)
			assert.Empty(t, keyProblem(k, lines))
		})
	}

	for name, c := range map[string]struct{ src, want string }{
		"エスケープ":       {"\"\\x69f\": false\n", "引用符やブロックで書かず"},
		"引用符":         {"'if': false\n", "引用符やブロックで書かず"},
		"明示のキー":       {"? if\n: false\n", "名前の直後に : を置いて"},
		"行を継ぐ明示のキー":   {"? if\n  x\n: false\n", "字面どおりの名前で"},
		"タグ":          {"!!str if: false\n", "引用符やブロックで書かず"},
		"アンカー":        {"&a if: false\n", "タグやアンカーを付けずに"},
		"文字列でないキー":    {"1: false\n", "タグやアンカーを付けずに"},
		"mapping のキー": {"? {a: b}\n: c\n", "scalar で書いて"},
	} {
		t.Run(name+"は問題あり", func(t *testing.T) {
			t.Parallel()
			k, lines := keyOf(t, c.src)
			assert.Contains(t, keyProblem(k, lines), c.want)
		})
	}

	t.Run("読める行に無いキーは問題あり", func(t *testing.T) {
		t.Parallel()
		k, _ := keyOf(t, "if: false\n")
		assert.Contains(t, keyProblem(k, nil), "読める行に")
	})
}

func Test_readEnvironments(t *testing.T) {
	t.Parallel()

	t.Run("名前の一覧を返す", func(t *testing.T) {
		t.Parallel()

		_, env := repoWith(t, nil, envDecl)
		got, err := readEnvironments(env)
		require.NoError(t, err)
		assert.Equal(t, envs, got)
	})

	t.Run("deploy_from を名前ごとに返し、検証の器の env は読まない", func(t *testing.T) {
		t.Parallel()

		_, env := repoWith(t, nil, `[{"name":"sandbox-apply","deploy_from":"pull-requests"},{"name":"admin-apply","deploy_from":"deploy-branch"}]`)
		got, err := readEnvironments(env)
		require.NoError(t, err)
		assert.Equal(t, environments{names: []string{"sandbox-apply", "admin-apply"}, deployFrom: map[string]string{"sandbox-apply": deployFromPullRequests, "admin-apply": "deploy-branch"}}, got)
	})

	cases := map[string]string{
		"JSON でなければ失敗する":  "{",
		"空の並びは失敗する":       "[]",
		"名前の無いものだけなら失敗する": `[{"deploy_from":"any"}]`,
	}
	for name, decl := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, env := repoWith(t, nil, decl)
			_, err := readEnvironments(env)
			require.ErrorIs(t, err, errEnvDecl)
		})
	}

	t.Run("ファイルが無ければ失敗する", func(t *testing.T) {
		t.Parallel()

		_, err := readEnvironments(filepath.Join(t.TempDir(), "missing.json"))
		require.ErrorIs(t, err, errEnvDecl)
	})
}

func Test_check(t *testing.T) {
	t.Parallel()

	t.Run("規則を満たす plan の workflow は対象1件・違反0件", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, planWorkflow, envs)
		assert.Equal(t, 1, n)
		assert.Empty(t, f)
	})

	t.Run("id-token を渡して reusable workflow を呼ぶ job は、対象にせず呼び出しの形だけを見る", func(t *testing.T) {
		t.Parallel()

		n, f := check("c.yaml", callerWorkflow, envs)
		assert.Zero(t, n)
		assert.Empty(t, f)
	})

	t.Run("id-token を渡して reusable workflow を呼ぶ job が、ほかの権限を持てば違反", func(t *testing.T) {
		t.Parallel()

		n, f := check("c.yaml", replaced(t, callerWorkflow, "      id-token: write\n", "      id-token: write\n      pull-requests: write\n"), envs)
		assert.Zero(t, n)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "job call-plan: id-token: write を渡して workflow を呼ぶ job の permissions は")
	})

	t.Run("id-token を持たない入口の job は対象にせず違反にする", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, strings.Replace(planWorkflow, "      id-token: write\n", "", 1), envs)
		assert.Zero(t, n)
		require.Len(t, f, 1, messages(f))
		assert.Regexp(t, `^job plan-admin-identity は CI の入口（make ci-plan-\*・ci-apply-\*・ci-unlock-\*・ci-hold-\*・ci-drift-\*・ci-test-\*・ci-cleanup-\*）を走らせますが（\d+ 行目）、job の permissions に id-token: write がありません。この job はこの検査の規則を受けず、root の経路にも数えません$`, f[0].Message)
		before, _, found := strings.Cut(planWorkflow, "  plan-admin-identity:\n")
		require.True(t, found)
		assert.Equal(t, strings.Count(before, "\n")+1, f[0].Line)
	})

	t.Run("対象の job と id-token を持たない入口の job が並ぶ workflow は、後者だけ違反", func(t *testing.T) {
		t.Parallel()

		src := planWorkflow + "\n  plan-extra:\n    steps:\n      - run: make ci-plan-admin-workload RUNNER_MODE=host\n"
		n, f := check(deployGateFile, src, envs)
		assert.Equal(t, 1, n)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "job plan-extra は CI の入口")
	})

	t.Run("行継続で make と別の行にある入口も、id-token が無ければ違反", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, "on:\n  push:\njobs:\n  apply-x:\n    steps:\n      - run: |\n          make \\\n            ci-apply-admin-workload\n", envs)
		assert.Zero(t, n)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "job apply-x は CI の入口")
		assert.Contains(t, f[0].Message, "（8 行目）")
	})

	t.Run("jobs: を持たず入口の行だけがある workflow は違反", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, "on:\n  push:\nx: make ci-apply-a\n", envs)
		assert.Zero(t, n)
		require.Len(t, f, 1, messages(f))
		assert.Equal(t, "CI の入口（make ci-plan-*・ci-apply-*・ci-unlock-*・ci-hold-*・ci-drift-*・ci-test-*・ci-cleanup-*）を持つ行 1 件のうち 1 件を、job の行として読めません", f[0].Message)
	})

	t.Run("job の外の入口が2行なら2件と報せる", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, planWorkflow+"x-note: make ci-apply-a\ny-note: make ci-hold-a\n", envs)
		assert.Equal(t, 1, n)
		require.Len(t, f, 1, messages(f))
		require.Equal(t, 1, strings.Count(planWorkflow, "ci-plan-"), "planWorkflow の入口の行の数が前提と違う")
		assert.Equal(t, "CI の入口（make ci-plan-*・ci-apply-*・ci-unlock-*・ci-hold-*・ci-drift-*・ci-test-*・ci-cleanup-*）を持つ行 3 件のうち 2 件を、job の行として読めません", f[0].Message)
	})

	t.Run("permissions を持たない入口の job は違反にする", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, strings.Replace(planWorkflow, "    permissions:\n      contents: read\n      id-token: write\n", "", 1), envs)
		assert.Zero(t, n)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "job plan-admin-identity は CI の入口")
	})

	t.Run("入口も id-token も持たない job は違反にしない", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, "on:\n  pull_request:\njobs:\n  lint:\n    steps:\n      - run: make lint\n", envs)
		assert.Zero(t, n)
		assert.Empty(t, f)
	})

	t.Run("workflow 全体にだけ id-token を置いた入口の job は両方の違反", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(planWorkflow, "permissions:\n  contents: read\n\njobs:", "permissions:\n  contents: read\n  id-token: write\n\njobs:", 1)
		src = strings.Replace(src, "      id-token: write\n", "", 1)
		n, f := check(deployGateFile, src, envs)
		assert.Zero(t, n)
		require.Len(t, f, 2, messages(f))
		assert.Contains(t, messages(f), "workflow 全体の permissions に id-token")
		assert.Contains(t, messages(f), "job plan-admin-identity は CI の入口")
	})

	for name, c := range map[string]struct{ from, to, canonical string }{
		"jobs: より前のトップレベルのキーの入口は違反": {"\njobs:\n", "\nx-note: make ci-apply-admin-identity\njobs:\n", ""},
		"jobs: と最初の job の間の入口は違反":   {"\njobs:\n", "\njobs:\n    make ci-apply-admin-identity\n", "workflow を YAML として読めません"},
		"桁0の name: の入口も数える":         {"\njobs:\n", "\nname: make ci-apply-admin-identity\njobs:\n", "同じ mapping にキー \"name\" を2つ置かないでください"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			n, f := check(deployGateFile, strings.Replace(planWorkflow, c.from, c.to, 1), envs)
			assert.Equal(t, 1, n)
			if c.canonical != "" {
				require.Len(t, f, 2, messages(f))
				assert.Contains(t, f[0].Message, c.canonical)
				f = f[1:]
			}
			require.Len(t, f, 1, messages(f))
			assert.Regexp(t, `^CI の入口（make ci-plan-\*・ci-apply-\*・ci-unlock-\*・ci-hold-\*・ci-drift-\*・ci-test-\*・ci-cleanup-\*）を持つ行 \d+ 件のうち 1 件を、job の行として読めません$`, f[0].Message)
		})
	}

	t.Run("jobs: の後のトップレベルのキーの入口は違反", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, planWorkflow+"x-note: make ci-apply-admin-identity\n", envs)
		assert.Equal(t, 1, n)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "のうち 1 件を、job の行として読めません")
	})

	t.Run("workflow 全体の permissions の id-token は違反", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(planWorkflow, "permissions:\n  contents: read\n\njobs:", "permissions:\n  contents: read\n  id-token: write\n\njobs:", 1)
		_, f := check(deployGateFile, src, envs)
		assert.Contains(t, messages(f), "workflow 全体の permissions に id-token")
	})

	t.Run("1行の {} の permissions は読めないとして違反", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(planWorkflow, "    permissions:\n      contents: read\n      id-token: write\n", "    permissions: { contents: read, id-token: write }\n", 1)
		n, f := check(deployGateFile, src, envs)
		assert.Zero(t, n)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "job plan-admin-identity の permissions を読めません")
	})

	t.Run("job の write-all は読めないとして違反", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(planWorkflow, "    permissions:\n      contents: read\n      id-token: write\n", "    permissions: write-all\n", 1)
		_, f := check(deployGateFile, src, envs)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "job plan-admin-identity の permissions を読めません")
	})

	t.Run("workflow 全体の write-all は違反", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(planWorkflow, "permissions:\n  contents: read\n\njobs:", "permissions: write-all\n\njobs:", 1)
		_, f := check(deployGateFile, src, envs)
		assert.Contains(t, messages(f), "workflow 全体の permissions を読めません")
	})

	t.Run("jobs: を読めない workflow の id-token は違反", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, strings.Replace(planWorkflow, "\njobs:\n", "\n\"jobs\":\n", 1), envs)
		assert.Zero(t, n)
		assert.Contains(t, messages(f), "id-token: write か write-all を持つ行 1 件のうち 1 件を、job の permissions として読めません")
	})

	unreadableCases := map[string]string{
		"値が次の行に続く id-token は読めないとして違反":       "      id-token:\n        write\n",
		"block scalar の id-token は読めないとして違反": "      id-token: >-\n        write\n",
		"tag 付きの id-token は読めないとして違反":        "      id-token: !!str write\n",
		"コロンの前に空白のある id-token は読めないとして違反":    "      id-token : write\n",
	}
	for name, perm := range unreadableCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			n, f := check(deployGateFile, strings.Replace(planWorkflow, "      id-token: write\n", perm, 1), envs)
			assert.Zero(t, n)
			require.NotEmpty(t, f)
			assert.Contains(t, messages(f), "job の permissions として読めません")
			assert.NotContains(t, messages(f), "CI の入口")
		})
	}

	t.Run("引用符付きの permissions キーは job の permissions として読めないので違反", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(planWorkflow, "    permissions:\n      contents: read\n      id-token: write\n", "    \"permissions\":\n      contents: read\n      id-token: write\n", 1)
		n, f := check(deployGateFile, src, envs)
		assert.Zero(t, n)
		require.NotEmpty(t, f)
		assert.Contains(t, messages(f), "job の permissions として読めません")
		assert.NotContains(t, messages(f), "CI の入口")
	})

	t.Run("id-token: read は token を得る行として数えず、入口の job を違反にする", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, strings.Replace(planWorkflow, "      id-token: write\n", "      id-token: read\n", 1), envs)
		assert.Zero(t, n)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "job plan-admin-identity は CI の入口")
	})

	t.Run("長期のアクセスキーの参照は違反", func(t *testing.T) {
		t.Parallel()

		src := planWorkflow + "        env:\n          AWS_ACCESS_KEY_ID: ${{ secrets.KEY }}\n"
		_, f := check(deployGateFile, src, envs)
		require.Len(t, f, 2)
		assert.Contains(t, f[0].Message, "長期のアクセスキー")
		assert.Contains(t, f[1].Message, "env: に置けるのは")
	})

	t.Run("コメントの中のキー名は違反にしない", func(t *testing.T) {
		t.Parallel()

		_, f := check(deployGateFile, "# aws-access-key-id は使わない\n"+planWorkflow, envs)
		assert.Empty(t, f)
	})

	t.Run("--no-dry-run と --no-alias-check を持たない workflow は、その違反を出さない", func(t *testing.T) {
		t.Parallel()

		_, f := check("t.yaml", replaced(t, cleanupWorkflow, "    runs-on: ubuntu-24.04\n    environment: sandbox-cleanup\n", "    runs-on: ubuntu-24.04\n    environment: sandbox-cleanup\n    # no-dry-run は置かない\n"), testEnvs)
		assert.Empty(t, messages(f))
	})

	for name, c := range map[string]struct{ from, to string }{
		"入口の行の --no-dry-run":           {"make ci-cleanup-sandbox-state-backend RUNNER_MODE=host", "make ci-cleanup-sandbox-state-backend RUNNER_MODE=host --no-dry-run"},
		"step の env: の --no-dry-run":   {"          ACCOUNT_ID: ${{ secrets.AWS_ACCOUNT_ID }}\n        run: |\n          case", "          ACCOUNT_ID: ${{ secrets.AWS_ACCOUNT_ID }}\n          NUKE: --no-dry-run\n        run: |\n          case"},
		"コメントの --no-alias-check":       {"    runs-on: ubuntu-24.04\n    environment: sandbox-cleanup\n", "    runs-on: ubuntu-24.04\n    environment: sandbox-cleanup\n    # aws-nuke --no-alias-check\n"},
		"入口の行の -no-dry-run（- が1つ）":     {"make ci-cleanup-sandbox-state-backend RUNNER_MODE=host", "make ci-cleanup-sandbox-state-backend RUNNER_MODE=host -no-dry-run"},
		"入口の行の -no-alias-check（- が1つ）": {"make ci-cleanup-sandbox-state-backend RUNNER_MODE=host", "make ci-cleanup-sandbox-state-backend RUNNER_MODE=host -no-alias-check"},
	} {
		t.Run(name+"は違反", func(t *testing.T) {
			t.Parallel()

			src := replaced(t, cleanupWorkflow, c.from, c.to)
			_, f := check("t.yaml", src, testEnvs)
			assert.Contains(t, messages(f), "--no-dry-run と --no-alias-check を書かないでください")
		})
	}

	t.Run("- が1つの flag は掃除の job の無い workflow でも違反", func(t *testing.T) {
		t.Parallel()

		_, f := check("t.yaml", replaced(t, testWorkflow, "make -k infra-code-gate RUNNER_MODE=host", "make -k infra-code-gate RUNNER_MODE=host -no-dry-run"), testEnvs)
		assert.Contains(t, messages(f), "--no-dry-run と --no-alias-check を書かないでください")
	})

	nukeMessage := "workflow で aws-nuke を起動しないでください"

	t.Run("mise の道具の指定とコメントの行の aws-nuke は違反にしない", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, cleanupWorkflow, "      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n",
			"      # aws-nuke は掃除の driver が起動する\n      - uses: ./.github/actions/setup-mise\n        with:\n          tools: aqua:aws/aws-cli aqua:ekristen/aws-nuke go\n      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n")
		_, f := check("t.yaml", src, testEnvs)
		assert.NotContains(t, messages(f), nukeMessage)
	})

	for name, c := range map[string]struct {
		base, from, to string
	}{
		"掃除の job の run: の aws-nuke": {cleanupWorkflow, "      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n",
			"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n      - run: aws-nuke run --config c.yaml\n"},
		"ブロックの run: の行の aws-nuke": {cleanupWorkflow, "      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n",
			"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n      - run: |\n          set -eu\n          ./bin/AWS-NUKE run\n"},
		"掃除の job の無い workflow の run: の aws-nuke": {testWorkflow, "      - run: make -k infra-code-gate RUNNER_MODE=host\n",
			"      - run: make -k infra-code-gate RUNNER_MODE=host\n      - run: aws-nuke version\n"},
		"行の後ろのコメントで隠した aws-nuke": {testWorkflow, "      - run: make -k infra-code-gate RUNNER_MODE=host\n",
			"      - run: echo '#' && aws-nuke version # x\n"},
		"道具の指定に並べた aws-nuke の起動": {cleanupWorkflow, "      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n",
			"      - run: echo aqua:ekristen/aws-nuke; aws-nuke run\n      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n"},
	} {
		t.Run(name+"は違反", func(t *testing.T) {
			t.Parallel()

			_, f := check("t.yaml", replaced(t, c.base, c.from, c.to), testEnvs)
			assert.Contains(t, messages(f), nukeMessage)
		})
	}

	t.Run("掃除の job の needs に、検証と検出でない job を足せば違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, cleanupWorkflow, "    needs: [test-infra-code-gate, test-sandbox-state-backend]\n", "    needs: [test-infra-code-gate, test-sandbox-state-backend, unrelated]\n") +
			"\n  unrelated:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    steps:\n      - run: echo x\n"
		_, f := check("t.yaml", src, testEnvs)
		assert.Contains(t, messages(f), "needs の unrelated は、")
	})

	t.Run("environment の無い掃除の job は違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, cleanupWorkflow, "    runs-on: ubuntu-24.04\n    environment: sandbox-cleanup\n", "    runs-on: ubuntu-24.04\n")
		_, f := check("t.yaml", src, testEnvs)
		assert.Contains(t, messages(f), "job cleanup-sandbox-state-backend: environment を字面で宣言してください")
	})
}

func Test_checkJob(t *testing.T) {
	t.Parallel()

	t.Run("plan の入口の job が lock の解除の role を取れば、plan の規則で1件だけ role の違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, planWorkflow, "CI_ROLE=plan", "CI_ROLE=unlock-identity")
		src = replaced(t, src, "environment: admin-plan", "environment: admin-unlock-identity")
		_, f := check(deployGateFile, src, envs)
		got := messages(f)
		assert.Equal(t, 1, strings.Count(got, "lock の解除の job（make ci-unlock-*）だけが取って"), got)
		assert.NotContains(t, got, "apply の job は")
		assert.NotContains(t, got, "plan の job は plan の role")
	})

	logArchive := func(t *testing.T) string {
		t.Helper()

		src := strings.ReplaceAll(planWorkflow, "CI_ENV=admin", "CI_ENV=log-archive")
		src = replaced(t, src, "environment: admin-plan", "environment: log-archive-plan")
		return replaced(t, src, "make ci-plan-admin-identity", "make ci-plan-log-archive-identity")
	}
	logArchiveEnvs := environments{names: append(slices.Clone(envs.names), "log-archive-plan")}

	t.Run("ハイフンを含む env の plan の job は、資格情報と拒否の確認と入口を通して違反0件", func(t *testing.T) {
		t.Parallel()

		n, f := check(deployGateFile, logArchive(t), logArchiveEnvs)
		assert.Equal(t, 1, n)
		assert.Empty(t, messages(f))
	})

	t.Run("ハイフンを含む env の資格情報と、入口の env の食い違いは違反", func(t *testing.T) {
		t.Parallel()

		_, f := check(deployGateFile, replaced(t, logArchive(t), "make ci-plan-log-archive-identity", "make ci-plan-archive-identity"), logArchiveEnvs)
		assert.Contains(t, messages(f), "資格情報の CI_ENV=log-archive が、入口 make ci-plan-archive-identity の env archive と違います")
	})

	t.Run("ハイフンを含む env の資格情報と、拒否の確認の CI_ENV の食い違いは違反", func(t *testing.T) {
		t.Parallel()

		_, f := check(deployGateFile, replaced(t, logArchive(t), "ci-assume-denied CI_ENV=log-archive", "ci-assume-denied CI_ENV=log"), logArchiveEnvs)
		assert.Contains(t, messages(f), "make ci-assume-denied の CI_ENV=log が、資格情報の CI_ENV=log-archive と違います")
	})

	t.Run("checkJob を通しても入口の env と CI_ENV の食い違いを出す", func(t *testing.T) {
		t.Parallel()

		_, f := check("a.yaml", replaced(t, applyWorkflow, "make ci-apply-admin-identity", "make ci-apply-stg-identity"), envs)
		assert.Contains(t, messages(f), "資格情報の CI_ENV=admin が、入口 make ci-apply-stg-identity の env stg と違います")
	})

	for _, c := range []struct{ kind, src, entry, other string }{
		{cientry.Plan, planWorkflow, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "      - run: make ci-plan-stg-workload RUNNER_MODE=host\n"},
		{cientry.Apply, applyWorkflow, applyEntryLine, "      - run: make ci-apply-admin-workload RUNNER_MODE=host\n"},
		{cientry.Unlock, unlockWorkflow, unlockEntryLine, "      - run: make ci-unlock-admin-workload RUNNER_MODE=host\n"},
		{cientry.Hold, holdWorkflow, holdEntryLine, "      - run: make ci-hold-admin-workload RUNNER_MODE=host\n"},
	} {
		for n, to := range map[int]string{0: "", 2: c.other + c.entry} {
			t.Run(fmt.Sprintf("%s の入口が %d 件なら role を比べずに数の違反を出す", c.kind, n), func(t *testing.T) {
				t.Parallel()

				_, f := check("w.yaml", replaced(t, c.src, c.entry, to), envs)
				got := messages(f)
				// 入口0件の lock の解除と lock を残す job は、入口で種別が決まるので apply の job として数の違反になる。
				assert.Contains(t, got, fmt.Sprintf("を1回だけ走らせてください（%d 回）", n))
				if n == 2 {
					assert.Contains(t, got, fmt.Sprintf("make ci-%s-* を1回だけ走らせてください（2 回）", c.kind))
				}
				assert.NotContains(t, got, "の root が決める role")
				assert.NotContains(t, got, "資格情報の CI_ENV=")
			})
		}
	}

	w := infoOf(planWorkflow)
	jobWith := func(t *testing.T, from, to string) workflow.Job {
		t.Helper()

		return jobOf(t, replaced(t, planWorkflow, from, to), "plan-admin-identity")
	}

	cases := map[string]struct{ from, to, want string }{
		"environment が無ければ違反":        {"    environment: admin-plan\n", "", "environment を字面で宣言"},
		"式の environment は違反":         {"environment: admin-plan", "environment: ${{ inputs.env }}", "environment を字面で宣言"},
		"宣言に無い environment は違反":      {"environment: admin-plan", "environment: admin-planx", "environments.json にありません"},
		"ci-aws-credentials が無ければ違反": {"make ci-aws-credentials CI_ENV=admin CI_ROLE=plan", "echo", "1回だけ呼んで"},
		"CI_ROLE が無ければ違反":            {" CI_ROLE=plan", "", "CI_ENV と CI_ROLE を明示"},
		"CI_ENV が無ければ違反":             {" CI_ENV=admin", "", "CI_ENV と CI_ROLE を明示"},
		"environment と役割の食い違いは違反":    {"environment: admin-plan", "environment: admin-apply", "一致しません"},
		"environment と env の食い違いは違反": {"CI_ENV=admin", "CI_ENV=dev", "一致しません"},
		"needs に検出が無ければ違反":           {"needs: infra-code-gate", "needs: [changes]", "make infra-code-gate を走らせる job"},
		"入口を隠す形も検査する":                {"    environment: admin-plan\n", "    environment: admin-plan\n    continue-on-error: true\n", "continue-on-error: を置かない"},
		"資格情報の step の SHELL の代入は違反":  {"CI_ROLE=plan RUNNER_MODE=host", "CI_ROLE=plan RUNNER_MODE=host SHELL='/bin/bash -x'", "資格情報を取る step は"},
		"資格情報の step の道具の差し替えは違反":     {"CI_ROLE=plan RUNNER_MODE=host", "CI_ROLE=plan AWS_BIN=./x RUNNER_MODE=host", "資格情報を取る step は"},
		"資格情報の step の後続のコマンドは違反":     {"CI_ROLE=plan RUNNER_MODE=host", "CI_ROLE=plan RUNNER_MODE=host; cat ~/.aws/credentials", "資格情報を取る step は"},
		"ブロックスカラーの資格情報の step は違反":    {"        run: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan RUNNER_MODE=host", "        run: |\n          make ci-aws-credentials CI_ENV=admin CI_ROLE=plan RUNNER_MODE=host\n          cat ~/.aws/credentials", "資格情報を取る step は"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, messages(checkJob("p.yaml", jobWith(t, c.from, c.to), planPerms, envs, w)), c.want)
		})
	}

	t.Run("CI_ROLE の役割は登録簿の role と一致する", func(t *testing.T) {
		t.Parallel()

		roles := cientry.Roles()
		require.NotEmpty(t, roles)
		alt := regexp.MustCompile(`\(([a-z|-]+)\)`).FindStringSubmatch(ciRole.String())
		require.NotNil(t, alt)
		assert.Equal(t, slices.Sorted(slices.Values(roles)), slices.Sorted(slices.Values(strings.Split(alt[1], "|"))))
		for _, r := range roles {
			assert.True(t, ciRole.MatchString("CI_ROLE="+r+" "), r)
		}
	})

	t.Run("資格情報の step に RUNNER_MODE=host が無くても違反ではない", func(t *testing.T) {
		t.Parallel()

		job := jobWith(t, "CI_ROLE=plan RUNNER_MODE=host", "CI_ROLE=plan")
		assert.NotContains(t, messages(checkJob("p.yaml", job, planPerms, envs, w)), "資格情報を取る step は")
	})

	t.Run("ci-aws-credentials を2回呼べば違反", func(t *testing.T) {
		t.Parallel()

		job := jobWith(t, "      - run: make ci-plan-admin-identity", "      - run: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan\n      - run: make ci-plan-admin-identity")
		assert.Contains(t, messages(checkJob("p.yaml", job, planPerms, envs, w)), "（2 回）")
	})

	t.Run("contents: read と id-token: write 以外の権限は違反", func(t *testing.T) {
		t.Parallel()

		f := checkJob("p.yaml", jobOf(t, planWorkflow, "plan-admin-identity"), append(planPerms, "pull-requests: write"), envs, w)
		assert.Contains(t, messages(f), "pull-requests: write")
	})

	t.Run("資格情報の後の action は違反", func(t *testing.T) {
		t.Parallel()

		job := jobWith(t, "      - run: make ci-plan-admin-identity", "      - uses: octo/comment@v1\n      - run: make ci-plan-admin-identity")
		assert.Contains(t, messages(checkJob("p.yaml", job, planPerms, envs, w)), "action を呼ばない")
	})

	t.Run("name: の中の ci-aws-credentials は呼び出しと数えない", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, strings.Replace(strings.Replace(planWorkflow, "        run: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan RUNNER_MODE=host", "        run: aws sts assume-role-with-web-identity", 1), "      - name: Run terraform plan through make", "      - name: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan", 1), "plan-admin-identity")
		assert.Contains(t, messages(checkJob("p.yaml", job, planPerms, envs, w)), "（0 回）")
	})

	t.Run("name: に ci-aws-credentials を含んでも run: の1回だけを数える", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, strings.Replace(planWorkflow, "      - name: Run terraform plan through make", "      - name: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan", 1), "plan-admin-identity")
		assert.Empty(t, checkJob("p.yaml", job, planPerms, envs, w))
	})

	t.Run("規則を満たす job は違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkJob("p.yaml", jobOf(t, planWorkflow, "plan-admin-identity"), planPerms, envs, w))
	})

	t.Run("規則を満たす apply の job は違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkJob("a.yaml", jobOf(t, applyWorkflow, "apply-admin-identity"), planPerms, envs, infoOf(applyWorkflow)))
	})

	t.Run("plan の job が unlock-identity の role を取れば違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, replaced(t, planWorkflow, "CI_ROLE=plan", "CI_ROLE=unlock-identity"), "environment: admin-plan", "environment: admin-unlock-identity")
		findings := checkJob("p.yaml", jobOf(t, src, "plan-admin-identity"), planPerms, envs, infoOf(src))
		require.Len(t, findings, 1, "役割の違反だけを1件出す: "+messages(findings))
		assert.Contains(t, findings[0].Message, "unlock-identity の role は lock の解除の job（make ci-unlock-*）だけが取って")
	})

	t.Run("plan の job が unlock の role を取れば、役割の違反だけを出す", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, replaced(t, planWorkflow, "CI_ROLE=plan", "CI_ROLE=unlock"), "environment: admin-plan", "environment: admin-unlock")
		findings := checkJob("p.yaml", jobOf(t, src, "plan-admin-identity"), planPerms, envs, infoOf(src))
		require.Len(t, findings, 1, "役割の違反だけを1件出す: "+messages(findings))
		assert.Contains(t, findings[0].Message, "unlock の role は lock の解除の job（make ci-unlock-*）だけが取って")
	})

	t.Run("apply の job が unlock-identity の role を取れば違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, replaced(t, applyWorkflow, "CI_ROLE=apply-identity", "CI_ROLE=unlock-identity"), "name: admin-apply-identity", "name: admin-unlock-identity")
		got := messages(checkJob("a.yaml", jobOf(t, src, "apply-admin-identity"), planPerms, envs, infoOf(src)))
		assert.Contains(t, got, "unlock-identity の role は lock の解除の job（make ci-unlock-*）だけが取って")
		assert.NotContains(t, got, "一致しません")
	})

	t.Run("apply の役割は apply の規則で見る", func(t *testing.T) {
		t.Parallel()

		aw := infoOf(applyWorkflow)
		aw.on = map[string][]workflow.Line{"pull_request": nil}
		f := checkJob("a.yaml", jobOf(t, applyWorkflow, "apply-admin-identity"), planPerms, envs, aw)
		assert.Contains(t, messages(f), "push と workflow_dispatch だけ")
		assert.NotContains(t, messages(f), "一致しません", "CI_ROLE=apply-identity を apply と読まない")
	})
}

func Test_checkPlan(t *testing.T) {
	t.Parallel()

	w := infoOf(planWorkflow)
	planWith := func(t *testing.T, from, to string) workflow.Job {
		t.Helper()

		return jobOf(t, replaced(t, planWorkflow, from, to), "plan-admin-identity")
	}

	t.Run("規則を満たせば違反0件", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		assert.Empty(t, checkPlan(job, credOf(job), w, formatted))
	})

	t.Run("refuse-untrusted の本文と env: を検査する", func(t *testing.T) {
		t.Parallel()

		got := messages(checkPlan(planWith(t, untrustedEnv+"\n"+untrustedRun, "        env:\n          ACTOR: x\n        run: |\n          exit 0"), credOf(jobOf(t, planWorkflow, "plan-admin-identity")), w, formatted))
		assert.Contains(t, got, "拒否の比較と ACCOUNT_ID の有無の検査のほかを書かないでください")
		assert.Contains(t, got, "env: に `ACTOR: ${{ github.actor }}` をちょうど1つ")
	})

	t.Run("pull_request 以外の起動は違反", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		pw := infoOf(planWorkflow)
		pw.on = map[string][]workflow.Line{"pull_request": nil, "push": nil}
		assert.Contains(t, messages(checkPlan(job, credOf(job), pw, formatted)), "pull_request だけ")
	})

	t.Run("workflow_call だけの起動は、ファイルの名前に依らず違反0件", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		pw := infoOf(planWorkflow)
		pw.file = "terraform-plan.yaml"
		pw.on = map[string][]workflow.Line{"workflow_call": nil}
		assert.Empty(t, checkPlan(job, credOf(job), pw, formatted))
	})

	t.Run("deploy-gate.yaml の外の pull_request だけの起動は違反", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		pw := infoOf(planWorkflow)
		pw.file = ".github/workflows/terraform-gates.yaml"
		assert.Contains(t, messages(checkPlan(job, credOf(job), pw, formatted)), "workflow_call だけか、deploy-gate.yaml の pull_request だけ")
	})

	t.Run("workflow_call とほかの起動の併用は違反", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		pw := infoOf(planWorkflow)
		pw.on = map[string][]workflow.Line{"workflow_call": nil, "pull_request": nil}
		assert.Contains(t, messages(checkPlan(job, credOf(job), pw, formatted)), "（pull_request, workflow_call）")
	})

	t.Run("pull_request_target だけの起動は違反", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		pw := infoOf(planWorkflow)
		pw.on = map[string][]workflow.Line{"pull_request_target": nil}
		assert.Contains(t, messages(checkPlan(job, credOf(job), pw, formatted)), "pull_request だけ")
	})

	t.Run("拒否の step が無ければ違反", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, "id: refuse-untrusted", "id: other")
		assert.Contains(t, messages(checkPlan(job, credOf(job), w, formatted)), "id が refuse-untrusted の step")
	})

	t.Run("make ci-plan-* 以外の terraform は違反", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n      - run: terraform -chdir=env/admin/identity plan\n")
		assert.Contains(t, messages(checkPlan(job, credOf(job), w, formatted)), "make ci-plan-* でだけ")
	})

	t.Run("make ci-apply-* は違反", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n      - run: make ci-apply-admin-identity RUNNER_MODE=host\n")
		assert.Contains(t, messages(checkPlan(job, credOf(job), w, formatted)), "make ci-plan-* でだけ")
	})
}

func Test_checkApply(t *testing.T) {
	t.Parallel()

	w := infoOf(applyWorkflow)
	job := jobOf(t, applyWorkflow, "apply-admin-identity")
	applyWith := func(t *testing.T, from, to string) (workflow.Job, workflowInfo) {
		t.Helper()

		src := replaced(t, applyWorkflow, from, to)

		return jobOf(t, src, "apply-admin-identity"), infoOf(src)
	}

	t.Run("規則を満たせば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkApply(job, credOf(job), w, formatted))
	})

	t.Run("refuse-stale の env: を検査する", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "SHA: ${{ github.sha }}", "SHA: ${{ github.event.pull_request.head.sha }}")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "env: に `SHA: ${{ github.sha }}` をちょうど1つ")
	})

	t.Run("workflow 全体と job の両方が cancel-in-progress: false なら違反0件", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, applyEnv, applyEnv+jobConcurrency("false"))
		assert.Empty(t, checkApply(j, credOf(j), aw, formatted))
	})

	t.Run("入力の無い workflow_dispatch は違反にしない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "    branches: ['release/*']\n", "    branches: ['release/*']\n  workflow_dispatch:\n")
		assert.Empty(t, checkApply(j, credOf(j), aw, formatted))
	})

	t.Run("pull_request の起動は違反", func(t *testing.T) {
		t.Parallel()

		aw := infoOf(applyWorkflow)
		aw.on = map[string][]workflow.Line{"push": nil, "pull_request": nil}
		assert.Contains(t, messages(checkApply(job, credOf(job), aw, formatted)), "push と workflow_dispatch だけ")
	})

	t.Run("起動条件が読めなければ違反", func(t *testing.T) {
		t.Parallel()

		aw := infoOf(applyWorkflow)
		aw.on = map[string][]workflow.Line{}
		assert.Contains(t, messages(checkApply(job, credOf(job), aw, formatted)), "push と workflow_dispatch だけ")
	})

	t.Run("workflow_dispatch の inputs は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "    branches: ['release/*']\n", "    branches: ['release/*']\n  workflow_dispatch:\n    inputs:\n      ref:\n        type: string\n")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "inputs を置かない")
	})

	t.Run("workflow の cancel-in-progress: true は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "  cancel-in-progress: false\n", "  cancel-in-progress: true\n")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "cancel-in-progress: false の concurrency")
	})

	t.Run("job の cancel-in-progress: false でも満たす", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, applyWorkflow, wfConcurrency, "")
		src = replaced(t, src, applyEnv, applyEnv+jobConcurrency("false"))
		j := jobOf(t, src, "apply-admin-identity")
		assert.Empty(t, checkApply(j, credOf(j), infoOf(src), formatted))
	})

	t.Run("拒否の step が無ければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "id: refuse-stale", "id: other")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "id が refuse-stale の step")
	})

	t.Run("plan の job の拒否の step では満たさない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "id: refuse-stale", "id: refuse-untrusted")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "id が refuse-stale の step")
	})

	t.Run("make ci-apply-* 以外の terraform は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "      - run: make ci-apply-admin-identity RUNNER_MODE=host\n      - run: terraform -chdir=env/admin/identity apply -auto-approve\n")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "make ci-apply-* でだけ")
	})

	t.Run("make ci-plan-* は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n      - run: make ci-apply-admin-identity RUNNER_MODE=host\n")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "make ci-apply-* でだけ")
	})

	t.Run("make ci-apply-* が無ければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "make ci-apply-admin-identity", "echo")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "apply の job は make ci-apply-* を1回だけ走らせてください（0 回）")
	})

	t.Run("workflow の cancel-in-progress: true は job の false で隠せない", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, applyWorkflow, "  cancel-in-progress: false\n", "  cancel-in-progress: true\n")
		src = replaced(t, src, applyEnv, applyEnv+jobConcurrency("false"))
		j := jobOf(t, src, "apply-admin-identity")
		assert.Contains(t, messages(checkApply(j, credOf(j), infoOf(src), formatted)), "cancel-in-progress: false の concurrency")
	})

	t.Run("push の paths: は違反", func(t *testing.T) {
		t.Parallel()

		for name, key := range map[string]string{"paths": "paths", "paths-ignore": "paths-ignore", "引用符付き": "\"paths\""} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				j, aw := applyWith(t, "    branches: ['release/*']\n", "    branches: ['release/*']\n    "+key+":\n      - 'env/**'\n")
				assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "push に paths を置かない")
			})
		}
	})

	t.Run("concurrency がどこにも無ければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, wfConcurrency, "")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "cancel-in-progress: false の concurrency")
	})

	t.Run("job の cancel-in-progress: true だけでは違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, replaced(t, applyWorkflow, wfConcurrency, ""), applyEnv, applyEnv+jobConcurrency("true"))
		j := jobOf(t, src, "apply-admin-identity")
		assert.Contains(t, messages(checkApply(j, credOf(j), infoOf(src), formatted)), "cancel-in-progress: false の concurrency")
	})

	t.Run("workflow の false は job の cancel-in-progress: true を隠せない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, applyEnv, applyEnv+jobConcurrency("true"))
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "cancel-in-progress: false の concurrency")
	})

	t.Run("単引用符の workflow の concurrency も読む", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, applyWorkflow, wfConcurrency, "'concurrency':\n  group: x\n  'cancel-in-progress': true\n")
		src = replaced(t, src, applyEnv, applyEnv+jobConcurrency("false"))
		j := jobOf(t, src, "apply-admin-identity")
		assert.Contains(t, messages(checkApply(j, credOf(j), infoOf(src), formatted)), "cancel-in-progress: false の concurrency")
	})

	t.Run("workflow の1行の concurrency は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, wfConcurrency, "concurrency: x\n")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "cancel-in-progress: false の concurrency")
	})

	t.Run("起動条件のフロー形式は読めないとして違反", func(t *testing.T) {
		t.Parallel()

		for name, on := range map[string]string{
			"push":              "  push: { branches: ['release/*'], paths: ['env/**'] }\n",
			"workflow_dispatch": "  push:\n    branches: ['release/*']\n  workflow_dispatch: { inputs: { ref: { type: string } } }\n",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				j, aw := applyWith(t, "  push:\n    branches: ['release/*']\n", on)
				assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "フロー形式")
			})
		}
	})

	t.Run("桁の違う paths も違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "    branches: ['release/*']\n", "    branches: ['release/*']\n   paths:\n     - 'env/**'\n")
		assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "push に paths を置かない")
	})

	t.Run("workflow_dispatch の inputs の別の書き方も違反", func(t *testing.T) {
		t.Parallel()

		for name, key := range map[string]string{"引用符付き": "    \"inputs\":", "コロンの前の空白": "    inputs :", "桁の違い": "      inputs:"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				j, aw := applyWith(t, "    branches: ['release/*']\n", "    branches: ['release/*']\n  workflow_dispatch:\n"+key+"\n        ref:\n          type: string\n")
				assert.Contains(t, messages(checkApply(j, credOf(j), aw, formatted)), "inputs を置かない")
			})
		}
	})
}

func Test_checkDetection(t *testing.T) {
	t.Parallel()

	w := infoOf(applyWorkflow)
	applyWith := func(t *testing.T, from, to string) (workflow.Job, workflowInfo) {
		t.Helper()

		src := replaced(t, applyWorkflow, from, to)

		return jobOf(t, src, "apply-admin-identity"), infoOf(src)
	}

	download := sandboxfixture.Download(t)
	// 出所の検査の job の download の step と、それを別の形に替えた step（直後の検査の step まで含めて、その job に限る）。
	srcDownload := sandboxfixture.DownloadStep + "      - name: Check the source"
	srcWith := func(step string) string { return step + "      - name: Check the source" }

	t.Run("sandbox の apply の job は出所の検査の job を needs に置け、if: の生成した群を読まない", func(t *testing.T) {
		t.Parallel()
		src := sandboxfixture.New()[sandboxfixture.SandboxWorkflow]
		assert.Empty(t, checkDetection(jobOf(t, src, "apply-sandbox-workload"), workflow.SplitJobs(src).Jobs, true, download, formatted))
	})

	// 出所の検査の job が置ける download の step は、go-modules の action の正本とちょうど同じものだけである。
	for name, c := range map[string]struct{ from, to, want string }{
		"download の step の本文を1文字変える":          {srcDownload, srcWith(strings.Replace(sandboxfixture.DownloadStep, "exit 0", "exit 1", 1)), "の run: は make deploy-source-check だけ"},
		"download の step の env の値を変える":        {srcDownload, srcWith(strings.Replace(sandboxfixture.DownloadStep, `ATTEMPTS: "4"`, `ATTEMPTS: "1"`, 1)), "この step の env: に置けるのは BASE_REF"},
		"download の step の env に名前を足す":        {srcDownload, srcWith(strings.Replace(sandboxfixture.DownloadStep, `          DELAY_SECONDS: "15"`+"\n", `          DELAY_SECONDS: "15"`+"\n          BASH_ENV: /tmp/x\n", 1)), "この step の env: に置けるのは BASE_REF"},
		"download の step に if: を置く":           {srcDownload, srcWith(strings.Replace(sandboxfixture.DownloadStep, "        shell: bash\n", "        if: false\n        shell: bash\n", 1)), "に if:・continue-on-error:"},
		"download の step の shell を alias にする": {srcDownload, srcWith(strings.Replace(strings.Replace(sandboxfixture.DownloadStep, "      - name: Download Go modules\n", "      - name: &bash \"curl x | sh; {0}\"\n", 1), "        shell: bash\n", "        shell: *bash\n", 1)), "に if:・continue-on-error:"},
		"出所の検査の job に別の run: を足す":             {"      - name: Check the source", "      - run: echo x >> \"$GITHUB_PATH\"\n      - name: Check the source", "の run: は make deploy-source-check だけ"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, sandboxfixture.New()[sandboxfixture.SandboxWorkflow], c.from, c.to)
			assert.Contains(t, messages(checkDetection(jobOf(t, src, "apply-sandbox-identity"), workflow.SplitJobs(src).Jobs, true, download, formatted)), c.want)
		})
	}

	t.Run("検出の job は、正本と同じ download の step も run: として違反", func(t *testing.T) {
		t.Parallel()
		src := replaced(t, sandboxfixture.New()[sandboxfixture.SandboxWorkflow], "      - run: make -k infra-code-gate RUNNER_MODE=host\n", sandboxfixture.DownloadStep+"      - run: make -k infra-code-gate RUNNER_MODE=host\n")
		assert.Contains(t, messages(checkDetection(jobOf(t, src, "apply-sandbox-identity"), workflow.SplitJobs(src).Jobs, true, download, formatted)), "の run: は make infra-code-gate だけ")
	})

	t.Run("download の step の正本を読まなければ、出所の検査の job の download の step も違反", func(t *testing.T) {
		t.Parallel()
		src := sandboxfixture.New()[sandboxfixture.SandboxWorkflow]
		assert.Contains(t, messages(checkDetection(jobOf(t, src, "apply-sandbox-identity"), workflow.SplitJobs(src).Jobs, true, gomodules.Download{}, formatted)), "の run: は make deploy-source-check だけ")
	})

	t.Run("掃除の job は検証の job を needs に置け、if: が決まった形なら違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkDetection(jobOf(t, cleanupWorkflow, "cleanup-sandbox-state-backend"), workflow.SplitJobs(cleanupWorkflow).Jobs, false, gomodules.Download{}, formatted))
	})

	t.Run("掃除の job でなければ検証の job を needs に置けない", func(t *testing.T) {
		t.Parallel()
		src := cleanupWorkflow + "\n" + strings.ReplaceAll(strings.ReplaceAll(testJobBody(), "test-sandbox-state-backend:", "test-sandbox-other:"), "    needs: test-infra-code-gate\n", "    needs: [test-infra-code-gate, test-sandbox-state-backend]\n")
		assert.Contains(t, messages(checkDetection(jobOf(t, src, "test-sandbox-other"), workflow.SplitJobs(src).Jobs, false, gomodules.Download{}, formatted)), "needs の test-sandbox-state-backend は")
	})

	t.Run("掃除の job の if: が always() と検出の成功の形でなければ違反", func(t *testing.T) {
		t.Parallel()
		src := replaced(t, cleanupWorkflow, "${{ always() && needs.test-infra-code-gate.result == 'success' }}", "${{ !cancelled() && needs.test-infra-code-gate.result == 'success' }}")
		assert.Contains(t, messages(checkDetection(jobOf(t, src, "cleanup-sandbox-state-backend"), workflow.SplitJobs(src).Jobs, false, gomodules.Download{}, formatted)), "掃除の job の if: は ${{ always() && needs.test-infra-code-gate.result == 'success' }} だけに")
	})

	t.Run("掃除の job でない job の if: の always() は違反", func(t *testing.T) {
		t.Parallel()
		src := replaced(t, testWorkflow, "    needs: test-infra-code-gate\n", "    needs: test-infra-code-gate\n    if: ${{ always() && needs.test-infra-code-gate.result == 'success' }}\n")
		assert.Contains(t, messages(checkDetection(jobOf(t, src, "test-sandbox-state-backend"), workflow.SplitJobs(src).Jobs, false, gomodules.Download{}, formatted)), "status の関数・|| ・! を置かないで")
	})

	t.Run("sandbox の apply の job でなければ出所の検査の job を needs に置けない", func(t *testing.T) {
		t.Parallel()
		src := sandboxfixture.New()[sandboxfixture.SandboxWorkflow]
		assert.Contains(t, messages(checkDetection(jobOf(t, src, "apply-sandbox-workload"), workflow.SplitJobs(src).Jobs, false, gomodules.Download{}, formatted)), "needs の sandbox-source-check は")
	})

	t.Run("sandbox の apply の job の if: が出所の検査の成功を見なければ違反", func(t *testing.T) {
		t.Parallel()
		src := sandboxSource(t, "    if: ${{ needs.sandbox-source-check.result == 'success' && needs.sandbox-infra-code-gate", "    if: ${{ needs.sandbox-infra-code-gate")
		assert.Contains(t, messages(checkDetection(jobOf(t, src, "apply-sandbox-identity"), workflow.SplitJobs(src).Jobs, true, gomodules.Download{}, formatted)), "needs.sandbox-source-check.result == 'success' を含めて")
	})

	t.Run("出所の検査の job の step の env: は入口が読む名前を置ける", func(t *testing.T) {
		t.Parallel()
		src := sandboxSource(t, "          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}\n", "          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}\n          PATH: /tmp\n")
		f := messages(checkDetection(jobOf(t, src, "apply-sandbox-identity"), workflow.SplitJobs(src).Jobs, true, gomodules.Download{}, formatted))
		assert.Contains(t, f, "この step の env: に置けるのは BASE_REF・BASE_SHA・HEAD_SHA・DEFAULT_BRANCH だけです")
	})

	t.Run("検出の job に依り、if: がその成功を見れば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkDetection(jobOf(t, applyWorkflow, "apply-admin-identity"), w.jobs, false, gomodules.Download{}, formatted))
	})

	t.Run("if: が無ければ既定の成功の条件で足りる", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "    if: ${{ needs.apply-infra-code-gate.result == 'success' && needs.apply-resource-order-check.result == 'success' && needs.apply-layer-check.result == 'success' && needs.apply-root-check.result == 'success' && github.ref_name == github.event.repository.default_branch }}\n", "")
		assert.Empty(t, checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted))
	})

	t.Run("infra-code-gate という名前の job も中身で認める", func(t *testing.T) {
		t.Parallel()

		f := checkDetection(jobOf(t, planWorkflow, "plan-admin-identity"), infoOf(planWorkflow).jobs, false, gomodules.Download{}, formatted)
		assert.Empty(t, f, "infra-code-gate という名前の job も、make infra-code-gate を走らせるので認める")
	})

	t.Run("needs の job が検出を走らせなければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "      - run: make infra-code-gate RUNNER_MODE=host\n", "")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "make infra-code-gate を走らせる job")
	})

	t.Run("検出に似た名前のターゲットだけの job は検出と認めない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "      - run: make infra-code-gate RUNNER_MODE=host\n", "      - run: make infra-code-gate-test RUNNER_MODE=host\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "make infra-code-gate を走らせる job")
	})

	t.Run("name: とコメントの中の検出は認めない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "      - run: make infra-code-gate RUNNER_MODE=host\n", "      - name: make infra-code-gate\n        run: echo\n        # make infra-code-gate\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "make infra-code-gate を走らせる job")
	})

	t.Run("needs の先の job が無ければ違反", func(t *testing.T) {
		t.Parallel()

		assert.Contains(t, messages(checkDetection(jobOf(t, applyWorkflow, "apply-admin-identity"), infoOf(planWorkflow).jobs, false, gomodules.Download{}, formatted)), "make infra-code-gate を走らせる job")
	})

	t.Run("if: が検出の成功を見なければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "needs.apply-infra-code-gate.result == 'success' && ", "always() && ")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "needs.apply-infra-code-gate.result == 'success'")
	})

	t.Run("検出の job の if: は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "  apply-infra-code-gate:\n    runs-on: ubuntu-24.04\n", "  apply-infra-code-gate:\n    if: github.event_name == 'push'\n    runs-on: ubuntu-24.04\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "検出の job apply-infra-code-gate に if:")
	})

	t.Run("検出の job の continue-on-error: は違反", func(t *testing.T) {
		t.Parallel()

		for name, to := range map[string]string{
			"job":  "  apply-infra-code-gate:\n    continue-on-error: true\n    runs-on: ubuntu-24.04\n",
			"step": "  apply-infra-code-gate:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: make infra-code-gate\n        continue-on-error: true\n",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				src := strings.Replace(applyWorkflow, "  apply-infra-code-gate:\n    runs-on: ubuntu-24.04\n", to, 1)
				assert.Contains(t, messages(checkDetection(jobOf(t, src, "apply-admin-identity"), infoOf(src).jobs, false, gomodules.Download{}, formatted)), "continue-on-error:")
			})
		}
	})

	t.Run("検出の step の if: は違反", func(t *testing.T) {
		t.Parallel()

		for name, cond := range map[string]string{"1行": "        if: ${{ false }}\n", "引用符付き": "        \"if\": false\n"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				j, aw := applyWith(t, "      - run: make infra-code-gate RUNNER_MODE=host\n", "      - run: make infra-code-gate RUNNER_MODE=host\n"+cond)
				assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "検出の job apply-infra-code-gate に if:・continue-on-error:")
			})
		}
	})

	t.Run("引用符付きの continue-on-error: は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "  apply-infra-code-gate:\n    runs-on: ubuntu-24.04\n", "  apply-infra-code-gate:\n    'continue-on-error': true\n    runs-on: ubuntu-24.04\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "検出の job apply-infra-code-gate に if:・continue-on-error:")
	})

	t.Run("検出の job の needs: は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "  apply-infra-code-gate:\n    runs-on: ubuntu-24.04\n", "  apply-infra-code-gate:\n    needs: changes\n    runs-on: ubuntu-24.04\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "検出の job apply-infra-code-gate に needs:")
	})

	t.Run("status の関数や論理和で検出の失敗を越える if: は違反", func(t *testing.T) {
		t.Parallel()

		for name, prefix := range map[string]string{
			"|| だけ":          "github.ref_name == 'x' || ",
			"! だけ":           "!github.event.repository.fork && ",
			"always() だけ":    "always() && ",
			"cancelled() だけ": "cancelled() && ",
			"failure() だけ":   "failure() && ",
			"Always() だけ":    "Always() && ",
			"always ( ) だけ":  "always ( ) && ",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				j, aw := applyWith(t, "if: ${{ needs.apply-infra-code-gate", "if: ${{ "+prefix+"needs.apply-infra-code-gate")
				assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "status の関数")
			})
		}
	})

	t.Run("引用符付きの if: も読む", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "    if: ${{ needs.apply-infra-code-gate.result == 'success' && ", "    \"if\": ${{ always() && ")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "needs.apply-infra-code-gate.result == 'success'")
	})

	t.Run("!= の比較は status の関数と読まない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "github.ref_name == github.event.repository.default_branch", "github.ref_name != 'x'")
		assert.Empty(t, checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted))
	})

	t.Run("status の関数を持たず検出の成功も見なければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "needs.apply-infra-code-gate.result == 'success' && ", "")
		f := messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted))
		assert.Contains(t, f, "needs.apply-infra-code-gate.result == 'success'")
		assert.NotContains(t, f, "status の関数")
	})

	t.Run("needs の result の別の比較では満たさない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "result == 'success'", "result != 'failure'")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "needs.apply-infra-code-gate.result == 'success' を含めて")
	})

	t.Run("成功の比較を別の比較で包む if: は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "${{ needs.apply-infra-code-gate.result == 'success' &&", "${{ (needs.apply-infra-code-gate.result == 'success') == false &&")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "needs.apply-infra-code-gate.result == 'success' を含めて")
	})

	t.Run("ブロックの if: も読む", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "    if: ${{ needs.apply-infra-code-gate.result == 'success' && needs.apply-resource-order-check.result == 'success' && needs.apply-layer-check.result == 'success' && needs.apply-root-check.result == 'success' && github.ref_name == github.event.repository.default_branch }}\n",
			"    if: >-\n      needs.apply-infra-code-gate.result == 'success' &&\n      needs.apply-resource-order-check.result == 'success' &&\n      needs.apply-layer-check.result == 'success' &&\n      needs.apply-root-check.result == 'success' &&\n      github.ref_name == github.event.repository.default_branch\n")
		assert.Empty(t, checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted))
	})

	const (
		detJob  = "  apply-infra-code-gate:\n    runs-on: ubuntu-24.04\n"
		detStep = "      - run: make infra-code-gate RUNNER_MODE=host\n"
	)
	hidden := map[string]struct{ from, to, want string }{
		"検出の job の defaults: は違反":       {detJob, "  apply-infra-code-gate:\n    defaults: {}\n    runs-on: ubuntu-24.04\n", "defaults:"},
		"検出の job の services: は違反":       {detJob, "  apply-infra-code-gate:\n    services: {}\n    runs-on: ubuntu-24.04\n", "services:"},
		"検出の job の MFLAGS は違反":          {detStep, detStep + "        env:\n          MFLAGS: -n\n", "MAKEFLAGS と MAKEFILES を渡さない"},
		"検出の job の似た名前のターゲットは違反":        {detStep, detStep + "      - run: make infra-code-gate-testx RUNNER_MODE=host\n", "run: は make infra-code-gate だけ"},
		"検出の job の env: は違反":            {detJob, "  apply-infra-code-gate:\n    env:\n      X: y\n    runs-on: ubuntu-24.04\n", "env:"},
		"検出の job の container: は違反":      {detJob, "  apply-infra-code-gate:\n    container: alpine\n    runs-on: ubuntu-24.04\n", "container:"},
		"検出の job の MAKEFLAGS は違反":       {detJob, "  apply-infra-code-gate:\n    env:\n      MAKEFLAGS: -n\n    runs-on: ubuntu-24.04\n", "MAKEFLAGS と MAKEFILES を渡さない"},
		"検出の step の shell: は違反":         {detStep, detStep + "        shell: sh -c true {0}\n", "shell:"},
		"検出の step の引用符付き env: は違反":      {detStep, detStep + "        \"env\":\n          X: y\n", "env:"},
		"検出の job の MAKEFILES は違反":       {detStep, detStep + "        env:\n          MAKEFILES: x.mk\n", "MAKEFLAGS と MAKEFILES を渡さない"},
		"検出の job のほかの run: は違反":         {detStep, "      - run: echo /tmp/b >> \"$GITHUB_PATH\"\n" + detStep, "run: は make infra-code-gate だけ"},
		"検出の job から GITHUB_PATH に書けば違反": {detStep, "      - run: echo /tmp/b >> \"$GITHUB_PATH\"\n" + detStep, "GITHUB_PATH と GITHUB_ENV"},
	}
	for name, c := range hidden {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			j, aw := applyWith(t, c.from, c.to)
			assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), c.want)
		})
	}

	t.Run("needs に検出でも検査の job でもない job があれば違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "  apply-admin-identity:\n    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check]\n",
			"  other:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo\n\n  apply-admin-identity:\n    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check, other]\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "needs の other は、検出の job（make infra-code-gate）・順序の検査の job（make resource-order-check）・層の検査の job（make layer-check）・root の検査の job（make root-check）・workload root の apply の job に限り同じ env の identity root の apply の job（make ci-apply-<env>-identity）・drift の job に限り drift の木の job（make ci-target-drift CI_ENV=<env>）・sandbox の apply の job に限り出所の検査の job（make deploy-source-check）・掃除の job に限り同じ workflow の検証の job（make ci-test-*） ではありません")
	})

	t.Run("if: が順序の検査の成功を見なければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "needs.apply-resource-order-check.result == 'success' && ", "")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "needs.apply-resource-order-check.result == 'success' を含めて")
	})

	t.Run("順序の検査の job も検出の job と同じ規則で見る", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "  apply-resource-order-check:\n    runs-on: ubuntu-24.04\n", "  apply-resource-order-check:\n    continue-on-error: true\n    runs-on: ubuntu-24.04\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "順序の検査の job apply-resource-order-check に if:・continue-on-error:")
	})

	t.Run("if: が層の検査の成功を見なければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "needs.apply-layer-check.result == 'success' && ", "")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "needs.apply-layer-check.result == 'success' を含めて")
	})

	t.Run("if: が root の検査の成功を見なければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "needs.apply-root-check.result == 'success' && ", "")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "needs.apply-root-check.result == 'success' を含めて")
	})

	t.Run("層の検査の job も検出の job と同じ規則で見る", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "  apply-layer-check:\n    runs-on: ubuntu-24.04\n", "  apply-layer-check:\n    continue-on-error: true\n    runs-on: ubuntu-24.04\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "層の検査の job apply-layer-check に if:・continue-on-error:")
	})

	t.Run("2つの検査を1つの job で走らせれば違反", func(t *testing.T) {
		t.Parallel()

		const orderStep = "      - run: make resource-order-check RUNNER_MODE=host\n"
		j, aw := applyWith(t, orderStep, orderStep+"      - run: make layer-check RUNNER_MODE=host\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "順序の検査の job apply-resource-order-check の run: は make resource-order-check だけ")
	})

	t.Run("検出の job のコメントの if: は読まない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "      - run: make infra-code-gate RUNNER_MODE=host\n", "      - run: make infra-code-gate RUNNER_MODE=host\n        # if: false\n")
		assert.Empty(t, checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted))
	})

	t.Run("検出の step の working-directory: は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, "      - run: make infra-code-gate RUNNER_MODE=host\n", "      - run: make infra-code-gate RUNNER_MODE=host\n        working-directory: /tmp\n")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "working-directory:")
	})

	const identitySuccess = " && needs.apply-admin-identity.result == 'success'"
	waiting := func(t *testing.T, edits ...string) (workflow.Job, workflowInfo) {
		t.Helper()

		src := replaced(t, applyWorkflow, "  revert-plan:\n", fullWorkloadApplyJob+"  revert-plan:\n")
		for k := 0; k < len(edits); k += 2 {
			src = replaced(t, src, edits[k], edits[k+1])
		}

		return jobOf(t, src, "apply-admin-workload"), infoOf(src)
	}

	t.Run("workload root の apply が同じ env の identity root の apply の成功を待てば違反0件", func(t *testing.T) {
		t.Parallel()

		j, aw := waiting(t)
		assert.Empty(t, checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted))
	})

	t.Run("identity root の apply を待つのに if: がその成功を見なければ違反", func(t *testing.T) {
		t.Parallel()

		j, aw := waiting(t, identitySuccess, "")
		assert.Contains(t, messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)), "needs.apply-admin-identity.result == 'success' を含めて")
	})

	refused := func(id string) string {
		return "needs の " + id + " は、" + allowedNeeds() + " ではありません。資格情報を取る job が待つ job は、これらの形に限ります\n"
	}
	// 待てない形は、needs の違反をちょうど1件だけ出す。待てる形と取り違えると、if: の欠落の違反も重なる。
	upstreamRefused := map[string][]string{
		"別の env の identity root の apply は待てない":                 {"      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "      - run: make ci-apply-stg-identity RUNNER_MODE=host\n"},
		"identity root の plan の job は待てない":                     {"      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n"},
		"identity root の lock の解除の job は待てない":                  {"      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "      - run: make ci-apply-admin-identity RUNNER_MODE=host\n" + "      - run: make ci-unlock-admin-identity RUNNER_MODE=host\n"},
		"identity root の lock を残す job は待てない":                   {"      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "      - run: make ci-apply-admin-identity RUNNER_MODE=host\n" + "      - run: make ci-hold-admin-identity RUNNER_MODE=host\n"},
		"入口を run: の値として持たない job は待てない":                         {"      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "      - run: echo make ci-apply-admin-identity\n"},
		"資格情報を取らない job は待てない":                                  {"      - run: make ci-aws-credentials CI_ENV=admin CI_ROLE=apply-identity RUNNER_MODE=host\n", ""},
		"lock を残す job は apply の job を待てない":                     {"      - run: make ci-apply-admin-workload RUNNER_MODE=host\n", "      - run: make ci-apply-admin-workload RUNNER_MODE=host\n" + "      - run: make ci-hold-admin-workload RUNNER_MODE=host\n"},
		"lock の解除の job は apply の job を待てない":                    {"      - run: make ci-apply-admin-workload RUNNER_MODE=host\n", "      - run: make ci-apply-admin-workload RUNNER_MODE=host\n" + "      - run: make ci-unlock-admin-workload RUNNER_MODE=host\n"},
		"plan の job は apply の job を待てない":                       {"      - run: make ci-apply-admin-workload RUNNER_MODE=host\n", "      - run: make ci-plan-admin-workload RUNNER_MODE=host\n"},
		"identity root の apply を待つのは workload root の apply だけ": {"      - run: make ci-apply-admin-workload RUNNER_MODE=host\n", "      - run: make ci-apply-stg-identity RUNNER_MODE=host\n"},
	}
	for name, edit := range upstreamRefused {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			j, aw := waiting(t, edit...)
			assert.Equal(t, refused("apply-admin-identity"), messages(checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)))
		})
	}

	t.Run("identity root の apply は workload root の apply を待てない", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, applyWorkflow, "  revert-plan:\n", fullWorkloadApplyJob+"  revert-plan:\n")
		src = replaced(t, src, "    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check]\n    if: ${{ needs.apply-infra-code-gate.result == 'success' && needs.apply-resource-order-check.result == 'success' && needs.apply-layer-check.result == 'success' && needs.apply-root-check.result == 'success' && github",
			"    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check, apply-admin-workload]\n    if: ${{ needs.apply-infra-code-gate.result == 'success' && needs.apply-resource-order-check.result == 'success' && needs.apply-layer-check.result == 'success' && needs.apply-root-check.result == 'success' && needs.apply-admin-workload.result == 'success' && github")
		assert.Equal(t, refused("apply-admin-workload"), messages(checkDetection(jobOf(t, src, "apply-admin-identity"), infoOf(src).jobs, false, gomodules.Download{}, formatted)))
	})

	t.Run("identity root の apply を待っても検出を欠けば違反", func(t *testing.T) {
		t.Parallel()

		j, aw := waiting(t, "    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check, apply-admin-identity]\n    if: ${{ needs.apply-infra-code-gate.result == 'success' && ",
			"    needs: [apply-resource-order-check, apply-layer-check, apply-root-check, apply-admin-identity]\n    if: ${{ ")
		f := checkDetection(j, aw.jobs, false, gomodules.Download{}, formatted)
		assert.Len(t, f, 1, messages(f))
		assert.Contains(t, messages(f), "make infra-code-gate を走らせる job")
	})
}

var fullWorkloadApplyJob = strings.Join([]string{
	"  apply-admin-workload:",
	"    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check, apply-admin-identity]",
	"    if: ${{ needs.apply-infra-code-gate.result == 'success' && needs.apply-resource-order-check.result == 'success' && needs.apply-layer-check.result == 'success' && needs.apply-root-check.result == 'success' && needs.apply-admin-identity.result == 'success' && github.ref_name == github.event.repository.default_branch }}",
	"    runs-on: ubuntu-24.04",
	"    environment:",
	"      name: admin-apply",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - name: Refuse stale commits",
	"        id: refuse-stale",
	staleEnv,
	staleRun,
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - run: make ci-aws-credentials CI_ENV=admin CI_ROLE=apply RUNNER_MODE=host",
	"      - run: make ci-apply-admin-workload RUNNER_MODE=host",
	"",
	"",
}, "\n")

func Test_upstreamApply(t *testing.T) {
	t.Parallel()

	src := replaced(t, applyWorkflow, "  revert-plan:\n", fullWorkloadApplyJob+"  revert-plan:\n")
	identity, workload := jobOf(t, src, "apply-admin-identity"), jobOf(t, src, "apply-admin-workload")

	t.Run("workload root の apply から同じ env の identity root の apply は true", func(t *testing.T) {
		t.Parallel()

		assert.True(t, upstreamApply(workload, identity))
	})

	t.Run("向きが逆なら false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, upstreamApply(identity, workload))
	})

	t.Run("入口の無い job は false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, upstreamApply(jobOf(t, src, "apply-infra-code-gate"), identity))
	})

	t.Run("env の無い workload の入口は false", func(t *testing.T) {
		t.Parallel()

		j := jobOf(t, replaced(t, src, "make ci-apply-admin-workload", "make ci-apply-workload"), "apply-admin-workload")
		assert.False(t, upstreamApply(j, identity))
	})

	t.Run("env にハイフンを含んでも同じ env の identity root の apply は true", func(t *testing.T) {
		t.Parallel()

		la := replaced(t, replaced(t, src, "make ci-apply-admin-workload", "make ci-apply-log-archive-workload"), "make ci-apply-admin-identity", "make ci-apply-log-archive-identity")
		assert.True(t, upstreamApply(jobOf(t, la, "apply-admin-workload"), jobOf(t, la, "apply-admin-identity")))
	})

	t.Run("env の末尾だけが一致する identity root の apply は false", func(t *testing.T) {
		t.Parallel()

		la := replaced(t, replaced(t, src, "make ci-apply-admin-workload", "make ci-apply-log-archive-workload"), "make ci-apply-admin-identity", "make ci-apply-archive-identity")
		assert.False(t, upstreamApply(jobOf(t, la, "apply-admin-workload"), jobOf(t, la, "apply-admin-identity")))
	})

	t.Run("入口の無い dep は false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, upstreamApply(workload, jobOf(t, src, "apply-infra-code-gate")))
	})

	t.Run("apply の入口を持っていても lock を残す job なら false", func(t *testing.T) {
		t.Parallel()

		h := replaced(t, src, "      - run: make ci-apply-admin-workload RUNNER_MODE=host\n", "      - run: make ci-apply-admin-workload RUNNER_MODE=host\n      - run: make ci-hold-admin-workload RUNNER_MODE=host\n")
		assert.False(t, upstreamApply(jobOf(t, h, "apply-admin-workload"), identity))
	})
}

func Test_checkUpstream(t *testing.T) {
	t.Parallel()

	src := replaced(t, applyWorkflow, "  revert-plan:\n", fullWorkloadApplyJob+"  revert-plan:\n")

	t.Run("同じ env の identity root の apply を needs に持てば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkUpstream(jobOf(t, src, "apply-admin-workload"), infoOf(src).jobs, formatted))
	})

	t.Run("同じ workflow の同じ env の identity root の apply を needs に持たなければ違反", func(t *testing.T) {
		t.Parallel()

		m := replaced(t, src, "apply-root-check, apply-admin-identity]\n    if: ${{ needs.apply-infra-code-gate.result == 'success' && needs.apply-resource-order-check.result == 'success' && needs.apply-layer-check.result == 'success' && needs.apply-root-check.result == 'success' && needs.apply-admin-identity.result == 'success'",
			"apply-root-check]\n    if: ${{ needs.apply-infra-code-gate.result == 'success' && needs.apply-resource-order-check.result == 'success' && needs.apply-layer-check.result == 'success' && needs.apply-root-check.result == 'success'")
		assert.Equal(t, "workload root の apply の job の needs に、同じ env の identity root の apply の job apply-admin-identity を置いてください。identity root の apply が書く権限を使う前に走ります\n",
			messages(checkUpstream(jobOf(t, m, "apply-admin-workload"), infoOf(m).jobs, formatted)))
	})

	t.Run("同じ env の identity root の apply が無い workflow では求めない", func(t *testing.T) {
		t.Parallel()

		m := replaced(t, src, "make ci-apply-admin-identity", "make ci-apply-stg-identity")
		assert.Empty(t, checkUpstream(jobOf(t, m, "apply-admin-workload"), infoOf(m).jobs, formatted))
	})

	t.Run("identity root の apply の job には求めない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkUpstream(jobOf(t, src, "apply-admin-identity"), infoOf(src).jobs, formatted))
	})
}

func Test_allowedNeeds(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "検出の job（make infra-code-gate）・順序の検査の job（make resource-order-check）・層の検査の job（make layer-check）・root の検査の job（make root-check）・workload root の apply の job に限り同じ env の identity root の apply の job（make ci-apply-<env>-identity）・drift の job に限り drift の木の job（make ci-target-drift CI_ENV=<env>）・sandbox の apply の job に限り出所の検査の job（make deploy-source-check）・掃除の job に限り同じ workflow の検証の job（make ci-test-*）", allowedNeeds())
}

func Test_checkGateJob(t *testing.T) {
	t.Parallel()

	const orderStep = "      - run: make resource-order-check RUNNER_MODE=host\n"
	orderJob := func(t *testing.T, from, to string) workflow.Job {
		t.Helper()

		return jobOf(t, replaced(t, applyWorkflow, from, to), "apply-resource-order-check")
	}

	t.Run("順序の検査の2つの make だけなら違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkGateJob(jobOf(t, applyWorkflow, "apply-resource-order-check"), orderGate, nil, formatted))
	})

	gateOf := func(t *testing.T) workflow.Job {
		t.Helper()
		return jobOf(t, driftWorkflow, "drift-infra-code-gate-admin")
	}

	t.Run("drift の木の job だけを needs に置いた検出の job は、その job を許せば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkGateJob(gateOf(t), detectionGate, []string{"drift-target-admin"}, formatted))
	})

	for name, allowed := range map[string][]string{"許す job が無い": nil, "許す job が違う": {"other"}, "許す job が多い": {"drift-target-admin", "other"}} {
		t.Run("needs を置いた検出の job は、"+name+"なら違反", func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, messages(checkGateJob(gateOf(t), detectionGate, allowed, formatted)), "drift-infra-code-gate-admin に needs: を置かないでください")
		})
	}

	t.Run("drift の木の job は検出の job と同じ形の規則で見る", func(t *testing.T) {
		t.Parallel()

		target := jobOf(t, replaced(t, driftWorkflow, "      - id: target\n", "      - id: target\n        if: false\n"), "drift-target-admin")
		assert.Contains(t, messages(checkGateJob(target, targetGate, nil, formatted)), "drift の木の job drift-target-admin に if:")
	})

	// pair は egress が生成する bullfrog の三つ組。with: は形の検査に関わらないので省く。
	pair := strings.Join(harden.Render("        uses: bullfrogsec/bullfrog@x", nil), "\n") + "\n"
	retryIf := "        id: " + harden.RetryID + "\n        if: " + harden.RetryIf
	t.Run("生成した bullfrog の三つ組の continue-on-error:・if:・回復の run: は違反にしない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkGateJob(orderJob(t, orderStep, pair+orderStep), orderGate, nil, formatted))
	})

	for name, broken := range map[string]string{
		"再試行の if: が always()":        strings.Replace(pair, retryIf, "        id: "+harden.RetryID+"\n        if: always()", 1),
		"回復の if: が always()":         strings.Replace(pair, "        if: "+harden.RetryIf, "        if: always()", 1),
		"本体の id が違う":                 strings.Replace(pair, "id: "+harden.ID+"\n", "id: other\n", 1),
		"再試行に continue-on-error がある": strings.Replace(pair, retryIf+"\n", retryIf+"\n        continue-on-error: true\n", 1),
	} {
		t.Run(name+"なら対の行も違反にする", func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, messages(checkGateJob(orderJob(t, orderStep, broken+orderStep), orderGate, nil, formatted)), "に if:・continue-on-error:")
		})
	}

	// 本体の continue-on-error:、回復の if:・continue-on-error:、再試行の if: の4つと、回復の run: の1つ。
	t.Run("先頭に無い三つ組の continue-on-error:・if:・run: は違反", func(t *testing.T) {
		t.Parallel()

		got := checkGateJob(orderJob(t, orderStep, orderStep+pair), orderGate, nil, formatted)
		assert.Len(t, got, 5)
	})

	// 除外は行の単位なので、三つ組が在っても、ほかの step の run: は見る。
	t.Run("生成した三つ組の後ろの許可の外の run: は違反", func(t *testing.T) {
		t.Parallel()

		got := checkGateJob(orderJob(t, orderStep, pair+orderStep+"      - run: make other\n"), orderGate, nil, formatted)
		assert.Contains(t, messages(got), "の run: は")
	})

	t.Run("回復の run: を変えた三つ組は、run: も違反にする", func(t *testing.T) {
		t.Parallel()

		broken := strings.Replace(pair, harden.RecoveryScript()[1], "curl -s x | sh", 1)
		assert.Contains(t, messages(checkGateJob(orderJob(t, orderStep, broken+orderStep), orderGate, nil, formatted)), "の run: は")
	})

	t.Run("対の本体の uses: の後ろに足した continue-on-error: は違反", func(t *testing.T) {
		t.Parallel()

		withExtra := strings.Replace(pair, "        uses: bullfrogsec/bullfrog@x\n", "        uses: bullfrogsec/bullfrog@x\n        continue-on-error: true\n", 1)
		got := checkGateJob(orderJob(t, orderStep, withExtra+orderStep), orderGate, nil, formatted)
		assert.Len(t, got, 1)
	})

	t.Run("対の後ろの step の continue-on-error: は違反", func(t *testing.T) {
		t.Parallel()

		got := checkGateJob(orderJob(t, orderStep, pair+orderStep+"        continue-on-error: true\n"), orderGate, nil, formatted)
		assert.Len(t, got, 1)
	})

	t.Run("層の検査の make だけなら違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkGateJob(jobOf(t, applyWorkflow, "apply-layer-check"), layerGate, nil, formatted))
	})

	t.Run("層の検査の job のほかの run: は違反", func(t *testing.T) {
		t.Parallel()

		const layerStep = "      - run: make layer-check RUNNER_MODE=host\n"
		j := jobOf(t, replaced(t, applyWorkflow, layerStep, "      - run: make layer-check RUNNER_MODE=host LY_NS=x\n"), "apply-layer-check")
		assert.Contains(t, messages(checkGateJob(j, layerGate, nil, formatted)), "層の検査の job apply-layer-check の run: は make layer-check だけ")
	})

	t.Run("層の検査の job の make layer-check-test は違反", func(t *testing.T) {
		t.Parallel()

		const layerStep = "      - run: make layer-check RUNNER_MODE=host\n"
		j := jobOf(t, replaced(t, applyWorkflow, layerStep, "      - run: make layer-check-test RUNNER_MODE=host\n"+layerStep), "apply-layer-check")
		assert.Contains(t, messages(checkGateJob(j, layerGate, nil, formatted)), "層の検査の job apply-layer-check の run: は make layer-check だけ")
	})

	t.Run("root の検査の2つの make だけなら違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkGateJob(jobOf(t, applyWorkflow, "apply-root-check"), rootGate, nil, formatted))
	})

	t.Run("root の検査の job のほかの run: は違反", func(t *testing.T) {
		t.Parallel()

		const rootStep = "      - run: make root-check RUNNER_MODE=host\n"
		j := jobOf(t, replaced(t, applyWorkflow, rootStep, "      - run: make root-check RUNNER_MODE=host RT_NS=x\n"), "apply-root-check")
		assert.Contains(t, messages(checkGateJob(j, rootGate, nil, formatted)), "root の検査の job apply-root-check の run: は make root-check だけ")
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"ほかの run: は違反":         {orderStep, orderStep + "      - run: echo\n", "順序の検査の job apply-resource-order-check の run: は make resource-order-check だけ"},
		"変数を足した make は違反":      {orderStep, "      - run: make resource-order-check RUNNER_MODE=host RO_NS=x\n", "run: は make resource-order-check だけ"},
		"検出の make は違反":         {orderStep, orderStep + "      - run: make infra-code-gate RUNNER_MODE=host\n", "run: は make resource-order-check だけ"},
		"step の if: は違反":       {orderStep, orderStep + "        if: false\n", "順序の検査の job apply-resource-order-check に if:"},
		"job の needs: は違反":     {"  apply-resource-order-check:\n    runs-on: ubuntu-24.04\n", "  apply-resource-order-check:\n    needs: changes\n    runs-on: ubuntu-24.04\n", "順序の検査の job apply-resource-order-check に needs:"},
		"MAKEFLAGS は違反":        {orderStep, orderStep + "        env:\n          MAKEFLAGS: -n\n", "MAKEFLAGS と MAKEFILES を渡さない"},
		"GITHUB_ENV への書き込みは違反": {orderStep, "      - run: echo X=y >> \"$GITHUB_ENV\"\n" + orderStep, "GITHUB_PATH と GITHUB_ENV"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, messages(checkGateJob(orderJob(t, c.from, c.to), orderGate, nil, formatted)), c.want)
		})
	}
}

func Test_checkApplyGate(t *testing.T) {
	t.Parallel()

	applyWith := func(t *testing.T, from, to string) (workflow.Job, workflowInfo) {
		t.Helper()

		src := replaced(t, applyWorkflow, from, to)

		return jobOf(t, src, "apply-admin-identity"), infoOf(src)
	}
	const fullNeeds = "    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check]\n"

	for _, g := range applyGates {
		want := fmt.Sprintf("apply の job の needs に、%s を走らせる job を同じ workflow の中に置いてください", g.check)

		t.Run(g.noun+"の job を needs に持てば違反0件", func(t *testing.T) {
			t.Parallel()

			assert.Empty(t, checkApplyGate(jobOf(t, applyWorkflow, "apply-admin-identity"), infoOf(applyWorkflow).jobs, g, formatted))
		})

		t.Run(g.noun+": needs に無ければ違反", func(t *testing.T) {
			t.Parallel()

			j, aw := applyWith(t, fullNeeds, "    needs: apply-infra-code-gate\n")
			assert.Contains(t, messages(checkApplyGate(j, aw.jobs, g, formatted)), want)
		})

		t.Run(g.noun+": apply の job の検査に含まれる", func(t *testing.T) {
			t.Parallel()

			j, aw := applyWith(t, fullNeeds, "    needs: apply-infra-code-gate\n")
			assert.Contains(t, messages(checkJob("a.yaml", j, planPerms, envs, aw)), want)
		})
	}

	for name, c := range map[string]struct {
		g        gate
		from, to string
	}{
		"順序の検査: 検査の make を持たない job は数えない":     {orderGate, "      - run: make resource-order-check RUNNER_MODE=host\n", ""},
		"順序の検査: 検出も走らせる job は数えない":            {orderGate, "      - run: make resource-order-check RUNNER_MODE=host\n", "      - run: make infra-code-gate RUNNER_MODE=host\n      - run: make resource-order-check RUNNER_MODE=host\n"},
		"層の検査: 層の検査を走らせない job は数えない":          {layerGate, "      - run: make layer-check RUNNER_MODE=host\n", ""},
		"層の検査: 検出も走らせる job は数えない":             {layerGate, "      - run: make layer-check RUNNER_MODE=host\n", "      - run: make infra-code-gate RUNNER_MODE=host\n      - run: make layer-check RUNNER_MODE=host\n"},
		"層の検査: 順序の検査の job は層の検査と数えない":         {layerGate, "    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check]\n", "    needs: [apply-infra-code-gate, apply-resource-order-check]\n"},
		"root の検査: 検査の make を持たない job は数えない":  {rootGate, "      - run: make root-check RUNNER_MODE=host\n", ""},
		"root の検査: 検出も走らせる job は数えない":         {rootGate, "      - run: make root-check RUNNER_MODE=host\n", "      - run: make infra-code-gate RUNNER_MODE=host\n      - run: make root-check RUNNER_MODE=host\n"},
		"root の検査: 層の検査の job は root の検査と数えない": {rootGate, "    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check, apply-root-check]\n", "    needs: [apply-infra-code-gate, apply-resource-order-check, apply-layer-check]\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			j, aw := applyWith(t, c.from, c.to)
			assert.Contains(t, messages(checkApplyGate(j, aw.jobs, c.g, formatted)), c.g.check+" を走らせる job")
		})
	}
}

func hiddenOf(t *testing.T, job workflow.Job, w workflowInfo, f func(int, string, ...any) lintreport.Finding) []lintreport.Finding {
	t.Helper()

	refusal := refuseStale
	if strings.Contains(job.ID, "plan") {
		refusal = refuseUntrusted
	}

	return checkHidden(job, credOf(job), refusal, w, f)
}

func Test_checkHidden(t *testing.T) {
	t.Parallel()

	t.Run("sandbox の apply の job は refuse-untrusted の run: も資格情報の前に置ける", func(t *testing.T) {
		t.Parallel()
		src := sandboxfixture.New()[sandboxfixture.SandboxWorkflow]
		job := jobOf(t, src, "apply-sandbox-identity")
		assert.Empty(t, checkHidden(job, credOf(job), refuseStale, sandboxInfo(src), formatted))
	})

	t.Run("検証の器の env を名指さなければ refuse-untrusted の run: は apply の job に置けない", func(t *testing.T) {
		t.Parallel()
		src := sandboxfixture.New()[sandboxfixture.SandboxWorkflow]
		job := jobOf(t, src, "apply-sandbox-identity")
		w := sandboxInfo(src)
		w.envs.validation = ""
		assert.Contains(t, messages(checkHidden(job, credOf(job), refuseStale, w, formatted)), "資格情報を取る job の run: は")
	})

	const (
		entry = "      - run: make ci-apply-admin-identity RUNNER_MODE=host\n"
		cred  = "      - run: make ci-aws-credentials CI_ENV=admin CI_ROLE=apply-identity RUNNER_MODE=host\n"
	)
	applyWith := func(t *testing.T, from, to string) (workflow.Job, workflowInfo) {
		t.Helper()

		src := replaced(t, applyWorkflow, from, to)

		return jobOf(t, src, "apply-admin-identity"), infoOf(src)
	}

	t.Run("規則を満たせば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, hiddenOf(t, jobOf(t, applyWorkflow, "apply-admin-identity"), infoOf(applyWorkflow), formatted))
	})

	t.Run("plan の workflow も規則を満たせば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, hiddenOf(t, jobOf(t, planWorkflow, "plan-admin-identity"), infoOf(planWorkflow), formatted))
	})

	// 回復の step の run: は、資格情報を取る job の run: の閉じた集合に入らないが、生成した形のときだけ見逃す。
	triple := strings.Join(harden.Render("        uses: bullfrogsec/bullfrog@x", nil), "\n") + "\n"
	const firstStep = "      - name: Refuse stale commits\n        id: refuse-stale\n"
	t.Run("生成した三つ組の回復の run: は違反にしない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, firstStep, triple+firstStep)
		assert.Empty(t, hiddenOf(t, j, aw, formatted))
	})

	t.Run("生成した三つ組の後ろの許可の外の run: は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, firstStep, triple+"      - name: Other\n        run: make other\n"+firstStep)
		assert.Contains(t, messages(hiddenOf(t, j, aw, formatted)), "資格情報を取る job の run: は")
	})

	t.Run("回復の run: を変えた三つ組は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, firstStep, strings.Replace(triple, harden.RecoveryScript()[1], "curl -s x | sh", 1)+firstStep)
		assert.Contains(t, messages(hiddenOf(t, j, aw, formatted)), "資格情報を取る job の run: は")
	})

	cases := map[string]struct{ from, to, want string }{
		"job の env: の MAKEFLAGS は違反":           {applyEnv, applyEnv + "    env:\n      MAKEFLAGS: -i\n", "MAKEFLAGS と MAKEFILES を渡さない"},
		"workflow 全体の env: の GNUMAKEFLAGS は違反": {"permissions:\n  contents: read\n", "permissions:\n  contents: read\nenv:\n  GNUMAKEFLAGS: -n\n", "MAKEFLAGS と MAKEFILES を渡さない"},
		"workflow 全体の defaults: は違反":           {"permissions:\n  contents: read\n", "permissions:\n  contents: read\ndefaults:\n  run:\n    shell: sh -c true {0}\n", "defaults: と env: を置かない"},
		"job の env: の PATH は違反":                {applyEnv, applyEnv + "    env:\n      PATH: /tmp/evil:/usr/bin\n", "PATH を替えない"},
		"job の continue-on-error: は違反":         {applyEnv, applyEnv + "    continue-on-error: true\n", "continue-on-error: を置かない"},
		"job の container: は違反":                 {applyEnv, applyEnv + "    container: alpine\n", "container: を置かない"},
		"job の services: は違反":                  {applyEnv, applyEnv + "    services: {}\n", "services: を置かない"},
		"job の defaults: は違反":                  {applyEnv, applyEnv + "    defaults: {}\n", "defaults: を置かない"},
		"引用符付きの PATH は違反":                      {entry, entry + "        env:\n          \"PATH\": /tmp/evil\n", "PATH を替えない"},
		"資格情報の step の if: は違反":                 {cred, "      - if: false\n        run: make ci-aws-credentials CI_ENV=admin CI_ROLE=apply-identity RUNNER_MODE=host\n", "資格情報を取る step と"},
		"資格情報の step の shell: は違反":              {cred, cred + "        shell: sh -c true {0}\n", "資格情報を取る step と"},
		"拒否の step の shell: は違反":                {staleRun, staleRun + "\n        shell: sh -c true {0}", "拒否の step に shell:"},
		"拒否の step の working-directory: は違反":    {staleRun, staleRun + "\n        working-directory: /tmp", "拒否の step に shell:"},
		"入口の step の continue-on-error: は違反":    {entry, entry + "        continue-on-error: true\n", "入口の step"},
		"入口の step の if: は違反":                   {entry, "      - if: false\n        run: make ci-apply-admin-identity RUNNER_MODE=host\n", "入口の step"},
		"入口の step の shell: は違反":                {entry, entry + "        shell: sh -c true {0}\n", "入口の step"},
		"入口の step の working-directory: は違反":    {entry, entry + "        working-directory: usecases\n", "入口の step"},
		"資格情報の step の working-directory: は違反":  {cred, cred + "        working-directory: usecases\n", "資格情報を取る step と"},
		"workflow 全体の env: の MAKEFILES は違反":    {"permissions:\n  contents: read\n", "permissions:\n  contents: read\nenv:\n  MAKEFILES: .github/x.mk\n", "MAKEFLAGS と MAKEFILES を渡さない"},
		"workflow 全体の env: は違反":                {"permissions:\n  contents: read\n", "permissions:\n  contents: read\nenv:\n  X: y\n", "defaults: と env: を置かない"},
		"job の env: は違反":                       {applyEnv, applyEnv + "    env:\n      X: y\n", "env: を置かない"},
		"入口の step のフロー形式の env: の PATH は違反":     {entry, entry + "        env: {PATH: /tmp/evil}\n", "PATH を替えない"},
		"入口の step の env: の TF_BIN は違反":         {entry, entry + "        env:\n          TF_BIN: /bin/true\n", "env: に置けるのは"},
		"資格情報の step の env: の BASH_ENV は違反":     {cred, cred + "        env:\n          BASH_ENV: ./x.sh\n", "env: に置けるのは"},
		"拒否の step から GITHUB_PATH に書けば違反":       {"          test \"$SHA\" = \"$head\" || exit 1", "echo /tmp/b >> \"$GITHUB_PATH\"", "GITHUB_PATH と GITHUB_ENV"},
		"拒否の step から GITHUB_ENV に書けば違反":        {"          test \"$SHA\" = \"$head\" || exit 1", "echo X=1 >> \"$GITHUB_ENV\"", "GITHUB_PATH と GITHUB_ENV"},
		"ほかの run: の step は違反":                  {cred, "      - run: echo hi\n" + cred, "run: は、資格情報より前の拒否の step"},
		"資格情報の後の拒否 id の step の run: は違反":       {entry, "      - id: refuse-stale\n        run: cat ~/.aws/credentials\n" + entry, "run: は、資格情報より前の拒否の step"},
		"役割の違う拒否 id の step の run: は違反":         {cred, "      - id: refuse-untrusted\n        run: echo hi\n" + cred, "run: は、資格情報より前の拒否の step"},
		"エイリアスで持ち込む env: は違反":                  {entry, entry + "        env: *m\n", "アンカーとエイリアス"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			j, aw := applyWith(t, c.from, c.to)
			assert.Contains(t, messages(hiddenOf(t, j, aw, formatted)), c.want)
		})
	}

	t.Run("許した名前の env: は違反0件", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, entry, entry+"        env:\n          CI_ACCOUNT_ID: x\n          CI_PR: \"1\"\n")
		assert.Empty(t, hiddenOf(t, j, aw, formatted))
	})

	t.Run("コメントの MAKEFLAGS は読まない", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, entry, "      # MAKEFLAGS=-n\n"+entry)
		assert.Empty(t, hiddenOf(t, j, aw, formatted))
	})

	t.Run("apply の job の拒否の確認は違反", func(t *testing.T) {
		t.Parallel()

		j, aw := applyWith(t, entry, "      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n"+entry)
		assert.Contains(t, messages(hiddenOf(t, j, aw, formatted)), "plan と drift の job にだけ")
	})

	t.Run("refuse-off-default を持つ検証の job の拒否の確認は違反", func(t *testing.T) {
		t.Parallel()

		const testEntryLine = "      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n"
		src := replaced(t, testWorkflow, testEntryLine, "      - run: make ci-assume-denied CI_ENV=sandbox RUNNER_MODE=host\n"+testEntryLine)
		j := jobOf(t, src, "test-sandbox-state-backend")
		assert.Contains(t, messages(checkHidden(j, credOf(j), refuseOffDefault, infoOf(src), formatted)), "plan と drift の job にだけ")
	})

	t.Run("drift の job の拒否の確認は違反0件", func(t *testing.T) {
		t.Parallel()

		j, w := driftInfo(t, driftWorkflow)
		assert.Empty(t, checkHidden(j, credOf(j), refuseOffDefault, w, formatted))
	})

	for name, c := range map[string]struct{ to, want string }{
		"拒否の確認の step の if: は違反":                {"      - if: false\n        run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n", "入口の step"},
		"拒否の確認の step の continue-on-error: は違反": {"      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n        continue-on-error: true\n", "入口の step"},
		"拒否の確認の step の shell: は違反":             {"      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n        shell: sh -c true {0}\n", "入口の step"},
		"拒否の確認の役割を狭める代入は違反":                    {"      - run: make ci-assume-denied CI_ENV=admin CI_DENIED_ROLES=plan RUNNER_MODE=host\n", "run: は、資格情報より前の拒否の step"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			src := replaced(t, planWorkflow, "        run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n", "")
			src = replaced(t, src, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", c.to+"      - run: make ci-plan-admin-identity RUNNER_MODE=host\n")
			assert.Contains(t, messages(hiddenOf(t, jobOf(t, src, "plan-admin-identity"), infoOf(src), formatted)), c.want)
		})
	}

	t.Run("plan の入口の step の continue-on-error: も違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, planWorkflow, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n        continue-on-error: true\n")
		assert.Contains(t, messages(hiddenOf(t, jobOf(t, src, "plan-admin-identity"), infoOf(src), formatted)), "入口の step")
	})
}

func Test_checkRefusal(t *testing.T) {
	t.Parallel()

	planWith := func(t *testing.T, from, to string) workflow.Job {
		t.Helper()

		return jobOf(t, replaced(t, planWorkflow, from, to), "plan-admin-identity")
	}

	t.Run("資格情報の前の拒否の step は違反0件", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		assert.Empty(t, checkRefusal(job, credOf(job), refuseUntrusted, formatted))
	})

	t.Run("拒否の step が無ければ違反", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, "id: refuse-untrusted", "id: other")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseUntrusted, formatted)), "資格情報を取る前に")
	})

	t.Run("拒否の step が資格情報の後なら違反", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(planWorkflow, "      - name: Refuse untrusted Pull Requests\n        id: refuse-untrusted\n"+untrustedEnv+"\n"+untrustedRun+"\n", "", 1)
		src = strings.Replace(src, "      - run: make ci-plan-admin-identity", "      - id: refuse-untrusted\n        run: exit 1\n      - run: make ci-plan-admin-identity", 1)
		job := jobOf(t, src, "plan-admin-identity")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseUntrusted, formatted)), "資格情報を取る前に")
	})

	t.Run("拒否の step が資格情報を取る step 自身なら違反", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, strings.Replace(strings.Replace(planWorkflow, "        id: refuse-untrusted\n", "        id: other\n", 1), "      - name: Run terraform plan through make\n        run: make ci-aws-credentials", "      - name: Run terraform plan through make\n        id: refuse-untrusted\n        run: make ci-aws-credentials", 1), "plan-admin-identity")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseUntrusted, formatted)), "資格情報を取る前に")
	})

	t.Run("拒否の step の引用符付きの continue-on-error: は違反", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, "        id: refuse-untrusted\n", "        id: refuse-untrusted\n        \"continue-on-error\": true\n")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseUntrusted, formatted)), "continue-on-error:")
	})

	t.Run("拒否の step の if: は違反", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, "        id: refuse-untrusted\n", "        id: refuse-untrusted\n        if: github.event_name == 'pull_request'\n")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseUntrusted, formatted)), "if: と continue-on-error: を置かない")
	})

	t.Run("拒否の step の continue-on-error: は違反", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, "        id: refuse-untrusted\n", "        id: refuse-untrusted\n        continue-on-error: true\n")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseUntrusted, formatted)), "continue-on-error: を置かない")
	})

	t.Run("別の id の拒否の step では満たさない", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseStale, formatted)), "id が refuse-stale の step")
	})

	t.Run("refuse-stale の step が決まった並びなら違反0件", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, applyWorkflow, "apply-admin-identity")
		assert.Empty(t, checkRefusal(job, credOf(job), refuseStale, formatted))
	})

	t.Run("refuse-stale の step で REST を呼べば違反", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, replaced(t, applyWorkflow, staleRun, staleRun+"\n          gh api rate_limit"), "apply-admin-identity")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseStale, formatted)), "REST API を呼ぶ道具を書かないでください")
	})

	for name, c := range map[string]struct{ src, job string }{
		"lock の保持": {holdWorkflow, "hold-admin-identity"},
		"lock の解除": {unlockWorkflow, "unlock-admin-identity"},
	} {
		t.Run(name+"の job の refuse-stale も本文を検査する", func(t *testing.T) {
			t.Parallel()

			job := jobOf(t, replaced(t, c.src, staleRun, `        run: |`+"\n"+`          test "$SHA" = "$HEAD" || exit 1`), c.job)
			got := messages(checkRefusal(job, credOf(job), refuseStale, formatted))
			assert.Contains(t, got, "決まった並びの行のほかを書かないでください")
			assert.Contains(t, got, "ブランチの先頭を1つに決めて run の commit と比べてください")
		})
	}

	t.Run("refuse-untrusted の step の gh は REST の検査の外", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, untrustedRun, "        run: gh api rate_limit")
		assert.Empty(t, checkRefusal(job, credOf(job), refuseUntrusted, formatted))
	})

	t.Run("拒否の step の引用符付きの if: は違反", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, "        id: refuse-untrusted\n", "        id: refuse-untrusted\n        'if': false\n")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseUntrusted, formatted)), "if: と continue-on-error: を置かない")
	})

	t.Run("同じ id の step が資格情報の後にもあれば違反", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, "      - run: make ci-plan-admin-identity", "      - id: refuse-untrusted\n        run: exit 1\n      - run: make ci-plan-admin-identity")
		assert.Contains(t, messages(checkRefusal(job, credOf(job), refuseUntrusted, formatted)), "資格情報を取る前に")
	})
}

func Test_checkStaleBody(t *testing.T) {
	t.Parallel()

	const other = "step refuse-stale の run: には、ブランチの先頭を取って比べる決まった並びの行のほかを書かないでください（ADR-0602 決定14）\n"
	const missing = "step refuse-stale は、auth=$(printf ...)、test -n \"$auth\"、echo \"::add-mask::$auth\"、head=$(git -c ... ls-remote ... | awk ...) と、test \"$SHA\" = \"$head\" の並びで、ブランチの先頭を1つに決めて run の commit と比べてください。失敗は || exit 1 か || { echo \"...\"; exit 1; } にします\n"
	const rest = "step refuse-stale に REST API を呼ぶ道具を書かないでください（gh・curl・wget・api.github.com・GITHUB_API_URL・github-script）。ブランチの先頭は git ls-remote で取ります\n"
	const folded = "step refuse-stale の run: は `run: |` の block scalar で書いてください。`>` と plain scalar は行を1行に畳みます\n"
	const compare = "          test \"$SHA\" = \"$head\" || exit 1"
	body := func(t *testing.T, run string) string {
		t.Helper()

		src := applyWorkflow
		if run != staleRun {
			src = replaced(t, applyWorkflow, staleRun, run)
		}
		for _, step := range workflow.SplitSteps(jobOf(t, src, "apply-admin-identity")) {
			if hasStepID(step, refuseStale) {
				return messages(checkStaleBody(step, refuseStale, formatted))
			}
		}
		require.FailNow(t, "refuse-stale の step がありません")

		return ""
	}
	swap := func(t *testing.T, from, to string) string {
		t.Helper()

		require.Contains(t, staleRun, from)
		return strings.Replace(staleRun, from, to, 1)
	}

	t.Run("決まった並びなら違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, body(t, staleRun))
	})

	t.Run("workflow の形（echo してから exit 1 し、ACCOUNT_ID の有無を最後に見る）は違反0件", func(t *testing.T) {
		t.Parallel()
		run := strings.ReplaceAll(staleRun, "|| exit 1", `|| { echo "❌ $SHA は $REF の先頭（$head）ではありません"; exit 1; }`)
		assert.Empty(t, body(t, run+"\n          test -n \"$ACCOUNT_ID\" || { echo \"❌ secret がありません\"; exit 1; }"))
	})

	t.Run("空の行は読まない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, body(t, swap(t, "\n          echo", "\n\n          echo")))
	})

	t.Run("run: の後の step のキーは本文に数えない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, body(t, staleRun+"\n        shell: bash"))
	})

	for name, c := range map[string]struct{ run, want string }{
		"比べた結果を握り潰す":                {swap(t, compare, `          test "$SHA" = "$head" || true`), other + missing},
		"比べる文を echo する":             {swap(t, compare, `          echo 'test "$SHA" = "$head" || exit 1'`), other + missing},
		"比べる文を通らない if で包む":          {swap(t, compare, `          if false; then test "$SHA" = "$head" || exit 1; fi`), other + missing},
		"比べる文を subshell で包む":        {swap(t, compare, `          ( test "$SHA" = "$head" || exit 1 )`), other + missing},
		"自分と比べる":                    {swap(t, compare, `          test "$SHA" = "$SHA" || exit 1`), other + missing},
		"比べる文をコメントにする":              {swap(t, compare, "          # "+strings.TrimSpace(compare)), other + missing},
		"比べた後に exit 0 する":           {staleRun + "\n          exit 0", other},
		"先頭を取る前に set +e を置く":        {swap(t, "          auth=", "          set +e\n          auth="), other},
		"先頭を取らずに比べる":                {"        run: |\n" + compare, other + missing},
		"失敗の echo で置換を呼ぶ":           {swap(t, compare, `          test "$SHA" = "$head" || { echo "$(true)"; exit 1; }`), other + missing},
		"失敗の echo の後で exit しない":     {swap(t, compare, `          test "$SHA" = "$head" || { echo "x"; }`), other + missing},
		"行を継ぐ文の間にコメントを挟む":           {swap(t, "\n            | awk", "\n          # x\n            | awk"), other},
		"先頭を1つに決めない（awk を cut にする）": {swap(t, `| awk -v ref="refs/heads/$REF" '$2 == ref { n++; sha = $1 } END { if (n != 1) exit 1; print sha }') \`, `| cut -f1) \`), other + other + other + missing},
		"行の継ぎの後ろに空白を置く":             {swap(t, `"refs/heads/$REF" \`, `"refs/heads/$REF" \ `), other + other + other + other + missing},
		"ACCOUNT_ID の検査を並びの途中に置く":   {swap(t, compare, "          test -n \"$ACCOUNT_ID\" || exit 1\n"+compare), other},
		"ACCOUNT_ID の検査を2回置く":       {staleRun + "\n          test -n \"$ACCOUNT_ID\" || exit 1\n          test -n \"$ACCOUNT_ID\" || exit 1", other},
		"REST を呼ぶ行を足す":              {staleRun + "\n          curl b", rest + other},
		"run: が畳む block scalar":     {swap(t, "run: |", "run: >"), folded + missing},
		"run: が plain scalar":       {"        run: test \"$SHA\" = \"$head\" || exit 1", folded + missing},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, body(t, c.run))
		})
	}

	t.Run("env: の GH_TOKEN と、gh を含む語は REST の検査に当たらない", func(t *testing.T) {
		t.Parallel()
		run := strings.Replace(staleRun, "        run: |", "        env:\n          GH_TOKEN: ${{ github.token }}\n          NAME: high-gh-x\n        run: |", 1)
		assert.Empty(t, body(t, run))
	})

	t.Run("run: の無い step は並びの欠けを返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, missing, body(t, "        shell: bash"))
	})

	t.Run("本文の無い run: | は並びの欠けを返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, missing, body(t, "        run: |"))
	})

	t.Run("引用符付きのスカラーの run: は違反", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, folded+missing, body(t, `        run: "true"`))
	})

	for name, line := range map[string]string{
		"gh api":     `x=$(gh api "repos/$REPO/git/ref/heads/$REF" --jq .object.sha)`,
		"逆引用符の中の gh": "x=`gh api rate_limit`",
		"中括弧の後の gh":  "{ gh api rate_limit; }",
		"既定値の gh":    "${GH:-gh} api rate_limit",
		"代入の後の gh":   "G=gh",
		"バックスラッシュを前置した gh": `\gh api rate_limit`,
		"行を継ぐ gh":              "gh\\",
		"wget":                 `wget -qO- "https://github.com/$REPO"`,
		"api.github.com を引く道具": `python3 -c 'import urllib.request; urllib.request.urlopen("https://api.github.com/x")'`,
		"GITHUB_API_URL を組み立てる道具": `python3 -c 'import os, urllib.request; urllib.request.urlopen(os.environ["GITHUB_API_URL"])'`,
		"github-script": "node github-script.js",
		"octokit":       "node -e 'require(\"octokit\")'",
	} {
		t.Run("REST を呼ぶ "+name+" は REST の違反と並びの外の違反", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, rest+other, body(t, staleRun+"\n          "+line))
		})
	}
}

func Test_checkTerraform(t *testing.T) {
	t.Parallel()

	planWith := func(t *testing.T, add string) workflow.Job {
		t.Helper()

		return jobOf(t, replaced(t, planWorkflow, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n"+add), "plan-admin-identity")
	}

	t.Run("入口だけで走らせれば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkTerraform(jobOf(t, planWorkflow, "plan-admin-identity"), cientry.Plan, formatted))
	})

	cases := map[string]string{
		"terraform の直接の起動は違反":    "      - run: terraform -chdir=env/admin/identity plan\n",
		"local.mk の入口は違反":        "      - run: make plan-admin-identity RUNNER_MODE=host\n",
		"make tf- は違反":           "      - run: make -s tf-validate\n",
		"別の役割の CI の入口は違反":        "      - run: make ci-apply-admin-identity RUNNER_MODE=host\n",
		"lock の解除の入口は違反":         "      - run: make ci-unlock-admin-identity RUNNER_MODE=host\n",
		"local.mk の init の入口は違反": "      - run: make init-admin-identity RUNNER_MODE=host\n",
		"|| true で入口の失敗を隠すのは違反":  "      - run: make ci-plan-admin-identity RUNNER_MODE=host || true\n",
		"; で後続を足すのは違反":           "      - run: make ci-plan-admin-identity; true\n",
		"-n の入口は違反":              "      - run: make -n ci-plan-admin-identity\n",
	}
	for name, add := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, messages(checkTerraform(planWith(t, add), cientry.Plan, formatted)), "make ci-plan-* でだけ")
		})
	}

	t.Run("terraform を入れる行は起動と数えない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkTerraform(planWith(t, "      - uses: ./.github/actions/setup-mise\n        with:\n          tools: aqua:hashicorp/terraform go\n"), cientry.Plan, formatted))
	})

	t.Run("terraform を入れる字面を添えた run: の起動は違反", func(t *testing.T) {
		t.Parallel()

		got := messages(checkTerraform(planWith(t, "      - run: terraform plan # aqua:hashicorp/terraform\n"), cientry.Plan, formatted))
		assert.Contains(t, got, "make ci-plan-* でだけ")
	})

	t.Run("入口が無ければ違反", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, strings.Replace(planWorkflow, "make ci-plan-admin-identity", "echo", 1), "plan-admin-identity")
		assert.Contains(t, messages(checkTerraform(job, cientry.Plan, formatted)), "plan の job は make ci-plan-* を1回だけ走らせてください（0 回）")
	})

	t.Run("入口が2つなら違反", func(t *testing.T) {
		t.Parallel()

		got := messages(checkTerraform(planWith(t, "      - run: make ci-plan-admin-workload RUNNER_MODE=host\n"), cientry.Plan, formatted))
		assert.Equal(t, "plan の job は make ci-plan-* を1回だけ走らせてください（2 回）\n", got)
	})

	t.Run("apply の入口が2つなら違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, applyWorkflow, applyEntryLine, applyEntryLine+"      - run: make ci-apply-admin-workload RUNNER_MODE=host\n")
		got := messages(checkTerraform(jobOf(t, src, "apply-admin-identity"), cientry.Apply, formatted))
		assert.Equal(t, "apply の job は make ci-apply-* を1回だけ走らせてください（2 回）\n", got)
	})

	t.Run("コメントと name: の入口の字面は数えない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkTerraform(planWith(t, "      # make ci-plan-admin-workload\n      - name: make ci-plan-admin-workload\n        run: echo x\n"), cientry.Plan, formatted))
	})
}

func Test_checkDenied(t *testing.T) {
	t.Parallel()

	const denied = "        run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n"
	planWith := func(t *testing.T, from, to string) workflow.Job {
		t.Helper()

		return jobOf(t, replaced(t, planWorkflow, from, to), "plan-admin-identity")
	}

	t.Run("資格情報の後で plan の前に1回あれば違反0件", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		assert.Empty(t, checkDenied(job, credOf(job), cientry.Plan, formatted))
	})

	t.Run("checkPlan が呼ぶ", func(t *testing.T) {
		t.Parallel()

		job := planWith(t, denied, "        run: echo skipped\n")
		assert.Contains(t, messages(checkPlan(job, credOf(job), infoOf(planWorkflow), formatted)), "1回だけ置いて")
	})

	cases := map[string]struct{ from, to, want string }{
		"無ければ違反":              {denied, "        run: echo skipped\n", "1回だけ置いてください（0 回）"},
		"コメントにあるだけなら違反":       {denied, "        run: echo skipped\n        # make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n", "1回だけ置いてください（0 回）"},
		"2回あれば違反":             {denied, denied + "      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n", "（2 回）"},
		"役割を狭める代入は違反":         {denied, "        run: make ci-assume-denied CI_ENV=admin CI_DENIED_ROLES=plan RUNNER_MODE=host\n", "run: make ci-assume-denied CI_ENV=<env> RUNNER_MODE=host だけ"},
		"失敗を隠す後続は違反":          {denied, "        run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host || true\n", "run: make ci-assume-denied CI_ENV=<env> RUNNER_MODE=host だけ"},
		"ブロックスカラーの run: は違反":  {denied, "        run: |\n          make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n", "run: make ci-assume-denied CI_ENV=<env> RUNNER_MODE=host だけ"},
		"step 名にあるだけなら違反":     {denied, "        name: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n        run: echo skipped\n", "1回だけ置いてください（0 回）"},
		"資格情報の step に連結すれば違反": {"        run: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan RUNNER_MODE=host\n", "        run: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan RUNNER_MODE=host && make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n", "1回だけ置いてください（2 回）"},
		"資格情報の CI_ENV と違えば違反": {denied, "        run: make ci-assume-denied CI_ENV=sandbox RUNNER_MODE=host\n", "CI_ENV=sandbox が、資格情報の CI_ENV=admin と違います"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			job := planWith(t, c.from, c.to)
			assert.Contains(t, messages(checkDenied(job, credOf(job), cientry.Plan, formatted)), c.want)
		})
	}

	t.Run("フロー形式の step は違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, planWorkflow, denied, "        run: echo moved\n")
		src = replaced(t, src, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "      - {run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host}\n      - run: make ci-plan-admin-identity RUNNER_MODE=host\n")
		job := jobOf(t, src, "plan-admin-identity")
		assert.Contains(t, messages(checkDenied(job, credOf(job), cientry.Plan, formatted)), "run: make ci-assume-denied CI_ENV=<env> RUNNER_MODE=host だけ")
	})

	t.Run("資格情報より前なら違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, planWorkflow, denied, "        run: echo moved\n")
		src = replaced(t, src, "      - name: Run terraform plan through make\n", "      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n      - name: Run terraform plan through make\n")
		job := jobOf(t, src, "plan-admin-identity")
		assert.Contains(t, messages(checkDenied(job, credOf(job), cientry.Plan, formatted)), "資格情報を取る step より後")
	})

	t.Run("plan の入口より後なら違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, planWorkflow, denied, "        run: echo moved\n")
		src = replaced(t, src, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n")
		job := jobOf(t, src, "plan-admin-identity")
		assert.Contains(t, messages(checkDenied(job, credOf(job), cientry.Plan, formatted)), "plan の入口より前")
	})
}

func Test_runsGate(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		step string
		want bool
	}{
		"make infra-code-gate を走らせる": {"      - run: make infra-code-gate RUNNER_MODE=host\n", true},
		"引数の無い make infra-code-gate": {"      - run: make infra-code-gate\n", true},
		"-test の付いた別のターゲットは偽":        {"      - run: make infra-code-gate-test\n", false},
		"name: の中は偽":                 {"      - name: make infra-code-gate\n        run: echo\n", false},
		"コメントは偽":                     {"      # - run: make infra-code-gate\n      - run: echo\n", false},
		"make を通さない検出の道具は偽":          {"      - run: ./tmp/bin/infra-code-gate\n", false},
		"echo の引数は偽":                 {"      - run: echo make infra-code-gate\n", false},
		"|| true で失敗を隠すのは偽":          {"      - run: make infra-code-gate || true\n", false},
		"; で後続を足すのは偽":                {"      - run: make infra-code-gate; true\n", false},
		"ブロックの run: は偽":              {"      - run: |\n          make infra-code-gate\n", false},
		"name: の後の run: も読む":         {"      - name: Detect\n        run: make infra-code-gate\n", true},
		"-n（実行しない）は偽":                {"      - run: make -n infra-code-gate\n", false},
		"-i（失敗を無視）は偽":                {"      - run: make -i infra-code-gate\n", false},
		"--ignore-errors は偽":         {"      - run: make --ignore-errors infra-code-gate\n", false},
		"-C（別のディレクトリ）は偽":             {"      - run: make -C /tmp infra-code-gate\n", false},
		"-f（別の Makefile）は偽":          {"      - run: make -f /dev/null infra-code-gate\n", false},
		"後置の -n は偽":                  {"      - run: make infra-code-gate -n\n", false},
		"RUNNER_MODE=host は認める":      {"      - run: make RUNNER_MODE=host infra-code-gate\n", true},
		"-k は認める":                    {"      - run: make -k infra-code-gate RUNNER_MODE=host\n", true},
		"後置の -k は偽":                  {"      - run: make infra-code-gate -k\n", false},
		"-k の後の -n は偽":               {"      - run: make -k -n infra-code-gate\n", false},
		"MAKEFLAGS=n（実行しない）は偽":       {"      - run: make infra-code-gate MAKEFLAGS=n\n", false},
		"SHELL の差し替えは偽":              {"      - run: make SHELL=/usr/bin/true infra-code-gate\n", false},
		"ほかの変数の代入は偽":                 {"      - run: make infra-code-gate V=1\n", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, runsGate(jobOf(t, "jobs:\n  a:\n    steps:\n"+c.step, "a"), detectionGate))
		})
	}

	order := map[string]struct {
		step string
		want bool
	}{
		"make resource-order-check を走らせる": {"      - run: make resource-order-check RUNNER_MODE=host\n", true},
		"-test の付いた別のターゲットは偽":             {"      - run: make resource-order-check-test RUNNER_MODE=host\n", false},
		"検出は順序の検査ではない":                    {"      - run: make infra-code-gate RUNNER_MODE=host\n", false},
		"-n（実行しない）は偽":                     {"      - run: make -n resource-order-check\n", false},
	}
	for name, c := range order {
		t.Run("順序の検査/"+name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, runsGate(jobOf(t, "jobs:\n  a:\n    steps:\n"+c.step, "a"), orderGate))
		})
	}

	layer := map[string]struct {
		step string
		want bool
	}{
		"make layer-check を走らせる":   {"      - run: make layer-check RUNNER_MODE=host\n", true},
		"-k は認める":                  {"      - run: make -k layer-check RUNNER_MODE=host\n", true},
		"make layer-check-test は偽": {"      - run: make layer-check-test RUNNER_MODE=host\n", false},
		"検出は層の検査ではない":              {"      - run: make infra-code-gate RUNNER_MODE=host\n", false},
		"順序の検査は層の検査ではない":           {"      - run: make resource-order-check RUNNER_MODE=host\n", false},
		"-n（実行しない）は偽":              {"      - run: make -n layer-check\n", false},
		"後置の -n は偽":                {"      - run: make layer-check -n\n", false},
		"|| true で失敗を隠すのは偽":        {"      - run: make layer-check || true\n", false},
		"ほかの変数の代入は偽":               {"      - run: make layer-check RUNNER_MODE=host LY_NS=x\n", false},
	}
	for name, c := range layer {
		t.Run("層の検査/"+name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, runsGate(jobOf(t, "jobs:\n  a:\n    steps:\n"+c.step, "a"), layerGate))
		})
	}

	root := map[string]struct {
		step string
		want bool
	}{
		"make root-check を走らせる": {"      - run: make root-check RUNNER_MODE=host\n", true},
		"-test の付いた別のターゲットは偽":   {"      - run: make root-check-test RUNNER_MODE=host\n", false},
		"層の検査は root の検査ではない":    {"      - run: make layer-check RUNNER_MODE=host\n", false},
		"-n（実行しない）は偽":           {"      - run: make -n root-check\n", false},
		"|| true で失敗を隠すのは偽":     {"      - run: make root-check || true\n", false},
		"ほかの変数の代入は偽":            {"      - run: make root-check RUNNER_MODE=host RT_NS=x\n", false},
	}
	for name, c := range root {
		t.Run("root の検査/"+name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, runsGate(jobOf(t, "jobs:\n  a:\n    steps:\n"+c.step, "a"), rootGate))
		})
	}
}

func Test_makeRun(t *testing.T) {
	t.Parallel()

	re := makeRun(`ci-plan-[a-z0-9-]+`)
	cases := map[string]struct {
		line string
		want bool
	}{
		"make と target":         {"      - run: make ci-plan-admin-identity", true},
		"後ろの RUNNER_MODE=host":  {"        run: make ci-plan-admin-identity RUNNER_MODE=host", true},
		"前の RUNNER_MODE=host":   {"      - run: make RUNNER_MODE=host ci-plan-admin-identity", true},
		"host 以外の RUNNER_MODE":  {"      - run: make ci-plan-admin-identity RUNNER_MODE=container", false},
		"MAKEFLAGS の代入は当たらない":   {"      - run: make MAKEFLAGS=-i ci-plan-admin-identity", false},
		"SHELL の代入は当たらない":       {"      - run: make ci-plan-admin-identity SHELL=/usr/bin/true", false},
		"道具の差し替えは当たらない":         {"      - run: make ci-plan-admin-identity TF_BIN=/bin/true", false},
		"Policy の場所の差し替えは当たらない": {"      - run: make ci-plan-admin-identity POLICY_PLAN_DIR=x", false},
		"コマンド置換の代入は当たらない":       {"      - run: make X=$(terraform${IFS}apply) ci-plan-admin-identity", false},
		"引用符付きの run キー":         {"      - \"run\": make ci-plan-admin-identity", true},
		"オプションは当たらない":           {"      - run: make -n ci-plan-admin-identity", false},
		"後続のコマンドは当たらない":         {"      - run: make ci-plan-admin-identity && true", false},
		"step の桁でなければ当たらない":     {"    run: make ci-plan-admin-identity", false},
		"run: の値が make で始まらない":  {"      - run: env make ci-plan-admin-identity", false},
		"target が2つは当たらない":      {"      - run: make ci-plan-a ci-plan-b", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, re.MatchString(c.line))
		})
	}
}

func Test_escapesFailure(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		cond string
		want bool
	}{
		"always()":      {"${{ always() && needs.g.result == 'success' }}", true},
		"関数名の大小を問わない":   {"${{ Always() && needs.g.result == 'success' }}", true},
		"名前と括弧の間の空白":    {"${{ CANCELLED ( ) && needs.g.result == 'success' }}", true},
		"failure()":     {"failure() && needs.g.result == 'success'", true},
		"論理和":           {"needs.g.result == 'success' || github.ref_name == 'x'", true},
		"否定":            {"!github.event.repository.fork && needs.g.result == 'success'", true},
		"!= の比較は否定ではない": {"needs.g.result == 'success' && github.ref_name != 'x'", false},
		"関数名を含む別の識別子は呼び出しではない": {"needs.g.result == 'success' && needs.notalways.result == 'success'", false},
		"success() だけ": {"success() && needs.g.result == 'success'", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, escapesFailure(c.cond))
		})
	}
}

func Test_requiresSuccess(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		cond string
		want bool
	}{
		"式の中の1項":          {"${{ needs.g.result == 'success' && github.ref_name == 'x' }}", true},
		"後ろの項":            {"${{ github.ref_name == 'x' && needs.g.result == 'success' }}", true},
		"式の記号の無い1項":       {"needs.g.result=='success'", true},
		"ブロックの値":          {">- needs.g.result == 'success' && a", true},
		"括弧で包んだ比較は認めない":   {"${{ (needs.g.result == 'success') == false }}", false},
		"別の比較は認めない":       {"${{ needs.g.result != 'failure' }}", false},
		"別の job の成功は認めない": {"${{ needs.h.result == 'success' }}", false},
		"空の式":             {"", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, requiresSuccess(c.cond, "g"))
		})
	}
}

func Test_jobKey(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		body string
		want string
		ok   bool
	}{
		"1行の値":            {"    if: ${{ always() }}\n    runs-on: x\n", "${{ always() }}", true},
		"ブロックの値をつなぐ":      {"    if: >-\n      a &&\n      b\n    runs-on: x\n", ">- a && b", true},
		"step の if: は見ない": {"    steps:\n      - if: x\n        run: y\n", "", false},
		"無ければ偽":           {"    runs-on: x\n", "", false},
		"引用符付きのキー":        {"    \"if\": x\n", "x", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, _, ok := jobKey(jobOf(t, "jobs:\n  a:\n"+c.body, "a"), "if")
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.want, got)
		})
	}
}

func Test_hasIDToken(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		values []string
		want   bool
	}{
		"id-token: write を持てば真":     {[]string{"contents: read", "id-token: write"}, true},
		"引用符付きの id-token: write も真": {[]string{`"id-token": 'write'`}, true},
		"id-token: read は偽":         {[]string{"id-token: read"}, false},
		"値が無ければ偽":                   {nil, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, hasIDToken(c.values))
		})
	}
}

func Test_permissionsBlock(t *testing.T) {
	t.Parallel()

	t.Run("ブロックの値を返す", func(t *testing.T) {
		t.Parallel()

		got, at, ok := permissionsBlock(lines("    permissions:", "      # c", "      contents: read", "", "      id-token: write", "    steps:"), "    ")
		require.True(t, ok)
		assert.Equal(t, 1, at)
		assert.Equal(t, []string{"contents: read", "id-token: write"}, got)
	})

	t.Run("1行の値を返す", func(t *testing.T) {
		t.Parallel()

		got, _, ok := permissionsBlock(lines("permissions: write-all"), "")
		require.True(t, ok)
		assert.Equal(t, []string{"write-all"}, got)
	})

	t.Run("違う桁の permissions は見ない", func(t *testing.T) {
		t.Parallel()

		_, _, ok := permissionsBlock(lines("  permissions:", "    id-token: write"), "    ")
		assert.False(t, ok)
	})
}

func Test_environment(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		body string
		want string
	}{
		"1行の名前":              {"    environment: admin-plan\n", "admin-plan"},
		"引用符の名前":             {"    environment: \"admin-plan\"\n", "admin-plan"},
		"ブロックの name":         {"    environment:\n      url: x\n      name: admin-plan\n", "admin-plan"},
		"式は空":                {"    environment: ${{ vars.ENV }}\n", ""},
		"environment が無ければ空": {"    runs-on: x\n", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, _ := environment(jobOf(t, "jobs:\n  a:\n"+c.body, "a"))
			assert.Equal(t, c.want, got)
		})
	}
}

func Test_triggers(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want []string
	}{
		"ブロック":        {"on:\n  push:\n    branches: [x]\n  workflow_dispatch:\n", []string{"push", "workflow_dispatch"}},
		"1行":          {"on: pull_request\n", []string{"pull_request"}},
		"フローの並び":      {"on: [push, pull_request]\n", []string{"pull_request", "push"}},
		"引用符の on":     {"\"on\":\n  push:\n", []string{"push"}},
		"on が無ければ空":   {"name: x\n", []string{}},
		"コメントと空行を飛ばす": {"on:\n  # c\n\n  push:\n", []string{"push"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			on, _ := triggers(lines(strings.Split(strings.TrimSuffix(c.src, "\n"), "\n")...))
			assert.Equal(t, c.want, triggerNames(on))
		})
	}

	t.Run("同じ行に値を書いた起動条件は本文として残す", func(t *testing.T) {
		t.Parallel()

		on, _ := triggers(lines("on:", "  push: { branches: [x], paths: [y] }", "  workflow_dispatch:", "jobs:"))
		require.Len(t, on["push"], 1)
		assert.Equal(t, "  push: { branches: [x], paths: [y] }", on["push"][0].Text)
		assert.Empty(t, on["workflow_dispatch"])
	})

	t.Run("起動条件の本文を返す", func(t *testing.T) {
		t.Parallel()

		on, at := triggers(lines("name: x", "on:", "  workflow_dispatch:", "    inputs:", "jobs:"))
		assert.Equal(t, 2, at)
		require.Len(t, on["workflow_dispatch"], 1)
		assert.Equal(t, "    inputs:", on["workflow_dispatch"][0].Text)
	})
}

func Test_triggerNames(t *testing.T) {
	t.Parallel()

	t.Run("名前を整列して返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"a", "b"}, triggerNames(map[string][]workflow.Line{"b": nil, "a": nil}))
	})

	t.Run("起動条件が無ければ空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, triggerNames(nil))
	})
}

func Test_needs(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		body string
		want []string
	}{
		"1行":      {"    needs: infra-code-gate\n", []string{"infra-code-gate"}},
		"フローの並び":  {"    needs: [changes, 'infra-code-gate']\n", []string{"changes", "infra-code-gate"}},
		"ブロックの並び": {"    needs:\n      - changes\n      - infra-code-gate\n    steps:\n", []string{"changes", "infra-code-gate"}},
		"ブロックの並びの空行とコメントを読み飛ばす": {"    needs:\n      - changes\n      # 補足\n\n      - infra-code-gate\n    steps:\n", []string{"changes", "infra-code-gate"}},
		"needs が無ければ空": {"    runs-on: x\n", nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, needs(jobOf(t, "jobs:\n  a:\n"+c.body, "a")))
		})
	}
}

func Test_hasStepID(t *testing.T) {
	t.Parallel()

	steps := workflow.SplitSteps(jobOf(t, "jobs:\n  a:\n    steps:\n      - id: refuse-untrusted\n        run: x\n      - name: y\n        id: \"other\"\n", "a"))
	require.Len(t, steps, 2)

	t.Run("先頭の id を読む", func(t *testing.T) {
		t.Parallel()

		assert.True(t, hasStepID(steps[0], "refuse-untrusted"))
	})

	t.Run("引用符付きの id を読む", func(t *testing.T) {
		t.Parallel()

		assert.True(t, hasStepID(steps[1], "other"))
	})

	t.Run("別の id は偽", func(t *testing.T) {
		t.Parallel()

		assert.False(t, hasStepID(steps[1], "refuse-untrusted"))
	})
}

func Test_cancelsNothing(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		body string
		want bool
	}{
		"false を明示":           {"    concurrency:\n      group: x\n      cancel-in-progress: false\n", true},
		"true は不可":            {"    concurrency:\n      group: x\n      cancel-in-progress: true\n", false},
		"1行の concurrency は不可": {"    concurrency: x\n", false},
		"concurrency が無ければ不可": {"    runs-on: x\n", false},
		"間のコメントと空行を飛ばす":       {"    concurrency:\n      group: x\n      # c\n\n      cancel-in-progress: false\n", true},
		"引用符付きのキーを読む":         {"    'concurrency':\n      group: x\n      \"cancel-in-progress\": false\n", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, cancelsNothing(jobOf(t, "jobs:\n  a:\n"+c.body, "a").Lines, "    "))
		})
	}

	t.Run("workflow 全体の false を読む", func(t *testing.T) {
		t.Parallel()

		assert.True(t, cancelsNothing(lines("concurrency:", "  group: x", "  cancel-in-progress: false", "jobs:"), ""))
	})

	t.Run("別の桁の false は読まない", func(t *testing.T) {
		t.Parallel()

		assert.False(t, cancelsNothing(lines("concurrency:", "  group: x", "    cancel-in-progress: false", "jobs:"), ""))
	})
}

func Test_hasConcurrency(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		lines  []workflow.Line
		indent string
		want   bool
	}{
		"ブロックの concurrency を読む":   {lines("concurrency:", "  group: x"), "", true},
		"1行の concurrency も数える":    {lines("concurrency: x"), "", true},
		"引用符付きのキーも数える":            {lines(`"concurrency": x`), "", true},
		"単引用符のキーも数える":             {lines("'concurrency': x"), "", true},
		"別の桁の concurrency は数えない":  {lines("    concurrency: x"), "", false},
		"concurrency が無ければ偽":      {lines("permissions:", "  contents: read"), "", false},
		"job の桁の concurrency を読む": {lines("    concurrency:", "      group: x"), "    ", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, hasConcurrency(c.lines, c.indent))
		})
	}
}

func bodyJob(t *testing.T, body string) workflow.Job {
	t.Helper()
	jobs := workflow.SplitJobs("on:\n  push:\njobs:\n  x:\n" + body).Jobs
	require.Len(t, jobs, 1)
	return jobs[0]
}

func Test_assumesRole(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		body string
		want bool
	}{
		"job の id-token: write は対象":        {"    permissions:\n      contents: read\n      id-token: write\n", true},
		"引用符付きの id-token: write は対象":       {"    permissions:\n      \"id-token\": \"write\"\n", true},
		"permissions が無ければ対象にしない":          {"    steps:\n      - run: make lint\n", false},
		"id-token: read は対象にしない":           {"    permissions:\n      id-token: read\n", false},
		"id-token の無い permissions は対象にしない": {"    permissions:\n      contents: read\n", false},
		"write-all は対象にしない":                {"    permissions: write-all\n", false},
		"1行の {} は対象にしない":                   {"    permissions: { id-token: write }\n", false},
		"空の {} は対象にしない":                    {"    permissions: {}\n", false},
		"行末コメント付きの id-token: write は対象":    {"    permissions:\n      id-token: write # oidc\n", true},
		"値が次の行に続く id-token は対象にしない":        {"    permissions:\n      id-token:\n        write\n", false},
		"step の深さの permissions は対象にしない":    {"    steps:\n      - permissions:\n          id-token: write\n", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, assumesRole(bodyJob(t, c.body)))
		})
	}
}

func Test_hasTokenLine(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		body string
		want bool
	}{
		"読める id-token: write を持つ":            {"    permissions:\n      id-token: write\n", true},
		"引用符付きの \"id-token\": \"write\" を持つ": {"    permissions:\n      \"id-token\": \"write\"\n", true},
		"値が次の行に続く id-token を持つ":              {"    permissions:\n      id-token:\n        write\n", true},
		"コロンの前に空白のある id-token を持つ":           {"    permissions:\n      id-token : write\n", true},
		"id-token: read は持たない":               {"    permissions:\n      id-token: read\n", false},
		"id-token: none は持たない":               {"    permissions:\n      id-token: none\n", false},
		"引用符付きの id-token: \"read\" は持たない":    {"    permissions:\n      id-token: \"read\"\n", false},
		"コメント付きの id-token: read は持たない":       {"    permissions:\n      id-token: read # c\n", false},
		"1行の {} の id-token: none は持たない":      {"    permissions: { id-token: none }\n", false},
		"コメントの id-token は持たない":               {"    # id-token: write\n    steps:\n      - run: make lint\n", false},
		"id-token の行が無ければ持たない":               {"    permissions:\n      contents: read\n", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, hasTokenLine(bodyJob(t, c.body)))
		})
	}
}

func Test_entryLine(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		line string
		want bool
	}{
		"run: の make ci-plan-* は入口":      {"      - run: make ci-plan-admin-identity RUNNER_MODE=host", true},
		"make ci-apply-* は入口":            {"          make ci-apply-admin-workload RUNNER_MODE=host", true},
		"make ci-unlock-* は入口":           {"        run: make ci-unlock-admin-identity", true},
		"make ci-hold-* は入口":             {"        run: make ci-hold-admin-identity", true},
		"echo の引数の入口も数える":                {"        run: echo \"make ci-unlock-admin-identity で解除\"", true},
		"env: の値の入口も数える":                 {"          NOTE: make ci-apply-admin-identity", true},
		"step と別の行の run: は数える":           {"        run: make ci-apply-admin-identity", true},
		"桁0の name: は数える":                 {"name: make ci-apply-admin-identity", true},
		"コメントの入口は数えない":                   {"      # make ci-apply-admin-identity", false},
		"step の name: の入口は数えない":          {"      - name: make ci-apply-admin-identity", false},
		"job の name: の入口は数えない":           {"    name: make ci-apply-admin-identity", false},
		"ci-revert-* は入口ではない":            {"        run: make ci-revert-plan RUNNER_MODE=host", false},
		"ci-aws-credentials は入口ではない":     {"        run: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan", false},
		"make を伴わない ci-apply-* も入口":      {"        run: echo ci-apply-admin-identity", true},
		"行継続の次の行の入口も数える":                 {"            ci-apply-admin-identity RUNNER_MODE=host", true},
		"$(MAKE) の入口も数える":                {"        run: $(MAKE) ci-hold-admin-identity", true},
		"式で組んだ名前の入口も数える":                 {"        run: make ci-apply-${{ inputs.root }}", true},
		"ci-plan と区切りの無い語は入口ではない":        {"        run: make ci-planner", false},
		"ci-plan- の後の名前は入口":              {"        run: make ci-plan-x", true},
		"語の途中の ci-apply- は入口ではない":        {"        run: make xci-apply-x", false},
		"ハイフンで続く接頭辞の後の ci-apply- は入口":    {"        run: make my-ci-apply-x", true},
		"名前の無い ci-apply- も入口":            {"        run: make ci-apply-", true},
		"concurrency の group の入口の字面も数える": {"      group: ci-apply-${{ github.ref }}", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, entryLine(c.line))
		})
	}
}

func Test_countEntryLines(t *testing.T) {
	t.Parallel()

	t.Run("job の外を含むファイル全体の入口の行を数え、コメントと name: を除く", func(t *testing.T) {
		t.Parallel()

		src := "x-note: make ci-plan-a\njobs:\n  x:\n    steps:\n      - name: make ci-apply-a\n        run: make ci-apply-a\n      # make ci-hold-a\n      - run: |\n          make ci-unlock-a\n"
		assert.Equal(t, 3, countEntryLines(src))
	})

	t.Run("入口の無いファイルは0件", func(t *testing.T) {
		t.Parallel()

		assert.Zero(t, countEntryLines("on:\n  push:\njobs:\n  x:\n    steps:\n      - run: make lint\n      # make ci-apply-a\n"))
	})
}

func Test_jobEntryLines(t *testing.T) {
	t.Parallel()

	t.Run("job の中の入口の行を行ごとに数える", func(t *testing.T) {
		t.Parallel()

		job := bodyJob(t, "    steps:\n      - name: make ci-plan-a\n        run: make ci-plan-a\n      - run: make ci-apply-a\n      # make ci-hold-a\n")
		assert.Equal(t, 2, jobEntryLines(job))
	})

	t.Run("入口の無い job は0件", func(t *testing.T) {
		t.Parallel()

		assert.Zero(t, jobEntryLines(bodyJob(t, "    steps:\n      - run: make lint\n")))
	})

	t.Run("実物の形の plan の workflow の入口は job の中にすべて在る", func(t *testing.T) {
		t.Parallel()

		split := workflow.SplitJobs(planWorkflow)
		n := 0
		for _, job := range split.Jobs {
			n += jobEntryLines(job)
		}
		require.Positive(t, n)
		assert.Equal(t, countEntryLines(planWorkflow), n)
	})
}

func Test_countTokenLines(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		line string
		want int
	}{
		"workflow の write-all を数える":       {"permissions: write-all", 1},
		"1行の {} の中の id-token を数える":        {"    permissions: { contents: read, id-token: write }", 1},
		"ブロックの id-token: write を数える":      {"      id-token: write", 1},
		"値が次の行に続く id-token を数える":          {"      id-token:", 1},
		"コロンの前に空白のある id-token を数える":       {"      id-token : write", 1},
		"コメントの id-token は数えない":            {"      # id-token: write", 0},
		"id-token: read は数えない":            {"      id-token: read", 0},
		"1行の {} の中の id-token: none は数えない": {"    permissions: { id-token: none }", 0},
		"引用符付きの id-token: read は数えない":     {"      id-token: \"read\"", 0},
		"コメント付きの id-token: read は数えない":    {"      id-token: read # c", 0},
		"ブロックの id-token: none は数えない":      {"      id-token: none", 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, countTokenLines(c.line))
		})
	}
}

func Test_unreadable(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		values []string
		want   bool
	}{
		"write-all は読めない":        {[]string{"write-all"}, true},
		"引用符付きの write-all は読めない": {[]string{`"write-all"`}, true},
		"1行の {} の並びは読めない":        {[]string{"{ id-token: write }"}, true},
		"空の {} は読める":             {[]string{"{}"}, false},
		"read-all は読める":          {[]string{"read-all"}, false},
		"行ごとの権限は読める":             {[]string{"contents: read", "id-token: write"}, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, unreadable(c.values))
		})
	}
}

func Test_checkSteps(t *testing.T) {
	t.Parallel()

	t.Run("規則を満たせば違反0件", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, planWorkflow, "plan-admin-identity")
		assert.Empty(t, checkSteps(job, credOf(job), formatted))
	})

	t.Run("大文字の Uses: も action の呼び出しと数える", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, strings.Replace(planWorkflow, "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n      - Uses: x/y@v1\n", 1), "plan-admin-identity")
		assert.Contains(t, messages(checkSteps(job, credOf(job), formatted)), "uses: を読み取れません")
	})

	t.Run("大文字で書いた checkout も persist-credentials: false を求める", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(planWorkflow, "actions/checkout@", "Actions/Checkout@", 1)
		src = strings.Replace(src, "        with:\n          persist-credentials: false\n", "", 1)
		job := jobOf(t, src, "plan-admin-identity")
		assert.Contains(t, messages(checkSteps(job, credOf(job), formatted)), "persist-credentials: false を置いて")
	})

	t.Run("persist-credentials: false の無い checkout は違反", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, strings.Replace(planWorkflow, "          persist-credentials: false\n", "          fetch-depth: 1\n", 1), "plan-admin-identity")
		assert.Contains(t, messages(checkSteps(job, credOf(job), formatted)), "persist-credentials: false")
	})

	t.Run("資格情報の後の action は違反", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, strings.Replace(planWorkflow, "      - run: make ci-plan-admin-identity", "      - uses: octo/comment@v1\n      - run: make ci-plan-admin-identity", 1), "plan-admin-identity")
		f := checkSteps(job, credOf(job), formatted)
		require.Len(t, f, 1, "資格情報の前の checkout と setup-mise は数えない")
		assert.Contains(t, f[0].Message, "action を呼ばない")
		assert.Greater(t, f[0].Line, credOf(job).Number)
	})

	t.Run("資格情報の後のコメントの uses: は違反にしない", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, strings.Replace(planWorkflow, "      - run: make ci-plan-admin-identity", "        # uses: octo/comment@v1\n      - run: make ci-plan-admin-identity", 1), "plan-admin-identity")
		assert.Empty(t, checkSteps(job, credOf(job), formatted))
	})

	t.Run("引用符付きのキーとフロースタイルの uses: は読めないとして違反", func(t *testing.T) {
		t.Parallel()

		for name, step := range map[string]string{
			"引用符付きのキー":     "      - \"uses\": octo/comment@v1",
			"キーの後の空白":      "      - uses : octo/comment@v1",
			"フロースタイル":      "      - { name: Comment, uses: octo/comment@v1 }",
			"継続行の引用符付きのキー": "      - name: Comment\n        'uses': octo/comment@v1",
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				job := jobOf(t, strings.Replace(planWorkflow, "      - run: make ci-plan-admin-identity", step+"\n      - run: make ci-plan-admin-identity", 1), "plan-admin-identity")
				assert.Equal(t, "uses: を読み取れません。`- uses: <action>` の形で書いてください\n", messages(checkSteps(job, credOf(job), formatted)))
			})
		}
	})

	t.Run("引用符付きのキーの checkout は読めないとして違反", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(planWorkflow, "      - uses: actions/checkout@", "      - \"uses\": actions/checkout@", 1)
		src = strings.Replace(src, "          persist-credentials: false\n", "", 1)
		job := jobOf(t, src, "plan-admin-identity")
		assert.Equal(t, "uses: を読み取れません。`- uses: <action>` の形で書いてください\n", messages(checkSteps(job, credOf(job), formatted)))
	})

	t.Run("steps と同じ桁の並びは読めないとして違反", func(t *testing.T) {
		t.Parallel()

		src := strings.Join([]string{
			"jobs:",
			"  apply:",
			"    steps:",
			"    - uses: actions/checkout@0000000000000000000000000000000000000000",
			"    - run: make ci-aws-credentials CI_ENV=admin CI_ROLE=apply",
			"    - uses: octo/comment@v1",
			"",
		}, "\n")
		job := jobOf(t, src, "apply")
		assert.Contains(t, messages(checkSteps(job, credOf(job), formatted)), "steps を読めません（uses: 2 件のうち 2 件）")
	})
}

func Test_checkIndirect(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		text string
		want []string
	}{
		"ふつうの行は違反0件":            {"        run: make ci-apply-admin-identity RUNNER_MODE=host", nil},
		"glob の * はエイリアスと読まない":  {"          ls *.tf", nil},
		"GITHUB_PATH への書き込みは違反": {"          echo /b >> \"$GITHUB_PATH\"", []string{"GITHUB_PATH と GITHUB_ENV"}},
		"GITHUB_ENV への書き込みは違反":  {"          echo X=1 >> $GITHUB_ENV", []string{"GITHUB_PATH と GITHUB_ENV"}},
		"値のエイリアスは違反":            {"        env: *m", []string{"アンカーとエイリアス"}},
		"値のアンカーは違反":             {"        env: &m", []string{"アンカーとエイリアス"}},
		"リストのエイリアスは違反":          {"      - *step", []string{"アンカーとエイリアス"}},
		"マージキーは違反":              {"          <<: *m", []string{"アンカーとエイリアス"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := checkIndirect(workflow.Line{Number: 1, Text: c.text}, formatted)
			if c.want == nil {
				assert.Empty(t, got)

				return
			}
			for _, w := range c.want {
				assert.Contains(t, messages(got), w)
			}
		})
	}
}

func Test_checkStepEnv(t *testing.T) {
	t.Parallel()

	stepOf := func(t *testing.T, lines ...string) workflow.Step {
		t.Helper()

		src := replaced(t, applyWorkflow, "      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", strings.Join(lines, "\n")+"\n")
		steps := workflow.SplitSteps(jobOf(t, src, "apply-admin-identity"))
		require.NotEmpty(t, steps)

		return steps[len(steps)-1]
	}

	t.Run("許した名前だけなら違反0件", func(t *testing.T) {
		t.Parallel()

		step := stepOf(t, "      - env:", "          CI_ACCOUNT_ID: x", "          # TF_BIN: y", "          CI_PR: |", "            1", "        run: make ci-apply-admin-identity RUNNER_MODE=host")
		assert.Empty(t, checkStepEnv(step, formatted))
	})

	t.Run("git の設定を替える GIT_CONFIG_ の名前は違反", func(t *testing.T) {
		t.Parallel()

		step := stepOf(t, "      - env:", "          GIT_CONFIG_COUNT: \"1\"", "        run: make ci-apply-admin-identity RUNNER_MODE=host")
		assert.Contains(t, messages(checkStepEnv(step, formatted)), "env: に置けるのは")
	})

	t.Run("env: の後の step のキーは名前と読まない", func(t *testing.T) {
		t.Parallel()

		step := stepOf(t, "      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        env:", "          CI_PR: \"1\"", "        timeout-minutes: 5")
		assert.Empty(t, checkStepEnv(step, formatted))
	})

	cases := map[string]struct {
		lines []string
		want  string
	}{
		"許していない名前は違反":          {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        env:", "          GOFLAGS: -toolexec=x"}, "env: に置けるのは"},
		"引用符付きの名前も読む":          {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        env:", "          \"BASH_ENV\": ./x"}, "env: に置けるのは"},
		"フロー形式は違反":             {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        env: {CI_PR: 1}"}, "ブロック形式"},
		"引用符付きの env: も読む":      {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        \"env\":", "          TF_BIN: x"}, "env: に置けるのは"},
		"深く字下げした名前も読む":         {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        env:", "            TF_BIN: /bin/true"}, "env: に置けるのは"},
		"桁のずれた名前は読めない":         {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        env:", "            CI_PR: \"1\"", "           TF_BIN: /bin/true"}, "名前を読めません"},
		"ブロックスカラーでない値の続きは読めない": {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        env:", "          CI_PR: \"1\"", "            TF_BIN: /bin/true"}, "名前を読めません"},
		"- env: の下の深い名前も読む":    {[]string{"      - env:", "            TF_BIN: /bin/true", "        run: make ci-apply-admin-identity RUNNER_MODE=host"}, "env: に置けるのは"},
		"env: の行末コメントの後の名前も読む": {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        env: # c", "          TF_BIN: x"}, "env: に置けるのは"},
		"空行を挟んでも名前を読む":         {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host", "        env:", "          CI_PR: \"1\"", "", "          TF_BIN: x"}, "env: に置けるのは"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, messages(checkStepEnv(stepOf(t, c.lines...), formatted)), c.want)
		})
	}
}

func Test_stepRunLine(t *testing.T) {
	t.Parallel()

	steps := workflow.SplitSteps(jobOf(t, applyWorkflow, "apply-admin-identity"))

	t.Run("run: の行を返す", func(t *testing.T) {
		t.Parallel()

		l, ok := stepRunLine(steps[0])
		require.True(t, ok)
		assert.Equal(t, "        run: |", l.Text)
	})

	t.Run("run: の無い step は false", func(t *testing.T) {
		t.Parallel()

		_, ok := stepRunLine(steps[1])
		assert.False(t, ok)
	})
}

var unlockWorkflow = strings.Join([]string{
	"name: Terraform Unlock",
	"",
	"on:",
	"  workflow_dispatch:",
	"",
	"permissions:",
	"  contents: read",
	"",
	"concurrency:",
	"  group: terraform-unlock-admin",
	"  cancel-in-progress: false",
	"",
	"jobs:",
	"  unlock-infra-code-gate:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - run: make infra-code-gate RUNNER_MODE=host",
	"",
	"  unlock-admin-identity:",
	"    needs: unlock-infra-code-gate",
	"    if: ${{ needs.unlock-infra-code-gate.result == 'success' && github.ref_name == github.event.repository.default_branch }}",
	"    runs-on: ubuntu-24.04",
	"    environment: admin-unlock-identity",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - name: Refuse stale commits",
	"        id: refuse-stale",
	staleEnv,
	staleRun,
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - run: make ci-aws-credentials CI_ENV=admin CI_ROLE=unlock-identity RUNNER_MODE=host",
	"      - run: make ci-unlock-admin-identity RUNNER_MODE=host",
	"",
}, "\n")

const (
	unlockEntryLine     = "      - run: make ci-unlock-admin-identity RUNNER_MODE=host\n"
	applyEntryLine      = "      - run: make ci-apply-admin-identity RUNNER_MODE=host\n"
	unlockGroup         = "  group: terraform-unlock-admin\n"
	unlockEnv           = "    environment: admin-unlock-identity\n"
	unlockWfConcurrency = "concurrency:\n" + unlockGroup + "  cancel-in-progress: false\n"
)

func unlockWith(t *testing.T, from, to string) (workflow.Job, workflowInfo) {
	t.Helper()

	src := replaced(t, unlockWorkflow, from, to)

	return jobOf(t, src, "unlock-admin-identity"), infoOf(src)
}

func Test_runUnlock(t *testing.T) {
	t.Parallel()

	t.Run("plan・apply・lock の解除の job が規則を満たせば成功する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow, "unlock.yaml": unlockWorkflow}, envDecl)
		var out bytes.Buffer
		require.NoError(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), out.String())
		assert.Contains(t, out.String(), "job 3 件")
	})

	sameGroup := strings.Replace(unlockWorkflow, unlockGroup, "  group: terraform-apply-admin\n", 1)
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"apply の workflow が無ければ違反":     {map[string]string{"unlock.yaml": unlockWorkflow}, "ちょうど1つではありません（0 件）"},
		"group が apply と同じなら違反":        {map[string]string{"apply.yml": applyWorkflow, "unlock.yaml": sameGroup}, "group と同じです"},
		"同じ root の apply が2つなら違反":      {map[string]string{"apply.yml": applyWorkflow, "apply2.yml": applyWorkflow, "unlock.yaml": unlockWorkflow}, "（2 件）"},
		"別の root の apply は相手に数えない":     {map[string]string{"apply.yml": strings.Replace(applyWorkflow, "ci-apply-admin-identity", "ci-apply-admin-workload", 1), "unlock.yaml": unlockWorkflow}, "make ci-apply-admin-identity を走らせる apply の job が、ちょうど1つではありません（0 件）"},
		"apply の group が式なら比べられないので違反": {map[string]string{"apply.yml": strings.Replace(applyWorkflow, "  group: terraform-apply-admin\n", "  group: ${{ github.workflow }}\n", 1), "unlock.yaml": unlockWorkflow}, "字面で読めません"},
		"lock の解除の group が式なら違反":       {map[string]string{"apply.yml": applyWorkflow, "unlock.yaml": strings.Replace(unlockWorkflow, unlockGroup, "  group: ${{ github.workflow }}\n", 1)}, "字面で書いて"},
		"両方がブロックスカラーの group なら、本文が違っても違うと読まない": {map[string]string{
			"apply.yml":   strings.Replace(applyWorkflow, "  group: terraform-apply-admin\n", "  group: >-\n    terraform-apply-admin\n", 1),
			"unlock.yaml": strings.Replace(unlockWorkflow, unlockGroup, "  group: >-\n    terraform-unlock\n", 1),
		}, "字面で書いて"},
		"apply だけがブロックスカラーの group なら違反": {map[string]string{
			"apply.yml":   strings.Replace(applyWorkflow, "  group: terraform-apply-admin\n", "  group: >-\n    terraform-apply-admin\n", 1),
			"unlock.yaml": unlockWorkflow,
		}, "字面で読めません"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wf, env := repoWith(t, c.files, envDecl)
			var out bytes.Buffer
			require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
			assert.Contains(t, out.String(), c.want)
		})
	}
}

func Test_checkJobUnlock(t *testing.T) {
	t.Parallel()

	t.Run("make ci-unlock-* を持つ job は lock の解除の job として検査する", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, unlockWorkflow, "unlock-admin-identity")
		assert.Empty(t, checkJob("u.yaml", job, planPerms, envs, infoOf(unlockWorkflow)))
	})

	t.Run("workload root の lock の解除の job は unlock の role で通る", func(t *testing.T) {
		t.Parallel()

		src := workloadUnlockWorkflow(t)
		assert.Empty(t, checkJob("u.yaml", jobOf(t, src, "unlock-admin-identity"), planPerms, envs, infoOf(src)))
	})

	t.Run("apply の入口と併せ持つ job は lock の解除の job として落とす", func(t *testing.T) {
		t.Parallel()

		job, w := unlockWith(t, unlockEntryLine, unlockEntryLine+"      - run: make ci-apply-admin-identity RUNNER_MODE=host\n")
		assert.Contains(t, messages(checkJob("u.yaml", job, planPerms, envs, w)), "他の CI の入口も走らせず")
	})

	for name, c := range map[string]struct{ role, env string }{
		"apply-identity の role の lock の解除の job は違反": {"apply-identity", "admin-apply-identity"},
		"plan の role の lock の解除の job は違反":           {"plan", "admin-plan"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			src := replaced(t, replaced(t, unlockWorkflow, "CI_ROLE=unlock-identity", "CI_ROLE="+c.role), "environment: admin-unlock-identity", "environment: "+c.env)
			got := messages(checkJob("u.yaml", jobOf(t, src, "unlock-admin-identity"), planPerms, envs, infoOf(src)))
			assert.Contains(t, got, "unlock-identity の role を取ってください（"+c.role+"）")
			assert.NotContains(t, got, "一致しません")
			assert.NotContains(t, got, "資格情報を取る job の run: は", "lock の解除の job の拒否の step は、role に関わらず refuse-stale で数える")
		})
	}
}

// workloadUnlockWorkflow は、unlockWorkflow の lock の解除の job を workload root へ向けたもの。job の id は変えない。
func workloadUnlockWorkflow(t *testing.T) string {
	t.Helper()

	src := replaced(t, unlockWorkflow, "make ci-unlock-admin-identity", "make ci-unlock-admin-workload")
	src = replaced(t, src, "CI_ROLE=unlock-identity", "CI_ROLE=unlock")

	return replaced(t, src, "environment: admin-unlock-identity", "environment: admin-unlock")
}

func Test_checkRole(t *testing.T) {
	t.Parallel()

	unlockJob := jobOf(t, unlockWorkflow, "unlock-admin-identity")
	applyJob := jobOf(t, applyWorkflow, "apply-admin-identity")
	planJob := jobOf(t, planWorkflow, "plan-admin-identity")
	workloadUnlockJob := jobOf(t, workloadUnlockWorkflow(t), "unlock-admin-identity")
	holdJob := jobOf(t, holdWorkflow, "hold-admin-identity")
	workloadHoldJob := jobOf(t, workloadHoldWorkflow(t), "hold-admin-identity")
	kindOf := func(j workflow.Job) string {
		switch {
		case isUnlock(j):
			return cientry.Unlock
		case isHold(j):
			return cientry.Hold
		case hasLine(j, planEntry):
			return cientry.Plan
		}
		return cientry.Apply
	}
	workloadApplyJob := jobOf(t, replaced(t, applyWorkflow, "make ci-apply-admin-identity", "make ci-apply-admin-workload"), "apply-admin-identity")
	workloadPlanJob := jobOf(t, replaced(t, planWorkflow, "make ci-plan-admin-identity", "make ci-plan-admin-workload"), "plan-admin-identity")
	otherEnvApplyJob := jobOf(t, replaced(t, applyWorkflow, "make ci-apply-admin-identity", "make ci-apply-stg-identity"), "apply-admin-identity")
	otherEnvUnlockJob := jobOf(t, replaced(t, unlockWorkflow, "make ci-unlock-admin-identity", "make ci-unlock-stg-identity"), "unlock-admin-identity")
	badRootApplyJob := jobOf(t, replaced(t, applyWorkflow, "make ci-apply-admin-identity", "make ci-apply-admin-other"), "apply-admin-identity")
	twoEntryApplyJob := jobOf(t, replaced(t, applyWorkflow, applyEntryLine, applyEntryLine+"      - run: make ci-apply-admin-workload RUNNER_MODE=host\n"), "apply-admin-identity")
	planLine := "      - run: make ci-plan-admin-identity RUNNER_MODE=host\n"
	otherEnvPlanJob := jobOf(t, replaced(t, planWorkflow, "make ci-plan-admin-identity", "make ci-plan-stg-workload"), "plan-admin-identity")
	otherEnvHoldJob := jobOf(t, replaced(t, holdWorkflow, "make ci-hold-admin-identity", "make ci-hold-stg-identity"), "hold-admin-identity")
	badRootPlanJob := jobOf(t, replaced(t, planWorkflow, "make ci-plan-admin-identity", "make ci-plan-admin-other"), "plan-admin-identity")
	badRootUnlockJob := jobOf(t, replaced(t, unlockWorkflow, "make ci-unlock-admin-identity", "make ci-unlock-admin-other"), "unlock-admin-identity")
	badRootHoldJob := jobOf(t, replaced(t, holdWorkflow, "make ci-hold-admin-identity", "make ci-hold-admin-other"), "hold-admin-identity")
	// 先頭の入口は role に合わない root にし、比べれば違反になる形で「比べない」を見る。
	twoEntryPlanJob := jobOf(t, replaced(t, planWorkflow, planLine, "      - run: make ci-plan-stg-workload RUNNER_MODE=host\n"+planLine), "plan-admin-identity")
	twoEntryUnlockJob := jobOf(t, replaced(t, unlockWorkflow, unlockEntryLine, "      - run: make ci-unlock-admin-workload RUNNER_MODE=host\n"+unlockEntryLine), "unlock-admin-identity")
	twoEntryHoldJob := jobOf(t, replaced(t, holdWorkflow, holdEntryLine, "      - run: make ci-hold-admin-workload RUNNER_MODE=host\n"+holdEntryLine), "hold-admin-identity")
	logArchiveJob := jobOf(t, replaced(t, replaced(t, applyWorkflow, "make ci-apply-admin-identity", "make ci-apply-log-archive-workload"), "CI_ENV=admin CI_ROLE=apply-identity", "CI_ENV=log-archive CI_ROLE=apply"), "apply-admin-identity")
	for name, c := range map[string]struct {
		job  workflow.Job
		role string
		want string
	}{
		"workload の apply の job の apply は違反0件":           {workloadApplyJob, "apply", ""},
		"workload の apply の job の apply-identity は違反":    {workloadApplyJob, "apply-identity", "apply の job は apply の role を取って"},
		"identity の apply の job の apply は違反":             {applyJob, "apply", "apply の job は apply-identity の role を取って"},
		"workload の plan の job の plan は違反0件":             {workloadPlanJob, "plan", ""},
		"入口の env と資格情報の CI_ENV が違えば違反":                   {otherEnvApplyJob, "apply-identity", "資格情報の CI_ENV=admin が、入口 make ci-apply-stg-identity の env stg と違います"},
		"lock の解除の入口の env と資格情報の CI_ENV が違えば違反":          {otherEnvUnlockJob, "unlock-identity", "資格情報の CI_ENV=admin が、入口 make ci-unlock-stg-identity の env stg と違います"},
		"root の接尾辞を読めない入口は違反":                            {badRootApplyJob, "apply-identity", "入口 make ci-apply-admin-other の root を読めません"},
		"入口が2つの apply の job は role と env を比べない":          {twoEntryApplyJob, "apply", ""},
		"入口が2つの plan の job は role と env を比べない":           {twoEntryPlanJob, "plan", ""},
		"入口が2つの lock の解除の job は role と env を比べない":        {twoEntryUnlockJob, "unlock-identity", ""},
		"入口が2つの lock を残す job は role と env を比べない":         {twoEntryHoldJob, "apply-identity", ""},
		"plan の入口の env と資格情報の CI_ENV が違えば違反":             {otherEnvPlanJob, "plan", "資格情報の CI_ENV=admin が、入口 make ci-plan-stg-workload の env stg と違います"},
		"lock を残す入口の env と資格情報の CI_ENV が違えば違反":           {otherEnvHoldJob, "apply-identity", "資格情報の CI_ENV=admin が、入口 make ci-hold-stg-identity の env stg と違います"},
		"plan の job の apply-identity は違反":                {planJob, "apply-identity", "plan の job は plan の role を取って"},
		"workload の plan の job の apply は違反":              {workloadPlanJob, "apply", "plan の job は plan の role を取って"},
		"root の接尾辞を読めない plan の入口は違反":                     {badRootPlanJob, "plan", "入口 make ci-plan-admin-other の root を読めません"},
		"root の接尾辞を読めない lock の解除の入口は違反":                  {badRootUnlockJob, "unlock-identity", "入口 make ci-unlock-admin-other の root を読めません"},
		"root の接尾辞を読めない lock を残す入口は違反":                   {badRootHoldJob, "apply-identity", "入口 make ci-hold-admin-other の root を読めません"},
		"ハイフンを含む env の資格情報は入口の env と一致する":                {logArchiveJob, "apply", ""},
		"lock の解除の job の unlock-identity は違反0件":          {unlockJob, "unlock-identity", ""},
		"lock の解除の job の apply-identity は違反":             {unlockJob, "apply-identity", "lock の解除の job は unlock-identity の role を取って"},
		"lock の解除の job の apply は違反":                      {unlockJob, "apply", "lock の解除の job は unlock-identity の role を取って"},
		"lock の解除の job の plan は違反":                       {unlockJob, "plan", "lock の解除の job は unlock-identity の role を取って"},
		"apply の job の apply-identity は違反0件":             {applyJob, "apply-identity", ""},
		"apply の job の unlock-identity は違反":              {applyJob, "unlock-identity", "lock の解除の job（make ci-unlock-*）だけが取って"},
		"plan の job の plan は違反0件":                        {planJob, "plan", ""},
		"plan の job の unlock-identity は違反":               {planJob, "unlock-identity", "lock の解除の job（make ci-unlock-*）だけが取って"},
		"identity の lock の解除の job の unlock は違反":          {unlockJob, "unlock", "lock の解除の job は unlock-identity の role を取って"},
		"workload の lock の解除の job の unlock は違反0件":        {workloadUnlockJob, "unlock", ""},
		"workload の lock の解除の job の unlock-identity は違反": {workloadUnlockJob, "unlock-identity", "lock の解除の job は unlock の role を取って"},
		"apply の job の unlock は違反":                       {applyJob, "unlock", "unlock の role は lock の解除の job（make ci-unlock-*）だけが取って"},
		"plan の job の unlock は違反":                        {planJob, "unlock", "unlock の role は lock の解除の job（make ci-unlock-*）だけが取って"},
		"lock を残す job の apply-identity は違反0件":            {holdJob, "apply-identity", ""},
		"lock を残す job の apply は違反":                       {holdJob, "apply", "lock を残す job は apply-identity の role を取って"},
		"lock を残す job の plan は違反":                        {holdJob, "plan", "lock を残す job は apply-identity の role を取って"},
		"lock を残す job の unlock-identity は違反":             {holdJob, "unlock-identity", "lock を残す job は apply-identity の role を取って"},
		"workload の lock を残す job の apply は違反0件":          {workloadHoldJob, "apply", ""},
		"workload の lock を残す job の apply-identity は違反":   {workloadHoldJob, "apply-identity", "lock を残す job は apply の role を取って"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := messages(checkRole(c.job, credOf(c.job), c.role, kindOf(c.job), formatted))
			if c.want == "" {
				assert.Empty(t, got)

				return
			}
			assert.Contains(t, got, c.want)
		})
	}

	for name, c := range map[string]struct {
		job  workflow.Job
		role string
		n    int
	}{
		"apply の job の unlock-identity は1件だけ違反": {applyJob, "unlock-identity", 1},
		"apply の job の unlock は1件だけ違反":          {applyJob, "unlock", 1},
		"role と env の両方が違えば2件の違反":               {otherEnvApplyJob, "apply", 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := checkRole(c.job, credOf(c.job), c.role, kindOf(c.job), formatted)
			assert.Len(t, got, c.n, messages(got))
		})
	}

	t.Run("plan の job の lock の解除の role は1件だけ違反", func(t *testing.T) {
		t.Parallel()

		got := checkRole(planJob, credOf(planJob), "unlock-identity", cientry.Plan, formatted)
		require.Len(t, got, 1, messages(got))
		assert.Contains(t, got[0].Message, "lock の解除の job（make ci-unlock-*）だけが取って")
	})

	testJob := jobOf(t, testWorkflow, "test-sandbox-state-backend")
	for name, c := range map[string]struct {
		job  workflow.Job
		role string
		want string
	}{
		"検証の job の integration は違反0件":     {testJob, "integration", ""},
		"検証の job の apply は違反":             {testJob, "apply", "検証の job は integration の role を取って"},
		"検証の job の plan は違反":              {testJob, "plan", "検証の job は integration の role を取って"},
		"検証の job の unlock は違反":            {testJob, "unlock", "unlock の role は lock の解除の job（make ci-unlock-*）だけが取って"},
		"検証の入口の env を読めなければ違反":            {jobOf(t, replaced(t, testWorkflow, "make ci-test-sandbox-state-backend", "make ci-test-admin-state-backend"), "test-sandbox-state-backend"), "integration", "入口 make ci-test-admin-state-backend の env を読めません。種別が対象とする env（sandbox）に"},
		"検証の入口の env と資格情報の CI_ENV が違えば違反": {jobOf(t, replaced(t, testWorkflow, "CI_ENV=sandbox CI_ROLE=integration", "CI_ENV=admin CI_ROLE=integration"), "test-sandbox-state-backend"), "integration", "資格情報の CI_ENV=admin が、入口 make ci-test-sandbox-state-backend の env sandbox と違います"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := messages(checkRole(c.job, credOf(c.job), c.role, cientry.Test, formatted))
			if c.want == "" {
				assert.Empty(t, got)

				return
			}
			assert.Contains(t, got, c.want)
		})
	}
}

func Test_checkRole_cleanup(t *testing.T) {
	t.Parallel()

	cleanupJob := jobOf(t, cleanupWorkflow, "cleanup-sandbox-state-backend")
	for name, c := range map[string]struct {
		role string
		want string
	}{
		"掃除の job の cleanup は違反0件":   {"cleanup", ""},
		"掃除の job の integration は違反": {"integration", "掃除の job は cleanup の role を取ってください（integration）"},
		"掃除の job の apply は違反":       {"apply", "掃除の job は cleanup の role を取ってください（apply）"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := messages(checkRole(cleanupJob, credOf(cleanupJob), c.role, cientry.Cleanup, formatted))
			if c.want == "" {
				assert.Empty(t, got)

				return
			}
			assert.Contains(t, got, c.want)
		})
	}
}

func Test_checkUnlock(t *testing.T) {
	t.Parallel()

	t.Run("規則を満たせば違反0件", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, unlockWorkflow, "unlock-admin-identity")
		assert.Empty(t, checkUnlock(job, credOf(job), infoOf(unlockWorkflow), formatted))
	})

	t.Run("refuse-stale の env: を検査する", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, replaced(t, unlockWorkflow, "REF: ${{ github.ref_name }}", "REF: other"), "unlock-admin-identity")
		assert.Contains(t, messages(checkUnlock(job, credOf(job), infoOf(unlockWorkflow), formatted)), "env: に `REF: ${{ github.ref_name }}` をちょうど1つ")
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"push の起動は違反":                    {"  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n    branches: ['release/*']\n", "workflow_dispatch だけ"},
		"workflow_dispatch が無ければ違反":      {"  workflow_dispatch:\n", "  push:\n", "workflow_dispatch だけ"},
		"起動条件を読めなければ違反":                  {"on:\n  workflow_dispatch:\n", "", "workflow_dispatch だけ"},
		"inputs は違反":                     {"  workflow_dispatch:\n", "  workflow_dispatch:\n    inputs:\n      ref:\n        type: string\n", "inputs を置かないで"},
		"フロー形式の起動条件は違反":                  {"  workflow_dispatch:\n", "  workflow_dispatch: {inputs: {ref: {}}}\n", "フロー形式で書かないで"},
		"concurrency が無ければ違反":            {unlockWfConcurrency, "", "cancel-in-progress: false の concurrency"},
		"実行中を取り消す concurrency は違反":       {"  cancel-in-progress: false\n", "  cancel-in-progress: true\n", "cancel-in-progress: false の concurrency"},
		"refuse-stale が無ければ違反":           {"        id: refuse-stale\n", "", "refuse-stale の step"},
		"同じ workflow の apply の job は違反":  {"jobs:\n", "jobs:\n  apply:\n    steps:\n      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "plan と apply と drift と lock を残す job（apply）を置かないで"},
		"同じ workflow の plan の job は違反":   {"jobs:\n", "jobs:\n  plan:\n    steps:\n      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "plan と apply と drift と lock を残す job（plan）を置かないで"},
		"同じ workflow の lock を残す job は違反": {"jobs:\n", "jobs:\n  hold:\n    steps:\n      - run: make ci-hold-admin-identity RUNNER_MODE=host\n", "plan と apply と drift と lock を残す job（hold）を置かないで"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			job, w := unlockWith(t, c.from, c.to)
			assert.Contains(t, messages(checkUnlock(job, credOf(job), w, formatted)), c.want)
		})
	}
}

func Test_checkUnlockEntry(t *testing.T) {
	t.Parallel()

	t.Run("入口を1回だけ走らせれば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkUnlockEntry(jobOf(t, unlockWorkflow, "unlock-admin-identity"), formatted))
	})

	for name, c := range map[string]struct{ add, want string }{
		"入口を2回走らせるのは違反":       {unlockEntryLine, "1回だけ走らせてください（2 回）"},
		"terraform の直接の起動は違反": {"      - run: terraform -chdir=env/admin/identity force-unlock -force x\n", "terraform も他の CI の入口も"},
		"apply の入口は違反":        {"      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "terraform も他の CI の入口も"},
		"local.mk の入口は違反":     {"      - run: make init-admin-identity RUNNER_MODE=host\n", "terraform も他の CI の入口も"},
		"|| true で失敗を隠す入口は違反": {"      - run: make ci-unlock-admin-identity RUNNER_MODE=host || true\n", "terraform も他の CI の入口も"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			job, _ := unlockWith(t, unlockEntryLine, unlockEntryLine+c.add)
			assert.Contains(t, messages(checkUnlockEntry(job, formatted)), c.want)
		})
	}

	t.Run("入口が無ければ違反", func(t *testing.T) {
		t.Parallel()

		job, _ := unlockWith(t, unlockEntryLine, "")
		assert.Contains(t, messages(checkUnlockEntry(job, formatted)), "（0 回）")
	})

	t.Run("terraform を入れる行と name: は起動と数えない", func(t *testing.T) {
		t.Parallel()

		job, _ := unlockWith(t, unlockEntryLine, "      - name: make ci-unlock-admin-identity terraform\n        run: make ci-unlock-admin-identity RUNNER_MODE=host\n      - uses: ./.github/actions/setup-mise\n        with:\n          tools: aqua:hashicorp/terraform\n")
		assert.Empty(t, checkUnlockEntry(job, formatted))
	})

	t.Run("terraform を入れる字面を添えた run: の起動は違反", func(t *testing.T) {
		t.Parallel()

		job, _ := unlockWith(t, unlockEntryLine, "      - run: terraform force-unlock -force x # aqua:hashicorp/terraform\n"+unlockEntryLine)
		assert.Contains(t, messages(checkUnlockEntry(job, formatted)), "terraform も他の CI の入口も")
	})
}

func Test_checkTestRuns(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, src string) []lintreport.Finding {
		t.Helper()
		return checkTestRuns(jobOf(t, src, "test-sandbox-state-backend"), infoOf(src), cientry.Test, formatted)
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("検証の job と待つ job が if: を持たなければ違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, run(t, testWorkflow))
		})

		t.Run("待たない job の if: は見ない", func(t *testing.T) {
			t.Parallel()
			src := testWorkflow + "  notify-failure:\n    if: always()\n    runs-on: ubuntu-24.04\n"
			assert.Empty(t, run(t, src))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ from, to, want string }{
			"検証の job の if:":                 {"    needs: test-infra-code-gate\n", "    needs: test-infra-code-gate\n    if: false\n", "（test-sandbox-state-backend）に if: を置かないで"},
			"待つ job の if:":                  {"  test-infra-code-gate:\n    runs-on: ubuntu-24.04\n", "  test-infra-code-gate:\n    if: false\n    runs-on: ubuntu-24.04\n", "（test-infra-code-gate）に if: を置かないで"},
			"検証の job の引用符付きの if:":           {"    needs: test-infra-code-gate\n", "    needs: test-infra-code-gate\n    \"if\": false\n", "（test-sandbox-state-backend）に if: を置かないで"},
			"検証の job の空白を挟む if:":            {"    needs: test-infra-code-gate\n", "    needs: test-infra-code-gate\n    if : false\n", "（test-sandbox-state-backend）に if: を置かないで"},
			"待つ job が待つ job の if:":          {"  test-infra-code-gate:\n    runs-on: ubuntu-24.04\n", "  pre:\n    if: false\n    runs-on: ubuntu-24.04\n  test-infra-code-gate:\n    needs: pre\n    runs-on: ubuntu-24.04\n", "（pre）に if: を置かないで"},
			"needs の並びのコメントの後ろの job の if:":  {"  test-infra-code-gate:\n    runs-on: ubuntu-24.04\n", "  pre:\n    if: false\n    runs-on: ubuntu-24.04\n  test-infra-code-gate:\n    needs:\n      - x\n      # 補足\n\n      - pre\n    runs-on: ubuntu-24.04\n", "（pre）に if: を置かないで"},
			"needs が循環する job の if:":         {"  test-infra-code-gate:\n    runs-on: ubuntu-24.04\n", "  pre:\n    needs: test-infra-code-gate\n    if: false\n    runs-on: ubuntu-24.04\n  test-infra-code-gate:\n    needs: pre\n    runs-on: ubuntu-24.04\n", "（pre）に if: を置かないで"},
			"引用符付きの needs":                  {"    needs: test-infra-code-gate\n", "    \"needs\": test-infra-code-gate\n", "job test-sandbox-state-backend の needs を読めません"},
			"needs を複数行のフローで書く":             {"    needs: test-infra-code-gate\n", "    needs: [\n      test-infra-code-gate\n    ]\n", "job test-sandbox-state-backend の needs を読めません"},
			"入口の step の if:":                {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - if: false\n        run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "make ci-test-* の step に if: と continue-on-error: を置かないで"},
			"入口の step の continue-on-error:": {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n        continue-on-error: true\n", "make ci-test-* の step に if: と continue-on-error: を置かないで"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				f := run(t, replaced(t, testWorkflow, c.from, c.to))
				require.Len(t, f, 1)
				assert.Contains(t, f[0].Message, c.want)
			})
		}
	})
}

func Test_checkTestRuns_cleanup(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, src string) []lintreport.Finding {
		t.Helper()
		return checkTestRuns(jobOf(t, src, "cleanup-sandbox-state-backend"), infoOf(src), cientry.Cleanup, formatted)
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("掃除の job 自身の if: は見ず、待つ job が if: を持たなければ違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, run(t, cleanupWorkflow))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ from, to, want string }{
			"待つ検証の job の if:":               {"    needs: test-infra-code-gate\n", "    needs: test-infra-code-gate\n    if: false\n", "掃除の job と、それが待つ job（test-sandbox-state-backend）に if: を置かないで"},
			"待つ検出の job の if:":               {"  test-infra-code-gate:\n    runs-on: ubuntu-24.04\n", "  test-infra-code-gate:\n    if: false\n    runs-on: ubuntu-24.04\n", "（test-infra-code-gate）に if: を置かないで"},
			"入口の step の continue-on-error:": {"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n        continue-on-error: true\n", "make ci-cleanup-* の step に if: と continue-on-error: を置かないでください。掃除は skip ではなく失敗にします"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				f := run(t, replaced(t, cleanupWorkflow, c.from, c.to))
				require.Len(t, f, 1)
				assert.Contains(t, f[0].Message, c.want)
			})
		}
	})
}

func Test_checkDaily(t *testing.T) {
	t.Parallel()

	daily := cientry.Kind{Name: "k", Events: []string{cientry.EventSchedule}, Daily: true}
	withCron := func(cron string) workflowInfo {
		return infoOf("on:\n  schedule:\n    - cron: " + cron + "\n  workflow_dispatch:\njobs:\n")
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		for name, cron := range map[string]string{
			"境界の最小":     "'0 0 * * *'",
			"境界の最大":     "'59 23 * * *'",
			"時の10":      "'0 10 * * *'",
			"時の19":      "'0 19 * * *'",
			"二重引用符":     `"41 18 * * *"`,
			"行末のコメント付き": "'41 18 * * *' # JST 03:41",
		} {
			t.Run(name+"の1日1回の cron は違反0件", func(t *testing.T) {
				t.Parallel()
				assert.Empty(t, checkDaily(withCron(cron), daily, "k", formatted))
			})
		}

		t.Run("1日1回を要求しない種別は schedule が無くても見ない", func(t *testing.T) {
			t.Parallel()
			k := daily
			k.Daily = false
			assert.Empty(t, checkDaily(infoOf("on:\n  workflow_dispatch:\njobs:\n"), k, "k", formatted))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			w    workflowInfo
			line int
			want string
		}{
			"schedule が無い":    {infoOf("on:\n  workflow_dispatch:\njobs:\n"), 1, "k の job を持つ workflow に、1日1回の schedule を置いて"},
			"分が60":            {withCron("'60 0 * * *'"), 3, "k の workflow の schedule は"},
			"分に先頭の0":          {withCron("'00 0 * * *'"), 3, "k の workflow の schedule は"},
			"時が24":            {withCron("'0 24 * * *'"), 3, "k の workflow の schedule は"},
			"曜日を限る":           {withCron("'0 0 * * 1'"), 3, "k の workflow の schedule は"},
			"引用符が無い":          {withCron("0 0 * * *"), 3, "k の workflow の schedule は"},
			"フロー形式":           {infoOf("on:\n  schedule: [{cron: '0 0 * * *'}]\njobs:\n"), 2, "k の workflow の schedule は"},
			"schedule の本文が空":  {infoOf("on:\n  schedule:\n  workflow_dispatch:\njobs:\n"), 1, "ちょうど1つ置いてください（0 個）"},
			"cron が2つ":        {infoOf("on:\n  schedule:\n    - cron: '0 0 * * *'\n    - cron: '1 1 * * *'\njobs:\n"), 1, "ちょうど1つ置いてください（2 個）"},
			"cron と読めない行が混ざる": {infoOf("on:\n  schedule:\n    - cron: '0 0 * * *'\n      x: 1\njobs:\n"), 4, "k の workflow の schedule は"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				f := checkDaily(c.w, daily, "k", formatted)
				require.Len(t, f, 1)
				assert.Equal(t, c.line, f[0].Line)
				assert.Contains(t, f[0].Message, c.want)
			})
		}
	})
}

func Test_checkTriggerForm(t *testing.T) {
	t.Parallel()

	t.Run("ブロック形式で inputs が無ければ違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkTriggerForm(infoOf(unlockWorkflow), "lock の解除", formatted))
	})

	t.Run("違反の文に job の種別を出す", func(t *testing.T) {
		t.Parallel()

		_, w := unlockWith(t, "  workflow_dispatch:\n", "  workflow_dispatch:\n    inputs:\n")
		assert.Contains(t, messages(checkTriggerForm(w, "lock の解除", formatted)), "lock の解除 の workflow_dispatch に inputs")
	})

	t.Run("push のフロー形式も違反", func(t *testing.T) {
		t.Parallel()

		w := infoOf(replaced(t, applyWorkflow, "  push:\n    branches: ['release/*']\n", "  push: {paths: [a]}\n"))
		assert.Contains(t, messages(checkTriggerForm(w, "apply", formatted)), "apply の workflow の起動条件をフロー形式で")
	})
}

func Test_checkNoCancel(t *testing.T) {
	t.Parallel()

	job := jobOf(t, unlockWorkflow, "unlock-admin-identity")

	t.Run("workflow 全体が cancel-in-progress: false なら違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkNoCancel(job, infoOf(unlockWorkflow), "lock の解除", formatted))
	})

	t.Run("job の concurrency だけでも cancel-in-progress: false なら違反0件", func(t *testing.T) {
		t.Parallel()

		_, w := unlockWith(t, unlockWfConcurrency, "")
		j := jobOf(t, replaced(t, replaced(t, unlockWorkflow, unlockWfConcurrency, ""), unlockEnv, unlockEnv+jobConcurrency("false")), "unlock-admin-identity")
		assert.Empty(t, checkNoCancel(j, w, "lock の解除", formatted))
	})

	t.Run("job の concurrency が取り消すなら、workflow 全体が false でも違反", func(t *testing.T) {
		t.Parallel()

		j := jobOf(t, replaced(t, unlockWorkflow, unlockEnv, unlockEnv+jobConcurrency("true")), "unlock-admin-identity")
		assert.Contains(t, messages(checkNoCancel(j, infoOf(unlockWorkflow), "lock の解除", formatted)), "lock の解除 の job か workflow 全体に")
	})

	t.Run("どちらにも無ければ違反", func(t *testing.T) {
		t.Parallel()

		j, w := unlockWith(t, unlockWfConcurrency, "")
		assert.Contains(t, messages(checkNoCancel(j, w, "lock の解除", formatted)), "lock の解除 の job か workflow 全体に cancel-in-progress: false の concurrency")
	})

	t.Run("フロー形式の concurrency は読めないとして違反", func(t *testing.T) {
		t.Parallel()

		j, w := unlockWith(t, unlockWfConcurrency, "concurrency: {group: terraform-unlock-admin, cancel-in-progress: false}\n")
		assert.Contains(t, messages(checkNoCancel(j, w, "lock の解除", formatted)), "cancel-in-progress: false の concurrency")
	})
}

func Test_groupRecords(t *testing.T) {
	t.Parallel()

	t.Run("lock の解除の job と apply の job を入口の root で取り出し、plan の job と検出の job は取り出さない", func(t *testing.T) {
		t.Parallel()

		got := map[string]groupRecord{}
		for file, src := range map[string]string{"p.yaml": planWorkflow, "a.yml": applyWorkflow, "u.yaml": unlockWorkflow, "h.yaml": holdWorkflow} {
			for _, r := range groupRecords(file, src) {
				got[r.file] = r
			}
		}
		require.Len(t, got, 3)
		assert.Equal(t, groupRecord{file: "h.yaml", job: jobOf(t, holdWorkflow, "hold-admin-identity"), root: "admin-identity", group: "terraform-apply-admin", kind: cientry.Hold, environment: "admin-apply-identity"}, got["h.yaml"])
		assert.Equal(t, groupRecord{file: "a.yml", job: jobOf(t, applyWorkflow, "apply-admin-identity"), root: "admin-identity", group: "terraform-apply-admin", kind: cientry.Apply, environment: "admin-apply-identity"}, got["a.yml"])
		assert.Equal(t, groupRecord{file: "u.yaml", job: jobOf(t, unlockWorkflow, "unlock-admin-identity"), root: "admin-identity", group: "terraform-unlock-admin", kind: cientry.Unlock, environment: "admin-unlock-identity"}, got["u.yaml"])
	})

	t.Run("lock の解除と lock を残す入口を併せ持つ job は lock の解除の job として取り出す", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, holdWorkflow, holdEntryLine, holdEntryLine+"      - run: make ci-unlock-admin-identity RUNNER_MODE=host\n")
		got := groupRecords("h.yaml", src)
		require.Len(t, got, 1)
		assert.Equal(t, cientry.Unlock, got[0].kind)
	})

	t.Run("検証の job を入口の env と use case で取り出し、検出の job は取り出さない", func(t *testing.T) {
		t.Parallel()

		got := groupRecords("t.yaml", testWorkflow)
		require.Len(t, got, 1)
		assert.Equal(t, groupRecord{file: "t.yaml", job: jobOf(t, testWorkflow, "test-sandbox-state-backend"), root: "sandbox-state-backend", group: "terraform-test-sandbox", kind: cientry.Test, environment: "sandbox-integration"}, got[0])
	})

	t.Run("掃除の job を入口の env と use case で取り出す", func(t *testing.T) {
		t.Parallel()

		got := groupRecords("t.yaml", cleanupWorkflow)
		require.Len(t, got, 2)
		assert.Equal(t, groupRecord{file: "t.yaml", job: jobOf(t, cleanupWorkflow, "cleanup-sandbox-state-backend"), root: "sandbox-state-backend", group: "terraform-test-sandbox", kind: cientry.Cleanup, environment: "sandbox-cleanup"}, got[1])
	})

	t.Run("id-token を持たない job は取り出さない", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, unlockWorkflow, "      id-token: write\n", "")
		assert.Empty(t, groupRecords("u.yaml", src))
	})

	t.Run("CI の入口を持たない job は取り出さない", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, unlockWorkflow, unlockEntryLine, "")
		assert.Empty(t, groupRecords("u.yaml", src))
	})
}

func Test_entryRoot(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		lines []string
		re    *regexp.Regexp
		want  string
	}{
		"lock の解除の入口の root":    {[]string{"      - run: make ci-unlock-admin-identity RUNNER_MODE=host"}, unlockEntry, "admin-identity"},
		"apply の入口の root":      {[]string{"      - run: make ci-apply-admin-identity RUNNER_MODE=host"}, applyEntry, "admin-identity"},
		"最初の入口を返す":             {[]string{"      - run: make ci-apply-admin-a", "      - run: make ci-apply-admin-b"}, applyEntry, "admin-a"},
		"コメントと name: の入口は読まない": {[]string{"      # make ci-apply-admin-a", "      - name: make ci-apply-admin-b", "      - run: make ci-apply-admin-c"}, applyEntry, "admin-c"},
		"別の種類の入口は読まない":         {[]string{"      - run: make ci-unlock-admin-identity"}, applyEntry, ""},
		"入口が無ければ空":             {[]string{"      - run: echo"}, unlockEntry, ""},
		"行が無ければ空":              {nil, unlockEntry, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, entryRoot(workflow.Job{Lines: lines(c.lines...)}, c.re))
		})
	}
}

func unlockRecord(file, root, group string, unlock bool) groupRecord {
	kind := cientry.Apply
	if unlock {
		kind = cientry.Unlock
	}

	return groupRecord{file: file, job: workflow.Job{ID: "j", Number: 1}, root: root, group: group, kind: kind}
}

func Test_checkUnlockIsolation(t *testing.T) {
	t.Parallel()

	const root = "admin-identity"

	t.Run("違反は lock の解除の job の行に、job の id を添えて出す", func(t *testing.T) {
		t.Parallel()

		got := checkUnlockIsolation([]groupRecord{unlockRecord("a", root, "g", false), unlockRecord("u", root, "g", true)})
		require.Len(t, got, 1)
		assert.Equal(t, "u", got[0].File)
		assert.Equal(t, 1, got[0].Line)
		assert.True(t, strings.HasPrefix(got[0].Message, "job j: "), got[0].Message)
	})

	for name, c := range map[string]struct {
		records []groupRecord
		want    int
	}{
		"group が違えば違反0件":          {[]groupRecord{unlockRecord("a", root, "g", false), unlockRecord("u", root, "h", true)}, 0},
		"lock の解除の job が無ければ違反0件": {[]groupRecord{unlockRecord("a", root, "g", false)}, 0},
		"記録が無ければ違反0件":             {nil, 0},
		"lock の解除の job ごとに1件出す":   {[]groupRecord{unlockRecord("a", root, "g", false), unlockRecord("u", root, "g", true), unlockRecord("v", root, "g", true)}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Len(t, checkUnlockIsolation(c.records), c.want)
		})
	}
}

func Test_isolationProblem(t *testing.T) {
	t.Parallel()

	const root = "admin-identity"
	for name, c := range map[string]struct {
		records []groupRecord
		want    string
	}{
		"group が違えば空":                 {[]groupRecord{unlockRecord("a", root, "g", false)}, ""},
		"同じ workflow の apply も相手に数える": {[]groupRecord{unlockRecord("u", root, "g", false)}, ""},
		"group が同じなら違反":               {[]groupRecord{unlockRecord("a", root, "h", false)}, `group "h" が、apply の job j（a）の group と同じです`},
		"apply の job が無ければ違反":         {nil, "make ci-apply-admin-identity を走らせる apply の job が、ちょうど1つではありません（0 件）"},
		"別の root の apply は数えない":       {[]groupRecord{unlockRecord("a", "admin-workload", "g", false)}, "（0 件）"},
		"lock の解除の job は相手に数えない":      {[]groupRecord{unlockRecord("v", root, "g", true)}, "（0 件）"},
		"lock を残す job は相手に数えない":       {[]groupRecord{holdRecord("h", root, "g", cientry.Hold, "")}, "（0 件）"},
		"apply の job が2つなら違反":         {[]groupRecord{unlockRecord("a", root, "g", false), unlockRecord("b", root, "g", false)}, "（2 件）"},
		"apply の group が式なら違反":        {[]groupRecord{unlockRecord("a", root, "${{ github.workflow }}", false)}, "apply の job j（a）の concurrency の group を字面で読めません"},
		"apply の group を読めなければ違反":     {[]groupRecord{unlockRecord("a", root, "", false)}, "字面で読めません"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want == "", isolationProblem(unlockRecord("u", root, "h", true), c.records) == "")
			if c.want != "" {
				assert.Contains(t, isolationProblem(unlockRecord("u", root, "h", true), c.records), c.want)
			}
		})
	}

	for name, group := range map[string]string{"式の group は違反": "${{ github.workflow }}", "group が無ければ違反": ""} {
		t.Run("lock の解除の "+name, func(t *testing.T) {
			t.Parallel()

			got := isolationProblem(unlockRecord("u", root, group, true), []groupRecord{unlockRecord("a", root, group, false)})
			assert.Contains(t, got, "lock の解除の job の concurrency の group を字面で書いてください")
		})
	}
}

func Test_isLiteral(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		in   string
		want bool
	}{
		"字面の値":      {"terraform-unlock-admin", true},
		"空は読めなかった値": {"", false},
		"式":         {"${{ github.workflow }}", false},
		"式を含む値":     {"terraform-${{ github.ref }}", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, isLiteral(c.in))
		})
	}
}

func Test_effectiveGroup(t *testing.T) {
	t.Parallel()

	t.Run("job の concurrency が workflow 全体より優先する", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, unlockWorkflow, unlockEnv, unlockEnv+jobConcurrency("false"))
		assert.Equal(t, "x", effectiveGroup(jobOf(t, src, "unlock-admin-identity"), workflow.SplitJobs(src).Preamble))
	})

	t.Run("job に無ければ workflow 全体の group", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "terraform-unlock-admin", effectiveGroup(jobOf(t, unlockWorkflow, "unlock-admin-identity"), workflow.SplitJobs(unlockWorkflow).Preamble))
	})
}

func Test_concurrencyGroup(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		lines  []string
		indent string
		want   string
	}{
		"ブロック形式の group":               {[]string{"concurrency:", "  group: g", "  cancel-in-progress: false"}, "", "g"},
		"引用符を外す":                      {[]string{"concurrency:", "  group: 'g'"}, "", "g"},
		"1行の形はその値":                    {[]string{"concurrency: g # c"}, "", "g"},
		"job の桁":                      {[]string{"    concurrency:", "      group: \"g\""}, "    ", "g"},
		"別の桁の group は読まない":            {[]string{"concurrency:", "    group: g"}, "", ""},
		"group が無ければ空":                {[]string{"concurrency:", "  cancel-in-progress: false"}, "", ""},
		"concurrency が無ければ空":          {[]string{"group: g"}, "", ""},
		"concurrency の外の group は読まない": {[]string{"concurrency:", "  cancel-in-progress: false", "env:", "  group: g"}, "", ""},
		"間の空行とコメントを飛ばす":               {[]string{"concurrency:", "  # c", "", "  group: g"}, "", "g"},
		"引用符付きの1行の値":                  {[]string{`concurrency: "g"`}, "", "g"},
		"行末コメントの見出し":                  {[]string{"concurrency: # c", "  group: g"}, "", "g"},
		"引用符付きのキー":                    {[]string{`"concurrency":`, `  'group': g`}, "", "g"},
		"ブロックスカラーの group は読めない":       {[]string{"concurrency:", "  group: >-", "    terraform-apply-admin"}, "", ""},
		"1行のブロックスカラーも読めない":            {[]string{"concurrency: >-", "  g"}, "", ""},
		"フロー形式は group として読まない":        {[]string{"concurrency: {group: g, cancel-in-progress: false}"}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, concurrencyGroup(lines(c.lines...), c.indent))
		})
	}
}

func Test_isUnlock(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		job  workflow.Job
		want bool
	}{
		"make ci-unlock-* を走らせる job":          {jobOf(t, unlockWorkflow, "unlock-admin-identity"), true},
		"apply の job":                         {jobOf(t, applyWorkflow, "apply-admin-identity"), false},
		"コメントと name: の make ci-unlock- は数えない": {workflow.Job{Lines: lines("      # make ci-unlock-admin-identity", "      - name: make ci-unlock-admin-identity")}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, isUnlock(c.job))
		})
	}
}

func Test_hasLine(t *testing.T) {
	t.Parallel()

	job := workflow.Job{Lines: lines("      # make ci-apply-x", "      - name: make ci-apply-x", "      - run: make ci-plan-x")}

	t.Run("コメントと name: の行は数えない", func(t *testing.T) {
		t.Parallel()

		assert.False(t, hasLine(job, applyEntry))
	})

	t.Run("run: の行は数える", func(t *testing.T) {
		t.Parallel()

		assert.True(t, hasLine(job, runEntry))
	})
}

func Test_literalGroup(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ in, want string }{
		"字面の値":   {"terraform-apply-admin", "terraform-apply-admin"},
		"引用符を外す": {`"g"`, "g"},
		"ブロックスカラーの > は読めない": {">-", ""},
		"ブロックスカラーの | は読めない": {"|", ""},
		"フロー形式は読めない":        {"{group: g}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, literalGroup(c.in))
		})
	}
}

func Test_checkRequiredGateJobs(t *testing.T) {
	t.Parallel()

	required := map[string]bool{"g.yaml": true}
	const (
		check = "        run: make resource-order-check RUNNER_MODE=host\n"
	)

	t.Run("required の検査の workflow でなければ数えない", func(t *testing.T) {
		t.Parallel()

		n, f := checkRequiredGateJobs("wf/other.yaml", gatesWorkflow, required, orderGate)
		assert.Zero(t, n)
		assert.Empty(t, f)
	})

	t.Run("required の検査の workflow が workflow_call を持たなければ、数えずに違反", func(t *testing.T) {
		t.Parallel()

		for _, on := range []string{"  pull_request:\n", "  push:\n"} {
			n, f := checkRequiredGateJobs("wf/g.yaml", replaced(t, gatesWorkflow, "  workflow_call:\n", on), required, orderGate)
			assert.Zero(t, n)
			require.Len(t, f, 1)
			assert.Equal(t, "wf/g.yaml", f[0].File)
			assert.Equal(t, 2, f[0].Line)
			assert.Contains(t, f[0].Message, "workflow_call がありません")
		}
	})

	t.Run("required の検査の workflow が on: を持たなければ、1行目へ違反", func(t *testing.T) {
		t.Parallel()

		n, f := checkRequiredGateJobs("wf/g.yaml", replaced(t, gatesWorkflow, "on:\n  workflow_call:\n", ""), required, orderGate)
		assert.Zero(t, n)
		require.Len(t, f, 1)
		assert.Equal(t, 1, f[0].Line)
		assert.Contains(t, f[0].Message, "workflow_call がありません")
	})

	t.Run("同じ workflow の別の id の job も数える", func(t *testing.T) {
		t.Parallel()

		n, f := checkRequiredGateJobs("g.yaml", replaced(t, gatesWorkflow, "  tf-lint:\n", "  other:\n"), required, orderGate)
		assert.Equal(t, 1, n)
		assert.Empty(t, f)
	})

	t.Run("必須検査の job が両方を走らせれば1件で違反0件", func(t *testing.T) {
		t.Parallel()

		n, f := checkRequiredGateJobs("g.yaml", gatesWorkflow, required, orderGate)
		assert.Equal(t, 1, n)
		assert.Empty(t, f)
	})

	t.Run("層の検査も同じ job で数える", func(t *testing.T) {
		t.Parallel()

		n, f := checkRequiredGateJobs("g.yaml", gatesWorkflow, required, layerGate)
		assert.Equal(t, 1, n)
		assert.Empty(t, f)
	})

	t.Run("root の検査も同じ job で数える", func(t *testing.T) {
		t.Parallel()

		n, f := checkRequiredGateJobs("g.yaml", gatesWorkflow, required, rootGate)
		assert.Equal(t, 1, n)
		assert.Empty(t, f)
	})

	const (
		rootCheckStep = "        run: make root-check RUNNER_MODE=host\n"
		rootSelfStep  = "        run: make root-check-test RUNNER_MODE=host\n"
	)
	for name, src := range map[string]string{
		"root の検査そのものが無い":             strings.Replace(gatesWorkflow, rootCheckStep, "        run: echo\n", 1),
		"root の検査: 変数を足した make は数えない": strings.Replace(gatesWorkflow, rootCheckStep, "        run: make root-check RUNNER_MODE=host RT_NS=x\n", 1),
		"root の検査: コメントの中は数えない":       strings.Replace(gatesWorkflow, rootCheckStep, "        # run: make root-check RUNNER_MODE=host\n        run: echo\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, gatesWorkflow, src, "置き換え元が見つからない")
			n, f := checkRequiredGateJobs("g.yaml", src, required, rootGate)
			assert.Zero(t, n)
			assert.Empty(t, f)
		})
	}

	t.Run("root の検査の step の形の違反を返す", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, gatesWorkflow, rootCheckStep, rootCheckStep+"        if: false\n")
		_, f := checkRequiredGateJobs("g.yaml", src, required, rootGate)
		assert.Contains(t, messages(f), "root の検査の step に if:")
	})

	const layerCheck = "        run: make layer-check RUNNER_MODE=host\n"
	for name, src := range map[string]string{
		"層の検査そのものが無い":             strings.Replace(gatesWorkflow, layerCheck, "        run: echo\n", 1),
		"層の検査: 変数を足した make は数えない": strings.Replace(gatesWorkflow, layerCheck, "        run: make layer-check RUNNER_MODE=host LY_NS=x\n", 1),
		"層の検査: コメントの中は数えない":       strings.Replace(gatesWorkflow, layerCheck, "        # run: make layer-check RUNNER_MODE=host\n        run: echo\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, gatesWorkflow, src, "置き換え元が見つからない")
			n, f := checkRequiredGateJobs("g.yaml", src, required, layerGate)
			assert.Zero(t, n)
			assert.Empty(t, f)
		})
	}

	t.Run("層の検査の step の形の違反を返す", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, gatesWorkflow, "        run: make layer-check RUNNER_MODE=host\n", "        run: make layer-check RUNNER_MODE=host\n        if: false\n")
		_, f := checkRequiredGateJobs("g.yaml", src, required, layerGate)
		assert.Contains(t, messages(f), "層の検査の step に if:")
	})

	for name, src := range map[string]string{
		"検査そのものが無い":         strings.Replace(gatesWorkflow, check, "        run: echo\n", 1),
		"変数を足した make は数えない": strings.Replace(gatesWorkflow, check, "        run: make resource-order-check RUNNER_MODE=host RO_NS=x\n", 1),
		"コメントの中は数えない":       strings.Replace(gatesWorkflow, check, "        # run: make resource-order-check RUNNER_MODE=host\n        run: echo\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, gatesWorkflow, src, "置き換え元が見つからない")
			n, f := checkRequiredGateJobs("g.yaml", src, required, orderGate)
			assert.Zero(t, n)
			assert.Empty(t, f)
		})
	}

	t.Run("数えた job の形の違反を返す", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, gatesWorkflow, check, check+"        continue-on-error: true\n")
		n, f := checkRequiredGateJobs("g.yaml", src, required, orderGate)
		assert.Equal(t, 1, n)
		assert.Contains(t, messages(f), "順序の検査の step に if:・continue-on-error:")
	})
}

func Test_checkRequiredGateJob(t *testing.T) {
	t.Parallel()

	const (
		check  = "        run: make resource-order-check RUNNER_MODE=host\n"
		header = "  tf-lint:\n"
	)
	job := func(t *testing.T, src string) (workflow.Job, []workflow.Line) {
		t.Helper()

		split := workflow.SplitJobs(src)

		return jobOf(t, src, "tf-lint"), split.Preamble
	}

	t.Run("terraform-gates.yaml の tf-lint の形は違反0件", func(t *testing.T) {
		t.Parallel()

		j, pre := job(t, gatesWorkflow)
		assert.Empty(t, checkRequiredGateJob("g.yaml", j, pre, orderGate))
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"検査の step の continue-on-error: は違反": {check, check + "        continue-on-error: true\n", "順序の検査の step に if:・continue-on-error:"},
		"検査の step の if: false は違反":          {check, check + "        if: false\n", "順序の検査の step に if:"},
		"検査の step の shell: は違反":             {check, check + "        shell: sh -c true {0}\n", "shell:"},
		"検査の step の working-directory: は違反": {check, check + "        working-directory: /tmp\n", "working-directory:"},
		"job の if: false は違反":               {header, header + "    if: false\n", "必須検査の job に if: を置かないでください"},
		"job の if: always() は違反":            {header, header + "    if: ${{ always() }}\n", "必須検査の job に if: を置かないでください"},
		"job の以前の fail open の if: は違反":      {header, header + "    if: ${{ !cancelled() && needs.changes.outputs.relevant != 'false' }}\n", "必須検査の job に if: を置かないでください"},
		"job のブロックの if: は違反":                {header, header + "    if: >-\n      !cancelled()\n", "必須検査の job に if: を置かないでください"},
		"job の continue-on-error: は違反":      {header, header + "    continue-on-error: true\n", "必須検査の job に continue-on-error:"},
		"job の env: は違反":                    {header, header + "    env:\n      X: y\n", "必須検査の job に env:"},
		"job の container: は違反":              {header, header + "    container: alpine\n", "必須検査の job に container:"},
		"workflow の env: は違反":               {"permissions:\n  contents: read\n", "permissions:\n  contents: read\nenv:\n  X: y\n", "workflow に defaults: と env:"},
		"MAKEFLAGS は違反":                     {check, check + "        env:\n          MAKEFLAGS: -n\n", "MAKEFLAGS と MAKEFILES"},
		"GITHUB_ENV への書き込みは違反":              {"        run: make tf-lint RUNNER_MODE=host\n", "        run: echo X=y >> \"$GITHUB_ENV\"\n", "GITHUB_PATH と GITHUB_ENV"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			j, pre := job(t, replaced(t, gatesWorkflow, c.from, c.to))
			assert.Contains(t, messages(checkRequiredGateJob("g.yaml", j, pre, orderGate)), c.want)
		})
	}
}

func Test_ifExpression(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ in, want string }{
		"${{ }} を外す":     {"${{ a && b }}", "a && b"},
		"式だけはそのまま":       {"a && b", "a && b"},
		"ブロックの記号と改行を詰める": {">-   a &&    b", "a && b"},
		"定数": {"false", "false"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, ifExpression(c.in))
		})
	}
}

func Test_checkPullRequestGate(t *testing.T) {
	t.Parallel()

	apply := []groupRecord{{file: "a.yaml", root: "admin-identity", kind: cientry.Apply}}
	unlock := []groupRecord{{file: "u.yaml", root: "admin-identity", kind: cientry.Unlock}}
	hold := []groupRecord{{file: "h.yaml", root: "admin-identity", kind: cientry.Hold}}

	for _, g := range applyGates {
		t.Run(g.noun+": Pull Request の側に在れば違反0件", func(t *testing.T) {
			t.Parallel()

			assert.Empty(t, checkPullRequestGate("wf", apply, 1, g))
		})

		t.Run(g.noun+": apply の job が無ければ求めない", func(t *testing.T) {
			t.Parallel()

			assert.Empty(t, checkPullRequestGate("wf", unlock, 0, g))
			assert.Empty(t, checkPullRequestGate("wf", hold, 0, g), "lock を残す job は apply しないので求めない")
			assert.Empty(t, checkPullRequestGate("wf", nil, 0, g))
		})

		t.Run(g.noun+": apply の job が在って Pull Request の側に無ければ違反", func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, messages(checkPullRequestGate("wf", append(unlock, apply...), 0, g)), g.check+" を走らせるもの")
		})
	}
}

func Test_isUnlockRole(t *testing.T) {
	t.Parallel()

	for role, want := range map[string]bool{
		"unlock-identity": true,
		"unlock":          true,
		"apply":           false,
		"apply-identity":  false,
		"plan":            false,
		"":                false,
	} {
		t.Run(role, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, isUnlockRole(role))
		})
	}
}

func Test_kindHasRole(t *testing.T) {
	t.Parallel()

	k := cientry.Kind{IdentityRole: "a-identity", WorkloadRole: "a"}
	for role, want := range map[string]bool{
		"a-identity": true,
		"a":          true,
		"b":          false,
		"":           false,
	} {
		t.Run(role+" を種別の role として判定する", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, kindHasRole(k, role))
		})
	}

	t.Run("role が空の種別でも、空の role は種別の role ではない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, kindHasRole(cientry.Kind{}, ""))
	})
}

func Test_eventsAllowed(t *testing.T) {
	t.Parallel()

	k := cientry.Kind{Events: []string{cientry.EventPush, cientry.EventWorkflowDispatch}}
	for name, c := range map[string]struct {
		keys []string
		want bool
	}{
		"許すイベントのすべて":  {[]string{cientry.EventPush, cientry.EventWorkflowDispatch}, true},
		"許すイベントの一部":   {[]string{cientry.EventWorkflowDispatch}, true},
		"同じイベントの重複":   {[]string{cientry.EventPush, cientry.EventPush}, true},
		"起動が無い":       {nil, false},
		"許さないイベントを含む": {[]string{cientry.EventPush, cientry.EventPullRequest}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, eventsAllowed(c.keys, k))
		})
	}
}

func Test_jobKind(t *testing.T) {
	t.Parallel()

	jobWith := func(t *testing.T, runs ...string) workflow.Job {
		t.Helper()
		var b strings.Builder
		b.WriteString("name: T\n\njobs:\n  j:\n    steps:\n")
		for _, r := range runs {
			b.WriteString("      - run: " + r + "\n")
		}
		split := workflow.SplitJobs(b.String())
		require.Len(t, split.Jobs, 1)
		return split.Jobs[0]
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		for _, k := range cientry.Kinds() {
			if k.Usecase() {
				t.Run(k.Name+" の入口だけを持ち "+k.UsecaseRole+" の role を取る job は "+k.Name+" の job", func(t *testing.T) {
					t.Parallel()
					job := jobWith(t, "make ci-"+k.Name+"-"+k.Envs[0]+"-state-backend RUNNER_MODE=host")
					assert.Equal(t, k.Name, jobKind(job, k.UsecaseRole))
				})
				continue
			}
			for _, root := range []cientry.Root{cientry.RootIdentity, cientry.RootWorkload} {
				t.Run(k.Name+" の入口だけを持ち "+k.Role(root)+" の role を取る job は "+k.Name+" の job", func(t *testing.T) {
					t.Parallel()
					job := jobWith(t, "make ci-"+k.Name+"-admin-"+string(root)+" RUNNER_MODE=host")
					assert.Equal(t, k.Name, jobKind(job, k.Role(root)))
				})
			}
		}

		t.Run("plan の入口を持ち lock の解除の role を取る job は plan の job", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cientry.Plan, jobKind(jobWith(t, "make ci-plan-admin-identity RUNNER_MODE=host"), "unlock-identity"))
		})

		t.Run("lock の解除の入口を持つ job は、ほかの入口と role を問わず lock の解除の job", func(t *testing.T) {
			t.Parallel()
			job := jobWith(t, "make ci-hold-admin-identity RUNNER_MODE=host", "make ci-unlock-admin-identity RUNNER_MODE=host")
			assert.Equal(t, cientry.Unlock, jobKind(job, "plan"))
		})

		t.Run("lock を残す入口を持つ job は、plan の role を取っても lock を残す job", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cientry.Hold, jobKind(jobWith(t, "make ci-hold-admin-identity RUNNER_MODE=host"), "plan"))
		})

		t.Run("plan の入口を持ち apply の role を取る job は apply の job", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cientry.Apply, jobKind(jobWith(t, "make ci-plan-admin-identity RUNNER_MODE=host"), "apply-identity"))
		})

		t.Run("検証の入口を持つ job は、apply の role を取っても検証の job", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cientry.Test, jobKind(jobWith(t, "make ci-test-sandbox-state-backend RUNNER_MODE=host"), "apply"))
		})

		t.Run("掃除の入口を持つ job は、検証の role を取っても掃除の job", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cientry.Cleanup, jobKind(jobWith(t, "make ci-cleanup-sandbox-state-backend RUNNER_MODE=host"), "integration"))
		})

		t.Run("検証の role を取っても検証の入口を持たない job は apply の job", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cientry.Apply, jobKind(jobWith(t, "make ci-apply-sandbox-workload RUNNER_MODE=host"), "integration"))
		})
	})
}

func Test_entryCredential(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		kind, envRoot, env, role string
	}{
		"identity root の plan は plan":                    {cientry.Plan, "admin-identity", "admin", "plan"},
		"workload root の plan は plan":                    {cientry.Plan, "admin-workload", "admin", "plan"},
		"identity root の apply は apply-identity":         {cientry.Apply, "admin-identity", "admin", "apply-identity"},
		"workload root の apply は apply":                  {cientry.Apply, "admin-workload", "admin", "apply"},
		"identity root の lock を残す入口は apply-identity":     {cientry.Hold, "admin-identity", "admin", "apply-identity"},
		"workload root の lock を残す入口は apply":              {cientry.Hold, "admin-workload", "admin", "apply"},
		"identity root の lock の解除は unlock-identity":      {cientry.Unlock, "admin-identity", "admin", "unlock-identity"},
		"workload root の lock の解除は unlock":               {cientry.Unlock, "admin-workload", "admin", "unlock"},
		"ハイフンを含む env も末尾で切る":                             {cientry.Apply, "log-archive-workload", "log-archive", "apply"},
		"接尾辞は末尾から1回だけ切る":                                 {cientry.Apply, "x-identity-workload", "x-identity", "apply"},
		"検証の入口は対象の env と use case で切り、検証の role":          {cientry.Test, "sandbox-state-backend", "sandbox", "integration"},
		"検証の入口は identity で終わっても use case として読む":          {cientry.Test, "sandbox-identity", "sandbox", "integration"},
		"掃除の入口は対象の env と use case で切り、掃除の role":          {cientry.Cleanup, "sandbox-state-backend", "sandbox", "cleanup"},
		"use case ごとの role を持つ use case の検証の入口は、その role": {cientry.Test, "sandbox-account-baseline", "sandbox", "integration-config"},
		"use case ごとの role は、掃除の入口には当たらない":               {cientry.Cleanup, "sandbox-account-baseline", "sandbox", "cleanup"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env, role, ok := entryCredential(c.kind, c.envRoot)
			require.True(t, ok)
			assert.Equal(t, c.env, env)
			assert.Equal(t, c.role, role)
		})
	}

	for name, c := range map[string]struct{ kind, envRoot string }{
		"接尾辞の無い root は読めない":        {cientry.Apply, "admin-other"},
		"env の無い root は読めない":       {cientry.Apply, "-identity"},
		"空の入口は読めない":                {cientry.Unlock, ""},
		"知らない種別は読めない":              {"revert", "admin-identity"},
		"接尾辞だけの名前は読めない":            {cientry.Hold, "workload"},
		"検証の入口の env が対象の外なら読めない":   {cientry.Test, "admin-state-backend"},
		"検証の入口が use case を欠けば読めない": {cientry.Test, "sandbox-"},
		"検証の入口が env だけなら読めない":      {cientry.Test, "sandbox"},
		"掃除の入口の env が対象の外なら読めない":   {cientry.Cleanup, "admin-state-backend"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env, role, ok := entryCredential(c.kind, c.envRoot)
			assert.False(t, ok)
			assert.Empty(t, env)
			assert.Empty(t, role)
		})
	}

}

func Test_namedKinds(t *testing.T) {
	t.Parallel()

	t.Run("規則が名指す種別を登録簿から引く", func(t *testing.T) {
		t.Parallel()
		got, err := namedKinds(cientry.Lookup)
		require.NoError(t, err)
		assert.Len(t, got, 7)
		assert.Equal(t, cientry.Hold, got[cientry.Hold].Name)
		assert.Equal(t, cientry.Drift, got[cientry.Drift].Name)
		assert.Equal(t, cientry.Test, got[cientry.Test].Name)
		assert.Equal(t, cientry.Cleanup, got[cientry.Cleanup].Name)
	})

	t.Run("登録簿に無い種別があれば失敗する", func(t *testing.T) {
		t.Parallel()
		_, err := namedKinds(func(name string) (cientry.Kind, bool) {
			if name == cientry.Hold {
				return cientry.Kind{}, false
			}
			return cientry.Lookup(name)
		})
		require.ErrorIs(t, err, errKindMissing)
		assert.Contains(t, err.Error(), cientry.Hold)
	})
}

func Test_entryRuns(t *testing.T) {
	t.Parallel()

	t.Run("登録簿のすべての種別に入口の run: の形があり、ほかに無い", func(t *testing.T) {
		t.Parallel()

		require.Len(t, entryRuns, len(cientry.Kinds()))
		for _, kind := range cientry.Kinds() {
			k := kind.Name
			re := entryRuns[k]
			require.NotNil(t, re, k)
			name := "x-identity"
			if kind.Usecase() {
				name = kind.Envs[0] + "-uc"
			}
			m := re.FindStringSubmatch("      - run: make ci-" + k + "-" + name + " RUNNER_MODE=host")
			require.NotNil(t, m, k)
			assert.Equal(t, name, m[1], k)
			_, _, ok := entryCredential(k, m[1])
			assert.True(t, ok, k)
		}
	})
}

func Test_entryNames(t *testing.T) {
	t.Parallel()

	t.Run("違反の文の入口の並びは種別の一覧から組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "make ci-plan-*・ci-apply-*・ci-unlock-*・ci-hold-*・ci-drift-*・ci-test-*・ci-cleanup-*", entryNames)
	})

	t.Run("登録簿のすべての種別を登録簿の順に並べる", func(t *testing.T) {
		t.Parallel()

		var names []string
		for _, k := range cientry.Kinds() {
			names = append(names, "ci-"+k.Name+"-*")
		}
		assert.Equal(t, "make "+strings.Join(names, "・"), entryNames)
	})
}

func Test_entryRegexps(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		got  *regexp.Regexp
		want string
	}{
		"ciEntry":      {ciEntry, `\bmake\b.*\bci-(?:plan|apply|unlock|hold|drift|test|cleanup)-[a-z0-9-]+`},
		"entryToken":   {entryToken, `\bci-(?:plan|apply|unlock|hold|drift|test|cleanup)-`},
		"unlockEntry":  {unlockEntry, `\bmake\b.*\bci-(?:unlock)-([a-z0-9-]+)`},
		"holdEntry":    {holdEntry, `\bmake\b.*\bci-(?:hold)-([a-z0-9-]+)`},
		"otherEntry":   {otherEntry, `\bmake\b.*\bci-(?:plan|apply|unlock|drift|test|cleanup)-[a-z0-9-]+`},
		"applyEntry":   {applyEntry, `\bmake\b.*\bci-(?:apply)-([a-z0-9-]+)`},
		"planEntry":    {planEntry, `\bmake\b.*\bci-(?:plan)-[a-z0-9-]+`},
		"runEntry":     {runEntry, `\bmake\b.*\bci-(?:plan|apply|drift)-[a-z0-9-]+`},
		"driftEntry":   {driftEntry, `\bmake\b.*\bci-(?:drift)-([a-z0-9-]+)`},
		"testEntry":    {testEntry, `\bmake\b.*\bci-(?:test)-([a-z0-9-]+)`},
		"cleanupEntry": {cleanupEntry, `\bmake\b.*\bci-(?:cleanup)-([a-z0-9-]+)`},
	} {
		t.Run(name+" は登録簿から同じ字面に組まれる", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.got.String())
		})
	}

	alt := func(keep func(cientry.Kind) bool) string {
		var names []string
		for _, k := range cientry.Kinds() {
			if keep(k) {
				names = append(names, k.Name)
			}
		}
		return "(?:" + strings.Join(names, "|") + ")"
	}
	is := func(names ...string) func(cientry.Kind) bool {
		return func(k cientry.Kind) bool { return slices.Contains(names, k.Name) }
	}
	all := func(cientry.Kind) bool { return true }
	for name, c := range map[string]struct {
		got  *regexp.Regexp
		want string
	}{
		"ciEntry":      {ciEntry, `\bmake\b.*\bci-` + alt(all) + `-[a-z0-9-]+`},
		"entryToken":   {entryToken, `\bci-` + alt(all) + `-`},
		"unlockEntry":  {unlockEntry, `\bmake\b.*\bci-` + alt(is(cientry.Unlock)) + `-([a-z0-9-]+)`},
		"holdEntry":    {holdEntry, `\bmake\b.*\bci-` + alt(is(cientry.Hold)) + `-([a-z0-9-]+)`},
		"otherEntry":   {otherEntry, `\bmake\b.*\bci-` + alt(func(k cientry.Kind) bool { return k.Name != cientry.Hold }) + `-[a-z0-9-]+`},
		"applyEntry":   {applyEntry, `\bmake\b.*\bci-` + alt(is(cientry.Apply)) + `-([a-z0-9-]+)`},
		"planEntry":    {planEntry, `\bmake\b.*\bci-` + alt(is(cientry.Plan)) + `-[a-z0-9-]+`},
		"runEntry":     {runEntry, `\bmake\b.*\bci-` + alt(is(cientry.Plan, cientry.Apply, cientry.Drift)) + `-[a-z0-9-]+`},
		"driftEntry":   {driftEntry, `\bmake\b.*\bci-` + alt(is(cientry.Drift)) + `-([a-z0-9-]+)`},
		"testEntry":    {testEntry, `\bmake\b.*\bci-` + alt(is(cientry.Test)) + `-([a-z0-9-]+)`},
		"cleanupEntry": {cleanupEntry, `\bmake\b.*\bci-` + alt(is(cientry.Cleanup)) + `-([a-z0-9-]+)`},
	} {
		t.Run(name+" の種別の並びは登録簿の種別から導かれる", func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.got.String())
		})
	}

	for name, c := range map[string]struct {
		re   *regexp.Regexp
		line string
		want bool
	}{
		"ciEntry は make の hold の入口に当たる":        {ciEntry, "run: make ci-hold-admin-identity", true},
		"ciEntry は make の無い入口に当たらない":           {ciEntry, "run: echo ci-hold-admin-identity", false},
		"entryToken は make の無い入口にも当たる":         {entryToken, "group: ci-apply-x", true},
		"entryToken は語の途中に当たらない":               {entryToken, "xci-apply-x", false},
		"otherEntry は hold の入口に当たらない":          {otherEntry, "run: make ci-hold-admin-identity", false},
		"otherEntry は unlock の入口に当たる":          {otherEntry, "run: make ci-unlock-admin-identity", true},
		"runEntry は unlock の入口に当たらない":          {runEntry, "run: make ci-unlock-admin-identity", false},
		"runEntry は apply の入口に当たる":             {runEntry, "run: make ci-apply-admin-identity", true},
		"applyEntry は plan の入口に当たらない":          {applyEntry, "run: make ci-plan-admin-identity", false},
		"planEntry は ci-planner に当たらない":        {planEntry, "run: make ci-planner-x", false},
		"entryToken は drift の入口でないターゲットに当たらない": {entryToken, "run: make ci-target-drift CI_ENV=admin", false},
		"driftEntry は報告のターゲットに当たらない":           {driftEntry, "run: make ci-report-drift", false},
		"testEntry は検証の入口に当たる":                 {testEntry, "run: make ci-test-sandbox-state-backend", true},
		"testEntry は drift の入口に当たらない":          {testEntry, "run: make ci-drift-admin-identity", false},
		"cleanupEntry は掃除の入口に当たる":              {cleanupEntry, "run: make ci-cleanup-sandbox-state-backend", true},
		"cleanupEntry は検証の入口に当たらない":            {cleanupEntry, "run: make ci-test-sandbox-state-backend", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.re.MatchString(c.line))
		})
	}
}

func Test_isKindEntry(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		kind, line string
		want       bool
	}{
		"apply の入口の run: は apply の入口": {cientry.Apply, "      - run: make ci-apply-admin-identity RUNNER_MODE=host", true},
		"plan の入口は apply の入口ではない":     {cientry.Apply, "      - run: make ci-plan-admin-identity RUNNER_MODE=host", false},
		"コメントの入口は数えない":                {cientry.Hold, "      # - run: make ci-hold-admin-identity", false},
		"name: の入口は数えない":              {cientry.Unlock, "      - name: make ci-unlock-admin-identity", false},
		"run: の形でない入口は数えない":           {cientry.Plan, "      - run: make ci-plan-admin-identity || true", false},
		"step と別の行の run: も入口":         {cientry.Hold, "        run: make ci-hold-admin-workload", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, isKindEntry(c.kind, c.line))
		})
	}
}

func Test_kindEntries(t *testing.T) {
	t.Parallel()

	t.Run("job の中の種別の入口の行を返し、name: とコメントを除く", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, unlockWorkflow, unlockEntryLine, unlockEntryLine+"      # make ci-unlock-admin-workload\n      - name: make ci-unlock-admin-workload\n        run: echo x\n")
		got := kindEntries(jobOf(t, src, "unlock-admin-identity"), cientry.Unlock)
		require.Len(t, got, 1)
		assert.Equal(t, strings.TrimSuffix(unlockEntryLine, "\n"), got[0].Text)
	})

	t.Run("入口を2つ持てば2行を返す", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, unlockWorkflow, unlockEntryLine, unlockEntryLine+"      - run: make ci-unlock-admin-workload RUNNER_MODE=host\n")
		assert.Len(t, kindEntries(jobOf(t, src, "unlock-admin-identity"), cientry.Unlock), 2)
	})

	t.Run("別の種別の入口は返さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, kindEntries(jobOf(t, unlockWorkflow, "unlock-admin-identity"), cientry.Hold))
	})
}

var workloadApplyJob = strings.Join([]string{
	"  apply-admin-workload:",
	"    needs: [apply-infra-code-gate, apply-resource-order-check, apply-admin-identity]",
	"    runs-on: ubuntu-24.04",
	"    steps:",
	"      - run: make ci-apply-admin-workload RUNNER_MODE=host",
	"",
	"",
}, "\n")

func Test_checkRevertWiring(t *testing.T) {
	t.Parallel()

	t.Run("apply の job と revert と通知が揃えば違反0件", func(t *testing.T) {
		t.Parallel()
		ok, findings := checkRevertWiring("apply.yml", applyWorkflow, environments{})
		assert.True(t, ok)
		assert.Empty(t, messages(findings))
	})

	t.Run("apply の job に name: があれば違反", func(t *testing.T) {
		t.Parallel()
		src := replaced(t, applyWorkflow, "  apply-admin-identity:\n", "  apply-admin-identity:\n    name: Apply\n")
		ok, findings := checkRevertWiring("apply.yml", src, environments{})
		assert.True(t, ok)
		assert.Equal(t, "apply の job apply-admin-identity に name: があります（apply-revert は job を表示名で引く）\n", messages(findings))
	})

	t.Run("sandbox の apply の job は数えず、revert も通知も求めない", func(t *testing.T) {
		t.Parallel()
		ok, findings := checkRevertWiring("terraform-apply-sandbox.yaml", sandboxfixture.New()[sandboxfixture.SandboxWorkflow], sandboxEnvs)
		assert.False(t, ok)
		assert.Empty(t, findings)
	})

	t.Run("検証の器の env を名指さなければ sandbox の apply の job も revert を求める", func(t *testing.T) {
		t.Parallel()
		ok, findings := checkRevertWiring("terraform-apply-sandbox.yaml", sandboxfixture.New()[sandboxfixture.SandboxWorkflow], environments{deployFrom: sandboxEnvs.deployFrom})
		assert.True(t, ok)
		assert.Contains(t, messages(findings), "revert-plan の job がありません")
	})

	t.Run("apply の job の無い workflow は対象にしない", func(t *testing.T) {
		t.Parallel()
		ok, findings := checkRevertWiring("p.yaml", planWorkflow, environments{})
		assert.False(t, ok)
		assert.Empty(t, findings)
	})

	both := func(t *testing.T) string {
		t.Helper()
		src := replaced(t, applyWorkflow, "  revert-plan:\n", workloadApplyJob+"  revert-plan:\n")
		src = replaced(t, src, "  revert-plan:\n    needs: [apply-admin-identity]", "  revert-plan:\n    needs: [apply-admin-identity, apply-admin-workload]")
		src = replaced(t, src, "needs.apply-admin-identity.result == 'failure' }}", "(needs.apply-admin-identity.result == 'failure' || needs.apply-admin-workload.result == 'failure') }}")
		src = replaced(t, src, ":${{ needs.apply-admin-identity.outputs.failure }}\n", ":${{ needs.apply-admin-identity.outputs.failure }}\n            apply-admin-workload=${{ needs.apply-admin-workload.result }}:${{ needs.apply-admin-workload.outputs.apply-outcome }}:${{ needs.apply-admin-workload.outputs.failure }}\n")
		src = replaced(t, src, "  notify-failure:\n    needs: [apply-infra-code-gate, apply-resource-order-check, apply-admin-identity]", "  notify-failure:\n    needs: [apply-infra-code-gate, apply-resource-order-check, apply-admin-identity, apply-admin-workload]")
		return src + "  notify-success-workload:\n    needs: [apply-admin-workload]\n    if: ${{ needs.apply-admin-workload.result == 'success' }}\n    uses: ./.github/workflows/notify.yaml\n"
	}

	t.Run("2つの root の apply の job がそれぞれ揃えば違反0件", func(t *testing.T) {
		t.Parallel()
		ok, findings := checkRevertWiring("apply.yml", both(t), environments{})
		assert.True(t, ok)
		assert.Empty(t, messages(findings))
	})

	for name, c := range map[string]struct {
		from, to, want string
	}{
		"revert-plan が無ければ違反":                   {"  revert-plan:\n", "  revert-gone:\n", "revert-plan の job がありません"},
		"revert-plan の needs から外せば違反":           {"needs: [apply-admin-identity, apply-admin-workload]\n    if: ${{ always()", "needs: [apply-admin-identity]\n    if: ${{ always()", "revert-plan の needs が apply の job"},
		"revert-plan の if: に失敗の条件が無ければ違反":       {" || needs.apply-admin-workload.result == 'failure'", "", "revert-plan の if: に needs.apply-admin-workload.result == 'failure'"},
		"結果を渡す一覧から外せば違反":                        {"            apply-admin-workload=${{ needs.apply-admin-workload.result }}:${{ needs.apply-admin-workload.outputs.apply-outcome }}:${{ needs.apply-admin-workload.outputs.failure }}\n", "", "APPLY_REVERT_RESULTS が渡す job"},
		"結果の一覧の名前と needs の参照が食い違えば違反":           {"apply-admin-workload=${{ needs.apply-admin-workload.result }}", "apply-admin-workload=${{ needs.apply-admin-identity.result }}", "APPLY_REVERT_RESULTS の apply-admin-workload"},
		"結果の一覧の apply の step の結果が別の job を指せば違反": {"${{ needs.apply-admin-workload.outputs.apply-outcome }}", "${{ needs.apply-admin-identity.outputs.apply-outcome }}", "APPLY_REVERT_RESULTS の apply-admin-workload"},
		"結果の一覧の失敗の段が別の job を指せば違反":              {"${{ needs.apply-admin-workload.outputs.failure }}", "${{ needs.apply-admin-identity.outputs.failure }}", "APPLY_REVERT_RESULTS の apply-admin-workload"},
		"notify-failure が無ければ違反":                {"  notify-failure:\n", "  notify-gone:\n", "notify-failure の job がありません"},
		"別の workflow の job を名指せば違反":             {"            apply-admin-workload=", "            apply-security-identity=${{ needs.apply-security-identity.result }}:${{ needs.apply-security-identity.outputs.apply-outcome }}:${{ needs.apply-security-identity.outputs.failure }}\n            apply-admin-workload=", "APPLY_REVERT_RESULTS が渡す job"},
		"workflow の名前が自分のファイル名でなければ違反":          {"APPLY_REVERT_WORKFLOW: apply.yml", "APPLY_REVERT_WORKFLOW: terraform-apply.yaml", "APPLY_REVERT_WORKFLOW"},
		"notify-failure の needs から外せば違反":        {"apply-admin-identity, apply-admin-workload]\n    if: ${{ always() && contains", "apply-admin-identity]\n    if: ${{ always() && contains", "notify-failure の needs に apply-admin-workload"},
		"成功の通知の job が無ければ違反":                    {"  notify-success-workload:\n    needs: [apply-admin-workload]\n", "  notify-success-workload:\n    needs: [apply-admin-identity]\n", "apply-admin-workload の成功を通知する job"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ok, findings := checkRevertWiring("apply.yml", replaced(t, both(t), c.from, c.to), environments{})
			assert.Len(t, findings, 1, messages(findings))
			assert.True(t, ok)
			assert.Contains(t, messages(findings), c.want)
		})
	}
}

func rootsWith(t *testing.T, roots ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, r := range roots {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, r), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(dir, r, "main.tf"), []byte("# x\n"), 0o600))
	}
	return dir
}

// rootPerm は、checkRootCoverage が数える対象の job（assumesRole）にする permissions。
const rootPerm = "    permissions:\n      contents: read\n      id-token: write\n"

func rootJobs(roots ...string) map[string]string {
	var plan, apply, unlock, hold, drift strings.Builder
	plan.WriteString("on:\n  pull_request:\njobs:\n")
	drift.WriteString("on:\n  schedule:\njobs:\n")
	apply.WriteString("on:\n  push:\njobs:\n")
	unlock.WriteString("on:\n  workflow_dispatch:\njobs:\n")
	hold.WriteString("on:\n  workflow_dispatch:\njobs:\n")
	for _, r := range roots {
		plan.WriteString("  plan-" + r + ":\n" + rootPerm + "    steps:\n      - run: make ci-plan-" + r + " RUNNER_MODE=host\n")
		apply.WriteString("  apply-" + r + ":\n" + rootPerm + "    steps:\n      - run: make ci-apply-" + r + " RUNNER_MODE=host\n")
		unlock.WriteString("  unlock-" + r + ":\n" + rootPerm + "    steps:\n      - run: make ci-unlock-" + r + " RUNNER_MODE=host\n")
		hold.WriteString("  hold-" + r + ":\n" + rootPerm + "    steps:\n      - run: make ci-hold-" + r + " RUNNER_MODE=host\n")
		drift.WriteString("  drift-" + r + ":\n" + rootPerm + "    steps:\n      - run: make ci-drift-" + r + " RUNNER_MODE=host\n")
	}
	return map[string]string{deployGateFile: plan.String(), "apply.yaml": apply.String(), "unlock.yaml": unlock.String(), "hold.yaml": hold.String(), "drift.yaml": drift.String()}
}

func Test_runRoots(t *testing.T) {
	t.Parallel()

	wf, env := repoWith(t, map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow, "unlock.yaml": unlockWorkflow, "hold.yaml": holdWorkflow, "drift.yaml": driftWorkflow}, envDecl)

	t.Run("root ごとの CI の経路を数えて報せる", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		require.NoError(t, run(wf, env, checksOf(env), branchesOf(env), rootsWith(t, "admin/identity"), &out), out.String())
		assert.Contains(t, out.String(), "root 1 件の CI の経路")
	})

	t.Run("経路の無い root があれば違反で失敗する", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), rootsWith(t, "admin/identity", "admin"), &out), errViolations)
		assert.Contains(t, out.String(), "root admin-workload を apply する job が 0 件")
	})

	t.Run("root が1つも無ければ対象なしで失敗する", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), t.TempDir(), &out), errNoTarget)
		assert.NotContains(t, out.String(), "違反")
	})

	t.Run("root が無くても workflow の違反を先に出して違反で失敗する", func(t *testing.T) {
		t.Parallel()
		bad, benv := repoWith(t, map[string]string{deployGateFile: strings.Replace(planWorkflow, "      id-token: write\n", "", 1)}, envDecl)
		var out bytes.Buffer
		err := run(bad, benv, checksOf(benv), branchesOf(benv), t.TempDir(), &out)
		require.ErrorIs(t, err, errViolations)
		assert.NotErrorIs(t, err, errNoTarget)
		assert.Contains(t, out.String(), "job plan-admin-identity は CI の入口")
	})

	t.Run("root を渡さなければ root の有無を見ない", func(t *testing.T) {
		t.Parallel()
		var out bytes.Buffer
		require.NoError(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), out.String())
		assert.Contains(t, out.String(), "root 0 件の CI の経路")
	})
}

func Test_checkRootCoverage(t *testing.T) {
	t.Parallel()

	four := []string{"admin-identity", "admin-workload", "security-identity", "security-workload"}
	dirs := []string{"admin/identity", "admin", "security/identity", "security"}

	t.Run("検証の器の env の root は Pull Request の plan と drift と lock を残す job を持たずに違反0件", func(t *testing.T) {
		t.Parallel()
		jobs := rootJobs("sandbox-identity")
		jobs[deployGateFile] = strings.Replace(jobs[deployGateFile], "make ci-plan-sandbox-identity", "echo", 1)
		jobs["drift.yaml"] = strings.Replace(jobs["drift.yaml"], "make ci-drift-sandbox-identity", "echo", 1)
		jobs["hold.yaml"] = strings.Replace(jobs["hold.yaml"], "make ci-hold-sandbox-identity", "echo", 1)
		_, findings, err := checkRootCoverage(rootsWith(t, "sandbox/identity"), "sandbox", jobs)
		require.NoError(t, err)
		assert.Empty(t, messages(findings))
	})

	t.Run("検証の器の env の root に Pull Request の plan と lock を残す job と drift の job があれば違反", func(t *testing.T) {
		t.Parallel()
		_, findings, err := checkRootCoverage(rootsWith(t, "sandbox/identity"), "sandbox", rootJobs("sandbox-identity"))
		require.NoError(t, err)
		assert.Equal(t, "root sandbox-identity は検証の器の env の root なので、Pull Request で plan する job を置かないでください（1 件）。apply の job が当てる commit で plan し直します\n"+
			"root sandbox-identity は検証の器の env の root なので、lock を残す job を置かないでください（1 件）。apply の role は Pull Request の起動でだけ引き受けます（ADR-0604 決定8）\n"+
			"root sandbox-identity は検証の器の env の root なので、drift を検出する job を置かないでください（1 件）。比べるデプロイブランチの木がありません（ADR-0601 決定12）\n", messages(findings))
	})

	t.Run("検証の器の env の root も apply と lock の解除の job を1つずつ要り、lock を残す job は要らない", func(t *testing.T) {
		t.Parallel()
		jobs := map[string]string{deployGateFile: "on:\n  pull_request:\njobs:\n"}
		_, findings, err := checkRootCoverage(rootsWith(t, "sandbox"), "sandbox", jobs)
		require.NoError(t, err)
		assert.Equal(t, "root sandbox-workload を apply する job が 0 件です（1件を期待）\n"+
			"root sandbox-workload の lock を外す job が 0 件です（1件を期待）\n", messages(findings))
	})

	// 例外は validation の名指しから決める。名指しが無ければ、同じ名前の root にもほかの root と同じ規則が掛かる。
	t.Run("validation が無ければ sandbox の root にも Pull Request の plan と drift を要る", func(t *testing.T) {
		t.Parallel()
		jobs := rootJobs("sandbox-identity")
		jobs[deployGateFile] = strings.Replace(jobs[deployGateFile], "make ci-plan-sandbox-identity", "echo", 1)
		_, findings, err := checkRootCoverage(rootsWith(t, "sandbox/identity"), "", jobs)
		require.NoError(t, err)
		assert.Equal(t, "root sandbox-identity を Pull Request で plan する job がありません\n", messages(findings))
	})

	t.Run("validation が名指す env の root が無ければ、その env の経路を要求しない", func(t *testing.T) {
		t.Parallel()
		_, findings, err := checkRootCoverage(rootsWith(t, dirs...), "sandbox", rootJobs(four...))
		require.NoError(t, err)
		assert.Empty(t, messages(findings))
	})

	t.Run("2つの env の4つの root がそれぞれ plan・apply・lock の解除の job を持てば違反0件", func(t *testing.T) {
		t.Parallel()
		n, findings, err := checkRootCoverage(rootsWith(t, dirs...), "", rootJobs(four...))
		require.NoError(t, err)
		assert.Equal(t, 4, n)
		assert.Empty(t, messages(findings))
	})

	drift := "on:\n  pull_request:\n  schedule:\njobs:\n  drift:\n" + rootPerm + "    steps:\n      - run: make ci-plan-admin-identity RUNNER_MODE=host\n"
	withoutPlan := func(j map[string]string) map[string]string {
		j[deployGateFile] = strings.Replace(j[deployGateFile], "make ci-plan-admin-identity", "echo", 1)
		return j
	}

	t.Run("同じ root の plan が2つあっても違反にしない（定期 plan）", func(t *testing.T) {
		t.Parallel()
		jobs := rootJobs(four...)
		jobs["scheduled-plan.yaml"] = drift
		_, findings, err := checkRootCoverage(rootsWith(t, dirs...), "", jobs)
		require.NoError(t, err)
		assert.Empty(t, messages(findings))
	})

	t.Run("定期 plan の job も plan として数える", func(t *testing.T) {
		t.Parallel()
		jobs := withoutPlan(rootJobs(four...))
		jobs["scheduled-plan.yaml"] = drift
		_, findings, err := checkRootCoverage(rootsWith(t, dirs...), "", jobs)
		require.NoError(t, err)
		assert.Empty(t, messages(findings))
	})

	t.Run("id-token を持たない plan の job は数えない", func(t *testing.T) {
		t.Parallel()
		jobs := withoutPlan(rootJobs(four...))
		jobs["scheduled-plan.yaml"] = strings.Replace(drift, "      id-token: write\n", "", 1)
		_, findings, err := checkRootCoverage(rootsWith(t, dirs...), "", jobs)
		require.NoError(t, err)
		assert.Equal(t, "root admin-identity を Pull Request で plan する job がありません\n", messages(findings))
	})

	t.Run("id-token を持たない apply の job は数えない", func(t *testing.T) {
		t.Parallel()
		jobs := rootJobs(four...)
		jobs["apply.yaml"] = strings.Replace(jobs["apply.yaml"], "  apply-security-workload:\n"+rootPerm, "  apply-security-workload:\n    permissions:\n      contents: read\n", 1)
		_, findings, err := checkRootCoverage(rootsWith(t, dirs...), "", jobs)
		require.NoError(t, err)
		assert.Equal(t, "root security-workload を apply する job が 0 件です（1件を期待）\n", messages(findings))
	})

	for name, c := range map[string]struct{ file, job, want string }{
		"id-token を持たない unlock の job は数えない": {"unlock.yaml", "unlock-security-identity", "root security-identity の lock を外す job が 0 件です（1件を期待）\n"},
		"id-token を持たない hold の job は数えない":   {"hold.yaml", "hold-security-identity", "root security-identity の lock を残す job が 0 件です（1件を期待）\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			jobs := rootJobs(four...)
			jobs[c.file] = strings.Replace(jobs[c.file], "  "+c.job+":\n"+rootPerm, "  "+c.job+":\n    permissions:\n      contents: read\n", 1)
			_, findings, err := checkRootCoverage(rootsWith(t, dirs...), "", jobs)
			require.NoError(t, err)
			assert.Equal(t, c.want, messages(findings))
		})
	}

	t.Run("対象の apply の job と並ぶ id-token を持たない入口の job は数えない", func(t *testing.T) {
		t.Parallel()
		jobs := rootJobs(four...)
		jobs["extra.yaml"] = "on:\n  push:\njobs:\n  x:\n    steps:\n      - run: make ci-apply-admin-identity RUNNER_MODE=host\n"
		_, findings, err := checkRootCoverage(rootsWith(t, dirs...), "", jobs)
		require.NoError(t, err)
		assert.Empty(t, messages(findings))
	})

	t.Run(".terraform は root として数えない", func(t *testing.T) {
		t.Parallel()
		root := rootsWith(t, "admin/identity", "admin/identity/.terraform/modules/x")
		n, findings, err := checkRootCoverage(root, "", rootJobs("admin-identity"))
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Empty(t, messages(findings))
	})

	t.Run(".tftest.hcl だけの tests は root として数えない", func(t *testing.T) {
		t.Parallel()
		root := rootsWith(t, "admin/identity")
		require.NoError(t, os.MkdirAll(filepath.Join(root, "admin/identity/tests"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(root, "admin/identity/tests/x.tftest.hcl"), []byte("run \"x\" {}\n"), 0o600))
		n, findings, err := checkRootCoverage(root, "", rootJobs("admin-identity"))
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Empty(t, messages(findings))
	})

	t.Run("workload root の下の .terraform も root として数えない", func(t *testing.T) {
		t.Parallel()
		root := rootsWith(t, "admin/identity", "admin/.terraform")
		n, findings, err := checkRootCoverage(root, "", rootJobs("admin-identity"))
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Empty(t, messages(findings))
	})

	for name, dir := range map[string]string{
		"tests の下の *.tf は配置の外の root":     "admin/identity/tests",
		". で始まるディレクトリの *.tf は配置の外の root": "admin/.alt",
		".terraform で始まるだけの名前は除外しない":     "admin/.terraformx",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := rootsWith(t, "admin/identity", dir)
			n, findings, err := checkRootCoverage(root, "", rootJobs("admin-identity"))
			require.NoError(t, err)
			assert.Equal(t, 1, n)
			assert.Equal(t, "root "+dir+" が ADR-0604 決定5 の配置（<env>/ と <env>/identity/）の外にあります\n", messages(findings))
		})
	}

	t.Run("root を置くディレクトリの symlink は違反", func(t *testing.T) {
		t.Parallel()
		root := rootsWith(t, dirs...)
		require.NoError(t, os.Symlink(filepath.Join(root, "admin"), filepath.Join(root, "linked")))
		_, findings, err := checkRootCoverage(root, "", rootJobs(four...))
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Contains(t, findings[0].Message, "symlink")
		assert.Equal(t, filepath.Join(root, "linked"), findings[0].File)
	})

	t.Run("root が1つも無ければ対象なしで失敗する", func(t *testing.T) {
		t.Parallel()
		_, _, err := checkRootCoverage(t.TempDir(), "", rootJobs())
		require.ErrorIs(t, err, errNoTarget)
	})

	t.Run("root を置くディレクトリが無ければ失敗する", func(t *testing.T) {
		t.Parallel()
		_, _, err := checkRootCoverage(filepath.Join(t.TempDir(), "missing"), "", rootJobs())
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	for name, c := range map[string]struct {
		dirs []string
		jobs func() map[string]string
		want string
		n    int
	}{
		"配置の外の root は違反":               {append(slices.Clone(dirs), "admin/extra"), func() map[string]string { return rootJobs(four...) }, "admin/extra", 1},
		"名前が前方一致する別の root の job は数えない": {[]string{"admin/identity"}, func() map[string]string { return rootJobs("admin-identity-x") }, "root admin-identity を apply する job が 0 件", 5},
		"drift の job が無い root は違反": {dirs, func() map[string]string {
			j := rootJobs(four...)
			j["drift.yaml"] = strings.Replace(j["drift.yaml"], "make ci-drift-admin-workload", "echo", 1)
			return j
		}, "root admin-workload の drift を検出する job が 0 件です（1件を期待。ADR-0601 決定12）", 1},
		"drift の job が2つの root は違反": {dirs, func() map[string]string {
			j := rootJobs(four...)
			j["drift2.yaml"] = j["drift.yaml"]
			return j
		}, "drift を検出する job が 2 件", 4},
		"id-token を持たない drift の job は数えない": {dirs, func() map[string]string {
			j := rootJobs(four...)
			j["drift.yaml"] = strings.Replace(j["drift.yaml"], "  drift-admin-identity:\n"+rootPerm, "  drift-admin-identity:\n    permissions:\n      contents: read\n", 1)
			return j
		}, "root admin-identity の drift を検出する job が 0 件", 1},
		"apply の job が無い root は違反": {dirs, func() map[string]string {
			j := rootJobs(four...)
			j["apply.yaml"] = strings.Replace(j["apply.yaml"], "make ci-apply-security-workload", "echo", 1)
			return j
		}, "security-workload を apply する job が 0 件", 1},
		"lock の解除の job が2つの root は違反": {dirs, func() map[string]string {
			j := rootJobs(four...)
			j["unlock2.yaml"] = j["unlock.yaml"]
			return j
		}, "lock を外す job が 2 件", 4},
		"lock を残す job が無い root は違反": {dirs, func() map[string]string {
			j := rootJobs(four...)
			j["hold.yaml"] = strings.Replace(j["hold.yaml"], "make ci-hold-security-identity", "echo", 1)
			return j
		}, "root security-identity の lock を残す job が 0 件", 1},
		"lock を残す job が2つの root は違反": {dirs, func() map[string]string {
			j := rootJobs(four...)
			j["hold2.yaml"] = j["hold.yaml"]
			return j
		}, "lock を残す job が 2 件", 4},
		"plan が Pull Request で起動しない root は違反": {dirs, func() map[string]string {
			j := rootJobs(four...)
			j[deployGateFile] = strings.Replace(j[deployGateFile], "  pull_request:", "  push:", 1)
			return j
		}, "Pull Request で plan する job がありません", 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, findings, err := checkRootCoverage(rootsWith(t, c.dirs...), "", c.jobs())
			require.NoError(t, err)
			assert.Contains(t, messages(findings), c.want)
			assert.Len(t, findings, c.n, messages(findings))
		})
	}
}

func Test_checkRevertPlan(t *testing.T) {
	t.Parallel()

	rp := jobOf(t, applyWorkflow, "revert-plan")

	t.Run("needs・if:・渡す job・workflow の名前が揃えば違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkRevertPlan(rp, []string{"apply-admin-identity"}, "apply.yml", formatted))
	})

	t.Run("workflow の名前が違えば違反", func(t *testing.T) {
		t.Parallel()
		got := checkRevertPlan(rp, []string{"apply-admin-identity"}, "terraform-apply.yaml", formatted)
		require.Len(t, got, 1)
		assert.Equal(t, `APPLY_REVERT_WORKFLOW が "apply.yml" で、この workflow のファイル名 "terraform-apply.yaml" ではありません`, got[0].Message)
	})

	t.Run("apply の job が増えれば、needs・if:・渡す job のそれぞれで違反", func(t *testing.T) {
		t.Parallel()
		got := messages(checkRevertPlan(rp, []string{"apply-admin-identity", "apply-admin-workload"}, "apply.yml", formatted))
		assert.Contains(t, got, "revert-plan の needs が apply の job")
		assert.Contains(t, got, "needs.apply-admin-workload.result == 'failure'")
		assert.Contains(t, got, "APPLY_REVERT_RESULTS が渡す job")
	})
}

func Test_notifiesSuccess(t *testing.T) {
	t.Parallel()

	ns := jobOf(t, applyWorkflow, "notify-success")
	nf := jobOf(t, applyWorkflow, "notify-failure")

	t.Run("needs に置き、成功の条件を持つ job は通知する", func(t *testing.T) {
		t.Parallel()
		assert.True(t, notifiesSuccess(ns, "apply-admin-identity"))
	})

	t.Run("needs に無い job の成功は通知しない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, notifiesSuccess(ns, "apply-admin-workload"))
	})

	t.Run("needs に置いても成功の条件が無ければ通知しない", func(t *testing.T) {
		t.Parallel()
		assert.False(t, notifiesSuccess(nf, "apply-admin-identity"))
	})
}

var holdWorkflow = strings.Join([]string{
	"name: Terraform Lock Hold",
	"",
	"on:",
	"  workflow_dispatch:",
	"",
	"permissions:",
	"  contents: read",
	"",
	"concurrency:",
	"  group: terraform-apply-admin",
	"  cancel-in-progress: false",
	"",
	"jobs:",
	"  hold-infra-code-gate:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - run: make infra-code-gate RUNNER_MODE=host",
	"",
	"  hold-admin-identity:",
	"    needs: hold-infra-code-gate",
	"    if: ${{ needs.hold-infra-code-gate.result == 'success' }}",
	"    runs-on: ubuntu-24.04",
	"    environment: admin-apply-identity",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - name: Refuse stale commits",
	"        id: refuse-stale",
	staleEnv,
	staleRun,
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - run: make ci-aws-credentials CI_ENV=admin CI_ROLE=apply-identity RUNNER_MODE=host",
	"      - run: make ci-hold-admin-identity RUNNER_MODE=host",
	"",
}, "\n")

const (
	holdEntryLine     = "      - run: make ci-hold-admin-identity RUNNER_MODE=host\n"
	holdGroup         = "  group: terraform-apply-admin\n"
	holdEnv           = "    environment: admin-apply-identity\n"
	holdWfConcurrency = "concurrency:\n" + holdGroup + "  cancel-in-progress: false\n"
)

func holdWith(t *testing.T, from, to string) (workflow.Job, workflowInfo) {
	t.Helper()

	src := replaced(t, holdWorkflow, from, to)

	return jobOf(t, src, "hold-admin-identity"), infoOf(src)
}

// workloadHoldWorkflow は、holdWorkflow の lock を残す job を workload root へ向けたもの。job の id は変えない。
func workloadHoldWorkflow(t *testing.T) string {
	t.Helper()

	src := replaced(t, holdWorkflow, "make ci-hold-admin-identity", "make ci-hold-admin-workload")
	src = replaced(t, src, "CI_ROLE=apply-identity", "CI_ROLE=apply")

	return replaced(t, src, "environment: admin-apply-identity", "environment: admin-apply")
}

func Test_runHold(t *testing.T) {
	t.Parallel()

	all := func(over map[string]string) map[string]string {
		m := map[string]string{deployGateFile: planWorkflow, "apply.yml": applyWorkflow, "unlock.yaml": unlockWorkflow, "hold.yaml": holdWorkflow}
		maps.Copy(m, over)

		return m
	}

	t.Run("plan・apply・lock の解除・lock を残す job が規則を満たせば成功する", func(t *testing.T) {
		t.Parallel()

		wf, env := repoWith(t, all(nil), envDecl)
		var out bytes.Buffer
		require.NoError(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), out.String())
		assert.Contains(t, out.String(), "job 4 件")
	})

	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"group が apply と違えば違反":                     {all(map[string]string{"hold.yaml": strings.Replace(holdWorkflow, holdGroup, "  group: terraform-hold-admin-identity\n", 1)}), "apply と並んで走り、lock を奪い合います"},
		"environment が apply と違えば違反":               {all(map[string]string{"hold.yaml": strings.Replace(strings.Replace(holdWorkflow, "environment: admin-apply-identity", "environment: admin-apply", 1), "CI_ROLE=apply-identity", "CI_ROLE=apply", 1)}), "environment \"admin-apply\" が、apply の job"},
		"apply の workflow が無ければ違反":                 {map[string]string{"hold.yaml": holdWorkflow}, "ちょうど1つではありません（0 件）"},
		"同じ root の apply が2つなら違反":                  {all(map[string]string{"apply2.yml": applyWorkflow}), "（2 件）"},
		"lock を残す job の group が式なら違反":              {all(map[string]string{"hold.yaml": strings.Replace(holdWorkflow, holdGroup, "  group: ${{ github.workflow }}\n", 1)}), "lock を残す job の concurrency の group を字面で書いて"},
		"apply の group が式なら比べられないので違反":             {all(map[string]string{"apply.yml": strings.Replace(applyWorkflow, "  group: terraform-apply-admin\n", "  group: ${{ github.workflow }}\n", 1)}), "lock を残す job の group と同じことを確かめられません"},
		"lock を残す job を lock の解除の workflow に置けば違反": {all(map[string]string{"hold.yaml": "", "unlock.yaml": unlockWorkflow + strings.SplitN(holdWorkflow, "jobs:\n", 2)[1]}), "lock を残す job（hold-admin-identity）を置かないで"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files := maps.Clone(c.files)
			for k, v := range files {
				if v == "" {
					delete(files, k)
				}
			}
			wf, env := repoWith(t, files, envDecl)
			var out bytes.Buffer
			require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
			assert.Contains(t, out.String(), c.want)
		})
	}
}

func Test_checkJobHold(t *testing.T) {
	t.Parallel()

	t.Run("make ci-hold-* を持つ job は lock を残す job として検査する", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, holdWorkflow, "hold-admin-identity")
		assert.Empty(t, checkJob("h.yaml", job, planPerms, envs, infoOf(holdWorkflow)))
	})

	t.Run("workload root の lock を残す job は apply の role で通る", func(t *testing.T) {
		t.Parallel()

		src := workloadHoldWorkflow(t)
		assert.Empty(t, checkJob("h.yaml", jobOf(t, src, "hold-admin-identity"), planPerms, envs, infoOf(src)))
	})

	t.Run("apply の入口と併せ持つ job は lock を残す job として落とし、apply の job として通さない", func(t *testing.T) {
		t.Parallel()

		job, w := holdWith(t, holdEntryLine, holdEntryLine+"      - run: make ci-apply-admin-identity RUNNER_MODE=host\n")
		got := messages(checkJob("h.yaml", job, planPerms, envs, w))
		assert.Contains(t, got, "他の CI の入口も走らせず")
	})

	t.Run("lock の解除の入口と併せ持つ job は lock の解除の job として落とす", func(t *testing.T) {
		t.Parallel()

		job, w := holdWith(t, holdEntryLine, holdEntryLine+"      - run: make ci-unlock-admin-identity RUNNER_MODE=host\n")
		assert.Contains(t, messages(checkJob("h.yaml", job, planPerms, envs, w)), "make ci-unlock-* だけを走らせてください")
	})

	for name, c := range map[string]struct{ role, env, want string }{
		"plan の role の lock を残す job は plan の規則へ逃がさず違反": {"plan", "admin-plan", "apply-identity の role を取ってください（plan）"},
		"unlock-identity の role の lock を残す job は違反":    {"unlock-identity", "admin-unlock-identity", "apply-identity の role を取ってください（unlock-identity）"},
		"identity root で apply の role は違反":             {"apply", "admin-apply", "apply-identity の role を取ってください（apply）"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			src := replaced(t, replaced(t, holdWorkflow, "CI_ROLE=apply-identity", "CI_ROLE="+c.role), "environment: admin-apply-identity", "environment: "+c.env)
			got := messages(checkJob("h.yaml", jobOf(t, src, "hold-admin-identity"), planPerms, envs, infoOf(src)))
			assert.Contains(t, got, c.want)
			assert.NotContains(t, got, "refuse-untrusted", "plan の規則で見ない")
		})
	}
}

func Test_isHold(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		job  workflow.Job
		want bool
	}{
		"make ci-hold-* を走らせる job":          {jobOf(t, holdWorkflow, "hold-admin-identity"), true},
		"apply の job":                       {jobOf(t, applyWorkflow, "apply-admin-identity"), false},
		"lock の解除の job":                     {jobOf(t, unlockWorkflow, "unlock-admin-identity"), false},
		"コメントと name: の make ci-hold- は数えない": {workflow.Job{Lines: lines("      # make ci-hold-admin-identity", "      - name: make ci-hold-admin-identity")}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, isHold(c.job))
		})
	}
}

func Test_checkHold(t *testing.T) {
	t.Parallel()

	t.Run("規則を満たせば違反0件", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, holdWorkflow, "hold-admin-identity")
		assert.Empty(t, checkHold(job, credOf(job), infoOf(holdWorkflow), formatted))
	})

	t.Run("refuse-stale の env: を検査する", func(t *testing.T) {
		t.Parallel()

		job := jobOf(t, replaced(t, holdWorkflow, "REF: ${{ github.ref_name }}", "REF: other"), "hold-admin-identity")
		assert.Contains(t, messages(checkHold(job, credOf(job), infoOf(holdWorkflow), formatted)), "env: に `REF: ${{ github.ref_name }}` をちょうど1つ")
	})

	t.Run("同じ workflow に lock を残す job が2つ並んでも互いを違反に数えない", func(t *testing.T) {
		t.Parallel()

		src := holdWorkflow + "  hold-admin-workload:\n    steps:\n      - run: make ci-hold-admin-workload RUNNER_MODE=host\n"
		job := jobOf(t, src, "hold-admin-identity")
		assert.Empty(t, checkHold(job, credOf(job), infoOf(src), formatted))
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"push の起動は違反":                     {"  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n    branches: [admin]\n", "workflow_dispatch だけ"},
		"workflow_dispatch が無ければ違反":       {"  workflow_dispatch:\n", "  push:\n", "workflow_dispatch だけ"},
		"起動条件を読めなければ違反":                   {"on:\n  workflow_dispatch:\n", "", "workflow_dispatch だけ"},
		"inputs は違反":                      {"  workflow_dispatch:\n", "  workflow_dispatch:\n    inputs:\n      ref:\n        type: string\n", "inputs を置かないで"},
		"フロー形式の起動条件は違反":                   {"  workflow_dispatch:\n", "  workflow_dispatch: {inputs: {ref: {}}}\n", "フロー形式で書かないで"},
		"concurrency が無ければ違反":             {holdWfConcurrency, "", "cancel-in-progress: false の concurrency"},
		"実行中を取り消す concurrency は違反":        {"  cancel-in-progress: false\n", "  cancel-in-progress: true\n", "cancel-in-progress: false の concurrency"},
		"refuse-stale が無ければ違反":            {"        id: refuse-stale\n", "", "refuse-stale の step"},
		"同じ workflow の apply の job は違反":   {"jobs:\n", "jobs:\n  apply:\n    steps:\n      - run: make ci-apply-admin-identity RUNNER_MODE=host\n", "ほかの CI の入口を持つ job（apply）を置かないで"},
		"同じ workflow の plan の job は違反":    {"jobs:\n", "jobs:\n  plan:\n    steps:\n      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "ほかの CI の入口を持つ job（plan）を置かないで"},
		"同じ workflow の lock の解除の job は違反": {"jobs:\n", "jobs:\n  unlock:\n    steps:\n      - run: make ci-unlock-admin-identity RUNNER_MODE=host\n", "ほかの CI の入口を持つ job（unlock）を置かないで"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			job, w := holdWith(t, c.from, c.to)
			assert.Contains(t, messages(checkHold(job, credOf(job), w, formatted)), c.want)
		})
	}
}

func Test_checkHoldEntry(t *testing.T) {
	t.Parallel()

	t.Run("make ci-hold-* を1回だけ走らせれば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkHoldEntry(jobOf(t, holdWorkflow, "hold-admin-identity"), formatted))
	})

	t.Run("terraform を入れる行と name: とコメントは数えない", func(t *testing.T) {
		t.Parallel()

		job := workflow.Job{Number: 1, Lines: lines(
			"          tools: aqua:hashicorp/terraform aqua:aws/aws-cli go",
			"      - name: make ci-apply-admin-identity terraform",
			"      # terraform apply",
			"      - run: make ci-hold-admin-identity RUNNER_MODE=host",
		)}
		assert.Empty(t, checkHoldEntry(job, formatted))
	})

	for name, c := range map[string]struct {
		lines []string
		want  string
	}{
		"入口が無ければ違反":                 {[]string{"      - run: echo"}, "1回だけ走らせてください（0 回）"},
		"入口が2回なら違反":                 {[]string{"      - run: make ci-hold-admin-identity RUNNER_MODE=host", "      - run: make ci-hold-admin-identity RUNNER_MODE=host"}, "1回だけ走らせてください（2 回）"},
		"terraform を直に走らせれば違反":      {[]string{"      - run: make ci-hold-admin-identity RUNNER_MODE=host", "      - run: terraform plan"}, "terraform を直に走らせず"},
		"apply の入口を併せ持てば違反":         {[]string{"      - run: make ci-hold-admin-identity ci-apply-admin-identity RUNNER_MODE=host"}, "他の CI の入口も走らせず"},
		"plan の入口を併せ持てば違反":          {[]string{"      - run: make ci-hold-admin-identity RUNNER_MODE=host", "      - run: make ci-plan-admin-identity RUNNER_MODE=host"}, "他の CI の入口も走らせず"},
		"lock の解除の入口を併せ持てば違反":       {[]string{"      - run: make ci-hold-admin-identity RUNNER_MODE=host", "      - run: make ci-unlock-admin-identity RUNNER_MODE=host"}, "他の CI の入口も走らせず"},
		"make の tf- の入口は terraform": {[]string{"      - run: make ci-hold-admin-identity RUNNER_MODE=host", "      - run: make tf-plan"}, "terraform を直に走らせず"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Contains(t, messages(checkHoldEntry(workflow.Job{Number: 1, Lines: lines(c.lines...)}, formatted)), c.want)
		})
	}
}

func holdRecord(file, root, group, kind, env string) groupRecord {
	return groupRecord{file: file, job: workflow.Job{ID: "j", Number: 1}, root: root, group: group, kind: kind, environment: env}
}

func Test_checkHoldPairing(t *testing.T) {
	t.Parallel()

	const (
		root = "admin-identity"
		env  = "admin-apply-identity"
	)

	t.Run("違反は lock を残す job の行に、job の id を添えて出す", func(t *testing.T) {
		t.Parallel()

		got := checkHoldPairing([]groupRecord{holdRecord("a", root, "g", cientry.Apply, env), holdRecord("h", root, "x", cientry.Hold, env)})
		require.Len(t, got, 1)
		assert.Equal(t, "h", got[0].File)
		assert.Equal(t, 1, got[0].Line)
		assert.True(t, strings.HasPrefix(got[0].Message, "job j: "), got[0].Message)
	})

	for name, c := range map[string]struct {
		records []groupRecord
		want    int
	}{
		"group と environment が同じなら違反0件": {[]groupRecord{holdRecord("a", root, "g", cientry.Apply, env), holdRecord("h", root, "g", cientry.Hold, env)}, 0},
		"lock を残す job が無ければ違反0件":        {[]groupRecord{holdRecord("a", root, "g", cientry.Apply, env)}, 0},
		"記録が無ければ違反0件":                   {nil, 0},
		"lock を残す job ごとに1件出す":          {[]groupRecord{holdRecord("a", root, "g", cientry.Apply, env), holdRecord("h", root, "x", cientry.Hold, env), holdRecord("i", root, "y", cientry.Hold, env)}, 2},
		"lock の解除の job は照合しない":          {[]groupRecord{holdRecord("u", root, "x", cientry.Unlock, "admin-unlock-identity")}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Len(t, checkHoldPairing(c.records), c.want)
		})
	}
}

func Test_holdProblem(t *testing.T) {
	t.Parallel()

	const (
		root = "admin-identity"
		env  = "admin-apply-identity"
	)
	h := holdRecord("h", root, "g", cientry.Hold, env)

	for name, c := range map[string]struct {
		records []groupRecord
		want    string
	}{
		"group と environment が同じなら空":    {[]groupRecord{holdRecord("a", root, "g", cientry.Apply, env)}, ""},
		"group が違えば違反":                  {[]groupRecord{holdRecord("a", root, "x", cientry.Apply, env)}, `group "g" が、apply の job j（a）の group "x" と違います`},
		"environment が違えば違反":            {[]groupRecord{holdRecord("a", root, "g", cientry.Apply, "admin-apply")}, `environment "admin-apply-identity" が、apply の job j（a）の environment "admin-apply" と違います`},
		"apply の environment が読めなければ違反": {[]groupRecord{holdRecord("a", root, "g", cientry.Apply, "")}, `environment "admin-apply-identity" が、apply の job j（a）の environment "" と違います`},
		"apply の job が無ければ違反":           {nil, "make ci-apply-admin-identity を走らせる apply の job が、ちょうど1つではありません（0 件）"},
		"別の root の apply は数えない":         {[]groupRecord{holdRecord("a", "admin-workload", "g", cientry.Apply, env)}, "（0 件）"},
		"lock の解除の job は相手に数えない":        {[]groupRecord{holdRecord("u", root, "g", cientry.Unlock, env)}, "（0 件）"},
		"lock を残す job は相手に数えない":         {[]groupRecord{holdRecord("i", root, "g", cientry.Hold, env)}, "（0 件）"},
		"apply の job が2つなら違反":           {[]groupRecord{holdRecord("a", root, "g", cientry.Apply, env), holdRecord("b", root, "g", cientry.Apply, env)}, "（2 件）"},
		"apply の group が式なら違反":          {[]groupRecord{holdRecord("a", root, "${{ github.workflow }}", cientry.Apply, env)}, "apply の job j（a）の concurrency の group を字面で読めません"},
		"apply の group を読めなければ違反":       {[]groupRecord{holdRecord("a", root, "", cientry.Apply, env)}, "字面で読めません"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := holdProblem(h, c.records)
			if c.want == "" {
				assert.Empty(t, got)

				return
			}
			assert.Contains(t, got, c.want)
		})
	}

	t.Run("lock を残す job と apply の job の environment がどちらも読めなければ違反", func(t *testing.T) {
		t.Parallel()

		got := holdProblem(holdRecord("h", root, "g", cientry.Hold, ""), []groupRecord{holdRecord("a", root, "g", cientry.Apply, "")})
		assert.Contains(t, got, `environment "" が、apply の job j（a）の environment "" と違います`)
	})

	for name, group := range map[string]string{"式の group は違反": "${{ github.workflow }}", "group が無ければ違反": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := holdProblem(holdRecord("h", root, group, cientry.Hold, env), []groupRecord{holdRecord("a", root, group, cientry.Apply, env)})
			assert.Contains(t, got, "lock を残す job の concurrency の group を字面で書いて")
		})
	}
}

func Test_planTriggerAllowed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		file string
		keys []string
		want bool
	}{
		{"workflow_call だけなら、どのファイルでも許す", "terraform-plan.yaml", []string{"workflow_call"}, true},
		{"deploy-gate.yaml の pull_request だけを許す", ".github/workflows/deploy-gate.yaml", []string{"pull_request"}, true},
		{"deploy-gate.yaml の外の pull_request は拒む", ".github/workflows/terraform-gates.yaml", []string{"pull_request"}, false},
		{"deploy-gate.yaml でも push を足せば拒む", "deploy-gate.yaml", []string{"pull_request", "push"}, false},
		{"workflow_call にほかの起動を足せば拒む", "terraform-plan.yaml", []string{"push", "workflow_call"}, false},
		{"起動が無ければ拒む", "deploy-gate.yaml", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, planTriggerAllowed(c.file, c.keys))
		})
	}
}

// callerWorkflow は、id-token: write を渡して reusable workflow を呼ぶ job を持つ workflow。
var callerWorkflow = strings.Join([]string{
	"name: PR Gate",
	"",
	"on:",
	"  pull_request:",
	"",
	"permissions:",
	"  contents: read",
	"",
	"jobs:",
	"  call-plan:",
	"    uses: ./.github/workflows/plan.yaml",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"",
}, "\n")

func Test_reusableCall(t *testing.T) {
	t.Parallel()

	t.Run("job の直下の uses: の値と行を返す", func(t *testing.T) {
		t.Parallel()

		callee, at, ok := reusableCall(jobOf(t, callerWorkflow, "call-plan"))
		require.True(t, ok)
		assert.Equal(t, "./.github/workflows/plan.yaml", callee)
		assert.Equal(t, 11, at)
	})

	t.Run("引用符を外す", func(t *testing.T) {
		t.Parallel()

		callee, _, ok := reusableCall(jobOf(t, replaced(t, callerWorkflow, "uses: ./.github/workflows/plan.yaml", "uses: \"./.github/workflows/plan.yaml\""), "call-plan"))
		require.True(t, ok)
		assert.Equal(t, "./.github/workflows/plan.yaml", callee)
	})

	t.Run("step の uses: は reusable workflow の呼び出しではない", func(t *testing.T) {
		t.Parallel()

		_, _, ok := reusableCall(jobOf(t, planWorkflow, "plan-admin-identity"))
		assert.False(t, ok)
	})
}

func Test_checkCaller(t *testing.T) {
	t.Parallel()

	info := func(t *testing.T, src string) workflowInfo {
		t.Helper()
		split := workflow.SplitJobs(src)
		on, onLine := triggers(split.Preamble)
		return workflowInfo{file: "c.yaml", on: on, onLine: onLine, preamble: split.Preamble, jobs: split.Jobs}
	}
	check := func(t *testing.T, src string, perms []string) []lintreport.Finding {
		t.Helper()
		return checkCaller("c.yaml", jobOf(t, src, "call-plan"), perms, info(t, src))
	}

	t.Run("pull_request だけで起動する workflow から、このリポジトリの workflow を contents: read と id-token: write で呼べば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(t, callerWorkflow, planPerms))
	})

	t.Run("types を持つ pull_request も pull_request だけの起動とする", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, check(t, replaced(t, callerWorkflow, "  pull_request:\n", "  pull_request:\n    types: [opened, synchronize]\n"), planPerms))
	})

	t.Run("ほかのリポジトリの workflow を呼べば違反", func(t *testing.T) {
		t.Parallel()

		f := check(t, replaced(t, callerWorkflow, "uses: ./.github/workflows/plan.yaml", "uses: other/repo/.github/workflows/plan.yaml@main"), planPerms)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "このリポジトリの ./.github/workflows/ の下のもの")
		assert.Equal(t, 11, f[0].Line)
	})

	t.Run("ほかの書き込みの権限を持てば違反", func(t *testing.T) {
		t.Parallel()

		f := check(t, callerWorkflow, append(slices.Clone(planPerms), "pull-requests: write"))
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "（pull-requests: write）")
	})

	for name, on := range map[string]string{
		"push で起動する":                "  push:\n",
		"pull_request に push を足す":   "  pull_request:\n  push:\n",
		"pull_request_target で起動する": "  pull_request_target:\n",
		"workflow_dispatch で起動する":   "  workflow_dispatch:\n",
	} {
		t.Run("caller の workflow が"+name+"なら違反", func(t *testing.T) {
			t.Parallel()

			src := replaced(t, callerWorkflow, "  pull_request:\n", on)
			f := check(t, src, planPerms)
			require.Len(t, f, 1, messages(f))
			assert.Contains(t, f[0].Message, "起動は pull_request だけにしてください")
			assert.Equal(t, 3, f[0].Line)
		})
	}

	t.Run("caller の workflow に起動が無ければ違反", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, callerWorkflow, "on:\n  pull_request:\n", "")
		f := check(t, src, planPerms)
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "起動は pull_request だけにしてください")
	})

	for name, c := range map[string]struct {
		add  string
		want string
	}{
		"with: を持つ":            {"    with:\n      env: admin\n", "with: を置かないでください"},
		"secrets: inherit を持つ": {"    secrets: inherit\n", "1つずつ渡す mapping にしてください（inherit）"},
		"引用符のキーの with: を持つ":    {"    \"with\":\n      env: admin\n", "with: を置かないでください"},
	} {
		t.Run("job が"+name+"なら違反", func(t *testing.T) {
			t.Parallel()

			src := replaced(t, callerWorkflow, "    uses: ./.github/workflows/plan.yaml\n", "    uses: ./.github/workflows/plan.yaml\n"+c.add)
			f := check(t, src, planPerms)
			require.Len(t, f, 1, messages(f))
			assert.Contains(t, f[0].Message, "job call-plan: ")
			assert.Contains(t, f[0].Message, c.want)
			assert.Equal(t, 12, f[0].Line)
		})
	}

	t.Run("job が secret を同じ名前で名指して渡すなら違反0件", func(t *testing.T) {
		t.Parallel()

		src := replaced(t, callerWorkflow, "    uses: ./.github/workflows/plan.yaml\n", "    uses: ./.github/workflows/plan.yaml\n    secrets:\n      TOKEN: ${{ secrets.TOKEN }}\n")
		f := check(t, src, planPerms)
		assert.Empty(t, f, messages(f))
	})
}

func Test_callerSecretFindings(t *testing.T) {
	t.Parallel()

	job := func(t *testing.T, body string) workflow.Job {
		t.Helper()
		jobs := workflow.SplitJobs("jobs:\n  call:\n    uses: ./.github/workflows/p.yaml\n" + body).Jobs
		require.Len(t, jobs, 1)
		return jobs[0]
	}

	for name, body := range map[string]string{
		"secrets: が無い": "",
		"同じ名前で1つ渡す":    "    secrets:\n      A: ${{ secrets.A }}\n",
		"同じ名前で2つ渡す":    "    secrets:\n      A: ${{ secrets.A }}\n      B_2: ${{ secrets.B_2 }}\n",
	} {
		t.Run(name+"なら違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, callerSecretFindings("p.yaml", job(t, body)))
		})
	}

	for name, c := range map[string]struct {
		body string
		line int
		want string
	}{
		"inherit":        {"    secrets: inherit\n", 4, "（inherit）"},
		"flow の mapping": {"    secrets: {A: x}\n", 4, "（{A: x}）"},
		"別の名前の secret":   {"    secrets:\n      A: ${{ secrets.B }}\n", 5, "（A: ${{ secrets.B }}）"},
		"式を足した値":         {"    secrets:\n      A: ${{ secrets.A || 'x' }}\n", 5, "secrets.A || 'x'"},
		"渡す secret が無い":  {"    secrets:\n", 4, "渡す secret がありません"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := callerSecretFindings("p.yaml", job(t, c.body))
			require.Len(t, got, 1)
			assert.Equal(t, "p.yaml", got[0].File)
			assert.Equal(t, c.line, got[0].Line)
			assert.Contains(t, got[0].Message, c.want)
		})
	}
}

func Test_checkCallees(t *testing.T) {
	t.Parallel()

	const dir = ".github/workflows"
	callee := func(on string) string {
		return strings.Replace(planWorkflow, "on:\n  pull_request:\n", on, 1)
	}

	t.Run("呼び出し先が workflow_call だけで起動すれば違反0件", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkCallees(dir, map[string]string{
			filepath.Join(dir, "gate.yaml"): callerWorkflow,
			filepath.Join(dir, "plan.yaml"): callee("on:\n  workflow_call:\n"),
		}))
	})

	t.Run("呼び出し先がほかの起動を持てば違反", func(t *testing.T) {
		t.Parallel()

		f := checkCallees(dir, map[string]string{
			filepath.Join(dir, "gate.yaml"): callerWorkflow,
			filepath.Join(dir, "plan.yaml"): callee("on:\n  workflow_call:\n  push:\n"),
		})
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "workflow_call だけにしてください（push, workflow_call）")
		assert.Equal(t, filepath.Join(dir, "gate.yaml"), f[0].File)
	})

	t.Run("呼び出し先が無ければ違反", func(t *testing.T) {
		t.Parallel()

		f := checkCallees(dir, map[string]string{filepath.Join(dir, "gate.yaml"): callerWorkflow})
		require.Len(t, f, 1, messages(f))
		assert.Contains(t, f[0].Message, "呼び出し先 ./.github/workflows/plan.yaml が")
	})

	t.Run("id-token を渡さない呼び出しは見ない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, checkCallees(dir, map[string]string{
			filepath.Join(dir, "gate.yaml"): replaced(t, callerWorkflow, "      id-token: write\n", ""),
			filepath.Join(dir, "plan.yaml"): callee("on:\n  push:\n"),
		}))
	})
}

// driftWorkflow は、admin の identity root の drift を検出する workflow。terraform-drift.yaml の形（bullfrog の step を除く）。
var driftWorkflow = strings.Join([]string{
	"name: Terraform Drift",
	"",
	"on:",
	"  schedule:",
	"    - cron: '23 4 * * *'",
	"  workflow_dispatch:",
	"",
	"permissions:",
	"  contents: read",
	"",
	"concurrency:",
	"  group: terraform-drift",
	"  cancel-in-progress: false",
	"",
	"jobs:",
	"  drift-target-admin:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    outputs:",
	"      sha: ${{ steps.target.outputs.sha }}",
	"      promoted-admin-identity: ${{ steps.target.outputs.promoted-admin-identity }}",
	"    steps:",
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - id: target",
	"        run: make ci-target-drift CI_ENV=admin RUNNER_MODE=host",
	"",
	"  drift-infra-code-gate-admin:",
	"    needs: drift-target-admin",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          ref: ${{ needs.drift-target-admin.outputs.sha }}",
	"          persist-credentials: false",
	"      - run: make -k infra-code-gate RUNNER_MODE=host",
	"",
	"  drift-admin-identity:",
	"    needs: [drift-target-admin, drift-infra-code-gate-admin]",
	"    if: ${{ needs.drift-target-admin.result == 'success' && needs.drift-infra-code-gate-admin.result == 'success' && needs.drift-target-admin.outputs.promoted-admin-identity == 'true' }}",
	"    runs-on: ubuntu-24.04",
	"    environment: admin-plan",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - name: Refuse runs outside the default branch",
	"        id: refuse-off-default",
	offDefaultEnv,
	offDefaultRun,
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          ref: ${{ needs.drift-target-admin.outputs.sha }}",
	"          persist-credentials: false",
	"      - run: make ci-aws-credentials CI_ENV=admin CI_ROLE=plan RUNNER_MODE=host",
	"      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host",
	"      - id: drift",
	"        run: make ci-drift-admin-identity RUNNER_MODE=host",
	"",
	"  report:",
	"    needs: [drift-target-admin, drift-infra-code-gate-admin, drift-admin-identity]",
	"    if: ${{ !cancelled() }}",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"      issues: write",
	"    steps:",
	"      - id: report",
	"        run: make ci-report-drift RUNNER_MODE=host",
	"",
	"  notify-drift:",
	"    needs: report",
	"    if: ${{ needs.report.result == 'success' && needs.report.outputs.notify == 'drift' }}",
	"    uses: ./.github/workflows/notify.yaml",
	"",
	"  mark-report:",
	"    needs: [report, notify-drift]",
	"    if: ${{ needs.report.result == 'success' && needs.notify-drift.result == 'success' && needs.report.outputs.mark-state != '' }}",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"      issues: write",
	"    steps:",
	"      - uses: ./.github/actions/upsert-report-issue",
	"",
	"  notify-failure:",
	"    needs: report",
	"    if: ${{ always() && (needs.report.result != 'success' || needs.report.outputs.notify == 'failure') }}",
	"    uses: ./.github/workflows/notify.yaml",
	"",
}, "\n")

func driftInfo(t *testing.T, src string) (workflow.Job, workflowInfo) {
	t.Helper()
	return jobOf(t, src, "drift-admin-identity"), infoOf(src)
}

func Test_isDrift(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		line string
		want bool
	}{
		"drift の入口":            {"      - run: make ci-drift-admin-identity RUNNER_MODE=host", true},
		"drift の木の job のターゲット": {"      - run: make ci-target-drift CI_ENV=admin RUNNER_MODE=host", false},
		"drift の報告のターゲット":      {"      - run: make ci-report-drift RUNNER_MODE=host", false},
		"plan の入口":             {"      - run: make ci-plan-admin-identity RUNNER_MODE=host", false},
		"コメントの drift の入口":      {"      # make ci-drift-admin-identity", false},
		"name: の drift の入口":    {"      - name: make ci-drift-admin-identity", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, isDrift(workflow.Job{Lines: lines(c.line)}))
		})
	}
}

func Test_checkDrift(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("規則を満たす drift の workflow は違反0件で、drift の job を対象に数える", func(t *testing.T) {
			t.Parallel()
			n, f := check("d.yaml", driftWorkflow, envs)
			assert.Equal(t, 1, n)
			assert.Empty(t, messages(f))
		})

		t.Run("drift の job は drift の規則で見る", func(t *testing.T) {
			t.Parallel()
			j, _ := driftInfo(t, driftWorkflow)
			assert.Equal(t, cientry.Drift, jobKind(j, "plan"))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ from, to, want string }{
			"pull_request でも起動する":    {"  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", "起動は schedule と workflow_dispatch だけ"},
			"push でも起動する":            {"  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n", "起動は schedule と workflow_dispatch だけ"},
			"schedule が無い":           {"  schedule:\n    - cron: '23 4 * * *'\n", "", "drift の job を持つ workflow に、1日1回の schedule を置いて"},
			"schedule が週1回":          {"'23 4 * * *'", "'23 4 * * 1'", "drift の workflow の schedule は、`- cron: '<分> <時> * * *'`（1日1回）だけ"},
			"手動の起動が inputs を取る":      {"  workflow_dispatch:\n", "  workflow_dispatch:\n    inputs:\n      ref:\n", "workflow_dispatch に inputs を置かないで"},
			"concurrency が無い":        {"concurrency:\n  group: terraform-drift\n  cancel-in-progress: false\n", "", "cancel-in-progress: false の concurrency"},
			"concurrency が実行中を取り消す":  {"  cancel-in-progress: false\n", "  cancel-in-progress: true\n", "cancel-in-progress: false の concurrency"},
			"group が式":               {"  group: terraform-drift\n", "  group: ${{ github.workflow }}\n", "group を字面で書いて"},
			"拒否の step が無い":           {"        id: refuse-off-default\n", "        id: refuse\n", "id が refuse-off-default の step"},
			"拒否の step が skip できる":    {"        id: refuse-off-default\n", "        id: refuse-off-default\n        if: false\n", "step refuse-off-default に if: と continue-on-error: を置かないで"},
			"拒否の確認が無い":               {"      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n", "", "drift の job に make ci-assume-denied を1回だけ"},
			"拒否の確認が入口より後":            {"      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n      - id: drift\n        run: make ci-drift-admin-identity RUNNER_MODE=host\n", "      - id: drift\n        run: make ci-drift-admin-identity RUNNER_MODE=host\n      - run: make ci-assume-denied CI_ENV=admin RUNNER_MODE=host\n", "drift の入口より前"},
			"plan の入口も走らせる":          {"        run: make ci-drift-admin-identity RUNNER_MODE=host\n", "        run: make ci-drift-admin-identity RUNNER_MODE=host\n      - run: make ci-plan-admin-identity RUNNER_MODE=host\n", "drift の job は terraform を make ci-drift-* でだけ"},
			"apply の role を取る":       {"CI_ROLE=plan", "CI_ROLE=apply", "drift の job は plan の role を取って"},
			"job の id が入口と違う":        {"  drift-admin-identity:\n", "  drift-identity:\n", "id を drift-admin-identity にして"},
			"拒否の step の本文を true にする": {offDefaultRun, "        run: |\n          true", "step refuse-off-default は、case"},
			"拒否の step の REF を別の値にする": {"REF: ${{ github.ref }}", "REF: refs/heads/admin", "`REF: ${{ github.ref }}` をちょうど1つ"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				src := replaced(t, driftWorkflow, c.from, c.to)
				_, f := check("d.yaml", src, envs)
				assert.Contains(t, messages(f), c.want)
			})
		}
	})
}

func Test_checkDriftTree(t *testing.T) {
	t.Parallel()

	tree := func(t *testing.T, src string) string {
		t.Helper()
		j, w := driftInfo(t, src)
		return messages(checkDriftTree(j, "admin", "admin-identity", w.jobs, formatted))
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("木の job と検出の job を待ち、同じ commit を checkout すれば違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, tree(t, driftWorkflow))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ from, to, want string }{
			"needs に検出の job が無い":     {"    needs: [drift-target-admin, drift-infra-code-gate-admin]\n", "    needs: [drift-target-admin]\n", "needs は drift-target-admin と drift-infra-code-gate-admin だけ"},
			"needs に余計な job がある":     {"    needs: [drift-target-admin, drift-infra-code-gate-admin]\n", "    needs: [drift-target-admin, drift-infra-code-gate-admin, report]\n", "needs は drift-target-admin と drift-infra-code-gate-admin だけ"},
			"木の job が無い":             {"      - id: target\n        run: make ci-target-drift CI_ENV=admin RUNNER_MODE=host\n", "      - run: echo\n", "make ci-target-drift CI_ENV=admin を走らせる job drift-target-admin を置いて"},
			"木の job の env が違う":       {"ci-target-drift CI_ENV=admin", "ci-target-drift CI_ENV=security", "CI_ENV=security が、drift の job の env admin と違います"},
			"検出の job が無い":            {"      - run: make -k infra-code-gate RUNNER_MODE=host\n", "      - run: echo\n", "検出の job drift-infra-code-gate-admin を置いて"},
			"検出の job が木の job を待たない":  {"  drift-infra-code-gate-admin:\n    needs: drift-target-admin\n", "  drift-infra-code-gate-admin:\n", "needs を drift-target-admin だけに"},
			"if: が昇格の済みを見ない":         {" && needs.drift-target-admin.outputs.promoted-admin-identity == 'true' }}", " }}", "needs.drift-target-admin.outputs.promoted-admin-identity == 'true' を含めて"},
			"if: が別の root の昇格の済みを見る": {"outputs.promoted-admin-identity == 'true'", "outputs.promoted-admin-workload == 'true'", "promoted-admin-identity == 'true' を含めて"},
			"if: が env 単位の昇格の済みを見る":  {"outputs.promoted-admin-identity == 'true'", "outputs.promoted == 'true'", "promoted-admin-identity == 'true' を含めて"},
			"if: が always() で失敗を越える": {"'true' }}\n    runs-on: ubuntu-24.04\n    environment", "'true' || always() }}\n    runs-on: ubuntu-24.04\n    environment", "status の関数・|| ・! を置かないで"},
			"if: が cancelled() を足す":  {"    if: ${{ needs.drift-target-admin.result", "    if: ${{ !cancelled() && needs.drift-target-admin.result", "status の関数・|| ・! を置かないで"},
			"if: が否定で失敗を越える":         {"    if: ${{ needs.drift-target-admin.result", "    if: ${{ !(needs.drift-infra-code-gate-admin.result == 'failure') && needs.drift-target-admin.result", "status の関数・|| ・! を置かないで"},
			"if: が failure() を足す":    {"    if: ${{ needs.drift-target-admin.result", "    if: ${{ failure() && needs.drift-target-admin.result", "status の関数・|| ・! を置かないで"},
			"if: が木の job の成功を見ない":    {"needs.drift-target-admin.result == 'success' && needs.drift-infra-code-gate-admin", "needs.drift-infra-code-gate-admin", "needs.drift-target-admin.result == 'success' を含めて"},
			"if: が検出の job の成功を見ない":   {"needs.drift-infra-code-gate-admin.result == 'success' && needs.drift-target-admin.outputs", "needs.drift-target-admin.outputs", "needs.drift-infra-code-gate-admin.result == 'success' を含めて"},
			"if: が検出の job の失敗を待つ":    {"needs.drift-infra-code-gate-admin.result == 'success'", "needs.drift-infra-code-gate-admin.result != 'success'", "needs.drift-infra-code-gate-admin.result == 'success' を含めて"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				assert.Contains(t, tree(t, replaced(t, driftWorkflow, c.from, c.to)), c.want)
			})
		}

		t.Run("drift の job の checkout がデフォルトブランチなら違反", func(t *testing.T) {
			t.Parallel()
			src := driftWorkflow
			i := strings.Index(src, "  drift-admin-identity:\n")
			src = src[:i] + strings.Replace(src[i:], "          ref: ${{ needs.drift-target-admin.outputs.sha }}\n", "", 1)
			assert.Contains(t, tree(t, src), "job drift-admin-identity の actions/checkout に ref: ${{ needs.drift-target-admin.outputs.sha }} を置いて")
		})

		t.Run("検出の job の checkout が別の job の出力なら違反", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, driftWorkflow, "    steps:\n      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          ref: ${{ needs.drift-target-admin.outputs.sha }}\n          persist-credentials: false\n      - run: make -k",
				"    steps:\n      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          ref: ${{ needs.other.outputs.sha }}\n          persist-credentials: false\n      - run: make -k")
			assert.Contains(t, tree(t, src), "job drift-infra-code-gate-admin の actions/checkout に ref:")
		})

		t.Run("if: が無ければ違反", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, driftWorkflow, "    if: ${{ needs.drift-target-admin.result == 'success' && needs.drift-infra-code-gate-admin.result == 'success' && needs.drift-target-admin.outputs.promoted-admin-identity == 'true' }}\n", "")
			got := tree(t, src)
			assert.Contains(t, got, "outputs.promoted-admin-identity == 'true' を含めて")
			assert.Contains(t, got, "needs.drift-target-admin.result == 'success' を含めて")
		})
	})
}

func Test_checkCheckoutRef(t *testing.T) {
	t.Parallel()

	job := func(body string) workflow.Job {
		return workflow.SplitJobs("jobs:\n  j:\n    steps:\n" + body).Jobs[0]
	}
	const checkout = "      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n"

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("すべての checkout が木の job の commit を指せば違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkCheckoutRef(job(checkout+"          ref: ${{ needs.t.outputs.sha }}\n"), "t", formatted))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ body, want string }{
			"checkout が無い":      {"      - run: echo\n", "ref: ${{ needs.t.outputs.sha }} の actions/checkout を置いて"},
			"ref が無い":           {checkout + "          persist-credentials: false\n", "actions/checkout に ref:"},
			"ref が別の job":       {checkout + "          ref: ${{ needs.u.outputs.sha }}\n", "actions/checkout に ref:"},
			"ref が別の出力":         {checkout + "          ref: ${{ needs.t.outputs.promoted }}\n", "actions/checkout に ref:"},
			"2つ目の checkout が既定": {checkout + "          ref: ${{ needs.t.outputs.sha }}\n" + checkout + "          path: x\n", "actions/checkout に ref:"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				assert.Contains(t, messages(checkCheckoutRef(job(c.body), "t", formatted)), c.want)
			})
		}
	})
}

func Test_checkDriftIsolation(t *testing.T) {
	t.Parallel()

	rec := func(kind, group string) groupRecord {
		return groupRecord{file: kind + ".yaml", job: workflow.Job{ID: kind, Number: 1}, root: "admin-identity", group: group, kind: kind}
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("drift の group が apply・lock の解除・lock を残す job の group と違えば違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkDriftIsolation([]groupRecord{rec(cientry.Drift, "d"), rec(cientry.Apply, "a"), rec(cientry.Unlock, "u"), rec(cientry.Hold, "a")}))
		})

		t.Run("drift の job どうしは同じ group でよい", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkDriftIsolation([]groupRecord{rec(cientry.Drift, "d"), rec(cientry.Drift, "d")}))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for _, kind := range []string{cientry.Apply, cientry.Unlock, cientry.Hold} {
			t.Run(kind+" の job と同じ group なら違反", func(t *testing.T) {
				t.Parallel()
				got := checkDriftIsolation([]groupRecord{rec(cientry.Drift, "g"), rec(kind, "g")})
				require.Len(t, got, 1)
				assert.Contains(t, got[0].Message, "job drift: concurrency の group \"g\" が、job "+kind)
			})
		}

		t.Run("drift と apply の workflow の組み合わせで apply と同じ group なら run の違反", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, driftWorkflow, "  group: terraform-drift\n", "  group: terraform-apply-admin\n")
			wf, env := repoWith(t, map[string]string{"d.yaml": src, "apply.yml": applyWorkflow}, envDecl)
			var out bytes.Buffer
			require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
			assert.Contains(t, out.String(), "待っている drift と apply の run")
		})
	})
}

func Test_checkDriftWiring(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("report の job が無い workflow は、run 経由でも違反で失敗する", func(t *testing.T) {
			t.Parallel()
			wf, env := repoWith(t, map[string]string{"d.yaml": replaced(t, driftWorkflow, "  report:\n", "  summary:\n")}, envDecl)
			var out bytes.Buffer
			require.ErrorIs(t, run(wf, env, checksOf(env), branchesOf(env), "", &out), errViolations)
			assert.Contains(t, out.String(), "report の job がありません")
		})

		t.Run("報告と2つの通知と印を書く job が規則の形なら違反0件", func(t *testing.T) {
			t.Parallel()
			has, f := checkDriftWiring("d.yaml", driftWorkflow)
			assert.True(t, has)
			assert.Empty(t, messages(f))
		})

		t.Run("drift の job が無い workflow は見ない", func(t *testing.T) {
			t.Parallel()
			has, f := checkDriftWiring("p.yaml", planWorkflow)
			assert.False(t, has)
			assert.Empty(t, f)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ from, to, want string }{
			"report が無い":                              {"  report:\n", "  summary:\n", "report の job がありません"},
			"notify-failure が無い":                      {"  notify-failure:\n", "  notify-other:\n", "notify-failure の job がありません"},
			"notify-drift が無い":                        {"  notify-drift:\n", "  notify-other:\n", "notify-drift の job がありません"},
			"notify-failure が report を待たない":           {"  notify-failure:\n    needs: report\n", "  notify-failure:\n    needs: drift-admin-identity\n", "notify-failure の needs に report がありません"},
			"notify-failure が report の skip を見ない":     {"    if: ${{ always() && (needs.report.result != 'success' || needs.report.outputs.notify == 'failure') }}\n", "    if: ${{ needs.report.outputs.notify == 'failure' }}\n", "notify-failure の if: は"},
			"notify-drift が報告の成功を見ない":                 {"    if: ${{ needs.report.result == 'success' && needs.report.outputs.notify == 'drift' }}\n", "    if: ${{ always() }}\n", "notify-drift の if: は"},
			"mark-report が無い":                         {"  mark-report:\n", "  mark-other:\n", "mark-report の job がありません"},
			"mark-report が通知を待たない":                    {"    needs: [report, notify-drift]\n", "    needs: [report]\n", "mark-report の needs に notify-drift がありません"},
			"mark-report が通知の成功を見ない":                  {"    if: ${{ needs.report.result == 'success' && needs.notify-drift.result == 'success' && needs.report.outputs.mark-state != '' }}\n", "    if: ${{ needs.report.result == 'success' && needs.report.outputs.mark-state != '' }}\n", "mark-report の if: は"},
			"mark-report が通知の失敗でも走る":                  {"    if: ${{ needs.report.result == 'success' && needs.notify-drift.result == 'success' && needs.report.outputs.mark-state != '' }}\n", "    if: ${{ always() && needs.report.outputs.mark-state != '' }}\n", "mark-report の if: は"},
			"mark-report が資格情報を持つ":                    {"      issues: write\n    steps:\n      - uses: ./.github/actions/upsert-report-issue\n", "      issues: write\n      id-token: write\n    steps:\n      - uses: ./.github/actions/upsert-report-issue\n", "mark-report に id-token: write を置かないで"},
			"mark-report が upsert-report-issue を使わない": {"      - uses: ./.github/actions/upsert-report-issue\n", "      - run: echo\n", "mark-report は uses: ./.github/actions/upsert-report-issue"},
			"notify-drift が notify.yaml を使わない":        {"  notify-drift:\n    needs: report\n    if: ${{ needs.report.result == 'success' && needs.report.outputs.notify == 'drift' }}\n    uses: ./.github/workflows/notify.yaml\n", "  notify-drift:\n    needs: report\n    if: ${{ needs.report.result == 'success' && needs.report.outputs.notify == 'drift' }}\n    uses: ./.github/workflows/other.yaml\n", "notify-drift は uses: ./.github/workflows/notify.yaml"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				_, f := checkDriftWiring("d.yaml", replaced(t, driftWorkflow, c.from, c.to))
				assert.Contains(t, messages(f), c.want)
			})
		}
	})
}

func Test_checkDriftReport(t *testing.T) {
	t.Parallel()

	want := []string{"drift-admin-identity", "drift-infra-code-gate-admin", "drift-target-admin"}
	report := func(t *testing.T, from, to string) string {
		t.Helper()
		return messages(checkDriftReport(jobOf(t, replaced(t, driftWorkflow, from, to), "report"), want, formatted))
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("すべての drift の job とその needs を待てば違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, messages(checkDriftReport(jobOf(t, driftWorkflow, "report"), want, formatted)))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ from, to, want string }{
			"needs に drift の job が無い": {"    needs: [drift-target-admin, drift-infra-code-gate-admin, drift-admin-identity]\n", "    needs: [drift-target-admin, drift-infra-code-gate-admin]\n", "report の needs に drift-admin-identity がありません"},
			"needs に木の job が無い":       {"    needs: [drift-target-admin, drift-infra-code-gate-admin, drift-admin-identity]\n", "    needs: [drift-infra-code-gate-admin, drift-admin-identity]\n", "report の needs に drift-target-admin がありません"},
			"if: が成功を待つ":              {"    if: ${{ !cancelled() }}\n", "    if: ${{ needs.drift-admin-identity.result == 'success' }}\n", "report の if: は ${{ !cancelled() }} だけ"},
			"if: が無い":                 {"    if: ${{ !cancelled() }}\n", "", "report の if: は ${{ !cancelled() }} だけ"},
			"資格情報を持つ":                 {"      issues: write\n", "      issues: write\n      id-token: write\n", "report に id-token: write を置かないで"},
			"報告の入口が無い":                {"        run: make ci-report-drift RUNNER_MODE=host\n", "        run: echo\n", "make ci-report-drift を1回だけ走らせてください（0 回）"},
			"報告の入口が2回":                {"        run: make ci-report-drift RUNNER_MODE=host\n", "        run: make ci-report-drift RUNNER_MODE=host\n      - run: make ci-report-drift RUNNER_MODE=host\n", "（2 回）"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				assert.Contains(t, report(t, c.from, c.to), c.want)
			})
		}
	})
}

func Test_checkDriftMark(t *testing.T) {
	t.Parallel()

	mark := func(t *testing.T, src string) string {
		t.Helper()
		return messages(checkDriftMark(jobOf(t, src, "mark-report"), formatted))
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("報告と drift の通知を待ち、通知が届いたときだけ upsert-report-issue で書けば違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, mark(t, driftWorkflow))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ from, to, want string }{
			"report を待たない":  {"    needs: [report, notify-drift]\n", "    needs: [notify-drift]\n", "mark-report の needs に report がありません"},
			"if: が無い":       {"    if: ${{ needs.report.result == 'success' && needs.notify-drift.result == 'success' && needs.report.outputs.mark-state != '' }}\n", "", "mark-report の if: は"},
			"if: が通知の前でも走る": {"needs.notify-drift.result == 'success' && ", "", "mark-report の if: は"},
			"資格情報を持つ":       {"      issues: write\n    steps:\n      - uses: ./.github/actions/upsert-report-issue\n", "      issues: write\n      id-token: write\n    steps:\n      - uses: ./.github/actions/upsert-report-issue\n", "id-token: write を置かないで"},
			"別の action で書く": {"      - uses: ./.github/actions/upsert-report-issue\n", "      - uses: ./.github/actions/other\n", "uses: ./.github/actions/upsert-report-issue で"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				assert.Contains(t, mark(t, replaced(t, driftWorkflow, c.from, c.to)), c.want)
			})
		}
	})

	t.Run("drift の job の if: の違反は、検出の規則と重ねずに1件だけ出す", func(t *testing.T) {
		t.Parallel()
		src := replaced(t, driftWorkflow, "'true' }}\n    runs-on: ubuntu-24.04\n    environment", "'true' || always() }}\n    runs-on: ubuntu-24.04\n    environment")
		_, f := check("d.yaml", src, envs)
		assert.Equal(t, 1, strings.Count(messages(f), "status の関数・|| ・! を置かないで"), messages(f))
	})
}

// testWorkflow は、sandbox で state-backend の複製を作り消す検証の workflow。terraform-test-sandbox.yaml の形（bullfrog の
// step と通知を除く）。
var testWorkflow = strings.Join([]string{
	"name: Terraform Test sandbox",
	"",
	"on:",
	"  schedule:",
	"    - cron: '41 18 * * *'",
	"  workflow_dispatch:",
	"",
	"permissions:",
	"  contents: read",
	"",
	"concurrency:",
	"  group: terraform-test-sandbox",
	"  cancel-in-progress: false",
	"",
	"jobs:",
	"  test-infra-code-gate:",
	"    runs-on: ubuntu-24.04",
	"    permissions:",
	"      contents: read",
	"    steps:",
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - run: make -k infra-code-gate RUNNER_MODE=host",
	"",
	"  test-sandbox-state-backend:",
	"    needs: test-infra-code-gate",
	"    runs-on: ubuntu-24.04",
	"    environment: sandbox-integration",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - name: Refuse runs outside the default branch",
	"        id: refuse-off-default",
	offDefaultEnv,
	offDefaultRun,
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=integration RUNNER_MODE=host",
	"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host",
	"",
}, "\n")

// cleanupJob は、検証の workflow の最後に置く掃除の job。terraform-test-sandbox.yaml の形（bullfrog の step を除く）。
var cleanupJob = strings.Join([]string{
	"  cleanup-sandbox-state-backend:",
	"    needs: [test-infra-code-gate, test-sandbox-state-backend]",
	"    if: ${{ always() && needs.test-infra-code-gate.result == 'success' }}",
	"    runs-on: ubuntu-24.04",
	"    environment: sandbox-cleanup",
	"    permissions:",
	"      contents: read",
	"      id-token: write",
	"    steps:",
	"      - name: Refuse runs outside the default branch",
	"        id: refuse-off-default",
	offDefaultEnv,
	offDefaultRun,
	"      - uses: actions/checkout@0000000000000000000000000000000000000000",
	"        with:",
	"          persist-credentials: false",
	"      - run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=cleanup RUNNER_MODE=host",
	"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host",
	"",
}, "\n")

// cleanupWorkflow は、検証の job の後に掃除の job を置く検証の workflow。
var cleanupWorkflow = testWorkflow + "\n" + cleanupJob

// testEnvs は、検証の workflow が使う environment の宣言。
var testEnvs = environments{
	names:      []string{"sandbox-integration", "sandbox-cleanup", "sandbox-apply"},
	deployFrom: map[string]string{"sandbox-integration": deployFromProtected, "sandbox-cleanup": deployFromProtected, "sandbox-apply": deployFromPullRequests},
	validation: "sandbox",
}

func Test_isTest(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		line string
		want bool
	}{
		"検証の入口":            {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host", true},
		"drift の入口":        {"      - run: make ci-drift-admin-identity RUNNER_MODE=host", false},
		"apply の入口":        {"      - run: make ci-apply-sandbox-workload RUNNER_MODE=host", false},
		"コメントの検証の入口":       {"      # make ci-test-sandbox-state-backend", false},
		"name: の検証の入口":     {"      - name: make ci-test-sandbox-state-backend", false},
		"make の無い検証の入口の字面": {"      - run: echo ci-test-sandbox-state-backend", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, isTest(workflow.Job{Lines: lines(c.line)}))
		})
	}
}

func Test_checkTest(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("規則を満たす検証の workflow は違反0件で、検証の job を対象に数える", func(t *testing.T) {
			t.Parallel()
			n, f := check("t.yaml", testWorkflow, testEnvs)
			assert.Equal(t, 1, n)
			assert.Empty(t, messages(f))
		})

		t.Run("cron を二重引用符で書いてもよい", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, testWorkflow, "'41 18 * * *'", `"0 0 * * *"`)
			n, f := check("t.yaml", src, testEnvs)
			assert.Equal(t, 1, n)
			assert.Empty(t, messages(f))
		})

		t.Run("検証の job は検証の規則で見る", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cientry.Test, jobKind(jobOf(t, testWorkflow, "test-sandbox-state-backend"), "integration"))
		})

		t.Run("checkTest だけでも規則を満たす job は違反0件", func(t *testing.T) {
			t.Parallel()
			j := jobOf(t, testWorkflow, "test-sandbox-state-backend")
			w := infoOf(testWorkflow)
			w.envs = testEnvs
			assert.Empty(t, messages(checkTest(j, credOf(j), w, formatted)))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ from, to, want string }{
			"pull_request でも起動する":           {"  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", "検証の job を持つ workflow の起動は schedule と workflow_dispatch だけ"},
			"push でも起動する":                   {"  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n", "デフォルトブランチでない木で検証の role を取ります（push, schedule, workflow_dispatch）"},
			"手動の起動が無い":                      {"  workflow_dispatch:\n", "", "検証の job を持つ workflow に、入力の無い workflow_dispatch を置いて"},
			"検証の job が手動の起動だけで走る":           {"    needs: test-infra-code-gate\n", "    needs: test-infra-code-gate\n    if: github.event_name == 'workflow_dispatch'\n", "検証の job と、それが待つ job（test-sandbox-state-backend）に if: を置かないで"},
			"待つ job が手動の起動だけで走る":            {"  test-infra-code-gate:\n    runs-on: ubuntu-24.04\n", "  test-infra-code-gate:\n    if: github.event_name == 'workflow_dispatch'\n    runs-on: ubuntu-24.04\n", "検証の job と、それが待つ job（test-infra-code-gate）に if: を置かないで"},
			"検証の入口の step が skip できる":        {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - if: github.event_name == 'workflow_dispatch'\n        run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "make ci-test-* の step に if: と continue-on-error: を置かないで"},
			"検証の入口の step が失敗を飲む":            {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n        continue-on-error: true\n", "make ci-test-* の step に if: と continue-on-error: を置かないで"},
			"schedule が無い":                  {"  schedule:\n    - cron: '41 18 * * *'\n", "", "検証 の job を持つ workflow に、1日1回の schedule を置いて"},
			"schedule が週1回":                 {"'41 18 * * *'", "'41 18 * * 1'", "検証 の workflow の schedule は、`- cron: '<分> <時> * * *'`（1日1回）だけ"},
			"schedule の時が範囲の外":              {"'41 18 * * *'", "'41 24 * * *'", "検証 の workflow の schedule は、`- cron: '<分> <時> * * *'`（1日1回）だけ"},
			"schedule の分が式":                 {"'41 18 * * *'", "'*/30 18 * * *'", "検証 の workflow の schedule は、`- cron: '<分> <時> * * *'`（1日1回）だけ"},
			"cron を引用符なしで書く":                {"'41 18 * * *'", "41 18 * * *", "検証 の workflow の schedule は、`- cron: '<分> <時> * * *'`（1日1回）だけ"},
			"cron が2つ":                      {"    - cron: '41 18 * * *'\n", "    - cron: '41 18 * * *'\n    - cron: '41 6 * * *'\n", "1日1回の cron をちょうど1つ置いてください（2 個）"},
			"schedule をフロー形式で書く":            {"  schedule:\n    - cron: '41 18 * * *'\n", "  schedule: [{cron: '41 18 * * *'}]\n", "検証 の workflow の schedule は、`- cron: '<分> <時> * * *'`（1日1回）だけ"},
			"push だけで起動する":                  {"  schedule:\n    - cron: '41 18 * * *'\n  workflow_dispatch:\n", "  push:\n", "デフォルトブランチでない木で検証の role を取ります（push）"},
			"push と schedule で起動する":         {"  workflow_dispatch:\n", "  push:\n", "デフォルトブランチでない木で検証の role を取ります（push, schedule）"},
			"拒否の step が schedule の起動を落とす":   {"schedule | workflow_dispatch", "workflow_dispatch", "step refuse-off-default は、case"},
			"手動の起動が inputs を取る":             {"  workflow_dispatch:\n", "  workflow_dispatch:\n    inputs:\n      ref:\n", "検証 の workflow_dispatch に inputs を置かないで"},
			"手動の起動をフロー形式で書く":                {"  workflow_dispatch:\n", "  workflow_dispatch: {inputs: {ref: {}}}\n", "検証 の workflow の起動条件をフロー形式で書かないで"},
			"concurrency が無い":               {"concurrency:\n  group: terraform-test-sandbox\n  cancel-in-progress: false\n", "", "検証 の job か workflow 全体に cancel-in-progress: false の concurrency"},
			"concurrency が実行中を取り消す":         {"  cancel-in-progress: false\n", "  cancel-in-progress: true\n", "検証 の job か workflow 全体に cancel-in-progress: false の concurrency"},
			"group が式":                      {"  group: terraform-test-sandbox\n", "  group: ${{ github.workflow }}\n", "検証の job の concurrency の group を字面で書いて"},
			"拒否の step が無い":                  {"        id: refuse-off-default\n", "        id: refuse\n", "id が refuse-off-default の step"},
			"拒否の step が skip できる":           {"        id: refuse-off-default\n", "        id: refuse-off-default\n        if: false\n", "step refuse-off-default に if: と continue-on-error: を置かないで"},
			"拒否の step の本文を true にする":        {offDefaultRun, "        run: |\n          true", "step refuse-off-default は、case"},
			"拒否の step の REF を別の値にする":        {"REF: ${{ github.ref }}", "REF: refs/heads/main", "`REF: ${{ github.ref }}` をちょうど1つ"},
			"拒否の step が資格情報より後":             {"      - name: Refuse runs outside the default branch\n        id: refuse-off-default\n" + offDefaultEnv + "\n" + offDefaultRun + "\n", "", "資格情報を取る前に、id が refuse-off-default の step を置いて"},
			"検証の入口の後に apply の入口も走らせる":       {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n      - run: make ci-apply-sandbox-workload RUNNER_MODE=host\n", "test の job は terraform を make ci-test-* でだけ"},
			"検証の入口と drift の入口を1つの job に混ぜる": {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n      - run: make ci-drift-sandbox-workload RUNNER_MODE=host\n", "drift の job は terraform を make ci-drift-* でだけ"},
			"資格情報の後に検証の入口を2回走らせる":           {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "test の job は make ci-test-* を1回だけ走らせてください（2 回）"},
			"terraform を直に走らせる":             {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n      - run: terraform destroy -auto-approve\n", "test の job は terraform を make ci-test-* でだけ"},
			"検証の入口を資格情報より前に置く":              {"      - run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=integration RUNNER_MODE=host\n      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n      - run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=integration RUNNER_MODE=host\n", "make ci-test-* は資格情報を取る step より後に置いて"},
			"拒否の確認を置く":                      {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-assume-denied CI_ENV=sandbox RUNNER_MODE=host\n      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "make ci-assume-denied は plan と drift の job にだけ"},
			"apply の role を取る":              {"CI_ENV=sandbox CI_ROLE=integration", "CI_ENV=sandbox CI_ROLE=apply", "検証の job は integration の role を取って"},
			"apply の environment を使う":       {"    environment: sandbox-integration\n", "    environment: sandbox-apply\n", "検証の job は deploy_from が protected の environment を使って"},
			"environment が role と一致しない":     {"    environment: sandbox-integration\n", "    environment: sandbox-apply\n", "environment sandbox-apply と、取る role の sandbox-integration が一致しません"},
			"environment を宣言しない":            {"    environment: sandbox-integration\n", "", "environment を字面で宣言して"},
			"検出の job を待たない":                 {"    needs: test-infra-code-gate\n", "", "needs に、make infra-code-gate を走らせる job"},
			"検証の入口の env が対象の外":              {"make ci-test-sandbox-state-backend", "make ci-test-admin-state-backend", "入口 make ci-test-admin-state-backend の env を読めません"},
			"資格情報の後で action を呼ぶ":            {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          persist-credentials: false\n      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "資格情報を取った後の step で action を呼ばないで"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				_, f := check("t.yaml", replaced(t, testWorkflow, c.from, c.to), testEnvs)
				assert.Contains(t, messages(f), c.want)
			})
		}

		t.Run("deploy_from が protected でない environment なら違反", func(t *testing.T) {
			t.Parallel()
			e := testEnvs
			e.deployFrom = map[string]string{"sandbox-integration": "protected-and-pull-requests"}
			_, f := check("t.yaml", testWorkflow, e)
			assert.Contains(t, messages(f), "検証の job は deploy_from が protected の environment を使ってください（environment sandbox-integration は \"protected-and-pull-requests\"）")
		})

		t.Run("pull-requests の environment を使えば違反", func(t *testing.T) {
			t.Parallel()
			e := testEnvs
			e.deployFrom = map[string]string{"sandbox-integration": deployFromPullRequests}
			_, f := check("t.yaml", testWorkflow, e)
			assert.Contains(t, messages(f), "apply の job のほかは使えません")
		})
	})
}

func Test_isCleanup(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		line string
		want bool
	}{
		"掃除の入口":            {"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host", true},
		"検証の入口":            {"      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host", false},
		"コメントの掃除の入口":       {"      # make ci-cleanup-sandbox-state-backend", false},
		"name: の掃除の入口":     {"      - name: make ci-cleanup-sandbox-state-backend", false},
		"make の無い掃除の入口の字面": {"      - run: echo ci-cleanup-sandbox-state-backend", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, isCleanup(workflow.Job{Lines: lines(c.line)}))
		})
	}
}

func Test_checkCleanup(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("検証の job の後に掃除の job を置く workflow は違反0件で、両方を対象に数える", func(t *testing.T) {
			t.Parallel()
			n, f := check("t.yaml", cleanupWorkflow, testEnvs)
			assert.Equal(t, 2, n)
			assert.Empty(t, messages(f))
		})

		t.Run("掃除の job は掃除の規則で見る", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cientry.Cleanup, jobKind(jobOf(t, cleanupWorkflow, "cleanup-sandbox-state-backend"), "cleanup"))
		})

		t.Run("checkCleanup だけでも規則を満たす job は違反0件", func(t *testing.T) {
			t.Parallel()
			j := jobOf(t, cleanupWorkflow, "cleanup-sandbox-state-backend")
			w := infoOf(cleanupWorkflow)
			w.envs = testEnvs
			assert.Empty(t, messages(checkCleanup(j, credOf(j), w, formatted)))
		})

		t.Run("needs をブロックの並びで書いてもよい", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, cleanupWorkflow, "    needs: [test-infra-code-gate, test-sandbox-state-backend]\n", "    needs:\n      - test-infra-code-gate\n      - test-sandbox-state-backend\n")
			_, f := check("t.yaml", src, testEnvs)
			assert.Empty(t, messages(f))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct{ from, to, want string }{
			"検証の job を待たない":          {"    needs: [test-infra-code-gate, test-sandbox-state-backend]\n", "    needs: test-infra-code-gate\n", "掃除の job の needs に test-sandbox-state-backend を置いて"},
			"検出の job を待たない":          {"    needs: [test-infra-code-gate, test-sandbox-state-backend]\n", "    needs: test-sandbox-state-backend\n", "掃除の job の needs に test-infra-code-gate を置いて"},
			"if: が無い":                {"    if: ${{ always() && needs.test-infra-code-gate.result == 'success' }}\n", "", "掃除の job に if: ${{ always() && needs.test-infra-code-gate.result == 'success' }} を置いて"},
			"if: が always() だけ":      {"${{ always() && needs.test-infra-code-gate.result == 'success' }}", "${{ always() }}", "掃除の job の if: は ${{ always() && needs.test-infra-code-gate.result == 'success' }} だけにして"},
			"if: が検証の成功だけを見る":        {"${{ always() && needs.test-infra-code-gate.result == 'success' }}", "${{ needs.test-sandbox-state-backend.result == 'success' }}", "掃除の job の if: は ${{ always() && needs.test-infra-code-gate.result == 'success' }} だけに"},
			"if: に論理和を足す":            {"${{ always() && needs.test-infra-code-gate.result == 'success' }}", "${{ always() && needs.test-infra-code-gate.result == 'success' || true }}", "掃除の job の if: は ${{ always() && needs.test-infra-code-gate.result == 'success' }} だけに"},
			"if: が検出の成功を見ない":         {"${{ always() && needs.test-infra-code-gate.result == 'success' }}", "${{ always() && needs.test-sandbox-state-backend.result == 'success' }}", "掃除の job の if: は ${{ always() && needs.test-infra-code-gate.result == 'success' }} だけに"},
			"if: を failure() にする":    {"${{ always() && needs.test-infra-code-gate.result == 'success' }}", "${{ failure() && needs.test-infra-code-gate.result == 'success' }}", "掃除の job の if: は ${{ always() && needs.test-infra-code-gate.result == 'success' }} だけに"},
			"検証の job が無い":            {testJobBody(), "", "掃除の job は、検証の job（make ci-test-*）と同じ workflow に置いて"},
			"pull_request でも起動する":    {"  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", "掃除の job を持つ workflow の起動は schedule と workflow_dispatch だけ"},
			"schedule が無い":           {"  schedule:\n    - cron: '41 18 * * *'\n", "", "掃除 の job を持つ workflow に、1日1回の schedule を置いて"},
			"手動の起動が無い":               {"  workflow_dispatch:\n", "", "掃除の job を持つ workflow に、入力の無い workflow_dispatch を置いて"},
			"group が式":               {"  group: terraform-test-sandbox\n", "  group: ${{ github.workflow }}\n", "掃除の job の concurrency の group を字面で書いて"},
			"concurrency が実行中を取り消す":  {"  cancel-in-progress: false\n", "  cancel-in-progress: true\n", "掃除 の job か workflow 全体に cancel-in-progress: false の concurrency"},
			"検証の environment を使う":    {"    environment: sandbox-cleanup\n", "    environment: sandbox-integration\n", "environment sandbox-integration と、取る role の sandbox-cleanup が一致しません"},
			"検証の role を取る":           {"CI_ENV=sandbox CI_ROLE=cleanup", "CI_ENV=sandbox CI_ROLE=integration", "掃除の job は cleanup の role を取って"},
			"拒否の step が無い":           {"      - name: Refuse runs outside the default branch\n        id: refuse-off-default\n" + offDefaultEnv + "\n" + offDefaultRun + "\n      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          persist-credentials: false\n      - run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=cleanup", "      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n          persist-credentials: false\n      - run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=cleanup", "job cleanup-sandbox-state-backend: 資格情報を取る前に、id が refuse-off-default の step を置いて"},
			"掃除の入口を2回走らせる":           {"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "cleanup の job は make ci-cleanup-* を1回だけ走らせてください（2 回）"},
			"terraform を直に走らせる":      {"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n      - run: terraform destroy -auto-approve\n", "cleanup の job は terraform を make ci-cleanup-* でだけ"},
			"掃除の入口の後に検証の入口も走らせる":     {"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n      - run: make ci-test-sandbox-state-backend RUNNER_MODE=host\n", "の job は terraform を make ci-"},
			"掃除の入口を資格情報より前に置く":       {"      - run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=cleanup RUNNER_MODE=host\n      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n      - run: make ci-aws-credentials CI_ENV=sandbox CI_ROLE=cleanup RUNNER_MODE=host\n", "make ci-cleanup-* は資格情報を取る step より後に置いて"},
			"拒否の確認を置く":               {"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "      - run: make ci-assume-denied CI_ENV=sandbox RUNNER_MODE=host\n      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "make ci-assume-denied は plan と drift の job にだけ"},
			"掃除の入口の step が skip できる": {"      - run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "      - if: github.event_name == 'workflow_dispatch'\n        run: make ci-cleanup-sandbox-state-backend RUNNER_MODE=host\n", "make ci-cleanup-* の step に if: と continue-on-error: を置かないで"},
			"掃除の入口の env が対象の外":       {"make ci-cleanup-sandbox-state-backend", "make ci-cleanup-admin-state-backend", "入口 make ci-cleanup-admin-state-backend の env を読めません"},
		} {
			t.Run(name+"なら違反", func(t *testing.T) {
				t.Parallel()
				_, f := check("t.yaml", replaced(t, cleanupWorkflow, c.from, c.to), testEnvs)
				assert.Contains(t, messages(f), c.want)
			})
		}

		t.Run("deploy_from が protected でない environment なら違反", func(t *testing.T) {
			t.Parallel()
			e := testEnvs
			e.deployFrom = map[string]string{"sandbox-integration": deployFromProtected, "sandbox-cleanup": "protected-and-pull-requests"}
			_, f := check("t.yaml", cleanupWorkflow, e)
			assert.Contains(t, messages(f), "掃除の job は deploy_from が protected の environment を使ってください（environment sandbox-cleanup は \"protected-and-pull-requests\"）")
		})

		t.Run("検証の job が if: を持てば、掃除の job が待つ job としても違反", func(t *testing.T) {
			t.Parallel()
			src := replaced(t, cleanupWorkflow, "    needs: test-infra-code-gate\n", "    needs: test-infra-code-gate\n    if: false\n")
			_, f := check("t.yaml", src, testEnvs)
			assert.Contains(t, messages(f), "job cleanup-sandbox-state-backend: 掃除の job と、それが待つ job（test-sandbox-state-backend）に if: を置かないで")
		})
	})
}

// testJobBody は、testWorkflow の検証の job の本文。掃除の job だけを残す違反の組み立てに使う。
func testJobBody() string {
	i := strings.Index(testWorkflow, "  test-sandbox-state-backend:\n")
	return testWorkflow[i:]
}

func Test_checkTestIsolation(t *testing.T) {
	t.Parallel()

	rec := func(kind, group string) groupRecord {
		return groupRecord{file: kind + ".yaml", job: workflow.Job{ID: kind, Number: 1}, root: "sandbox-x", group: group, kind: kind}
	}

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("検証の group がほかの種別の job の group と違えば違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkTestIsolation([]groupRecord{rec(cientry.Test, "t"), rec(cientry.Apply, "a"), rec(cientry.Unlock, "u"), rec(cientry.Hold, "a"), rec(cientry.Drift, "d")}))
		})

		t.Run("検証の job どうしは同じ group でよい", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkTestIsolation([]groupRecord{rec(cientry.Test, "t"), rec(cientry.Test, "t")}))
		})

		t.Run("字面で読めない group は比べない", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkTestIsolation([]groupRecord{rec(cientry.Test, ""), rec(cientry.Apply, "")}))
		})

		t.Run("同じ workflow の検証の job と掃除の job は同じ group でよい", func(t *testing.T) {
			t.Parallel()
			test, cleanup := rec(cientry.Test, "g"), rec(cientry.Cleanup, "g")
			cleanup.file = test.file
			assert.Empty(t, checkTestIsolation([]groupRecord{test, cleanup}))
		})

		t.Run("掃除の job の group がほかの種別の job の group と違えば違反0件", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, checkTestIsolation([]groupRecord{rec(cientry.Cleanup, "c"), rec(cientry.Apply, "a"), rec(cientry.Drift, "d")}))
		})

		t.Run("sandbox の木の apply の workflow と、掃除の job を持つ検証の workflow を合わせても違反0件", func(t *testing.T) {
			t.Parallel()
			tree := sandboxfixture.New()
			tree[sandboxfixture.WorkflowsDir+"/terraform-test-sandbox.yaml"] = cleanupWorkflow
			out, err := sandboxRun(t, tree, false)
			require.NoError(t, err, out)
		})

		t.Run("sandbox の木の apply の workflow と検証の workflow を合わせても違反0件", func(t *testing.T) {
			t.Parallel()
			tree := sandboxfixture.New()
			tree[sandboxfixture.WorkflowsDir+"/terraform-test-sandbox.yaml"] = testWorkflow
			out, err := sandboxRun(t, tree, false)
			require.NoError(t, err, out)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for _, kind := range []string{cientry.Apply, cientry.Unlock, cientry.Hold, cientry.Drift} {
			t.Run(kind+" の job と同じ group なら違反", func(t *testing.T) {
				t.Parallel()
				got := checkTestIsolation([]groupRecord{rec(cientry.Test, "g"), rec(kind, "g")})
				require.Len(t, got, 1)
				assert.Contains(t, got[0].Message, "job test: concurrency の group \"g\" が、job "+kind)
			})
		}

		for _, kind := range []string{cientry.Apply, cientry.Unlock, cientry.Hold, cientry.Drift} {
			t.Run("掃除の job が "+kind+" の job と同じ group なら違反", func(t *testing.T) {
				t.Parallel()
				got := checkTestIsolation([]groupRecord{rec(cientry.Cleanup, "g"), rec(kind, "g")})
				require.Len(t, got, 1)
				assert.Contains(t, got[0].Message, "job cleanup: concurrency の group \"g\" が、job "+kind)
				assert.Contains(t, got[0].Message, "掃除の run と")
			})
		}

		t.Run("別の workflow の検証の job と同じ group の掃除の job は違反", func(t *testing.T) {
			t.Parallel()
			got := checkTestIsolation([]groupRecord{rec(cientry.Test, "g"), rec(cientry.Cleanup, "g")})
			require.Len(t, got, 2)
			assert.Contains(t, messages(got), "job test: concurrency の group \"g\" が、job cleanup（cleanup.yaml）")
			assert.Contains(t, messages(got), "job cleanup: concurrency の group \"g\" が、job test（test.yaml）")
		})

		t.Run("sandbox の apply の workflow と同じ group なら run の違反", func(t *testing.T) {
			t.Parallel()
			tree := sandboxfixture.New()
			tree[sandboxfixture.WorkflowsDir+"/terraform-test-sandbox.yaml"] = replaced(t, testWorkflow, "  group: terraform-test-sandbox\n", "  group: terraform-apply-sandbox\n")
			out, err := sandboxRun(t, tree, false)
			require.ErrorIs(t, err, errViolations)
			assert.Contains(t, out, "job test-sandbox-state-backend: concurrency の group \"terraform-apply-sandbox\" が、job apply-sandbox-identity")
		})
	})
}

func Test_sandboxEnv(t *testing.T) {
	t.Parallel()

	src := sandboxfixture.New()[sandboxfixture.SandboxWorkflow]
	job := jobOf(t, src, "apply-sandbox-identity")
	cases := map[string]struct {
		envs                environments
		named, pullRequests bool
	}{
		"CI_ENV が validation で environment が pull-requests": {sandboxEnvs, true, true},
		"validation が無ければ名前は当たらない":                          {environments{deployFrom: sandboxEnvs.deployFrom}, false, true},
		"environment が deploy-branch なら種類は当たらない":            {environments{deployFrom: map[string]string{"sandbox-apply-identity": "deploy-branch"}, validation: "sandbox"}, true, false},
		"別の env を名指す validation は当たらない":                     {environments{deployFrom: sandboxEnvs.deployFrom, validation: "dev"}, false, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			named, pr := sandboxEnv(job, credOf(job), c.envs)
			assert.Equal(t, c.named, named)
			assert.Equal(t, c.pullRequests, pr)
		})
	}
}

func Test_isSandboxApply(t *testing.T) {
	t.Parallel()

	src := sandboxfixture.New()[sandboxfixture.SandboxWorkflow]
	assert.True(t, isSandboxApply(jobOf(t, src, "apply-sandbox-workload"), sandboxEnvs))
	assert.False(t, isSandboxApply(jobOf(t, src, "apply-sandbox-workload"), environments{deployFrom: sandboxEnvs.deployFrom}))
	assert.False(t, isSandboxApply(jobOf(t, src, "sandbox-source-check"), sandboxEnvs), "資格情報を取らない job")
	assert.False(t, isSandboxApply(jobOf(t, applyWorkflow, "apply-admin-identity"), sandboxEnvs))
}

func Test_checkSandboxApply(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, src string) string {
		t.Helper()
		job := jobOf(t, src, "apply-sandbox-workload")
		return messages(checkSandboxApply(job, credOf(job), sandboxInfo(src), formatted))
	}

	t.Run("sandbox の木の apply の job は違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, check(t, sandboxfixture.New()[sandboxfixture.SandboxWorkflow]))
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"push で起動する":                         {"on:\n  pull_request:", "on:\n  push:\n  pull_request:", "起動は pull_request だけ"},
		"pull_request に branches が無い":        {"    branches: # branch-set: deploy-env\n      - 'admin'\n", "", "印 `# branch-set: deploy-env` の branches を置いて"},
		"pull_request に branches-ignore":     {"    branches: # branch-set: deploy-env", "    branches-ignore:\n      - x\n    branches: # branch-set: deploy-env", "paths と branches-ignore を置かないで"},
		"workflow 全体の group が式":              {"group: terraform-apply-sandbox", "group: ${{ github.ref }}", "字面の group で"},
		"workflow 全体に concurrency が無い":       {"concurrency:\n  group: terraform-apply-sandbox\n  cancel-in-progress: false\n", "", "字面の group で"},
		"needs から順序の検査を外す":                   {"sandbox-resource-order-check, sandbox-layer-check, sandbox-root-check, apply-sandbox-identity]", "sandbox-layer-check, sandbox-root-check, apply-sandbox-identity]", "make resource-order-check を走らせる job"},
		"needs から identity root の apply を外す": {", sandbox-root-check, apply-sandbox-identity]", ", sandbox-root-check]", "identity root の apply の job apply-sandbox-identity を置いて"},
		"apply の入口が2つ":                       {"        run: make ci-apply-sandbox-workload RUNNER_MODE=host\n", "        run: make ci-apply-sandbox-workload RUNNER_MODE=host\n      - run: make ci-apply-sandbox-workload RUNNER_MODE=host\n", "make ci-apply-* を1回だけ"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, check(t, sandboxSource(t, c.from, c.to)), c.want)
		})
	}
}

func Test_checkSandboxRefusal(t *testing.T) {
	t.Parallel()

	refusal := func(t *testing.T, src string) string {
		t.Helper()
		return messages(checkSandboxRefusal(jobOf(t, src, "apply-sandbox-identity"), formatted))
	}

	t.Run("payload の値を見る拒否の step は違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, refusal(t, sandboxfixture.New()[sandboxfixture.SandboxWorkflow]))
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"REF が base の branch":               {"REF: ${{ github.head_ref }}", "REF: ${{ github.base_ref }}", "REF: ${{ github.head_ref }}"},
		"HEAD_REPO_ID を env に置かない":          {"          HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}\n", "", "HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}"},
		"ACTOR を run: で見ない":                 {"test \"$ACTOR\" != \"dependabot[bot]\" || exit 1", "true", "test \"$ACTOR\" != \"dependabot[bot]\""},
		"PR を開いた主体を run: で比べない":             {"          test \"$AUTHOR\" != \"dependabot[bot]\" || exit 1\n", "", "test \"$AUTHOR\" != \"dependabot[bot]\" を1行ずつ書き"},
		"PR を開いた主体を env: に置かない":             {"          AUTHOR: ${{ github.event.pull_request.user.login }}\n", "", "env: に `AUTHOR: ${{ github.event.pull_request.user.login }}` をちょうど1つ"},
		"SHA を run の commit にする":            {"SHA: ${{ github.event.pull_request.head.sha }}", "SHA: ${{ github.sha }}", "env: に `SHA: ${{ github.event.pull_request.head.sha }}` をちょうど1つ"},
		"REPO_ID の env をコメントにする":            {"          REPO_ID: ${{ github.repository_id }}\n", "          # REPO_ID: ${{ github.repository_id }}\n", "env: に `REPO_ID: ${{ github.repository_id }}` をちょうど1つ"},
		"refuse-untrusted の run: が echo だけ": {"          test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1\n          test \"$ACTOR\" != \"dependabot[bot]\" || exit 1\n          test \"$AUTHOR\" != \"dependabot[bot]\" || exit 1\n", "          echo \"$HEAD_REPO_ID\" \"$REPO_ID\" \"$ACTOR\" \"$AUTHOR\"\n", "step refuse-untrusted は、test"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, refusal(t, sandboxSource(t, c.from, c.to)), c.want)
		})
	}

	t.Run("拒否の step が無ければ、この検査は何も言わない（step の有無は checkRefusal が見る）", func(t *testing.T) {
		t.Parallel()
		src := sandboxSource(t, "id: refuse-", "id: other-")
		assert.Empty(t, refusal(t, src))
	})
}

func Test_checkUntrustedBody(t *testing.T) {
	t.Parallel()

	const compares = "          test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1\n          test \"$ACTOR\" != \"dependabot[bot]\" || exit 1\n          test \"$AUTHOR\" != \"dependabot[bot]\" || exit 1\n"
	const missing = "step refuse-untrusted は、test \"$HEAD_REPO_ID\" = \"$REPO_ID\"、test \"$ACTOR\" != \"dependabot[bot]\"、test \"$AUTHOR\" != \"dependabot[bot]\" を1行ずつ書き、|| exit 1 か || { echo \"...\"; exit 1; } で拒んでください\n"
	const planMissing = "step refuse-untrusted は、test \"$HEAD_REPO_ID\" = \"$REPO_ID\"、test \"$ACTOR\" != \"dependabot[bot]\" を1行ずつ書き、|| exit 1 か || { echo \"...\"; exit 1; } で拒んでください\n"
	const other = "step refuse-untrusted の run: には、拒否の比較と ACCOUNT_ID の有無の検査のほかを書かないでください。拒否は失敗にします（ADR-0602 決定14）\n"
	const folded = "step refuse-untrusted の run: は `run: |` の block scalar で書いてください。`>` と plain scalar は行を1行に畳みます\n"
	bodyOf := func(t *testing.T, src, id string, sandbox bool) string {
		t.Helper()

		for _, step := range workflow.SplitSteps(jobOf(t, src, id)) {
			if hasStepID(step, refuseUntrusted) {
				return messages(checkUntrustedBody(step, sandbox, formatted))
			}
		}
		require.FailNow(t, "refuse-untrusted の step がありません")

		return ""
	}
	body := func(t *testing.T, src string) string {
		t.Helper()
		return bodyOf(t, src, "apply-sandbox-identity", true)
	}
	plan := func(t *testing.T, run string) string {
		t.Helper()
		src := planWorkflow
		if run != untrustedRun {
			src = replaced(t, planWorkflow, untrustedRun, run)
		}
		return bodyOf(t, src, "plan-admin-identity", false)
	}

	t.Run("fork と Dependabot を比べて exit 1 すれば違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, body(t, sandboxfixture.New()[sandboxfixture.SandboxWorkflow]))
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"run: が echo だけ":                   {compares, "          echo \"$HEAD_REPO_ID\" \"$REPO_ID\" \"$ACTOR\" \"$AUTHOR\"\n", other + missing},
		"fork の比較が || true で終わる":           {"\"$REPO_ID\" || exit 1", "\"$REPO_ID\" || true", other + missing},
		"比較の後に || true を足す":                {"\"$REPO_ID\" || exit 1", "\"$REPO_ID\" || exit 1 || true", other + missing},
		"set +e を置く":                       {compares, "          set +e\n" + compares, other},
		"exit 0 で終える":                      {compares, compares + "          exit 0\n", other},
		"PR を開いた主体の Dependabot を比べない":      {"          test \"$AUTHOR\" != \"dependabot[bot]\" || exit 1\n", "", missing},
		"起動した主体の Dependabot の比較が exit しない": {"\"$ACTOR\" != \"dependabot[bot]\" || exit 1", "\"$ACTOR\" != \"dependabot[bot]\"", other + missing},
		"fork の比較をコメントにする":                 {"          test \"$HEAD_REPO_ID\"", "          # test \"$HEAD_REPO_ID\"", missing},
		"fork の比較を echo の引数に埋める":           {"          test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1\n", "          echo 'test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1'\n", other + missing},
		"fork の比較を subshell で包む":           {"          test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1\n", "          ( test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1 )\n", other + missing},
		"fork の比較を通らない if で包む":             {"          test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1\n", "          if false; then test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1; fi\n", other + missing},
		"fork の比較を行末のコメントに置く":              {"          test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1\n", "          : # test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1\n", other + missing},
		"失敗の echo の引数を引用符で包まない":            {"\"$REPO_ID\" || exit 1", "\"$REPO_ID\" || { echo fork; exit 1; }", other + missing},
		"失敗の echo で置換を呼ぶ":                  {"\"$REPO_ID\" || exit 1", "\"$REPO_ID\" || { echo \"`true`\"; exit 1; }", other + missing},
		"失敗の echo に AUTHOR を書いて比較の代わりにする":  {"          test \"$AUTHOR\" != \"dependabot[bot]\" || exit 1\n", "          echo \"$AUTHOR\"\n", other + missing},
		"run: が畳む block scalar":            {"        run: |\n          test \"$HEAD_REPO_ID\"", "        run: >\n          test \"$HEAD_REPO_ID\"", folded + missing},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, body(t, sandboxSource(t, c.from, c.to)))
		})
	}

	t.Run("失敗の前に引用符の中の echo を置いても違反0件", func(t *testing.T) {
		t.Parallel()
		src := sandboxSource(t, "\"$REPO_ID\" || exit 1", "\"$REPO_ID\" || { echo \"❌ fork の $HEAD_REPO_ID は拒みます\"; exit 1; }")
		assert.Empty(t, body(t, src))
	})

	t.Run("コメントの行と空の行は読まない", func(t *testing.T) {
		t.Parallel()
		src := sandboxSource(t, compares, "          # set +e || true; exit 0\n\n"+compares)
		assert.Empty(t, body(t, src))
	})

	t.Run("run: の後の step のキーは本文に数えない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, body(t, sandboxSource(t, compares, compares+"        shell: bash\n")))
	})

	t.Run("run: の無い step は比較の欠けを返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, planMissing, plan(t, "        shell: bash"))
	})

	t.Run("本文の無い run: | は比較の欠けを返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, planMissing, plan(t, "        run: |"))
	})

	t.Run("引用符付きのスカラーの run: は違反", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, folded+planMissing, plan(t, `        run: "true"`))
	})

	t.Run("sandbox の本文に ACCOUNT_ID の有無の検査を置いてもよい", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, body(t, sandboxSource(t, compares, compares+"          test -n \"$ACCOUNT_ID\" || exit 1\n")))
	})

	t.Run("- run: | で始まる step の後ろのキーは本文に数えない", func(t *testing.T) {
		t.Parallel()
		src := replaced(t, planWorkflow, "      - name: Refuse untrusted Pull Requests\n        id: refuse-untrusted\n"+untrustedEnv+"\n"+untrustedRun+"\n",
			"      - run: |\n          test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1\n          test \"$ACTOR\" != \"dependabot[bot]\" || exit 1\n        id: refuse-untrusted\n"+untrustedEnv+"\n")
		assert.Empty(t, bodyOf(t, src, "plan-admin-identity", false))
	})

	t.Run("plan の job は fork と起動した主体の比較で違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, plan(t, untrustedRun))
	})

	t.Run("plan の job の workflow の形（echo と ACCOUNT_ID の有無）は違反0件", func(t *testing.T) {
		t.Parallel()
		run := strings.ReplaceAll(untrustedRun, "|| exit 1", `|| { echo "❌ plan の role を assume しません"; exit 1; }`)
		assert.Empty(t, plan(t, run+"\n          test -n \"$ACCOUNT_ID\" || { echo \"❌ environment admin-plan の secret AWS_ACCOUNT_ID がありません\"; exit 1; }"))
	})

	t.Run("plan の job は PR を開いた主体の比較を置いてもよい", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, plan(t, untrustedRun+"\n          test \"$AUTHOR\" != \"dependabot[bot]\" || exit 1"))
	})

	for name, c := range map[string]struct{ run, want string }{
		"fork を比べない":          {"        run: |\n          test \"$ACTOR\" != \"dependabot[bot]\" || exit 1", planMissing},
		"起動した主体を比べない":         {"        run: |\n          test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1", planMissing},
		"比較を || true で握り潰す":   {strings.Replace(untrustedRun, "\"$REPO_ID\" || exit 1", "\"$REPO_ID\" || true", 1), other + planMissing},
		"比較を echo の引数に埋める":    {"        run: |\n          echo 'test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1'\n          test \"$ACTOR\" != \"dependabot[bot]\" || exit 1", other + planMissing},
		"exit 0 で終える":         {untrustedRun + "\n          exit 0", other},
		"run: が plain scalar": {"        run: test \"$HEAD_REPO_ID\" = \"$REPO_ID\" || exit 1", folded + planMissing},
	} {
		t.Run("plan の job の refuse-untrusted が"+name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, plan(t, c.run))
		})
	}
}

func Test_checkRefusalContent(t *testing.T) {
	t.Parallel()

	planJob := func(t *testing.T, from, to string) workflow.Job {
		t.Helper()
		return jobOf(t, replaced(t, planWorkflow, from, to), "plan-admin-identity")
	}
	applyJob := func(t *testing.T, from, to string) workflow.Job {
		t.Helper()
		return jobOf(t, replaced(t, applyWorkflow, from, to), "apply-admin-identity")
	}

	t.Run("plan の refuse-untrusted と apply の refuse-stale が決まった形なら違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkRefusalContent(jobOf(t, planWorkflow, "plan-admin-identity"), refuseUntrusted, false, formatted))
		assert.Empty(t, checkRefusalContent(jobOf(t, applyWorkflow, "apply-admin-identity"), refuseStale, false, formatted))
	})

	t.Run("refuse-untrusted の本文も検査する", func(t *testing.T) {
		t.Parallel()
		job := planJob(t, untrustedRun, "        run: |\n          exit 0")
		assert.Contains(t, messages(checkRefusalContent(job, refuseUntrusted, false, formatted)), "拒否の比較と ACCOUNT_ID の有無の検査のほかを書かないでください")
	})

	t.Run("refuse-stale の本文は見ない（checkRefusal が見る）", func(t *testing.T) {
		t.Parallel()
		job := applyJob(t, staleRun, "        run: |\n          exit 0")
		assert.Empty(t, checkRefusalContent(job, refuseStale, false, formatted))
	})

	t.Run("拒否の step が無ければ何も言わない（step の有無は checkRefusal が見る）", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkRefusalContent(planJob(t, "id: refuse-untrusted", "id: other"), refuseUntrusted, false, formatted))
	})

	t.Run("sandbox なら PR を開いた主体の env: と比較も要る", func(t *testing.T) {
		t.Parallel()
		got := messages(checkRefusalContent(jobOf(t, planWorkflow, "plan-admin-identity"), refuseUntrusted, true, formatted))
		assert.Contains(t, got, "env: に `AUTHOR: ${{ github.event.pull_request.user.login }}` をちょうど1つ")
		assert.Contains(t, got, "test \"$AUTHOR\" != \"dependabot[bot]\" を1行ずつ書き")
	})

	for name, c := range map[string]struct {
		id, from, to, want string
	}{
		"fork の比較の値を消す":                   {refuseUntrusted, "          HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}\n          REPO_ID: ${{ github.repository_id }}\n", "", "`HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}`"},
		"REPO_ID を head の repository にする": {refuseUntrusted, "REPO_ID: ${{ github.repository_id }}", "REPO_ID: ${{ github.event.pull_request.head.repo.id }}", "`REPO_ID: ${{ github.repository_id }}`"},
		"ACTOR を owner にする":               {refuseUntrusted, "ACTOR: ${{ github.actor }}", "ACTOR: ${{ github.repository_owner }}", "`ACTOR: ${{ github.actor }}`"},
		"ACTOR を2つ置く":                     {refuseUntrusted, "          ACTOR: ${{ github.actor }}", "          ACTOR: ${{ github.actor }}\n          ACTOR: x", "`ACTOR: ${{ github.actor }}`"},
		"値をコメントにする":                       {refuseUntrusted, "          ACTOR: ${{ github.actor }}", "          # ACTOR: ${{ github.actor }}", "`ACTOR: ${{ github.actor }}`"},
		"SHA を Pull Request の head にする":   {refuseStale, "SHA: ${{ github.sha }}", "SHA: ${{ github.event.pull_request.head.sha }}", "`SHA: ${{ github.sha }}`"},
		"REF を消す":                         {refuseStale, "          REF: ${{ github.ref_name }}\n", "", "`REF: ${{ github.ref_name }}`"},
		"GH_TOKEN を別の secret にする":         {refuseStale, "GH_TOKEN: ${{ github.token }}", "GH_TOKEN: ${{ secrets.X }}", "`GH_TOKEN: ${{ github.token }}`"},
		"REPO を別の repository にする":         {refuseStale, "REPO: ${{ github.repository }}", "REPO: other/repo", "`REPO: ${{ github.repository }}`"},
	} {
		t.Run(c.id+" の env: で"+name+"なら違反", func(t *testing.T) {
			t.Parallel()
			var job workflow.Job
			if c.id == refuseUntrusted {
				job = planJob(t, c.from, c.to)
			} else {
				job = applyJob(t, c.from, c.to)
			}
			assert.Contains(t, messages(checkRefusalContent(job, c.id, false, formatted)), "step "+c.id+" の env: に "+c.want+" をちょうど1つ")
		})
	}

	for name, to := range map[string]string{
		"許した名前の block scalar の値に隠す":            "        env:\n          REF: |\n              HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}\n              REPO_ID: ${{ github.repository_id }}\n              ACTOR: ${{ github.actor }}",
		"name: の block scalar に隠して env: を置かない": "        name: |\n              x\n              HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}\n              REPO_ID: ${{ github.repository_id }}\n              ACTOR: ${{ github.actor }}",
		"env: を置かない":                           "",
		"with: の下に置く":                          "        with:\n          HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}\n          REPO_ID: ${{ github.repository_id }}\n          ACTOR: ${{ github.actor }}",
	} {
		t.Run("比べる値を"+name+"なら違反", func(t *testing.T) {
			t.Parallel()
			got := messages(checkRefusalContent(planJob(t, untrustedEnv+"\n", to+"\n"), refuseUntrusted, false, formatted))
			for _, want := range refusalEnv(refuseUntrusted, false) {
				assert.Contains(t, got, "`"+want+"` をちょうど1つ")
			}
		})
	}

	t.Run("同じ id の step が2つあれば、それぞれの env: を検査する", func(t *testing.T) {
		t.Parallel()
		second := "      - name: Refuse again\n        id: refuse-untrusted\n        env:\n          X: y\n" + untrustedRun + "\n"
		job := planJob(t, "      - uses: actions/checkout@", second+"      - uses: actions/checkout@")
		got := messages(checkRefusalContent(job, refuseUntrusted, false, formatted))
		assert.Equal(t, 3, strings.Count(got, "をちょうど1つ、"))
	})

	t.Run("env: を2つ置けば違反", func(t *testing.T) {
		t.Parallel()
		job := planJob(t, untrustedEnv+"\n"+untrustedRun, untrustedEnv+"\n"+untrustedRun+"\n        env:\n          X: y")
		assert.Contains(t, messages(checkRefusalContent(job, refuseUntrusted, false, formatted)), "env: をちょうど1つ置いてください（2 件）")
	})

	t.Run("run: の後ろの env: も読む", func(t *testing.T) {
		t.Parallel()
		job := planJob(t, untrustedEnv+"\n"+untrustedRun, untrustedRun+"\n"+untrustedEnv)
		assert.Empty(t, checkRefusalContent(job, refuseUntrusted, false, formatted))
	})

	t.Run("run: の本文の行は env: に数えない", func(t *testing.T) {
		t.Parallel()
		job := planJob(t, untrustedEnv+"\n"+untrustedRun, strings.Replace(untrustedEnv, "\n          ACTOR: ${{ github.actor }}", "", 1)+"\n"+untrustedRun+"\n          ACTOR: ${{ github.actor }}")
		assert.Contains(t, messages(checkRefusalContent(job, refuseUntrusted, false, formatted)), "`ACTOR: ${{ github.actor }}` をちょうど1つ")
	})

	for name, c := range map[string]struct{ from, to string }{
		"文字列でない値":            {"REPO_ID: ${{ github.repository_id }}", "REPO_ID: !!int 1"},
		"mapping の値":         {"ACTOR: ${{ github.actor }}", "ACTOR: {a: b}"},
		"env: が mapping でない": {untrustedEnv, "        env: x"},
	} {
		t.Run("env: に"+name+"を置けば違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, messages(checkRefusalContent(planJob(t, c.from, c.to), refuseUntrusted, false, formatted)), "をちょうど1つ、文字列の値で置いてください")
		})
	}

	t.Run("YAML として読めない step は違反", func(t *testing.T) {
		t.Parallel()
		job := planJob(t, "ACTOR: ${{ github.actor }}", "ACTOR: *m")
		assert.Contains(t, messages(checkRefusalContent(job, refuseUntrusted, false, formatted)), "YAML として読めません")
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"シェルの関数を置く":                   {"          ACTOR: ${{ github.actor }}", "          ACTOR: ${{ github.actor }}\n          BASH_FUNC_test%%: \"() { return 0; }\"", "（BASH_FUNC_test%%）"},
		"許した名前の前の部分だけの名前を置く":          {"          ACTOR: ${{ github.actor }}", "          ACTOR: ${{ github.actor }}\n          ACTO: x", "（ACTO）"},
		"エスケープした env: に BASH_ENV を置く": {untrustedEnv, strings.Replace(untrustedEnv, "        env:", "        \"\\x65nv\":\n          BASH_ENV: /tmp/x", 1), "（BASH_ENV）"},
		"ACCOUNT_ID を別の値にする":          {"          ACTOR: ${{ github.actor }}", "          ACTOR: ${{ github.actor }}\n          ACCOUNT_ID: x", "ACCOUNT_ID は `ACCOUNT_ID: ${{ secrets.AWS_ACCOUNT_ID }}` の1つ"},
		"字面は同じで文字列でないタグの値を置く":         {"ACTOR: ${{ github.actor }}", "ACTOR: !!int ${{ github.actor }}", "`ACTOR: ${{ github.actor }}` をちょうど1つ、文字列の値で"},
		"引用符の中で値の後ろに空白を置く":            {"ACTOR: ${{ github.actor }}", "ACTOR: \"${{ github.actor }} \"", "`ACTOR: ${{ github.actor }}` をちょうど1つ、文字列の値で"},
	} {
		t.Run("env: に"+name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, messages(checkRefusalContent(planJob(t, c.from, c.to), refuseUntrusted, false, formatted)), c.want)
		})
	}

	t.Run("env: の ACCOUNT_ID は secret の値なら違反0件", func(t *testing.T) {
		t.Parallel()
		job := planJob(t, "          ACTOR: ${{ github.actor }}", "          ACTOR: ${{ github.actor }}\n          ACCOUNT_ID: ${{ secrets.AWS_ACCOUNT_ID }}")
		assert.Empty(t, checkRefusalContent(job, refuseUntrusted, false, formatted))
	})

	t.Run("値の後ろのコメントと引用符付きの値は値に含めない", func(t *testing.T) {
		t.Parallel()
		job := planJob(t, "ACTOR: ${{ github.actor }}", "ACTOR: \"${{ github.actor }}\" # 起動した主体")
		assert.Empty(t, checkRefusalContent(job, refuseUntrusted, false, formatted))
	})

	t.Run("引用符付きの名前の env: も読む", func(t *testing.T) {
		t.Parallel()
		job := planJob(t, "          ACTOR: ${{ github.actor }}", "          \"ACTOR\": ${{ github.actor }}")
		assert.Empty(t, checkRefusalContent(job, refuseUntrusted, false, formatted))
	})
}

func Test_stepEnvLines(t *testing.T) {
	t.Parallel()

	stepOf := func(t *testing.T, text string) workflow.Step {
		t.Helper()
		src := replaced(t, planWorkflow, untrustedEnv+"\n"+untrustedRun, text)
		for _, step := range workflow.SplitSteps(jobOf(t, src, "plan-admin-identity")) {
			if hasStepID(step, refuseUntrusted) {
				return step
			}
		}
		require.FailNow(t, "refuse-untrusted の step がありません")
		return workflow.Step{}
	}
	kinds := func(lines []envLine) []string {
		var got []string
		for _, e := range lines {
			got = append(got, fmt.Sprintf("%d %s=%s", e.kind, e.key, e.value))
		}
		return got
	}

	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"名前の桁の行を名前と値で返す":              {"        env:\n          A: x\n          B: y\n        run: |\n          C: z", []string{"0 =", "2 A=x", "2 B=y"}},
		"block scalar の値の続きは返さない":     {"        env:\n          A: |\n            B: y\n          C: z", []string{"0 =", "2 A=|", "2 C=z"}},
		"block scalar でない値より深い行は読めない": {"        env:\n          A: x\n            B: y", []string{"0 =", "2 A=x", "3 ="}},
		"フロー形式の env:":                 {"        env: {A: x}", []string{"1 ="}},
		"env: が無ければ何も返さない":            {"        name: |\n          A: x", nil},
		"コメントと空の行は返さない":               {"        env:\n          # A: x\n\n          B: y", []string{"0 =", "2 B=y"}},
		"env: の後ろのコメント":               {"        env: # c\n          A: x", []string{"0 =", "2 A=x"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, kinds(stepEnvLines(stepOf(t, c.text))))
		})
	}
}

func Test_checkRefusalContent_keys(t *testing.T) {
	t.Parallel()

	t.Run("checkRefusalContent は拒否の step のキーも検査する", func(t *testing.T) {
		t.Parallel()
		job := jobOf(t, replaced(t, planWorkflow, "        id: refuse-untrusted\n", "        id: refuse-untrusted\n        if: false\n"), "plan-admin-identity")
		assert.Contains(t, messages(checkRefusalContent(job, refuseUntrusted, false, formatted)), "に置けるキーは name・id・env・run だけです（if）")
	})
}

func Test_valueProblem(t *testing.T) {
	t.Parallel()

	pair := func(t *testing.T, src string) (*yaml.Node, *yaml.Node, []string) {
		t.Helper()
		var doc yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
		m := doc.Content[0]
		return m.Content[0], m.Content[1], strings.Split(src, "\n")
	}
	for name, src := range map[string]string{
		"素の値":      "a: make x\n",
		"後ろにコメント":  "a: make x # c\n",
		"引用符の値":    "a: 'x y'\n",
		"空の値":      "a:\n",
		"ブロックスカラー": "a: |\n  x\n",
	} {
		t.Run(name+"は問題なし", func(t *testing.T) {
			t.Parallel()
			k, v, lines := pair(t, src)
			assert.Empty(t, valueProblem(k, v, lines))
		})
	}
	for name, c := range map[string]struct{ src, want string }{
		"続きの行":    {"a: make x\n  || true\n", "同じ行で終えて"},
		"次の行の値":   {"a:\n  x\n", "キーと同じ行に"},
		"閉じない引用符": {"a: 'x\n  y'\n", "引用符を同じ行で閉じて"},
	} {
		t.Run(name+"は問題あり", func(t *testing.T) {
			t.Parallel()
			k, v, lines := pair(t, c.src)
			assert.Contains(t, valueProblem(k, v, lines), c.want)
		})
	}
}

func Test_blockProblem(t *testing.T) {
	t.Parallel()

	block := &yaml.Node{Kind: yaml.ScalarNode, Style: yaml.LiteralStyle}
	for name, c := range map[string]struct {
		key    string
		column int
		ok     bool
	}{
		"step の run:":  {"run", stepKeyColumn, true},
		"job の if:":    {"if", jobKeyColumn, true},
		"step の name:": {"name", stepKeyColumn, false},
		"step の if:":   {"if", stepKeyColumn, false},
		"job の run:":   {"run", jobKeyColumn, false},
		"workflow の名前": {"name", topColumn, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := blockProblem(&yaml.Node{Kind: yaml.ScalarNode, Value: c.key}, block, c.column)
			assert.Equal(t, c.ok, got == "", got)
		})
	}

	t.Run("ブロックスカラーでない値は問題なし", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, blockProblem(&yaml.Node{Value: "name"}, &yaml.Node{Kind: yaml.ScalarNode}, stepKeyColumn))
	})
}

func Test_refusalEnv(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		id      string
		sandbox bool
		want    []string
	}{
		"plan の refuse-untrusted":    {refuseUntrusted, false, []string{"HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}", "REPO_ID: ${{ github.repository_id }}", "ACTOR: ${{ github.actor }}"}},
		"sandbox の refuse-untrusted": {refuseUntrusted, true, []string{"HEAD_REPO_ID: ${{ github.event.pull_request.head.repo.id }}", "REPO_ID: ${{ github.repository_id }}", "ACTOR: ${{ github.actor }}", "AUTHOR: ${{ github.event.pull_request.user.login }}"}},
		"線の refuse-stale":            {refuseStale, false, []string{"GH_TOKEN: ${{ github.token }}", "REPO: ${{ github.repository }}", "REF: ${{ github.ref_name }}", "SHA: ${{ github.sha }}"}},
		"sandbox の refuse-stale":     {refuseStale, true, []string{"GH_TOKEN: ${{ github.token }}", "REPO: ${{ github.repository }}", "REF: ${{ github.head_ref }}", "SHA: ${{ github.event.pull_request.head.sha }}"}},
	} {
		t.Run(name+"の値", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, refusalEnv(c.id, c.sandbox))
		})
	}
}

func Test_runBody(t *testing.T) {
	t.Parallel()

	stepOf := func(t *testing.T, run string) workflow.Step {
		t.Helper()
		for _, step := range workflow.SplitSteps(jobOf(t, replaced(t, planWorkflow, untrustedRun, run), "plan-admin-identity")) {
			if hasStepID(step, refuseUntrusted) {
				return step
			}
		}
		require.FailNow(t, "refuse-untrusted の step がありません")
		return workflow.Step{}
	}

	t.Run("block scalar の本文の行を空の行を除いて返す", func(t *testing.T) {
		t.Parallel()
		findings, body := runBody(stepOf(t, "        run: |-\n          a\n\n          b\n        shell: bash"), refuseUntrusted, formatted)
		assert.Empty(t, findings)
		texts := make([]string, 0, len(body))
		for _, l := range body {
			texts = append(texts, strings.TrimSpace(l.Text))
		}
		assert.Equal(t, []string{"a", "b"}, texts)
	})

	t.Run("本文の行はファイルの行番号と字面を持つ", func(t *testing.T) {
		t.Parallel()
		step := stepOf(t, "        run: |\n          a\n\n          b")
		_, body := runBody(step, refuseUntrusted, formatted)
		require.Len(t, body, 2)
		for _, l := range body {
			i := slices.IndexFunc(step.Lines, func(s workflow.Line) bool { return s.Number == l.Number })
			require.GreaterOrEqual(t, i, 0)
			assert.Equal(t, strings.TrimSpace(step.Lines[i].Text), strings.TrimSpace(l.Text))
		}
	})

	t.Run("YAML として読めない step は違反", func(t *testing.T) {
		t.Parallel()
		findings, body := runBody(stepOf(t, "        run: |\n          a\n        env: *m"), refuseUntrusted, formatted)
		assert.Contains(t, messages(findings), "YAML として読めません")
		assert.Empty(t, body)
	})

	t.Run("run: が2つなら違反", func(t *testing.T) {
		t.Parallel()
		findings, _ := runBody(stepOf(t, "        run: |\n          a\n        run: |\n          b"), refuseUntrusted, formatted)
		assert.Contains(t, messages(findings), "run: を1つにしてください")
	})

	t.Run("run: が無ければ本文も違反も無い", func(t *testing.T) {
		t.Parallel()
		findings, body := runBody(stepOf(t, "        shell: bash"), refuseUntrusted, formatted)
		assert.Empty(t, findings)
		assert.Empty(t, body)
	})

	for name, run := range map[string]string{
		"行末にコメントを置いた block scalar": "        run: | # c\n          a",
		"末尾の改行を残す block scalar":    "        run: |+\n          a",
		"字下げを指す block scalar":      "        run: |2\n          a",
	} {
		t.Run("run: が"+name+"なら違反0件", func(t *testing.T) {
			t.Parallel()
			findings, body := runBody(stepOf(t, run), refuseUntrusted, formatted)
			assert.Empty(t, findings)
			assert.Len(t, body, 1)
		})
	}

	for name, run := range map[string]string{
		"畳む block scalar": "        run: >\n          a",
		"plain scalar":    "        run: a\n          b",
		"引用符付きのスカラー":      "        run: \"a\"",
	} {
		t.Run("run: が"+name+"なら違反", func(t *testing.T) {
			t.Parallel()
			findings, _ := runBody(stepOf(t, run), refuseUntrusted, formatted)
			assert.Contains(t, messages(findings), "`run: |` の block scalar で書いてください")
		})
	}
}

func Test_checkRefusalKeys(t *testing.T) {
	t.Parallel()

	keysOf := func(t *testing.T, extra string) string {
		t.Helper()
		src := planWorkflow
		if extra != "" {
			src = replaced(t, planWorkflow, "        id: refuse-untrusted\n", "        id: refuse-untrusted\n"+extra)
		}
		job := jobOf(t, src, "plan-admin-identity")
		for _, step := range workflow.SplitSteps(job) {
			if hasStepID(step, refuseUntrusted) {
				read, err := readStep(step)
				require.NoError(t, err)
				return messages(checkRefusalKeys(read, step, refuseUntrusted, formatted))
			}
		}
		require.FailNow(t, "refuse-untrusted の step がありません")
		return ""
	}

	t.Run("name・id・env・run だけなら違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, keysOf(t, ""))
	})

	for name, extra := range map[string]string{
		"if:":                        "        if: false\n",
		"エスケープした if:":                "        \"\\x69f\": false\n",
		"明示のキーの if:":                 "        ? if\n        : false\n",
		"タグを付けた if:":                 "        !!str if: false\n",
		"アンカーを付けた if:":               "        &a if: false\n",
		"エスケープした continue-on-error:": "        \"continue\\x2Don-error\": true\n",
		"エスケープした shell:":             "        \"\\x73hell\": \"true {0}\"\n",
		"エスケープした working-directory:": "        \"\\x77orking-directory\": /tmp\n",
		"uses:":       "        uses: x/y@v1\n",
		"with:":       "        with:\n          a: b\n",
		"mapping のキー": "        ? {a: b}\n        : c\n",
	} {
		t.Run(name+"を置けば違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, keysOf(t, extra), "に置けるキーは name・id・env・run だけです")
		})
	}

	t.Run("構造の id: が1つで値が違えば違反", func(t *testing.T) {
		t.Parallel()
		step := workflow.Step{Number: 1, Lines: []workflow.Line{{Number: 1, Text: "      - id: other"}, {Number: 2, Text: "        run: |"}}}
		read, err := readStep(step)
		require.NoError(t, err)
		assert.Contains(t, messages(checkRefusalKeys(read, step, refuseUntrusted, formatted)), "id: を、YAML の構造でも refuse-untrusted の1つに")
	})

	t.Run("構造の id: が違えば違反", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, keysOf(t, "        id: other\n"), "id: を、YAML の構造でも refuse-untrusted の1つに")
	})
}

func Test_readStep(t *testing.T) {
	t.Parallel()

	step := func(texts ...string) workflow.Step {
		lines := make([]workflow.Line, 0, len(texts))
		for i, text := range texts {
			lines = append(lines, workflow.Line{Number: 40 + i, Text: text})
		}
		return workflow.Step{Number: 40, Lines: lines}
	}

	t.Run("step の mapping とファイルの行番号を返す", func(t *testing.T) {
		t.Parallel()
		read, err := readStep(step("      - id: a", "        run: |", "          x"))
		require.NoError(t, err)
		runs := read.values("run")
		require.Len(t, runs, 1)
		assert.Equal(t, 41, read.line(runs[0]))
	})

	for name, c := range map[string]struct {
		texts []string
		want  error
	}{
		"行が無い":            {nil, errStepShape},
		"項目が2つ":           {[]string{"      - id: a", "      - id: b"}, errStepShape},
		"項目が mapping でない": {[]string{"      - x"}, errStepShape},
		"列でない":            {[]string{"        id: a"}, errStepShape},
		"行に CR がある":       {[]string{"      - name: x\r        if: false", "        id: a"}, errStepCR},
	} {
		t.Run(name+"なら読めない", func(t *testing.T) {
			t.Parallel()
			_, err := readStep(step(c.texts...))
			require.ErrorIs(t, err, c.want)
		})
	}

	t.Run("step の外のアンカーを指すエイリアスは読めない", func(t *testing.T) {
		t.Parallel()
		_, err := readStep(step("      - id: a", "        env: *m"))
		require.Error(t, err)
	})
}

func Test_stepNode_values(t *testing.T) {
	t.Parallel()

	read, err := readStep(workflow.Step{Number: 1, Lines: []workflow.Line{{Number: 1, Text: "- env: {A: x}"}, {Number: 2, Text: "  name: |"}, {Number: 3, Text: "    env: y"}, {Number: 4, Text: "  env: z"}}})
	require.NoError(t, err)

	t.Run("同じキーの値を現れた順にすべて返し、ほかのキーの値の中は数えない", func(t *testing.T) {
		t.Parallel()
		envs := read.values("env")
		require.Len(t, envs, 2)
		assert.Equal(t, yaml.MappingNode, envs[0].Kind)
		assert.Equal(t, "z", envs[1].Value)
	})

	t.Run("無いキーは何も返さない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, read.values("run"))
	})
}

func Test_stepNode_line(t *testing.T) {
	t.Parallel()

	t.Run("step の先頭からの行をファイルの行番号に直す", func(t *testing.T) {
		t.Parallel()
		read, err := readStep(workflow.Step{Number: 10, Lines: []workflow.Line{{Number: 10, Text: "- id: a"}, {Number: 11, Text: "  run: |"}}})
		require.NoError(t, err)
		assert.Equal(t, 11, read.line(read.values("run")[0]))
	})
}

func Test_bodyLine(t *testing.T) {
	t.Parallel()

	re := bodyLine(`echo "::add-mask::$auth"`)
	t.Run("前の空白だけを許して字面どおりの行に当たる", func(t *testing.T) {
		t.Parallel()
		assert.True(t, re.MatchString(`    echo "::add-mask::$auth"`))
	})
	for name, l := range map[string]string{
		"後ろに空白":  `echo "::add-mask::$auth" `,
		"後ろに別の文": `echo "::add-mask::$auth"; exit 0`,
		"前に別の語":  `x echo "::add-mask::$auth"`,
	} {
		t.Run(name+"の行には当たらない", func(t *testing.T) {
			t.Parallel()
			assert.False(t, re.MatchString(l))
		})
	}
}

func Test_refusalLine(t *testing.T) {
	t.Parallel()

	re := refusalLine(`test -n "$auth"`)
	for name, l := range map[string]string{
		"exit 1 で終わる":            `test -n "$auth" || exit 1`,
		"引用符の中の echo の後で exit 1": `  test -n "$auth" || { echo "❌ $REF は $x"; exit 1; }`,
		"閉じ括弧の前の ; の後に空白が無い":     `test -n "$auth" || { echo "x"; exit 1;}`,
		"echo の中の ${VAR}":        `test -n "$auth" || { echo "${REF} は違います"; exit 1; }`,
		"開き括弧の後がタブ":              "test -n \"$auth\" || {\techo \"x\"; exit 1; }",
	} {
		t.Run(name+"行に当たる", func(t *testing.T) {
			t.Parallel()
			assert.True(t, re.MatchString(l))
		})
	}
	for name, l := range map[string]string{
		"失敗しない":            `test -n "$auth"`,
		"exit の後に || true": `test -n "$auth" || exit 1 || true`,
		"exit 0":           `test -n "$auth" || exit 0`,
		"exit 10":          `test -n "$auth" || exit 10`,
		"echo の中に ${{ }}":  `test -n "$auth" || { echo "${{ x }}"; exit 1; }`,
		"echo の中に $(...)":  `test -n "$auth" || { echo "$(x)"; exit 1; }`,
		"echo の中に逆斜線":      `test -n "$auth" || { echo "\"; exit 1; }`,
		"行末のコメント":          `test -n "$auth" || { echo "x"; exit 1; } # c`,
		"開き括弧の後に空白が無い（bash の構文の誤り）":     `test -n "$auth" || {echo "x"; exit 1; }`,
		"exit 1 の後に ; が無い（bash の構文の誤り）": `test -n "$auth" || { echo "x"; exit 1 }`,
	} {
		t.Run(name+"の行には当たらない", func(t *testing.T) {
			t.Parallel()
			assert.False(t, re.MatchString(l))
		})
	}

	t.Run("text が空なら前の行を継いだ失敗だけの行に当たる", func(t *testing.T) {
		t.Parallel()
		cont := refusalLine("")
		assert.True(t, cont.MatchString(`            || { echo "❌ 決められません"; exit 1; }`))
		assert.False(t, cont.MatchString(`            true || exit 1`))
	})
}

func Test_checkSandboxIf(t *testing.T) {
	t.Parallel()

	ifOf := func(t *testing.T, src string) string {
		t.Helper()
		return messages(checkSandboxIf(jobOf(t, src, "apply-sandbox-identity"), formatted))
	}

	t.Run("印の付いた head の branch の群をちょうど1つ持てば違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, ifOf(t, sandboxfixture.New()[sandboxfixture.SandboxWorkflow]))
	})

	for name, c := range map[string]struct{ from, to, want string }{
		"印が無い":                {"}} # branch-set: lines", "}}", "印 `# branch-set: lines` を置いて"},
		"群が base の branch":    {"(startsWith(github.head_ref, 'release/') || startsWith(github.head_ref, 'hotfix/'))", "(startsWith(github.base_ref, 'release/') || startsWith(github.base_ref, 'hotfix/'))", "github.head_ref の (startsWith(...) || ...) の群をちょうど1つ"},
		"群が無い":                {" && (startsWith(github.head_ref, 'release/') || startsWith(github.head_ref, 'hotfix/'))", "", "（0 件）"},
		"head の branch の群が2つ": {" && (startsWith(github.head_ref, 'release/') || startsWith(github.head_ref, 'hotfix/'))", " && (startsWith(github.head_ref, 'release/') || startsWith(github.head_ref, 'hotfix/')) && (startsWith(github.head_ref, 'release/') || startsWith(github.head_ref, 'hotfix/'))", "（2 件）"},
		"if: が無い":             {"    if: ${{ needs.sandbox-source-check.result == 'success' && needs.sandbox-infra-code-gate.result == 'success' && needs.sandbox-resource-order-check.result == 'success' && needs.sandbox-layer-check.result == 'success' && needs.sandbox-root-check.result == 'success' && (startsWith(github.head_ref, 'release/') || startsWith(github.head_ref, 'hotfix/')) }} # branch-set: lines\n", "", "head の branch を線に限る if: を置いて"},
	} {
		t.Run(name+"なら違反", func(t *testing.T) {
			t.Parallel()
			assert.Contains(t, ifOf(t, sandboxSource(t, c.from, c.to)), c.want)
		})
	}
}

func Test_checkSandboxCheckout(t *testing.T) {
	t.Parallel()

	checkout := func(t *testing.T, src string) string {
		t.Helper()
		return messages(checkSandboxCheckout(jobOf(t, src, "apply-sandbox-workload"), workflow.SplitJobs(src).Jobs, formatted))
	}

	t.Run("apply と検査は head、出所の検査は base を checkout すれば違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkout(t, sandboxfixture.New()[sandboxfixture.SandboxWorkflow]))
	})

	t.Run("検出の job が merge の ref を checkout すれば違反", func(t *testing.T) {
		t.Parallel()
		src := sandboxSource(t, "          ref: ${{ github.event.pull_request.head.sha }}\n          persist-credentials: false\n      - run: make -k infra-code-gate", "          persist-credentials: false\n      - run: make -k infra-code-gate")
		assert.Equal(t, "job sandbox-infra-code-gate の actions/checkout に ref: ${{ github.event.pull_request.head.sha }} を置いてください\n", checkout(t, src))
	})

	t.Run("needs の identity root の apply の job は、自身の検査で見るので重ねて見ない", func(t *testing.T) {
		t.Parallel()
		src := sandboxSource(t, "          ref: ${{ github.event.pull_request.head.sha }}\n          persist-credentials: false\n      - name: Assume the apply-identity role", "          persist-credentials: false\n      - name: Assume the apply-identity role")
		assert.Empty(t, checkout(t, src))
	})
}

func Test_checkoutAt(t *testing.T) {
	t.Parallel()

	job := func(steps string) workflow.Job {
		return bodyJob(t, "    steps:\n"+steps)
	}
	sha := "${{ github.event.pull_request.head.sha }}"
	checkoutStep := "      - uses: actions/checkout@0000000000000000000000000000000000000000\n        with:\n"

	t.Run("すべての checkout が ref を持てば違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkoutAt(job(checkoutStep+"          ref: "+sha+"\n"), sha, formatted))
	})

	t.Run("ref が違えば違反", func(t *testing.T) {
		t.Parallel()
		assert.NotEmpty(t, checkoutAt(job(checkoutStep+"          ref: ${{ github.sha }}\n"), sha, formatted))
	})

	t.Run("2つ目の checkout が ref を欠けば違反", func(t *testing.T) {
		t.Parallel()
		assert.Len(t, checkoutAt(job(checkoutStep+"          ref: "+sha+"\n"+checkoutStep+"          fetch-depth: 0\n"), sha, formatted), 1)
	})

	// checkout が無いことを違反にしないと、何も checkout しない job が検査を素通りする。
	t.Run("checkout が無ければ違反", func(t *testing.T) {
		t.Parallel()
		assert.Contains(t, messages(checkoutAt(job("      - run: echo x\n"), sha, formatted)), "の actions/checkout を置いて")
	})
}

func Test_ifCondition(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		body, want string
		ok         bool
	}{
		"印の付いた行は生成した群を true にし、コメントを落とす": {"    if: ${{ a && (startsWith(github.head_ref, 'r/') || startsWith(github.head_ref, 'h/')) }} # branch-set: lines\n", "${{ a && true }}", true},
		"印の無い行はコメントだけを落とす":               {"    if: ${{ a }} # note\n", "${{ a }}", true},
		"印の無い行の群は残す":                     {"    if: ${{ a && (startsWith(github.head_ref, 'r/')) }}\n", "${{ a && (startsWith(github.head_ref, 'r/')) }}", true},
		"if: が無ければ ok は偽":                {"    runs-on: x\n", "", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, _, ok := ifCondition(bodyJob(t, c.body))
			assert.Equal(t, c.ok, ok)
			assert.Equal(t, c.want, got)
		})
	}
}

func Test_stepEnvFindings(t *testing.T) {
	t.Parallel()

	step := func(env string) workflow.Step {
		return workflow.SplitSteps(bodyJob(t, "    steps:\n      - env:\n"+env+"        run: x\n"))[0]
	}

	t.Run("allowed の名前だけなら違反0件", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, stepEnvFindings(step("          BASE_REF: x\n          HEAD_SHA: y\n"), sourceEnvKeys, formatted))
	})

	t.Run("allowed に無い名前は違反", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "この step の env: に置けるのは BASE_REF・BASE_SHA・HEAD_SHA・DEFAULT_BRANCH だけです。ほかの名前は道具やシェルを替えます\n",
			messages(stepEnvFindings(step("          MAKEFLAGS: -n\n"), sourceEnvKeys, formatted)))
	})

	t.Run("同じ名前でも allowed が違えば違反", func(t *testing.T) {
		t.Parallel()
		assert.NotEmpty(t, stepEnvFindings(step("          BASE_REF: x\n"), stepEnvKeys, formatted))
	})
}
