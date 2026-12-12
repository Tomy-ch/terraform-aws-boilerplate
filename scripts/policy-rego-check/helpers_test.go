package main

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/harden"
)

// tree は files（`/` 区切りの相対パスから中身）を一時ディレクトリに置き、そのパスを返す。
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	base := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(base, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	}
	return base
}

// lines は、行を改行でつなぎ、最後にも改行を置く。YAML の字下げを Go の raw string に書かないため。
func lines(ls ...string) string { return strings.Join(ls, "\n") + "\n" }

const (
	fixtureTool = `package main

import (
	"bytes"
	"context"
	"os/exec"
)

func a(ctx context.Context, dir, sel string) ([]byte, error) {
	return output(exec.CommandContext(ctx, "opa", "test", "x", sel), dir)
}

func b(dir string) ([]byte, error) { return output(exec.Command("conftest", "--version"), dir) }

func output(cmd *exec.Cmd, dir string) ([]byte, error) {
	var out bytes.Buffer
	cmd.Dir = dir
	cmd.Stdout = &out
	err := cmd.Run()
	return out.Bytes(), err
}

var _ *exec.ExitError
`
	fixtureMain   = "package main\n\nimport (\n\t\"fmt\"\n\n\t\"github.com/cockroachdb/errors\"\n\n\t\"example.com/m/lib/helper\"\n)\n\nfunc main() { fmt.Println(helper.X, errors.New(\"x\")) }\n"
	fixtureCheck  = "package main\n\nimport (\n\t\"gopkg.in/yaml.v3\"\n\n\t\"example.com/m/lib/helper\"\n)\n\nvar _ = yaml.Node{}\n\nconst _ = helper.X\n"
	fixtureHelper = "package helper\n\nconst X = 1\n"
)

func head(tools string) []string {
	out := []string{
		"      - name: Harden the runner",
		"        id: harden-runner",
		"        continue-on-error: true",
		"        uses: bullfrogsec/bullfrog@x",
	}
	out = append(out, harden.Recovery()...)
	return append(out,
		"      - name: Harden the runner (retry)",
		"        id: harden-runner-retry",
		"        uses: bullfrogsec/bullfrog@x",
		"      - name: Checkout",
		"        uses: actions/checkout@x",
		"        with:",
		"          persist-credentials: false",
		"      - name: Setup mise",
		"        uses: ./.github/actions/setup-mise",
		"        with:",
		"          tools: "+tools,
		"          github-token: ${{ secrets.GITHUB_TOKEN }}",
	)
}

func runSteps(last string, env ...string) []string {
	out := []string{
		"      - name: Build check",
		"        run: GOWORK=off go -C scripts build -mod=readonly -o ../tmp/bin/policy-rego-check ./policy-rego-check",
		"      - name: Check",
		"        run: ./tmp/bin/policy-rego-check",
		"      - name: Build",
		"        run: GOWORK=off go -C scripts build -mod=readonly -o ../tmp/bin/policy-rego ./policy-rego",
		"      - name: Entry",
	}
	if len(env) > 0 {
		out = append(out, "        env:")
		for _, e := range env {
			out = append(out, "          "+e)
		}
	}
	return append(out, "        run: "+last)
}

func fixtureWorkflowLines() []string {
	out := []string{
		"name: x",
		"on: push",
		"permissions: {}",
		"jobs:",
		"  tf-policy-rego:",
		"    name: shard",
		"    runs-on: ubuntu-24.04",
		"    strategy:",
		"      matrix:",
		"        shard: [1, 2]",
		"    steps:",
	}
	out = append(out, head("aqua:open-policy-agent/conftest aqua:open-policy-agent/opa go")...)
	out = append(out, runSteps(`./tmp/bin/policy-rego shard -shard "$SHARD"`, `SHARD: ${{ matrix.shard }}/${{ strategy.job-total }}`)...)
	out = append(out,
		"      - name: Upload",
		"        if: (steps.harden-runner.outcome == 'success' || steps.harden-runner-retry.outcome == 'success') && always()",
		"        uses: actions/upload-artifact@x",
		"        with:",
		"          name: tf-policy-rego-${{ matrix.shard }}",
		"          path: tmp/tf-policy/reports/",
		"          if-no-files-found: error",
		"          retention-days: 1",
		"  tf-policy:",
		"    needs: [tf-policy-rego, tf-policy-plan]",
		"    if: ${{ always() }}",
		"    runs-on: ubuntu-24.04",
		"    steps:",
	)
	out = append(out, head("go")...)
	out = append(out,
		"      - name: Download",
		"        uses: actions/download-artifact@x",
		"        with:",
		"          pattern: tf-policy-rego-*",
		"          path: ${{ runner.temp }}/tf-policy-reports",
		"          merge-multiple: true",
	)
	out = append(out, runSteps(`./tmp/bin/policy-rego verify -reports "$REPORTS" -shards "$TF_POLICY_SHARDS" -rego-result "$REGO" -plan-result "$PLAN"`,
		"REPORTS: ${{ runner.temp }}/tf-policy-reports", "TF_POLICY_SHARDS: 2", "REGO: ${{ needs.tf-policy-rego.result }}", "PLAN: ${{ needs.tf-policy-plan.result }}")...)
	return out
}

func fixtureFiles() map[string]string {
	return map[string]string{
		"scripts/go.mod":                         "module example.com/m\n\ngo 1.27\n",
		"scripts/policy-rego/main.go":            fixtureMain,
		"scripts/policy-rego/tool.go":            fixtureTool,
		"scripts/policy-rego/main_test.go":       "package main\n\nimport \"os/exec\"\n\nvar _ = exec.Command(\"terraform\")\n",
		"scripts/policy-rego-check/main.go":      fixtureCheck,
		"scripts/lib/helper/helper.go":           fixtureHelper,
		".github/workflows/terraform-gates.yaml": lines(fixtureWorkflowLines()...),
	}
}

func fixture(t *testing.T, override map[string]string) string {
	t.Helper()
	files := fixtureFiles()
	maps.Copy(files, override)
	return tree(t, files)
}

func contains(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
