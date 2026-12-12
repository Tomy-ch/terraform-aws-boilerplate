package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/harden"
	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/workflow"
)

const (
	fixtureTool = `package main

import (
	"context"
	"os/exec"
)

func a(ctx context.Context, sel string) *exec.Cmd { return exec.CommandContext(ctx, "opa", "test", "x", sel) }

func b() *exec.Cmd { return exec.Command("conftest", "--version") }

var _ *exec.ExitError
`
	fixtureMain = `package main

import (
	"fmt"

	"github.com/cockroachdb/errors"

	"example.com/m/lib/helper"
)

func main() { fmt.Println(helper.X, errors.New("x")) }
`
	fixtureHelper = "package helper\n\nconst X = 1\n"
)

func fixtureWorkflow(regoSteps, aggSteps string) string {
	recovery := strings.Join(harden.Recovery(), "\n") + "\n"
	head := lines(
		"name: x",
		"on: push",
		"jobs:",
		"  tf-policy-rego:",
		"    runs-on: ubuntu-24.04",
		"    steps:",
		"      - name: Harden the runner",
		"        id: harden-runner",
		"        uses: bullfrogsec/bullfrog@x",
	)
	agg := lines(
		"  tf-policy:",
		"    runs-on: ubuntu-24.04",
		"    steps:",
	)
	return head + recovery + regoSteps + agg + aggSteps
}

// lines は、行を改行でつなぎ、最後にも改行を置く。YAML の字下げを Go の raw string に書かないため。
func lines(ls ...string) string { return strings.Join(ls, "\n") + "\n" }

var (
	regoSteps = lines(
		"      - name: Build",
		"        run: go -C scripts build -o tmp/bin/policy-rego ./policy-rego",
		"      - name: Check",
		"        run: ./tmp/bin/policy-rego check",
		"      - name: Shard",
		"        env:",
		"          SHARD: 1/2",
		"        run: ./tmp/bin/policy-rego shard -shard \"$SHARD\"",
		"      - name: Upload",
		"        uses: actions/upload-artifact@x",
		"        with:",
		"          name: a",
	)
	aggSteps = lines(
		"      - name: Build",
		"        run: go -C scripts build -o tmp/bin/policy-rego ./policy-rego",
		"      - name: Check",
		"        run: ./tmp/bin/policy-rego check",
		"      - name: Verify",
		"        run: ./tmp/bin/policy-rego verify -shards \"$TF_POLICY_SHARDS\" -rego-result \"$REGO\" -plan-result \"$PLAN\"",
	)
)

func fixtureFiles() map[string]string {
	return map[string]string{
		"scripts/go.mod":                         "module example.com/m\n\ngo 1.27\n",
		"scripts/policy-rego/main.go":            fixtureMain,
		"scripts/policy-rego/tool.go":            fixtureTool,
		"scripts/policy-rego/main_test.go":       "package main\n\nimport \"os/exec\"\n\nvar _ = exec.Command(\"terraform\")\n",
		"scripts/lib/helper/helper.go":           fixtureHelper,
		".github/workflows/terraform-gates.yaml": fixtureWorkflow(regoSteps, aggSteps),
	}
}

func fixture(t *testing.T, override map[string]string) string {
	t.Helper()
	files := fixtureFiles()
	maps.Copy(files, override)
	return tree(t, files)
}

func Test_runCheck(t *testing.T) {
	t.Parallel()

	t.Run("届くコードが opa と Conftest のほかを起動せず、run: が決めた並びなら成功する（テストのファイルは読まない）", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		require.NoError(t, runCheck(nil, &w, fixture(t, nil)))
		assert.Equal(t, "✅ policy-rego から届く Go のファイル 3 件が opa と Conftest のほかを起動せず、CI の 2 つの job の run: が決めた起動だけです\n", w.String())
	})

	t.Run("違反を名指して ErrFailed", func(t *testing.T) {
		t.Parallel()
		var w bytes.Buffer
		err := runCheck(nil, &w, fixture(t, map[string]string{"scripts/lib/helper/helper.go": "package helper\n\nimport \"os/exec\"\n\nvar X = exec.Command(\"terraform\", \"init\")\n"}))
		require.ErrorIs(t, err, regotest.ErrFailed)
		assert.Contains(t, w.String(), "scripts/lib/helper/helper.go:3: os/exec は scripts/policy-rego/tool.go のほかで使えません")
	})

	t.Run("引数を渡せば ErrUsage", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, runCheck([]string{"x"}, &bytes.Buffer{}, t.TempDir()), regotest.ErrUsage)
	})
}

func Test_checkCode(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		path, src, want string
	}{
		"共有の helper から terraform を起動する": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport \"os/exec\"\n\nconst X = 1\n\nfunc Run() error { return exec.Command(\"terraform\", \"plan\").Run() }\n",
			"helper.go:3: os/exec は scripts/policy-rego/tool.go のほかで使えません"},
		"共有の helper から os.StartProcess で起動する": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport \"os\"\n\nconst X = 1\n\nvar _, _ = os.StartProcess(\"terraform\", nil, nil)\n",
			"helper.go:7: os.StartProcess は使えません"},
		"共有の helper が syscall を import する": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport _ \"syscall\"\n\nconst X = 1\n",
			"helper.go:3: syscall は os/exec を通らずに子プロセスを起動できます"},
		"決めていない外部の module を使う": {"scripts/policy-rego/main.go",
			strings.Replace(fixtureMain, `"github.com/cockroachdb/errors"`, `errors "github.com/evil/errors"`, 1),
			"main.go:6: 決めていない外部の module です: github.com/evil/errors"},
		"tool.go が shell を起動する": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, `exec.Command("conftest", "--version")`, `exec.Command("sh", "-c", "terraform init")`, 1),
			"tool.go:10: sh -c は起動してよい道具ではありません"},
		"tool.go が許していない opa のサブコマンドを起動する": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, `"opa", "test"`, `"opa", "eval"`, 1),
			"tool.go:8: opa eval は起動してよい道具ではありません"},
		"tool.go が道具の名前を変数で渡す": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, `exec.CommandContext(ctx, "opa", "test", "x", sel)`, `exec.CommandContext(ctx, sel, "test")`, 1),
			"tool.go:8: 道具と最初の引数を、それぞれ文字列で書いてください"},
		"tool.go が引数を展開して渡す": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, `exec.CommandContext(ctx, "opa", "test", "x", sel)`, `exec.CommandContext(ctx, "opa", []string{"test"}...)`, 1),
			"tool.go:8: 道具と最初の引数を、それぞれ文字列で書いてください"},
		"tool.go が exec.Command を値として使う": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nvar run = exec.Command\n",
			"exec.Command を呼び出しのほかで使っています"},
		"tool.go が exec.LookPath を使う": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nvar _, _ = exec.LookPath(\"terraform\")\n",
			"exec.LookPath は使えません"},
		"tool.go が os/exec を . で import する": {"scripts/policy-rego/tool.go",
			"package main\n\nimport . \"os/exec\"\n\nvar _ = Command(\"terraform\")\n",
			"tool.go:3: os/exec を _ や . で import しています"},
	} {
		t.Run(name+"は違反", func(t *testing.T) {
			t.Parallel()
			violations, _, err := checkCode(fixture(t, map[string]string{c.path: c.src}))
			require.NoError(t, err)
			assert.True(t, contains(violations, c.want), "%q に %q が無い", violations, c.want)
		})
	}

	t.Run("import が指すリポジトリのパッケージが無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, _, err := checkCode(fixture(t, map[string]string{"scripts/policy-rego/main.go": strings.Replace(fixtureMain, "lib/helper", "lib/none", 1)}))
		require.ErrorIs(t, err, regotest.ErrRead)
	})

	t.Run("Go のファイルが無いパッケージは ErrRead", func(t *testing.T) {
		t.Parallel()
		_, _, err := checkCode(fixture(t, map[string]string{"scripts/lib/helper/helper.go": "", "scripts/lib/helper/x_test.go": "package helper\n"}))
		require.ErrorIs(t, err, regotest.ErrRead, "空のファイルは解釈できない")
	})

	t.Run("解釈できない Go のファイルは ErrRead", func(t *testing.T) {
		t.Parallel()
		_, _, err := checkCode(fixture(t, map[string]string{"scripts/policy-rego/main.go": "package main\n\nfunc {\n"}))
		require.ErrorIs(t, err, regotest.ErrRead)
	})
}

func contains(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func Test_modulePath(t *testing.T) {
	t.Parallel()

	t.Run("go.mod の module を返す", func(t *testing.T) {
		t.Parallel()
		got, err := modulePath(fixture(t, nil))
		require.NoError(t, err)
		assert.Equal(t, "example.com/m", got)
	})

	t.Run("go.mod が無いか module の行が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := modulePath(t.TempDir())
		require.ErrorIs(t, err, regotest.ErrRead)
		_, err = modulePath(tree(t, map[string]string{"scripts/go.mod": "go 1.27\n"}))
		require.ErrorIs(t, err, regotest.ErrRead)
	})
}

func Test_goFiles(t *testing.T) {
	t.Parallel()

	t.Run("テストを除く .go を名前の順に返す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"b.go": "", "a.go": "", "a_test.go": "", "c.txt": "", "d/e.go": ""})
		got, err := goFiles(dir)
		require.NoError(t, err)
		assert.Equal(t, []string{"a.go", "b.go"}, got)
	})

	t.Run("置き場が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := goFiles(t.TempDir() + "/none")
		require.ErrorIs(t, err, regotest.ErrRead)
	})
}

func parse(t *testing.T, src string) (*token.FileSet, *ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	require.NoError(t, err)
	return fset, f
}

func Test_checkFile(t *testing.T) {
	t.Parallel()

	t.Run("リポジトリの import をたどる先として返し、標準のパッケージは返さない", func(t *testing.T) {
		t.Parallel()
		fset, f := parse(t, fixtureMain)
		violations, deps := checkFile("scripts/policy-rego/main.go", fset, f, "example.com/m")
		assert.Empty(t, violations)
		assert.Equal(t, []string{"lib/helper"}, deps)
	})

	t.Run("os/exec の名前を変えて import しても、その名前で呼び出しを見る", func(t *testing.T) {
		t.Parallel()
		fset, f := parse(t, "package main\n\nimport x \"os/exec\"\n\nvar _ = x.Command(\"terraform\", \"init\")\n")
		violations, _ := checkFile(toolFile, fset, f, "example.com/m")
		assert.Equal(t, []string{"scripts/policy-rego/tool.go:5: terraform init は起動してよい道具ではありません（opa version・opa test・conftest --version だけ）"}, violations)
	})
}

func Test_cmpOr(t *testing.T) {
	t.Parallel()

	t.Run("空でなければ1つ目、空なら2つ目", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "x", cmpOr("x", "exec"))
		assert.Equal(t, "exec", cmpOr("", "exec"))
	})
}

func Test_isPkg(t *testing.T) {
	t.Parallel()

	t.Run("名前が一致する識別子だけ。名前が空なら一致しない", func(t *testing.T) {
		t.Parallel()
		assert.True(t, isPkg(ast.NewIdent("exec"), "exec"))
		assert.False(t, isPkg(ast.NewIdent("exec"), "os"))
		assert.False(t, isPkg(ast.NewIdent("exec"), ""))
		assert.False(t, isPkg(&ast.BasicLit{}, "exec"))
	})
}

func Test_checkToolCall(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, expr string) *ast.CallExpr {
		t.Helper()
		e, err := parser.ParseExpr(expr)
		require.NoError(t, err)
		return e.(*ast.CallExpr)
	}

	t.Run("許した道具と最初の引数なら空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, checkToolCall(call(t, `exec.CommandContext(ctx, "opa", "version")`), true))
		assert.Empty(t, checkToolCall(call(t, `exec.Command("conftest", "--version")`), false))
	})

	t.Run("最初の引数が無ければ違反", func(t *testing.T) {
		t.Parallel()
		assert.NotEmpty(t, checkToolCall(call(t, `exec.Command("opa")`), false))
	})
}

func Test_stringLit(t *testing.T) {
	t.Parallel()

	t.Run("文字列のリテラルだけを返す", func(t *testing.T) {
		t.Parallel()
		e, err := parser.ParseExpr(`"opa"`)
		require.NoError(t, err)
		got, ok := stringLit(e)
		assert.True(t, ok)
		assert.Equal(t, "opa", got)
		_, ok = stringLit(ast.NewIdent("opa"))
		assert.False(t, ok)
	})
}

func Test_checkWorkflow(t *testing.T) {
	t.Parallel()

	wf := func(t *testing.T, src string) []string {
		t.Helper()
		v, err := checkWorkflow(fixture(t, map[string]string{".github/workflows/terraform-gates.yaml": src}))
		require.NoError(t, err)
		return v
	}

	t.Run("hardening の再試行の step を除き、run: が決めた並びなら違反なし", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, wf(t, fixtureWorkflow(regoSteps, aggSteps)))
	})

	for name, c := range map[string]struct{ src, want string }{
		"run: を足す": {fixtureWorkflow(regoSteps+"      - name: More\n        run: terraform init\n", aggSteps),
			"job tf-policy-rego の run: は"},
		"check を外す": {fixtureWorkflow(regoSteps, strings.Replace(aggSteps, "      - name: Check\n        run: ./tmp/bin/policy-rego check\n", "", 1)),
			"job tf-policy の run: は"},
		"複数行の run:": {fixtureWorkflow(strings.Replace(regoSteps, "run: ./tmp/bin/policy-rego check", "run: |\n          ./tmp/bin/policy-rego check", 1), aggSteps),
			"複数行の run: は使えません"},
		"shell: を変える": {fixtureWorkflow(strings.Replace(regoSteps, "      - name: Check\n", "      - name: Check\n        shell: python\n", 1), aggSteps),
			"run: を持つ step の shell: は使えません"},
		"job の defaults:": {strings.Replace(fixtureWorkflow(regoSteps, aggSteps), "  tf-policy:\n    runs-on", "  tf-policy:\n    defaults:\n      run:\n        shell: python\n    runs-on", 1),
			"job tf-policy の defaults: は run: の実行の仕方を変えます"},
		"workflow の defaults:": {strings.Replace(fixtureWorkflow(regoSteps, aggSteps), "on: push\n", "on: push\ndefaults:\n  run:\n    shell: python\n", 1),
			"defaults: は run: の解釈を変えます"},
		"job が無い": {strings.Replace(fixtureWorkflow(regoSteps, aggSteps), "  tf-policy:\n", "  other:\n", 1),
			"job tf-policy がありません"},
	} {
		t.Run(name+"は違反", func(t *testing.T) {
			t.Parallel()
			v := wf(t, c.src)
			assert.True(t, contains(v, c.want), "%q に %q が無い", v, c.want)
		})
	}

	t.Run("jobs: が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := checkWorkflow(fixture(t, map[string]string{".github/workflows/terraform-gates.yaml": "name: x\n"}))
		require.ErrorIs(t, err, regotest.ErrRead)
	})

	t.Run("workflow が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, err := checkWorkflow(t.TempDir())
		require.ErrorIs(t, err, regotest.ErrRead)
	})
}

func Test_checkJob(t *testing.T) {
	t.Parallel()

	t.Run("uses: の step は並びに数えない", func(t *testing.T) {
		t.Parallel()
		split := workflow.SplitJobs("jobs:\n  a:\n    steps:\n      - uses: actions/checkout@x\n      - run: one\n")
		require.Len(t, split.Jobs, 1)
		assert.Empty(t, checkJob(split.Jobs[0], []string{"one"}))
		assert.NotEmpty(t, checkJob(split.Jobs[0], []string{"one", "two"}))
	})
}
