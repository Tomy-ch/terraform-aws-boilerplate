package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/regotest"
)

func Test_checkCode(t *testing.T) {
	t.Parallel()

	t.Run("2つのコマンドから届くコードを読み、テストのファイルは読まない", func(t *testing.T) {
		t.Parallel()
		violations, files, err := checkCode(fixture(t, nil))
		require.NoError(t, err)
		assert.Empty(t, violations)
		assert.Equal(t, 4, files, "main.go・tool.go・policy-rego-check/main.go・helper.go")
	})

	for name, c := range map[string]struct {
		path, src, want string
	}{
		"共有の helper から terraform を起動する": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport \"os/exec\"\n\nconst X = 1\n\nfunc Run() error { return exec.Command(\"terraform\", \"plan\").Run() }\n",
			"helper.go:3: os/exec は scripts/policy-rego/tool.go のほかで使えません"},
		"検査自身から届く helper で terraform を起動する": {"scripts/policy-rego-check/main.go",
			fixtureCheck + "\nfunc init() { _ = exec.Command(\"terraform\").Run() }\n",
			"policy-rego-check/main.go"},
		"共有の helper から os.StartProcess で起動する": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport \"os\"\n\nconst X = 1\n\nvar _, _ = os.StartProcess(\"terraform\", nil, nil)\n",
			"helper.go:7: os.StartProcess は使えません"},
		"os を . で import する": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport . \"os\"\n\nconst X = 1\n\nvar _, _ = StartProcess(\"terraform\", nil, nil)\n",
			"helper.go:3: os を . で import しています"},
		"syscall を import する": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport _ \"syscall\"\n\nconst X = 1\n",
			"helper.go:3: syscall は使えません"},
		"cgo を使う": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport \"C\"\n\nconst X = 1\n",
			"helper.go:3: C は使えません"},
		"unsafe と //go:linkname を使う": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport _ \"unsafe\"\n\nconst X = 1\n\n//go:linkname run os/exec.Command\nfunc run()\n",
			"helper.go:7: //go:linkname は使えません"},
		"決めていない外部の module を使う": {"scripts/policy-rego/main.go",
			strings.Replace(fixtureMain, `"github.com/cockroachdb/errors"`, `errors "github.com/evil/errors"`, 1),
			"main.go:6: 決めていない外部の module です: github.com/evil/errors"},
		"tool.go が shell を起動する": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, `exec.Command("conftest", "--version")`, `exec.Command("sh", "-c", "terraform init")`, 1),
			"sh -c は起動してよい道具ではありません"},
		"tool.go が許していない opa のサブコマンドを起動する": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, `"opa", "test"`, `"opa", "eval"`, 1),
			"opa eval は起動してよい道具ではありません"},
		"tool.go が道具の名前を変数で渡す": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, `exec.CommandContext(ctx, "opa", "test", "x", sel)`, `exec.CommandContext(ctx, sel, "test")`, 1),
			"道具と最初の引数を、それぞれ文字列で書いてください"},
		"tool.go が引数を展開して渡す": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, `exec.CommandContext(ctx, "opa", "test", "x", sel)`, `exec.CommandContext(ctx, "opa", []string{"test"}...)`, 1),
			"道具と最初の引数を、それぞれ文字列で書いてください"},
		"tool.go が exec.Command を値として使う": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nvar run = exec.Command\n",
			"exec.Command を呼び出しのほかで使っています"},
		"tool.go が exec.LookPath を使う": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nvar _, _ = exec.LookPath(\"terraform\")\n",
			"exec.LookPath は使えません"},
		"tool.go が os/exec を . で import する": {"scripts/policy-rego/tool.go",
			"package main\n\nimport . \"os/exec\"\n\nvar _ = Command(\"terraform\")\n",
			"tool.go:3: os/exec を _ や . で import しています"},
		"tool.go が作った後に Path を書き換える": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, "\tcmd.Dir = dir\n", "\tcmd.Dir = dir\n\tcmd.Path = \"/usr/bin/terraform\"\n", 1),
			"Path への代入は使えません"},
		"tool.go が Args を書き換える": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, "\tcmd.Dir = dir\n", "\tcmd.Dir = dir\n\tcmd.Args = []string{\"terraform\"}\n", 1),
			"Args への代入は使えません"},
		"tool.go が exec.Cmd を直接作る": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nvar _ = &exec.Cmd{Path: \"/usr/bin/terraform\"}\n",
			"exec.Cmd は output の引数の型のほかで使えません"},
		"tool.go が new で exec.Cmd を作る": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nvar _ = new(exec.Cmd)\n",
			"exec.Cmd は output の引数の型のほかで使えません"},
		"tool.go が exec.Cmd に別名を付ける": {"scripts/policy-rego/tool.go",
			fixtureTool + "\ntype alias = exec.Cmd\n",
			"exec.Cmd は output の引数の型のほかで使えません"},
		"tool.go が exec.Cmd をスライスで返す": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nfunc leak() []*exec.Cmd { return nil }\n",
			"exec.Cmd は output の引数の型のほかで使えません"},
		"共有の helper に init 関数を置く": {"scripts/lib/helper/helper.go",
			"package helper\n\nconst X = 1\n\nfunc init() {}\n",
			"helper.go:5: init 関数は使えません"},
		"共有の helper の変数の初期化で関数を呼ぶ": {"scripts/lib/helper/helper.go",
			"package helper\n\nconst X = 1\n\nvar y = run()\n\nfunc run() int { return 1 }\n",
			"helper.go:5: パッケージの変数の初期化で run を呼べません"},
		"同じ名前の別のパッケージの関数を初期化で呼ぶ": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport regexp \"os\"\n\nconst X = 1\n\nvar y = regexp.MustCompile()\n",
			"パッケージの変数の初期化で regexp.MustCompile を呼べません"},
		"tool.go が Args の要素を書き換える": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, "\tcmd.Dir = dir\n", "\tcmd.Dir = dir\n\tcmd.Args[0] = \"terraform\"\n", 1),
			"Args は参照できません"},
		"tool.go が Path の参照を持ち出す": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, "\tcmd.Dir = dir\n", "\tcmd.Dir = dir\n\tp := &cmd.Path\n\t*p = \"terraform\"\n", 1),
			"Path は参照できません"},
		"tool.go が exec.Cmd を返す（別のファイルで欄を書き換えられる）": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nfunc leak() *exec.Cmd { return exec.Command(\"opa\", \"version\") }\n",
			"exec.Cmd は output の引数の型のほかで使えません"},
		"tool.go が exec.Cmd を変数に持つ": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nvar held *exec.Cmd\n",
			"exec.Cmd は output の引数の型のほかで使えません"},
		"tool.go が exec.Cmd を構造体の欄に持つ": {"scripts/policy-rego/tool.go",
			fixtureTool + "\ntype box struct{ c *exec.Cmd }\n",
			"exec.Cmd は output の引数の型のほかで使えません"},
		"reflect を import する": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport _ \"reflect\"\n\nconst X = 1\n",
			"helper.go:3: reflect は使えません"},
		"初期化で関数を受け取る関数にコールバックを渡す": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport \"strings\"\n\nconst X = 1\n\nvar y = strings.Map(func(r rune) rune { return r }, \"x\")\n",
			"パッケージの変数の初期化で strings.Map を呼べません"},
		"os/exec を別名で2回 import する": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, "\t\"os/exec\"\n", "\t\"os/exec\"\n\tx \"os/exec\"\n", 1) + "\nfunc c() { _, _ = output(x.Command(\"terraform\", \"init\"), \"\") }\n",
			"os/exec を2回 import しています"},
		"os を別名で2回 import する": {"scripts/lib/helper/helper.go",
			"package helper\n\nimport (\n\t\"os\"\n\tx \"os\"\n)\n\nconst X = 1\n\nvar _ = os.Args\n\nfunc f() { _, _ = x.StartProcess(\"terraform\", nil, nil) }\n",
			"os を2回 import しています"},
		"tool.go が exec.Command の戻り値を output のほかに渡す": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nfunc c() { keep(exec.Command(\"opa\", \"version\")) }\n\nfunc keep(any) {}\n",
			"exec.Command の戻り値は output の第1引数に直接渡してください"},
		"output が cmd を別の関数に渡す": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, "\tcmd.Dir = dir\n", "\tcmd.Dir = dir\n\tdecode(cmd)\n", 1) + "\nfunc decode(any) {}\n",
			"output の中で cmd を使えるのは Dir・Stdout・Stderr・Run だけです"},
		"tool.go が output という名前をローカルに宣言し直す": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nfunc c() { output := func(c *exec.Cmd, d string) ([]byte, error) { return nil, nil }; _, _ = output(exec.Command(\"opa\", \"version\"), \"\") }\n",
			"output という名前は tool.go のパッケージの関数のほかに宣言できません"},
		"output の第1引数をインターフェースにする": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, "func output(cmd *exec.Cmd, dir string)", "func output(cmd interface{ Run() error }, dir string)", 1),
			"output の第1引数は *exec.Cmd に限ります"},
		"tool.go が for range で output という名前を宣言する": {"scripts/policy-rego/tool.go",
			fixtureTool + "\nfunc c(fs []func(*exec.Cmd, string) ([]byte, error)) { for _, output := range fs { _, _ = output(exec.Command(\"opa\", \"version\"), \"\") } }\n",
			"output という名前は tool.go のパッケージの関数のほかに宣言できません"},
		"tool.go から output を外す": {"scripts/policy-rego/tool.go",
			strings.Replace(fixtureTool, "func output(", "func output2(", 1),
			"本体を持つパッケージの関数 output がちょうど1つ要ります（0 個）"},
		"Go 以外のビルドの入力を置く": {"scripts/lib/helper/run_amd64.s",
			"TEXT ·run(SB),$0\n",
			"scripts/lib/helper/run_amd64.s: Go 以外のビルドの入力は、この検査が読めません"},
	} {
		t.Run(name+"は違反", func(t *testing.T) {
			t.Parallel()
			src := c.src
			if name == "検査自身から届く helper で terraform を起動する" {
				src = strings.Replace(src, "import (\n", "import (\n\t\"os/exec\"\n", 1)
			}
			violations, _, err := checkCode(fixture(t, map[string]string{c.path: src}))
			require.NoError(t, err)
			assert.True(t, contains(violations, c.want), "%q に %q が無い", violations, c.want)
		})
	}

	t.Run("初期化で、標準と同じ名前のリポジトリのパッケージの関数を呼ぶのは違反", func(t *testing.T) {
		t.Parallel()
		root := fixture(t, map[string]string{
			"scripts/strings/strings.go":   "package strings\n\nfunc Join(a []string, s string) string { return s }\n",
			"scripts/lib/helper/helper.go": "package helper\n\nimport \"example.com/m/strings\"\n\nconst X = 1\n\nvar y = strings.Join(nil, \"\")\n",
		})
		violations, _, err := checkCode(root)
		require.NoError(t, err)
		assert.True(t, contains(violations, "パッケージの変数の初期化で strings.Join を呼べません"), "%q", violations)
	})

	t.Run("module 直下のパッケージもたどる", func(t *testing.T) {
		t.Parallel()
		root := fixture(t, map[string]string{
			"scripts/root.go":              "package m\n\nimport \"os/exec\"\n\nvar _ = exec.Command(\"terraform\")\n",
			"scripts/lib/helper/helper.go": "package helper\n\nimport _ \"example.com/m\"\n\nconst X = 1\n",
		})
		violations, _, err := checkCode(root)
		require.NoError(t, err)
		assert.True(t, contains(violations, "scripts/root.go:3: os/exec は"), "%q", violations)
	})

	t.Run("tool.go が無ければ違反", func(t *testing.T) {
		t.Parallel()
		root := fixture(t, map[string]string{"scripts/policy-rego/tool.go": "", "scripts/policy-rego/other.go": "package main\n"})
		require.NoError(t, os.Remove(filepath.Join(root, "scripts/policy-rego/tool.go")))
		violations, _, err := checkCode(root)
		require.NoError(t, err)
		assert.True(t, contains(violations, "scripts/policy-rego/tool.go がありません"), "%q", violations)
	})

	t.Run("go.mod の replace は ErrRead", func(t *testing.T) {
		t.Parallel()
		_, _, err := checkCode(fixture(t, map[string]string{"scripts/go.mod": "module example.com/m\n\nreplace github.com/cockroachdb/errors => ./evil\n"}))
		require.ErrorIs(t, err, regotest.ErrRead)
	})

	t.Run("import が指すリポジトリのパッケージが無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, _, err := checkCode(fixture(t, map[string]string{"scripts/policy-rego/main.go": strings.Replace(fixtureMain, "lib/helper", "lib/none", 1)}))
		require.ErrorIs(t, err, regotest.ErrRead)
	})

	t.Run("Go のファイルがテストだけのパッケージは ErrRead", func(t *testing.T) {
		t.Parallel()
		root := fixture(t, map[string]string{"scripts/lib/other/x_test.go": "package other\n", "scripts/lib/helper/helper.go": "package helper\n\nimport _ \"example.com/m/lib/other\"\n\nconst X = 1\n"})
		_, _, err := checkCode(root)
		require.ErrorIs(t, err, regotest.ErrRead)
		assert.Contains(t, err.Error(), "scripts/lib/other に Go のファイルがありません")
	})

	t.Run("解釈できない Go のファイルは ErrRead", func(t *testing.T) {
		t.Parallel()
		_, _, err := checkCode(fixture(t, map[string]string{"scripts/policy-rego/main.go": "package main\n\nfunc {\n"}))
		require.ErrorIs(t, err, regotest.ErrRead)
	})
}

func Test_modulePath(t *testing.T) {
	t.Parallel()

	t.Run("go.mod の module を返す（行末のコメントや引用符があっても）", func(t *testing.T) {
		t.Parallel()
		got, err := modulePath(fixture(t, nil))
		require.NoError(t, err)
		assert.Equal(t, "example.com/m", got)
		got, err = modulePath(tree(t, map[string]string{"scripts/go.mod": "module \"example.com/m\" // 説明\n"}))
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

func Test_packageFiles(t *testing.T) {
	t.Parallel()

	t.Run("テストを除く .go と、Go 以外のビルドの入力を、それぞれ名前の順に返す", func(t *testing.T) {
		t.Parallel()
		dir := tree(t, map[string]string{"b.go": "", "a.go": "", "a_test.go": "", "c.txt": "", "x.c": "", "d/e.go": "", "y.syso": ""})
		names, others, err := packageFiles(dir)
		require.NoError(t, err)
		assert.Equal(t, []string{"a.go", "b.go"}, names)
		assert.Equal(t, []string{"x.c", "y.syso"}, others)
	})

	t.Run("置き場が無ければ ErrRead", func(t *testing.T) {
		t.Parallel()
		_, _, err := packageFiles(t.TempDir() + "/none")
		require.ErrorIs(t, err, regotest.ErrRead)
	})
}

func parse(t *testing.T, src string) (*token.FileSet, *ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, parser.ParseComments)
	require.NoError(t, err)
	return fset, f
}

func Test_checkFile(t *testing.T) {
	t.Parallel()

	t.Run("リポジトリの import をたどる先として返し、標準と外部のパッケージは返さない", func(t *testing.T) {
		t.Parallel()
		fset, f := parse(t, fixtureMain)
		violations, deps := checkFile("scripts/policy-rego/main.go", fset, f, "example.com/m")
		assert.Empty(t, violations)
		assert.Equal(t, []string{"lib/helper"}, deps)
	})

	t.Run("os/exec の名前を変えて import しても、その名前で呼び出しを見る", func(t *testing.T) {
		t.Parallel()
		fset, f := parse(t, "package main\n\nimport x \"os/exec\"\n\nfunc f() { _ = x.Command(\"terraform\", \"init\") }\n")
		violations, _ := checkFile(toolFile, fset, f, "example.com/m")
		assert.Contains(t, violations, "scripts/policy-rego/tool.go:5: terraform init は起動してよい道具ではありません（opa version・opa test・conftest --version だけ）")
	})
}

func Test_checkExec(t *testing.T) {
	t.Parallel()

	at := func(ast.Node) string { return "x" }

	t.Run("tool のほかでは、exec.Cmd の欄への代入を見ない（os/exec を使えないので届かない）", func(t *testing.T) {
		t.Parallel()
		_, f := parse(t, "package p\n\ntype s struct{ Path string }\n\nfunc g(v *s) { v.Path = \"x\" }\n")
		assert.Empty(t, checkExec(f, at, "", "", false))
	})

	t.Run("tool では、決めた欄のほかへの代入を落とす", func(t *testing.T) {
		t.Parallel()
		_, f := parse(t, "package p\n\ntype s struct{ Env []string }\n\nfunc g(v *s) { v.Env = nil }\n")
		assert.Contains(t, checkExec(f, at, "", "", true), "x: Env への代入は使えません（Dir・Stdout・Stderr だけ）")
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

func Test_importPaths(t *testing.T) {
	t.Parallel()

	t.Run("import の名前から import のパスへ。このリポジトリのパッケージは module からの相対", func(t *testing.T) {
		t.Parallel()
		_, f := parse(t, "package p\n\nimport (\n\t\"strings\"\n\tx \"regexp\"\n\t\"example.com/m/lib/xerrors\"\n)\n")
		assert.Equal(t, map[string]string{"strings": "strings", "x": "regexp", "xerrors": "<module>/lib/xerrors"}, importPaths(f, "example.com/m"))
	})
}

func Test_initAllowed(t *testing.T) {
	t.Parallel()

	imports := map[string]string{"strings": "strings", "regexp": "regexp", "xerrors": "<module>/lib/xerrors", "re": "example.com/evil", "mystr": "<module>/strings"}
	expr := func(t *testing.T, s string) ast.Expr {
		t.Helper()
		e, err := parser.ParseExpr(s)
		require.NoError(t, err)
		return e.(*ast.CallExpr).Fun
	}

	t.Run("決めた構築だけを許す", func(t *testing.T) {
		t.Parallel()
		for _, s := range []string{`regexp.MustCompile("x")`, `xerrors.New("x")`, `strings.Join(a, "|")`, `strings.ReplaceAll(a, ".", "x")`} {
			assert.True(t, initAllowed(expr(t, s), imports), s)
		}
	})

	t.Run("ほかの関数、関数を受け取る関数、組み込み、別のパッケージ、メソッドの呼び出しは許さない", func(t *testing.T) {
		t.Parallel()
		for _, s := range []string{`run()`, `re.MustCompile("x")`, `regexp.Compile("x")`, `v.String()`, `f()()`, `strings.Map(f, "x")`, `make([]int, 0)`, `len(a)`, `mystr.Join(a, "|")`} {
			assert.False(t, initAllowed(expr(t, s), imports), s)
		}
	})
}

func Test_checkInit(t *testing.T) {
	t.Parallel()

	at := func(ast.Node) string { return "x" }

	t.Run("メソッドの init と、関数リテラルの中の呼び出しは対象にしない", func(t *testing.T) {
		t.Parallel()
		_, f := parse(t, "package p\n\ntype s struct{}\n\nfunc (s) init() {}\n\nvar f = func() int { return run() }\n\nfunc run() int { return 1 }\n")
		assert.Empty(t, checkInit(f, at, map[string]string{}))
	})

	t.Run("const の初期化は対象にしない", func(t *testing.T) {
		t.Parallel()
		_, f := parse(t, "package p\n\nconst c = len(\"x\")\n")
		assert.Empty(t, checkInit(f, at, map[string]string{}))
	})
}

func Test_callName(t *testing.T) {
	t.Parallel()

	t.Run("識別子と、識別子のセレクタだけを名前にする", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "run", callName(ast.NewIdent("run")))
		assert.Equal(t, "a.b", callName(&ast.SelectorExpr{X: ast.NewIdent("a"), Sel: ast.NewIdent("b")}))
		assert.Empty(t, callName(&ast.FuncLit{}))
	})
}

func Test_checkCmdFlow(t *testing.T) {
	t.Parallel()

	at := func(ast.Node) string { return "x" }

	t.Run("戻り値を output に直接渡し、output の中で決めた欄とメソッドだけを使えば違反なし", func(t *testing.T) {
		t.Parallel()
		_, f := parse(t, fixtureTool)
		assert.Empty(t, checkCmdFlow(f, at, "exec"))
	})

	t.Run("exec.Cmd 型でない output の引数は見ない", func(t *testing.T) {
		t.Parallel()
		_, f := parse(t, "package p\n\nimport \"os/exec\"\n\nfunc output(cmd *exec.Cmd, dir string) error { cmd.Dir = dir; use(dir); return cmd.Run() }\n\nfunc use(string) {}\n")
		assert.Empty(t, checkCmdFlow(f, at, "exec"))
	})

	t.Run("cmd を変数に代入し直すのも違反", func(t *testing.T) {
		t.Parallel()
		_, f := parse(t, "package p\n\nimport \"os/exec\"\n\nfunc output(cmd *exec.Cmd) error { c := cmd; return c.Run() }\n")
		assert.Equal(t, []string{"x: output の中で cmd を使えるのは Dir・Stdout・Stderr・Run だけです"}, checkCmdFlow(f, at, "exec"))
	})
}

func Test_isCmdPtr(t *testing.T) {
	t.Parallel()

	t.Run("*exec.Cmd だけに当たる", func(t *testing.T) {
		t.Parallel()
		for s, want := range map[string]bool{"*exec.Cmd": true, "exec.Cmd": false, "*exec.ExitError": false, "*other.Cmd": false, "any": false} {
			e, err := parser.ParseExpr(s)
			require.NoError(t, err)
			assert.Equal(t, want, isCmdPtr(e, "exec"), s)
		}
	})
}
