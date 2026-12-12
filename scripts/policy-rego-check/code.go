package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	moduleFile = "scripts/go.mod"
	toolFile   = "scripts/policy-rego/tool.go"
)

var (
	// commandDirs は、CI の Rego のテストの job がビルドして起動する2つのコマンドです。この検査自身も入れる。
	commandDirs = []string{"scripts/policy-rego", "scripts/policy-rego-check"}
	// allowedTools は、tool.go が起動してよい道具と、その最初の引数です。
	allowedTools = map[string][]string{"opa": {"version", "test"}, "conftest": {"--version"}}
	// allowedExternal は、届くコードが import してよい、標準でもこのリポジトリでもない module です。その中までは読まない。
	allowedExternal = []string{"github.com/cockroachdb/errors", "gopkg.in/yaml.v3"}
	// forbiddenImports は、os/exec を通らずに子プロセスを起動できるか、検査が読めないコードを持ち込むパッケージです。
	forbiddenImports = []string{"C", "unsafe", "syscall", "plugin", "golang.org/x/sys/unix", "golang.org/x/sys/windows"}
	// execSelectors は、tool.go が exec.Command・exec.CommandContext の呼び出しのほかに使ってよい os/exec の名前です。
	execSelectors = []string{"Cmd", "ExitError", "ErrNotFound"}
	// cmdFields は、tool.go が代入してよい exec.Cmd の欄です。Path・Args を書き換えると、許した道具と別のものを起動する。
	cmdFields = []string{"Dir", "Stdout", "Stderr"}
	// buildInputs は、Go のパッケージのうち、この検査が読まないビルドの入力です。
	buildInputs = []string{".s", ".S", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".m", ".f", ".F", ".for", ".f90", ".syso", ".swig", ".swigcxx"}
	moduleLine  = regexp.MustCompile(`(?m)^module\s+(\S+)\s*$`)
	directive   = regexp.MustCompile(`^//go:(linkname|cgo_)`)
)

func modulePath(root string) (string, error) {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(root, moduleFile)))
	if err != nil {
		return "", xerrors.Wrapf(regotest.ErrRead, "%s: %v", moduleFile, err)
	}
	m := moduleLine.FindSubmatch(raw)
	if m == nil {
		return "", xerrors.Wrapf(regotest.ErrRead, "%s に module の行がありません", moduleFile)
	}

	return string(m[1]), nil
}

// checkCode は、commandDirs から import でたどれるリポジトリのパッケージ（テストを除く .go）を読み、子プロセスを起動
// しうる書き方を違反として返します。読んだファイルの数も返す。
func checkCode(root string) ([]string, int, error) {
	module, err := modulePath(root)
	if err != nil {
		return nil, 0, err
	}
	scriptsDir := filepath.Dir(moduleFile)
	queue := slices.Clone(commandDirs)
	seen := map[string]bool{}
	for _, d := range commandDirs {
		seen[d] = true
	}
	var violations []string
	files := 0
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		names, others, err := packageFiles(filepath.Join(root, dir))
		if err != nil {
			return nil, 0, err
		}
		if len(names) == 0 {
			return nil, 0, xerrors.Wrapf(regotest.ErrRead, "%s に Go のファイルがありません", dir)
		}
		for _, o := range others {
			violations = append(violations, dir+"/"+o+": Go 以外のビルドの入力は、この検査が読めません")
		}
		for _, name := range names {
			rel := filepath.ToSlash(filepath.Join(dir, name))
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				return nil, 0, xerrors.Wrapf(regotest.ErrRead, "%s: %v", rel, err)
			}
			files++
			v, deps := checkFile(rel, fset, f, module)
			violations = append(violations, v...)
			for _, d := range deps {
				pkgDir := filepath.ToSlash(filepath.Join(scriptsDir, d))
				if !seen[pkgDir] {
					seen[pkgDir] = true
					queue = append(queue, pkgDir)
				}
			}
		}
	}

	return violations, files, nil
}

// packageFiles は、dir の、テストを除く .go の名前と、Go 以外のビルドの入力の名前を、それぞれ名前の順に返します。
func packageFiles(dir string) ([]string, []string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, xerrors.Wrapf(regotest.ErrRead, "%s: %v", dir, err)
	}
	var names, others []string
	for _, e := range entries {
		switch {
		case e.IsDir():
		case strings.HasSuffix(e.Name(), "_test.go"):
		case strings.HasSuffix(e.Name(), ".go"):
			names = append(names, e.Name())
		case slices.Contains(buildInputs, filepath.Ext(e.Name())):
			others = append(others, e.Name())
		}
	}
	slices.Sort(names)
	slices.Sort(others)

	return names, others, nil
}

// checkFile は、1つのファイルの違反と、たどる先のリポジトリのパッケージ（module からの相対パス）を返します。
func checkFile(rel string, fset *token.FileSet, f *ast.File, module string) ([]string, []string) {
	var violations, deps []string
	at := func(n ast.Node) string { return fmt.Sprintf("%s:%d", rel, fset.Position(n.Pos()).Line) }
	for _, g := range f.Comments {
		for _, c := range g.List {
			if directive.MatchString(c.Text) {
				violations = append(violations, at(c)+": "+strings.Fields(c.Text)[0]+" は使えません")
			}
		}
	}
	execName, osName := "", ""
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		name := ""
		if imp.Name != nil {
			name = imp.Name.Name
		}
		switch {
		case p == "os/exec":
			if rel != toolFile {
				violations = append(violations, at(imp)+": os/exec は "+toolFile+" のほかで使えません")
			}
			if name == "_" || name == "." {
				violations = append(violations, at(imp)+": os/exec を _ や . で import しています")
			}
			execName = cmpOr(name, "exec")
		case p == "os":
			if name == "." {
				violations = append(violations, at(imp)+": os を . で import しています")
			}
			osName = cmpOr(name, "os")
		case slices.Contains(forbiddenImports, p):
			violations = append(violations, at(imp)+": "+p+" は使えません（os/exec を通らずに起動できるか、この検査が読めないコードを持ち込む）")
		case strings.HasPrefix(p, module+"/"):
			deps = append(deps, strings.TrimPrefix(p, module+"/"))
		case strings.Contains(strings.SplitN(p, "/", 2)[0], "."):
			if !slices.ContainsFunc(allowedExternal, func(a string) bool { return p == a || strings.HasPrefix(p, a+"/") }) {
				violations = append(violations, at(imp)+": 決めていない外部の module です: "+p)
			}
		}
	}
	violations = append(violations, checkExec(f, at, execName, osName, rel == toolFile)...)

	return violations, deps
}

// checkExec は、os/exec と os.StartProcess の使い方を見ます。tool では、exec.Cmd の直接の作成と、決めた欄のほかへの
// 代入も落とす。
func checkExec(f *ast.File, at func(ast.Node) string, execName, osName string, tool bool) []string {
	var violations []string
	checked := map[ast.Expr]bool{}
	isCmd := func(e ast.Expr) bool {
		if s, ok := e.(*ast.StarExpr); ok {
			e = s.X
		}
		sel, ok := e.(*ast.SelectorExpr)

		return ok && isPkg(sel.X, execName) && sel.Sel.Name == "Cmd"
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && isPkg(sel.X, execName) && (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext") {
				checked[x.Fun] = true
				if v := checkToolCall(x, sel.Sel.Name == "CommandContext"); v != "" {
					violations = append(violations, at(x)+": "+v)
				}
			}
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 && isCmd(x.Args[0]) {
				violations = append(violations, at(x)+": exec.Cmd を直接作れません")
			}
		case *ast.CompositeLit:
			if isCmd(x.Type) {
				violations = append(violations, at(x)+": exec.Cmd を直接作れません")
			}
		case *ast.AssignStmt:
			if tool {
				for _, l := range x.Lhs {
					if sel, ok := l.(*ast.SelectorExpr); ok && !slices.Contains(cmdFields, sel.Sel.Name) {
						violations = append(violations, at(l)+": "+sel.Sel.Name+" への代入は使えません（"+strings.Join(cmdFields, "・")+" だけ）")
					}
				}
			}
		case *ast.SelectorExpr:
			switch {
			case isPkg(x.X, execName) && (x.Sel.Name == "Command" || x.Sel.Name == "CommandContext"):
				if !checked[x] {
					violations = append(violations, at(x)+": exec."+x.Sel.Name+" を呼び出しのほかで使っています")
				}
			case isPkg(x.X, execName) && !slices.Contains(execSelectors, x.Sel.Name):
				violations = append(violations, at(x)+": exec."+x.Sel.Name+" は使えません")
			case isPkg(x.X, osName) && x.Sel.Name == "StartProcess":
				violations = append(violations, at(x)+": os.StartProcess は使えません")
			}
		}

		return true
	})

	return violations
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}

	return b
}

func isPkg(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)

	return ok && name != "" && id.Name == name
}

// checkToolCall は、exec.Command(Context) の呼び出しが、許した道具と最初の引数を文字列で書いているかを見て、違反の文を
// 返します。
func checkToolCall(call *ast.CallExpr, withContext bool) string {
	i := 0
	if withContext {
		i = 1
	}
	if len(call.Args) < i+2 || (call.Ellipsis.IsValid() && len(call.Args) <= i+2) {
		return "道具と最初の引数を、それぞれ文字列で書いてください"
	}
	prog, ok1 := stringLit(call.Args[i])
	first, ok2 := stringLit(call.Args[i+1])
	if !ok1 || !ok2 {
		return "道具と最初の引数を、それぞれ文字列で書いてください"
	}
	if !slices.Contains(allowedTools[prog], first) {
		return fmt.Sprintf("%s %s は起動してよい道具ではありません（opa version・opa test・conftest --version だけ）", prog, first)
	}

	return ""
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)

	return s, err == nil
}
