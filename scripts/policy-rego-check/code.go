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

	"golang.org/x/mod/modfile"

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
	allowedExternal = []string{"github.com/cockroachdb/errors", "gopkg.in/yaml.v3", "golang.org/x/mod"}
	// forbiddenImports は、os/exec を通らずに子プロセスを起動できるか、検査が読めないコードを持ち込むパッケージです。
	forbiddenImports = []string{"C", "unsafe", "reflect", "syscall", "plugin", "golang.org/x/sys/unix", "golang.org/x/sys/windows"}
	// execSelectors は、tool.go が exec.Command・exec.CommandContext の呼び出しのほかに使ってよい os/exec の名前です。
	execSelectors = []string{"Cmd", "ExitError", "ErrNotFound"}
	// cmdFields は、tool.go が代入してよい exec.Cmd の欄です。Path・Args を書き換えると、許した道具と別のものを起動する。
	cmdFields = []string{"Dir", "Stdout", "Stderr"}
	// buildInputs は、Go のパッケージのうち、この検査が読まないビルドの入力です。
	buildInputs = []string{".s", ".S", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".m", ".f", ".F", ".for", ".f90", ".syso", ".swig", ".swigcxx"}
	// cmdFieldsBanned は、tool.go が参照もしてはならない exec.Cmd の欄です。参照を持ち出せば、要素の書き換えでも起動する
	// ものを変えられる。
	cmdFieldsBanned = []string{"Path", "Args", "Env", "SysProcAttr", "ExtraFiles", "Process", "Cancel", "WaitDelay"}
	// initCalls は、パッケージの変数の初期化で呼んでよい関数です（<import のパス>.<名前>。このリポジトリのパッケージは
	// <module>/ で始める）。初期化は検査の main より先に
	// 走るので、関数を受け取らない、副作用の無い構築だけを許す。
	initCalls = []string{"regexp.MustCompile", "errors.New", "strings.Join", "strings.ReplaceAll", "<module>/lib/xerrors.New"}
	directive = regexp.MustCompile(`^//go:(linkname|cgo_)`)
)

func modulePath(root string) (string, error) {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(root, moduleFile)))
	if err != nil {
		return "", xerrors.Wrapf(regotest.ErrRead, "%s: %v", moduleFile, err)
	}
	mf, err := modfile.Parse(moduleFile, raw, nil)
	if err != nil || mf.Module == nil {
		return "", xerrors.Wrapf(regotest.ErrRead, "%s を module として読めません: %v", moduleFile, err)
	}
	// replace は、import が指すパッケージを、この検査が読む置き場の外へ向けうる。
	if len(mf.Replace) > 0 {
		return "", xerrors.Wrapf(regotest.ErrRead, "%s の replace は、この検査が読めない置き場を指しうるので使えません", moduleFile)
	}

	return mf.Module.Mod.Path, nil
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
	sawTool := false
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
			sawTool = sawTool || rel == toolFile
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

	// tool.go が無ければ、output の形も exec.Cmd の流れも見ないまま通る。
	if !sawTool {
		violations = append(violations, toolFile+" がありません（子プロセスの起動を置く1つのファイル）")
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
	seenImport := map[string]bool{}
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		name := ""
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if (p == "os/exec" || p == "os") && seenImport[p] {
			violations = append(violations, at(imp)+": "+p+" を2回 import しています（別名で検査を逃れられる）")
		}
		seenImport[p] = true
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
		case p == module:
			deps = append(deps, ".")
		case strings.HasPrefix(p, module+"/"):
			deps = append(deps, strings.TrimPrefix(p, module+"/"))
		case strings.Contains(strings.SplitN(p, "/", 2)[0], "."):
			if !slices.ContainsFunc(allowedExternal, func(a string) bool { return p == a || strings.HasPrefix(p, a+"/") }) {
				violations = append(violations, at(imp)+": 決めていない外部の module です: "+p)
			}
		}
	}
	violations = append(violations, checkExec(f, at, execName, osName, rel == toolFile)...)
	violations = append(violations, checkInit(f, at, importPaths(f, module))...)

	return violations, deps
}

// importPaths は、ファイルの import の名前から import のパスへの写しを返します。このリポジトリのパッケージは
// `<module>/` に続けて module からの相対で表す。
func importPaths(f *ast.File, module string) map[string]string {
	out := map[string]string{}
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		name := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		// このリポジトリのパッケージは <module>/ の印を付け、同じ名前の標準のパッケージと取り違えない。
		if strings.HasPrefix(p, module+"/") {
			p = "<module>/" + strings.TrimPrefix(p, module+"/")
		}
		out[name] = p
	}

	return out
}

// initAllowed は、パッケージの変数の初期化での呼び出しが initCalls に当たるかを返します。名前は import のパスに解いて
// 比べる。同じ名前の別のパッケージを許さないため。
func initAllowed(fun ast.Expr, imports map[string]string) bool {
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	p, ok := imports[id.Name]

	return ok && slices.Contains(initCalls, p+"."+sel.Sel.Name)
}

// checkInit は、init 関数と、パッケージの変数の初期化での initCalls のほかの関数の呼び出しを落とします。
// どちらも検査の main より先に走る。
func checkInit(f *ast.File, at func(ast.Node) string, imports map[string]string) []string {
	var violations []string
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.FuncDecl:
			if x.Recv == nil && x.Name.Name == "init" {
				violations = append(violations, at(x)+": init 関数は使えません（検査より先に走る）")
			}
		case *ast.GenDecl:
			if x.Tok != token.VAR {
				continue
			}
			for _, s := range x.Specs {
				for _, v := range s.(*ast.ValueSpec).Values {
					ast.Inspect(v, func(n ast.Node) bool {
						if _, ok := n.(*ast.FuncLit); ok {
							return false
						}
						if c, ok := n.(*ast.CallExpr); ok && !initAllowed(c.Fun, imports) {
							violations = append(violations, at(c)+": パッケージの変数の初期化で "+cmpOr(callName(c.Fun), "関数")+" を呼べません（検査より先に走る）")
						}

						return true
					})
				}
			}
		}
	}

	return violations
}

// callName は、呼び出す関数の名前を `<import の名前>.<名前>` か組み込みの名前で返します。それ以外の形は空です。
func callName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			return id.Name + "." + x.Sel.Name
		}
	}

	return ""
}

// checkExec は、os/exec と os.StartProcess の使い方を見ます。tool では、exec.Cmd の型を output の引数のほかで書く
// ことと、決めた欄のほかへの代入も落とす。
func checkExec(f *ast.File, at func(ast.Node) string, execName, osName string, tool bool) []string {
	var violations []string
	checked := map[ast.Expr]bool{}
	// exec.Cmd の型を書けるのは、output の引数の型の位置だけ。返す・変数や欄に持つ・別名を付ける・コンテナに入れると、
	// 同じパッケージの別のファイルが os/exec を import せずに欄を書き換えられる。
	paramCmd := map[ast.Expr]bool{}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || fd.Name.Name != "output" {
			continue
		}
		for _, p := range fd.Type.Params.List {
			e := p.Type
			if s, ok := e.(*ast.StarExpr); ok {
				e = s.X
			}
			paramCmd[e] = true
		}
	}
	if tool {
		violations = append(violations, checkCmdFlow(f, at, execName)...)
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
		case *ast.AssignStmt:
			if tool {
				for _, l := range x.Lhs {
					if sel, ok := l.(*ast.SelectorExpr); ok && !slices.Contains(cmdFields, sel.Sel.Name) {
						violations = append(violations, at(l)+": "+sel.Sel.Name+" への代入は使えません（"+strings.Join(cmdFields, "・")+" だけ）")
					}
				}
			}
		case *ast.SelectorExpr:
			if tool && slices.Contains(cmdFieldsBanned, x.Sel.Name) {
				violations = append(violations, at(x)+": "+x.Sel.Name+" は参照できません（起動するものを変えうる）")
			}
			switch {
			case isPkg(x.X, execName) && x.Sel.Name == "Cmd":
				if !tool || !paramCmd[x] {
					violations = append(violations, at(x)+": exec.Cmd は output の引数の型のほかで使えません")
				}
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

func isCmdPtr(e ast.Expr, execName string) bool {
	s, ok := e.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := s.X.(*ast.SelectorExpr)

	return ok && isPkg(sel.X, execName) && sel.Sel.Name == "Cmd"
}

// cmdUses は、output の中で exec.Cmd の引数に使ってよい欄とメソッドです。
var cmdUses = []string{"Dir", "Stdout", "Stderr", "Run"}

// checkCmdFlow は、tool.go の exec.Cmd の流れを見ます。exec.Command(Context) の戻り値は output の第1引数に直接渡す形
// だけで、output の中で引数の cmd を使えるのは cmdUses の欄とメソッドだけです。別の関数に渡せば、型も欄の名前も
// 書かずに中身を書き換えられる。
func checkCmdFlow(f *ast.File, at func(ast.Node) string, execName string) []string {
	var violations []string
	direct := map[ast.Expr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "output" && len(c.Args) > 0 {
				direct[c.Args[0]] = true
			}
		}

		return true
	})
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := c.Fun.(*ast.SelectorExpr); ok && isPkg(sel.X, execName) && (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext") && !direct[c] {
			violations = append(violations, at(c)+": exec."+sel.Sel.Name+" の戻り値は output の第1引数に直接渡してください")
		}

		return true
	})
	// 呼び出しの綴りが output でも、ローカルに同じ名前を宣言すれば、受け取る関数が変わる。tool.go では output という名前を
	// パッケージの関数のほかに宣言させない。
	ast.Inspect(f, func(n ast.Node) bool {
		var names []*ast.Ident
		switch x := n.(type) {
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					names = append(names, id)
				}
			}
		case *ast.ValueSpec:
			names = x.Names
		case *ast.Field:
			names = x.Names
		case *ast.TypeSpec:
			names = []*ast.Ident{x.Name}
		case *ast.RangeStmt:
			if x.Tok == token.DEFINE {
				for _, e := range []ast.Expr{x.Key, x.Value} {
					if id, ok := e.(*ast.Ident); ok {
						names = append(names, id)
					}
				}
			}
		}
		for _, id := range names {
			if id.Name == "output" {
				violations = append(violations, at(id)+": output という名前は tool.go のパッケージの関数のほかに宣言できません")
			}
		}

		return true
	})
	// output は tool.go に本体を持つパッケージの関数としてちょうど1つ置く。別のファイルへ移せば、その宣言の型と本体を
	// ここで見られない。
	outputs := 0
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == "output" && fd.Body != nil {
			outputs++
		}
	}
	if outputs != 1 {
		violations = append(violations, fmt.Sprintf("%s: 本体を持つパッケージの関数 output がちょうど1つ要ります（%d 個）", toolFile, outputs))
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || fd.Name.Name != "output" || fd.Body == nil {
			continue
		}
		// 第1引数が *exec.Cmd でなければ（インターフェースなど）、下の追跡が空になる。
		if ps := fd.Type.Params.List; len(ps) == 0 || len(ps[0].Names) == 0 || !isCmdPtr(ps[0].Type, execName) {
			violations = append(violations, at(fd)+": output の第1引数は *exec.Cmd に限ります")
		}
		params := map[string]bool{}
		for _, p := range fd.Type.Params.List {
			e := p.Type
			if s, ok := e.(*ast.StarExpr); ok {
				e = s.X
			}
			if sel, ok := e.(*ast.SelectorExpr); !ok || !isPkg(sel.X, execName) || sel.Sel.Name != "Cmd" {
				continue
			}
			for _, name := range p.Names {
				params[name.Name] = true
			}
		}
		allowed := map[*ast.Ident]bool{}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && params[id.Name] && slices.Contains(cmdUses, sel.Sel.Name) {
					allowed[id] = true
				}
			}

			return true
		})
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && params[id.Name] && !allowed[id] {
				violations = append(violations, at(id)+": output の中で "+id.Name+" を使えるのは "+strings.Join(cmdUses, "・")+" だけです")
			}

			return true
		})
	}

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
