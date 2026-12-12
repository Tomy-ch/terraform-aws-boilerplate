package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/harden"
	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/workflow"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// CI はこのコマンドを terraform を走らせない job から呼び、その job は tf-job-lint の対象の外にある（ADR-0103 決定11 の
// 制約を外す根拠は、terraform を走らせないことにある）。check はその根拠を2つの面で確かめる。このコマンドから届く
// リポジトリのコードが opa と Conftest のほかに子プロセスを起動しないことと、2つの job の run: が決めた起動だけで
// あること。make の展開や shell の中身は読まない —— 2つの job は make も shell の script も呼ばない。

const (
	moduleFile   = "scripts/go.mod"
	commandDir   = "scripts/policy-rego"
	toolFile     = "scripts/policy-rego/tool.go"
	workflowFile = ".github/workflows/terraform-gates.yaml"
)

var (
	// allowedTools は、tool.go が起動してよい道具と、その最初の引数です。
	allowedTools = map[string][]string{"opa": {"version", "test"}, "conftest": {"--version"}}
	// allowedExternal は、届くコードが import してよい、標準でもこのリポジトリでもない module です。その中までは読まない。
	allowedExternal = []string{"github.com/cockroachdb/errors"}
	// forbiddenImports は、os/exec を通らずに子プロセスを起動できる、標準と準標準のパッケージです。
	forbiddenImports = []string{"syscall", "plugin", "golang.org/x/sys/unix", "golang.org/x/sys/windows"}
	// execSelectors は、tool.go が exec.Command・exec.CommandContext の呼び出しのほかに使ってよい os/exec の名前です。
	execSelectors = []string{"Cmd", "ExitError", "ErrNotFound"}
	moduleLine    = regexp.MustCompile(`(?m)^module\s+(\S+)\s*$`)
)

// jobRuns は、CI の Rego のテストの job の run: の並びです。これより多くても少なくても落とす。
var jobRuns = map[string][]string{
	"tf-policy-rego": {buildRun, checkRun, `./tmp/bin/policy-rego shard -shard "$SHARD"`},
	"tf-policy":      {buildRun, checkRun, `./tmp/bin/policy-rego verify -shards "$TF_POLICY_SHARDS" -rego-result "$REGO" -plan-result "$PLAN"`},
}

const (
	buildRun = "go -C scripts build -o tmp/bin/policy-rego ./policy-rego"
	checkRun = "./tmp/bin/policy-rego check"
)

// stepKeys は、run: を持つ step が持ってよい鍵です。shell: と working-directory: は run: の解釈を変える。
var stepKeys = []string{"name", "run", "env", "if", "id"}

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

// checkCode は、commandDir から import でたどれるリポジトリのパッケージ（テストを除く .go）を読み、子プロセスを起動しうる
// 書き方を違反として返します。読んだファイルの数も返す。
func checkCode(root string) ([]string, int, error) {
	module, err := modulePath(root)
	if err != nil {
		return nil, 0, err
	}
	scriptsDir := filepath.Dir(moduleFile)
	queue := []string{commandDir}
	seen := map[string]bool{commandDir: true}
	var violations []string
	files := 0
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		names, err := goFiles(filepath.Join(root, dir))
		if err != nil {
			return nil, 0, err
		}
		if len(names) == 0 {
			return nil, 0, xerrors.Wrapf(regotest.ErrRead, "%s に Go のファイルがありません", dir)
		}
		for _, name := range names {
			rel := filepath.ToSlash(filepath.Join(dir, name))
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, parser.SkipObjectResolution)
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

func goFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s: %v", dir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)

	return names, nil
}

// checkFile は、1つのファイルの違反と、たどる先のリポジトリのパッケージ（module からの相対パス）を返します。
func checkFile(rel string, fset *token.FileSet, f *ast.File, module string) ([]string, []string) {
	var violations, deps []string
	at := func(n ast.Node) string { return fmt.Sprintf("%s:%d", rel, fset.Position(n.Pos()).Line) }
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
			osName = cmpOr(name, "os")
		case slices.Contains(forbiddenImports, p):
			violations = append(violations, at(imp)+": "+p+" は os/exec を通らずに子プロセスを起動できます")
		case strings.HasPrefix(p, module+"/"):
			deps = append(deps, strings.TrimPrefix(p, module+"/"))
		case strings.Contains(strings.SplitN(p, "/", 2)[0], "."):
			if !slices.ContainsFunc(allowedExternal, func(a string) bool { return p == a || strings.HasPrefix(p, a+"/") }) {
				violations = append(violations, at(imp)+": 決めていない外部の module です: "+p)
			}
		}
	}
	checked := map[ast.Expr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && isPkg(sel.X, execName) && (sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext") {
				checked[x.Fun] = true
				if v := checkToolCall(x, sel.Sel.Name == "CommandContext"); v != "" {
					violations = append(violations, at(x)+": "+v)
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

	return violations, deps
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

var (
	stepKey   = regexp.MustCompile(`^(?: {6}- | {8})([A-Za-z0-9_-]+):[ \t]*(.*?)[ \t]*$`)
	topKey    = regexp.MustCompile(`^defaults:`)
	jobKeyBad = regexp.MustCompile(`^ {4}(defaults|container):`)
)

// checkWorkflow は、CI の Rego のテストの job の run: が jobRuns の並びとちょうど一致するかを見て、違反を返します。
func checkWorkflow(root string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(root, workflowFile)))
	if err != nil {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s: %v", workflowFile, err)
	}
	split := workflow.SplitJobs(string(raw))
	if !split.Found {
		return nil, xerrors.Wrapf(regotest.ErrRead, "%s に jobs: がありません", workflowFile)
	}
	var violations []string
	for _, l := range split.Preamble {
		if topKey.MatchString(l.Text) {
			violations = append(violations, fmt.Sprintf("%s:%d: defaults: は run: の解釈を変えます", workflowFile, l.Number))
		}
	}
	ids := make([]string, 0, len(jobRuns))
	for id := range jobRuns {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		i := slices.IndexFunc(split.Jobs, func(j workflow.Job) bool { return j.ID == id })
		if i < 0 {
			violations = append(violations, fmt.Sprintf("%s: job %s がありません", workflowFile, id))

			continue
		}
		violations = append(violations, checkJob(split.Jobs[i], jobRuns[id])...)
	}

	return violations, nil
}

func checkJob(job workflow.Job, want []string) []string {
	var violations []string
	at := func(n int) string { return fmt.Sprintf("%s:%d", workflowFile, n) }
	for _, l := range job.Lines {
		if m := jobKeyBad.FindStringSubmatch(l.Text); m != nil {
			violations = append(violations, at(l.Number)+": job "+job.ID+" の "+m[1]+": は run: の実行の仕方を変えます")
		}
	}
	var runs []string
	for _, st := range workflow.SplitSteps(job) {
		if harden.IsRecovery(st) {
			continue
		}
		keys := map[string]string{}
		for _, l := range st.Lines {
			if m := stepKey.FindStringSubmatch(l.Text); m != nil {
				keys[m[1]] = m[2]
			}
		}
		run, ok := keys["run"]
		if !ok {
			continue
		}
		for k := range keys {
			if !slices.Contains(stepKeys, k) {
				violations = append(violations, at(st.Number)+": run: を持つ step の "+k+": は使えません")
			}
		}
		if strings.HasPrefix(run, "|") || strings.HasPrefix(run, ">") {
			violations = append(violations, at(st.Number)+": 複数行の run: は使えません")
		}
		runs = append(runs, run)
	}
	if !slices.Equal(runs, want) {
		violations = append(violations, fmt.Sprintf("%s: job %s の run: は %q の並びに限ります（あったもの: %q）", workflowFile, job.ID, want, runs))
	}

	return violations
}

func runCheck(args []string, w io.Writer, root string) error {
	if len(args) > 0 {
		return xerrors.Wrap(regotest.ErrUsage, "policy-rego check は引数を取りません")
	}
	violations, files, err := checkCode(root)
	if err != nil {
		return err
	}
	if files == 0 {
		return xerrors.Wrapf(regotest.ErrNoInput, "%s から届く Go のファイルがありません", commandDir)
	}
	wv, err := checkWorkflow(root)
	if err != nil {
		return err
	}
	violations = append(violations, wv...)
	for _, v := range violations {
		fmt.Fprintf(w, "  %s\n", v)
	}
	if len(violations) > 0 {
		return xerrors.Wrapf(regotest.ErrFailed, "policy-rego の起動の検査で %d 件の違反があります", len(violations))
	}
	fmt.Fprintf(w, "✅ policy-rego から届く Go のファイル %d 件が opa と Conftest のほかを起動せず、CI の %d つの job の run: が決めた起動だけです\n", files, len(jobRuns))

	return nil
}
