// go-modules-lint は、CI が Go のモジュールを取る経路が1つの composite action（go-modules）を通り、
// その action が復元した cache を go.sum と突き合わせてから使うことを検査します。
//
// 解いている問題:
//
// **復元する cache は、固定値と突き合わせてから使う（ADR-0103 決定11）。** Go のモジュールの cache は
// setup-mise の中から呼ばれるので、job の uses: を閉じた集合に限る tf-job-lint からは見えません。ここが
// 3つを見ます。
//
//   - go-modules の action が、復元 → 再試行つきの download → verify → 保存の順を保ち、download と verify を
//     失敗から成功へ変える書き方を持たないこと。download が cache のモジュールを go.sum と突き合わせ、
//     verify はそれが展開先と一致することを見ます。verify だけでは go.sum を読みません
//   - setup-mise が、tools に go を含むとき go-modules を呼ぶこと
//   - actions/setup-go を使う job が、make より前に go-modules を呼ぶこと。PR の木ではない commit を
//     checkout する job は、その木に action が在るとは限らないので、再試行つきの download を inline で持つ
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/lintreport"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workflow"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"

	"gopkg.in/yaml.v3"
)

const (
	defaultWorkflowsDir = ".github/workflows"
	defaultSetupMise    = ".github/actions/setup-mise/action.yaml"
	defaultModules      = ".github/actions/go-modules/action.yaml"

	modulesUses  = "./.github/actions/go-modules"
	setupGoUses  = "actions/setup-go@"
	checkoutUses = "actions/checkout@"
	restoreUses  = "actions/cache/restore@"
	saveUses     = "actions/cache/save@"

	downloadCmd = "go -C scripts mod download"
	verifyCmd   = "go -C scripts mod verify"
	sumKey      = "hashFiles('scripts/go.sum')"
	goDetect    = `*" go "*)`
	goIf        = "steps.go.outputs.requested == 'true'"
	missIf      = "steps.restore.outputs.cache-hit != 'true'"
	failClosed  = "exit 1"
	retryLoop   = "ATTEMPTS"
)

// swallowing は、run: の中で失敗を成功へ変えるか、後続の step の環境を替える書き方です。
var swallowing = []string{"|| true", "|| :", "set +e", "GITHUB_ENV", "GITHUB_PATH"}

var (
	errUnreadable = xerrors.New("検査対象を読み取れません")
	errNoTarget   = xerrors.New("actions/setup-go を使う job が1つもありません")
	errViolations = xerrors.New("違反があります")
)

type step struct {
	line            int
	id              string
	uses            string
	run             string
	cond            string
	with            map[string]string
	env             map[string]string
	continueOnError bool
}

func main() {
	log.SetFlags(0)
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if xerrors.Is(err, errNoTarget) || xerrors.Is(err, errUnreadable) {
			log.Printf("❌ go-modules-lint: %v", err)
			os.Exit(2)
		}
		log.Fatalf("❌ go-modules-lint: %v", err)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("go-modules-lint", flag.ContinueOnError)
	fs.SetOutput(out)
	workflowsDir := fs.String("workflows", defaultWorkflowsDir, "検査する workflow のディレクトリ")
	setupMise := fs.String("setup-mise", defaultSetupMise, "setup-mise の action 定義")
	modules := fs.String("modules", defaultModules, "go-modules の action 定義")
	if err := fs.Parse(args); err != nil {
		return xerrors.Wrap(err, "引数の解釈")
	}

	var findings []lintreport.Finding
	modulesSteps, err := readSteps(*modules, actionSteps)
	if err != nil {
		return err
	}
	findings = append(findings, checkModulesAction(*modules, modulesSteps)...)

	miseSteps, err := readSteps(*setupMise, actionSteps)
	if err != nil {
		return err
	}
	findings = append(findings, checkSetupMise(*setupMise, miseSteps)...)

	entries, err := os.ReadDir(*workflowsDir)
	if err != nil {
		return xerrors.Wrapf(errUnreadable, "%s: %v", *workflowsDir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	targets := 0
	for _, p := range workflow.SelectFiles(names, *workflowsDir) {
		jobs, err := readJobs(p)
		if err != nil {
			return err
		}
		for _, id := range sortedKeys(jobs) {
			target, f := checkJob(p, id, jobs[id])
			if target {
				targets++
			}
			findings = append(findings, f...)
		}
	}
	if targets == 0 {
		return xerrors.Wrapf(errNoTarget, "%s", *workflowsDir)
	}

	if len(findings) > 0 {
		lintreport.Sort(findings)
		fmt.Fprintf(out, "❌ go-modules-lint: %d 件の違反\n\n", len(findings))
		fmt.Fprintln(out, lintreport.Format(findings))
		return xerrors.Wrapf(errViolations, "%d 件", len(findings))
	}
	fmt.Fprintf(out, "✅ go-modules-lint: go-modules の action・setup-mise・actions/setup-go を使う job %d 件を確認しました\n", targets)
	return nil
}

func actionSteps(doc *yaml.Node) (*yaml.Node, bool) {
	_, runs := lookup(doc, "runs")
	if runs == nil {
		return nil, false
	}
	_, steps := lookup(runs, "steps")
	return steps, steps != nil
}

func readSteps(path string, pick func(*yaml.Node) (*yaml.Node, bool)) ([]step, error) {
	doc, err := readDoc(path)
	if err != nil {
		return nil, err
	}
	seq, ok := pick(doc)
	if !ok || seq.Kind != yaml.SequenceNode {
		return nil, xerrors.Wrapf(errUnreadable, "%s: steps の一覧がありません", path)
	}
	return parseSteps(seq), nil
}

// readJobs は、workflow の jobs を、job の id から steps への対応で返します。steps を持たない job（再利用
// workflow の呼び出し）は含めません。
func readJobs(path string) (map[string][]step, error) {
	doc, err := readDoc(path)
	if err != nil {
		return nil, err
	}
	_, jobs := lookup(doc, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil, xerrors.Wrapf(errUnreadable, "%s: jobs を読み取れません", path)
	}
	out := map[string][]step{}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		_, seq := lookup(jobs.Content[i+1], "steps")
		if seq == nil {
			continue
		}
		if seq.Kind != yaml.SequenceNode {
			return nil, xerrors.Wrapf(errUnreadable, "%s: job %s の steps を読み取れません", path, jobs.Content[i].Value)
		}
		out[jobs.Content[i].Value] = parseSteps(seq)
	}
	return out, nil
}

func readDoc(path string) (*yaml.Node, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, xerrors.Wrapf(errUnreadable, "%s: %v", path, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, xerrors.Wrapf(errUnreadable, "%s: %v", path, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, xerrors.Wrapf(errUnreadable, "%s: mapping として読めません", path)
	}
	return doc.Content[0], nil
}

// parseSteps は、steps の一覧を step へ写します。mapping でない要素は、どの検査にも当たらない空の step にします。
func parseSteps(seq *yaml.Node) []step {
	out := make([]step, 0, len(seq.Content))
	for _, n := range seq.Content {
		s := step{line: n.Line}
		if n.Kind == yaml.MappingNode {
			s.id = scalar(n, "id")
			s.uses = scalar(n, "uses")
			s.run = scalar(n, "run")
			s.cond = scalar(n, "if")
			s.with = scalarMap(n, "with")
			s.env = scalarMap(n, "env")
			k, _ := lookup(n, "continue-on-error")
			s.continueOnError = k != nil
		}
		out = append(out, s)
	}
	return out
}

// checkModulesAction は、go-modules の action が 復元 → download → verify → 保存 の順を保つことを検査します。
func checkModulesAction(file string, steps []step) []lintreport.Finding {
	var findings []lintreport.Finding
	add := func(line int, format string, args ...any) {
		findings = append(findings, lintreport.Finding{File: file, Line: line, Message: fmt.Sprintf(format, args...)})
	}
	for _, s := range steps {
		findings = append(findings, swallowFindings(file, "go-modules の action", s)...)
		if s.uses != "" && !strings.HasPrefix(s.uses, restoreUses) && !strings.HasPrefix(s.uses, saveUses) {
			add(s.line, "go-modules の action に置ける uses: は %s と %s だけです（%s）", restoreUses, saveUses, s.uses)
		}
	}
	const want = 5
	if len(steps) != want {
		add(1, "go-modules の action の step は、path の解決・復元・download・verify・保存の %d つです（実際: %d）", want, len(steps))
		return findings
	}
	restore, download, verify, save := steps[1], steps[2], steps[3], steps[4]
	if !strings.HasPrefix(restore.uses, restoreUses) || restore.id != "restore" {
		add(restore.line, "2つ目の step は id: restore の %s にします", restoreUses)
	}
	if !strings.Contains(download.run, downloadCmd) || !strings.Contains(download.run, failClosed) || download.env[retryLoop] == "" {
		add(download.line, "3つ目の step は、%s を env の %s 回まで試し、すべて落ちたら %s する run: にします", downloadCmd, retryLoop, failClosed)
	}
	if strings.TrimSpace(verify.run) != verifyCmd {
		add(verify.line, "4つ目の step の run: は `%s` だけにします", verifyCmd)
	}
	if !strings.HasPrefix(save.uses, saveUses) || !strings.Contains(save.cond, missIf) {
		add(save.line, "5つ目の step は、if: に `%s` を持つ %s にします", missIf, saveUses)
	}
	if !strings.Contains(restore.with["key"], sumKey) {
		add(restore.line, "復元の key は %s を含めます", sumKey)
	}
	if restore.with["key"] != save.with["key"] || restore.with["path"] != save.with["path"] {
		add(save.line, "保存の key と path は、復元のものと同じにします")
	}
	return findings
}

// checkSetupMise は、setup-mise が tools に go を含むとき go-modules を呼ぶことを検査します。
func checkSetupMise(file string, steps []step) []lintreport.Finding {
	install, detect, call := -1, -1, -1
	for i, s := range steps {
		switch {
		case strings.Contains(s.run, "mise install"):
			install = i
		case s.id == "go" && strings.Contains(s.run, goDetect):
			detect = i
		case s.uses == modulesUses:
			if call >= 0 {
				return []lintreport.Finding{{File: file, Line: s.line, Message: "go-modules の呼び出しは1つにします"}}
			}
			call = i
		}
	}
	if install < 0 || detect < 0 || call < 0 || install >= detect || detect >= call {
		return []lintreport.Finding{{File: file, Line: 1, Message: fmt.Sprintf(
			"setup-mise は、mise install の後に tools から go を語として探す id: go の step（`%s`）と、その後に %s の呼び出しを持ちます", goDetect, modulesUses)}}
	}
	s := steps[call]
	var findings []lintreport.Finding
	if strings.TrimSpace(s.cond) != goIf {
		findings = append(findings, lintreport.Finding{File: file, Line: s.line, Message: fmt.Sprintf("go-modules の呼び出しの if: は `%s` にします", goIf)})
	}
	if v, ok := s.with["cache"]; ok && v != "true" {
		findings = append(findings, lintreport.Finding{File: file, Line: s.line, Message: "setup-mise からの go-modules の呼び出しは cache を切りません。mise の Go にはほかに module の cache がありません"})
	}
	return findings
}

// checkJob は、actions/setup-go を使う job が make より前にモジュールを取ることを検査し、対象かどうかを返します。
func checkJob(file, id string, steps []step) (bool, []lintreport.Finding) {
	setup := slices.IndexFunc(steps, func(s step) bool { return strings.HasPrefix(s.uses, setupGoUses) })
	if setup < 0 {
		return false, nil
	}
	end := slices.IndexFunc(steps, func(s step) bool { return isMake(s.run) })
	if end < 0 {
		end = len(steps)
	}
	if end < setup {
		return true, []lintreport.Finding{{File: file, Line: steps[end].line, Message: fmt.Sprintf("job %s は、actions/setup-go より前に make を走らせています", id)}}
	}
	window := steps[setup+1 : end]
	if checksOutOtherTree(steps) {
		for _, s := range window {
			if strings.Contains(s.run, downloadCmd) && strings.Contains(s.run, failClosed) && s.env[retryLoop] != "" && !s.continueOnError && !swallows(s.run) {
				return true, nil
			}
		}
		return true, []lintreport.Finding{{File: file, Line: steps[setup].line, Message: fmt.Sprintf(
			"job %s は PR の木ではない commit を checkout するので、make より前に、%s を env の %s 回まで試して落ちたら %s する run: を置きます", id, downloadCmd, retryLoop, failClosed)}}
	}
	for _, s := range window {
		if s.uses == modulesUses && s.with["cache"] == "false" && !s.continueOnError {
			return true, nil
		}
	}
	return true, []lintreport.Finding{{File: file, Line: steps[setup].line, Message: fmt.Sprintf(
		"job %s は、actions/setup-go の後・make の前に %s を cache: \"false\" で呼びます（cache は setup-go が持ちます）", id, modulesUses)}}
}

func checksOutOtherTree(steps []step) bool {
	return slices.ContainsFunc(steps, func(s step) bool {
		return strings.HasPrefix(s.uses, checkoutUses) && s.with["ref"] != ""
	})
}

func isMake(run string) bool {
	for _, line := range strings.Split(run, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == "make" {
			return true
		}
	}
	return false
}

func swallowFindings(file, scope string, s step) []lintreport.Finding {
	var findings []lintreport.Finding
	if s.continueOnError {
		findings = append(findings, lintreport.Finding{File: file, Line: s.line, Message: scope + " の step に continue-on-error を置けません"})
	}
	if swallows(s.run) {
		findings = append(findings, lintreport.Finding{File: file, Line: s.line, Message: fmt.Sprintf("%s の run: に %s を置けません", scope, strings.Join(swallowing, " / "))})
	}
	return findings
}

func swallows(run string) bool {
	return slices.ContainsFunc(swallowing, func(t string) bool { return strings.Contains(run, t) })
}

// lookup は、mapping の key と値を返します。無ければ nil を返します。
func lookup(m *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i], m.Content[i+1]
		}
	}
	return nil, nil
}

// scalar は、mapping の key の値が scalar ならその文字列を返します。
func scalar(m *yaml.Node, key string) string {
	if _, v := lookup(m, key); v != nil && v.Kind == yaml.ScalarNode {
		return v.Value
	}
	return ""
}

// scalarMap は、mapping の key の値のうち scalar の組を返します。
func scalarMap(m *yaml.Node, key string) map[string]string {
	out := map[string]string{}
	_, v := lookup(m, key)
	if v == nil || v.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(v.Content); i += 2 {
		if v.Content[i+1].Kind == yaml.ScalarNode {
			out[v.Content[i].Value] = v.Content[i+1].Value
		}
	}
	return out
}

func sortedKeys(m map[string][]step) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
