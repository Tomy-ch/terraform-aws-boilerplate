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
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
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
	goDetect    = `[ "$t" != go ] || requested=true`
	goIf        = "steps.go.outputs.requested == 'true'"
	missIf      = "steps.restore.outputs.cache-hit != 'true'"
	failClosed  = "exit 1"
	attemptsEnv = "ATTEMPTS"
	delayEnv    = "DELAY_SECONDS"
)

var (
	// swallowing は、run: の中で失敗を成功へ変えるか、後続の step の環境を替える書き方です。
	swallowing = regexp.MustCompile(`\|\|\s*(?:true|:)|set\s+\+e|GITHUB_ENV|GITHUB_PATH`)
	// makeCall は、run: の中の make の起動です。前置きの代入や && の後ろも数える。
	makeCall = regexp.MustCompile(`(?m)(?:^|[\s;&|(])make(?:\s|$)`)
	// setupGoText は、YAML の解釈とは別の経路で actions/setup-go の uses: を数えるための字面です。
	setupGoText = regexp.MustCompile(`(?m)^[^#\n]*\buses\s*:\s*["']?actions/setup-go@`)
)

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
	hasIf           bool
	with            map[string]string
	env             map[string]string
	continueOnError bool
}

func main() {
	log.SetFlags(0)
	err := run(os.Args[1:], os.Stdout)
	if err != nil {
		log.Printf("❌ go-modules-lint: %v", err)
	}
	os.Exit(exitCode(err))
}

// exitCode は、違反を 1、対象の0件と読めない入力を 2 で返します（ADR-0702 決定13）。
func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case xerrors.Is(err, errNoTarget) || xerrors.Is(err, errUnreadable):
		return 2
	default:
		return 1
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
	modulesSteps, err := readSteps(*modules)
	if err != nil {
		return err
	}
	findings = append(findings, checkModulesAction(*modules, modulesSteps)...)
	var download step
	if len(modulesSteps) > 2 {
		download = modulesSteps[2]
	}

	miseSteps, err := readSteps(*setupMise)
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
			target, f := checkJob(p, id, jobs[id], download)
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

// readSteps は、composite action の runs.steps を読みます。
func readSteps(path string) ([]step, error) {
	doc, _, err := readDoc(path)
	if err != nil {
		return nil, err
	}
	_, runs := lookup(doc, "runs")
	_, seq := lookup(runs, "steps")
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil, xerrors.Wrapf(errUnreadable, "%s: runs.steps の一覧がありません", path)
	}
	return parseSteps(path, seq)
}

// readJobs は、workflow の jobs の steps を job の id ごとに返します。steps を持たない job は、uses: で
// 再利用 workflow を呼ぶものに限って除きます。YAML から読んだ actions/setup-go の数は、字面から数えた数と
// 突き合わせます（ADR-0702 決定15）。
func readJobs(path string) (map[string][]step, error) {
	doc, raw, err := readDoc(path)
	if err != nil {
		return nil, err
	}
	_, jobs := lookup(doc, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil, xerrors.Wrapf(errUnreadable, "%s: jobs を読み取れません", path)
	}
	out := map[string][]step{}
	extracted := 0
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		id, body := jobs.Content[i].Value, jobs.Content[i+1]
		if body.Kind != yaml.MappingNode {
			return nil, xerrors.Wrapf(errUnreadable, "%s: job %s を mapping として読めません", path, id)
		}
		_, seq := lookup(body, "steps")
		if seq == nil {
			if scalar(body, "uses") == "" {
				return nil, xerrors.Wrapf(errUnreadable, "%s: job %s は steps も uses: も持ちません", path, id)
			}
			continue
		}
		if seq.Kind != yaml.SequenceNode {
			return nil, xerrors.Wrapf(errUnreadable, "%s: job %s の steps を読み取れません", path, id)
		}
		steps, err := parseSteps(path, seq)
		if err != nil {
			return nil, err
		}
		for _, s := range steps {
			if strings.HasPrefix(s.uses, setupGoUses) {
				extracted++
			}
		}
		out[id] = steps
	}
	if text := len(setupGoText.FindAllIndex(raw, -1)); text != extracted {
		return nil, xerrors.Wrapf(errUnreadable, "%s: actions/setup-go の uses: が字面では %d 件、job の steps からは %d 件です", path, text, extracted)
	}
	return out, nil
}

// readDoc は、path を1つの YAML の mapping として読みます。複数の文書、アンカー・エイリアス・マージキーは、
// 検査が読む値と GitHub が読む値を食い違わせうるので読めないとします。
func readDoc(path string) (*yaml.Node, []byte, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, nil, xerrors.Wrapf(errUnreadable, "%s: %v", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, xerrors.Wrapf(errUnreadable, "%s: %v", path, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, nil, xerrors.Wrapf(errUnreadable, "%s: YAML の文書が2つ以上あります", path)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, xerrors.Wrapf(errUnreadable, "%s: mapping として読めません", path)
	}
	if line := aliasLine(doc.Content[0]); line > 0 {
		return nil, nil, xerrors.Wrapf(errUnreadable, "%s:%d: アンカー・エイリアス・マージキーは使えません", path, line)
	}
	return doc.Content[0], raw, nil
}

// aliasLine は、アンカー・エイリアス・マージキーを持つ最初のノードの行を返します。無ければ 0 です。
func aliasLine(n *yaml.Node) int {
	if n.Kind == yaml.AliasNode || n.Anchor != "" || (n.Kind == yaml.ScalarNode && n.Tag == "!!merge") {
		return n.Line
	}
	for _, c := range n.Content {
		if line := aliasLine(c); line > 0 {
			return line
		}
	}
	return 0
}

// parseSteps は、steps を step へ写します。mapping でない要素は読めないとします。
func parseSteps(path string, seq *yaml.Node) ([]step, error) {
	out := make([]step, 0, len(seq.Content))
	for _, n := range seq.Content {
		if n.Kind != yaml.MappingNode {
			return nil, xerrors.Wrapf(errUnreadable, "%s:%d: step を mapping として読めません", path, n.Line)
		}
		ifKey, _ := lookup(n, "if")
		coe, _ := lookup(n, "continue-on-error")
		out = append(out, step{
			line:            n.Line,
			id:              scalar(n, "id"),
			uses:            scalar(n, "uses"),
			run:             scalar(n, "run"),
			cond:            scalar(n, "if"),
			hasIf:           ifKey != nil,
			with:            scalarMap(n, "with"),
			env:             scalarMap(n, "env"),
			continueOnError: coe != nil,
		})
	}
	return out, nil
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
	if !strings.Contains(download.run, downloadCmd) || !strings.Contains(download.run, failClosed) || download.env[attemptsEnv] == "" || download.env[delayEnv] == "" {
		add(download.line, "3つ目の step は、%s を env の %s 回まで %s 秒ずつ空けて試し、すべて落ちたら %s する run: にします", downloadCmd, attemptsEnv, delayEnv, failClosed)
	}
	if strings.TrimSpace(verify.run) != verifyCmd {
		add(verify.line, "4つ目の step の run: は `%s` だけにします", verifyCmd)
	}
	for _, s := range []step{download, verify} {
		if s.hasIf {
			add(s.line, "download と verify の step に if: を置けません。走らなければ cache は go.sum と突き合わされません")
		}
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
	if install < 0 || detect < 0 || call < 0 {
		return []lintreport.Finding{{File: file, Line: 1, Message: fmt.Sprintf(
			"setup-mise は、mise install の step、tools から go を語として探す id: go の step（`%s`）、%s の呼び出しを持ちます", goDetect, modulesUses)}}
	}
	if install > detect || detect > call {
		return []lintreport.Finding{{File: file, Line: steps[call].line, Message: "setup-mise の step は、mise install → go の判定 → go-modules の呼び出しの順に並べます"}}
	}
	s := steps[call]
	var findings []lintreport.Finding
	if strings.TrimSpace(s.cond) != goIf {
		findings = append(findings, lintreport.Finding{File: file, Line: s.line, Message: fmt.Sprintf("go-modules の呼び出しの if: は `%s` にします", goIf)})
	}
	if s.continueOnError {
		findings = append(findings, lintreport.Finding{File: file, Line: s.line, Message: "go-modules の呼び出しに continue-on-error を置けません"})
	}
	if v, ok := s.with["cache"]; ok && v != "true" {
		findings = append(findings, lintreport.Finding{File: file, Line: s.line, Message: "setup-mise からの go-modules の呼び出しは cache を切りません。mise の Go にはほかに module の cache がありません"})
	}
	return findings
}

// checkJob は、actions/setup-go を使う job が make より前にモジュールを取ることを検査し、対象かどうかを返します。
// PR の木ではない commit を checkout する job の inline の download は、action の download と env も本文も
// 同じでなければなりません。
func checkJob(file, id string, steps []step, download step) (bool, []lintreport.Finding) {
	setup := slices.IndexFunc(steps, func(s step) bool { return strings.HasPrefix(s.uses, setupGoUses) })
	if setup < 0 {
		return false, nil
	}
	end := slices.IndexFunc(steps, func(s step) bool { return makeCall.MatchString(s.run) })
	if end < 0 {
		end = len(steps)
	}
	if end < setup {
		return true, []lintreport.Finding{{File: file, Line: steps[end].line, Message: fmt.Sprintf("job %s は、actions/setup-go より前に make を走らせています", id)}}
	}
	window := steps[setup+1 : end]
	if checksOutOtherTree(steps) {
		for _, s := range window {
			if sameDownload(s, download) && !s.hasIf && !s.continueOnError {
				return true, nil
			}
		}
		return true, []lintreport.Finding{{File: file, Line: steps[setup].line, Message: fmt.Sprintf(
			"job %s は PR の木ではない commit を checkout するので、make より前に、go-modules の action の download と env・本文の同じ run: を、if: も continue-on-error も無しに置きます", id)}}
	}
	for _, s := range window {
		if s.uses == modulesUses && s.with["cache"] == "false" && !s.hasIf && !s.continueOnError {
			return true, nil
		}
	}
	return true, []lintreport.Finding{{File: file, Line: steps[setup].line, Message: fmt.Sprintf(
		"job %s は、actions/setup-go の後・make の前に %s を cache: \"false\" で、if: も continue-on-error も無しに呼びます（cache は setup-go が持ちます）", id, modulesUses)}}
}

// sameDownload は、s が action の download と同じ再試行の値と、コメントを除いて同じ本文を持つかを返します。
func sameDownload(s, download step) bool {
	if download.run == "" || !strings.Contains(download.run, downloadCmd) {
		return false
	}
	return s.env[attemptsEnv] == download.env[attemptsEnv] && s.env[delayEnv] == download.env[delayEnv] &&
		codeLines(s.run) == codeLines(download.run)
}

// codeLines は、シェルの本文からコメントの行と前後の空白を除いたものを返します。
func codeLines(run string) string {
	var out []string
	for _, line := range strings.Split(run, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}
	return strings.Join(out, "\n")
}

func checksOutOtherTree(steps []step) bool {
	return slices.ContainsFunc(steps, func(s step) bool {
		return strings.HasPrefix(s.uses, checkoutUses) && s.with["ref"] != ""
	})
}

func swallowFindings(file, scope string, s step) []lintreport.Finding {
	var findings []lintreport.Finding
	if s.continueOnError {
		findings = append(findings, lintreport.Finding{File: file, Line: s.line, Message: scope + " の step に continue-on-error を置けません"})
	}
	if m := swallowing.FindString(s.run); m != "" {
		findings = append(findings, lintreport.Finding{File: file, Line: s.line, Message: fmt.Sprintf("%s の run: に `%s` を置けません", scope, m)})
	}
	return findings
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
