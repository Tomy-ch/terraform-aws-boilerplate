// repo-settings は、リポジトリの保護設定 —— ブランチの ruleset、デプロイの environment、Private Vulnerability
// Reporting —— を、宣言から生成・適用し、実態と突き合わせます（ADR-0603 決定1-7、ADR-0702 決定10-12）。
//
// 人が書く宣言は3つです。
//
//	.github/settings/branches.json                        分岐のパターンの単一宣言
//	.github/settings/environments.json                    environment の名前と、どのブランチから使えるか
//	.github/settings/private-vulnerability-reporting.json Private Vulnerability Reporting を有効にするか
//
// ruleset の宣言は役割ごとに .github/settings/rulesets/ に置きます（ADR-0603 決定35）。common.json と lines.json は
// include の区間だけを branches.json から生成し、deploy-<branch>.json はファイル全体を branches.json と
// .github/settings/checks.json から生成します。apply の environment を使う workflow は、
// on.push.branches をその env のデプロイブランチへ生成します。ほかの workflow は、印 `# branch-set: <集合>` を持つ
// 行を生成します。environment のパターンはファイルへ書き出さず、適用と突合のたびに展開します。
//
// サブコマンド:
//
//	apply  ruleset の宣言の生成する区間と workflow の起動条件を書き換える（ネットワークを使わない）
//	check  apply と同じ判定で、書き換えずにずれを報せる。宣言の Static Analysis と、workflow の式が ref を
//	       宣言の外の文字列と比べていないことと、Dependabot が付けるラベルが labels.json にあることも見る
//	drift  実態を GET で読み、宣言との差分を報せる。宣言に無い名前の ruleset が実在すれば、それも差分とする
//	sync   drift と同じ差分を、GitHub への書き込みで解消する（管理者の資格情報を要する）
//	source デプロイブランチへ入る Pull Request の head を検査する（ADR-0603 決定31。ネットワークを使わない）
//	deploy-branch  env のデプロイブランチの名前を出す
//	delete-labels  リポジトリのラベルをすべて消す（make setup-repo の連鎖。管理者の資格情報を要する。以下同じ）
//	create-labels  labels.json のラベルを作るか、同じ名前のものを宣言へ書き換える
//	enable-workflows  disabled_fork の workflow を有効にする
//	create-deploy-branch  env のデプロイブランチを、デフォルトブランチの先頭から作る（在れば失敗する）
//	deploy-branch-exists  env のデプロイブランチが在ることを GET で確かめる（無ければ失敗する）
//	delete-ruleset  宣言に無い名前の ruleset を、名前に当たるものがちょうど1件のときだけ消す
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/atomicwrite"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/branchdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	toolName                   = "repo-settings"
	branchesFile               = branchdecl.File
	environmentsFile           = ".github/settings/environments.json"
	vulnerabilityReportingFile = ".github/settings/private-vulnerability-reporting.json"
	defaultAPI                 = "https://api.github.com"
	filePerm                   = 0o644
	requestTimeout             = 2 * time.Minute
)

var (
	errUsage                             = xerrors.New("usage: repo-settings <apply|check|drift|sync|source|deploy-branch|delete-labels|create-labels|enable-workflows|create-deploy-branch|deploy-branch-exists|delete-ruleset> [-repo owner/name] [-name <ruleset>] [-only ruleset|environments|vulnerability-reporting] [-base <ref> -base-sha <sha> -head-sha <sha> -default <branch>] [-env <env>]")
	errRulesetDrift                      = xerrors.New("ruleset の宣言が branches.json・checks.json からずれています（make repo-settings-apply）")
	errDrift                             = xerrors.New("宣言と実態がずれています")
	errNoToken                           = xerrors.New("GITHUB_TOKEN がありません（gh auth login でログインするか、GITHUB_TOKEN を渡してください）")
	errNoRepo                            = xerrors.New("対象のリポジトリを解決できません（-repo、GITHUB_REPOSITORY、gh repo view のいずれも空です）")
	errVulnerabilityReportingUnavailable = xerrors.New("公開でないリポジトリでは Private Vulnerability Reporting を使えません。" +
		vulnerabilityReportingFile + " の enabled を false にして commit し、SECURITY.md の報告先を差し替えてください")
)

func main() {
	log.SetFlags(0)
	client := &http.Client{Timeout: requestTimeout}
	if err := run(os.Args[1:], os.Getwd, githubClient{base: defaultAPI, token: os.Getenv("GITHUB_TOKEN"), http: client}, os.Stdout); err != nil {
		log.Fatalf("❌ %s: %v", toolName, err)
	}
}

// run は引数を解釈してサブコマンドを呼びます。依存はすべて引数で受け取ります（scripts/README.md の Test Strategy）。
func run(args []string, wd func() (string, error), c githubClient, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	repo := fs.String("repo", "", "対象のリポジトリ（owner/name）")
	only := fs.String("only", "", "sync の対象（ruleset、environments、vulnerability-reporting のどれか）")
	base := fs.String("base", "", "Pull Request の base のブランチ")
	baseSHA := fs.String("base-sha", "", "Pull Request の base の commit")
	headSHA := fs.String("head-sha", "", "Pull Request の head の commit")
	def := fs.String("default", "", "デフォルトブランチ")
	env := fs.String("env", "", "env の token")
	name := fs.String("name", "", "delete-ruleset が消す ruleset の名前")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	allowed := map[string]map[string]bool{
		"apply": {}, "check": {}, "drift": {"repo": true}, "sync": {"repo": true, "only": true},
		"source":        {"base": true, "base-sha": true, "head-sha": true, "default": true},
		"deploy-branch": {"env": true},
		"delete-labels": {"repo": true}, "create-labels": {"repo": true}, "enable-workflows": {"repo": true},
		"create-deploy-branch": {"repo": true, "env": true}, "deploy-branch-exists": {"repo": true, "env": true},
		"delete-ruleset": {"repo": true, "name": true},
	}
	unused := false
	fs.Visit(func(f *flag.Flag) {
		if !allowed[args[0]][f.Name] {
			unused = true
		}
	})
	if unused {
		return errUsage
	}
	root, err := wd()
	if err != nil {
		return xerrors.Wrap(err, "作業ディレクトリの取得")
	}
	ctx := context.Background()
	switch args[0] {
	case "apply":
		return applyOrCheck(root, false, out)
	case "check":
		return applyOrCheck(root, true, out)
	case "drift":
		if *repo == "" {
			return errNoRepo
		}
		return drift(ctx, root, c, *repo, out)
	case "sync":
		switch *only {
		case onlyRuleset, onlyEnvironments, onlyVulnerabilityReporting:
		default:
			return errUsage
		}
		if *repo == "" {
			return errNoRepo
		}
		if c.token == "" {
			return errNoToken
		}
		return syncSettings(ctx, root, c, *repo, *only, out)
	case "source":
		if *base == "" {
			return errUsage
		}
		return checkSource(root, sourceRequest{base: *base, baseSHA: *baseSHA, headSHA: *headSHA, def: *def}, realGit, out)
	case "deploy-branch":
		if *env == "" {
			return errUsage
		}
		return deployBranch(root, *env, out)
	case "deploy-branch-exists":
		if *env == "" {
			return errDeployEnvArg
		}
		if *repo == "" {
			return errNoRepo
		}
		return deployBranchExists(ctx, root, c, *repo, *env, out)
	case "delete-ruleset":
		if *name == "" {
			return errUsage
		}
		if *repo == "" {
			return errNoRepo
		}
		if c.token == "" {
			return errNoToken
		}
		return deleteRuleset(ctx, root, c, *repo, *name, out)
	case "delete-labels", "create-labels", "enable-workflows", "create-deploy-branch":
		return runSetup(ctx, args[0], root, c, *repo, *env, out)
	default:
		return errUsage
	}
}

// runSetup は、GitHub へ書き込む初期化のサブコマンドを、対象と資格情報を確かめてから呼びます。
func runSetup(ctx context.Context, sub, root string, c githubClient, repo, env string, out io.Writer) error {
	if sub == "create-deploy-branch" && env == "" {
		return errDeployEnvArg
	}
	if repo == "" {
		return errNoRepo
	}
	if c.token == "" {
		return errNoToken
	}
	switch sub {
	case "delete-labels":
		return deleteLabels(ctx, root, c, repo, out)
	case "create-labels":
		return createLabels(ctx, root, c, repo, out)
	case "enable-workflows":
		return enableWorkflows(ctx, c, repo, out)
	default:
		return createDeployBranch(ctx, root, c, repo, env, out)
	}
}

// declarations は、検証を通った人の書く宣言と、生成し直した ruleset の宣言と、起動条件を生成し直した apply の
// workflow。
type declarations struct {
	branches               branches
	environments           []environment
	vulnerabilityReporting bool
	rulesets               []rulesetDecl
	workflows              []workflowEdit
	sets                   []workflowEdit
	marks                  int
	// exprs は、ref と文字列リテラルの比較が無いことを確かめた式の数。
	exprs int
	// dependabotLabels は、labels.json にあることを確かめた Dependabot のラベルの数。
	dependabotLabels int
	// dependabotCooldowns は、cooldown が取り込みの窓を下回らないことを確かめた Dependabot の updates の項の数。
	dependabotCooldowns int
}

// readDeclarations は宣言を読み、検証し、生成する区間を生成し直します。書き込みはしません。
func readDeclarations(root string) (declarations, error) {
	b, err := branchdecl.Read(filepath.Join(root, branchesFile))
	if err != nil {
		return declarations{}, err
	}
	envs, err := readEnvironments(filepath.Join(root, environmentsFile), b.ValidationEnv())
	if err != nil {
		return declarations{}, err
	}
	pvr, err := readVulnerabilityReporting(filepath.Join(root, vulnerabilityReportingFile))
	if err != nil {
		return declarations{}, err
	}
	identity, err := identityEnvs(root)
	if err != nil {
		return declarations{}, err
	}
	sandbox, err := hasIdentityRoot(root, b.ValidationEnv())
	if err != nil {
		return declarations{}, err
	}
	required, err := environmentEnvs(identity, b.ValidationEnv(), sandbox)
	if err != nil {
		return declarations{}, err
	}
	if err := checkIdentityEnvironments(required, envs); err != nil {
		return declarations{}, xerrors.Wrapf(err, "%s", environmentsFile)
	}
	if err := checkDeployEnvs(identity, b); err != nil {
		return declarations{}, xerrors.Wrapf(err, "%s", branchesFile)
	}
	workflows, err := renderApplyTriggers(root, b, envs)
	if err != nil {
		return declarations{}, err
	}
	applyPaths := make([]string, 0, len(workflows))
	for _, w := range workflows {
		applyPaths = append(applyPaths, w.path)
	}
	sets, marks, err := renderBranchSets(root, b, applyPaths)
	if err != nil {
		return declarations{}, err
	}
	if marks == 0 {
		return declarations{}, xerrors.Wrapf(errBranchSet, "%s に印 `# branch-set:` の行が1つもありません", workflowsDir)
	}
	exprs, err := checkRefLiterals(root)
	if err != nil {
		return declarations{}, err
	}
	dependabot, err := os.ReadFile(filepath.Clean(filepath.Join(root, dependabotFile)))
	if err != nil {
		return declarations{}, xerrors.Wrapf(err, "%s の読み取り", dependabotFile)
	}
	labels, err := os.ReadFile(filepath.Clean(filepath.Join(root, labelsFile)))
	if err != nil {
		return declarations{}, xerrors.Wrapf(err, "%s の読み取り", labelsFile)
	}
	dependabotLabels, err := checkDependabotLabels(dependabot, labels)
	if err != nil {
		return declarations{}, err
	}
	dependabotCooldowns, err := checkDependabotCooldown(dependabot)
	if err != nil {
		return declarations{}, err
	}
	rulesets, err := readRulesets(root, b, sandbox)
	if err != nil {
		return declarations{}, err
	}
	return declarations{branches: b, environments: envs, vulnerabilityReporting: pvr, rulesets: rulesets, workflows: workflows, sets: sets, marks: marks, exprs: exprs, dependabotLabels: dependabotLabels, dependabotCooldowns: dependabotCooldowns}, nil
}

// loadDesired は宣言からあるべき実態を組みます。生成する区間がずれていればエラーにします
// —— ずれた宣言を GitHub と比べても、どちらが正しいかを答えられない。
func loadDesired(root string) (desired, error) {
	decl, err := readDeclarations(root)
	if err != nil {
		return desired{}, err
	}
	if drifted := driftedRulesets(decl.rulesets); len(drifted) > 0 {
		return desired{}, xerrors.Wrapf(errRulesetDrift, "%s", strings.Join(drifted, ", "))
	}
	want := desired{VulnerabilityReporting: decl.vulnerabilityReporting}
	for _, r := range decl.rulesets {
		var body map[string]any
		if err := json.Unmarshal(r.rendered, &body); err != nil {
			return desired{}, xerrors.Wrapf(err, "%s の解釈", r.spec.path)
		}
		want.Rulesets = append(want.Rulesets, desiredRuleset{Name: r.spec.name, Body: body})
	}
	for _, e := range decl.environments {
		want.Envs = append(want.Envs, desiredEnv{Name: e.Name, Patterns: environmentPatterns(decl.branches, e)})
	}
	return want, nil
}

func driftedRulesets(decls []rulesetDecl) []string {
	var out []string
	for _, r := range decls {
		if !bytes.Equal(r.current, r.rendered) {
			out = append(out, r.spec.path)
		}
	}
	return out
}

// applyOrCheck は ruleset の宣言の生成する区間と apply の workflow の起動条件を宣言から生成します。dryRun が
// 真なら書かず、ずれを報せます。書き込みは、宣言の検証がすべて通った後に、まとめて行います。
func applyOrCheck(root string, dryRun bool, out io.Writer) error {
	decl, err := readDeclarations(root)
	if err != nil {
		return err
	}
	summary := fmt.Sprintf("保護対象 %d 件、ruleset %d 件、environment %d 件、%s の宣言（enabled=%t）、apply の workflow %d 件、分岐の集合の印 %d 件（workflow %d 件）、ref を比べる式の検査 %d 件、labels.json にある Dependabot のラベル %d 件、窓を下回らない Dependabot の cooldown %d 件",
		len(rulesetIncludes(decl.branches)), len(decl.rulesets), len(decl.environments), vulnerabilityReportingName, decl.vulnerabilityReporting,
		len(decl.workflows), decl.marks, len(decl.sets), decl.exprs, decl.dependabotLabels, decl.dependabotCooldowns)
	changed := map[string]string{}
	var names []string
	var rulesetDrift []string
	for _, r := range decl.rulesets {
		if !bytes.Equal(r.current, r.rendered) {
			changed[filepath.Join(root, r.spec.path)] = string(r.rendered)
			names = append(names, r.spec.path)
			rulesetDrift = append(rulesetDrift, r.spec.path)
		}
	}
	var applyDrift, setDrift []string
	for _, w := range decl.workflows {
		if w.rendered != w.current {
			changed[filepath.Join(root, w.path)] = w.rendered
			names = append(names, w.path)
			applyDrift = append(applyDrift, w.path)
		}
	}
	for _, w := range decl.sets {
		if w.rendered != w.current {
			changed[filepath.Join(root, w.path)] = w.rendered
			names = append(names, w.path)
			setDrift = append(setDrift, w.path)
		}
	}
	if len(changed) == 0 {
		fmt.Fprintf(out, "✅ %s: %s。生成する区間は宣言どおりです\n", toolName, summary)
		return nil
	}
	if dryRun {
		if len(rulesetDrift) > 0 {
			return xerrors.Wrapf(errRulesetDrift, "%s", strings.Join(rulesetDrift, ", "))
		}
		if len(applyDrift) > 0 {
			return xerrors.Wrapf(errTriggerDrift, "%s", strings.Join(applyDrift, ", "))
		}
		return xerrors.Wrapf(errSetDrift, "%s", strings.Join(setDrift, ", "))
	}
	if err := atomicwrite.Apply(changed, filePerm); err != nil {
		return xerrors.Wrapf(err, "%s の書き込み", strings.Join(names, ", "))
	}
	fmt.Fprintf(out, "✅ %s: %s。%s を書き換えました\n", toolName, summary, strings.Join(names, ", "))
	return nil
}

// drift は実態を読み、宣言との差分を報せます。書き込みはしません。
// Private Vulnerability Reporting を読めなくても ruleset と environment の突合は報せ、読めなかったことを
// エラーで返します。読めなかったものを突合の対象外に数えない。
func drift(ctx context.Context, root string, c githubClient, repo string, out io.Writer) error {
	want, got, d, err := observe(ctx, root, c, repo)
	if err != nil {
		return err
	}
	findings := d.findings()
	unobserved := d.Unobserved
	pvrCompared := false
	pvr, pvrErr := fetchVulnerabilityReporting(ctx, c, repo)
	if pvrErr == nil {
		pd := diffVulnerabilityReporting(want.VulnerabilityReporting, pvr)
		for _, f := range pd.Findings {
			findings = append(findings, vulnerabilityReportingName+": "+f)
		}
		if pd.Unobserved != "" {
			unobserved = append(unobserved, pd.Unobserved)
		} else {
			pvrCompared = true
		}
	}
	for _, u := range unobserved {
		fmt.Fprintf(out, "⚠️ 突合の対象外（観測できない）: %s\n", u)
	}
	exceptions := d.exceptions()
	if total := len(findings) + len(exceptions); total > 0 {
		fmt.Fprintf(out, "❌ %s: %s で宣言と実態のずれが %d 件あります\n", toolName, repo, total)
		for _, f := range findings {
			fmt.Fprintf(out, "  - %s\n", f)
		}
		if len(exceptions) > 0 {
			fmt.Fprintln(out, "  ADR-0603 決定7 の例外（承認者数の要件）に当たるずれ:")
			for _, f := range exceptions {
				fmt.Fprintf(out, "  - %s\n", f)
			}
		}
		if pvrErr != nil {
			fmt.Fprintf(out, "❌ %s: %s の実態を読めませんでした: %v\n", toolName, vulnerabilityReportingName, pvrErr)
		}
		return xerrors.Wrapf(errDrift, "%d 件", total)
	}
	excluded := ""
	if len(unobserved) > 0 {
		excluded = fmt.Sprintf("（突合の対象外 %d 件を除く）", len(unobserved))
	}
	compared := ""
	if pvrCompared {
		compared = "と " + vulnerabilityReportingName + " "
	}
	if pvrErr != nil {
		fmt.Fprintf(out, "❌ %s: %s の ruleset %d 件と environment %d 件（実在 %d 件）は宣言どおりですが、%s の実態を読めませんでした%s\n",
			toolName, repo, len(want.Rulesets), len(want.Envs), len(got.Envs), vulnerabilityReportingName, excluded)
		return xerrors.Wrapf(pvrErr, "%s の実態の読み取り", vulnerabilityReportingName)
	}
	fmt.Fprintf(out, "✅ %s: %s の ruleset %d 件と environment %d 件（実在 %d 件）%sが宣言どおりです%s\n",
		toolName, repo, len(want.Rulesets), len(want.Envs), len(got.Envs), compared, excluded)
	return nil
}

// syncSettings は drift と同じ差分を、only が指す側について GitHub への書き込みで解消します。
// 要求はすべて組んでから送ります。宣言に無い ruleset と environment は消しません。
func syncSettings(ctx context.Context, root string, c githubClient, repo, only string, out io.Writer) error {
	if only == onlyVulnerabilityReporting {
		return syncVulnerabilityReporting(ctx, root, c, repo, out)
	}
	want, _, d, err := observe(ctx, root, c, repo)
	if err != nil {
		return err
	}
	reqs := planRequests(d, want, repo, only)
	for _, r := range reqs {
		if err := c.do(ctx, r.Method, r.Path, r.Body, nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "🔧 %s %s\n", r.Method, r.Path)
	}
	if only == onlyRuleset && len(d.UndeclaredRulesets) > 0 {
		fmt.Fprintf(out, "⚠️ 宣言に無い ruleset は消していません（make repo-settings-drift はこれをずれとして報せます）: %s\n", strings.Join(d.UndeclaredRulesets, ", "))
	}
	if only == onlyEnvironments && len(d.Extra) > 0 {
		fmt.Fprintf(out, "⚠️ 宣言に無い environment は消していません（make repo-settings-drift はこれをずれとして報せます）: %s\n", strings.Join(d.Extra, ", "))
	}
	if len(reqs) == 0 {
		fmt.Fprintf(out, "✅ %s: %s の %s へ送る要求はありません\n", toolName, repo, only)
		return nil
	}
	fmt.Fprintf(out, "✅ %s: %s へ %d 件の要求を送りました。make repo-settings-drift で結果を確かめてください\n", toolName, repo, len(reqs))
	return nil
}

// syncVulnerabilityReporting は Private Vulnerability Reporting の差分を解消します。ruleset と environment の
// 実態は読みません —— それらの適用を、PVR を読めないことで止めないため。
func syncVulnerabilityReporting(ctx context.Context, root string, c githubClient, repo string, out io.Writer) error {
	want, err := loadDesired(root)
	if err != nil {
		return err
	}
	got, err := fetchVulnerabilityReporting(ctx, c, repo)
	if err != nil {
		return err
	}
	pd := diffVulnerabilityReporting(want.VulnerabilityReporting, got)
	if pd.Unavailable {
		return xerrors.Wrapf(errVulnerabilityReportingUnavailable, "%s", repo)
	}
	if pd.Unobserved != "" {
		fmt.Fprintf(out, "⚠️ 突合の対象外（観測できない）: %s\n", pd.Unobserved)
	}
	if pd.Method == "" {
		fmt.Fprintf(out, "✅ %s: %s の %s へ送る要求はありません\n", toolName, repo, onlyVulnerabilityReporting)
		return nil
	}
	path := vulnerabilityReportingPath(repo)
	if err := c.do(ctx, pd.Method, path, nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(out, "🔧 %s %s\n", pd.Method, path)
	fmt.Fprintf(out, "✅ %s: %s へ 1 件の要求を送りました。make repo-settings-drift で結果を確かめてください\n", toolName, repo)
	return nil
}

func observe(ctx context.Context, root string, c githubClient, repo string) (desired, live, diff, error) {
	want, err := loadDesired(root)
	if err != nil {
		return desired{}, live{}, diff{}, err
	}
	names := make([]string, 0, len(want.Rulesets))
	for _, r := range want.Rulesets {
		names = append(names, r.Name)
	}
	got, err := fetchLive(ctx, c, repo, names)
	if err != nil {
		return desired{}, live{}, diff{}, err
	}
	return want, got, computeDiff(want, got), nil
}
