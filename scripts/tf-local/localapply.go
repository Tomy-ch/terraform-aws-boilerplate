package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/bootstrapclose"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/branchdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/gitenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workdir"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 管理アカウントと security・log-archive の root と dev・stg・prd の identity root を、所有者（人）が手元から、そのアカウントの
// break-glass の role の session で plan して apply する入口（local.mk の local-plan-<env>-* と local-apply-<env>-*）の段。v1.0.0 まで、
// 所有者だけが昇格を待たずに当てるための暫定の経路で、エージェントは起動しない。 v1.0.0 で削除: #141
//
//	plan の側は ci-prepare -mode local・local-tree・ci-init・ci-plan・ci-policy・local-seal の順で、CI の apply の入口と
//	同じ段と Policy の名前空間を使う。ci-prepare は呼び出し元が break-glass の role の session でないか、そのアカウントに env の
//	state Bucket が無ければ init の前に落ちる。
//	apply の側は local-caller・local-verify・local-apply の順で、HEAD と作業ツリーの確認（git）を apply の直前に置き、
//	保存した plan のファイルだけを apply する。plan のファイルの SHA-256 は ci-plan が plan を書いた段の中で残す。
//	各段の確認は、それぞれの段の関数（localTreeStep・localSealStep・localVerifyStep・localCallerStep・localApplyStep）の doc が持つ。
//
// plan の全文は手元の state のディレクトリ（所有者だけが読める）にだけ残し、どこにも置かない。

// 手元の apply の入口の mode・段・git の段。 v1.0.0 で削除: #141
const (
	ciModeLocal = "local"

	stageTree   = "tree"
	stageSeal   = "seal"
	stageVerify = "verify"
	stageCaller = "caller"

	// git の段。可変の値（refspec）は stdin で渡し、引数は command が固定する。
	stepLocalFetch    = "git-fetch-lines"
	stepLocalStatus   = "git-status-tree"
	stepLocalHead     = "git-rev-parse-head"
	stepLocalRefs     = "git-for-each-ref-origin"
	stepLocalContains = "git-for-each-ref-contains-head"
	stepLocalIgnored  = "git-ls-files-ignored"

	originRefPrefix = "refs/remotes/origin/"
	// breakGlassRoleSuffix は、break-glass の role 名 `<project>-break-glass` の末尾。正本は
	// usecases/organization-baseline/main.tf の local.break_glass_role_name。
	breakGlassRoleSuffix = "-break-glass"
)

// 手元の apply の入口の値の形と失敗。 v1.0.0 で削除: #141
var (
	// sessionPattern は、assume-role の session の名前（RoleSessionName の文字と長さ）。
	sessionPattern = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{2,64}$`)

	errLocalDirty       = xerrors.New("❌ 作業ツリーに未コミットの変更があります（追跡していないファイルを含む）。commit してから plan してください")
	errLocalIgnored     = xerrors.New("❌ git が無視する Terraform の入力（*.tfvars・*.tfvars.json・override.tf・*_override.tf と .json）があります。HEAD に無い設定が plan に入るので、消してから plan してください")
	errLocalUnreachable = xerrors.New("❌ HEAD が origin の線にもデプロイブランチにも含まれていません。線に入った commit だけを当てます")
	errLocalRefs        = xerrors.New("❌ origin の線とデプロイブランチの ref を決められません")
	errLocalGit         = xerrors.New("❌ 作業ツリーと HEAD を git から決められません")
	errLocalCaller      = xerrors.New("❌ 呼び出し元が、同じアカウントの break-glass の role の session ではありません")
	errLocalStale       = xerrors.New("❌ plan の後に HEAD・作業ツリー・plan のファイルのどれかが変わりました。plan し直してください")
	errLocalNotReady    = xerrors.New("❌ apply できる plan がありません（local-plan-<env>-<root> を先に実行してください）")
	errLocalValidation  = xerrors.New("❌ 管理アカウントの identity root が検証の器の env の構成物を手放します。手元からは当てず、管理アカウントのデプロイブランチへの昇格で当ててください（sandbox への apply がその Pull Request の required で順序を判定します）")
	errLocalAccount     = xerrors.New("❌ 呼び出し元のアカウントで、env の state Bucket を読めません。profile が env と別のアカウントの break-glass の role を指していないかと、上の aws の行を確かめてください")
)

// localGit は git の段を起動して stdout を返します。 v1.0.0 で削除: #141
func localGit(d deps, env []string, step, stdin string) (string, error) {
	var out bytes.Buffer
	cmd := d.tool(context.Background(), d.root, env, step)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Stdout, cmd.Stderr = &out, d.stderr
	code, err := toolrun.Exec(cmd)
	if err != nil {
		return "", xerrors.Wrap(err, step)
	}
	if code != 0 {
		return "", xerrors.Wrapf(errLocalGit, "%s: exit status %d", step, code)
	}

	return out.String(), nil
}

// localDeploy は、env のデプロイブランチと、そこへ変更を運ぶ線を分岐の宣言から返します。 v1.0.0 で削除: #141
func localDeploy(root, env string) (branchdecl.DeployBranch, error) {
	b, err := branchdecl.Read(filepath.Join(root, branchdecl.File))
	if err != nil {
		return branchdecl.DeployBranch{}, xerrors.Wrap(errLocalRefs, err.Error())
	}
	dep, ok := b.DeployForEnv(env)
	if !ok || !branchPattern.MatchString(dep.Branch) || len(dep.From) == 0 {
		return branchdecl.DeployBranch{}, xerrors.Wrapf(errLocalRefs, "env %s のデプロイブランチと、そこへ変更を運ぶ線を決められません", env)
	}
	for _, prefix := range dep.From {
		line, ok := strings.CutSuffix(prefix, "/")
		if !ok || !branchPattern.MatchString(line) {
			return branchdecl.DeployBranch{}, xerrors.Wrapf(errLocalRefs, "線の接頭辞 %q の形が不正です", prefix)
		}
	}

	return dep, nil
}

// fetchRefspecs は、デプロイブランチと線を origin から fetch する refspec を、`git fetch --stdin` に渡す行で返します。
// v1.0.0 で削除: #141
func fetchRefspecs(dep branchdecl.DeployBranch) string {
	var b strings.Builder
	for _, prefix := range dep.From {
		fmt.Fprintf(&b, "+refs/heads/%s*:%s%s*\n", prefix, originRefPrefix, prefix)
	}
	fmt.Fprintf(&b, "+refs/heads/%s:%s%s\n", dep.Branch, originRefPrefix, dep.Branch)

	return b.String()
}

// allowedRef は、ref が origin のデプロイブランチか、そこへ変更を運ぶ線のどれかであることです。 v1.0.0 で削除: #141
func allowedRef(dep branchdecl.DeployBranch, ref string) bool {
	name, ok := strings.CutPrefix(ref, originRefPrefix)

	return ok && (name == dep.Branch || dep.FromLine(name))
}

// localTreeCheck は、作業ツリーに未コミットの変更が無く、HEAD が origin のデプロイブランチか線から辿れることを確かめ、
// HEAD の commit と、辿れる ref の1つを返します。origin の ref は先に fetch し、当たる ref が1つも無ければ、辿れないとは
// 言わずに決められないとします。辿れれば古い commit も通すので、それを当てると実環境を戻す差分になる。それは plan の
// 要約で確かめる。 v1.0.0 で削除: #141
func localTreeCheck(d deps, env string) (string, string, error) {
	dep, err := localDeploy(d.root, env)
	if err != nil {
		return "", "", err
	}
	gitEnv, err := gitenv.Env(d.environ)
	if err != nil {
		return "", "", xerrors.Wrap(errLocalGit, err.Error())
	}
	commit, err := localSameTree(d, gitEnv, "")
	if err != nil {
		return "", "", err
	}
	if _, err := localGit(d, gitEnv, stepLocalFetch, fetchRefspecs(dep)); err != nil {
		return "", "", xerrors.Wrap(errLocalRefs, err.Error())
	}
	all, err := localGit(d, gitEnv, stepLocalRefs, "")
	if err != nil {
		return "", "", err
	}
	known := strings.Fields(all)
	if !slices.ContainsFunc(known, func(r string) bool { return allowedRef(dep, r) }) {
		return "", "", xerrors.Wrapf(errLocalRefs, "fetch の後に %s%s も線も見つかりません", originRefPrefix, dep.Branch)
	}
	contains, err := localGit(d, gitEnv, stepLocalContains, "")
	if err != nil {
		return "", "", err
	}
	// HEAD を含む ref は、origin の ref の一覧の部分集合である。外れれば、どちらかの読み取りが壊れている。
	var reached []string
	for _, ref := range strings.Fields(contains) {
		if !slices.Contains(known, ref) {
			return "", "", xerrors.Wrapf(errLocalGit, "HEAD を含む ref %s が origin の ref の一覧にありません", ref)
		}
		if allowedRef(dep, ref) {
			reached = append(reached, ref)
		}
	}
	if len(reached) == 0 {
		return "", "", xerrors.Wrap(errLocalUnreachable, commit)
	}

	return commit, reached[0], nil
}

// localSameTree は、作業ツリーに未コミットの変更（追跡していないファイルを含む）と、git が無視する Terraform の入力
// （ignoredInputs）が無いことを確かめ、HEAD の commit を返します。want が空でなければ、HEAD が want でなければ失敗します。
// v1.0.0 で削除: #141
func localSameTree(d deps, gitEnv []string, want string) (string, error) {
	status, err := localGit(d, gitEnv, stepLocalStatus, "")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(status) != "" {
		return "", errLocalDirty
	}
	ignored, err := localGit(d, gitEnv, stepLocalIgnored, "")
	if err != nil {
		return "", err
	}
	if found := ignoredInputs(ignored); len(found) > 0 {
		return "", xerrors.Wrap(errLocalIgnored, strings.Join(found, " "))
	}
	head, err := localGit(d, gitEnv, stepLocalHead, "")
	if err != nil {
		return "", err
	}
	commit := strings.TrimSpace(head)
	if !sha1Pattern.MatchString(commit) {
		return "", xerrors.Wrap(errLocalGit, "rev-parse が commit を返しません")
	}
	if want != "" && commit != want {
		return "", xerrors.Wrapf(errLocalStale, "plan した commit %s、HEAD %s", want, commit)
	}

	return commit, nil
}

// ignoredInputs は、`git ls-files -z --others --ignored --exclude-standard` の出力から、Terraform が読む入力の名前の形
// （*.tfvars・*.tfvars.json・override.tf・*_override.tf と、その .json）のパスを返します。.terraform/ の中と、tmp/ の下は
// 除きます。区切りは NUL のほかに改行も受け、-z の無い出力でも見落としません。 v1.0.0 で削除: #141
func ignoredInputs(out string) []string {
	var found []string
	for _, path := range strings.FieldsFunc(out, func(r rune) bool { return r == 0 || r == '\n' }) {
		if strings.HasPrefix(path, "tmp/") || slices.Contains(strings.Split(path, "/"), ".terraform") {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(path), ".json")
		if strings.HasSuffix(name, ".tfvars") || name == "override.tf" || strings.HasSuffix(name, "_override.tf") {
			found = append(found, path)
		}
	}

	return found
}

// ensurePrivateDir は、dir が symlink でないディレクトリであることを確かめ、所有者のほかに権限があれば 0700 に直します。
// v1.0.0 で削除: #141
func ensurePrivateDir(dir string) error {
	r, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return xerrors.Wrap(errCIState, err.Error())
	}
	defer func() { _ = r.Close() }()
	name := filepath.Base(dir)
	info, err := r.Lstat(name)
	if err != nil {
		return xerrors.Wrap(errCIState, err.Error())
	}
	if !info.IsDir() {
		return xerrors.Wrapf(errCIState, "%s はディレクトリではありません", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := r.Chmod(name, 0o700); err != nil {
			return xerrors.Wrapf(errCIState, "%s を所有者だけが開ける権限にできません: %v", dir, err)
		}
	}

	return nil
}

// breakGlassAccount は、`<account>\t<arn>` の形の呼び出し元から、それが同じアカウントの break-glass の role
// （`<project>-break-glass`）の session であることを確かめ、アカウント ID を返します。 v1.0.0 で削除: #141
func breakGlassAccount(identity, project string) (string, error) {
	if !tokenPattern.MatchString(project) {
		return "", xerrors.Wrapf(errToken, "project %q", project)
	}
	fields := strings.Fields(identity)
	if len(fields) != 2 || !accountPattern.MatchString(fields[0]) {
		return "", errIdentity
	}
	rest, ok := strings.CutPrefix(fields[1], "arn:aws:sts::"+fields[0]+":assumed-role/"+project+breakGlassRoleSuffix+"/")
	if !ok || !sessionPattern.MatchString(rest) {
		return "", xerrors.Wrap(errLocalCaller, fields[1])
	}

	return fields[0], nil
}

// localReady は、state が手元の入口のもので、失敗した段が無く、stages がすべて終わっていることです。stages に tree が
// あれば plan した commit を、seal があれば plan の SHA-256 を残していることも求めます。
// v1.0.0 で削除: #141
func localReady(s ciState, stages ...string) error {
	if s.Mode != ciModeLocal {
		return xerrors.Wrapf(errLocalNotReady, "state は %s の入口のものです", s.Mode)
	}
	if s.Stage != "" {
		return xerrors.Wrapf(errLocalNotReady, "%s の段が失敗しています", s.Stage)
	}
	for _, stage := range stages {
		if !slices.Contains(s.Done, stage) {
			return xerrors.Wrapf(errLocalNotReady, "%s の段が終わっていません", stage)
		}
	}
	if slices.Contains(stages, stageTree) && s.Commit == "" {
		return xerrors.Wrap(errLocalNotReady, "plan した commit がありません")
	}
	if slices.Contains(stages, stageSeal) && s.PlanSHA == "" {
		return xerrors.Wrap(errLocalNotReady, "plan のファイルの SHA-256 がありません")
	}

	return nil
}

// localPlanIntact は、保存した plan のファイルの SHA-256 が、ci-plan が残したものと同じことです。 v1.0.0 で削除: #141
func localPlanIntact(s ciState) error {
	sha, err := fileSHA256(s.TFPlan, readInRoot)
	if err != nil {
		return xerrors.Wrap(errLocalStale, "plan のファイルを読めません")
	}
	if sha != s.PlanSHA {
		return xerrors.Wrap(errLocalStale, "plan のファイルの SHA-256 が plan の後と違います")
	}

	return nil
}

// localTreeStep は local-tree です。ci-prepare -mode local の後、init の前に、作業ツリーと HEAD を確かめて HEAD の commit を
// state に残します。 v1.0.0 で削除: #141
func localTreeStep(args []string, d deps, stdout io.Writer) (string, error) {
	statePath, err := ciStepArgs("local-tree", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if err := localReady(s, stagePrepare); err != nil {
		return "", err
	}
	env, _, ok := cientry.SplitEnvRoot(s.Root)
	if !ok {
		return "", xerrors.Wrapf(errCIState, "root の名前 %q", s.Root)
	}
	if err := localValidationClose(d.root, env, s.Root); err != nil {
		return "", err
	}
	commit, ref, err := localTreeCheck(d, env)
	if err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(stdout, "commit %s は %s から辿れます\n", commit, ref); err != nil {
		return "", err
	}
	s.Commit = commit
	s.done(stageTree)

	return "✅ 作業ツリーに未コミットの変更はありません", s.save(statePath)
}

// localSealStep は local-seal です。Policy を通った plan の後に、前の試みが残した seal の印を外してから、plan のファイルが
// ci-plan の残した SHA-256 のままで、HEAD と作業ツリーが plan の前から変わっていないことを確かめ、apply の前に人が読む
// 要約と全文の置き場を出します。 v1.0.0 で削除: #141
func localSealStep(args []string, d deps, stdout io.Writer) (string, error) {
	statePath, err := ciStepArgs("local-seal", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if err := localReady(s, stageTree, stagePlan, stagePolicy); err != nil {
		return "", err
	}
	s.Done = slices.DeleteFunc(s.Done, func(stage string) bool { return stage == stageSeal })
	if err := s.save(statePath); err != nil {
		return "", err
	}
	gitEnv, err := gitenv.Env(d.environ)
	if err != nil {
		return "", xerrors.Wrap(errLocalGit, err.Error())
	}
	if _, err := localSameTree(d, gitEnv, s.Commit); err != nil {
		return "", err
	}
	if s.PlanSHA == "" {
		return "", xerrors.Wrap(errLocalNotReady, "ci-plan が plan のファイルの SHA-256 を残していません")
	}
	if err := localPlanIntact(s); err != nil {
		return "", err
	}
	if err := localMemberDelete(d.root, s, stdout); err != nil {
		return "", err
	}
	s.done(stageSeal)
	if err := s.save(statePath); err != nil {
		return "", err
	}
	text := fmt.Sprintf("plan: %s\n%s全文（人の読む差分を含む）: %s\ncommit: %s\nplan のファイルの sha256: %s\n",
		s.Summary, changeList(s.Changes), s.Out, s.Commit, s.PlanSHA)
	if _, err := io.WriteString(stdout, text); err != nil {
		return "", err
	}

	return "✅ Policy を通った plan を残しました。読んでから local-apply で当てます", nil
}

// localMemberDelete は、管理アカウントの identity root の手元の plan で、CI の plan と apply の入口が拒むのと同じ、メンバーの
// bootstrap の構成物の削除と移動を拒む（ADR-0604 決定6）。ほかの root では何もしない。 v1.0.0 で削除: #141
func localMemberDelete(root string, s ciState, stdout io.Writer) error {
	env, kind, ok := cientry.SplitEnvRoot(s.Root)
	if !ok {
		return xerrors.Wrapf(errCIState, "root の名前 %q", s.Root)
	}
	if kind != cientry.RootIdentity {
		return nil
	}
	decl, err := readCloseDecl(root)
	if err != nil {
		return err
	}
	if env != decl.ManagementEnv {
		return nil
	}
	plan, err := readInRoot(s.JSON)
	if err != nil {
		return xerrors.Wrap(bootstrapclose.ErrInput, "plan の JSON を読めません")
	}
	lines, err := bootstrapclose.CheckMemberDelete(plan, decl)
	if werr := writeLines(stdout, lines); werr != nil {
		return errors.Join(err, werr)
	}

	return err
}

// localVerifyStep は local-verify です。apply の直前の段で、local-caller が終わったことを確かめ、前の試みが残した verify の
// 印を外してから、plan のファイルの SHA-256・HEAD・作業ツリーを確かめます。 v1.0.0 で削除: #141
func localVerifyStep(args []string, d deps) (string, error) {
	statePath, err := ciStepArgs("local-verify", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", xerrors.Wrap(errLocalNotReady, err.Error())
	}
	if err := localReady(s, stageTree, stagePolicy, stageSeal, stageCaller); err != nil {
		return "", err
	}
	s.Done = slices.DeleteFunc(s.Done, func(stage string) bool { return stage == stageVerify })
	if err := s.save(statePath); err != nil {
		return "", err
	}
	if err := localPlanIntact(s); err != nil {
		return "", err
	}
	gitEnv, err := gitenv.Env(d.environ)
	if err != nil {
		return "", xerrors.Wrap(errLocalGit, err.Error())
	}
	if _, err := localSameTree(d, gitEnv, s.Commit); err != nil {
		return "", err
	}
	s.done(stageVerify)

	return "✅ HEAD・作業ツリー・plan のファイルは plan のときのままです", s.save(statePath)
}

// localCallerStep は local-caller です。apply の側の最初の段で、前の試みが残した確認の印を外してから、呼び出し元が
// plan したアカウントの break-glass の role の session であることを確かめます。profile の role_arn を、この確認と apply の
// 間に変えることは見ない（所有者の端末の設定である）。 v1.0.0 で削除: #141
func localCallerStep(args []string, d deps) (string, error) {
	statePath, err := ciStepArgs("local-caller", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", xerrors.Wrap(errLocalNotReady, err.Error())
	}
	if err := localReady(s, stageSeal); err != nil {
		return "", err
	}
	s.Done = slices.DeleteFunc(s.Done, func(stage string) bool { return stage == stageVerify || stage == stageCaller })
	if err := s.save(statePath); err != nil {
		return "", err
	}
	if !regionPattern.MatchString(s.Region) {
		return "", xerrors.Wrap(errRegionMalformed, s.Region)
	}
	work, cleanup, err := workdir.Temp("", "tf-local-caller-")
	if err != nil {
		return "", xerrors.Wrap(err, "作業ディレクトリ")
	}
	defer cleanup()
	identity, err := runTool(d.tool, work, localEnv(d.environ, s.Profile, "AWS_REGION="+s.Region), stepCallerIdentity, d.stderr)
	if err != nil {
		return "", err
	}
	account, err := breakGlassAccount(strings.TrimSpace(string(identity)), s.Project)
	if err != nil {
		return "", err
	}
	if account != s.Account {
		return "", xerrors.Wrap(errLocalCaller, "plan したアカウントと違います")
	}
	s.done(stageCaller)

	return "✅ 呼び出し元は break-glass の role の session です", s.save(statePath)
}

// localApplyStep は local-apply です。確認の段がすべて終わり、最後に走った段が local-verify である state の、保存した
// plan のファイルだけを apply します。
// apply を起動する前に state を消し、apply の後に plan のファイルと plan の JSON を消すので、同じ plan を2度当てない。
// 全文は人が読むために残します。 v1.0.0 で削除: #141
func localApplyStep(args []string, d deps, stdout io.Writer) (string, error) {
	var limit time.Duration
	statePath, err := ciStepArgs("local-apply", args, d, func(fs *flag.FlagSet) {
		fs.DurationVar(&limit, "timeout", applyTimeout, "")
	})
	if err != nil {
		return "", err
	}
	if limit <= 0 {
		return "", xerrors.Wrap(errUsage, "local-apply は正の -timeout が要ります")
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", xerrors.Wrap(errLocalNotReady, err.Error())
	}
	if err := localReady(s, stageTree, stagePolicy, stageSeal, stageCaller, stageVerify); err != nil {
		return "", err
	}
	if s.Done[len(s.Done)-1] != stageVerify {
		return "", xerrors.Wrapf(errLocalNotReady, "local-verify の後に %s の段が走りました", s.Done[len(s.Done)-1])
	}
	if err := localPlanIntact(s); err != nil {
		return "", err
	}
	dir, err := os.OpenRoot(filepath.Dir(statePath))
	if err != nil {
		return "", xerrors.Wrap(errCIState, err.Error())
	}
	err = dir.Remove(filepath.Base(statePath))
	_ = dir.Close()
	if err != nil {
		return "", xerrors.Wrap(errCIState, err.Error())
	}
	defer removeInRoot(s.JSON)
	defer removeInRoot(s.TFPlan)
	before, err := readInRoot(s.Out)
	if err != nil {
		return "", xerrors.Wrap(err, "全文")
	}
	code, err := ciRunApply(s, d, limit)
	if err != nil {
		return "", err
	}
	out, err := readInRoot(s.Out)
	if err != nil || len(out) < len(before) {
		return "", xerrors.Wrap(errCIState, "全文")
	}
	stream := readStream(out[len(before):])
	lines := append([]string{fmt.Sprintf("apply の終了コード: %d", code)}, diagReport(stream, code)...)
	if env, _, ok := cientry.SplitEnvRoot(s.Root); ok {
		lines = append(lines, bpaRecovery(stream, env)...)
	}
	lines = append(lines, "全文: "+s.Out)
	if err := writeLines(stdout, lines); err != nil {
		return "", err
	}
	switch {
	case code == applyTimedOut:
		return "", errApplyTimeout
	case code != 0:
		return "", xerrors.Wrapf(errApplyFailed, "終了コード %d", code)
	}

	return "✅ commit " + s.Commit + " の plan を apply しました", nil
}

// localValidationClose は、管理アカウントの identity root の removed block が、検証の器の env の構成物を手放さないことです。
// その手放しの順序は、管理アカウントのデプロイブランチへ入る Pull Request の sandbox への apply だけが判定し（ADR-0604
// 決定6）、手元の apply はその判定を通らない。ほかの root では何も読まない。 v1.0.0 で削除: #141
func localValidationClose(root, env, name string) error {
	if name != env+"-"+string(cientry.RootIdentity) {
		return nil
	}
	decl, err := readCloseDecl(root)
	if err != nil {
		return err
	}
	if env != decl.ManagementEnv {
		return nil
	}
	b, err := branchdecl.Read(filepath.Join(root, branchdecl.File))
	if err != nil {
		return errors.Join(bootstrapclose.ErrInput, err)
	}
	if b.ValidationEnv() == "" {
		return nil
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return xerrors.Wrapf(bootstrapclose.ErrInput, "リポジトリ直下: %v", err)
	}
	defer func() { _ = r.Close() }()
	targets, _, err := bootstrapclose.Read(r.FS(), decl)
	if err != nil {
		return err
	}
	if found := bootstrapclose.ForEnv(targets, b.ValidationEnv()); len(found) > 0 {
		return xerrors.Wrapf(errLocalValidation, "%s（%d 件）", found[0].File, len(found))
	}

	return nil
}
