package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"terraform-aws-boilerplate/scripts/lib/bootstrapclose"
	"terraform-aws-boilerplate/scripts/lib/branchdecl"
	"terraform-aws-boilerplate/scripts/lib/checksdecl"
	"terraform-aws-boilerplate/scripts/lib/cientry"
	"terraform-aws-boilerplate/scripts/lib/policyresult"
	"terraform-aws-boilerplate/scripts/lib/requiredchecks"
	"terraform-aws-boilerplate/scripts/lib/tfoutput"
	"terraform-aws-boilerplate/scripts/lib/toolrun"
	"terraform-aws-boilerplate/scripts/lib/workdir"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// CI の plan と apply の入口の段（ci.mk の CI_PLAN と CI_APPLY）。段ごとに起動する道具は ADR-0702 決定3・24 に従い、
// 下に並べる。段の間の値は state のファイル（所有者だけが読める）が運ぶ。
//
//	ci-prepare は aws だけを起動し、init の値・出力の Bucket・key を求め、全文の1行目を書く。
//	ci-init は terraform init、ci-plan は terraform plan と show、ci-apply は terraform apply を起動する。init・plan・apply は
//	`-json` の stream を全文に書き、show は人の読む差分を全文に足す。
//	ci-policy は conftest を起動し、plan に入口の名前空間の Policy を掛ける。
//	ci-permissions は bootstrap-check を起動し、identity root の plan の CI の role の文書を、bootstrap の手順書の
//	permissions と同じ表で simulate にかける。管理アカウントの identity root の plan の入口でだけ要る段で、要るかは
//	ci-prepare が入口の値から決めて state に残す（permissionsRequired）。
//	ci-bootstrap-close は道具を起動せず、identity root の plan を、管理アカウントの identity root の removed block と
//	メンバーの identity root の import block に照らす（lib/bootstrapclose。ADR-0604 決定6）。identity root の plan の入口と
//	apply の入口で要る段で、要るかは ci-prepare が state に残す（closeRequired）。
//	ci-upload は aws だけを起動し、全文を出力の Bucket に置く。
//	ci-finish は道具を起動せず、job summary と GITHUB_OUTPUT を書いて、state の判定で終わる。
//
// prepare と init が落ちれば、make はそこで止まる（全文はランナーの外に出さない）。それより後の段は make の `-` で
// 続き、前の段の失敗を state で知って何もしない。upload は必ず走り、finish が最後に落とす。全文は公開される
// ログに出さない。ログと job summary へは、終了コード・件数・key・SHA-256・版 ID と、許可の文法に当たる診断の行
// （scripts/lib/publicdiag）だけを出す。aws CLI の stderr も文法に当たる欄だけを出す（ADR-0602 決定13）。
// plan と apply の段の失敗の種類（state の stage）は scripts/apply-revert の revertKinds と skipKinds が読む。
// drift の入口（CI_DRIFT）の段は cidrift.go が持ち、prepare・init・plan・upload はここの段を使う。

const (
	stepCIInit       = "ci-terraform-init"
	stepCIPlanNoLock = "ci-terraform-plan-nolock"
	stepCIPlanLock   = "ci-terraform-plan"
	stepCIShow       = "ci-terraform-show"
	stepCIShowText   = "ci-terraform-show-text"
	stepCIApply      = "ci-terraform-apply"
	stepCIConftest   = "ci-conftest"
	stepCIPutObject  = "s3api-put-object"
	// stepCIPermissions は bootstrap-check の plan-permissions。operand は project と region の2つ。
	stepCIPermissions = "bootstrap-check-plan-permissions"
	// bootstrapCheckBin は、make が build する bootstrap-check の置き場（リポジトリ直下からの相対パス）。
	bootstrapCheckBin = "tmp/bin/bootstrap-check"
	permissionsDetail = "detail.txt"
	// permissionsEnv は、権限の段が要る env。bootstrap-check の名前は <project>-admin を前提にし、admin を表す共有の宣言は無い。
	permissionsEnv = "admin"

	ciModePlan  = "plan"
	ciModeApply = "apply"

	stagePrepare     = "prepare"
	stageInit        = "init"
	stagePlan        = "plan"
	stagePolicy      = "policy"
	stageApply       = "apply"
	stageUpload      = "upload"
	stagePermissions = "permissions"
	stageClose       = "bootstrap-close"

	// applyTimeout は、apply を SIGINT で打ち切るまでの時間。apply の job の timeout-minutes（applyJobTimeout）より、
	// init・plan と、打ち切りの後に terraform が state を書いて lock を外し、全文を置くまでの分だけ短くする。job の
	// timeout が先に来ると全文を置けない。
	applyTimeout = 20 * time.Minute
)

var (
	errCIState           = xerrors.New("❌ CI の入口の state を読めません")
	errCIInit            = xerrors.New("❌ init が失敗しました。全文はランナーの外に出しません")
	errCIHeader          = xerrors.New("❌ plan した commit の行を読めません")
	errCIPolicy          = xerrors.New("❌ Policy を通りません（理由は上の行）")
	errCIUpload          = xerrors.New("❌ 全文を出力の Bucket に置けません")
	errCIUnfinish        = xerrors.New("❌ 終わっていない段があります")
	errCINotEstablished  = xerrors.New("❌ 失敗した段が判定まで届いていません（道具を起動できない、値を決められないなど）")
	errCIFailed          = xerrors.New("❌ 全文は上の key にあります")
	errCIPermissions     = xerrors.New("❌ CI の role の権限が表と一致しません（理由は上の行）")
	errCIPermissionsRun  = xerrors.New("❌ CI の role の権限を評価できません（理由は上の行）")
	errPermissionsDetail = xerrors.New("bootstrap-check の aws の error の文を全文へ足せません")
	errCIOutput          = xerrors.New("❌ job summary か GITHUB_OUTPUT に書けません")
)

// ciState は、段の間で運ぶ値です。アカウント ID を含むので、所有者だけが読める権限で書きます。
type ciState struct {
	Mode        string   `json:"mode"`
	Project     string   `json:"project"`
	Root        string   `json:"root"`
	Dir         string   `json:"dir"`
	Profile     string   `json:"profile"`
	Region      string   `json:"region"`
	Account     string   `json:"account"`
	InitArgs    []string `json:"init_args"`
	OutBucket   string   `json:"out_bucket"`
	Key         string   `json:"key"`
	Out         string   `json:"out"`
	JSON        string   `json:"json"`
	TFPlan      string   `json:"tfplan"`
	Done        []string `json:"done"`
	Permissions bool     `json:"permissions"`
	Close       bool     `json:"close"`
	// Stage は失敗した段の種類。空なら失敗していない。
	Stage string `json:"stage"`
	// Established は、Stage の失敗が対象について否と言えた判定であることです。無ければ成り立たない側に倒します。
	Established bool   `json:"established"`
	Applied     bool   `json:"applied"`
	Summary     string `json:"summary"`
	// Changes は、変わる resource の address と操作の一覧。値は持たない（planChanges）。
	Changes []string `json:"changes"`
	// Diag は、plan か apply の stream から導いた、公開する診断の行（diagReport）。
	Diag    []string `json:"diag"`
	SHA     string   `json:"sha"`
	Version string   `json:"version"`
	// PlanChanged は、plan の終了コードが 2（宣言との差がある）だったことです。
	PlanChanged bool `json:"plan_changed"`
	// 以下は drift の入口だけが使う。Overlap は plan の前か後に lock があったこと、Drift は項目（値は持たない）、
	// Count は項目の address の数。Digest は itemsDigest。
	Overlap bool        `json:"overlap"`
	Verdict string      `json:"verdict"`
	Drift   []driftItem `json:"drift"`
	Count   int         `json:"count"`
	Digest  string      `json:"digest"`
	// 以下は手元の apply の入口（local）だけが使う。Commit は plan した HEAD、PlanSHA は Policy を通った plan の
	// ファイルの SHA-256。 v1.0.0 で削除: #141
	Commit  string `json:"commit"`
	PlanSHA string `json:"plan_sha"`
	// BPARegions は、VPC BPA を取り込み直す入口で、local-bpa-check が確かめた region。 v1.0.0 で削除: #141
	BPARegions []string `json:"bpa_regions"`
}

var ciModes = []string{ciModePlan, ciModeApply, ciModeHold, ciModeDrift,
	ciModeLocal, // v1.0.0 で削除: #141
}

func loadCIState(path string) (ciState, error) {
	raw, err := readInRoot(path)
	if err != nil {
		return ciState{}, xerrors.Wrap(errCIState, err.Error())
	}
	var s ciState
	if err := json.Unmarshal(raw, &s); err != nil || !slices.Contains(ciModes, s.Mode) || s.Dir == "" || s.Out == "" {
		return ciState{}, xerrors.Wrap(errCIState, path)
	}

	return s, nil
}

// readInRoot は、path をそのディレクトリの外へ出ない形で読みます（名前空間から組んだ名前を含むため）。
func readInRoot(path string) ([]byte, error) {
	r, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()

	return r.ReadFile(filepath.Base(path))
}

// openInRoot は、path を所有者だけが読める権限で、そのディレクトリの外へ出ない形で開きます。
func openInRoot(path string, flag int) (*os.File, error) {
	r, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()

	return r.OpenFile(filepath.Base(path), flag, 0o600)
}

func (s ciState) save(path string) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return xerrors.Wrap(errCIState, err.Error())
	}

	return xerrors.Wrap(writeFileAtomic(path, raw), "state")
}

func (s *ciState) done(step string) {
	if !slices.Contains(s.Done, step) {
		s.Done = append(s.Done, step)
	}
}

func isVerdict(err error) bool {
	return exitCode(err) == 1
}

// fail は失敗の種類を残します。先に残した種類を上書きしません。
func (s *ciState) fail(stage string) {
	if s.Stage == "" {
		s.Stage = stage
	}
}

// remove は、段の間のファイルを消します。全文はアカウント ID を含むので残さない。
func (s ciState) remove() {
	for _, p := range []string{s.Out, s.JSON, s.TFPlan} {
		if p != "" {
			_ = os.Remove(p)
		}
	}
}

// writeFailure は、apply の入口の失敗の種類を GITHUB_OUTPUT の failure に書きます。GITHUB_OUTPUT が無ければ書きません。
func writeFailure(environ []string, stage string) error {
	return appendGitHub(envValue(environ, "GITHUB_OUTPUT"), fmt.Sprintf("failure=%s\n", stage))
}

func appendGitHub(path, text string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return xerrors.Wrap(errCIOutput, err.Error())
	}
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()

		return xerrors.Wrap(errCIOutput, err.Error())
	}

	return xerrors.Wrap(f.Close(), "GitHub のファイル")
}

// ciStatePaths は、state のファイルの名前から、全文・plan の JSON・plan のファイルの置き場を決めます。
func ciStatePaths(state string) (string, string, string) {
	base := strings.TrimSuffix(state, ".json")

	return base + ".txt", base + ".plan.json", base + ".tfplan"
}

// ciOutputBucketKind は、出力の Bucket の種類です。plan の全文と identity root の apply の全文は plan の出力の
// Bucket、ほかの root の apply の全文は apply の出力の Bucket に置く（.github/workflows/README.md の「apply の job」）。
func ciOutputBucketKind(mode, root string) string {
	if mode == ciModeApply && root == "workload" {
		return tfoutput.BucketApply
	}

	return tfoutput.BucketPlan
}

// ciPrepareStep は ci-prepare です。値を決められなければ state を書かず、apply の入口なら failure に prepare を書く。
func ciPrepareStep(args []string, d deps, stdout io.Writer) (string, error) {
	fs := flag.NewFlagSet("ci-prepare", flag.ContinueOnError)
	fs.SetOutput(d.stderr)
	mode := fs.String("mode", "", "")
	project := fs.String("project", "", "")
	env := fs.String("env", "", "")
	root := fs.String("root", "", "")
	profile := fs.String("profile", "", "")
	base := fs.String("base", "", "")
	header := fs.String("header", "", "")
	statePath := fs.String("state", "", "")
	if err := fs.Parse(args); err != nil {
		return "", xerrors.Wrap(errUsage, err.Error())
	}
	if !slices.Contains(ciModes, *mode) || *project == "" || *profile == "" || *base == "" ||
		*header == "" || *statePath == "" || fs.NArg() > 0 {
		return "", errUsage
	}
	// terraform は root のディレクトリで起動するので、plan のファイルの置き場は絶対パスで渡す。
	abs, err := filepath.Abs(*statePath)
	if err != nil {
		return "", xerrors.Wrap(errCIState, err.Error())
	}
	s, err := ciPrepareState(d, stdout, *mode, *project, *env, *root, *profile, *base, *header, abs)
	if err != nil {
		s.remove()
		if *mode == ciModeApply {
			if werr := writeFailure(d.environ, stagePrepare); werr != nil {
				return "", errors.Join(err, werr)
			}
		}

		return "", err
	}

	return "✅ " + s.Root + " の init の値と全文の置き場を決めました", nil
}

func ciPrepareState(d deps, stdout io.Writer, mode, project, env, root, profile, base, header, statePath string) (ciState, error) {
	out, jsonPath, tfplan := ciStatePaths(statePath)
	s := ciState{Mode: mode, Project: project, Root: env + "-" + root, Profile: profile, Out: out, JSON: jsonPath, TFPlan: tfplan,
		Permissions: permissionsRequired(mode, env, root)}
	if mode == ciModeApply && root == string(cientry.RootIdentity) {
		decl, err := readCloseDecl(d.root)
		if err != nil {
			return s, err
		}
		s.Close = closeRequired(mode, root, decl.ManagementEnv)
	} else {
		s.Close = closeRequired(mode, root, "")
	}
	for _, p := range []string{out, jsonPath, tfplan} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return s, xerrors.Wrap(errCIState, err.Error())
		}
	}
	// 権限の段は、この後に make が build する bootstrap-check を起動する。build が落ちたときに前の build を起動しない。
	if s.Permissions {
		if err := os.Remove(filepath.Join(d.root, bootstrapCheckBin)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return s, xerrors.Wrapf(errCIState, "前の bootstrap-check を消せません: %v", err)
		}
	}
	dir, err := localRoot(base, env, root)
	if err != nil {
		return s, err
	}
	s.Dir = dir
	run, attempt := envValue(d.environ, "GITHUB_RUN_ID"), envValue(d.environ, "GITHUB_RUN_ATTEMPT")
	switch mode {
	case ciModePlan:
		s.Key, err = planKey(envValue(d.environ, "CI_PR"), "", run, attempt, s.Root)
	case ciModeDrift:
		// drift の plan はデプロイブランチの木の plan なので、保護ブランチの plan の key（branch/）に置く。
		var branch string
		if branch, err = deployBranch(d.root, env); err == nil {
			s.Key, err = planKey("", branch, run, attempt, s.Root)
		}
	case ciModeApply:
		s.Key, err = applyKey(run, attempt, s.Root)
	}
	if err != nil {
		return s, err
	}
	line, err := d.readFile(header)
	if err != nil || strings.TrimSpace(string(line)) == "" {
		return s, errCIHeader
	}
	text := strings.TrimSpace(string(line)) + "\n"
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return s, xerrors.Wrap(errCIState, err.Error())
	}
	if mode == ciModeLocal { // v1.0.0 で削除: #141
		if err := ensurePrivateDir(filepath.Dir(out)); err != nil {
			return s, err
		}
	}
	if err := os.WriteFile(filepath.Clean(out), []byte(text), 0o600); err != nil {
		return s, xerrors.Wrap(errCIState, err.Error())
	}
	if _, err := io.WriteString(stdout, text); err != nil {
		return s, err
	}
	if s.Region, err = rootRegion(dir, d.readFile); err != nil {
		return s, err
	}
	work, cleanup, err := workdir.Temp(filepath.Dir(out), "prepare-")
	if err != nil {
		return s, xerrors.Wrap(errCIState, err.Error())
	}
	defer cleanup()
	awsEnv := localEnv(d.environ, profile, "AWS_REGION="+s.Region)
	identity, err := ciRunTool(d.tool, work, awsEnv, stepCallerIdentity, d.stderr)
	if err != nil {
		return s, err
	}
	if mode == ciModeLocal { // v1.0.0 で削除: #141
		s.Account, err = breakGlassAccount(strings.TrimSpace(string(identity)), project)
	} else {
		s.Account, err = accountOf(strings.TrimSpace(string(identity)))
	}
	if err != nil {
		return s, err
	}
	bucket, err := bucketName(project, env, tfoutput.BucketState, s.Account, s.Region)
	if err != nil {
		return s, err
	}
	if mode != ciModeHold && mode != ciModeLocal { // ciModeLocal は v1.0.0 で削除: #141
		if s.OutBucket, err = bucketName(project, env, ciOutputBucketKind(mode, root), s.Account, s.Region); err != nil {
			return s, err
		}
	}
	aliases, err := ciRunTool(d.tool, work, awsEnv, stepListAliases, d.stderr)
	if err != nil {
		return s, err
	}
	input, err := json.Marshal(map[string]string{"Bucket": bucket, "ExpectedBucketOwner": s.Account})
	if err != nil {
		return s, xerrors.Wrap(err, "input.json")
	}
	if err := os.WriteFile(filepath.Join(work, "input.json"), input, 0o600); err != nil {
		return s, xerrors.Wrap(err, "input.json")
	}
	encryption, err := ciRunTool(d.tool, work, awsEnv, stepBucketEncrypt, d.stderr)
	if err != nil && mode == ciModeLocal { // v1.0.0 で削除: #141
		// state Bucket の名前は account regional namespace で、そのアカウントにしか無い。break-glass の role は
		// AdministratorAccess で読めるので、読めない原因の第一の候補は env と別のアカウントの profile である。aws の
		// 一時の失敗とは区別できないので判定（1）にはせず、元の失敗を連鎖に残して終了コードを変えない。
		return s, xerrors.Join(xerrors.Wrapf(errLocalAccount, "env %s の state Bucket %s", env, bucket), err)
	}
	if err != nil {
		return s, err
	}
	kms, err := stateKey(project, env, s.Region, s.Account, aliases, encryption, missingFail)
	if err != nil {
		return s, err
	}
	s.InitArgs = []string{"-backend-config=bucket=" + bucket, kms}
	s.done(stagePrepare)

	return s, s.save(statePath)
}

func ciStepArgs(name string, args []string, d deps, more func(*flag.FlagSet)) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(d.stderr)
	statePath := fs.String("state", "", "")
	if more != nil {
		more(fs)
	}
	if err := fs.Parse(args); err != nil {
		return "", xerrors.Wrap(errUsage, err.Error())
	}
	if *statePath == "" || fs.NArg() > 0 {
		return "", errUsage
	}

	return *statePath, nil
}

func appendOut(s ciState) (*os.File, error) {
	f, err := openInRoot(s.Out, os.O_WRONLY|os.O_APPEND)

	return f, xerrors.Wrap(err, "全文")
}

// ciInitStep は ci-init です。init の出力は全文にだけ書きます。落ちれば全文を消し、apply の入口なら failure に
// prepare を書きます。
func ciInitStep(args []string, d deps) (string, error) {
	statePath, err := ciStepArgs("ci-init", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if err := ciRunInit(s, d); err != nil {
		s.remove()
		if s.Mode == ciModeApply {
			if werr := writeFailure(d.environ, stagePrepare); werr != nil {
				return "", errors.Join(err, werr)
			}
		}

		return "", err
	}
	s.done(stageInit)

	return "✅ init が終わりました", s.save(statePath)
}

func ciRunInit(s ciState, d deps) error {
	if !slices.Contains(s.Done, stagePrepare) || len(s.InitArgs) == 0 {
		return xerrors.Wrap(errCIState, "prepare が終わっていません")
	}
	if s.Mode == ciModeLocal && !slices.Contains(s.Done, stageTree) { // v1.0.0 で削除: #141
		return xerrors.Wrap(errCIState, "作業ツリーの確認（local-tree）が終わっていません")
	}
	f, err := appendOut(s)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	before, err := readInRoot(s.Out)
	if err != nil {
		return xerrors.Wrap(err, "全文")
	}
	cmd := d.tool(context.Background(), s.Dir, localEnv(d.environ, s.Profile, "TF_CLI_ARGS_init="+strings.Join(s.InitArgs, " ")), stepCIInit)
	cmd.Stdout, cmd.Stderr = f, f
	code, err := toolrun.Exec(cmd)
	if err != nil {
		return xerrors.Wrap(err, "init")
	}
	if code != 0 {
		// init の失敗では全文を置かないので、診断の行だけが手がかりになる。
		if out, rerr := readInRoot(s.Out); rerr == nil && len(out) >= len(before) {
			if werr := writeLines(d.stderr, diagReport(readStream(out[len(before):]), code)); werr != nil {
				return errors.Join(xerrors.Wrapf(errCIInit, "exit status %d", code), werr)
			}
		}

		return xerrors.Wrapf(errCIInit, "exit status %d", code)
	}

	return nil
}

// failureKind は、plan か apply の段の失敗の種類を返します。plan と apply は state の lock を取るので、終了コード 1 で
// 全文が lock の取得の失敗を述べていれば lock とする。
// apply は、0 なら applied（apply は終わり、それより後の失敗は commit の中身に依らない）、打ち切りなら timeout とする。
func failureKind(step string, code int, out []byte) string {
	switch {
	case step == stageApply && code == 0:
		return "applied"
	case step == stageApply && code == applyTimedOut:
		return "timeout"
	case code == 1 && bytes.Contains(out, []byte(lockError)):
		return "lock"
	}

	return step
}

// ciPlanStep は ci-plan です。lock の扱いは登録簿の種別が持つ。apply の入口の plan は lock を取る —— ADR-0604
// 決定8 の plan は plan の job の plan である。plan が失敗しても show を試し、判定は planSummary が持つ。
func ciPlanStep(args []string, d deps, stdout io.Writer) (string, error) {
	statePath, err := ciStepArgs("ci-plan", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if s.Stage != "" || !slices.Contains(s.Done, stageInit) {
		return "前の段が終わっていないので plan しません", nil
	}
	summary, err := ciRunPlan(&s, d, stdout)
	if err != nil {
		s.Established = isVerdict(err)
		if serr := s.save(statePath); serr != nil {
			return "", errors.Join(err, serr)
		}

		return "", err
	}
	s.Summary = summary
	s.done(stagePlan)

	return summary, s.save(statePath)
}

func ciRunPlan(s *ciState, d deps, stdout io.Writer) (string, error) {
	s.fail(stagePlan)
	f, err := appendOut(*s)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	// lock を取らない種別（plan の入口）は -lock=false で plan する（ADR-0604 決定8）。
	step := stepCIPlanLock
	if k, ok := cientry.Lookup(s.Mode); ok && k.Lock == cientry.LockSkip {
		step = stepCIPlanNoLock
	}
	// 診断は plan が書いた区間の stream だけから読む（全文には先に init の stream がある）。
	before, err := readInRoot(s.Out)
	if err != nil {
		return "", xerrors.Wrap(err, "全文")
	}
	cmd := d.tool(context.Background(), s.Dir, localEnv(d.environ, s.Profile, "TF_CLI_ARGS_plan=-out="+s.TFPlan), step)
	cmd.Stdout, cmd.Stderr = f, f
	code, err := toolrun.Exec(cmd)
	if err != nil {
		return "", xerrors.Wrap(err, "plan")
	}
	if _, err := fmt.Fprintf(stdout, "plan の終了コード: %d\n", code); err != nil {
		return "", err
	}
	// 手元の apply の入口は、plan を書いた段の中で plan のファイルの SHA-256 を残し、後の段の差し替えを束ねる。 v1.0.0 で削除: #141
	if s.Mode == ciModeLocal && code != 1 {
		if s.PlanSHA, err = fileSHA256(s.TFPlan, readInRoot); err != nil {
			return "", xerrors.Wrap(errCIState, "plan のファイルを読めません")
		}
	}
	// plan の stream は plan の終わりで決まる。show の stderr が全文に足される前に読む。
	out, err := readInRoot(s.Out)
	if err != nil || len(out) < len(before) {
		return "", xerrors.Wrap(errCIState, "全文")
	}
	stream := readStream(out[len(before):])
	show, err := openInRoot(s.JSON, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return "", xerrors.Wrap(err, "plan の JSON")
	}
	cmd = d.tool(context.Background(), s.Dir, localEnv(d.environ, s.Profile, "TF_CLI_ARGS_show=-json "+s.TFPlan), stepCIShow)
	cmd.Stdout, cmd.Stderr = show, f
	_ = cmd.Run()
	if err := show.Close(); err != nil {
		return "", xerrors.Wrap(err, "plan の JSON")
	}
	// plan の終了コード 2 は変更があることで、失敗ではない。
	failed := code
	if code == 2 {
		failed = 0
	}
	s.Diag = diagReport(stream, failed)
	if err := writeLines(stdout, s.Diag); err != nil {
		return "", err
	}
	// 人の読む差分は stream に無いので、全文に足す。plan が失敗して tfplan が無ければ、show の失敗が全文に残るだけである。
	// TF_CLI_ARGS_show は既存の引数の前へ入るので、-no-color も plan のファイルより前に置く。
	cmd = d.tool(context.Background(), s.Dir, localEnv(d.environ, s.Profile, "TF_CLI_ARGS_show=-no-color "+s.TFPlan), stepCIShowText)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Run(); err != nil && code != 1 {
		if _, werr := io.WriteString(stdout, "⚠️ 人の読む差分を全文に足せません\n"); werr != nil {
			return "", werr
		}
	}
	s.Stage = ""
	s.fail(failureKind(stagePlan, code, out))
	if code == 1 {
		return "", errPlanFailed
	}
	s.PlanChanged = code == 2
	data, err := readInRoot(s.JSON)
	if err != nil {
		return "", xerrors.Wrap(errPlanJSON, "ファイルを読めません")
	}
	summary, err := planSummary(strconv.Itoa(code), data)
	if err != nil {
		return "", err
	}
	changes, err := planChanges(data, stream)
	if err != nil {
		return "", err
	}
	// drift の入口は address を公開されるログに出さず、job summary にだけ書く（ci-finish）。
	if s.Mode != ciModeDrift {
		if _, err := io.WriteString(stdout, changeList(changes)); err != nil {
			return "", err
		}
	}
	s.Changes = changes
	s.Stage = ""

	return summary, nil
}

func changeList(changes []string) string {
	if len(changes) == 0 {
		return "変わる resource はありません\n"
	}

	return fmt.Sprintf("変わる resource（%d 件）:\n  %s\n", len(changes), strings.Join(changes, "\n  "))
}

// ciPolicyStep は ci-policy です。入口の名前空間の Policy を1つずつ plan に掛け、違反か評価の欠けがあれば失敗します。
// conftest は作業ディレクトリへ写した Policy の木・宣言・plan に対して、固定の引数で1回だけ起動し、名前空間ごとの
// 判定は policyresult が持つ。rego のファイルは名前空間から `plan.` を除いた名前である。作業ディレクトリ（-work）は
// リポジトリの中に置く —— mise の shim は作業ディレクトリから mise.toml を探して版を決める。
func ciPolicyStep(args []string, d deps, stdout io.Writer) (string, error) {
	var policy, decl, layer, work string
	var namespaces stringList
	statePath, err := ciStepArgs("ci-policy", args, d, func(fs *flag.FlagSet) {
		fs.StringVar(&work, "work", "", "")
		fs.StringVar(&policy, "policy", "", "")
		fs.StringVar(&decl, "decl", "", "")
		fs.StringVar(&layer, "layer", "", "")
		fs.Var(&namespaces, "namespace", "")
	})
	if err != nil {
		return "", err
	}
	if work == "" || policy == "" || decl == "" || layer == "" || len(namespaces) == 0 {
		return "", xerrors.Wrap(errUsage, "ci-policy は -work・-policy・-decl・-layer と1つ以上の -namespace が要ります")
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if s.Stage != "" || !slices.Contains(s.Done, stagePlan) {
		return "前の段が終わっていないので Policy を掛けません", nil
	}
	if err := ciRunPolicy(s, d, stdout, work, policy, decl, layer, namespaces); err != nil {
		s.fail(stagePolicy)
		s.Established = isVerdict(err)
		if serr := s.save(statePath); serr != nil {
			return "", errors.Join(err, serr)
		}

		return "", err
	}
	s.done(stagePolicy)

	return fmt.Sprintf("✅ %d 個の名前空間の Policy を通りました", len(namespaces)), s.save(statePath)
}

type stringList []string

func (l *stringList) String() string { return strings.Join(*l, " ") }

func (l *stringList) Set(v string) error {
	*l = append(*l, v)

	return nil
}

const policyInputDir = "input"

func ciRunPolicy(s ciState, d deps, stdout io.Writer, parent, policy, decl, layer string, namespaces []string) error {
	work, cleanup, err := ciWorkUnder(d.root, parent, "policy-", d.stderr)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := copyTree(policy, filepath.Join(work, "rego")); err != nil {
		return xerrors.Wrap(errPolicyRules, err.Error())
	}
	// plan は input の下へ root の名前で置く。Policy は入力のファイル名から root を読む（stateful_protection の
	// 許可の宣言、state_backend の instances）。
	if !rootPattern.MatchString(s.Root) {
		return xerrors.Wrap(errPolicyJSON, "root の名前 "+strconv.Quote(s.Root))
	}
	if err := os.Mkdir(filepath.Join(work, policyInputDir), 0o700); err != nil {
		return xerrors.Wrap(errPolicyJSON, err.Error())
	}
	for src, dst := range map[string]string{decl: "decl.json", layer: "layer.json", s.JSON: filepath.Join(policyInputDir, s.Root+".json")} {
		if err := copyFile(src, filepath.Join(work, dst)); err != nil {
			return xerrors.Wrap(errPolicyJSON, err.Error())
		}
	}
	var result, conftestErr bytes.Buffer
	cmd := d.tool(context.Background(), work, localEnv(d.environ, s.Profile), stepCIConftest)
	cmd.Stdout, cmd.Stderr = &result, &conftestErr
	// 違反があれば conftest は非ゼロで終わる。判定は結果の JSON で行う。
	_, runErr := toolrun.Exec(cmd)
	entries, parseErr := policyresult.Parse(result.Bytes())
	// conftest の stderr と違反の文は plan の値を含みうるので、全文へ置く。ログへは規則の ID と件数、stderr の行数だけを
	// 出す（ADR-0602 決定13）。
	if err := appendHidden(s, conftestErr.String()+policyMessages(entries)); err != nil {
		return err
	}
	if trimmed := strings.TrimSpace(conftestErr.String()); trimmed != "" {
		n := strings.Count(trimmed, "\n")
		if _, err := fmt.Fprintf(stdout, "conftest の stderr（%d 行）は全文にあります\n", n+1); err != nil {
			return err
		}
	}
	if runErr != nil {
		return xerrors.Wrap(runErr, "conftest")
	}
	if parseErr != nil {
		return parseErr
	}
	var failed []string
	var unestablished []error
	for _, ns := range namespaces {
		rego, err := readInRoot(filepath.Join(policy, strings.TrimPrefix(ns, "plan.")+".rego"))
		if err != nil {
			return xerrors.Wrapf(errPolicyRules, "%s の rego を読めません", ns)
		}
		n := policyresult.CountRules(rego)
		if n == 0 {
			return xerrors.Wrapf(errPolicyRules, "%s に deny contains が1つもありません", ns)
		}
		mine := slices.DeleteFunc(slices.Clone(entries), func(e policyresult.Entry) bool { return e.Namespace != ns })
		line, err := policyresult.Judge(map[string]int{ns: n}, mine)
		if err != nil {
			// ほかの理由（評価の欠け・件数の食い違い）の文は名前空間と件数だけを持つので、そのまま出す。
			text := err.Error()
			if xerrors.Is(err, policyresult.ErrViolation) {
				text = policyresult.ErrViolation.Error() + "\n" + strings.Join(policyLines(mine), "\n")
			}
			if _, werr := fmt.Fprintln(stdout, text); werr != nil {
				return werr
			}
			failed = append(failed, ns)
			if !xerrors.Is(err, policyresult.ErrViolation) {
				unestablished = append(unestablished, xerrors.Wrap(err, ns))
			}

			continue
		}
		if _, err := fmt.Fprintln(stdout, line); err != nil {
			return err
		}
	}
	// 評価が0件・件数の食い違いなど、違反のほかの理由で落ちた名前空間が1つでもあれば、Policy を評価できなかった
	// ことになる（ADR-0702 決定13）。ほかの名前空間に違反があっても評価できなかった側を優先し、違反だけのときに
	// 限って判定（errCIPolicy）にする。
	if len(unestablished) > 0 {
		return xerrors.Wrapf(errors.Join(unestablished...), "Policy を評価できません（%s）", strings.Join(failed, " "))
	}
	if len(failed) > 0 {
		return xerrors.Wrap(errCIPolicy, strings.Join(failed, " "))
	}

	return nil
}

func copyFile(src, dst string) error {
	raw, err := readInRoot(src)
	if err != nil {
		return err
	}

	return writeInRoot(dst, raw)
}

// writeInRoot は、path を所有者だけが読める権限で、そのディレクトリの外へ出ない形で書きます。
func writeInRoot(path string, data []byte) error {
	f, err := openInRoot(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()

		return err
	}

	return f.Close()
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if e.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}

		return copyFile(path, filepath.Join(dst, rel))
	})
}

// permissionsRequired は、入口が権限の段を要ること。plan の role の資格情報で、管理アカウントの identity root の plan の
// 文書に掛ける。
func permissionsRequired(mode, env, root string) bool {
	return mode == ciModePlan && env == permissionsEnv && root == string(cientry.RootIdentity)
}

// ciPermissionsStep は ci-permissions です。前の段が終わっていなければ何もしません。bootstrap-check の判定の失敗
// （終了コード 1）は判定、ほかは評価できなかったとして段の失敗に残します。
func ciPermissionsStep(args []string, d deps, stdout io.Writer) (string, error) {
	var work, decl string
	statePath, err := ciStepArgs("ci-permissions", args, d, func(fs *flag.FlagSet) {
		fs.StringVar(&work, "work", "", "")
		fs.StringVar(&decl, "decl", "", "")
	})
	if err != nil {
		return "", err
	}
	if work == "" || decl == "" {
		return "", xerrors.Wrap(errUsage, "ci-permissions は -work と -decl が要ります")
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if !s.Permissions {
		return "", xerrors.Wrap(errUsage, "権限の段を要らない入口では、権限を評価しません")
	}
	if s.Stage != "" || !slices.Contains(s.Done, stagePolicy) {
		return "前の段が終わっていないので権限を評価しません", nil
	}
	if err := ciRunPermissions(s, d, stdout, work, decl); err != nil {
		s.fail(stagePermissions)
		s.Established = isVerdict(err)
		if serr := s.save(statePath); serr != nil {
			return "", errors.Join(err, serr)
		}

		return "", err
	}
	s.done(stagePermissions)

	return "✅ CI の role の権限が表と一致しました", s.save(statePath)
}

// ciRunPermissions は、plan の JSON と Policy Test の宣言（出力の鍵の作成の宣言を bootstrap-check が読む）を作業ディレクトリへ
// 写し、bootstrap-check を project と region の operand で
// 1回だけ起動します。bootstrap-check の出力は、12桁の数字を伏せてから stdout と stderr へ
// 出します（bootstrap-check も伏せる。二重の守り）。bootstrap-check が書いた aws の error の文は全文へ足し、ログには
// 在ることだけを出します（ADR-0602 決定13）。起動できない・シグナルで終わったときは評価できなかったとし、その文を
// 全文へ足せないときは、一致なら評価できなかった、不一致ならその判定に足します。
func ciRunPermissions(s ciState, d deps, stdout io.Writer, parent, decl string) error {
	if !tokenPattern.MatchString(s.Project) {
		return xerrors.Wrapf(errToken, "project %q", s.Project)
	}
	if !regionPattern.MatchString(s.Region) {
		return xerrors.Wrap(errRegionMalformed, s.Region)
	}
	work, cleanup, err := ciWorkUnder(d.root, parent, "permissions-", d.stderr)
	if err != nil {
		return err
	}
	defer cleanup()
	for _, c := range [][2]string{{s.JSON, "plan.json"}, {decl, "decl.json"}} {
		if err := copyFile(c[0], filepath.Join(work, c[1])); err != nil {
			return xerrors.Wrap(errCIPermissionsRun, err.Error())
		}
	}
	var out, errOut bytes.Buffer
	cmd := d.tool(context.Background(), work, localEnv(d.environ, s.Profile), stepCIPermissions, s.Project, s.Region)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	code, err := toolrun.Exec(cmd)
	if _, werr := io.WriteString(stdout, maskDigits(out.String())); werr != nil {
		return werr
	}
	if _, werr := io.WriteString(d.stderr, maskDigits(errOut.String())); werr != nil {
		return werr
	}
	derr := appendPermissionsDetail(s, filepath.Join(work, permissionsDetail), stdout)
	if err != nil {
		return errors.Join(errCIPermissionsRun, xerrors.Wrap(err, "bootstrap-check"), derr)
	}
	switch code {
	case 0:
		if derr != nil {
			return errors.Join(errCIPermissionsRun, derr)
		}
		return nil
	case 1:
		return errors.Join(errCIPermissions, derr)
	default:
		return errors.Join(xerrors.Wrapf(errCIPermissionsRun, "bootstrap-check の終了コード %d", code), derr)
	}
}

// maskDigits は、12桁の数字（アカウント ID）を伏せます。
func maskDigits(s string) string {
	return twelveDigits.ReplaceAllString(s, "<account>")
}

// closeRequired は、入口が立ち上げを閉じる順序の段（ADR-0604 決定6）を要ること。identity root の plan の入口と apply の
// 入口で要る。apply の入口は、当てる直前の plan を判定する —— Pull Request の plan を持たない検証の器の env では、そこが
// 判定の唯一の場所であり、管理アカウントでは Pull Request の plan の後の state の変化を見る場所である。management が空なら
// 要らない —— apply の入口では、ciPrepareState が root の宣言を読めずに先に落ちる。
func closeRequired(mode, root, management string) bool {
	if root != string(cientry.RootIdentity) {
		return false
	}
	switch mode {
	case ciModePlan:
		return true
	case ciModeApply:
		return management != ""
	}

	return false
}

// readCloseDecl は、リポジトリ直下の root の宣言（管理アカウントの env と bootstrap のユースケース）を読みます。
func readCloseDecl(root string) (bootstrapclose.Decl, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return bootstrapclose.Decl{}, xerrors.Wrapf(bootstrapclose.ErrInput, "リポジトリ直下: %v", err)
	}
	defer func() { _ = r.Close() }()
	raw, err := fs.ReadFile(r.FS(), bootstrapclose.DeclFile)
	if err != nil {
		return bootstrapclose.Decl{}, xerrors.Wrapf(bootstrapclose.ErrInput, "%s: %v", bootstrapclose.DeclFile, err)
	}

	return bootstrapclose.ParseDecl(raw)
}

// ciBootstrapCloseStep は ci-bootstrap-close です。前の段が終わっていなければ何もしません。順序の判定の失敗は判定、
// 入力を読めない失敗は判定に届いていないとして段の失敗に残します。木はリポジトリ直下（d.root）から読む。
func ciBootstrapCloseStep(args []string, d deps, stdout io.Writer) (string, error) {
	statePath, err := ciStepArgs("ci-bootstrap-close", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if !s.Close {
		return "", xerrors.Wrap(errUsage, "立ち上げを閉じる順序の段を要らない入口では、判定しません")
	}
	if s.Stage != "" || !slices.Contains(s.Done, stagePolicy) || (s.Permissions && !slices.Contains(s.Done, stagePermissions)) {
		return "前の段が終わっていないので立ち上げを閉じる順序を判定しません", nil
	}
	msg, err := ciRunBootstrapClose(s, d, stdout)
	if err != nil {
		s.fail(stageClose)
		s.Established = isVerdict(err)
		if serr := s.save(statePath); serr != nil {
			return "", errors.Join(err, serr)
		}

		return "", err
	}
	s.done(stageClose)

	return msg, s.save(statePath)
}

func ciRunBootstrapClose(s ciState, d deps, stdout io.Writer) (string, error) {
	env, _, ok := cientry.SplitEnvRoot(s.Root)
	if !ok {
		return "", xerrors.Wrapf(errCIState, "root の名前 %q", s.Root)
	}
	// 木は、ほかの読み取りと同じく root の外へ出ない形で読む。
	r, err := os.OpenRoot(d.root)
	if err != nil {
		return "", xerrors.Wrapf(bootstrapclose.ErrInput, "リポジトリ直下: %v", err)
	}
	defer func() { _ = r.Close() }()
	fsys := r.FS()
	raw, err := fs.ReadFile(fsys, bootstrapclose.DeclFile)
	if err != nil {
		return "", xerrors.Wrapf(bootstrapclose.ErrInput, "%s: %v", bootstrapclose.DeclFile, err)
	}
	decl, err := bootstrapclose.ParseDecl(raw)
	if err != nil {
		return "", err
	}
	plan, err := readInRoot(s.JSON)
	if err != nil {
		return "", xerrors.Wrap(bootstrapclose.ErrInput, "plan の JSON を読めません")
	}
	if env == decl.ManagementEnv && s.Mode == ciModeApply {
		// 当てる直前の plan では、削除と移動だけを見る。取り込みと順序は、同じ木の Pull Request の plan の入口が見たので、
		// removed block も読まない。
		lines, err := bootstrapclose.CheckMemberDelete(plan, decl)
		if werr := writeLines(stdout, lines); werr != nil {
			return "", errors.Join(err, werr)
		}
		if err != nil {
			return "", err
		}

		return "✅ 当てる直前の plan に、メンバーの bootstrap の構成物の削除と移動はありません", nil
	}
	targets, files, err := bootstrapclose.Read(fsys, decl)
	if err != nil {
		return "", err
	}
	var lines []string
	all := len(targets)
	switch env {
	case decl.ManagementEnv:
		// 取り込みの書き漏れは、手放す前から見る。手放した後、書き漏れた resource はどちらの state にも無くなる。
		lines, err = bootstrapclose.CheckImports(fsys, plan, decl)
		if err == nil {
			var more []string
			more, err = bootstrapclose.CheckMemberDelete(plan, decl)
			lines = append(lines, more...)
		}
		if err == nil {
			var more []string
			more, err = ciCloseManagement(fsys, d.root, decl, targets)
			lines = append(lines, more...)
		}
	default:
		lines, err = bootstrapclose.CheckFirstImport(plan, decl)
		if err == nil {
			targets = bootstrapclose.ForEnv(targets, env)
			var more []string
			more, err = bootstrapclose.CheckMember(plan, s.PlanChanged, env, targets)
			lines = append(lines, more...)
		}
	}
	if werr := writeLines(stdout, lines); werr != nil {
		return "", errors.Join(err, werr)
	}
	if err != nil {
		return "", err
	}
	if len(targets) == 0 {
		return fmt.Sprintf("✅ %s を手放す removed block はありません（%s の identity root の .tf %d 件、removed block %d 件を読みました）", env, decl.ManagementEnv, files, all), nil
	}

	return fmt.Sprintf("✅ 立ち上げを閉じる順序を満たします（removed block %d 件）", len(targets)), nil
}

func ciCloseManagement(fsys fs.FS, root string, decl bootstrapclose.Decl, targets []bootstrapclose.Target) ([]string, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	raw, err := fs.ReadFile(fsys, checksdecl.File)
	if err != nil {
		return nil, xerrors.Wrapf(bootstrapclose.ErrInput, "%s: %v", checksdecl.File, err)
	}
	checks, err := checksdecl.Parse(raw)
	if err != nil {
		return nil, errors.Join(bootstrapclose.ErrInput, err)
	}
	entries, err := cientry.ParseRepo(root)
	if err != nil {
		return nil, errors.Join(bootstrapclose.ErrInput, err)
	}
	branches, err := branchdecl.Read(filepath.Join(root, branchdecl.File))
	if err != nil {
		return nil, errors.Join(bootstrapclose.ErrInput, err)
	}

	contexts, err := managementContexts(root, decl, targets, branches)
	if err != nil {
		return nil, errors.Join(bootstrapclose.ErrInput, err)
	}

	return bootstrapclose.CheckManagement(targets, checks, entries, branches, contexts, requiredchecks.SandboxContext)
}

// managementContexts は、管理アカウントのデプロイブランチの ruleset の宣言が required とする context です。検証の器の env を
// 手放す Target が無ければ読まない。
func managementContexts(root string, decl bootstrapclose.Decl, targets []bootstrapclose.Target, b branchdecl.Branches) ([]string, error) {
	if b.ValidationEnv() == "" || len(bootstrapclose.ForEnv(targets, b.ValidationEnv())) == 0 {
		return nil, nil
	}
	dep, ok := b.DeployForEnv(decl.ManagementEnv)
	if !ok {
		return nil, xerrors.Newf("%s に管理アカウントの env %s のデプロイブランチがありません", branchdecl.File, decl.ManagementEnv)
	}
	all, err := requiredchecks.ReadDir(filepath.Join(root, requiredchecks.Dir))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range all {
		if filepath.Base(c.File) == "deploy-"+dep.Branch+".json" {
			out = append(out, c.Name)
		}
	}

	return out, nil
}

// ciApplyStep は ci-apply です。Policy を通った plan だけを apply し（ADR-0601 決定6、ADR-0604 決定11）、limit を
// 過ぎれば SIGINT を送って打ち切る。SIGINT を受けた terraform は state を書いて lock を外してから止まる。
func ciApplyStep(args []string, d deps, stdout io.Writer) (string, error) {
	var limit time.Duration
	statePath, err := ciStepArgs("ci-apply", args, d, func(fs *flag.FlagSet) {
		fs.DurationVar(&limit, "timeout", applyTimeout, "")
	})
	if err != nil {
		return "", err
	}
	if limit <= 0 {
		return "", xerrors.Wrap(errUsage, "ci-apply は正の -timeout が要ります")
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if s.Mode != ciModeApply {
		return "", xerrors.Wrap(errUsage, "plan の入口は apply しません")
	}
	// 立ち上げを閉じる順序の段を要る入口は、その判定を通った plan だけを当てる（ADR-0604 決定6）。
	if s.Stage != "" || !slices.Contains(s.Done, stagePolicy) || (s.Close && !slices.Contains(s.Done, stageClose)) {
		return "前の段が終わっていないので apply しません", nil
	}
	s.fail(stageApply)
	if err := s.save(statePath); err != nil {
		return "", err
	}
	// 診断は apply が書いた区間の stream だけから読む。
	before, err := readInRoot(s.Out)
	if err != nil {
		return "", xerrors.Wrap(err, "全文")
	}
	code, err := ciRunApply(s, d, limit)
	if err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(stdout, "apply の終了コード: %d\n", code); err != nil {
		return "", err
	}
	out, err := readInRoot(s.Out)
	if err != nil || len(out) < len(before) {
		return "", xerrors.Wrap(errCIState, "全文")
	}
	stream := readStream(out[len(before):])
	s.Diag = diagReport(stream, code)
	if env, _, ok := cientry.SplitEnvRoot(s.Root); ok { // v1.0.0 で削除: #141
		s.Diag = append(s.Diag, bpaRecovery(stream, env)...)
	}
	if err := writeLines(stdout, s.Diag); err != nil {
		return "", err
	}
	s.Stage = ""
	kind := failureKind(stageApply, code, out)
	if kind != "applied" {
		s.fail(kind)
		s.Established = true
		if serr := s.save(statePath); serr != nil {
			return "", serr
		}
		if code == applyTimedOut {
			return "", errApplyTimeout
		}

		return "", xerrors.Wrapf(errApplyFailed, "終了コード %d", code)
	}
	s.Applied = true
	s.done(stageApply)

	return "✅ apply が終わりました", s.save(statePath)
}

// waitCode は、Start した道具の Wait の結果を終了コードに分けます。シグナルで終わった・待てなかったときは
// toolrun.ErrTool です（toolrun.Exec と同じ分類）。
func waitCode(err error) (int, error) {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exit) && exit.ExitCode() >= 0:
		return exit.ExitCode(), nil
	default:
		return 0, xerrors.Wrapf(toolrun.ErrTool, "%v", err)
	}
}

func ciRunApply(s ciState, d deps, limit time.Duration) (int, error) {
	f, err := appendOut(s)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	cmd := d.tool(context.Background(), s.Dir, localEnv(d.environ, s.Profile, "TF_CLI_ARGS_apply=-input=false -no-color -json "+s.TFPlan), stepCIApply)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		return 0, xerrors.Wrapf(toolrun.ErrTool, "apply: %v", err)
	}
	var timedOut atomic.Bool
	timer := time.AfterFunc(limit, func() {
		// 割り込みを届けられたときだけ打ち切りとする。終わった後に発火しても timeout に読み替えない。
		if err := cmd.Process.Signal(os.Interrupt); err == nil {
			timedOut.Store(true)
		}
	})
	waitErr := cmd.Wait()
	timer.Stop()

	return applyCode(timedOut.Load(), waitErr)
}

// applyCode は、apply の Wait の結果を終了コードにします。打ち切りの割り込みを届けたうえで 0 以外で終わったとき
// （割り込みで終われば終了コードは -1）だけ applyTimedOut を返す。Wait が戻ってから timer を止めるまでに発火しても、
// 0 で終わった apply を timeout（revert の対象）に読み替えない。終わり方を読めない Wait の失敗は道具の失敗とする。
func applyCode(interrupted bool, waitErr error) (int, error) {
	if exit := (*exec.ExitError)(nil); interrupted && errors.As(waitErr, &exit) {
		return applyTimedOut, nil
	}
	code, err := waitCode(waitErr)
	if err != nil {
		return 0, xerrors.Wrapf(err, "apply")
	}

	return code, nil
}

// ciUploadStep は ci-upload です。prepare が終わっていれば、前の段の成否に関わらず全文を置きます。S3 は SHA-256 を
// 突き合わせ、違えば書き込みを拒む。apply が終わった後に置けなければ、失敗の種類は upload である。
func ciUploadStep(args []string, d deps, stdout io.Writer) (string, error) {
	statePath, err := ciStepArgs("ci-upload", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	if err := ciRunUpload(&s, d, stdout); err != nil {
		s.fail(stageUpload)
		// 先の段の失敗が残っていれば、その判定を上書きしない。
		if s.Stage == stageUpload {
			s.Established = isVerdict(err)
		}
		if serr := s.save(statePath); serr != nil {
			return "", errors.Join(err, serr)
		}

		return "", err
	}
	s.done(stageUpload)

	return "全文の版 ID: " + s.Version, s.save(statePath)
}

func ciRunUpload(s *ciState, d deps, stdout io.Writer) error {
	sha, err := fileSHA256(s.Out, os.ReadFile)
	if err != nil {
		return xerrors.Wrap(errCIUpload, err.Error())
	}
	s.SHA = sha
	if _, err := fmt.Fprintf(stdout, "全文: key=%s sha256=%s\n", s.Key, sha); err != nil {
		return err
	}
	work, cleanup, err := workdir.Temp("", "tf-local-upload-")
	if err != nil {
		return xerrors.Wrap(errCIUpload, err.Error())
	}
	defer cleanup()
	if err := copyFile(s.Out, filepath.Join(work, "body.txt")); err != nil {
		return xerrors.Wrap(errCIUpload, err.Error())
	}
	input, err := json.Marshal(map[string]string{"Bucket": s.OutBucket, "Key": s.Key, "ChecksumSHA256": sha, "ExpectedBucketOwner": s.Account})
	if err != nil {
		return xerrors.Wrap(errCIUpload, err.Error())
	}
	if err := writeInRoot(filepath.Join(work, "input.json"), input); err != nil {
		return xerrors.Wrap(errCIUpload, err.Error())
	}
	out, err := ciRunTool(d.tool, work, localEnv(d.environ, s.Profile, "AWS_REGION="+s.Region), stepCIPutObject, d.stderr)
	if err != nil {
		return xerrors.Wrap(errCIUpload, err.Error())
	}
	var resp struct {
		VersionID string `json:"VersionId"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || resp.VersionID == "" {
		return xerrors.Wrap(errCIUpload, "応答に版 ID がありません")
	}
	s.Version = resp.VersionID

	return nil
}

// ciRequired は、入口ごとに終わっていなければならない段です。権限の段を要る入口（Permissions）と立ち上げを閉じる順序の
// 段を要る入口（Close）は、その段も要る。
func ciRequired(s ciState) []string {
	steps := []string{stagePrepare, stageInit, stagePlan, stagePolicy}
	if s.Permissions {
		steps = append(steps, stagePermissions)
	}
	if s.Close {
		steps = append(steps, stageClose)
	}
	if s.Mode == ciModeApply {
		steps = append(steps, stageApply)
	}

	return append(steps, stageUpload)
}

// ciFinishStep は ci-finish です。失敗した段があれば、診断の節を job summary に書き、apply の入口は failure にその種類を
// 書いて落ちる。すべての段が終わっていれば job summary を書き、apply の入口は outputs の plan に要約を書く。それらを
// 書けなければ、apply の入口の失敗の種類は applied である。全文・plan の JSON・plan のファイルは消す。
func ciFinishStep(args []string, d deps) (string, error) {
	statePath, err := ciStepArgs("ci-finish", args, d, nil)
	if err != nil {
		return "", err
	}
	s, err := loadCIState(statePath)
	if err != nil {
		return "", err
	}
	defer s.remove()
	if s.Mode == ciModeDrift {
		return ciFinishDrift(s, d)
	}
	for _, step := range ciRequired(s) {
		if !slices.Contains(s.Done, step) {
			s.fail(step)
		}
	}
	if s.Stage != "" {
		err := errCIUnfinish
		if slices.Contains(s.Done, stageUpload) {
			err = errCIFailed
		}
		// 判定に届いていなければ、判定の sentinel を連鎖に残さない（残すと終了コードが 1 になる）。
		if !s.Established {
			err = xerrors.Wrapf(errCINotEstablished, "%v", err)
		}
		if s.Mode == ciModeApply {
			if werr := writeFailure(d.environ, s.Stage); werr != nil {
				return "", errors.Join(err, werr)
			}
		}
		// 失敗の経路でも job summary に診断を書く。書けなくても失敗の種類と終了コードは変えない。
		failed := fmt.Sprintf("### %s\n\n失敗の段: %s\n\n%s", s.Root, s.Stage, diagSection(s.Diag))
		if s.Key != "" && slices.Contains(s.Done, stageUpload) {
			failed += fmt.Sprintf("- key: `%s`\n- sha256: `%s`\n- 版 ID: `%s`\n", s.Key, s.SHA, s.Version)
		}
		if werr := appendGitHub(envValue(d.environ, "GITHUB_STEP_SUMMARY"), failed); werr != nil {
			_, _ = fmt.Fprintln(d.stderr, "⚠️ job summary に書けません")
		}

		return "", xerrors.Wrapf(err, "失敗の段: %s", s.Stage)
	}
	done := ""
	if s.Mode == ciModeApply {
		done = "apply が終わりました\n\n"
	}
	list := ""
	if len(s.Changes) > 0 {
		list = "<pre>\n" + html.EscapeString(strings.Join(s.Changes, "\n")) + "\n</pre>\n\n"
	}
	summary := fmt.Sprintf("### %s\n\n%s\n\n%s%s%s- key: `%s`\n- sha256: `%s`\n- 版 ID: `%s`\n", s.Root, s.Summary, list, diagSection(s.Diag), done, s.Key, s.SHA, s.Version)
	err = appendGitHub(envValue(d.environ, "GITHUB_STEP_SUMMARY"), summary)
	if s.Mode == ciModeApply {
		err = errors.Join(err, appendGitHub(envValue(d.environ, "GITHUB_OUTPUT"), "plan="+s.Summary+"\n"))
		if err != nil {
			if werr := writeFailure(d.environ, "applied"); werr != nil {
				err = errors.Join(err, werr)
			}
		}
	}
	if err != nil {
		return "", err
	}

	return "✅ " + s.Root + " の " + s.Mode + " が終わりました", nil
}
