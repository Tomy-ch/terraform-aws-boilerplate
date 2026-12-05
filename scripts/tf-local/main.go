// Package main は、Terraform を動かす入口（人の手元の .makefiles/terraform/operation/local.mk と、
// CI の ci.mk）の段と、それらが使う値を組み立てて検証するツール。
//
//	tf-local env-unset
//	    aws と terraform の振る舞いを呼び出し元の環境変数で変えさせないために外す名前を、
//	    `env` に渡す `-u <名前>` の並びで出す
//	tf-local plan-header
//	    plan の log の1行目（plan した commit と、作業ツリーに未コミットの変更があるか）を出す
//	tf-local policy-result -namespace <ns> -rego <file> <conftest.json>
//	tf-local policy-result -policy <dir> <conftest.json>
//	    `conftest test -o json` の結果から、名前空間の規則の評価件数と違反を読む。違反が無いのに
//	    評価が rego の `deny contains` の数でなければ失敗する。-policy は dir の下の rego を走査して、
//	    package ごとに突き合わせる
//	tf-local sso-login -profile <profile>
//	    profile の IAM Identity Center の session を、aws sso login を人の端末につないで取り直す
//
// 入口の段は、1回の起動で1つの目的の道具（aws か terraform か conftest か bootstrap-check か git）だけを、固定の引数で
// 起動する（ADR-0702 決定3・24）。人の手元の段は local.go と sso.go、CI の資格情報の段は cicred.go、plan と apply の段は ciflow.go、
// lock の解除と lock を残す段は cihold.go、drift の検出の段は cidrift.go、所有者が手元から管理アカウントと security・log-archive の
// root と dev・stg・prd の identity root を apply する段は localapply.go、taint された VPC BPA を state に取り込み直す段は localbpa.go
// （どちらも v1.0.0 で削除: #141）が持つ。値を決められない入力はすべて失敗し
// （終了コードは下）、make はその時点で後の段を起動しない。make のレシピに分岐を置かず、判断はすべてここのテストで固定する。
//
// 終了コードは lib/toolrun の取り決めで、対象について否と言えた失敗（plan の失敗、Policy の違反、apply の失敗、
// lock の衝突など。verdicts）を 1、道具を起動できない・値を決められない・入力を読めない・使い方の誤りを 2 にする。
// ci-finish は、失敗した段が判定まで届いていなければ 2 で終わる。-work（ci-credentials・ci-assume-denied・
// ci-policy・ci-permissions）はリポジトリ直下の tmp/ の下に限り（lib/workdir）、その下に作る一時ディレクトリだけを消す。
//
// backend block は式を持てないので、Bucket 名・state の鍵の alias 名・role 名の規則をここに写す。Bucket 名と alias 名の正本は
// modules/s3 と usecases/state-backend、role 名の正本は usecases/deployment-identity で、写しのずれはテストが
// env/admin/identity のテストの期待値と docs/setup/bootstrap.md の段1、deployment-identity の .tf に
// 突き合わせて見る（ADR-0702 決定17 の但し書き）。
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/bootstrapclose"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/policyresult"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// bucketFormat は、`<name>-<account_id>-<region>-an` に、usecases/state-backend の Bucket の name
// （`<project>-<env>-<種類>`）を入れた形。
const bucketFormat = "%s-%s-%s-%s-%s-an"

// bucketKinds は、usecases/state-backend の Bucket の name の末尾。state・plan の出力・apply の出力の順。
var bucketKinds = []string{"tfstate", "tfplan", "tfapply"}

const gitTimeout = 30 * time.Second

var (
	regionLine     = regexp.MustCompile(`^\s*region\s*=\s*"([^"]*)"`)
	regionPattern  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	accountPattern = regexp.MustCompile(`^[0-9]{12}$`)
	twelveDigits   = regexp.MustCompile(`[0-9]{12}`)
	tokenPattern   = regexp.MustCompile(`^[a-z0-9]+$`)
	commitPattern  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

	// unsetPrefixes と unsetNames は、資格情報・引数・入力・対象の state・provider を変える変数と、
	// 資格情報を含みうる trace を出す変数と、CI の job の OIDC token を新たに要求できる変数。
	// TF_PLUGIN_CACHE_DIR は lock の hash で検証されるので残す。
	unsetPrefixes = []string{"AWS_", "TF_CLI_ARGS", "TF_VAR_", "TF_LOG"}
	unsetNames    = []string{"TF_WORKSPACE", "TF_DATA_DIR", "TF_CLI_CONFIG_FILE", "TF_REATTACH_PROVIDERS",
		"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"}

	errUsage            = xerrors.New("❌ usage: tf-local env-unset | plan-header | policy-result ... | sso-login -profile <profile> | local-prepare|local-init|local-plan ... | ci-credentials|ci-assume-denied ... | ci-prepare|ci-init|ci-plan|ci-policy|ci-permissions|ci-bootstrap-close|ci-apply|ci-upload|ci-finish ... | ci-unlock ... | ci-hold-absent|ci-hold-plan|ci-hold-verify ... | ci-drift-target|ci-drift-lock|ci-drift|ci-drift-report ...")
	errBackendMissing   = xerrors.New("❌ backend.tf がありません")
	errProvidersMissing = xerrors.New("❌ providers.tf がありません")
	errRegionMismatch   = xerrors.New("❌ provider と backend の region が違います")
	errRegionNotOne     = xerrors.New("❌ region が1つではありません")
	errRegionMalformed  = xerrors.New("❌ region の形が不正です")
	errIdentity         = xerrors.New("❌ アカウント ID を取得できません（make aws-login を実行してください）")
	errRootCredentials  = xerrors.New("❌ root の資格情報では実行しません")
	errToken            = xerrors.New("❌ project は英小文字と数字だけ、env はその語をハイフンでつないだものだけです")
	errBucketKind       = xerrors.New("❌ Bucket の種類は tfstate・tfplan・tfapply のどれかです")
	errGit              = xerrors.New("❌ plan した commit を git から決められません")
	errEnvName          = xerrors.New("❌ 外す環境変数の名前が不正です")
)

type deps struct {
	readFile func(string) ([]byte, error)
	environ  []string
	git      func(args ...string) (string, error)
	now      func() time.Time
	alive    func(pid int) bool
	sleep    func(time.Duration)
	tool     toolFunc
	fetch    fetchFunc
	stderr   io.Writer
	stdin    io.Reader
	// deniedRoles は、ci-assume-denied が拒否を確かめる env の role（cientry.DeniedRoles）を返します。
	deniedRoles func(env string) []string
	// root は、-work を検証するリポジトリ直下です。
	root string
}

func main() {
	log.SetFlags(0)

	const root = "."
	if err := run(os.Args[1:], os.Stdout, deps{readFile: os.ReadFile, environ: os.Environ(), git: gitOutput, now: time.Now, alive: processAlive, sleep: time.Sleep, tool: commandAt(root), fetch: fetchOIDC, stderr: os.Stderr, stdin: os.Stdin, deniedRoles: cientry.DeniedRoles, root: root}); err != nil {
		log.Printf("%v", err)
		os.Exit(exitCode(err))
	}
}

// verdicts は、対象について否と言えた失敗です。終了コード 1 にし、ほかの失敗（道具を起動できない、値を決められない、
// 入力を読めない、使い方の誤りなど）は 2 にします（lib/toolrun の取り決め）。
var verdicts = []error{
	errRootCredentials, errStateKeyMissing, errStateKeyMismatch,
	errPlanFailed, errPlanErrored, errLocalPlan,
	errCIPolicy, policyresult.ErrViolation, errCIPermissions, bootstrapclose.ErrOrder, bootstrapclose.ErrUncounted,
	bootstrapclose.ErrImports, bootstrapclose.ErrFirstImport, bootstrapclose.ErrMemberDelete,
	errApplyFailed, errApplyTimeout, errAssumeSucceeded,
	errLockFresh, errLockForeign, errLockExists,
	errCIFailed, errCIUnfinish,
	errDriftFound, errDriftInconclusive,
	errLocalDirty, errLocalIgnored, errLocalUnreachable, errLocalCaller, errLocalStale, errLocalValidation, // v1.0.0 で削除: #141
	errBPANotReady, errBPAState, // v1.0.0 で削除: #141
}

func exitCode(err error) int {
	return toolrun.ExitCode(err, verdicts...)
}

// argCounts は、位置引数だけを取るサブコマンドの、サブコマンド名を含む引数の数。
var argCounts = map[string]int{
	"region":      2,
	"env-unset":   1,
	"plan-header": 1,
}

func run(args []string, out io.Writer, d deps) error {
	if len(args) == 0 {
		return errUsage
	}

	if n, ok := argCounts[args[0]]; ok && len(args) != n {
		return errUsage
	}

	var (
		value string
		err   error
	)

	switch args[0] {
	case "region":
		value, err = rootRegion(args[len(args)-1], d.readFile)
	case "env-unset":
		value, err = envUnset(d.environ)
	case "plan-header":
		value, err = planHeader(d.git)
	case "policy-result":
		value, err = runPolicyResult(args[1:], d.readFile)
	case "sso-login":
		value, err = ssoLogin(args[1:], d, out)
	case "local-prepare":
		value, err = localPrepare(args[1:], d, d.stderr)
	case "local-init":
		value, err = localInit(args[1:], d, out, d.stderr)
	case "local-plan":
		value, err = localPlan(args[1:], d, out, d.stderr)
	case "ci-credentials":
		value, err = ciCredentials(args[1:], d, out)
	case "ci-assume-denied":
		value, err = ciAssumeDenied(args[1:], d, out)
	case "ci-prepare":
		value, err = ciPrepareStep(args[1:], d, out)
	case "ci-init":
		value, err = ciInitStep(args[1:], d)
	case "ci-plan":
		value, err = ciPlanStep(args[1:], d, out)
	case "ci-policy":
		value, err = ciPolicyStep(args[1:], d, out)
	case "ci-permissions":
		value, err = ciPermissionsStep(args[1:], d, out)
	case "ci-bootstrap-close":
		value, err = ciBootstrapCloseStep(args[1:], d, out)
	case "ci-apply":
		value, err = ciApplyStep(args[1:], d, out)
	case "ci-upload":
		value, err = ciUploadStep(args[1:], d, out)
	case "ci-finish":
		value, err = ciFinishStep(args[1:], d)
	case "ci-unlock":
		value, err = ciUnlockStep(args[1:], d, out)
	case "ci-hold-absent":
		value, err = ciHoldAbsentStep(args[1:], d)
	case "ci-hold-plan":
		value, err = ciHoldPlanStep(args[1:], d)
	case "ci-hold-verify":
		value, err = ciHoldVerifyStep(args[1:], d, out)
	case "ci-drift-target":
		value, err = ciDriftTargetStep(args[1:], d, out)
	case "ci-drift-lock":
		value, err = ciDriftLockStep(args[1:], d, out)
	case "ci-drift":
		value, err = ciDriftStep(args[1:], d, out)
	case "ci-drift-report":
		value, err = ciDriftReportStep(args[1:], d)
	// 手元の apply の入口の段。 v1.0.0 で削除: #141
	case "local-tree":
		value, err = localTreeStep(args[1:], d, out)
	case "local-seal":
		value, err = localSealStep(args[1:], d, out)
	case "local-verify":
		value, err = localVerifyStep(args[1:], d)
	case "local-caller":
		value, err = localCallerStep(args[1:], d)
	case "local-apply":
		value, err = localApplyStep(args[1:], d, out)
	case "local-bpa-check":
		value, err = localBPACheckStep(args[1:], d, out)
	case "local-bpa-import":
		value, err = localBPAImportStep(args[1:], d, out)
	case "local-bpa-show":
		value, err = localBPAShowStep(args[1:], d, out)
	default:
		return xerrors.Wrap(errUsage, args[0])
	}

	if err != nil {
		return err
	}

	_, err = fmt.Fprintln(out, value)

	return err
}

// accountOf は、callerAccount の失敗の文から入力の値を落とします。文は CI の公開されるログに出る。
func accountOf(identity string) (string, error) {
	account, err := callerAccount(identity)
	if errors.Is(err, errRootCredentials) {
		return "", errRootCredentials
	}

	if err != nil {
		return "", errIdentity
	}

	return account, nil
}

func rootRegion(root string, readFile func(string) ([]byte, error)) (string, error) {
	backendPath := filepath.Join(root, "backend.tf")

	backend, err := readFile(backendPath)
	if err != nil {
		return "", xerrors.Wrap(errBackendMissing, backendPath)
	}

	providersPath := filepath.Join(root, "providers.tf")

	providers, err := readFile(providersPath)
	if err != nil {
		return "", xerrors.Wrap(errProvidersMissing, providersPath)
	}

	region, err := backendRegion(string(backend))
	if err != nil {
		return "", xerrors.Wrap(err, backendPath)
	}

	providerRegion, err := providersRegion(string(providers))
	if err != nil {
		return "", xerrors.Wrap(err, providersPath)
	}

	if region != providerRegion {
		return "", xerrors.Wrap(errRegionMismatch, fmt.Sprintf("backend=%s provider=%s", region, providerRegion))
	}

	return region, nil
}

// backendRegion は、0件・複数件・形の誤りを、どれか1つを選ばずにエラーにします。選んだ値が実際の
// Bucket の region と違えば、別の名前の Bucket へ init することになるためです。
func backendRegion(content string) (string, error) {
	var regions []string

	for line := range strings.Lines(content) {
		if m := regionLine.FindStringSubmatch(line); m != nil {
			regions = append(regions, m[1])
		}
	}

	if len(regions) != 1 {
		return "", xerrors.Wrap(errRegionNotOne, fmt.Sprintf("%d 件", len(regions)))
	}

	if !regionPattern.MatchString(regions[0]) {
		return "", xerrors.Wrap(errRegionMalformed, regions[0])
	}

	return regions[0], nil
}

// providersRegion は、providers.tf の provider の region を返します。立ち上げの中のメンバーアカウントの alias の
// provider も region を持つので、1件以上ですべて同じ値のときだけ受け、0件と食い違いはどれか1つを選ばずにエラーにします。
func providersRegion(content string) (string, error) {
	var regions []string

	for line := range strings.Lines(content) {
		if m := regionLine.FindStringSubmatch(line); m != nil {
			regions = append(regions, m[1])
		}
	}

	if len(regions) == 0 || slices.ContainsFunc(regions, func(r string) bool { return r != regions[0] }) {
		return "", xerrors.Wrap(errRegionNotOne, fmt.Sprintf("%d 件（%s）", len(regions), strings.Join(regions, "・")))
	}

	if !regionPattern.MatchString(regions[0]) {
		return "", xerrors.Wrap(errRegionMalformed, regions[0])
	}

	return regions[0], nil
}

// callerAccount は、`<account>\t<arn>` の形の出力からアカウント ID を取り出します。
// root の資格情報（Arn が `:root` で終わる）は拒否します（docs/setup/bootstrap.md 2-0b）。
func callerAccount(identity string) (string, error) {
	fields := strings.Fields(identity)
	if len(fields) != 2 || !accountPattern.MatchString(fields[0]) {
		return "", xerrors.Wrap(errIdentity, fmt.Sprintf("%q", strings.TrimSpace(identity)))
	}

	if strings.HasSuffix(fields[1], ":root") {
		return "", xerrors.Wrap(errRootCredentials, fields[1])
	}

	return fields[0], nil
}

func bucketName(project, env, kind, account, region string) (string, error) {
	if !tokenPattern.MatchString(project) || !cientry.ValidEnv(env) {
		return "", xerrors.Wrap(errToken, fmt.Sprintf("project=%q env=%q", project, env))
	}

	if !slices.Contains(bucketKinds, kind) {
		return "", xerrors.Wrap(errBucketKind, fmt.Sprintf("%q", kind))
	}

	if !regionPattern.MatchString(region) {
		return "", xerrors.Wrap(errRegionMalformed, region)
	}

	return fmt.Sprintf(bucketFormat, project, env, kind, account, region), nil
}

// envUnset は、environ のうち外す変数を `-u <名前>` の並びで返します。外す変数が無ければ空文字を返す。
// make はこの出力を単語分割して env に渡すので、外す変数の名前が変数名の形でなければ、
// 黙って残さずに失敗します。
func envUnset(environ []string) (string, error) {
	var names []string

	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if !unset(name) {
			continue
		}

		if !envNamePattern.MatchString(name) {
			return "", xerrors.Wrap(errEnvName, fmt.Sprintf("%q", name))
		}

		names = append(names, name)
	}

	slices.Sort(names)

	flags := make([]string, 0, len(names))
	for _, name := range slices.Compact(names) {
		flags = append(flags, "-u "+name)
	}

	return strings.Join(flags, " "), nil
}

func unset(name string) bool {
	return slices.Contains(unsetNames, name) || slices.ContainsFunc(unsetPrefixes, func(p string) bool { return strings.HasPrefix(name, p) })
}

// planHeader は、どの commit に対する plan かを返します（ADR-0602 決定10 の、その commit に対する plan の
// 結果の記録）。git が答えられなければ、どの commit の plan かを残せないので失敗します。
func planHeader(git func(args ...string) (string, error)) (string, error) {
	commit, err := git("rev-parse", "HEAD")
	if err != nil {
		return "", xerrors.Wrap(errGit, err.Error())
	}

	status, err := git("status", "--porcelain")
	if err != nil {
		return "", xerrors.Wrap(errGit, err.Error())
	}

	commit = strings.TrimSpace(commit)
	if !commitPattern.MatchString(commit) {
		return "", xerrors.Wrap(errGit, fmt.Sprintf("rev-parse HEAD が %q を返しました", commit))
	}

	header := "commit: " + commit
	if strings.TrimSpace(status) != "" {
		header += " （作業ツリーに未コミットの変更あり）"
	}

	return header, nil
}

// processAlive は、pid のプロセスが在るかを返します。signal 0 は届くかを確かめるだけで、何も送らない。
func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func gitOutput(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // 引数は planHeader が組んだ固定値
	cmd.Stderr = os.Stderr

	out, err := cmd.Output()
	if err != nil {
		return "", xerrors.Wrap(err, "git "+strings.Join(args, " "))
	}

	return string(out), nil
}
