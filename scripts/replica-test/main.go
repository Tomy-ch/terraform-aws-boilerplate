// Package main は、実環境テスト（ADR-0401 決定14・16）の複製を、検証の fixture から作り、調べ、消し、残存を期待残存の
// 宣言と照らす検証の driver（ADR-0702 決定1・26）。1回の起動は1つの目的を持ち、terraform か aws のどちらか一方だけを
// 起動する（ADR-0702 決定24）。目的の間の順序は make が持ち、前の目的が失敗しても後片付けの目的（destroy・
// empty-versions・destroy・residue）まで呼び、最後に verdict を呼ぶ。
//
//	replica-test project -decl <宣言> -work <作業> [-run-id <run の ID>] [-run-attempt <run の試行>]
//	replica-test apply -decl <宣言> -region <region> -run <複製の project> -work <作業> -fixture <fixture> -lock <正本の lock> -role-arn <検証の role>
//	replica-test present -decl <宣言> -region <region> -run <複製の project> -work <作業>
//	replica-test drift -decl <宣言> -region <region> -run <複製の project> -work <作業> -fixture <fixture> -role-arn <検証の role>
//	replica-test backend-write -decl <宣言> -run <複製の project> -work <作業> -fixture <backend-write の構成>
//	replica-test e2e -decl <宣言> -region <region> -run <複製の project> -work <作業>
//	replica-test deny -decl <宣言> -region <region> -run <複製の project> -work <作業> -resident <常駐の project>
//	replica-test destroy -decl <宣言> -region <region> -run <複製の project> -work <作業> -fixture <fixture> -role-arn <検証の role> -expect not-empty|clean
//	replica-test empty-versions -decl <宣言> -region <region> -run <複製の project> -work <作業>
//	replica-test residue -decl <宣言> -region <region> -run <複製の project> -work <作業>
//	replica-test leftovers -decl <宣言> -region <region> -work <作業>
//	replica-test postcheck -decl <宣言> -region <region> -work <作業>
//	replica-test leftovers-report -decl <宣言> -region <region> -out <報告の置き場> -resident <常駐の project>
//	replica-test verdict -decl <宣言> -work <作業>
//	replica-test declarations -repo <リポジトリ>
//
// project は run の最初の段で、作業ディレクトリのすべての段の結果を2（判定できない）で置き直してから、複製の project
// （`<宣言の接頭辞><run の ID の36進><試行の1桁>`）だけを出す。使い回した作業ディレクトリに前の run の結果が残っていても、
// この run で結果を書かなかった段を verdict が通さない。-run-id と -run-attempt を省くと GITHUB_RUN_ID と
// GITHUB_RUN_ATTEMPT を読む。apply は fixture を作業ディレクトリの local の state で apply し、
// `terraform output` から記録（作業ディレクトリの record.json）を書く。後の目的は記録を読み、記録が無ければ（apply が
// 失敗した）、確かめる目的は何も起動せずに2で終え、後片付けの目的は -run から導ける範囲で続け、そのことを出す。
//
// aws の書き込みと削除は、この run の複製の資源と、拒まれなければ何も変えない否定の確かめの要求に限る（ADR-0702
// 決定26・27）。出力は公開の面（run のログ）へ出るので、資源の名前・鍵 ID・ARN・run の値と、terraform と aws の出力を
// そのまま出さず、許可の文法（scripts/lib/publicdiag）の行と固定の文だけを出す（ADR-0602 決定13）。project だけは、
// make が受け取る値として複製の project を出す。終了コードは、0 が期待どおり、1 が期待と違う（余剰・欠け・拒まれる
// べき要求が通った・差分がある・destroy が期待と違う理由で止まった）、2 が判定できない（引数の誤り、記録が無い、
// terraform と aws を起動できないか要求が失敗した、読めない応答と宣言）。project と verdict のほかの入口は、-work を
// 読めたら終了コードを作業ディレクトリの results/<段>（destroy は destroy-<-expect>）へ書く。verdict はすべての段の
// 結果を読み、結果の無い段と、段の名前でない結果が置き場に在ることを2と読み、最も悪い値で終える。
//
// leftovers は検証の段ではなく、掃除の job（ADR-0602 決定13 の掃除の role）が最初に呼ぶ照合である。run を問わず宣言の
// 接頭辞と tag の複製を、所有の根拠を確かめた消してよい余剰と、消さない余剰に分け、前者を分けた時刻とともに作業
// ディレクトリの leftovers.json（非公開）へ書く。宣言を読む前に、前の起動の作業ファイルを消し results/leftovers を2で
// 置き直す（置き直す前に落ちた起動のファイルは、読む側が時刻で退ける）。同時に、削除の後の照合の results/postcheck も2で
// 置き直す。aws は読み取りだけを起動する。結果は掃除の作業ディレクトリの results/leftovers へ書き、掃除の driver
// （scripts/sandbox-cleanup）の verdict と、作業ファイルを読む目的が読む。
//
// postcheck は掃除の job の最後の照合で、掃除の driver が消し、鍵の削除を予約した後に、leftovers と同じ列挙と分類を
// やり直し、消してよい余剰も消さない余剰も残っていないことと、leftovers.json の鍵がどれも削除待ちで予定日が宣言の窓の
// 内側にあることを確かめる。結果整合のために、限った回数と間隔で読み直す。読み直しの後に、leftovers.json の鍵を参照する
// alias が無いことを鍵ごとに1回だけ確かめる。aws は読み取りだけを起動し、結果は results/postcheck へ書く。
//
// declarations は検証の段ではなく、Pull Request の検査が呼ぶ。-repo の期待残存の宣言の全部を読み、宣言どうしの接頭辞、
// IAM の文を組む表の写し（Policy Test の宣言）、ci.mk の検証と掃除の入口、検証の fixture の directory と突き合わせる。
// aws も terraform も起動せず、結果を置かない。
//
// leftovers-report は CI の段ではなく、所有者が手元から自分の profile（AWS_PROFILE。空なら aws を起動しない）で起動する
// 読み取りだけの報告で、leftovers と同じ列挙と分類の、消してよい余剰と消さない余剰の識別子と理由を、-out のディレクトリ
// （0700）の非公開の報告（0600）へ書く（ADR-0401 決定16 の、残留の資源を特定する手段）。列挙の前に前の報告を消し、
// 呼び出し元のアカウントの account alias が `<-resident>-sandbox-<アカウントの ID>` の1つだけでなければ列挙しない。報告は
// 列挙と分類がすべて通ったときだけ書く。端末には種類ごとの件数と報告の path だけを出し、結果を置かない。
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	keyIDPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	roleARNPattern  = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[a-z0-9]+-sandbox-ci-integration$`)
	residentPattern = regexp.MustCompile(`^[a-z0-9]+$`)

	errUsage        = xerrors.New("使い方: replica-test project|apply|present|drift|backend-write|e2e|deny|destroy|empty-versions|residue|leftovers|postcheck|leftovers-report|verdict|declarations ...（入口ごとの flag は package の概要）")
	errAWS          = xerrors.New("❌ aws の呼び出しが失敗しました")
	errNG           = xerrors.New("❌ 期待と合わない結果があります")
	errPrecondition = xerrors.New("❌ 前提が無いので、この目的の道具を起動しません")
)

// modeFlags は、入口ごとに要る flag。ここに無い flag を渡した起動は errUsage にする。
var modeFlags = map[string][]string{
	"project":          {"decl", "work", "run-id", "run-attempt"},
	"apply":            {"decl", "region", "run", "work", "fixture", "lock", "role-arn"},
	"present":          {"decl", "region", "run", "work"},
	"drift":            {"decl", "region", "run", "work", "fixture", "role-arn"},
	"backend-write":    {"decl", "run", "work", "fixture"},
	"e2e":              {"decl", "region", "run", "work"},
	"deny":             {"decl", "region", "run", "work", "resident"},
	"destroy":          {"decl", "region", "run", "work", "fixture", "role-arn", "expect"},
	"empty-versions":   {"decl", "region", "run", "work"},
	"residue":          {"decl", "region", "run", "work"},
	"leftovers":        {"decl", "region", "work"},
	"postcheck":        {"decl", "region", "work"},
	"leftovers-report": {"decl", "region", "out", "resident"},
	"verdict":          {"decl", "work"},
	"declarations":     {"repo"},
}

// awsFunc は aws を起動し、stdout を返します。要求の失敗は *awsError で返す。
type awsFunc func(args ...string) ([]byte, error)

// awsError は、aws が要求の失敗で終えたこと。stderr は持たず、publicdiag.CLI が許可の文法で取った欄だけを持つ。
type awsError struct {
	call   string
	fields []publicdiag.Field
}

func (e *awsError) Error() string { return errAWS.Error() + ": " + e.call }

func (e *awsError) Unwrap() error { return errAWS }

type deps struct {
	aws       awsFunc
	terraform terraformFunc
	now       func() time.Time
	readFile  func(string) ([]byte, error)
	readDir   func(string) ([]os.DirEntry, error)
	writeFile func(string, []byte, os.FileMode) error
	mkdirAll  func(string, os.FileMode) error
	lstat     func(string) (os.FileInfo, error)
	remove    func(string) error
	getenv    func(string) string
	sleep     func(time.Duration)
	// ciEntries は、リポジトリの ci.mk の入口を読む。
	ciEntries func(repo string) ([]cientry.Entry, error)
}

type options struct {
	mode       string
	decl       string
	region     string
	run        string
	work       string
	fixture    string
	lock       string
	roleARN    string
	resident   string
	expect     string
	runID      string
	runAttempt string
	out        string
	repo       string
	// skipped は、宣言がこの段を持たないので、何も起動せず結果も書かずに終えたこと。
	skipped bool
}

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, deps{
		aws: hostAWS("aws"), terraform: hostTerraform("terraform"), now: time.Now,
		readFile: os.ReadFile, readDir: os.ReadDir, writeFile: os.WriteFile, mkdirAll: os.MkdirAll, lstat: os.Lstat, remove: os.Remove,
		getenv: os.Getenv, sleep: time.Sleep, ciEntries: cientry.ParseRepo,
	}))
}

// execute は、run の出力を stdout へ書き、終了コードを返します。aws の要求の失敗は、その診断の欄も出す。段の入口は、
// 引数を読めたら終了コードを作業ディレクトリへ書き、書けなければ2で終える。出力を書けなければ、段の結果も2にする。
func execute(args []string, stdout io.Writer, d deps) int {
	var out bytes.Buffer

	o, err := run(args, &out, d)
	if err != nil {
		fmt.Fprintln(&out, err)

		var ae *awsError
		if errors.As(err, &ae) {
			(&report{out: &out}).line("", ae.fields)
		}
	}

	code := 0

	switch {
	case errors.Is(err, errNG):
		code = 1
	case err != nil:
		code = 2
	}

	if _, werr := io.WriteString(stdout, out.String()); werr != nil {
		code = 2
	}

	if step := o.step(); step != "" {
		if werr := writeResult(d, o.work, step, code); werr != nil {
			fmt.Fprintln(stdout, werr)

			code = 2
		}
	}

	return code
}

// hostAWS は、bin を子プロセスとして起動する awsFunc を返します。stderr は返す error に入れず（公開の面へ写されうる）、
// publicdiag.CLI が取る欄だけを *awsError に入れる。
func hostAWS(bin string) awsFunc {
	return func(args ...string) ([]byte, error) {
		path, err := exec.LookPath(bin)
		if err != nil {
			return nil, xerrors.Wrap(errAWS, "aws が見つかりません")
		}

		var stdout, stderr bytes.Buffer

		cmd := &exec.Cmd{Path: path, Args: append([]string{bin}, args...), Stdout: &stdout, Stderr: &stderr}
		if err := cmd.Run(); err != nil {
			fields, _ := publicdiag.CLI(stderr.String())

			return nil, &awsError{call: strings.Join(args[:min(len(args), 2)], " "), fields: fields}
		}

		return stdout.Bytes(), nil
	}
}

// parseArgs は、入口と flag を読みます。入口の flag は modeFlags のものに限り、どれも空でないことと形を確かめる。
// project の -run-id と -run-attempt は、省けば getenv の GITHUB_RUN_ID と GITHUB_RUN_ATTEMPT を読む。
func parseArgs(args []string, getenv func(string) string) (options, error) {
	if len(args) == 0 {
		return options{}, errUsage
	}

	required, ok := modeFlags[args[0]]
	if !ok {
		return options{}, errUsage
	}

	fs := flag.NewFlagSet("replica-test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	o := options{mode: args[0]}
	values := map[string]*string{
		"decl": &o.decl, "region": &o.region, "run": &o.run, "work": &o.work, "fixture": &o.fixture, "lock": &o.lock,
		"role-arn": &o.roleARN, "resident": &o.resident, "expect": &o.expect, "run-id": &o.runID, "run-attempt": &o.runAttempt,
		"out": &o.out, "repo": &o.repo,
	}

	for name, p := range values {
		fs.StringVar(p, name, "", "")
	}

	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		return options{}, errUsage
	}

	if o.mode == "project" {
		if o.runID == "" {
			o.runID = getenv("GITHUB_RUN_ID")
		}

		if o.runAttempt == "" {
			o.runAttempt = getenv("GITHUB_RUN_ATTEMPT")
		}
	}

	for name, p := range values {
		if (*p != "") != slices.Contains(required, name) {
			return options{}, xerrors.Wrap(errUsage, o.mode+" の -"+name)
		}
	}

	if reason := o.invalid(); reason != "" {
		return options{}, xerrors.Wrap(errUsage, reason)
	}

	return o, nil
}

// invalid は、渡された flag の値が形に当たらない理由を返します。当たれば空文字を返す。
func (o options) invalid() string {
	switch {
	case o.region != "" && !publicdiag.IsRegion(o.region):
		return "-region がリージョンの名前の形に当たりません"
	case o.work != "" && !filepath.IsAbs(o.work), o.fixture != "" && !filepath.IsAbs(o.fixture):
		return "-work と -fixture は絶対パスにします（terraform は相対の TF_DATA_DIR と state を fixture から解く）"
	case o.out != "" && !filepath.IsAbs(o.out):
		return "-out は絶対パスにします"
	case o.repo != "" && !filepath.IsAbs(o.repo):
		return "-repo は絶対パスにします"
	case o.roleARN != "" && !roleARNPattern.MatchString(o.roleARN):
		return "-role-arn が path を持たない <project>-sandbox-ci-integration の ARN の形に当たりません"
	case o.resident != "" && !residentPattern.MatchString(o.resident):
		return "-resident が常駐の project の形に当たりません"
	case o.expect != "" && o.expect != expectNotEmpty && o.expect != expectClean:
		return "-expect は " + expectNotEmpty + " か " + expectClean + " です"
	}

	return ""
}

type job struct {
	o    options
	decl declaration
	d    deps
	r    *report
}

// run は、入口を実行します。読めた引数の options を返し、引数を読めなければ空の options を返す。
func run(args []string, out io.Writer, d deps) (options, error) {
	o, err := parseArgs(args, d.getenv)
	if err != nil {
		return options{}, err
	}

	if o.mode == "verdict" {
		decl, err := readDeclaration(d.readFile, o.decl)
		if err != nil {
			fmt.Fprintln(out, err)

			return o, verdictWithoutDeclaration(d, o.work, out)
		}

		return o, verdict(d, o.work, decl.Steps(), out)
	}

	if o.mode == "declarations" {
		j := &job{o: o, d: d, r: &report{out: out}}

		if err := j.declarations(); err != nil {
			return o, err
		}

		return o, j.r.result()
	}

	if o.mode == "leftovers" {
		if err := resetLeftovers(d, o.work); err != nil {
			return o, err
		}
	}

	decl, err := readDeclaration(d.readFile, o.decl)
	if err != nil {
		return o, err
	}

	if o.mode == "project" {
		name, err := projectName(decl, o.runID, o.runAttempt)
		if err != nil {
			return o, err
		}

		if err := resetResults(d, o.work, decl.Steps()); err != nil {
			return o, err
		}

		fmt.Fprintln(out, name)

		return o, nil
	}

	if o.mode == "leftovers-report" && d.getenv("AWS_PROFILE") == "" {
		return o, xerrors.Wrap(errPrecondition, "AWS_PROFILE が無いので、aws を起動しません（make の PROFILE= で渡す）")
	}

	if scan, ok := map[string]func(*job) error{
		"leftovers": (*job).leftovers, "postcheck": (*job).postcheck, "leftovers-report": (*job).leftoversReport,
	}[o.mode]; ok {
		j := &job{o: o, decl: decl, d: d, r: &report{out: out}}

		if err := scan(j); err != nil {
			return o, err
		}

		return o, j.r.result()
	}

	if !decl.RunPattern().MatchString(o.run) {
		return o, xerrors.Wrap(errUsage, "-run が宣言の接頭辞の複製の名前の形に当たりません")
	}

	if strings.HasPrefix(o.resident, decl.NamePrefix) {
		return o, xerrors.Wrap(errUsage, "-resident が複製の接頭辞で始まります")
	}

	if undeclared(decl, o) {
		// verdict はこの段を期待しないので、結果を書くと「段の名前でない結果」になる。
		o.skipped = true

		fmt.Fprintln(out, "⚠️ 宣言がこの段を持たないので、何も起動しない")

		return o, nil
	}

	j := &job{o: o, decl: decl, d: d, r: &report{out: out}}

	modes := map[string]func() error{
		"apply": j.apply, "present": j.present, "drift": j.drift, "backend-write": j.backendWrite, "e2e": j.e2e,
		"deny": j.deny, "destroy": j.destroy, "empty-versions": j.emptyVersions, "residue": j.residue,
	}

	if err := modes[o.mode](); err != nil {
		return o, err
	}

	return o, j.r.result()
}

// undeclared は、入口 o の段を、宣言 d が持たないか（宣言の probes に無い検証の段か、宣言の destroy が clean だけのときの、版を
// 消す2つの段）を返します。
func undeclared(d declaration, o options) bool {
	switch {
	case slices.Contains(probeModes, o.mode):
		return !slices.Contains(d.Probes, o.mode)
	case o.mode == "empty-versions", o.mode == "destroy" && o.expect == expectNotEmpty:
		return !d.DestroysVersions()
	}

	return false
}

// report は、確認の行を出し、NG の有無を覚えます。出す行は package 概要の公開の面の規則に従う。
type report struct {
	out io.Writer
	ng  bool
}

// ok は、確かめた事項の固定の文を ✅ の行で出し、fields があれば診断の行を続けます。
func (r *report) ok(text string, fields ...publicdiag.Field) {
	r.line("✅ "+text, fields)
}

// fail は、合わない事項の固定の文を ❌ の行で出し、fields があれば診断の行を続けます。
func (r *report) fail(text string, fields ...publicdiag.Field) {
	r.ng = true
	r.line("❌ "+text, fields)
}

// note は、判定でない事項（前提が無いので省いたこと）の固定の文を ⚠️ の行で出します。
func (r *report) note(text string) {
	r.line("⚠️ "+text, nil)
}

// line は、text が空でなければ text の行を出し、fields があれば診断の行を続けます。
func (r *report) line(text string, fields []publicdiag.Field) {
	if text != "" {
		fmt.Fprintln(r.out, text)
	}

	if len(fields) == 0 {
		return
	}

	line, masked := publicdiag.Format(fields...)
	if line != "" {
		fmt.Fprintln(r.out, line)
	}

	if masked > 0 {
		fmt.Fprintf(r.out, "%smasked=%d\n", publicdiag.Prefix, masked)
	}
}

func (r *report) result() error {
	if r.ng {
		return errNG
	}

	return nil
}
