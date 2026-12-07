// Package main は、実環境テストの照合（scripts/replica-test leftovers）が余剰とした複製を、sandbox で消す掃除の driver
// （ADR-0702 決定1・26）。消し方が nuke の種類（Bucket・role・alias）は aws-nuke に消させ、消し方が schedule の鍵は aws で30日の削除を予約し、消し方が none の種類は消さない。1回の起動は1つの
// 目的を持ち、aws か aws-nuke のどちらか一方だけを起動する（ADR-0702 決定24）。目的の間の順序は make が持ち、後の目的は
// 入口で前の目的の結果（作業ディレクトリの results/<目的>）を読み、起動できる値でなければ何も起動しない。
//
//	sandbox-cleanup guard -region <region> -profile <profile> -work <作業> -project <project> -expected-account <アカウントの ID>
//	sandbox-cleanup nuke -mode dry-run|remove -profile <profile> -work <作業> -aws-nuke <aws-nuke の path か名前>
//	sandbox-cleanup schedule-keys -profile <profile> -work <作業>
//	sandbox-cleanup verdict -work <作業>
//
// guard・nuke・schedule-keys は、照合の結果（results/leftovers）が 0 か 1 で、照合が余剰（leftovers.json）を分けた時刻が
// leftover.TTL の内（先の時刻でない）ときだけ余剰を読む —— 照合が前の作業ファイルを消す前に落ちた起動のあとに、前の
// 起動の余剰を読まない。
//
// guard は最初の目的で、この道具が書くすべての目的の結果を2（判定できない）で置き直し、前の確認の記録（guard.json）を消し、
// 余剰を読んで region が -region と同じことを確かめてから、aws の読み取りだけで、呼び出し元のアカウント・管理アカウントが
// 組織へ共有するアカウントの ID の一覧の parameter（ADR-0605）の sandbox・-expected-account の三者が一致すること、account
// alias が `<project>-sandbox-<アカウントの ID>` の1つだけで blocklist の語を含まないこと、blocklist（一覧のほかの ID と
// 管理アカウント）が空でなく sandbox を含まないこと、余剰の alias のいまの参照先（kms list-aliases）が照合の確かめた
// 参照先と同じことを確かめる。aws-nuke の KMSAlias の行は参照先を持たないので、alias の参照先は aws-nuke ではなくここで
// 確かめる。すべて当たれば、確認の記録を、読んだ余剰のバイト列の SHA-256 とともに guard.json（非公開、0600）へ書く。
//
// nuke は、確認の記録（recordTTL より古いものは読まない）を読み、余剰のバイト列の SHA-256 が確認の記録のものと同じときだけ、
// 確認の記録と余剰から aws-nuke の設定を組み、作業ディレクトリへ 0600 で置いて aws-nuke を起動する。-mode dry-run は
// 消すとした識別子の集合を型ごとに余剰の集合と照らす。-mode remove は、guard と dry-run の結果が 0 で、組み直した設定が
// dry-run の設定のファイルとバイト列で同じときだけ、削除の flag（--no-dry-run）と、消えるのを待つ周の上限を足して起動する。
// 削除の flag を組むのはこの mode だけで、消す余剰が0件なら起動しない。余剰が消す側に持つ種類（aws-nuke の型）が無い usecase は、どの mode でも設定を書かず、aws-nuke を起動しない。削除の出力は、型ごとに余剰の識別子だけを
// 消そうとしたことと、終わりの形（すべて消えた・消せないものが残った）を読む。待つ周の上限を超えた aws-nuke と、dry-run の
// 集合に在って削除の起動の列挙に現れない余剰（消えたのか、列挙から黙って落ちたのか区別できない）は判定できないとする。
//
// schedule-keys は、guard と削除の結果がどちらも 0 のときだけ起動する（削除が消せないものを残した run では予約しない）。
// 照合が消さない余剰とした Bucket が在れば何も読まずに、無ければ先に aws で Bucket の一覧を読み、複製の run の接頭辞で
// 始まる Bucket が1つでも在れば（一覧を読めなくても）、どの鍵も読まず予約もせずに判定できないことにする。その後、余剰の
// 鍵ごとに aws で鍵の状態・管理者・multi-Region を読み、顧客管理の単一リージョンの Enabled か Disabled の鍵だけ削除を
// 30日で予約し、応答の状態と予定日を確かめる。既に削除待ちの鍵は予約し直さない。予約の直前に、鍵を参照する alias が残っていない
// こと（KMS は鍵の削除で alias も消す）と、鍵の tag
// （kms list-resource-tags）を読み直し、run の tag の値が複製の run の形で、usecase の tag の値が宣言の usecase である
// ことを、照合が期待残存の宣言から写した作業ファイルの tags（guard が SHA-256 で結んだもの）と照らす。合わない鍵、tag を
// 読めない鍵、ページの続きが在る鍵は予約せず、判定できないことにする。
//
// 資格情報を変える環境変数と、aws-nuke の設定を変える AWS_NUKE_ の環境変数が在れば、guard・nuke・schedule-keys は何も
// 起動しない。
//
// 出力は公開の面（run のログ）へ出るので、アカウントの ID・alias・資源の名前・鍵 ID・ARN と、aws と aws-nuke の出力を
// そのまま出さず、許可の文法（scripts/lib/publicdiag）の行と固定の文だけを出す（ADR-0602 決定13）。終了コードは、
// 0 が期待どおり、1 が期待と違う（アカウントの不一致、alias の違い、blocklist の崩れ、dry-run の消す集合と余剰の
// 集合の違い、alias の参照先の違い、削除で消せなかった資源、予約できない鍵）、2 が判定できない（引数の誤り、前の
// 目的の結果か確認の記録か余剰の作業ファイルが無いか読めないか古いか時刻が先、guard の後に余剰が変わった、dry-run の後に
// 設定が変わった、照合の結果が 0 か 1 でない、aws と aws-nuke を起動できないか要求が失敗した、読めない応答と出力、
// 余剰の外の識別子を消そうとした出力、aws-nuke の想定の外の終了）。guard・nuke・schedule-keys は、-work を読めたら
// 終了コードを作業ディレクトリの results/<目的>（nuke は nuke-<-mode>）へ書く。verdict はすべての目的の結果を読み、
// 結果の無い目的と、目的の名前でない結果が置き場に在ることを2と読み、最も悪い値で終える。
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

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/awsenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// nuke の -mode が受ける値。削除の flag を組むのは modeRemove だけ。
const (
	modeDryRun = "dry-run"
	modeRemove = "remove"
)

var (
	accountPattern = regexp.MustCompile(`^[0-9]{12}$`)
	// projectPattern は、alias（`<project>-sandbox-<12桁>`、63文字まで）に入る project の形。
	projectPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

	errUsage        = xerrors.New("使い方: sandbox-cleanup guard|nuke|schedule-keys|verdict ...（入口ごとの flag は package の概要）")
	errAWS          = xerrors.New("❌ aws の呼び出しが失敗しました")
	errResponse     = xerrors.New("❌ aws の応答を読めません")
	errNuke         = xerrors.New("❌ aws-nuke を起動できません")
	errNukeOutput   = xerrors.New("❌ aws-nuke の結果から判定できません")
	errNoNukeTypes  = xerrors.New("❌ aws-nuke に消させる種類が無いので、設定を組みません")
	errNG           = xerrors.New("❌ 期待と合わない結果があります")
	errPrecondition = xerrors.New("❌ 前提が無いので、この目的の道具を起動しません")
)

// modeFlags は、入口ごとに要る flag。ここに無い flag を渡した起動は errUsage にする。
var modeFlags = map[string][]string{
	"guard":         {"region", "profile", "work", "project", "expected-account"},
	"nuke":          {"mode", "profile", "work", "aws-nuke"},
	"schedule-keys": {"profile", "work"},
	"verdict":       {"work"},
}

// nukeEnv は、aws-nuke が profile より先に読む、引き受ける role を変える環境変数。
var nukeEnv = []string{"AWS_ASSUME_ROLE_ARN", "AWS_ASSUME_ROLE_SESSION_NAME", "AWS_ASSUME_ROLE_EXTERNAL_ID"}

// nukeEnvPrefix は、aws-nuke が flag の代わりに読む環境変数の接頭辞（削除と alias の確認を外す flag も、この形で渡せる）。
const nukeEnvPrefix = "AWS_NUKE_"

// awsFunc は aws を起動し、stdout を返します。要求の失敗は *awsError で返す。
type awsFunc func(args ...string) ([]byte, error)

// awsError は、aws が要求の失敗で終えたこと。stderr は持たず、publicdiag.CLI が許可の文法で取った欄だけを持つ。
type awsError struct {
	call   string
	fields []publicdiag.Field
}

func (e *awsError) Error() string { return errAWS.Error() + ": " + e.call }

func (e *awsError) Unwrap() error { return errAWS }

type nukeResult struct {
	stdout []byte
	stderr []byte
	code   int
}

// nukeFunc は、bin を aws-nuke として args で起動します。起動できなければ errNuke を返し、0 でない終了は code で返す。
type nukeFunc func(bin string, args ...string) (nukeResult, error)

type deps struct {
	aws       awsFunc
	nuke      nukeFunc
	now       func() time.Time
	readFile  func(string) ([]byte, error)
	readDir   func(string) ([]os.DirEntry, error)
	writeFile func(string, []byte, os.FileMode) error
	mkdirAll  func(string, os.FileMode) error
	remove    func(string) error
	getenv    func(string) string
	environ   func() []string
}

type options struct {
	mode            string
	region          string
	profile         string
	work            string
	project         string
	expectedAccount string
	nukeMode        string
	awsNuke         string
}

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, deps{
		aws: hostAWS("aws"), nuke: hostNuke, now: time.Now,
		readFile: os.ReadFile, readDir: os.ReadDir, writeFile: os.WriteFile, mkdirAll: os.MkdirAll, remove: os.Remove, getenv: os.Getenv, environ: os.Environ,
	}))
}

// execute は、run の出力を stdout へ書き、終了コードを返します。aws の要求の失敗は、その診断の欄も出す。目的の入口は、
// 引数を読めたら終了コードを作業ディレクトリへ書き、書けなければ2で終える。出力を書けなければ、目的の結果も2にする。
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

// hostNuke は、bin を子プロセスとして起動します。stdout と stderr は分けて返し、どちらも公開の面へ写さない。
func hostNuke(bin string, args ...string) (nukeResult, error) {
	path, err := exec.LookPath(bin)
	if err != nil {
		return nukeResult{}, xerrors.Wrap(errNuke, "aws-nuke が見つかりません")
	}

	var stdout, stderr bytes.Buffer

	cmd := &exec.Cmd{Path: path, Args: append([]string{bin}, args...), Stdout: &stdout, Stderr: &stderr}

	err = cmd.Run()

	var ee *exec.ExitError

	switch {
	case errors.As(err, &ee):
		return nukeResult{stdout: stdout.Bytes(), stderr: stderr.Bytes(), code: ee.ExitCode()}, nil
	case err != nil:
		return nukeResult{}, xerrors.Wrap(errNuke, "aws-nuke を起動できません")
	}

	return nukeResult{stdout: stdout.Bytes(), stderr: stderr.Bytes()}, nil
}

// parseArgs は、入口と flag を読みます。入口の flag は modeFlags のものに限り、どれも空でないことと形を確かめる。
func parseArgs(args []string) (options, error) {
	if len(args) == 0 {
		return options{}, errUsage
	}

	required, ok := modeFlags[args[0]]
	if !ok {
		return options{}, errUsage
	}

	fs := flag.NewFlagSet("sandbox-cleanup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	o := options{mode: args[0]}
	values := map[string]*string{
		"region": &o.region, "profile": &o.profile, "work": &o.work, "project": &o.project,
		"expected-account": &o.expectedAccount, "mode": &o.nukeMode, "aws-nuke": &o.awsNuke,
	}

	for name, p := range values {
		fs.StringVar(p, name, "", "")
	}

	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		return options{}, errUsage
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
	case o.work != "" && !filepath.IsAbs(o.work):
		return "-work は絶対パスにします"
	case o.project != "" && (!projectPattern.MatchString(o.project) || len(aliasFor(o.project, "000000000000")) > maxAlias):
		return "-project が alias に入る project の形に当たりません"
	case o.expectedAccount != "" && !accountPattern.MatchString(o.expectedAccount):
		return "-expected-account が12桁のアカウントの ID の形に当たりません"
	case o.nukeMode != "" && o.nukeMode != modeDryRun && o.nukeMode != modeRemove:
		return "-mode は " + modeDryRun + " か " + modeRemove + " です"
	case strings.ContainsAny(o.profile, " \t\n"):
		return "-profile が空白を含みます"
	}

	return ""
}

type job struct {
	o options
	d deps
	r *report
}

// run は、入口を実行します。読めた引数を、引数を読めなければ空の options を返す。資格情報を変える環境変数か、aws-nuke の
// 設定を変える AWS_NUKE_ の環境変数が在れば、aws と aws-nuke を起動しない（make が外す一覧の、運用機構の側の二重の確かめ）。
func run(args []string, out io.Writer, d deps) (options, error) {
	o, err := parseArgs(args)
	if err != nil {
		return options{}, err
	}

	if o.mode == "verdict" {
		return o, verdict(d, o.work, out)
	}

	found := awsenv.Found(d.getenv)
	if o.mode == "nuke" {
		for _, k := range nukeEnv {
			if d.getenv(k) != "" {
				found = append(found, k)
			}
		}
	}

	if len(found) > 0 {
		return o, xerrors.Wrapf(errPrecondition, "profile を迂回する資格情報の環境変数が在ります: %s", strings.Join(found, "・"))
	}

	if names := nukeEnvNames(d.environ()); len(names) > 0 {
		return o, xerrors.Wrapf(errPrecondition, "aws-nuke の設定を変える環境変数が在ります: %s", strings.Join(names, "・"))
	}

	j := &job{o: o, d: d, r: &report{out: out}}

	modes := map[string]func() error{"guard": j.guard, "nuke": j.nuke, "schedule-keys": j.scheduleKeys}

	if err := modes[o.mode](); err != nil {
		return o, err
	}

	return o, j.r.result()
}

// nukeEnvNames は、environ（KEY=VALUE の並び）のうち nukeEnvPrefix で始まる環境変数の名前を返します。値は返さない。
func nukeEnvNames(environ []string) []string {
	var names []string

	for _, kv := range environ {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, nukeEnvPrefix) {
			names = append(names, name)
		}
	}

	slices.Sort(names)

	return names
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

// note は、判定でない事項の固定の文を ⚠️ の行で出し、fields があれば診断の行を続けます。
func (r *report) note(text string, fields ...publicdiag.Field) {
	r.line("⚠️ "+text, fields)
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
