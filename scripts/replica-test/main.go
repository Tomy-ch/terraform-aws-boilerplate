// Package main は、実環境テスト（ADR-0401 決定14・16）の複製を、検証の fixture から作り、調べ、消し、残存を期待残存の
// 宣言と照らす検証の driver（ADR-0702 決定1・26）。1回の起動は1つの目的を持ち、terraform か aws のどちらか一方だけを
// 起動する（ADR-0702 決定24）。目的の間の順序は検証の入口（scripts/replica-run）が持ち、前の目的が失敗しても後片付けの目的
// （destroy・empty-versions・destroy・residue）まで呼び、最後に verdict を呼ぶ。
//
//	replica-test project -decl <宣言> -work <作業> [-run-id <run の ID>] [-run-attempt <run の試行>]
//	replica-test apply -decl <宣言> -region <region> -run <複製の project> -work <作業> -fixture <fixture> -lock <正本の lock> [-role-arn <検証の role>]
//	replica-test present -decl <宣言> -region <region> -run <複製の project> -work <作業>
//	replica-test drift -decl <宣言> -region <region> -run <複製の project> -work <作業> -fixture <fixture> [-role-arn <検証の role>]
//	replica-test destroy -decl <宣言> -region <region> -run <複製の project> -work <作業> -fixture <fixture> [-role-arn <検証の role>] -expect not-empty|clean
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
// GITHUB_RUN_ATTEMPT を読む。-role-arn は、宣言の fixture_vars が空の usecase では省ける（渡せば形を見る。空の値では渡せない）。fixture_vars を
// 持つ usecase で省けば、何も起動せずに2で終える。apply は fixture を作業ディレクトリの local の state で apply し、
// `terraform output` から記録（作業ディレクトリの record.json）を書く。後の目的は記録を読み、記録が無ければ（apply が
// 失敗した）、確かめる目的は何も起動せずに2で終え、後片付けの目的は -run から導ける範囲で続け、そのことを出す。
// ID で見分ける種類（VPC・subnet・Route Table・Security Group・VPC endpoint）を宣言する usecase は、記録の ID と比べるので、
// 記録が無ければ present と residue は、見つけたものを出してから2で終える。present は、通ったときに、見えた VPC endpoint の
// ID の一覧（作業ディレクトリの observed.json。非公開）を書き、residue がその ID を1つずつ名指して読む。
//
// aws の書き込みと削除は、この run の複製の資源と、拒まれなければ何も変えない否定の確かめの要求に限る（ADR-0702
// 決定26・27）。この driver の書き込みは版を消す段（empty-versions）だけで、対象は記録の Bucket、記録が無ければ名前が
// `<run>-` で始まる Bucket とする。出力は公開の面（run のログ）へ出るので、資源の名前・鍵 ID・ARN・run の値と、terraform と aws の出力を
// そのまま出さず、許可の文法（scripts/lib/publicdiag）の行と固定の文だけを出す（ADR-0602 決定13）。project だけは、
// 検証の入口が受け取る値として複製の project を出す。終了コードは、0 が期待どおり、1 が期待と違う（余剰・欠け・拒まれる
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
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	residentPattern = regexp.MustCompile(`^[a-z0-9]+$`)

	errUsage = xerrors.New("使い方: replica-test project|apply|present|drift|destroy|empty-versions|residue|leftovers|postcheck|leftovers-report|verdict|declarations ...（入口ごとの flag は package の概要）")
)

// roleFlag は、入口の flag のうち、要るかを宣言の fixture_vars が決めるもの。
const roleFlag = "role-arn"

// modeFlags は、入口ごとに要る flag。ここに無い flag を渡した起動は errUsage にする。roleFlag だけは、欠けを parseArgs が
// 受け、宣言を読んだ後に run が見る。
var modeFlags = map[string][]string{
	"project":          {"decl", "work", "run-id", "run-attempt"},
	"apply":            {"decl", "region", "run", "work", "fixture", "lock", "role-arn"},
	"present":          {"decl", "region", "run", "work"},
	"drift":            {"decl", "region", "run", "work", "fixture", "role-arn"},
	"destroy":          {"decl", "region", "run", "work", "fixture", "role-arn", "expect"},
	"empty-versions":   {"decl", "region", "run", "work"},
	"residue":          {"decl", "region", "run", "work"},
	"leftovers":        {"decl", "region", "work"},
	"postcheck":        {"decl", "region", "work"},
	"leftovers-report": {"decl", "region", "out", "resident"},
	"verdict":          {"decl", "work"},
	"declarations":     {"repo"},
}

type deps struct {
	aws       replica.AWSFunc
	terraform replica.TerraformFunc
	now       func() time.Time
	readFile  func(string) ([]byte, error)
	readDir   func(string) ([]os.DirEntry, error)
	writeFile func(string, []byte, os.FileMode) error
	mkdirAll  func(string, os.FileMode) error
	lstat     func(string) (os.FileInfo, error)
	remove    func(string) error
	getenv    func(string) string
	sleep     func(time.Duration)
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
	// emptyRole は、-role-arn を空の値で渡したこと（省略と混ぜない。後ろに別の値を重ねても残る）。
	emptyRole bool
}

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, deps{
		aws: replica.HostAWS("aws"), terraform: replica.HostTerraform("terraform"), now: time.Now,
		readFile: os.ReadFile, readDir: os.ReadDir, writeFile: os.WriteFile, mkdirAll: os.MkdirAll, lstat: os.Lstat, remove: os.Remove,
		getenv: os.Getenv, sleep: time.Sleep, ciEntries: cientry.ParseRepo,
	}))
}

// execute は、run の出力を stdout へ書き、終了コードを返します。aws の要求の失敗は、その診断の欄も出す。段の入口は、
// 引数を読めたら終了コードを作業ディレクトリへ書き、書けなければ2で終える。出力を書けなければ、段の結果も2にする。
//
// error の文は、公開の面へ出す固定の文だけにする。replica.PublicLine で -run の字面も検査し、文を伏せたときは、error が
// replica.ErrNG でも2にする。形の検査の限りは、replica.Unpublishable を見よ。
func execute(args []string, stdout io.Writer, d deps) int {
	var out bytes.Buffer

	o, err := run(args, &out, d)
	published := true

	if err != nil {
		var line string

		line, published = replica.PublicLine(err.Error(), o.run)
		fmt.Fprintln(&out, line)

		var ae *replica.AWSError
		if errors.As(err, &ae) {
			(replica.NewReport(&out)).Line("", ae.Fields)
		}
	}

	code := 0

	switch {
	case !published:
		code = 2
	case errors.Is(err, replica.ErrNG):
		code = 1
	case err != nil:
		code = 2
	}

	if _, werr := io.WriteString(stdout, out.String()); werr != nil {
		code = 2
	}

	if step := o.step(); step != "" {
		if werr := replica.WriteResult(d.files(), o.work, step, code); werr != nil {
			line, _ := replica.PublicLine(werr.Error(), o.run)
			fmt.Fprintln(stdout, line)

			code = 2
		}
	}

	return code
}

// parseArgs は、入口と flag を読みます。入口の flag は modeFlags のものに限り、どれも空でないことと形を確かめる。roleFlag を
// 空の値で1回でも渡した起動は、error にせず options.emptyRole に控える（run が、段の結果を書ける options とともに errUsage に
// する）。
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
		if name == roleFlag {
			continue
		}

		fs.StringVar(p, name, "", "")
	}

	// 値を受け取るたびに見る。解析の後の値は、最後に渡した1つしか残さない。
	fs.Func(roleFlag, "", func(v string) error {
		o.roleARN, o.emptyRole = v, o.emptyRole || v == ""

		return nil
	})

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

	// 空の値を1回でも受けた roleFlag は、最後の値に依らず、run が使い方の誤りにする。段の結果を書ける options を返すため、
	// 最後の値の有無と形を、ここでは見ない。
	if o.emptyRole {
		o.roleARN = ""
	}

	for name, p := range values {
		listed := slices.Contains(required, name)
		if name == roleFlag && (o.emptyRole || (listed && *p == "")) {
			continue
		}

		if (*p != "") != listed {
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
	case o.roleARN != "" && !replica.IntegrationRoleARN(o.roleARN, ""):
		return "-role-arn が path を持たない <project>-sandbox-ci-<検証の role> の ARN の形に当たりません"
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
	r    *replica.Report
	// local は、leftovers-report が報告の path を出す、所有者の端末。ほかの入口は nil。
	local io.Writer
}

func newJob(o options, decl declaration, d deps, out io.Writer) *job {
	j := &job{o: o, decl: decl, d: d, r: replica.NewReport(out).Guard(o.run)}
	if o.mode == "leftovers-report" {
		j.local = out
	}

	return j
}

// run は、入口を実行します。読めた引数の options を返し、引数を読めなければ空の options を返す。
func run(args []string, out io.Writer, d deps) (options, error) {
	o, err := parseArgs(args, d.getenv)
	if err != nil {
		return options{}, err
	}

	if o.emptyRole {
		err := xerrors.Wrap(errUsage, o.mode+" の -"+roleFlag+"（空の値は渡せません。要らなければ flag ごと省きます）")

		// 宣言が持たない段の結果は作らない（verdict が、段の名前でない結果として赤にする）。
		if decl, derr := readDeclaration(d.readFile, o.decl); derr == nil && undeclared(decl, o) {
			return options{}, err
		}

		return o, err
	}

	if o.mode == "verdict" {
		decl, err := readDeclaration(d.readFile, o.decl)
		if err != nil {
			emit(out, err.Error())

			return o, verdictWithoutDeclaration(d, o.work, out)
		}

		return o, verdict(d, o.work, decl.Steps(), out)
	}

	if o.mode == "declarations" {
		j := newJob(o, declaration{}, d, out)

		return o, j.r.Conclude(j.declarations())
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

		if err := replica.ResetResults(d.files(), o.work, decl.Steps()); err != nil {
			return o, err
		}

		fmt.Fprintln(out, name)

		return o, nil
	}

	if o.mode == "leftovers-report" && d.getenv("AWS_PROFILE") == "" {
		return o, xerrors.Wrap(replica.ErrPrecondition, "AWS_PROFILE が無いので、aws を起動しません（make の PROFILE= で渡す）")
	}

	// 掃除の job の照合は正の対照を持たない。消す種類を宣言しない usecase は掃除の入口を持たず（declarations の検査）、直に
	// 起動されても列挙しない。
	if (o.mode == "leftovers" || o.mode == "postcheck") && !decl.Deletes() {
		return o, xerrors.Wrap(replica.ErrPrecondition, "消す種類を宣言しない usecase は、掃除の照合を持ちません")
	}

	if scan, ok := map[string]func(*job) error{
		"leftovers": (*job).leftovers, "postcheck": (*job).postcheck, "leftovers-report": (*job).leftoversReport,
	}[o.mode]; ok {
		j := newJob(o, decl, d, out)

		return o, j.r.Conclude(scan(j))
	}

	if !decl.RunPattern().MatchString(o.run) {
		return o, xerrors.Wrap(errUsage, "-run が宣言の接頭辞の複製の名前の形に当たりません")
	}

	if undeclared(decl, o) {
		// verdict はこの段を期待しないので、結果を書くと「段の名前でない結果」になる。
		o.skipped = true

		fmt.Fprintln(out, "⚠️ 宣言がこの段を持たないので、何も起動しない")

		return o, nil
	}

	if roleMismatch(decl, o) {
		return o, xerrors.Wrap(errUsage, "-role-arn が、宣言の usecase の検証の role の ARN でない")
	}

	if roleMissing(decl, o) {
		return o, xerrors.Wrap(errUsage, o.mode+" の -"+roleFlag+"（宣言の fixture_vars の値を、検証の role の ARN から組みます）")
	}

	j := newJob(o, decl, d, out)

	modes := map[string]func() error{
		"apply": j.apply, "present": j.present, "drift": j.drift, "destroy": j.destroy, "empty-versions": j.emptyVersions, "residue": j.residue,
	}

	return o, j.r.Conclude(modes[o.mode]())
}

// undeclared は、入口 o の段を、宣言 d が持たないか（宣言の destroy が clean だけのときの、版を消す2つの段）を返します。
func undeclared(d declaration, o options) bool {
	if o.mode == "empty-versions" || (o.mode == "destroy" && o.expect == expectNotEmpty) {
		return !d.DestroysVersions()
	}

	return false
}

// roleMismatch は、入口 o の -role-arn が、宣言 d の usecase の検証の role（登録簿が割り当てる role）の ARN でないかを返します。
// -role-arn を渡さない入口は false。
func roleMismatch(d declaration, o options) bool {
	return o.roleARN != "" && !replica.IntegrationRoleARN(o.roleARN, d.Usecase)
}

// roleMissing は、入口 o が fixture へ -var を渡す入口で、宣言 d の fixture_vars が検証の role の ARN から組む値を要るのに、
// -role-arn が無いかを返します。
func roleMissing(d declaration, o options) bool {
	return slices.Contains(modeFlags[o.mode], roleFlag) && len(d.FixtureVars) > 0 && o.roleARN == ""
}

func (d deps) files() replica.Files {
	return replica.Files{MkdirAll: d.mkdirAll, WriteFile: d.writeFile}
}
