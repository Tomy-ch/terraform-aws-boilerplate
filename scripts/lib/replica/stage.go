package replica

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/cientry"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/tfexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	residentPattern = regexp.MustCompile(`^[a-z0-9]+$`)

	// integrationRolePattern は、検証の role の、path を持たない ARN（`<project>-sandbox-ci-<role>`）の形。
	integrationRolePattern = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[a-z0-9]+-sandbox-ci-([a-z]+(?:-[a-z]+)*)$`)

	// ErrUsage は、引数が、段の入口の形に当たらないことを表します。
	ErrUsage = xerrors.New("使い方: <道具> <段> -decl <宣言> -run <複製の project> -work <作業> [段ごとの flag]")
	// ErrNoChecks は、段が確かめ（OK か Fail）を1つも出さずに終えたことを表します。
	ErrNoChecks = xerrors.New("❌ 段が、確かめを1つも出さずに終えました")
)

// IntegrationRoleARN は、arn が、usecase の検証の role（ADR-0602 決定13。登録簿 lib/cientry の検証の入口が usecase に割り当てる
// role で、account-baseline の Config は専用の role。deployment-identity/ADR-0201 決定25）の、path を持たない ARN の形かを返します。
// 検証の driver と検証の入口が、fixture へ渡す前と段を起動する前に、同じ形で確かめる。usecase が空なら、検証の入口が割り当てる
// どれかの role に当たるかを返す（宣言を読む前の形の確かめ）。
func IntegrationRoleARN(arn, usecase string) bool {
	test, ok := cientry.Lookup(cientry.Test)
	m := integrationRolePattern.FindStringSubmatch(arn)

	switch {
	case !ok || m == nil:
		return false
	case usecase == "":
		return slices.Contains(test.Roles(), m[1])
	}

	return m[1] == test.UsecaseRoleFor(usecase)
}

// stepFlags は、段が足せる flag（共通の -decl・-run・-work のほか）。Step.Flags はこの中だけを書ける。
var stepFlags = []string{"region", "resident", "fixture"}

// Tool は、1つの段が起動する道具。
type Tool string

// Step.Tool に書ける値。
const (
	ToolTerraform Tool = "terraform"
	ToolAWS       Tool = "aws"
)

// only は、env の、t でない道具の口を、何も起動せずに ErrPrecondition を返すものに差し替えて返します。t が2つの値の
// どちらでもなければ、両方の口を塞ぐ。塞いだ口が呼ばれたら、breached を true にする。
func (t Tool) only(env Env, breached *atomic.Bool) Env {
	if t != ToolAWS {
		env.AWS = func(...string) ([]byte, error) {
			breached.Store(true)

			return nil, xerrors.Wrap(ErrPrecondition, "この段の道具は aws でない")
		}
	}

	if t != ToolTerraform {
		env.Terraform = func(string, string, ...string) ([]byte, int, error) {
			breached.Store(true)

			return nil, 0, xerrors.Wrap(ErrPrecondition, "この段の道具は terraform でない")
		}
	}

	return env
}

// Step は、usecase の検証の中身（probe）の1つの段。Flags は、共通の -decl・-run・-work に足す flag の名前（stepFlags の
// 中だけ）。ここに無い flag を渡した起動は ErrUsage にする。Tool は、段が起動する道具で、1つの段は terraform か
// aws のどちらか一方だけを起動する（ADR-0702 決定24）。Run が受ける Stage の Env は、他方の口が塞がっている。
//
// Run が返す error の文と、Report に渡す文は、公開の面へ出す固定の文だけにし、外から来た応答や識別子を入れない（ADR-0602 決定13）。
type Step struct {
	// When は、段が宣言のどの一覧に在るか（WhenPre・WhenProbe・WhenPost）。段を起動する入口と段の枠は、名前だけでなく区分も
	// 宣言と照らす（作る前の確かめの段を、apply の後の一覧へ移した宣言を受けない）。
	When  string
	Flags []string
	// Fixture は、段が -fixture に受ける構成の directory の名前（usecases/<usecase>/tests/integration/ の下）。Flags が fixture を
	// 持つ段だけが書く。段を起動する入口は、この名前から -fixture の値を組む。
	Fixture string
	Tool    Tool
	Run     func(*Stage) error
}

// Args は、段の入口の引数。段が宣言しない flag は空文字。
type Args struct {
	Step     string
	Decl     string
	Run      string
	Work     string
	Region   string
	Resident string
	Fixture  string
}

// Env は、段が外へ出る口。
type Env struct {
	AWS       AWSFunc
	Terraform TerraformFunc
	ReadFile  func(string) ([]byte, error)
	WriteFile func(string, []byte, os.FileMode) error
	MkdirAll  func(string, os.FileMode) error
	Stdout    io.Writer
}

// HostEnv は、aws と terraform を PATH から起動し、実物の file を読み書きする Env を返します。資格情報の環境変数を
// 外すのは呼び出し元（make）が持つ（ADR-0702 決定26）。
func HostEnv() Env {
	return Env{
		AWS: HostAWS("aws"), Terraform: HostTerraform("terraform"),
		ReadFile: os.ReadFile, WriteFile: os.WriteFile, MkdirAll: os.MkdirAll, Stdout: os.Stdout,
	}
}

// Stage は、起動した1つの段が使うもの。
type Stage struct {
	Args   Args
	Decl   Declaration
	Env    Env
	Report *Report
}

// Record は、apply の記録を読みます。記録が無ければ ErrPrecondition にし、-region があれば記録の region と比べる。
func (s *Stage) Record() (Record, error) {
	rec, found, err := ReadRecord(s.Env.ReadFile, s.Args.Work, s.Args.Run, s.Decl)
	if err != nil {
		return Record{}, err
	}

	if !found {
		return Record{}, xerrors.Wrap(ErrPrecondition, "apply の記録が無い")
	}

	if s.Args.Region != "" && rec.Region != s.Args.Region {
		return Record{}, xerrors.Wrap(ErrRecord, "記録の region が -region と違う")
	}

	return rec, nil
}

// Terraform は、terraform を dir で、TF_DATA_DIR を作業ディレクトリの下の data にして起動します（Terraform を見よ）。
func (s *Stage) Terraform(dir, data string, stream bool, args ...string) ([]byte, error) {
	return Terraform(s.Env.Terraform, s.Report, s.Args.Work, dir, data, stream, args...)
}

// managedFlags は、Stage.FixtureTerraform が、呼び手の args に受けない flag。state の置き場と fixture の入力は、opts が決める。
var managedFlags = []string{"-state", "-state-out", "-backup", "-var", "-var-file"}

func flagName(arg string) string {
	name, _, _ := strings.Cut(arg, "=")
	if strings.HasPrefix(name, "--") {
		name = name[1:]
	}

	return name
}

func managedFlag(arg string) bool {
	return slices.Contains(managedFlags, flagName(arg))
}

// apply が受ける flag。保存した plan を当てる apply に要るものだけで、plan を作り直す flag（-target・-replace・-destroy・
// -refresh-only ほか）と -auto-approve は、どの書き方でも受けない。
var (
	// bareApplyFlags は、値を取らない flag。
	bareApplyFlags = []string{"-json", "-no-color", "-compact-warnings"}
	// valuedApplyFlags は、`-名前=値` の形で受ける flag。
	valuedApplyFlags = []string{"-input", "-lock", "-lock-timeout", "-parallelism"}
)

// savedPlanApply は、apply の引数 args（サブコマンドの後ろ）が、保存した plan を当てる形かを返します。最後の引数は、空でなく
// `-` で始まらない1語（plan の path）。その前はどれも flag で、bareApplyFlags の flag か、valuedApplyFlags の flag の
// `-名前=値` の形に限る。値を別の語で渡す flag は、その値を plan の path と見分けられないので受けない。
func savedPlanApply(args []string) bool {
	if len(args) == 0 {
		return false
	}

	if path := args[len(args)-1]; path == "" || strings.HasPrefix(path, "-") {
		return false
	}

	for _, a := range args[:len(args)-1] {
		name := flagName(a)

		if strings.Contains(a, "=") {
			if !slices.Contains(valuedApplyFlags, name) {
				return false
			}

			continue
		}

		if !slices.Contains(bareApplyFlags, name) {
			return false
		}
	}

	return true
}

// hasManagedFlag は、args のどれかが managedFlags の flag かを返します。flag の値の位置かは見ない（terraform の引数の文法を
// 写さない）ので、`-` で始まる値は `-flag=値` の形で渡す。
func hasManagedFlag(args []string) bool {
	return slices.ContainsFunc(args, managedFlag)
}

// fixtureSubcommands は、Stage.FixtureTerraform が起動する terraform のサブコマンド。
var fixtureSubcommands = []string{"plan", "show", "apply"}

// FixtureOpts は、Stage.FixtureTerraform が、サブコマンドの直後に足す引数の指定。
type FixtureOpts struct {
	// State は、`-state=<作業ディレクトリ>/<FixtureState>` を足す。
	State bool
	// Vars は、driver が fixture へ渡すのと同じ `-var` を足す。
	Vars bool
}

// FixtureTerraform は、検証の fixture（段の -fixture）で、driver の apply と同じ TF_DATA_DIR（作業ディレクトリの下の
// FixtureData）で terraform を起動し、stdout と終了コードを返します。args の最初はサブコマンドで、opts の引数をその直後に足す。
//
// 0 でない終了を error にしない（`plan -detailed-exitcode` の 2 は呼び手が読む）。error を返すのは、起動できなかったときと、
// 前提が無く何も起動しなかったとき（ErrPrecondition）だけ。前提は、段が -fixture を宣言していること、args の最初が
// fixtureSubcommands のサブコマンドであること、args のどれも `-chdir` で始まらず、managedFlags の flag でもないこと（opts に
// 依らない）、opts.Vars なら宣言の fixture_vars が
// 空であること（その値は検証の role の ARN から組み、段は ARN を持たない）、apply なら保存した plan を当てる形であること
// （savedPlanApply。最後の引数が plan の path で、その前は値を取らない flag か `-名前=値` だけ。`-auto-approve` は無い）。
// 出力は公開の面へ出さない。出す行は、呼び手が TFErrors・DiagFields・ExitFields で組む。
//
// `-state` は保存した plan に入らないので、plan を保存する起動と、その plan の apply の両方に State が要る。`show` は
// `-state` を受けない。
func (s *Stage) FixtureTerraform(opts FixtureOpts, args ...string) ([]byte, int, error) {
	switch {
	case s.Args.Fixture == "":
		return nil, 0, xerrors.Wrap(ErrPrecondition, "段が -fixture を宣言していない")
	case len(args) == 0:
		return nil, 0, xerrors.Wrap(ErrPrecondition, "terraform のサブコマンドが無い")
	case !slices.Contains(fixtureSubcommands, args[0]):
		return nil, 0, xerrors.Wrap(ErrPrecondition, "terraform のサブコマンドが plan・show・apply のどれでもない")
	case slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-chdir") }):
		return nil, 0, xerrors.Wrap(ErrPrecondition, "-chdir は渡せない（terraform は段の -fixture で起動する）")
	case hasManagedFlag(args):
		return nil, 0, xerrors.Wrap(ErrPrecondition, "state と入力の flag は渡せない（opts が決める）")
	case opts.Vars && len(s.Decl.FixtureVars) > 0:
		return nil, 0, xerrors.Wrap(ErrPrecondition, "宣言の fixture_vars の値を、段は組めない")
	case args[0] == "apply" && !savedPlanApply(args[1:]):
		return nil, 0, xerrors.Wrap(ErrPrecondition, "apply は、flag の後ろに保存した plan の path を1つだけ渡し、-auto-approve と、値を別の語で渡す flag を渡さない")
	}

	var extra []string

	if opts.State {
		extra = append(extra, "-state="+filepath.Join(s.Args.Work, FixtureState))
	}

	if opts.Vars {
		extra = append(extra, "-var=project="+s.Args.Run)
	}

	return s.Env.Terraform(s.Args.Fixture, tfexec.DataDir(s.Args.Work, FixtureData), slices.Concat(args[:1], extra, args[1:])...)
}

// Main は、argv の段を1つ実行し、終了コード（0 合う・1 合わない・2 判定できない）を返します。
//
// 引数を読み、宣言を読み、steps の段の集合が宣言の probes とちょうど同じこと、-run が宣言の複製の project の形に当たること、
// -resident が複製の接頭辞で始まらないことを確かめてから、段の Run を呼ぶ。段が塞いだ道具の口（Tool.only）を1回でも呼べば、
// Run の戻り値と Report に依らず 2 にする。Run が nil を返しても、Report が Fail を
// 出していれば 1、確かめを1つも出していなければ 2 にする。出力を env.Stdout へ書き、-work を読めたら、終了コードを作業
// ディレクトリの results/<段> へ書く。書けなければ 2。steps に在って宣言の probes に無い段も、結果に 2 を書く（verdict が、
// 段の名前でない結果として赤にする）。steps に無い段と、形に当たらない登録は、結果を書かずに 2 で終える（検証の入口
// scripts/replica-run は、段の登録（ListCommand）と宣言の一致を確かめてから段を起動する）。ListCommand は段ではなく、登録を
// JSON で出す目的（listSteps）。
//
// error の文は、-run の字面も含めて PublicLine で検査する。文を伏せたときは、error が ErrNG でも 2 にする。Report が行を伏せた段も 2。
// Run が返す文の条件は、Step を見よ。
func Main(tool string, steps map[string]Step, argv []string, env Env) int {
	if len(argv) > 0 && argv[0] == ListCommand {
		return listSteps(tool, steps, argv[1:], env.Stdout)
	}

	var out bytes.Buffer

	args, err := run(tool, steps, argv, env, &out)
	published := true

	if err != nil {
		var line string

		line, published = PublicLine(err.Error(), args.Run)
		fmt.Fprintln(&out, line)

		var ae *AWSError
		if errors.As(err, &ae) {
			NewReport(&out).Line("", ae.Fields)
		}
	}

	code := 0

	switch {
	case !published:
		code = 2
	case errors.Is(err, ErrNG):
		code = 1
	case err != nil:
		code = 2
	}

	if _, werr := io.WriteString(env.Stdout, out.String()); werr != nil {
		code = 2
	}

	if args.Step != "" && args.Work != "" {
		if werr := WriteResult(Files{MkdirAll: env.MkdirAll, WriteFile: env.WriteFile}, args.Work, args.Step, code); werr != nil {
			line, _ := PublicLine(werr.Error(), args.Run)
			fmt.Fprintln(env.Stdout, line)

			code = 2
		}
	}

	return code
}

// run は、段を実行します。読めた引数を返し、引数を読めなければ空の Args を返す。
func run(tool string, steps map[string]Step, argv []string, env Env, out io.Writer) (Args, error) {
	args, step, err := parseArgs(tool, steps, argv)
	if err != nil {
		return Args{}, err
	}

	decl, err := ReadDeclaration(env.ReadFile, args.Decl)
	if err != nil {
		return args, err
	}

	if !decl.MatchesSteps(specs(steps)) {
		return args, xerrors.Wrap(ErrDeclaration, "宣言の pre_probes・probes・post_probes が、"+tool+" の持つ段と違います")
	}

	if !decl.RunPattern().MatchString(args.Run) {
		return args, xerrors.Wrap(ErrUsage, "-run が宣言の接頭辞の複製の名前の形に当たりません")
	}

	if strings.HasPrefix(args.Resident, decl.NamePrefix) {
		return args, xerrors.Wrap(ErrUsage, "-resident が複製の接頭辞で始まります")
	}

	var breached atomic.Bool

	s := &Stage{Args: args, Decl: decl, Env: step.Tool.only(env, &breached), Report: NewReport(out).Guard(args.Run)}

	err = step.Run(s)

	if breached.Load() {
		return args, xerrors.Wrap(ErrPrecondition, "段が、塞いだ道具の口を呼びました")
	}

	if err := s.Report.Conclude(err); err != nil {
		return args, err
	}

	if s.Report.Checks() == 0 {
		return args, ErrNoChecks
	}

	return args, nil
}

// parseArgs は、段と flag を読みます。flag は共通の3つと、段の Flags のものに限り、どれも空でないことと形を確かめる。段の登録が
// 形に当たらなければ（registered）、どの段も読まない。
func parseArgs(tool string, steps map[string]Step, argv []string) (Args, Step, error) {
	if !registered(steps) {
		return Args{}, Step{}, xerrors.Wrap(ErrUsage, tool+" の段の登録が、段の名前か flag か道具の形に当たりません")
	}

	if len(argv) == 0 {
		return Args{}, Step{}, ErrUsage
	}

	step, ok := steps[argv[0]]
	if !ok {
		return Args{}, Step{}, xerrors.Wrap(ErrUsage, tool+" は、この段を持ちません")
	}

	fs := flag.NewFlagSet(tool, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	a := Args{Step: argv[0]}
	values := map[string]*string{
		"decl": &a.Decl, "run": &a.Run, "work": &a.Work, "region": &a.Region, "resident": &a.Resident, "fixture": &a.Fixture,
	}

	for name, p := range values {
		fs.StringVar(p, name, "", "")
	}

	if err := fs.Parse(argv[1:]); err != nil || fs.NArg() > 0 {
		return Args{}, Step{}, ErrUsage
	}

	for _, name := range slices.Sorted(maps.Keys(values)) {
		required := !slices.Contains(stepFlags, name) || slices.Contains(step.Flags, name)
		if (*values[name] != "") != required {
			return Args{}, Step{}, xerrors.Wrap(ErrUsage, a.Step+" の -"+name)
		}
	}

	if reason := a.invalid(); reason != "" {
		return Args{}, Step{}, xerrors.Wrap(ErrUsage, reason)
	}

	return a, step, nil
}

// registered は、binary の段の登録が形に当たるかを返します。どの段も Run を持ち、Tool は ToolTerraform か ToolAWS で、名前と
// Flags と Fixture は StepSpec.invalid に当たらない（名前は結果の file の名前に使う）。
func registered(steps map[string]Step) bool {
	for name, s := range steps {
		if s.Run == nil || (s.Tool != ToolTerraform && s.Tool != ToolAWS) {
			return false
		}

		if (StepSpec{Name: name, When: s.When, Flags: s.Flags, Fixture: s.Fixture}).invalid() != "" {
			return false
		}
	}

	return true
}

// invalid は、渡された flag の値が形に当たらない理由を返します。当たれば空文字を返す。
func (a Args) invalid() string {
	switch {
	case a.Region != "" && !publicdiag.IsRegion(a.Region):
		return "-region がリージョンの名前の形に当たりません"
	case !filepath.IsAbs(a.Work), a.Fixture != "" && !filepath.IsAbs(a.Fixture):
		return "-work と -fixture は絶対パスにします（terraform は相対の TF_DATA_DIR と state を fixture から解く）"
	case a.Resident != "" && !residentPattern.MatchString(a.Resident):
		return "-resident が常駐の project の形に当たりません"
	}

	return ""
}
