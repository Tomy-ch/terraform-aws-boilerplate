// Package main は、実環境テスト（ADR-0401 決定14・16）の検証の入口の段の順を持つ。検証の driver（scripts/replica-test）と
// usecase の検証の中身（scripts/replica-probe-<usecase>）を、宣言（Declaration.Steps）の段の順に、子として1つずつ起動する。
// 自分では aws も terraform も起動しない（ADR-0702 決定24。道具を起動するのは子の目的ごとの binary）。
//
//	replica-run -usecase <usecase> -work <作業> -bin <binary の置き場> -region <region> -resident <常駐の project> -profile <profile>
//
// 宣言は `scripts/replica-test/expected/<usecase>.json`（起動した directory からの相対）で、その usecase が -usecase と同じでなければ
// 段を起動しない。起動の前に、引数の形、宣言、profile から組む検証の role の ARN と -resident の形（子と同じ規則）、2つの binary、検証の中身の段の登録（`replica-probe-<usecase> steps`）が宣言の probes と
// pre_probes・probes・post_probes の和とちょうど同じこと、段が受ける fixture の directory、環境の CI_ACCOUNT_ID を確かめ、どれかが
// 当たらなければ段を1つも起動せずに 2 で終える。次に `replica-test project` で複製の project を受け取り、失敗すれば後を起動せずに
// 2 で終える。作る前の段（pre_probes）のどれかが 0 で終わらないか起動できなければ、apply から後を起動しない（何も作らずに止まる）。
// apply から後は、どの段が失敗しても、後片付け（destroy・residue）を含む残りの段を順に起動し、最後に `replica-test verdict` の
// 終了コードで終える。段を起動できなかったときは、verdict が 0 か 1 でも 2 にする。
//
// 段の引数は、閉じた集合から組む: 共通の -decl・-run・-work、driver の段の -region・-fixture（usecase の検証の fixture
// `usecases/<usecase>/tests/integration/replica`）・-lock（`usecases/<usecase>/reference/.terraform.lock.hcl`）・-role-arn
// （`arn:aws:iam::<CI_ACCOUNT_ID>:role/<profile>`）、検証の中身の段には、段の登録（replica.Step.Flags）が持つ flag だけを
// -region・-resident・-fixture（`usecases/<usecase>/tests/integration/<replica.Step.Fixture>`）の値で。path は起動した
// directory（リポジトリの根）から絶対にし、-bin も絶対にする。公開の面（CI のログ）へ出す行は replica.PublicLine に通す。子の環境は、親の環境から awsenv.Unset の変数を外し、AWS_PROFILE と
// AWS_EC2_METADATA_DISABLED=true を足したもの（ADR-0702 決定26）。
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/awsenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	driver      = "replica-test"
	probePrefix = "replica-probe-"
	accountEnv  = "CI_ACCOUNT_ID"
	declDir     = "scripts/replica-test/expected"
)

var (
	residentPattern = regexp.MustCompile(`^[a-z0-9]+$`)
	profilePattern  = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	accountPattern  = regexp.MustCompile(`^[0-9]{12}$`)

	errUsage   = xerrors.New("使い方: replica-run -usecase <usecase> -work <作業> -bin <binary の置き場> -region <region> -resident <常駐の project> -profile <profile>")
	errPrecond = xerrors.New("❌ 検証の段を起動する前提が無いので、段を1つも起動しません")
	errProject = xerrors.New("❌ 複製の project を受け取れないので、後の段を起動しません")
	errLaunch  = xerrors.New("❌ 段を起動できませんでした")
)

// child は、起動する1つの子。capture のときは stdout を返し、そうでなければ親の stdout へ流す。
type child struct {
	path    string
	args    []string
	env     []string
	capture bool
}

type deps struct {
	environ  []string
	getwd    func() (string, error)
	readFile func(string) ([]byte, error)
	stat     func(string) (fs.FileInfo, error)
	// exec は、子を起動し、終了コードを返す。起動できないか、シグナルで終わったときは error を返す。
	exec   func(child) ([]byte, int, error)
	stdout io.Writer
}

type options struct {
	usecase  string
	decl     string
	work     string
	bin      string
	region   string
	resident string
	profile  string
}

type plan struct {
	o       options
	decl    replica.Declaration
	env     []string
	root    string
	roleARN string
	specs   map[string]replica.StepSpec
}

func main() {
	d := deps{
		environ: os.Environ(), getwd: os.Getwd, readFile: os.ReadFile, stat: os.Stat, exec: hostExec, stdout: os.Stdout,
	}

	os.Exit(run(os.Args[1:], d))
}

// stderr は親の stderr へ流す。
func hostExec(c child) ([]byte, int, error) {
	cmd := exec.CommandContext(context.Background(), c.path, c.args...) //nolint:gosec // path は -bin の下の決まった名前の binary、引数は閉じた集合から組む。
	cmd.Env = c.env
	cmd.Stderr = os.Stderr

	var out bytes.Buffer

	if c.capture {
		cmd.Stdout = &out
	} else {
		cmd.Stdout = os.Stdout
	}

	err := cmd.Run()
	if err == nil {
		return out.Bytes(), 0, nil
	}

	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		return out.Bytes(), exit.ExitCode(), nil
	}

	return nil, 0, xerrors.Wrap(errLaunch, filepath.Base(c.path))
}

func run(argv []string, d deps) int {
	p, err := prepare(argv, d)
	if err != nil {
		publish(d.stdout, err, "")

		return 2
	}

	runName, err := p.project(d)
	if err != nil {
		publish(d.stdout, err, "")

		return 2
	}

	launched := true

	for i, step := range p.decl.Steps() {
		path, args := p.stepArgs(step, runName)

		_, code, err := d.exec(child{path: path, args: args, env: p.env})
		if err != nil {
			publish(d.stdout, xerrors.Wrap(errLaunch, step), runName)

			launched = false
		}

		// 作る前の確かめが通らなければ、何も作らない。verdict は、起動しなかった段の結果の欠けを赤にする。
		if i < len(p.decl.PreProbes) && (err != nil || code != 0) {
			fmt.Fprintln(d.stdout, "❌ 作る前の確かめ（"+step+"）が通らないので、apply から後の段を起動しません")

			break
		}
	}

	_, code, err := d.exec(child{path: p.binary(driver), args: []string{"verdict", "-decl", p.o.decl, "-work", p.o.work}, env: p.env})
	if err != nil {
		publish(d.stdout, xerrors.Wrap(errLaunch, "verdict"), runName)

		return 2
	}

	if !launched {
		return 2
	}

	return code
}

// publish は、err の文を、公開の面へ出せる形（replica.PublicLine。run は複製の project で、まだ無ければ空文字）で w へ書きます。
//
// 伏せたときは、続けて、err が当たる入口の固定の文（どの種類の失敗か）を出す。
func publish(w io.Writer, err error, run string) {
	line, ok := replica.PublicLine(err.Error(), run)
	fmt.Fprintln(w, line)

	if ok {
		return
	}

	for _, base := range []error{errUsage, errPrecond, errProject, errLaunch} {
		if errors.Is(err, base) {
			fmt.Fprintln(w, base.Error())

			return
		}
	}
}

// prepare は、引数と、段を起動する前提を確かめます。当たらなければ errUsage か errPrecond（どちらも段を起動しない）。
func prepare(argv []string, d deps) (plan, error) {
	o, err := parseArgs(argv)
	if err != nil {
		return plan{}, err
	}

	p := plan{o: o, env: childEnv(d.environ, o.profile)}

	account := lookup(d.environ, accountEnv)
	if !accountPattern.MatchString(account) {
		return plan{}, xerrors.Wrap(errPrecond, "環境の "+accountEnv+" がアカウントの ID の形でない")
	}

	p.roleARN = "arn:aws:iam::" + account + ":role/" + o.profile

	p.root, err = d.getwd()
	if err != nil || !filepath.IsAbs(p.root) {
		return plan{}, xerrors.Wrap(errPrecond, "起動した directory を読めない")
	}

	if !filepath.IsAbs(p.o.bin) {
		p.o.bin = filepath.Join(p.root, p.o.bin)
	}

	p.decl, err = replica.ReadDeclaration(d.readFile, o.decl)
	if err != nil {
		return plan{}, xerrors.Wrap(errPrecond, "宣言を読めない")
	}

	if p.decl.Usecase != o.usecase {
		return plan{}, xerrors.Wrap(errPrecond, "宣言の usecase が -usecase と違う")
	}

	if !replica.IntegrationRoleARN(p.roleARN, p.decl.Usecase) {
		return plan{}, xerrors.Wrap(errPrecond, "-profile から組む role の ARN が、検証の role の形でない")
	}

	if strings.HasPrefix(o.resident, p.decl.NamePrefix) {
		return plan{}, xerrors.Wrap(errPrecond, "-resident が複製の接頭辞で始まる")
	}

	for _, name := range []string{driver, probePrefix + p.decl.Usecase} {
		if info, err := d.stat(p.binary(name)); err != nil || !info.Mode().IsRegular() {
			return plan{}, xerrors.Wrap(errPrecond, "-bin に "+name+" が無い")
		}
	}

	if err := p.loadSpecs(d); err != nil {
		return plan{}, err
	}

	for _, dir := range p.fixtureDirs() {
		if info, err := d.stat(dir); err != nil || !info.IsDir() {
			return plan{}, xerrors.Wrap(errPrecond, "fixture の directory が無い: "+filepath.Base(dir))
		}
	}

	return p, nil
}

// parseArgs は、入口の flag を読みます。どれも欠かせず、形を確かめる。
func parseArgs(argv []string) (options, error) {
	var o options

	fs := flag.NewFlagSet("replica-run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	values := map[string]*string{
		"usecase": &o.usecase, "work": &o.work, "bin": &o.bin, "region": &o.region, "resident": &o.resident, "profile": &o.profile,
	}
	for name, p := range values {
		fs.StringVar(p, name, "", "")
	}

	if err := fs.Parse(argv); err != nil || fs.NArg() > 0 {
		return options{}, errUsage
	}

	for _, name := range slices.Sorted(maps.Keys(values)) {
		if *values[name] == "" {
			return options{}, xerrors.Wrap(errUsage, "-"+name+" が無い")
		}
	}

	switch {
	case !replica.ValidUsecase(o.usecase):
		return options{}, xerrors.Wrap(errUsage, "-usecase が usecase の名前の形でない")
	case !filepath.IsAbs(o.work):
		return options{}, xerrors.Wrap(errUsage, "-work は絶対パスにする")
	case !publicdiag.IsRegion(o.region):
		return options{}, xerrors.Wrap(errUsage, "-region がリージョンの名前の形でない")
	case !residentPattern.MatchString(o.resident):
		return options{}, xerrors.Wrap(errUsage, "-resident が常駐の project の形でない")
	case !profilePattern.MatchString(o.profile):
		return options{}, xerrors.Wrap(errUsage, "-profile が profile の名前の形でない")
	}

	o.decl = declDir + "/" + o.usecase + ".json"

	return o, nil
}

// childEnv は、子の環境を返します。親の環境から awsenv.Unset の変数を外し、profile と、IMDS を使わない指定を足す。
func childEnv(environ []string, profile string) []string {
	return append(awsenv.Without(environ), "AWS_PROFILE="+profile, "AWS_EC2_METADATA_DISABLED=true")
}

// lookup は、`名前=値` の並び environ の、name の値を返します。無ければ空文字。
func lookup(environ []string, name string) string {
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			return v
		}
	}

	return ""
}

func (p plan) binary(name string) string {
	return filepath.Join(p.o.bin, name)
}

// integration は、usecase の検証の fixture の置き場の下の directory name の絶対パスを返します。
func (p plan) integration(name string) string {
	return filepath.Join(p.root, "usecases", p.decl.Usecase, "tests", "integration", name)
}

// loadSpecs は、検証の中身の段の登録を読み、宣言の pre_probes・probes・post_probes とちょうど同じ集合かを確かめます。
func (p *plan) loadSpecs(d deps) error {
	name := probePrefix + p.decl.Usecase

	raw, code, err := d.exec(child{path: p.binary(name), args: []string{replica.ListCommand}, env: p.env, capture: true})
	if err != nil || code != 0 {
		return xerrors.Wrap(errPrecond, name+" が段の登録を出さない")
	}

	specs, err := replica.ParseSteps(raw)
	if err != nil {
		return xerrors.Wrap(errPrecond, name+" の段の登録を読めない")
	}

	p.specs = map[string]replica.StepSpec{}
	for _, s := range specs {
		p.specs[s.Name] = s
	}

	if !slices.Equal(slices.Sorted(maps.Keys(p.specs)), slices.Sorted(slices.Values(p.decl.ProbeSteps()))) {
		return xerrors.Wrap(errPrecond, name+" の段の登録が、宣言の pre_probes・probes・post_probes と違う")
	}

	return nil
}

// fixtureDirs は、段が使う fixture の directory（driver の fixture と、検証の中身の段の fixture）を、重なりなく返します。
func (p plan) fixtureDirs() []string {
	dirs := []string{p.integration(replica.ReplicaFixture)}

	for _, s := range p.specs {
		if s.Fixture != "" {
			dirs = append(dirs, p.integration(s.Fixture))
		}
	}

	slices.Sort(dirs)

	return slices.Compact(dirs)
}

// project は、複製の project を受け取ります。出力が1行で、宣言の複製の project の形に当たらなければ errProject。
func (p plan) project(d deps) (string, error) {
	raw, code, err := d.exec(child{
		path: p.binary(driver), args: []string{"project", "-decl", p.o.decl, "-work", p.o.work}, env: p.env, capture: true,
	})
	if err != nil || code != 0 {
		return "", errProject
	}

	name := strings.TrimSuffix(string(raw), "\n")
	if !p.decl.RunPattern().MatchString(name) {
		return "", errProject
	}

	return name, nil
}

func (p plan) stepArgs(step, runName string) (string, []string) {
	common := []string{"-decl", p.o.decl, "-run", runName, "-work", p.o.work}
	region := []string{"-region", p.o.region}
	fixture := []string{"-fixture", p.integration(replica.ReplicaFixture)}
	role := []string{"-role-arn", p.roleARN}

	switch step {
	case replica.StepApply:
		lock := filepath.Join(p.root, "usecases", p.decl.Usecase, "reference", ".terraform.lock.hcl")

		return p.binary(driver), slices.Concat([]string{"apply"}, common, region, fixture, []string{"-lock", lock}, role)
	case replica.StepPresent, replica.StepEmptyVersions, replica.StepResidue:
		return p.binary(driver), slices.Concat([]string{step}, common, region)
	case replica.StepDrift:
		return p.binary(driver), slices.Concat([]string{"drift"}, common, region, fixture, role)
	case replica.StepDestroyNotEmpty:
		return p.binary(driver), slices.Concat([]string{"destroy"}, common, region, fixture, role, []string{"-expect", "not-empty"})
	case replica.StepDestroyClean:
		return p.binary(driver), slices.Concat([]string{"destroy"}, common, region, fixture, role, []string{"-expect", "clean"})
	}

	spec := p.specs[step]
	args := slices.Concat([]string{step}, common)

	for _, f := range spec.Flags {
		switch f {
		case "region":
			args = append(args, "-region", p.o.region)
		case "resident":
			args = append(args, "-resident", p.o.resident)
		case "fixture":
			args = append(args, "-fixture", p.integration(spec.Fixture))
		}
	}

	return p.binary(probePrefix + p.decl.Usecase), args
}
