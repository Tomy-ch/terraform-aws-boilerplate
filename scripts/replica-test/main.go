// Package main は、実環境テストの複製の資源を、期待残存の宣言と照らすツール（ADR-0401 決定16）。aws だけを起動して
// 読み、何も作らず、何も消さない。消すのは掃除の機構（#76）か人である。
//
//	replica-test present -decl <期待残存の宣言> -region <region> -run <複製の project>
//	replica-test residue -decl <期待残存の宣言> -region <region> -run <複製の project> -key-id <この run の鍵 ID>
//
// present は apply の後の正の対照で、この run の資源が宣言の数だけ見えることを確かめる（列挙が壊れて0件を返すとき、
// residue の「余剰0件」と区別できるようにする）。residue は destroy の後に、宣言の接頭辞の資源が残っていないこと、
// 残る鍵が期待残存（この run の鍵1本と、過去の run の削除待ちの鍵）だけであることを確かめる。出力は公開の面（run の
// ログ）へ出るので、資源の名前・鍵 ID・run の値を出さず、許可の文法（scripts/lib/publicdiag）の行と固定の文だけを出す
// （ADR-0602 決定13）。終了コードは、0 が宣言どおり、1 が余剰か期待の欠け、2 が読めない（引数の誤り、aws の失敗、
// 読めない応答と宣言を含む。aws の失敗を0件と読まない）。
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	keyIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

	errUsage = xerrors.New("使い方: replica-test present|residue -decl <宣言> -region <region> -run <複製の project> [-key-id <鍵 ID>]（-key-id は residue だけが要る）")
	errAWS   = xerrors.New("❌ aws の呼び出しが失敗しました")
	errNG    = xerrors.New("❌ 宣言と合わない資源があります")
)

// awsFunc は aws を起動し、stdout を返します。
type awsFunc func(args ...string) ([]byte, error)

type deps struct {
	aws      awsFunc
	now      func() time.Time
	readFile func(string) ([]byte, error)
}

type options struct {
	mode   string
	decl   string
	region string
	run    string
	keyID  string
}

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, deps{aws: hostAWS("aws"), now: time.Now, readFile: os.ReadFile}))
}

// execute は、run の出力を stdout へ書き、終了コードを返します。
func execute(args []string, stdout io.Writer, d deps) int {
	var out bytes.Buffer

	err := run(args, &out, d)
	if err != nil {
		fmt.Fprintln(&out, err)
	}

	code := 0

	switch {
	case errors.Is(err, errNG):
		code = 1
	case err != nil:
		code = 2
	}

	if _, werr := io.WriteString(stdout, out.String()); werr != nil {
		return 2
	}

	return code
}

// hostAWS は、bin を子プロセスとして起動する awsFunc を返します。stderr は返す error に入れない（公開の面へ写されうる）。
func hostAWS(bin string) awsFunc {
	return func(args ...string) ([]byte, error) {
		path, err := exec.LookPath(bin)
		if err != nil {
			return nil, xerrors.Wrap(errAWS, "aws が見つかりません")
		}

		var stdout bytes.Buffer

		cmd := &exec.Cmd{Path: path, Args: append([]string{bin}, args...), Stdout: &stdout}
		if err := cmd.Run(); err != nil {
			return nil, xerrors.Wrap(errAWS, strings.Join(args[:min(len(args), 2)], " "))
		}

		return stdout.Bytes(), nil
	}
}

func parseArgs(args []string) (options, error) {
	if len(args) == 0 || (args[0] != "present" && args[0] != "residue") {
		return options{}, errUsage
	}

	fs := flag.NewFlagSet("replica-test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	o := options{mode: args[0]}

	fs.StringVar(&o.decl, "decl", "", "")
	fs.StringVar(&o.region, "region", "", "")
	fs.StringVar(&o.run, "run", "", "")
	fs.StringVar(&o.keyID, "key-id", "", "")

	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		return options{}, errUsage
	}

	switch {
	case o.decl == "", !publicdiag.IsRegion(o.region), o.run == "",
		o.mode == "residue" && !keyIDPattern.MatchString(o.keyID), o.mode == "present" && o.keyID != "":
		return options{}, errUsage
	}

	return o, nil
}

func run(args []string, out io.Writer, d deps) error {
	o, err := parseArgs(args)
	if err != nil {
		return err
	}

	decl, err := readDeclaration(d.readFile, o.decl)
	if err != nil {
		return err
	}

	if !decl.runPattern().MatchString(o.run) {
		return xerrors.Wrap(errUsage, "-run が宣言の接頭辞の複製の名前の形に当たりません")
	}

	inv, err := enumerate(d.aws, decl, o.region)
	if err != nil {
		return err
	}

	r := &report{out: out}

	if o.mode == "present" {
		checkPresent(r, decl, inv, o.run)
	} else {
		checkResidue(r, decl, inv, o.run, o.keyID, d.now())
	}

	return r.result()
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

func (r *report) line(text string, fields []publicdiag.Field) {
	fmt.Fprintln(r.out, text)

	if len(fields) == 0 {
		return
	}

	line, masked := publicdiag.Format(fields...)
	if line != "" {
		fmt.Fprintln(r.out, line)
	}

	if masked > 0 {
		fmt.Fprintf(r.out, "%skind=residue; masked=%d\n", publicdiag.Prefix, masked)
	}
}

func (r *report) result() error {
	if r.ng {
		return errNG
	}

	return nil
}
