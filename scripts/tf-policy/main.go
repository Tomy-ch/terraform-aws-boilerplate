// tf-policy は、Policy Test（ADR-0402、ADR-0501 決定4・8）の段を持ちます。make は段を順に起動するだけで、
// opa と Conftest の内蔵の OPA の版の突き合わせ（hcl-input.mk の Rego のテストが使う）、reference の root ごとの plan の
// 取得と取り出しは、ここが持ちます（ADR-0702 決定24・25）。Policy の木の Rego のテストは policy-rego が持ち、その形の
// 検査と判定は lib/regotest を canary と共用します。適用の結果の判定は tf-local policy-result が持ちます。
//
//	tf-policy opa-parity -conftest <conftest --version の出力> -opa <opa version の出力>
//	tf-policy plan -base <dir> -data <dir> -out <tmp/ の下の相対パス> -canary-data <dir> -canary-work <tmp/ の下の相対パス> -policy <dir> -decl <decl.json> -layer <decl.json> -reference <dir>
//	tf-policy extract -out <dir> -decl <decl.json>
//
// plan は、本走査の前に同じ起動の中で canary を走らせ、canary が落ちれば本走査を行いません（ADR-0702 決定25）。
//
// opa test は結果の要素が0件でも、conftest test は入力が0件でも失敗しません。件数はここで独立に数えます
// （ADR-0702 決定13・15）。落ちた検査は終了コード 1、入力を読めない・対象が0件・道具を起動できない・道具がシグナルで
// 終わったは 2 です。道具を起動できない、またはシグナルで終わったときは、その時点で残りを走らせません。canary の中で
// 起動する opa・Conftest の終了コードは捨てて結果を読む段が合否を決めますが、起動できない・シグナルで終わったは 2 です。
package main

import (
	"io"
	"os"

	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/toolrun"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// 終了コードの判定を Rego のテストの判定（lib/regotest）と揃えるため、同じ番兵を使う。
var (
	errUsage   = regotest.ErrUsage
	errNoInput = regotest.ErrNoInput
	errRead    = regotest.ErrRead
	errFailed  = regotest.ErrFailed
	errCanary  = xerrors.New("canary が期待どおりではありません")
	errTool    = toolrun.ErrTool
)

func main() {
	os.Exit(report(run(os.Args[1:], os.Stdout, command, "."), os.Stderr))
}

// run の root はリポジトリ直下です。
func run(args []string, w io.Writer, tool toolFunc, root string) error {
	if len(args) == 0 {
		return xerrors.Wrap(errUsage, "サブコマンドがありません")
	}
	rest := args[1:]
	switch args[0] {
	case "opa-parity":
		return runOpaParity(rest, w)
	case "plan":
		return runPlan(rest, w, tool, planCanary(root), root)
	case "extract":
		return runExtract(rest, w)
	default:
		return xerrors.Wrapf(errUsage, "知らないサブコマンド %q", args[0])
	}
}

func report(err error, w io.Writer) int {
	toolrun.Report("tf-policy", err, w)

	return exitCode(err)
}

func exitCode(err error) int {
	return toolrun.ExitCode(err, errFailed, errCanary)
}
