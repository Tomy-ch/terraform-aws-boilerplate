// policy-rego-check は、CI の Rego のテストの job（tf-policy-rego と tf-policy）が terraform を走らせないことを確かめます。
// 2つの job は tf-job-lint の対象の外にあり（artifact の action を置ける）、ADR-0103 決定11 の制約を外す根拠は、terraform
// を走らせないことにある。その根拠を2つの面で確かめる。
//
//   - コード: policy-rego とこの検査自身から import でたどれるリポジトリのコードが、policy-rego の tool.go のほかで
//     os/exec を使わず、tool.go が起動するのが文字列で書いた opa version・opa test・conftest --version だけで、
//     exec.Cmd を作り替えず、os.StartProcess・syscall・cgo・unsafe・//go:linkname・Go 以外のビルドの入力・決めて
//     いない外部の module を持たないこと
//   - workflow: 2つの job が決めた鍵・action・needs・if: だけを持ち、run: の step が条件を持たず、決めた env で、
//     この検査のビルドと起動、policy-rego のビルドと入口の起動の並びにちょうど一致すること
//
// 2つの job は、policy-rego をビルドする前にこの検査を走らせる。policy-rego を import しないので、監査する側のコードが
// 監査より先に走ることはない。
//
// 違反は終了コード 1、入力を読めない・対象が0件・使い方の誤りは 2 です。
package main

import (
	"fmt"
	"io"
	"os"

	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

func main() {
	err := run(os.Args[1:], os.Stdout, ".")
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ policy-rego-check: %v\n", err)
	}
	os.Exit(exitCode(err))
}

// run の root はリポジトリ直下です。
func run(args []string, w io.Writer, root string) error {
	if len(args) > 0 {
		return xerrors.Wrap(regotest.ErrUsage, "policy-rego-check は引数を取りません")
	}
	violations, files, err := checkCode(root)
	if err != nil {
		return err
	}
	if files == 0 {
		return xerrors.Wrap(regotest.ErrNoInput, "検査する Go のファイルがありません")
	}
	wv, err := checkWorkflow(root)
	if err != nil {
		return err
	}
	violations = append(violations, wv...)
	for _, v := range violations {
		fmt.Fprintf(w, "  %s\n", v)
	}
	if len(violations) > 0 {
		return xerrors.Wrapf(regotest.ErrFailed, "Rego のテストの job の検査で %d 件の違反があります", len(violations))
	}
	fmt.Fprintf(w, "✅ 届く Go のファイル %d 件が opa と Conftest のほかを起動せず、CI の Rego のテストの job が決めた形だけです\n", files)

	return nil
}

func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case xerrors.Is(err, regotest.ErrFailed):
		return 1
	default:
		return 2
	}
}
