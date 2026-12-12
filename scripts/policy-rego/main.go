// policy-rego は、Policy の木（conftest/plan）の Rego のテストを走らせ、結果を判定します（ADR-0402、ADR-0501 決定4・8）。
// opa test の入力、出力の形式、ケースごとの上限と、合否の判定はここが持ちます。手元の make tf-policy と、CI の Rego の
// テストの job（tf-policy-rego と tf-policy）が、同じこのコマンドを呼びます。
//
//	policy-rego shard -shard <番号>/<本数>
//	policy-rego verify -shards <本数> -rego-result <結果> -plan-result <結果>
//	policy-rego check
//
// shard は、Rego の形の検査と opa と Conftest の内蔵の OPA の版の突き合わせを行い、その shard のテストを走らせ、報告を
// 書いて、自分の shard の分を宣言と名前で突き合わせます。手元は 1/1 で全部を走らせる。verify は、前の job の結果と、
// shard ごとの報告を集めて突き合わせます。check は、このコマンドから届くリポジトリのコードが opa と Conftest のほかに
// 子プロセスを起動しないことと、CI の2つの job の run: が決めた起動だけであることを確かめます。
//
// 落ちた検査は終了コード 1、入力を読めない・対象が0件・道具を起動できない・使い方の誤りは 2 です。
package main

import (
	"fmt"
	"io"
	"os"

	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	policyDir = "conftest/plan"
	// layerDecl は、Policy が data として読む層の宣言です（conftest/plan/README.md の「入力」）。
	layerDecl = "conftest/hcl/layer/decl.json"
	// testTimeout は、ケースごとの上限（opa test --timeout）です。暴走した評価を、job の打ち切りより前に、どのテストかを
	// 名指して落とすための値で、最も重いケースより1桁以上大きく置く（余裕は shard が出す遅いケースの時間で読む）。
	// 上げても違反のテストが通るようにはならない。
	testTimeout = "60s"
	reportsDir  = "tmp/tf-policy/reports"
)

func main() {
	err := run(os.Args[1:], os.Stdout, ".")
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ policy-rego: %v\n", err)
	}
	os.Exit(exitCode(err))
}

// run の root はリポジトリ直下です。
func run(args []string, w io.Writer, root string) error {
	if len(args) == 0 {
		return xerrors.Wrap(regotest.ErrUsage, "サブコマンドがありません")
	}
	rest := args[1:]
	switch args[0] {
	case "shard":
		return runShard(rest, w, root)
	case "verify":
		return runVerify(rest, w, root)
	case "check":
		return runCheck(rest, w, root)
	default:
		return xerrors.Wrapf(regotest.ErrUsage, "知らないサブコマンド %q", args[0])
	}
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
