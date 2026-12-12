// policy-rego は、Policy の木（conftest/plan）の Rego のテストを走らせ、結果を判定します（ADR-0402、ADR-0501 決定4・8）。
// opa test の入力、出力の形式、ケースごとの上限と、合否の判定はここが持ちます。手元の make tf-policy と、CI の Rego の
// テストの job（tf-policy-rego と tf-policy）が、同じこのコマンドを呼びます。
//
//	policy-rego shard -shard <番号>/<本数>
//	policy-rego verify -reports <dir> -shards <本数> -rego-result <結果> -plan-result <結果>
//
// shard は、Rego の形の検査と opa と Conftest の内蔵の OPA の版の突き合わせを行い、その shard のテストを走らせ、報告を
// 書いて、自分の shard の分を宣言と名前で突き合わせます。手元は 1/1 で全部を走らせる。verify は、前の job の結果と、
// shard ごとの報告を集めて突き合わせます。子プロセスを起動するのは tool.go の opa と Conftest だけで、そのことと CI の
// 2つの job の形は policy-rego-check が、このコマンドをビルドする前に確かめます。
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
	// timeoutDecl は、ケースごとの上限（opa test --timeout）だけを宣言する make のファイルです（ADR-0402 の検証方法は、
	// 上限を .makefiles/ が宣言することを求める）。手元も CI も、このファイルを読む。
	timeoutDecl = ".makefiles/terraform/policy-timeout.mk"
	reportsDir  = "tmp/tf-policy/reports"
)

func main() {
	err := run(os.Args[1:], os.Stdout, ".", ciEnv{annotate: os.Getenv("GITHUB_ACTIONS") == "true", summary: os.Getenv("GITHUB_STEP_SUMMARY")})
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ policy-rego: %v\n", err)
	}
	os.Exit(exitCode(err))
}

// ciEnv は、GitHub Actions の中で出す先です。annotate なら警告を ::warning:: の注釈にし、summary が空でなければ
// その job summary のファイルへ追記する。手元ではどちらも空です。
type ciEnv struct {
	annotate bool
	summary  string
}

// run の root はリポジトリ直下です。
func run(args []string, w io.Writer, root string, ci ciEnv) error {
	if len(args) == 0 {
		return xerrors.Wrap(regotest.ErrUsage, "サブコマンドがありません")
	}
	rest := args[1:]
	switch args[0] {
	case "shard":
		return runShard(rest, w, root, ci)
	case "verify":
		return runVerify(rest, w, root)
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
