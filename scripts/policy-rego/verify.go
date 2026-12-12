package main

import (
	"flag"
	"io"
	"path/filepath"

	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// runVerify は、前の job（shard と plan）が成功したことを確かめ、shard ごとの報告を集めて、宣言と名前で突き合わせます。
// 本数は報告の名前から読まずに受け取る。全件を入れた1本の報告が、2本に割ったつもりの集約を通さないため。
func runVerify(args []string, w io.Writer, root string) error {
	fset := flag.NewFlagSet("policy-rego verify", flag.ContinueOnError)
	fset.SetOutput(w)
	reports := fset.String("reports", "", "shard の報告を受け取った置き場")
	shards := fset.Int("shards", 0, "shard の本数")
	regoResult := fset.String("rego-result", "", "shard の job の結果（needs.<job>.result）")
	planResult := fset.String("plan-result", "", "plan の job の結果（needs.<job>.result）")
	if err := fset.Parse(args); err != nil {
		return xerrors.Wrapf(regotest.ErrUsage, "%v", err)
	}
	if *reports == "" || *shards < 1 || *regoResult == "" || *planResult == "" || fset.NArg() > 0 {
		return xerrors.Wrap(regotest.ErrUsage, "policy-rego verify -reports <dir> -shards <本数> -rego-result <結果> -plan-result <結果>")
	}
	if *regoResult != "success" || *planResult != "success" {
		return xerrors.Wrapf(regotest.ErrFailed, "前の job が成功していません（shard: %s、plan: %s）", *regoResult, *planResult)
	}
	files, err := regotest.ReadPolicy(filepath.Join(root, policyDir))
	if err != nil {
		return err
	}
	ids, err := regotest.DeclaredTests(files)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return xerrors.Wrap(regotest.ErrNoInput, "Rego のテストが0件です")
	}

	return judge(w, *reports, ids, *shards, 0, nil)
}
