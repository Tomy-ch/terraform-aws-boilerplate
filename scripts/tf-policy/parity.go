package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// runOpaParity は、`conftest --version` の OPA の版と、`opa version` の版を突き合わせます。Rego のテストを走らせる
// opa と、適用で評価する Conftest の内蔵の OPA が違うと、テストが通ったのと別の意味論で適用することになります。
func runOpaParity(args []string, w io.Writer) error {
	fset := flag.NewFlagSet("tf-policy opa-parity", flag.ContinueOnError)
	fset.SetOutput(w)
	conftestPath := fset.String("conftest", "", "`conftest --version` の出力")
	opaPath := fset.String("opa", "", "`opa version` の出力")
	if err := fset.Parse(args); err != nil {
		return xerrors.Wrapf(errUsage, "%v", err)
	}
	if *conftestPath == "" || *opaPath == "" || fset.NArg() > 0 {
		return xerrors.Wrap(errUsage, "tf-policy opa-parity -conftest <path> -opa <path>")
	}
	conftestOut, err := readOutput(*conftestPath)
	if err != nil {
		return err
	}
	opaOut, err := readOutput(*opaPath)
	if err != nil {
		return err
	}
	cli, err := regotest.Parity(conftestOut, opaOut)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "✅ opa %s は Conftest の内蔵の OPA と同じ版です\n", cli)

	return nil
}

// readOutput は、make が書いた道具の出力を読みます。
func readOutput(p string) (string, error) {
	raw, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return "", xerrors.Wrapf(errRead, "%s: %v", p, err)
	}

	return string(raw), nil
}
