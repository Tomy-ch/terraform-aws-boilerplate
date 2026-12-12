package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// policy-rego が子プロセスを起動するのは、このファイルの3つの関数だけです。policy-rego-check がそれを確かめる —— この
// ファイルの外で os/exec を使うこと、ここで opa version・opa test・conftest --version 以外を起動すること、exec.Cmd を
// 作り替えることを落とす。CI はこのコマンドを terraform を走らせない job から呼ぶので（tf-job-lint の対象の外）、その
// 根拠をここに閉じる。

// errTool は、道具を起動できない、またはシグナルで終わったことを表します。終了コードは 2 です。
var errTool = xerrors.New("道具を起動できません")

func opaVersion(ctx context.Context, dir string) (string, error) {
	out, err := output(exec.CommandContext(ctx, "opa", "version"), dir)

	return string(out), err
}

func conftestVersion(ctx context.Context, dir string) (string, error) {
	out, err := output(exec.CommandContext(ctx, "conftest", "--version"), dir)

	return string(out), err
}

// opaTest は、Policy の木の Rego のテストのうち、selector に一致するものを走らせ、`-f json` の出力を返します。opa の
// 終了コードは捨てる —— 合否は出力を読む側が、宣言と名前で突き合わせて決める。
func opaTest(ctx context.Context, dir, timeout, selector string) ([]byte, error) {
	//nolint:gosec // G204: opa test の option 名は固定。--timeout には readTimeout が数字と単位（ms/s/m）を確かめた値を、--run には ShardClasses が英数字と _ から選んだ文字集合を ShardRegex が固定の式に埋めた値を、それぞれ1引数で渡す。この制約が崩れるか、gosec がこの呼び出しを検出しなくなれば外す
	return output(exec.CommandContext(ctx, "opa", "test", policyDir, layerDecl, "-f", "json", "--timeout", timeout, "--run", selector), dir)
}

// output は、cmd を dir で走らせて stdout を返します。stderr はそのまま出す（opa のコンパイルの誤りの位置が出る）。
// 0 以外の終了コードはエラーにしない。起動できない、またはシグナルで終わったときは errTool です。
func output(cmd *exec.Cmd, dir string) ([]byte, error) {
	cmd.Dir = dir
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr) && exitErr.ProcessState != nil && exitErr.Exited():
	default:
		return nil, xerrors.Wrapf(errTool, "%v", err)
	}

	return stdout.Bytes(), nil
}
