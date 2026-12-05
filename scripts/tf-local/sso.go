package main

import (
	"context"
	"flag"
	"io"
	"os/exec"
	"regexp"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/awsenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// sso-login は、人の手元で IAM Identity Center の profile の session を取り直す段（make sso-login）。aws だけを
// 起動し、人がブラウザで承認するので、標準入出力を人の端末へつなぐ。
//
// profile の空と形はここで拒む。`aws ... --profile ''` は意図した拒否ではなく、AWS CLI の内部の書式のエラーで
// 終了コード 255 になるので、空の扱いを AWS CLI に任せない。

const stepSSOLogin = "aws-sso-login"

var (
	profilePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

	errSSONoProfile = xerrors.New("❌ profile が空です。make sso-login PROFILE=<profile> から起動してください")
	errSSOProfile   = xerrors.New("❌ profile は英数字と _ . - の64文字以内です")
	errSSOEnv       = xerrors.New("❌ 資格情報を変える環境変数が外されていません（make sso-login から起動してください）")
	errSSOLogin     = xerrors.New("❌ aws sso login が失敗しました")
)

// ssoLoginCommand は、profile の session を取り直す aws sso login です。operand は profile の1つです。
func ssoLoginCommand(ctx context.Context, operands []string) *exec.Cmd {
	if len(operands) != 1 {
		cmd := exec.CommandContext(ctx, "aws")
		cmd.Err = xerrors.Newf("sso login の operand は profile の1つです（%d 個）", len(operands))

		return cmd
	}

	return exec.CommandContext(ctx, "aws", "sso", "login", "--profile", operands[0]) //nolint:gosec // G204: 道具は aws、option はリテラルで、profile は呼び出し側が形を確かめた値を option の値にだけ置く
}

// ssoLogin は、-profile の形と、profile を迂回する資格情報の指定が環境に無いことを確かめてから、aws sso login を
// 人の端末につないで起動します。
func ssoLogin(args []string, d deps, out io.Writer) (string, error) {
	fs := flag.NewFlagSet("sso-login", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	profile := fs.String("profile", "", "")

	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return "", errUsage
	}

	switch {
	case *profile == "":
		return "", errSSONoProfile
	case !profilePattern.MatchString(*profile):
		return "", errSSOProfile
	}

	if found := awsenv.Found(func(k string) string { return envValue(d.environ, k) }); len(found) > 0 {
		return "", xerrors.Wrap(errSSOEnv, strings.Join(found, " "))
	}

	cmd := d.tool(context.Background(), "", d.environ, stepSSOLogin, *profile)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = d.stdin, out, d.stderr

	code, err := toolrun.Exec(cmd)
	if err != nil {
		return "", xerrors.Wrap(err, stepSSOLogin)
	}

	if code != 0 {
		return "", xerrors.Wrapf(errSSOLogin, "終了コード %d", code)
	}

	return "✅ profile " + *profile + " の session を取り直しました", nil
}
