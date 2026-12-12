package regotest

import (
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// VersionLine は、text の行のうち prefix で始まる最初の行の残りを返します。
func VersionLine(text, prefix string) (string, bool) {
	for line := range strings.SplitSeq(text, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), prefix); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), true
		}
	}

	return "", false
}

// Parity は、`conftest --version` の出力の OPA の版と、`opa version` の出力の版を突き合わせ、同じなら版を返します。
// Rego のテストを走らせる opa と、適用で評価する Conftest の内蔵の OPA が違うと、テストが通ったのと別の意味論で
// 適用することになります。行が読めなければ ErrRead、版が違えば ErrFailed です。
func Parity(conftestOut, opaOut string) (string, error) {
	embedded, ok := VersionLine(conftestOut, "OPA:")
	if !ok {
		return "", xerrors.Wrapf(ErrRead, "conftest --version の出力に %q の行がありません: %s", "OPA:", strings.TrimSpace(conftestOut))
	}
	cli, ok := VersionLine(opaOut, "Version:")
	if !ok {
		return "", xerrors.Wrapf(ErrRead, "opa version の出力に %q の行がありません: %s", "Version:", strings.TrimSpace(opaOut))
	}
	if embedded != cli {
		return "", xerrors.Wrapf(ErrFailed, "opa の版 %s が、Conftest の内蔵の OPA の版 %s と違います（mise.toml の opa を Conftest に合わせる）", cli, embedded)
	}

	return cli, nil
}
