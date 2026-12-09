// Package tfregion は、Terraform の root の providers.tf から、provider の region を読みます。region は literal に限る
// （ADR-0208 決定1）ので、行の形で読みます。
package tfregion

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	// Line は、`region = "<値>"` の行。値を1つ目の部分一致で返します。
	Line = regexp.MustCompile(`^\s*region\s*=\s*"([^"]*)"`)
	// Pattern は、リージョンの名前の形。
	Pattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

	// ErrNotOne は、region が0件か、値が食い違うこと。
	ErrNotOne = xerrors.New("❌ region が1つではありません")
	// ErrMalformed は、region の値がリージョンの名前の形でないこと。
	ErrMalformed = xerrors.New("❌ region の形が不正です")
)

// Providers は、providers.tf の provider の region を返します。立ち上げの中のメンバーアカウントの alias の provider も
// region を持つので、1件以上ですべて同じ値のときだけ受け、0件と食い違いはどれか1つを選ばずにエラーにします。
func Providers(content string) (string, error) {
	var regions []string

	for line := range strings.Lines(content) {
		if m := Line.FindStringSubmatch(line); m != nil {
			regions = append(regions, m[1])
		}
	}

	if len(regions) == 0 || slices.ContainsFunc(regions, func(r string) bool { return r != regions[0] }) {
		return "", xerrors.Wrap(ErrNotOne, fmt.Sprintf("%d 件（%s）", len(regions), strings.Join(regions, "・")))
	}

	if !Pattern.MatchString(regions[0]) {
		return "", xerrors.Wrap(ErrMalformed, regions[0])
	}

	return regions[0], nil
}
