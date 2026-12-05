package main

import (
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// resultsDir は、段ごとの終了コードを置く、作業ディレクトリからの相対の名前。
const resultsDir = "results"

// steps は、verdict が結果を読む段の名前。make が起動する順に並べる。
var steps = []string{
	"apply", "present", "drift", "backend-write", "e2e", "deny",
	"destroy-" + expectNotEmpty, "empty-versions", "destroy-" + expectClean, "residue",
}

var errUndecided = xerrors.New("❌ 判定できない段があります")

// step は、結果を置く段の名前を返します。destroy は -expect で2つの段に分ける。結果を置かない入口（project・
// verdict）は空文字を返す。
func (o options) step() string {
	switch o.mode {
	case "project", "verdict", "":
		return ""
	case "destroy":
		return o.mode + "-" + o.expect
	}

	return o.mode
}

// writeResult は、段の終了コードを作業ディレクトリの results/<段> へ書きます。
func writeResult(d deps, work, step string, code int) error {
	dir := filepath.Join(work, resultsDir)
	if err := d.mkdirAll(dir, 0o700); err != nil {
		return xerrors.Wrap(errPrecondition, "段の結果の置き場を作れません")
	}

	// apply は run の最初の段なので、ほかの段の結果を「判定できない」で置き直す。使い回した作業ディレクトリに前の run の
	// 結果が残っていても、この run で起動しなかった段を verdict が通さない。
	if step == steps[0] {
		for _, s := range steps[1:] {
			if err := d.writeFile(filepath.Join(dir, s), []byte(strconv.Itoa(2)+"\n"), 0o600); err != nil {
				return xerrors.Wrap(errPrecondition, "段の結果を置き直せません")
			}
		}
	}

	if err := d.writeFile(filepath.Join(dir, step), []byte(strconv.Itoa(code)+"\n"), 0o600); err != nil {
		return xerrors.Wrap(errPrecondition, "段の結果を書けません")
	}

	return nil
}

// verdict は、steps のすべての段の結果を読み、段ごとの行を出し、最も悪い終了コードに当たる error を返します。結果が
// 無いか 0・1・2 でない段は2（判定できない）と読む。
func verdict(d deps, work string, out io.Writer) error {
	worst := 0

	for _, s := range steps {
		code := 2

		raw, err := d.readFile(filepath.Join(work, resultsDir, s))
		if err == nil {
			if c, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && c >= 0 && c <= 2 {
				code = c
			}
		}

		switch {
		case err != nil:
			fmt.Fprintf(out, "❌ %s: 結果が無い（2 と読む）\n", s)
		case code == 0:
			fmt.Fprintf(out, "✅ %s: 0\n", s)
		default:
			fmt.Fprintf(out, "❌ %s: %d\n", s, code)
		}

		worst = max(worst, code)
	}

	switch worst {
	case 0:
		return nil
	case 1:
		return errNG
	}

	return errUndecided
}
