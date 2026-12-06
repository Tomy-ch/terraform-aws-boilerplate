package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// resultsDir は、目的ごとの終了コードを置く、作業ディレクトリからの相対の名前。
const resultsDir = "results"

// steps は、verdict が結果を読む目的の名前。make が起動する順に並べる。leftover.Step は照合（scripts/replica-test の
// leftovers）が同じ作業ディレクトリへ書く結果で、この道具は書かない。
var steps = []string{leftover.Step, "guard", "nuke-" + modeDryRun}

// ownSteps は、この道具が結果を書く目的。guard が置き直すのはこれだけで、先に走った照合の結果は消さない。
var ownSteps = []string{"guard", "nuke-" + modeDryRun}

var errUndecided = xerrors.New("❌ 判定できない目的があります")

// step は、結果を置く目的の名前を返します。nuke は -mode で名前を分ける。結果を置かない入口（verdict）は空文字を返す。
func (o options) step() string {
	switch o.mode {
	case "verdict", "":
		return ""
	case "nuke":
		return o.mode + "-" + o.nukeMode
	}

	return o.mode
}

// resetResults は、ownSteps の目的の結果を2（判定できない）で置き直します。
func resetResults(d deps, work string) error {
	for _, s := range ownSteps {
		if err := writeResult(d, work, s, 2); err != nil {
			return xerrors.Wrap(errPrecondition, "目的の結果を置き直せません")
		}
	}

	return nil
}

// writeResult は、目的の終了コードを作業ディレクトリの results/<目的> へ書きます。
func writeResult(d deps, work, step string, code int) error {
	dir := filepath.Join(work, resultsDir)
	if err := d.mkdirAll(dir, 0o700); err != nil {
		return xerrors.Wrap(errPrecondition, "目的の結果の置き場を作れません")
	}

	if err := d.writeFile(filepath.Join(dir, step), []byte(strconv.Itoa(code)+"\n"), 0o600); err != nil {
		return xerrors.Wrap(errPrecondition, "目的の結果を書けません")
	}

	return nil
}

// verdict は、steps のすべての目的の結果を読み、目的ごとの行を出し、最も悪い終了コードに当たる error を返します。結果が
// 無いか 0・1・2 でない目的は2（判定できない）と読む。置き場を読めないか、目的の名前でない結果が置き場に在れば2と読む
// （steps と書き手の目的の名前がずれたことを、通さない）。
func verdict(d deps, work string, out io.Writer) error {
	worst := 0

	entries, err := d.readDir(filepath.Join(work, resultsDir))
	if err != nil {
		fmt.Fprintln(out, "❌ 目的の結果の置き場を読めない（2 と読む）")

		worst = 2
	}

	if n := len(slices.DeleteFunc(entries, func(e os.DirEntry) bool { return slices.Contains(steps, e.Name()) })); n > 0 {
		fmt.Fprintf(out, "❌ 目的の名前でない結果が %d 個在る（2 と読む）\n", n)

		worst = 2
	}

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
