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

const resultsDir = "results"

const (
	stepGuard    = "guard"
	stepDryRun   = "nuke-" + modeDryRun
	stepRemove   = "nuke-" + modeRemove
	stepSchedule = "schedule-keys"
)

// steps は、verdict が結果を読む目的の名前。make が起動する順に並べる。leftover.Step と leftover.PostcheckStep は照合と
// 削除の後の照合（scripts/replica-test の leftovers と postcheck）が同じ作業ディレクトリへ書く結果で、この道具は書かない。
var steps = []string{leftover.Step, stepGuard, stepDryRun, stepRemove, stepSchedule, leftover.PostcheckStep}

// ownSteps は、この道具が結果を書く目的。guard が置き直すのはこれだけで、先に走った照合の結果は消さない（削除の後の照合の
// 結果は、照合が最初に置き直す）。
var ownSteps = []string{stepGuard, stepDryRun, stepRemove, stepSchedule}

var errUndecided = xerrors.New("❌ 判定できない目的があります")

// step は、結果を置く目的の名前を返します。nuke は -mode で名前を分ける。結果を置かない入口（verdict）は空文字を返す。
func (o options) step() string {
	switch o.mode {
	case "verdict", "":
		return ""
	case "nuke":
		return o.mode + "-" + o.nukeMode
	case "schedule-keys":
		return stepSchedule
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

// readStepResult は、目的の結果を読みます。結果が無いか読めなければ found を false にし、0・1・2 でなければ2を返す。
func readStepResult(readFile func(string) ([]byte, error), work, step string) (code int, found bool) {
	raw, err := readFile(filepath.Join(work, resultsDir, step))
	if err != nil {
		return 2, false
	}

	if c, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && c >= 0 && c <= 2 {
		return c, true
	}

	return 2, true
}

// requireResult は、目的 step の結果が want のどれかであることを確かめます。無いか、want に無ければ errPrecondition に
// する —— 前の目的の結果を、後の目的の入口が読む（ADR-0702 決定24）。
func requireResult(readFile func(string) ([]byte, error), work, step string, want ...int) error {
	if code, found := readStepResult(readFile, work, step); !found || !slices.Contains(want, code) {
		return xerrors.Wrapf(errPrecondition, "前の目的 %s の結果が、この目的を起動できる値でない", step)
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
		code, found := readStepResult(d.readFile, work, s)

		switch {
		case !found:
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
