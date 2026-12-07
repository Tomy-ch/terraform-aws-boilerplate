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
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// resultsDir は、段ごとの終了コードを置く、作業ディレクトリからの相対の名前。
const resultsDir = "results"

var errUndecided = xerrors.New("❌ 判定できない段があります")

// step は、結果を置く段の名前を返します。destroy は -expect で2つの段に分ける。結果を置かない入口（project・
// leftovers-report・verdict）は空文字を返す。掃除の job の leftovers と postcheck は、掃除の作業ディレクトリへ
// results/leftovers と results/postcheck を書き、掃除の driver の verdict が読む。
func (o options) step() string {
	switch o.mode {
	case "project", "leftovers-report", "verdict", "declarations", "":
		return ""
	}

	if o.skipped {
		return ""
	}

	switch o.mode {
	case "leftovers":
		return leftover.Step
	case "postcheck":
		return leftover.PostcheckStep
	case "destroy":
		return o.mode + "-" + o.expect
	}

	return o.mode
}

// resetResults は、steps のすべての段の結果を2（判定できない）で置き直します。
func resetResults(d deps, work string, steps []string) error {
	for _, s := range steps {
		if err := writeResult(d, work, s, 2); err != nil {
			return xerrors.Wrap(errPrecondition, "段の結果を置き直せません")
		}
	}

	return nil
}

// writeResult は、段の終了コードを作業ディレクトリの results/<段> へ書きます。
func writeResult(d deps, work, step string, code int) error {
	dir := filepath.Join(work, resultsDir)
	if err := d.mkdirAll(dir, 0o700); err != nil {
		return xerrors.Wrap(errPrecondition, "段の結果の置き場を作れません")
	}

	if err := d.writeFile(filepath.Join(dir, step), []byte(strconv.Itoa(code)+"\n"), 0o600); err != nil {
		return xerrors.Wrap(errPrecondition, "段の結果を書けません")
	}

	return nil
}

// verdict は、steps（宣言の段の一覧）のすべての段の結果を読み、段ごとの行を出し、最も悪い終了コードに当たる error を
// 返します。結果が無いか 0・1・2 でない段は2（判定できない）と読む。置き場を読めないか、段の名前でない結果が置き場に
// 在れば2と読む（steps と書き手の段の名前がずれたことを、通さない）。steps が空なら、どの段も見ないので2と読む。
func verdict(d deps, work string, steps []string, out io.Writer) error {
	worst := 0

	if len(steps) == 0 {
		fmt.Fprintln(out, "❌ 段の一覧が空（2 と読む）")

		worst = 2
	}

	entries, err := d.readDir(filepath.Join(work, resultsDir))
	if err != nil {
		fmt.Fprintln(out, "❌ 段の結果の置き場を読めない（2 と読む）")

		worst = 2
	}

	if n := len(slices.DeleteFunc(entries, func(e os.DirEntry) bool { return slices.Contains(steps, e.Name()) })); n > 0 {
		fmt.Fprintf(out, "❌ 段の名前でない結果が %d 個在る（2 と読む）\n", n)

		worst = 2
	}

	for _, s := range steps {
		worst = max(worst, stepLine(d, work, s, out))
	}

	switch worst {
	case 0:
		return nil
	case 1:
		return errNG
	}

	return errUndecided
}

// stepLine は、段 s の結果を読んで1行を出し、その終了コードを返します。結果が無いか 0・1・2 でなければ2。
func stepLine(d deps, work, s string, out io.Writer) int {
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

	return code
}

// verdictWithoutDeclaration は、宣言を読めないときの verdict。段の一覧が無いので、置き場に在る結果のうち、どの usecase も
// 持つ段と driver が入口を持つ検証の段の行を出してから errUndecided にする（どの段が何を返したかを捨てない）。ほかの名前の
// 結果は件数だけを出す —— 置き場の file の名前を、公開の面へそのまま写さない。
func verdictWithoutDeclaration(d deps, work string, out io.Writer) error {
	fmt.Fprintln(out, "❌ 期待残存の宣言を読めないので、段の一覧が無い（2 と読む）")

	entries, err := d.readDir(filepath.Join(work, resultsDir))
	if err != nil {
		fmt.Fprintln(out, "❌ 段の結果の置き場を読めない（2 と読む）")
	}

	known := append(replica.CommonSteps(), probeModes...)
	others := 0

	for _, e := range entries {
		if slices.Contains(known, e.Name()) {
			stepLine(d, work, e.Name(), out)
		} else {
			others++
		}
	}

	if others > 0 {
		fmt.Fprintf(out, "❌ 段の名前でない結果が %d 個在る（2 と読む）\n", others)
	}

	return errUndecided
}
