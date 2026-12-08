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

// verdict は、steps（宣言の段の一覧）のすべての段の結果を読み、段ごとの行を出し、最も悪い終了コードに当たる error を
// 返します。結果が無いか 0・1・2 でない段は2（判定できない）と読む。置き場を読めないか、段の名前でない結果が置き場に
// 在れば2と読む（steps と書き手の段の名前がずれたことを、通さない）。steps が空なら、どの段も見ないので2と読む。
func verdict(d deps, work string, steps []string, out io.Writer) error {
	worst := 0

	if len(steps) == 0 {
		fmt.Fprintln(out, "❌ 段の一覧が空（2 と読む）")

		worst = 2
	}

	entries, err := d.readDir(filepath.Join(work, replica.ResultsDir))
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
		return replica.ErrNG
	}

	return errUndecided
}

// stepLine は、段 s の結果を読んで1行を出し、その終了コードを返します。結果が無いか 0・1・2 でなければ2。
func stepLine(d deps, work, s string, out io.Writer) int {
	code := 2

	raw, err := d.readFile(filepath.Join(work, replica.ResultsDir, s))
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

// verdictWithoutDeclaration は、宣言を読めないときの verdict。段の一覧が無いので、置き場に在る結果のうち、検証の driver が
// 名前を持つ段（replica.CommonSteps）の行を出してから errUndecided にする（どの段が何を返したかを捨てない）。ほかの名前の結果（usecase の検証の中身の段を
// 含む）は件数だけを出す —— 置き場の file の名前を、公開の面へそのまま写さない。
func verdictWithoutDeclaration(d deps, work string, out io.Writer) error {
	fmt.Fprintln(out, "❌ 期待残存の宣言を読めないので、段の一覧が無い（2 と読む）")

	entries, err := d.readDir(filepath.Join(work, replica.ResultsDir))
	if err != nil {
		fmt.Fprintln(out, "❌ 段の結果の置き場を読めない（2 と読む）")
	}

	known := replica.CommonSteps()
	others := 0

	for _, e := range entries {
		if slices.Contains(known, e.Name()) {
			stepLine(d, work, e.Name(), out)
		} else {
			others++
		}
	}

	if others > 0 {
		fmt.Fprintf(out, "❌ 検証の driver が名前を持つ段でない結果が %d 個在る（宣言が無いので、段の名前を確かめられない）\n", others)
	}

	return errUndecided
}
