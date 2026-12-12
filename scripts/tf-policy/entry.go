package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// regoEntries は、CI が terraform を走らせない job から呼ぶ Rego のテストの make の入口です。名前を tf- の外に置き、
// tf-job-lint の「terraform を走らせる job」に当てない。その代わり、前提を含めて起動するコマンドを、下の regoAllowed の
// 形に限る（ADR-0103 決定11 の制約を外す根拠は、terraform を走らせないことにある）。
var regoEntries = []string{"policy-rego-shard", "policy-rego-verify"}

// regoSubcommands は、Rego の入口が起動してよい tf-policy のサブコマンドです。どれも外部の道具を起動しない。
var regoSubcommands = []string{"rego-check", "opa-parity", "rego-shard", "verify-result"}

const pathArg = `tmp/[A-Za-z0-9._/-]+`

var regoAllowed = []*regexp.Regexp{
	regexp.MustCompile(`^mkdir -p ` + pathArg + `$`),
	regexp.MustCompile(`^(?:conftest --version|opa version) > ` + pathArg + `$`),
	regexp.MustCompile(`^sh -c 'set -eu; mkdir -p tmp/bin; go -C scripts build -o "\$PWD/tmp/bin/tf-policy" \./tf-policy; ` +
		`exec "\./tmp/bin/tf-policy" (?:` + strings.Join(regoSubcommands, "|") + `)(?: [A-Za-z0-9._/=-]+)*'$`),
	regexp.MustCompile(`^opa test(?: [A-Za-z0-9._/-]+)+ --run "\$\(cat ` + pathArg + `\)" > ` + pathArg + `$`),
}

// dryRunCommands は、`make -n` の出力を、行末の `\` でつないだ1つずつのコマンドにし、空白を1つに詰めて返します。
func dryRunCommands(out string) []string {
	var cmds []string
	cur := ""
	for line := range strings.SplitSeq(out, "\n") {
		cur += strings.TrimSpace(line)
		if strings.HasSuffix(cur, `\`) {
			cur = strings.TrimSuffix(cur, `\`) + " "

			continue
		}
		if c := strings.Join(strings.Fields(cur), " "); c != "" {
			cmds = append(cmds, c)
		}
		cur = ""
	}
	if c := strings.Join(strings.Fields(cur), " "); c != "" {
		cmds = append(cmds, c)
	}

	return cmds
}

// disallowedCommands は、regoAllowed のどの形にも当たらないコマンドを返します。
func disallowedCommands(cmds []string) []string {
	var bad []string
	for _, c := range cmds {
		if !slices.ContainsFunc(regoAllowed, func(re *regexp.Regexp) bool { return re.MatchString(c) }) {
			bad = append(bad, c)
		}
	}

	return bad
}

// runEntryCheck は、dir の下の `<入口>.txt`（make が書いた `make -n <入口>` の出力）を読み、Rego の入口が前提を含めて
// 許した形のコマンドだけを起動することを確かめます。入口のファイルの欠けと余分、コマンドが0件の入口も落とします。
func runEntryCheck(args []string, w io.Writer) error {
	fset := flag.NewFlagSet("tf-policy entry-check", flag.ContinueOnError)
	fset.SetOutput(w)
	dir := fset.String("dir", "", "`make -n <入口>` の出力を <入口>.txt として置いた場所")
	if err := fset.Parse(args); err != nil {
		return xerrors.Wrapf(errUsage, "%v", err)
	}
	if *dir == "" || fset.NArg() > 0 {
		return xerrors.Wrap(errUsage, "tf-policy entry-check -dir <dir>")
	}
	dirents, err := os.ReadDir(filepath.Clean(*dir))
	if err != nil {
		return xerrors.Wrapf(errRead, "%s: %v", *dir, err)
	}
	var got []string
	for _, e := range dirents {
		got = append(got, e.Name())
	}
	want := make([]string, 0, len(regoEntries))
	for _, e := range regoEntries {
		want = append(want, e+".txt")
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return xerrors.Wrapf(errRead, "%s: 入口の dry-run は %s のちょうど %d つが要ります（あったもの: %s）",
			*dir, strings.Join(want, "・"), len(want), strings.Join(got, "・"))
	}
	violations := 0
	for _, entry := range regoEntries {
		raw, err := os.ReadFile(filepath.Clean(filepath.Join(*dir, entry+".txt")))
		if err != nil {
			return xerrors.Wrapf(errRead, "%s: %v", entry, err)
		}
		cmds := dryRunCommands(string(raw))
		if len(cmds) == 0 {
			return xerrors.Wrapf(errNoInput, "%s の dry-run にコマンドがありません", entry)
		}
		for _, c := range disallowedCommands(cmds) {
			fmt.Fprintf(w, "  %s が許していないコマンドを起動します: %s\n", entry, c)
			violations++
		}
	}
	if violations > 0 {
		return xerrors.Wrapf(errFailed, "Rego の入口が、許していないコマンドを %d 件起動します。terraform を走らせる処理は tf- の入口に置いてください", violations)
	}
	fmt.Fprintf(w, "✅ Rego の入口 %d つが、許した形のコマンドだけを起動することを確認しました\n", len(regoEntries))

	return nil
}
