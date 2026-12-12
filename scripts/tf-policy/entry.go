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

// regoSubcommands は、Rego の入口が起動してよい tf-policy のサブコマンドです。どれも外部の道具を起動しない。
var regoSubcommands = []string{"rego-check", "opa-parity", "rego-shard", "verify-result"}

const (
	buildTool = `sh -c 'set -eu; mkdir -p tmp/bin; go -C scripts build -o "\$PWD/tmp/bin/tf-policy" \./tf-policy; exec "\./tmp/bin/tf-policy" `
	arg       = `-{0,2}[A-Za-z0-9_][A-Za-z0-9._/=-]*`
)

var (
	regoAllowed = []*regexp.Regexp{
		regexp.MustCompile(`^mkdir -p tmp/tf-policy(?:/reports)?$`),
		regexp.MustCompile(`^conftest --version > tmp/tf-policy/conftest-version\.txt$`),
		regexp.MustCompile(`^opa version > tmp/tf-policy/opa-version\.txt$`),
		regexp.MustCompile(`^` + buildTool + `(?:` + strings.Join(regoSubcommands, "|") + `)(?: ` + arg + `)*'$`),
		shardOpaTest,
	}
	shardSelect  = regexp.MustCompile(`^` + buildTool + `rego-shard -policy conftest/plan -shard [0-9]+/[0-9]+ -out tmp/tf-policy/run\.txt'$`)
	shardOpaTest = regexp.MustCompile(`^opa test(?:[ \t]+` + arg + `)+[ \t]+--run "\$\(cat tmp/tf-policy/run\.txt\)" > tmp/tf-policy/reports/verify-[0-9]+-of-[0-9]+\.json$`)
	verifyShards = regexp.MustCompile(`^` + buildTool + `verify-result -policy conftest/plan -report-dir tmp/tf-policy/reports'$`)

	// makeExpansion は、make が展開のときにコマンドを走らせる構文です。`make -n` もそれを実行し、出力に残さない。
	makeExpansion = regexp.MustCompile(`[$][({](?:shell|eval|file|guile)[\s)}]`)
)

// regoEntries は、CI が terraform を走らせない job から呼ぶ Rego のテストの make の入口と、その入口が必ず起動する
// コマンドです。名前を tf- の外に置き、tf-job-lint の「terraform を走らせる job」に当てない。その代わり、前提を含めて
// 起動するコマンドを regoAllowed の形に限る（ADR-0103 決定11 の制約を外す根拠は、terraform を走らせないことにある）。
// 必ず起動するコマンドを求めるのは、選択や集約を失った入口が、許した形のコマンドだけで通らないようにするため。
var regoEntries = map[string][]*regexp.Regexp{
	"policy-rego-shard":  {shardSelect, shardOpaTest},
	"policy-rego-verify": {verifyShards},
}

// dryRunCommands は、`make -n` の出力を1つずつのコマンドにします。行末の `\` と改行はシェルと同じく消し、続く行の
// 行頭のタブを make と同じく1つ外す。空白は詰めない。
func dryRunCommands(out string) []string {
	joined := strings.ReplaceAll(out, "\\\n\t", "")
	joined = strings.ReplaceAll(joined, "\\\n", "")
	var cmds []string
	for line := range strings.SplitSeq(joined, "\n") {
		if strings.TrimSpace(line) != "" {
			cmds = append(cmds, line)
		}
	}

	return cmds
}

// disallowedCommands は、regoAllowed のどの形にも当たらないコマンドを返します。
func disallowedCommands(cmds []string) []string {
	var bad []string
	for _, c := range cmds {
		// .. を含む引数は tmp/ や conftest/plan の外を指しうる。
		if strings.Contains(c, "..") || !slices.ContainsFunc(regoAllowed, func(re *regexp.Regexp) bool { return re.MatchString(c) }) {
			bad = append(bad, c)
		}
	}

	return bad
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// runEntryCheck は、dir の下の `<入口>.txt`（make が書いた `make -n <入口>` の出力）を読み、Rego の入口が前提を含めて
// 許した形のコマンドだけを起動し、必ず起動するコマンドを欠かないことを確かめます。-makefile に名指したファイル（入口と、
// そのレシピが使う定義の置き場）に、展開のときにコマンドを走らせる構文が無いことも確かめます。入口のファイルの欠けと
// 余分、コマンドが0件の入口も落とします。
func runEntryCheck(args []string, w io.Writer) error {
	fset := flag.NewFlagSet("tf-policy entry-check", flag.ContinueOnError)
	fset.SetOutput(w)
	dir := fset.String("dir", "", "`make -n <入口>` の出力を <入口>.txt として置いた場所")
	var makefiles stringList
	fset.Var(&makefiles, "makefile", "入口とそのレシピが使う定義を持つ make のファイル（複数）")
	if err := fset.Parse(args); err != nil {
		return xerrors.Wrapf(errUsage, "%v", err)
	}
	if *dir == "" || len(makefiles) == 0 || fset.NArg() > 0 {
		return xerrors.Wrap(errUsage, "tf-policy entry-check -dir <dir> -makefile <path>...")
	}
	violations := 0
	for _, mk := range makefiles {
		raw, err := os.ReadFile(filepath.Clean(mk))
		if err != nil {
			return xerrors.Wrapf(errRead, "%s: %v", mk, err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if makeExpansion.MatchString(line) {
				fmt.Fprintf(w, "  %s:%d が展開のときにコマンドを走らせます: %s\n", mk, i+1, strings.TrimSpace(line))
				violations++
			}
		}
	}
	dirents, err := os.ReadDir(filepath.Clean(*dir))
	if err != nil {
		return xerrors.Wrapf(errRead, "%s: %v", *dir, err)
	}
	var got []string
	for _, e := range dirents {
		got = append(got, e.Name())
	}
	var want []string
	for e := range regoEntries {
		want = append(want, e+".txt")
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return xerrors.Wrapf(errRead, "%s: 入口の dry-run は %s のちょうど %d つが要ります（あったもの: %s）",
			*dir, strings.Join(want, "・"), len(want), strings.Join(got, "・"))
	}
	for _, name := range want {
		entry := strings.TrimSuffix(name, ".txt")
		raw, err := os.ReadFile(filepath.Clean(filepath.Join(*dir, name)))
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
		for _, re := range regoEntries[entry] {
			if !slices.ContainsFunc(cmds, re.MatchString) {
				fmt.Fprintf(w, "  %s が必ず起動するコマンドを欠いています: %s\n", entry, re)
				violations++
			}
		}
	}
	if violations > 0 {
		return xerrors.Wrapf(errFailed, "Rego の入口の検査で %d 件の違反があります。terraform を走らせる処理は tf- の入口に置いてください", violations)
	}
	fmt.Fprintf(w, "✅ Rego の入口 %d つが、許した形のコマンドだけを起動することを確認しました\n", len(regoEntries))

	return nil
}
