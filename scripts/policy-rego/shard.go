package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"terraform-aws-boilerplate/scripts/lib/regotest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

var timeoutLine = regexp.MustCompile(`^POLICY_TEST_TIMEOUT = ([0-9]+(?:ms|s|m))$`)

// readTimeout は、timeoutDecl の POLICY_TEST_TIMEOUT の値を返します。ファイルはコメントと空行と
// `POLICY_TEST_TIMEOUT = <数>{ms,s,m}` の1行だけを持てる —— ほかの行（別の形の代入、define、ターゲットごとの代入）を
// 許すと、make が使う値とここが読む値がずれうる。外れれば ErrRead です。
func readTimeout(root string) (string, error) {
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(root, timeoutDecl)))
	if err != nil {
		return "", xerrors.Wrapf(regotest.ErrRead, "%s: %v", timeoutDecl, err)
	}
	value := ""
	for i, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		switch m := timeoutLine.FindStringSubmatch(line); {
		case line == "" || strings.HasPrefix(line, "#") && !strings.HasSuffix(line, "\\"):
			// 行末の \ のコメントは、make が次の行までコメントにする。
		case m != nil && value == "":
			value = m[1]
		default:
			return "", xerrors.Wrapf(regotest.ErrRead, "%s:%d: コメントと POLICY_TEST_TIMEOUT = <数>{ms,s,m} の1行のほかは置けません", timeoutDecl, i+1)
		}
	}
	if value == "" {
		return "", xerrors.Wrapf(regotest.ErrRead, "%s に POLICY_TEST_TIMEOUT = <数>{ms,s,m} の行がありません", timeoutDecl)
	}

	return value, nil
}

// cpuModel は、/proc/cpuinfo の最初の model name を返します。読めなければ空です。runner の性能で所要が2群に分かれる
// ので、比べる材料に出す。
func cpuModel(cpuinfo string) string {
	raw, err := os.ReadFile(filepath.Clean(cpuinfo))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "model name" {
			return strings.TrimSpace(v)
		}
	}

	return ""
}

// clearReports は、dir の下の shard の報告（verify-*-of-*.json）を消します。前の起動の報告が残ると、自分の shard の
// 突き合わせが、ほかの報告があるとして落ちる。
func clearReports(dir string) error {
	old, err := filepath.Glob(filepath.Join(dir, "verify-*-of-*.json"))
	if err != nil {
		return xerrors.Wrapf(regotest.ErrRead, "%s: %v", dir, err)
	}
	for _, p := range old {
		if err := os.Remove(p); err != nil {
			return xerrors.Wrapf(regotest.ErrRead, "%s: %v", p, err)
		}
	}

	return nil
}

func runShard(args []string, w io.Writer, root string, ci ciEnv) error {
	fset := flag.NewFlagSet("policy-rego shard", flag.ContinueOnError)
	fset.SetOutput(w)
	shard := fset.String("shard", "", "<番号>/<本数>")
	if err := fset.Parse(args); err != nil {
		return xerrors.Wrapf(regotest.ErrUsage, "%v", err)
	}
	if *shard == "" || fset.NArg() > 0 {
		return xerrors.Wrap(regotest.ErrUsage, "policy-rego shard -shard <番号>/<本数>")
	}
	k, n, err := regotest.ParseShard(*shard)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "CPU: %d（%s）\n", runtime.NumCPU(), cpuModel("/proc/cpuinfo"))

	files, problems, err := regotest.CheckTree(filepath.Join(root, policyDir))
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintf(w, "❌ %s\n", p)
		}

		return xerrors.Wrapf(regotest.ErrFailed, "Policy の形の違反 %d 種", len(problems))
	}
	timeout, err := readTimeout(root)
	if err != nil {
		return err
	}
	limit, err := time.ParseDuration(timeout)
	if err != nil {
		return xerrors.Wrapf(regotest.ErrRead, "%s の POLICY_TEST_TIMEOUT %q: %v", timeoutDecl, timeout, err)
	}
	ctx := context.Background()
	conftestOut, err := conftestVersion(ctx, root)
	if err != nil {
		return err
	}
	opaOut, err := opaVersion(ctx, root)
	if err != nil {
		return err
	}
	version, err := regotest.Parity(conftestOut, opaOut)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "✅ opa %s は Conftest の内蔵の OPA と同じ版です\n", version)

	ids, err := regotest.DeclaredTests(files)
	if err != nil {
		return err
	}
	if n > len(ids) {
		return xerrors.Wrapf(regotest.ErrNoInput, "shard の本数 %d が、宣言の Rego のテスト %d 件より多い", n, len(ids))
	}
	if len(regotest.AssignShards(ids, n)[k-1]) == 0 {
		return xerrors.Wrapf(regotest.ErrNoInput, "shard %d/%d に割り当てる Rego のテストがありません（宣言 %d 件）", k, n, len(ids))
	}
	reports := filepath.Join(root, reportsDir)
	if err := os.MkdirAll(reports, 0o750); err != nil {
		return xerrors.Wrapf(regotest.ErrRead, "%s: %v", reports, err)
	}
	if err := clearReports(reports); err != nil {
		return err
	}
	out, err := opaTest(ctx, root, timeout, regotest.ShardRegex(regotest.ShardClasses(ids, n)[k-1]))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(reports, regotest.ReportName(k, n)), out, 0o600); err != nil {
		return xerrors.Wrapf(regotest.ErrRead, "%s: %v", reports, err)
	}

	return judge(w, reports, ids, n, k, &margin{label: fmt.Sprintf("shard %d/%d", k, n), limit: limit, ci: ci})
}

// warnDivisor は、上限に対する警告の閾値の割合です（上限の 1/10 を超えたケースを名指す）。policy-timeout.mk の
// コメントが、上限を最も重いケースの1桁以上に置くとしている。
const warnDivisor = 10

// margin は、shard の報告から、上限の 1/warnDivisor を超えたケースを名指しで出すための設定です。警告で、判定は変えない。
type margin struct {
	label string
	limit time.Duration
	ci    ciEnv
}

// report は、閾値を超えたケースを長い順にすべて、CI なら ::warning:: の注釈、手元なら ⚠️ の行で出し、件数（0件も）を
// 出します。ci.summary が在れば、同じ件数と一覧を job summary へ追記する。書けなければ ErrRead です。通ったケースに
// 所要を読めないものがあれば、読めたケースの超過を出したうえで、その件数も書いて ErrRead を返す（0件と数えない）。
func (m *margin) report(w io.Writer, entries []regotest.Entry) error {
	warnAt := m.limit / warnDivisor
	over := regotest.Over(entries, warnAt)
	bad := regotest.Unmeasured(entries)
	head := fmt.Sprintf("上限 %s の 1/%d（%s）を超えたケース: %d 件", m.limit, warnDivisor, warnAt, len(over))
	if len(bad) > 0 {
		head += fmt.Sprintf("（ほかに所要を読めないケース %d 件）", len(bad))
	}
	for _, e := range over {
		msg := fmt.Sprintf("%s が %s で、上限 %s の 1/%d（%s）を超えました。テストを分ける対象です", e.CaseName(), shown(e, warnAt), m.limit, warnDivisor, warnAt)
		if m.ci.annotate {
			fmt.Fprintf(w, "::warning title=Rego のテストの所要::%s\n", msg)
		} else {
			fmt.Fprintf(w, "⚠️ %s\n", msg)
		}
	}
	fmt.Fprintf(w, "%s\n", head)
	var unmeasured error
	if len(bad) > 0 {
		unmeasured = xerrors.Wrapf(regotest.ErrRead, "所要を読めないケースが %d 件あり、上限との余裕を数えきれません（%s）", len(bad), strings.Join(bad, "、"))
	}
	if m.ci.summary == "" {
		return unmeasured
	}
	var b strings.Builder
	// 前の内容が改行で終わっていなくても、見出しを独立させる。
	fmt.Fprintf(&b, "\n### Rego のテストの所要（%s）\n\n%s\n", m.label, head)
	if len(over) > 0 {
		b.WriteString("\n| ケース | 所要 |\n| --- | --- |\n")
		for _, e := range over {
			fmt.Fprintf(&b, "| `%s` | %s |\n", e.CaseName(), shown(e, warnAt))
		}
	}
	f, err := os.OpenFile(filepath.Clean(m.ci.summary), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return xerrors.Join(unmeasured, xerrors.Wrapf(regotest.ErrRead, "job summary: %v", err))
	}
	_, werr := f.WriteString(b.String() + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return xerrors.Join(unmeasured, xerrors.Wrapf(regotest.ErrRead, "job summary: %v", werr))
	}

	return unmeasured
}

// shown は、警告に出す所要です。ミリ秒に丸めると閾値と同じ値に見えるケースは、丸めずに出す。
func shown(e regotest.Entry, warnAt time.Duration) time.Duration {
	if d := e.Elapsed(); d > warnAt {
		return d
	}

	return time.Duration(e.Duration)
}

// judge は、reports の下の報告を宣言 ids と突き合わせ、落ちたテストを名指し、通れば件数と遅いケースを出します。only が
// 0 なら n 本すべて、k なら shard k/n の報告だけを見る。m が在れば、判定の後に上限との余裕を出す（落ちたときも出し、
// 余裕を出せなかった理由も合わせて返す）。
func judge(w io.Writer, reports string, ids []regotest.TestID, n, only int, m *margin) error {
	entries, declared, err := regotest.ReadShardReports(reports, ids, n, only, w)
	if err != nil {
		return err
	}
	passed, failed, err := regotest.JudgeEntries(entries, declared)
	for _, f := range failed {
		fmt.Fprintf(w, "  %s\n", f)
	}
	if err != nil {
		if m != nil {
			return xerrors.Join(err, m.report(w, entries))
		}

		return err
	}
	fmt.Fprintf(w, "✅ Rego のテスト %d 件\n", passed)
	for _, l := range regotest.Slowest(entries, 3) {
		fmt.Fprintf(w, "  遅いケース: %s\n", l)
	}
	if m != nil {
		return m.report(w, entries)
	}

	return nil
}
