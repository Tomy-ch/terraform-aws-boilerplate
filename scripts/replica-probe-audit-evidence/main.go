// Package main は、audit-evidence の検証の中身（probe）。検証の driver（scripts/replica-test）が fixture から作った複製に
// 対して、audit-evidence に固有の確かめを段ごとに実行する。段の枠（引数・宣言・記録・公開の行・結果の書き込み）は
// scripts/lib/replica が持ち、ここは確かめの中身だけを持つ。段の間の順序は検証の入口（scripts/replica-run）が持つ。
//
//	replica-probe-audit-evidence retention -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-audit-evidence delivery -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-audit-evidence deny -decl <宣言> -run <複製の project> -work <作業> -region <region> -resident <常駐の project>
//
// aws の書き込みは、否定の確かめの要求に限る（ADR-0702 決定26・27）。どれも、拒まれなければ、この run の複製の保管庫の
// object の版を1つ変える（保持を延ばす・版を消す・mode を変える）。その害と、送る順は delivery.go の denyWeakening が持つ。
// 複製を消す操作は持たない。
package main

import (
	"os"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const tool = "replica-probe-audit-evidence"

// clock は、段が時刻を読み、待つ口。
type clock struct {
	now   func() time.Time
	sleep func(time.Duration)
}

// steps は、この binary が持つ段。宣言（scripts/replica-test/expected/audit-evidence.json）の probes と同じ集合にする
// （違えば、どの段の起動も 2 で終える）。
func steps(c clock) map[string]replica.Step {
	return map[string]replica.Step{
		"retention": {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: retention},
		"delivery":  {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: delivery(c)},
		"deny":      {Flags: []string{"region", "resident"}, Tool: replica.ToolAWS, Run: deny},
	}
}

// arnPrefix は、この run の複製が在る partition とアカウントを、記録の保管庫の鍵の ARN から返します。
func arnPrefix(rec replica.Record) (string, string, error) {
	a := strings.Split(rec.Outputs["kms_key_arn"], ":")
	if len(a) != 6 || a[0] != "arn" || a[1] == "" || !replica.AccountPattern.MatchString(a[4]) {
		return "", "", xerrors.Wrap(replica.ErrRecord, "保管庫の鍵の ARN")
	}

	return a[1], a[4], nil
}

func main() {
	os.Exit(replica.Main(tool, steps(clock{now: time.Now, sleep: time.Sleep}), os.Args[1:], replica.HostEnv()))
}
