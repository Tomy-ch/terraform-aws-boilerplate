// Package main は、private-aws-access の検証の中身（probe）。検証の driver（scripts/replica-test）が fixture から作った複製に
// 対して、private-aws-access に固有の確かめを段ごとに実行する。段の枠（引数・宣言・記録・公開の行・結果の書き込み）は
// scripts/lib/replica が持ち、ここは確かめの中身だけを持つ。段の間の順序は make が持つ。
//
//	replica-probe-private-aws-access endpoints -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-private-aws-access policy -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-private-aws-access alarm -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-private-aws-access deny -decl <宣言> -run <複製の project> -work <作業> -region <region> -resident <常駐の project>
//
// aws の書き込みは、何も変えない --dry-run の要求（deny）に限る（ADR-0702 決定27）。資源を作る操作と消す操作は持たない。
package main

import (
	"os"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

const tool = "replica-probe-private-aws-access"

// steps は、この binary が持つ段。宣言（scripts/replica-test/expected/private-aws-access.json）の probes と同じ集合にする
// （違えば、どの段の起動も 2 で終える）。
func steps() map[string]replica.Step {
	return map[string]replica.Step{
		"endpoints": {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: endpoints},
		"policy":    {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: policy},
		"alarm":     {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: alarm},
		"deny":      {Flags: []string{"region", "resident"}, Tool: replica.ToolAWS, Run: deny},
	}
}

func main() {
	os.Exit(replica.Main(tool, steps(), os.Args[1:], replica.HostEnv()))
}
