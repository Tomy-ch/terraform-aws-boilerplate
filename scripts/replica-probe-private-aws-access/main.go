// Package main は、private-aws-access の検証の中身（probe）。検証の driver（scripts/replica-test）が fixture から作った複製に
// 対して、private-aws-access に固有の確かめを段ごとに実行する。段の枠（引数・宣言・記録・公開の行・結果の書き込み）は
// scripts/lib/replica が持ち、ここは確かめの中身だけを持つ。段の間の順序は検証の入口（scripts/replica-run）が持つ。
//
//	replica-probe-private-aws-access endpoints -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-private-aws-access policy -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-private-aws-access alarm -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-private-aws-access deny -decl <宣言> -run <複製の project> -work <作業> -region <region> -resident <常駐の project>
//	replica-probe-private-aws-access oob-inject -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-private-aws-access oob-plan -decl <宣言> -run <複製の project> -work <作業> -fixture <検証の fixture>
//	replica-probe-private-aws-access oob-restore -decl <宣言> -run <複製の project> -work <作業> -fixture <検証の fixture>
//	replica-probe-private-aws-access oob-verify -decl <宣言> -run <複製の project> -work <作業> -region <region>
//
// 複製を変えるのは、この run の endpoint の関連付けの書き換え（oob-inject）と、それを宣言へ戻す、保存した plan の apply
// （oob-restore）に限る。deny が打つ EC2 の書き込みの形の要求は、どれも何も変えない --dry-run で、ほかの要求は読み取り
// （ADR-0702 決定26・27）。資源を作る操作と消す操作は持たない。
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
		"endpoints":   {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: endpoints},
		"policy":      {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: policy},
		"alarm":       {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: alarm},
		"deny":        {Flags: []string{"region", "resident"}, Tool: replica.ToolAWS, Run: deny},
		"oob-inject":  {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: oobInject},
		"oob-plan":    {Flags: []string{"fixture"}, Fixture: "replica", Tool: replica.ToolTerraform, Run: oobPlan},
		"oob-restore": {Flags: []string{"fixture"}, Fixture: "replica", Tool: replica.ToolTerraform, Run: oobRestore},
		"oob-verify":  {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: oobVerify},
	}
}

func main() {
	os.Exit(replica.Main(tool, steps(), os.Args[1:], replica.HostEnv()))
}
