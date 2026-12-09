// Package main は、state-backend の検証の中身（probe）。検証の driver（scripts/replica-test）が fixture から作った複製に
// 対して、state-backend に固有の確かめを段ごとに実行する。段の枠（引数・宣言・記録・公開の行・結果の書き込み）は
// scripts/lib/replica が持ち、ここは確かめの中身だけを持つ。段の間の順序は検証の入口（scripts/replica-run）が持つ。
//
//	replica-probe-state-backend backend-write -decl <宣言> -run <複製の project> -work <作業> -fixture <backend-write の構成>
//	replica-probe-state-backend e2e -decl <宣言> -run <複製の project> -work <作業> -region <region>
//	replica-probe-state-backend deny -decl <宣言> -run <複製の project> -work <作業> -region <region> -resident <常駐の project>
//
// aws の書き込みは、この run の複製の資源と、拒まれなければ何も変えない否定の確かめの要求に限る（ADR-0702 決定26・27）。
// 対象は、apply の記録の Bucket と鍵の ID から取る。
// 複製を消す操作は持たない（版を消す段は検証の driver が持つ）。
package main

import (
	"os"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

const tool = "replica-probe-state-backend"

// steps は、この binary が持つ段。宣言（scripts/replica-test/expected/state-backend.json）の probes と同じ集合にする
// （違えば、どの段の起動も 2 で終える）。
func steps() map[string]replica.Step {
	return map[string]replica.Step{
		"backend-write": {Flags: []string{"fixture"}, Fixture: "backend-write", Tool: replica.ToolTerraform, Run: backendWrite},
		"e2e":           {Flags: []string{"region"}, Tool: replica.ToolAWS, Run: e2e},
		"deny":          {Flags: []string{"region", "resident"}, Tool: replica.ToolAWS, Run: deny},
	}
}

func main() {
	os.Exit(replica.Main(tool, steps(), os.Args[1:], replica.HostEnv()))
}
