// Package harden は、各 job の先頭に置く bullfrog の step の三つ組（本体・回復・再試行）の形を持ちます（ADR-0702 決定20）。
// 本体は落ちても job を進め（continue-on-error）、回復の step は本体が成功しなかったときだけ apt の索引を更新し、
// apt の取得元の一覧へ別のクラウドの公式のミラーを加え、agent の配布元が応答するかを確かめます。再試行は同じ条件で
// 本体と同じ設定で走り、落ちれば job を落とします。生成は egress が、検査の job と
// 書き込みの job で if:・continue-on-error:・run: を拒む規則の例外は oidc-job-lint と contents-write-lint が、
// この形を読みます。
package harden

import (
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/workflow"
)

const (
	// Action は step を見つける錨。SHA は pin-actions が書くので、名前だけを見る。
	Action = "bullfrogsec/bullfrog"
	// ID は本体の step の id。回復と再試行の step の if: がこれを名指す。
	ID = "harden-runner"
	// RetryID は再試行の step の id。Guard がこれを名指す。
	RetryID = "harden-runner-retry"
	// RetryIf は回復と再試行の step の条件。`!= 'success'` にする理由は scripts/README.md の lib/harden の行が持つ。
	RetryIf = "steps." + ID + ".outcome != 'success'"
	// Guard は、三つ組の後ろで status の関数（workflow.StatusFunc）を持つ step の if: が先頭に持つ条件
	// （ADR-0702 決定20）。
	Guard = "(steps." + ID + ".outcome == 'success' || steps." + RetryID + ".outcome == 'success')"
)

// Head は本体の step の、uses: の前の行です。
func Head() []string {
	return []string{
		"      - name: Harden the runner",
		"        id: " + ID,
		"        continue-on-error: true",
	}
}

// recoveryScript は回復の step の run: の本文（字下げ無し）。
//   - sudo が無いのは、本体が agent を起動した後で落ちた場合で、何もせずに再試行へ進む。
//   - bullfrog は apt の索引を update せずに install するので、先に更新する。応答しないミラーで止まらないよう上限を置く。
//   - runner の一覧のミラーがそろって .deb を返さない障害に備え、一覧に無い別のクラウドの公式のミラーを
//     最優先で加える。取った .deb は apt が索引の hash と照合する。
//   - agent の取得元（bullfrog の download_agent.sh が名指す版）が応答するまで、間を広げて確かめる。取ったものは
//     gzip --test に渡すだけで、書きも実行もしない。
//
// 最悪の時間は update 25 秒 + 待ち 45 秒 + 確認 4 × 8 秒 = 102 秒で、Recovery の timeout-minutes: 2 に収まる。
var recoveryScript = []string{
	`sudo -n true 2>/dev/null || { echo "::warning::sudo is unavailable; skipping the preparation"; exit 0; }`,
	`sudo timeout --kill-after=5 20 apt-get update || echo "::warning::apt-get update did not finish; keeping the current index"`,
	`list=/etc/apt/apt-mirrors.txt`,
	`sources=/etc/apt/sources.list.d/ubuntu.sources`,
	`grep -qs "mirror+file:$list" "$sources" || echo "::warning::apt does not read $list; the fallback mirror has no effect"`,
	`if grep -qsE '^[^#]*azure\.archive\.ubuntu\.com' "$list"; then`,
	`  fallback=http://us-east-1.ec2.archive.ubuntu.com/ubuntu/`,
	`else`,
	`  fallback=http://azure.archive.ubuntu.com/ubuntu/`,
	`fi`,
	`if [ -n "$(tail -c1 "$list" 2>/dev/null)" ]; then echo | sudo tee -a "$list" >/dev/null || echo "::warning::could not end the apt mirror list with a newline"; fi`,
	`printf '%s\tpriority:0\n' "$fallback" | sudo tee -a "$list" >/dev/null || echo "::warning::could not add the fallback apt mirror"`,
	`for wait in 0 10 15 20; do`,
	`  sleep "$wait"`,
	`  if curl --fail --silent --show-error --location --max-time 8 https://github.com/bullfrogsec/agent/releases/download/v0.11.2/agent-amd64.tar.gz | gzip --test; then`,
	`    exit 0`,
	`  fi`,
	`done`,
	`echo "::warning::the agent download source did not respond; retrying anyway"`,
	`exit 1`,
}

// RecoveryScript は回復の step の run: の本文の各行を、字下げ無しで返します。
func RecoveryScript() []string {
	return append([]string(nil), recoveryScript...)
}

// Recovery は回復の step の全体です。timeout-minutes は、recoveryScript の最悪の時間に余裕を持たせた上限。
func Recovery() []string {
	out := make([]string, 0, 5+len(recoveryScript))
	out = append(out,
		"      - name: Prepare to retry hardening the runner",
		"        if: "+RetryIf,
		"        continue-on-error: true",
		"        timeout-minutes: 2",
		"        run: |",
	)
	for _, l := range recoveryScript {
		out = append(out, "          "+l)
	}
	return out
}

// RetryHead は再試行の step の、uses: の前の行です。
func RetryHead() []string {
	return []string{
		"      - name: Harden the runner (retry)",
		"        id: " + RetryID,
		"        if: " + RetryIf,
	}
}

// Render は、本体の uses: 行と with: の行から、三つ組の全体を返します。
func Render(uses string, with []string) []string {
	out := Head()
	out = append(out, uses)
	out = append(out, with...)
	out = append(out, Recovery()...)
	out = append(out, RetryHead()...)
	out = append(out, uses)
	out = append(out, with...)
	return out
}

// GeneratedLines は、job の先頭の3つの step が生成した三つ組の頭（Head・Recovery・RetryHead）と一字一句同じで、
// 本体と再試行が bullfrog を uses に持つとき、lint が見逃す行の番号を返します。本体の continue-on-error:、
// 回復の step の name: の後ろのすべての行、再試行の if: である。形が違えば空を返す。
// uses: と with: が本体と再試行で揃っていることは egress の検査（必須の check）が持つ。この除外はそれを前提にする。
func GeneratedLines(job workflow.Job) map[int]bool {
	steps := workflow.SplitSteps(job)
	if len(steps) < 3 {
		return nil
	}
	head, retry := Head(), RetryHead()
	if !startsWith(steps[0], head) || !IsRecovery(steps[1]) || !startsWith(steps[2], retry) {
		return nil
	}
	if !usesBullfrog(steps[0].Lines[len(head)]) || !usesBullfrog(steps[2].Lines[len(retry)]) {
		return nil
	}
	out := map[int]bool{steps[0].Lines[2].Number: true, steps[2].Lines[2].Number: true}
	for _, l := range steps[1].Lines[1:] {
		out[l.Number] = true
	}
	return out
}

// IsRecovery は、step が Recovery と一字一句同じ行だけを持つかを返します。後ろの空行とコメントも許さない。
func IsRecovery(st workflow.Step) bool {
	want := Recovery()
	if len(st.Lines) != len(want) {
		return false
	}
	for i, w := range want {
		if st.Lines[i].Text != w {
			return false
		}
	}
	return true
}

func startsWith(st workflow.Step, head []string) bool {
	if len(st.Lines) <= len(head) {
		return false
	}
	for i, h := range head {
		if st.Lines[i].Text != h {
			return false
		}
	}
	return true
}

func usesBullfrog(l workflow.Line) bool {
	return strings.HasPrefix(l.Text, "        uses: "+Action+"@")
}
