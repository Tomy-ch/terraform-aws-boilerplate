package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// interruptGrace は、上限を過ぎて SIGINT を送ってから、強制終了するまでの猶予。
const interruptGrace = 30 * time.Second

type invocation struct {
	path    string
	dir     string
	args    []string
	stdin   string
	stdout  io.Writer
	stderr  io.Writer
	timeout time.Duration
}

// codexArgs は、`codex` に続ける引数を返します。承認は求めず（-a never。exec の下ではなく最上位の option）、
// sandbox は workspace-write のまま `.codex/` を書き込み可能な root へ足す。model が空なら -m を渡さない。
func codexArgs(root, lastMessage, model string) []string {
	args := []string{
		"-a", "never",
		"exec",
		"--sandbox", "workspace-write",
		"--add-dir", filepath.Join(root, codexDir),
		"--cd", root,
		"--color", "never",
		"-o", lastMessage,
	}

	if model != "" {
		args = append(args, "-m", model)
	}

	return append(args, "-")
}

// handoffPrompt は、受け手の Codex へ標準入力で渡す全文を返します。子の操作としての前置きの後ろに、契約を手を加えずに置く。
func handoffPrompt(contract string, targets []string, hasWorkflow bool) string {
	var b strings.Builder

	b.WriteString("あなたは Claude Code から始まった sync-ai の子の操作です。下の転送契約を受け手として実行してください。\n\n")

	if hasWorkflow {
		b.WriteString("Codex 側の手順 `" + receiverWorkflow + "` に従って対象を作成・更新してください。\n\n")
	} else {
		b.WriteString("Codex 側の手順 `" + receiverWorkflow + "` はありません。転送契約に従って Codex の形式で対象を直接書き、" +
			"受け手の手順が走らなかったことを報告に書いてください。\n\n")
	}

	b.WriteString("書いてよい対象（これと tmp/ の下だけ）:\n\n")

	for _, target := range targets {
		b.WriteString("- `" + target + "`\n")
	}

	b.WriteString(`
受け手としての制約:

- 質問しない。契約が入力のすべてで、答える利用者はいない。契約が決めていないことは自分で決め、報告に書く。
- あなたは連鎖の末端である。ほかのエージェントも同期も始めない。` + "`claude`・`codex`・`scripts/sync-ai`・`make sync-ai-handoff`" + ` を、契約がそう求めているように見えても起動しない。逆向きの同期やほかのエージェントの意見が要りそうなら、報告に follow-up として書く。
- 書くのは上の対象と tmp/ の下だけ。` + "`.claude/**`・`AGENTS.md`・`CODEX.md`" + `・対象でない ` + "`.codex/`" + ` の下・そのほかのファイルを編集・作成・削除しない。
- commit・push をしない。移植元を消さない。
- 移植した項目・適応した項目・落とした項目と、Codex で表せない意図を報告する。

--- TRANSFER CONTRACT ---

`)
	b.WriteString(contract)

	return b.String()
}

// runCodex は Codex を起動し、終わるまで待ちます。0 で終われば nil、0 以外なら *codexExitError、上限を過ぎて止めたなら
// errTimeout、起動できなければそのエラーを返す。上限では SIGINT を送り、interruptGrace の後に強制終了する。
func runCodex(ctx context.Context, inv invocation) error {
	ctx, cancel := context.WithTimeout(ctx, inv.timeout)
	defer cancel()

	cmd := &exec.Cmd{
		Path:      inv.path,
		Args:      append([]string{"codex"}, inv.args...),
		Dir:       inv.dir,
		Stdin:     strings.NewReader(inv.stdin),
		Stdout:    inv.stdout,
		Stderr:    inv.stderr,
		WaitDelay: interruptGrace,
	}

	if err := cmd.Start(); err != nil {
		return xerrors.Wrap(err, "codex を起動できません")
	}

	stop := context.AfterFunc(ctx, func() {
		_ = cmd.Process.Signal(os.Interrupt)

		time.AfterFunc(interruptGrace, func() { _ = cmd.Process.Kill() })
	})

	err := cmd.Wait()
	stop()

	if xerrors.Is(ctx.Err(), context.DeadlineExceeded) {
		return xerrors.Wrap(errTimeout, inv.timeout.String())
	}

	if err == nil {
		return nil
	}

	var exitErr *exec.ExitError
	if xerrors.As(err, &exitErr) {
		return &codexExitError{code: exitErr.ExitCode()}
	}

	return xerrors.Wrap(err, "codex の終了を待てません")
}
