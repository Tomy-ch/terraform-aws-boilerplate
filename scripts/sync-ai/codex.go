package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// interruptGrace は、Codex を止めるときに SIGINT を送ってから、強制終了するまでの猶予。
const interruptGrace = 30 * time.Second

// groupPollInterval は、止めた Codex のプロセスグループが消えたかを確かめる間隔。
const groupPollInterval = 50 * time.Millisecond

type invocation struct {
	path    string
	dir     string
	args    []string
	stdin   string
	stdout  io.Writer
	stderr  io.Writer
	timeout time.Duration
	// grace は、SIGINT から強制終了までの猶予。
	grace time.Duration
}

// codexArgs は、`codex` に続ける引数を返します。承認は求めず（-a never。exec の下ではなく最上位の option）、
// sandbox は workspace-write のまま、dirs（root からの相対パス）を書き込み可能な root へ足す。workspace-write は
// 作業ディレクトリの下でも `.codex/` を読み取り専用に保つので、対象を書かせるには --add-dir（"Additional
// directories that should be writable alongside the primary workspace"）が要る。model が空なら -m を渡さない。
func codexArgs(root, lastMessage, model string, dirs []string) []string {
	args := []string{
		"-a", "never",
		"exec",
		"--sandbox", "workspace-write",
	}

	for _, dir := range dirs {
		args = append(args, "--add-dir", filepath.Join(root, filepath.FromSlash(dir)))
	}

	args = append(args,
		"--cd", root,
		"--color", "never",
		"-o", lastMessage,
	)

	if model != "" {
		args = append(args, "-m", model)
	}

	return append(args, "-")
}

// writableRoots は、対象を書くのに要るディレクトリを、重複を除いて現れた順に返します。スキルは
// `.codex/skills/<name>`、役は 1 ファイルずつの root を置けないので `.codex/agents` とする。
func writableRoots(targets []string) []string {
	var dirs []string

	for _, target := range targets {
		dir := ".codex/agents"

		if rest, ok := strings.CutPrefix(target, ".codex/skills/"); ok {
			name, _, _ := strings.Cut(rest, "/")
			dir = ".codex/skills/" + name
		}

		if !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}

	return dirs
}

// prepareWritableRoots は、dirs のうち無いディレクトリを作り、作ったもののうち空のディレクトリのまま残ったものを
// 消す関数を返します。新しいスキルの root も、Codex の起動の時点で在るようにする。後始末は rmdir だけを使うので、
// 作ったパスへ Codex が置いたファイルや symlink は消さない。
func prepareWritableRoots(root string, dirs []string) (func(), error) {
	var created []string

	cleanup := func() {
		for _, dir := range slices.Backward(created) {
			_ = syscall.Rmdir(dir)
		}
	}

	for _, dir := range dirs {
		current := root
		for part := range strings.SplitSeq(dir, "/") {
			current = filepath.Join(current, part)

			if _, err := os.Lstat(current); err == nil {
				continue
			} else if !os.IsNotExist(err) {
				cleanup()

				return nil, xerrors.Wrap(err, "書き込み可能な root を確かめられません")
			}

			if err := os.Mkdir(current, 0o750); err != nil {
				cleanup()

				return nil, xerrors.Wrap(err, "書き込み可能な root を作れません")
			}

			created = append(created, current)
		}
	}

	return cleanup, nil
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
// errTimeout、ctx が取り消されて止めたなら errInterrupted、起動できなければそのエラーを返す。ctx が起動の前に
// 取り消されていれば起動しない。Codex は自身のプロセスグループで起動し、止めるときはグループへ SIGINT を送り、
// inv.grace の間にグループが消えなければ強制終了する。止めたときは、グループが消えるか強制終了するまで返らない。
func runCodex(ctx context.Context, inv invocation) error {
	if ctx.Err() != nil {
		return xerrors.Wrap(errInterrupted, "codex を起動する前")
	}

	limited, cancel := context.WithTimeout(ctx, inv.timeout)
	defer cancel()

	cmd := &exec.Cmd{
		Path:        inv.path,
		Args:        append([]string{"codex"}, inv.args...),
		Dir:         inv.dir,
		Stdin:       strings.NewReader(inv.stdin),
		Stdout:      inv.stdout,
		Stderr:      inv.stderr,
		WaitDelay:   inv.grace,
		SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
	}

	if err := cmd.Start(); err != nil {
		return xerrors.Wrap(err, "codex を起動できません")
	}

	pgid := cmd.Process.Pid
	stopped := make(chan struct{})

	stop := context.AfterFunc(limited, func() {
		defer close(stopped)

		stopGroup(pgid, inv.grace)
	})

	err := cmd.Wait()

	if !stop() {
		<-stopped

		if ctx.Err() != nil {
			return errInterrupted
		}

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

// stopGroup は、プロセスグループ pgid へ SIGINT を送り、grace の間に消えなければ SIGKILL を送ります。
func stopGroup(pgid int, grace time.Duration) {
	_ = syscall.Kill(-pgid, syscall.SIGINT)

	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if xerrors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
			return
		}

		time.Sleep(groupPollInterval)
	}

	_ = syscall.Kill(-pgid, syscall.SIGKILL)
}
