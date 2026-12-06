// Package main は、sync-ai の転送契約を Codex へ非対話で渡し、受け手が対象へ書いたかを確かめるツール。
//
//	sync-ai -contract <tmp/skills/sync-ai/ の下の契約> -target <.codex/skills/<name> か .codex/agents/<file>> ...
//	    [-model <model>] [-timeout <期間>]
//
// 移植は片方向の意味の移植で、受け手が自分の側の写しを書く。Claude が書いた転送契約をこのツールが `codex exec`
// へ標準入力で渡し、Codex が `-target` で名指しされたパスへ書く。書いてよい範囲は前置きで伝え、sandbox は
// workspace-write のまま `.codex/` を書き込み可能な root へ足す。
//
// 連鎖の深さを抑えるのは前置きではなく、`tmp/skills/sync-ai/.handoff.lock` のリースである。指示は無視され得るが、
// 受け手がもう一度 handoff を始めても、リースが在る間は断られる。
//
// Codex の終了の後、`.codex/` の下のファイルの内容の hash を起動の前と比べ、対象ごとに変わったファイルを報告する。
// 終了コードは次のとおり。
//
//	0  Codex が成功し、対象のどれかが変わった
//	2  引数の誤り、契約が無い・読めない・空
//	3  リースが保持されている
//	4  `codex` が PATH に無い（導入しない）
//	5  Codex は成功したが、どの対象も変わっていない
//	6  対象の外の `.codex/` が変わった
//	7  -timeout を過ぎて Codex を止めた
//	1  それ以外の失敗（Codex がシグナルで終わったことを含む）
//
// ほかは Codex 自身の終了コードである。実環境の資格情報を使わないが、Codex のログインはホストにあるので、
// ホストで実行する。
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/reporoot"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	toolName = "sync-ai"
	// contractDir は、送信側が転送契約を書き、このツールがリースと Codex の最後の応答を置く場所。
	contractDir = "tmp/skills/sync-ai"
	// codexDir は、受け手の Codex が書く場所。sandbox の書き込み可能な root として足す。
	codexDir = ".codex"
	// receiverWorkflow は、Codex 側でスキルを作成・更新する手順。在れば前置きでそれを使わせる。
	receiverWorkflow = ".codex/skills/manage-skill/SKILL.md"
	// defaultTimeout は、Codex 1 回の上限。`codex exec` は上限を持たないので、ここで切る。
	defaultTimeout = 30 * time.Minute
)

const (
	exitUsage          = 2
	exitLeaseHeld      = 3
	exitCodexAbsent    = 4
	exitNoChange       = 5
	exitOutsideTargets = 6
	exitTimeout        = 7
	exitFailure        = 1
)

var (
	errUsage = xerrors.New("❌ 使い方: sync-ai -contract <" + contractDir +
		"/ の下の契約> -target <.codex/skills/<name> か .codex/agents/<file>> ... [-model <model>] [-timeout <期間>]")
	errContract       = xerrors.New("❌ 転送契約を読めません")
	errTarget         = xerrors.New("❌ 対象は .codex/skills/ か .codex/agents/ の下のパスに限ります")
	errLeaseHeld      = xerrors.New("❌ 別の handoff がリースを保持しています")
	errCodexAbsent    = xerrors.New("❌ codex が PATH に見つかりません。このツールは codex を導入しません。所見として報告してください")
	errNoChange       = xerrors.New("❌ Codex は成功を返しましたが、どの対象も変わっていません")
	errOutsideTargets = xerrors.New("❌ 対象の外の .codex/ が変わりました")
	errTimeout        = xerrors.New("❌ -timeout を過ぎたので Codex を止めました")
	errSnapshot       = xerrors.New("❌ .codex/ の内容を読めません")
)

// codexExitError は、Codex が 0 以外で終わったことを表す。code は Codex の終了コード（シグナルなら -1）。
type codexExitError struct {
	code int
}

func (e *codexExitError) Error() string {
	return fmt.Sprintf("❌ Codex が終了コード %d で終わりました", e.code)
}

// deps は、run が受け取る不純な依存。now はリースに残す時刻。
type deps struct {
	root     func() (string, error)
	lookPath func(string) (string, error)
	now      func() time.Time
}

func main() {
	root := func() (string, error) {
		if err := reporoot.Require(os.Getwd, reporoot.Toplevel); err != nil {
			return "", err
		}

		return os.Getwd()
	}

	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr, deps{root: root, lookPath: exec.LookPath, now: time.Now}))
}

// execute は run を呼び、エラーを stderr へ 1 つ書いて、終了コードを返します。
func execute(args []string, stdout, stderr io.Writer, d deps) int {
	err := run(context.Background(), args, stdout, stderr, d)
	if err == nil {
		return 0
	}

	if !xerrors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
	}

	return exitCode(err)
}

// exitCode は、run のエラーを終了コードへ写します。flag.ErrHelp は使い方の誤りと同じ 2 にする。
func exitCode(err error) int {
	var codexErr *codexExitError

	switch {
	case err == nil:
		return 0
	case xerrors.Is(err, errUsage), xerrors.Is(err, errContract), xerrors.Is(err, errTarget), xerrors.Is(err, flag.ErrHelp):
		return exitUsage
	case xerrors.Is(err, errLeaseHeld):
		return exitLeaseHeld
	case xerrors.Is(err, errCodexAbsent):
		return exitCodexAbsent
	case xerrors.Is(err, errNoChange):
		return exitNoChange
	case xerrors.Is(err, errOutsideTargets):
		return exitOutsideTargets
	case xerrors.Is(err, errTimeout):
		return exitTimeout
	case xerrors.As(err, &codexErr) && codexErr.code > 0:
		return codexErr.code
	default:
		return exitFailure
	}
}

// run は、Codex の出力を stdout・stderr へそのまま流します。Codex を起動できた後は、失敗しても報告を書いてから返す。
func run(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) error {
	opts, err := parseArgs(args, stderr)
	if err != nil {
		return err
	}

	root, err := d.root()
	if err != nil {
		return err
	}

	targets := make([]string, 0, len(opts.targets))
	for _, raw := range opts.targets {
		target, err := validateTarget(root, raw)
		if err != nil {
			return err
		}

		targets = append(targets, target)
	}

	contractPath, contract, err := readContract(root, opts.contract)
	if err != nil {
		return err
	}

	codexPath, err := d.lookPath("codex")
	if err != nil {
		return xerrors.Wrap(errCodexAbsent, err.Error())
	}

	release, err := acquireLease(root, os.Getpid(), d.now())
	if err != nil {
		return err
	}

	defer func() {
		if err := release(); err != nil {
			fmt.Fprintf(stderr, "%s: ⚠️ リースを手放せません: %v\n", toolName, err)
		}
	}()

	before, err := snapshot(root)
	if err != nil {
		return err
	}

	_, statErr := os.Stat(filepath.Join(root, receiverWorkflow))
	lastMessage := contractPath[:len(contractPath)-len(filepath.Ext(contractPath))] + ".last-message.md"

	// 同じ端末の Ctrl-C で親だけが先に終わるとリースが残る。受け取って捨て、子の終了を待ってから手放す。
	// signal.Ignore は子へ継がれて子が止まらなくなるので使わない。
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	codexErr := runCodex(ctx, invocation{
		path:    codexPath,
		dir:     root,
		args:    codexArgs(root, lastMessage, opts.model),
		stdin:   handoffPrompt(contract, targets, statErr == nil),
		stdout:  stdout,
		stderr:  stderr,
		timeout: opts.timeout,
	})

	var exitErr *codexExitError
	if codexErr != nil && !xerrors.Is(codexErr, errTimeout) && !xerrors.As(codexErr, &exitErr) {
		return codexErr
	}

	after, err := snapshot(root)
	if err != nil {
		return err
	}

	inside, outside := partition(diffSnapshots(before, after), targets)

	if err := writeReport(stdout, targets, inside, outside, lastMessage); err != nil {
		return err
	}

	return verdict(codexErr, inside, outside)
}

// verdict は、Codex の終わり方と変更から、run の結果を決めます。対象の外の変更を最も重く扱い、次に Codex の失敗、
// 最後に何も書かなかった成功を失敗とする。
func verdict(codexErr error, inside, outside []change) error {
	switch {
	case len(outside) > 0:
		return xerrors.Wrapf(errOutsideTargets, "%d 件", len(outside))
	case codexErr != nil:
		return codexErr
	case len(inside) == 0:
		return errNoChange
	default:
		return nil
	}
}
