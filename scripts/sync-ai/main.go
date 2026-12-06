// Package main は、sync-ai の転送契約を Codex へ非対話で渡し、受け手が対象へ書いたかを確かめるツール。
//
//	sync-ai -contract <tmp/skills/sync-ai/ の下の契約> -target <.codex/skills/<name> か .codex/agents/<file>> ...
//	    [-model <model>] [-timeout <期間>]
//
// 移植は片方向の意味の移植で、受け手が自分の側の写しを書く。Claude が書いた転送契約をこのツールが `codex exec`
// へ標準入力で渡し、Codex が `-target` で名指しされたパスへ書く。書いてよい範囲は前置きで伝え、sandbox は
// workspace-write のまま、対象が要るディレクトリだけを書き込み可能な root へ足す。
//
// 連鎖の深さを抑えるのは前置きではなく、`tmp/skills/sync-ai/.handoff.lock` のリースである。指示は無視され得るが、
// 受け手がもう一度 handoff を始めても、リースが在る間は断られる。
//
// Codex の終了の後、作業ツリーのうち .gitignore が無視しないファイル（`git ls-files -co --exclude-standard`）の
// 内容の hash と実行権を起動の前と比べ、対象ごとに変わったファイルを報告する。終了コードは次のとおり。
//
//	0  Codex が成功し、対象のどれかが変わった
//	2  引数の誤り、契約が無い・読めない・空・symlink を経る
//	3  リースが保持されている
//	4  `codex` が PATH に無い（導入しない）
//	5  Codex は成功したが、どの対象も変わっていない
//	6  対象の外が変わった（戻さない。変更は作業ツリーに残るので、人が git status・git diff で確かめて戻す）
//	7  -timeout を過ぎて Codex を止めた
//	8  Codex 自身が失敗した（0 以外の終了コードかシグナルで終わった。Codex の終了コードは stderr へ書く）
//	1  それ以外の失敗（シグナルを受けて Codex を止めたことを含む）
//
// 実環境の資格情報を使わないが、Codex のログインはホストにあるので、ホストで実行する。
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/gitenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/reporoot"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	toolName = "sync-ai"
	// contractDir は、送信側が転送契約を書き、このツールがリースと Codex の最後の応答を置く場所。
	contractDir = "tmp/skills/sync-ai"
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
	exitCodexFailed    = 8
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
	errOutsideTargets = xerrors.New("❌ 対象の外が変わりました")
	errTimeout        = xerrors.New("❌ -timeout を過ぎたので Codex を止めました")
	errInterrupted    = xerrors.New("❌ シグナルを受けたので Codex を止めました")
	errSnapshot       = xerrors.New("❌ 作業ツリーの内容を読めません")
)

// codexExitError は、Codex が 0 以外で終わったことを表す。code は Codex の終了コード（シグナルなら -1）。
type codexExitError struct {
	code int
}

func (e *codexExitError) Error() string {
	if e.code < 0 {
		return "❌ Codex がシグナルで終わりました"
	}

	return fmt.Sprintf("❌ Codex が終了コード %d で終わりました", e.code)
}

// listFunc は、dir の作業ツリーのうち .gitignore が無視しないファイルの一覧を、`git ls-files -z` の形で返す。
type listFunc func(ctx context.Context, dir string) ([]byte, error)

// deps は、run が受け取る不純な依存。now はリースに残す時刻。
type deps struct {
	root     func() (string, error)
	lookPath func(string) (string, error)
	list     listFunc
	now      func() time.Time
}

func main() {
	root := func() (string, error) {
		if err := reporoot.Require(os.Getwd, reporoot.Toplevel); err != nil {
			return "", err
		}

		return os.Getwd()
	}

	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr, deps{root: root, lookPath: exec.LookPath, list: gitLsFiles, now: time.Now}))
}

// gitLsFiles は、dir で `git ls-files -z -co --exclude-standard` を、hook が渡す GIT_DIR などを外した env で
// 起動し、stdout を返します。env を作れなければ起動しない。0 以外で終われば git の stderr を添えたエラーにする。
func gitLsFiles(ctx context.Context, dir string) ([]byte, error) {
	env, err := gitenv.Env(os.Environ())
	if err != nil {
		return nil, err
	}

	var stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, "git", "-c", "core.hooksPath=/dev/null", "ls-files", "-z", "-co", "--exclude-standard")
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		return nil, xerrors.Wrapf(err, "git ls-files: %s", strings.TrimSpace(stderr.String()))
	}

	return out, nil
}

// execute は run を呼び、エラーを stderr へ 1 つ書いて、終了コードを返します。
//
// SIGINT・SIGTERM は run へ渡す ctx を取り消し、runCodex がそれを Codex のプロセスグループへ伝えて終了を待つ。
// Codex は別のプロセスグループで動くので、端末の Ctrl-C を直に受けるのは sync-ai だけである。受けたまま親だけが
// 先に終わるとリースが残るので、run が返る（リースを手放す）まで既定の動作へ戻さない。signal.Ignore は子へ継がれて
// 子が止まらなくなるので使わない。
func execute(args []string, stdout, stderr io.Writer, d deps) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err := run(ctx, args, stdout, stderr, d)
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
	case xerrors.As(err, &codexErr):
		return exitCodexFailed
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

	lastMessage, err := lastMessagePath(contractPath)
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

	dirs := writableRoots(targets)

	cleanup, err := prepareWritableRoots(root, dirs)
	if err != nil {
		return err
	}
	defer cleanup()

	// シグナルで ctx が取り消された後も、起動の後の hash は取る。
	gitCtx := context.WithoutCancel(ctx)

	before, err := snapshot(gitCtx, root, d.list)
	if err != nil {
		return err
	}

	_, statErr := os.Stat(filepath.Join(root, receiverWorkflow))

	codexErr := runCodex(ctx, invocation{
		path:    codexPath,
		dir:     root,
		args:    codexArgs(root, lastMessage, opts.model, dirs),
		stdin:   handoffPrompt(contract, targets, statErr == nil),
		stdout:  stdout,
		stderr:  stderr,
		timeout: opts.timeout,
		grace:   interruptGrace,
	})

	var exitErr *codexExitError
	if codexErr != nil && !xerrors.Is(codexErr, errTimeout) && !xerrors.Is(codexErr, errInterrupted) &&
		!xerrors.As(codexErr, &exitErr) {
		return codexErr
	}

	after, err := snapshot(gitCtx, root, d.list)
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
// 最後に何も書かなかった成功を失敗とする。対象の外の変更に Codex の失敗が重なれば、その失敗も文面に添える。
func verdict(codexErr error, inside, outside []change) error {
	switch {
	case len(outside) > 0 && codexErr != nil:
		return xerrors.Wrapf(errOutsideTargets, "%d 件（%v）", len(outside), codexErr)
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
