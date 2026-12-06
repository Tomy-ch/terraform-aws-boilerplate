package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// leaseFile は、handoff の連鎖を 1 段で止めるリース。環境変数ではなく作業ツリーのファイルにするのは、
// Codex がモデルの走らせるコマンドへ渡す環境を絞るためで、両方のエージェントが確実に共有するのは作業ツリーだけである。
const leaseFile = contractDir + "/.handoff.lock"

// acquireLease は、リースのファイルを排他的に作り、pid と時刻を残して、手放す関数を返します。置き場（checkPlace）が
// symlink なら作らない。既に在れば作らずに errLeaseHeld を返し、保持者と消すパスを添える。保持者は通常のファイル
// からだけ読む —— symlink や FIFO は読まずに種別を添える。古さで取り直さない —— 落ちた実行の残骸かどうかは人が決める。
func acquireLease(root string, pid int, now time.Time) (func() error, error) {
	path := filepath.Join(root, leaseFile)

	if err := checkPlace(root, true); err != nil {
		return nil, xerrors.Wrap(err, "リースの置き場を使えません")
	}

	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if xerrors.Is(err, fs.ErrExist) {
			return nil, xerrors.Wrapf(errLeaseHeld,
				"保持者: %s。handoff で起動された受け手なら、これが想定どおりの応答で、したかったことは報告へ回してください。"+
					"handoff が走っていないなら前回の実行が落ちています。消してから再実行してください: rm %q",
				leaseHolder(path), path)
		}

		return nil, xerrors.Wrap(err, "リースを作れません")
	}

	_, werr := fmt.Fprintf(f, "%s (pid %d) %s\n", toolName, pid, now.UTC().Format(time.RFC3339))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}

	release := func() error { return os.Remove(path) }

	if werr != nil {
		_ = release()

		return nil, xerrors.Wrap(werr, "リースへ保持者を書けません")
	}

	return release, nil
}

// leaseHolder は、在るリースの中身を返します。通常のファイルでなければ読まずに種別を返す。
func leaseHolder(path string) string {
	info, err := os.Lstat(path)
	if err != nil {
		return "（確かめられません: " + err.Error() + "）"
	}

	if !info.Mode().IsRegular() {
		return "（通常のファイルではないので読みません: " + info.Mode().Type().String() + "）"
	}

	body, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "（読めません: " + err.Error() + "）"
	}

	return strings.TrimSpace(string(body))
}
