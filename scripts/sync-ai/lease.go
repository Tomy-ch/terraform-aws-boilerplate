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

// acquireLease は、リースのファイルを排他的に作り、pid と時刻を残して、手放す関数を返します。既に在れば作らずに
// errLeaseHeld を返し、その中身（保持者）と消すパスを添える。古さで取り直さない —— 落ちた実行の残骸かどうかは人が決める。
func acquireLease(root string, pid int, now time.Time) (func() error, error) {
	path := filepath.Join(root, leaseFile)

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, xerrors.Wrap(err, "リースの置き場を作れません")
	}

	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if xerrors.Is(err, fs.ErrExist) {
			holder, _ := os.ReadFile(filepath.Clean(path))

			return nil, xerrors.Wrapf(errLeaseHeld,
				"保持者: %s。handoff で起動された受け手なら、これが想定どおりの応答で、したかったことは報告へ回してください。"+
					"handoff が走っていないなら前回の実行が落ちています。消してから再実行してください: rm %q",
				strings.TrimSpace(string(holder)), path)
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
