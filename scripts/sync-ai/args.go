package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// targetRoots は、Codex に書かせてよい対象の親。
var targetRoots = []string{".codex/skills/", ".codex/agents/"}

type options struct {
	contract string
	targets  []string
	model    string
	timeout  time.Duration
}

// parseArgs は引数を解釈します。契約と対象のどちらかが無い、正でない -timeout、余った引数は errUsage にする。
// -h は flag.ErrHelp を返し、使い方を stderr へ書く。
func parseArgs(args []string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet(toolName, flag.ContinueOnError)
	fs.SetOutput(stderr)

	var o options

	fs.StringVar(&o.contract, "contract", "", "転送契約のパス（"+contractDir+"/ の下）")
	fs.Func("target", "Codex が書いてよいパス（繰り返し可）", func(v string) error {
		o.targets = append(o.targets, v)

		return nil
	})
	fs.StringVar(&o.model, "model", "", "Codex のモデル（codex exec -m へ渡す）")
	fs.DurationVar(&o.timeout, "timeout", defaultTimeout, "Codex 1 回の上限")

	if err := fs.Parse(args); err != nil {
		if xerrors.Is(err, flag.ErrHelp) {
			return options{}, err
		}

		return options{}, xerrors.Wrap(errUsage, err.Error())
	}

	switch {
	case fs.NArg() > 0:
		return options{}, xerrors.Wrap(errUsage, "余った引数: "+strings.Join(fs.Args(), " "))
	case o.contract == "":
		return options{}, xerrors.Wrap(errUsage, "-contract がありません")
	case len(o.targets) == 0:
		return options{}, xerrors.Wrap(errUsage, "-target がありません")
	case o.timeout <= 0:
		return options{}, xerrors.Wrap(errUsage, "-timeout は正の期間です")
	}

	return o, nil
}

// validateTarget は、対象をリポジトリ直下からの slash 区切りの相対パスに正規化して返します。targetRoots のどれかの
// 真下より深くにないもの、root から対象までの途中（root 自身を除く）に symlink を持つものは errTarget にする。
// 対象はまだ無くてよい。
func validateTarget(root, raw string) (string, error) {
	if raw == "" || filepath.IsAbs(raw) {
		return "", xerrors.Wrap(errTarget, raw)
	}

	target := filepath.ToSlash(filepath.Clean(raw))

	inside := false
	for _, prefix := range targetRoots {
		if strings.HasPrefix(target, prefix) && len(target) > len(prefix) {
			inside = true
		}
	}

	if !inside {
		return "", xerrors.Wrap(errTarget, raw)
	}

	current := root
	for part := range strings.SplitSeq(target, "/") {
		current = filepath.Join(current, part)

		info, err := os.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) {
				break
			}

			return "", xerrors.Wrap(errTarget, err.Error())
		}

		if info.Mode()&os.ModeSymlink != 0 {
			return "", xerrors.Wrap(errTarget, raw+" の途中の "+current+" が symlink です")
		}
	}

	return target, nil
}

// readContract は、契約のパスを root から解決して読み、絶対パスと本文を返します。本文はそのまま Codex へ渡るので、
// contractDir の真下より深くにないパスは読まない。読めない・空白だけのものも errContract にする。
func readContract(root, candidate string) (string, string, error) {
	path := candidate
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}

	path = filepath.Clean(path)
	dir := filepath.Join(root, contractDir) + string(filepath.Separator)

	if !strings.HasPrefix(path, dir) {
		return "", "", xerrors.Wrap(errContract, candidate+" は "+contractDir+"/ の下にありません")
	}

	body, err := os.ReadFile(path)
	if err != nil {
		return "", "", xerrors.Wrap(errContract, err.Error())
	}

	if strings.TrimSpace(string(body)) == "" {
		return "", "", xerrors.Wrap(errContract, candidate+" が空です")
	}

	return path, string(body), nil
}
