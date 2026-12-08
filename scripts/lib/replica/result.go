package replica

import (
	"os"
	"path/filepath"
	"strconv"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// ResultsDir は、段ごとの終了コードを置く、作業ディレクトリからの相対の名前。
const ResultsDir = "results"

// ErrPrecondition は、段の前提（記録・作業ファイル・置き場）が無く、道具を起動しないことを表します。
var ErrPrecondition = xerrors.New("❌ 前提が無いので、この目的の道具を起動しません")

// Files は、結果と作業ファイルの書き込みに使う file の操作。
type Files struct {
	MkdirAll  func(string, os.FileMode) error
	WriteFile func(string, []byte, os.FileMode) error
}

// WriteResult は、段の終了コードを作業ディレクトリの results/<段> へ書きます。
func WriteResult(f Files, work, step string, code int) error {
	dir := filepath.Join(work, ResultsDir)
	if err := f.MkdirAll(dir, 0o700); err != nil {
		return xerrors.Wrap(ErrPrecondition, "段の結果の置き場を作れません")
	}

	if err := f.WriteFile(filepath.Join(dir, step), []byte(strconv.Itoa(code)+"\n"), 0o600); err != nil {
		return xerrors.Wrap(ErrPrecondition, "段の結果を書けません")
	}

	return nil
}

// ResetResults は、steps のすべての段の結果を2（判定できない）で置き直します。
func ResetResults(f Files, work string, steps []string) error {
	for _, s := range steps {
		if err := WriteResult(f, work, s, 2); err != nil {
			return xerrors.Wrap(ErrPrecondition, "段の結果を置き直せません")
		}
	}

	return nil
}
