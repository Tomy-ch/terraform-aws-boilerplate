package regotest

import "terraform-aws-boilerplate/scripts/lib/xerrors"

// 呼び出し側の終了コードは、ErrFailed を 1（検査が落ちた）、ほかを 2 にする。
var (
	ErrUsage   = xerrors.New("引数が正しくありません")
	ErrNoInput = xerrors.New("検査の対象が0件です")
	ErrRead    = xerrors.New("入力を読めません")
	ErrFailed  = xerrors.New("検査が落ちました")
)
