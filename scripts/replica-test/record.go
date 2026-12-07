package main

import (
	"strconv"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// stateFile は、fixture の local の state の、作業ディレクトリからの相対の名前。目的ごとの TF_DATA_DIR もここに置き、
// リポジトリの木へ書かない（fixture へ写す lock を除く）。
const stateFile = "replica.tfstate"

// projectName は、宣言の接頭辞に run の ID の36進と試行の1桁を続けた複製の project を返します。試行が10以上なら
// 1桁に収まらないので作らず、組んだ名前が宣言の複製の名前の形に当たらなければ、どちらも errUsage にする。
func projectName(d declaration, runID, attempt string) (string, error) {
	id, err := strconv.ParseUint(runID, 10, 64)
	if err != nil || id == 0 || len(attempt) != 1 || attempt < "1" || attempt > "9" {
		return "", xerrors.Wrap(errUsage, "-run-id は正の整数、-run-attempt は 1 から 9 です")
	}

	name := d.NamePrefix + strconv.FormatUint(id, 36) + attempt
	if !d.RunPattern().MatchString(name) {
		return "", xerrors.Wrap(errUsage, "run の ID から組んだ複製の project が、宣言の複製の名前の形に当たりません")
	}

	return name, nil
}
