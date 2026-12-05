package checksdecl

import (
	"strings"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/branchdecl"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	// ErrPlanEnv は、plan_env の env を持つデプロイブランチが宣言に無いことを表す。
	ErrPlanEnv = xerrors.New("plan_env の env を持つデプロイブランチがありません")
	// ErrBase は、Pull Request の base が線でもデプロイブランチでもないことを表す。gate は保護対象宛の Pull Request
	// でだけ走るので、ここへ来るのは宣言と起動条件のずれである。
	ErrBase = xerrors.New("base が線でもデプロイブランチでもありません")
)

// Select は、変更したファイルと Pull Request の base のブランチから、gate が走らせる検査の名前を宣言の順に返す。
// 読み手は gate（ci-gate）と、gate が検査を数えるかを確かめる道具で、同じ規則で選ぶ。
//
//   - paths が空の検査は常に走る。
//   - そうでなければ、変更したファイルのどれかが paths のどれかに当たるときに走る。
//   - plan_env を持つ検査は、さらに base がその env へ変更を運ぶ線（宣言の from）のときだけ走る。
//   - bases を持つ検査は、base の役割（線か、デプロイブランチか）がそこに含まれるときだけ走る。
//
// 変更したファイルが0件の Pull Request でも、常に走る検査は走る。
func (d Decl) Select(files []string, baseRef string, b branchdecl.Branches) ([]string, error) {
	var out []string
	for _, c := range d.Checks {
		ok, err := c.Selected(files, baseRef, b)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, c.Name)
		}
	}
	return out, nil
}

// Selected は、[Decl.Select] の規則で、この検査が走るかを返す。
func (c Check) Selected(files []string, baseRef string, b branchdecl.Branches) (bool, error) {
	role, err := BaseRole(b, baseRef)
	if err != nil {
		return false, err
	}
	if !c.RunsOn(role) {
		return false, nil
	}
	if c.PlanEnv != "" {
		feeds, err := feedsEnv(b, c.PlanEnv, baseRef)
		if err != nil {
			return false, xerrors.Wrapf(err, "%s", c.Name)
		}
		if !feeds {
			return false, nil
		}
	}
	return len(c.Paths) == 0 || touches(c.Paths, files), nil
}

func touches(patterns, files []string) bool {
	for _, f := range files {
		for _, p := range patterns {
			if MatchGlob(p, f) {
				return true
			}
		}
	}
	return false
}

// feedsEnv は、base のブランチ baseRef が env へ変更を運ぶ線かを返す。env を持つデプロイブランチが宣言に無ければ
// ErrPlanEnv にする —— 黙って「運ばない」と読むと、その plan が二度と走らない。
func feedsEnv(b branchdecl.Branches, env, baseRef string) (bool, error) {
	for _, d := range b.Deploy {
		if d.Env != env {
			continue
		}
		for _, prefix := range d.From {
			if strings.HasPrefix(baseRef, prefix) && b.IsLine(baseRef) {
				return true, nil
			}
		}
		return false, nil
	}
	return false, xerrors.Wrapf(ErrPlanEnv, "%q", env)
}

// BaseRole は、base のブランチ baseRef の役割（BaseLine か BaseDeploy）を返す。どちらでもなければ ErrBase。
func BaseRole(b branchdecl.Branches, baseRef string) (string, error) {
	if b.IsLine(baseRef) {
		return BaseLine, nil
	}
	for _, name := range b.DeployNames() {
		if name == baseRef {
			return BaseDeploy, nil
		}
	}
	return "", xerrors.Wrapf(ErrBase, "%q", baseRef)
}
