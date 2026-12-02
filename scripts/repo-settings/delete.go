package main

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

var (
	errDeclaredRuleset = xerrors.New("宣言に在る ruleset は消しません。消すなら先に宣言から外してください")
	errRulesetMissing  = xerrors.New("その名前の ruleset はリポジトリにありません")
)

// deleteRuleset は、宣言に無い名前の ruleset を、名前に当たるものがちょうど1件のときだけ消します。宣言に在る名前、
// 0件、2件以上のときは何も消さずに失敗します。
func deleteRuleset(ctx context.Context, root string, c githubClient, repo, name string, out io.Writer) error {
	decls, err := readDeclarations(root)
	if err != nil {
		return err
	}
	for _, d := range decls.rulesets {
		if d.spec.name == name {
			return xerrors.Wrapf(errDeclaredRuleset, "%s（%s）", name, d.spec.path)
		}
	}
	var ids []int64
	for page := 1; ; page++ {
		var list []struct {
			ID         int64  `json:"id"`
			Name       string `json:"name"`
			SourceType string `json:"source_type"`
		}
		if err := c.do(ctx, http.MethodGet, pagedPath("/repos/"+repo+"/rulesets?includes_parents=false", page), nil, &list); err != nil {
			return err
		}
		for _, r := range list {
			if r.SourceType == "" {
				return xerrors.Wrapf(errUnexpectedResponse, "ruleset %d に source_type がありません", r.ID)
			}
			if r.SourceType == "Repository" && r.Name == name {
				ids = append(ids, r.ID)
			}
		}
		if len(list) < perPage {
			break
		}
	}
	switch len(ids) {
	case 0:
		return xerrors.Wrapf(errRulesetMissing, "%s: %s", repo, name)
	case 1:
	default:
		return xerrors.Wrapf(errAmbiguousRuleset, "%s: %d 件", name, len(ids))
	}
	if err := c.do(ctx, http.MethodDelete, fmt.Sprintf("/repos/%s/rulesets/%d", repo, ids[0]), nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(out, "✅ %s の ruleset %s（%d）を消しました\n", repo, name, ids[0])

	return nil
}
