package main

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const (
	// identityDir は、管理アカウントの identity root（リポジトリの直下からのパス）。
	identityDir = "env/admin/identity"
	// orgBaselineSource は、bootstrapping を受ける organization-baseline の module の source。
	orgBaselineSource = "../../../usecases/organization-baseline"

	treeCheckDesc = "段2-4 の前提 " + identityDir + " が立ち上げの中のメンバーアカウントを持たない"
)

// treeCheck は、新しいリポジトリの段2-4 を行える木かを確かめる（ADR-0602 決定8）。aws は起動しない。
// 立ち上げの間の木では、メンバーの provider の引き受け先が、段4 の apply が作るアカウントの ID に依る。
func treeCheck(glob func(string) ([]string, error), readFile func(string) ([]byte, error)) check {
	return check{desc: treeCheckDesc, eval: func(*query) (verdict, error) {
		return bootstrapFreeTree(glob, readFile), nil
	}}
}

// bootstrapFreeTree は、identityDir の .tf を読み、organization-baseline の module がちょうど1つで、その bootstrapping が
// 空のリストの直書き（省けば既定の []）であり、どの provider の block も module の出力を参照しないときに ok とする。
// 読めないものは、検査を縮めずに NG にして理由を添える。
func bootstrapFreeTree(glob func(string) ([]string, error), readFile func(string) ([]byte, error)) verdict {
	files, err := glob(path.Join(identityDir, "*.tf"))
	if err != nil {
		return verdict{reason: identityDir + " の .tf を列挙できない: " + err.Error()}
	}

	if len(files) == 0 {
		return verdict{reason: identityDir + " に .tf が無い"}
	}

	slices.Sort(files)

	var (
		orgModules []string
		problems   []string
	)

	for _, f := range files {
		src, err := readFile(f)
		if err != nil {
			return verdict{reason: f + " を読めない: " + err.Error()}
		}

		file, diags := hclsyntax.ParseConfig(src, f, hcl.InitialPos)
		if diags.HasErrors() {
			return verdict{reason: f + " を HCL として読めない: " + diags.Error()}
		}

		body, ok := file.Body.(*hclsyntax.Body)
		if !ok {
			return verdict{reason: f + " を HCL として読めない"}
		}

		for _, b := range body.Blocks {
			switch b.Type {
			case "module":
				if moduleSource(b) != orgBaselineSource {
					continue
				}

				orgModules = append(orgModules, f+" の module "+strings.Join(b.Labels, " "))

				if p := bootstrappingProblem(b); p != "" {
					problems = append(problems, f+": "+p)
				}
			case "provider":
				if refs := moduleRefs(b.Body); len(refs) > 0 {
					problems = append(problems, fmt.Sprintf("%s: provider %s が module の出力（%s）を参照する", f, providerName(b), strings.Join(refs, "・")))
				}
			}
		}
	}

	if len(orgModules) != 1 {
		problems = append([]string{fmt.Sprintf("source が %s の module が1つではない（%d 個）", orgBaselineSource, len(orgModules))}, problems...)
	}

	if len(problems) > 0 {
		return verdict{reason: strings.Join(problems, "。")}
	}

	return verdict{ok: true}
}

// moduleSource は、module の block の source の文字列。直書きでなければ空。
func moduleSource(b *hclsyntax.Block) string {
	attr, ok := b.Body.Attributes["source"]
	if !ok {
		return ""
	}

	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || v.IsNull() || !v.Type().Equals(cty.String) {
		return ""
	}

	return v.AsString()
}

// bootstrappingProblem は、organization-baseline の module の bootstrapping が空の直書きでないときの理由。
func bootstrappingProblem(b *hclsyntax.Block) string {
	attr, ok := b.Body.Attributes["bootstrapping"]
	if !ok {
		return ""
	}

	tuple, ok := attr.Expr.(*hclsyntax.TupleConsExpr)
	if !ok {
		return "bootstrapping が、リストの直書きではない"
	}

	if len(tuple.Exprs) > 0 {
		return fmt.Sprintf("bootstrapping に立ち上げの中のアカウントが %d 個在る", len(tuple.Exprs))
	}

	return ""
}

// moduleRefs は、body（入れ子の block を含む）の式が参照する module の名前を、重複を除いて順に返す。
func moduleRefs(body *hclsyntax.Body) []string {
	var refs []string

	_ = hclsyntax.VisitAll(body, func(n hclsyntax.Node) hcl.Diagnostics {
		expr, ok := n.(hclsyntax.Expression)
		if !ok {
			return nil
		}

		for _, t := range expr.Variables() {
			if t.RootName() != "module" {
				continue
			}

			name := "module"
			if len(t) > 1 {
				if a, ok := t[1].(hcl.TraverseAttr); ok {
					name += "." + a.Name
				}
			}

			if !slices.Contains(refs, name) {
				refs = append(refs, name)
			}
		}

		return nil
	})

	return refs
}

// providerName は、provider の名前と、在れば alias の直書き。
func providerName(b *hclsyntax.Block) string {
	name := strings.Join(b.Labels, " ")

	attr, ok := b.Body.Attributes["alias"]
	if !ok {
		return name
	}

	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || v.IsNull() || !v.Type().Equals(cty.String) {
		return name
	}

	return name + "." + v.AsString()
}
