package main

import (
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const (
	// identityDir は、管理アカウントの identity root（-tf-base からのパス）。
	identityDir = "env/admin/identity"
	// orgBaselineDir は、bootstrapping を受ける organization-baseline の module のディレクトリ（リポジトリの直下からのパス）。
	// source の書き方に依らず、identity root から解いた先で比べる。
	orgBaselineDir = "usecases/organization-baseline"

	treeCheckDesc = "段2-4 の前提 " + identityDir + " が立ち上げの中のメンバーアカウントを持たない"
)

// treeCheck は、新しいリポジトリの段2-4 を行える木かを確かめる（ADR-0602 決定8）。aws は起動しない。
// 立ち上げの間の木では、メンバーの provider の引き受け先が、段4 の apply が作るアカウントの ID に依る。
// base は、段2 の plan が読む木の根（make の TF_BASE）。
func treeCheck(base string, listDir func(string) ([]string, error), readFile func(string) ([]byte, error)) check {
	return check{desc: treeCheckDesc, eval: func(*query) (verdict, error) {
		return bootstrapFreeTree(base, listDir, readFile), nil
	}}
}

// readDirNames は、dir の直下の項目の名前。base を glob の pattern として読まないために、名前で絞る。
func readDirNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}

	return names, nil
}

// treeFile は、読んだ1つの .tf。
type treeFile struct {
	name string
	body *hclsyntax.Body
}

// bootstrapFreeTree は、base の下の identityDir の .tf を読み、organization-baseline の module がちょうど1つで、その
// bootstrapping が空のリストの直書き（省けば既定の []）であり、どの provider の block も module の出力を（local を
// 経由しても）参照しないときに ok とする。この検査が読まない形（.tf.json と override のファイル）が在るか、読めない
// ものが在れば、検査を縮めずに NG にして理由を添える。
func bootstrapFreeTree(base string, listDir func(string) ([]string, error), readFile func(string) ([]byte, error)) verdict {
	dir := path.Join(base, identityDir)

	names, err := listDir(dir)
	if err != nil {
		return verdict{reason: dir + " を列挙できない: " + err.Error()}
	}

	var files, others []string

	for _, n := range names {
		switch {
		case strings.HasSuffix(n, ".tf.json"), n == "override.tf", strings.HasSuffix(n, "_override.tf"):
			others = append(others, path.Join(dir, n))
		case strings.HasSuffix(n, ".tf"):
			files = append(files, path.Join(dir, n))
		}
	}

	if len(others) > 0 {
		slices.Sort(others)

		return verdict{reason: "この確認が読まない形のファイルが在る（" + strings.Join(others, "・") + "）"}
	}

	if len(files) == 0 {
		return verdict{reason: dir + " に .tf が無い"}
	}

	slices.Sort(files)

	parsed := make([]treeFile, 0, len(files))
	locals := map[string]hclsyntax.Expression{}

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

		parsed = append(parsed, treeFile{name: f, body: body})

		for _, b := range body.Blocks {
			if b.Type != "locals" {
				continue
			}

			for name, attr := range b.Body.Attributes {
				if _, dup := locals[name]; dup {
					return verdict{reason: f + ": local " + name + " が2か所で定義されている"}
				}

				locals[name] = attr.Expr
			}
		}
	}

	var (
		orgModules []string
		problems   []string
	)

	for _, f := range parsed {
		for _, b := range f.body.Blocks {
			switch b.Type {
			case "module":
				target, outside := moduleTarget(moduleSource(b))
				if outside {
					problems = append(problems, fmt.Sprintf("%s: module %s の source が木の外を経る（%s）", f.name, strings.Join(b.Labels, " "), moduleSource(b)))

					continue
				}

				if target != orgBaselineDir {
					continue
				}

				orgModules = append(orgModules, f.name+" の module "+strings.Join(b.Labels, " "))

				if p := bootstrappingProblem(b); p != "" {
					problems = append(problems, f.name+": "+p)
				}
			case "provider":
				if refs := moduleRefs(b.Body, locals); len(refs) > 0 {
					problems = append(problems, fmt.Sprintf("%s: provider %s が module の出力（%s）を参照する", f.name, providerName(b), strings.Join(refs, "・")))
				}
			}
		}
	}

	if len(orgModules) != 1 {
		found := "無い"
		if len(orgModules) > 0 {
			found = strings.Join(orgModules, "・")
		}

		problems = append([]string{fmt.Sprintf("source が %s を指す module が1つではない（%d 個: %s）", orgBaselineDir, len(orgModules), found)}, problems...)
	}

	if len(problems) > 0 {
		return verdict{reason: strings.Join(problems, "。")}
	}

	return verdict{ok: true}
}

// moduleTarget は、identity root から見た相対の source を、木の根からの path に解いたもの。相対でなければ空、木の外
// へ出るなら outside。木の外を経る書き方は、根の名前や symlink で指す先が変わるので、同じ場所かを決めない。
func moduleTarget(source string) (target string, outside bool) {
	if !strings.HasPrefix(source, "./") && !strings.HasPrefix(source, "../") {
		return "", false
	}

	target = path.Clean(path.Join(identityDir, source))
	if target == ".." || strings.HasPrefix(target, "../") {
		return "", true
	}

	return target, false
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

// moduleRefs は、node（入れ子の block を含む）の式が参照する module の名前を、重複を除いて名前の順に返す。local の参照は、
// locals の式をたどって、その先の module の参照も数える。
func moduleRefs(node hclsyntax.Node, locals map[string]hclsyntax.Expression) []string {
	var refs []string

	seen := map[string]bool{}

	var walk func(n hclsyntax.Node)

	walk = func(n hclsyntax.Node) {
		_ = hclsyntax.VisitAll(n, func(n hclsyntax.Node) hcl.Diagnostics {
			expr, ok := n.(hclsyntax.Expression)
			if !ok {
				return nil
			}

			for _, t := range expr.Variables() {
				name := ""
				if len(t) > 1 {
					if a, ok := t[1].(hcl.TraverseAttr); ok {
						name = a.Name
					}
				}

				switch t.RootName() {
				case "module":
					if ref := "module." + name; !slices.Contains(refs, ref) {
						refs = append(refs, ref)
					}
				case "local":
					if e, ok := locals[name]; ok && !seen[name] {
						seen[name] = true
						walk(e)
					}
				}
			}

			return nil
		})
	}

	walk(node)
	slices.Sort(refs)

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
