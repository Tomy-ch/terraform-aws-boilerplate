package main

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
)

// configUsecase は、Config の recorder を作る usecase。region の集合の正本（usecase の root と modules/default-regions）を持つ。
const configUsecase = "account-baseline"

// configKinds は、recorder を置く region ごとに1つずつ在る種類。
var configKinds = []string{"config-recorder", "config-delivery-channel"}

// 照らす式の字面（空白を除いたもの）。fixture と root は、どちらも「provider の region と、リテラルの region」の集合を
// internal/config-recorder に渡す。
const (
	fixtureRecorderSrc = "../../../internal/config-recorder"
	rootRecorderSrc    = "./internal/config-recorder"
	rootRegionsSrc     = "../../modules/default-regions"
	fixtureRegionsRef  = "local.regions"
	fixtureHomeRef     = "local.region"
	providerRegionRef  = "data.aws_region.current.region"
	rootRegionsRef     = "module.default_regions.used_by_partition[data.aws_partition.current.partition]"
	defaultHomeRef     = "var.home_region"
)

// tfFile は、解釈した .tf の1つ。式の字面を取るのに元の bytes を持つ。
type tfFile struct {
	src  []byte
	body *hclsyntax.Body
}

// checkConfigRegions は、Config の recorder を宣言する usecase について、検証の fixture が internal/config-recorder に渡す
// region の集合が、usecase の root が渡す集合（modules/default-regions の used_by_partition の aws）と同じで、宣言の recorder と
// delivery channel の置き場とも同じことを確かめます。fixture は module を1つしか呼べず（ADR-0102 決定12）、集合を写して持つ。
// どの集合も「provider の region と、リテラルの region の集合」の形だけを読み、形の外は、読めない集合として NG にする（読めない
// 形を一致と数えない）。
func (j *job) checkConfigRegions(d declaration) {
	declared := slices.ContainsFunc(configKinds, func(k string) bool { _, ok := d.Kinds[k]; return ok })

	if d.Usecase != configUsecase {
		if declared {
			j.r.Fail("Config の recorder と delivery channel を宣言できるのは " + configUsecase + " だけ（region の集合の正本を持つ）: " + d.Usecase)
		}

		return
	}

	for _, kind := range configKinds {
		if _, ok := d.Kinds[kind]; !ok {
			j.r.Fail(configUsecase+" の宣言が、Config の種類を持たない", publicdiag.Field{Name: "resource", Value: kind})

			return
		}
	}

	fixture, ok := j.fixtureConfigRegions()
	if !ok {
		j.r.Fail("検証の fixture が internal/config-recorder に渡す region の集合を読めない（toset([local.region, \"<region>\", ...]) の形でない）")

		return
	}

	root, ok := j.rootConfigRegions()
	if !ok {
		j.r.Fail("usecase の root が internal/config-recorder に渡す region の集合を読めない（modules/default-regions の used_by_partition の aws でない）")

		return
	}

	if !slices.Equal(fixture, root) {
		j.r.Fail("検証の fixture が internal/config-recorder に渡す region の集合が、usecase の root が渡す集合と違う")

		return
	}

	// 宣言の要素の region は、run の region なら空。fixture の集合の provider の region に当たる。
	want := append([]string{""}, fixture...)

	for _, kind := range configKinds {
		var places []string
		for _, n := range d.Kinds[kind].Names {
			places = append(places, n.Region)
		}

		if !slices.Equal(slices.Sorted(slices.Values(places)), want) {
			j.r.Fail("期待残存の宣言の置き場が、検証の fixture が recorder を置く region の集合と違う", publicdiag.Field{Name: "resource", Value: kind})
		}
	}
}

// fixtureConfigRegions は、検証の fixture が internal/config-recorder に渡す集合の、provider の region のほかのリテラルの region を
// 辞書順で返します。module の regions が local.regions、local の region が provider の region、local の regions が
// toset([local.region, <リテラル>...]) の形でなければ false。
func (j *job) fixtureConfigRegions() ([]string, bool) {
	files, ok := j.tfFiles(filepath.Join("usecases", configUsecase, "tests", "integration", replica.ReplicaFixture))
	if !ok {
		return nil, false
	}

	if f, a := attribute(files, "module", "config_recorder", "regions"); a == nil || exprText(f, a.Expr) != fixtureRegionsRef {
		return nil, false
	}

	if !moduleSource(files, "config_recorder", fixtureRecorderSrc) {
		return nil, false
	}

	if f, a := attribute(files, "locals", "", "region"); a == nil || exprText(f, a.Expr) != providerRegionRef {
		return nil, false
	}

	f, a := attribute(files, "locals", "", "regions")
	if a == nil {
		return nil, false
	}

	return regionLiterals(f, a.Expr, fixtureHomeRef)
}

// rootConfigRegions は、usecase の root が internal/config-recorder に渡す集合の、provider の region のほかのリテラルの region を
// 辞書順で返します。module の regions が modules/default-regions の used_by_partition の partition の要素、その module の
// home_region が provider の region、used_by_partition の aws が toset([var.home_region, <リテラル>...]) の形でなければ false。
func (j *job) rootConfigRegions() ([]string, bool) {
	root, ok := j.tfFiles(filepath.Join("usecases", configUsecase))
	if !ok {
		return nil, false
	}

	if f, a := attribute(root, "module", "config_recorder", "regions"); a == nil || exprText(f, a.Expr) != rootRegionsRef {
		return nil, false
	}

	if f, a := attribute(root, "module", "default_regions", "home_region"); a == nil || exprText(f, a.Expr) != providerRegionRef {
		return nil, false
	}

	if !moduleSource(root, "config_recorder", rootRecorderSrc) || !moduleSource(root, "default_regions", rootRegionsSrc) {
		return nil, false
	}

	module, ok := j.tfFiles(filepath.Join("modules", "default-regions"))
	if !ok {
		return nil, false
	}

	f, a := attribute(module, "output", "used_by_partition", "value")
	if a == nil {
		return nil, false
	}

	obj, ok := a.Expr.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return nil, false
	}

	// object の同じ key は、Terraform では評価の誤りになる。読み飛ばさず、aws の値がちょうど1つのときだけ読む。
	var aws []hclsyntax.Expression

	for _, item := range obj.Items {
		if exprText(f, item.KeyExpr) == "aws" {
			aws = append(aws, item.ValueExpr)
		}
	}

	if len(aws) != 1 {
		return nil, false
	}

	return regionLiterals(f, aws[0], defaultHomeRef)
}

// moduleSource は、files の module の block name の source が、文字列のリテラル want かを返します（同じ名前の output を持つ
// ほかの module へ付け替えた呼び出しを、同じ集合と読まない）。
func moduleSource(files []tfFile, name, want string) bool {
	_, a := attribute(files, "module", name, "source")
	if a == nil {
		return false
	}

	tmpl, ok := a.Expr.(*hclsyntax.TemplateExpr)
	if !ok || !tmpl.IsStringLiteral() {
		return false
	}

	v, diags := tmpl.Value(nil)

	return !diags.HasErrors() && v.AsString() == want
}

// tfFiles は、リポジトリの dir の、Terraform が読む .tf を解釈して返します。directory か file を読めないか、解釈できない .tf か、
// 名前が .tf.json で終わる file（Terraform は読むが、ここは解釈しない）が在れば false。
func (j *job) tfFiles(dir string) ([]tfFile, bool) {
	entries, err := j.d.readDir(filepath.Join(j.o.repo, dir))
	if err != nil {
		return nil, false
	}

	var files []tfFile

	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".tf.json") {
			return nil, false
		}

		if e.IsDir() || !loadedByTerraform(e.Name()) {
			continue
		}

		src, err := j.d.readFile(filepath.Join(j.o.repo, dir, e.Name()))
		if err != nil {
			return nil, false
		}

		f, diags := hclsyntax.ParseConfig(src, e.Name(), hcl.InitialPos)
		if diags.HasErrors() {
			return nil, false
		}

		// ParseConfig の body は常に *hclsyntax.Body です。
		files = append(files, tfFile{src: src, body: f.Body.(*hclsyntax.Body)})
	}

	return files, len(files) > 0
}

// attribute は、files の最上位の、型 blockType（label は label。locals は空）の block の属性 name を返します。当たる属性が
// ちょうど1つでなければ nil。
func attribute(files []tfFile, blockType, label, name string) (tfFile, *hclsyntax.Attribute) {
	var (
		found tfFile
		attr  *hclsyntax.Attribute
		n     int
	)

	for _, f := range files {
		for _, b := range f.body.Blocks {
			if b.Type != blockType || (label != "" && (len(b.Labels) != 1 || b.Labels[0] != label)) {
				continue
			}

			if a, ok := b.Body.Attributes[name]; ok {
				found, attr = f, a
				n++
			}
		}
	}

	if n != 1 {
		return tfFile{}, nil
	}

	return found, attr
}

// regionLiterals は、式 e が toset([<home>, <リテラル>...]) の形（home の参照がちょうど1つ、ほかは重ならない region の形の
// 文字列のリテラル）なら、そのリテラルを辞書順で返します。
func regionLiterals(f tfFile, e hclsyntax.Expression, home string) ([]string, bool) {
	call, ok := e.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "toset" || len(call.Args) != 1 || call.ExpandFinal {
		return nil, false
	}

	tuple, ok := call.Args[0].(*hclsyntax.TupleConsExpr)
	if !ok {
		return nil, false
	}

	homes := 0

	var literals []string

	for _, el := range tuple.Exprs {
		if exprText(f, el) == home {
			homes++

			continue
		}

		tmpl, ok := el.(*hclsyntax.TemplateExpr)
		if !ok || !tmpl.IsStringLiteral() {
			return nil, false
		}

		v, diags := tmpl.Value(nil)
		if diags.HasErrors() || !publicdiag.IsRegion(v.AsString()) || slices.Contains(literals, v.AsString()) {
			return nil, false
		}

		literals = append(literals, v.AsString())
	}

	if homes != 1 {
		return nil, false
	}

	slices.Sort(literals)

	return literals, true
}

// exprText は、式 e の字面から空白を除いたものを返します。
func exprText(f tfFile, e hclsyntax.Expression) string {
	return strings.Join(strings.Fields(string(e.Range().SliceBytes(f.src))), "")
}
