package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// configRole は、config.amazonaws.com の service-linked role の名前（internal/config-recorder が作る）。
	configRole = "AWSServiceRoleForConfig"
	// abMainFile・abVariablesFile は、-usecase（usecases/account-baseline）の中で、module の呼び出しと variable を持つファイル。
	abMainFile      = "main.tf"
	abVariablesFile = "variables.tf"
	// configRecorderSource は、Config の SLR・recorder・delivery channel を持つ module の source。
	configRecorderSource = "./internal/config-recorder"
	moduleOutputsFile    = "outputs.tf"
	contactVariable      = "security_contact"
)

var (
	errConfigNotPlaced = xerrors.New("この env では account-baseline が AWS Config を置かないので、確かめる対象がありません")
	errContactMismatch = xerrors.New("2回の入力が一致しません")
	errContactRedacted = xerrors.New("aws の失敗のメッセージが入力の値を含むので、伏せました")

	// contactFunctions は、security_contact の validation の condition が使ってよい関数。Terraform の length は
	// 文字列には stdlib の Strlen（書記素の数）を使う。
	contactFunctions = map[string]function.Function{
		"length":    stdlib.StrlenFunc,
		"trimspace": stdlib.TrimSpaceFunc,
		"regex":     stdlib.RegexFunc,
		"can":       tryfunc.CanFunc,
	}
)

// configShape は、account-baseline の Terraform から読む、Config の置き方。placed は -env で module config_recorder を
// 置くか、regions は partition ごとの、recorder と delivery channel を置くリージョン。
type configShape struct {
	placed  bool
	regions map[string][]string
}

// readConfigShape は、-usecase の Terraform から、-env で Config を置くか（module config_recorder の count）と、
// その module の regions が引くリージョンの集合（module の output の partition ごとの toset([...])）を読む。
// -env が variable "env" の許す env でなければ errEnvName。
func readConfigShape(o options) (configShape, error) {
	placed, body, recorder, err := readConfigPlacement(o)
	if err != nil {
		return configShape{}, err
	}

	regions, err := moduleRegions(o, body, recorder, "regions")
	if err != nil {
		return configShape{}, err
	}

	return configShape{placed: placed, regions: regions}, nil
}

// readConfigPlacement は、-env で Config を置くか（module config_recorder の count）を、リージョンを読まずに返す。読んだ
// main.tf と module config_recorder も返す。-env が variable "env" の許す env でなければ errEnvName。
func readConfigPlacement(o options) (bool, *hclsyntax.Body, *hclsyntax.Block, error) {
	variables, err := parseFile(o.readFile, path.Join(o.usecase, abVariablesFile))
	if err != nil {
		return false, nil, nil, err
	}

	if err := requireEnv(variables, o.env); err != nil {
		return false, nil, nil, err
	}

	body, err := parseFile(o.readFile, path.Join(o.usecase, abMainFile))
	if err != nil {
		return false, nil, nil, err
	}

	recorder, err := configRecorderModule(body)
	if err != nil {
		return false, nil, nil, err
	}

	placed, err := moduleCount(recorder, o.env)
	if err != nil {
		return false, nil, nil, err
	}

	return placed, body, recorder, nil
}

// configRecorderModule は、body の module のうち、source が configRecorderSource であるただ1つ。
func configRecorderModule(body *hclsyntax.Body) (*hclsyntax.Block, error) {
	return moduleBySource(body, configRecorderSource)
}

// moduleBySource は、source が一致する module がちょうど1つでなければ errDeclShape。
func moduleBySource(body *hclsyntax.Body, source string) (*hclsyntax.Block, error) {
	var found []*hclsyntax.Block

	for _, b := range body.Blocks {
		if b.Type != "module" {
			continue
		}

		if s, err := literalString(b.Body.Attributes["source"]); err == nil && s == source {
			found = append(found, b)
		}
	}

	if len(found) != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "source が %s の module が %d 件", source, len(found))
	}

	return found[0], nil
}

// moduleCount は、module の count を var.env に env を入れて評価し、置くか（1）置かないか（0）を返す。count が
// 無ければ置く。0 か 1 の数でなければ errDeclShape。
func moduleCount(module *hclsyntax.Block, env string) (bool, error) {
	attr, ok := module.Body.Attributes["count"]
	if !ok {
		return true, nil
	}

	ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(map[string]cty.Value{"env": cty.StringVal(env)})}}

	v, d := attr.Expr.Value(ctx)
	if d.HasErrors() || v.Type() != cty.Number || !v.IsKnown() || v.IsNull() {
		return false, xerrors.Wrap(errDeclShape, "module "+module.Labels[0]+" の count を var.env だけから評価できません")
	}

	switch {
	case v.Equals(cty.Zero).True():
		return false, nil
	case v.Equals(cty.NumberIntVal(1)).True():
		return true, nil
	default:
		return false, xerrors.Wrap(errDeclShape, "module "+module.Labels[0]+" の count が 0 か 1 ではありません")
	}
}

// isPartitionRef は、expr が data.aws_partition.<name>.partition か。
func isPartitionRef(expr hclsyntax.Expression) bool {
	ref, ok := expr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(ref.Traversal) != 4 || ref.Traversal.RootName() != "data" {
		return false
	}

	names := make([]string, 0, 3)

	for _, step := range ref.Traversal[1:] {
		a, ok := step.(hcl.TraverseAttr)
		if !ok {
			return false
		}

		names = append(names, a.Name)
	}

	return names[0] == "aws_partition" && names[2] == "partition"
}

// usedRegionsOutput は、使うリージョン（呼ぶ側の provider のリージョンと us-east-1。repository-wide/ADR-0209 決定8）の output。
// 値は provider のリージョンから組むので literal で読めない。
const usedRegionsOutput = "used_by_partition"

// usedRegions は、module の home_region が data.aws_region.<name>.region であることを確かめ、入口の -region と us-east-1 を
// 使うリージョンとして返す。-region が outputs.tf の by_partition の aws の集合に無ければ errDeclShape（読む先を誤らない）。
func usedRegions(o options, module *hclsyntax.Block, outputs *hclsyntax.Body) (map[string][]string, error) {
	if !isRegionRef(module.Body.Attributes["home_region"]) {
		return nil, xerrors.Wrap(errDeclShape, "module "+module.Labels[0]+" の home_region が data.aws_region.<name>.region ではありません")
	}

	if !usedOutputShape(outputs) {
		return nil, xerrors.Wrap(errDeclShape, "module "+module.Labels[0]+" の output "+usedRegionsOutput+" が { aws = toset([var.home_region, \"us-east-1\"]) } ではありません")
	}

	var value []*hclsyntax.Attribute

	for _, b := range outputs.Blocks {
		if b.Type == "output" && len(b.Labels) == 1 && b.Labels[0] == "by_partition" {
			if a, ok := b.Body.Attributes["value"]; ok {
				value = append(value, a)
			}
		}
	}

	if len(value) != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "module %s の output by_partition の value が %d 件", module.Labels[0], len(value))
	}

	defaults, err := partitionRegionSets(value[0].Expr)
	if err != nil {
		return nil, err
	}

	if !slices.Contains(defaults["aws"], o.region) {
		return nil, xerrors.Wrap(errDeclShape, "-region "+o.region+" が、aws の既定で有効なリージョンではありません")
	}

	regions := []string{o.region}
	if o.region != "us-east-1" {
		regions = append(regions, "us-east-1")
	}

	slices.Sort(regions)

	return map[string][]string{"aws": regions}, nil
}

// usedOutputShape は、outputs が output usedRegionsOutput をちょうど1つ持ち、その value が
// { aws = toset([var.home_region, "us-east-1"]) } の形か。usedRegions は値を評価せずにこの形から組むので、形が変われば読まない。
func usedOutputShape(outputs *hclsyntax.Body) bool {
	var value []*hclsyntax.Attribute

	for _, b := range outputs.Blocks {
		if b.Type == "output" && len(b.Labels) == 1 && b.Labels[0] == usedRegionsOutput {
			a, ok := b.Body.Attributes["value"]
			if !ok {
				return false
			}

			value = append(value, a)
		}
	}

	if len(value) != 1 {
		return false
	}

	obj, ok := value[0].Expr.(*hclsyntax.ObjectConsExpr)
	if !ok || len(obj.Items) != 1 {
		return false
	}

	key, ok := obj.Items[0].KeyExpr.(*hclsyntax.ObjectConsKeyExpr)
	if !ok || hcl.ExprAsKeyword(key) != "aws" {
		return false
	}

	call, ok := obj.Items[0].ValueExpr.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "toset" || len(call.Args) != 1 || call.ExpandFinal {
		return false
	}

	tuple, ok := call.Args[0].(*hclsyntax.TupleConsExpr)
	if !ok || len(tuple.Exprs) != 2 {
		return false
	}

	home, ok := tuple.Exprs[0].(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(home.Traversal) != 2 || home.Traversal.RootName() != "var" {
		return false
	}

	if a, ok := home.Traversal[1].(hcl.TraverseAttr); !ok || a.Name != "home_region" {
		return false
	}

	east, ok := tuple.Exprs[1].(*hclsyntax.TemplateExpr)
	if !ok || !east.IsStringLiteral() {
		return false
	}

	v, diags := east.Value(nil)

	return !diags.HasErrors() && v.AsString() == "us-east-1"
}

// isRegionRef は、attr が data.aws_region.<name>.region か。
func isRegionRef(attr *hclsyntax.Attribute) bool {
	if attr == nil {
		return false
	}

	ref, ok := attr.Expr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(ref.Traversal) != 4 || ref.Traversal.RootName() != "data" {
		return false
	}

	names := make([]string, 0, 3)

	for _, step := range ref.Traversal[1:] {
		a, ok := step.(hcl.TraverseAttr)
		if !ok {
			return false
		}

		names = append(names, a.Name)
	}

	return names[0] == "aws_region" && names[2] == "region"
}

// moduleRegions は、module の引数 arg（module.<name>.<output>[<partition>]）が引く output を、その module の
// source の outputs.tf から読む。source はリポジトリの中の相対パスに限る。
func moduleRegions(o options, body *hclsyntax.Body, module *hclsyntax.Block, arg string) (map[string][]string, error) {
	attr, ok := module.Body.Attributes[arg]
	if !ok {
		return nil, xerrors.Wrap(errDeclShape, "module "+module.Labels[0]+" に "+arg+" がありません")
	}

	index, ok := attr.Expr.(*hclsyntax.IndexExpr)
	if !ok {
		return nil, xerrors.Wrap(errDeclShape, arg+" が module.<name>.<output>[<partition>] ではありません")
	}

	coll, ok := index.Collection.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(coll.Traversal) != 3 || coll.Traversal.RootName() != "module" {
		return nil, xerrors.Wrap(errDeclShape, arg+" が module.<name>.<output>[<partition>] ではありません")
	}

	// preflight は呼び手の partition で集合を引くので、apply も同じ key で引くことを確かめる。
	if !isPartitionRef(index.Key) {
		return nil, xerrors.Wrap(errDeclShape, arg+" の添字が data.aws_partition.<name>.partition ではありません")
	}

	name, ok1 := coll.Traversal[1].(hcl.TraverseAttr)
	output, ok2 := coll.Traversal[2].(hcl.TraverseAttr)

	if !ok1 || !ok2 {
		return nil, xerrors.Wrap(errDeclShape, arg+" が module.<name>.<output>[<partition>] ではありません")
	}

	var found []*hclsyntax.Block

	for _, b := range body.Blocks {
		if b.Type == "module" && len(b.Labels) == 1 && b.Labels[0] == name.Name {
			found = append(found, b)
		}
	}

	if len(found) != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "module %s が %d 件", name.Name, len(found))
	}

	source, err := literalString(found[0].Body.Attributes["source"])
	if err != nil {
		return nil, err
	}

	if !strings.HasPrefix(source, "./") && !strings.HasPrefix(source, "../") {
		return nil, xerrors.Wrap(errDeclShape, "module "+name.Name+" の source がリポジトリの中の相対パスではありません")
	}

	outputs, err := parseFile(o.readFile, path.Join(o.usecase, source, moduleOutputsFile))
	if err != nil {
		return nil, err
	}

	if output.Name == usedRegionsOutput {
		return usedRegions(o, found[0], outputs)
	}

	var value []*hclsyntax.Attribute

	for _, b := range outputs.Blocks {
		if b.Type == "output" && len(b.Labels) == 1 && b.Labels[0] == output.Name {
			if a, ok := b.Body.Attributes["value"]; ok {
				value = append(value, a)
			}
		}
	}

	if len(value) != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "module %s の output %s の value が %d 件", name.Name, output.Name, len(value))
	}

	return partitionRegionSets(value[0].Expr)
}

// partitionRegionSets は、{ <partition> = toset([<region>, ...]), ... } の literal を読む。partition が無いか、
// 集合が空か、リージョンの名前の文字列でない要素か重複があれば errDeclShape。
func partitionRegionSets(expr hclsyntax.Expression) (map[string][]string, error) {
	obj, ok := expr.(*hclsyntax.ObjectConsExpr)
	if !ok || len(obj.Items) == 0 {
		return nil, xerrors.Wrap(errDeclShape, "リージョンの集合が、partition を key にした空でない object ではありません")
	}

	out := map[string][]string{}

	for _, item := range obj.Items {
		key, d := item.KeyExpr.Value(nil)
		if d.HasErrors() || key.Type() != cty.String || !key.IsKnown() || key.IsNull() || key.AsString() == "" {
			return nil, xerrors.Wrap(errDeclShape, "リージョンの集合の key がリテラルの文字列ではありません")
		}

		partition := key.AsString()
		if _, dup := out[partition]; dup {
			return nil, xerrors.Wrap(errDeclShape, "partition "+partition+" が2回あります")
		}

		call, ok := item.ValueExpr.(*hclsyntax.FunctionCallExpr)
		if !ok || call.Name != "toset" || len(call.Args) != 1 {
			return nil, xerrors.Wrap(errDeclShape, partition+" のリージョンの集合が toset([...]) ではありません")
		}

		tuple, ok := call.Args[0].(*hclsyntax.TupleConsExpr)
		if !ok || len(tuple.Exprs) == 0 {
			return nil, xerrors.Wrap(errDeclShape, partition+" のリージョンの集合が、空か一覧ではありません")
		}

		regions := make([]string, 0, len(tuple.Exprs))

		for _, e := range tuple.Exprs {
			v, d := e.Value(nil)
			if d.HasErrors() || v.Type() != cty.String || !v.IsKnown() || v.IsNull() || !publicdiag.IsRegion(v.AsString()) || slices.Contains(regions, v.AsString()) {
				return nil, xerrors.Wrap(errDeclShape, partition+" のリージョンの集合に、リージョンの名前の文字列でない要素か重複があります")
			}

			regions = append(regions, v.AsString())
		}

		out[partition] = regions
	}

	return out, nil
}

func callerPartition(c *client) (string, error) {
	var caller struct {
		Arn string `json:"Arn"`
	}

	if err := c.read(&caller, "sts", "get-caller-identity"); err != nil {
		return "", err
	}

	p := strings.Split(caller.Arn, ":")
	if len(p) < 6 || p[0] != "arn" || p[1] == "" {
		return "", xerrors.Wrap(errAWSResponse, "sts get-caller-identity: ARN から partition を読めません")
	}

	return p[1], nil
}

// configNames は、region の Config の recorder（describe-configuration-recorders）か delivery channel
// （describe-delivery-channels）の名前の一覧。
func configNames(c *client, region, operation, field string) ([]string, error) {
	var resp map[string]json.RawMessage

	if err := c.readIn(region, &resp, "configservice", operation); err != nil {
		return nil, err
	}

	var items []struct {
		Name string `json:"name"`
	}

	raw, ok := resp[field]
	if !ok || json.Unmarshal(raw, &items) != nil || items == nil {
		return nil, xerrors.Wrapf(errAWSResponse, "configservice %s（%s）: %s の一覧がありません", operation, region, field)
	}

	names := make([]string, 0, len(items))

	for _, it := range items {
		if it.Name == "" {
			return nil, xerrors.Wrapf(errAWSResponse, "configservice %s（%s）: name の欠けた項目があります", operation, region)
		}

		names = append(names, it.Name)
	}

	return names, nil
}

// checkAccountBaselinePreflight は、account-baseline を配線する前の確認: Config の service-linked role が無く、
// 既定のリージョンのそれぞれに recorder と delivery channel が無い。在れば account-baseline の apply の作成が落ちる。
// -env で Config を置かないなら errConfigNotPlaced。
func checkAccountBaselinePreflight(o options, c *client, w io.Writer) error {
	shape, err := readConfigShape(o)
	if err != nil {
		return err
	}

	if !shape.placed {
		return xerrors.Wrapf(errConfigNotPlaced, "env %s（%s の module config_recorder の count が 0）", o.env, path.Join(o.usecase, abMainFile))
	}

	partition, err := callerPartition(c)
	if err != nil {
		return err
	}

	r := newReport(w, "env "+o.env+" のアカウントの、account-baseline を配線する前の AWS Config の確認")

	regions, ok := shape.regions[partition]
	if !ok {
		r.ng("partition " + partition + " に既定のリージョンの集合が在る（無ければ account-baseline の対象の外）")

		return r.result()
	}

	var role struct {
		Role struct {
			RoleName string `json:"RoleName"`
		} `json:"Role"`
	}

	found, err := c.readOptional(noSuchEntity, &role, "iam", "get-role", "--role-name", configRole)
	if err != nil {
		return err
	}

	if found && role.Role.RoleName != configRole {
		return xerrors.Wrap(errAWSResponse, "iam get-role: "+configRole+" の RoleName がありません")
	}

	r.check(!found, configRole+" が無い（在れば account-baseline の SLR の作成が落ちる）")

	for _, region := range regions {
		recorders, err := configNames(c, region, "describe-configuration-recorders", "ConfigurationRecorders")
		if err != nil {
			return err
		}

		channels, err := configNames(c, region, "describe-delivery-channels", "DeliveryChannels")
		if err != nil {
			return err
		}

		r.check(len(recorders) == 0, fmt.Sprintf("%s に configuration recorder が無い（今: %s）", region, joinOrNone(recorders)))
		r.check(len(channels) == 0, fmt.Sprintf("%s に delivery channel が無い（今: %s）", region, joinOrNone(channels)))
	}

	return r.result()
}

// securityContactParameter は、代替の連絡先の parameter の名前（env の root の data source と、plan と apply の role の
// 読み取りの権限と同じ）。
func securityContactParameter(project string) string {
	return "/" + project + "/account-baseline/security-contact"
}

// contactRule は、variable security_contact の validation の1つ。field は condition が参照するただ1つの key。
type contactRule struct {
	field   string
	cond    hclsyntax.Expression
	message string
}

// contactShape は、variable security_contact の object の key（宣言の順）と validation。
type contactShape struct {
	fields []string
	rules  []contactRule
}

// readContactShape は、-usecase の variables.tf の variable security_contact から、object の key と validation を読む。
// 写しを持たず、入力は validation の condition そのものを評価して確かめる。-env が variable "env" の許す env で
// なければ errEnvName。
func readContactShape(o options) (contactShape, error) {
	variables, err := parseFile(o.readFile, path.Join(o.usecase, abVariablesFile))
	if err != nil {
		return contactShape{}, err
	}

	if err := requireEnv(variables, o.env); err != nil {
		return contactShape{}, err
	}

	b, err := variableBlock(variables, contactVariable)
	if err != nil {
		return contactShape{}, err
	}

	fields, err := objectStringKeys(b.Body.Attributes["type"])
	if err != nil {
		return contactShape{}, err
	}

	shape := contactShape{fields: fields}

	for _, v := range b.Body.Blocks {
		if v.Type != "validation" {
			continue
		}

		rule, err := readContactRule(v, fields)
		if err != nil {
			return contactShape{}, err
		}

		shape.rules = append(shape.rules, rule)
	}

	// key のどれかに validation が無ければ、その入力を確かめずに置くことになる。
	for _, f := range fields {
		if !slices.ContainsFunc(shape.rules, func(r contactRule) bool { return r.field == f }) {
			return contactShape{}, xerrors.Wrap(errDeclShape, contactVariable+"."+f+" に validation がありません")
		}
	}

	return shape, nil
}

// objectStringKeys は、type = object({ <key> = string, ... }) の key の並び。
func objectStringKeys(attr *hclsyntax.Attribute) ([]string, error) {
	if attr == nil {
		return nil, xerrors.Wrap(errDeclShape, contactVariable+" に type がありません")
	}

	call, ok := attr.Expr.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "object" || len(call.Args) != 1 {
		return nil, xerrors.Wrap(errDeclShape, contactVariable+" の type が object({...}) ではありません")
	}

	obj, ok := call.Args[0].(*hclsyntax.ObjectConsExpr)
	if !ok || len(obj.Items) == 0 {
		return nil, xerrors.Wrap(errDeclShape, contactVariable+" の type が空でない object({...}) ではありません")
	}

	keys := make([]string, 0, len(obj.Items))

	for _, item := range obj.Items {
		k := hcl.ExprAsKeyword(item.KeyExpr)
		if k == "" || hcl.ExprAsKeyword(item.ValueExpr) != "string" || slices.Contains(keys, k) {
			return nil, xerrors.Wrap(errDeclShape, contactVariable+" の type の key が、重複の無い string の属性ではありません")
		}

		keys = append(keys, k)
	}

	return keys, nil
}

// readContactRule は、validation の1つを読む。condition がただ1つの key だけを参照し、contactFunctions の関数だけを
// 使い、error_message がリテラルであることを求める。
func readContactRule(v *hclsyntax.Block, fields []string) (contactRule, error) {
	cond, ok := v.Body.Attributes["condition"]
	if !ok {
		return contactRule{}, xerrors.Wrap(errDeclShape, contactVariable+" の validation に condition がありません")
	}

	message, err := literalString(v.Body.Attributes["error_message"])
	if err != nil {
		return contactRule{}, err
	}

	var unknownFn []string

	_ = hclsyntax.VisitAll(cond.Expr, func(n hclsyntax.Node) hcl.Diagnostics {
		if call, ok := n.(*hclsyntax.FunctionCallExpr); ok {
			if _, known := contactFunctions[call.Name]; !known {
				unknownFn = append(unknownFn, call.Name)
			}
		}

		return nil
	})

	if len(unknownFn) > 0 {
		return contactRule{}, xerrors.Wrap(errDeclShape, contactVariable+" の validation が評価できない関数を使います: "+strings.Join(unknownFn, "・"))
	}

	var refs []string

	for _, tr := range cond.Expr.Variables() {
		field, ok := contactField(tr)
		if !ok || !slices.Contains(fields, field) {
			return contactRule{}, xerrors.Wrap(errDeclShape, contactVariable+" の validation が var."+contactVariable+".<key> でないものを参照します")
		}

		if !slices.Contains(refs, field) {
			refs = append(refs, field)
		}
	}

	if len(refs) != 1 {
		return contactRule{}, xerrors.Wrapf(errDeclShape, "%s の validation が参照する key が %d 個です", contactVariable, len(refs))
	}

	return contactRule{field: refs[0], cond: cond.Expr, message: message}, nil
}

// contactField は、tr が var.security_contact.<key> ならその key。
func contactField(tr hcl.Traversal) (string, bool) {
	if len(tr) != 3 || tr.RootName() != "var" {
		return "", false
	}

	v, ok1 := tr[1].(hcl.TraverseAttr)
	f, ok2 := tr[2].(hcl.TraverseAttr)

	if !ok1 || !ok2 || v.Name != contactVariable {
		return "", false
	}

	return f.Name, true
}

// validate は、field の値 value を、field を参照する validation の condition で評価する。通らなければ、その
// validation の error_message（値を含まない）で errContactInput。field を参照する validation が無ければ errDeclShape。
func (s contactShape) validate(field, value string) error {
	obj := map[string]cty.Value{}
	for _, f := range s.fields {
		obj[f] = cty.StringVal("")
	}

	obj[field] = cty.StringVal(value)

	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{"var": cty.ObjectVal(map[string]cty.Value{contactVariable: cty.ObjectVal(obj)})},
		Functions: contactFunctions,
	}

	matched := 0

	for _, r := range s.rules {
		if r.field != field {
			continue
		}

		matched++

		v, d := r.cond.Value(ctx)
		if d.HasErrors() || v.Type() != cty.Bool || !v.IsKnown() || v.IsNull() {
			// 評価の失敗のメッセージは入力の値を含みうるので、key だけを名指す。
			return xerrors.Wrap(errDeclShape, contactVariable+"."+field+" の validation を評価できません")
		}

		if v.False() {
			return xerrors.Wrap(errContactInput, r.message)
		}
	}

	if matched == 0 {
		return xerrors.Wrap(errDeclShape, contactVariable+"."+field+" に validation がありません")
	}

	return nil
}

// readSecurityContact は、parameter を読む。無ければ found が false。String でなければ errPrecondition。値が、文字列の
// 値だけの JSON object でなければ errParameterUnreadable（値はメッセージに載せない）。
func readSecurityContact(c *client, name string) (map[string]string, bool, error) {
	var resp struct {
		Parameter struct {
			Type  string `json:"Type"`
			Value string `json:"Value"`
		} `json:"Parameter"`
	}

	found, err := c.readOptional("ParameterNotFound", &resp, "ssm", "get-parameter", "--name", name)
	if err != nil || !found {
		return nil, found, err
	}

	if resp.Parameter.Type != "String" {
		return nil, true, xerrors.Wrapf(errPrecondition, "%s の型が String ではありません（今: %s）。置き直すかは人が決めます", name, resp.Parameter.Type)
	}

	var value map[string]string
	if err := json.Unmarshal([]byte(resp.Parameter.Value), &value); err != nil || value == nil {
		return nil, true, errParameterUnreadable
	}

	return value, true, nil
}

// withoutValues は、err のメッセージが values のどれかを含めば、メッセージを伏せた errContactRedacted にする。
// 中断（errInterrupted）は中断として残す。
func withoutValues(err error, values []string) error {
	if err == nil {
		return nil
	}

	for _, v := range values {
		if v != "" && containsValue(err.Error(), v) {
			if xerrors.Is(err, errInterrupted) {
				return xerrors.Join(errInterrupted, errContactRedacted)
			}

			return xerrors.Join(errAWSFailed, errContactRedacted)
		}
	}

	return err
}

// containsValue は、msg が v を、そのままか JSON の文字列の中身として含むか。aws は入力を JSON で
// 返すことがあり、そのとき `"` や `\` は逃がされている。
func containsValue(msg, v string) bool {
	if strings.Contains(msg, v) {
		return true
	}

	quoted, err := json.Marshal(v)

	return err == nil && strings.Contains(msg, string(quoted[1:len(quoted)-1]))
}

// changedKeys は、current から desired へ値が変わるか、足されるか、消える key の並び。
func changedKeys(current, desired map[string]string) []string {
	all := maps.Clone(current)
	if all == nil {
		all = map[string]string{}
	}

	maps.Copy(all, desired)

	var out []string

	for _, k := range slices.Sorted(maps.Keys(all)) {
		cur, inCur := current[k]
		want, inWant := desired[k]

		if inCur != inWant || cur != want {
			out = append(out, k)
		}
	}

	return out
}

// askContactField は、field の値を伏せて2回読み、一致と validation を確かめる。値は出力にもエラーにも載せない。
func askContactField(t *terminal, shape contactShape, field string) (string, error) {
	v, err := t.secret(contactVariable + "." + field + "（表示しません）: ")
	if err != nil {
		return "", err
	}

	again, err := t.secret(contactVariable + "." + field + " をもう一度: ")
	if err != nil {
		return "", err
	}

	if v != again {
		return "", xerrors.Wrap(errContactMismatch, contactVariable+"."+field)
	}

	if err := shape.validate(field, v); err != nil {
		return "", err
	}

	return v, nil
}

// putSecurityContact は、代替の連絡先の parameter（String、宣言の key の JSON object）を、伏せて打ち込んだ値で置く。
// 在れば、変わる key だけを示し（値は示さない）、確認を受けてから置き直す。値は出力・エラー・引数のどれにも載せず、
// aws へは所有者だけが読める一時ファイルで渡す。
func putSecurityContact(o options, c *client, t *terminal) error {
	shape, err := readContactShape(o)
	if err != nil {
		return err
	}

	name := securityContactParameter(o.project)

	current, found, err := readSecurityContact(c, name)
	if err != nil && !xerrors.Is(err, errParameterUnreadable) {
		return err
	}

	unreadable := xerrors.Is(err, errParameterUnreadable)

	fmt.Fprintf(t.out, "  %s: %s\n", name, map[bool]string{true: "在る", false: "無い"}[found])

	if err := t.requireTTY(); err != nil {
		return err
	}

	desired := map[string]string{}
	values := make([]string, 0, len(shape.fields))

	for _, f := range shape.fields {
		v, err := askContactField(t, shape, f)
		if err != nil {
			return err
		}

		desired[f] = v
		values = append(values, v)
	}

	switch {
	case found && !unreadable && maps.Equal(current, desired):
		fmt.Fprintf(t.out, "✅ %s は既に入力どおりです。書き込みません\n", name)

		return nil
	case unreadable:
		fmt.Fprintf(t.out, "⚠️ 今の %s の値を読めないので、全体を置き直します（key: %s）\n", name, strings.Join(shape.fields, "・"))
	case found:
		fmt.Fprintf(t.out, "%s の key %s の値を置き直します（値は出しません）\n", name, strings.Join(changedKeys(current, desired), "・"))
	default:
		fmt.Fprintf(t.out, "%s を新しく置きます（key: %s。値は出しません）\n", name, strings.Join(shape.fields, "・"))
	}

	if err := t.confirm(o.project); err != nil {
		return err
	}

	body, err := json.Marshal(desired)
	if err != nil {
		return err
	}

	params := map[string]any{"Name": name, "Type": "String", "Value": string(body)}
	if found {
		params["Overwrite"] = true
	}

	if err := c.writeSecret(params, "ssm", "put-parameter"); err != nil {
		return withoutValues(err, values)
	}

	got, gotFound, err := readSecurityContact(c, name)
	if err != nil {
		return xerrors.Wrap(withoutValues(err, values), "置いた後の "+name+" を読めません")
	}

	if !gotFound || !maps.Equal(got, desired) {
		return xerrors.Wrap(errVerify, name)
	}

	fmt.Fprintf(t.out, "✅ %s を置き、読み直して一致を確かめました（値は出しません）\n", name)

	return nil
}
