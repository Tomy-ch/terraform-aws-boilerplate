package main

import (
	"path"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// readPolicyKinds は、locals の policies（merge）から、policy の key ごとの種類を読む。for 式の引数は、locals の
// service_control_policies か resource_control_policies を if を持たずに回し、出力の key が回す key そのもので、値が
// literal の type を持つもの、object の引数は、要素ごとに literal の type を持つものだけを読む。どちらでもない引数が
// 在るか、同じ key が2つの引数に在れば errDeclShape（merge の後に残る種類を、読み違えない）。
func readPolicyKinds(readFile func(string) ([]byte, error), dir string) (map[string]string, error) {
	body, err := parseFile(readFile, path.Join(dir, policiesFile))
	if err != nil {
		return nil, err
	}

	attr, err := singleLocal(body, "policies")
	if err != nil {
		return nil, err
	}

	call, ok := attr.Expr.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "merge" {
		return nil, xerrors.Wrap(errDeclShape, "locals の policies が merge の式ではありません")
	}

	kinds := map[string]string{}

	for _, a := range call.Args {
		switch e := a.(type) {
		case *hclsyntax.ForExpr:
			kind, ok := objectTypeAttr(e.ValExpr)

			var local string

			for _, name := range []string{"service_control_policies", "resource_control_policies"} {
				if traversesLocal(e.CollExpr, name) {
					local = name
				}
			}

			if !ok || local == "" || e.CondExpr != nil || !isKeyVar(e.KeyExpr, e.KeyVar) {
				return nil, xerrors.Wrap(errDeclShape, "locals の policies の for 式が、SCP か RCP の local を回して literal の type を置く形ではありません")
			}

			keys, err := objectKeys(body, local)
			if err != nil {
				return nil, err
			}

			for _, k := range keys {
				if _, dup := kinds[k]; dup {
					return nil, xerrors.Wrap(errDeclShape, "locals の policies の "+k+" が、merge の2つの引数に在ります")
				}

				kinds[k] = kind
			}
		case *hclsyntax.ObjectConsExpr:
			for _, item := range e.Items {
				k := hcl.ExprAsKeyword(item.KeyExpr)
				kind, ok := objectTypeAttr(item.ValueExpr)

				if k == "" || !ok {
					return nil, xerrors.Wrap(errDeclShape, "locals の policies の要素が、key と literal の type を持つ形ではありません")
				}

				if _, dup := kinds[k]; dup {
					return nil, xerrors.Wrap(errDeclShape, "locals の policies の "+k+" が、merge の2つの引数に在ります")
				}

				kinds[k] = kind
			}
		default:
			return nil, xerrors.Wrap(errDeclShape, "locals の policies の merge の引数が、for 式でも object でもありません")
		}
	}

	return kinds, nil
}

// isKeyVar は、e が for 式の key の変数 v そのものか。
func isKeyVar(e hclsyntax.Expression, v string) bool {
	ref, ok := e.(*hclsyntax.ScopeTraversalExpr)

	return ok && len(ref.Traversal) == 1 && ref.Traversal.RootName() == v
}

// objectTypeAttr は、e が object の式で、type の属性が literal の空でない文字列なら、その値。
func objectTypeAttr(e hclsyntax.Expression) (string, bool) {
	obj, ok := e.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return "", false
	}

	for _, item := range obj.Items {
		if hcl.ExprAsKeyword(item.KeyExpr) != "type" {
			continue
		}

		tmpl, ok := item.ValueExpr.(*hclsyntax.TemplateExpr)
		if !ok || !tmpl.IsStringLiteral() {
			return "", false
		}

		v, d := tmpl.Value(nil)
		if d.HasErrors() || v.Type() != cty.String || v.AsString() == "" {
			return "", false
		}

		return v.AsString(), true
	}

	return "", false
}

// objectKeys は、locals の name（object の式）の key。
func objectKeys(body *hclsyntax.Body, name string) ([]string, error) {
	attr, err := singleLocal(body, name)
	if err != nil {
		return nil, err
	}

	obj, ok := attr.Expr.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return nil, xerrors.Wrap(errDeclShape, "locals の "+name+" が object の式ではありません")
	}

	keys := make([]string, 0, len(obj.Items))

	for _, item := range obj.Items {
		k := hcl.ExprAsKeyword(item.KeyExpr)
		if k == "" {
			return nil, xerrors.Wrap(errDeclShape, "locals の "+name+" に、名前でない key が在ります")
		}

		keys = append(keys, k)
	}

	return keys, nil
}
