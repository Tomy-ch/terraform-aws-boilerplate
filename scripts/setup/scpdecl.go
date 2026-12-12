package main

import (
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	elemResource    = "Resource"
	elemNotResource = "NotResource"
	elemCondition   = "Condition"
	principalArnKey = "aws:PrincipalArn"
	// projectMark は、値や例外の理由が名指す値の中で、var.project の値に置き換える印。
	projectMark = "<project>"
)

// scpFunctions は、SCP の文と、それが参照する locals の評価に使ってよい関数。ほかの関数は評価できず errDeclShape になる。
var scpFunctions = map[string]function.Function{
	"concat":  stdlib.ConcatFunc,
	"flatten": stdlib.FlattenFunc,
	"merge":   stdlib.MergeFunc,
	"sort":    stdlib.SortFunc,
}

// negatedPrincipalOps は、主体の ARN の Condition のうち、当たる主体を拒否から外す演算子。
var negatedPrincipalOps = []string{"ArnNotEquals", "ArnNotLike", "StringNotEquals", "StringNotLike"}

// valueUnit は、SCP の1つの文の値の1つ。Resource と NotResource は value だけを、Condition は演算子・key・値を持つ。
// アカウント・OU・組織・root の ID は、評価の時点で決まらないので記号（${account:<env>}・${ou:<name>}・${org}・${root}）で持つ。
type valueUnit struct {
	element, operator, key, value string
}

func (u valueUnit) String() string {
	if u.element != elemCondition {
		return u.element + " " + u.value
	}

	return elemCondition + " " + u.operator + " " + u.key + " " + u.value
}

// exception は、u が主体を文の拒否から外しうる値であるか。集合の前置き（ForAnyValue:・ForAllValues:）と IfExists の後置きを
// 持つ演算子も含む。Condition の key は大文字と小文字を区別しない。
func (u valueUnit) exception() bool {
	op, found := strings.CutPrefix(u.operator, "ForAnyValue:")
	if !found {
		op = strings.TrimPrefix(op, "ForAllValues:")
	}

	op = strings.TrimSuffix(op, "IfExists")

	return u.element == elemCondition && strings.EqualFold(u.key, principalArnKey) && slices.Contains(negatedPrincipalOps, op)
}

// scpContext は、policies.tf の locals を、参照されたものだけ依存の順に評価する。アカウント・OU・組織の resource の参照と、
// policies.tf の外の local の root_id は記号に置き換える。
type scpContext struct {
	body       *hclsyntax.Body
	vars       map[string]cty.Value
	resources  map[string]cty.Value
	locals     map[string]cty.Value
	evaluating map[string]bool
}

// newSCPContext は、policies（policies.tf）を vars で評価する文脈を作る。OU の名前は ou（OU の階層を持つ main.tf）から、
// アカウントの env は accounts（対応表を持つ accounts.tf）から読む。読めなければ errDeclShape。
func newSCPContext(policies, ou, accounts *hclsyntax.Body, vars map[string]cty.Value) (*scpContext, error) {
	hierarchy, err := readOUHierarchy(ou)
	if err != nil {
		return nil, xerrors.Join(errDeclShape, err)
	}

	members, err := readMemberAccounts(accounts, hierarchy)
	if err != nil {
		return nil, xerrors.Join(errDeclShape, err)
	}

	ous := map[string]cty.Value{}

	for res, names := range hierarchy {
		m := map[string]cty.Value{}
		for name := range names {
			m[name] = cty.ObjectVal(map[string]cty.Value{"id": cty.StringVal("${ou:" + name + "}")})
		}

		ous[res] = cty.MapVal(m)
	}

	accts := map[string]cty.Value{}
	for _, a := range members {
		accts[a.env] = cty.ObjectVal(map[string]cty.Value{"id": cty.StringVal("${account:" + a.env + "}")})
	}

	org := cty.ObjectVal(map[string]cty.Value{
		"id":                cty.StringVal("${org}"),
		"master_account_id": cty.StringVal("${account:management}"),
		"roots":             cty.TupleVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{"id": cty.StringVal("${root}")})}),
	})

	c := &scpContext{
		body: policies, vars: vars, locals: map[string]cty.Value{}, evaluating: map[string]bool{},
		resources: map[string]cty.Value{
			"aws_organizations_organization":        cty.ObjectVal(map[string]cty.Value{"this": org}),
			"aws_organizations_organizational_unit": cty.ObjectVal(ous),
			"aws_organizations_account":             cty.ObjectVal(map[string]cty.Value{"this": cty.MapVal(accts)}),
		},
	}

	// root_id は policies.tf か OU の階層を持つ main.tf のどちらかにちょうど1つ在る。main.tf に在れば、その式を同じ文脈で評価する。
	switch inPolicies, inOU := localCount(policies, "root_id"), localCount(ou, "root_id"); {
	case inPolicies+inOU != 1:
		return nil, xerrors.Wrapf(errDeclShape, "locals の root_id が policies.tf に %d 件、OU の main.tf に %d 件", inPolicies, inOU)
	case inOU == 1:
		attr, _ := singleLocal(ou, "root_id")

		v, err := c.value(attr.Expr)
		if err != nil {
			return nil, xerrors.Wrap(err, "OU の main.tf の locals の root_id")
		}

		c.locals["root_id"] = v
	}

	return c, nil
}

// localCount は、body の locals に name が書かれた数。
func localCount(body *hclsyntax.Body, name string) int {
	count := 0

	for _, b := range body.Blocks {
		if _, ok := b.Body.Attributes[name]; ok && b.Type == "locals" {
			count++
		}
	}

	return count
}

// value は、e を評価した、すべて決まった値。e が参照する local を先に評価する。参照を束ねられないか、値が決まらなければ
// errDeclShape（空の値として先へ進めない）。
func (c *scpContext) value(e hclsyntax.Expression) (cty.Value, error) {
	for _, tr := range e.Variables() {
		if tr.RootName() != "local" || len(tr) < 2 {
			continue
		}

		attr, ok := tr[1].(hcl.TraverseAttr)
		if !ok {
			return cty.NilVal, xerrors.Wrap(errDeclShape, "local の参照の形を読めません")
		}

		if err := c.local(attr.Name); err != nil {
			return cty.NilVal, err
		}
	}

	vars := map[string]cty.Value{"var": cty.ObjectVal(c.vars), "local": cty.ObjectVal(c.locals)}
	for k, v := range c.resources {
		vars[k] = v
	}

	v, d := e.Value(&hcl.EvalContext{Variables: vars, Functions: scpFunctions})
	if d.HasErrors() || !v.IsWhollyKnown() || v.IsNull() {
		return cty.NilVal, xerrors.Wrap(errDeclShape, "SCP の値を、var・local・記号に置き換えた ID で評価できません: "+d.Error())
	}

	return v, nil
}

// local は、参照が循環すると errDeclShape を返す。
func (c *scpContext) local(name string) error {
	if _, done := c.locals[name]; done {
		return nil
	}

	if c.evaluating[name] {
		return xerrors.Wrap(errDeclShape, "locals の "+name+" が自分を参照します")
	}

	attr, err := singleLocal(c.body, name)
	if err != nil {
		return err
	}

	c.evaluating[name] = true
	v, err := c.value(attr.Expr)
	delete(c.evaluating, name)

	if err != nil {
		return xerrors.Wrap(err, "locals の "+name)
	}

	c.locals[name] = v

	return nil
}

// conditionUnits は、Condition の値（演算子から、key から文字列か文字列の並びへの写像への写像）の値の一覧。演算子・key・値の
// どれかが空か、形が違えば errDeclShape。
func conditionUnits(v cty.Value) ([]valueUnit, error) {
	if !v.Type().IsObjectType() && !v.Type().IsMapType() || v.LengthInt() == 0 {
		return nil, xerrors.Wrap(errDeclShape, "Condition が、空でない演算子の object ではありません")
	}

	var out []valueUnit

	for op, keys := range v.AsValueMap() {
		// 集合の前置きは1つまで。重ねた演算子は IAM の文法の外なので、読み飛ばさずに止める。
		if _, rest, set := strings.Cut(op, ":"); set && strings.Contains(rest, ":") {
			return nil, xerrors.Wrap(errDeclShape, "Condition の演算子 "+op+" が集合の前置きを重ねています")
		}

		if op == "" || !keys.Type().IsObjectType() && !keys.Type().IsMapType() || keys.LengthInt() == 0 {
			return nil, xerrors.Wrap(errDeclShape, "Condition の "+op+" が、空でない key の object ではありません")
		}

		for key, vals := range keys.AsValueMap() {
			list, err := stringList(vals)
			if key == "" || err != nil || len(list) == 0 || slices.Contains(list, "") {
				return nil, xerrors.Wrap(errDeclShape, "Condition の "+op+" の "+key+" が、空でない文字列か、その並びではありません")
			}

			// key は大文字と小文字を区別しないので、主体の ARN の key は理由と同じ綴りにそろえる。
			if strings.EqualFold(key, principalArnKey) {
				key = principalArnKey
			}

			for _, s := range list {
				out = append(out, valueUnit{element: elemCondition, operator: op, key: key, value: s})
			}
		}
	}

	return out, nil
}

// probeContext は、試しの要求を打つ主体と、その主体のアカウント。sandbox のアカウントの記号は、そのアカウントの ID に置き換える。
type probeContext struct {
	principal, account string
}

func (p probeContext) resolve(v string) string {
	return strings.ReplaceAll(v, "${account:"+stagingEnv+"}", p.account)
}

// judge は、resource を名指す試しの要求が、文の値 u を確かめるか（covered）と、u が文をその要求に当てないか（blocks）。
// Resource は名前が当たれば確かめる。当たらない Resource が文を外すかは、文の Resource のすべてを見る appliesTo が決める。
// NotResource は名前が当たれば文を外し、当たらなければ確かめる。主体の ARN を外す Condition（前置きと後置きの無い
// negatedPrincipalOps）は、主体が値に当たれば文を外し、当たらなければ確かめる。ほかの Condition は試しの文脈で評価しないので、
// 確かめない（理由で覆う）。
func (p probeContext) judge(u valueUnit, resource string) (bool, bool) {
	switch {
	case u.element == elemResource:
		return iamGlob(p.resolve(u.value), resource, false), false
	case u.element == elemNotResource:
		hit := iamGlob(p.resolve(u.value), resource, false)

		return !hit, hit
	case u.exception() && slices.Contains(negatedPrincipalOps, u.operator):
		// ARN の演算子は Equals も Like もワイルドカードを受ける。String の Equals だけが完全一致である。
		var hit bool
		if u.operator == "StringNotEquals" {
			hit = p.resolve(u.value) == p.principal
		} else {
			hit = iamGlob(p.resolve(u.value), p.principal, false)
		}

		return !hit, hit
	default:
		return false, false
	}
}

type valueClaim struct {
	sid, label, resource string
}

// valueReason は、試しの要求が確かめない値とその理由。値の書き方は projectMark を参照。
type valueReason struct {
	sid    string
	unit   valueUnit
	reason string
}

// exceptionReason は、試す文の、主体を拒否から外す値（sids のそれぞれの文に在る）と、その主体が拒まれないことを試さない理由。
type exceptionReason struct {
	sids            []string
	operator, value string
	reason          string
}

// valueProblems は、試す文（sids）の値を要求か理由と照らし、主体の例外は exceptions の理由と照らす。others にだけ属する文の
// 理由は照らさない。
func valueProblems(statements map[string]stagingStatement, sids, others []string, claims []valueClaim, values []valueReason,
	exceptions []exceptionReason, p probeContext, project string,
) []string {
	var problems []string

	declared := map[string]valueUnit{}

	for _, sid := range sids {
		for _, u := range statements[sid].values {
			declared[sid+" の "+u.String()] = u
		}
	}

	covered := map[string]bool{}

	for _, c := range claims {
		if !slices.Contains(sids, c.sid) {
			continue
		}

		for _, u := range statements[c.sid].values {
			hit, blocks := p.judge(u, c.resource)
			if blocks {
				problems = append(problems, "試す要求 "+c.label+" が、文 "+c.sid+" の "+u.String()+" に外される")
			}

			if hit {
				covered[c.sid+" の "+u.String()] = true
			}
		}
	}

	reasoned := map[string]bool{}

	for _, r := range values {
		if !slices.Contains(sids, r.sid) && slices.Contains(others, r.sid) {
			continue
		}

		u := r.unit
		u.value = strings.ReplaceAll(u.value, projectMark, project)
		k := r.sid + " の " + u.String()
		_, ok := declared[k]

		switch {
		case !ok:
			problems = append(problems, "理由の値 "+k+" が、試す文の宣言に無い")
		case reasoned[k]:
			problems = append(problems, "値 "+k+" の理由が2つ在る")
		case strings.TrimSpace(r.reason) == "":
			problems = append(problems, "値 "+k+" の理由が空")
		}

		reasoned[k] = true
	}

	excused := map[string]bool{}

	for _, e := range exceptions {
		if strings.TrimSpace(e.reason) == "" {
			problems = append(problems, "例外 "+e.value+" の理由が空")
		}

		if len(e.sids) == 0 {
			problems = append(problems, "例外 "+e.value+" の理由が文を名指さない")
		}

		for _, sid := range e.sids {
			if !slices.Contains(sids, sid) && slices.Contains(others, sid) {
				continue
			}

			u := valueUnit{element: elemCondition, operator: e.operator, key: principalArnKey, value: strings.ReplaceAll(e.value, projectMark, project)}
			k := sid + " の " + u.String()

			switch {
			case !slices.Contains(sids, sid) || !declared[k].exception():
				problems = append(problems, "例外の理由の値 "+k+" が、試す文の宣言に無い")
			case excused[k]:
				problems = append(problems, "例外 "+k+" の理由が2つ在る")
			}

			excused[k] = true
		}
	}

	for _, k := range slices.Sorted(maps.Keys(declared)) {
		switch {
		case covered[k] && reasoned[k]:
			problems = append(problems, "値 "+k+" は試す要求が確かめるので、理由を置けない")
		case !covered[k] && !reasoned[k]:
			problems = append(problems, "値 "+k+" を、試す要求も理由も覆わない")
		}

		if declared[k].exception() && !excused[k] {
			problems = append(problems, "例外 "+k+" の主体が拒まれないことを、試さない理由が無い")
		}
	}

	return problems
}

// attachmentScope は、attachments の、OU を問わず付く SCP: Root の付け（root）と、メンバーアカウントごとの付け（member）。
type attachmentScope struct {
	root   []string
	member string
	// final は、local.final_targets を OU へ付ける付けが在るか。
	final bool
}

// readAttachmentScope は、locals の attachments の merge から、Root とメンバーごとの付けを返す。PolicyStaging・写し・最終の
// 付け先は知っている形として読み飛ばす。知らない付け方と2つ以上のメンバーごとの付けは errDeclShape。
func readAttachmentScope(body *hclsyntax.Body) (attachmentScope, error) {
	attr, err := singleLocal(body, "attachments")
	if err != nil {
		return attachmentScope{}, err
	}

	call, ok := attr.Expr.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "merge" {
		return attachmentScope{}, xerrors.Wrap(errDeclShape, "locals の attachments が merge の式ではありません")
	}

	var s attachmentScope

	members, finals := 0, 0

	for _, a := range call.Args {
		switch e := a.(type) {
		case *hclsyntax.ObjectConsExpr:
			root, err := rootAttachments(e)
			if err != nil {
				return attachmentScope{}, err
			}

			s.root = append(s.root, root...)
		case *hclsyntax.ForExpr:
			switch {
			case e.KeyExpr != nil && (keyEndsWith(e.KeyExpr, "/policy-staging") || keyEndsWith(e.KeyExpr, "/policy-staging-sandbox")):
			case iteratesFinalTargets(e.CollExpr):
				if !finalAttachment(e) {
					return attachmentScope{}, xerrors.Wrap(errDeclShape, "local.final_targets を回す付けが、<要素>.policy を OU の ID（local.ou_ids）へ付ける形ではありません")
				}

				finals++
				s.final = true
			default:
				policy, err := memberAttachment(e)
				if err != nil {
					return attachmentScope{}, err
				}

				s.member = policy
				members++
			}
		default:
			return attachmentScope{}, xerrors.Wrap(errDeclShape, "locals の attachments の merge に、読まない形の引数があります")
		}
	}

	if members > 1 || finals > 1 {
		return attachmentScope{}, xerrors.Wrapf(errDeclShape, "locals の attachments に、メンバーごとの付けが %d 件、最終の付け先の付けが %d 件", members, finals)
	}

	return s, nil
}

// finalAttachment は、for 式の値が policy = <v>.policy と、local.ou_ids を引く target_id であるか。
func finalAttachment(e *hclsyntax.ForExpr) bool {
	// if で絞ると、宣言の付け先の一部だけが付く。付け先の全件を付けるという読みが崩れる。
	if e.CondExpr != nil {
		return false
	}

	policy, err := objectItem(e.ValExpr, "policy")
	if err != nil || !traversesVarAttr(policy, e.ValVar, "policy") {
		return false
	}

	target, err := objectItem(e.ValExpr, "target_id")
	if err != nil {
		return false
	}

	// 付け先は、要素の OU を local.ou_ids で引いたもの（固定の OU の ID ではない）。
	vars := target.Variables()

	return slices.ContainsFunc(vars, func(tr hcl.Traversal) bool { return tr.RootName() == e.ValVar }) &&
		slices.ContainsFunc(vars, func(tr hcl.Traversal) bool {
			if tr.RootName() != "local" || len(tr) < 2 {
				return false
			}

			a, ok := tr[1].(hcl.TraverseAttr)

			return ok && a.Name == "ou_ids"
		})
}

// rootAttachments は、固定の付けの object の各項目が、key "<policy>/root"・policy "<policy>"・target_id local.root_id の組で
// あることを確かめ、その policy を返す。
func rootAttachments(e *hclsyntax.ObjectConsExpr) ([]string, error) {
	var out []string

	for _, item := range e.Items {
		k, d := item.KeyExpr.Value(nil)
		if d.HasErrors() || k.Type() != cty.String || k.IsNull() {
			return nil, xerrors.Wrap(errDeclShape, "attachments の固定の付けの key が文字列の literal ではありません")
		}

		policy, err := objectItemStrings(item.ValueExpr, "policy")
		if err != nil || len(policy) != 1 {
			return nil, xerrors.Wrap(errDeclShape, "attachments の "+k.AsString()+" の policy が文字列の literal ではありません")
		}

		target, err := objectItem(item.ValueExpr, "target_id")
		if err != nil || !traversesLocal(target, "root_id") || k.AsString() != policy[0]+"/root" {
			return nil, xerrors.Wrap(errDeclShape, "attachments の固定の付け "+k.AsString()+" が、Root への <policy>/root の付けではありません")
		}

		out = append(out, policy[0])
	}

	return out, nil
}

// memberAttachment は、for 式が aws_organizations_account.this を回し、key "<policy>/${k}"・policy "<policy>"・target_id <v>.id で、
// 条件が !contains(var.bootstrapping, <k>) であることを確かめ、その policy を返す。
func memberAttachment(e *hclsyntax.ForExpr) (string, error) {
	shape := xerrors.Wrap(errDeclShape, "attachments の for 式が、知っている付け先の形（PolicyStaging・写し・最終の付け先・メンバーごと）ではありません")

	coll, ok := e.CollExpr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(coll.Traversal) != 2 || coll.Traversal.RootName() != "aws_organizations_account" || e.KeyVar == "" {
		return "", shape
	}

	if attr, ok := coll.Traversal[1].(hcl.TraverseAttr); !ok || attr.Name != "this" {
		return "", shape
	}

	policy, err := objectItemStrings(e.ValExpr, "policy")
	if err != nil || len(policy) != 1 || !keyEndsWithVar(e.KeyExpr, policy[0]+"/", e.KeyVar) {
		return "", shape
	}

	target, err := objectItem(e.ValExpr, "target_id")
	if err != nil || !traversesVarAttr(target, e.ValVar, "id") || !notBootstrapping(e.CondExpr, e.KeyVar) {
		return "", shape
	}

	return policy[0], nil
}

func keyEndsWithVar(e hclsyntax.Expression, prefix, v string) bool {
	t, ok := e.(*hclsyntax.TemplateExpr)
	if !ok || len(t.Parts) != 2 {
		return false
	}

	lit, ok := t.Parts[0].(*hclsyntax.LiteralValueExpr)
	if !ok || lit.Val.Type() != cty.String || lit.Val.AsString() != prefix {
		return false
	}

	ref, ok := t.Parts[1].(*hclsyntax.ScopeTraversalExpr)

	return ok && len(ref.Traversal) == 1 && ref.Traversal.RootName() == v
}

func traversesVarAttr(e hclsyntax.Expression, v, attr string) bool {
	t, ok := e.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(t.Traversal) != 2 || t.Traversal.RootName() != v {
		return false
	}

	a, ok := t.Traversal[1].(hcl.TraverseAttr)

	return ok && a.Name == attr
}

func notBootstrapping(e hclsyntax.Expression, k string) bool {
	not, ok := e.(*hclsyntax.UnaryOpExpr)
	if !ok || not.Op != hclsyntax.OpLogicalNot {
		return false
	}

	call, ok := not.Val.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "contains" || len(call.Args) != 2 {
		return false
	}

	list, ok := call.Args[0].(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(list.Traversal) != 2 || list.Traversal.RootName() != "var" {
		return false
	}

	if a, ok := list.Traversal[1].(hcl.TraverseAttr); !ok || a.Name != "bootstrapping" {
		return false
	}

	key, ok := call.Args[1].(*hclsyntax.ScopeTraversalExpr)

	return ok && len(key.Traversal) == 1 && key.Traversal.RootName() == k
}

func iteratesFinalTargets(e hclsyntax.Expression) bool {
	return slices.ContainsFunc(e.Variables(), func(tr hcl.Traversal) bool {
		if tr.RootName() != "local" || len(tr) < 2 {
			return false
		}

		a, ok := tr[1].(hcl.TraverseAttr)

		return ok && a.Name == "final_targets"
	})
}

const orgModuleSource = "/usecases/organization-baseline"

// readBootstrapping は、organization-baseline を呼ぶ root（env/admin/identity）の main.tf の、organization-baseline の module の
// bootstrapping（文字列の literal の並び）。module がちょうど1つでないか、bootstrapping が literal の並びでなければ errDeclShape。
func readBootstrapping(readFile func(string) ([]byte, error), usecase string) ([]string, error) {
	body, err := parseFile(readFile, path.Join(usecase, envRootsFromSectool, orgRootEnv, "main.tf"))
	if err != nil {
		return nil, err
	}

	var found []*hclsyntax.Block

	for _, b := range body.Blocks {
		if b.Type != "module" {
			continue
		}

		src, ok := b.Body.Attributes["source"]
		if !ok {
			continue
		}

		if v, d := src.Expr.Value(nil); !d.HasErrors() && v.Type() == cty.String && strings.HasSuffix(v.AsString(), orgModuleSource) {
			found = append(found, b)
		}
	}

	if len(found) != 1 {
		return nil, xerrors.Wrapf(errDeclShape, "%s の main.tf に、organization-baseline の module が %d 件", orgRootEnv, len(found))
	}

	attr, ok := found[0].Body.Attributes["bootstrapping"]
	if !ok {
		return nil, xerrors.Wrap(errDeclShape, orgRootEnv+" の organization-baseline の module が bootstrapping を渡しません")
	}

	list, ok := literalStringTuple(attr.Expr)
	if !ok {
		return nil, xerrors.Wrap(errDeclShape, orgRootEnv+" の organization-baseline の module の bootstrapping が、文字列の literal の並びではありません")
	}

	return list, nil
}
