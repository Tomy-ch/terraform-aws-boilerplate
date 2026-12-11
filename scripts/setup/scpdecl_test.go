package main

import (
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

func testSCPContext(t *testing.T, src string) *scpContext {
	t.Helper()

	files := readFiles(map[string]string{"p.tf": src, "ou.tf": stagingOUMainTF, "a.tf": stagingAccountsTF})

	policies, err := parseFile(files, "p.tf")
	require.NoError(t, err)

	ou, err := parseFile(files, "ou.tf")
	require.NoError(t, err)

	accounts, err := parseFile(files, "a.tf")
	require.NoError(t, err)

	c, err := newSCPContext(policies, ou, accounts, map[string]cty.Value{"project": cty.StringVal(testProject)})
	require.NoError(t, err)

	return c
}

func Test_valueUnit_String(t *testing.T) {
	t.Parallel()

	t.Run("Resource は要素と値", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "Resource arn:x", valueUnit{element: elemResource, value: "arn:x"}.String())
	})

	t.Run("Condition は演算子と key も持つ", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "Condition ArnNotLike aws:PrincipalArn arn:x",
			valueUnit{element: elemCondition, operator: "ArnNotLike", key: principalArnKey, value: "arn:x"}.String())
	})
}

func Test_valueUnit_exception(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		u    valueUnit
		want bool
	}{
		"主体の ARN の ArnNotLike は例外":       {valueUnit{element: elemCondition, operator: "ArnNotLike", key: principalArnKey}, true},
		"主体の ARN の StringNotEquals は例外":  {valueUnit{element: elemCondition, operator: "StringNotEquals", key: principalArnKey}, true},
		"主体の ARN の ArnLike は例外でない":       {valueUnit{element: elemCondition, operator: "ArnLike", key: principalArnKey}, false},
		"ほかの key の ArnNotLike は例外でない":    {valueUnit{element: elemCondition, operator: "ArnNotLike", key: "aws:SourceArn"}, false},
		"Resource は例外でない":                {valueUnit{element: elemResource, operator: "ArnNotLike", key: principalArnKey}, false},
		"key の大文字と小文字を区別せず例外":            {valueUnit{element: elemCondition, operator: "ArnNotLike", key: "AWS:principalArn"}, true},
		"IfExists の後置きを持っても例外":           {valueUnit{element: elemCondition, operator: "ArnNotLikeIfExists", key: principalArnKey}, true},
		"集合の前置きを持っても例外":                  {valueUnit{element: elemCondition, operator: "ForAllValues:StringNotLike", key: principalArnKey}, true},
		"集合の前置きと IfExists の後置きを両方持っても例外": {valueUnit{element: elemCondition, operator: "ForAnyValue:ArnNotLikeIfExists", key: principalArnKey}, true},
		"集合の前置きを2つ重ねた演算子は例外でない":          {valueUnit{element: elemCondition, operator: "ForAnyValue:ForAllValues:ArnNotLike", key: principalArnKey}, false},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, c.u.exception())
		})
	}
}

func Test_newSCPContext(t *testing.T) {
	t.Parallel()

	parse := func(t *testing.T, src string) *hclsyntax.Body {
		t.Helper()

		b, err := parseFile(readFiles(map[string]string{"x.tf": src}), "x.tf")
		require.NoError(t, err)

		return b
	}

	t.Run("アカウント・OU・組織・root を記号で持つ", func(t *testing.T) {
		t.Parallel()

		c := testSCPContext(t, "locals {}\n")
		v, err := c.value(parseExpr(t, `[aws_organizations_account.this["sandbox"].id, aws_organizations_organizational_unit.workloads["Prod"].id, aws_organizations_organization.this.id, local.root_id, aws_organizations_organization.this.roots[0].id]`))
		require.NoError(t, err)

		got, err := stringList(v)
		require.NoError(t, err)
		assert.Equal(t, []string{"${account:sandbox}", "${ou:Prod}", "${org}", "${root}", "${root}"}, got)
	})

	noRoot := strings.Replace(stagingOUMainTF, stagingRootID, "", 1)

	t.Run("OU の main.tf に無く policies.tf が root_id を持てば、その値を使う", func(t *testing.T) {
		t.Parallel()

		require.NotEqual(t, stagingOUMainTF, noRoot)

		c, err := newSCPContext(parse(t, "locals {\n\troot_id = \"r-own\"\n}\n"), parse(t, noRoot), parse(t, stagingAccountsTF), nil)
		require.NoError(t, err)

		v, err := c.value(parseExpr(t, `local.root_id`))
		require.NoError(t, err)
		assert.Equal(t, "r-own", v.AsString())
	})

	t.Run("OU の main.tf の root_id は、式を評価した値を使う", func(t *testing.T) {
		t.Parallel()

		c, err := newSCPContext(parse(t, "locals {}\n"), parse(t, noRoot+"locals {\n\troot_id = \"r-literal\"\n}\n"), parse(t, stagingAccountsTF), nil)
		require.NoError(t, err)
		assert.Equal(t, cty.StringVal("r-literal"), c.locals["root_id"])
	})

	for name, c := range map[string][2]string{
		"policies.tf と OU の main.tf の両方に在る": {"locals {\n\troot_id = \"a\"\n}\n", stagingOUMainTF},
		"policies.tf に2つ在る":                 {"locals {\n\troot_id = \"a\"\n}\nlocals {\n\troot_id = \"b\"\n}\n", noRoot},
		"OU の main.tf に2つ在る":                {"locals {}\n", stagingOUMainTF + stagingRootID},
		"OU の main.tf の式が評価できない":            {"locals {}\n", noRoot + "locals {\n\troot_id = aws_organizations_organization.other.id\n}\n"},
		"どちらにも無い":                           {"locals {}\n", noRoot},
	} {
		t.Run("root_id が"+name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := newSCPContext(parse(t, c[0]), parse(t, c[1]), parse(t, stagingAccountsTF), nil)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("OU の階層を読めなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := newSCPContext(parse(t, "locals {}\n"), parse(t, "resource \"aws_organizations_organizational_unit\" \"top\" {\n\tfor_each = var.x\n}\n"),
			parse(t, stagingAccountsTF), nil)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("対応表を読めなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := newSCPContext(parse(t, "locals {}\n"), parse(t, stagingOUMainTF), parse(t, "locals {\n\tx = 1\n}\n"), nil)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_scpContext_value(t *testing.T) {
	t.Parallel()

	const src = `locals {
	a    = "${var.project}-a"
	list = [for env in ["x", "y"] : "${local.a}-${env}"]
	both = concat(local.list, flatten([["z"]]))
	obj  = merge({ k = sort(["b", "a"]) }, { l = local.a })
	self = local.self
	unk  = upper("a")
}
`

	cases := map[string]struct {
		expr string
		want []string
	}{
		"var と local を依存の順に評価する":         {`local.list`, []string{"tabp-a-x", "tabp-a-y"}},
		"concat と flatten を使える":          {`local.both`, []string{"tabp-a-x", "tabp-a-y", "z"}},
		"merge と sort を使い、object の値を引ける": {`local.obj.k`, []string{"a", "b"}},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			v, err := testSCPContext(t, src).value(parseExpr(t, c.expr))
			require.NoError(t, err)

			got, err := stringList(v)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	degenerate := map[string]string{
		"locals に無い名前":     `local.missing`,
		"自分を参照する local":    `local.self`,
		"許していない関数":         `local.unk`,
		"決まらない var":        `var.nothing`,
		"対応表に無いアカウント":      `aws_organizations_account.this["prd"].id`,
		"null":             `null`,
		"local の参照の形が読めない": `local["a"]`,
	}

	for name, expr := range degenerate {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := testSCPContext(t, src).value(parseExpr(t, expr))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_scpContext_local(t *testing.T) {
	t.Parallel()

	t.Run("評価した値を覚え、2度目は評価し直さない", func(t *testing.T) {
		t.Parallel()

		c := testSCPContext(t, "locals {\n\ta = \"x\"\n}\n")
		require.NoError(t, c.local("a"))
		assert.Equal(t, cty.StringVal("x"), c.locals["a"])

		c.locals["a"] = cty.StringVal("kept")
		require.NoError(t, c.local("a"))
		assert.Equal(t, cty.StringVal("kept"), c.locals["a"])
	})

	t.Run("2つの local が互いを参照すれば errDeclShape", func(t *testing.T) {
		t.Parallel()

		c := testSCPContext(t, "locals {\n\ta = local.b\n\tb = local.a\n}\n")
		require.ErrorIs(t, c.local("a"), errDeclShape)
	})

	t.Run("同じ名前の local が2つ在れば errDeclShape", func(t *testing.T) {
		t.Parallel()

		c := testSCPContext(t, "locals {\n\ta = \"x\"\n}\nlocals {\n\ta = \"y\"\n}\n")
		require.ErrorIs(t, c.local("a"), errDeclShape)
	})
}

func Test_conditionUnits(t *testing.T) {
	t.Parallel()

	value := func(t *testing.T, src string) cty.Value {
		t.Helper()

		v, err := testSCPContext(t, "locals {}\n").value(parseExpr(t, src))
		require.NoError(t, err)

		return v
	}

	t.Run("主体の ARN の key は、大文字と小文字の違いを理由と同じ綴りにそろえる", func(t *testing.T) {
		t.Parallel()

		got, err := conditionUnits(value(t, `{ ArnNotLike = { "aws:principalarn" = "a" } }`))
		require.NoError(t, err)
		assert.Equal(t, []valueUnit{{element: elemCondition, operator: "ArnNotLike", key: principalArnKey, value: "a"}}, got)
	})

	t.Run("演算子・key・値のそれぞれを1つの値にする", func(t *testing.T) {
		t.Parallel()

		got, err := conditionUnits(value(t, `{ ArnNotLike = { "aws:PrincipalArn" = ["a", "b"] }, Null = { "aws:AssumedRoot" = "true" } }`))
		require.NoError(t, err)
		assert.ElementsMatch(t, []valueUnit{
			{element: elemCondition, operator: "ArnNotLike", key: principalArnKey, value: "a"},
			{element: elemCondition, operator: "ArnNotLike", key: principalArnKey, value: "b"},
			{element: elemCondition, operator: "Null", key: "aws:AssumedRoot", value: "true"},
		}, got)
	})

	degenerate := map[string]string{
		"演算子の無い object":       `{}`,
		"object でない":          `["a"]`,
		"key の無い演算子":          `{ Null = {} }`,
		"演算子の値が文字列":           `{ Null = "true" }`,
		"値が空の並び":              `{ Null = { k = [] } }`,
		"値に空の文字列":             `{ Null = { k = ["a", ""] } }`,
		"値が数":                 `{ Null = { k = 1 } }`,
		"演算子名が空":              `{ "" = { k = "v" } }`,
		"集合の前置きを重ねた演算子":       `{ "ForAnyValue:ForAllValues:ArnNotLike" = { "aws:PrincipalArn" = "a" } }`,
		"Condition の key 名が空": `{ Null = { "" = "v" } }`,
	}

	for name, src := range degenerate {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := conditionUnits(value(t, src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_probeContext_resolve(t *testing.T) {
	t.Parallel()

	t.Run("sandbox の記号だけをアカウント ID に置き換える", func(t *testing.T) {
		t.Parallel()

		p := probeContext{account: stagingAccount}
		assert.Equal(t, "arn:aws:iam::"+stagingAccount+":role/x ${account:security}", p.resolve("arn:aws:iam::${account:sandbox}:role/x ${account:security}"))
	})
}

func Test_probeContext_judge(t *testing.T) {
	t.Parallel()

	p := probeContext{principal: "arn:aws:iam::" + stagingAccount + ":role/break-glass/tabp-break-glass", account: stagingAccount}

	cond := func(op, v string) valueUnit {
		return valueUnit{element: elemCondition, operator: op, key: principalArnKey, value: v}
	}

	cases := map[string]struct {
		u              valueUnit
		covered, block bool
	}{
		"名前に当たる Resource は確かめる":               {valueUnit{element: elemResource, value: "arn:aws:iam::*:role/tabp-*"}, true, false},
		"名前に当たらない Resource は確かめず、外しもしない":      {valueUnit{element: elemResource, value: "arn:aws:iam::*:role/other"}, false, false},
		"名前に当たる NotResource は文を外す":            {valueUnit{element: elemNotResource, value: "arn:aws:iam::*:role/tabp-*"}, false, true},
		"名前に当たらない NotResource は確かめる":          {valueUnit{element: elemNotResource, value: "arn:aws:iam::*:role/other"}, true, false},
		"主体に当たらない ArnNotLike は確かめる":           {cond("ArnNotLike", "arn:aws:iam::*:role/tabp-security-ci-apply"), true, false},
		"主体に当たる ArnNotLike は文を外す":             {cond("ArnNotLike", "arn:aws:iam::*:role/break-glass/*"), false, true},
		"sandbox の記号を ID に置き換えて主体と照らす":        {cond("ArnNotLike", "arn:aws:iam::${account:sandbox}:role/break-glass/*"), false, true},
		"ほかのアカウントの記号は主体に当たらない":                {cond("ArnNotLike", "arn:aws:iam::${account:security}:role/break-glass/*"), true, false},
		"ArnNotEquals もワイルドカードを受けて照らす":        {cond("ArnNotEquals", "arn:aws:iam::*:role/break-glass/tabp-break-glass"), false, true},
		"StringNotLike はワイルドカードで照らす":          {cond("StringNotLike", "arn:aws:iam::*:role/break-glass/*"), false, true},
		"StringNotEquals はワイルドカードを受けない":       {cond("StringNotEquals", "arn:aws:iam::*:role/break-glass/tabp-break-glass"), true, false},
		"key の大文字と小文字は区別しない":                  {valueUnit{element: elemCondition, operator: "ArnNotLike", key: "aws:principalarn", value: "arn:aws:iam::*:role/break-glass/*"}, false, true},
		"IfExists の後置きを持つ演算子は評価しない":           {cond("ArnNotLikeIfExists", "arn:aws:iam::*:role/break-glass/*"), false, false},
		"集合の前置きを持つ演算子は評価しない":                  {cond("ForAnyValue:ArnNotLike", "arn:aws:iam::*:role/break-glass/*"), false, false},
		"集合の前置きと IfExists の後置きを持つ演算子は評価しない":   {cond("ForAnyValue:ArnNotLikeIfExists", "arn:aws:iam::*:role/break-glass/*"), false, false},
		"主体と完全一致する StringNotEquals は文を外す":     {cond("StringNotEquals", p.principal), false, true},
		"試しの文脈で評価しない Condition は確かめず、外しもしない":  {valueUnit{element: elemCondition, operator: "Null", key: "aws:AssumedRoot", value: "true"}, false, false},
		"主体の ARN の肯定の演算子は評価しないので、確かめず、外しもしない": {cond("ArnLike", "arn:aws:iam::*:role/break-glass/*"), false, false},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			covered, block := p.judge(c.u, "arn:aws:iam::"+stagingAccount+":role/tabp-x")
			assert.Equal(t, c.covered, covered)
			assert.Equal(t, c.block, block)
		})
	}
}

func Test_valueProblems(t *testing.T) {
	t.Parallel()

	const (
		principal = "arn:aws:iam::" + stagingAccount + ":role/break-glass/tabp-break-glass"
		apply     = "arn:aws:iam::${account:security}:role/tabp-security-ci-apply"
	)

	p := probeContext{principal: principal, account: stagingAccount}

	exc := valueUnit{element: elemCondition, operator: "ArnNotLike", key: principalArnKey, value: apply}
	statements := map[string]stagingStatement{
		"A": {values: []valueUnit{
			{element: elemResource, value: "arn:aws:events:*:*:rule/tabp-x"},
			{element: elemResource, value: "arn:aws:events:*:*:rule/tabp-x-*"},
			exc,
		}},
		"U": {values: []valueUnit{{element: elemResource, value: "*"}}},
	}

	claims := []valueClaim{
		{sid: "A", label: "x", resource: "arn:aws:events:r:1:rule/tabp-x"},
		{sid: "A", label: "y", resource: "arn:aws:events:r:1:rule/tabp-x-probe"},
	}
	exceptions := []exceptionReason{{sids: []string{"A"}, operator: "ArnNotLike", value: "arn:aws:iam::${account:security}:role/<project>-security-ci-apply", reason: "r"}}

	t.Run("値のそれぞれを要求が確かめ、例外が理由を持てば食い違いは無い", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, valueProblems(statements, []string{"A"}, nil, claims, nil, exceptions, p, testProject))
	})

	// U の NotResource は要求の名前に当たるので、誤って照らせば「要求が文に外される」が出る。
	t.Run("試す文でない文の値は照らさない", func(t *testing.T) {
		t.Parallel()

		with := map[string]stagingStatement{"A": statements["A"], "U": {values: []valueUnit{{element: elemNotResource, value: "x"}}}}
		assert.Empty(t, valueProblems(with, []string{"A"}, nil, append(claims, valueClaim{sid: "U", label: "u", resource: "x"}), nil, exceptions, p, testProject))
	})

	t.Run("理由が覆う値は、要求が確かめなくてよい", func(t *testing.T) {
		t.Parallel()

		values := []valueReason{{sid: "A", unit: valueUnit{element: elemResource, value: "arn:aws:events:*:*:rule/<project>-x-*"}, reason: "r"}}
		assert.Empty(t, valueProblems(statements, []string{"A"}, nil, claims[:1], values, exceptions, p, testProject))
	})

	cases := map[string]struct {
		claims     []valueClaim
		values     []valueReason
		exceptions []exceptionReason
		want       []string
	}{
		"Resource だけを足した文は、足した値を覆わないとして落ちる": {
			claims: claims[:1], exceptions: exceptions,
			want: []string{"値 A の Resource arn:aws:events:*:*:rule/tabp-x-* を、試す要求も理由も覆わない"},
		},
		"例外だけを足した（変えた）文は、例外の理由が無いとして落ちる": {
			claims: claims,
			want:   []string{"例外 A の Condition ArnNotLike aws:PrincipalArn " + apply + " の主体が拒まれないことを、試さない理由が無い"},
		},
		"要求が確かめる値に理由を置けば落ちる": {
			claims: claims, exceptions: exceptions,
			values: []valueReason{{sid: "A", unit: valueUnit{element: elemResource, value: "arn:aws:events:*:*:rule/<project>-x"}, reason: "r"}},
			want:   []string{"値 A の Resource arn:aws:events:*:*:rule/tabp-x は試す要求が確かめるので、理由を置けない"},
		},
		"宣言から消えた値を名指す理由は落ちる": {
			claims: claims, exceptions: exceptions,
			values: []valueReason{{sid: "A", unit: valueUnit{element: elemResource, value: "arn:gone"}, reason: "r"}},
			want:   []string{"理由の値 A の Resource arn:gone が、試す文の宣言に無い"},
		},
		"試す文でない文の値を名指す理由は落ちる": {
			claims: claims, exceptions: exceptions,
			values: []valueReason{{sid: "U", unit: valueUnit{element: elemResource, value: "*"}, reason: "r"}},
			want:   []string{"理由の値 U の Resource * が、試す文の宣言に無い"},
		},
		"同じ値の理由が2つ在れば落ちる": {
			claims: claims[:1], exceptions: exceptions,
			values: []valueReason{
				{sid: "A", unit: valueUnit{element: elemResource, value: "arn:aws:events:*:*:rule/<project>-x-*"}, reason: "r"},
				{sid: "A", unit: valueUnit{element: elemResource, value: "arn:aws:events:*:*:rule/<project>-x-*"}, reason: "r"},
			},
			want: []string{"値 A の Resource arn:aws:events:*:*:rule/tabp-x-* の理由が2つ在る"},
		},
		"空の理由は落ちる": {
			claims: claims[:1], exceptions: exceptions,
			values: []valueReason{{sid: "A", unit: valueUnit{element: elemResource, value: "arn:aws:events:*:*:rule/<project>-x-*"}, reason: " "}},
			want:   []string{"値 A の Resource arn:aws:events:*:*:rule/tabp-x-* の理由が空"},
		},
		"宣言から消えた例外を名指す理由は落ちる": {
			claims:     claims,
			exceptions: append(exceptions, exceptionReason{sids: []string{"A"}, operator: "ArnNotLike", value: "arn:gone", reason: "r"}),
			want:       []string{"例外の理由の値 A の Condition ArnNotLike aws:PrincipalArn arn:gone が、試す文の宣言に無い"},
		},
		"同じ例外の理由が2つ在れば落ちる": {
			claims: claims, exceptions: append(exceptions, exceptions...),
			want: []string{"例外 A の Condition ArnNotLike aws:PrincipalArn " + apply + " の理由が2つ在る"},
		},
		"例外の理由が文を名指さなければ落ちる": {
			claims: claims, exceptions: append(exceptions, exceptionReason{operator: "ArnNotLike", value: "arn:gone", reason: "r"}),
			want: []string{"例外 arn:gone の理由が文を名指さない"},
		},
		"例外の理由が空なら落ちる": {
			claims: claims, exceptions: []exceptionReason{{sids: []string{"A"}, operator: "ArnNotLike", value: exceptions[0].value}},
			want: []string{"例外 " + exceptions[0].value + " の理由が空"},
		},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, valueProblems(statements, []string{"A"}, nil, c.claims, c.values, c.exceptions, p, testProject))
		})
	}

	t.Run("前置きと後置きを持つ主体の例外は、値の理由のほかに例外の理由を求める", func(t *testing.T) {
		t.Parallel()

		u := valueUnit{element: elemCondition, operator: "ForAnyValue:ArnNotLikeIfExists", key: principalArnKey, value: "arn:x"}
		own := map[string]stagingStatement{"A": {values: []valueUnit{{element: elemResource, value: "*"}, u}}}
		values := []valueReason{{sid: "A", unit: u, reason: "r"}}

		assert.Equal(t, []string{"例外 A の " + u.String() + " の主体が拒まれないことを、試さない理由が無い"},
			valueProblems(own, []string{"A"}, nil, []valueClaim{{sid: "A", label: "x", resource: "y"}}, values, nil, p, testProject))
	})

	t.Run("試しの主体が例外に当たれば、その要求は文に外される", func(t *testing.T) {
		t.Parallel()

		own := map[string]stagingStatement{"A": {values: []valueUnit{
			{element: elemResource, value: "*"},
			{element: elemCondition, operator: "ArnNotLike", key: principalArnKey, value: "arn:aws:iam::${account:sandbox}:role/break-glass/*"},
		}}}
		ex := []exceptionReason{{sids: []string{"A"}, operator: "ArnNotLike", value: "arn:aws:iam::${account:sandbox}:role/break-glass/*", reason: "r"}}

		assert.Equal(t, []string{
			"試す要求 x が、文 A の Condition ArnNotLike aws:PrincipalArn arn:aws:iam::${account:sandbox}:role/break-glass/* に外される",
			"値 A の Condition ArnNotLike aws:PrincipalArn arn:aws:iam::${account:sandbox}:role/break-glass/* を、試す要求も理由も覆わない",
		}, valueProblems(own, []string{"A"}, nil, []valueClaim{{sid: "A", label: "x", resource: "y"}}, nil, ex, p, testProject))
	})
}

func Test_localCount(t *testing.T) {
	t.Parallel()

	b, err := parseFile(readFiles(map[string]string{"x.tf": "locals {\n\ta = 1\n}\nlocals {\n\ta = 2\n\tb = 3\n}\nterraform {\n\ta = 3\n}\n"}), "x.tf")
	require.NoError(t, err)

	t.Run("locals の block をまたいで数え、ほかの block の本体の同じ名前は数えない", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, 2, localCount(b, "a"))
		assert.Equal(t, 1, localCount(b, "b"))
		assert.Equal(t, 0, localCount(b, "c"))
	})
}

func attachmentsTF(args string) string {
	return "locals {\n\tattachments = merge(\n" + args + "\n\t)\n}\n"
}

const (
	rootArg    = `{ "deny-leave-and-close/root" = { policy = "deny-leave-and-close", target_id = local.root_id } },`
	stagedArg  = `{ for k in ["a"] : "${k}/policy-staging" => { policy = k, target_id = "ou" } },`
	mirrorArg  = `{ for p, ous in local.final_targets : "${p}/policy-staging-sandbox" => { policy = p, target_id = "ou" } if contains(ous, "Sandbox") },`
	finalArg   = `{ for a in flatten([for p, ous in local.final_targets : [for ou in ous : { policy = p, ou = ou }]]) : "${a.policy}/${lower(a.ou)}" => { policy = a.policy, target_id = local.ou_ids[a.ou] } },`
	memberArgF = `{ for k, a in aws_organizations_account.this : "deny-bootstrap-role/${k}" => { policy = "deny-bootstrap-role", target_id = a.id } if !contains(var.bootstrapping, k) },`
)

func Test_readAttachmentScope(t *testing.T) {
	t.Parallel()

	t.Run("Root の付けとメンバーごとの付けを読み、ほかの知っている形を読み飛ばす", func(t *testing.T) {
		t.Parallel()

		got, err := readAttachmentScope(parseBody(t, attachmentsTF(rootArg+stagedArg+mirrorArg+finalArg+memberArgF)))
		require.NoError(t, err)
		assert.Equal(t, attachmentScope{root: []string{"deny-leave-and-close"}, member: "deny-bootstrap-role", final: true}, got)
	})

	t.Run("メンバーごとの付けが無ければ member は空", func(t *testing.T) {
		t.Parallel()

		got, err := readAttachmentScope(parseBody(t, attachmentsTF(rootArg)))
		require.NoError(t, err)
		assert.Equal(t, attachmentScope{root: []string{"deny-leave-and-close"}}, got)
	})

	degenerate := map[string]string{
		"attachments が無い":           "locals {\n\tother = 1\n}\n",
		"attachments が merge でない":   "locals {\n\tattachments = {}\n}\n",
		"知らない形の for 式":              attachmentsTF(`{ for k in ["a"] : "${k}/other" => { policy = k, target_id = "x" } },`),
		"merge の引数が参照":              attachmentsTF(`local.other,`),
		"メンバーごとの付けが2つ":              attachmentsTF(memberArgF + memberArgF),
		"Root でない固定の付け":             attachmentsTF(`{ "deny-leave-and-close/root" = { policy = "deny-leave-and-close", target_id = "ou-1" } },`),
		"固定の付けの key と policy が合わない": attachmentsTF(`{ "x/root" = { policy = "deny-leave-and-close", target_id = local.root_id } },`),
		"最終の付け先の付けが2つ":              attachmentsTF(finalArg + finalArg),
		"最終の付け先を回して Root に付ける":      attachmentsTF(`{ for p, ous in local.final_targets : "${p}/x" => { policy = p, target_id = local.root_id } },`),
		"最終の付け先が要素の OU でなく固定の OU":   attachmentsTF(`{ for a in flatten([for p, ous in local.final_targets : [for ou in ous : { policy = p, ou = ou }]]) : "${a.policy}/x" => { policy = a.policy, target_id = local.ou_ids["Prod"] } },`),
	}

	for name, src := range degenerate {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readAttachmentScope(parseBody(t, src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_rootAttachments(t *testing.T) {
	t.Parallel()

	obj := func(t *testing.T, src string) *hclsyntax.ObjectConsExpr {
		t.Helper()

		e, ok := parseExpr(t, src).(*hclsyntax.ObjectConsExpr)
		require.True(t, ok)

		return e
	}

	t.Run("各項目の policy を返す", func(t *testing.T) {
		t.Parallel()

		got, err := rootAttachments(obj(t, `{ "a/root" = { policy = "a", target_id = local.root_id }, "b/root" = { policy = "b", target_id = local.root_id } }`))
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b"}, got)
	})

	for name, src := range map[string]string{
		"key が literal でない":       `{ (local.k) = { policy = "a", target_id = local.root_id } }`,
		"policy が literal でない":    `{ "a/root" = { policy = local.p, target_id = local.root_id } }`,
		"target_id が無い":           `{ "a/root" = { policy = "a" } }`,
		"target_id が root_id でない": `{ "a/root" = { policy = "a", target_id = local.other } }`,
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := rootAttachments(obj(t, src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_memberAttachment(t *testing.T) {
	t.Parallel()

	forExpr := func(t *testing.T, src string) *hclsyntax.ForExpr {
		t.Helper()

		e, ok := parseExpr(t, src).(*hclsyntax.ForExpr)
		require.True(t, ok)

		return e
	}

	t.Run("メンバーごとの付けの policy を返す", func(t *testing.T) {
		t.Parallel()

		got, err := memberAttachment(forExpr(t, strings.TrimSuffix(memberArgF, ",")))
		require.NoError(t, err)
		assert.Equal(t, "deny-bootstrap-role", got)
	})

	for name, src := range map[string]string{
		"アカウントでないものを回す":         `{ for k, a in local.other : "p/${k}" => { policy = "p", target_id = a.id } if !contains(var.bootstrapping, k) }`,
		"this でない resource":     `{ for k, a in aws_organizations_account.x : "p/${k}" => { policy = "p", target_id = a.id } if !contains(var.bootstrapping, k) }`,
		"key を回さない":             `{ for a in aws_organizations_account.this : "p" => { policy = "p", target_id = a.id } }`,
		"key が policy で始まらない":   `{ for k, a in aws_organizations_account.this : "q/${k}" => { policy = "p", target_id = a.id } if !contains(var.bootstrapping, k) }`,
		"target_id が id でない":    `{ for k, a in aws_organizations_account.this : "p/${k}" => { policy = "p", target_id = a.arn } if !contains(var.bootstrapping, k) }`,
		"条件が無い":                 `{ for k, a in aws_organizations_account.this : "p/${k}" => { policy = "p", target_id = a.id } }`,
		"条件が bootstrapping でない": `{ for k, a in aws_organizations_account.this : "p/${k}" => { policy = "p", target_id = a.id } if !contains(var.other, k) }`,
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := memberAttachment(forExpr(t, src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_keyEndsWithVar(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want bool
	}{
		"接頭辞と変数":       {`"p/${k}"`, true},
		"接頭辞が違う":       {`"q/${k}"`, false},
		"変数が違う":        {`"p/${j}"`, false},
		"変数の後ろに字がある":   {`"p/${k}x"`, false},
		"template でない": {`k`, false},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, keyEndsWithVar(parseExpr(t, c.src), "p/", "k"))
		})
	}
}

func Test_traversesVarAttr(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want bool
	}{
		"変数の属性": {`a.id`, true},
		"属性が違う": {`a.arn`, false},
		"変数が違う": {`b.id`, false},
		"深い参照":  {`a.id.x`, false},
		"添字の参照": {`a["id"]`, false},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, traversesVarAttr(parseExpr(t, c.src), "a", "id"))
		})
	}
}

func Test_notBootstrapping(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want bool
	}{
		"否定の contains": {`!contains(var.bootstrapping, k)`, true},
		"否定が無い":        {`contains(var.bootstrapping, k)`, false},
		"別の関数":         {`!anytrue(var.bootstrapping, k)`, false},
		"別の変数":         {`!contains(var.other, k)`, false},
		"別の key":       {`!contains(var.bootstrapping, j)`, false},
		"local の一覧":    {`!contains(local.bootstrapping, k)`, false},
		"引数が1つ":        {`!contains(var.bootstrapping)`, false},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, notBootstrapping(parseExpr(t, c.src), "k"))
		})
	}
}

func Test_readBootstrapping(t *testing.T) {
	t.Parallel()

	read := func(src string) ([]string, error) {
		return readBootstrapping(readFiles(map[string]string{orgEnvMainFile: src}), testUsecase)
	}

	t.Run("organization-baseline の module の bootstrapping を読む", func(t *testing.T) {
		t.Parallel()

		got, err := read(strings.Replace(orgEnvMainTF, "bootstrapping = []", `bootstrapping = ["sandbox", "dev"]`, 1))
		require.NoError(t, err)
		assert.Equal(t, []string{"sandbox", "dev"}, got)
	})

	t.Run("空の並びは0件として読む", func(t *testing.T) {
		t.Parallel()

		got, err := read(orgEnvMainTF + "module \"other\" {\n\tsource = \"../other\"\n}\n")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	degenerate := map[string]string{
		"organization-baseline の module が無い": "module \"x\" {\n\tsource = \"../x\"\n}\n",
		"organization-baseline の module が2つ": orgEnvMainTF + strings.Replace(orgEnvMainTF, `"organization_baseline"`, `"again"`, 1),
		"bootstrapping を渡さない":                "module \"organization_baseline\" {\n\tsource = \"../../../usecases/organization-baseline\"\n}\n",
		"bootstrapping が literal の並びでない":     strings.Replace(orgEnvMainTF, "bootstrapping = []", "bootstrapping = var.b", 1),
	}

	for name, src := range degenerate {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := read(src)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("main.tf が無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		_, err := readBootstrapping(readFiles(map[string]string{}), testUsecase)
		require.ErrorIs(t, err, errHCL)
	})
}

func Test_iteratesFinalTargets(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		src  string
		want bool
	}{
		"local.final_targets を回す": {`flatten([for p in local.final_targets : p])`, true},
		"ほかの local を回す":           {`flatten([for p in local.other : p])`, false},
		"同じ名前の var":               {`var.final_targets`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, iteratesFinalTargets(parseExpr(t, c.src)))
		})
	}
}
