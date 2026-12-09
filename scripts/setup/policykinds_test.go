package main

import (
	"path"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_readPolicyKinds(t *testing.T) {
	t.Parallel()

	read := func(policies string) (map[string]string, error) {
		return readPolicyKinds(readFiles(map[string]string{path.Join(testUsecase, policiesFile): policies}), testUsecase)
	}

	t.Run("SCP と RCP の local の key と、object の要素の種類を読む", func(t *testing.T) {
		t.Parallel()

		got, err := read(stagingPoliciesTF)
		require.NoError(t, err)
		assert.Equal(t, "SERVICE_CONTROL_POLICY", got["deny-state-write"])
		assert.Equal(t, "RESOURCE_CONTROL_POLICY", got["data-perimeter-org-principals"])
		assert.Equal(t, "DECLARATIVE_POLICY_EC2", got["ec2-defaults"])
		assert.Equal(t, "INSPECTOR_POLICY", got["inspector-scans"])
	})

	for name, policies := range map[string]string{
		"merge でない":              strings.Replace(stagingPoliciesTF, "policies = merge(", "policies = concat(", 1),
		"for 式が別の local を回す":     strings.Replace(stagingPoliciesTF, "for k, v in local.resource_control_policies", "for k, v in local.final_targets", 1),
		"type が literal でない":     strings.Replace(stagingPoliciesTF, `{ type = "RESOURCE_CONTROL_POLICY" }`, "{ type = var.t }", 1),
		"merge の引数が local":       strings.Replace(stagingPoliciesTF, "	policies = merge(\n", "	policies = merge(\n		local.extra,\n", 1),
		"policies が無い":           strings.Replace(stagingPoliciesTF, "	policies = merge(", "	x = merge(", 1),
		"for 式が if で絞る":          strings.Replace(stagingPoliciesTF, `k => { type = "RESOURCE_CONTROL_POLICY" } }`, `k => { type = "RESOURCE_CONTROL_POLICY" } if k != "x" }`, 1),
		"for 式の key が回す key でない": strings.Replace(stagingPoliciesTF, `{ for k, v in local.resource_control_policies : k =>`, `{ for k, v in local.resource_control_policies : "${k}-x" =>`, 1),
		"SCP と RCP の local に同じ key が在る": strings.Replace(stagingPoliciesTF, `		data-perimeter-prod-principals = { statements = [] }
`, `		data-perimeter-prod-principals = { statements = [] }
		deny-state-write               = { statements = [] }
`, 1),
		"同じ key が2つの引数に在る": strings.Replace(stagingPoliciesTF, `			inspector-scans = { type = "INSPECTOR_POLICY" }
`, `			inspector-scans = { type = "INSPECTOR_POLICY" }
			deny-state-write = { type = "DECLARATIVE_POLICY_EC2" }
`, 1),
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, stagingPoliciesTF, policies)

			_, err := read(policies)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_isKeyVar(t *testing.T) {
	t.Parallel()

	t.Run("key の変数そのものなら真", func(t *testing.T) {
		t.Parallel()
		assert.True(t, isKeyVar(parseExpr(t, "k"), "k"))
	})

	for name, src := range map[string]string{"別の変数": "v", "属性を辿る": "k.x", "template": `"${k}"`} {
		t.Run(name+"なら偽", func(t *testing.T) {
			t.Parallel()
			assert.False(t, isKeyVar(parseExpr(t, src), "k"))
		})
	}
}

func parseExpr(t *testing.T, src string) hclsyntax.Expression {
	t.Helper()

	e, d := hclsyntax.ParseExpression([]byte(src), "x.tf", hcl.InitialPos)
	require.False(t, d.HasErrors(), d.Error())

	return e
}

func Test_objectTypeAttr(t *testing.T) {
	t.Parallel()

	t.Run("literal の type を読む", func(t *testing.T) {
		t.Parallel()

		got, ok := objectTypeAttr(parseExpr(t, `{ description = "x", type = "INSPECTOR_POLICY" }`))
		assert.True(t, ok)
		assert.Equal(t, "INSPECTOR_POLICY", got)
	})

	for name, src := range map[string]string{
		"object でない":      `"INSPECTOR_POLICY"`,
		"type が無い":        `{ description = "x" }`,
		"type が式":         `{ type = var.t }`,
		"type が空の文字列":     `{ type = "" }`,
		"type が template": `{ type = "${var.t}" }`,
	} {
		t.Run(name+"なら読めない", func(t *testing.T) {
			t.Parallel()

			_, ok := objectTypeAttr(parseExpr(t, src))
			assert.False(t, ok)
		})
	}
}

func Test_objectKeys(t *testing.T) {
	t.Parallel()

	body := func(t *testing.T, src string) *hclsyntax.Body {
		t.Helper()

		f, d := hclsyntax.ParseConfig([]byte(src), "x.tf", hcl.InitialPos)
		require.False(t, d.HasErrors(), d.Error())

		return f.Body.(*hclsyntax.Body)
	}

	t.Run("object の key を並びの順に読む", func(t *testing.T) {
		t.Parallel()

		got, err := objectKeys(body(t, "locals {\n  p = {\n    b-1 = {}\n    a = {}\n  }\n}\n"), "p")
		require.NoError(t, err)
		assert.Equal(t, []string{"b-1", "a"}, got)
	})

	for name, src := range map[string]string{
		"object でない": "locals {\n  p = local.q\n}\n",
		"key が名前でない": "locals {\n  p = {\n    (local.k) = {}\n  }\n}\n",
		"local が無い":  "locals {\n  q = {}\n}\n",
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := objectKeys(body(t, src), "p")
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}
