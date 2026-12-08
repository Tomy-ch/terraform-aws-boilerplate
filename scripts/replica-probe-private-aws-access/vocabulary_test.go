package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

// policyDecl は、Policy Test の宣言（conftest/plan/decl.json）の private_aws_access の項のうち、probe の表と照らすもの。
type policyDecl struct {
	Region         string              `json:"region"`
	SecurityGroups map[string][]string `json:"security_groups"`
	Interface      map[string]struct {
		Service        string   `json:"service"`
		SecurityGroups []string `json:"security_groups"`
		Actions        []string `json:"actions"`
	} `json:"interface_endpoints"`
	Gateway struct {
		Address         string `json:"address"`
		LayerObjectsARN string `json:"layer_objects_arn"`
	} `json:"gateway_endpoint"`
}

var groupKey = regexp.MustCompile(`aws_security_group\.this\["([a-z_]+)"\]$`)

var errPolicyDecl = xerrors.New("Policy Test の宣言を読めない")

// parsePolicyDecl は、Policy Test の宣言の JSON から、private_aws_access の項を読む。同じ key が2回在れば（同じ address の
// endpoint を2回書くと、map への読みが先の行を黙って捨てる）errPolicyDecl にする。
func parsePolicyDecl(raw []byte) (policyDecl, error) {
	var body struct {
		PolicyPlan struct {
			PrivateAWSAccess policyDecl `json:"private_aws_access"`
		} `json:"policy_plan"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || replica.DuplicateKey(raw) {
		return policyDecl{}, errPolicyDecl
	}

	return body.PolicyPlan.PrivateAWSAccess, nil
}

// readPolicyDecl は、実物の Policy Test の宣言を読む。写しと正本のずれの検査なので、実物を読む（ADR-0702 決定17 の但し書き）。
func readPolicyDecl(t *testing.T) policyDecl {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "conftest", "plan", "decl.json"))
	require.NoError(t, err)

	d, err := parsePolicyDecl(raw)
	require.NoError(t, err)
	require.Len(t, d.Interface, 4, "Policy Test の宣言の interface_endpoints")
	require.Len(t, d.SecurityGroups, 3, "Policy Test の宣言の security_groups")
	require.NotEmpty(t, d.Gateway.Address)
	require.NotEmpty(t, d.Gateway.LayerObjectsARN)

	return d
}

var errReference = xerrors.New("reference の ingress_from を読めない")

// parseConsumers は、usecase の reference の HCL から、module "private_aws_access" の ingress_from の中だけを読み、Security
// Group の ID から消費者の名前を引く map を返す。module か ingress_from が無いもの、字面の object でないもの、
// security_group_id を持たない消費者、同じ ID の重なりは errReference。
func parseConsumers(src []byte) (map[string]string, error) {
	parsed, diags := hclsyntax.ParseConfig(src, "main.tf", hcl.InitialPos)
	if diags.HasErrors() {
		return nil, errReference
	}

	body, ok := parsed.Body.(*hclsyntax.Body)
	if !ok {
		return nil, errReference
	}

	names := map[string]string{}
	found := 0

	for _, block := range body.Blocks {
		if block.Type != "module" || !slices.Equal(block.Labels, []string{"private_aws_access"}) {
			continue
		}

		attr, ok := block.Body.Attributes["ingress_from"]
		if !ok {
			return nil, errReference
		}

		value, diags := attr.Expr.Value(nil)
		if diags.HasErrors() || !value.CanIterateElements() || !value.Type().IsObjectType() {
			return nil, errReference
		}

		found++

		for name, consumer := range value.AsValueMap() {
			if !consumer.Type().IsObjectType() || !consumer.Type().HasAttribute("security_group_id") {
				return nil, errReference
			}

			id := consumer.GetAttr("security_group_id")
			if id.IsNull() || id.Type().FriendlyName() != "string" {
				return nil, errReference
			}

			if _, dup := names[id.AsString()]; dup {
				return nil, errReference
			}

			names[id.AsString()] = name
		}
	}

	if found != 1 {
		return nil, errReference
	}

	return names, nil
}

// consumerNames は、Policy Test の宣言が消費者を名指す Security Group の ID から、消費者の名前を引く map を、実物の
// reference（Policy Test の plan の入力）から読む。
func consumerNames(t *testing.T) map[string]string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "usecases", usecase, "reference", "main.tf"))
	require.NoError(t, err)

	names, err := parseConsumers(raw)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"sg-0a00000000000000a": "app", "sg-0b00000000000000b": "batch"}, names, "reference の ingress_from の消費者")

	return names
}

func capabilityOf(t *testing.T, address string) string {
	t.Helper()

	m := groupKey.FindStringSubmatch(address)
	require.NotNil(t, m, address)

	return m[1]
}

func Test_interfaceServices(t *testing.T) {
	t.Parallel()

	t.Run("service・機能・Action が、Policy Test の宣言と同じ", func(t *testing.T) {
		t.Parallel()

		type row struct {
			capability string
			actions    []string
		}

		want := map[string]row{}

		for _, e := range readPolicyDecl(t).Interface {
			require.Len(t, e.SecurityGroups, 1, e.Service)
			want[e.Service] = row{capabilityOf(t, e.SecurityGroups[0]), slices.Sorted(slices.Values(e.Actions))}
		}

		got := map[string]row{}
		for _, svc := range interfaceServices() {
			got[svc.Name] = row{svc.Capability, slices.Sorted(slices.Values(svc.Actions))}
		}

		assert.Equal(t, want, got)
		assert.Len(t, interfaceServices(), len(got), "service の重なり")
	})

	t.Run("返り値を書き換えても、次の呼び出しは変わらない", func(t *testing.T) {
		t.Parallel()

		interfaceServices()[0].Actions[0] = "x"
		assert.Equal(t, "ecr:BatchCheckLayerAvailability", interfaceServices()[0].Actions[0])
	})
}

func Test_capabilities(t *testing.T) {
	t.Parallel()

	t.Run("機能の集合と、機能ごとの消費者の名前が、Policy Test の宣言と同じ", func(t *testing.T) {
		t.Parallel()

		names := consumerNames(t)

		want := map[string][]string{}

		for address, consumers := range readPolicyDecl(t).SecurityGroups {
			capability := capabilityOf(t, address)
			want[capability] = []string{}

			for _, id := range consumers {
				require.Contains(t, names, id, capability)
				want[capability] = append(want[capability], names[id])
			}

			slices.Sort(want[capability])
		}

		// 照らす対象（capabilities）と同じ定数を使わず、fixture の output の名前の字面で持つ。
		outputs := map[string]string{"consumer_app_security_group_id": "app", "consumer_batch_security_group_id": "batch"}
		got := map[string][]string{}

		for name, c := range capabilities() {
			got[name] = []string{}

			for _, o := range c.Consumers {
				require.Contains(t, outputs, o, name)
				got[name] = append(got[name], outputs[o])
			}

			slices.Sort(got[name])
		}

		assert.Equal(t, want, got)
		assert.Equal(t, []string{"app"}, want["secret_read"], "secret_read の唯一の消費者")
	})

	t.Run("reference の読みは、対象の module の ingress_from の中だけを読む", func(t *testing.T) {
		t.Parallel()

		const consumers = `{ app = { security_group_id = "sg-0a00000000000000a", uses = ["secret_read"] }, ` +
			`batch = { security_group_id = "sg-0b00000000000000b", uses = ["image_pull"] } }`

		got, err := parseConsumers([]byte("module \"private_aws_access\" {\n  ingress_from = " + consumers + "\n}\n"))
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"sg-0a00000000000000a": "app", "sg-0b00000000000000b": "batch"}, got)

		got, err = parseConsumers([]byte("locals {\n  ingress_from = " + consumers + "\n}\nmodule \"other\" {\n  ingress_from = " + consumers +
			"\n}\nmodule \"private_aws_access\" {\n  ingress_from = {}\n}\n"))
		require.NoError(t, err)
		assert.Empty(t, got, "対象の module の ingress_from が空なら、別の場所の app と batch を拾わない")

		for name, src := range map[string]string{
			"HCL でない":                       "module {",
			"対象の module が無い":                "locals {\n  ingress_from = " + consumers + "\n}\n",
			"対象の module に ingress_from が無い": "locals {\n  ingress_from = " + consumers + "\n}\nmodule \"private_aws_access\" {\n  vpc_id = \"x\"\n}\n",
			"ingress_from が字面でない":           "module \"private_aws_access\" {\n  ingress_from = local.ingress_from\n}\n",
			"ingress_from が object でない":     "module \"private_aws_access\" {\n  ingress_from = [\"sg-0a00000000000000a\"]\n}\n",
			"security_group_id の無い消費者":      "module \"private_aws_access\" {\n  ingress_from = { app = { uses = [] } }\n}\n",
			"security_group_id が文字列でない":     "module \"private_aws_access\" {\n  ingress_from = { app = { security_group_id = 1 } }\n}\n",
			"同じ ID の消費者が2つ":                 "module \"private_aws_access\" {\n  ingress_from = { app = { security_group_id = \"sg-1\" }, batch = { security_group_id = \"sg-1\" } }\n}\n",
			"対象の module が2つ":                "module \"private_aws_access\" {\n  ingress_from = {}\n}\nmodule \"private_aws_access\" {\n  ingress_from = {}\n}\n",
		} {
			_, err := parseConsumers([]byte(src))
			require.ErrorIs(t, err, errReference, name)
		}
	})

	t.Run("読む output は、実物の宣言が Security Group の ID の output に名指す", func(t *testing.T) {
		t.Parallel()

		decl, err := replica.ReadDeclaration(os.ReadFile, filepath.Join("..", "replica-test", "expected", "private-aws-access.json"))
		require.NoError(t, err)

		var outputs []string
		for _, c := range capabilities() {
			outputs = append(outputs, c.GroupOutput)
			outputs = append(outputs, c.Consumers...)
		}

		slices.Sort(outputs)
		assert.ElementsMatch(t, decl.Kinds["security-group"].IDOutputs, slices.Compact(outputs))
	})

	t.Run("fixture の ingress_from と同じ（app は3つの機能、batch は secret_read を使わない）", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{outAppGroup, outBatchGroup}, capabilities()["image_pull"].Consumers)
		assert.Equal(t, []string{outAppGroup, outBatchGroup}, capabilities()["log_write"].Consumers)
		assert.Equal(t, []string{outAppGroup}, capabilities()["secret_read"].Consumers)
	})
}

func Test_serviceName(t *testing.T) {
	t.Parallel()

	t.Run("region の endpoint service の名前を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "com.amazonaws.ap-northeast-1.ecr.api", serviceName("ap-northeast-1", "ecr.api"))
		assert.Equal(t, "com.amazonaws.us-east-1.s3", serviceName("us-east-1", "s3"))
	})
}

func Test_alarmName(t *testing.T) {
	t.Parallel()

	t.Run("service の名前の . を - に置いた、usecase の付ける名前を返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "itpa1a2b3c-sandbox-vpce-ecr-api-packets-dropped", alarmName("itpa1a2b3c", "ecr.api"))
	})

	t.Run("4つの service の名前が、実物の宣言の alarm の名前と同じ", func(t *testing.T) {
		t.Parallel()

		decl, err := replica.ReadDeclaration(os.ReadFile, filepath.Join("..", "replica-test", "expected", "private-aws-access.json"))
		require.NoError(t, err)

		var got []string
		for _, svc := range interfaceServices() {
			got = append(got, alarmName("p", svc.Name))
		}

		var want []string
		for _, suffix := range decl.Suffixes(alarmKind) {
			want = append(want, "p-"+suffix)
		}

		require.Len(t, want, 4)
		assert.ElementsMatch(t, want, got)
	})
}

func Test_interfaceAddress(t *testing.T) {
	t.Parallel()

	t.Run("Policy Test の宣言に、同じ endpoint の address が2回在れば、読みが落ちる（先の行を黙って捨てない）", func(t *testing.T) {
		t.Parallel()

		entry := `"` + strings.ReplaceAll(interfaceAddress("logs"), `"`, `\"`) + `":{"service":"logs","security_groups":["x"],"actions":["logs:PutLogEvents"]}`
		doc := func(entries ...string) []byte {
			return []byte(`{"policy_plan":{"private_aws_access":{"region":"ap-northeast-1","interface_endpoints":{` + strings.Join(entries, ",") + `}}}}`)
		}

		d, err := parsePolicyDecl(doc(entry))
		require.NoError(t, err)
		require.Len(t, d.Interface, 1)
		assert.Equal(t, "logs", d.Interface[interfaceAddress("logs")].Service)

		_, err = parsePolicyDecl(doc(strings.Replace(entry, `"service":"logs"`, `"service":"sts"`, 1), entry))
		require.ErrorIs(t, err, errPolicyDecl)

		_, err = parsePolicyDecl([]byte(`{`))
		require.ErrorIs(t, err, errPolicyDecl)
	})

	t.Run("interface 型と gateway 型の address が、Policy Test の宣言と同じ", func(t *testing.T) {
		t.Parallel()

		d := readPolicyDecl(t)

		var want []string
		for address := range d.Interface {
			want = append(want, address)
		}

		var got []string
		for _, svc := range interfaceServices() {
			got = append(got, interfaceAddress(svc.Name))
		}

		assert.ElementsMatch(t, want, got)
		assert.Equal(t, d.Gateway.Address, gatewayAddress)
		assert.Contains(t, want, interfaceAddress(injectService))
	})
}

func Test_layerObjectsARN(t *testing.T) {
	t.Parallel()

	t.Run("Policy Test の宣言の region の ARN と同じ", func(t *testing.T) {
		t.Parallel()

		d := readPolicyDecl(t)
		assert.Equal(t, d.Gateway.LayerObjectsARN, layerObjectsARN("aws", d.Region))
	})

	t.Run("partition と region を写す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "arn:aws-us-gov:s3:::prod-us-gov-west-1-starport-layer-bucket/*", layerObjectsARN("aws-us-gov", "us-gov-west-1"))
	})
}
