package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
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

// readPolicyDecl は、実物の Policy Test の宣言を読む。写しと正本のずれの検査なので、実物を読む（ADR-0702 決定17 の但し書き）。
func readPolicyDecl(t *testing.T) policyDecl {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "conftest", "plan", "decl.json"))
	require.NoError(t, err)

	var body struct {
		PolicyPlan struct {
			PrivateAWSAccess policyDecl `json:"private_aws_access"`
		} `json:"policy_plan"`
	}
	require.NoError(t, json.Unmarshal(raw, &body))

	d := body.PolicyPlan.PrivateAWSAccess
	require.Len(t, d.Interface, 4, "Policy Test の宣言の interface_endpoints")
	require.Len(t, d.SecurityGroups, 3, "Policy Test の宣言の security_groups")
	require.NotEmpty(t, d.Gateway.Address)
	require.NotEmpty(t, d.Gateway.LayerObjectsARN)

	return d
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

	t.Run("機能の集合と、機能ごとの消費者の数が、Policy Test の宣言と同じ", func(t *testing.T) {
		t.Parallel()

		want := map[string]int{}
		for address, consumers := range readPolicyDecl(t).SecurityGroups {
			want[capabilityOf(t, address)] = len(consumers)
		}

		got := map[string]int{}
		for name, c := range capabilities() {
			got[name] = len(c.Consumers)
		}

		assert.Equal(t, want, got)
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
