package main

import (
	"bytes"
	"encoding/json"
	"path"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	gdPoliciesTF = `locals {
	guardduty_features       = ["foundational", "s3_data_events", "eks_audit_logs", "ebs_malware_protection", "rds_login_events", "lambda_network_logs", "ai_protection"]
	guardduty_runtime_agents = ["eks_addon_management", "ec2_agent_management", "ecs_fargate_agent_management"]
	final_targets = {
		inspector-scans      = ["Sandbox"]
		guardduty-enablement = ["Sandbox"]
	}
}
`
	gdListPolicies = "organizations list-policies --filter GUARDDUTY_POLICY"
	gdTargets      = "organizations list-targets-for-policy --policy-id p-g"
	// gdAccountIDs は、管理アカウント（111111111111）が組織へ共有するアカウントの ID の対応表の読み取り。
	gdAccountIDs = "ssm get-parameter --name arn:aws:ssm:" + testRegion + ":111111111111:parameter/tabp/organization-baseline/account-ids"
)

// gdIDs は、アカウントの ID の対応表の parameter の応答。value は env から ID への JSON。
func gdIDs(value string) awsResult {
	return ok(`{"Parameter":{"Value":"` + strings.ReplaceAll(value, `"`, `\"`) + `"}}`)
}

// gdMgmt は、管理アカウントの ID。gdMgmtTarget は、guardduty-enablement の管理アカウントへの直の付け先。
const (
	gdMgmt       = ec2Mgmt
	gdMgmtTarget = `{"TargetId":"` + gdMgmt + `","Type":"ACCOUNT","Name":"tabp-admin"}`
)

const gdIDsJSON = `{"security":"222222222222","sandbox":"333333333333","dev":"444444444444"}`

var (
	gdFeatures = []string{"foundational", "s3_data_events", "eks_audit_logs", "ebs_malware_protection", "rds_login_events", "lambda_network_logs", "ai_protection"}
	gdAgents   = []string{"eks_addon_management", "ec2_agent_management", "ecs_fargate_agent_management"}
	gdRegions  = []string{"ap-northeast-1", "us-east-1"}
)

func gdFiles() map[string]string {
	return withFile(icFiles(), policiesFile, gdPoliciesTF)
}

func gdEffective(id string) string {
	return "organizations describe-effective-policy --policy-type GUARDDUTY_POLICY --target-id " + id
}

// gdEnablement は、宣言どおりの実効の GuardDuty の policy の enablement（演算子を除いた形）。
func gdEnablement() map[string]any {
	enabled := func() map[string]any { return map[string]any{"status": "enabled"} }
	out := map[string]any{}

	for _, region := range gdRegions {
		block := map[string]any{}
		for _, f := range gdFeatures {
			block[f] = enabled()
		}

		agents := map[string]any{}
		for _, a := range gdAgents {
			agents[a] = enabled()
		}

		block["runtime_monitoring"] = map[string]any{"status": "enabled", "additional_configuration": agents}
		out[region] = block
	}

	return out
}

// gdDoc は、enablement を持つ describe-effective-policy の応答。
func gdDoc(t *testing.T, enablement map[string]any) string {
	t.Helper()

	doc, err := json.Marshal(map[string]any{"guardduty": map[string]any{"enablement": enablement}})
	require.NoError(t, err)

	resp, err := json.Marshal(map[string]any{"EffectivePolicy": map[string]any{"PolicyContent": string(doc)}})
	require.NoError(t, err)

	return string(resp)
}

// gdBlock は、enablement の region の保護プランの block。
func gdBlock(e map[string]any, region string) map[string]any {
	b, _ := e[region].(map[string]any)

	return b
}

// gdWorld は、組織の管理アカウントの資格情報で、guardduty-enablement が Sandbox と PolicyStaging と管理アカウントに付き、sandbox と
// 管理アカウントの実効の policy が宣言どおりで、ほかのアカウントには実効の policy が無い世界。
func gdWorld(t *testing.T) *fakeAWS {
	t.Helper()

	return newFakeAWS(t, map[string]awsResult{
		"sts get-caller-identity":             ok(`{"Account":"111111111111","Arn":"arn:aws:iam::111111111111:user/alice"}`),
		"organizations describe-organization": ok(`{"Organization":{"MasterAccountId":"111111111111"}}`),
		"organizations list-accounts":         ok(icAccountsJSON),
		gdAccountIDs:                          gdIDs(gdIDsJSON),
		"organizations list-roots":            ok(`{"Roots":[{"Id":"r-r1ab","PolicyTypes":[{"Type":"GUARDDUTY_POLICY","Status":"ENABLED"}]}]}`),
		gdListPolicies:                        ok(`{"Policies":[{"Id":"p-g","Name":"tabp-guardduty-enablement"},{"Id":"p-x","Name":"other"}]}`),
		gdTargets:                             ok(`{"Targets":[{"TargetId":"ou-r1ab-sandbox0","Type":"ORGANIZATIONAL_UNIT","Name":"Sandbox"},{"TargetId":"ou-r1ab-staging0","Type":"ORGANIZATIONAL_UNIT","Name":"PolicyStaging"},` + gdMgmtTarget + `]}`),
		"organizations list-organizational-units-for-parent --parent-id r-r1ab": ok(`{"OrganizationalUnits":[{"Id":"ou-r1ab-sandbox0","Name":"Sandbox"},{"Id":"ou-r1ab-security","Name":"Security"},{"Id":"ou-r1ab-workload","Name":"Workloads"},{"Id":"ou-r1ab-staging0","Name":"PolicyStaging"}]}`),
		"organizations list-parents --child-id 222222222222":                    ok(`{"Parents":[{"Id":"ou-r1ab-security","Type":"ORGANIZATIONAL_UNIT"}]}`),
		"organizations list-parents --child-id ou-r1ab-security":                ok(`{"Parents":[{"Id":"r-r1ab","Type":"ROOT"}]}`),
		"organizations list-parents --child-id 333333333333":                    ok(`{"Parents":[{"Id":"ou-r1ab-sandbox0","Type":"ORGANIZATIONAL_UNIT"}]}`),
		"organizations list-parents --child-id 444444444444":                    ok(`{"Parents":[{"Id":"ou-r1ab-workload","Type":"ORGANIZATIONAL_UNIT"}]}`),
		"organizations list-parents --child-id ou-r1ab-workload":                ok(`{"Parents":[{"Id":"r-r1ab","Type":"ROOT"}]}`),
		gdEffective("333333333333"):                                             ok(gdDoc(t, gdEnablement())),
		gdEffective("222222222222"):                                             ok(icNoEffective),
		gdEffective("444444444444"):                                             ok(icNoEffective),
		gdEffective(gdMgmt):                                                     ok(gdDoc(t, gdEnablement())),
	})
}

// gdID は、対応表の応答（gdIDsJSON）の env の ID。
func gdID(t *testing.T, env string) string {
	t.Helper()

	var ids map[string]string
	require.NoError(t, json.Unmarshal([]byte(gdIDsJSON), &ids))
	require.Contains(t, ids, env)

	return ids[env]
}

// gdFullTF は、最終の付け先を Security・Workloads・Sandbox にした宣言。
var gdFullTF = strings.Replace(gdPoliciesTF, `guardduty-enablement = ["Sandbox"]`, `guardduty-enablement = ["Security", "Workloads", "Sandbox"]`, 1)

// gdTargetsOf は、付け先の応答。names は Security・Workloads・Sandbox・PolicyStaging の OU と、管理アカウント（Management）から選ぶ。
func gdTargetsOf(names ...string) awsResult {
	all := map[string]string{
		"Security":      `{"TargetId":"ou-r1ab-security","Type":"ORGANIZATIONAL_UNIT","Name":"Security"}`,
		"Workloads":     `{"TargetId":"ou-r1ab-workload","Type":"ORGANIZATIONAL_UNIT","Name":"Workloads"}`,
		"Sandbox":       `{"TargetId":"ou-r1ab-sandbox0","Type":"ORGANIZATIONAL_UNIT","Name":"Sandbox"}`,
		"PolicyStaging": `{"TargetId":"ou-r1ab-staging0","Type":"ORGANIZATIONAL_UNIT","Name":"PolicyStaging"}`,
		"Management":    gdMgmtTarget,
	}

	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, all[n])
	}

	return ok(`{"Targets":[` + strings.Join(parts, ",") + `]}`)
}

// gdFullWorld は、guardduty-enablement が Security・Workloads・Sandbox・PolicyStaging と管理アカウントに付き、security・dev・sandbox
// と管理アカウントの実効の policy が宣言どおりの世界。dev は Workloads の下の NonProd に在る。
func gdFullWorld(t *testing.T) *fakeAWS {
	t.Helper()

	f := gdWorld(t)
	dev := gdID(t, "dev")
	f.responses[gdTargets] = gdTargetsOf("Security", "Workloads", "Sandbox", "PolicyStaging", "Management")
	f.responses["organizations list-parents --child-id "+dev] = ok(`{"Parents":[{"Id":"ou-r1ab-nonprod0","Type":"ORGANIZATIONAL_UNIT"}]}`)
	f.responses["organizations list-parents --child-id ou-r1ab-nonprod0"] = ok(`{"Parents":[{"Id":"ou-r1ab-workload","Type":"ORGANIZATIONAL_UNIT"}]}`)
	f.responses["organizations list-organizational-units-for-parent --parent-id ou-r1ab-workload"] = ok(`{"OrganizationalUnits":[{"Id":"ou-r1ab-nonprod0","Name":"NonProd"}]}`)
	f.responses[gdEffective(gdID(t, "security"))] = ok(gdDoc(t, gdEnablement()))
	f.responses[gdEffective(dev)] = ok(gdDoc(t, gdEnablement()))

	return f
}

func runCheckGuardDuty(t *testing.T, f *fakeAWS, files map[string]string) (string, error) {
	t.Helper()

	o := testOptionsUC(files)

	org, err := readOrganization(o.readFile, testUsecase, testProject)
	require.NoError(t, err)

	var out bytes.Buffer

	err = checkGuardDuty(o, testClient(f), &out, org)

	return out.String(), err
}

func Test_readGuardDutyDecl(t *testing.T) {
	t.Parallel()

	t.Run("保護プランと agent と付け先とリージョンを読む", func(t *testing.T) {
		t.Parallel()

		d, err := readGuardDutyDecl(testOptionsUC(gdFiles()))
		require.NoError(t, err)
		assert.Equal(t, gdFeatures, d.features)
		assert.Equal(t, gdAgents, d.agents)
		assert.Equal(t, []string{"Sandbox"}, d.targets)
		assert.Equal(t, gdRegions, d.shape.regions["aws"])
	})

	for name, src := range map[string]string{
		"保護プランの一覧が式":                    strings.Replace(gdPoliciesTF, `["foundational", "s3_data_events", "eks_audit_logs", "ebs_malware_protection", "rds_login_events", "lambda_network_logs", "ai_protection"]`, "var.features", 1),
		"保護プランの一覧が無い":                   strings.Replace(gdPoliciesTF, "guardduty_features", "x", 1),
		"agent の一覧が空":                   strings.Replace(gdPoliciesTF, `["eks_addon_management", "ec2_agent_management", "ecs_fargate_agent_management"]`, "[]", 1),
		"保護プランに runtime_monitoring が在る": strings.Replace(gdPoliciesTF, `"ai_protection"]`, `"ai_protection", "runtime_monitoring"]`, 1),
		"付け先が無い":                        strings.Replace(gdPoliciesTF, `guardduty-enablement = ["Sandbox"]`, "", 1),
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readGuardDutyDecl(testOptionsUC(withFile(gdFiles(), policiesFile, src)))
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	// PLAN-ORG-00 と同じく、foundational の欠け・保護プランの中の runtime_monitoring・重複・空の文字列を、ほかが正しくても拒む。
	for name, tc := range map[string]struct{ src, msg string }{
		"foundational だけが無い": {
			strings.Replace(gdPoliciesTF, `["foundational", "s3_data_events"`, `["s3_data_events"`, 1),
			"guardduty_features に foundational がありません",
		},
		"保護プランに runtime_monitoring": {
			strings.Replace(gdPoliciesTF, `"ai_protection"]`, `"ai_protection", "runtime_monitoring"]`, 1),
			"guardduty_features に runtime_monitoring が在ります",
		},
		"保護プランの重複":    {strings.Replace(gdPoliciesTF, `"ai_protection"]`, `"ai_protection", "foundational"]`, 1), "guardduty_features"},
		"保護プランの空の文字列": {strings.Replace(gdPoliciesTF, `"ai_protection"]`, `"ai_protection", ""]`, 1), "guardduty_features"},
		"agent の重複":   {strings.Replace(gdPoliciesTF, `"ecs_fargate_agent_management"]`, `"ecs_fargate_agent_management", "ec2_agent_management"]`, 1), "guardduty_runtime_agents"},
	} {
		t.Run(name+"なら、名指して errDeclShape で、checkGuardDuty も AWS を呼ばない", func(t *testing.T) {
			t.Parallel()

			files := withFile(gdFiles(), policiesFile, tc.src)
			_, err := readGuardDutyDecl(testOptionsUC(files))
			require.ErrorIs(t, err, errDeclShape)
			assert.Contains(t, err.Error(), tc.msg)

			f := gdWorld(t)
			_, err = runCheckGuardDuty(t, f, files)
			require.ErrorIs(t, err, errDeclShape)
			assert.Empty(t, f.joined())
		})
	}
}

func Test_readGuardDutyEffective(t *testing.T) {
	t.Parallel()

	call := gdEffective("333333333333")

	t.Run("リージョンごとの block を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{call: ok(gdDoc(t, gdEnablement()))})
		e, found, err := readGuardDutyEffective(testClient(f), "333333333333", "sandbox")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Len(t, e.regions, 2)
		assert.Contains(t, e.regions["us-east-1"], "runtime_monitoring")
		assert.Empty(t, e.extra)
	})

	t.Run("guardduty.enablement の外の key を違いとして残す", func(t *testing.T) {
		t.Parallel()

		content := `{"guardduty":{"enablement":{},"x":{}},"inspector":{},"a":1}`
		resp, err := json.Marshal(map[string]any{"EffectivePolicy": map[string]any{"PolicyContent": content}})
		require.NoError(t, err)

		f := newFakeAWS(t, map[string]awsResult{call: ok(string(resp))})
		e, found, err := readGuardDutyEffective(testClient(f), "333333333333", "sandbox")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, []string{"最上位に余分な key a・inspector", "guardduty に余分な key x"}, e.extra)
	})

	for name, res := range map[string]awsResult{"NotFound": fail(t, icNotFound), "key の無い object": ok(icNoEffective)} {
		t.Run(name+"なら無いと読む", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{call: res})
			_, found, err := readGuardDutyEffective(testClient(f), "333333333333", "sandbox")
			require.NoError(t, err)
			assert.False(t, found)
		})
	}

	for name, content := range map[string]string{
		"guardduty が無い":          `{"inspector":{}}`,
		"enablement が無い":         `{"guardduty":{}}`,
		"guardduty が object でない": `{"guardduty":[]}`,
		"enablement が null":      `{"guardduty":{"enablement":null}}`,
		"リージョンの値が object でない":    `{"guardduty":{"enablement":{"us-east-1":[]}}}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			resp, err := json.Marshal(map[string]any{"EffectivePolicy": map[string]any{"PolicyContent": content}})
			require.NoError(t, err)

			f := newFakeAWS(t, map[string]awsResult{call: ok(string(resp))})
			_, _, err = readGuardDutyEffective(testClient(f), "333333333333", "sandbox")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

// gdMatch は、enablement を実効の policy として読み、宣言と突き合わせる。
func gdMatch(t *testing.T, enablement map[string]any) (bool, string, error) {
	t.Helper()

	b, err := json.Marshal(enablement)
	require.NoError(t, err)

	var e guardDutyEffective
	require.NoError(t, json.Unmarshal(b, &e.regions))

	return e.matches(guardDutyDecl{features: gdFeatures, agents: gdAgents}, gdRegions)
}

func Test_guardDutyEffective_matches(t *testing.T) {
	t.Parallel()

	t.Run("enablement の外の key の違いを先に並べる", func(t *testing.T) {
		t.Parallel()

		b, err := json.Marshal(gdEnablement())
		require.NoError(t, err)

		e := guardDutyEffective{extra: []string{"最上位に余分な key x"}}
		require.NoError(t, json.Unmarshal(b, &e.regions))
		delete(e.regions, "us-east-1")
		same, diff, err := e.matches(guardDutyDecl{features: gdFeatures, agents: gdAgents}, gdRegions)
		require.NoError(t, err)
		assert.False(t, same)
		assert.Equal(t, "最上位に余分な key x、リージョンに不足 us-east-1・余分 なし", diff)
	})

	t.Run("宣言どおりなら通す", func(t *testing.T) {
		t.Parallel()

		same, diff, err := gdMatch(t, gdEnablement())
		require.NoError(t, err)
		assert.True(t, same)
		assert.Empty(t, diff)
	})

	agentsOf := func(e map[string]any, region string) map[string]any {
		rt, _ := gdBlock(e, region)["runtime_monitoring"].(map[string]any)
		a, _ := rt["additional_configuration"].(map[string]any)

		return a
	}

	for name, tc := range map[string]struct {
		edit func(e map[string]any)
		diff string
	}{
		"リージョンが欠ける":     {func(e map[string]any) { delete(e, "us-east-1") }, "リージョンに不足 us-east-1・余分 なし"},
		"余分なリージョン":      {func(e map[string]any) { e["eu-west-1"] = gdBlock(e, "us-east-1") }, "リージョンに不足 なし・余分 eu-west-1"},
		"default の key": {func(e map[string]any) { e["default"] = gdBlock(e, "us-east-1") }, "リージョンに不足 なし・余分 default"},
		"無効の保護プラン": {
			func(e map[string]any) {
				gdBlock(e, "us-east-1")["s3_data_events"] = map[string]any{"status": "disabled"}
			},
			"us-east-1 の s3_data_events が disabled",
		},
		"欠けた保護プラン":   {func(e map[string]any) { delete(gdBlock(e, "ap-northeast-1"), "ai_protection") }, "ap-northeast-1 の保護プランに不足 ai_protection・余分 なし"},
		"余分な保護プラン":   {func(e map[string]any) { gdBlock(e, "ap-northeast-1")["x_plan"] = map[string]any{"status": "enabled"} }, "ap-northeast-1 の保護プランに不足 なし・余分 x_plan"},
		"status の欠け": {func(e map[string]any) { gdBlock(e, "us-east-1")["foundational"] = map[string]any{} }, "us-east-1 の foundational に status が無い"},
		"余分な key": {
			func(e map[string]any) {
				gdBlock(e, "us-east-1")["foundational"] = map[string]any{"status": "enabled", "x": 1}
			},
			"us-east-1 の foundational に余分な key x",
		},
		"欠けた agent": {
			func(e map[string]any) { delete(agentsOf(e, "us-east-1"), "ec2_agent_management") },
			"us-east-1 の runtime_monitoring の additional_configuration に不足 ec2_agent_management・余分 なし",
		},
		"無効の agent": {
			func(e map[string]any) {
				agentsOf(e, "us-east-1")["eks_addon_management"] = map[string]any{"status": "disabled"}
			},
			"us-east-1 の runtime_monitoring の additional_configuration の eks_addon_management が disabled",
		},
		"additional_configuration の欠け": {
			func(e map[string]any) {
				gdBlock(e, "us-east-1")["runtime_monitoring"] = map[string]any{"status": "enabled"}
			},
			"us-east-1 の runtime_monitoring の additional_configuration が無い",
		},
	} {
		t.Run(name+"なら違いを1行で返す", func(t *testing.T) {
			t.Parallel()

			e := gdEnablement()
			tc.edit(e)
			same, diff, err := gdMatch(t, e)
			require.NoError(t, err)
			assert.False(t, same)
			assert.Equal(t, tc.diff, diff)
		})
	}

	for name, edit := range map[string]func(e map[string]any){
		"保護プランの block が object でない": func(e map[string]any) { gdBlock(e, "us-east-1")["foundational"] = "enabled" },
		"status が演算子の object": func(e map[string]any) {
			gdBlock(e, "us-east-1")["foundational"] = map[string]any{"status": map[string]any{"@@assign": "enabled"}}
		},
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			e := gdEnablement()
			edit(e)
			_, _, err := gdMatch(t, e)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_guardDutyAgentDiff(t *testing.T) {
	t.Parallel()

	t.Run("agent がちょうど在り enabled なら違いは無い", func(t *testing.T) {
		t.Parallel()

		diffs, err := guardDutyAgentDiff("r", json.RawMessage(`{"a":{"status":"enabled"}}`), []string{"a"})
		require.NoError(t, err)
		assert.Empty(t, diffs)
	})

	t.Run("余分な agent を名指す", func(t *testing.T) {
		t.Parallel()

		diffs, err := guardDutyAgentDiff("r", json.RawMessage(`{"a":{"status":"enabled"},"b":{"status":"enabled"}}`), []string{"a"})
		require.NoError(t, err)
		assert.Equal(t, []string{"r の runtime_monitoring の additional_configuration に不足 なし・余分 b"}, diffs)
	})

	t.Run("object でなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := guardDutyAgentDiff("r", json.RawMessage(`[]`), []string{"a"})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_guardDutyPlanDiff(t *testing.T) {
	t.Parallel()

	t.Run("enabled で、許した key だけなら違いは無く、欄を返す", func(t *testing.T) {
		t.Parallel()

		fields, diffs, err := guardDutyPlanDiff("w", json.RawMessage(`{"status":"enabled","additional_configuration":{}}`), []string{"status", "additional_configuration"})
		require.NoError(t, err)
		assert.Empty(t, diffs)
		assert.Contains(t, fields, "additional_configuration")
	})

	t.Run("status の値と余分な key を違いにする", func(t *testing.T) {
		t.Parallel()

		_, diffs, err := guardDutyPlanDiff("w", json.RawMessage(`{"status":"disabled","b":1,"a":2}`), []string{"status"})
		require.NoError(t, err)
		assert.Equal(t, []string{"w が disabled", "w に余分な key a・b"}, diffs)
	})

	for name, raw := range map[string]string{"null": `null`, "文字列": `"enabled"`, "status が数": `{"status":1}`} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, _, err := guardDutyPlanDiff("w", json.RawMessage(raw), []string{"status"})
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_checkGuardDuty(t *testing.T) {
	t.Parallel()

	t.Run("宣言どおりなら通し、Organizations の読み取りだけを起動し、アカウントの ID を出さない", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.NoError(t, err)
		assert.NotContains(t, out, "❌")
		assert.Contains(t, out, "✅ Root で GUARDDUTY_POLICY が ENABLED（今: ENABLED）")
		assert.Contains(t, out, "✅ tabp-guardduty-enablement の付け先が、宣言の Sandbox・PolicyStaging・管理アカウント（今: Sandbox・PolicyStaging・tabp-admin）")
		assert.Contains(t, out, "✅ policy が覆うアカウントが、宣言の sandbox（不足 なし、余分 なし）")
		assert.Contains(t, out, "✅ 範囲のメンバーのそれぞれが、宣言の OU の直下に在る\n")
		assert.Contains(t, out, "# 実効の policy と突き合わせるリージョン: 2（ap-northeast-1・us-east-1）")
		assert.Contains(t, out, "✅ sandbox の実効の GuardDuty の policy が宣言と一致する")
		assert.Contains(t, out, "✅ dev（範囲の外）に実効の GuardDuty の policy が無い")
		assert.Contains(t, out, "✅ 管理アカウントの実効の GuardDuty の policy が宣言と一致する")
		assert.NotContains(t, out, "333333333333")
		assert.Empty(t, f.writes())

		for _, o := range f.ops() {
			assert.True(t, strings.HasPrefix(o, "organizations ") || o == "sts get-caller-identity" || o == "ssm get-parameter", o)
		}
	})

	t.Run("run から起動しても、不合格を errNG で返す", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		e := gdEnablement()
		delete(e, "us-east-1")
		f.responses[gdEffective("333333333333")] = ok(gdDoc(t, e))
		d := testDeps(f, "", nil)
		d.readFile = readFiles(gdFiles())

		var out bytes.Buffer

		err := run([]string{"guardduty-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase}, &out, d)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ sandbox の実効の GuardDuty の policy が宣言と一致する（リージョンに不足 us-east-1・余分 なし）")
		assert.Empty(t, f.writes())
	})

	t.Run("宣言が読めないか付け先の下にメンバーが無ければ、AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		for name, src := range map[string]string{
			"付け先の下にメンバーが無い": strings.Replace(gdPoliciesTF, `guardduty-enablement = ["Sandbox"]`, `guardduty-enablement = ["Prod"]`, 1),
			"保護プランが式":       strings.Replace(gdPoliciesTF, `"ai_protection"]`, `"ai_protection", var.x]`, 1),
			"付け先が空":         strings.Replace(gdPoliciesTF, `guardduty-enablement = ["Sandbox"]`, `guardduty-enablement = []`, 1),
		} {
			f := gdWorld(t)
			_, err := runCheckGuardDuty(t, f, withFile(gdFiles(), policiesFile, src))
			require.ErrorIs(t, err, errDeclShape, name)
			assert.Empty(t, f.joined(), name)
		}
	})

	t.Run("policies.tf が無いか HCL として読めなければ、AWS を呼ばずに errHCL", func(t *testing.T) {
		t.Parallel()

		missing := gdFiles()
		delete(missing, path.Join(testUsecase, policiesFile))

		for name, files := range map[string]map[string]string{
			"policies.tf が無い": missing,
			"HCL が壊れている":      withFile(gdFiles(), policiesFile, "locals {\n  guardduty_features = [\n"),
		} {
			f := gdWorld(t)
			_, err := runCheckGuardDuty(t, f, files)
			require.ErrorIs(t, err, errHCL, name)
			assert.Empty(t, f.joined(), name)
		}
	})

	t.Run("付け先が正しい OU でも下にメンバーが無ければ、AWS を呼ばずに「確かめる対象が 0 件」の errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		_, err := runCheckGuardDuty(t, f, withFile(gdFiles(), policiesFile, strings.Replace(gdPoliciesTF, `guardduty-enablement = ["Sandbox"]`, `guardduty-enablement = ["Prod"]`, 1)))
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "宣言の付け先 Prod の下に置くメンバーが無く、確かめる対象が 0 件です")
		assert.Empty(t, f.joined())
	})

	t.Run("Root の GUARDDUTY_POLICY が PENDING_ENABLE なら、状態を名指して errNG で、policy の一覧を読まない", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses["organizations list-roots"] = ok(`{"Roots":[{"Id":"r-r1ab","PolicyTypes":[{"Type":"GUARDDUTY_POLICY","Status":"PENDING_ENABLE"}]}]}`)
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ Root で GUARDDUTY_POLICY が ENABLED（今: PENDING_ENABLE）")
		assert.NotContains(t, f.joined(), gdListPolicies)
	})

	t.Run("sandbox が SUSPENDED なら、範囲の不足と直下の行に出し、sandbox の実効の policy を読まない", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses["organizations list-accounts"] = ok(strings.Replace(icAccountsJSON, `"Name":"tabp-sandbox","State":"ACTIVE"`, `"Name":"tabp-sandbox","State":"SUSPENDED"`, 1))
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ policy が覆うアカウントが、宣言の sandbox（不足 sandbox、余分 なし）")
		assert.Contains(t, out, "❌ 範囲のメンバーのそれぞれが、宣言の OU の直下に在る（sandbox（ACTIVE のアカウントが無い））")
		assert.NotContains(t, f.joined(), gdEffective("333333333333"))
	})

	t.Run("直下の行の list-parents の読み直しが拒まれれば errAWSFailed で、実効の policy を読まない", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.seq = map[string][]awsResult{"organizations list-parents --child-id 333333333333": {
			ok(`{"Parents":[{"Id":"ou-r1ab-sandbox0","Type":"ORGANIZATIONAL_UNIT"}]}`),
			fail(t, "An error occurred (AccessDeniedException) when calling the ListParents operation: denied"),
		}}
		_, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, strings.Join(f.ops(), "\n"), "describe-effective-policy")
	})

	t.Run("資格情報が組織の管理アカウントでなければ errPrecondition で、policy を読まない", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"333333333333","Arn":"arn:aws:sts::333333333333:assumed-role/ReadOnly/alice"}`)
		_, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errPrecondition)
		assert.NotContains(t, strings.Join(f.ops(), "\n"), "list-roots")
		assert.NotContains(t, strings.Join(f.ops(), "\n"), "describe-effective-policy")
	})

	t.Run("Root で GUARDDUTY_POLICY が ENABLED でなければ errNG で、実効の policy を読まない", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses["organizations list-roots"] = ok(`{"Roots":[{"Id":"r-r1ab","PolicyTypes":[{"Type":"INSPECTOR_POLICY","Status":"ENABLED"}]}]}`)
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ Root で GUARDDUTY_POLICY が ENABLED（今: 無い）")
		assert.NotContains(t, strings.Join(f.joined(), "\n"), "describe-effective-policy")
	})

	for name, tc := range map[string]struct{ resp, count string }{
		"policy が無い": {`{"Policies":[]}`, "0 件"},
		"同じ名前が2つ":    {`{"Policies":[{"Id":"p-g","Name":"tabp-guardduty-enablement"},{"Id":"p-h","Name":"tabp-guardduty-enablement"}]}`, "2 件"},
	} {
		t.Run(name+"なら、件数を添えて errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := gdWorld(t)
			f.responses[gdListPolicies] = ok(tc.resp)
			_, err := runCheckGuardDuty(t, f, gdFiles())
			require.ErrorIs(t, err, errAWSResponse)
			assert.Contains(t, err.Error(), "GUARDDUTY_POLICY の tabp-guardduty-enablement が "+tc.count)
		})
	}

	t.Run("付け先が宣言と違えば errNG", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses[gdTargets] = ok(`{"Targets":[{"TargetId":"ou-r1ab-sandbox0","Type":"ORGANIZATIONAL_UNIT","Name":"Sandbox"}]}`)
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ tabp-guardduty-enablement の付け先が、宣言の Sandbox・PolicyStaging・管理アカウント（今: Sandbox）")
		assert.NotContains(t, out, "policy が覆うアカウント")
		assert.NotContains(t, strings.Join(f.joined(), "\n"), "describe-effective-policy")
		assert.NotContains(t, strings.Join(f.joined(), "\n"), "list-parents")
	})

	t.Run("付け先の OU の下に宣言に無いアカウントが居れば errNG で、範囲のアカウントの行を判定しない", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses["organizations list-parents --child-id 444444444444"] = ok(`{"Parents":[{"Id":"ou-r1ab-sandbox0","Type":"ORGANIZATIONAL_UNIT"}]}`)
		f.responses[gdEffective("444444444444")] = ok(gdDoc(t, gdEnablement()))
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ policy が覆うアカウントが、宣言の sandbox（不足 なし、余分 dev）")
		assert.Contains(t, out, "❌ dev（範囲の外）に実効の GuardDuty の policy が無い")
		assert.NotContains(t, out, "sandbox の実効の GuardDuty の policy")
		assert.NotContains(t, f.joined(), gdEffective("333333333333"))
	})

	t.Run("範囲のアカウントに実効の policy が無ければ errNG", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses[gdEffective("333333333333")] = fail(t, icNotFound)
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ sandbox の実効の GuardDuty の policy が宣言と一致する（今: 無い）")
	})

	t.Run("範囲のアカウントの実効の policy が宣言と違えば、その行だけ errNG", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		e := gdEnablement()
		gdBlock(e, "ap-northeast-1")["rds_login_events"] = map[string]any{"status": "disabled"}
		f.responses[gdEffective("333333333333")] = ok(gdDoc(t, e))
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ sandbox の実効の GuardDuty の policy が宣言と一致する（ap-northeast-1 の rds_login_events が disabled）")
		assert.Equal(t, 1, strings.Count(out, "❌"))
	})

	t.Run("範囲のアカウントの実効の policy が読めない形なら、名前を添えて errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		e := gdEnablement()
		gdBlock(e, "us-east-1")["foundational"] = []string{}
		f.responses[gdEffective("333333333333")] = ok(gdDoc(t, e))
		_, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "sandbox")
	})

	for id, line := range map[string]string{
		"444444444444": "❌ dev（範囲の外）に実効の GuardDuty の policy が無い",
	} {
		t.Run(line+" の行で errNG", func(t *testing.T) {
			t.Parallel()

			f := gdWorld(t)
			f.responses[gdEffective(id)] = ok(gdDoc(t, gdEnablement()))
			out, err := runCheckGuardDuty(t, f, gdFiles())
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, line)
		})
	}

	noUSEast1 := gdEnablement()
	delete(noUSEast1, "us-east-1")

	for name, tc := range map[string]struct {
		resp awsResult
		line string
	}{
		"無い":    {fail(t, icNotFound), "❌ 管理アカウントの実効の GuardDuty の policy が宣言と一致する（今: 無い）"},
		"宣言と違う": {ok(gdDoc(t, noUSEast1)), "❌ 管理アカウントの実効の GuardDuty の policy が宣言と一致する（リージョンに不足 us-east-1・余分 なし）"},
	} {
		t.Run("管理アカウントの実効の policy が"+name+"なら、その行だけ errNG", func(t *testing.T) {
			t.Parallel()

			f := gdWorld(t)
			f.responses[gdEffective(gdMgmt)] = tc.resp
			out, err := runCheckGuardDuty(t, f, gdFiles())
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, tc.line)
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	t.Run("管理アカウントへの直の付けが無ければ errNG で、実効の policy を読まない", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses[gdTargets] = ok(`{"Targets":[{"TargetId":"ou-r1ab-sandbox0","Type":"ORGANIZATIONAL_UNIT","Name":"Sandbox"},{"TargetId":"ou-r1ab-staging0","Type":"ORGANIZATIONAL_UNIT","Name":"PolicyStaging"}]}`)
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ tabp-guardduty-enablement の付け先が、宣言の Sandbox・PolicyStaging・管理アカウント（今: Sandbox・PolicyStaging）")
		assert.NotContains(t, strings.Join(f.joined(), "\n"), "describe-effective-policy")
	})

	t.Run("実効の policy の読み取りが「無い」以外で失敗すれば、その失敗で止まる", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses[gdEffective("444444444444")] = fail(t, "An error occurred (AccessDeniedException) when calling the DescribeEffectivePolicy operation: denied")
		_, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("資格情報の partition に宣言の集合が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"111111111111","Arn":"arn:aws-cn:iam::111111111111:user/alice"}`)
		_, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errDeclShape)
	})
	t.Run("3.7 の試しで sandbox が PolicyStaging に在れば、範囲と実効の policy は判定し、直下の行だけ ❌", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses["organizations list-parents --child-id 333333333333"] = ok(`{"Parents":[{"Id":"ou-r1ab-staging0","Type":"ORGANIZATIONAL_UNIT"}]}`)
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "✅ policy が覆うアカウントが、宣言の sandbox（不足 なし、余分 なし）")
		assert.Contains(t, out, "❌ 範囲のメンバーのそれぞれが、宣言の OU の直下に在る（sandbox（宣言の OU Sandbox の直下に無い））")
		assert.Contains(t, out, "✅ sandbox の実効の GuardDuty の policy が宣言と一致する")
		assert.Equal(t, 1, strings.Count(out, "❌"))
	})

	t.Run("付け先が別の親の下の同じ名前の OU なら errNG", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses[gdTargets] = ok(`{"Targets":[{"TargetId":"ou-r1ab-sandbox0","Type":"ORGANIZATIONAL_UNIT","Name":"Sandbox"},{"TargetId":"ou-r1ab-otherou0","Type":"ORGANIZATIONAL_UNIT","Name":"PolicyStaging"},` + gdMgmtTarget + `]}`)
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ tabp-guardduty-enablement の付け先が、宣言の Sandbox・PolicyStaging・管理アカウント（今: Sandbox・PolicyStaging（宣言の OU でない ORGANIZATIONAL_UNIT）・tabp-admin）")
	})

	t.Run("アカウントは名前ではなく対応表の ID で env へ解く", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses["organizations list-accounts"] = ok(`{"Accounts":[{"Id":"111111111111","Name":"tabp-admin","State":"ACTIVE"},{"Id":"222222222222","Name":"tabp-security","State":"ACTIVE"},` +
			`{"Id":"333333333333","Name":"renamed","State":"ACTIVE"},{"Id":"444444444444","Name":"tabp-dev","State":"ACTIVE"},{"Id":"555555555555","Name":"tabp-sandbox","State":"ACTIVE"}]}`)
		f.responses["organizations list-parents --child-id 555555555555"] = ok(`{"Parents":[{"Id":"ou-r1ab-security","Type":"ORGANIZATIONAL_UNIT"}]}`)
		f.responses[gdEffective("555555555555")] = ok(icNoEffective)
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.NoError(t, err)
		assert.Contains(t, out, "✅ sandbox の実効の GuardDuty の policy が宣言と一致する")
		assert.Contains(t, out, "✅ 宣言に無いアカウント tabp-sandbox（範囲の外）に実効の GuardDuty の policy が無い")
	})

	t.Run("実効の policy が guardduty の外の key を持てば errNG", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		doc, err := json.Marshal(map[string]any{"guardduty": map[string]any{"enablement": gdEnablement()}, "x": map[string]any{}})
		require.NoError(t, err)
		resp, err := json.Marshal(map[string]any{"EffectivePolicy": map[string]any{"PolicyContent": string(doc)}})
		require.NoError(t, err)
		f.responses[gdEffective("333333333333")] = ok(string(resp))
		out, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ sandbox の実効の GuardDuty の policy が宣言と一致する（最上位に余分な key x）")
	})

	t.Run("最終の付け先の Security・Workloads・Sandbox と管理アカウントに付いて宣言どおりなら通す", func(t *testing.T) {
		t.Parallel()

		f := gdFullWorld(t)
		out, err := runCheckGuardDuty(t, f, withFile(gdFiles(), policiesFile, gdFullTF))
		require.NoError(t, err)
		assert.NotContains(t, out, "❌")
		assert.Contains(t, out, "✅ tabp-guardduty-enablement の付け先が、宣言の Security・Workloads・Sandbox・PolicyStaging・管理アカウント（今: Security・Workloads・Sandbox・PolicyStaging・tabp-admin）")
		assert.Contains(t, out, "✅ policy が覆うアカウントが、宣言の dev・sandbox・security（不足 なし、余分 なし）")
		assert.Contains(t, out, "✅ 範囲のメンバーのそれぞれが、宣言の OU の直下に在る\n")

		for _, env := range []string{"security", "sandbox", "dev"} {
			assert.Contains(t, out, "✅ "+env+" の実効の GuardDuty の policy が宣言と一致する")
		}

		assert.Contains(t, out, "✅ 管理アカウントの実効の GuardDuty の policy が宣言と一致する")
	})

	for name, targets := range map[string]awsResult{
		"Security を欠く":  gdTargetsOf("Workloads", "Sandbox", "PolicyStaging", "Management"),
		"Workloads を欠く": gdTargetsOf("Security", "Sandbox", "PolicyStaging", "Management"),
		"付け先が空":         ok(`{"Targets":[]}`),
	} {
		t.Run("最終の付け先を広げた宣言で、付け先が"+name+"なら errNG で、実効の policy を読まない", func(t *testing.T) {
			t.Parallel()

			f := gdFullWorld(t)
			f.responses[gdTargets] = targets
			out, err := runCheckGuardDuty(t, f, withFile(gdFiles(), policiesFile, gdFullTF))
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "❌ tabp-guardduty-enablement の付け先が、宣言の Security・Workloads・Sandbox・PolicyStaging・管理アカウント（")
			assert.NotContains(t, strings.Join(f.joined(), "\n"), "describe-effective-policy")
		})
	}

	mgmtPlan := gdEnablement()
	gdBlock(mgmtPlan, "ap-northeast-1")["rds_login_events"] = map[string]any{"status": "disabled"}

	mgmtAgent := gdEnablement()
	runtime, _ := gdBlock(mgmtAgent, "us-east-1")["runtime_monitoring"].(map[string]any)
	agents, _ := runtime["additional_configuration"].(map[string]any)
	agents["ec2_agent_management"] = map[string]any{"status": "disabled"}

	for name, tc := range map[string]struct {
		e    map[string]any
		diff string
	}{
		"保護プラン":     {mgmtPlan, "ap-northeast-1 の rds_login_events が disabled"},
		"agent の管理": {mgmtAgent, "us-east-1 の runtime_monitoring の additional_configuration の ec2_agent_management が disabled"},
	} {
		t.Run("リージョンが同じで管理アカウントだけ"+name+"が無効なら、その差分を名指して errNG", func(t *testing.T) {
			t.Parallel()

			f := gdWorld(t)
			f.responses[gdEffective(gdMgmt)] = ok(gdDoc(t, tc.e))
			out, err := runCheckGuardDuty(t, f, gdFiles())
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "❌ 管理アカウントの実効の GuardDuty の policy が宣言と一致する（"+tc.diff+"）")
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	t.Run("管理アカウントの実効の policy の読み取りが拒まれれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses[gdEffective(gdMgmt)] = fail(t, "An error occurred (AccessDeniedException) when calling the DescribeEffectivePolicy operation: denied")
		_, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("管理アカウントの実効の policy の保護プランが object でなければ、管理アカウントを名指して errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		e := gdEnablement()
		gdBlock(e, "us-east-1")["foundational"] = []string{}
		f.responses[gdEffective(gdMgmt)] = ok(gdDoc(t, e))
		_, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "管理アカウント")
	})

	t.Run("Root に PolicyTypes が無ければ、無いと読まずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)
		f.responses["organizations list-roots"] = ok(`{"Roots":[{"Id":"r-r1ab"}]}`)
		_, err := runCheckGuardDuty(t, f, gdFiles())
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_checkGuardDutyEffective(t *testing.T) {
	t.Parallel()

	members := orgMembers{
		accounts:   []orgAccount{{ID: "333333333333"}, {ID: "444444444444"}},
		names:      map[string]string{"333333333333": "sandbox", "444444444444": "dev"},
		management: "111111111111",
	}
	d := guardDutyDecl{features: gdFeatures, agents: gdAgents}

	t.Run("範囲のアカウントと管理アカウントは宣言との一致を、範囲の外は policy が無いことを見る", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)

		var out bytes.Buffer

		r := newReport(&out, "x")
		require.NoError(t, checkGuardDutyEffective(testClient(f), r, d, members, []string{"sandbox"}, gdRegions, true))
		require.NoError(t, r.result())
		assert.Equal(t, "# x\n✅ sandbox の実効の GuardDuty の policy が宣言と一致する\n✅ dev（範囲の外）に実効の GuardDuty の policy が無い\n✅ 管理アカウントの実効の GuardDuty の policy が宣言と一致する\n", out.String())
	})

	t.Run("範囲が宣言と違えば、範囲のアカウントを読まない", func(t *testing.T) {
		t.Parallel()

		f := gdWorld(t)

		var out bytes.Buffer

		r := newReport(&out, "x")
		require.NoError(t, checkGuardDutyEffective(testClient(f), r, d, members, []string{"sandbox"}, gdRegions, false))
		assert.NotContains(t, out.String(), "sandbox")
		assert.NotContains(t, f.joined(), gdEffective("333333333333"))
	})
}

func Test_readGuardDutyMembers(t *testing.T) {
	t.Parallel()

	org := organization{members: []memberAccount{{env: "security"}, {env: "sandbox"}, {env: "dev"}}}

	t.Run("ACTIVE のアカウントを ID で env へ解き、管理アカウントを除く", func(t *testing.T) {
		t.Parallel()

		m, err := readGuardDutyMembers(testClient(gdWorld(t)), "aws", testProject, org)
		require.NoError(t, err)
		assert.Equal(t, []string{"222222222222", "333333333333", "444444444444"}, m.ids())
		assert.Equal(t, map[string]string{"222222222222": "security", "333333333333": "sandbox", "444444444444": "dev"}, m.names)
		assert.Equal(t, "111111111111", m.management)
	})

	t.Run("対応表の env が宣言に無ければ、印を付けた名前にする", func(t *testing.T) {
		t.Parallel()

		m, err := readGuardDutyMembers(testClient(gdWorld(t)), "aws", testProject, organization{members: []memberAccount{{env: "sandbox"}}})
		require.NoError(t, err)
		assert.Equal(t, "宣言に無いアカウント tabp-dev", m.names["444444444444"])
	})

	for name, tc := range map[string]struct {
		call string
		resp awsResult
		msg  string
	}{
		"対応表で2つの env が同じ ID": {gdAccountIDs, gdIDs(`{"sandbox":"333333333333","dev":"333333333333"}`), "env dev と sandbox が同じアカウントに解けます"},
		"組織の一覧に同じ ID が2回": {
			"organizations list-accounts", ok(`{"Accounts":[{"Id":"333333333333","Name":"a","State":"ACTIVE"},{"Id":"333333333333","Name":"b","State":"ACTIVE"}]}`),
			"同じ ID のアカウントが2回在ります",
		},
		"管理アカウントのほかに ACTIVE が無い": {"organizations list-accounts", ok(`{"Accounts":[{"Id":"111111111111","Name":"tabp-admin","State":"ACTIVE"}]}`), "ACTIVE のアカウントがありません"},
		"知らない State のアカウント": {
			"organizations list-accounts", ok(`{"Accounts":[{"Id":"333333333333","Name":"a","State":"ACTIVE"},{"Id":"444444444444","Name":"b","State":"FROZEN"}]}`),
			"知らない State",
		},
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := gdWorld(t)
			f.responses[tc.call] = tc.resp
			_, err := readGuardDutyMembers(testClient(f), "aws", testProject, org)
			require.ErrorIs(t, err, errAWSResponse)
			assert.Contains(t, err.Error(), tc.msg)
			assert.NotContains(t, err.Error(), "333333333333")
		})
	}
}

func Test_extraKeys(t *testing.T) {
	t.Parallel()

	t.Run("want でない key を整列して返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"a", "b"}, extraKeys(map[string]json.RawMessage{"b": nil, "x": nil, "a": nil}, "x"))
	})

	t.Run("want だけなら空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, extraKeys(map[string]json.RawMessage{"x": nil}, "x"))
	})
}

func Test_memberEnvsByID(t *testing.T) {
	t.Parallel()

	t.Run("管理アカウントの env を除き、ID から env へ引く", func(t *testing.T) {
		t.Parallel()

		got, err := memberEnvsByID(map[string]string{"admin": "111111111111", "dev": "444444444444"}, "111111111111")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"444444444444": "dev"}, got)
	})

	for name, ids := range map[string]map[string]string{
		"メンバーの env が管理アカウントの ID": {"admin": "111111111111", "dev": "111111111111"},
		"2つの env が同じ ID":         {"sandbox": "333333333333", "dev": "333333333333"},
	} {
		t.Run(name+"なら errAWSResponse で、ID を出さない", func(t *testing.T) {
			t.Parallel()

			_, err := memberEnvsByID(ids, "111111111111")
			require.ErrorIs(t, err, errAWSResponse)
			assert.NotContains(t, err.Error(), "111111111111")
			assert.NotContains(t, err.Error(), "333333333333")
		})
	}
}
