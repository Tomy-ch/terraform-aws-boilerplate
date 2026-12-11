package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	gdmListDetectors = "guardduty list-detectors"
	gdmGetDetector   = "guardduty get-detector --detector-id d-1"
	gdmGetRole       = "iam get-role --role-name AWSServiceRoleForAmazonGuardDuty"
)

// gdmAPIFeatures は、宣言の保護プランの get-detector の名前（RUNTIME_MONITORING を除く）。
var gdmAPIFeatures = []string{"CLOUD_TRAIL", "DNS_LOGS", "FLOW_LOGS", "S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS", "AI_PROTECTION"}

// gdmDetector は、get-detector の応答。features と agents は、名前から状態への上書きで、空の状態は除き、宣言の外の
// 保護プランの名前は足す。
func gdmDetector(status string, features, agents map[string]string) string {
	var parts []string

	for _, n := range gdmAPIFeatures {
		st, ok := features[n]
		if !ok {
			st = "ENABLED"
		}

		if st != "" {
			parts = append(parts, `{"Name":"`+n+`","Status":"`+st+`","ManagedBy":"ORGANIZATION_POLICY"}`)
		}
	}

	var as []string

	for _, n := range []string{"EKS_ADDON_MANAGEMENT", "ECS_FARGATE_AGENT_MANAGEMENT", "EC2_AGENT_MANAGEMENT"} {
		st, ok := agents[n]
		if !ok {
			st = "ENABLED"
		}

		if st != "" {
			as = append(as, `{"Name":"`+n+`","Status":"`+st+`"}`)
		}
	}

	parts = append(parts, `{"Name":"RUNTIME_MONITORING","Status":"ENABLED","AdditionalConfiguration":[`+strings.Join(as, ",")+`]}`)

	for n, st := range features {
		if !slices.Contains(gdmAPIFeatures, n) && st != "" {
			parts = append(parts, `{"Name":"`+n+`","Status":"`+st+`"}`)
		}
	}

	return `{"Status":"` + status + `","ServiceRole":"x","Features":[` + strings.Join(parts, ",") + `]}`
}

// gdmWorld は、sandbox のアカウント（対応表の sandbox の ID）の資格情報で、どのリージョンの detector も宣言どおりの世界。
func gdmWorld(t *testing.T) *fakeAWS {
	t.Helper()

	return newFakeAWS(t, map[string]awsResult{
		"sts get-caller-identity":             ok(`{"Account":"333333333333","Arn":"arn:aws:sts::333333333333:assumed-role/ReadOnly/alice"}`),
		"organizations describe-organization": ok(`{"Organization":{"Id":"o-1","MasterAccountId":"111111111111"}}`),
		gdAccountIDs:                          gdIDs(gdIDsJSON),
		imsAccountInfo:                        ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`),
		gdmListDetectors:                      ok(`{"DetectorIds":["d-1"]}`),
		gdmGetDetector:                        ok(gdmDetector("ENABLED", nil, nil)),
		gdmGetRole:                            ok(`{"Role":{"RoleName":"AWSServiceRoleForAmazonGuardDuty"}}`),
	})
}

func runGuardDutyMember(t *testing.T, f *fakeAWS, files map[string]string) (string, error) {
	t.Helper()

	o := testOptionsUC(files)
	o.env = "sandbox"

	org, err := readOrganization(o.readFile, testUsecase, testProject)
	require.NoError(t, err)

	var out bytes.Buffer

	err = checkGuardDutyMember(o, testClient(f), &out, org)

	return out.String(), err
}

func Test_guardDutyAPINames(t *testing.T) {
	t.Parallel()

	t.Run("保護プランと runtime_monitoring と agent を get-detector の名前へ写す", func(t *testing.T) {
		t.Parallel()

		features, agents, err := guardDutyAPINames(guardDutyDecl{features: []string{"foundational", "ai_protection"}, agents: []string{"ec2_agent_management"}})
		require.NoError(t, err)
		assert.Equal(t, []string{"CLOUD_TRAIL", "DNS_LOGS", "FLOW_LOGS", "AI_PROTECTION", "RUNTIME_MONITORING"}, features)
		assert.Equal(t, []string{"EC2_AGENT_MANAGEMENT"}, agents)
	})

	for name, d := range map[string]guardDutyDecl{
		"対応表に無い保護プラン":  {features: []string{"x_plan"}},
		"対応表に無い agent": {features: []string{"foundational"}, agents: []string{"x_agent"}},
	} {
		t.Run(name+"は errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, _, err := guardDutyAPINames(d)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_readGuardDutyDetector(t *testing.T) {
	t.Parallel()

	t.Run("detector の状態と保護プランを読む", func(t *testing.T) {
		t.Parallel()

		det, n, err := readGuardDutyDetector(testClient(gdmWorld(t)), "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Equal(t, "ENABLED", det.status)
		assert.Len(t, det.features, len(gdmAPIFeatures)+1)
		assert.Equal(t, "ORGANIZATION_POLICY", det.features[0].ManagedBy)
	})

	for name, ids := range map[string]string{"0": `[]`, "2": `["d-1","d-2"]`} {
		t.Run("detector が "+name+" 個なら、その数を返して get-detector を呼ばない", func(t *testing.T) {
			t.Parallel()

			f := gdmWorld(t)
			f.responses[gdmListDetectors] = ok(`{"DetectorIds":` + ids + `}`)
			_, n, err := readGuardDutyDetector(testClient(f), "us-east-1")
			require.NoError(t, err)
			assert.Equal(t, name, map[int]string{0: "0", 2: "2"}[n])
			assert.NotContains(t, f.ops(), "guardduty get-detector")
		})
	}

	for name, tc := range map[string]struct{ call, resp string }{
		"DetectorIds が無い":    {gdmListDetectors, `{}`},
		"DetectorIds が null": {gdmListDetectors, `{"DetectorIds":null}`},
		"空の detector の ID":   {gdmListDetectors, `{"DetectorIds":[""]}`},
		"空の ID が2つ目に在る":      {gdmListDetectors, `{"DetectorIds":["d-1",""]}`},
		"同じ名前の追加の設定":         {gdmGetDetector, `{"Status":"ENABLED","Features":[{"Name":"RUNTIME_MONITORING","Status":"ENABLED","AdditionalConfiguration":[{"Name":"X","Status":"ENABLED"},{"Name":"X","Status":"DISABLED"}]}]}`},
		"Status が無い":         {gdmGetDetector, `{"Features":[]}`},
		"Features が無い":       {gdmGetDetector, `{"Status":"ENABLED"}`},
		"保護プランの Status が無い":  {gdmGetDetector, `{"Status":"ENABLED","Features":[{"Name":"CLOUD_TRAIL"}]}`},
		"同じ名前の保護プラン":         {gdmGetDetector, `{"Status":"ENABLED","Features":[{"Name":"CLOUD_TRAIL","Status":"ENABLED"},{"Name":"CLOUD_TRAIL","Status":"ENABLED"}]}`},
		"追加の設定の Status が無い":  {gdmGetDetector, `{"Status":"ENABLED","Features":[{"Name":"RUNTIME_MONITORING","Status":"ENABLED","AdditionalConfiguration":[{"Name":"X"}]}]}`},
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := gdmWorld(t)
			f.responses[tc.call] = ok(tc.resp)
			_, _, err := readGuardDutyDetector(testClient(f), "us-east-1")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	for name, tc := range map[string]struct{ resp, msg string }{
		"Name の無い保護プラン": {`{"Status":"ENABLED","Features":[{"Status":"ENABLED"}]}`, "guardduty get-detector（us-east-1）: Name か Status の無い保護プラン"},
		"RUNTIME_MONITORING の下の Name の無い追加の設定": {
			`{"Status":"ENABLED","Features":[{"Name":"RUNTIME_MONITORING","Status":"ENABLED","AdditionalConfiguration":[{"Status":"ENABLED"}]}]}`,
			"guardduty get-detector（us-east-1）: RUNTIME_MONITORING の追加の設定に、Name か Status の無いもの",
		},
	} {
		t.Run(name+"なら、リージョンと場所を名指して errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := gdmWorld(t)
			f.responses[gdmGetDetector] = ok(tc.resp)
			_, _, err := readGuardDutyDetector(testClient(f), "us-east-1")
			require.ErrorIs(t, err, errAWSResponse)
			assert.Contains(t, err.Error(), tc.msg)
		})
	}

	t.Run("読み取りの失敗は、リージョンを添えて errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdmGetDetector] = fail(t, "An error occurred (AccessDeniedException) when calling the GetDetector operation: denied")
		_, _, err := readGuardDutyDetector(testClient(f), "us-east-1")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "guardduty get-detector（us-east-1）")
	})
}

func Test_guardDutyDetector_off(t *testing.T) {
	t.Parallel()

	det := guardDutyDetector{features: []guardDutyFeature{{Name: "A", Status: "ENABLED"}, {Name: "B", Status: "DISABLED"}}}

	t.Run("ENABLED でないものと無いものを、名前=状態で並べる", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"B=DISABLED", "C=無い"}, det.off([]string{"A", "B", "C"}))
	})

	t.Run("すべて ENABLED なら空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, det.off([]string{"A"}))
	})
}

func Test_guardDutyDetector_agentsOff(t *testing.T) {
	t.Parallel()

	det := guardDutyDetector{features: []guardDutyFeature{{Name: "RUNTIME_MONITORING", Status: "ENABLED",
		AdditionalConfiguration: []guardDutyAgentConfig{{Name: "A", Status: "ENABLED"}, {Name: "B", Status: "DISABLED"}}}}}

	t.Run("RUNTIME_MONITORING の追加の設定のうち、ENABLED でないものと無いものを並べる", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"B=DISABLED", "C=無い"}, det.agentsOff([]string{"A", "B", "C"}))
	})

	t.Run("RUNTIME_MONITORING が無ければ、どれも無い", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"A=無い"}, guardDutyDetector{}.agentsOff([]string{"A"}))
	})
}

func Test_guardDutyDetector_observed(t *testing.T) {
	t.Parallel()

	t.Run("保護プランごとの状態と ManagedBy と、宣言の外の名前を出す", func(t *testing.T) {
		t.Parallel()

		det := guardDutyDetector{features: []guardDutyFeature{{Name: "A", Status: "ENABLED", ManagedBy: "ORGANIZATION_POLICY"}, {Name: "AI_ANALYST", Status: "DISABLED"}}}
		all, extra := det.observed([]string{"A"})
		assert.Equal(t, "A ENABLED ManagedBy=ORGANIZATION_POLICY・AI_ANALYST DISABLED ManagedBy=欄が無い", all)
		assert.Equal(t, []string{"AI_ANALYST"}, extra)
	})
}

func Test_checkGuardDutyMember(t *testing.T) {
	t.Parallel()

	t.Run("宣言どおりなら通し、宣言のリージョンだけを読み、読み取りだけを起動する", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		out, err := runGuardDutyMember(t, f, gdFiles())
		require.NoError(t, err)
		assert.NotContains(t, out, "❌")
		assert.Contains(t, out, "# tabp-sandbox の GuardDuty のメンバーの側の確認")
		assert.Contains(t, out, "# 読むリージョン: 2（ap-northeast-1・us-east-1）。ほかのリージョンは読まない")
		assert.Contains(t, out, "✅ us-east-1 の detector が ENABLED（今: ENABLED）")
		assert.Contains(t, out, "✅ us-east-1 の保護プラン CLOUD_TRAIL・DNS_LOGS・FLOW_LOGS・S3_DATA_EVENTS・EKS_AUDIT_LOGS・EBS_MALWARE_PROTECTION・RDS_LOGIN_EVENTS・"+
			"LAMBDA_NETWORK_LOGS・AI_PROTECTION・RUNTIME_MONITORING が ENABLED")
		assert.Contains(t, out, "✅ ap-northeast-1 の RUNTIME_MONITORING の EKS_ADDON_MANAGEMENT・EC2_AGENT_MANAGEMENT・ECS_FARGATE_AGENT_MANAGEMENT が ENABLED")
		assert.Contains(t, out, "  判定しない: 保護プラン: CLOUD_TRAIL ENABLED ManagedBy=ORGANIZATION_POLICY・")
		assert.Contains(t, out, "  判定しない: 宣言の外の保護プラン: なし")
		assert.Contains(t, out, "✅ AWSServiceRoleForAmazonGuardDuty が在る")
		assert.NotContains(t, out, "333333333333")
		assert.Equal(t, gdRegions, calledRegions(f, "guardduty list-detectors"))
		assert.Empty(t, f.writes())
	})

	t.Run("管理アカウントの env では、宣言したリージョンだけを読むと書き、SCP を名指さない", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"` + gdMgmt + `","Arn":"arn:aws:sts::` + gdMgmt + `:assumed-role/ReadOnly/alice"}`)
		f.responses[imsAccountInfo] = ok(`{"AccountName":"tabp-admin","AccountState":"ACTIVE"}`)

		o := testOptionsUC(gdFiles())
		o.env = managementEnv

		org, err := readOrganization(o.readFile, testUsecase, testProject)
		require.NoError(t, err)

		var out bytes.Buffer

		require.NoError(t, checkGuardDutyMember(o, testClient(f), &out, org))
		assert.Equal(t, gdRegions, calledRegions(f, "guardduty list-detectors"))
		assert.Equal(t, gdRegions, calledRegions(f, "guardduty get-detector"))
		assert.Contains(t, out.String(), "✅ ap-northeast-1 の detector が ENABLED（今: ENABLED）")
		assert.Contains(t, out.String(), "✅ us-east-1 の detector が ENABLED（今: ENABLED）")
		assert.Contains(t, out.String(), "# tabp-admin の GuardDuty のメンバーの側の確認")
		assert.Contains(t, out.String(), "ほかのリージョンは読まない（宣言したリージョンだけを読む）")
		assert.NotContains(t, out.String(), "SCP")
		assert.Contains(t, out.String(), "✅ AWSServiceRoleForAmazonGuardDuty が在る")
	})

	t.Run("管理アカウントの env で、片方のリージョンに detector が無ければ、そのリージョンの行で errNG", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"` + gdMgmt + `","Arn":"arn:aws:sts::` + gdMgmt + `:assumed-role/ReadOnly/alice"}`)
		f.responses[imsAccountInfo] = ok(`{"AccountName":"tabp-admin","AccountState":"ACTIVE"}`)
		f.seq = map[string][]awsResult{gdmListDetectors: {ok(`{"DetectorIds":["d-1"]}`), ok(`{"DetectorIds":[]}`)}}

		o := testOptionsUC(gdFiles())
		o.env = managementEnv

		org, err := readOrganization(o.readFile, testUsecase, testProject)
		require.NoError(t, err)

		var out bytes.Buffer

		require.ErrorIs(t, checkGuardDutyMember(o, testClient(f), &out, org), errNG)
		assert.Equal(t, gdRegions, calledRegions(f, "guardduty list-detectors"))
		assert.Contains(t, out.String(), "✅ ap-northeast-1 の detector が ENABLED（今: ENABLED）")
		assert.Contains(t, out.String(), "❌ us-east-1 の detector がちょうど1つ在る（今: 0）")
	})

	t.Run("run から起動しても、不合格を errNG で返し、書き込みを起動しない", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdmListDetectors] = ok(`{"DetectorIds":[]}`)
		d := testDeps(f, "", nil)
		d.readFile = readFiles(gdFiles())

		var out bytes.Buffer

		err := run([]string{"guardduty-member-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-env", "sandbox"}, &out, d)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ ap-northeast-1 の detector がちょうど1つ在る（今: 0）")
		assert.Empty(t, f.writes())
	})

	t.Run("宣言の key が対応表に無ければ、AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		_, err := runGuardDutyMember(t, f, withFile(gdFiles(), policiesFile, strings.Replace(gdPoliciesTF, `"ai_protection"]`, `"ai_protection", "x_plan"]`, 1)))
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})

	t.Run("資格情報のアカウントが対応表の ENV の ID でないか ACTIVE でなければ errPrecondition で、GuardDuty を読まない", func(t *testing.T) {
		t.Parallel()

		for name, edit := range map[string]func(f *fakeAWS){
			"名前は合うが ID が違う": func(f *fakeAWS) {
				f.responses["sts get-caller-identity"] = ok(`{"Account":"555555555555","Arn":"arn:aws:sts::555555555555:assumed-role/ReadOnly/alice"}`)
			},
			"対応表に ENV が無い": func(f *fakeAWS) { f.responses[gdAccountIDs] = gdIDs(`{"dev":"444444444444"}`) },
			"ACTIVE でない": func(f *fakeAWS) {
				f.responses[imsAccountInfo] = ok(`{"AccountName":"tabp-sandbox","AccountState":"SUSPENDED"}`)
			},
		} {
			f := gdmWorld(t)
			edit(f)
			_, err := runGuardDutyMember(t, f, gdFiles())
			require.ErrorIs(t, err, errPrecondition, name)
			assert.NotContains(t, strings.Join(f.ops(), "\n"), "guardduty", name)
			assert.NotContains(t, f.ops(), "iam get-role", name)
		}
	})

	t.Run("-env sandbox に dev のアカウントの資格情報なら、取り違えを名指して errPrecondition で、アカウントも GuardDuty も読まない", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"444444444444","Arn":"arn:aws:sts::444444444444:assumed-role/ReadOnly/alice"}`)
		_, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "対応表の tabp-sandbox の ID ではありません（今: 対応表の tabp-dev）")
		assert.NotContains(t, f.ops(), imsAccountInfo)
		assert.NotContains(t, strings.Join(f.ops(), "\n"), "guardduty")
	})

	t.Run("リージョンごとに違う detector を、そのリージョンの ID で読み、DISABLED のリージョンの行だけ ❌", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.seq = map[string][]awsResult{gdmListDetectors: {ok(`{"DetectorIds":["d-ap"]}`), ok(`{"DetectorIds":["d-us"]}`)}}
		f.responses["guardduty get-detector --detector-id d-ap"] = ok(gdmDetector("ENABLED", nil, nil))
		f.responses["guardduty get-detector --detector-id d-us"] = ok(gdmDetector("DISABLED", nil, nil))
		out, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "✅ ap-northeast-1 の detector が ENABLED（今: ENABLED）")
		assert.Contains(t, out, "❌ us-east-1 の detector が ENABLED（今: DISABLED）")
		assert.Equal(t, 1, strings.Count(out, "❌"))

		var pairs []string

		for _, c := range f.calls {
			if op(c) == "guardduty get-detector" {
				pairs = append(pairs, c[len(c)-1]+" "+c[3])
			}
		}

		assert.Equal(t, []string{"ap-northeast-1 d-ap", "us-east-1 d-us"}, pairs)
	})

	t.Run("detector の Features が空なら、保護プランと agent をそれぞれ「無い」と名指して errNG", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdmGetDetector] = ok(`{"Status":"ENABLED","Features":[]}`)
		out, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "（有効でない: CLOUD_TRAIL=無い・DNS_LOGS=無い・FLOW_LOGS=無い・S3_DATA_EVENTS=無い・EKS_AUDIT_LOGS=無い・"+
			"EBS_MALWARE_PROTECTION=無い・RDS_LOGIN_EVENTS=無い・LAMBDA_NETWORK_LOGS=無い・AI_PROTECTION=無い・RUNTIME_MONITORING=無い）")
		assert.Contains(t, out, "（有効でない: EKS_ADDON_MANAGEMENT=無い・EC2_AGENT_MANAGEMENT=無い・ECS_FARGATE_AGENT_MANAGEMENT=無い。観測: なし）")
		assert.Contains(t, out, "✅ AWSServiceRoleForAmazonGuardDuty が在る")
	})

	t.Run("agent は RUNTIME_MONITORING の下だけで探し、ほかの保護プランの同じ名前で埋めない", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		det := strings.Replace(gdmDetector("ENABLED", nil, map[string]string{"EC2_AGENT_MANAGEMENT": ""}), `"Features":[`,
			`"Features":[{"Name":"EKS_RUNTIME_MONITORING","Status":"ENABLED","AdditionalConfiguration":[{"Name":"EC2_AGENT_MANAGEMENT","Status":"ENABLED"}]},`, 1)
		f.responses[gdmGetDetector] = ok(det)
		out, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "ECS_FARGATE_AGENT_MANAGEMENT が ENABLED（有効でない: EC2_AGENT_MANAGEMENT=無い。")
	})

	t.Run("資格情報のアカウントの名前が違っても、ID が対応表の ENV なら読む", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[imsAccountInfo] = ok(`{"AccountName":"renamed","AccountState":"ACTIVE"}`)
		_, err := runGuardDutyMember(t, f, gdFiles())
		require.NoError(t, err)
	})

	t.Run("detector が2つなら、そのリージョンの行だけ errNG で、get-detector を呼ばない", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdmListDetectors] = ok(`{"DetectorIds":["d-1","d-2"]}`)
		out, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ us-east-1 の detector がちょうど1つ在る（今: 2）")
		assert.NotContains(t, f.ops(), "guardduty get-detector")
		assert.Contains(t, out, "✅ AWSServiceRoleForAmazonGuardDuty が在る")
	})

	t.Run("detector が DISABLED なら errNG", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdmGetDetector] = ok(gdmDetector("DISABLED", nil, nil))
		out, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ ap-northeast-1 の detector が ENABLED（今: DISABLED）")
	})

	t.Run("保護プランが欠けるか無効なら errNG で、観測した名前を出す", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdmGetDetector] = ok(gdmDetector("ENABLED", map[string]string{"AI_PROTECTION": "", "RDS_LOGIN_EVENTS": "DISABLED", "AI_ANALYST": "ENABLED"}, nil))
		out, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "LAMBDA_NETWORK_LOGS・AI_PROTECTION・RUNTIME_MONITORING が ENABLED（有効でない: RDS_LOGIN_EVENTS=DISABLED・AI_PROTECTION=無い）")
		assert.Contains(t, out, "RDS_LOGIN_EVENTS DISABLED ManagedBy=ORGANIZATION_POLICY")
		assert.Contains(t, out, "  判定しない: 宣言の外の保護プラン: AI_ANALYST")
	})

	t.Run("agent の管理が無効なら errNG", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdmGetDetector] = ok(gdmDetector("ENABLED", nil, map[string]string{"ECS_FARGATE_AGENT_MANAGEMENT": "DISABLED"}))
		out, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "ECS_FARGATE_AGENT_MANAGEMENT が ENABLED（有効でない: ECS_FARGATE_AGENT_MANAGEMENT=DISABLED。"+
			"観測: EKS_ADDON_MANAGEMENT=ENABLED・ECS_FARGATE_AGENT_MANAGEMENT=DISABLED・EC2_AGENT_MANAGEMENT=ENABLED）")
	})

	t.Run("service-linked role が無ければ errNG", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdmGetRole] = fail(t, "An error occurred (NoSuchEntity) when calling the GetRole operation: none")
		out, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ AWSServiceRoleForAmazonGuardDuty が在る")
	})

	t.Run("AWS の読み取りが失敗すれば、判定せずにその失敗で止まる", func(t *testing.T) {
		t.Parallel()

		for call, msg := range map[string]string{
			gdmListDetectors: "An error occurred (AccessDeniedException) when calling the ListDetectors operation: denied",
			gdmGetRole:       "An error occurred (AccessDenied) when calling the GetRole operation: denied",
		} {
			f := gdmWorld(t)
			f.responses[call] = fail(t, msg)
			_, err := runGuardDutyMember(t, f, gdFiles())
			require.ErrorIs(t, err, errAWSFailed, call)
		}
	})

	t.Run("資格情報の partition に宣言の集合が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"333333333333","Arn":"arn:aws-cn:sts::333333333333:assumed-role/ReadOnly/alice"}`)
		f.responses["ssm get-parameter --name arn:aws-cn:ssm:"+testRegion+":111111111111:parameter/tabp/organization-baseline/account-ids"] = gdIDs(gdIDsJSON)
		_, err := runGuardDutyMember(t, f, gdFiles())
		require.ErrorIs(t, err, errDeclShape)
		assert.NotContains(t, strings.Join(f.ops(), "\n"), "guardduty")
	})
}

func Test_guardDutyDetector_observedAgents(t *testing.T) {
	t.Parallel()

	t.Run("RUNTIME_MONITORING の追加の設定だけを、名前=状態で応答の順に並べる", func(t *testing.T) {
		t.Parallel()

		det := guardDutyDetector{features: []guardDutyFeature{
			{Name: "EKS_RUNTIME_MONITORING", Status: "ENABLED", AdditionalConfiguration: []guardDutyAgentConfig{{Name: "Z", Status: "ENABLED"}}},
			{Name: "RUNTIME_MONITORING", Status: "ENABLED", AdditionalConfiguration: []guardDutyAgentConfig{{Name: "B", Status: "DISABLED"}, {Name: "A", Status: "ENABLED"}}},
		}}
		assert.Equal(t, []string{"B=DISABLED", "A=ENABLED"}, det.observedAgents())
	})

	t.Run("RUNTIME_MONITORING が無ければ空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, guardDutyDetector{}.observedAgents())
	})
}

func Test_requireGuardDutyMember(t *testing.T) {
	t.Parallel()

	gdmOrg := organization{members: []memberAccount{{env: "security"}, {env: "sandbox"}, {env: "dev"}}}

	o := testOptions()
	o.env = "sandbox"

	t.Run("資格情報が対応表の ENV の ID で ACTIVE なら、partition を返す", func(t *testing.T) {
		t.Parallel()

		got, err := requireGuardDutyMember(o, testClient(gdmWorld(t)), gdmOrg)
		require.NoError(t, err)
		assert.Equal(t, "aws", got)
	})

	t.Run("ID が違えば errPrecondition で、アカウントの情報を読まず、文に ID を出さない", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdAccountIDs] = gdIDs(`{"sandbox":"555555555555"}`)
		_, err := requireGuardDutyMember(o, testClient(f), gdmOrg)
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "対応表の tabp-sandbox の ID ではありません")
		assert.NotContains(t, err.Error(), "333333333333")
		assert.NotContains(t, f.ops(), imsAccountInfo)
	})

	t.Run("-env が宣言のメンバーの env でも管理アカウントの env でもなければ、AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		other := o
		other.env = "prd"
		_, err := requireGuardDutyMember(other, testClient(f), gdmOrg)
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})

	admin := o
	admin.env = managementEnv

	// adminWorld は、管理アカウントの資格情報の世界。
	adminWorld := func(t *testing.T) *fakeAWS {
		t.Helper()

		f := gdmWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"` + gdMgmt + `","Arn":"arn:aws:sts::` + gdMgmt + `:assumed-role/ReadOnly/alice"}`)
		f.responses[imsAccountInfo] = ok(`{"AccountName":"tabp-admin","AccountState":"ACTIVE"}`)

		return f
	}

	t.Run("管理アカウントの env は、資格情報が組織の管理アカウントで、この project の対応表を読めて ACTIVE なら partition を返す", func(t *testing.T) {
		t.Parallel()

		f := adminWorld(t)
		got, err := requireGuardDutyMember(admin, testClient(f), gdmOrg)
		require.NoError(t, err)
		assert.Equal(t, "aws", got)
		assert.Contains(t, f.ops(), "ssm get-parameter")
		assert.Contains(t, f.ops(), imsAccountInfo)
	})

	t.Run("管理アカウントの env で、この project の対応表を読めなければ、その失敗で止まり、アカウントの情報を読まない", func(t *testing.T) {
		t.Parallel()

		f := adminWorld(t)
		f.responses[gdAccountIDs] = fail(t, "An error occurred (ParameterNotFound) when calling the GetParameter operation: not found")
		_, err := requireGuardDutyMember(admin, testClient(f), gdmOrg)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, f.ops(), imsAccountInfo)
	})

	wider := organization{members: append(slices.Clone(gdmOrg.members), memberAccount{env: "prd"})}

	for name, tc := range map[string]struct {
		ids     awsResult
		org     organization
		missing string
	}{
		"空": {gdIDs(`{}`), gdmOrg, "security・sandbox・dev"},
		"宣言のメンバーの一部を欠く":                 {gdIDs(gdIDsJSON), wider, "prd"},
		"件数は同じで dev の代わりに宣言に無い prd を持つ": {gdIDs(renamedIDs(t, "dev", "prd")), gdmOrg, "dev"},
	} {
		t.Run("管理アカウントの env で、対応表が"+name+"なら errPrecondition で、アカウントの情報を読まない", func(t *testing.T) {
			t.Parallel()

			f := adminWorld(t)
			f.responses[gdAccountIDs] = tc.ids
			_, err := requireGuardDutyMember(admin, testClient(f), tc.org)
			require.ErrorIs(t, err, errPrecondition)
			assert.Contains(t, err.Error(), "宣言のメンバーの env "+tc.missing+" がありません")
			assert.NotContains(t, f.ops(), imsAccountInfo)
		})
	}

	t.Run("管理アカウントの env で、対応表のメンバーの env が管理アカウントに解ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := adminWorld(t)
		f.responses[gdAccountIDs] = gdIDs(`{"dev":"` + gdMgmt + `"}`)
		_, err := requireGuardDutyMember(admin, testClient(f), gdmOrg)
		require.ErrorIs(t, err, errAWSResponse)
		assert.NotContains(t, f.ops(), imsAccountInfo)
	})

	t.Run("管理アカウントの env で資格情報が組織の管理アカウントでなければ errPrecondition で、アカウントの情報を読まず、文に ID を出さない", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		_, err := requireGuardDutyMember(admin, testClient(f), gdmOrg)
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "組織の管理アカウントではありません")
		assert.NotContains(t, err.Error(), gdMgmt)
		assert.NotContains(t, f.ops(), imsAccountInfo)
	})

	t.Run("管理アカウントの env で ACTIVE でなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := adminWorld(t)
		f.responses[imsAccountInfo] = ok(`{"AccountName":"tabp-admin","AccountState":"SUSPENDED"}`)
		_, err := requireGuardDutyMember(admin, testClient(f), gdmOrg)
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "tabp-admin が ACTIVE ではありません（今: SUSPENDED）")
	})

	for name, tc := range map[string]struct{ ids, msg string }{
		"メンバーの env が管理アカウントの ID": {`{"sandbox":"333333333333","dev":"111111111111"}`, "env dev が管理アカウントに解けます"},
		"2つの env が同じ ID":         {`{"sandbox":"333333333333","dev":"333333333333"}`, "env dev と sandbox が同じアカウントに解けます"},
	} {
		t.Run(name+"なら、資格情報と比べる前に errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := gdmWorld(t)
			f.responses[gdAccountIDs] = gdIDs(tc.ids)
			_, err := requireGuardDutyMember(o, testClient(f), gdmOrg)
			require.ErrorIs(t, err, errAWSResponse)
			assert.Contains(t, err.Error(), tc.msg)
			assert.NotContains(t, f.ops(), imsAccountInfo)
		})
	}

	t.Run("対応表が読めなければ、その失敗で止まる", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[gdAccountIDs] = gdIDs(`{"sandbox":"x"}`)
		_, err := requireGuardDutyMember(o, testClient(f), gdmOrg)
		require.ErrorIs(t, err, errAWSResponse)
	})
}

// renamedIDs は、対応表の応答（gdIDsJSON）の env from を to に名を替えた表（件数は変えない）。
func renamedIDs(t *testing.T, from, to string) string {
	t.Helper()

	var ids map[string]string
	require.NoError(t, json.Unmarshal([]byte(gdIDsJSON), &ids))
	require.Contains(t, ids, from)

	ids[to] = ids[from]
	delete(ids, from)

	b, err := json.Marshal(ids)
	require.NoError(t, err)

	return string(b)
}

func Test_requireActiveAccount(t *testing.T) {
	t.Parallel()

	t.Run("ACTIVE なら通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, requireActiveAccount(testClient(gdmWorld(t)), "tabp-sandbox"))
	})

	t.Run("ACTIVE でなければ、名前と状態を添えて errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[imsAccountInfo] = ok(`{"AccountName":"tabp-sandbox","AccountState":"SUSPENDED"}`)
		err := requireActiveAccount(testClient(f), "tabp-sandbox")
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "tabp-sandbox が ACTIVE ではありません（今: SUSPENDED）")
	})

	t.Run("読めなければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := gdmWorld(t)
		f.responses[imsAccountInfo] = fail(t, "An error occurred (AccessDeniedException) when calling the GetAccountInformation operation: denied")
		require.ErrorIs(t, requireActiveAccount(testClient(f), "tabp-sandbox"), errAWSFailed)
	})
}
