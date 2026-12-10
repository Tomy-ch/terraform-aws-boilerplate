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
	icOrgProfile = "tabp-org"
	icOrg        = " --profile " + icOrgProfile
	icPoliciesTF = `locals {
	inspector_scan_types               = ["ec2_scanning", "ecr_scanning", "lambda_standard_scanning"]
	inspector_code_unavailable_regions = ["us-east-1"]
	final_targets = {
		ec2-defaults    = ["Security", "Workloads", "Sandbox"]
		inspector-scans = ["Sandbox"]
	}
}
`
	icAccountsTF = `locals {
	member_accounts = {
		security = aws_organizations_organizational_unit.top["Security"].id
		sandbox  = aws_organizations_organizational_unit.top["Sandbox"].id
		dev      = aws_organizations_organizational_unit.workloads["NonProd"].id
	}
}

resource "aws_organizations_account" "this" {
	for_each = local.member_accounts

	lifecycle {
		precondition {
			condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", local.member_account_emails[each.key]))
			error_message = "x"
		}
	}
}
`
	icAccountsJSON = `{"Accounts":[{"Id":"111111111111","Name":"tabp-admin","State":"ACTIVE"},{"Id":"222222222222","Name":"tabp-security","State":"ACTIVE"},` +
		`{"Id":"333333333333","Name":"tabp-sandbox","State":"ACTIVE"},{"Id":"444444444444","Name":"tabp-dev","State":"ACTIVE"}]}`
	icStatusCall  = "inspector2 batch-get-account-status --account-ids 222222222222 333333333333 444444444444"
	icMembersCall = "inspector2 list-members"
	icNotFound    = "An error occurred (EffectivePolicyNotFoundException) when calling the DescribeEffectivePolicy operation: no policy"
	// icNoEffective は、policy の当たらないアカウントで describe-effective-policy が成功で返す形（実物の観測）。
	icNoEffective = `{"EffectivePolicy":{"PolicyContent":"{}"}}`
	// icObservedSandbox は、Sandbox に付けた後の sandbox の実効の policy の PolicyContent（実物の観測の写し）。
	icObservedSandbox = `{"inspector":{"enablement":{` +
		`"ec2_scanning":{"enable_in_regions":["ap-northeast-1","us-east-1"],"disable_in_regions":[]},` +
		`"ecr_scanning":{"enable_in_regions":["ap-northeast-1","us-east-1"],"disable_in_regions":[]},` +
		`"lambda_standard_scanning":{"enable_in_regions":["ap-northeast-1","us-east-1"],"disable_in_regions":[],` +
		`"lambda_code_scanning":{"enable_in_regions":["ap-northeast-1","us-east-1"],"disable_in_regions":[]}}}}}`
	icEnabledState = `{"status":"ENABLED"}`
)

func icFiles() map[string]string {
	return map[string]string{
		path.Join(testUsecase, usecaseFile):   inspectorUsecaseTF + usecaseMainTF,
		path.Join(testUsecase, ouFile):        ouMainTF,
		path.Join(testUsecase, accountsFile):  icAccountsTF,
		path.Join(testUsecase, delegatedFile): inspectorDelegatedTF,
		path.Join(testUsecase, policiesFile):  icPoliciesTF,
		abRegionsPath:                         abRegionsTF,
	}
}

// icDoc は、実効の Inspector の policy の文書（演算子を除いた形）。code は Lambda code の有効のリージョン。
func icDoc(t *testing.T, code ...string) string {
	t.Helper()

	scan := func(enable []string) map[string]any {
		return map[string]any{"enable_in_regions": enable, "disable_in_regions": []string{}}
	}
	regions := []string{"ap-northeast-1", "us-east-1"}
	lambda := scan(regions)
	lambda["lambda_code_scanning"] = scan(code)
	doc, err := json.Marshal(map[string]any{"inspector": map[string]any{"enablement": map[string]any{
		"ec2_scanning": scan(regions), "ecr_scanning": scan(regions), "lambda_standard_scanning": lambda,
	}}})
	require.NoError(t, err)

	resp, err := json.Marshal(map[string]any{"EffectivePolicy": map[string]any{"PolicyContent": string(doc)}})
	require.NoError(t, err)

	return string(resp)
}

func icState(id, ec2 string) string {
	return `{"accountId":"` + id + `","state":` + icEnabledState + `,"resourceState":{"ec2":{"status":"` + ec2 + `"},"ecr":` + icEnabledState +
		`,"lambda":` + icEnabledState + `,"lambdaCode":` + icEnabledState + `}}`
}

func icStates(sandboxEC2 string) string {
	return `{"accounts":[` + icState("222222222222", "ENABLED") + `,` + icState("333333333333", sandboxEC2) + `,` + icState("444444444444", "DISABLED") + `]}`
}

func icEffective(id string) string {
	return "organizations describe-effective-policy --policy-type INSPECTOR_POLICY --target-id " + id + icOrg
}

// icWorld は、inspector-scans が Sandbox に付き、sandbox が宣言どおり有効で、ほかのアカウントには実効の policy が無い世界。
func icWorld(t *testing.T) *fakeAWS {
	t.Helper()

	f := newFakeAWS(t, map[string]awsResult{
		"organizations list-accounts" + icOrg:                                        ok(icAccountsJSON),
		"organizations describe-organization" + icOrg:                                ok(`{"Organization":{"MasterAccountId":"111111111111"}}`),
		"sts get-caller-identity":                                                    ok(`{"Account":"222222222222","Arn":"arn:aws:sts::222222222222:assumed-role/ReadOnly/alice"}`),
		"organizations list-roots" + icOrg:                                           ok(`{"Roots":[{"Id":"r-1","PolicyTypes":[{"Type":"INSPECTOR_POLICY","Status":"ENABLED"}]}]}`),
		"organizations list-policies --filter INSPECTOR_POLICY" + icOrg:              ok(`{"Policies":[{"Id":"p-1","Name":"tabp-inspector-scans"}]}`),
		"organizations list-targets-for-policy --policy-id p-1" + icOrg:              ok(`{"Targets":[{"Name":"Sandbox"},{"Name":"PolicyStaging"}]}`),
		"organizations list-organizational-units-for-parent --parent-id r-1" + icOrg: ok(`{"OrganizationalUnits":[{"Id":"ou-sbx","Name":"Sandbox"},{"Id":"ou-sec","Name":"Security"},{"Id":"ou-wl","Name":"Workloads"}]}`),
		"organizations list-parents --child-id 222222222222" + icOrg:                 ok(`{"Parents":[{"Id":"ou-sec","Type":"ORGANIZATIONAL_UNIT"}]}`),
		"organizations list-parents --child-id ou-sec" + icOrg:                       ok(`{"Parents":[{"Id":"r-1","Type":"ROOT"}]}`),
		"organizations list-parents --child-id 333333333333" + icOrg:                 ok(`{"Parents":[{"Id":"ou-sbx","Type":"ORGANIZATIONAL_UNIT"}]}`),
		"organizations list-parents --child-id 444444444444" + icOrg:                 ok(`{"Parents":[{"Id":"ou-np","Type":"ORGANIZATIONAL_UNIT"}]}`),
		"organizations list-parents --child-id ou-np" + icOrg:                        ok(`{"Parents":[{"Id":"ou-wl","Type":"ORGANIZATIONAL_UNIT"}]}`),
		"organizations list-parents --child-id ou-wl" + icOrg:                        ok(`{"Parents":[{"Id":"r-1","Type":"ROOT"}]}`),
		"organizations list-parents --child-id ou-sbx" + icOrg:                       ok(`{"Parents":[{"Id":"r-1","Type":"ROOT"}]}`),
		icEffective("333333333333"):                                                  ok(icDoc(t, "ap-northeast-1")),
		icEffective("222222222222"):                                                  ok(icNoEffective),
		icEffective("444444444444"):                                                  ok(icNoEffective),
		icEffective("111111111111"):                                                  ok(icNoEffective),
		icMembersCall:                                                                ok(`{"members":[{"accountId":"333333333333","relationshipStatus":"ENABLED"},{"accountId":"444444444444","relationshipStatus":"CREATED"}]}`),
		icStatusCall:                                                                 ok(icStates("ENABLED")),
		"inspector2 describe-organization-configuration":                             ok(`{"autoEnable":{"ec2":false,"ecr":false}}`),
	})
	f.namedReads = []string{inspectorStatusRead}

	return f
}

func icOptions(t *testing.T, f *fakeAWS, files map[string]string) (options, organization) {
	t.Helper()

	o := testOptionsUC(files)
	o.orgAWS = &client{aws: f.fn(), region: testRegion, profile: icOrgProfile}

	org, err := readOrganization(o.readFile, testUsecase, testProject)
	require.NoError(t, err)

	return o, org
}

func runCheckInspector(t *testing.T, f *fakeAWS, files map[string]string) (string, error) {
	t.Helper()

	o, org := icOptions(t, f, files)

	var out bytes.Buffer

	err := checkInspector(o, namedClient(f, inspectorStatusRead), &out, org)

	return out.String(), err
}

func Test_checkInspector(t *testing.T) {
	t.Parallel()

	t.Run("sandbox が宣言どおりなら通し、アカウントの ID を出さない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheckInspector(t, icWorld(t), icFiles())
		require.NoError(t, err)
		assert.NotContains(t, out, "❌")
		assert.Contains(t, out, "✅ policy が覆うアカウントが、宣言の sandbox")
		assert.Contains(t, out, "✅ Inspector.3（Lambda code）")
		assert.Contains(t, out, "✅ dev（範囲の外）に実効の Inspector の policy が無い")
		assert.Contains(t, out, "sandbox の us-east-1 の lambdaCode（提供なし。リージョンの例外の記録）: ENABLED")
		assert.Contains(t, out, "dev（範囲の外）: ec2=DISABLED 2")
		assert.NotContains(t, out, "333333333333")
	})

	t.Run("run から起動しても、不合格を errNG で返す", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icEffective("333333333333")] = ok(icDoc(t, "ap-northeast-1", "us-east-1"))
		d := testDeps(f, "", nil)
		d.readFile = readFiles(icFiles())

		var out bytes.Buffer

		err := run([]string{"inspector-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-org-profile", icOrgProfile}, &out, d)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "❌ sandbox の実効の Inspector の policy が宣言と一致する")
	})

	t.Run("Root で INSPECTOR_POLICY が ENABLED でなければ errNG で、実効の policy を読まない", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["organizations list-roots"+icOrg] = ok(`{"Roots":[{"Id":"r-1","PolicyTypes":[]}]}`)
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ Root で INSPECTOR_POLICY が ENABLED（今: 無い）")
		assert.NotContains(t, strings.Join(f.joined(), "\n"), "describe-effective-policy")
	})

	t.Run("宣言の付け先の下にメンバーが無ければ、AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		files := withFile(icFiles(), policiesFile, strings.Replace(icPoliciesTF, `inspector-scans = ["Sandbox"]`, `inspector-scans = ["Prod"]`, 1))
		_, err := runCheckInspector(t, f, files)
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})

	t.Run("宣言が literal でなければ、AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		for name, src := range map[string]string{
			"scan type の一覧が式":  strings.Replace(icPoliciesTF, `["ec2_scanning", "ecr_scanning", "lambda_standard_scanning"]`, "var.types", 1),
			"知らない scan type":   strings.Replace(icPoliciesTF, `"ecr_scanning"`, `"ami_scanning"`, 1),
			"引くリージョンが式":        strings.Replace(icPoliciesTF, `["us-east-1"]`, "var.unavailable", 1),
			"付け先が無い":           strings.Replace(icPoliciesTF, `inspector-scans = ["Sandbox"]`, "", 1),
			"付け先が空":            strings.Replace(icPoliciesTF, `inspector-scans = ["Sandbox"]`, `inspector-scans = []`, 1),
			"scan type の一覧が無い": strings.Replace(icPoliciesTF, "inspector_scan_types", "x", 1),
		} {
			f := icWorld(t)
			_, err := runCheckInspector(t, f, withFile(icFiles(), policiesFile, src))
			require.ErrorIs(t, err, errDeclShape, name)
			assert.Empty(t, f.joined(), name)
		}
	})

	t.Run("資格情報が委任管理者のアカウントでなければ errPrecondition で、Inspector を読まない", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"333333333333","Arn":"arn:aws:sts::333333333333:assumed-role/ReadOnly/alice"}`)
		_, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errPrecondition)
		assert.NotContains(t, strings.Join(f.ops(), "\n"), "inspector2")
	})

	t.Run("付け先が宣言と違えば errNG", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["organizations list-targets-for-policy --policy-id p-1"+icOrg] = ok(`{"Targets":[{"Name":"Sandbox"}]}`)
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ tabp-inspector-scans の付け先が、宣言の Sandbox・PolicyStaging（今: Sandbox）")
	})

	t.Run("付け先の OU の下に宣言に無いアカウントが居れば errNG で、余分を名指す", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["organizations list-parents --child-id 444444444444"+icOrg] = ok(`{"Parents":[{"Id":"ou-sbx","Type":"ORGANIZATIONAL_UNIT"}]}`)
		f.responses[icEffective("444444444444")] = ok(icDoc(t, "ap-northeast-1"))
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ policy が覆うアカウントが、宣言の sandbox（不足 なし、余分 dev）")
		assert.NotContains(t, out, "Inspector.1")
		assert.NotContains(t, out, "sandbox の実効の Inspector の policy")
		assert.NotContains(t, out, "委任管理者に関連づく")
		assert.Contains(t, out, "❌ dev（範囲の外）に実効の Inspector の policy が無い")
		assert.NotContains(t, strings.Join(f.joined(), "\n"), "describe-effective-policy --policy-type INSPECTOR_POLICY --target-id 333333333333")
	})

	t.Run("宣言のメンバーのアカウントが ACTIVE でなければ、範囲のアカウントの行を判定せずに errNG", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["organizations list-accounts"+icOrg] = ok(strings.Replace(icAccountsJSON, `"Name":"tabp-sandbox","State":"ACTIVE"`, `"Name":"tabp-sandbox","State":"SUSPENDED"`, 1))
		f.responses["inspector2 batch-get-account-status --account-ids 222222222222 444444444444"] =
			ok(`{"accounts":[` + icState("222222222222", "ENABLED") + `,` + icState("444444444444", "ENABLED") + `]}`)
		f.responses[icEffective("111111111111")] = ok(icDoc(t, "ap-northeast-1"))
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ policy が覆うアカウントが、宣言の sandbox（不足 sandbox、余分 なし）")
		assert.NotContains(t, out, "Inspector.")
		assert.Contains(t, out, "❌ 管理アカウントに実効の Inspector の policy が無い")
		assert.Contains(t, out, "✅ dev（範囲の外）に実効の Inspector の policy が無い")
	})

	t.Run("宣言のメンバーの名前でないアカウントを env と取り違えない", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["organizations list-accounts"+icOrg] = ok(strings.Replace(icAccountsJSON, `"Name":"tabp-sandbox"`, `"Name":"sandbox"`, 1))
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "（不足 sandbox、余分 宣言に無いアカウント sandbox）")
	})

	t.Run("祖先が Root に着かなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["organizations list-parents --child-id ou-wl"+icOrg] = ok(`{"Parents":[{"Id":"ou-np","Type":"ORGANIZATIONAL_UNIT"}]}`)
		_, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("範囲のアカウントの実効の policy が宣言と違えば、その行だけ errNG", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icEffective("333333333333")] = ok(icDoc(t, "ap-northeast-1", "us-east-1"))
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ sandbox の実効の Inspector の policy が宣言と一致する（lambda_standard_scanning.lambda_code_scanning の有効のリージョンに不足 なし・余分 us-east-1）")
		assert.Equal(t, 1, strings.Count(out, "❌"))
	})

	t.Run("範囲のアカウントに実効の policy が無ければ errNG", func(t *testing.T) {
		t.Parallel()

		for name, res := range map[string]awsResult{"NotFound": fail(t, icNotFound), "key の無い object": ok(icNoEffective)} {
			f := icWorld(t)
			f.responses[icEffective("333333333333")] = res
			out, err := runCheckInspector(t, f, icFiles())
			require.ErrorIs(t, err, errNG, name)
			assert.Contains(t, out, "❌ sandbox の実効の Inspector の policy が宣言と一致する（今: 無い）", name)
		}
	})

	t.Run("範囲の外と管理アカウントが NotFound でも、無いと読んで通す", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		for _, id := range []string{"222222222222", "444444444444", "111111111111"} {
			f.responses[icEffective(id)] = fail(t, icNotFound)
		}

		out, err := runCheckInspector(t, f, icFiles())
		require.NoError(t, err)
		assert.Contains(t, out, "✅ dev（範囲の外）に実効の Inspector の policy が無い")
		assert.Contains(t, out, "✅ 管理アカウントに実効の Inspector の policy が無い")
	})

	t.Run("範囲の外のアカウントか管理アカウントに実効の policy が在れば errNG", func(t *testing.T) {
		t.Parallel()

		for id, line := range map[string]string{
			"444444444444": "❌ dev（範囲の外）に実効の Inspector の policy が無い",
			"111111111111": "❌ 管理アカウントに実効の Inspector の policy が無い",
		} {
			f := icWorld(t)
			f.responses[icEffective(id)] = ok(icDoc(t, "ap-northeast-1"))
			out, err := runCheckInspector(t, f, icFiles())
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, line)
		}
	})

	t.Run("実効の policy の読み取りが「無い」以外で失敗すれば、その失敗で止まる", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icEffective("444444444444")] = fail(t, "An error occurred (AccessDeniedException) when calling the DescribeEffectivePolicy operation: denied")
		_, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("範囲のメンバーが委任管理者に関連づいていなければ errNG で、リージョンを出す", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icMembersCall] = ok(`{"members":[{"accountId":"333333333333","relationshipStatus":"CREATED"}]}`)
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ sandbox が、宣言のリージョン 2 のすべてで委任管理者に関連づく（欠け: ap-northeast-1・us-east-1）")
	})

	t.Run("関連づいていない範囲のメンバーが在れば、状態を読まずに errNG で返し、読めない状態で止まらない", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icMembersCall] = ok(`{"members":[{"accountId":"333333333333","relationshipStatus":"CREATED"}]}`)
		f.responses[icStatusCall] = ok(`{"accounts":[` + icState("222222222222", "ENABLED") + `,` + icState("444444444444", "ENABLED") +
			`],"failedAccounts":[{"accountId":"333333333333","errorCode":"ACCESS_DENIED","errorMessage":"x"}]}`)
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "# 範囲のアカウントの関連づけか委任管理者の指定が宣言どおりでないので、scan type の状態は読まない")
		assert.NotContains(t, out, "Inspector.1")
		assert.NotContains(t, f.ops(), "inspector2 batch-get-account-status")
		assert.Equal(t, 1, strings.Count(out, "❌"))
		assert.Contains(t, out, "❌ sandbox が、宣言のリージョン 2 のすべてで委任管理者に関連づく（欠け: ap-northeast-1・us-east-1）")
	})

	t.Run("範囲のアカウントの EC2 が無効なら Inspector.1 だけ errNG", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icStatusCall] = ok(icStates("DISABLED"))
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ Inspector.1（EC2）")
		assert.Contains(t, out, "  有効でない: sandbox: ap-northeast-1=DISABLED・us-east-1=DISABLED")
		assert.Contains(t, out, "✅ Inspector.2（ECR）")
		assert.Equal(t, 1, strings.Count(out, "❌"))
	})

	t.Run("範囲の外のアカウントが無効でも errNG にしない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheckInspector(t, icWorld(t), icFiles())
		require.NoError(t, err)
		assert.Contains(t, out, "dev（範囲の外）")
	})

	t.Run("範囲のアカウントの状態がアカウントごとの失敗なら、判定せずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icStatusCall] = ok(`{"accounts":[` + icState("222222222222", "ENABLED") + `,` + icState("444444444444", "ENABLED") +
			`],"failedAccounts":[{"accountId":"333333333333","errorCode":"ACCESS_DENIED","errorMessage":"x"}]}`)
		out, err := runCheckInspector(t, f, icFiles())
		require.ErrorIs(t, err, errAWSResponse)
		assert.NotContains(t, out, "Inspector.1")
	})
}

func Test_readInspectorDecl(t *testing.T) {
	t.Parallel()

	t.Run("scan type と Lambda code、引くリージョン、付け先、委任先を読む", func(t *testing.T) {
		t.Parallel()

		d, err := readInspectorDecl(testOptionsUC(icFiles()))
		require.NoError(t, err)
		assert.Equal(t, []inspectorScan{inspectorScanKinds["ec2_scanning"], inspectorScanKinds["ecr_scanning"], inspectorScanKinds["lambda_standard_scanning"], inspectorCodeScan}, d.scans)
		assert.Equal(t, []string{"us-east-1"}, d.unavailable)
		assert.Equal(t, []string{"Sandbox"}, d.targets)
		assert.Equal(t, "security", d.shape.env)
	})

	t.Run("lambda_standard_scanning が無ければ Lambda code も読まない", func(t *testing.T) {
		t.Parallel()

		files := withFile(icFiles(), policiesFile, strings.Replace(icPoliciesTF, `, "lambda_standard_scanning"]`, `]`, 1))
		d, err := readInspectorDecl(testOptionsUC(files))
		require.NoError(t, err)
		assert.NotContains(t, d.scans, inspectorCodeScan)
	})

	t.Run("引くリージョンが空でも読む", func(t *testing.T) {
		t.Parallel()

		files := withFile(icFiles(), policiesFile, strings.Replace(icPoliciesTF, `["us-east-1"]`, `[]`, 1))
		d, err := readInspectorDecl(testOptionsUC(files))
		require.NoError(t, err)
		assert.Empty(t, d.unavailable)
	})

	t.Run("policies.tf が無ければ失敗する", func(t *testing.T) {
		t.Parallel()

		files := icFiles()
		delete(files, path.Join(testUsecase, policiesFile))
		_, err := readInspectorDecl(testOptionsUC(files))
		require.Error(t, err)
	})
}

func Test_inspectorDecl_scansIn(t *testing.T) {
	t.Parallel()

	d := inspectorDecl{scans: []inspectorScan{inspectorScanKinds["ec2_scanning"], inspectorCodeScan}, unavailable: []string{"us-east-1"}}
	regions := []string{"ap-northeast-1", "us-east-1"}

	t.Run("提供の在るリージョンでは Lambda code を含める", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, d.scans, d.scansIn("ap-northeast-1", regions))
	})

	t.Run("提供の無いリージョンでは Lambda code を除く", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []inspectorScan{inspectorScanKinds["ec2_scanning"]}, d.scansIn("us-east-1", regions))
	})
}

func Test_inspectorDecl_wantRegions(t *testing.T) {
	t.Parallel()

	d := inspectorDecl{unavailable: []string{"us-east-1"}}
	regions := []string{"ap-northeast-1", "us-east-1"}

	t.Run("Lambda code のほかは集合のすべて", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, regions, d.wantRegions(inspectorScanKinds["ecr_scanning"], regions))
	})

	t.Run("Lambda code は提供の無いリージョンを引き、元の並びを変えない", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"ap-northeast-1"}, d.wantRegions(inspectorCodeScan, regions))
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, regions)
	})
}

func Test_readInspectorEffective(t *testing.T) {
	t.Parallel()

	call := "organizations describe-effective-policy --policy-type INSPECTOR_POLICY --target-id 333333333333"

	t.Run("scan type と Lambda code の一覧を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{call: ok(icDoc(t, "ap-northeast-1"))})
		e, found, err := readInspectorEffective(testClient(f), "333333333333", "sandbox")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, []string{"ap-northeast-1"}, e.enable[codeScanKey])
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, e.enable["ec2_scanning"])
		assert.Empty(t, e.disable["ecr_scanning"])
	})

	t.Run("lambda_code_scanning が lambda_standard_scanning の外に在れば、別の scan type として読む", func(t *testing.T) {
		t.Parallel()

		content := `{"inspector":{"enablement":{"ec2_scanning":{"enable_in_regions":[],"disable_in_regions":[],"lambda_code_scanning":{"enable_in_regions":["a"],"disable_in_regions":[]}}}}}`
		resp, err := json.Marshal(map[string]any{"EffectivePolicy": map[string]any{"PolicyContent": content}})
		require.NoError(t, err)

		f := newFakeAWS(t, map[string]awsResult{call: ok(string(resp))})
		e, _, err := readInspectorEffective(testClient(f), "333333333333", "sandbox")
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, e.enable["ec2_scanning.lambda_code_scanning"])
		assert.NotContains(t, e.enable, codeScanKey)
	})

	t.Run("実物の sandbox の形を読み、Lambda code を lambda_standard_scanning の下から読む", func(t *testing.T) {
		t.Parallel()

		resp, err := json.Marshal(map[string]any{"EffectivePolicy": map[string]any{"PolicyContent": icObservedSandbox}})
		require.NoError(t, err)

		f := newFakeAWS(t, map[string]awsResult{call: ok(string(resp))})
		e, found, err := readInspectorEffective(testClient(f), "333333333333", "sandbox")
		require.NoError(t, err)
		assert.True(t, found)

		both := []string{"ap-northeast-1", "us-east-1"}
		assert.Equal(t, map[string][]string{"ec2_scanning": both, "ecr_scanning": both, "lambda_standard_scanning": both, codeScanKey: both}, e.enable)
		assert.Equal(t, map[string][]string{"ec2_scanning": {}, "ecr_scanning": {}, "lambda_standard_scanning": {}, codeScanKey: {}}, e.disable)
	})

	t.Run("PolicyContent が key の無い object なら、成功の応答でも無いと読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{call: ok(icNoEffective)})
		e, found, err := readInspectorEffective(testClient(f), "333333333333", "sandbox")
		require.NoError(t, err)
		assert.False(t, found)
		assert.Empty(t, e.enable)
	})

	t.Run("読めない形の誤りと AWS の失敗の誤りに、対象の名前を出し、ID を出さない", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			res  awsResult
			want error
		}{
			"PolicyContent の形": {ok(`{"EffectivePolicy":{"PolicyContent":"{\"ec2\":{}}"}}`), errAWSResponse},
			"応答の本体の型":          {ok(`{"EffectivePolicy":{"PolicyContent":{"inspector":{}}}}`), errAWSResponse},
			"本文に ID が在る AWS の失敗": {
				fail(t, "An error occurred (TargetNotFoundException) when calling the DescribeEffectivePolicy operation: You specified a target 333333333333 that doesn't exist."),
				errAWSFailed,
			},
		} {
			f := newFakeAWS(t, map[string]awsResult{call: c.res})
			_, _, err := readInspectorEffective(testClient(f), "333333333333", "sandbox")
			require.ErrorIs(t, err, c.want, name)
			assert.Contains(t, err.Error(), "describe-effective-policy（sandbox）", name)
			assert.NotContains(t, err.Error(), "333333333333", name)
		}
	})

	t.Run("EffectivePolicyNotFoundException なら無いと読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{call: fail(t, icNotFound)})
		_, found, err := readInspectorEffective(testClient(f), "333333333333", "sandbox")
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("ほかの失敗は無いと読まずに errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{call: fail(t, "An error occurred (TargetNotFoundException) when calling the DescribeEffectivePolicy operation: x")})
		_, _, err := readInspectorEffective(testClient(f), "333333333333", "sandbox")
		require.ErrorIs(t, err, errAWSFailed)
	})

	for name, content := range map[string]string{
		"JSON でない":                          `{not`,
		"空の文字列":                             ``,
		"null":                              `null`,
		"object でない JSON":                   `[]`,
		"inspector が null":                  `{"inspector":null}`,
		"inspector が無い":                     `{"ec2":{}}`,
		"一覧が演算子の object":                    `{"inspector":{"enablement":{"ec2_scanning":{"enable_in_regions":{"@@assign":["us-east-1"]},"disable_in_regions":[]}}}}`,
		"disable_in_regions が無い":            `{"inspector":{"enablement":{"ec2_scanning":{"enable_in_regions":["us-east-1"]}}}}`,
		"lambda_code_scanning が object でない": `{"inspector":{"enablement":{"lambda_standard_scanning":{"enable_in_regions":[],"disable_in_regions":[],"lambda_code_scanning":[]}}}}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			resp, err := json.Marshal(map[string]any{"EffectivePolicy": map[string]any{"PolicyContent": content}})
			require.NoError(t, err)

			f := newFakeAWS(t, map[string]awsResult{call: ok(string(resp))})
			_, _, err = readInspectorEffective(testClient(f), "333333333333", "sandbox")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_inspectorEffective_add(t *testing.T) {
	t.Parallel()

	t.Run("2つの一覧を読む", func(t *testing.T) {
		t.Parallel()

		e := inspectorEffective{enable: map[string][]string{}, disable: map[string][]string{}}
		require.NoError(t, e.add("ec2_scanning", map[string]json.RawMessage{"enable_in_regions": json.RawMessage(`["a"]`), "disable_in_regions": json.RawMessage(`[]`)}))
		assert.Equal(t, []string{"a"}, e.enable["ec2_scanning"])
		assert.Equal(t, []string{}, e.disable["ec2_scanning"])
	})

	t.Run("null の一覧は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		e := inspectorEffective{enable: map[string][]string{}, disable: map[string][]string{}}
		err := e.add("ec2_scanning", map[string]json.RawMessage{"enable_in_regions": json.RawMessage(`null`), "disable_in_regions": json.RawMessage(`[]`)})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_inspectorEffective_matches(t *testing.T) {
	t.Parallel()

	d := inspectorDecl{scans: []inspectorScan{inspectorScanKinds["ec2_scanning"], inspectorCodeScan}, unavailable: []string{"us-east-1"}}
	regions := []string{"ap-northeast-1", "us-east-1"}
	good := func() inspectorEffective {
		return inspectorEffective{
			enable:  map[string][]string{"ec2_scanning": {"us-east-1", "ap-northeast-1"}, codeScanKey: {"ap-northeast-1"}},
			disable: map[string][]string{"ec2_scanning": {}, codeScanKey: {}},
		}
	}

	t.Run("集合として一致すれば通す", func(t *testing.T) {
		t.Parallel()

		same, diff := good().matches(d, regions)
		assert.True(t, same)
		assert.Empty(t, diff)
	})

	t.Run("scan type が多ければ通さない", func(t *testing.T) {
		t.Parallel()

		e := good()
		e.enable["ami_scanning"] = regions
		same, diff := e.matches(d, regions)
		assert.False(t, same)
		assert.Contains(t, diff, "ami_scanning")
	})

	t.Run("有効のリージョンが足りなければ通さない", func(t *testing.T) {
		t.Parallel()

		e := good()
		e.enable["ec2_scanning"] = []string{"ap-northeast-1"}
		same, diff := e.matches(d, regions)
		assert.False(t, same)
		assert.Equal(t, "ec2_scanning の有効のリージョンに不足 us-east-1・余分 なし", diff)
	})

	t.Run("無効の一覧が空でなければ通さない", func(t *testing.T) {
		t.Parallel()

		e := good()
		e.disable[codeScanKey] = []string{"us-east-1"}
		same, diff := e.matches(d, regions)
		assert.False(t, same)
		assert.Equal(t, codeScanKey+" の無効のリージョンに us-east-1", diff)
	})
}

func Test_readInspectorStates(t *testing.T) {
	t.Parallel()

	ids := []string{"222222222222", "333333333333", "444444444444"}
	read := func(t *testing.T, resp string, scans []inspectorScan) (map[string]inspectorAccountState, error) {
		t.Helper()

		f := newFakeAWS(t, map[string]awsResult{icStatusCall: ok(resp)})

		return readInspectorStates(namedClient(f, inspectorStatusRead), "ap-northeast-1", ids, scans)
	}

	t.Run("アカウントごとの状態と失敗を読む", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, `{"accounts":[`+icState("222222222222", "ENABLED")+`,`+icState("333333333333", "DISABLED")+
			`],"failedAccounts":[{"accountId":"444444444444","errorCode":"ACCESS_DENIED"}]}`, []inspectorScan{inspectorScanKinds["ec2_scanning"]})
		require.NoError(t, err)
		assert.Equal(t, "DISABLED", got["333333333333"].status["ec2"])
		assert.Equal(t, "ACCESS_DENIED", got["444444444444"].failed)
	})

	t.Run("要る scan type の外の欄は、無くても読む", func(t *testing.T) {
		t.Parallel()

		state := `{"accountId":"%s","resourceState":{"ec2":{"status":"ENABLED"}}}`
		var parts []string
		for _, id := range ids {
			parts = append(parts, strings.Replace(state, "%s", id, 1))
		}

		got, err := read(t, `{"accounts":[`+strings.Join(parts, ",")+`]}`, []inspectorScan{inspectorScanKinds["ec2_scanning"]})
		require.NoError(t, err)
		assert.Empty(t, got["222222222222"].status["lambdaCode"])
	})

	for name, resp := range map[string]string{
		"accounts が無い":        `{}`,
		"アカウントが欠ける":           `{"accounts":[` + icState("222222222222", "ENABLED") + `]}`,
		"同じアカウントが2回":          `{"accounts":[` + icState("222222222222", "ENABLED") + `,` + icState("222222222222", "ENABLED") + `]}`,
		"要求していないアカウント":        `{"accounts":[` + icState("555555555555", "ENABLED") + `]}`,
		"知らない状態の値":            `{"accounts":[` + icState("222222222222", "UNKNOWN") + `,` + icState("333333333333", "ENABLED") + `,` + icState("444444444444", "ENABLED") + `]}`,
		"要る欄が無い":              `{"accounts":[{"accountId":"222222222222","resourceState":{}},` + icState("333333333333", "ENABLED") + `,` + icState("444444444444", "ENABLED") + `]}`,
		"失敗の行に errorCode が無い": `{"accounts":[` + icState("222222222222", "ENABLED") + `,` + icState("333333333333", "ENABLED") + `],"failedAccounts":[{"accountId":"444444444444"}]}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, resp, []inspectorScan{inspectorScanKinds["ec2_scanning"]})
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("名指ししていない client からは起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{icStatusCall: ok(icStates("ENABLED"))})
		_, err := readInspectorStates(testClient(f), "ap-northeast-1", ids, nil)
		require.ErrorIs(t, err, errNotAllowed)
		assert.Empty(t, f.joined())
	})
}

func Test_readInspectorMembers(t *testing.T) {
	t.Parallel()

	t.Run("メンバーの関連づけを読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{icMembersCall: ok(`{"members":[{"accountId":"333333333333","relationshipStatus":"ENABLED"}]}`)})
		got, err := readInspectorMembers(testClient(f), "ap-northeast-1")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"333333333333": "ENABLED"}, got)
	})

	for name, resp := range map[string]string{"members が無い": `{}`, "状態が無い": `{"members":[{"accountId":"333333333333"}]}`} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{icMembersCall: ok(resp)})
			_, err := readInspectorMembers(testClient(f), "ap-northeast-1")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_readInspectorWorld(t *testing.T) {
	t.Parallel()

	decl := func(t *testing.T) inspectorDecl {
		t.Helper()

		d, err := readInspectorDecl(testOptionsUC(icFiles()))
		require.NoError(t, err)

		return d
	}

	t.Run("管理アカウントを除くアカウントを env の名前で読む", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		o, org := icOptions(t, f, icFiles())
		w, err := readInspectorWorld(o, testClient(f), decl(t), org)
		require.NoError(t, err)
		assert.Equal(t, []string{"222222222222", "333333333333", "444444444444"}, w.ids())
		assert.Equal(t, "sandbox", w.names["333333333333"])
		assert.Equal(t, "111111111111", w.management)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, w.regions)
	})

	t.Run("管理アカウントのほかに ACTIVE のアカウントが無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["organizations list-accounts"+icOrg] = ok(`{"Accounts":[{"Id":"111111111111","Name":"tabp-admin","State":"ACTIVE"},{"Id":"222222222222","Name":"tabp-security","State":"SUSPENDED"}]}`)
		o, org := icOptions(t, f, icFiles())
		_, err := readInspectorWorld(o, testClient(f), decl(t), org)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("資格情報の partition に宣言の集合が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"222222222222","Arn":"arn:aws-cn:sts::222222222222:assumed-role/ReadOnly/alice"}`)
		o, org := icOptions(t, f, icFiles())
		_, err := readInspectorWorld(o, testClient(f), decl(t), org)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_inspectorOrg_ids(t *testing.T) {
	t.Parallel()

	t.Run("アカウントの並びの順に ID を返す", func(t *testing.T) {
		t.Parallel()

		w := inspectorOrg{accounts: []orgAccount{{ID: "2"}, {ID: "1"}}}
		assert.Equal(t, []string{"2", "1"}, w.ids())
	})
}

func Test_inspectorScopeWant(t *testing.T) {
	t.Parallel()

	org := organization{members: []memberAccount{{env: "dev", ouPath: []string{"Workloads", "NonProd"}}, {env: "prd", ouPath: []string{"Workloads", "Prod"}}, {env: "sandbox", ouPath: []string{"Sandbox"}}}}

	t.Run("子の OU に置くメンバーも親の付け先の範囲に数える", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"dev", "prd"}, inspectorScopeWant(inspectorDecl{targets: []string{"Workloads"}}, org))
	})

	t.Run("付け先の下にメンバーが無ければ空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, inspectorScopeWant(inspectorDecl{targets: []string{"Security"}}, org))
	})
}

func Test_targetOUPath(t *testing.T) {
	t.Parallel()

	org := organization{members: []memberAccount{{env: "dev", ouPath: []string{"Workloads", "NonProd"}}}}

	t.Run("メンバーの置き場から子の OU の path を取る", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"Workloads", "NonProd"}, targetOUPath("NonProd", org))
		assert.Equal(t, []string{"Workloads"}, targetOUPath("Workloads", org))
	})

	t.Run("メンバーの置き場に無ければ Root の直下と読む", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"Sandbox"}, targetOUPath("Sandbox", org))
	})
}

func Test_inspectorScopeGot(t *testing.T) {
	t.Parallel()

	world := inspectorOrg{accounts: []orgAccount{{ID: "222222222222"}, {ID: "333333333333"}, {ID: "444444444444"}},
		names: map[string]string{"222222222222": "security", "333333333333": "sandbox", "444444444444": "dev"}}

	t.Run("祖先のどれかが付け先なら範囲に数える", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		got, err := inspectorScopeGot(&client{aws: f.fn(), region: testRegion, profile: icOrgProfile}, world, []string{"ou-wl"})
		require.NoError(t, err)
		assert.Equal(t, []string{"dev"}, got)
	})

	t.Run("親が2つ在れば errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["organizations list-parents --child-id 222222222222"+icOrg] = ok(`{"Parents":[{"Id":"ou-sec"},{"Id":"ou-sbx"}]}`)
		_, err := inspectorScopeGot(&client{aws: f.fn(), region: testRegion, profile: icOrgProfile}, world, []string{"ou-sbx"})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_inspectorPolicyTargets(t *testing.T) {
	t.Parallel()

	org := func(f *fakeAWS) *client { return &client{aws: f.fn(), region: testRegion, profile: icOrgProfile} }

	t.Run("policy の付け先の名前を読む", func(t *testing.T) {
		t.Parallel()

		got, err := inspectorPolicyTargets(org(icWorld(t)), testProject)
		require.NoError(t, err)
		assert.Equal(t, []string{"Sandbox", "PolicyStaging"}, got)
	})

	for name, resp := range map[string]string{
		"policy が無い":   `{"Policies":[]}`,
		"同じ名前が2つ":      `{"Policies":[{"Id":"p-1","Name":"tabp-inspector-scans"},{"Id":"p-2","Name":"tabp-inspector-scans"}]}`,
		"Policies が無い": `{}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := icWorld(t)
			f.responses["organizations list-policies --filter INSPECTOR_POLICY"+icOrg] = ok(resp)
			_, err := inspectorPolicyTargets(org(f), testProject)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_checkInspectorAssociation(t *testing.T) {
	t.Parallel()

	t.Run("範囲の委任管理者本人は、関連づけではなく委任管理者の指定で見る", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[inspectorListAdmins+icOrg] = ok(inspectorAdminJSON)
		o, _ := icOptions(t, f, icFiles())
		d := inspectorDecl{shape: inspectorShape{env: "security"}}
		world := inspectorOrg{accounts: []orgAccount{{ID: "222222222222"}}, names: map[string]string{"222222222222": "security"}, regions: []string{"ap-northeast-1"}}

		var out bytes.Buffer

		r := newReport(&out, "x")
		associated, err := checkInspectorAssociation(o, testClient(f), r, d, world, map[string]bool{"222222222222": true})
		require.NoError(t, err)
		assert.True(t, associated)
		assert.Contains(t, out.String(), "✅ security が、宣言のリージョン 1 のすべてで Inspector の委任管理者に指定されている")
	})

	t.Run("委任管理者の指定が別のアカウントなら ❌", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[inspectorListAdmins+icOrg] = ok(`{"delegatedAdminAccounts":[{"accountId":"333333333333","status":"ENABLED"}]}`)
		o, _ := icOptions(t, f, icFiles())
		d := inspectorDecl{shape: inspectorShape{env: "security"}}
		world := inspectorOrg{accounts: []orgAccount{{ID: "222222222222"}}, names: map[string]string{"222222222222": "security"}, regions: []string{"ap-northeast-1"}}

		var out bytes.Buffer

		r := newReport(&out, "x")
		associated, err := checkInspectorAssociation(o, testClient(f), r, d, world, map[string]bool{"222222222222": true})
		require.NoError(t, err)
		assert.False(t, associated)
		assert.Contains(t, out.String(), "❌ security が")
	})
}

func Test_checkInspectorStates(t *testing.T) {
	t.Parallel()

	t.Run("Lambda code は提供の在るリージョンだけで判定する", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		d, err := readInspectorDecl(testOptionsUC(icFiles()))
		require.NoError(t, err)

		world := inspectorOrg{accounts: []orgAccount{{ID: "222222222222"}, {ID: "333333333333"}, {ID: "444444444444"}},
			names: map[string]string{"222222222222": "security", "333333333333": "sandbox", "444444444444": "dev"}, regions: []string{"ap-northeast-1", "us-east-1"}}

		var out bytes.Buffer

		r := newReport(&out, "x")
		require.NoError(t, checkInspectorStates(namedClient(f, inspectorStatusRead), &out, r, d, world, map[string]bool{"333333333333": true}))
		assert.Equal(t, 4, strings.Count(out.String(), "✅"))
		assert.Contains(t, out.String(), "security（範囲の外）")
	})
}

func Test_summarizeStates(t *testing.T) {
	t.Parallel()

	d := inspectorDecl{scans: []inspectorScan{inspectorScanKinds["ec2_scanning"]}}
	world := inspectorOrg{regions: []string{"a", "b", "c"}}
	states := map[string]map[string]inspectorAccountState{
		"a": {"1": {status: map[string]string{"ec2": "ENABLED"}}},
		"b": {"1": {status: map[string]string{"ec2": "DISABLED"}}},
		"c": {"1": {failed: "ACCESS_DENIED"}},
	}

	t.Run("状態の値ごとの数と、読めないリージョンの数をまとめる", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "ec2=ENABLED 1・DISABLED 1・読めない（ACCESS_DENIED）1", summarizeStates(d, world, states, "1"))
	})

	t.Run("何も読めなければ「なし」", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "なし", summarizeStates(d, world, map[string]map[string]inspectorAccountState{}, "1"))
	})
}
