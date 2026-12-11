package main

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// probesWhere は、scpProbes のうち keep が受けるもの。
func probesWhere(keep func(p stagingProbe) bool) []stagingProbe {
	var out []stagingProbe

	for _, p := range scpProbes {
		if keep(p) {
			out = append(out, p)
		}
	}

	return out
}

// itemsWhere は、scpProbePlan の試さない項目の理由のうち、policy のもの。
func itemsWhere(policy string) []itemReason {
	var out []itemReason

	for _, r := range scpProbePlan.items {
		if r.policy == policy {
			out = append(out, r)
		}
	}

	return out
}

var (
	// fixtureExclusions は、fixture で試す要求に当たる DenyRootUser と DenyProdResources・DenyUnusedRegions の理由。
	fixtureExclusions = []stagingUntested{
		{"DenyRootUser", "root の主体だけに当たる"},
		{"DenyProdResources", "Prod の資源だけに当たる"},
		{"DenyUnusedRegions", "使うリージョンの外だけに当たる"},
	}

	// detectionException は、deny-detection-stop の10の文の security の CI の apply の role の理由。
	detectionException = scpProbePlan.exceptions[0]
)

// testStagingPlan は、stagingFiles(detectionStagedTF(t)) の宣言と合う一覧。deny-detection-stop の要求は scpProbes のものを使う。
func testStagingPlan() scpPlan {
	return scpPlan{
		probes: probesWhere(func(p stagingProbe) bool { return p.policy == detectionPolicy }),
		items: []itemReason{
			{detectionPolicy, "DenyTrailKeyChange", []string{"kms:DisableKey"}, "鍵が要る"},
			{detectionPolicy, "DenyTrailAliasChange", []string{"kms:DeleteAlias"}, "鍵の ARN を持たない"},
			{detectionPolicy, "DenyGuardDutyNotificationQueueChange", []string{"sqs:DeleteQueue"}, "queue が無い"},
			{detectionPolicy, "DenyGuardDutyNotificationKeyChange", []string{"kms:DisableKey"}, "鍵が要る"},
			{detectionPolicy, "DenyGuardDutyNotificationAliasChange", []string{"kms:DeleteAlias"}, "鍵の ARN を持たない"},
		},
		statements: []statementReason{
			{detectionPolicy, "DenyTrailKeyChange", "鍵が要る"},
			{detectionPolicy, "DenyTrailAliasChange", "鍵の ARN を持たない"},
			{detectionPolicy, "DenyGuardDutyNotificationQueueChange", "queue が無い"},
			{detectionPolicy, "DenyGuardDutyNotificationKeyChange", "鍵が要る"},
			{detectionPolicy, "DenyGuardDutyNotificationAliasChange", "鍵の ARN を持たない"},
		},
		exclusions: fixtureExclusions[:2],
		exceptions: []exceptionReason{detectionException},
	}
}

// testDenyPlan は、denyFiles(t, denyPoliciesTF(t)) の宣言（通常の配置の sandbox に効く SCP）と合う一覧。
func testDenyPlan() scpPlan {
	governance := []string{"DenyBreakGlassRoleChange", "DenyStackSetsExecutionRoleChange", "DenyBootstrapReadRoleChange"}

	var wildcards []itemReason

	for _, sid := range governance {
		wildcards = append(wildcards, itemReason{governancePolicy, sid, []string{"iam:Delete*"}, "ほかを打たない"})
	}

	return scpPlan{
		probes: probesWhere(func(p stagingProbe) bool {
			return p.policy == baselineStopPolicy || p.policy == "deny-guardduty-stop" || p.policy == "deny-enable-region" ||
				(p.policy == governancePolicy && slices.Contains(governance, p.sid))
		}),
		items: append(itemsWhere(baselineStopPolicy),
			itemReason{"deny-root-user", "DenyRootUser", []string{"*"}, "root だけ"},
			itemReason{"deny-leave-and-close", "DenyLeaveOrganizationAndCloseAccount", []string{"organizations:LeaveOrganization"}, "離れる"},
			itemReason{"deny-enable-region", "DenyUnusedRegions", []string{"config:*", "iam:*", "s3:PutAccountPublic*"}, "除外の項"},
		),
		wildcards: wildcards,
		statements: []statementReason{
			{"deny-root-user", "DenyRootUser", "root だけ"},
			{"deny-leave-and-close", "DenyLeaveOrganizationAndCloseAccount", "離れる"},
			{"deny-enable-region", "DenyUnusedRegions", "使うリージョンの外だけ"},
		},
		exclusions: fixtureExclusions,
		exceptions: slices.Concat(applyRoleExceptions("security", "log-archive", "sandbox", "dev", "stg", "prd"), scpProbePlan.exceptions[2:3]),
	}
}

// stagingRunWorld は、sandbox の break-glass の資格情報で、PolicyStaging の配置が detectionStagedTF の宣言と合い、書き込みの
// 試しの要求の対象が無く、testStagingPlan の要求が respond の応答を返す世界。
func stagingRunWorld(t *testing.T, respond func(p stagingProbe) awsResult) *fakeAWS {
	t.Helper()

	f := newFakeAWS(t, withProfile(stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs).responses, "org"))
	maps.Copy(f.responses, withSandboxIDs(map[string]awsResult{
		"sts get-caller-identity":         ok(stagingCaller),
		"account get-account-information": ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`),
	}))

	for _, pre := range stagingPres(t) {
		f.responses[pre.args] = pre.missing
	}

	n := stagingNamesOf(t)
	for _, p := range testStagingPlan().probes {
		f.responses[strings.Join(p.args(n), " ")] = respond(p)
	}

	return f
}

func scpDenied(t *testing.T) func(p stagingProbe) awsResult {
	return func(p stagingProbe) awsResult { return fail(t, deniedBy(p, "service control")) }
}

// sandboxPlacementReads は、sandbox が Sandbox の OU に在り、Root・Sandbox・sandbox への直接の付けが denyPoliciesTF の宣言と合う
// 管理アカウントの読み取りの応答。
func sandboxPlacementReads() map[string]awsResult {
	return map[string]awsResult{
		listAccountsCall:           ok(`{"Accounts":[{"Id":"` + stagingAccount + `","Name":"tabp-sandbox","State":"ACTIVE"}]}`),
		"organizations list-roots": ok(`{"Roots":[{"Id":"r-1","PolicyTypes":[` + enabledTypesJSON + `]}]}`),
		"organizations list-organizational-units-for-parent --parent-id r-1": ok(`{"OrganizationalUnits":[{"Id":"ou-staging","Name":"PolicyStaging"},{"Id":"ou-sandbox","Name":"Sandbox"}]}`),
		"organizations list-parents --child-id " + stagingAccount:            ok(`{"Parents":[{"Id":"ou-sandbox","Type":"ORGANIZATIONAL_UNIT"}]}`),
		placementCall("ou-sandbox", "SERVICE_CONTROL_POLICY"): ok(`{"Policies":[` + policyJSON("tabp-protect-governance-roles", "tabp-deny-root-user",
			"tabp-deny-guardduty-stop", "tabp-deny-baseline-stop", "tabp-deny-enable-region") + `,{"Name":"FullAWSAccess","AwsManaged":true}]}`),
		placementCall("ou-sandbox", "RESOURCE_CONTROL_POLICY"):   ok(`{"Policies":[` + policyJSON("tabp-data-perimeter-org-principals") + `]}`),
		placementCall("ou-sandbox", "DECLARATIVE_POLICY_EC2"):    ok(`{"Policies":[]}`),
		placementCall("ou-sandbox", "INSPECTOR_POLICY"):          ok(`{"Policies":[` + policyJSON("tabp-inspector-scans") + `]}`),
		placementCall("r-1", "SERVICE_CONTROL_POLICY"):           ok(`{"Policies":[` + policyJSON("tabp-deny-leave-and-close") + `,{"Name":"FullAWSAccess","AwsManaged":true}]}`),
		placementCall("r-1", "RESOURCE_CONTROL_POLICY"):          ok(`{"Policies":[]}`),
		placementCall("r-1", "DECLARATIVE_POLICY_EC2"):           ok(`{"Policies":[]}`),
		placementCall("r-1", "INSPECTOR_POLICY"):                 ok(`{"Policies":[]}`),
		placementCall(stagingAccount, "SERVICE_CONTROL_POLICY"):  ok(`{"Policies":[{"Name":"FullAWSAccess","AwsManaged":true}]}`),
		placementCall(stagingAccount, "RESOURCE_CONTROL_POLICY"): ok(`{"Policies":[]}`),
		placementCall(stagingAccount, "DECLARATIVE_POLICY_EC2"):  ok(`{"Policies":[]}`),
		placementCall(stagingAccount, "INSPECTOR_POLICY"):        ok(`{"Policies":[]}`),
	}
}

// withProfile は、m の呼び出しを、-org-profile の profile の client からのものにする。
func withProfile(m map[string]awsResult, profile string) map[string]awsResult {
	out := make(map[string]awsResult, len(m))
	for k, v := range m {
		out[k+" --profile "+profile] = v
	}

	return out
}

func placementCall(target, kind string) string {
	return "organizations list-policies-for-target --target-id " + target + " --filter " + kind
}

// denyRunWorld は、denyReads の前提と sandbox の通常の配置が成り立ち、testDenyPlan の要求の前提が崩れておらず、要求が respond
// の応答を返す世界。
func denyRunWorld(t *testing.T, respond func(p stagingProbe) awsResult) *fakeAWS {
	t.Helper()

	m := denyReads()
	maps.Copy(m, withProfile(sandboxPlacementReads(), "org"))
	maps.Copy(m, map[string]awsResult{
		"iam list-role-policies --role-name stacksets-exec-deny-probe": fail(t, "An error occurred (NoSuchEntity) when calling the ListRolePolicies operation: x"),
		"iam list-role-policies --role-name tabp-bootstrap-read":       ok(`{"PolicyNames":[]}`),
		"guardduty list-detectors":                                     ok(`{"DetectorIds":[]}`),
		"account get-region-opt-status --region-name " + testRegion:    ok(`{"RegionOptStatus":"ENABLED_BY_DEFAULT"}`),
	})

	n := denyNamesOf(t)
	for _, p := range testDenyPlan().probes {
		m[strings.Join(p.args(n), " ")] = respond(p)
	}

	return newFakeAWS(t, m)
}

// planDeps は、plan を一覧に使う deps。
func planDeps(f *fakeAWS, input string, files map[string]string, plan scpPlan) deps {
	d := testDeps(f, input, nil)
	d.readFile = readFiles(files)
	d.plan = &plan

	return d
}

// runEntryOut は、name の入口を args で run から起動し、出力と結果を返す。
func runEntryOut(t *testing.T, d deps, name string, args ...string) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := run(append([]string{name, "-project", testProject, "-region", testRegion, "-org-profile", "org"}, args...), &out, d)

	return out.String(), err
}

// testProfile は、testDeps の AWS_PROFILE（profileEnv）。
const testProfile = "p"

// scpWritesWant は、staging-probe と organization-baseline-deny-probe の書き込みの操作の閉じた一覧。
var scpWritesWant = []string{
	"guardduty update-filter", "inspector2 update-filter", "macie2 update-findings-filter", "securityhub delete-finding-aggregator",
	"configservice delete-configuration-aggregator", "cloudtrail stop-logging", "cloudtrail update-trail", "logs delete-retention-policy",
	"cloudwatch delete-alarms", "iam delete-role-policy", "events delete-rule", "iam delete-saml-provider", "guardduty delete-detector",
	"account enable-region", "configservice stop-configuration-recorder", "configservice delete-configuration-recorder",
	"configservice delete-delivery-channel", "configservice delete-retention-configuration", "s3control put-public-access-block",
	"emr put-block-public-access-configuration", "ecr put-registry-scanning-configuration", "ssm update-service-setting",
	"iam delete-account-alias",
}

func requireWrote(t *testing.T, f *fakeAWS, call string) {
	t.Helper()
	require.Contains(t, f.joined(), call)
}
