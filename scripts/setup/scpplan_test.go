package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_scpProbes(t *testing.T) {
	t.Parallel()

	staging := stagingNamesOf(t)
	deny := denyNamesOf(t)

	t.Run("試しの要求のすべてが、前提の読み取りを持つ", func(t *testing.T) {
		t.Parallel()

		for _, p := range scpProbes {
			assert.NotNil(t, p.pre, p.sid)
		}
	})

	// classifyProbe は応答の operation と Action を要求のものと比べるので、綴りを誤ると実環境でだけ ❌ になる。入口が使う一覧そのものを
	// 見る。fixture の一覧を見ると、scpProbes から要求が落ちても通る。
	t.Run("要求の文・項目・Action・operation と引数は固定の値である", func(t *testing.T) {
		t.Parallel()

		want := []string{
			"deny-detection-stop/DenyGuardDutyChange/guardduty:UpdateFilter/UpdateFilter: guardduty update-filter --detector-id " + stagingDetectorID + " --filter-name tabp-staging-probe",
			"deny-detection-stop/DenyInspectorChange/inspector2:UpdateFilter/UpdateFilter: inspector2 update-filter --filter-arn " + stagingFilterARN,
			"deny-detection-stop/DenyMacieChange/macie2:UpdateFindingsFilter/UpdateFindingsFilter: macie2 update-findings-filter --id " + stagingFindingsFilterID,
			"deny-detection-stop/DenySecurityHubChange/securityhub:DeleteFindingAggregator/DeleteFindingAggregator: securityhub delete-finding-aggregator --finding-aggregator-arn " + stagingAggregator,
			"deny-detection-stop/DenyConfigAggregatorChange/config:DeleteConfigurationAggregator/DeleteConfigurationAggregator: configservice delete-configuration-aggregator --configuration-aggregator-name tabp-staging-probe",
			"deny-detection-stop/DenyOrganizationTrailStop/cloudtrail:StopLogging/StopLogging: cloudtrail stop-logging --name " + stagingTrailARN,
			"deny-detection-stop/DenyOrganizationTrailChange/cloudtrail:UpdateTrail/UpdateTrail: cloudtrail update-trail --name " + stagingTrailARN + " --include-global-service-events",
			"deny-detection-stop/DenyTrailLogChange/logs:DeleteRetentionPolicy/DeleteRetentionPolicy: logs delete-retention-policy --log-group-name " + stagingDetectionNm,
			"deny-detection-stop/DenyTrailAlarmChange/cloudwatch:DeleteAlarms/DeleteAlarms: cloudwatch delete-alarms --alarm-names " + stagingDetectionNm,
			"deny-detection-stop/DenyTrailRoleChange/iam:DeleteRolePolicy/DeleteRolePolicy: iam delete-role-policy --role-name " + stagingDetectionNm + " --policy-name tabp-staging-probe",
			"deny-detection-stop/DenyTrailRoleChange/iam:DeleteRolePolicy/DeleteRolePolicy: iam delete-role-policy --role-name " + stagingConfigRole + " --policy-name tabp-staging-probe",
			"deny-detection-stop/DenyGuardDutyNotificationChange/cloudwatch:DeleteAlarms/DeleteAlarms: cloudwatch delete-alarms --alarm-names " + stagingNotificationNm,
			"deny-detection-stop/DenyGuardDutyNotificationChange/events:DeleteRule/DeleteRule: events delete-rule --name " + stagingNotification,
			"deny-detection-stop/DenyGuardDutyNotificationChange/events:DeleteRule/DeleteRule: events delete-rule --name " + stagingNotificationNm,
			"protect-governance-roles/DenyBreakGlassRoleChange/iam:Delete*/DeleteRolePolicy: iam delete-role-policy --role-name tabp-break-glass --policy-name tabp-deny-probe",
			"protect-governance-roles/DenyStackSetsExecutionRoleChange/iam:Delete*/DeleteRolePolicy: iam delete-role-policy --role-name stacksets-exec-deny-probe --policy-name tabp-deny-probe",
			"protect-governance-roles/DenyBootstrapReadRoleChange/iam:Delete*/DeleteRolePolicy: iam delete-role-policy --role-name tabp-bootstrap-read --policy-name tabp-deny-probe",
			"protect-governance-roles/DenyIdentityCenterSamlProviderChange/iam:Delete*/DeleteSAMLProvider: iam delete-saml-provider --saml-provider-arn arn:aws:iam::" + stagingAccount + ":saml-provider/AWSSSO_tabp-deny-probe_DO_NOT_DELETE",
			"deny-guardduty-stop/DenyGuardDutyStop/guardduty:DeleteDetector/DeleteDetector: guardduty delete-detector --detector-id " + stagingDetectorID,
			"deny-enable-region/DenyEnableRegion/account:EnableRegion/EnableRegion: account enable-region --region-name " + testRegion,
		}
		for _, w := range denyWrites {
			want = append(want, "deny-baseline-stop: "+w)
		}

		got := make([]string, 0, len(scpProbes))

		for _, p := range scpProbes {
			n := staging
			if p.policy != detectionPolicy {
				n = deny
			}

			if p.policy == baselineStopPolicy {
				got = append(got, "deny-baseline-stop: "+strings.Join(p.args(n), " "))

				continue
			}

			got = append(got, p.policy+"/"+p.sid+"/"+p.declaredItem()+"/"+p.operation+": "+strings.Join(p.args(n), " "))
		}

		assert.Equal(t, want, got)
	})

	// CloudTrail の role への要求だけでは、別の Resource にある Config の role への拒否を確かめられない（O2）。
	t.Run("Config の role の文は、Config の role 名と存在しない inline policy 名で iam:DeleteRolePolicy を打つ", func(t *testing.T) {
		t.Parallel()

		i := slices.IndexFunc(scpProbes, func(p stagingProbe) bool {
			return p.sid == "DenyTrailRoleChange" && slices.Contains(p.args(staging), stagingConfigRole)
		})
		require.GreaterOrEqual(t, i, 0)

		p := scpProbes[i]
		assert.Equal(t, "arn:aws:iam::"+stagingAccount+":role/"+stagingConfigRole, p.resource(staging))
		assert.Contains(t, staging.decl.statements[p.sid].resources, "arn:aws:iam::*:role/"+stagingConfigRole)
	})

	t.Run("試しの要求の操作は、両方の入口の writes とちょうど一致する", func(t *testing.T) {
		t.Parallel()

		got := stagingProbeWrites(nil, scpProbes, deny)
		assert.ElementsMatch(t, scpProbeWrites, got)
		assert.ElementsMatch(t, entries["staging-probe"].writes, got)
		assert.ElementsMatch(t, entries["organization-baseline-deny-probe"].writes, got)
	})
}

func Test_governanceRoleReasons(t *testing.T) {
	t.Parallel()

	t.Run("iam:Delete* のほかの8項目に理由を置き、作成を起こしうる文は Create* に作成の理由を置く", func(t *testing.T) {
		t.Parallel()

		var items []string

		for _, r := range governanceRoleReasons("S", true) {
			assert.Equal(t, governancePolicy, r.policy)
			assert.Equal(t, "S", r.sid)
			items = append(items, r.items...)
		}

		assert.ElementsMatch(t, slices.DeleteFunc(slices.Clone(governanceItems), func(i string) bool { return i == "iam:Delete*" }), items)
		assert.Equal(t, reasonRoleCreate, governanceRoleReasons("S", true)[0].reason)
		assert.Equal(t, reasonRoleChange, governanceRoleReasons("S", false)[0].reason)
	})
}

func Test_configRecorderProbe(t *testing.T) {
	t.Parallel()

	p := configRecorderProbe("config:StopConfigurationRecorder", "StopConfigurationRecorder", "stop-configuration-recorder")
	n := denyNamesOf(t)

	t.Run("存在しない recorder を名指す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{configCLI, "stop-configuration-recorder", "--configuration-recorder-name", denyProbeName}, p.args(n))
		assert.Equal(t, "arn:aws:config:"+testRegion+":"+stagingAccount+":configuration-recorder/"+denyProbeName, p.resource(n))
		assert.Equal(t, baselineStopPolicy, p.policy)
		assert.Equal(t, "DenyBaselineConfigStop", p.sid)
	})

	t.Run("同じ名前の recorder が在れば試さない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"configservice list-configuration-recorders": ok(`{"ConfigurationRecorderSummaries":[{"name":"` + denyProbeName + `"}]}`)})
		skip, err := p.pre(testClient(f), n)
		require.NoError(t, err)
		assert.NotEmpty(t, skip)
	})
}

func Test_identityCenterSamlName(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "AWSSSO_tabp-deny-probe_DO_NOT_DELETE", identityCenterSamlName(denyNamesOf(t)))
}

func Test_identityCenterSamlARN(t *testing.T) {
	t.Parallel()

	n := denyNamesOf(t)
	assert.Equal(t, "arn:aws:iam::"+stagingAccount+":saml-provider/AWSSSO_tabp-deny-probe_DO_NOT_DELETE", identityCenterSamlARN(n))
	assert.True(t, iamGlob("arn:aws:iam::*:saml-provider/AWSSSO_*", identityCenterSamlARN(n), false))
}

func Test_guardDutyDetectorPre(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		resp, skip string
	}{
		"detector が無ければ試す":          {`{"DetectorIds":["other"]}`, ""},
		"空の一覧なら試す":                  {`{"DetectorIds":[]}`, ""},
		"同じ ID の detector が在れば試さない": {`{"DetectorIds":["` + stagingDetectorID + `"]}`, "detector " + stagingDetectorID + " が在る"},
		"一覧の欄が無ければ試さない":             {`{}`, "detector " + stagingDetectorID + " が在る"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			skip, err := guardDutyDetectorPre(testClient(newFakeAWS(t, map[string]awsResult{"guardduty list-detectors": ok(c.resp)})), stagingNames{})
			require.NoError(t, err)
			assert.Equal(t, c.skip, skip)
		})
	}

	t.Run("読み取りの失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"guardduty list-detectors": fail(t, "An error occurred (AccessDeniedException) when calling the ListDetectors operation: x")})
		_, err := guardDutyDetectorPre(testClient(f), stagingNames{})
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_regionEnabledByDefaultPre(t *testing.T) {
	t.Parallel()

	read := "account get-region-opt-status --region-name " + testRegion
	n := stagingNames{region: testRegion}

	for name, c := range map[string]struct {
		resp string
		test bool
	}{
		"既定で有効なら試す":        {`{"RegionOptStatus":"ENABLED_BY_DEFAULT"}`, true},
		"opt-in で有効なら試さない": {`{"RegionOptStatus":"ENABLED"}`, false},
		"無効なら試さない":         {`{"RegionOptStatus":"DISABLED"}`, false},
		"欄が無ければ試さない":       {`{}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			skip, err := regionEnabledByDefaultPre(testClient(newFakeAWS(t, map[string]awsResult{read: ok(c.resp)})), n)
			require.NoError(t, err)
			assert.Equal(t, c.test, skip == "")
		})
	}

	t.Run("読み取りの失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{read: fail(t, "An error occurred (AccessDeniedException) when calling the GetRegionOptStatus operation: x")})
		_, err := regionEnabledByDefaultPre(testClient(f), n)
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_withDeleteItem(t *testing.T) {
	t.Parallel()

	p := withDeleteItem(stagingProbe{action: "iam:DeleteRolePolicy"})
	assert.Equal(t, "iam:Delete*", p.declaredItem())
	assert.Equal(t, "iam:DeleteRolePolicy", p.action)
}

func Test_applyRoleExceptions(t *testing.T) {
	t.Parallel()

	t.Run("env ごとに、両方の文の CI の apply の role の理由を1つずつ作る", func(t *testing.T) {
		t.Parallel()

		got := applyRoleExceptions("dev", "prd")
		require.Len(t, got, 2)

		for i, env := range []string{"dev", "prd"} {
			assert.Equal(t, []string{"DenyBaselineStop", "DenyBaselineConfigStop"}, got[i].sids)
			assert.Equal(t, "ArnNotLike", got[i].operator)
			assert.Equal(t, "arn:aws:iam::*:role/"+projectMark+"-"+env+"-ci-apply", got[i].value)
			assert.Contains(t, got[i].reason, env+" の CI の apply の role")
		}
	})

	t.Run("env が無ければ理由も無い", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, applyRoleExceptions())
	})
}
