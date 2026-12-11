package main

import (
	"bytes"
	"maps"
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

	// fixture だけを見ると、入口が使う scpProbes の要求の欠落や綴りの誤りを見逃す。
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

// probePresKey は、p の stagingPres の key。通知の文は alarm と rule が同じ名前を名指すので、資源の種類を添える。
func probePresKey(p stagingProbe, n stagingNames) string {
	r := p.resource(n)
	name := r[strings.LastIndexAny(r, "/:")+1:]

	if p.sid == "DenyGuardDutyNotificationChange" {
		name += map[bool]string{true: " rule", false: " alarm"}[strings.Contains(r, ":rule/")]
	}

	return presKey(p.sid, name)
}

// 入口が使う一覧の要求の前提を、それぞれ実際に呼ぶ。対象が在るか一覧の欄が欠ければ打たず、読めなければ失敗を返す。
func Test_scpProbes_pre(t *testing.T) {
	t.Parallel()

	n := stagingNamesOf(t)
	pres := stagingPres(t)

	var keys []string

	for _, p := range scpProbes {
		if p.policy != detectionPolicy {
			continue
		}

		key := probePresKey(p, n)
		keys = append(keys, key)
		c, ok := pres[key]
		require.True(t, ok, key)

		t.Run(key+" は、対象が在れば打たない", func(t *testing.T) {
			t.Parallel()

			skip, err := p.pre(testClient(newFakeAWS(t, map[string]awsResult{c.args: c.present})), n)
			require.NoError(t, err)
			assert.Equal(t, c.skip, skip)
		})

		t.Run(key+" は、対象が無ければ打つ", func(t *testing.T) {
			t.Parallel()

			skip, err := p.pre(testClient(newFakeAWS(t, map[string]awsResult{c.args: c.missing})), n)
			require.NoError(t, err)
			assert.Empty(t, skip)
		})

		t.Run(key+" は、対象が在れば、入口の実行でも打たずに ❌ の行を出す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			f := newFakeAWS(t, map[string]awsResult{c.args: c.present})
			require.NoError(t, runSCPProbe(testClient(f, scpProbeWrites...), newReport(&out, "t"), p, n))
			assert.Contains(t, out.String(), "を試していない（"+c.skip+"）")
			assert.Empty(t, f.writes())
		})

		t.Run(key+" は、読み取りが拒まれればその失敗を返す", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{c.args: fail(t, "An error occurred (AccessDenied) when calling the X operation: x")})
			_, err := p.pre(testClient(f), n)
			require.ErrorIs(t, err, errAWSFailed)
		})
	}

	t.Run("前提の表が、deny-detection-stop の要求のすべてを覆う", func(t *testing.T) {
		t.Parallel()
		assert.ElementsMatch(t, slices.Collect(maps.Keys(pres)), keys)
	})

	for name, c := range map[string]struct {
		key, resp string
	}{
		"detector の一覧の欄が欠ければ":           {presKey("DenyGuardDutyChange", "tabp-staging-probe"), `{}`},
		"Inspector の filter の一覧の欄が欠ければ": {presKey("DenyInspectorChange", "tabp-staging-probe"), `{}`},
		"Log Group の一覧の欄が欠ければ":          {presKey("DenyTrailLogChange", stagingDetectionNm), `{}`},
		"alarm の一覧の欄が欠ければ":              {presKey("DenyTrailAlarmChange", stagingDetectionNm), `{}`},
	} {
		t.Run(name+"、無いと確かめられないので打たない", func(t *testing.T) {
			t.Parallel()

			i := slices.IndexFunc(scpProbes, func(p stagingProbe) bool { return p.policy == detectionPolicy && probePresKey(p, n) == c.key })
			require.GreaterOrEqual(t, i, 0)

			skip, err := scpProbes[i].pre(testClient(newFakeAWS(t, map[string]awsResult{pres[c.key].args: ok(c.resp)})), n)
			require.NoError(t, err)
			assert.Equal(t, pres[c.key].skip, skip)
		})
	}
}

// classifyProbe は応答の operation と Action を要求のものと比べる。偽の応答も要求から組むので、ここで独立した期待値と照らす。
func Test_scpProbes_actions(t *testing.T) {
	t.Parallel()

	want := []string{
		"DenyGuardDutyChange guardduty:UpdateFilter guardduty:UpdateFilter UpdateFilter",
		"DenyInspectorChange inspector2:UpdateFilter inspector2:UpdateFilter UpdateFilter",
		"DenyMacieChange macie2:UpdateFindingsFilter macie2:UpdateFindingsFilter UpdateFindingsFilter",
		"DenySecurityHubChange securityhub:DeleteFindingAggregator securityhub:DeleteFindingAggregator DeleteFindingAggregator",
		"DenyConfigAggregatorChange config:DeleteConfigurationAggregator config:DeleteConfigurationAggregator DeleteConfigurationAggregator",
		"DenyOrganizationTrailStop cloudtrail:StopLogging cloudtrail:StopLogging StopLogging",
		"DenyOrganizationTrailChange cloudtrail:UpdateTrail cloudtrail:UpdateTrail UpdateTrail",
		"DenyTrailLogChange logs:DeleteRetentionPolicy logs:DeleteRetentionPolicy DeleteRetentionPolicy",
		"DenyTrailAlarmChange cloudwatch:DeleteAlarms cloudwatch:DeleteAlarms DeleteAlarms",
		"DenyTrailRoleChange iam:DeleteRolePolicy iam:DeleteRolePolicy DeleteRolePolicy",
		"DenyTrailRoleChange iam:DeleteRolePolicy iam:DeleteRolePolicy DeleteRolePolicy",
		"DenyGuardDutyNotificationChange cloudwatch:DeleteAlarms cloudwatch:DeleteAlarms DeleteAlarms",
		"DenyGuardDutyNotificationChange events:DeleteRule events:DeleteRule DeleteRule",
		"DenyGuardDutyNotificationChange events:DeleteRule events:DeleteRule DeleteRule",
		"DenyBreakGlassRoleChange iam:Delete* iam:DeleteRolePolicy DeleteRolePolicy",
		"DenyStackSetsExecutionRoleChange iam:Delete* iam:DeleteRolePolicy DeleteRolePolicy",
		"DenyBootstrapReadRoleChange iam:Delete* iam:DeleteRolePolicy DeleteRolePolicy",
		"DenyIdentityCenterSamlProviderChange iam:Delete* iam:DeleteSAMLProvider DeleteSAMLProvider",
		"DenyGuardDutyStop guardduty:DeleteDetector guardduty:DeleteDetector DeleteDetector",
		"DenyEnableRegion account:EnableRegion account:EnableRegion EnableRegion",
		"DenyBaselineConfigStop config:StopConfigurationRecorder config:StopConfigurationRecorder StopConfigurationRecorder",
		"DenyBaselineConfigStop config:DeleteConfigurationRecorder config:DeleteConfigurationRecorder DeleteConfigurationRecorder",
		"DenyBaselineConfigStop config:DeleteDeliveryChannel config:DeleteDeliveryChannel DeleteDeliveryChannel",
		"DenyBaselineConfigStop config:DeleteRetentionConfiguration config:DeleteRetentionConfiguration DeleteRetentionConfiguration",
		"DenyBaselineStop s3:PutAccountPublicAccessBlock s3:PutAccountPublicAccessBlock PutPublicAccessBlock",
		"DenyBaselineStop elasticmapreduce:PutBlockPublicAccessConfiguration elasticmapreduce:PutBlockPublicAccessConfiguration PutBlockPublicAccessConfiguration",
		"DenyBaselineStop ecr:PutRegistryScanningConfiguration ecr:PutRegistryScanningConfiguration PutRegistryScanningConfiguration",
		"DenyBaselineStop ssm:UpdateServiceSetting ssm:UpdateServiceSetting UpdateServiceSetting",
		"DenyBaselineStop iam:DeleteAccountAlias iam:DeleteAccountAlias DeleteAccountAlias",
	}

	got := make([]string, 0, len(scpProbes))
	for _, p := range scpProbes {
		got = append(got, strings.Join([]string{p.sid, p.declaredItem(), p.action, p.operation}, " "))
	}

	assert.Equal(t, want, got)
}
