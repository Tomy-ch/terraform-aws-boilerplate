package main

import (
	"bytes"
	"maps"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"terraform-aws-boilerplate/scripts/lib/xerrors"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_main(t *testing.T) {
	t.Skip("main は os の標準入出力と終了を execute へ渡すだけで、プロセスを終えるので単体では呼べない")
}

// testDeps は、fixture の Terraform を -usecase uc の下に持ち、読んだパスを read に覚える deps。
func testDeps(f *fakeAWS, input string, read *[]string) deps {
	files := readFiles(fixtureFiles(usecaseMainTF, ouMainTF, accountsTF))

	return deps{
		aws:    f.fn(),
		getenv: profileEnv,
		readFile: func(name string) ([]byte, error) {
			if read != nil {
				*read = append(*read, name)
			}

			return files(name)
		},
		stdin:  strings.NewReader(input),
		isTTY:  true,
		hidden: hiddenLines(testPassword, testPassword, testPassword, testPassword),
		now:    func() time.Time { return testNow },
		sleep:  func(time.Duration) {},
	}
}

func Test_entries(t *testing.T) {
	t.Parallel()

	t.Run("入口ごとの書き込みの操作は、この一覧に閉じている", func(t *testing.T) {
		t.Parallel()

		want := map[string][]string{
			"member-emails":                           {"ssm put-parameter"},
			"member-emails-check":                     nil,
			"member-email-update":                     {"organizations enable-aws-service-access", "account start-primary-email-update", "account accept-primary-email-update", "ssm put-parameter"},
			"account-quota-check":                     nil,
			"member-accounts-check":                   nil,
			"stacksets-access":                        {"cloudformation activate-organizations-access"},
			"stacksets-access-check":                  nil,
			"stack-instances-check":                   nil,
			"service-access":                          {"organizations enable-aws-service-access"},
			"service-access-check":                    nil,
			"ram-sharing":                             {"ram enable-sharing-with-aws-organization"},
			"ram-sharing-check":                       nil,
			"delegated-admin-check":                   nil,
			"inspector-preflight-check":               nil,
			"inspector-status":                        nil,
			"inspector-member-status":                 nil,
			"inspector-check":                         nil,
			"guardduty-check":                         nil,
			"guardduty-member-check":                  nil,
			"organization-check":                      nil,
			"identity-center-check":                   nil,
			"identity-center-user-check":              nil,
			"identity-center-principals":              {"ssm put-parameter"},
			"break-glass-login":                       {"iam create-login-profile"},
			"break-glass-check":                       nil,
			"break-glass-usage-check":                 nil,
			"bootstrap-contacts":                      {"account put-contact-information", "account put-alternate-contact"},
			"bootstrap-anomaly-tag":                   {"ce tag-resource"},
			"bootstrap-env-secrets":                   {"gh secret set"},
			"member-env-secrets":                      {"gh secret set"},
			"ops-chatbot-role-check":                  nil,
			"ops-workspace-check":                     nil,
			"ops-subscriptions-check":                 nil,
			"ops-resubscribe":                         {"chatbot update-slack-channel-configuration"},
			"audit-vault-check":                       nil,
			"audit-describe-key-check":                nil,
			"audit-writer-check":                      nil,
			"audit-config-replication-retry":          {"s3control create-job"},
			"audit-config-replication-retry-check":    nil,
			"audit-guardduty-replication-retry":       {"s3control create-job"},
			"audit-guardduty-replication-retry-check": nil,
			"staging-placement-check":                 nil,
			"staging-probe":                           scpWritesWant,
			"organization-baseline-deny-probe":        scpWritesWant,
			"account-baseline-preflight-check":        nil,
			"finops-preflight-check":                  nil,
			"account-baseline-security-contact":       {"ssm put-parameter"},
			"dns-delegation-values":                   nil,
			"dns-signing-check":                       nil,
			"dns-ksk-activate":                        {"route53 activate-key-signing-key"},
			"dns-registrar-ns":                        {"route53domains update-domain-nameservers"},
			"dns-registrar-ds":                        {"route53domains associate-delegation-signer-to-domain"},
			"ec2-report":                              {"ec2 start-declarative-policies-report"},
			"ec2-report-check":                        nil,
			"ec2-report-cancel":                       {"ec2 cancel-declarative-policies-report"},
			"ec2-impact":                              nil,
			"ec2-defaults-check":                      nil,
			"output-read-check":                       nil,
			"sectool-notification-check":              nil,
			"sectool-aggregator-check":                nil,
			"sectool-sample-findings":                 {"guardduty create-sample-findings"},
			"sectool-dlq-read":                        {"sqs receive-message"},
			"sectool-alarm-notify":                    {"cloudwatch set-alarm-state"},
			"sectool-export-check":                    nil,
			"sectool-macie-check":                     nil,
			"sectool-access-analyzer-check":           nil,
			"sectool-macie-members":                   {"macie2 create-member"},
			"sectool-retired-regions-check":           nil,
			"sectool-retired-regions-disable":         {"guardduty delete-detector", "securityhub disable-security-hub"},
		}
		require.Equal(t, slices.Sorted(maps.Keys(want)), slices.Sorted(maps.Keys(entries)))

		for name, w := range want {
			assert.Equal(t, w, entries[name].writes, name)
		}
	})

	t.Run("-check の入口は書き込みの操作を持たない", func(t *testing.T) {
		t.Parallel()

		var checks int

		for name, e := range entries {
			if strings.HasSuffix(name, "-check") {
				checks++

				assert.Empty(t, e.writes, name)
			}
		}

		assert.Equal(t, 38, checks)
	})

	t.Run("入口ごとの名指しの読み取りは、この一覧に閉じている", func(t *testing.T) {
		t.Parallel()

		want := map[string][]string{
			"inspector-status": {"inspector2 batch-get-account-status"},
			"inspector-check":  {"inspector2 batch-get-account-status"},
		}

		for name, e := range entries {
			assert.Equal(t, want[name], e.namedReads, name)
		}

		for name := range want {
			assert.Contains(t, entries, name)
		}
	})

	t.Run("名指しの読み取りは、動詞の形の読み取りでも、その入口の書き込みでもない", func(t *testing.T) {
		t.Parallel()

		for name, e := range entries {
			for _, n := range e.namedReads {
				assert.Len(t, strings.Fields(n), 2, name+": "+n)
				assert.False(t, isRead(nil, strings.Fields(n)), name+": "+n)
				assert.NotContains(t, e.writes, n, name)
			}
		}
	})

	runs := map[string]struct {
		args  []string
		world func(t *testing.T) *fakeAWS
		input string
		want  string
	}{
		"member-emails": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			f := emailsWorld(t, "", desiredValue)
			maps.Copy(f.responses, managementWorld("111111111111", "111111111111"))

			return f
		}, "la@x.y\nsec@x.y\ntabp\n", putParam(desiredValue)},
		"member-emails-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return emailsWorld(t, desiredValue, desiredValue)
		}, "", "ssm get-parameter --name " + paramName},
		"member-email-update": {[]string{"-usecase", testUsecase, "-env", "security"}, func(t *testing.T) *fakeAWS {
			f := updateWorld(t, "sec@x.y", "new@x.y", true)
			maps.Copy(f.responses, managementWorld("111111111111", "111111111111"))

			return f
		}, "new@x.y\ntabp\nABC123\n", acceptUpdate},
		"account-quota-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return quotaWorld(t, quotaList, `{"Quota":{"Value":3}}`)
		}, "", getQuotaValue},
		"member-accounts-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return memberAccountsWorld(t, securityAccount+","+logArchive, allAccountsJSON)
		}, "", underSecurityKey},
		"stacksets-access": {nil, func(t *testing.T) *fakeAWS {
			f := stackSetsWorld(t, "DISABLED", "ENABLED", false, true)
			maps.Copy(f.responses, managementWorld("111111111111", "111111111111"))

			return f
		}, "tabp\n", activate},
		"stacksets-access-check": {nil, func(t *testing.T) *fakeAWS {
			return stackSetsWorld(t, "ENABLED", "", true, true)
		}, "", getRole},
		"stack-instances-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return stackInstancesWorld(t, `{"StackSetName":"tabp-break-glass"}`, instance("222222222222", "CURRENT")+","+instance("333333333333", "CURRENT"))
		}, "", breakGlassInstances},
		"service-access": {nil, func(t *testing.T) *fakeAWS {
			f := serviceWorld(t, principals(), principals(serviceAccessPrincipals...))
			maps.Copy(f.responses, managementWorld("111111111111", "111111111111"))

			return f
		}, "tabp\n", enablePrincipal("config.amazonaws.com")},
		"service-access-check": {nil, func(t *testing.T) *fakeAWS {
			return serviceWorld(t, principals(serviceAccessPrincipals...), "")
		}, "", "organizations list-aws-service-access-for-organization"},
		"ram-sharing": {nil, func(t *testing.T) *fakeAWS {
			f := ramWorld(t, principals(), principals(ramPrincipal), false, true)
			maps.Copy(f.responses, managementWorld("111111111111", "111111111111"))

			return f
		}, "tabp\n", enableRAM},
		"ram-sharing-check": {nil, func(t *testing.T) *fakeAWS {
			return ramWorld(t, principals(ramPrincipal), "", true, true)
		}, "", getRAMRole},
		"delegated-admin-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return delegatedWorld(t, `{"Id":"222222222222","Name":"tabp-security","State":"ACTIVE"}`,
				map[string]string{"cloudtrail.amazonaws.com": `{"Id":"222222222222"}`, "config.amazonaws.com": `{"Id":"222222222222"}`})
		}, "", "organizations list-delegated-administrators --service-principal config.amazonaws.com"},
		"inspector-preflight-check": {[]string{"-usecase", testUsecase}, inspectorWorld, "", inspectorListAdmins},
		"inspector-status":          {[]string{"-usecase", testUsecase, "-org-profile", icOrgProfile}, icWorld, "", icStatusCall},
		"inspector-check":           {[]string{"-usecase", testUsecase, "-org-profile", icOrgProfile}, icWorld, "", icStatusCall},
		"inspector-member-status":   {[]string{"-usecase", testUsecase, "-env", "sandbox"}, imsWorld, "", imsScanConfig},
		"guardduty-check":           {[]string{"-usecase", testUsecase}, gdWorld, "", gdEffective("333333333333")},
		"guardduty-member-check":    {[]string{"-usecase", testUsecase, "-env", "sandbox"}, gdmWorld, "", gdmGetDetector},
		"organization-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return orgWorld(t, nil)
		}, "", topOUsCall},
		"identity-center-check": {nil, func(t *testing.T) *fakeAWS {
			return orgWorld(t, map[string]awsResult{listSSO: ok(ssoJSON)})
		}, "", listSSO},
		"identity-center-user-check": {[]string{"-usecase", testUsecase, "-user", "alice"}, func(t *testing.T) *fakeAWS {
			return idcUserWorld(t, ok(`{"UserId":"u-1"}`), `{"UserName":"alice"}`)
		}, "", getUserID},
		"identity-center-principals": {[]string{"-users", "owner=alice", "-groups", "operators=ops"}, func(t *testing.T) *fakeAWS {
			f := principalsWorld(t, "", wantPrincipals)
			maps.Copy(f.responses, managementWorld("111111111111", "111111111111"))

			return f
		}, "tabp\n", putPrincipalsCall(wantPrincipals)},
		"break-glass-login": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return loginWorld(t, map[string]bool{bg1: true})
		}, "tabp\n", createLogin},
		"break-glass-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return bgWorld(t, bothLogin(), bothMFA())
		}, "", passwordPol},
		"break-glass-usage-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return usageWorld(t, daysAgo(1), daysAgo(1), daysAgo(1))
		}, "", "iam get-role --role-name tabp-break-glass"},
		"bootstrap-contacts": {nil, contactsWorld, contactInput + alternateInput + "tabp\n", putContact},
		"bootstrap-anomaly-tag": {nil, func(t *testing.T) *fakeAWS {
			return anomalyWorld(t, map[string]bool{monitorARN: true})
		}, "tabp\n", tagResource(subARN)},
		"bootstrap-env-secrets": {[]string{"-environments", "admin-plan", "-repo", testRepo}, callerWorld, "tabp\n", "sts get-caller-identity"},
		"member-env-secrets": {[]string{"-environments", "security-plan", "-repo", testRepo}, func(t *testing.T) *fakeAWS {
			m := managementWorld("111111111111", "111111111111")
			m[listAccountsCall] = ok(`{"Accounts":[{"Id":"111111111111","Name":"tabp-security","State":"ACTIVE"}]}`)

			return newFakeAWS(t, m)
		}, "tabp\n", listAccountsCall},
		"audit-vault-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, vaultResponses(t))
		}, "", describeDeliv},
		"audit-writer-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, writerResponses(t))
		}, "", getRetention},
		"audit-describe-key-check": {nil, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, describeKeyResponses(t))
		}, "", describeKeyARN},
		"audit-config-replication-retry": {nil, retryWorld, "tabp\n", createJob},
		"audit-config-replication-retry-check": {nil, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, map[string]awsResult{
				callerIdentity: callerOf(auditLA),
				listJobs:       jobsOf(t, retryJob("j", auditRetryDescription, "Complete", "2026-11-20T00:00:00+00:00", 1, 0)),
			})
		}, "", listJobs},
		"audit-guardduty-replication-retry": {nil, gdRetryWorld, "tabp\n", gdRetry(createJob)},
		"audit-guardduty-replication-retry-check": {nil, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, map[string]awsResult{
				callerIdentity: callerOf(auditLA),
				listJobs:       jobsOf(t, retryJob("j", guarddutyLanding.retryDescription(gdRetry(auditLanding)), "Complete", "2026-11-20T00:00:00+00:00", 1, 0)),
			})
		}, "", listJobs},
		"staging-placement-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		}, "", "organizations list-parents --child-id " + stagingAccount},
		"staging-probe": {[]string{"-usecase", testUsecase, "-org-profile", "org"}, func(t *testing.T) *fakeAWS {
			return stagingRunWorld(t, scpDenied(t))
		}, "tabp\n", "guardduty update-filter --detector-id " + stagingDetectorID + " --filter-name tabp-staging-probe"},
		"organization-baseline-deny-probe": {[]string{"-usecase", denyOrgDir, "-org-profile", "org"}, func(t *testing.T) *fakeAWS {
			return denyRunWorld(t, scpDenied(t))
		}, "tabp\n", "iam delete-account-alias --account-alias " + denyProbeName},
		"ops-chatbot-role-check": {[]string{"-env", "dev"}, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, map[string]awsResult{getChatRole: ok(`{"Role":{"RoleName":"AWSServiceRoleForAWSChatbot"}}`)})
		}, "", getChatRole},
		"ops-workspace-check": {[]string{"-usecase", testUsecase, "-env", "dev"}, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, map[string]awsResult{"chatbot describe-slack-workspaces": ok(`{"SlackWorkspaces":[{"SlackTeamId":"T1","SlackTeamName":"w","State":"ENABLED"}]}`)})
		}, "", "chatbot describe-slack-workspaces"},
		"ops-subscriptions-check": {[]string{"-usecase", testUsecase, "-env", "dev"}, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, map[string]awsResult{listSubs: subsJSON(chatbotSub(opsTopicARN), chatbotSub(opsUSTopicARN))})
		}, "", listSubs},
		"ops-resubscribe": {[]string{"-usecase", testUsecase, "-env", "dev"}, func(t *testing.T) *fakeAWS {
			f := resubscribeWorld(t, subsJSON(chatbotSub(opsUSTopicARN)))
			maps.Copy(f.responses, callerResult("111111111111", roleCaller))

			return f
		}, "tabp\n", updateCall(opsUSTopicARN)},
		"account-baseline-preflight-check": {[]string{"-usecase", testUsecase, "-env", "dev"}, func(t *testing.T) *fakeAWS {
			return preflightWorld(t, nil)
		}, "", describeChannel},
		"finops-preflight-check": {[]string{"-usecase", testUsecase, "-env", "dev"}, func(t *testing.T) *fakeAWS {
			return finopsWorld(t, nil)
		}, "", getBudgets},
		"account-baseline-security-contact": {[]string{"-usecase", testUsecase, "-env", "dev"}, func(t *testing.T) *fakeAWS {
			f := contactWorld(t, fail(t, "An error occurred (ParameterNotFound)"), contactParamResponse(t, "String", securityContactJSON(t, desiredContact())))
			maps.Copy(f.responses, callerResult("111111111111", roleCaller))

			return f
		}, "tabp\n", putContactParam},
		"dns-delegation-values": {[]string{"-usecase", testUsecase, "-env", "dev", "-zone", devZone}, func(t *testing.T) *fakeAWS {
			return zoneWorld(t, devZone, serveSigning, testKSK(kskActive))
		}, "", getZoneNS},
		"dns-signing-check": {[]string{"-usecase", testUsecase, "-env", "dev", "-zone", devZone}, func(t *testing.T) *fakeAWS {
			return zoneWorld(t, devZone, serveSigning, testKSK(kskActive))
		}, "", describeKey},
		"dns-ksk-activate": {[]string{"-usecase", testUsecase, "-env", "dev", "-zone", devZone}, func(t *testing.T) *fakeAWS {
			f := activateWorld(t, testKSK(kskActionNeeded))
			maps.Copy(f.responses, callerResult("111111111111", roleCaller))

			return f
		}, "tabp\n", activateWrite},
		"dns-registrar-ns": {[]string{"-usecase", testUsecase, "-env", "prd", "-zone", apexZone}, func(t *testing.T) *fakeAWS {
			f := registrarWorld(t, oldNS)
			maps.Copy(f.responses, callerResult("111111111111", roleCaller))

			return f
		}, "tabp\n", nsWrite(zoneNS...)},
		"dns-registrar-ds": {[]string{"-usecase", testUsecase, "-env", "prd", "-zone", apexZone}, func(t *testing.T) *fakeAWS {
			f := registrarWorld(t, zoneNS)
			maps.Copy(f.responses, callerResult("111111111111", roleCaller))

			return f
		}, "tabp\n", dsWrite()},
		"ec2-report": {[]string{"-usecase", testUsecase, "-env", "security"}, func(t *testing.T) *fakeAWS {
			f := ec2World(t)
			f.responses[ec2StartWrite] = ok(`{"ReportId":"` + ec2ReportID + `"}`)

			return f
		}, "tabp\n", ec2StartWrite},
		"ec2-report-check": {[]string{"-usecase", testUsecase, "-env", "security", "-report-id", ec2ReportID}, ec2World, "", ec2SummaryCall},
		"ec2-report-cancel": {nil, func(t *testing.T) *fakeAWS {
			f := ec2World(t)
			f.responses[ec2DescribeAll] = ec2Reports(ec2ReportJSON("running", ec2Bucket, ec2Member))
			f.responses[ec2CancelWrite] = ok(`{}`)
			f.onWrite(ec2CancelWrite, map[string]awsResult{ec2DescribeOne: ec2Reports(ec2ReportJSON("cancelled", ec2Bucket, ec2Member))})

			return f
		}, "tabp\n", ec2CancelWrite},
		"ec2-impact": {[]string{"-usecase", testUsecase, "-env", "security", "-org-profile", ec2OrgProfile}, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, ec2ImpactCleanWorld())
		}, "", "account get-account-information"},
		"ec2-defaults-check": {[]string{"-usecase", testUsecase, "-env", "security", "-org-profile", ec2OrgProfile}, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, ec2DefaultsFlatWorld())
		}, "", "ec2 get-instance-metadata-defaults"},
		"output-read-check": {[]string{"-usecase", testUsecase, "-env", "dev", "-deny-profiles", orReadOnly}, func(t *testing.T) *fakeAWS {
			return orWorld(t, nil)
		}, "", orGet(orState, orStateKey)},
		"sectool-notification-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, okFindingResponses())
		}, "", describeFindingRule},
		"sectool-aggregator-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return newFakeAWS(t, okAggregatorResponses())
		}, "", describeAggregators},
		"sectool-sample-findings": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			f := newFakeAWS(t, map[string]awsResult{getAccountInfo: ok(okSecurityInfo), listDetectors: ok(`{"DetectorIds":["d1"]}`), createSample: ok(`{}`)})
			maps.Copy(f.responses, callerResult("111111111111", roleCaller))

			return f
		}, "tabp\n", createSample},
		"sectool-alarm-notify": {[]string{"-usecase", testUsecase, "-kind", ""}, func(t *testing.T) *fakeAWS {
			f := newFakeAWS(t, map[string]awsResult{getAccountInfo: ok(okSecurityInfo), setUsageAlarm: ok("")})
			f.seq = map[string][]awsResult{describeUsage: {usageState("OK", usageBefore), usageState("OK", usageBefore), usageState("OK", usageAfter)}}
			maps.Copy(f.responses, callerResult("111111111111", roleCaller))

			return f
		}, "tabp\n", setUsageAlarm},
		"sectool-dlq-read": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			f := newFakeAWS(t, map[string]awsResult{
				getAccountInfo: ok(okSecurityInfo), getFindingQueueURL: ok(`{"QueueUrl":"` + findingURL + `"}`),
				getFindingQueueAttr: ok(okFindingAttrs), receiveDLQ: ok(`{"Messages":[]}`),
			})
			maps.Copy(f.responses, callerResult("111111111111", roleCaller))

			return f
		}, "tabp\n", receiveDLQ},
		"sectool-export-check":          {[]string{"-usecase", testUsecase}, exportWorld, "", describeDestination},
		"sectool-macie-check":           {[]string{"-usecase", testUsecase}, macieWorld, "", getAutomatedDiscovery},
		"sectool-access-analyzer-check": {[]string{"-usecase", testUsecase}, analyzerWorld, "", listOrgAnalyzers},
		"sectool-macie-members":         {[]string{"-usecase", testUsecase, "-org-profile", icOrgProfile}, macieMembersRunWorld, "tabp\n", macieCreateMember},
		"sectool-retired-regions-check": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			f := retiredWorld(t, `{}`, nil)
			f.responses[listRetiredDetectors] = ok(`{"DetectorIds":[]}`)

			return f
		}, "", describeRetiredHub},
		"sectool-retired-regions-disable": {[]string{"-usecase", testUsecase}, func(t *testing.T) *fakeAWS {
			return retiredWorld(t, `{}`, nil)
		}, "tabp\n", deleteRetiredDet},
	}

	runFiles := map[string]map[string]string{
		"ops-workspace-check": opsFiles(), "ops-subscriptions-check": opsFiles(), "ops-resubscribe": opsFiles(),
		"dns-delegation-values": dnsFiles(), "dns-signing-check": dnsFiles(), "dns-ksk-activate": dnsFiles(),
		"dns-registrar-ns": dnsFiles(), "dns-registrar-ds": dnsFiles(),
		"audit-vault-check":                auditFiles(auditRootTF, auditPolicyTF),
		"audit-writer-check":               auditFiles(auditRootTF, auditPolicyTF),
		"account-baseline-preflight-check": abFiles(), "account-baseline-security-contact": abFiles(),
		"organization-baseline-deny-probe": denyFiles(t, denyPoliciesTF(t)),
		"finops-preflight-check":           opsFiles(),
		"staging-placement-check":          stagingFiles(stagingPoliciesTF), "staging-probe": stagingFiles(detectionStagedTF(t)),
		"ec2-report": ec2Files(), "ec2-report-check": ec2Files(), "ec2-impact": ec2Files(), "ec2-defaults-check": ec2Files(),
		"output-read-check":         orFiles(),
		"inspector-preflight-check": inspectorFiles(),
		"inspector-status":          icFiles(), "inspector-check": icFiles(), "inspector-member-status": icFiles(),
		"guardduty-check": gdFiles(), "guardduty-member-check": gdFiles(),
		"sectool-notification-check": sectoolFiles(), "sectool-sample-findings": sectoolFiles(), "sectool-dlq-read": sectoolFiles(),
		"sectool-alarm-notify":          usageFiles(usageAlarmTF),
		"sectool-aggregator-check":      aggFiles(),
		"sectool-export-check":          exportFiles(),
		"sectool-macie-check":           macieFiles(),
		"sectool-access-analyzer-check": analyzerFiles(),
		"sectool-macie-members":         macieFiles(),
		"sectool-retired-regions-check": retiredFiles(), "sectool-retired-regions-disable": retiredFiles(),
	}

	runPlans := map[string]scpPlan{"staging-probe": testStagingPlan(), "organization-baseline-deny-probe": testDenyPlan()}

	runHidden := map[string]func() ([]byte, error){
		"account-baseline-security-contact": contactHidden(contactValues()...),
	}

	// ec2-report-check は書き込まないが、資格情報が report の role のセッションであることを前提にする。staging-probe は、試しの
	// 要求の前に、sandbox の break-glass の role のセッションであることを読む。inspector-preflight-check と guardduty- の入口は、
	// リージョンの集合を引く partition を資格情報から読む。
	readsCaller := map[string]bool{
		"inspector-preflight-check": true, "inspector-member-status": true, "guardduty-check": true, "guardduty-member-check": true,
		"account-baseline-preflight-check": true, "finops-preflight-check": true, "output-read-check": true, "ec2-report-check": true, "staging-probe": true, "organization-baseline-deny-probe": true,
		"sectool-aggregator-check": true, "member-accounts-check": true, "sectool-macie-check": true,
	}

	t.Run("run の表が entries のすべての入口を覆う", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, slices.Sorted(maps.Keys(entries)), slices.Sorted(maps.Keys(runs)))
	})

	for name, tc := range runs {
		t.Run(name+" を run から起動すると、その入口に固有の操作を起動して完了する", func(t *testing.T) {
			t.Parallel()

			f := tc.world(t)
			args := append([]string{name, "-project", testProject, "-region", testRegion}, tc.args...)
			d := testDeps(f, tc.input, nil)
			if files, found := runFiles[name]; found {
				d.readFile = readFiles(files)
			}

			if plan, found := runPlans[name]; found {
				d.plan = &plan
			}

			if hidden, found := runHidden[name]; found {
				d.hidden = hidden
			}

			g := ghWorld(t)
			d.gh = g.fn()
			require.NoError(t, run(args, &bytes.Buffer{}, d))

			switch name {
			case "bootstrap-env-secrets":
				assert.Equal(t, []string{listPlan, setPlan, listPlan}, g.calls)
				assert.Equal(t, "111111111111", g.stdins[1])
			case "member-env-secrets":
				assert.Equal(t, []string{listSecurity, setSecurity, listSecurity}, g.calls)
				assert.Equal(t, "111111111111", g.stdins[1])
			default:
				assert.Empty(t, g.calls)
			}
			assert.Contains(t, append(f.joined(), f.writes()...), tc.want)

			switch {
			case name == "ec2-impact" || name == "ec2-defaults-check":
				// 組織の ID を report の role の profile で引いてから、資格情報のアカウントを読む。
				assert.Equal(t, []string{"organizations list-accounts --profile " + ec2OrgProfile, "sts get-caller-identity"}, f.joined()[:2])
			case name == "inspector-status" || name == "inspector-check":
				assert.Equal(t, []string{"organizations list-accounts --profile " + icOrgProfile, "organizations describe-organization --profile " + icOrgProfile,
					"sts get-caller-identity"}, f.joined()[:3])
			case len(entries[name].writes) > 0:
				assert.Equal(t, "sts get-caller-identity", f.joined()[0])
			case strings.HasPrefix(name, "audit-") || readsCaller[name]:
				// 保管庫と鍵の名前、Config の配信先の ARN は資格情報のアカウントと partition から組むので、書き込みの前提とは別に読む。
				assert.Equal(t, "sts get-caller-identity", f.joined()[0])
			default:
				assert.NotContains(t, f.joined(), "sts get-caller-identity")
			}
		})
	}
}

func Test_execute(t *testing.T) {
	t.Parallel()

	t.Run("出力とエラーの行の12桁の数字を伏せる", func(t *testing.T) {
		t.Parallel()

		f := memberAccountsWorld(t, securityAccount, allAccountsJSON)
		f.responses[underSecurityKey] = fail(t, "An error occurred (AccessDenied): 222222222222 is not authorized")

		var out bytes.Buffer

		code := execute([]string{"member-accounts-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase}, &out, testDeps(f, "", nil))
		assert.Equal(t, 2, code)
		assert.NotContains(t, out.String(), "222222222222")
		assert.Contains(t, out.String(), "<account> is not authorized")
	})

	t.Run("-ids なら伏せない", func(t *testing.T) {
		t.Parallel()

		f := memberAccountsWorld(t, securityAccount+","+logArchive, allAccountsJSON)

		var out bytes.Buffer

		code := execute([]string{"member-accounts-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-ids"}, &out, testDeps(f, "", nil))
		assert.Equal(t, 0, code)
		assert.Contains(t, out.String(), "security の ID: 222222222222")
	})

	t.Run("確認の NG は 1 で、最後の行にエラーを出す", func(t *testing.T) {
		t.Parallel()

		f := memberAccountsWorld(t, securityAccount, allAccountsJSON)

		var out bytes.Buffer

		code := execute([]string{"member-accounts-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase}, &out, testDeps(f, "", nil))
		assert.Equal(t, 1, code)
		assert.True(t, strings.HasSuffix(out.String(), "❌ "+errNG.Error()+"\n"))
	})

	digitsArgs := []string{"dns-delegation-values", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-env", "dev", "-zone", devZone}
	digitsWorld := func(t *testing.T) deps {
		t.Helper()

		ksk := testKSK(kskActive)
		ksk.DSRecord = digitsDS

		d := testDeps(zoneWorld(t, devZone, serveSigning, ksk), "", nil)
		d.readFile = readFiles(dnsFiles())

		return d
	}

	t.Run("DS に12桁続く数字が在れば、-ids でなければ 1 で、伏せて壊した DS を出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		assert.Equal(t, 1, execute(digitsArgs, &out, digitsWorld(t)))
		assert.NotContains(t, out.String(), "ds_record")
		assert.NotContains(t, out.String(), "<account>")
		assert.Contains(t, out.String(), "IDS=1")
	})

	t.Run("DS に12桁続く数字が在っても、-ids なら DS をそのまま出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		assert.Equal(t, 0, execute(append(slices.Clone(digitsArgs), "-ids"), &out, digitsWorld(t)))
		assert.Contains(t, out.String(), `  ds_record    = "`+digitsDS+`"`+"\n")
	})

	t.Run("引数の誤りは 2 で、-ids を付けても伏せる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		assert.Equal(t, 2, execute([]string{"123456789012", "-ids"}, &out, testDeps(newFakeAWS(t, nil), "", nil)))
		assert.Contains(t, out.String(), "入口 <account> はありません")
		assert.NotContains(t, out.String(), "123456789012")
	})
}

func Test_isTerminal(t *testing.T) {
	t.Parallel()

	t.Run("pipe は端末でない", func(t *testing.T) {
		t.Parallel()

		r, w, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
		assert.False(t, isTerminal(r))
	})

	t.Run("/dev/null は文字デバイスでも端末でない", func(t *testing.T) {
		t.Parallel()

		f, err := os.Open(os.DevNull)
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		assert.False(t, isTerminal(f))
	})

	t.Run("通常のファイルは端末でない", func(t *testing.T) {
		t.Parallel()

		f, err := os.CreateTemp(t.TempDir(), "x")
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		assert.False(t, isTerminal(f))
	})

	t.Run("閉じたファイルは端末でない", func(t *testing.T) {
		t.Parallel()

		f, err := os.CreateTemp(t.TempDir(), "x")
		require.NoError(t, err)
		require.NoError(t, f.Close())
		assert.False(t, isTerminal(f))
	})
}

func Test_exitCode(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		err  error
		want int
	}{
		"nil は 0":           {nil, 0},
		"確認の NG は 1":        {xerrors.Wrap(errNG, "x"), 1},
		"前提が崩れていれば 1":       {xerrors.Wrap(errPrecondition, "x"), 1},
		"確認の入力の不一致は 2":      {errNotConfirmed, 2},
		"aws の失敗は 2":        {errAWSFailed, 2},
		"使われているメールは 1":      {xerrors.Wrap(errEmailInUse, "x"), 1},
		"在るアカウントのメールの変更は 1": {xerrors.Wrap(errEmailChangeNeedsUpdate, "x"), 1},
		"同じ名前のアカウントは 1":     {xerrors.Wrap(errAccountName, "x"), 1},
		"OU が決まらなければ 1":     {xerrors.Wrap(errOUNotFound, "x"), 1},
		"Root が決まらなければ 1":   {errNoRoot, 1},
		"メールの形の誤りは 2":       {errEmailShape, 2},
		"メールの重複は 2":         {errEmailDuplicate, 2},
		"確認コードの形の誤りは 2":     {errOTPShape, 2},
		"読めない応答は 2":         {errAWSResponse, 2},
		"パスワードの不一致は 2":      {errPasswordMismatch, 2},
		"伏せて読めなければ 2":       {errNoHidden, 2},
		"中断は 2":             {errInterrupted, 2},
		"宣言を解釈できなければ 2":     {errDeclShape, 2},
		"試す文が無ければ 2":        {errNothingStaged, 2},
		"宣言に無い env は 2":     {xerrors.Wrap(errEnvName, "x"), 2},
		"宣言の形でない zone は 2":  {xerrors.Wrap(errZoneName, "x"), 2},
		"その env で行わない入口は 2": {xerrors.Wrap(errEnvNotApplicable, "x"), 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, exitCode(tc.err))
		})
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func Test_maskWriter_Write(t *testing.T) {
	t.Parallel()

	t.Run("12桁の数字を伏せ、受けた長さを返す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		n, err := (&maskWriter{w: &out, mask: true}).Write([]byte("id 123456789012 x"))
		require.NoError(t, err)
		assert.Equal(t, 17, n)
		assert.Equal(t, "id <account> x", out.String())
	})

	t.Run("11桁は伏せず、13桁は先頭の12桁を伏せる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		_, err := (&maskWriter{w: &out, mask: true}).Write([]byte("12345678901 1234567890123"))
		require.NoError(t, err)
		assert.Equal(t, "12345678901 <account>3", out.String())
	})

	t.Run("mask が偽ならそのまま書く", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		_, err := (&maskWriter{w: &out}).Write([]byte("123456789012"))
		require.NoError(t, err)
		assert.Equal(t, "123456789012", out.String())
	})

	t.Run("書けなければエラー", func(t *testing.T) {
		t.Parallel()

		_, err := (&maskWriter{w: failingWriter{}, mask: true}).Write([]byte("x"))
		require.ErrorIs(t, err, os.ErrClosed)
	})
}

func Test_parseArgs(t *testing.T) {
	t.Parallel()

	t.Run("入口と旗を読む", func(t *testing.T) {
		t.Parallel()

		o, e, err := parseArgs([]string{"member-email-update", "-project", "p", "-region", "r", "-usecase", "u", "-env", "security"})
		require.NoError(t, err)
		assert.Equal(t, options{entry: "member-email-update", project: "p", region: "r", usecase: "u", env: "security"}, o)
		assert.True(t, e.needsEnv)
	})

	t.Run("member-accounts-check は -ids を受ける", func(t *testing.T) {
		t.Parallel()

		o, _, err := parseArgs([]string{"member-accounts-check", "-project", "p", "-region", "r", "-usecase", "u", "-ids"})
		require.NoError(t, err)
		assert.True(t, o.showIDs)
	})

	t.Run("dns-delegation-values は -ids を受ける", func(t *testing.T) {
		t.Parallel()

		o, _, err := parseArgs([]string{"dns-delegation-values", "-project", "p", "-region", "r", "-usecase", "u", "-env", "dev", "-zone", "dev.example.com", "-ids"})
		require.NoError(t, err)
		assert.True(t, o.showIDs)
	})

	t.Run("identity-center-principals は -users と -groups を受け、-groups は省ける", func(t *testing.T) {
		t.Parallel()

		o, e, err := parseArgs([]string{"identity-center-principals", "-project", "p", "-region", "r", "-users", "owner=a", "-groups", "ops=g"})
		require.NoError(t, err)
		assert.Equal(t, "owner=a", o.users)
		assert.Equal(t, "ops=g", o.groups)
		assert.True(t, e.needsPrincipals)

		o, _, err = parseArgs([]string{"identity-center-principals", "-project", "p", "-region", "r", "-users", "owner=a", "-groups", ""})
		require.NoError(t, err)
		assert.Empty(t, o.groups)
	})

	bad := map[string]struct {
		args []string
		msg  string
	}{
		"引数が無い":       {[]string{}, "使い方"},
		"入口が無い":       {[]string{"nope", "-project", "p", "-region", "r"}, "入口 nope はありません"},
		"project が無い": {[]string{"stacksets-access", "-region", "r"}, "-project と -region は必須です"},
		"region が無い":  {[]string{"stacksets-access", "-project", "p"}, "-project と -region は必須です"},
		"余分な引数がある":    {[]string{"stacksets-access", "-project", "p", "-region", "r", "x"}, "余分な引数があります"},
		"知らない旗":       {[]string{"stacksets-access", "-project", "p", "-region", "r", "-x"}, "flag provided but not defined"},
		"Terraform を読む入口に -usecase が無い":             {[]string{"member-emails", "-project", "p", "-region", "r"}, "-usecase は"},
		"Terraform を読まない入口に -usecase":               {[]string{"stacksets-access", "-project", "p", "-region", "r", "-usecase", "a"}, "-usecase は"},
		"member-email-update に -env が無い":            {[]string{"member-email-update", "-project", "p", "-region", "r", "-usecase", "a"}, "-env は"},
		"ほかの入口に -env":                               {[]string{"member-emails", "-project", "p", "-region", "r", "-usecase", "a", "-env", "x"}, "-env は"},
		"identity-center-user-check に -user が無い":    {[]string{"identity-center-user-check", "-project", "p", "-region", "r", "-usecase", "a"}, "-user は"},
		"identity-center-principals に -users が無い":   {[]string{"identity-center-principals", "-project", "p", "-region", "r", "-groups", "g=x"}, "-users は"},
		"ほかの入口に -users":                             {[]string{"identity-center-user-check", "-project", "p", "-region", "r", "-usecase", "a", "-user", "x", "-users", "o=x"}, "-users は"},
		"identity-center-principals の -users が空文字":  {[]string{"identity-center-principals", "-project", "p", "-region", "r", "-users", ""}, "-users は"},
		"ほかの入口に -groups":                            {[]string{"stacksets-access", "-project", "p", "-region", "r", "-groups", "g=x"}, "-users は"},
		"ほかの入口に -user":                              {[]string{"break-glass-check", "-project", "p", "-region", "r", "-usecase", "a", "-user", "x"}, "-user は"},
		"bootstrap-env-secrets に -environments が無い": {[]string{"bootstrap-env-secrets", "-project", "p", "-region", "r"}, "-environments と -repo は"},
		"ほかの入口に -environments":                      {[]string{"bootstrap-contacts", "-project", "p", "-region", "r", "-environments", "x"}, "-environments と -repo は"},
		"bootstrap-env-secrets に -repo が無い":         {[]string{"bootstrap-env-secrets", "-project", "p", "-region", "r", "-environments", "x"}, "-environments と -repo は"},
		"member-env-secrets に -environments が無い":    {[]string{"member-env-secrets", "-project", "p", "-region", "r", "-repo", "a/b"}, "-environments と -repo は"},
		"member-env-secrets に -repo が無い":            {[]string{"member-env-secrets", "-project", "p", "-region", "r", "-environments", "x"}, "-environments と -repo は"},
		"ほかの入口に -repo だけ":                           {[]string{"bootstrap-contacts", "-project", "p", "-region", "r", "-repo", "a/b"}, "-environments と -repo は"},
		"ほかの入口に -replace":                           {[]string{"bootstrap-contacts", "-project", "p", "-region", "r", "-replace"}, "-replace は"},
		"member-accounts-check でない入口に -ids":         {[]string{"member-emails-check", "-project", "p", "-region", "r", "-usecase", "a", "-ids"}, "-ids は"},
		"dns-delegation-values でない dns- の入口に -ids":  {[]string{"dns-signing-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-zone", "z", "-ids"}, "-ids は"},
		"ops- の入口に -env が無い":                        {[]string{"ops-chatbot-role-check", "-project", "p", "-region", "r"}, "-env は"},
		"ops- の Terraform を読む入口に -usecase が無い":      {[]string{"ops-subscriptions-check", "-project", "p", "-region", "r", "-env", "dev"}, "-usecase は"},
		"ops-chatbot-role-check に -usecase":         {[]string{"ops-chatbot-role-check", "-project", "p", "-region", "r", "-env", "dev", "-usecase", "a"}, "-usecase は"},
		"dns- の入口に -zone が無い":                       {[]string{"dns-signing-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev"}, "-zone は"},
		"finops- の入口に -env が無い":                     {[]string{"finops-preflight-check", "-project", "p", "-region", "r", "-usecase", "a"}, "account-baseline-・finops-・dns-"},
		"finops- の入口に -usecase が無い":                 {[]string{"finops-preflight-check", "-project", "p", "-region", "r", "-env", "dev"}, "-usecase は"},
		"finops- の入口に -ids":                         {[]string{"finops-preflight-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-ids"}, "-ids は"},
		"account-baseline- の入口に -env が無い":           {[]string{"account-baseline-preflight-check", "-project", "p", "-region", "r", "-usecase", "a"}, "-env は"},
		"account-baseline- の入口に -usecase が無い":       {[]string{"account-baseline-security-contact", "-project", "p", "-region", "r", "-env", "dev"}, "-usecase は"},
		"ほかの入口に -zone":                              {[]string{"ops-subscriptions-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-zone", "z"}, "-zone は"},
		"ec2-report に -env も -ou も無い":               {[]string{"ec2-report", "-project", "p", "-region", "r", "-usecase", "a"}, "-env か -ou のちょうど1つ"},
		"ec2-report に -env と -ou の両方":               {[]string{"ec2-report", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-ou", "Sandbox"}, "-env か -ou のちょうど1つ"},
		"ほかの入口に -ou":                                {[]string{"member-emails", "-project", "p", "-region", "r", "-usecase", "a", "-ou", "Sandbox"}, "-ou は"},
		"ec2-report-cancel に -env":                  {[]string{"ec2-report-cancel", "-project", "p", "-region", "r", "-env", "dev"}, "-env は"},
		"ec2-report-check に -report-id が無い":         {[]string{"ec2-report-check", "-project", "p", "-region", "r", "-usecase", "a", "-ou", "Sandbox"}, "-report-id は"},
		"ec2-report に -report-id":                   {[]string{"ec2-report", "-project", "p", "-region", "r", "-usecase", "a", "-ou", "Sandbox", "-report-id", "x"}, "-report-id は"},
		"ec2-impact に -env が無い":                     {[]string{"ec2-impact", "-project", "p", "-region", "r", "-usecase", "a"}, "-env は"},
		"ec2-impact に -ou":                          {[]string{"ec2-impact", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-ou", "Sandbox"}, "-ou は"},
		"ec2-impact に -org-profile が無い":             {[]string{"ec2-impact", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev"}, "-org-profile は"},
		"ec2-impact の -org-profile が空文字":            {[]string{"ec2-impact", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-org-profile", ""}, "-org-profile は"},
		"ec2-defaults-check に -env が無い":             {[]string{"ec2-defaults-check", "-project", "p", "-region", "r", "-usecase", "a", "-org-profile", "o"}, "-env は"},
		"ec2-defaults-check に -usecase が無い":         {[]string{"ec2-defaults-check", "-project", "p", "-region", "r", "-env", "dev", "-org-profile", "o"}, "-usecase は"},
		"ec2-defaults-check に -org-profile が無い":     {[]string{"ec2-defaults-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev"}, "-org-profile は"},
		"ec2-defaults-check に -ou":                  {[]string{"ec2-defaults-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-org-profile", "o", "-ou", "Sandbox"}, "-ou は"},
		"output-read-check に -deny-profiles が無い":    {[]string{"output-read-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev"}, "-deny-profiles は"},
		"output-read-check に -env が無い":              {[]string{"output-read-check", "-project", "p", "-region", "r", "-usecase", "a", "-deny-profiles", "x"}, "ec2-defaults-check・output-read-check・inspector-member-status・guardduty-member-check の入口"},
		"output-read-check に -usecase が無い":          {[]string{"output-read-check", "-project", "p", "-region", "r", "-env", "dev", "-deny-profiles", "x"}, "-usecase は"},
		"output-read-check に -ids":                  {[]string{"output-read-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-deny-profiles", "x", "-ids"}, "-ids は"},
		"ほかの入口に -deny-profiles":                     {[]string{"member-emails-check", "-project", "p", "-region", "r", "-usecase", "a", "-deny-profiles", "x"}, "-deny-profiles は"},
		"audit-vault-check に -since":                {[]string{"audit-vault-check", "-project", "p", "-region", "r", "-usecase", "a", "-since", "2026-12-07T15:00:00Z"}, "-since は"},
		"sectool-sample-findings に -kind":           {[]string{"sectool-sample-findings", "-project", "p", "-region", "r", "-usecase", "a", "-kind", ""}, "-kind"},
		"ec2-defaults-check に -ids":                 {[]string{"ec2-defaults-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-org-profile", "o", "-ids"}, "-ids は"},
		"ほかの入口に -org-profile":                       {[]string{"ec2-report-check", "-project", "p", "-region", "r", "-usecase", "a", "-env", "dev", "-report-id", "x", "-org-profile", "o"}, "-org-profile は"},
	}
	for name, tc := range bad {
		t.Run(name+"なら errUsage", func(t *testing.T) {
			t.Parallel()

			_, _, err := parseArgs(tc.args)
			require.ErrorIs(t, err, errUsage)
			assert.Contains(t, err.Error(), tc.msg)
		})
	}

	t.Run("ec2-report-check は -ou と -report-id と -ids を受ける", func(t *testing.T) {
		t.Parallel()

		o, e, err := parseArgs([]string{"ec2-report-check", "-project", "p", "-region", "r", "-usecase", "u", "-ou", "Sandbox", "-report-id", "dpr-1", "-ids"})
		require.NoError(t, err)
		assert.Equal(t, options{entry: "ec2-report-check", project: "p", region: "r", usecase: "u", ou: "Sandbox", reportID: "dpr-1", showIDs: true}, o)
		assert.True(t, e.ec2Report)
	})

	t.Run("ec2-report は -env を受ける", func(t *testing.T) {
		t.Parallel()

		o, _, err := parseArgs([]string{"ec2-report", "-project", "p", "-region", "r", "-usecase", "u", "-env", "sandbox", "-ou", ""})
		require.NoError(t, err)
		assert.Equal(t, "sandbox", o.env)
	})

	t.Run("ec2-impact は -usecase・-env・-org-profile・-ids を受け、書き込みの前提を持たない", func(t *testing.T) {
		t.Parallel()

		o, e, err := parseArgs([]string{"ec2-impact", "-project", "p", "-region", "r", "-usecase", "u", "-env", "sandbox", "-org-profile", "o", "-ids"})
		require.NoError(t, err)
		assert.Equal(t, options{entry: "ec2-impact", project: "p", region: "r", usecase: "u", env: "sandbox", orgProfile: "o", showIDs: true}, o)
		assert.Empty(t, e.writes)
		assert.False(t, e.ec2Report)
	})

	t.Run("audit-writer-check は -since を受け、空でも受ける", func(t *testing.T) {
		t.Parallel()

		o, e, err := parseArgs([]string{"audit-writer-check", "-project", "p", "-region", "r", "-usecase", "u", "-since", "2026-12-07T15:00:00Z"})
		require.NoError(t, err)
		assert.Equal(t, options{entry: "audit-writer-check", project: "p", region: "r", usecase: "u", since: "2026-12-07T15:00:00Z"}, o)
		assert.Empty(t, e.writes)

		o, _, err = parseArgs([]string{"audit-writer-check", "-project", "p", "-region", "r", "-usecase", "u", "-since", ""})
		require.NoError(t, err)
		assert.Empty(t, o.since)
	})

	t.Run("sectool-alarm-notify は -kind を受け、空でも受ける", func(t *testing.T) {
		t.Parallel()

		o, e, err := parseArgs([]string{"sectool-alarm-notify", "-project", "p", "-region", "r", "-usecase", "u", "-kind", "assume-root"})
		require.NoError(t, err)
		assert.Equal(t, options{entry: "sectool-alarm-notify", project: "p", region: "r", usecase: "u", kind: "assume-root"}, o)
		assert.Equal(t, []string{"cloudwatch set-alarm-state"}, e.writes)

		o, _, err = parseArgs([]string{"sectool-alarm-notify", "-project", "p", "-region", "r", "-usecase", "u", "-kind", ""})
		require.NoError(t, err)
		assert.Empty(t, o.kind)
	})

	t.Run("ec2-defaults-check は -usecase・-env・-org-profile を受け、書き込みの前提を持たない", func(t *testing.T) {
		t.Parallel()

		o, e, err := parseArgs([]string{"ec2-defaults-check", "-project", "p", "-region", "r", "-usecase", "u", "-env", "sandbox", "-org-profile", "o"})
		require.NoError(t, err)
		assert.Equal(t, options{entry: "ec2-defaults-check", project: "p", region: "r", usecase: "u", env: "sandbox", orgProfile: "o"}, o)
		assert.Empty(t, e.writes)
		assert.False(t, e.ec2Report)
	})

	t.Run("dns- の入口は -usecase・-env・-zone を受ける", func(t *testing.T) {
		t.Parallel()

		o, e, err := parseArgs([]string{"dns-registrar-ds", "-project", "p", "-region", "r", "-usecase", "u", "-env", "prd", "-zone", "example.com"})
		require.NoError(t, err)
		assert.Equal(t, options{entry: "dns-registrar-ds", project: "p", region: "r", usecase: "u", env: "prd", zone: "example.com"}, o)
		assert.True(t, e.account)
		assert.True(t, e.terraform)
	})

	t.Run("bootstrap-env-secrets は -environments・-repo・-replace を受ける", func(t *testing.T) {
		t.Parallel()

		o, e, err := parseArgs([]string{"bootstrap-env-secrets", "-project", "p", "-region", "r", "-environments", "a,b", "-repo", "x/y", "-replace"})
		require.NoError(t, err)
		assert.Equal(t, "a,b", o.environments)
		assert.Equal(t, "x/y", o.repo)
		assert.True(t, o.replace)
		assert.True(t, e.needsEnvironments)
	})
}

func Test_newClients(t *testing.T) {
	t.Parallel()

	const named = "inspector2 batch-get-account-status"

	args := []string{"inspector2", "batch-get-account-status"}
	e := entry{writes: []string{"ssm put-parameter"}, namedReads: []string{named}, needsOrgProfile: true, needsDenyProfiles: true}

	build := func(t *testing.T, f *fakeAWS) (*client, options) {
		t.Helper()

		o := testOptions()
		o.orgProfile, o.denyProfiles = "org", "deny-a,deny-b"

		c, err := newClients(e, &o, f.fn(), "p")
		require.NoError(t, err)

		return c, o
	}

	t.Run("make が渡した profile の client に、入口の書き込みの一覧と名指しの読み取りを与える", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{named: ok(`{}`)})
		f.namedReads = e.namedReads

		c, _ := build(t, f)
		assert.Equal(t, e.writes, c.writes)
		assert.Equal(t, e.namedReads, c.namedReads)
		assert.Empty(t, c.profile)
		assert.Equal(t, testRegion, c.region)

		var v struct{}
		require.NoError(t, c.read(&v, args...))
		assert.Equal(t, []string{named}, f.ops())
	})

	t.Run("-org-profile の client は、名指しの読み取りも書き込みも持たず、名指しした操作を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		_, o := build(t, f)
		require.NotNil(t, o.orgAWS)
		assert.Equal(t, "org", o.orgAWS.profile)
		assert.Empty(t, o.orgAWS.namedReads)
		assert.Empty(t, o.orgAWS.writes)

		var v struct{}
		require.ErrorIs(t, o.orgAWS.read(&v, args...), errNotAllowed)
		assert.Empty(t, f.calls)
	})

	t.Run("-deny-profiles の client は、名指しの読み取りも書き込みも持たず、名指しした操作を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		_, o := build(t, f)
		require.Len(t, o.denyAWS, 2)

		for _, d := range o.denyAWS {
			assert.Empty(t, d.namedReads)
			assert.Empty(t, d.writes)

			var v struct{}
			require.ErrorIs(t, d.read(&v, args...), errNotAllowed)
		}

		assert.Empty(t, f.calls)
	})

	t.Run("-org-profile も -deny-profiles も受けない入口は、その client を組まない", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		c, err := newClients(entry{}, &o, newFakeAWS(t, nil).fn(), "p")
		require.NoError(t, err)
		assert.Nil(t, o.orgAWS)
		assert.Empty(t, o.denyAWS)
		assert.Empty(t, c.namedReads)
		assert.Empty(t, c.writes)
	})

	t.Run("-deny-profiles が make の profile と重なれば errUsage", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		o.orgProfile, o.denyProfiles = "org", "p"

		_, err := newClients(e, &o, newFakeAWS(t, nil).fn(), "p")
		require.ErrorIs(t, err, errUsage)
	})
}

func Test_runEntry(t *testing.T) {
	t.Parallel()

	const named = "inspector2 batch-get-account-status"

	reads := func(_ options, c *client, _ *terminal, _ organization) error {
		var v struct{}

		return c.read(&v, "inspector2", "batch-get-account-status")
	}

	t.Run("入口の名指しの読み取りが client まで届き、入口がその操作を起動できる", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{named: ok(`{}`)})
		f.namedReads = []string{named}

		require.NoError(t, runEntry(entry{namedReads: []string{named}, run: reads}, testOptions(), "p", &bytes.Buffer{}, testDeps(f, "", nil)))
		assert.Equal(t, []string{named}, f.ops())
	})

	t.Run("名指しを持たない入口は、同じ操作を起動せずに errNotAllowed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		require.ErrorIs(t, runEntry(entry{run: reads}, testOptions(), "p", &bytes.Buffer{}, testDeps(f, "", nil)), errNotAllowed)
		assert.Empty(t, f.calls)
	})

	t.Run("書き込みを持つ入口は、管理アカウントを確かめてから走らせる", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, managementWorld("222222222222", "111111111111"))
		ran := false
		e := entry{writes: []string{"ssm put-parameter"}, run: func(options, *client, *terminal, organization) error {
			ran = true

			return nil
		}}
		require.ErrorIs(t, runEntry(e, testOptions(), "p", &bytes.Buffer{}, testDeps(f, "", nil)), errPrecondition)
		assert.False(t, ran)
	})
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("member-env-secrets は、組織の管理アカウントでない資格情報なら gh を起動せずに止まる", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, managementWorld("111111111111", "222222222222"))
		d := testDeps(f, "tabp\n", nil)
		g := &fakeGH{t: t}
		d.gh = g.fn()
		args := []string{"member-env-secrets", "-project", testProject, "-region", testRegion, "-environments", "security-plan", "-repo", testRepo}
		require.ErrorIs(t, run(args, &bytes.Buffer{}, d), errPrecondition)
		assert.Empty(t, g.calls)
		assert.NotContains(t, f.joined(), listAccountsCall)
	})

	args := []string{"member-emails", "-project", testProject, "-region", testRegion, "-usecase", testUsecase}

	t.Run("-usecase の下の3つのファイルを読み、管理アカウントを確かめてから入口を走らせる", func(t *testing.T) {
		t.Parallel()

		f := emailsWorld(t, "", desiredValue)
		maps.Copy(f.responses, managementWorld("111111111111", "111111111111"))

		var read []string

		var out bytes.Buffer
		require.NoError(t, run(args, &out, testDeps(f, "la@x.y\nsec@x.y\ntabp\n", &read)))
		assert.ElementsMatch(t, []string{"uc/main.tf", "uc/internal/organization/main.tf", "uc/internal/organization/accounts.tf"}, read)
		assert.Equal(t, []string{putParam(desiredValue)}, f.writes())
		assert.True(t, strings.HasPrefix(out.String(), "# 書き込む先: profile p、region ap-northeast-1、組織の管理アカウント\n"))
	})

	t.Run("管理アカウントの資格情報でなければ、入口を走らせずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := emailsWorld(t, "", desiredValue)
		maps.Copy(f.responses, managementWorld("222222222222", "111111111111"))
		require.ErrorIs(t, run(args, &bytes.Buffer{}, testDeps(f, "la@x.y\nsec@x.y\ntabp\n", nil)), errPrecondition)
		assert.Equal(t, []string{"sts get-caller-identity", "organizations describe-organization"}, f.joined())
	})

	t.Run("各アカウントの書き込みの入口は、管理アカウントを求めず、資格情報の主体を出してから入口を走らせる", func(t *testing.T) {
		t.Parallel()

		f := activateWorld(t, testKSK(kskActionNeeded))
		maps.Copy(f.responses, callerResult("111111111111", roleCaller))

		d := testDeps(f, "tabp\n", nil)
		d.readFile = readFiles(dnsFiles())

		var out bytes.Buffer
		require.NoError(t, run([]string{"dns-ksk-activate", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-env", "dev", "-zone", devZone}, &out, d))
		assert.True(t, strings.HasPrefix(out.String(), "# 書き込む先: profile p、region ap-northeast-1、role tabp-dev-admin、アカウント ID の末尾 1111\n"))
		assert.NotContains(t, f.ops(), "organizations describe-organization")
		assert.Equal(t, []string{activateWrite}, f.writes())
	})

	t.Run("各アカウントの書き込みの入口で root の資格情報なら、入口を走らせずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := activateWorld(t, testKSK(kskActionNeeded))
		maps.Copy(f.responses, callerResult("111111111111", "arn:aws:iam::111111111111:root"))

		d := testDeps(f, "tabp\n", nil)
		d.readFile = readFiles(dnsFiles())

		require.ErrorIs(t, run([]string{"dns-ksk-activate", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-env", "dev", "-zone", devZone}, &bytes.Buffer{}, d), errPrecondition)
		assert.Equal(t, []string{"sts get-caller-identity"}, f.joined())
	})

	for _, entry := range []string{"sectool-sample-findings", "sectool-dlq-read", "sectool-alarm-notify"} {
		t.Run(entry+" は、root の資格情報なら、アカウントも読まずに errPrecondition", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, callerResult("111111111111", "arn:aws:iam::111111111111:root"))
			d := testDeps(f, "tabp\n", nil)
			d.readFile = readFiles(sectoolFiles())

			require.ErrorIs(t, run([]string{entry, "-project", testProject, "-region", testRegion, "-usecase", testUsecase}, &bytes.Buffer{}, d), errPrecondition)
			assert.Equal(t, []string{"sts get-caller-identity"}, f.joined())
		})
	}

	t.Run("profile が無ければ aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		d := testDeps(f, "", nil)
		d.getenv = func(string) string { return "" }

		require.ErrorIs(t, run(args, &bytes.Buffer{}, d), errNoProfile)
		assert.Empty(t, f.calls)
	})

	t.Run("静的な資格情報が環境に在れば aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		d := testDeps(f, "", nil)
		d.getenv = func(k string) string {
			if k == "AWS_ACCESS_KEY_ID" || k == "AWS_PROFILE" {
				return "x"
			}

			return ""
		}

		require.ErrorIs(t, run(args, &bytes.Buffer{}, d), errStaticCredentials)
		assert.Empty(t, f.calls)
	})

	t.Run("Terraform を読めなければ aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		d := testDeps(f, "", nil)
		d.readFile = func(string) ([]byte, error) { return nil, os.ErrNotExist }

		err := run(args, &bytes.Buffer{}, d)
		require.ErrorIs(t, err, errHCL)
		require.ErrorIs(t, err, os.ErrNotExist)
		assert.Empty(t, f.calls)
	})

	t.Run("対応表の行が0件なら aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		d := testDeps(f, "", nil)
		d.readFile = readFiles(fixtureFiles(usecaseMainTF, ouMainTF, "locals {\n  member_accounts = {}\n}\n"))

		require.ErrorIs(t, run(args, &bytes.Buffer{}, d), errNoMemberAccounts)
		assert.Empty(t, f.calls)
	})

	t.Run("Terraform を使わない入口はファイルを読まない", func(t *testing.T) {
		t.Parallel()

		f := serviceWorld(t, principals(serviceAccessPrincipals...), "")

		var read []string

		require.NoError(t, run([]string{"service-access-check", "-project", testProject, "-region", testRegion}, &bytes.Buffer{}, testDeps(f, "", &read)))
		assert.Empty(t, read)
	})

	t.Run("report の入口は、書き込まない check でも、report の role のセッションでなければ入口を走らせずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := ec2World(t)
		maps.Copy(f.responses, callerResult(ec2Mgmt, "arn:aws:sts::111111111111:assumed-role/tabp-organization-admin/s"))
		d := testDeps(f, "", nil)
		d.readFile = readFiles(ec2Files())

		args := []string{"ec2-report-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-env", "security", "-report-id", ec2ReportID}
		require.ErrorIs(t, run(args, &bytes.Buffer{}, d), errPrecondition)
		assert.Equal(t, []string{"sts get-caller-identity"}, f.joined())
	})

	t.Run("staging-probe は、sandbox の break-glass の role のセッションでなければ、試しの要求を打たずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := stagingRunWorld(t, scpDenied(t))
		f.responses["sts get-caller-identity"] = ok(`{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/other/alice"}`)
		d := planDeps(f, "tabp\n", stagingFiles(detectionStagedTF(t)), testStagingPlan())

		args := []string{"staging-probe", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-org-profile", "org"}
		require.ErrorIs(t, run(args, &bytes.Buffer{}, d), errPrecondition)
		assert.Equal(t, []string{"sts get-caller-identity"}, f.joined())
	})

	for name, value := range map[string]func(t *testing.T) awsResult{
		"名前と role が合っても、共有の parameter の sandbox が別のアカウントなら、errPrecondition": func(*testing.T) awsResult {
			return sandboxIDReads(auditLA)[accountIDsParam]
		},
		"名前と role が合っても、共有の parameter を読めなければ、読み取りの失敗": func(t *testing.T) awsResult {
			return fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: x")
		},
	} {
		t.Run("staging-probe は、"+name+"で、試しの要求を打たない", func(t *testing.T) {
			t.Parallel()

			f := stagingRunWorld(t, scpDenied(t))
			f.responses[accountIDsParam] = value(t)
			d := planDeps(f, "tabp\n", stagingFiles(detectionStagedTF(t)), testStagingPlan())

			args := []string{"staging-probe", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-org-profile", "org"}
			err := run(args, &bytes.Buffer{}, d)
			require.Error(t, err)

			if f.responses[accountIDsParam].err == nil {
				require.ErrorIs(t, err, errPrecondition)
			} else {
				require.ErrorIs(t, err, errAWSFailed)
				assert.NotErrorIs(t, err, errPrecondition)
			}

			assert.Empty(t, f.writes())
			assert.Equal(t, []string{"sts get-caller-identity", "account get-account-information", describeOrg, accountIDsParam}, f.joined())
		})
	}

	for entry, args := range map[string][]string{
		"ec2-report":        {"ec2-report", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-env", "security"},
		"ec2-report-cancel": {"ec2-report-cancel", "-project", testProject, "-region", testRegion},
	} {
		t.Run(entry+" は、report の role のセッションでなければ書き込まずに errPrecondition", func(t *testing.T) {
			t.Parallel()

			f := ec2World(t)
			maps.Copy(f.responses, callerResult(ec2Mgmt, "arn:aws:sts::111111111111:assumed-role/tabp-organization-admin/s"))
			d := testDeps(f, "tabp\n", nil)
			d.readFile = readFiles(ec2Files())

			require.ErrorIs(t, run(args, &bytes.Buffer{}, d), errPrecondition)
			assert.Empty(t, f.writes())
			assert.Equal(t, []string{"sts get-caller-identity"}, f.joined())
		})
	}

	t.Run("report の入口は、ec2-defaults と対応の表がずれていれば aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		d := testDeps(f, "tabp\n", nil)
		d.readFile = readFiles(withFile(ec2Files(), policiesFile, "locals {\n  ec2_declarative_policy = {}\n}\n"))

		args := []string{"ec2-report", "-project", testProject, "-region", testRegion, "-usecase", testUsecase, "-ou", "Sandbox"}
		require.ErrorIs(t, run(args, &bytes.Buffer{}, d), errDeclShape)
		assert.Empty(t, f.calls)
	})

	t.Run("伏せた入力の begin と read を terminal へ渡す", func(t *testing.T) {
		t.Parallel()

		var begins, reads atomic.Int32

		d := testDeps(loginWorld(t, map[string]bool{bg1: true}), "tabp\n", nil)
		lines := hiddenLines(testPassword, testPassword)
		d.hidden = func() ([]byte, error) { reads.Add(1); return lines() }
		d.begin = func() (func(), error) { begins.Add(1); return func() {}, nil }

		require.NoError(t, run([]string{"break-glass-login", "-project", testProject, "-region", testRegion, "-usecase", testUsecase}, &bytes.Buffer{}, d))
		assert.Equal(t, int32(2), begins.Load())
		assert.Equal(t, int32(2), reads.Load())
	})
}

func Test_passwordReader(t *testing.T) {
	t.Parallel()

	t.Run("端末でなければ、状態を控えられず errTerminalState", func(t *testing.T) {
		t.Parallel()

		r, w, err := os.Pipe()
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })

		begin, _ := passwordReader(r)
		restore, err := begin()
		require.ErrorIs(t, err, errTerminalState)
		assert.Nil(t, restore)
	})
}

func Test_newHiddenReader(t *testing.T) {
	t.Parallel()

	type world struct {
		reads, restores int
	}

	build := func(w *world, getErr error) (func() (func(), error), func() ([]byte, error)) {
		return newHiddenReader(
			func() (func() error, error) {
				if getErr != nil {
					return nil, getErr
				}

				return func() error { w.restores++; return nil }, nil
			},
			func() ([]byte, error) { w.reads++; return []byte("s3cret"), nil },
		)
	}

	t.Run("begin の後の read は読む", func(t *testing.T) {
		t.Parallel()

		var w world

		begin, read := build(&w, nil)
		_, err := begin()
		require.NoError(t, err)

		got, err := read()
		require.NoError(t, err)
		assert.Equal(t, "s3cret", string(got))
		assert.Equal(t, 1, w.reads)
	})

	t.Run("戻した後の read は読まずに errInterrupted で、状態を1回戻す", func(t *testing.T) {
		t.Parallel()

		var w world

		begin, read := build(&w, nil)
		restore, err := begin()
		require.NoError(t, err)

		restore()

		_, err = read()
		require.ErrorIs(t, err, errInterrupted)
		assert.Equal(t, 0, w.reads)
		assert.Equal(t, 1, w.restores)
	})

	t.Run("もう一度 begin すれば、また読む", func(t *testing.T) {
		t.Parallel()

		var w world

		begin, read := build(&w, nil)
		restore, err := begin()
		require.NoError(t, err)
		restore()

		_, err = begin()
		require.NoError(t, err)

		_, err = read()
		require.NoError(t, err)
		assert.Equal(t, 1, w.reads)
	})

	t.Run("状態を読めなければ errTerminalState で、戻す関数を返さない", func(t *testing.T) {
		t.Parallel()

		var w world

		begin, _ := build(&w, os.ErrInvalid)
		restore, err := begin()
		require.ErrorIs(t, err, errTerminalState)
		require.ErrorIs(t, err, os.ErrInvalid)
		assert.Nil(t, restore)
	})
}
