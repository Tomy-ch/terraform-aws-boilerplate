package main

import (
	"bytes"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	stagingAccount = "444444444444"
	// stagingProdAccount は、fixtureProbe が名指す、prd のアカウントの ID。
	stagingProdAccount = "555555555555"
	stagingCaller      = `{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/tabp-break-glass/alice"}`

	stagingMainTF = `locals {
	break_glass_path         = "/break-glass/"
	break_glass_role_name    = "${var.project}-break-glass"
	bootstrap_read_path      = "/bootstrap/"
	bootstrap_read_role_name = "${var.project}-bootstrap-read"
}
`
	// stagingPoliciesTF は、organization-baseline の policies.tf の、試しが読む形だけを持つ fixture。
	stagingPoliciesTF = `locals {
	break_glass_role_arn_pattern    = "arn:aws:iam::*:role${var.break_glass_role_path}${var.break_glass_role_name}"
	stacksets_exec_role_arn_pattern = "arn:aws:iam::*:role/stacksets-exec-*"
	bootstrap_read_role_arn_pattern = "arn:aws:iam::*:role${var.bootstrap_read_role_path}${var.bootstrap_read_role_name}"
	vault_prefix                    = "${var.project}-log-archive-audit"
	vault_exception                 = { ArnNotLike = { "aws:PrincipalArn" = "x" } }
	organization_trail_name         = "${var.project}-organization"
	detection_prefix                = "${var.project}-security-sec-cloudtrail-logs"
	guardduty_notification          = "${var.project}-security-sec-guardduty"
	detection_exception             = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::${aws_organizations_account.this["security"].id}:role/${var.project}-security-ci-apply" } }
	baseline_apply_role_patterns    = [for env in ["security", "log-archive", "sandbox", "dev", "stg", "prd"] : "arn:aws:iam::*:role/${var.project}-${env}-ci-apply"]
	baseline_config_integration_role_arn = "arn:aws:iam::${aws_organizations_account.this["sandbox"].id}:role/${var.project}-sandbox-ci-integration-config"

	service_control_policies = {
		deny-leave-and-close = {
			statements = [{ Sid = "DenyLeaveOrganizationAndCloseAccount", Action = ["organizations:LeaveOrganization"], Resource = "*" }]
		}
		deny-state-write = {
			statements = [{ Sid = "DenyStateWriteExceptCi", Action = ["s3:PutObject*"], Resource = "arn:aws:s3:::${var.project}-*-tfstate-*/*" }]
		}
		protect-governance-roles = {
			statements = [
				{ Sid = "DenyBreakGlassRoleChange", Action = ["iam:Delete*"], Resource = local.break_glass_role_arn_pattern },
				{ Sid = "DenyStackSetsExecutionRoleChange", Action = ["iam:Delete*"], Resource = local.stacksets_exec_role_arn_pattern },
				{ Sid = "DenyBootstrapReadRoleChange", Action = ["iam:Delete*"], Resource = local.bootstrap_read_role_arn_pattern },
			]
		}
		deny-guardduty-stop = {
			statements = [{ Sid = "DenyGuardDutyStop", Action = ["guardduty:DeleteDetector"], Resource = "*" }]
		}
		deny-baseline-stop = {
			statements = [{ Sid = "DenyBaselineStop", Action = ["config:StopConfigurationRecorder", "ec2:DisableEbsEncryptionByDefault"], Resource = "*", Condition = local.vault_exception }]
		}
		protect-log-vault = {
			statements = [
				{ Sid = "DenyVaultBucketChange", Action = ["s3:DeleteBucketPolicy"], Resource = "arn:aws:s3:::${local.vault_prefix}-*" },
				{ Sid = "DenyVaultKeyChange", Action = ["kms:DisableKeyRotation"], Resource = "arn:aws:kms:*:*:key/*" },
				{ Sid = "DenyVaultAliasChange", Action = ["kms:UpdateAlias"], Resource = "arn:aws:kms:*:*:alias/${local.vault_prefix}*" },
				{
					Sid    = "DenyVaultLogChange"
					Action = ["logs:DeleteDelivery", "logs:DeleteDeliveryDestination", "logs:DeleteDeliverySource", "logs:DeleteRetentionPolicy"]
					Resource = [
						"arn:aws:logs:*:*:delivery-destination:${local.vault_prefix}*",
						"arn:aws:logs:*:*:delivery-source:${local.vault_prefix}*",
						"arn:aws:logs:*:*:delivery:*",
						"arn:aws:logs:*:*:log-group:${local.vault_prefix}*",
					]
				},
				{ Sid = "DenyVaultLogResourcePolicyChange", Action = ["logs:PutResourcePolicy"], Resource = "*" },
				{ Sid = "DenyVaultAlarmChange", Action = ["cloudwatch:DeleteAlarms"], Resource = "arn:aws:cloudwatch:*:*:alarm:${local.vault_prefix}*" },
				{ Sid = "DenyVaultInventoryChange", Action = "s3:PutInventoryConfiguration", Resource = "arn:aws:s3:::${local.vault_prefix}-*" },
				{ Sid = "DenyVaultRoleChange", Action = ["iam:DeleteRolePolicy"], Resource = "arn:aws:iam::*:role/${local.vault_prefix}-*" },
				{ Sid = "DenyVaultReplicationRolePass", Action = "iam:PassRole", Resource = "arn:aws:iam::*:role/${local.vault_prefix}-cfg-replication" },
			]
		}
		deny-enable-region = {
			statements = [{ Sid = "DenyEnableRegion", Action = "account:EnableRegion", Resource = "*" }]
		}
		deny-root-user = {
			statements = [{ Sid = "DenyRootUser", Action = "*", Resource = "*" }]
		}
		deny-iam-user = {
			statements = [{ Sid = "DenyIamUserCredentials", Action = ["iam:CreateAccessKey"], Resource = "*" }]
		}
		data-perimeter-prod-resources = {
			statements = [{ Sid = "DenyProdResources", Action = "*", Resource = "*" }]
		}
		deny-detection-stop = {
			statements = [
				{ Sid = "DenyGuardDutyChange", Action = ["guardduty:UpdateFilter"], Resource = "*", Condition = local.detection_exception },
				{ Sid = "DenyInspectorChange", Action = ["inspector2:UpdateFilter"], Resource = "*", Condition = local.detection_exception },
				{ Sid = "DenyMacieChange", Action = ["macie2:UpdateFindingsFilter"], Resource = "*", Condition = local.detection_exception },
				{ Sid = "DenySecurityHubChange", Action = ["securityhub:DeleteFindingAggregator"], Resource = "*", Condition = local.detection_exception },
				{ Sid = "DenyConfigAggregatorChange", Action = ["config:DeleteConfigurationAggregator"], Resource = "*", Condition = local.detection_exception },
				{ Sid = "DenyOrganizationTrailStop", Action = ["cloudtrail:StopLogging"], Resource = "arn:aws:cloudtrail:*:*:trail/${local.organization_trail_name}" },
				{ Sid = "DenyOrganizationTrailChange", Action = ["cloudtrail:UpdateTrail"], Resource = "arn:aws:cloudtrail:*:*:trail/${local.organization_trail_name}", Condition = local.detection_exception },
				{ Sid = "DenyTrailLogChange", Action = ["logs:DeleteRetentionPolicy"], Resource = "arn:aws:logs:*:*:log-group:${local.detection_prefix}*", Condition = local.detection_exception },
				{ Sid = "DenyTrailAlarmChange", Action = ["cloudwatch:DeleteAlarms"], Resource = "arn:aws:cloudwatch:*:*:alarm:${local.detection_prefix}*", Condition = local.detection_exception },
				{ Sid = "DenyTrailKeyChange", Action = ["kms:DisableKey"], Resource = "arn:aws:kms:*:*:key/*" },
				{ Sid = "DenyTrailAliasChange", Action = ["kms:DeleteAlias"], Resource = "arn:aws:kms:*:*:alias/${local.detection_prefix}*" },
				{
					Sid       = "DenyTrailRoleChange"
					Action    = ["iam:DeleteRolePolicy"]
					Resource  = ["arn:aws:iam::*:role/${local.detection_prefix}*", "arn:aws:iam::*:role/${var.project}-security-sec-config-org"]
					Condition = local.detection_exception
				},
				{
					Sid    = "DenyGuardDutyNotificationChange"
					Action = ["cloudwatch:DeleteAlarms", "events:DeleteRule"]
					Resource = [
						"arn:aws:cloudwatch:*:*:alarm:${local.guardduty_notification}-*",
						"arn:aws:events:*:*:rule/${local.guardduty_notification}",
						"arn:aws:events:*:*:rule/${local.guardduty_notification}-*",
					]
					Condition = local.detection_exception
				},
				{ Sid = "DenyGuardDutyNotificationQueueChange", Action = ["sqs:DeleteQueue"], Resource = "arn:aws:sqs:*:*:${local.guardduty_notification}-*" },
				{ Sid = "DenyGuardDutyNotificationKeyChange", Action = ["kms:DisableKey"], Resource = "arn:aws:kms:*:*:key/*" },
				{ Sid = "DenyGuardDutyNotificationAliasChange", Action = ["kms:DeleteAlias"], Resource = "arn:aws:kms:*:*:alias/${local.guardduty_notification}-*" },
			]
		}
	}

	resource_control_policies = {
		data-perimeter-org-principals  = { statements = [] }
		data-perimeter-prod-principals = { statements = [] }
	}

	policies = merge(
		{ for k, v in local.service_control_policies : k => { type = "SERVICE_CONTROL_POLICY" } },
		{ for k, v in local.resource_control_policies : k => { type = "RESOURCE_CONTROL_POLICY" } },
		{
			ec2-defaults    = { type = "DECLARATIVE_POLICY_EC2" }
			inspector-scans = { type = "INSPECTOR_POLICY" }
		},
	)

	final_targets = {
		protect-governance-roles       = ["Security", "Workloads", "Sandbox"]
		deny-root-user                 = ["Security", "Workloads", "Sandbox"]
		deny-iam-user                  = ["Security", "Workloads"]
		deny-guardduty-stop            = ["Sandbox"]
		deny-baseline-stop             = ["Security", "Workloads", "Sandbox"]
		protect-log-vault              = ["Security"]
		deny-enable-region             = ["Security", "Workloads", "Sandbox"]
		data-perimeter-org-principals  = ["Security", "Workloads", "Sandbox"]
		data-perimeter-prod-principals = ["Prod"]
		inspector-scans                = ["Sandbox"]
	}

	attachments = merge(
		{ "deny-leave-and-close/root" = { policy = "deny-leave-and-close", target_id = local.root_id } },
		{ for k in [
			"deny-state-write",
			"data-perimeter-prod-resources",
			"ec2-defaults",
			"deny-detection-stop",
		] : "${k}/policy-staging" => { policy = k, target_id = aws_organizations_organizational_unit.top["PolicyStaging"].id } },
		{ for p, ous in local.final_targets :
		"${p}/policy-staging-sandbox" => { policy = p, target_id = aws_organizations_organizational_unit.top["PolicyStaging"].id } if contains(ous, "Sandbox") },
	)
}
`
)

// emptyStagedTF は、PolicyStaging へ付ける一覧を空にした fixture。
func emptyStagedTF() string {
	const staged = "{ for k in [\n\t\t\t\"deny-state-write\",\n\t\t\t\"data-perimeter-prod-resources\",\n\t\t\t\"ec2-defaults\",\n\t\t\t\"deny-detection-stop\",\n\t\t] :"
	if strings.Count(stagingPoliciesTF, staged) != 1 {
		panic("emptyStagedTF: stagingPoliciesTF に、試す一覧の for 式がちょうど1つ在りません")
	}

	return strings.Replace(stagingPoliciesTF, staged, "{ for k in [] :", 1)
}

// widenedTF は、deny-state-write と data-perimeter-prod-resources を最終の付け先へ広げた fixture。PolicyStaging で試すのは
// ec2-defaults と deny-detection-stop。
func widenedTF(t *testing.T) string {
	t.Helper()

	s := replaceOnce(t, stagingPoliciesTF, "\t\t\t\"deny-state-write\",\n\t\t\t\"data-perimeter-prod-resources\",\n", "")

	return replaceOnce(t, s, `data-perimeter-prod-principals = ["Prod"]`, `data-perimeter-prod-principals = ["Prod"]
		data-perimeter-prod-resources  = ["NonProd", "Sandbox"]
		deny-state-write               = ["Security", "Workloads", "Sandbox"]`)
}

// detectionStagedTF は、widenedTF から ec2-defaults も Sandbox へ広げた fixture。PolicyStaging に付く policy は、stagingProbePlan と
// 合う。
func detectionStagedTF(t *testing.T) string {
	t.Helper()

	s := replaceOnce(t, widenedTF(t), "\t\t\t\"ec2-defaults\",\n", "")

	return replaceOnce(t, s, `data-perimeter-prod-principals = ["Prod"]`, `data-perimeter-prod-principals = ["Prod"]
		ec2-defaults                   = ["Sandbox"]`)
}

// nothingStagedTF は、widenedTF から deny-detection-stop を PolicyStaging の一覧から外し、PolicyStaging で
// 試すのが ec2-defaults だけの fixture。
func nothingStagedTF(t *testing.T) string {
	t.Helper()

	return replaceOnce(t, widenedTF(t), "\t\t\t\"deny-detection-stop\",\n", "")
}

// replaceOnce は、s にただ1つ在る old を replacement に置き換える。old が無いか2つ以上在れば test を止める。
func replaceOnce(t *testing.T, s, old, replacement string) string {
	t.Helper()
	require.Equal(t, 1, strings.Count(s, old), old)

	return strings.Replace(s, old, replacement, 1)
}

// fixtureFunctionARN は、prd のアカウントの、存在しないはずの Lambda の関数の ARN。
func fixtureFunctionARN(n stagingNames) string {
	return "arn:" + n.partition + ":lambda:" + n.region + ":" + stagingProdAccount + ":function:" + n.project + "-staging-probe"
}

var (
	// fixtureProbe は、fixture の DenyProdResources を、拒まれなくても何も変えない読み取りで試す要求。
	fixtureProbe = stagingProbe{
		policy: "data-perimeter-prod-resources", sid: "DenyProdResources", action: "lambda:GetFunction", operation: "GetFunction",
		resource: fixtureFunctionARN,
		args: func(n stagingNames) []string {
			return []string{"lambda", "get-function", "--function-name", fixtureFunctionARN(n)}
		},
		pre: func(*client, stagingNames) (string, error) { return "", nil },
	}

	// fixturePlan は、stagingPoliciesTF の宣言と合う一覧。fixtureProbe の後ろに stagingProbePlan の試す要求を並べる。
	fixturePlan = stagingPlan{
		probes: append([]stagingProbe{fixtureProbe}, stagingProbePlan.probes...),
		untestedSids: append([]stagingUntested{{"DenyStateWriteExceptCi", "例外が break-glass の role を含み、試しの主体では拒否を見られない"}},
			stagingProbePlan.untestedSids...),
		untestedPolicies: []stagingUntested{{"ec2-defaults", "付ける前に影響を見る"}},
		values:           stagingProbePlan.values,
		exceptions:       stagingProbePlan.exceptions,
	}

	// nothingStagedPlan は、nothingStagedTF の宣言と合う、試す要求が無く、SCP でない policy の試さない理由だけを持つ一覧。
	nothingStagedPlan = stagingPlan{untestedPolicies: fixturePlan.untestedPolicies}
)

// stagingRootID は、実物の OU の main.tf と同じ形の root_id の宣言。
const stagingRootID = "locals {\n\troot_id = aws_organizations_organization.this.roots[0].id\n}\n"

var stagingOUMainTF = func() string {
	const two = `["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"]`
	const root = "locals {\n\troot_id = \"r\"\n}\n"
	if strings.Count(ouMainTF, two) != 1 || strings.Count(ouMainTF, root) != 1 {
		panic("stagingOUMainTF: ouMainTF に enabled_policy_types の2つの型か root_id がちょうど1つ在りません")
	}

	s := strings.Replace(ouMainTF, two, `["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY", "DECLARATIVE_POLICY_EC2", "INSPECTOR_POLICY"]`, 1)

	return strings.Replace(s, root, stagingRootID, 1)
}()

const stagingAccountsTF = `locals {
	member_accounts = {
		security = aws_organizations_organizational_unit.top["Security"].id
		sandbox  = aws_organizations_organizational_unit.top["Sandbox"].id
	}
}
`

func stagingFiles(policies string) map[string]string {
	return map[string]string{
		path.Join(testUsecase, usecaseFile):  stagingMainTF,
		path.Join(testUsecase, policiesFile): policies,
		path.Join(testUsecase, ouFile):       stagingOUMainTF,
		path.Join(testUsecase, accountsFile): stagingAccountsTF,
		orgProvidersFile:                     orgProvidersTF,
	}
}

func stagingOptions(policies string) options {
	return testOptionsUC(stagingFiles(policies))
}

func stagingDeclOf(t *testing.T, policies string) stagingDecl {
	t.Helper()

	d, err := readStagingDecl(readFiles(stagingFiles(policies)), testUsecase, testProject)
	require.NoError(t, err)

	return d
}

func stagingNamesOf(t *testing.T) stagingNames {
	t.Helper()

	return stagingNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, decl: stagingDeclOf(t, stagingPoliciesTF)}
}

// deniedBy は、p の要求が、reason の種類の policy の明示の拒否で拒まれた aws CLI の stderr。reason が空なら種類を載せない。
func deniedBy(p stagingProbe, reason string) string {
	s := "An error occurred (AccessDenied) when calling the " + p.operation + " operation: User: arn:aws:sts::" + stagingAccount + ":assumed-role/tabp-break-glass/alice" +
		" is not authorized to perform: " + p.action + " on resource: arn:aws:iam::" + stagingAccount + ":role/x"
	if reason != "" {
		s += " with an explicit deny in a " + reason + " policy"
	}

	return s
}

// stagingPre は、書き込みの試しの要求の前提の読み取り。args は読み取りの完全な引数列で、present は対象が在る応答、missing は
// 無い応答、skip は在るときの試さない理由。
type stagingPre struct {
	args             string
	present, missing awsResult
	skip             string
}

const (
	stagingTrailARN       = "arn:aws:cloudtrail:" + testRegion + ":" + stagingAccount + ":trail/tabp-organization"
	stagingFilterARN      = "arn:aws:inspector2:" + testRegion + ":" + stagingAccount + ":owner/" + stagingAccount + "/filter/tabp-staging-probe"
	stagingAggregator     = "arn:aws:securityhub:" + testRegion + ":" + stagingAccount + ":finding-aggregator/" + stagingAggregatorID
	stagingDetectionNm    = "tabp-security-sec-cloudtrail-logs-staging-probe"
	stagingNotificationNm = "tabp-security-sec-guardduty-staging-probe"
	stagingNotification   = "tabp-security-sec-guardduty"
	stagingConfigRole     = "tabp-security-sec-config-org"
)

var stagingAlarmKeys = []string{presKey("DenyTrailAlarmChange", stagingDetectionNm), presKey("DenyGuardDutyNotificationChange", stagingNotificationNm+" alarm")}

func probeByKey(t *testing.T, n stagingNames, key string) stagingProbe {
	t.Helper()

	i := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return probePresKey(p, n) == key })
	require.GreaterOrEqual(t, i, 0, key)

	return stagingProbes[i]
}

// stagingPres は、Sid ごとの前提の読み取り。前提の読み取りは完全な引数列で引くので、読む対象の名前を誤れば想定外の呼び出しで
// 落ちる。
func stagingPres(t *testing.T) map[string]stagingPre {
	t.Helper()

	notFound := func(code, operation string) awsResult {
		return fail(t, "An error occurred ("+code+") when calling the "+operation+" operation: x")
	}

	alarm := func(name string) stagingPre {
		return stagingPre{"cloudwatch describe-alarms --alarm-names " + name + " --alarm-types MetricAlarm CompositeAlarm LogAlarm",
			ok(`{"MetricAlarms":[],"CompositeAlarms":[{}],"LogAlarms":[]}`), ok(`{"MetricAlarms":[],"CompositeAlarms":[],"LogAlarms":[]}`), "alarm " + name + " が在る"}
	}

	rule := func(name string) stagingPre {
		return stagingPre{"events describe-rule --name " + name, ok(`{"Name":"` + name + `"}`), notFound("ResourceNotFoundException", "DescribeRule"),
			"EventBridge の rule " + name + " が在る"}
	}

	roleHas := ok(`{"PolicyNames":["tabp-staging-probe"]}`)
	roleOther := ok(`{"PolicyNames":["other"]}`)
	trailMissing := notFound("TrailNotFoundException", "GetTrail")

	return map[string]stagingPre{
		presKey("DenyGuardDutyChange", "tabp-staging-probe"): {"guardduty list-detectors", ok(`{"DetectorIds":["` + stagingDetectorID + `"]}`), ok(`{"DetectorIds":["other"]}`),
			"detector " + stagingDetectorID + " が在る"},
		presKey("DenyInspectorChange", "tabp-staging-probe"): {"inspector2 list-filters --arns " + stagingFilterARN, ok(`{"filters":[{}]}`), ok(`{"filters":[]}`),
			"Inspector の filter tabp-staging-probe が在る"},
		presKey("DenyMacieChange", stagingFindingsFilterID): {"macie2 get-findings-filter --id " + stagingFindingsFilterID, ok(`{}`),
			notFound("ResourceNotFoundException", "GetFindingsFilter"), "Macie の findings filter " + stagingFindingsFilterID + " が在る"},
		presKey("DenySecurityHubChange", stagingAggregatorID): {"securityhub get-finding-aggregator --finding-aggregator-arn " + stagingAggregator, ok(`{}`),
			notFound("ResourceNotFoundException", "GetFindingAggregator"), "Security Hub の集約 " + stagingAggregatorID + " が在る"},
		presKey("DenyConfigAggregatorChange", "tabp-staging-probe"): {"configservice describe-configuration-aggregators --configuration-aggregator-names tabp-staging-probe",
			ok(`{"ConfigurationAggregators":[{}]}`), notFound("NoSuchConfigurationAggregatorException", "DescribeConfigurationAggregators"),
			"Config の集約 tabp-staging-probe が在る"},
		presKey("DenyOrganizationTrailStop", "tabp-organization"):   {"cloudtrail get-trail --name " + stagingTrailARN, ok(`{"Trail":{}}`), trailMissing, "trail tabp-organization が在る"},
		presKey("DenyOrganizationTrailChange", "tabp-organization"): {"cloudtrail get-trail --name " + stagingTrailARN, ok(`{"Trail":{}}`), trailMissing, "trail tabp-organization が在る"},
		// 接頭辞だけが一致する別の Log Group は、対象ではない。
		presKey("DenyTrailLogChange", stagingDetectionNm): {"logs describe-log-groups --log-group-name-prefix " + stagingDetectionNm,
			ok(`{"logGroups":[{"logGroupName":"` + stagingDetectionNm + `"}]}`), ok(`{"logGroups":[{"logGroupName":"` + stagingDetectionNm + `-2"}]}`),
			"Log Group " + stagingDetectionNm + " が在る"},
		presKey("DenyTrailAlarmChange", stagingDetectionNm): alarm(stagingDetectionNm),
		presKey("DenyTrailRoleChange", stagingDetectionNm): {"iam list-role-policies --role-name " + stagingDetectionNm, roleHas, roleOther,
			"role " + stagingDetectionNm + " が inline policy tabp-staging-probe を持つ"},
		presKey("DenyTrailRoleChange", stagingConfigRole): {"iam list-role-policies --role-name " + stagingConfigRole, roleHas, roleOther,
			"role " + stagingConfigRole + " が inline policy tabp-staging-probe を持つ"},
		presKey("DenyGuardDutyNotificationChange", stagingNotificationNm+" alarm"): alarm(stagingNotificationNm),
		presKey("DenyGuardDutyNotificationChange", stagingNotification+" rule"):    rule(stagingNotification),
		presKey("DenyGuardDutyNotificationChange", stagingNotificationNm+" rule"):  rule(stagingNotificationNm),
	}
}

// presKey は、同じ文を試す複数の要求を区別するためのキー。
func presKey(sid, name string) string {
	return sid + " " + name
}

// probePresKey は、p の stagingPres の key。名前は、要求の資源の ARN の最後の / か : の後ろ。通知の文は、alarm と rule が同じ名前を
// 名指すので、資源の種類を添える。
func probePresKey(p stagingProbe, n stagingNames) string {
	r := p.resource(n)
	name := r[strings.LastIndexAny(r, "/:")+1:]

	if p.sid == "DenyGuardDutyNotificationChange" {
		name += map[bool]string{true: " rule", false: " alarm"}[strings.Contains(r, ":rule/")]
	}

	return presKey(p.sid, name)
}

// stagingWorld は、sandbox の break-glass の資格情報で、書き込みの試しの要求の対象が無く、fixturePlan の試しの要求が respond の
// 応答を返す世界。
func stagingWorld(t *testing.T, respond func(p stagingProbe) awsResult) *fakeAWS {
	t.Helper()

	m := map[string]awsResult{
		"sts get-caller-identity":         ok(stagingCaller),
		"account get-account-information": ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`),
	}

	for _, pre := range stagingPres(t) {
		m[pre.args] = pre.missing
	}

	n := stagingNamesOf(t)
	for _, p := range fixturePlan.probes {
		m[strings.Join(p.args(n), " ")] = respond(p)
	}

	return newFakeAWS(t, withSandboxIDs(m))
}

func scpDenied(t *testing.T) func(p stagingProbe) awsResult {
	return func(p stagingProbe) awsResult { return fail(t, deniedBy(p, "service control")) }
}

// sandboxIDReads は、組織の管理アカウントが auditAdmin で、共有の parameter の sandbox が id である、ID の照合の読み取りの応答。
func sandboxIDReads(id string) map[string]awsResult {
	return map[string]awsResult{
		describeOrg:     ok(`{"Organization":{"Id":"` + auditOrgID + `","MasterAccountId":"` + auditAdmin + `"}}`),
		accountIDsParam: ok(`{"Parameter":{"Value":"{\"sandbox\":\"` + id + `\",\"log-archive\":\"` + auditLA + `\"}"}}`),
	}
}

// withSandboxIDs は、m に、資格情報のアカウントが共有の parameter の sandbox であるときの ID の照合の応答を足す。
func withSandboxIDs(m map[string]awsResult) map[string]awsResult {
	maps.Copy(m, sandboxIDReads(stagingAccount))

	return m
}

func stagingClient(f *fakeAWS) *client {
	return testClient(f, entries["staging-probe"].writes...)
}

func runProbe(t *testing.T, f *fakeAWS, policies, input string) (string, error) {
	t.Helper()

	term, out := tty(input)
	err := probeStagingPolicies(stagingOptions(policies), fixturePlan, stagingClient(f), term)

	return out.String(), err
}

func Test_readStagingDecl(t *testing.T) {
	t.Parallel()

	t.Run("試している policy を最終の付け先にも広げていれば errDeclShape", func(t *testing.T) {
		t.Parallel()

		policies := strings.Replace(stagingPoliciesTF, `data-perimeter-prod-principals = ["Prod"]`, `data-perimeter-prod-principals = ["Prod"]
		deny-state-write               = ["Sandbox"]`, 1)
		require.NotEqual(t, stagingPoliciesTF, policies)

		_, err := readStagingDecl(readFiles(stagingFiles(policies)), testUsecase, testProject)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "deny-state-write")
	})

	t.Run("PolicyStaging の policy、SCP の文、break-glass の role の名前を読む", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, stagingPoliciesTF)
		assert.Equal(t, []string{"deny-state-write", "data-perimeter-prod-resources", "ec2-defaults", "deny-detection-stop"}, d.staged)
		assert.Equal(t, []string{
			"data-perimeter-org-principals", "deny-baseline-stop", "deny-enable-region", "deny-guardduty-stop", "deny-root-user", "inspector-scans",
			"protect-governance-roles",
		}, d.mirrored)
		assert.NotContains(t, d.staged, "deny-leave-and-close")
		assert.Equal(t, []string{"arn:aws:iam::*:role/break-glass/tabp-break-glass"}, d.statements["DenyBreakGlassRoleChange"].resources)
		assert.Equal(t, "protect-log-vault", d.statements["DenyVaultLogChange"].policy)
		assert.Len(t, d.statements["DenyVaultLogChange"].resources, 4)
		assert.Equal(t, []string{"s3:PutInventoryConfiguration"}, d.statements["DenyVaultInventoryChange"].actions)
		assert.Equal(t, "tabp-break-glass", d.breakGlassRole)
		assert.Equal(t, "/break-glass/", d.breakGlassPath)
		assert.Equal(t, testProject, d.project)
		assert.Equal(t, "tabp-organization", d.trailName)
		assert.Equal(t, "tabp-security-sec-cloudtrail-logs", d.detectionPrefix)
		assert.Equal(t, "tabp-security-sec-guardduty", d.guardDutyNotification)
		assert.Equal(t, []string{
			"arn:aws:cloudwatch:*:*:alarm:tabp-security-sec-guardduty-*", "arn:aws:events:*:*:rule/tabp-security-sec-guardduty",
			"arn:aws:events:*:*:rule/tabp-security-sec-guardduty-*",
		}, d.statements["DenyGuardDutyNotificationChange"].resources)
		assert.Contains(t, d.statements["DenyGuardDutyChange"].values,
			valueUnit{element: elemCondition, operator: "ArnNotLike", key: principalArnKey, value: "arn:aws:iam::${account:security}:role/tabp-security-ci-apply"})
	})

	t.Run("PolicyStaging へ付ける一覧が空なら、試している policy を0件と読み、写しは読む", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, emptyStagedTF())
		assert.Empty(t, d.staged)
		assert.Contains(t, d.mirrored, "data-perimeter-org-principals")
	})

	for name, file := range map[string]string{"OU の宣言": ouFile, "アカウントの対応表": accountsFile} {
		t.Run(name+"が無ければ errHCL で、ファイルが無いことを返す", func(t *testing.T) {
			t.Parallel()

			files := stagingFiles(stagingPoliciesTF)
			delete(files, path.Join(testUsecase, file))
			_, err := readStagingDecl(readFiles(files), testUsecase, testProject)
			require.ErrorIs(t, err, errHCL)
			require.ErrorIs(t, err, os.ErrNotExist)
		})

		t.Run(name+"が HCL として読めなければ errHCL", func(t *testing.T) {
			t.Parallel()

			files := stagingFiles(stagingPoliciesTF)
			files[path.Join(testUsecase, file)] = "locals {\n"
			_, err := readStagingDecl(readFiles(files), testUsecase, testProject)
			require.ErrorIs(t, err, errHCL)
		})
	}

	t.Run("policies.tf が無ければ失敗する", func(t *testing.T) {
		t.Parallel()

		files := stagingFiles(stagingPoliciesTF)
		delete(files, path.Join(testUsecase, policiesFile))
		_, err := readStagingDecl(readFiles(files), testUsecase, testProject)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("main.tf が無ければ失敗する", func(t *testing.T) {
		t.Parallel()

		files := stagingFiles(stagingPoliciesTF)
		delete(files, path.Join(testUsecase, usecaseFile))
		_, err := readStagingDecl(readFiles(files), testUsecase, testProject)
		require.ErrorIs(t, err, errHCL)
	})

	for _, name := range []string{policiesFile, usecaseFile} {
		t.Run(name+" の構文が壊れていれば errHCL", func(t *testing.T) {
			t.Parallel()

			files := stagingFiles(stagingPoliciesTF)
			files[path.Join(testUsecase, name)] = "locals {\n"
			_, err := readStagingDecl(readFiles(files), testUsecase, testProject)
			require.ErrorIs(t, err, errHCL)
			assert.Contains(t, err.Error(), name)
		})
	}

	t.Run("SCP の文の数は、fixture の Sid の数と一致する", func(t *testing.T) {
		t.Parallel()

		assert.Len(t, stagingDeclOf(t, stagingPoliciesTF).statements, len(regexp.MustCompile(`Sid\s+=`).FindAllString(stagingPoliciesTF, -1)))
	})

	sub := func(t *testing.T, old, replacement string) string {
		t.Helper()
		require.Equal(t, 1, strings.Count(stagingPoliciesTF, old), old)

		return strings.Replace(stagingPoliciesTF, old, replacement, 1)
	}

	degenerate := map[string]struct {
		policies func(t *testing.T) string
		want     string
	}{
		"PolicyStaging へ付ける for 式が無い": {func(t *testing.T) string { return sub(t, `"${k}/policy-staging"`, `"${k}/other"`) }, "for 式が 0 件"},
		"PolicyStaging へ付ける for 式が if で絞る": {func(t *testing.T) string {
			return sub(t, `.id } },`, `.id } if k != "" },`)
		}, "if で一覧を絞っています"},
		"attachments が無い": {func(t *testing.T) string { return sub(t, "\tattachments = merge(", "\tother = merge(") }, "attachments"},
		"vault_prefix が無い": {func(t *testing.T) string {
			return sub(t, "\tvault_prefix                    =", "\tother_prefix                    =")
		}, "vault_prefix"},
		"organization_trail_name が無い": {func(t *testing.T) string {
			return sub(t, "\torganization_trail_name         =", "\tother_trail_name                =")
		}, "organization_trail_name"},
		"detection_prefix が無い": {func(t *testing.T) string {
			return sub(t, "\tdetection_prefix                =", "\tother_detection                 =")
		}, "detection_prefix"},
		"guardduty_notification が無い": {func(t *testing.T) string {
			return sub(t, "\tguardduty_notification          =", "\tother_notification              =")
		}, "guardduty_notification"},
		"Sid が literal でない": {func(t *testing.T) string { return sub(t, `Sid = "DenyGuardDutyStop"`, `Sid = local.vault_prefix`) }, "deny-guardduty-stop: 文の Sid が空でない文字列の literal ではありません"},
		"Sid が空":            {func(t *testing.T) string { return sub(t, `Sid = "DenyGuardDutyStop"`, `Sid = ""`) }, "deny-guardduty-stop: 文の Sid が空でない文字列の literal ではありません"},
		"Sid が2つの並び":        {func(t *testing.T) string { return sub(t, `Sid = "DenyGuardDutyStop"`, `Sid = ["a", "b"]`) }, "deny-guardduty-stop: 文の Sid が空でない文字列の literal ではありません"},
		"Action が無い":        {func(t *testing.T) string { return sub(t, `Action = ["guardduty:DeleteDetector"], `, ``) }, "DenyGuardDutyStop が Action か NotAction"},
		"Action が空の並び":      {func(t *testing.T) string { return sub(t, `Action = ["guardduty:DeleteDetector"]`, `Action = []`) }, "DenyGuardDutyStop の Action"},
		"Resource が null": {func(t *testing.T) string {
			return sub(t, `Action = ["guardduty:DeleteDetector"], Resource = "*"`, `Action = ["guardduty:DeleteDetector"], Resource = null`)
		}, "DenyGuardDutyStop の Resource"},
		"Resource が評価できない": {func(t *testing.T) string {
			return sub(t, `Resource = local.stacksets_exec_role_arn_pattern`, `Resource = local.nothing`)
		}, "DenyStackSetsExecutionRoleChange の Resource"},
		"Sid が2つ在る":                    {func(t *testing.T) string { return sub(t, `Sid = "DenyEnableRegion"`, `Sid = "DenyGuardDutyStop"`) }, "Sid DenyGuardDutyStop が2つ"},
		"service_control_policies が無い": {func(t *testing.T) string { return sub(t, "service_control_policies =", "other_policies =") }, "service_control_policies"},
		"service_control_policies が空": {func(t *testing.T) string {
			return sub(t, "service_control_policies = {", "service_control_policies = {}\n  unused = {")
		}, "文がありません"},
		"statements が空": {func(t *testing.T) string {
			return sub(t, `statements = [{ Sid = "DenyRootUser", Action = "*", Resource = "*" }]`, `statements = []`)
		}, "deny-root-user の statements が空でない並びではありません"},
		"statements が並びの式でない": {func(t *testing.T) string {
			return sub(t, `statements = [{ Sid = "DenyRootUser", Action = "*", Resource = "*" }]`, `statements = local.vault_exception`)
		}, "deny-root-user の statements が空でない並びではありません"},
		"statements の要素が object でない": {func(t *testing.T) string {
			return sub(t, `statements = [{ Sid = "DenyRootUser", Action = "*", Resource = "*" }]`, `statements = ["x"]`)
		}, "deny-root-user: 文の Sid が空でない文字列の literal ではありません"},
		"policy の値が object でない": {func(t *testing.T) string {
			return sub(t, `deny-root-user = {
			statements = [{ Sid = "DenyRootUser", Action = "*", Resource = "*" }]
		}`, `deny-root-user = local.vault_exception`)
		}, "deny-root-user: object の式ではありません"},
	}

	for name, tc := range degenerate {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readStagingDecl(readFiles(stagingFiles(tc.policies(t))), testUsecase, testProject)
			require.ErrorIs(t, err, errDeclShape)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func Test_readStagedPolicies(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, attachments string) ([]string, error) {
		t.Helper()

		body, err := parseFile(readFiles(map[string]string{"p.tf": "locals {\n\tattachments = " + attachments + "\n}\n"}), "p.tf")
		require.NoError(t, err)

		return readStagedPolicies(body)
	}

	staged := func(t *testing.T, attachments string) error {
		t.Helper()

		_, err := read(t, attachments)

		return err
	}

	t.Run("attachments の式そのものが for 式なら、その一覧を読む", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, `{ for k in ["a", "b"] : "${k}/policy-staging" => {} }`)
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b"}, got)
	})

	t.Run("一覧が空なら、空を返す", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, `merge({ for k in [] : "${k}/policy-staging" => {} }, {})`)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("key の無い for 式が混じっても、PolicyStaging へ付ける for 式を読む", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, `merge({ for k in ["a"] : "${k}/policy-staging" => {} }, { x = [for k in ["z"] : "${k}/policy-staging"] })`)
		require.NoError(t, err)
		assert.Equal(t, []string{"a"}, got)
	})

	t.Run("key の無い for 式だけなら errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := staged(t, `{ x = [for k in ["z"] : "${k}/policy-staging"] }`)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "PolicyStaging へ付ける for 式が 0 件")
	})

	t.Run("PolicyStaging へ付ける for 式を条件式で包めば errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := staged(t, `merge({}, true ? { for k in ["a"] : "${k}/policy-staging" => {} } : {})`)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "attachments の式そのものでも merge の引数の直下でもありません")
	})

	t.Run("PolicyStaging へ付ける for 式を入れ子の merge で包めば errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := staged(t, `merge({}, merge({ for k in ["a"] : "${k}/policy-staging" => {} }))`)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "attachments の式そのものでも merge の引数の直下でもありません")
	})

	t.Run("PolicyStaging へ付ける for 式を merge 以外の関数で包めば errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := staged(t, `merge({}, tomap({ for k in ["a"] : "${k}/policy-staging" => {} }))`)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "attachments の式そのものでも merge の引数の直下でもありません")
	})

	t.Run("一覧が literal でなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, staged(t, `{ for k in local.x : "${k}/policy-staging" => {} }`), errDeclShape)
	})

	for name, coll := range map[string]string{
		"条件式":     `false ? ["a"] : []`,
		"文字列単体":   `"a"`,
		"変数の参照":   `local.x`,
		"補間を含む要素": `["a", "${local.x}"]`,
		"評価すると並び": `concat(["a"], [])`,
	} {
		t.Run("一覧の字面が"+name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			err := staged(t, `{ for k in `+coll+` : "${k}/policy-staging" => {} }`)
			require.ErrorIs(t, err, errDeclShape)
			assert.Contains(t, err.Error(), "文字列の literal の並びではありません")
		})
	}

	t.Run("一覧の要素が文字列でなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, staged(t, `{ for k in ["a", 1] : "${k}/policy-staging" => {} }`), errDeclShape)
	})

	t.Run("attachments が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		body, err := parseFile(readFiles(map[string]string{"p.tf": "locals {\n\tother = 1\n}\n"}), "p.tf")
		require.NoError(t, err)
		_, err = readStagedPolicies(body)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("PolicyStaging へ付ける for 式が2つ在れば errDeclShape", func(t *testing.T) {
		t.Parallel()

		body, err := parseFile(readFiles(map[string]string{"p.tf": `locals {
	attachments = merge(
		{ for k in ["a"] : "${k}/policy-staging" => {} },
		{ for k in ["b"] : "${k}/policy-staging" => {} },
	)
}
`}), "p.tf")
		require.NoError(t, err)
		_, err = readStagedPolicies(body)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "PolicyStaging へ付ける for 式が 2 件")
	})
}

func Test_literalStringTuple(t *testing.T) {
	t.Parallel()

	parse := func(t *testing.T, src string) hclsyntax.Expression {
		t.Helper()

		e, d := hclsyntax.ParseExpression([]byte(src), "e.hcl", hcl.InitialPos)
		require.False(t, d.HasErrors(), d.Error())

		return e
	}

	for src, want := range map[string][]string{`[]`: {}, `["a", "b"]`: {"a", "b"}} {
		t.Run(src+" は要素を返す", func(t *testing.T) {
			t.Parallel()

			got, ok := literalStringTuple(parse(t, src))
			require.True(t, ok)
			assert.Equal(t, want, got)
		})
	}

	for _, src := range []string{`false ? ["a"] : []`, `"a"`, `local.x`, `["a", "${local.x}"]`, `["a", 1]`, `["a", null]`, `concat(["a"], [])`} {
		t.Run(src+" は受けない", func(t *testing.T) {
			t.Parallel()

			_, ok := literalStringTuple(parse(t, src))
			assert.False(t, ok)
		})
	}
}

func Test_readSandboxMirror(t *testing.T) {
	t.Parallel()

	const (
		targets = `{
		b = ["Security", "Sandbox"]
		a = ["Sandbox"]
		c = ["Prod"]
	}`
		mirror = `{ for p, ous in local.final_targets : "${p}/policy-staging-sandbox" => {} if contains(ous, "Sandbox") }`
	)

	read := func(t *testing.T, finalTargets, attachments string) ([]string, error) {
		t.Helper()

		src := "locals {\n"
		if finalTargets != "" {
			src += "\tfinal_targets = " + finalTargets + "\n"
		}

		src += "\tattachments = " + attachments + "\n}\n"

		body, err := parseFile(readFiles(map[string]string{"p.tf": src}), "p.tf")
		require.NoError(t, err)

		return readSandboxMirror(body)
	}

	t.Run("最終の付け先に Sandbox を含む policy を整列して読む", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, targets, "merge({}, "+mirror+")")
		require.NoError(t, err)
		assert.Equal(t, []string{"a", "b"}, got)
	})

	t.Run("広げた policy が無ければ空を返す", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, `{}`, "merge({}, "+mirror+")")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("Sandbox を含む policy が無ければ空を返す", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, `{ c = ["Prod"] }`, "merge({}, "+mirror+")")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, c := range map[string]struct{ targets, attachments string }{
		"final_targets が無い":                           {"", "merge({}, " + mirror + ")"},
		"final_targets が literal でない":                 {"var.x", "merge({}, " + mirror + ")"},
		"final_targets が object でない":                  {`["Sandbox"]`, "merge({}, " + mirror + ")"},
		"付け先の並びが空":                                    {`{ a = [] }`, "merge({}, " + mirror + ")"},
		"付け先の並びが文字列の並びでない":                            {`{ a = [1] }`, "merge({}, " + mirror + ")"},
		"attachments が merge でない":                     {targets, mirror},
		"Sandbox を含む policy を付ける for 式が無い":            {targets, "merge({})"},
		"Sandbox を含む policy を付ける for 式が2つ在る":          {targets, "merge(" + mirror + ", " + mirror + ")"},
		"Sandbox を含む policy を付ける for 式が入れ子の merge の中": {targets, "merge(merge(" + mirror + "))"},
		"for 式が final_targets でない local を回す":          {targets, `merge({ for p, ous in local.other : "${p}/policy-staging-sandbox" => {} })`},
		"for 式が条件を持たない":                               {targets, `merge({ for p, ous in local.final_targets : "${p}/policy-staging-sandbox" => {} })`},
		"for 式の条件が Sandbox を含まないもの":                   {targets, `merge({ for p, ous in local.final_targets : "${p}/policy-staging-sandbox" => {} if !contains(ous, "Sandbox") })`},
		"for 式の条件が別の OU":                              {targets, `merge({ for p, ous in local.final_targets : "${p}/policy-staging-sandbox" => {} if contains(ous, "Prod") })`},
		"for 式の条件が contains でない":                      {targets, `merge({ for p, ous in local.final_targets : "${p}/policy-staging-sandbox" => {} if true })`},
		"for 式の条件が for 式の値の変数を見ない":                    {targets, `merge({ for p, ous in local.final_targets : "${p}/policy-staging-sandbox" => {} if contains(local.x, "Sandbox") })`},
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := read(t, c.targets, c.attachments)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_containsSandbox(t *testing.T) {
	t.Parallel()

	for src, want := range map[string]bool{
		`contains(ous, "Sandbox")`:    true,
		`contains(ous, "Prod")`:       false,
		`!contains(ous, "Sandbox")`:   false,
		`contains(other, "Sandbox")`:  false,
		`contains(ous.x, "Sandbox")`:  false,
		`contains(ous, var.sandbox)`:  false,
		`contains(ous)`:               false,
		`anytrue([ous == "Sandbox"])`: false,
	} {
		t.Run(src+" を判定する", func(t *testing.T) {
			t.Parallel()

			e, d := hclsyntax.ParseExpression([]byte(src), "x.tf", hcl.InitialPos)
			require.False(t, d.HasErrors())
			assert.Equal(t, want, containsSandbox(e, "ous"))
		})
	}

	t.Run("条件が無ければ false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, containsSandbox(nil, "ous"))
	})
}

func Test_traversesLocal(t *testing.T) {
	t.Parallel()

	for src, want := range map[string]bool{
		"local.final_targets":    true,
		"local.other":            false,
		"var.final_targets":      false,
		"local.final_targets.a":  false,
		`local["final_targets"]`: false,
		"(local.final_targets)":  false,
		`{ a = ["Sandbox"] }`:    false,
	} {
		t.Run(src+" を判定する", func(t *testing.T) {
			t.Parallel()

			e, d := hclsyntax.ParseExpression([]byte(src), "x.tf", hcl.InitialPos)
			require.False(t, d.HasErrors())
			assert.Equal(t, want, traversesLocal(e, "final_targets"))
		})
	}
}

func Test_keyEndsWith(t *testing.T) {
	t.Parallel()

	t.Run("template の最後の literal だけを見る", func(t *testing.T) {
		t.Parallel()

		body, err := parseFile(readFiles(map[string]string{"p.tf": `locals {
	a = { for k in [] : "${k}/policy-staging" => 1 }
	b = { for k in [] : "${k}/policy-staging-x" => 1 }
	c = { for k in [] : k => 1 }
}
`}), "p.tf")
		require.NoError(t, err)

		got := map[string]bool{}
		for _, name := range []string{"a", "b", "c"} {
			attr, err := singleLocal(body, name)
			require.NoError(t, err)

			got[name] = keyEndsWith(attr.Expr.(*hclsyntax.ForExpr).KeyExpr, "/policy-staging")
		}

		assert.Equal(t, map[string]bool{"a": true, "b": false, "c": false}, got)
	})
}

func Test_readSCPStatements(t *testing.T) {
	t.Parallel()

	scps := func(t *testing.T, value string) error {
		t.Helper()

		src := "locals {\n\tservice_control_policies = " + value + "\n}\n"

		body, err := parseFile(readFiles(map[string]string{"p.tf": src}), "p.tf")
		require.NoError(t, err)

		_, _, err = readSCPStatements(body, testSCPContext(t, src))

		return err
	}

	degenerate := map[string]string{
		"object の式でない":         `[1]`,
		"文が1つも無い":              `{}`,
		"policy の key が文字列でない": `{ (1) = { statements = [{ Sid = "A", Action = "a:B", Resource = "*" }] } }`,
		"statements が無い":       `{ a = { other = 1 } }`,
	}

	for name, value := range degenerate {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, scps(t, value), errDeclShape)
		})
	}

	t.Run("policy ごとの Sid を宣言の順に持つ", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, stagingPoliciesTF)
		assert.Equal(t, []string{"DenyBreakGlassRoleChange", "DenyStackSetsExecutionRoleChange", "DenyBootstrapReadRoleChange"}, d.sids["protect-governance-roles"])
	})
}

func Test_readStatement(t *testing.T) {
	t.Parallel()

	statement := func(t *testing.T, src string) (string, stagingStatement, error) {
		t.Helper()

		e, d := hclsyntax.ParseExpression([]byte(src), "s.tf", hcl.InitialPos)
		require.False(t, d.HasErrors())

		return readStatement(e, testSCPContext(t, "locals {\n\tp = \"arn:x\"\n}\n"))
	}

	t.Run("Resource を文脈で評価し、値の一覧にも持つ", func(t *testing.T) {
		t.Parallel()

		sid, s, err := statement(t, `{ Sid = "A", Effect = "Deny", Action = ["a:B", "a:C"], Resource = local.p }`)
		require.NoError(t, err)
		assert.Equal(t, "A", sid)
		assert.Equal(t, stagingStatement{
			actions: []string{"a:B", "a:C"}, resources: []string{"arn:x"},
			values: []valueUnit{{element: elemResource, value: "arn:x"}},
		}, s)
	})

	t.Run("NotResource を notResources と値の一覧に持ち、resources を持たない", func(t *testing.T) {
		t.Parallel()

		_, s, err := statement(t, `{ Sid = "A", Action = "a:B", NotResource = ["arn:y", local.p] }`)
		require.NoError(t, err)
		assert.Equal(t, stagingStatement{
			actions: []string{"a:B"}, notResources: []string{"arn:y", "arn:x"},
			values: []valueUnit{{element: elemNotResource, value: "arn:y"}, {element: elemNotResource, value: "arn:x"}},
		}, s)
	})

	t.Run("Condition の値を、アカウントの記号に置き換えて値の一覧に持つ", func(t *testing.T) {
		t.Parallel()

		_, s, err := statement(t, `{ Sid = "A", Action = "a:B", Resource = "*", Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::${aws_organizations_account.this["security"].id}:role/x" } } }`)
		require.NoError(t, err)
		assert.Equal(t, []valueUnit{
			{element: elemResource, value: "*"},
			{element: elemCondition, operator: "ArnNotLike", key: principalArnKey, value: "arn:aws:iam::${account:security}:role/x"},
		}, s.values)
	})

	degenerate := map[string]string{
		"Sid が空":                        `{ Sid = "", Action = "a:B", Resource = "*" }`,
		"Sid が2つの並び":                    `{ Sid = ["A", "B"], Action = "a:B", Resource = "*" }`,
		"Action が空の並び":                  `{ Sid = "A", Action = [], Resource = "*" }`,
		"Resource が空の並び":                `{ Sid = "A", Action = "a:B", Resource = [] }`,
		"Resource が評価できない":              `{ Sid = "A", Action = "a:B", Resource = local.nothing }`,
		"Sid が2回書かれる":                   `{ Sid = "A", Sid = "B", Action = "a:B", Resource = "*" }`,
		"Action も NotAction も無い":        `{ Sid = "A", Resource = "*" }`,
		"Action と NotAction の両方を持つ":     `{ Sid = "A", Action = "a:B", NotAction = "a:C", Resource = "*" }`,
		"Action が2回で NotAction が1回":     `{ Sid = "A", Action = "a:B", Action = "a:C", NotAction = "a:D", Resource = "*" }`,
		"NotAction が2回で Action が1回":     `{ Sid = "A", Action = "a:B", NotAction = "a:C", NotAction = "a:D", Resource = "*" }`,
		"NotAction に空の文字列":              `{ Sid = "A", NotAction = ["iam:*", ""], Resource = "*" }`,
		"NotAction が2回":                 `{ Sid = "A", NotAction = "a:C", NotAction = "a:D", Resource = "*" }`,
		"NotAction が空の並び":               `{ Sid = "A", NotAction = [], Resource = "*" }`,
		"NotAction が literal でない":       `{ Sid = "A", NotAction = local.p, Resource = "*" }`,
		"Resource も NotResource も無い":    `{ Sid = "A", Action = "a:B" }`,
		"Resource と NotResource の両方を持つ": `{ Sid = "A", Action = "a:B", Resource = "*", NotResource = "arn:y" }`,
		"NotResource が空の並び":             `{ Sid = "A", Action = "a:B", NotResource = [] }`,
		"Resource に空の文字列":               `{ Sid = "A", Action = "a:B", Resource = ["*", ""] }`,
		"読まない key を持つ":                  `{ Sid = "A", Action = "a:B", Resource = "*", Principal = "*" }`,
		"Effect が Deny でない":             `{ Sid = "A", Effect = "Allow", Action = "a:B", Resource = "*" }`,
		"Condition が2回書かれる":             `{ Sid = "A", Action = "a:B", Resource = "*", Condition = { Null = { "k" = "true" } }, Condition = { Null = { "k" = "true" } } }`,
		"Condition が評価できない":             `{ Sid = "A", Action = "a:B", Resource = "*", Condition = local.nothing }`,
		"Condition の形が違う":               `{ Sid = "A", Action = "a:B", Resource = "*", Condition = { Null = "true" } }`,
	}

	for name, src := range degenerate {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, _, err := statement(t, src)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("NotAction の文は、拒まない Action を notActions に持ち、actions を持たない", func(t *testing.T) {
		t.Parallel()

		sid, s, err := statement(t, `{ Sid = "A", NotAction = ["iam:*", "sts:*"], Resource = "*" }`)
		require.NoError(t, err)
		assert.Equal(t, "A", sid)
		assert.Equal(t, stagingStatement{notActions: []string{"iam:*", "sts:*"}, resources: []string{"*"}, values: []valueUnit{{element: elemResource, value: "*"}}}, s)
	})

	t.Run("Action と Resource は文字列でも並びでも受ける", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, stagingPoliciesTF)
		assert.Equal(t, []string{"account:EnableRegion"}, d.statements["DenyEnableRegion"].actions)
		assert.Equal(t, []string{"*"}, d.statements["DenyEnableRegion"].resources)
	})
}

func Test_objectItemCount(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want int
	}{
		"無い":          {`{ A = 1 }`, 0},
		"1つ":          {`{ A = 1, B = 2 }`, 1},
		"2つ":          {`{ B = 1, B = 2 }`, 2},
		"object でない式": {`["B"]`, 0},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e, d := hclsyntax.ParseExpression([]byte(c.src), "s.tf", hcl.InitialPos)
			require.False(t, d.HasErrors())
			assert.Equal(t, c.want, objectItemCount(e, "B"))
		})
	}
}

func Test_objectItem(t *testing.T) {
	t.Parallel()

	t.Run("object の式でなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		body, err := parseFile(readFiles(map[string]string{"p.tf": "locals {\n  a = [1]\n}\n"}), "p.tf")
		require.NoError(t, err)

		attr, err := singleLocal(body, "a")
		require.NoError(t, err)

		_, err = objectItem(attr.Expr, "x")
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_objectItemStrings(t *testing.T) {
	t.Parallel()

	t.Run("文字列でない要素を含めば errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readStagingDecl(readFiles(stagingFiles(strings.Replace(stagingPoliciesTF, `Action = "account:EnableRegion"`, `Action = ["account:EnableRegion", 1]`, 1))), testUsecase, testProject)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_stringList(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		v    cty.Value
		want []string
		err  bool
	}{
		"文字列は1要素":      {cty.StringVal("a"), []string{"a"}, false},
		"tuple は要素の並び": {cty.TupleVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b")}), []string{"a", "b"}, false},
		"空の tuple は空":  {cty.EmptyTupleVal, nil, false},
		"null は誤り":     {cty.NullVal(cty.String), nil, true},
		"未知の値は誤り":      {cty.UnknownVal(cty.String), nil, true},
		"数は誤り":         {cty.NumberIntVal(1), nil, true},
		"object は誤り":   {cty.ObjectVal(map[string]cty.Value{"a": cty.StringVal("b")}), nil, true},
		"null の要素は誤り":  {cty.TupleVal([]cty.Value{cty.NullVal(cty.String)}), nil, true},
		"数の要素は誤り":      {cty.TupleVal([]cty.Value{cty.NumberIntVal(1)}), nil, true},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := stringList(tc.v)
			if tc.err {
				require.ErrorIs(t, err, errDeclShape)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("null は errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readStagingDecl(readFiles(stagingFiles(strings.Replace(stagingPoliciesTF, `Action = "account:EnableRegion"`, `Action = null`, 1))), testUsecase, testProject)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_stagingStatement_covers(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		s      stagingStatement
		action string
		want   bool
	}{
		"Action の一覧の glob に当たれば拒む":         {stagingStatement{actions: []string{"logs:Delete*"}}, "logs:DeleteRetentionPolicy", true},
		"Action の一覧は大文字と小文字を区別しない":         {stagingStatement{actions: []string{"LOGS:deleteretentionpolicy"}}, "logs:DeleteRetentionPolicy", true},
		"Action の一覧に当たらなければ拒まない":           {stagingStatement{actions: []string{"logs:Delete*"}}, "logs:DescribeLogGroups", false},
		"NotAction の一覧に当たらなければ拒む":          {stagingStatement{notActions: []string{"iam:*", "sts:*"}}, "logs:DescribeLogGroups", true},
		"NotAction の一覧の glob に当たれば拒まない":    {stagingStatement{notActions: []string{"iam:*", "sts:*"}}, "sts:GetCallerIdentity", false},
		"NotAction の一覧は大文字と小文字を区別しない":      {stagingStatement{notActions: []string{"IAM:*"}}, "iam:ListRoles", false},
		"Action も NotAction も持たない文は何も拒まない": {stagingStatement{}, "logs:DescribeLogGroups", false},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, c.s.covers(c.action))
		})
	}
}

func Test_stagingNames_probeName(t *testing.T) {
	t.Parallel()

	t.Run("project に固定の末尾を付ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "tabp-staging-probe", stagingNamesOf(t).probeName())
		assert.Equal(t, "other-staging-probe", stagingNames{project: "other"}.probeName())
	})
}

func Test_stagingNames_arn(t *testing.T) {
	t.Parallel()

	t.Run("partition と資格情報のアカウントで ARN を組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "arn:aws:logs:"+testRegion+":"+stagingAccount+":x", stagingNamesOf(t).arn("logs", testRegion, "x"))
		assert.Equal(t, "arn:aws-us-gov:logs:us-gov-west-1:210987654321:x",
			stagingNames{partition: "aws-us-gov", account: "210987654321"}.arn("logs", "us-gov-west-1", "x"))
	})

	t.Run("region が空なら、region の欄を空にする", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "arn:aws:iam::"+stagingAccount+":role/x", stagingNamesOf(t).arn("iam", "", "role/x"))
	})
}

func Test_stagingNames_detectionName(t *testing.T) {
	t.Parallel()

	t.Run("宣言の detection_prefix に固定の末尾を付ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, stagingDetectionNm, stagingNamesOf(t).detectionName())
	})
}

func Test_stagingNames_notificationName(t *testing.T) {
	t.Parallel()

	t.Run("宣言の guardduty_notification に固定の末尾を付ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, stagingNotificationNm, stagingNamesOf(t).notificationName())
	})

	t.Run("接頭辞に - を続けた名前である", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)
		assert.True(t, strings.HasPrefix(n.notificationName(), n.decl.guardDutyNotification+"-"), n.notificationName())
	})
}

func Test_stagingNames_trailARN(t *testing.T) {
	t.Parallel()

	t.Run("資格情報のアカウントと region の、宣言の組織の trail の名前の ARN を組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, stagingTrailARN, stagingNamesOf(t).trailARN())
	})
}

func Test_inspectorFilterARN(t *testing.T) {
	t.Parallel()

	t.Run("資格情報のアカウントが持つ、存在しないはずの名前の filter の ARN を組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, stagingFilterARN, inspectorFilterARN(stagingNamesOf(t)))
	})
}

func Test_findingAggregatorARN(t *testing.T) {
	t.Parallel()

	t.Run("資格情報のアカウントの、存在しないはずの ID の集約の ARN を組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, stagingAggregator, findingAggregatorARN(stagingNamesOf(t)))
	})
}

func Test_alarmProbe(t *testing.T) {
	t.Parallel()

	p := alarmProbe("XSid", func(stagingNames) string { return "some-alarm" })
	describe := "cloudwatch describe-alarms --alarm-names some-alarm --alarm-types MetricAlarm CompositeAlarm LogAlarm"
	pre := func(t *testing.T, res awsResult) (string, error) {
		t.Helper()

		return p.pre(testClient(newFakeAWS(t, map[string]awsResult{describe: res})), stagingNamesOf(t))
	}

	t.Run("存在しない alarm の削除を名指す", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)
		assert.Equal(t, []string{"cloudwatch", "delete-alarms", "--alarm-names", "some-alarm"}, p.args(n))
		assert.Equal(t, "arn:aws:cloudwatch:"+testRegion+":"+stagingAccount+":alarm:some-alarm", p.resource(n))
		assert.Equal(t, "cloudwatch:DeleteAlarms", p.action)
		assert.Equal(t, "DeleteAlarms", p.operation)
		assert.Equal(t, "deny-detection-stop", p.policy)
		assert.Equal(t, "XSid", p.sid)
	})

	t.Run("3つの種類のどれにも alarm が無ければ試す", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, ok(`{"MetricAlarms":[],"CompositeAlarms":[],"LogAlarms":[]}`))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	for kind, resp := range map[string]string{
		"metric alarm":    `{"MetricAlarms":[{}],"CompositeAlarms":[],"LogAlarms":[]}`,
		"composite alarm": `{"MetricAlarms":[],"CompositeAlarms":[{}],"LogAlarms":[]}`,
		"log alarm":       `{"MetricAlarms":[],"CompositeAlarms":[],"LogAlarms":[{}]}`,
	} {
		t.Run(kind+" だけが在っても試さない", func(t *testing.T) {
			t.Parallel()

			skip, err := pre(t, ok(resp))
			require.NoError(t, err)
			assert.Equal(t, "alarm some-alarm が在る", skip)
		})
	}

	t.Run("種類の欄が1つも無い応答は、無いと確かめられないので試さない", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, ok(`{}`))
		require.NoError(t, err)
		assert.Equal(t, "alarm some-alarm が在る", skip)
	})

	t.Run("空の種類の欄を省いた応答でも試す", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, ok(`{"MetricAlarms":[]}`))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	t.Run("alarm の読み取りが拒まれれば、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, fail(t, "An error occurred (AccessDenied) when calling the DescribeAlarms operation: x"))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, skip)
	})
}

func Test_deleteRolePolicyProbe(t *testing.T) {
	t.Parallel()

	p := deleteRolePolicyProbe("x-policy", "XSid", func(stagingNames) string { return "some-role" })
	list := "iam list-role-policies --role-name some-role"

	t.Run("role の、存在しない inline policy の削除を名指す", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)
		assert.Equal(t, []string{"iam", "delete-role-policy", "--role-name", "some-role", "--policy-name", "tabp-staging-probe"}, p.args(n))
		assert.Equal(t, "arn:aws:iam::"+stagingAccount+":role/some-role", p.resource(n))
		assert.Equal(t, "iam:DeleteRolePolicy", p.action)
		assert.Equal(t, "DeleteRolePolicy", p.operation)
		assert.Equal(t, "x-policy", p.policy)
		assert.Equal(t, "XSid", p.sid)
	})

	t.Run("role が無ければ試す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{list: fail(t, "An error occurred (NoSuchEntity) when calling the ListRolePolicies operation: x")})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	t.Run("role が同じ名前の inline policy を持てば試さない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{list: ok(`{"PolicyNames":["tabp-staging-probe"]}`)})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Equal(t, "role some-role が inline policy tabp-staging-probe を持つ", skip)
	})

	t.Run("role が在っても、その名前の inline policy が無ければ試す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{list: ok(`{"PolicyNames":["other"]}`)})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	// 失敗の本文に NoSuchEntity の文字が在っても、error code が違えば role が無いと読まない。
	t.Run("error code が NoSuchEntity でない失敗は、本文が NoSuchEntity を含んでもその失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{list: fail(t, "An error occurred (AccessDenied) when calling the ListRolePolicies operation: User: arn:aws:sts::1:assumed-role/r/NoSuchEntity is not authorized")})
		_, err := p.pre(testClient(f), stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("NoSuchEntity でも、ほかの操作の失敗なら role が無いと読まない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{list: fail(t, "An error occurred (NoSuchEntity) when calling the GetRole operation: x")})
		_, err := p.pre(testClient(f), stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("role の読み取りが拒まれれば、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{list: fail(t, "An error occurred (AccessDenied) when calling the ListRolePolicies operation: x")})
		_, err := p.pre(testClient(f), stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_absentProbe(t *testing.T) {
	t.Parallel()

	p := absentProbe(stagingProbe{policy: "x-policy", sid: "XSid", action: "svc:DeleteThing", operation: "DeleteThing"}, "ThingNotFound", "GetThing",
		func(n stagingNames) []string { return []string{"svc", "get-thing", "--name", n.probeName()} },
		func(n stagingNames) string { return "thing " + n.probeName() })
	get := "svc get-thing --name tabp-staging-probe"

	t.Run("要求の欄はそのまま保つ", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "x-policy", p.policy)
		assert.Equal(t, "XSid", p.sid)
		assert.Equal(t, "svc:DeleteThing", p.action)
		assert.Equal(t, "DeleteThing", p.operation)
	})

	t.Run("対象が無ければ試す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{get: fail(t, "An error occurred (ThingNotFound) when calling the GetThing operation: x")})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	t.Run("対象が在れば試さない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{get: ok(`{}`)})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Equal(t, "thing tabp-staging-probe が在る", skip)
	})

	t.Run("無いことを示す code でない失敗は、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{get: fail(t, "An error occurred (AccessDeniedException) when calling the GetThing operation: x")})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, skip)
	})

	// 部分一致で読むと、別の失敗を「無い」と読んで、在るかもしれない対象へ要求を打つ。
	t.Run("message に code の名前が現れるだけの別の失敗は、無いと読まずにその失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{get: fail(t, "An error occurred (AccessDeniedException) when calling the GetThing operation: ThingNotFound")})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, skip)
	})

	t.Run("code が notFound を接頭辞に持つだけの別の code は、無いと読まずにその失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{get: fail(t, "An error occurred (ThingNotFoundExtra) when calling the GetThing operation: x")})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, skip)
	})

	t.Run("別の操作の失敗の code は、無いと読まずにその失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{get: fail(t, "An error occurred (ThingNotFound) when calling the GetOther operation: x")})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, skip)
	})
}

func Test_securityHubNotSubscribed(t *testing.T) {
	t.Parallel()

	line := "An error occurred (InvalidAccessException) when calling the DescribeHub operation: Account " + stagingAccount +
		" is not subscribed to AWS Security Hub CSPM"

	t.Run("account の未購読の文とちょうど一致すれば true。末尾の句点と前後の空白は許す", func(t *testing.T) {
		t.Parallel()

		assert.True(t, securityHubNotSubscribed(line, stagingAccount))
		assert.True(t, securityHubNotSubscribed(" "+line+".\n", stagingAccount))
	})

	t.Run("aws CLI の前置き aws: [ERROR]: の付いた文も true", func(t *testing.T) {
		t.Parallel()

		assert.True(t, securityHubNotSubscribed("aws: [ERROR]: "+line, stagingAccount))
		assert.True(t, securityHubNotSubscribed("aws: [ERROR]: "+line+".", stagingAccount))
	})

	t.Run("別の account・前置き・後ろの続きは false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, securityHubNotSubscribed(line, "other"))
		assert.False(t, securityHubNotSubscribed("aws: [ERROR]: "+line[:len(line)-len(" is not subscribed to AWS Security Hub CSPM")-len(stagingAccount)]+"other is not subscribed to AWS Security Hub CSPM", stagingAccount))
		assert.False(t, securityHubNotSubscribed("x "+line, stagingAccount))
		assert.False(t, securityHubNotSubscribed("aws: [ERROR] "+line, stagingAccount))
		assert.False(t, securityHubNotSubscribed("aws: [ERROR]: aws: [ERROR]: "+line, stagingAccount))
		assert.False(t, securityHubNotSubscribed(line+" in this Region", stagingAccount))
		assert.False(t, securityHubNotSubscribed(line+"..", stagingAccount))
	})
}

func Test_macieNotEnabled(t *testing.T) {
	t.Parallel()

	line := "An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: Macie is not enabled."

	t.Run("Macie が有効でない文とちょうど一致すれば true。aws CLI の前置きと前後の空白は許す", func(t *testing.T) {
		t.Parallel()

		assert.True(t, macieNotEnabled(line))
		assert.True(t, macieNotEnabled("aws: [ERROR]: "+line))
		assert.True(t, macieNotEnabled(" "+line+"\n"))
	})

	t.Run("権限不足・別の operation・別の code・句点の欠け・後ろの続きは false", func(t *testing.T) {
		t.Parallel()

		for _, l := range []string{
			"An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: User: arn:aws:sts::" + stagingAccount + ":assumed-role/x/y is not authorized to perform: macie2:GetFindingsFilter",
			"An error occurred (AccessDeniedException) when calling the UpdateFindingsFilter operation: Macie is not enabled.",
			"An error occurred (ValidationException) when calling the GetFindingsFilter operation: Macie is not enabled.",
			"An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: Macie is not enabled",
			line + " in this Region",
			"x " + line,
		} {
			assert.False(t, macieNotEnabled(l), l)
		}
	})
}

func Test_findingsFilterPre(t *testing.T) {
	t.Parallel()

	get := "macie2 get-findings-filter --id " + stagingFindingsFilterID

	pre := func(t *testing.T, r awsResult) (string, error) {
		t.Helper()

		return findingsFilterPre(testClient(newFakeAWS(t, map[string]awsResult{get: r})), stagingNamesOf(t))
	}

	// Macie が有効なアカウントは、hyphen の無い 32 桁の hex を ValidationException で弾き、前提を読めなくする。
	t.Run("ID は hyphen を含む UUID の形", func(t *testing.T) {
		t.Parallel()

		assert.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, stagingFindingsFilterID)
	})

	t.Run("filter が在れば試さない", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, ok(`{}`))
		require.NoError(t, err)
		assert.Equal(t, "Macie の findings filter "+stagingFindingsFilterID+" が在る", skip)
	})

	t.Run("成功の応答が JSON の object でなければ errAWSResponse で、在るとは読まない", func(t *testing.T) {
		t.Parallel()

		for _, out := range []string{"", "null", "[]", "{not json"} {
			skip, err := pre(t, ok(out))
			require.ErrorIs(t, err, errAWSResponse, out)
			assert.Empty(t, skip, out)
		}
	})

	// 実際の試しの宣言を runStagingProbe に渡し、前提の結果で更新の要求を打つか打たないかを見る。
	t.Run("試しの宣言は、filter が無いと確かめられたときだけ更新の要求を1回打つ", func(t *testing.T) {
		t.Parallel()

		j := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.sid == "DenyMacieChange" })
		require.GreaterOrEqual(t, j, 0)
		probe := stagingProbes[j]
		update := "macie2 update-findings-filter --id " + stagingFindingsFilterID

		for name, tc := range map[string]struct {
			read   awsResult
			writes int
		}{
			"有効でない": {fail(t, "aws: [ERROR]: An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: Macie is not enabled."), 1},
			// Macie が有効なアカウントで、UUID の形の存在しない ID に返る応答の形（T1′ の後に sandbox で観測した）。
			"有効で filter が無い": {fail(t, "\naws: [ERROR]: An error occurred (ResourceNotFoundException) when calling the GetFindingsFilter operation: Resource not found. Verify any provided IDs are correct.\n"), 1},
			"ID の形が弾かれる":     {fail(t, "\naws: [ERROR]: An error occurred (ValidationException) when calling the GetFindingsFilter operation: Invalid filter id provided.\n"), 0},
			"権限不足":           {fail(t, "An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: User: x is not authorized to perform: macie2:GetFindingsFilter"), 0},
			"別の operation":   {fail(t, "An error occurred (ResourceNotFoundException) when calling the GetFindings operation: x"), 0},
			"起動の失敗":          {awsResult{err: xerrors.New("exec: aws: not found"), stderr: "Macie is not enabled."}, 0},
		} {
			f := newFakeAWS(t, map[string]awsResult{get: tc.read, update: fail(t, deniedBy(probe, "service control"))})

			var out bytes.Buffer

			_ = runStagingProbe(testClient(f, "macie2 update-findings-filter"), newReport(&out, "t"), probe, stagingNamesOf(t))

			calls := f.joined()
			updates := 0

			for _, c := range calls {
				if c == update {
					updates++
				}
			}

			assert.Equal(t, tc.writes, updates, name)
			require.NotEmpty(t, calls, name)
			assert.Equal(t, get, calls[0], name)
		}
	})

	t.Run("ResourceNotFoundException なら試す", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, fail(t, "An error occurred (ResourceNotFoundException) when calling the GetFindingsFilter operation: x"))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	// sandbox の 2 つのリージョンで実際に返った文（2026-12-11）。
	t.Run("Macie が有効でない文なら、filter は在りえないので試す", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, fail(t, "aws: [ERROR]: An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: Macie is not enabled."))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	// code と operation の組の両方を見る。どちらか一方だけが合う失敗は、filter が無いことの根拠にならない。
	t.Run("ResourceNotFoundException でも operation が違えば、試さずにその失敗を返す", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, fail(t, "An error occurred (ResourceNotFoundException) when calling the GetFindings operation: x"))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, skip)
	})

	// 引数を1つの文字列に組み違えても、空白で繋いだ比較は通る。生の引数の列で見る。
	t.Run("読み取りと要求の引数は、--id と ID を別の引数として渡す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{get: fail(t, "An error occurred (ResourceNotFoundException) when calling the GetFindingsFilter operation: x")})
		_, err := findingsFilterPre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		require.Len(t, f.calls, 1)
		i := slices.Index(f.calls[0], "--id")
		require.GreaterOrEqual(t, i, 2)
		assert.Equal(t, []string{"macie2", "get-findings-filter", "--id", stagingFindingsFilterID}, f.calls[0][i-2:i+2])

		j := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.sid == "DenyMacieChange" })
		require.GreaterOrEqual(t, j, 0)
		assert.Equal(t, []string{"macie2", "update-findings-filter", "--id", stagingFindingsFilterID}, stagingProbes[j].args(stagingNamesOf(t)))
	})

	t.Run("権限不足の AccessDeniedException は、試さずにその失敗を返す", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, fail(t, "An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: User: x is not authorized to perform: macie2:GetFindingsFilter"))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, skip)
	})

	t.Run("aws を起動できなければ、stderr が有効でない文でも起動の失敗を返す", func(t *testing.T) {
		t.Parallel()

		skip, err := pre(t, awsResult{err: xerrors.New("exec: aws: not found"), stderr: "An error occurred (AccessDeniedException) when calling the GetFindingsFilter operation: Macie is not enabled."})
		require.ErrorIs(t, err, errAWSStart)
		assert.Empty(t, skip)
	})
}

func Test_findingAggregatorPre(t *testing.T) {
	t.Parallel()

	get := "securityhub get-finding-aggregator --finding-aggregator-arn " + stagingAggregator
	hub := "securityhub describe-hub"
	notSubscribed := func(operation string) awsResult {
		return fail(t, "An error occurred (InvalidAccessException) when calling the "+operation+" operation: Account "+stagingAccount+" is not subscribed to AWS Security Hub CSPM")
	}

	pre := func(t *testing.T, m map[string]awsResult) (string, *fakeAWS, error) {
		t.Helper()

		f := newFakeAWS(t, m)
		skip, err := findingAggregatorPre(testClient(f), stagingNamesOf(t))

		return skip, f, err
	}

	t.Run("集約が在れば試さない", func(t *testing.T) {
		t.Parallel()

		skip, _, err := pre(t, map[string]awsResult{get: ok(`{}`)})
		require.NoError(t, err)
		assert.Equal(t, "Security Hub の集約 "+stagingAggregatorID+" が在る", skip)
	})

	t.Run("集約の読み取りが ResourceNotFoundException なら、describe-hub を読まずに試す", func(t *testing.T) {
		t.Parallel()

		skip, f, err := pre(t, map[string]awsResult{
			get: fail(t, "An error occurred (ResourceNotFoundException) when calling the GetFindingAggregator operation: x"),
		})
		require.NoError(t, err)
		assert.Empty(t, skip)
		assert.Equal(t, []string{"securityhub get-finding-aggregator"}, f.ops())
	})

	t.Run("集約も describe-hub も InvalidAccessException なら、Security Hub が有効でないので試す", func(t *testing.T) {
		t.Parallel()

		skip, _, err := pre(t, map[string]awsResult{get: notSubscribed("GetFindingAggregator"), hub: notSubscribed("DescribeHub")})
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	// Security Hub が有効なのに集約を読めないなら、集約が無いとは言えない。
	t.Run("集約が InvalidAccessException で describe-hub が成功すれば、集約の読み取りの失敗を返す", func(t *testing.T) {
		t.Parallel()

		skip, _, err := pre(t, map[string]awsResult{get: notSubscribed("GetFindingAggregator"), hub: ok(`{"HubArn":"x"}`)})
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws securityhub get-finding-aggregator: ")
		assert.Empty(t, skip)
	})

	t.Run("集約が InvalidAccessException で describe-hub が別の code で失敗すれば、describe-hub の失敗を返す", func(t *testing.T) {
		t.Parallel()

		skip, _, err := pre(t, map[string]awsResult{
			get: notSubscribed("GetFindingAggregator"),
			hub: fail(t, "An error occurred (AccessDeniedException) when calling the DescribeHub operation: InvalidAccessException"),
		})
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws securityhub describe-hub: ")
		assert.Empty(t, skip)
	})

	// Security Hub が有効でないこと以外の理由の失敗は、集約が無いことの根拠にならない。
	t.Run("describe-hub の失敗の行が sandbox の未購読の文とちょうど一致しなければ、describe-hub の失敗を返す", func(t *testing.T) {
		t.Parallel()

		for _, line := range []string{
			"An error occurred (InvalidAccessException) when calling the DescribeHub operation: x",
			"An error occurred (InvalidAccessException) when calling the DescribeHub operation: Cannot determine whether Account " + stagingAccount + " is not subscribed to AWS Security Hub CSPM",
			"An error occurred (InvalidAccessException) when calling the DescribeHub operation: Account other is not subscribed to AWS Security Hub CSPM",
			"An error occurred (AccessDeniedException) when calling the DescribeHub operation: Account " + stagingAccount + " is not subscribed to AWS Security Hub CSPM",
			"An error occurred (InvalidAccessException) when calling the GetHub operation: Account " + stagingAccount + " is not subscribed to AWS Security Hub CSPM",
			// 判定は最初の行だけを読む。後ろの行に未購読の文が在っても、最初の行の失敗を見る。
			"An error occurred (AccessDeniedException) when calling the DescribeHub operation: x\nAn error occurred (InvalidAccessException) when calling the DescribeHub operation: Account " +
				stagingAccount + " is not subscribed to AWS Security Hub CSPM",
		} {
			skip, _, err := pre(t, map[string]awsResult{get: notSubscribed("GetFindingAggregator"), hub: fail(t, line)})
			require.ErrorIs(t, err, errAWSFailed, line)
			assert.Contains(t, err.Error(), "aws securityhub describe-hub: ", line)
			assert.Empty(t, skip, line)
		}
	})

	// 起動できなかった aws CLI の stderr は、AWS の応答ではない。
	t.Run("describe-hub を起動できなければ、stderr が未購読の文でも起動の失敗を返す", func(t *testing.T) {
		t.Parallel()

		skip, _, err := pre(t, map[string]awsResult{
			get: notSubscribed("GetFindingAggregator"),
			hub: {err: xerrors.New("exec: aws: not found"), stderr: "An error occurred (InvalidAccessException) when calling the DescribeHub operation: Account " + stagingAccount + " is not subscribed to AWS Security Hub CSPM"},
		})
		require.ErrorIs(t, err, errAWSStart)
		assert.Empty(t, skip)
	})

	// aws CLI は失敗の文の前に空行と前置き aws: [ERROR]: を出す（T1′ の staging-probe で describe-hub が返した形）。
	t.Run("試しの宣言は、aws CLI の形の未購読の応答の後に、集約の削除の要求を1回打つ", func(t *testing.T) {
		t.Parallel()

		j := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.sid == "DenySecurityHubChange" })
		require.GreaterOrEqual(t, j, 0)
		probe := stagingProbes[j]
		del := "securityhub delete-finding-aggregator --finding-aggregator-arn " + stagingAggregator
		cli := func(operation, account string) awsResult {
			return fail(t, "\naws: [ERROR]: An error occurred (InvalidAccessException) when calling the "+operation+
				" operation: Account "+account+" is not subscribed to AWS Security Hub CSPM\n")
		}

		reads := []string{get, hub}

		for name, tc := range map[string]struct {
			hub   awsResult
			calls []string
		}{
			"sandbox の未購読": {cli("DescribeHub", stagingAccount), append(slices.Clone(reads), del)},
			"別の account":   {cli("DescribeHub", "other"), reads},
			"別の operation": {cli("GetHub", stagingAccount), reads},
		} {
			f := newFakeAWS(t, map[string]awsResult{
				get: cli("GetFindingAggregator", stagingAccount), hub: tc.hub,
				del: fail(t, deniedBy(probe, "service control")),
			})

			var out bytes.Buffer

			_ = runStagingProbe(testClient(f, "securityhub delete-finding-aggregator"), newReport(&out, "t"), probe, stagingNamesOf(t))

			var calls []string

			for _, c := range f.joined() {
				if strings.HasPrefix(c, "securityhub ") {
					calls = append(calls, c)
				}
			}

			assert.Equal(t, tc.calls, calls, name)
		}
	})

	t.Run("末尾の句点だけが違う未購読の文は、Security Hub が有効でないと読んで試す", func(t *testing.T) {
		t.Parallel()

		skip, _, err := pre(t, map[string]awsResult{
			get: notSubscribed("GetFindingAggregator"),
			hub: fail(t, "An error occurred (InvalidAccessException) when calling the DescribeHub operation: Account "+stagingAccount+" is not subscribed to AWS Security Hub CSPM."),
		})
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	t.Run("集約の読み取りの code が合っても操作の名前が違えば、describe-hub を読まずにその失敗を返す", func(t *testing.T) {
		t.Parallel()

		for _, res := range []awsResult{
			fail(t, "An error occurred (ResourceNotFoundException) when calling the GetOther operation: x"),
			notSubscribed("GetOther"),
		} {
			skip, f, err := pre(t, map[string]awsResult{get: res})
			require.ErrorIs(t, err, errAWSFailed)
			assert.Empty(t, skip)
			assert.Equal(t, []string{"securityhub get-finding-aggregator"}, f.ops())
		}
	})

	t.Run("集約の読み取りが別の code で失敗すれば、describe-hub を読まずにその失敗を返す", func(t *testing.T) {
		t.Parallel()

		skip, f, err := pre(t, map[string]awsResult{
			get: fail(t, "An error occurred (AccessDeniedException) when calling the GetFindingAggregator operation: InvalidAccessException ResourceNotFoundException"),
		})
		require.ErrorIs(t, err, errAWSFailed)
		assert.Empty(t, skip)
		assert.Equal(t, []string{"securityhub get-finding-aggregator"}, f.ops())
	})
}

func Test_trailProbe(t *testing.T) {
	t.Parallel()

	p := trailProbe("XSid", "cloudtrail:StopLogging", "StopLogging", "stop-logging", "--flag")

	t.Run("sandbox の、組織の trail の名前を持つ trail を名指し、flag を後ろに足す", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)
		assert.Equal(t, []string{"cloudtrail", "stop-logging", "--name", stagingTrailARN, "--flag"}, p.args(n))
		assert.Equal(t, stagingTrailARN, p.resource(n))
		assert.Equal(t, "deny-detection-stop", p.policy)
	})

	t.Run("trail が在れば、ARN を出さずに試さない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"cloudtrail get-trail --name " + stagingTrailARN: ok(`{"Trail":{}}`)})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Equal(t, "trail tabp-organization が在る", skip)
	})

	t.Run("trail が無ければ試す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"cloudtrail get-trail --name " + stagingTrailARN: fail(t,
			"An error occurred (TrailNotFoundException) when calling the GetTrail operation: x")})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})
}

func Test_untested(t *testing.T) {
	t.Parallel()

	t.Run("名前の一致だけを見る", func(t *testing.T) {
		t.Parallel()

		list := []stagingUntested{{name: "a", reason: "r"}}
		assert.True(t, untested(list, "a"))
		assert.False(t, untested(list, "ab"))
		assert.False(t, untested(nil, "a"))
	})
}

func Test_stagingProbes(t *testing.T) {
	t.Parallel()

	n := stagingNamesOf(t)
	pres := stagingPres(t)

	// 前提の読み取りの無い要求は、runStagingProbe で nil の関数を呼ぶ。
	t.Run("試しの要求のすべてが、前提の読み取りを持つ", func(t *testing.T) {
		t.Parallel()

		for _, p := range stagingProbes {
			assert.NotNil(t, p.pre, p.sid)
		}
	})

	t.Run("前提の表が、書き込みの試しの要求のすべてを覆う", func(t *testing.T) {
		t.Parallel()

		var keys []string

		for _, p := range stagingProbes {
			if !isRead(entries["staging-probe"].namedReads, p.args(n)) {
				keys = append(keys, probePresKey(p, n))
			}
		}

		assert.ElementsMatch(t, slices.Collect(maps.Keys(pres)), keys)
	})

	for _, p := range fixturePlan.probes {
		// 読み取りの要求は、拒まれなくても何も変えないので、前提を読まない。
		if isRead(entries["staging-probe"].namedReads, p.args(n)) {
			t.Run(p.sid+" は読み取りなので、前提で aws を起動しない", func(t *testing.T) {
				t.Parallel()

				f := newFakeAWS(t, map[string]awsResult{})
				skip, err := p.pre(testClient(f), n)
				require.NoError(t, err)
				assert.Empty(t, skip)
				assert.Empty(t, f.joined())
			})

			continue
		}

		name := probePresKey(p, n)
		c := pres[name]

		t.Run(name+" の前提は、対象が在れば理由を添えて試さない", func(t *testing.T) {
			t.Parallel()

			skip, err := p.pre(testClient(newFakeAWS(t, map[string]awsResult{c.args: c.present})), n)
			require.NoError(t, err)
			assert.Equal(t, c.skip, skip)
		})

		t.Run(name+" の前提は、対象が無ければ試す", func(t *testing.T) {
			t.Parallel()

			skip, err := p.pre(testClient(newFakeAWS(t, map[string]awsResult{c.args: c.missing})), n)
			require.NoError(t, err)
			assert.Empty(t, skip)
		})

		t.Run(name+" の前提は、読み取りが拒まれればその失敗を返す", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{c.args: fail(t, "An error occurred (AccessDenied) when calling the X operation: x")})
			skip, err := p.pre(testClient(f), n)
			require.ErrorIs(t, err, errAWSFailed)
			assert.Empty(t, skip)
		})

		// 要求と前提の読み取りは同じ資源を見るので、aws CLI のサービス名も同じである。要求のサービス名の綴りの誤りを捕まえる。
		t.Run(name+" の前提は、要求と同じ aws CLI のサービスを読む", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{c.args: c.missing})
			_, err := p.pre(testClient(f), n)
			require.NoError(t, err)
			require.NotEmpty(t, f.joined())

			for _, call := range f.joined() {
				service, _, _ := strings.Cut(call, " ")
				assert.Equal(t, p.args(n)[0], service, call)
			}
		})

		// 試さない理由は端末に出るので、ARN とアカウントの ID を載せない。
		t.Run(name+" の試さない理由は、ARN とアカウントの ID を載せない", func(t *testing.T) {
			t.Parallel()

			assert.NotContains(t, c.skip, "arn:")
			assert.NotContains(t, c.skip, stagingAccount)
		})
	}

	for _, key := range stagingAlarmKeys {
		for kind, resp := range map[string]string{
			"metric alarm": `{"MetricAlarms":[{}],"CompositeAlarms":[],"LogAlarms":[]}`,
			"log alarm":    `{"MetricAlarms":[],"CompositeAlarms":[],"LogAlarms":[{}]}`,
		} {
			t.Run(key+" は、"+kind+" だけが在っても試さない", func(t *testing.T) {
				t.Parallel()

				f := newFakeAWS(t, map[string]awsResult{pres[key].args: ok(resp)})
				skip, err := probeByKey(t, n, key).pre(testClient(f), n)
				require.NoError(t, err)
				assert.Equal(t, pres[key].skip, skip)
			})
		}
	}

	for name, key := range map[string]string{
		"detector の一覧":                      presKey("DenyGuardDutyChange", "tabp-staging-probe"),
		"Log Group の一覧":                     presKey("DenyTrailLogChange", stagingDetectionNm),
		"alarm の一覧":                         stagingAlarmKeys[0],
		"通知の alarm の一覧":                     stagingAlarmKeys[1],
		"role の inline policy の一覧":          presKey("DenyTrailRoleChange", stagingDetectionNm),
		"Config の role の inline policy の一覧": presKey("DenyTrailRoleChange", stagingConfigRole),
		"Inspector の filter の一覧":            presKey("DenyInspectorChange", "tabp-staging-probe"),
	} {
		t.Run(name+"の欄が無い応答は、無いと確かめられないので試さない", func(t *testing.T) {
			t.Parallel()

			skip, err := probeByKey(t, n, key).pre(testClient(newFakeAWS(t, map[string]awsResult{pres[key].args: ok(`{}`)})), n)
			require.NoError(t, err)
			assert.Equal(t, pres[key].skip, skip)
		})
	}

	// 対象が1つも無いアカウントは、空の一覧を返す。
	for key, empty := range map[string]string{
		presKey("DenyGuardDutyChange", "tabp-staging-probe"): `{"DetectorIds":[]}`,
		presKey("DenyInspectorChange", "tabp-staging-probe"): `{"filters":[]}`,
		presKey("DenyTrailLogChange", stagingDetectionNm):    `{"logGroups":[]}`,
		stagingAlarmKeys[0]: `{"MetricAlarms":[],"CompositeAlarms":[],"LogAlarms":[]}`,
		presKey("DenyTrailRoleChange", stagingDetectionNm): `{"PolicyNames":[]}`,
		presKey("DenyTrailRoleChange", stagingConfigRole):  `{"PolicyNames":[]}`,
		stagingAlarmKeys[1]: `{"MetricAlarms":[],"CompositeAlarms":[],"LogAlarms":[]}`,
	} {
		t.Run(key+" の前提は、空の一覧の応答なら試す", func(t *testing.T) {
			t.Parallel()

			skip, err := probeByKey(t, n, key).pre(testClient(newFakeAWS(t, map[string]awsResult{pres[key].args: ok(empty)})), n)
			require.NoError(t, err)
			assert.Empty(t, skip)
		})
	}

	for _, key := range stagingAlarmKeys {
		t.Run(key+" の前提は、空の種類の欄を省いた応答でも試す", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{pres[key].args: ok(`{"MetricAlarms":[]}`)})
			skip, err := probeByKey(t, n, key).pre(testClient(f), n)
			require.NoError(t, err)
			assert.Empty(t, skip)
		})
	}

	// classifyProbe は応答の operation と Action を要求のものと比べるので、綴りを誤ると実環境でだけ ❌ になる。
	t.Run("要求の Action と operation は固定の値である", func(t *testing.T) {
		t.Parallel()

		want := [][3]string{
			{"DenyGuardDutyChange", "guardduty:UpdateFilter", "UpdateFilter"},
			{"DenyInspectorChange", "inspector2:UpdateFilter", "UpdateFilter"},
			{"DenyMacieChange", "macie2:UpdateFindingsFilter", "UpdateFindingsFilter"},
			{"DenySecurityHubChange", "securityhub:DeleteFindingAggregator", "DeleteFindingAggregator"},
			{"DenyConfigAggregatorChange", "config:DeleteConfigurationAggregator", "DeleteConfigurationAggregator"},
			{"DenyOrganizationTrailStop", "cloudtrail:StopLogging", "StopLogging"},
			{"DenyOrganizationTrailChange", "cloudtrail:UpdateTrail", "UpdateTrail"},
			{"DenyTrailLogChange", "logs:DeleteRetentionPolicy", "DeleteRetentionPolicy"},
			{"DenyTrailAlarmChange", "cloudwatch:DeleteAlarms", "DeleteAlarms"},
			{"DenyTrailRoleChange", "iam:DeleteRolePolicy", "DeleteRolePolicy"},
			{"DenyTrailRoleChange", "iam:DeleteRolePolicy", "DeleteRolePolicy"},
			{"DenyGuardDutyNotificationChange", "cloudwatch:DeleteAlarms", "DeleteAlarms"},
			{"DenyGuardDutyNotificationChange", "events:DeleteRule", "DeleteRule"},
			{"DenyGuardDutyNotificationChange", "events:DeleteRule", "DeleteRule"},
		}

		got := make([][3]string, 0, len(stagingProbes))
		for _, p := range stagingProbes {
			got = append(got, [3]string{p.sid, p.action, p.operation})
		}

		assert.ElementsMatch(t, want, got)
	})

	// 通知の文の Resource の3つの値（alarm の接頭辞・rule の完全一致・rule の接頭辞）を、それぞれ別の要求が名指す。
	t.Run("通知の文の要求は、alarm と default の event bus の2つの rule の ARN を名指す", func(t *testing.T) {
		t.Parallel()

		var got []string

		for _, p := range stagingProbes {
			if p.sid != "DenyGuardDutyNotificationChange" {
				continue
			}

			assert.Equal(t, "deny-detection-stop", p.policy, p.action)
			assert.True(t, n.decl.statements[p.sid].appliesTo(p.resource(n), n.probeContext()), p.resource(n))
			got = append(got, p.resource(n))
		}

		assert.Equal(t, []string{
			"arn:aws:cloudwatch:" + testRegion + ":" + stagingAccount + ":alarm:" + stagingNotificationNm,
			"arn:aws:events:" + testRegion + ":" + stagingAccount + ":rule/" + stagingNotification,
			"arn:aws:events:" + testRegion + ":" + stagingAccount + ":rule/" + stagingNotificationNm,
		}, got)
	})

	// CloudTrail の role への要求だけでは、別の Resource にある Config の role への拒否を確かめられない。
	t.Run("Config の role の文は、Config の role 名と存在しない inline policy 名で iam:DeleteRolePolicy を打つ", func(t *testing.T) {
		t.Parallel()

		p := probeByKey(t, n, presKey("DenyTrailRoleChange", stagingConfigRole))
		assert.Equal(t, "deny-detection-stop", p.policy)
		assert.Equal(t, "iam:DeleteRolePolicy", p.action)
		assert.Equal(t, []string{"iam", "delete-role-policy", "--role-name", stagingConfigRole, "--policy-name", "tabp-staging-probe"}, p.args(n))
		assert.Equal(t, "arn:aws:iam::"+stagingAccount+":role/"+stagingConfigRole, p.resource(n))
		assert.Contains(t, n.decl.statements[p.sid].resources, "arn:aws:iam::*:role/"+stagingConfigRole)
	})

	t.Run("試しの要求の操作は、staging-probe の writes とちょうど一致する", func(t *testing.T) {
		t.Parallel()

		assert.ElementsMatch(t, entries["staging-probe"].writes, stagingProbeWrites(entries["staging-probe"].namedReads, stagingProbePlan.probes, n))
	})

	// 入口が使う一覧そのものを見る。fixturePlan を見ると、stagingProbePlan から要求が落ちても通る。
	t.Run("入口が使う一覧の要求の引数は固定の形である", func(t *testing.T) {
		t.Parallel()

		want := []string{
			"guardduty update-filter --detector-id " + stagingDetectorID + " --filter-name tabp-staging-probe",
			"inspector2 update-filter --filter-arn " + stagingFilterARN,
			"macie2 update-findings-filter --id " + stagingFindingsFilterID,
			"securityhub delete-finding-aggregator --finding-aggregator-arn " + stagingAggregator,
			"configservice delete-configuration-aggregator --configuration-aggregator-name tabp-staging-probe",
			"cloudtrail stop-logging --name " + stagingTrailARN,
			"cloudtrail update-trail --name " + stagingTrailARN + " --include-global-service-events",
			"logs delete-retention-policy --log-group-name " + stagingDetectionNm,
			"cloudwatch delete-alarms --alarm-names " + stagingDetectionNm,
			"iam delete-role-policy --role-name " + stagingDetectionNm + " --policy-name tabp-staging-probe",
			"iam delete-role-policy --role-name " + stagingConfigRole + " --policy-name tabp-staging-probe",
			"cloudwatch delete-alarms --alarm-names " + stagingNotificationNm,
			"events delete-rule --name " + stagingNotification,
			"events delete-rule --name " + stagingNotificationNm,
		}

		got := make([]string, 0, len(stagingProbePlan.probes))
		for _, p := range stagingProbePlan.probes {
			got = append(got, strings.Join(p.args(n), " "))
		}

		assert.Equal(t, want, got)
	})

	t.Run("試しの一覧は、fixture の宣言と合う", func(t *testing.T) {
		t.Parallel()

		assert.NoError(t, checkStagingCoverage(n.decl, fixturePlan, n))
	})
}

func Test_stagingProbeWrites(t *testing.T) {
	t.Parallel()

	probe := func(args ...string) stagingProbe {
		return stagingProbe{args: func(stagingNames) []string { return args }}
	}

	read := probe("lambda", "get-function", "--function-name", "x")
	write := probe("iam", "delete-role-policy", "--role-name", "a")
	again := probe("iam", "delete-role-policy", "--role-name", "b")

	t.Run("名指しした読み取りの要求は書き込みに数えず、名指しが無ければ数える", func(t *testing.T) {
		t.Parallel()

		named := probe("inspector2", "batch-get-account-status", "--account-ids", "x")
		assert.Equal(t, []string{"iam delete-role-policy"}, stagingProbeWrites([]string{"inspector2 batch-get-account-status"}, []stagingProbe{named, write}, stagingNamesOf(t)))
		assert.Equal(t, []string{"inspector2 batch-get-account-status", "iam delete-role-policy"}, stagingProbeWrites(nil, []stagingProbe{named, write}, stagingNamesOf(t)))
	})

	t.Run("読み取りの要求は書き込みに数えない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, stagingProbeWrites(nil, []stagingProbe{read}, stagingNamesOf(t)))
	})

	t.Run("読み取りと書き込みが混ざれば、書き込みだけを返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"iam delete-role-policy"}, stagingProbeWrites(nil, []stagingProbe{read, write}, stagingNamesOf(t)))
	})

	t.Run("同じ操作は1つにまとめる", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"iam delete-role-policy"}, stagingProbeWrites(nil, []stagingProbe{write, again}, stagingNamesOf(t)))
	})
}

func Test_checkStagingCoverage(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		old, replacement string
		want, notWant    []string
	}{
		"PolicyStaging の SCP に文を足す": {
			`{ Sid = "DenyGuardDutyNotificationQueueChange",`, `{ Sid = "DenyNew", Action = "x:Y", Resource = "*" },
				{ Sid = "DenyGuardDutyNotificationQueueChange",`,
			[]string{"文 DenyNew が、試す要求と試さない理由のちょうど一方を持たない"}, []string{"例外"},
		},
		// 食い違いは「、」で区切って並ぶので、「、」を含まないことが、食い違いがこの1件だけであることを示す。
		"試す文の Action だけが要求に当たらなくなる": {
			`{ Sid = "DenyGuardDutyChange", Action = ["guardduty:UpdateFilter"],`, `{ Sid = "DenyGuardDutyChange", Action = ["guardduty:CreateFilter"],`,
			[]string{"試す文 DenyGuardDutyChange の Action に guardduty:UpdateFilter が当たらない"}, []string{"値 ", "例外", "、"},
		},
		"試す文に Resource の値だけを足す": {
			`Resource = "arn:aws:logs:*:*:log-group:${local.detection_prefix}*",`,
			`Resource = ["arn:aws:logs:*:*:log-group:${local.detection_prefix}*", "arn:aws:logs:*:*:log-group:other"],`,
			[]string{"値 DenyTrailLogChange の Resource arn:aws:logs:*:*:log-group:other を、試す要求も理由も覆わない"}, []string{"ちょうど一方を持たない", "例外"},
		},
		"試す文の例外の主体だけを変える": {
			`role/${var.project}-security-ci-apply" } }`, `role/${var.project}-security-ci-apply-2" } }`,
			[]string{
				"例外 DenyGuardDutyChange の Condition ArnNotLike aws:PrincipalArn arn:aws:iam::${account:security}:role/tabp-security-ci-apply-2 の主体が拒まれないことを、試さない理由が無い",
				"例外の理由の値 DenyGuardDutyChange の Condition ArnNotLike aws:PrincipalArn arn:aws:iam::${account:security}:role/tabp-security-ci-apply が、試す文の宣言に無い",
			},
			[]string{"ちょうど一方を持たない", "を、試す要求も理由も覆わない"},
		},
	} {
		t.Run(name+"と、その種類の食い違いだけで errDeclShape", func(t *testing.T) {
			t.Parallel()

			n := stagingNamesOf(t)
			n.decl = stagingDeclOf(t, replaceOnce(t, stagingPoliciesTF, c.old, c.replacement))

			err := checkStagingCoverage(n.decl, fixturePlan, n)
			require.ErrorIs(t, err, errDeclShape)

			for _, w := range c.want {
				assert.Contains(t, err.Error(), w)
			}

			for _, w := range c.notWant {
				assert.NotContains(t, err.Error(), w)
			}
		})
	}

	t.Run("SCP を試さない policy の一覧に置けば errDeclShape", func(t *testing.T) {
		t.Parallel()

		policies := strings.Replace(stagingPoliciesTF, "\tservice_control_policies = {\n",
			"\tservice_control_policies = {\n\t\tec2-defaults = {\n\t\t\tstatements = [{ Sid = \"DenyEc2\", Action = \"ec2:X\", Resource = \"*\" }]\n\t\t}\n", 1)
		d := stagingDeclOf(t, policies)
		err := checkStagingCoverage(d, fixturePlan, stagingNamesOf(t))
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "ec2-defaults は SCP なので、試さない policy の一覧に置けない")
	})

	t.Run("同じ文が試す要求と試さない理由の両方を持てば errDeclShape", func(t *testing.T) {
		t.Parallel()

		plan := fixturePlan
		plan.probes = append(slices.Clone(fixturePlan.probes), stagingProbe{
			policy: "deny-state-write", sid: "DenyStateWriteExceptCi", action: "s3:PutObject",
			resource: func(stagingNames) string { return "arn:aws:s3:::tabp-sandbox-tfstate-x/k" },
			args:     func(stagingNames) []string { return []string{"s3api", "put-object"} },
		})
		n := stagingNamesOf(t)
		err := checkStagingCoverage(n.decl, plan, n)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "文 DenyStateWriteExceptCi が、試す要求と試さない理由のちょうど一方を持たない")
	})

	t.Run("試さない文の policy が PolicyStaging に付かなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, strings.Replace(stagingPoliciesTF, "\t\t\t\"deny-state-write\",\n", "", 1))
		err := checkStagingCoverage(d, fixturePlan, stagingNamesOf(t))
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "試さない文 DenyStateWriteExceptCi が PolicyStaging に付く SCP に無い")
	})

	for _, sid := range []string{"DenyGuardDutyNotificationKeyChange", "DenyGuardDutyNotificationAliasChange"} {
		t.Run(sid+" は、試さない理由を持つ", func(t *testing.T) {
			t.Parallel()

			i := slices.IndexFunc(stagingProbePlan.untestedSids, func(u stagingUntested) bool { return u.name == sid })
			require.GreaterOrEqual(t, i, 0)
			assert.NotEmpty(t, strings.TrimSpace(stagingProbePlan.untestedSids[i].reason), "理由は入口の出力にそのまま出る")
		})

		t.Run(sid+" が宣言に無ければ errDeclShape", func(t *testing.T) {
			t.Parallel()

			d := stagingDeclOf(t, strings.Replace(stagingPoliciesTF, `Sid = "`+sid+`"`, `Sid = "`+sid+`Other"`, 1))
			err := checkStagingCoverage(d, fixturePlan, stagingNamesOf(t))
			require.ErrorIs(t, err, errDeclShape)
			assert.Contains(t, err.Error(), "試さない文 "+sid+" が PolicyStaging に付く SCP に無い")
			assert.Contains(t, err.Error(), "文 "+sid+"Other が、試す要求と試さない理由のちょうど一方を持たない")
		})
	}

	// 区切りの - を抜くと、同じ接頭辞でも、通知の文が拒む名前を試せない。
	t.Run("通知の文の Resource に当たらない名前の alarm を名指せば errDeclShape", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)
		plan := fixturePlan
		plan.probes = slices.Clone(fixturePlan.probes)
		i := slices.IndexFunc(plan.probes, func(p stagingProbe) bool { return p.sid == "DenyGuardDutyNotificationChange" })
		require.GreaterOrEqual(t, i, 0)

		plan.probes[i] = alarmProbe("DenyGuardDutyNotificationChange", func(n stagingNames) string { return n.decl.guardDutyNotification + "staging-probe" })
		err := checkStagingCoverage(n.decl, plan, n)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "試す文 DenyGuardDutyNotificationChange の Resource に、試しの要求の名前が当たらない（cloudwatch:DeleteAlarms）")
	})

	n := stagingNamesOf(t)

	t.Run("1件以上の一覧が宣言と合えば通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkStagingCoverage(n.decl, fixturePlan, n))
	})

	t.Run("試す要求が0件で、PolicyStaging に付くのが試さない理由を持つ SCP でない policy だけなら errNothingStaged", func(t *testing.T) {
		t.Parallel()

		err := checkStagingCoverage(stagingDeclOf(t, nothingStagedTF(t)), nothingStagedPlan, n)
		require.ErrorIs(t, err, errNothingStaged)
		assert.NotErrorIs(t, err, errDeclShape)
	})

	t.Run("試す要求が0件で、PolicyStaging に付く SCP の文がどれも試さない理由を持てば errNothingStaged", func(t *testing.T) {
		t.Parallel()

		var sids []stagingUntested

		for _, policy := range n.decl.staged {
			for _, sid := range n.decl.sids[policy] {
				sids = append(sids, stagingUntested{sid, "試しの主体では拒否を見られない"})
			}
		}

		plan := stagingPlan{untestedSids: sids, untestedPolicies: fixturePlan.untestedPolicies}
		err := checkStagingCoverage(n.decl, plan, n)
		require.ErrorIs(t, err, errNothingStaged)
		assert.NotErrorIs(t, err, errDeclShape)
	})

	t.Run("PolicyStaging へ付ける一覧が空で、試す要求も試さない理由も無ければ errNothingStaged", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, checkStagingCoverage(stagingDeclOf(t, emptyStagedTF()), stagingPlan{}, n), errNothingStaged)
	})

	t.Run("試す要求が0件でも、試さない理由を持たない SCP の文が在れば errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := checkStagingCoverage(n.decl, nothingStagedPlan, n)
		require.ErrorIs(t, err, errDeclShape)
		assert.NotErrorIs(t, err, errNothingStaged)
		assert.Contains(t, err.Error(), "文 DenyProdResources が、試す要求と試さない理由のちょうど一方を持たない")
	})

	for name, reason := range map[string]string{"空": "", "空白だけ": " \t\u3000"} {
		t.Run("試さない文の理由が"+name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			plan := fixturePlan
			plan.untestedSids = []stagingUntested{{"DenyStateWriteExceptCi", reason}}
			err := checkStagingCoverage(n.decl, plan, n)
			require.ErrorIs(t, err, errDeclShape)
			assert.NotErrorIs(t, err, errNothingStaged)
			assert.Contains(t, err.Error(), "試さない文 DenyStateWriteExceptCi の理由が空")
		})

		t.Run("試さない policy の理由が"+name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			plan := stagingPlan{untestedPolicies: []stagingUntested{{"ec2-defaults", reason}}}
			err := checkStagingCoverage(stagingDeclOf(t, nothingStagedTF(t)), plan, n)
			require.ErrorIs(t, err, errDeclShape)
			assert.Contains(t, err.Error(), "試さない policy ec2-defaults の理由が空")
		})
	}

	t.Run("PolicyStaging へ付ける一覧が空でも、試さない理由が付かない policy を名指せば errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := checkStagingCoverage(stagingDeclOf(t, emptyStagedTF()), nothingStagedPlan, n)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "試さない policy ec2-defaults が PolicyStaging に付かない")
	})

	// ADR-0702 決定17 の但し書き: 試しの一覧は policies.tf の SCP の文の写しなので、そのずれを見る検査は実物を読む。
	t.Run("試しの一覧は、実際の organization-baseline の宣言と合う", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		dir := filepath.Join(filepath.Dir(self), "..", "..", "usecases", "organization-baseline")
		d, err := readStagingDecl(os.ReadFile, dir, testProject)
		require.NoError(t, err)
		require.NotEmpty(t, d.staged)
		require.NotEmpty(t, d.mirrored)
		require.NotEmpty(t, d.statements)

		names := stagingNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, decl: d}
		assert.NoError(t, checkStagingCoverage(d, stagingProbePlan, names))
	})

	t.Run("実際の organization-baseline の宣言で、PolicyStaging に付く policy を試すものと写しに分けて読む", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		d, err := readStagingDecl(os.ReadFile, filepath.Join(filepath.Dir(self), "..", "..", "usecases", "organization-baseline"), testProject)
		require.NoError(t, err)
		assert.Equal(t, []string{"deny-detection-stop"}, d.staged)
		assert.Equal(t, []string{
			"data-perimeter-org-principals", "data-perimeter-prod-resources", "deny-baseline-stop", "deny-enable-region", "deny-guardduty-stop", "deny-root-user",
			"deny-state-write", "ec2-defaults", "guardduty-enablement", "inspector-scans", "protect-governance-roles",
		}, d.mirrored)
	})

	// ADR-0702 決定17 の但し書き: readAccountIDs が名指す parameter の名前は、account-ids の宣言の写し。
	t.Run("メンバーアカウントの ID を読む parameter の名前は、実際の account-ids の宣言と合う", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		src, err := os.ReadFile(filepath.Join(filepath.Dir(self), "..", "..", "usecases", "organization-baseline", "internal", "account-ids", "main.tf"))
		require.NoError(t, err)

		names := regexp.MustCompile(`(?m)^\s*name\s*=\s*"/\$\{var\.project\}([^"]*)"`).FindAllStringSubmatch(string(src), -1)
		require.Len(t, names, 1)
		assert.Equal(t, accountIDsParameter, names[0][1])
	})

	cases := map[string]struct {
		policies string
		probes   func() []stagingProbe
		want     string
	}{
		"PolicyStaging の SCP の文が、試す要求も試さない理由も持たない": {
			policies: strings.Replace(stagingPoliciesTF, `{ Sid = "DenyProdResources", Action = "*", Resource = "*" }`,
				`{ Sid = "DenyProdResources", Action = "*", Resource = "*" }, { Sid = "DenyNew", Action = "x:Y", Resource = "*" }`, 1),
			want: "文 DenyNew が、試す要求と試さない理由のちょうど一方を持たない",
		},
		"PolicyStaging に新しい SCP でない policy が付く": {
			policies: strings.Replace(stagingPoliciesTF, `"ec2-defaults",`, `"ec2-defaults", "new-rcp",`, 1),
			want:     "new-rcp は SCP でも、試さない理由を持つ policy でもない",
		},
		"試す文が宣言から消えた": {
			policies: strings.Replace(stagingPoliciesTF, `Sid = "DenyProdResources"`, `Sid = "DenyProdOther"`, 1),
			want:     "試す文 DenyProdResources が service_control_policies に無い",
		},
		"試さない文が宣言から消えた": {
			policies: strings.Replace(stagingPoliciesTF, `Sid = "DenyStateWriteExceptCi"`, `Sid = "DenyStateWriteOther"`, 1),
			want:     "試さない文 DenyStateWriteExceptCi が PolicyStaging に付く SCP に無い",
		},
		"試す文の policy が PolicyStaging に付かない": {
			policies: strings.Replace(stagingPoliciesTF, "\t\t\t\"data-perimeter-prod-resources\",\n", "", 1),
			want:     "試す文 DenyProdResources の data-perimeter-prod-resources が PolicyStaging に付かない",
		},
		"試さない policy が PolicyStaging に付かない": {
			policies: strings.Replace(stagingPoliciesTF, "\t\t\t\"ec2-defaults\",\n", "", 1),
			want:     "試さない policy ec2-defaults が PolicyStaging に付かない",
		},
		"文の Action が試しの Action に当たらない": {
			policies: strings.Replace(stagingPoliciesTF, `{ Sid = "DenyProdResources", Action = "*"`, `{ Sid = "DenyProdResources", Action = "s3:*"`, 1),
			want:     "試す文 DenyProdResources の Action に lambda:GetFunction が当たらない",
		},
		"文の Resource が試しの名前に当たらない": {
			policies: strings.Replace(stagingPoliciesTF, `{ Sid = "DenyProdResources", Action = "*", Resource = "*" }`, `{ Sid = "DenyProdResources", Action = "*", Resource = "arn:aws:s3:::*" }`, 1),
			want:     "試す文 DenyProdResources の Resource に、試しの要求の名前が当たらない",
		},
		"試す文が別の policy に在る": {
			policies: stagingPoliciesTF,
			probes: func() []stagingProbe {
				ps := slices.Clone(fixturePlan.probes)
				ps[0].policy = "deny-state-write"

				return ps
			},
			want: "試す文 DenyProdResources が deny-state-write ではなく data-perimeter-prod-resources に在る",
		},
	}

	for name, tc := range cases {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			plan := fixturePlan
			if tc.probes != nil {
				plan.probes = tc.probes()
			}

			d := stagingDeclOf(t, tc.policies)
			m := n
			m.decl = d

			err := checkStagingCoverage(d, plan, m)
			require.ErrorIs(t, err, errDeclShape)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func Test_requireProbes(t *testing.T) {
	t.Parallel()

	t.Run("試す要求が在れば、宣言と合うかを見ずに nil", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, requireProbes(stagingDeclOf(t, nothingStagedTF(t)), fixturePlan))
	})

	t.Run("試す要求が0件で、PolicyStaging に付くのが試さない理由を持つ SCP でない policy だけなら errNothingStaged", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, requireProbes(stagingDeclOf(t, nothingStagedTF(t)), nothingStagedPlan), errNothingStaged)
	})

	t.Run("試す要求が0件で、試さない理由を持たない SCP の文が在れば errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := requireProbes(stagingDeclOf(t, stagingPoliciesTF), nothingStagedPlan)
		require.ErrorIs(t, err, errDeclShape)
		assert.NotErrorIs(t, err, errNothingStaged)
	})
}

func Test_readSandboxSession(t *testing.T) {
	t.Parallel()

	sandbox := ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`)
	other := ok(`{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/other/alice"}`)

	reads := []string{"sts get-caller-identity", "account get-account-information", describeOrg, accountIDsParam}

	cases := map[string]struct {
		caller, account awsResult
		role, active    bool
	}{
		"sandbox の break-glass のセッション": {ok(stagingCaller), sandbox, true, true},
		"break-glass でない role":         {other, sandbox, false, true},
		"sandbox でないアカウント":             {ok(stagingCaller), ok(`{"AccountName":"tabp-log-archive","AccountState":"ACTIVE"}`), true, false},
		"ACTIVE でない sandbox":           {ok(stagingCaller), ok(`{"AccountName":"tabp-sandbox","AccountState":"SUSPENDED"}`), true, false},
	}

	for name, tc := range cases {
		t.Run(name+"を、資格情報・アカウント・ID の読み取りで判定する", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": tc.caller, "account get-account-information": tc.account}))
			s, err := readSandboxSession(testClient(f), testProject, "tabp-break-glass", testRegion, true)
			require.NoError(t, err)
			assert.Equal(t, sandboxSession{role: tc.role, account: tc.active, id: true, want: "tabp-sandbox"}, s)
			assert.Equal(t, reads, f.joined())
		})
	}

	t.Run("anyRole が false で break-glass でない role なら、アカウントも ID も読まずに返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": other})
		s, err := readSandboxSession(testClient(f), testProject, "tabp-break-glass", testRegion, false)
		require.NoError(t, err)
		assert.Equal(t, sandboxSession{want: "tabp-sandbox"}, s)
		assert.Equal(t, []string{"sts get-caller-identity"}, f.joined())
	})

	t.Run("anyRole が false でも、break-glass の role ならアカウントを読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": sandbox}))
		s, err := readSandboxSession(testClient(f), testProject, "tabp-break-glass", testRegion, false)
		require.NoError(t, err)
		assert.Equal(t, sandboxSession{role: true, account: true, id: true, want: "tabp-sandbox"}, s)
		assert.Equal(t, reads, f.joined())
	})

	t.Run("資格情報の読み取りが拒まれれば err で返し、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": fail(t, "An error occurred (AccessDenied) when calling the GetCallerIdentity operation: User: arn:aws:sts::"+
			stagingAccount+":assumed-role/r/alice is not authorized")})
		_, err := readSandboxSession(testClient(f), testProject, "tabp-break-glass", testRegion, true)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, err.Error(), "alice")
		assert.NotContains(t, err.Error(), stagingAccount)
		assert.Equal(t, []string{"sts get-caller-identity"}, f.joined())
	})

	t.Run("アカウントの情報の読み取りが拒まれれば、role の判定を残して accountErr で返し、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": fail(t,
			"An error occurred (AccessDenied) when calling the GetAccountInformation operation: User: arn:aws:sts::"+stagingAccount+":assumed-role/r/alice is not authorized")}))
		s, err := readSandboxSession(testClient(f), testProject, "tabp-break-glass", testRegion, true)
		require.NoError(t, err)
		assert.True(t, s.role)
		assert.False(t, s.account)
		require.ErrorIs(t, s.accountErr, errAWSFailed)
		assert.NotContains(t, s.accountErr.Error(), "alice")
		assert.NotContains(t, s.accountErr.Error(), stagingAccount)
	})
	t.Run("parameter の sandbox が資格情報のアカウントと違えば、id を false にし、失敗にはしない", func(t *testing.T) {
		t.Parallel()

		m := map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": sandbox}
		maps.Copy(m, sandboxIDReads(auditLA))
		s, err := readSandboxSession(testClient(newFakeAWS(t, m)), testProject, "tabp-break-glass", testRegion, false)
		require.NoError(t, err)
		assert.Equal(t, sandboxSession{role: true, account: true, want: "tabp-sandbox"}, s)
	})

	unreadableID := map[string]struct {
		key  string
		r    func(t *testing.T) awsResult
		want error
	}{
		"組織の読み取りが拒まれる": {describeOrg, func(t *testing.T) awsResult {
			return fail(t, "An error occurred (AccessDeniedException) when calling the DescribeOrganization operation: User: arn:aws:sts::"+stagingAccount+":assumed-role/r/alice is not authorized")
		}, errAWSFailed},
		"parameter の読み取りが拒まれる": {accountIDsParam, func(t *testing.T) awsResult {
			return fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: User: arn:aws:sts::"+stagingAccount+":assumed-role/r/alice is not authorized")
		}, errAWSFailed},
		"parameter の値が JSON でない":      {accountIDsParam, func(t *testing.T) awsResult { return accountIDsOf(t, `not json`) }, errAWSResponse},
		"parameter に sandbox が無い":     {accountIDsParam, func(t *testing.T) awsResult { return accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`) }, errAWSResponse},
		"parameter の sandbox が12桁でない": {accountIDsParam, func(t *testing.T) awsResult { return accountIDsOf(t, `{"sandbox":"4444"}`) }, errAWSResponse},
		"資格情報のアカウント ID が無い": {"sts get-caller-identity", func(*testing.T) awsResult {
			return ok(`{"Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/tabp-break-glass/alice"}`)
		}, errAWSResponse},
	}

	for name, tc := range unreadableID {
		t.Run(name+"なら、role とアカウントの判定を残して idErr で返し、文に ID を載せない", func(t *testing.T) {
			t.Parallel()

			m := withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": sandbox})
			m[tc.key] = tc.r(t)
			s, err := readSandboxSession(testClient(newFakeAWS(t, m)), testProject, "tabp-break-glass", testRegion, false)
			require.NoError(t, err)
			assert.True(t, s.role)
			assert.True(t, s.account)
			assert.False(t, s.id)
			require.ErrorIs(t, s.idErr, tc.want)
			assert.NotRegexp(t, `[0-9]{12}`, s.idErr.Error())
		})
	}
}

func Test_reportNothingStaged(t *testing.T) {
	t.Parallel()

	decl := stagingDeclOf(t, nothingStagedTF(t))

	t.Run("前提が成り立てば、前提の ✅ の行と試さないものを出し、errNothingStaged だけを返す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		err := reportNothingStaged(&out, "p", decl, nothingStagedPlan, sandboxSession{role: true, account: true, id: true, want: "tabp-sandbox"})
		require.ErrorIs(t, err, errNothingStaged)
		assert.Equal(t, errNothingStaged.Error(), err.Error())
		assert.Equal(t, 3, strings.Count(out.String(), "✅"))
		assert.NotContains(t, out.String(), "❌")
		assert.Contains(t, out.String(), "# 試さないもの\n  ec2-defaults: "+nothingStagedPlan.untestedPolicies[0].reason+"\n")
	})

	t.Run("アカウントの情報を読めなければ、role の行と読めない ❌ の行と試さないものを出し、読み取りの失敗をそのまま返す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		readErr := xerrors.Wrap(errAWSFailed, "aws account get-account-information: AccessDenied（GetAccountInformation）")
		err := reportNothingStaged(&out, "p", decl, nothingStagedPlan, sandboxSession{role: true, want: "tabp-sandbox", accountErr: readErr})
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotErrorIs(t, err, errNothingStaged)
		assert.Contains(t, out.String(), "✅ profile p の資格情報が break-glass の role tabp-break-glass のセッションである\n")
		assert.Contains(t, out.String(), "❌ profile p のアカウントが ACTIVE の tabp-sandbox である（読めない: "+readErr.Error()+"）\n")
		assert.Contains(t, out.String(), "# 試さないもの\n  ec2-defaults: "+nothingStagedPlan.untestedPolicies[0].reason+"\n")
	})

	t.Run("アカウントの情報と ID の両方を読めなければ、2行を ❌ にし、アカウントの情報の失敗をそのまま返す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		accountErr := xerrors.Wrap(errAWSFailed, "aws account get-account-information: AccessDenied（GetAccountInformation）")
		idErr := xerrors.Wrap(errAWSFailed, "aws ssm get-parameter: AccessDeniedException（GetParameter）")
		err := reportNothingStaged(&out, "p", decl, nothingStagedPlan, sandboxSession{role: true, want: "tabp-sandbox", accountErr: accountErr, idErr: idErr})
		require.ErrorIs(t, err, accountErr)
		assert.NotErrorIs(t, err, idErr)
		assert.Contains(t, out.String(), "❌ profile p のアカウントが ACTIVE の tabp-sandbox である（読めない: "+accountErr.Error()+"）\n")
		assert.Contains(t, out.String(), "❌ profile p のアカウントが、共有の parameter の sandbox のアカウントである（読めない: "+idErr.Error()+"）\n")
	})

	t.Run("ID を読めなければ、ID の行を読めない ❌ にし、読み取りの失敗をそのまま返す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		readErr := xerrors.Wrap(errAWSFailed, "aws ssm get-parameter: AccessDeniedException（GetParameter）")
		err := reportNothingStaged(&out, "p", decl, nothingStagedPlan, sandboxSession{role: true, account: true, want: "tabp-sandbox", idErr: readErr})
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotErrorIs(t, err, errNothingStaged)
		assert.Contains(t, out.String(), "❌ profile p のアカウントが、共有の parameter の sandbox のアカウントである（読めない: "+readErr.Error()+"）\n")
		assert.Contains(t, out.String(), "# 試さないもの\n")
	})

	for name, s := range map[string]sandboxSession{
		"role":  {role: false, account: true, id: true, want: "tabp-sandbox"},
		"アカウント": {role: true, account: false, id: true, want: "tabp-sandbox"},
		"ID":    {role: true, account: true, id: false, want: "tabp-sandbox"},
	} {
		t.Run(name+"の前提が成り立たなければ、❌ の行を出し、前提が成り立たないと添えた errNothingStaged を返す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			err := reportNothingStaged(&out, "p", decl, nothingStagedPlan, s)
			require.ErrorIs(t, err, errNothingStaged)
			assert.NotErrorIs(t, err, errPrecondition)
			assert.NotErrorIs(t, err, errNG)
			assert.Contains(t, err.Error(), "前提が成り立ちません")
			assert.Equal(t, 1, strings.Count(out.String(), "❌"))
			assert.Contains(t, out.String(), "# 試さないもの\n")
		})
	}
}

func Test_printUntested(t *testing.T) {
	t.Parallel()

	t.Run("試さない文を policy と、試さない policy を、理由を添えて1行ずつ出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		plan := stagingPlan{untestedSids: fixturePlan.untestedSids[:1], untestedPolicies: fixturePlan.untestedPolicies}
		printUntested(&out, stagingDeclOf(t, stagingPoliciesTF), plan)
		assert.Equal(t, "# 試さないもの\n"+
			"  deny-state-write / DenyStateWriteExceptCi: "+plan.untestedSids[0].reason+"\n"+
			"  ec2-defaults: "+plan.untestedPolicies[0].reason+"\n", out.String())
	})

	t.Run("試さないものが無ければ、見出しだけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		printUntested(&out, stagingDeclOf(t, stagingPoliciesTF), stagingPlan{})
		assert.Equal(t, "# 試さないもの\n", out.String())
	})
}

func Test_iamGlob(t *testing.T) {
	t.Parallel()

	cases := []struct {
		pattern, s string
		fold, want bool
	}{
		{"iam:Delete*", "iam:DeleteRolePolicy", false, true},
		{"iam:Delete*", "iam:deleterolepolicy", true, true},
		{"iam:Delete*", "iam:deleterolepolicy", false, false},
		{"arn:aws:iam::*:role/break-glass/x", "arn:aws:iam::1:role/break-glass/x", false, true},
		{"arn:aws:iam::*:role/break-glass/x", "arn:aws:iam::1:role/break-glass/xy", false, false},
		{"a?c", "abc", false, true},
		{"a.c", "abc", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.pattern+" と "+tc.s, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tc.want, iamGlob(tc.pattern, tc.s, tc.fold))
		})
	}
}

func Test_classifyProbe(t *testing.T) {
	t.Parallel()

	p := stagingProbe{policy: "p", sid: "S", action: "iam:DeleteRolePolicy", operation: "DeleteRolePolicy"}

	cases := map[string]struct {
		res    func(t *testing.T) awsResult
		denied bool
		what   string
	}{
		"SCP の明示の拒否は拒否": {func(t *testing.T) awsResult { return fail(t, deniedBy(p, "service control")) }, true, "SCP の明示の拒否"},
		"AccessDeniedException の SCP の明示の拒否も拒否": {func(t *testing.T) awsResult {
			return fail(t, strings.Replace(deniedBy(p, "service control"), "(AccessDenied)", "(AccessDeniedException)", 1))
		}, true, "SCP の明示の拒否"},
		"種類を載せない拒否は拒否でない": {func(t *testing.T) awsResult { return fail(t, deniedBy(p, "")) }, false, "SCP の拒否と確かめられない"},
		"Action も種類も載せない拒否は拒否でない": {func(t *testing.T) awsResult {
			return fail(t, "An error occurred (AccessDenied) when calling the DeleteRolePolicy operation: Access Denied")
		}, false, "SCP の拒否と確かめられない"},
		"EC2 の UnauthorizedOperation は拒否でない": {func(t *testing.T) awsResult {
			return fail(t, "An error occurred (UnauthorizedOperation) when calling the DeleteRolePolicy operation: Encoded authorization failure message: x")
		}, false, "拒否でない失敗 UnauthorizedOperation"},
		"implicit の拒否は拒否でない": {func(t *testing.T) awsResult {
			return fail(t, strings.Replace(deniedBy(p, ""), "role/x", "role/x because no identity-based policy allows the iam:DeleteRolePolicy action", 1))
		}, false, "implicit:identity-based"},
		"RCP の拒否は拒否でない":            {func(t *testing.T) awsResult { return fail(t, deniedBy(p, "resource control")) }, false, "RCP が拒んだ"},
		"identity-based の拒否は拒否でない": {func(t *testing.T) awsResult { return fail(t, deniedBy(p, "identity-based")) }, false, "explicit:identity-based"},
		"成功は拒否でない":                 {func(*testing.T) awsResult { return ok(`{}`) }, false, "拒まれなかった"},
		"見つからない失敗は拒否でない": {func(t *testing.T) awsResult {
			return fail(t, "An error occurred (NoSuchEntity) when calling the DeleteRolePolicy operation: x")
		}, false, "拒否でない失敗 NoSuchEntity"},
		"別の operation の拒否は拒否でない": {func(t *testing.T) awsResult {
			return fail(t, "An error occurred (AccessDenied) when calling the ListRolePolicies operation: x")
		}, false, "拒否でない失敗 AccessDenied（ListRolePolicies）"},
		"拒まれた Action が違えば拒否でない": {func(t *testing.T) awsResult {
			return fail(t, strings.Replace(deniedBy(p, "service control"), "iam:DeleteRolePolicy", "iam:GetRole", 1))
		}, false, "拒まれた Action iam:GetRole"},
		"code を読めなければ拒否でない": {func(t *testing.T) awsResult { return fail(t, "something broke") }, false, "code を読めない"},
		"空の stderr は拒否でない":  {func(t *testing.T) awsResult { return fail(t, "") }, false, "code を読めない"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			res := tc.res(t)

			var err error
			if res.err != nil {
				err = xerrorsWrapFailed(res.stderr)
			}

			v, err := classifyProbe(p, res, err)
			require.NoError(t, err)
			assert.Equal(t, tc.denied, v.denied)
			assert.Contains(t, v.what, tc.what)
		})
	}

	t.Run("Action の大文字と小文字は区別しない", func(t *testing.T) {
		t.Parallel()

		res := fail(t, strings.Replace(deniedBy(p, "service control"), "iam:DeleteRolePolicy", "iam:deleterolepolicy", 1))
		v, err := classifyProbe(p, res, xerrorsWrapFailed(res.stderr))
		require.NoError(t, err)
		assert.True(t, v.denied)
	})

	t.Run("aws を起動できなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		_, err := classifyProbe(p, awsResult{}, errAWSStart)
		require.ErrorIs(t, err, errAWSStart)
	})
}

func Test_requireSandboxBreakGlass(t *testing.T) {
	t.Parallel()

	t.Run("試す要求が0件で、試さない理由を持たない SCP の文が在れば errDeclShape で、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), nothingStagedPlan, stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})

	sandbox := `{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`
	session := []string{"sts get-caller-identity", "account get-account-information", describeOrg, accountIDsParam}

	nothing := map[string]struct {
		policies string
		plan     stagingPlan
	}{
		"試す要求が0件で、PolicyStaging に付くのが試さない理由を持つ SCP でない policy だけ": {nothingStagedTF(t), nothingStagedPlan},
		"PolicyStaging へ付ける一覧が空": {emptyStagedTF(), stagingPlan{}},
	}

	for name, tc := range nothing {
		t.Run(name+"なら、前提の読み取りだけを起動し、前提の ✅ の行を出して errNothingStaged", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(sandbox)}))
			err := requireSandboxBreakGlass(stagingOptions(tc.policies), tc.plan, stagingClient(f), "p", &out)
			require.ErrorIs(t, err, errNothingStaged)
			assert.Equal(t, errNothingStaged.Error(), err.Error())
			assert.NotErrorIs(t, err, errPrecondition)
			assert.Equal(t, session, f.joined())
			assert.Equal(t, 3, strings.Count(out.String(), "✅"))
			assert.NotContains(t, out.String(), "❌")
			assert.Contains(t, out.String(), "# 試さないもの\n")
			assert.NotContains(t, out.String(), "# 試す先")
		})
	}

	t.Run("試す要求が0件で、アカウントの情報の読み取りが拒まれれば、前提の読み取りだけを起動し、行と一覧を出して読み取りの失敗で終わる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": fail(t,
			"An error occurred (AccessDenied) when calling the GetAccountInformation operation: x")}))
		err := requireSandboxBreakGlass(stagingOptions(nothingStagedTF(t)), nothingStagedPlan, stagingClient(f), "p", &out)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotErrorIs(t, err, errNothingStaged)
		assert.Equal(t, session, f.joined())
		assert.Contains(t, out.String(), "✅ profile p の資格情報が break-glass の role tabp-break-glass のセッションである\n")
		assert.Contains(t, out.String(), "❌ profile p のアカウントが ACTIVE の tabp-sandbox である（読めない: ")
		assert.Contains(t, out.String(), "# 試さないもの\n")
	})

	failed := map[string]struct {
		caller, account, ng string
	}{
		"break-glass でない role": {`{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/other/alice"}`, sandbox, "❌ profile p の資格情報が break-glass の role tabp-break-glass のセッションである"},
		"sandbox でないアカウント":     {stagingCaller, `{"AccountName":"tabp-log-archive","AccountState":"ACTIVE"}`, "❌ profile p のアカウントが ACTIVE の tabp-sandbox である"},
	}

	for name, tc := range failed {
		t.Run("試す要求が0件で、"+name+"なら、前提の読み取りだけを起動し、❌ の行を出して、前提が成り立たないと添えた errNothingStaged", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(tc.caller), "account get-account-information": ok(tc.account)}))
			err := requireSandboxBreakGlass(stagingOptions(nothingStagedTF(t)), nothingStagedPlan, stagingClient(f), "p", &out)
			require.ErrorIs(t, err, errNothingStaged)
			assert.NotErrorIs(t, err, errPrecondition)
			assert.Contains(t, err.Error(), "前提が成り立ちません")
			assert.Equal(t, session, f.joined())
			assert.Contains(t, out.String(), tc.ng+"\n")
			assert.Contains(t, out.String(), "# 試さないもの\n")
		})
	}

	t.Run("資格情報の読み取りが拒まれれば、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": fail(t,
			"An error occurred (AccessDenied) when calling the GetCallerIdentity operation: User: arn:aws:sts::"+stagingAccount+":assumed-role/r/alice is not authorized")})
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, err.Error(), "alice")
	})

	t.Run("アカウントの情報の読み取りが拒まれれば、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": fail(t,
			"An error occurred (AccessDenied) when calling the GetAccountInformation operation: User: arn:aws:sts::"+stagingAccount+":assumed-role/tabp-break-glass/alice is not authorized")}))
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied（GetAccountInformation）")
		assert.NotContains(t, err.Error(), stagingAccount)
		assert.NotContains(t, err.Error(), "alice")
	})

	t.Run("role が違えば、アカウントの情報を読まずに errPrecondition で終わる", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			"sts get-caller-identity": ok(`{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/other/alice"}`),
		})
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errPrecondition)
		assert.NotErrorIs(t, err, errAWSFailed)
		assert.Equal(t, []string{"sts get-caller-identity"}, f.joined())
	})

	t.Run("role が合っていてアカウントの情報を読めなければ、前提の不成立ではなく読み取りの失敗で終わる", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{
			"sts get-caller-identity":         ok(stagingCaller),
			"account get-account-information": fail(t, "An error occurred (AccessDenied) when calling the GetAccountInformation operation: denied"),
		}))
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotErrorIs(t, err, errPrecondition)
		assert.Empty(t, f.writes())
	})

	t.Run("名前と ACTIVE は合うが、parameter の sandbox が資格情報のアカウントと違えば、errPrecondition で、書き込みを起動しない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		m := map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(sandbox)}
		maps.Copy(m, sandboxIDReads(auditLA))
		f := newFakeAWS(t, m)
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), "p", &out)
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "共有の parameter の sandbox のアカウントではありません")
		assert.Empty(t, f.writes())
		assert.NotContains(t, out.String(), "# 試す先")
		assert.NotRegexp(t, `[0-9]{12}`, out.String()+err.Error())
	})

	t.Run("実行のリージョンが違っても、共有の parameter は管理アカウントの identity root のリージョンで、その ARN を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(sandbox)}))
		c := stagingClient(f)
		c.region = "us-east-1"
		require.NoError(t, requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, c, "p", &bytes.Buffer{}))

		var param []string
		for _, call := range f.calls {
			if call[0] == "ssm" {
				param = call
			}
		}

		require.NotNil(t, param)
		assert.Contains(t, strings.Join(param, " "), "arn:aws:ssm:"+testRegion+":"+auditAdmin+":parameter/tabp/organization-baseline/account-ids")
		assert.Equal(t, []string{"--region", testRegion}, param[len(param)-2:])
	})

	t.Run("試す要求が0件で、アカウントの情報も parameter も読めなければ、2行を ❌ にし、アカウントの情報の失敗をそのまま返す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		m := withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": fail(t,
			"An error occurred (AccessDenied) when calling the GetAccountInformation operation: x")})
		m[accountIDsParam] = fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: x")
		err := requireSandboxBreakGlass(stagingOptions(nothingStagedTF(t)), nothingStagedPlan, stagingClient(newFakeAWS(t, m)), "p", &out)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "GetAccountInformation")
		assert.NotContains(t, err.Error(), "GetParameter")
		assert.Equal(t, 2, strings.Count(out.String(), "（読めない: "))
	})

	t.Run("試す要求が0件で、共有の parameter の拒否の本文にアカウント ID があっても、失敗の行と返すエラーに12桁を出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		m := withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(sandbox)})
		m[accountIDsParam] = fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: User: arn:aws:sts::"+
			stagingAccount+":assumed-role/tabp-break-glass/alice is not authorized on resource: arn:aws:ssm:"+testRegion+":"+auditAdmin+":parameter/x")
		err := requireSandboxBreakGlass(stagingOptions(nothingStagedTF(t)), nothingStagedPlan, stagingClient(newFakeAWS(t, m)), "p", &out)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotRegexp(t, `[0-9]{12}`, out.String()+err.Error())
	})

	t.Run("管理アカウントの identity root の providers.tf が無ければ、aws を起動せずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := stagingFiles(stagingPoliciesTF)
		delete(files, orgProvidersFile)
		f := newFakeAWS(t, nil)
		err := requireSandboxBreakGlass(testOptionsUC(files), fixturePlan, stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})

	t.Run("parameter を読めなければ、前提の不成立ではなく読み取りの失敗で終わり、書き込みを起動しない", func(t *testing.T) {
		t.Parallel()

		m := withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(sandbox)})
		m[accountIDsParam] = fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: x")
		f := newFakeAWS(t, m)
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotErrorIs(t, err, errPrecondition)
		assert.Empty(t, f.writes())
	})

	t.Run("試す要求が0件で、parameter の sandbox が違えば、ID の ❌ の行を出して、前提が成り立たないと添えた errNothingStaged", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		m := map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(sandbox)}
		maps.Copy(m, sandboxIDReads(auditLA))
		f := newFakeAWS(t, m)
		err := requireSandboxBreakGlass(stagingOptions(nothingStagedTF(t)), nothingStagedPlan, stagingClient(f), "p", &out)
		require.ErrorIs(t, err, errNothingStaged)
		assert.Contains(t, err.Error(), "前提が成り立ちません")
		assert.Equal(t, session, f.joined())
		assert.Contains(t, out.String(), "❌ profile p のアカウントが、共有の parameter の sandbox のアカウントである\n")
		assert.NotRegexp(t, `[0-9]{12}`, out.String())
	})

	t.Run("試す要求が0件で、parameter を読めなければ、ID の行を読めない ❌ にして読み取りの失敗で終わる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		m := withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(sandbox)})
		m[accountIDsParam] = fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: x")
		f := newFakeAWS(t, m)
		err := requireSandboxBreakGlass(stagingOptions(nothingStagedTF(t)), nothingStagedPlan, stagingClient(f), "p", &out)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotErrorIs(t, err, errNothingStaged)
		assert.Contains(t, out.String(), "❌ profile p のアカウントが、共有の parameter の sandbox のアカウントである（読めない: ")
	})

	cases := map[string]struct {
		caller, account string
	}{
		"break-glass でない role": {`{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/other/alice"}`, `{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`},
		"IAM user":             {`{"Account":"` + stagingAccount + `","Arn":"arn:aws:iam::` + stagingAccount + `:user/tabp-break-glass"}`, `{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`},
		"sandbox でないアカウント":     {stagingCaller, `{"AccountName":"tabp-log-archive","AccountState":"ACTIVE"}`},
		"ACTIVE でない sandbox":   {stagingCaller, `{"AccountName":"tabp-sandbox","AccountState":"SUSPENDED"}`},
		"状態を返さない sandbox":      {stagingCaller, `{"AccountName":"tabp-sandbox"}`},
	}

	for name, tc := range cases {
		t.Run(name+"なら errPrecondition で、書き込みを起動しない", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(tc.caller), "account get-account-information": ok(tc.account)}))
			err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), "p", &bytes.Buffer{})
			require.ErrorIs(t, err, errPrecondition)
			assert.Empty(t, f.writes())
		})
	}

	t.Run("sandbox の break-glass なら試す先を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`)}))
		require.NoError(t, requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), "p", &out))
		assert.Contains(t, out.String(), "role tabp-break-glass、アカウント tabp-sandbox")
	})

	t.Run("アカウントの情報の応答が読めなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, withSandboxIDs(map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(`null`)}))
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_probeStagingPolicies(t *testing.T) {
	t.Parallel()

	t.Run("拒まれずに通った要求は errNG で、拒まれなかったと出す", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, func(p stagingProbe) awsResult {
			if p.sid == "DenyProdResources" {
				return ok(`{}`)
			}

			return fail(t, deniedBy(p, "service control"))
		})
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ data-perimeter-prod-resources / DenyProdResources: aws lambda get-function tabp-staging-probe: 拒まれなかった")
		assert.Equal(t, len(fixturePlan.probes)-1, strings.Count(out, "✅"))
	})

	t.Run("打つ要求の一覧と、試さないものの全件を出す", func(t *testing.T) {
		t.Parallel()

		out, err := runProbe(t, stagingWorld(t, scpDenied(t)), stagingPoliciesTF, "tabp\n")
		require.NoError(t, err)
		assert.Contains(t, out, "要求を "+strconv.Itoa(len(fixturePlan.probes))+" 件打ちます")

		n := stagingNamesOf(t)
		for _, p := range fixturePlan.probes {
			assert.Contains(t, out, "  "+probeLabel(p, n)+"\n")
			assert.Contains(t, out, "✅ "+probeLabel(p, n)+": SCP の明示の拒否で拒まれた\n")
		}

		_, untestedOut, found := strings.Cut(out, "# 試さないもの\n")
		require.True(t, found)
		assert.Equal(t, len(fixturePlan.untestedSids)+len(fixturePlan.untestedPolicies), strings.Count(untestedOut, "\n"))
		assert.Contains(t, untestedOut, "  deny-state-write / DenyStateWriteExceptCi: ")
	})

	t.Run("資格情報の読み取りが拒まれれば、試しの要求を打たず、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": fail(t,
			"An error occurred (AccessDenied) when calling the GetCallerIdentity operation: User: arn:aws:sts::"+stagingAccount+":assumed-role/tabp-break-glass/alice is not authorized")})
		_, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied（GetCallerIdentity）")
		assert.NotContains(t, err.Error(), stagingAccount)
		assert.NotContains(t, err.Error(), "alice")
		assert.Empty(t, f.writes())
	})

	t.Run("資格情報の応答が読めなければ、試しの要求を打たない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": ok(`null`)})
		_, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errAWSResponse)
		assert.Empty(t, f.writes())
	})

	t.Run("すべて SCP に拒まれれば通し、試さないものを理由つきで出す", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.NoError(t, err)
		assert.Equal(t, len(fixturePlan.probes), strings.Count(out, "✅"))

		lambda := "lambda get-function --function-name arn:aws:lambda:" + testRegion + ":" + stagingProdAccount + ":function:tabp-staging-probe"
		var ops []string

		for _, w := range f.writes() {
			if o := op(strings.Fields(w)); !slices.Contains(ops, o) {
				ops = append(ops, o)
			}
		}

		assert.ElementsMatch(t, entries["staging-probe"].writes, ops)
		assert.Contains(t, f.joined(), lambda)
		assert.Contains(t, out, "DenyStateWriteExceptCi: 例外が break-glass の role を含み")
		assert.Contains(t, out, "ec2-defaults: "+fixturePlan.untestedPolicies[0].reason+"\n")
	})

	t.Run("1件でも拒まれなければ errNG", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, func(p stagingProbe) awsResult {
			if p.sid == "DenyProdResources" {
				return fail(t, "An error occurred (ResourceNotFoundException) when calling the GetFunction operation: x")
			}

			return fail(t, deniedBy(p, "service control"))
		})
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ data-perimeter-prod-resources / DenyProdResources: aws lambda get-function tabp-staging-probe: 拒否でない失敗 ResourceNotFoundException")
	})

	t.Run("拒否の文の ARN とアカウント ID を出さない", func(t *testing.T) {
		t.Parallel()

		out, err := runProbe(t, stagingWorld(t, scpDenied(t)), stagingPoliciesTF, "tabp\n")
		require.NoError(t, err)
		assert.NotContains(t, out, "arn:")
		assert.NotContains(t, out, stagingAccount)
	})

	t.Run("確認の入力が一致しなければ、試しの要求を打たない", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		_, err := runProbe(t, f, stagingPoliciesTF, "other\n")
		require.ErrorIs(t, err, errNotConfirmed)
		assert.Empty(t, f.writes())
	})

	t.Run("端末でなければ、試しの要求を打たない", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		err := probeStagingPolicies(stagingOptions(stagingPoliciesTF), fixturePlan, stagingClient(f), newTerminal(strings.NewReader("tabp\n"), &bytes.Buffer{}, false))
		require.ErrorIs(t, err, errNotTerminal)
		assert.Empty(t, f.writes())
	})

	notificationDescribe := "cloudwatch describe-alarms --alarm-names " + stagingNotificationNm + " --alarm-types MetricAlarm CompositeAlarm LogAlarm"
	notificationDelete := "cloudwatch delete-alarms --alarm-names " + stagingNotificationNm

	t.Run("通知の alarm の名前が在れば、その要求だけを打たずに errNG で、理由を出す", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		f.responses[notificationDescribe] = ok(`{"MetricAlarms":[{}],"CompositeAlarms":[],"LogAlarms":[]}`)
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, f.joined(), notificationDelete)
		assert.Contains(t, out, "❌ deny-detection-stop / DenyGuardDutyNotificationChange: aws cloudwatch delete-alarms tabp-security-sec-guardduty-staging-probe を試していない（alarm "+stagingNotificationNm+" が在る）")
		assert.Equal(t, len(fixturePlan.probes)-1, strings.Count(out, "✅"))
	})

	t.Run("通知の alarm の一覧を読めなければ、その要求だけを打たずに errNG", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		f.responses[notificationDescribe] = fail(t, "An error occurred (AccessDenied) when calling the DescribeAlarms operation: x")
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, f.joined(), notificationDelete)
		assert.Contains(t, out, "❌ deny-detection-stop / DenyGuardDutyNotificationChange: aws cloudwatch delete-alarms tabp-security-sec-guardduty-staging-probe を試していない（前提を読めない: ")
		assert.Equal(t, len(fixturePlan.probes)-1, strings.Count(out, "✅"))
	})

	t.Run("試しの一覧が宣言と合わなければ、試しの要求を打たない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": ok(stagingCaller)})
		_, err := runProbe(t, f, strings.Replace(stagingPoliciesTF, `Sid = "DenyProdResources"`, `Sid = "DenyProdOther"`, 1), "tabp\n")
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.writes())
	})

	nothing := map[string]struct {
		policies string
		plan     stagingPlan
	}{
		"試す要求が0件で、PolicyStaging に付くのが試さない理由を持つ SCP でない policy だけ": {nothingStagedTF(t), nothingStagedPlan},
		"PolicyStaging へ付ける一覧が空": {emptyStagedTF(), stagingPlan{}},
	}

	for name, tc := range nothing {
		t.Run(name+"なら、aws を起動せず、確認も求めずに errNothingStaged", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, nil)
			term, out := tty("")
			err := probeStagingPolicies(stagingOptions(tc.policies), tc.plan, stagingClient(f), term)
			require.ErrorIs(t, err, errNothingStaged)
			assert.Empty(t, f.joined())
			assert.Empty(t, out.String())
		})
	}
}

func Test_probeLabel(t *testing.T) {
	t.Parallel()

	p := stagingProbe{
		policy: "p", sid: "S",
		args: func(stagingNames) []string {
			return []string{"logs", "describe-log-groups", "--log-group-name-prefix", "x"}
		},
	}

	t.Run("policy・Sid・操作と、資源の名前を出す", func(t *testing.T) {
		t.Parallel()

		q := p
		q.resource = func(stagingNames) string { return "arn:aws:logs:r:" + stagingAccount + ":log-group:name-1" }
		assert.Equal(t, "p / S: aws logs describe-log-groups name-1", probeLabel(q, stagingNamesOf(t)))
	})

	// project にアカウントの ID と同じ値を入れても、行に ID を出さず、2つの role の要求を見分けられる。
	t.Run("資源の名前の中のアカウント ID を伏せ、同じ操作の2つの要求を見分ける", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)
		n.project = stagingAccount
		trail := deleteRolePolicyProbe("p", "S", func(n stagingNames) string { return n.project + "-trail" })
		config := deleteRolePolicyProbe("p", "S", func(n stagingNames) string { return n.configRoleName() })

		a, b := probeLabel(trail, n), probeLabel(config, n)
		assert.Equal(t, "p / S: aws iam delete-role-policy <account>-security-sec-config-org", b)
		assert.NotEqual(t, a, b)
		assert.NotContains(t, a+b, stagingAccount)
	})
}

func Test_resourceName(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"arn:aws:events:r:" + stagingAccount + ":rule/tabp-x":      "tabp-x",
		"arn:aws:cloudwatch:r:" + stagingAccount + ":alarm:tabp-y": "tabp-y",
		"*": "*",
		// project にアカウントの ID と同じ値を入れても、名前から ID を出さない。
		"arn:aws:iam::" + stagingAccount + ":role/" + stagingAccount + "-security-sec-config-org": "<account>-security-sec-config-org",
	}

	for arn, want := range cases {
		t.Run(arn+" の最後の区切りの後ろ", func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, resourceName(arn, stagingAccount))
			assert.NotContains(t, resourceName(arn, stagingAccount), stagingAccount)
		})
	}

	t.Run("account が空なら、名前をそのまま返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "x", resourceName("arn:a:b/x", ""))
	})
}

func Test_runStagingProbe(t *testing.T) {
	t.Parallel()

	const getRole = "iam get-role --role-name r"

	// p は、前提で role の有無を読み、無ければ書き込む要求。
	p := stagingProbe{
		policy: "p", sid: "S", action: "iam:DeleteRolePolicy", operation: "DeleteRolePolicy",
		resource: func(stagingNames) string { return "x" },
		args:     func(stagingNames) []string { return []string{"iam", "delete-role-policy", "--role-name", "r"} },
		pre: func(c *client, _ stagingNames) (string, error) {
			found, err := c.readOptional(noSuchEntity, &struct{}{}, "iam", "get-role", "--role-name", "r")
			if err != nil || !found {
				return "", err
			}

			return "role r が在る", nil
		},
	}
	missing := fail(t, "An error occurred (NoSuchEntity) when calling the GetRole operation: x")

	run := func(t *testing.T, f *fakeAWS, p stagingProbe) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		r := newReport(&out, "t")
		err := runStagingProbe(testClient(f, "iam delete-role-policy"), r, p, stagingNamesOf(t))

		return out.String(), err, r.result()
	}

	t.Run("SCP に拒まれれば ✅", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getRole: missing, "iam delete-role-policy --role-name r": fail(t, deniedBy(p, "service control"))})
		out, err, result := run(t, f, p)
		require.NoError(t, err)
		require.NoError(t, result)
		assert.Contains(t, out, "✅ p / S: aws iam delete-role-policy x: SCP の明示の拒否で拒まれた")
	})

	t.Run("試しの要求の aws を起動できなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getRole: missing, "iam delete-role-policy --role-name r": {err: errAWSStart}})
		_, err, _ := run(t, f, p)
		require.ErrorIs(t, err, errAWSStart)
	})

	t.Run("前提で対象が在れば、その要求を打たずに errNG", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getRole: ok(`{"Role":{}}`)})
		out, err, result := run(t, f, p)
		require.NoError(t, err)
		require.ErrorIs(t, result, errNG)
		assert.Contains(t, out, "❌ p / S: aws iam delete-role-policy x を試していない（role r が在る）")
		assert.Empty(t, f.writes())
	})

	t.Run("前提の読み取りが拒まれれば、その要求を打たずに errNG で、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getRole: fail(t, "An error occurred (AccessDenied) when calling the GetRole operation: User: arn:aws:sts::"+
			stagingAccount+":assumed-role/tabp-break-glass/alice is not authorized")})
		out, err, result := run(t, f, p)
		require.NoError(t, err)
		require.ErrorIs(t, result, errNG)
		assert.Contains(t, out, "前提を読めない: aws 前提の読み取り: AccessDenied（GetRole）")
		assert.NotContains(t, out, "arn:")
		assert.NotContains(t, out, stagingAccount)
		assert.Empty(t, f.writes())
	})

	t.Run("前提の読み取りの aws 以外の失敗は、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		q := p
		q.pre = func(*client, stagingNames) (string, error) { return "", errAWSResponse }
		f := newFakeAWS(t, nil)
		_, err, _ := run(t, f, q)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Empty(t, f.joined())
	})
}

func stagingPlacementWorld(t *testing.T, parent string, scps, rcps string) *fakeAWS {
	t.Helper()

	return newFakeAWS(t, map[string]awsResult{
		listAccountsCall:           ok(`{"Accounts":[{"Id":"` + stagingAccount + `","Name":"tabp-sandbox","State":"ACTIVE"}]}`),
		"organizations list-roots": ok(`{"Roots":[{"Id":"r-1","PolicyTypes":[` + enabledTypesJSON + `]}]}`),
		"organizations list-organizational-units-for-parent --parent-id r-1":                             ok(`{"OrganizationalUnits":[{"Id":"ou-staging","Name":"PolicyStaging"},{"Id":"ou-sandbox","Name":"Sandbox"}]}`),
		"organizations list-parents --child-id " + stagingAccount:                                        ok(`{"Parents":[{"Id":"` + parent + `","Type":"ORGANIZATIONAL_UNIT"}]}`),
		"organizations list-policies-for-target --target-id ou-staging --filter SERVICE_CONTROL_POLICY":  ok(`{"Policies":[` + scps + `]}`),
		"organizations list-policies-for-target --target-id ou-staging --filter RESOURCE_CONTROL_POLICY": ok(`{"Policies":[` + rcps + `]}`),
		"organizations list-policies-for-target --target-id ou-staging --filter DECLARATIVE_POLICY_EC2":  ok(`{"Policies":[{"Name":"tabp-ec2-defaults","AwsManaged":false}]}`),
		inspectorStagingCall: ok(`{"Policies":[{"Name":"tabp-inspector-scans","AwsManaged":false}]}`),
	})
}

const (
	inspectorStagingCall = "organizations list-policies-for-target --target-id ou-staging --filter INSPECTOR_POLICY"
	enabledTypesJSON     = `{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"},{"Type":"RESOURCE_CONTROL_POLICY","Status":"ENABLED"},` +
		`{"Type":"DECLARATIVE_POLICY_EC2","Status":"ENABLED"},{"Type":"INSPECTOR_POLICY","Status":"ENABLED"}`
)

func policyJSON(names ...string) string {
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, `{"Name":"`+n+`","AwsManaged":false}`)
	}

	return strings.Join(parts, ",")
}

var (
	// PolicyStaging には、試している SCP と、最終の付け先に Sandbox を含む SCP・RCP の写しが付く。
	stagedSCPs = policyJSON("tabp-deny-state-write", "tabp-data-perimeter-prod-resources", "tabp-protect-governance-roles", "tabp-deny-guardduty-stop",
		"tabp-deny-root-user", "tabp-deny-baseline-stop", "tabp-deny-enable-region", "tabp-deny-detection-stop") +
		`,{"Name":"FullAWSAccess","AwsManaged":true}`
	stagedRCPs = policyJSON("tabp-data-perimeter-org-principals") + `,{"Name":"RCPFullAWSAccess","AwsManaged":true}`
)

func runPlacement(t *testing.T, f *fakeAWS) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := checkStagingPlacement(stagingOptions(stagingPoliciesTF), testClient(f), &out)

	return out.String(), err
}

func Test_checkStagingPlacement(t *testing.T) {
	t.Parallel()

	parents := map[string]string{
		"親が無い":   `{"Parents":[]}`,
		"親が2つ在る": `{"Parents":[{"Id":"ou-staging"},{"Id":"ou-sandbox"}]}`,
	}

	for name, resp := range parents {
		t.Run(name+"なら errNG", func(t *testing.T) {
			t.Parallel()

			f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
			f.responses["organizations list-parents --child-id "+stagingAccount] = ok(resp)
			out, err := runPlacement(t, f)
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "❌ tabp-sandbox の親が PolicyStaging の OU である")
		})
	}

	t.Run("sandbox が ACTIVE でなければ errNG で、配置を読まない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{listAccountsCall: ok(`{"Accounts":[{"Id":"` + stagingAccount + `","Name":"tabp-sandbox","State":"SUSPENDED"}]}`)})
		out, err := runPlacement(t, f)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 組織に ACTIVE の tabp-sandbox のアカウントが在る")
	})

	t.Run("付く policy が1つも無ければ errNG で、宣言の全件を付いていないと出す", func(t *testing.T) {
		t.Parallel()

		f := stagingPlacementWorld(t, "ou-staging", "", "")
		f.responses["organizations list-policies-for-target --target-id ou-staging --filter DECLARATIVE_POLICY_EC2"] = ok(`{"Policies":[]}`)
		f.responses[inspectorStagingCall] = ok(`{"Policies":[]}`)
		out, err := runPlacement(t, f)
		require.ErrorIs(t, err, errNG)
		d := stagingDeclOf(t, stagingPoliciesTF)
		assert.Equal(t, len(d.staged)+len(d.mirrored), strings.Count(out, "  付いていない: "))
	})

	t.Run("PolicyStaging の OU が無ければ errOUNotFound", func(t *testing.T) {
		t.Parallel()

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		f.responses["organizations list-organizational-units-for-parent --parent-id r-1"] = ok(`{"OrganizationalUnits":[{"Id":"ou-sandbox","Name":"Sandbox"}]}`)
		_, err := runPlacement(t, f)
		require.ErrorIs(t, err, errOUNotFound)
	})

	t.Run("sandbox が PolicyStaging に居て、付く policy が宣言と一致すれば通す", func(t *testing.T) {
		t.Parallel()

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs))
		require.NoError(t, err)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		assert.NotContains(t, out, "❌")
	})

	t.Run("sandbox の親が PolicyStaging でなければ errNG", func(t *testing.T) {
		t.Parallel()

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-sandbox", stagedSCPs, stagedRCPs))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ tabp-sandbox の親が PolicyStaging の OU である")
	})

	t.Run("付く policy が足りなければ errNG で、付いていないものを出す", func(t *testing.T) {
		t.Parallel()

		scps := strings.Replace(stagedSCPs, policyJSON("tabp-deny-root-user")+",", "", 1)
		require.NotEqual(t, stagedSCPs, scps)

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", scps, stagedRCPs))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "付いていない: SERVICE_CONTROL_POLICY/tabp-deny-root-user")
	})

	t.Run("最終の付け先に Sandbox を含まない policy が PolicyStaging に付けば errNG で、宣言に無いと出す", func(t *testing.T) {
		t.Parallel()

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs, policyJSON("tabp-data-perimeter-prod-principals")+","+stagedRCPs))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "宣言に無い: RESOURCE_CONTROL_POLICY/tabp-data-perimeter-prod-principals")
	})

	t.Run("最終の付け先に Sandbox を含む policy が無ければ、試している policy だけと突き合わせる", func(t *testing.T) {
		t.Parallel()

		policies := strings.ReplaceAll(strings.Replace(strings.Replace(stagingPoliciesTF, `deny-guardduty-stop            = ["Sandbox"]`, `deny-guardduty-stop            = ["Security"]`, 1),
			`inspector-scans                = ["Sandbox"]`, `inspector-scans                = ["Security"]`, 1), `, "Sandbox"]`, `]`)
		require.NotContains(t, policies, `"Sandbox"]`)

		var out bytes.Buffer

		scps := policyJSON("tabp-deny-state-write", "tabp-data-perimeter-prod-resources", "tabp-deny-detection-stop") + `,{"Name":"FullAWSAccess","AwsManaged":true}`
		f := stagingPlacementWorld(t, "ou-staging", scps, `{"Name":"RCPFullAWSAccess","AwsManaged":true}`)
		f.responses[inspectorStagingCall] = ok(`{"Policies":[]}`)
		err := checkStagingPlacement(stagingOptions(policies), testClient(f), &out)
		require.NoError(t, err)
		assert.Contains(t, out.String(), "最終の付け先に Sandbox を含む 0 個")
	})

	t.Run("PolicyStaging へ付ける一覧が空なら、写しだけと突き合わせる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		scps := policyJSON("tabp-protect-governance-roles", "tabp-deny-guardduty-stop", "tabp-deny-root-user", "tabp-deny-baseline-stop", "tabp-deny-enable-region") +
			`,{"Name":"FullAWSAccess","AwsManaged":true}`
		f := stagingPlacementWorld(t, "ou-staging", scps, stagedRCPs)
		f.responses["organizations list-policies-for-target --target-id ou-staging --filter DECLARATIVE_POLICY_EC2"] = ok(`{"Policies":[]}`)
		err := checkStagingPlacement(stagingOptions(emptyStagedTF()), testClient(f), &out)
		require.NoError(t, err)
		assert.Contains(t, out.String(), "宣言の 7 個（試している 0 個と、最終の付け先に Sandbox を含む 7 個）と一致する")
	})

	t.Run("PolicyStaging へ付ける一覧が空でも、試していた policy が残っていれば errNG で、宣言に無いと出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		err := checkStagingPlacement(stagingOptions(emptyStagedTF()), testClient(f), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "宣言に無い: SERVICE_CONTROL_POLICY/tabp-deny-state-write")
		assert.Contains(t, out.String(), "宣言に無い: DECLARATIVE_POLICY_EC2/tabp-ec2-defaults")
	})

	t.Run("最終の付け先に Sandbox を含む policy の写しが PolicyStaging に無ければ errNG で、付いていないと出す", func(t *testing.T) {
		t.Parallel()

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs, `{"Name":"RCPFullAWSAccess","AwsManaged":true}`))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "付いていない: RESOURCE_CONTROL_POLICY/tabp-data-perimeter-org-principals")
	})

	t.Run("宣言に無い policy が付けば errNG で、それを出す", func(t *testing.T) {
		t.Parallel()

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs+","+policyJSON("tabp-hand-made"), stagedRCPs))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "宣言に無い: SERVICE_CONTROL_POLICY/tabp-hand-made")
	})

	t.Run("AWS の管理の policy は比べない", func(t *testing.T) {
		t.Parallel()

		_, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs+`,{"Name":"Other","AwsManaged":true}`, stagedRCPs))
		require.NoError(t, err)
	})

	for name, body := range map[string]string{
		"Policies が無い":    `{}`,
		"Policies が null": `{"Policies":null}`,
		"Policies が並びでない": `{"Policies":"x"}`,
	} {
		t.Run(name+"応答は errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
			f.responses["organizations list-policies-for-target --target-id ou-staging --filter RESOURCE_CONTROL_POLICY"] = ok(body)
			_, err := runPlacement(t, f)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("Policies が空の並びなら、付く policy が無いとして読む", func(t *testing.T) {
		t.Parallel()

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		f.responses["organizations list-policies-for-target --target-id ou-staging --filter RESOURCE_CONTROL_POLICY"] = ok(`{"Policies":[]}`)
		out, err := runPlacement(t, f)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "付いていない: RESOURCE_CONTROL_POLICY/tabp-data-perimeter-org-principals")
	})

	t.Run("名前の無い policy は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs+`,{"AwsManaged":false}`, stagedRCPs))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("組織に sandbox が無ければ errNG で、配置を読まない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{listAccountsCall: ok(`{"Accounts":[{"Id":"222222222222","Name":"tabp-security","State":"ACTIVE"}]}`)})
		out, err := runPlacement(t, f)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 組織に ACTIVE の tabp-sandbox のアカウントが在る")
	})

	t.Run("PolicyStaging へ付ける for 式が無ければ aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		var out bytes.Buffer

		err := checkStagingPlacement(stagingOptions(strings.Replace(stagingPoliciesTF, `"${k}/policy-staging"`, `"${k}/x"`, 1)), testClient(f), &out)
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})
}

func Test_setDiff(t *testing.T) {
	t.Parallel()

	t.Run("足りないものと余るものを整列して返し、余るものの重複をまとめる", func(t *testing.T) {
		t.Parallel()

		missing, extra := setDiff([]string{"b", "a", "c"}, []string{"c", "z", "y", "z"})
		assert.Equal(t, []string{"a", "b"}, missing)
		assert.Equal(t, []string{"y", "z"}, extra)
	})
}

func Test_checkStagingPlacement_types(t *testing.T) {
	t.Parallel()

	t.Run("Root で ENABLED の型が宣言と違えば errNG で、両方の型を出す", func(t *testing.T) {
		t.Parallel()

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		f.responses["organizations list-roots"] = ok(`{"Roots":[{"Id":"r-1","PolicyTypes":[{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"},` +
			`{"Type":"RESOURCE_CONTROL_POLICY","Status":"ENABLED"},{"Type":"DECLARATIVE_POLICY_EC2","Status":"ENABLED"},{"Type":"INSPECTOR_POLICY","Status":"PENDING_ENABLE"}]}]}`)
		out, err := runPlacement(t, f)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ Root で ENABLED の policy の種類が、宣言の SERVICE_CONTROL_POLICY・RESOURCE_CONTROL_POLICY・DECLARATIVE_POLICY_EC2・INSPECTOR_POLICY"+
			"（今: SERVICE_CONTROL_POLICY・RESOURCE_CONTROL_POLICY・DECLARATIVE_POLICY_EC2）")
	})

	t.Run("宣言の型で数え、宣言に無い型の policy は読まない", func(t *testing.T) {
		t.Parallel()

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		_, err := runPlacement(t, f)
		require.NoError(t, err)
		assert.Contains(t, f.joined(), inspectorStagingCall)
		assert.NotContains(t, f.joined(), "--filter TAG_POLICY")
	})

	t.Run("Inspector の写しが別の種類で付けば errNG で、種類と名前の組で出す", func(t *testing.T) {
		t.Parallel()

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		f.responses[inspectorStagingCall] = ok(`{"Policies":[]}`)
		f.responses["organizations list-policies-for-target --target-id ou-staging --filter DECLARATIVE_POLICY_EC2"] =
			ok(`{"Policies":[{"Name":"tabp-ec2-defaults","AwsManaged":false},{"Name":"tabp-inspector-scans","AwsManaged":false}]}`)
		out, err := runPlacement(t, f)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "  付いていない: INSPECTOR_POLICY/tabp-inspector-scans")
		assert.Contains(t, out, "  宣言に無い: DECLARATIVE_POLICY_EC2/tabp-inspector-scans")
	})

	t.Run("Inspector の正しい付け先があっても、別の種類で同じ名前が付けば errNG", func(t *testing.T) {
		t.Parallel()

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		f.responses["organizations list-policies-for-target --target-id ou-staging --filter DECLARATIVE_POLICY_EC2"] =
			ok(`{"Policies":[{"Name":"tabp-ec2-defaults","AwsManaged":false},{"Name":"tabp-inspector-scans","AwsManaged":false}]}`)
		out, err := runPlacement(t, f)
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, out, "付いていない:")
		assert.Contains(t, out, "  宣言に無い: DECLARATIVE_POLICY_EC2/tabp-inspector-scans")
	})

	t.Run("宣言と Root に足した型も読み、その型の宣言に無い付けを errNG にする", func(t *testing.T) {
		t.Parallel()

		files := stagingFiles(stagingPoliciesTF)
		k := path.Join(testUsecase, ouFile)
		files[k] = strings.Replace(files[k], `"INSPECTOR_POLICY"]`, `"INSPECTOR_POLICY", "TAG_POLICY"]`, 1)

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		f.responses["organizations list-roots"] = ok(`{"Roots":[{"Id":"r-1","PolicyTypes":[` + enabledTypesJSON + `,{"Type":"TAG_POLICY","Status":"ENABLED"}]}]}`)
		f.responses["organizations list-policies-for-target --target-id ou-staging --filter TAG_POLICY"] = ok(`{"Policies":[{"Name":"tabp-tags","AwsManaged":false}]}`)

		var out bytes.Buffer

		err := checkStagingPlacement(testOptionsUC(files), testClient(f), &out)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out.String(), "  宣言に無い: TAG_POLICY/tabp-tags")
	})

	t.Run("Inspector の写しを宣言していなくても、その型の付け先の読み取りの失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		policies := strings.Replace(stagingPoliciesTF, `inspector-scans                = ["Sandbox"]`, `inspector-scans                = ["Security"]`, 1)
		require.NotEqual(t, stagingPoliciesTF, policies)

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		f.responses[inspectorStagingCall] = fail(t, "An error occurred (AccessDeniedException) when calling the ListPoliciesForTarget operation: denied")
		err := checkStagingPlacement(stagingOptions(policies), testClient(f), &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("PolicyStaging に付く policy の種類が policies に無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		policies := strings.Replace(stagingPoliciesTF, `			inspector-scans = { type = "INSPECTOR_POLICY" }
`, "", 1)
		require.NotEqual(t, stagingPoliciesTF, policies)

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		err := checkStagingPlacement(stagingOptions(policies), testClient(f), &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "inspector-scans")
		assert.Empty(t, f.joined())
	})

	t.Run("宣言の policies から種類を読めなければ、AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		policies := strings.Replace(stagingPoliciesTF, `inspector-scans = { type = "INSPECTOR_POLICY" }`, `inspector-scans = { type = var.t }`, 1)
		require.NotEqual(t, stagingPoliciesTF, policies)

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		err := checkStagingPlacement(stagingOptions(policies), testClient(f), &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})

	t.Run("enabled_policy_types が literal でなければ、AWS を呼ばずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := stagingFiles(stagingPoliciesTF)
		k := path.Join(testUsecase, ouFile)
		files[k] = strings.Replace(files[k], `["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY", "DECLARATIVE_POLICY_EC2", "INSPECTOR_POLICY"]`, "var.types", 1)
		require.NotEqual(t, stagingOUMainTF, files[k])

		f := stagingPlacementWorld(t, "ou-staging", stagedSCPs, stagedRCPs)
		err := checkStagingPlacement(testOptionsUC(files), testClient(f), &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})
}

func Test_readPolicyTypes(t *testing.T) {
	t.Parallel()

	t.Run("組織の resource の enabled_policy_types を読む", func(t *testing.T) {
		t.Parallel()

		got, err := readPolicyTypes(readFiles(stagingFiles(stagingPoliciesTF)), testUsecase)
		require.NoError(t, err)
		assert.Equal(t, []string{"SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY", "DECLARATIVE_POLICY_EC2", "INSPECTOR_POLICY"}, got)
	})

	t.Run("組織の resource が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := stagingFiles(stagingPoliciesTF)
		k := path.Join(testUsecase, ouFile)
		files[k] = strings.Replace(files[k], `"aws_organizations_organization"`, `"x"`, 1)
		_, err := readPolicyTypes(readFiles(files), testUsecase)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("宣言のファイルが無ければ失敗する", func(t *testing.T) {
		t.Parallel()

		files := stagingFiles(stagingPoliciesTF)
		delete(files, path.Join(testUsecase, ouFile))
		_, err := readPolicyTypes(readFiles(files), testUsecase)
		require.Error(t, err)
	})
}

func Test_sandboxSession_require(t *testing.T) {
	t.Parallel()

	readErr := xerrors.Wrap(errAWSFailed, "aws ssm get-parameter: AccessDeniedException（GetParameter）")
	accountErr := xerrors.Wrap(errAWSFailed, "aws account get-account-information: AccessDenied（GetAccountInformation）")
	good := sandboxSession{role: true, account: true, id: true, want: "tabp-sandbox"}

	t.Run("3つの前提が成り立てば nil", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, good.require("p", "tabp-break-glass"))
	})

	for name, tc := range map[string]struct {
		mutate func(s *sandboxSession)
		want   error
		text   string
	}{
		"role が違う":             {func(s *sandboxSession) { s.role = false; s.idErr = readErr }, errPrecondition, "break-glass の role tabp-break-glass のセッションではありません"},
		"アカウントを読めない":           {func(s *sandboxSession) { s.accountErr = accountErr; s.account = false }, errAWSFailed, "GetAccountInformation"},
		"ID を読めない":             {func(s *sandboxSession) { s.idErr = readErr; s.id = false; s.account = false }, errAWSFailed, "GetParameter"},
		"ACTIVE の sandbox でない": {func(s *sandboxSession) { s.account = false; s.id = false }, errPrecondition, "ACTIVE の tabp-sandbox ではありません"},
		"ID が違う":               {func(s *sandboxSession) { s.id = false }, errPrecondition, "共有の parameter の sandbox のアカウントではありません"},
	} {
		t.Run(name+"なら、それを返す", func(t *testing.T) {
			t.Parallel()

			s := good
			tc.mutate(&s)
			err := s.require("p", "tabp-break-glass")
			require.ErrorIs(t, err, tc.want)
			assert.Contains(t, err.Error(), tc.text)
		})
	}

	t.Run("アカウントの情報と ID の両方を読めなければ、アカウントの情報の失敗をそのまま返す", func(t *testing.T) {
		t.Parallel()

		s := good
		s.account, s.accountErr = false, accountErr
		s.id, s.idErr = false, readErr
		err := s.require("p", "tabp-break-glass")
		require.ErrorIs(t, err, accountErr)
		assert.NotErrorIs(t, err, readErr)
	})

	t.Run("読めなかった失敗は、前提の不成立に化けない", func(t *testing.T) {
		t.Parallel()

		s := good
		s.id, s.idErr = false, readErr
		assert.NotErrorIs(t, s.require("p", "tabp-break-glass"), errPrecondition)
	})
}

func Test_sandboxIDMatches(t *testing.T) {
	t.Parallel()

	arn := "arn:aws:sts::" + stagingAccount + ":assumed-role/tabp-break-glass/alice"

	t.Run("parameter の sandbox が資格情報のアカウントなら true", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, sandboxIDReads(stagingAccount))
		got, err := sandboxIDMatches(testClient(f), testRegion, testProject, stagingAccount, arn)
		require.NoError(t, err)
		assert.True(t, got)
		assert.Equal(t, []string{describeOrg, accountIDsParam}, f.joined())
	})

	t.Run("parameter の sandbox が別のアカウントなら false", func(t *testing.T) {
		t.Parallel()

		got, err := sandboxIDMatches(testClient(newFakeAWS(t, sandboxIDReads(auditLA))), testRegion, testProject, stagingAccount, arn)
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("parameter の ARN の partition は、資格情報の ARN から取る", func(t *testing.T) {
		t.Parallel()

		m := sandboxIDReads(stagingAccount)
		m[strings.Replace(accountIDsParam, "arn:aws:", "arn:aws-cn:", 1)] = m[accountIDsParam]
		delete(m, accountIDsParam)
		got, err := sandboxIDMatches(testClient(newFakeAWS(t, m)), testRegion, testProject, stagingAccount, strings.Replace(arn, "arn:aws:", "arn:aws-cn:", 1))
		require.NoError(t, err)
		assert.True(t, got)
	})

	for name, tc := range map[string]struct{ account, arn string }{
		"アカウント ID が空": {"", arn},
		"ARN が空":      {stagingAccount, ""},
		"ARN のアカウントが Account と違う": {stagingAccount, strings.Replace(arn, stagingAccount, auditLA, 1)},
	} {
		t.Run(name+"なら、何も読まずに errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, nil)
			_, err := sandboxIDMatches(testClient(f), testRegion, testProject, tc.account, tc.arn)
			require.ErrorIs(t, err, errAWSResponse)
			assert.Empty(t, f.joined())
		})
	}

	t.Run("parameter は、client の region ではなく home のリージョンで読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, sandboxIDReads(stagingAccount))
		c := testClient(f)
		c.region = "us-east-1"
		got, err := sandboxIDMatches(c, testRegion, testProject, stagingAccount, arn)
		require.NoError(t, err)
		assert.True(t, got)
		require.Len(t, f.calls, 2)
		assert.Contains(t, strings.Join(f.calls[1], " "), "--name "+strings.TrimPrefix(accountIDsParam, "ssm get-parameter --name ")+" --output json --region "+testRegion)
	})

	t.Run("parameter に sandbox が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		m := sandboxIDReads(stagingAccount)
		m[accountIDsParam] = accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`)
		_, err := sandboxIDMatches(testClient(newFakeAWS(t, m)), testRegion, testProject, stagingAccount, arn)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "sandbox がありません")
	})

	t.Run("組織を読めなければ、parameter を読まずに errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeOrg: fail(t, "An error occurred (AccessDeniedException) when calling the DescribeOrganization operation: x")})
		_, err := sandboxIDMatches(testClient(f), testRegion, testProject, stagingAccount, arn)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Equal(t, []string{describeOrg}, f.joined())
	})
}

func Test_unreadable(t *testing.T) {
	t.Parallel()

	t.Run("失敗が無ければ、行の文をそのまま返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "行", unreadable("行", nil))
	})

	t.Run("失敗が在れば、読めないと添える", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "行（読めない: x）", unreadable("行", xerrors.New("x")))
	})
}

func Test_stagingStatement_appliesTo(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		s    stagingStatement
		want bool
	}{
		"Resource のどれかに当たれば当たる":       {stagingStatement{resources: []string{"arn:a", "arn:b*"}}, true},
		"Resource のどれにも当たらなければ当たらない":  {stagingStatement{resources: []string{"arn:a"}}, false},
		"NotResource のどれにも当たらなければ当たる": {stagingStatement{notResources: []string{"arn:a"}}, true},
		"NotResource のどれかに当たれば当たらない":  {stagingStatement{notResources: []string{"arn:a", "arn:b*"}}, false},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, c.s.appliesTo("arn:b-1", probeContext{account: stagingAccount}))
		})
	}

	// judge と同じ規則で照らさないと、sandbox の ID を名指す文を、重なりの照合が飛ばす。
	t.Run("sandbox の記号は ID に置き換えて照らし、ほかのアカウントの記号は ID に当たらない", func(t *testing.T) {
		t.Parallel()

		p := probeContext{account: stagingAccount}
		resource := "arn:aws:iam::" + stagingAccount + ":role/x"
		assert.True(t, stagingStatement{resources: []string{"arn:aws:iam::${account:sandbox}:role/x"}}.appliesTo(resource, p))
		assert.False(t, stagingStatement{resources: []string{"arn:aws:iam::${account:security}:role/x"}}.appliesTo(resource, p))
		assert.False(t, stagingStatement{notResources: []string{"arn:aws:iam::${account:sandbox}:role/*"}}.appliesTo(resource, p))
	})
}

func Test_stagingNames_probeContext(t *testing.T) {
	t.Parallel()

	t.Run("主体は、資格情報のアカウントの、宣言の path と名前の break-glass の role", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, probeContext{principal: "arn:aws:iam::" + stagingAccount + ":role/break-glass/tabp-break-glass", account: stagingAccount},
			stagingNamesOf(t).probeContext())
	})
}

func Test_stagingNames_configRoleName(t *testing.T) {
	t.Parallel()

	t.Run("project に Config の role の固定の末尾を付ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, stagingConfigRole, stagingNamesOf(t).configRoleName())
		assert.Equal(t, "other-security-sec-config-org", stagingNames{project: "other"}.configRoleName())
	})
}

func Test_ruleProbe(t *testing.T) {
	t.Parallel()

	p := ruleProbe(func(stagingNames) string { return "tabp-rule" })
	n := stagingNamesOf(t)

	t.Run("default の event bus の、名前の rule の削除を名指す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"events", "delete-rule", "--name", "tabp-rule"}, p.args(n))
		assert.Equal(t, "arn:aws:events:"+testRegion+":"+stagingAccount+":rule/tabp-rule", p.resource(n))
		assert.Equal(t, "deny-detection-stop", p.policy)
		assert.Equal(t, "DenyGuardDutyNotificationChange", p.sid)
		assert.Equal(t, "events:DeleteRule", p.action)
		assert.Equal(t, "DeleteRule", p.operation)
	})

	t.Run("rule が在れば、ARN を出さずに試さない", func(t *testing.T) {
		t.Parallel()

		skip, err := p.pre(testClient(newFakeAWS(t, map[string]awsResult{"events describe-rule --name tabp-rule": ok(`{"Name":"tabp-rule"}`)})), n)
		require.NoError(t, err)
		assert.Equal(t, "EventBridge の rule tabp-rule が在る", skip)
	})

	t.Run("rule が無ければ試す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"events describe-rule --name tabp-rule": fail(t,
			"An error occurred (ResourceNotFoundException) when calling the DescribeRule operation: x")})
		skip, err := p.pre(testClient(f), n)
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	t.Run("読み取りがほかの失敗なら、無いと読まずにその失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"events describe-rule --name tabp-rule": fail(t,
			"An error occurred (AccessDeniedException) when calling the DescribeRule operation: x")})
		_, err := p.pre(testClient(f), n)
		require.ErrorIs(t, err, errAWSFailed)
	})
}
