package main

import (
	"encoding/json"
	"fmt"
	"slices"
)

// scpProbePlan の要求と理由が名指す policy と、共有する理由の文。
const (
	detectionPolicy  = "deny-detection-stop"
	governancePolicy = "protect-governance-roles"

	reasonCreate         = "拒まれなければ資源を作る（作成）"
	reasonChange         = "拒まれなければ実在の設定を変えうる。存在しない対象を名指して何も変えない形を、公式の文書で確かめていない"
	reasonMember         = "組織の管理者とメンバーの関係を操作する。sandbox はメンバーを持たず、存在しない対象への要求が SCP の評価まで届くことを確かめていない"
	reasonNotYet         = "存在しない名前を名指して何も変えない形は在りうるが、一覧に要求をまだ足していない。拒否は試していない"
	reasonKMSKey         = "kms:ResourceAliases の条件に当たる alias の付いた鍵が要り、仮の鍵を作る要求は何かを変える。広げた後も実環境では確かめず、PLAN-ORG-12 と Unit Test の文の完全一致だけが見る（security-tooling/ADR-0201）"
	reasonAlias          = "kms:DeleteAlias と kms:UpdateAlias は alias と鍵の両方の resource を要し、存在しない alias への要求は鍵の ARN を持たない。広げた後も実環境では確かめず、PLAN-ORG-12 と Unit Test の文の完全一致だけが見る（security-tooling/ADR-0201）"
	reasonQueue          = "守る queue はまだ無く、存在しない queue への要求が SCP の評価まで届くことを確かめていない。届かなければ、拒否でない応答を拒否の欠落と読み違える。文の形は PLAN-ORG-12 と Unit Test の文の完全一致が、sts:AssumeRoot の回復の Action を root のセッションに拒まないことは PLAN-ORG-04 が見る（security-tooling/ADR-0201）"
	reasonGDStop         = "deny-guardduty-stop の DenyGuardDutyStop も同じ Action を拒み、拒否の出どころを見分けられない"
	reasonRoleRest       = "ほかの iam:Delete* の Action（DeleteRole・DeleteRolePermissionsBoundary など）は、role が在れば消すか外すので打たない"
	reasonRoleChange     = "role そのものか、その関連付け・tag・信頼を変えうる"
	reasonRoleCreate     = "存在しない名前でも、拒まれなければ role か policy を作る（作成）"
	reasonRoleHandoff    = "iam:PassRole は、ほかのサービスへ role を渡す要求の中でだけ評価され、単独で打てる要求が無い"
	reasonIdentityCenter = "存在しない role は path を持たず、名前だけを取る要求では Resource に path が入らない。path を取る iam:CreateRole は打たない（所有者の決定、#821）。既存の Identity Center の role への要求は、Identity Center の保護より先に SCP の拒否が応答に出ることを確かめられない。文の形は PLAN-ORG-16 と Unit Test が見る"
	reasonSamlRest       = "ほかの iam:Delete* の Action は SAML provider への要求にならない。SAML provider への削除は DeleteSAMLProvider だけである"
)

// governanceItems は、protect-governance-roles の文の宣言の項目。
var governanceItems = []string{"iam:Attach*", "iam:Create*", "iam:Delete*", "iam:Detach*", "iam:PassRole", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"}

// unusedRegionExclusions は、DenyUnusedRegions の NotAction の項目（AWS の例の SCP が要求のリージョンで拒まない Action）。
var unusedRegionExclusions = []string{
	"a4b:*", "acm:*", "aws-marketplace-management:*", "aws-marketplace:*", "aws-portal:*", "budgets:*", "ce:*", "chime:*", "cloudfront:*",
	"config:*", "cur:*", "directconnect:*", "ec2:DescribeRegions", "ec2:DescribeTransitGateways", "ec2:DescribeVpnGateways", "fms:*",
	"globalaccelerator:*", "health:*", "iam:*", "importexport:*", "kms:*", "mobileanalytics:*", "networkmanager:*", "organizations:*",
	"pricing:*", "route53:*", "route53domains:*", "route53-recovery-cluster:*", "route53-recovery-control-config:*",
	"route53-recovery-readiness:*", "s3:GetAccountPublic*", "s3:ListAllMyBuckets", "s3:ListMultiRegionAccessPoints", "s3:PutAccountPublic*",
	"shield:*", "sts:*", "support:*", "trustedadvisor:*", "waf-regional:*", "waf:*", "wafv2:*", "wellarchitected:*",
}

// governanceRoleReasons は、protect-governance-roles の role の文の、iam:Delete* のほかの項目を試さない理由。create は、存在しない
// 名前の role を名指す文（作成を起こしうる）か。
func governanceRoleReasons(sid string, create bool) []itemReason {
	creation := reasonRoleChange
	if create {
		creation = reasonRoleCreate
	}

	return []itemReason{
		{governancePolicy, sid, []string{"iam:Create*"}, creation},
		{governancePolicy, sid, []string{"iam:Attach*", "iam:Detach*", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"}, reasonRoleChange},
		{governancePolicy, sid, []string{"iam:PassRole"}, reasonRoleHandoff},
	}
}

// configRecorderProbe は、存在しない recorder への要求。その名前の recorder が在れば試さない。
func configRecorderProbe(action, operation, command string) stagingProbe {
	return stagingProbe{
		policy: baselineStopPolicy, sid: "DenyBaselineConfigStop", action: action, operation: operation,
		resource: func(n stagingNames) string { return n.arn("config", n.region, "configuration-recorder/"+n.probeName()) },
		args: func(n stagingNames) []string {
			return []string{configCLI, command, "--configuration-recorder-name", n.probeName()}
		},
		pre: namedAbsent("list-configuration-recorders", "ConfigurationRecorderSummaries", "name", "recorder"),
	}
}

// identityCenterSamlName は、IAM Identity Center の SAML provider の名前の形をした、存在しないはずの名前。
func identityCenterSamlName(n stagingNames) string {
	return "AWSSSO_" + n.probeName() + "_DO_NOT_DELETE"
}

func identityCenterSamlARN(n stagingNames) string {
	return n.arn("iam", "", "saml-provider/"+identityCenterSamlName(n))
}

// guardDutyDetectorPre は、sandbox に detector stagingDetectorID が無いこと。一覧の欄の無い応答は、無いと確かめられないので在るとして扱う。
func guardDutyDetectorPre(c *client, _ stagingNames) (string, error) {
	var resp struct {
		DetectorIDs *[]string `json:"DetectorIds"`
	}

	if err := c.read(&resp, "guardduty", "list-detectors"); err != nil {
		return "", err
	}

	if resp.DetectorIDs == nil || slices.Contains(*resp.DetectorIDs, stagingDetectorID) {
		return "detector " + stagingDetectorID + " が在る", nil
	}

	return "", nil
}

// regionEnabledByDefaultPre は、要求のリージョンが既定で有効のリージョンであること。既定で有効のリージョンを有効にする要求は、
// 拒まれなくても何も変えない。
func regionEnabledByDefaultPre(c *client, n stagingNames) (string, error) {
	var resp struct {
		Status *string `json:"RegionOptStatus"`
	}

	if err := c.read(&resp, "account", "get-region-opt-status", "--region-name", n.region); err != nil {
		return "", err
	}

	if resp.Status == nil || *resp.Status != "ENABLED_BY_DEFAULT" {
		return "region " + n.region + " が既定で有効のリージョンと確かめられない", nil
	}

	return "", nil
}

// scpProbeWrites は、staging-probe と organization-baseline-deny-probe の client に許す書き込みの操作。scpProbes の書き込みの
// 操作とちょうど一致する（main_test が照らす）。
var scpProbeWrites = []string{
	"guardduty update-filter", "inspector2 update-filter", "macie2 update-findings-filter", "securityhub delete-finding-aggregator",
	configCLI + " delete-configuration-aggregator", "cloudtrail stop-logging", "cloudtrail update-trail", "logs delete-retention-policy",
	"cloudwatch delete-alarms", "iam delete-role-policy", "events delete-rule", "iam delete-saml-provider", "guardduty delete-detector",
	"account enable-region", configCLI + " stop-configuration-recorder", configCLI + " delete-configuration-recorder",
	configCLI + " delete-delivery-channel", configCLI + " delete-retention-configuration", "s3control put-public-access-block",
	"emr put-block-public-access-configuration", "ecr put-registry-scanning-configuration", "ssm update-service-setting",
	"iam delete-account-alias",
}

// scpProbes は、scpProbePlan の試す要求。どの入口が打つかは、要求の policy と付け先の宣言から決まる。
var scpProbes = []stagingProbe{
	// deny-detection-stop（security-tooling/ADR-0201）
	{
		policy: detectionPolicy, sid: "DenyGuardDutyChange", action: "guardduty:UpdateFilter", operation: "UpdateFilter",
		resource: func(n stagingNames) string {
			return n.arn("guardduty", n.region, "detector/"+stagingDetectorID+"/filter/"+n.probeName())
		},
		args: func(n stagingNames) []string {
			return []string{"guardduty", "update-filter", "--detector-id", stagingDetectorID, "--filter-name", n.probeName()}
		},
		pre: guardDutyDetectorPre,
	},
	{
		policy: detectionPolicy, sid: "DenyInspectorChange", action: "inspector2:UpdateFilter", operation: "UpdateFilter",
		resource: inspectorFilterARN,
		args: func(n stagingNames) []string {
			return []string{"inspector2", "update-filter", "--filter-arn", inspectorFilterARN(n)}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			var resp struct {
				Filters *[]struct{} `json:"filters"`
			}

			if err := c.read(&resp, "inspector2", "list-filters", "--arns", inspectorFilterARN(n)); err != nil {
				return "", err
			}

			if resp.Filters == nil || len(*resp.Filters) > 0 {
				return "Inspector の filter " + n.probeName() + " が在る", nil
			}

			return "", nil
		},
	},
	{
		policy: detectionPolicy, sid: "DenyMacieChange", action: "macie2:UpdateFindingsFilter", operation: "UpdateFindingsFilter",
		resource: func(n stagingNames) string {
			return n.arn("macie2", n.region, "findings-filter/"+stagingFindingsFilterID)
		},
		args: func(stagingNames) []string {
			return []string{"macie2", "update-findings-filter", "--id", stagingFindingsFilterID}
		},
		pre: findingsFilterPre,
	},
	{
		policy: detectionPolicy, sid: "DenySecurityHubChange", action: "securityhub:DeleteFindingAggregator", operation: "DeleteFindingAggregator",
		resource: findingAggregatorARN,
		args: func(n stagingNames) []string {
			return []string{"securityhub", "delete-finding-aggregator", "--finding-aggregator-arn", findingAggregatorARN(n)}
		},
		pre: findingAggregatorPre,
	},
	absentProbe(stagingProbe{
		policy: detectionPolicy, sid: "DenyConfigAggregatorChange", action: "config:DeleteConfigurationAggregator", operation: "DeleteConfigurationAggregator",
		resource: func(n stagingNames) string { return n.arn("config", n.region, "config-aggregator/"+n.probeName()) },
		args: func(n stagingNames) []string {
			return []string{configCLI, "delete-configuration-aggregator", "--configuration-aggregator-name", n.probeName()}
		},
	}, "NoSuchConfigurationAggregatorException", "DescribeConfigurationAggregators", func(n stagingNames) []string {
		return []string{configCLI, "describe-configuration-aggregators", "--configuration-aggregator-names", n.probeName()}
	}, func(n stagingNames) string { return "Config の集約 " + n.probeName() }),
	trailProbe("DenyOrganizationTrailStop", "cloudtrail:StopLogging", "StopLogging", "stop-logging"),
	trailProbe("DenyOrganizationTrailChange", "cloudtrail:UpdateTrail", "UpdateTrail", "update-trail", "--include-global-service-events"),
	{
		policy: detectionPolicy, sid: "DenyTrailLogChange", action: "logs:DeleteRetentionPolicy", operation: "DeleteRetentionPolicy",
		resource: func(n stagingNames) string { return n.arn("logs", n.region, "log-group:"+n.detectionName()) },
		args: func(n stagingNames) []string {
			return []string{"logs", "delete-retention-policy", "--log-group-name", n.detectionName()}
		},
		pre: func(c *client, n stagingNames) (string, error) {
			var resp struct {
				LogGroups *[]struct {
					Name string `json:"logGroupName"`
				} `json:"logGroups"`
			}

			if err := c.read(&resp, "logs", "describe-log-groups", "--log-group-name-prefix", n.detectionName()); err != nil {
				return "", err
			}

			if resp.LogGroups == nil {
				return "Log Group " + n.detectionName() + " が在る", nil
			}

			for _, g := range *resp.LogGroups {
				if g.Name == n.detectionName() {
					return "Log Group " + n.detectionName() + " が在る", nil
				}
			}

			return "", nil
		},
	},
	alarmProbe("DenyTrailAlarmChange", func(n stagingNames) string { return n.detectionName() }),
	deleteRolePolicyProbe(detectionPolicy, "DenyTrailRoleChange", func(n stagingNames) (string, string) { return "/", n.detectionName() }),
	deleteRolePolicyProbe(detectionPolicy, "DenyTrailRoleChange", func(n stagingNames) (string, string) { return "/", n.configRoleName() }),
	alarmProbe("DenyGuardDutyNotificationChange", func(n stagingNames) string { return n.notificationName() }),
	ruleProbe(func(n stagingNames) string { return n.decl.guardDutyNotification }),
	ruleProbe(func(n stagingNames) string { return n.notificationName() }),

	// protect-governance-roles（organization-baseline/ADR-0101）
	withDeleteItem(deleteRolePolicyProbe(governancePolicy, "DenyBreakGlassRoleChange", func(n stagingNames) (string, string) {
		return n.decl.breakGlassPath, n.decl.breakGlassRole
	})),
	withDeleteItem(deleteRolePolicyProbe(governancePolicy, "DenyStackSetsExecutionRoleChange", func(n stagingNames) (string, string) {
		return "/", "stacksets-exec" + n.probeSuffix()
	})),
	withDeleteItem(deleteRolePolicyProbe(governancePolicy, "DenyBootstrapReadRoleChange", func(n stagingNames) (string, string) {
		return n.decl.bootstrapReadPath, n.decl.bootstrapReadRole
	})),
	absentProbe(stagingProbe{
		policy: governancePolicy, sid: "DenyIdentityCenterSamlProviderChange", item: "iam:Delete*", action: "iam:DeleteSAMLProvider", operation: "DeleteSAMLProvider",
		resource: identityCenterSamlARN,
		args: func(n stagingNames) []string {
			return []string{"iam", "delete-saml-provider", "--saml-provider-arn", identityCenterSamlARN(n)}
		},
	}, noSuchEntity, "GetSAMLProvider", func(n stagingNames) []string {
		return []string{"iam", "get-saml-provider", "--saml-provider-arn", identityCenterSamlARN(n)}
	}, func(n stagingNames) string { return "SAML provider " + identityCenterSamlName(n) }),

	// deny-guardduty-stop
	{
		policy: "deny-guardduty-stop", sid: "DenyGuardDutyStop", action: "guardduty:DeleteDetector", operation: "DeleteDetector",
		resource: func(n stagingNames) string { return n.arn("guardduty", n.region, "detector/"+stagingDetectorID) },
		args: func(stagingNames) []string {
			return []string{"guardduty", "delete-detector", "--detector-id", stagingDetectorID}
		},
		pre: guardDutyDetectorPre,
	},

	// deny-enable-region（account-baseline/ADR-0201 決定4）
	{
		policy: "deny-enable-region", sid: "DenyEnableRegion", action: "account:EnableRegion", operation: "EnableRegion",
		resource: func(n stagingNames) string { return n.arn("account", "", "account") },
		args:     func(n stagingNames) []string { return []string{"account", "enable-region", "--region-name", n.region} },
		pre:      regionEnabledByDefaultPre,
	},

	// deny-baseline-stop（account-baseline/ADR-0201）
	configRecorderProbe("config:StopConfigurationRecorder", "StopConfigurationRecorder", "stop-configuration-recorder"),
	configRecorderProbe("config:DeleteConfigurationRecorder", "DeleteConfigurationRecorder", "delete-configuration-recorder"),
	{
		policy: baselineStopPolicy, sid: "DenyBaselineConfigStop", action: "config:DeleteDeliveryChannel", operation: "DeleteDeliveryChannel",
		resource: func(stagingNames) string { return "*" },
		args: func(n stagingNames) []string {
			return []string{configCLI, "delete-delivery-channel", "--delivery-channel-name", n.probeName()}
		},
		pre: namedAbsent("describe-delivery-channels", "DeliveryChannels", "name", "delivery channel"),
	},
	{
		policy: baselineStopPolicy, sid: "DenyBaselineConfigStop", action: "config:DeleteRetentionConfiguration", operation: "DeleteRetentionConfiguration",
		resource: func(stagingNames) string { return "*" },
		args: func(n stagingNames) []string {
			return []string{configCLI, "delete-retention-configuration", "--retention-configuration-name", n.probeName()}
		},
		pre: namedAbsent("describe-retention-configurations", "RetentionConfigurations", "Name", "retention configuration"),
	},
	{
		policy: baselineStopPolicy, sid: "DenyBaselineStop", action: "s3:PutAccountPublicAccessBlock", operation: "PutPublicAccessBlock",
		resource: func(stagingNames) string { return "*" },
		args: func(n stagingNames) []string {
			p := n.baseline.pab

			return []string{
				"s3control", "put-public-access-block", "--account-id", n.account, "--public-access-block-configuration",
				fmt.Sprintf("BlockPublicAcls=%t,IgnorePublicAcls=%t,BlockPublicPolicy=%t,RestrictPublicBuckets=%t",
					p.BlockPublicAcls, p.IgnorePublicAcls, p.BlockPublicPolicy, p.RestrictPublicBuckets),
			}
		},
		pre: pabSame,
	},
	{
		policy: baselineStopPolicy, sid: "DenyBaselineStop", action: "elasticmapreduce:PutBlockPublicAccessConfiguration", operation: "PutBlockPublicAccessConfiguration",
		resource: func(stagingNames) string { return "*" },
		args: func(n stagingNames) []string {
			b, _ := json.Marshal(n.baseline.emr) //nolint:errchkjson // 固定の型の値で、失敗しない。

			return []string{"emr", "put-block-public-access-configuration", "--block-public-access-configuration", string(b)}
		},
		pre: emrSame,
	},
	{
		policy: baselineStopPolicy, sid: "DenyBaselineStop", action: "ecr:PutRegistryScanningConfiguration", operation: "PutRegistryScanningConfiguration",
		resource: func(stagingNames) string { return "*" },
		args: func(n stagingNames) []string {
			b, _ := json.Marshal(n.baseline.scanning.Rules) //nolint:errchkjson // 固定の型の値で、失敗しない。

			return []string{"ecr", "put-registry-scanning-configuration", "--scan-type", n.baseline.scanning.ScanType, "--rules", string(b)}
		},
		pre: registryScanningSame,
	},
	{
		policy: baselineStopPolicy, sid: "DenyBaselineStop", action: "ssm:UpdateServiceSetting", operation: "UpdateServiceSetting",
		resource: func(n stagingNames) string { return n.arn("ssm", n.region, "servicesetting"+sharingSettingID) },
		args: func(n stagingNames) []string {
			return []string{"ssm", "update-service-setting", "--setting-id", sharingSettingID, "--setting-value", n.baseline.sharing}
		},
		pre: sharingSame,
	},
	{
		policy: baselineStopPolicy, sid: "DenyBaselineStop", action: "iam:DeleteAccountAlias", operation: "DeleteAccountAlias",
		resource: func(stagingNames) string { return "*" },
		args: func(n stagingNames) []string {
			return []string{"iam", "delete-account-alias", "--account-alias", n.probeName()}
		},
		pre: aliasAbsent,
	},
}

// withDeleteItem は、p が試す宣言の項目を iam:Delete* にする（protect-governance-roles の文を、具体の削除の Action で試すとき）。
func withDeleteItem(p stagingProbe) stagingProbe {
	p.item = "iam:Delete*"

	return p
}

// scpProbePlan は、staging-probe と organization-baseline-deny-probe が使う一覧。
var scpProbePlan = scpPlan{
	probes: scpProbes,
	items: slices.Concat([]itemReason{
		// deny-detection-stop
		{detectionPolicy, "DenyGuardDutyChange", []string{"guardduty:CreateDetector", "guardduty:CreateFilter", "guardduty:CreateIPSet", "guardduty:CreateTrustedEntitySet"}, reasonCreate},
		{detectionPolicy, "DenyGuardDutyChange", []string{"guardduty:DeleteMembers", "guardduty:DisassociateMembers", "guardduty:StopMonitoringMembers", "guardduty:UpdateMemberDetectors", "guardduty:UpdateOrganizationConfiguration"}, reasonMember},
		{detectionPolicy, "DenyGuardDutyChange", []string{"guardduty:UpdateIPSet", "guardduty:UpdateMalwareScanSettings", "guardduty:UpdateTrustedEntitySet"}, reasonChange},
		{detectionPolicy, "DenyInspectorChange", []string{"inspector2:CreateFilter"}, reasonCreate},
		{detectionPolicy, "DenyInspectorChange", []string{"inspector2:Disable", "inspector2:Enable", "inspector2:UpdateConfiguration", "inspector2:UpdateEc2DeepInspectionConfiguration"}, reasonChange},
		{detectionPolicy, "DenyInspectorChange", []string{"inspector2:DisassociateMember", "inspector2:UpdateOrgEc2DeepInspectionConfiguration", "inspector2:UpdateOrganizationConfiguration"}, reasonMember},
		{detectionPolicy, "DenyMacieChange", []string{"macie2:CreateAllowList", "macie2:CreateFindingsFilter"}, reasonCreate},
		{detectionPolicy, "DenyMacieChange", []string{
			"macie2:BatchUpdateAutomatedDiscoveryAccounts", "macie2:DeleteMember", "macie2:DisassociateFromAdministratorAccount", "macie2:DisassociateFromMasterAccount",
			"macie2:DisassociateMember", "macie2:UpdateMemberSession", "macie2:UpdateOrganizationConfiguration",
		}, reasonMember},
		{detectionPolicy, "DenyMacieChange", []string{
			"macie2:DisableMacie", "macie2:EnableMacie", "macie2:PutClassificationExportConfiguration", "macie2:PutFindingsPublicationConfiguration",
			"macie2:UpdateAllowList", "macie2:UpdateAutomatedDiscoveryConfiguration", "macie2:UpdateClassificationScope", "macie2:UpdateMacieSession",
			"macie2:UpdateResourceProfile", "macie2:UpdateResourceProfileDetections", "macie2:UpdateSensitivityInspectionTemplate",
		}, reasonChange},
		{detectionPolicy, "DenySecurityHubChange", []string{"securityhub:CreateAutomationRule", "securityhub:CreateFindingAggregator"}, reasonCreate},
		{detectionPolicy, "DenySecurityHubChange", []string{
			"securityhub:DeleteMembers", "securityhub:DisassociateFromAdministratorAccount", "securityhub:DisassociateFromMasterAccount",
			"securityhub:DisassociateMembers", "securityhub:StartConfigurationPolicyDisassociation", "securityhub:UpdateOrganizationConfiguration",
		}, reasonMember},
		{detectionPolicy, "DenySecurityHubChange", []string{
			"securityhub:BatchDisableStandards", "securityhub:BatchUpdateAutomationRules", "securityhub:BatchUpdateStandardsControlAssociations",
			"securityhub:DeleteConfigurationPolicy", "securityhub:DisableImportFindingsForProduct", "securityhub:DisableSecurityHub",
			"securityhub:EnableSecurityHub", "securityhub:UpdateConfigurationPolicy", "securityhub:UpdateFindingAggregator",
			"securityhub:UpdateSecurityControl", "securityhub:UpdateSecurityHubConfiguration", "securityhub:UpdateStandardsControl",
		}, reasonChange},
		{detectionPolicy, "DenyConfigAggregatorChange", []string{"config:PutConfigurationAggregator"}, reasonCreate},
		{detectionPolicy, "DenyOrganizationTrailStop", []string{"cloudtrail:DeleteTrail"}, reasonNotYet},
		{detectionPolicy, "DenyOrganizationTrailChange", []string{"cloudtrail:PutEventSelectors", "cloudtrail:PutInsightSelectors"}, reasonNotYet},
		{detectionPolicy, "DenyTrailLogChange", []string{
			"logs:AssociateKmsKey", "logs:DeleteDataProtectionPolicy", "logs:DeleteLogGroup", "logs:DeleteLogStream", "logs:DeleteMetricFilter",
			"logs:DisassociateKmsKey", "logs:PutDataProtectionPolicy", "logs:PutLogGroupDeletionProtection", "logs:PutMetricFilter",
			"logs:PutRetentionPolicy", "logs:PutTransformer",
		}, reasonNotYet},
		{detectionPolicy, "DenyTrailAlarmChange", []string{"cloudwatch:DisableAlarmActions"}, reasonNotYet},
		{detectionPolicy, "DenyTrailAlarmChange", []string{"cloudwatch:PutAlarmMuteRule", "cloudwatch:PutMetricAlarm"}, reasonCreate},
		{detectionPolicy, "DenyTrailKeyChange", []string{"kms:DisableKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"}, reasonKMSKey},
		{detectionPolicy, "DenyTrailAliasChange", []string{"kms:DeleteAlias", "kms:UpdateAlias"}, reasonAlias},
		{detectionPolicy, "DenyTrailRoleChange", []string{
			"iam:AttachRolePolicy", "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DetachRolePolicy", "iam:PutRolePermissionsBoundary",
			"iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy",
		}, reasonNotYet},
		{detectionPolicy, "DenyGuardDutyNotificationChange", []string{"cloudwatch:DisableAlarmActions", "events:DisableRule", "events:RemoveTargets"}, reasonNotYet},
		{detectionPolicy, "DenyGuardDutyNotificationChange", []string{"cloudwatch:PutAlarmMuteRule", "cloudwatch:PutMetricAlarm", "events:PutRule", "events:PutTargets"}, reasonCreate},
		{detectionPolicy, "DenyGuardDutyNotificationQueueChange", []string{
			"sqs:AddPermission", "sqs:DeleteMessage", "sqs:DeleteQueue", "sqs:PurgeQueue", "sqs:RemovePermission", "sqs:SetQueueAttributes",
			"sqs:StartMessageMoveTask",
		}, reasonQueue},
		{detectionPolicy, "DenyGuardDutyNotificationKeyChange", []string{"kms:DisableKey", "kms:PutKeyPolicy", "kms:ScheduleKeyDeletion"}, reasonKMSKey},
		{detectionPolicy, "DenyGuardDutyNotificationAliasChange", []string{"kms:DeleteAlias", "kms:UpdateAlias"}, reasonAlias},

		// 通常の配置の sandbox に効く SCP
		{"deny-leave-and-close", "DenyLeaveOrganizationAndCloseAccount", []string{"account:CloseAccount", "organizations:LeaveOrganization"}, "拒まれなければアカウントを閉じるか、組織から離れる"},
		{"deny-bootstrap-role", "DenyOrganizationAccountAccessRole", []string{"*"}, "Condition の主体（OrganizationAccountAccessRole と立ち上げの読み取りの role）にだけ当たり、試しの主体（break-glass の role）は当たらない"},
		{"deny-state-write", "DenyStateWriteExceptCi", []string{"s3:DeleteObject*", "s3:PutObject*", "s3:Replicate*", "s3:RestoreObject"}, "例外が break-glass の role を含み、試しの主体では拒否を見られない"},
		{governancePolicy, "DenyIdentityCenterRoleChange", governanceItems, reasonIdentityCenter},
		{governancePolicy, "DenyIdentityCenterSamlProviderChange", []string{"iam:Create*"}, reasonRoleCreate},
		{governancePolicy, "DenyIdentityCenterSamlProviderChange", []string{"iam:Attach*", "iam:Detach*", "iam:Put*", "iam:Tag*", "iam:Untag*", "iam:Update*"}, "存在しない SAML provider への要求にならないか、在れば provider を変えうる"},
		{governancePolicy, "DenyIdentityCenterSamlProviderChange", []string{"iam:PassRole"}, reasonRoleHandoff},
		{"deny-root-user", "DenyRootUser", []string{"*"}, "root の主体にだけ当たり（aws:AssumedRoot のセッションを除く）、試しの主体（break-glass の role）は当たらない"},
		{"deny-guardduty-stop", "DenyGuardDutyStop", []string{"guardduty:DisassociateFromAdministratorAccount", "guardduty:DisassociateFromMasterAccount"}, reasonMember},
		{"deny-guardduty-stop", "DenyGuardDutyStop", []string{"guardduty:UpdateDetector"}, reasonChange},
		{"deny-enable-region", "DenyUnusedRegions", unusedRegionExclusions, "NotAction の除外の項で、拒む Action の集合を列挙できない。試しの主体は使うリージョンの内でだけ打ち、例外の role にも当たる（exclusions の DenyUnusedRegions）"},
		{"data-perimeter-prod-resources", "DenyProdResources", []string{"*"}, "存在しない資源の要求に aws:ResourceOrgPaths の Prod の路が載ることを確かめられず、アカウントをまたぐ拒否の出どころも分けられない（organization-baseline/ADR-0101 決定11）"},
		{baselineStopPolicy, "DenyBaselineConfigStop", []string{"config:PutConfigurationRecorder"}, "拒まれなければ recorder を作る（作成）"},
		{baselineStopPolicy, "DenyBaselineConfigStop", []string{"config:PutDeliveryChannel"}, "拒まれなければ delivery channel を作る（作成）"},
		{baselineStopPolicy, "DenyBaselineConfigStop", []string{"config:PutRetentionConfiguration"}, "拒まれなければ retention configuration を作る（作成）"},
		{baselineStopPolicy, "DenyBaselineStop", []string{"access-analyzer:CreateArchiveRule"}, "拒まれなければ archive rule を作る（作成）"},
		{baselineStopPolicy, "DenyBaselineStop", []string{"access-analyzer:DeleteAnalyzer", "access-analyzer:UpdateArchiveRule"}, analyzerQuote},
		{baselineStopPolicy, "DenyBaselineStop", []string{"ec2:CreateVpcBlockPublicAccessExclusion"}, "拒まれなければ例外を作る（作成）"},
		{baselineStopPolicy, "DenyBaselineStop", []string{"ec2:DisableEbsEncryptionByDefault"}, "引数を持たず、拒まれなければ既定の暗号化を外す（無効化）"},
		{baselineStopPolicy, "DenyBaselineStop", []string{"ec2:ModifyVpcBlockPublicAccessExclusion"}, ec2DeniedQuote + "。存在しない例外の ID より先に認可することも、公式の文書で確かめられない"},
		{baselineStopPolicy, "DenyBaselineStop", []string{"ec2:ModifyVpcBlockPublicAccessOptions"}, ec2DeniedQuote},
		{baselineStopPolicy, "DenyBaselineStop", []string{"iam:CreateAccountAlias"}, "今の alias と同じ名前で打ったときに何も変えないことを、公式の文書で確かめられない（IAM API Reference の CreateAccountAlias は EntityAlreadyExists を「already exists」の一般の文で述べるだけである）"},
		{baselineStopPolicy, "DenyBaselineStop", []string{"ssm:ResetServiceSetting"}, "拒まれなければ既定へ戻す。公開共有の既定は Enable である（既定へ戻す）"},
	},
		governanceRoleReasons("DenyBreakGlassRoleChange", false),
		governanceRoleReasons("DenyStackSetsExecutionRoleChange", true),
		governanceRoleReasons("DenyBootstrapReadRoleChange", false),
	),
	wildcards: []itemReason{
		{governancePolicy, "DenyBreakGlassRoleChange", []string{"iam:Delete*"}, reasonRoleRest},
		{governancePolicy, "DenyStackSetsExecutionRoleChange", []string{"iam:Delete*"}, reasonRoleRest},
		{governancePolicy, "DenyBootstrapReadRoleChange", []string{"iam:Delete*"}, reasonRoleRest},
		{governancePolicy, "DenyIdentityCenterSamlProviderChange", []string{"iam:Delete*"}, reasonSamlRest},
	},
	statements: []statementReason{
		{detectionPolicy, "DenyTrailKeyChange", reasonKMSKey},
		{detectionPolicy, "DenyTrailAliasChange", reasonAlias},
		{detectionPolicy, "DenyGuardDutyNotificationQueueChange", reasonQueue},
		{detectionPolicy, "DenyGuardDutyNotificationKeyChange", reasonKMSKey},
		{detectionPolicy, "DenyGuardDutyNotificationAliasChange", reasonAlias},
		{"deny-leave-and-close", "DenyLeaveOrganizationAndCloseAccount", "拒まれなければアカウントを閉じるか、組織から離れる"},
		{"deny-bootstrap-role", "DenyOrganizationAccountAccessRole", "Condition の主体（OrganizationAccountAccessRole と立ち上げの読み取りの role）にだけ当たり、試しの主体（break-glass の role）は当たらない"},
		{"deny-state-write", "DenyStateWriteExceptCi", "例外が break-glass の role を含み、試しの主体では拒否を見られない"},
		{governancePolicy, "DenyIdentityCenterRoleChange", reasonIdentityCenter},
		{"deny-root-user", "DenyRootUser", "root の主体にだけ当たり（aws:AssumedRoot のセッションを除く）、試しの主体（break-glass の role）は当たらない"},
		{"deny-enable-region", "DenyUnusedRegions", "使うリージョンの外への要求と、例外の role の外の主体にだけ当たる。試しの主体（break-glass の role）は例外で、使うリージョンの内でだけ打つ"},
		{"data-perimeter-prod-resources", "DenyProdResources", "存在しない資源の要求に aws:ResourceOrgPaths の Prod の路が載ることを確かめられず、アカウントをまたぐ拒否の出どころも分けられない（organization-baseline/ADR-0101 決定11）"},
	},
	overlaps: []overlapReason{
		{detectionPolicy, "DenyGuardDutyChange", "guardduty:DeleteDetector", scpItem{"deny-guardduty-stop", "DenyGuardDutyStop", "guardduty:DeleteDetector"}, reasonGDStop},
		{detectionPolicy, "DenyGuardDutyChange", "guardduty:DisassociateFromAdministratorAccount", scpItem{"deny-guardduty-stop", "DenyGuardDutyStop", "guardduty:DisassociateFromAdministratorAccount"}, reasonGDStop},
		{detectionPolicy, "DenyGuardDutyChange", "guardduty:DisassociateFromMasterAccount", scpItem{"deny-guardduty-stop", "DenyGuardDutyStop", "guardduty:DisassociateFromMasterAccount"}, reasonGDStop},
		{detectionPolicy, "DenyGuardDutyChange", "guardduty:UpdateDetector", scpItem{"deny-guardduty-stop", "DenyGuardDutyStop", "guardduty:UpdateDetector"}, reasonGDStop},
		{"deny-guardduty-stop", "DenyGuardDutyStop", "guardduty:DeleteDetector", scpItem{detectionPolicy, "DenyGuardDutyChange", "guardduty:DeleteDetector"},
			"deny-detection-stop の DenyGuardDutyChange も同じ Action を拒み、拒否の出どころを見分けられない"},
	},
	exclusions: []stagingUntested{
		{"DenyRootUser", "root の主体だけに当たる。資格情報が break-glass の role のセッションであることを、打つ前に確かめる"},
		{"DenyUnusedRegions", "要求のリージョンが組織の使うリージョンの外のときだけ当たる。リージョンが使うリージョンの内であることを、打つ前に確かめる"},
		{"DenyOrganizationAccountAccessRole", "主体が OrganizationAccountAccessRole か立ち上げの読み取りの role のときだけ当たる。資格情報が break-glass の role のセッションであることを、打つ前に確かめる"},
		{"DenyProdResources", "Condition の aws:ResourceOrgPaths が Prod の OU の路のときだけ当たる。要求は、ACTIVE の sandbox のアカウント（打つ前に確かめる）の資源か、resource を持たない Action だけを名指す"},
	},
	exceptions: append([]exceptionReason{{
		sids: []string{
			"DenyGuardDutyChange", "DenyInspectorChange", "DenyMacieChange", "DenySecurityHubChange", "DenyConfigAggregatorChange",
			"DenyOrganizationTrailChange", "DenyTrailLogChange", "DenyTrailAlarmChange", "DenyTrailRoleChange", "DenyGuardDutyNotificationChange",
		},
		operator: "ArnNotLike", value: "arn:aws:iam::${account:security}:role/" + projectMark + "-security-ci-apply",
		reason: "例外の主体（security の CI の apply の role。security-tooling/ADR-0201 決定2）の資格情報では打たないので、その主体が拒まれないことは試さない",
	}, {
		sids:     []string{"DenyBreakGlassRoleChange", "DenyBootstrapReadRoleChange"},
		operator: "ArnNotLike", value: "arn:aws:iam::*:role/stacksets-exec-*",
		reason: "例外の主体（StackSet が引き受ける stacksets-exec-* の role。organization-baseline/ADR-0202）の資格情報では打たないので、その主体が拒まれないことは試さない",
	}, {
		sids:     []string{"DenyBaselineConfigStop"},
		operator: "ArnNotLike", value: "arn:aws:iam::${account:sandbox}:role/" + projectMark + "-sandbox-ci-integration-config",
		reason: "例外の主体（sandbox の Config の検証の role。deployment-identity/ADR-0201 決定25）の資格情報では打たないので、その主体が拒まれないことは試さない",
	}}, applyRoleExceptions("security", "log-archive", "sandbox", "dev", "stg", "prd")...),
	untestedPolicies: []stagingUntested{},
}

// applyRoleExceptions は、deny-baseline-stop の2つの文が外す、envs のそれぞれの CI の apply の role の理由。
func applyRoleExceptions(envs ...string) []exceptionReason {
	out := make([]exceptionReason, 0, len(envs))

	for _, env := range envs {
		out = append(out, exceptionReason{
			sids:     []string{"DenyBaselineStop", "DenyBaselineConfigStop"},
			operator: "ArnNotLike", value: "arn:aws:iam::*:role/" + projectMark + "-" + env + "-ci-apply",
			reason: "例外の主体（" + env + " の CI の apply の role。account-baseline/ADR-0201）の資格情報では打たないので、その主体が拒まれないことは試さない",
		})
	}

	return out
}
