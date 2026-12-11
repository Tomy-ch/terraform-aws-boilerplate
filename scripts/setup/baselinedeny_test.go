package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	denyUsecase = "usecases/account-baseline"
	denyOrgDir  = "usecases/organization-baseline"

	// denyBaselineStopTF は、deny-baseline-stop の2つの文を、実物と同じ Action の集合で持つ。
	denyBaselineStopTF = `deny-baseline-stop = {
			statements = [{
				Sid    = "DenyBaselineStop"
				Action = [
					"access-analyzer:CreateArchiveRule",
					"access-analyzer:DeleteAnalyzer",
					"access-analyzer:UpdateArchiveRule",
					"ec2:CreateVpcBlockPublicAccessExclusion",
					"ec2:DisableEbsEncryptionByDefault",
					"ec2:ModifyVpcBlockPublicAccessExclusion",
					"ec2:ModifyVpcBlockPublicAccessOptions",
					"ecr:PutRegistryScanningConfiguration",
					"elasticmapreduce:PutBlockPublicAccessConfiguration",
					"iam:CreateAccountAlias",
					"iam:DeleteAccountAlias",
					"s3:PutAccountPublicAccessBlock",
					"ssm:ResetServiceSetting",
					"ssm:UpdateServiceSetting",
				]
				Resource  = "*"
				Condition = { ArnNotLike = { "aws:PrincipalArn" = local.baseline_apply_role_patterns } }
			}, {
				Sid    = "DenyBaselineConfigStop"
				Action = [
					"config:DeleteConfigurationRecorder",
					"config:DeleteDeliveryChannel",
					"config:DeleteRetentionConfiguration",
					"config:PutConfigurationRecorder",
					"config:PutDeliveryChannel",
					"config:PutRetentionConfiguration",
					"config:StopConfigurationRecorder",
				]
				Resource  = "*"
				Condition = { ArnNotLike = { "aws:PrincipalArn" = concat(local.baseline_apply_role_patterns, [local.baseline_config_integration_role_arn]) } }
			}]
		}`

	denyRegionalTF = `resource "aws_ssm_service_setting" "document_public_sharing" {
	for_each = var.regions

	region        = each.key
	setting_id    = "/ssm/documents/console/public-sharing-permission"
	setting_value = "Disable"
}

resource "aws_ssm_service_setting" "automation_log_destination" {
	for_each = var.regions

	region        = each.key
	setting_id    = "/ssm/automation/customer-script-log-destination"
	setting_value = "CloudWatch"
}

resource "aws_emr_block_public_access_configuration" "this" {
	for_each = var.regions

	region                            = each.key
	block_public_security_group_rules = true

	permitted_public_security_group_rule_range {
		min_range = 22
		max_range = 22
	}
}
`
	denyAccountTF = `resource "aws_s3_account_public_access_block" "this" {
	block_public_acls       = true
	block_public_policy     = true
	ignore_public_acls      = true
	restrict_public_buckets = true
}
`
	denyScanningTF = `resource "aws_ecr_registry_scanning_configuration" "this" {
	for_each = var.regions

	region    = each.key
	scan_type = "ENHANCED"

	rule {
		scan_frequency = "CONTINUOUS_SCAN"

		repository_filter {
			filter      = "*"
			filter_type = "WILDCARD"
		}
	}
}
`
	denyScanningJSON     = `{"scanType":"ENHANCED","rules":[{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]}]}`
	denyAdminProvidersTF = `provider "aws" {
	region = "ap-northeast-1"
}
`
	denyProbeName = "tabp-deny-probe"
	denyAdminARN  = "arn:aws:iam::aws:policy/AdministratorAccess"
)

// denyPoliciesTF は、stagingPoliciesTF の deny-baseline-stop を実物の形に替え、deny-enable-region に使うリージョンの外の拒否
// （NotAction）を足した fixture。
func denyPoliciesTF(t *testing.T) string {
	t.Helper()

	s := replaceOnce(t, stagingPoliciesTF, `deny-baseline-stop = {
			statements = [{ Sid = "DenyBaselineStop", Action = ["config:StopConfigurationRecorder", "ec2:DisableEbsEncryptionByDefault"], Resource = "*", Condition = local.vault_exception }]
		}`, denyBaselineStopTF)

	s = replaceOnce(t, s, `		deny-root-user = {`, `		deny-bootstrap-role = {
			statements = [{ Sid = "DenyOrganizationAccountAccessRole", Action = "*", Resource = "*" }]
		}
		deny-root-user = {`)

	return replaceOnce(t, s, `statements = [{ Sid = "DenyEnableRegion", Action = "account:EnableRegion", Resource = "*" }]`,
		`statements = [
				{ Sid = "DenyEnableRegion", Action = "account:EnableRegion", Resource = "*" },
				{ Sid = "DenyUnusedRegions", NotAction = ["config:*", "iam:*", "s3:PutAccountPublic*"], Resource = "*" },
			]`)
}

func denyFiles(t *testing.T, policies string) map[string]string {
	t.Helper()

	return map[string]string{
		path.Join(denyOrgDir, usecaseFile):                 stagingMainTF,
		path.Join(denyOrgDir, policiesFile):                policies,
		path.Join(denyOrgDir, ouFile):                      stagingOUMainTF,
		path.Join(denyOrgDir, accountsFile):                stagingAccountsTF,
		path.Join(denyUsecase, regionalControlsFile):       denyRegionalTF,
		path.Join(denyUsecase, accountControlsFile):        denyAccountTF,
		path.Join(denyUsecase, registryScanningFile):       denyScanningTF,
		path.Join("env", orgRootEnv, "providers.tf"):       denyAdminProvidersTF,
		path.Join(denyUsecase, "unused-so-paths-are-real"): "",
	}
}

func denyOptions(files map[string]string) options {
	o := testOptions()
	o.usecase = denyUsecase
	o.env = stagingEnv
	o.readFile = readFiles(files)

	return o
}

func denyDeclOf(t *testing.T, policies string) baselineDenyDecl {
	t.Helper()

	d, err := readBaselineDenyDecl(denyOptions(denyFiles(t, policies)))
	require.NoError(t, err)

	return d
}

func denyNamesOf(t *testing.T) denyNames {
	t.Helper()

	return denyNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, decl: denyDeclOf(t, denyPoliciesTF(t))}
}

// denyReads は、前提の読み取りの、望む状態（試す名前が無く、設定が宣言の値）の応答。
func denyReads() map[string]awsResult {
	return withSandboxIDs(map[string]awsResult{
		"sts get-caller-identity":                                      ok(stagingCaller),
		"account get-account-information":                              ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`),
		"iam get-role --role-name tabp-break-glass":                    ok(`{"Role":{"RoleName":"tabp-break-glass"}}`),
		"iam list-attached-role-policies --role-name tabp-break-glass": ok(`{"AttachedPolicies":[{"PolicyArn":"` + denyAdminARN + `"}],"IsTruncated":false}`),
		"iam list-role-policies --role-name tabp-break-glass":          ok(`{"PolicyNames":[],"IsTruncated":false}`),
		"configservice list-configuration-recorders":                   ok(`{"ConfigurationRecorderSummaries":[{"name":"other"}]}`),
		"configservice describe-delivery-channels":                     ok(`{"DeliveryChannels":[]}`),
		"configservice describe-retention-configurations":              ok(`{"RetentionConfigurations":[]}`),
		"s3control get-public-access-block --account-id " + stagingAccount: ok(`{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,` +
			`"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}}`),
		"emr get-block-public-access-configuration": ok(`{"BlockPublicAccessConfiguration":{"BlockPublicSecurityGroupRules":true,` +
			`"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":22}]},"BlockPublicAccessConfigurationMetadata":{"CreatedByArn":"x"}}`),
		"ecr get-registry-scanning-configuration":                  ok(`{"registryId":"` + stagingAccount + `","scanningConfiguration":` + denyScanningJSON + `}`),
		"ssm get-service-setting --setting-id " + sharingSettingID: ok(`{"ServiceSetting":{"SettingId":"` + sharingSettingID + `","SettingValue":"Disable"}}`),
		"iam list-account-aliases":                                 ok(`{"AccountAliases":["tabp-sandbox-` + stagingAccount + `"]}`),
	})
}

// denyWrites は、閉じた一覧の要求の引数列（--output・--region を除く）。宣言の値を送ることを、ここで固定する。
var denyWrites = []string{
	"configservice stop-configuration-recorder --configuration-recorder-name " + denyProbeName,
	"configservice delete-configuration-recorder --configuration-recorder-name " + denyProbeName,
	"configservice delete-delivery-channel --delivery-channel-name " + denyProbeName,
	"configservice delete-retention-configuration --retention-configuration-name " + denyProbeName,
	"s3control put-public-access-block --account-id " + stagingAccount +
		" --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
	`emr put-block-public-access-configuration --block-public-access-configuration {"BlockPublicSecurityGroupRules":true,"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":22}]}`,
	`ecr put-registry-scanning-configuration --scan-type ENHANCED --rules [{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]}]`,
	"ssm update-service-setting --setting-id " + sharingSettingID + " --setting-value Disable",
	"iam delete-account-alias --account-alias " + denyProbeName,
}

func asStaging(p denyProbe) stagingProbe {
	return stagingProbe{action: p.action, operation: p.operation}
}

// denyWorld は、前提が成り立ち、要求ごとの応答を respond が決める世界。
func denyWorld(t *testing.T, respond func(p denyProbe) awsResult) *fakeAWS {
	t.Helper()

	m := denyReads()
	n := denyNamesOf(t)

	for _, p := range baselineDenyPlan.probes {
		m[strings.Join(p.args(n), " ")] = respond(p)
	}

	return newFakeAWS(t, m)
}

func denyAllSCP(t *testing.T) func(p denyProbe) awsResult {
	return func(p denyProbe) awsResult { return fail(t, deniedBy(asStaging(p), "service control")) }
}

func denyClient(f *fakeAWS) *client {
	return testClient(f, entries["account-baseline-deny-probe"].writes...)
}

func runDeny(t *testing.T, f *fakeAWS, o options, input string, isTTY bool) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := probeBaselineDeny(o, baselineDenyPlan, denyClient(f), newTerminal(strings.NewReader(input), &out, isTTY))

	return out.String(), err
}

func Test_probeBaselineDeny(t *testing.T) {
	t.Parallel()

	t.Run("すべて SCP の明示の拒否で拒まれれば通し、閉じた一覧の要求を宣言の値で1つずつ打つ", func(t *testing.T) {
		t.Parallel()

		f := denyWorld(t, denyAllSCP(t))
		out, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
		require.NoError(t, err)
		assert.Equal(t, denyWrites, f.writes())
		assert.Equal(t, len(denyWrites), strings.Count(out, "✅"))
		assert.Contains(t, out, "✅ deny-baseline-stop / DenyBaselineStop / s3:PutAccountPublicAccessBlock: aws s3control put-public-access-block: SCP の明示の拒否で拒まれた\n")

		_, untestedOut, found := strings.Cut(out, "# 試さない Action\n")
		require.True(t, found)
		assert.Equal(t, len(baselineDenyPlan.untested), strings.Count(untestedOut, "\n"))

		for _, u := range baselineDenyPlan.untested {
			assert.Contains(t, untestedOut, "  "+u.name+": "+u.reason+"\n")
		}
	})

	t.Run("要求のそれぞれは前提の読み取りの直後に打ち、書き込みの後に同じ対象を読み直さない", func(t *testing.T) {
		t.Parallel()

		f := denyWorld(t, denyAllSCP(t))
		_, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
		require.NoError(t, err)

		assert.Equal(t, []string{
			"sts get-caller-identity",
			"iam get-role", "iam list-attached-role-policies", "iam list-role-policies",
			"configservice list-configuration-recorders", "configservice stop-configuration-recorder",
			"configservice list-configuration-recorders", "configservice delete-configuration-recorder",
			"configservice describe-delivery-channels", "configservice delete-delivery-channel",
			"configservice describe-retention-configurations", "configservice delete-retention-configuration",
			"s3control get-public-access-block", "s3control put-public-access-block",
			"emr get-block-public-access-configuration", "emr put-block-public-access-configuration",
			"ecr get-registry-scanning-configuration", "ecr put-registry-scanning-configuration",
			"ssm get-service-setting", "ssm update-service-setting",
			"iam list-account-aliases", "iam delete-account-alias",
		}, f.ops())

		for _, c := range f.calls {
			if !isRead(nil, stripCommon(c)) {
				assert.Equal(t, []string{"--output", "json", "--region", testRegion}, c[len(c)-4:])
			}
		}
	})

	t.Run("拒まれなかった要求は、その行を ❌ にして errNG で終え、ほかの行は判定する", func(t *testing.T) {
		t.Parallel()

		f := denyWorld(t, func(p denyProbe) awsResult {
			if p.action == "ssm:UpdateServiceSetting" {
				return ok(`{}`)
			}

			return fail(t, deniedBy(asStaging(p), "service control"))
		})
		out, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ deny-baseline-stop / DenyBaselineStop / ssm:UpdateServiceSetting: aws ssm update-service-setting: 拒まれなかった\n")
		assert.Equal(t, len(denyWrites)-1, strings.Count(out, "✅"))
	})

	t.Run("SCP でない拒否・種類を載せない拒否・拒否でない失敗は、どれも理由を添えて ❌", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			stderr func(p denyProbe) string
			why    string
		}{
			"ID ベースの policy による拒否": {func(p denyProbe) string { return deniedBy(asStaging(p), "identity-based") }, "SCP でない policy（explicit:identity-based）が拒んだ"},
			"種類を載せない拒否":            {func(p denyProbe) string { return deniedBy(asStaging(p), "") }, "拒まれたが、応答が policy の種類を載せないので、SCP の拒否と確かめられない"},
			"拒否でない失敗": {func(denyProbe) string {
				return "An error occurred (NoSuchEntity) when calling the DeleteAccountAlias operation: x"
			}, "拒否でない失敗 NoSuchEntity（DeleteAccountAlias）"},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				f := denyWorld(t, func(p denyProbe) awsResult {
					if p.action == "iam:DeleteAccountAlias" {
						return fail(t, c.stderr(p))
					}

					return fail(t, deniedBy(asStaging(p), "service control"))
				})
				out, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
				require.ErrorIs(t, err, errNG)
				assert.Contains(t, out, "❌ deny-baseline-stop / DenyBaselineStop / iam:DeleteAccountAlias: aws iam delete-account-alias: "+c.why+"\n")
			})
		}
	})

	t.Run("前提の崩れた要求は打たずに ❌ にし、ほかの要求は打つ", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			key  string
			resp string
			op   string
			why  string
		}{
			"試す名前の recorder が在る":         {"configservice list-configuration-recorders", `{"ConfigurationRecorderSummaries":[{"name":"` + denyProbeName + `"}]}`, "configservice stop-configuration-recorder", "recorder " + denyProbeName + " が在るか"},
			"recorder の一覧の欄が無い":          {"configservice list-configuration-recorders", `{}`, "configservice stop-configuration-recorder", "recorder の一覧を読めない"},
			"recorder の一覧が null":         {"configservice list-configuration-recorders", `{"ConfigurationRecorderSummaries":null}`, "configservice stop-configuration-recorder", "recorder の一覧を読めない"},
			"名前の無い delivery channel":     {"configservice describe-delivery-channels", `{"DeliveryChannels":[{}]}`, "configservice delete-delivery-channel", "名前の無い delivery channel"},
			"試す名前の retention が在る":        {"configservice describe-retention-configurations", `{"RetentionConfigurations":[{"Name":"` + denyProbeName + `"}]}`, "configservice delete-retention-configuration", "retention configuration " + denyProbeName},
			"PAB の1項目が宣言と違う":             {"s3control get-public-access-block --account-id " + stagingAccount, `{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":false}}`, "s3control put-public-access-block", "宣言の値と違う"},
			"PAB の項目が欠ける":                {"s3control get-public-access-block --account-id " + stagingAccount, `{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true}}`, "s3control put-public-access-block", "宣言の値と違う"},
			"EMR の設定が宣言に無い欄を持つ":          {"emr get-block-public-access-configuration", `{"BlockPublicAccessConfiguration":{"BlockPublicSecurityGroupRules":true,"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":22}],"Classification":"x"}}`, "emr put-block-public-access-configuration", "宣言の値と違う"},
			"EMR の port が宣言と違う":          {"emr get-block-public-access-configuration", `{"BlockPublicAccessConfiguration":{"BlockPublicSecurityGroupRules":true,"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":23}]}}`, "emr put-block-public-access-configuration", "宣言の値と違う"},
			"EMR の設定の欄が無い":               {"emr get-block-public-access-configuration", `{}`, "emr put-block-public-access-configuration", "宣言の値と違う"},
			"registry のスキャンが BASIC":      {"ecr get-registry-scanning-configuration", `{"scanningConfiguration":{"scanType":"BASIC","rules":[]}}`, "ecr put-registry-scanning-configuration", "宣言の値と違う"},
			"registry のスキャンの filter が狭い": {"ecr get-registry-scanning-configuration", `{"scanningConfiguration":{"scanType":"ENHANCED","rules":[{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"prod-*","filterType":"WILDCARD"}]}]}}`, "ecr put-registry-scanning-configuration", "宣言の値と違う"},
			"registry のスキャンの欄が無い":        {"ecr get-registry-scanning-configuration", `{"registryId":"x"}`, "ecr put-registry-scanning-configuration", "宣言の値と違う"},
			"registry のスキャンの欄が null":     {"ecr get-registry-scanning-configuration", `{"scanningConfiguration":null}`, "ecr put-registry-scanning-configuration", "宣言の値と違う"},
			"registry のスキャンの種類だけが違う":     {"ecr get-registry-scanning-configuration", `{"scanningConfiguration":` + strings.Replace(denyScanningJSON, "ENHANCED", "BASIC", 1) + `}`, "ecr put-registry-scanning-configuration", "宣言の値と違う"},
			"SSM の公開共有が Enable":          {"ssm get-service-setting --setting-id " + sharingSettingID, `{"ServiceSetting":{"SettingId":"` + sharingSettingID + `","SettingValue":"Enable"}}`, "ssm update-service-setting", "宣言の値と違う"},
			"試す名前の account alias が在る":    {"iam list-account-aliases", `{"AccountAliases":["` + denyProbeName + `"]}`, "iam delete-account-alias", "account alias " + denyProbeName},
			"account alias の一覧の欄が無い":     {"iam list-account-aliases", `{}`, "iam delete-account-alias", "一覧を読めない"},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				f := denyWorld(t, denyAllSCP(t))
				f.responses[c.key] = ok(c.resp)

				out, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
				require.ErrorIs(t, err, errNG)
				assert.NotContains(t, f.ops(), c.op)
				assert.Contains(t, out, "を試していない（")
				assert.Contains(t, out, c.why)
				assert.Equal(t, len(denyWrites)-1-boolInt(c.op == "configservice stop-configuration-recorder"), len(f.writes()))
			})
		}
	})

	t.Run("PAB が無いと読めれば打たずに ❌", func(t *testing.T) {
		t.Parallel()

		f := denyWorld(t, denyAllSCP(t))
		f.responses["s3control get-public-access-block --account-id "+stagingAccount] = fail(t,
			"An error occurred (NoSuchPublicAccessBlockConfiguration) when calling the GetPublicAccessBlock operation: x")

		out, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, f.ops(), "s3control put-public-access-block")
		assert.Contains(t, out, "アカウントの S3 Public Access Block が無い")
	})

	t.Run("前提の読み取りが失敗すれば、その要求を打たずに ❌ にし、ほかの要求は続ける", func(t *testing.T) {
		t.Parallel()

		f := denyWorld(t, denyAllSCP(t))
		f.responses["ssm get-service-setting --setting-id "+sharingSettingID] = fail(t,
			"An error occurred (ThrottlingException) when calling the GetServiceSetting operation: x")

		out, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, f.ops(), "ssm update-service-setting")
		assert.Contains(t, out, "前提を読めない")
		assert.Contains(t, f.ops(), "iam delete-account-alias")
	})

	t.Run("打つ前に崩れていれば、要求を1つも打たない", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			mutate func(o *options, f *fakeAWS)
			input  string
			isTTY  bool
			want   error
		}{
			"region が組織の使うリージョンの外": {func(o *options, _ *fakeAWS) { o.region = "us-west-2" }, "tabp\n", true, errPrecondition},
			"role が permissions boundary を持つ": {func(_ *options, f *fakeAWS) {
				f.responses["iam get-role --role-name tabp-break-glass"] = ok(`{"Role":{"PermissionsBoundary":{"PermissionsBoundaryArn":"x"}}}`)
			}, "tabp\n", true, errPrecondition},
			"AdministratorAccess のほかの managed policy が付く": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-attached-role-policies --role-name tabp-break-glass"] = ok(`{"AttachedPolicies":[{"PolicyArn":"` + denyAdminARN + `"},{"PolicyArn":"arn:aws:iam::aws:policy/x"}]}`)
			}, "tabp\n", true, errPrecondition},
			"AdministratorAccess が付かない": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-attached-role-policies --role-name tabp-break-glass"] = ok(`{"AttachedPolicies":[]}`)
			}, "tabp\n", true, errPrecondition},
			"inline policy を持つ": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-role-policies --role-name tabp-break-glass"] = ok(`{"PolicyNames":["x"]}`)
			}, "tabp\n", true, errPrecondition},
			"inline policy の一覧の欄が無い": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-role-policies --role-name tabp-break-glass"] = ok(`{}`)
			}, "tabp\n", true, errAWSResponse},
			"inline policy の一覧が null": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-role-policies --role-name tabp-break-glass"] = ok(`{"PolicyNames":null}`)
			}, "tabp\n", true, errAWSResponse},
			"inline policy の一覧を読めない": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-role-policies --role-name tabp-break-glass"] = fail(t, "An error occurred (AccessDenied) when calling the ListRolePolicies operation: x")
			}, "tabp\n", true, errAWSFailed},
			"managed policy の一覧を読めない": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-attached-role-policies --role-name tabp-break-glass"] = fail(t, "An error occurred (AccessDenied) when calling the ListAttachedRolePolicies operation: x")
			}, "tabp\n", true, errAWSFailed},
			"managed policy の一覧に続きの頁が在る": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-attached-role-policies --role-name tabp-break-glass"] = ok(`{"AttachedPolicies":[{"PolicyArn":"` + denyAdminARN + `"}],"IsTruncated":true}`)
			}, "tabp\n", true, errAWSResponse},
			"inline policy の一覧に続きの頁が在る": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-role-policies --role-name tabp-break-glass"] = ok(`{"PolicyNames":[],"IsTruncated":true}`)
			}, "tabp\n", true, errAWSResponse},
			"managed policy の一覧の欄が無い": {func(_ *options, f *fakeAWS) {
				f.responses["iam list-attached-role-policies --role-name tabp-break-glass"] = ok(`{}`)
			}, "tabp\n", true, errAWSResponse},
			"role を読めない": {func(_ *options, f *fakeAWS) {
				f.responses["iam get-role --role-name tabp-break-glass"] = fail(t, "An error occurred (AccessDenied) when calling the GetRole operation: x")
			}, "tabp\n", true, errAWSFailed},
			"端末でない":          {func(*options, *fakeAWS) {}, "tabp\n", false, errNotTerminal},
			"project の名前が違う": {func(*options, *fakeAWS) {}, "other\n", true, errNotConfirmed},
			"宣言と一覧が合わない": {func(o *options, _ *fakeAWS) {
				o.readFile = readFiles(denyFiles(t, strings.Replace(denyPoliciesTF(t), `"ssm:UpdateServiceSetting",`, `"ssm:UpdateServiceSetting",
					"ec2:ModifyEbsDefaultKmsKeyId",`, 1)))
			}, "tabp\n", true, errDeclShape},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				f := denyWorld(t, denyAllSCP(t))
				o := denyOptions(denyFiles(t, denyPoliciesTF(t)))
				c.mutate(&o, f)

				out, err := runDeny(t, f, o, c.input, c.isTTY)
				require.ErrorIs(t, err, c.want)
				assert.Empty(t, f.writes())

				if !xerrors.Is(c.want, errNotConfirmed) && !xerrors.Is(c.want, errNotTerminal) {
					assert.NotContains(t, out, "project の名前")
				}
			})
		}
	})

	t.Run("宣言と読み取りが別の値で一致すれば、その値を送る", func(t *testing.T) {
		t.Parallel()

		files := denyFiles(t, denyPoliciesTF(t))
		files[path.Join(denyUsecase, accountControlsFile)] = strings.Replace(denyAccountTF, "block_public_policy     = true", "block_public_policy     = false", 1)
		files[path.Join(denyUsecase, regionalControlsFile)] = strings.Replace(strings.Replace(denyRegionalTF, "max_range = 22", "max_range = 23", 1),
			`setting_value = "Disable"`, `setting_value = "Enable"`, 1)
		files[path.Join(denyUsecase, registryScanningFile)] = strings.Replace(denyScanningTF, `"CONTINUOUS_SCAN"`, `"SCAN_ON_PUSH"`, 1)

		m := denyReads()
		m["s3control get-public-access-block --account-id "+stagingAccount] = ok(`{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,` +
			`"IgnorePublicAcls":true,"BlockPublicPolicy":false,"RestrictPublicBuckets":true}}`)
		m["emr get-block-public-access-configuration"] = ok(`{"BlockPublicAccessConfiguration":{"BlockPublicSecurityGroupRules":true,` +
			`"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":23}]}}`)
		m["ssm get-service-setting --setting-id "+sharingSettingID] = ok(`{"ServiceSetting":{"SettingId":"` + sharingSettingID + `","SettingValue":"Enable"}}`)
		m["ecr get-registry-scanning-configuration"] = ok(`{"scanningConfiguration":` + strings.Replace(denyScanningJSON, "CONTINUOUS_SCAN", "SCAN_ON_PUSH", 1) + `}`)

		want := slices.Clone(denyWrites)
		want[4] = "s3control put-public-access-block --account-id " + stagingAccount +
			" --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=false,RestrictPublicBuckets=true"
		want[5] = `emr put-block-public-access-configuration --block-public-access-configuration {"BlockPublicSecurityGroupRules":true,"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":23}]}`
		want[6] = `ecr put-registry-scanning-configuration --scan-type ENHANCED --rules [{"scanFrequency":"SCAN_ON_PUSH","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]}]`
		want[7] = "ssm update-service-setting --setting-id " + sharingSettingID + " --setting-value Enable"

		for _, w := range want {
			m[w] = fail(t, "An error occurred (AccessDenied) when calling the X operation: x")
		}

		f := newFakeAWS(t, m)
		_, err := runDeny(t, f, denyOptions(files), "tabp\n", true)
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, want, f.writes())
	})

	t.Run("一覧に続きがあるか null なら、その行だけ試さない", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			key, resp string
			skipped   []int
		}{
			"recorder の一覧に続きの頁が在る":  {"configservice list-configuration-recorders", `{"ConfigurationRecorderSummaries":[],"NextToken":"t"}`, []int{0, 1}},
			"retention の一覧に続きの頁が在る": {"configservice describe-retention-configurations", `{"RetentionConfigurations":[],"NextToken":"t"}`, []int{3}},
			"alias の一覧に続きが在る":       {"iam list-account-aliases", `{"AccountAliases":[],"IsTruncated":true}`, []int{8}},
			"alias の一覧が null":       {"iam list-account-aliases", `{"AccountAliases":null}`, []int{8}},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				f := denyWorld(t, denyAllSCP(t))
				f.responses[c.key] = ok(c.resp)

				out, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
				require.ErrorIs(t, err, errNG)

				want := slices.DeleteFunc(slices.Clone(denyWrites), func(w string) bool {
					return slices.ContainsFunc(c.skipped, func(i int) bool { return denyWrites[i] == w })
				})
				assert.Equal(t, want, f.writes())

				for _, i := range c.skipped {
					assert.Contains(t, out, "❌ "+denyLabel(baselineDenyPlan.probes[i], denyNamesOf(t))+" を試していない（")
				}
			})
		}
	})

	t.Run("前提の読み取りを起動できなければ、打たずに中断する", func(t *testing.T) {
		t.Parallel()

		f := denyWorld(t, denyAllSCP(t))
		f.responses["configservice describe-delivery-channels"] = awsResult{err: os.ErrPermission}

		_, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
		require.ErrorIs(t, err, errAWSStart)
		assert.Equal(t, 2, exitCode(err))
		assert.Equal(t, denyWrites[:2], f.writes())
		assert.Equal(t, "configservice describe-delivery-channels", f.ops()[len(f.ops())-1])
	})

	t.Run("要求を起動できなければ、後の要求を打たずに中断する", func(t *testing.T) {
		t.Parallel()

		f := denyWorld(t, func(p denyProbe) awsResult {
			if p.action == "config:DeleteDeliveryChannel" {
				return awsResult{err: os.ErrPermission}
			}

			return fail(t, deniedBy(asStaging(p), "service control"))
		})

		_, err := runDeny(t, f, denyOptions(denyFiles(t, denyPoliciesTF(t))), "tabp\n", true)
		require.ErrorIs(t, err, errAWSStart)
		assert.Equal(t, denyWrites[:3], f.writes())
	})

	t.Run("宣言のファイルが欠けるか壊れていれば、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			src      *string
			notExist bool
		}{
			"regional-controls が無い":    {nil, true},
			"regional-controls が壊れている": {ptr("resource {"), false},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				files := denyFiles(t, denyPoliciesTF(t))
				key := path.Join(denyUsecase, regionalControlsFile)

				if c.src == nil {
					delete(files, key)
				} else {
					files[key] = *c.src
				}

				f := newFakeAWS(t, nil)
				_, err := runDeny(t, f, denyOptions(files), "tabp\n", true)
				require.ErrorIs(t, err, errHCL)

				if c.notExist {
					require.ErrorIs(t, err, os.ErrNotExist)
				}

				assert.Empty(t, f.calls)
			})
		}
	})
}

func ptr(s string) *string { return &s }

func boolInt(b bool) int {
	if b {
		return 1
	}

	return 0
}

func Test_checkBaselineDenyCoverage(t *testing.T) {
	t.Parallel()

	t.Run("実物の一覧は、実物と同じ Action の宣言と合う", func(t *testing.T) {
		t.Parallel()

		n := denyNamesOf(t)
		require.NoError(t, checkBaselineDenyCoverage(n.decl, baselineDenyPlan, n))
	})

	// ADR-0702 決定17 の但し書き: 一覧は organization-baseline の宣言の写しなので、実物と照らす。
	t.Run("入口が使う一覧は、実際の organization-baseline と account-baseline の宣言と合う", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		o := testOptions()
		o.usecase = filepath.Join(filepath.Dir(self), "..", "..", "usecases", "account-baseline")
		o.env = stagingEnv
		o.readFile = os.ReadFile

		d, err := readBaselineDenyDecl(o)
		require.NoError(t, err)

		n := denyNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, decl: d}
		require.NoError(t, checkBaselineDenyCoverage(d, baselineDenyPlan, n))
	})

	t.Run("Action だけの変更と値だけの変更を、別の食い違いとして落とす", func(t *testing.T) {
		t.Parallel()

		policies := denyPoliciesTF(t)

		for name, c := range map[string]struct {
			policies      string
			want, notWant []string
		}{
			"Action だけを足す": {
				replaceOnce(t, policies, `"ssm:UpdateServiceSetting",`, `"ssm:UpdateServiceSetting",
					"ec2:ModifyEbsDefaultKmsKeyId",`),
				[]string{"ec2:ModifyEbsDefaultKmsKeyId が、試す要求と試さない理由のちょうど一方を持たない"}, []string{"値 ", "例外"},
			},
			"例外の主体だけを足す": {
				replaceOnce(t, policies, `"stg", "prd"] : "arn:aws:iam::*:role/${var.project}-${env}-ci-apply"]`,
					`"stg", "prd", "qa"] : "arn:aws:iam::*:role/${var.project}-${env}-ci-apply"]`),
				[]string{
					"例外 DenyBaselineStop の Condition ArnNotLike aws:PrincipalArn arn:aws:iam::*:role/tabp-qa-ci-apply の主体が拒まれないことを、試さない理由が無い",
					"例外 DenyBaselineConfigStop の Condition ArnNotLike aws:PrincipalArn arn:aws:iam::*:role/tabp-qa-ci-apply の主体が拒まれないことを、試さない理由が無い",
				},
				[]string{"ちょうど一方を持たない", "を、試す要求も理由も覆わない"},
			},
			"Resource の値だけを足す": {
				replaceOnce(t, policies, `Resource  = "*"
				Condition = { ArnNotLike = { "aws:PrincipalArn" = local.baseline_apply_role_patterns } }`, `Resource  = ["*", "arn:aws:s3:::other"]
				Condition = { ArnNotLike = { "aws:PrincipalArn" = local.baseline_apply_role_patterns } }`),
				[]string{"値 DenyBaselineStop の Resource arn:aws:s3:::other を、試す要求も理由も覆わない"}, []string{"ちょうど一方を持たない", "例外"},
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				n := denyNamesOf(t)
				n.decl = denyDeclOf(t, c.policies)

				err := checkBaselineDenyCoverage(n.decl, baselineDenyPlan, n)
				require.ErrorIs(t, err, errDeclShape)

				for _, w := range c.want {
					assert.Contains(t, err.Error(), w)
				}

				for _, w := range c.notWant {
					assert.NotContains(t, err.Error(), w)
				}
			})
		}
	})

	t.Run("宣言に合わなければ errDeclShape で、合わないものを名指す", func(t *testing.T) {
		t.Parallel()

		policies := denyPoliciesTF(t)

		for name, c := range map[string]struct {
			policies string
			plan     func(p denyPlan) denyPlan
			want     string
		}{
			"宣言に足した Action が、試す要求も試さない理由も持たない": {
				replaceOnce(t, policies, `"ssm:UpdateServiceSetting",`, `"ssm:UpdateServiceSetting",
					"ec2:ModifyEbsDefaultKmsKeyId",`), nil, "ec2:ModifyEbsDefaultKmsKeyId が、試す要求と試さない理由のちょうど一方を持たない",
			},
			"試す Action を宣言から外した": {
				replaceOnce(t, policies, `"iam:DeleteAccountAlias",`, ""), nil, "試す文 DenyBaselineStop の Action に iam:DeleteAccountAlias が無い",
			},
			"試さない Action が宣言に無い": {
				replaceOnce(t, policies, `"ssm:ResetServiceSetting",`, ""), nil, "試さない Action ssm:ResetServiceSetting が deny-baseline-stop に無い",
			},
			"試す Action が別の文に在る": {
				policies, func(p denyPlan) denyPlan {
					p.probes = slices.Clone(p.probes)
					p.probes[0].sid = "DenyBaselineStop"

					return p
				}, "試す文 DenyBaselineStop の Action に config:StopConfigurationRecorder が無い",
			},
			"同じ Action を試さない理由にも置いた": {
				policies, func(p denyPlan) denyPlan {
					p.untested = append(slices.Clone(p.untested), stagingUntested{"iam:DeleteAccountAlias", "x"})

					return p
				}, "iam:DeleteAccountAlias が、試す要求と試さない理由のちょうど一方を持たない",
			},
			"文を試す要求が無い": {
				policies, func(p denyPlan) denyPlan {
					p.probes = slices.DeleteFunc(slices.Clone(p.probes), func(q denyProbe) bool { return q.sid == "DenyBaselineConfigStop" })
					for _, a := range []string{"config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel", "config:DeleteRetentionConfiguration"} {
						p.untested = append(slices.Clone(p.untested), stagingUntested{a, "x"})
					}

					return p
				}, "文 DenyBaselineConfigStop を試す要求が無い",
			},
			"Sandbox に付くほかの SCP の文が同じ Action に当たる": {
				replaceOnce(t, policies, `Action = ["guardduty:DeleteDetector"]`, `Action = ["guardduty:DeleteDetector", "ssm:UpdateServiceSetting"]`), nil,
				"deny-guardduty-stop の文 DenyGuardDutyStop も ssm:UpdateServiceSetting に当たり",
			},
			"重なりの文が宣言に無い": {
				replaceOnce(t, policies, `{ Sid = "DenyUnusedRegions", NotAction = ["config:*", "iam:*", "s3:PutAccountPublic*"], Resource = "*" },`, ""), nil,
				"重なりの文 DenyUnusedRegions が、deny-baseline-stop のほかの SCP に無い",
			},
			"deny-baseline-stop が Sandbox に付かない": {
				replaceOnce(t, policies, `deny-baseline-stop             = ["Security", "Workloads", "Sandbox"]`, `deny-baseline-stop             = ["Security", "Workloads"]`), nil,
				"deny-baseline-stop の最終の付け先に Sandbox が無い",
			},
			"文の Resource が試しの要求に当たらない": {
				replaceOnce(t, policies, `Resource  = "*"
				Condition = { ArnNotLike = { "aws:PrincipalArn" = local.baseline_apply_role_patterns } }`, `Resource  = "arn:aws:iam::*:role/x"
				Condition = { ArnNotLike = { "aws:PrincipalArn" = local.baseline_apply_role_patterns } }`), nil, "試す文 DenyBaselineStop の Resource に、試しの要求の名前が当たらない",
			},
			"試す要求が0件": {
				policies, func(p denyPlan) denyPlan {
					for _, q := range p.probes {
						p.untested = append(slices.Clone(p.untested), stagingUntested{q.action, "x"})
					}

					p.probes = nil

					return p
				}, "文 DenyBaselineStop を試す要求が無い、deny-baseline-stop の文 DenyBaselineConfigStop を試す要求が無い",
			},
			"試さない理由が0件": {
				policies, func(p denyPlan) denyPlan {
					p.untested = nil

					return p
				}, "config:PutConfigurationRecorder が、試す要求と試さない理由のちょうど一方を持たない",
			},
			"同じ Action を2回試す": {
				policies, func(p denyPlan) denyPlan {
					p.probes = append(slices.Clone(p.probes), p.probes[len(p.probes)-1])

					return p
				}, "iam:DeleteAccountAlias を試す要求が 2 件在る",
			},
			"試す Sid が deny-baseline-stop に無い": {
				policies, func(p denyPlan) denyPlan {
					p.probes = slices.Clone(p.probes)
					p.probes[0].sid = "DenyRootUser"

					return p
				}, "試す文 DenyRootUser が deny-baseline-stop に無い",
			},
			"重なりの理由が空": {
				policies, func(p denyPlan) denyPlan {
					p.overlaps = slices.Clone(p.overlaps)
					p.overlaps[0].reason = ""

					return p
				}, "重なりの文 DenyRootUser の理由が空",
			},
			"試さない理由が空": {
				policies, func(p denyPlan) denyPlan {
					p.untested = slices.Clone(p.untested)
					p.untested[0].reason = " "

					return p
				}, "試さない Action config:PutConfigurationRecorder の理由が空",
			},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				plan := baselineDenyPlan
				if c.plan != nil {
					plan = c.plan(plan)
				}

				n := denyNamesOf(t)
				n.decl = denyDeclOf(t, c.policies)

				err := checkBaselineDenyCoverage(n.decl, plan, n)
				require.ErrorIs(t, err, errDeclShape)
				assert.Contains(t, err.Error(), c.want)
			})
		}
	})
}

func Test_readBaselineDenyDecl(t *testing.T) {
	t.Parallel()

	t.Run("設定の値、break-glass の role の名前、組織の使うリージョンを読む", func(t *testing.T) {
		t.Parallel()

		d := denyDeclOf(t, denyPoliciesTF(t))
		assert.Equal(t, pabConfig{true, true, true, true}, d.pab)
		assert.Equal(t, emrConfig{BlockPublicSecurityGroupRules: true, PermittedPublicSecurityGroupRuleRanges: []portRange{{22, 22}}}, d.emr)
		assert.Equal(t, "Disable", d.sharing)
		assert.Equal(t, registryScanning{"ENHANCED", []registryScanRule{{"CONTINUOUS_SCAN", []registryScanFilter{{"*", "WILDCARD"}}}}}, d.scanning)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, d.used)
		assert.Equal(t, "tabp-break-glass", d.org.breakGlassRole)
	})

	t.Run("読めない宣言は errDeclShape か読み取りの失敗", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			file, src string
			drop      bool
		}{
			"PAB の項目が literal でない":                  {file: path.Join(denyUsecase, accountControlsFile), src: strings.Replace(denyAccountTF, "ignore_public_acls      = true", "ignore_public_acls      = var.x", 1)},
			"PAB の項目が無い":                            {file: path.Join(denyUsecase, accountControlsFile), src: strings.Replace(denyAccountTF, "ignore_public_acls      = true\n", "", 1)},
			"PAB が2つ在る":                             {file: path.Join(denyUsecase, accountControlsFile), src: denyAccountTF + strings.Replace(denyAccountTF, `"this"`, `"other"`, 1)},
			"EMR の port が整数でない":                     {file: path.Join(denyUsecase, regionalControlsFile), src: strings.Replace(denyRegionalTF, "min_range = 22", `min_range = "22"`, 1)},
			"EMR が読まない block を持つ":                   {file: path.Join(denyUsecase, regionalControlsFile), src: strings.Replace(denyRegionalTF, "block_public_security_group_rules = true\n", "block_public_security_group_rules = true\n\n\tother_range {\n\t\tmin_range = 1\n\t\tmax_range = 1\n\t}\n", 1)},
			"公開共有の service setting が無い":             {file: path.Join(denyUsecase, regionalControlsFile), src: strings.Replace(denyRegionalTF, "public-sharing-permission", "other", 1)},
			"公開共有の値が literal でない":                   {file: path.Join(denyUsecase, regionalControlsFile), src: strings.Replace(denyRegionalTF, `setting_value = "Disable"`, `setting_value = var.x`, 1)},
			"env/admin/identity の providers.tf が無い": {file: path.Join("env", orgRootEnv, "providers.tf"), drop: true},
			"account-controls が無い":                  {file: path.Join(denyUsecase, accountControlsFile), drop: true},
			"registry-scanning が無い":                 {file: path.Join(denyUsecase, registryScanningFile), drop: true},
			"registry のスキャンの値が literal でない":         {file: path.Join(denyUsecase, registryScanningFile), src: strings.Replace(denyScanningTF, `scan_type = "ENHANCED"`, `scan_type = var.x`, 1)},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				files := maps.Clone(denyFiles(t, denyPoliciesTF(t)))
				if c.drop {
					delete(files, c.file)
				} else {
					files[c.file] = c.src
				}

				_, err := readBaselineDenyDecl(denyOptions(files))
				require.Error(t, err)

				if !c.drop || strings.HasPrefix(c.file, "env/") {
					require.ErrorIs(t, err, errDeclShape)
				}
			})
		}
	})
}

func Test_readBaselineDenyDecl_registryScanningMissing(t *testing.T) {
	t.Parallel()

	t.Run("registry-scanning の宣言が無ければ、読み取りの失敗を返す", func(t *testing.T) {
		t.Parallel()

		files := maps.Clone(denyFiles(t, denyPoliciesTF(t)))
		delete(files, path.Join(denyUsecase, registryScanningFile))

		_, err := readBaselineDenyDecl(denyOptions(files))
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func Test_requireBaselineDenyCaller(t *testing.T) {
	t.Parallel()

	t.Run("入口から起動しても、対象外の資格情報では aws の書き込みを1つも起動しない", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			key  string
			r    awsResult
			want error
			ops  []string
		}{
			"別の role": {"sts get-caller-identity", ok(`{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/other/alice"}`),
				errPrecondition, []string{"sts get-caller-identity"}},
			"ACTIVE でない": {"account get-account-information", ok(`{"AccountName":"tabp-sandbox","AccountState":"SUSPENDED"}`),
				errPrecondition, []string{"sts get-caller-identity", "account get-account-information", "organizations describe-organization", "ssm get-parameter"}},
			"別のアカウント": {"account get-account-information", ok(`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`),
				errPrecondition, []string{"sts get-caller-identity", "account get-account-information", "organizations describe-organization", "ssm get-parameter"}},
			"資格情報を読めない": {"sts get-caller-identity", fail(t, "An error occurred (ExpiredToken) when calling the GetCallerIdentity operation: x"),
				errAWSFailed, []string{"sts get-caller-identity"}},
			"parameter の sandbox が別のアカウント": {accountIDsParam, sandboxIDReads(auditLA)[accountIDsParam],
				errPrecondition, []string{"sts get-caller-identity", "account get-account-information", "organizations describe-organization", "ssm get-parameter"}},
			"parameter を読めない": {accountIDsParam, fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: x"),
				errAWSFailed, []string{"sts get-caller-identity", "account get-account-information", "organizations describe-organization", "ssm get-parameter"}},
			"アカウントを読めない": {"account get-account-information", fail(t, "An error occurred (AccessDenied) when calling the GetAccountInformation operation: x"),
				errAWSFailed, []string{"sts get-caller-identity", "account get-account-information", "organizations describe-organization", "ssm get-parameter"}},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				f := denyWorld(t, denyAllSCP(t))
				f.responses[c.key] = c.r

				d := testDeps(f, "tabp\n", nil)
				d.readFile = readFiles(denyFiles(t, denyPoliciesTF(t)))

				var out bytes.Buffer

				err := run([]string{"account-baseline-deny-probe", "-project", testProject, "-region", testRegion, "-usecase", denyUsecase, "-env", stagingEnv}, &out, d)
				require.ErrorIs(t, err, c.want)
				assert.Equal(t, c.ops, f.ops())
				assert.Empty(t, f.writes())
			})
		}
	})

	t.Run("ACTIVE の sandbox の break-glass の role のセッションなら、試す先を出して通す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, denyReads())
		require.NoError(t, requireBaselineDenyCaller(denyOptions(denyFiles(t, denyPoliciesTF(t))), denyClient(f), "p", &out))
		assert.Contains(t, out.String(), "# 試す先: profile p、region "+testRegion+"、role tabp-break-glass、アカウント tabp-sandbox\n")
	})

	t.Run("-region が us-east-1 でも、共有の parameter は管理アカウントの identity root のリージョンで読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, denyReads())
		c := denyClient(f)
		c.region = "us-east-1"
		require.NoError(t, requireBaselineDenyCaller(denyOptions(denyFiles(t, denyPoliciesTF(t))), c, "p", &bytes.Buffer{}))

		var param []string
		for _, call := range f.calls {
			if call[0] == "ssm" {
				param = call
			}
		}

		require.NotNil(t, param)
		assert.Equal(t, []string{"--region", "ap-northeast-1"}, param[len(param)-2:])
	})

	for name, c := range map[string]struct {
		mutate func(o *options, m map[string]awsResult)
		want   error
	}{
		"-env が sandbox でない": {func(o *options, _ map[string]awsResult) { o.env = "dev" }, errPrecondition},
		"break-glass の role でない": {func(_ *options, m map[string]awsResult) {
			m["sts get-caller-identity"] = ok(`{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/other/alice"}`)
		}, errPrecondition},
		"ACTIVE でない": {func(_ *options, m map[string]awsResult) {
			m["account get-account-information"] = ok(`{"AccountName":"tabp-sandbox","AccountState":"SUSPENDED"}`)
		}, errPrecondition},
		"sandbox のアカウントでない": {func(_ *options, m map[string]awsResult) {
			m["account get-account-information"] = ok(`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`)
		}, errPrecondition},
		"parameter の sandbox が別のアカウント": {func(_ *options, m map[string]awsResult) {
			maps.Copy(m, sandboxIDReads(auditLA))
		}, errPrecondition},
		"組織を読めない": {func(_ *options, m map[string]awsResult) {
			m[describeOrg] = fail(t, "An error occurred (AccessDeniedException) when calling the DescribeOrganization operation: x")
		}, errAWSFailed},
		"アカウントを読めない": {func(_ *options, m map[string]awsResult) {
			m["account get-account-information"] = fail(t, "An error occurred (AccessDenied) when calling the GetAccountInformation operation: x")
		}, errAWSFailed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := denyReads()
			o := denyOptions(denyFiles(t, denyPoliciesTF(t)))
			c.mutate(&o, m)

			f := newFakeAWS(t, m)
			require.ErrorIs(t, requireBaselineDenyCaller(o, denyClient(f), "p", &bytes.Buffer{}), c.want)
			assert.Empty(t, f.writes())
		})
	}
}

func Test_denyNames_arn(t *testing.T) {
	t.Parallel()

	t.Run("partition・region・アカウントから ARN を組む", func(t *testing.T) {
		t.Parallel()

		n := denyNames{partition: "aws", account: stagingAccount, region: testRegion}
		assert.Equal(t, "arn:aws:ssm:"+testRegion+":"+stagingAccount+":servicesetting/x", n.arn("ssm", "servicesetting/x"))
	})
}

func Test_denyNames_probeName(t *testing.T) {
	t.Parallel()

	t.Run("project に末尾を足した、存在しないはずの名前", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, denyProbeName, denyNames{project: testProject}.probeName())
	})
}

func Test_configRecorderProbe(t *testing.T) {
	t.Parallel()

	t.Run("DenyBaselineConfigStop の文で、試す名前の recorder を名指す", func(t *testing.T) {
		t.Parallel()

		p := configRecorderProbe("config:StopConfigurationRecorder", "StopConfigurationRecorder", "stop-configuration-recorder")
		n := denyNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject}
		assert.Equal(t, "DenyBaselineConfigStop", p.sid)
		assert.Equal(t, []string{configCLI, "stop-configuration-recorder", "--configuration-recorder-name", denyProbeName}, p.args(n))
		assert.Equal(t, "arn:aws:config:"+testRegion+":"+stagingAccount+":configuration-recorder/"+denyProbeName, p.resource(n))
	})
}

func Test_namedAbsent(t *testing.T) {
	t.Parallel()

	pre := namedAbsent("describe-delivery-channels", "DeliveryChannels", "name", "delivery channel")
	n := denyNames{project: testProject}

	for name, c := range map[string]struct {
		resp, skip string
	}{
		"試す名前が無ければ打つ":     {`{"DeliveryChannels":[{"name":"other"}]}`, ""},
		"空の一覧なら打つ":        {`{"DeliveryChannels":[]}`, ""},
		"試す名前が在れば打たない":    {`{"DeliveryChannels":[{"name":"` + denyProbeName + `"}]}`, "delivery channel " + denyProbeName + " が在るか"},
		"名前の無い要素が在れば打たない": {`{"DeliveryChannels":[{"name":1}]}`, "名前の無い delivery channel"},
		"一覧の欄が無ければ打たない":   {`{}`, "delivery channel の一覧を読めない"},
		"一覧が null なら打たない": {`{"DeliveryChannels":null}`, "delivery channel の一覧を読めない"},
		"続きの頁が在れば打たない":    {`{"DeliveryChannels":[],"NextToken":"t"}`, "続きの頁が在る"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{"configservice describe-delivery-channels": ok(c.resp)})
			skip, err := pre(testClient(f), n)
			require.NoError(t, err)

			if c.skip == "" {
				assert.Empty(t, skip)
			} else {
				assert.Contains(t, skip, c.skip)
			}
		})
	}

	t.Run("読み取りの失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"configservice describe-delivery-channels": fail(t, "An error occurred (ThrottlingException) when calling the DescribeDeliveryChannels operation: x")})
		_, err := pre(testClient(f), n)
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_pabSame(t *testing.T) {
	t.Parallel()

	n := denyNamesOf(t)
	key := "s3control get-public-access-block --account-id " + stagingAccount

	for name, c := range map[string]struct {
		r    awsResult
		skip string
	}{
		"4項目とも宣言と同じなら打つ": {ok(`{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}}`), ""},
		"1項目が違えば打たない":    {ok(`{"PublicAccessBlockConfiguration":{"BlockPublicAcls":false,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}}`), "宣言の値と違う"},
		"欄が無ければ打たない":     {ok(`{}`), "が無い"},
		"設定が無いと読めれば打たない": {fail(t, "An error occurred (NoSuchPublicAccessBlockConfiguration) when calling the GetPublicAccessBlock operation: x"), "が無い"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			skip, err := pabSame(testClient(newFakeAWS(t, map[string]awsResult{key: c.r})), n)
			require.NoError(t, err)

			if c.skip == "" {
				assert.Empty(t, skip)
			} else {
				assert.Contains(t, skip, c.skip)
			}
		})
	}
}

func Test_emrSame(t *testing.T) {
	t.Parallel()

	n := denyNamesOf(t)

	for name, c := range map[string]struct {
		resp string
		same bool
	}{
		"宣言と同じなら打つ":      {`{"BlockPublicAccessConfiguration":{"BlockPublicSecurityGroupRules":true,"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":22}]}}`, true},
		"block が偽なら打たない": {`{"BlockPublicAccessConfiguration":{"BlockPublicSecurityGroupRules":false,"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":22}]}}`, false},
		"範囲が多ければ打たない":    {`{"BlockPublicAccessConfiguration":{"BlockPublicSecurityGroupRules":true,"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":22},{"MinRange":80,"MaxRange":80}]}}`, false},
		"宣言に無い欄があれば打たない": {`{"BlockPublicAccessConfiguration":{"BlockPublicSecurityGroupRules":true,"PermittedPublicSecurityGroupRuleRanges":[{"MinRange":22,"MaxRange":22}],"Classification":"x"}}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			skip, err := emrSame(testClient(newFakeAWS(t, map[string]awsResult{"emr get-block-public-access-configuration": ok(c.resp)})), n)
			require.NoError(t, err)
			assert.Equal(t, c.same, skip == "")
		})
	}
}

func Test_registryScanningSame(t *testing.T) {
	t.Parallel()

	n := denyNamesOf(t)

	for name, c := range map[string]struct {
		resp string
		same bool
	}{
		"宣言と同じなら打つ":         {`{"registryId":"x","scanningConfiguration":` + denyScanningJSON + `}`, true},
		"BASIC なら打たない":      {`{"scanningConfiguration":{"scanType":"BASIC","rules":[]}}`, false},
		"頻度が違えば打たない":        {`{"scanningConfiguration":` + strings.Replace(denyScanningJSON, "CONTINUOUS_SCAN", "SCAN_ON_PUSH", 1) + `}`, false},
		"規則が多ければ打たない":       {`{"scanningConfiguration":{"scanType":"ENHANCED","rules":[{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]},{"scanFrequency":"SCAN_ON_PUSH","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]}]}}`, false},
		"filter が多ければ打たない":  {`{"scanningConfiguration":{"scanType":"ENHANCED","rules":[{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"},{"filter":"a","filterType":"WILDCARD"}]}]}}`, false},
		"宣言に無い欄があれば打たない":    {`{"scanningConfiguration":{"scanType":"ENHANCED","rules":[{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]}],"x":1}}`, false},
		"設定の欄が無ければ打たない":     {`{"registryId":"x"}`, false},
		"設定の欄が null なら打たない": {`{"scanningConfiguration":null}`, false},
		"種類だけが違えば打たない":      {`{"scanningConfiguration":` + strings.Replace(denyScanningJSON, "ENHANCED", "BASIC", 1) + `}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			skip, err := registryScanningSame(testClient(newFakeAWS(t, map[string]awsResult{"ecr get-registry-scanning-configuration": ok(c.resp)})), n)
			require.NoError(t, err)
			assert.Equal(t, c.same, skip == "")
		})
	}

	t.Run("読み取りの失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ecr get-registry-scanning-configuration": fail(t, "An error occurred (ThrottlingException) when calling the GetRegistryScanningConfiguration operation: x")})
		_, err := registryScanningSame(testClient(f), n)
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_readRegistryScanning(t *testing.T) {
	t.Parallel()

	t.Run("scan_type と規則と filter を宣言の順に読む", func(t *testing.T) {
		t.Parallel()

		src := strings.Replace(denyScanningTF, "\t\t\tfilter_type = \"WILDCARD\"\n\t\t}\n",
			"\t\t\tfilter_type = \"WILDCARD\"\n\t\t}\n\n\t\trepository_filter {\n\t\t\tfilter      = \"b\"\n\t\t\tfilter_type = \"WILDCARD\"\n\t\t}\n", 1)
		src = strings.Replace(src, "\t}\n}\n", "\t}\n\n\trule {\n\t\tscan_frequency = \"SCAN_ON_PUSH\"\n\n\t\trepository_filter {\n\t\t\tfilter      = \"c\"\n\t\t\tfilter_type = \"WILDCARD\"\n\t\t}\n\t}\n}\n", 1)
		s, err := readRegistryScanning(parseHCL(t, src))
		require.NoError(t, err)
		assert.Equal(t, registryScanning{"ENHANCED", []registryScanRule{
			{"CONTINUOUS_SCAN", []registryScanFilter{{"*", "WILDCARD"}, {"b", "WILDCARD"}}},
			{"SCAN_ON_PUSH", []registryScanFilter{{"c", "WILDCARD"}}},
		}}, s)
	})

	for name, src := range map[string]string{
		"resource が無い":              "",
		"resource が2つ在る":            denyScanningTF + strings.Replace(denyScanningTF, `"this"`, `"other"`, 1),
		"読まない argument を持つ":         strings.Replace(denyScanningTF, `scan_type = "ENHANCED"`, "scan_type = \"ENHANCED\"\n\tcount = 1", 1),
		"読まない block を持つ":            strings.Replace(denyScanningTF, "\trule {", "\tlifecycle {}\n\n\trule {", 1),
		"scan_type が無い":             strings.Replace(denyScanningTF, "\tscan_type = \"ENHANCED\"\n", "", 1),
		"rule が dynamic":            strings.Replace(denyScanningTF, "rule {", "dynamic \"rule\" {", 1),
		"rule が無い":                  "resource \"aws_ecr_registry_scanning_configuration\" \"this\" {\n\tfor_each = var.regions\n\n\tregion    = each.key\n\tscan_type = \"ENHANCED\"\n}\n",
		"rule が filter を1つも持たない":    "resource \"aws_ecr_registry_scanning_configuration\" \"this\" {\n\tfor_each = var.regions\n\n\tregion    = each.key\n\tscan_type = \"ENHANCED\"\n\n\trule {\n\t\tscan_frequency = \"CONTINUOUS_SCAN\"\n\t}\n}\n",
		"rule にラベルが在る":              strings.Replace(denyScanningTF, "\trule {", "\trule \"x\" {", 1),
		"filter にラベルが在る":            strings.Replace(denyScanningTF, "repository_filter {", "repository_filter \"x\" {", 1),
		"for_each が無い":              strings.Replace(denyScanningTF, "\tfor_each = var.regions\n", "", 1),
		"for_each が空の集合":            strings.Replace(denyScanningTF, "for_each = var.regions", "for_each = toset([])", 1),
		"region が無い":                strings.Replace(denyScanningTF, "\tregion    = each.key\n", "", 1),
		"region が固定のリージョン":          strings.Replace(denyScanningTF, "region    = each.key", `region    = "us-west-2"`, 1),
		"rule の頻度が literal でない":     strings.Replace(denyScanningTF, `scan_frequency = "CONTINUOUS_SCAN"`, `scan_frequency = var.x`, 1),
		"rule が読まない argument を持つ":   strings.Replace(denyScanningTF, `scan_frequency = "CONTINUOUS_SCAN"`, "scan_frequency = \"CONTINUOUS_SCAN\"\n\t\tx = 1", 1),
		"rule が filter を持たない":       strings.Replace(denyScanningTF, "repository_filter {", "other {", 1),
		"filter の値が literal でない":    strings.Replace(denyScanningTF, `filter      = "*"`, `filter      = var.x`, 1),
		"filter の種類が無い":             strings.Replace(denyScanningTF, "\t\t\tfilter_type = \"WILDCARD\"\n", "", 1),
		"filter が読まない argument を持つ": strings.Replace(denyScanningTF, `filter_type = "WILDCARD"`, "filter_type = \"WILDCARD\"\n\t\t\tx = 1", 1),
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readRegistryScanning(parseHCL(t, src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_isTraversal(t *testing.T) {
	t.Parallel()

	attr := func(t *testing.T, expr string) *hclsyntax.Attribute {
		t.Helper()

		return parseHCL(t, "x = "+expr+"\n").Attributes["x"]
	}

	for name, c := range map[string]struct {
		expr string
		want bool
	}{
		"root.name そのものなら真": {"var.regions", true},
		"root が違えば偽":        {"local.regions", false},
		"name が違えば偽":        {"var.other", false},
		"参照が長ければ偽":          {"var.regions.x", false},
		"関数を通せば偽":           {"toset(var.regions)", false},
		"literal なら偽":       {`"var.regions"`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, isTraversal(attr(t, c.expr), "var", "regions"))
		})
	}

	t.Run("argument が無ければ偽", func(t *testing.T) {
		t.Parallel()

		assert.False(t, isTraversal(nil, "var", "regions"))
	})
}

func Test_nestedOnly(t *testing.T) {
	t.Parallel()

	block := func(t *testing.T, src string) *hclsyntax.Block {
		t.Helper()

		return parseHCL(t, src).Blocks[0]
	}

	t.Run("許した argument と block だけなら通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, nestedOnly(block(t, "rule {\n\ta = 1\n\tb {}\n}\n"), "x", []string{"a"}, "b"))
	})

	t.Run("許さない argument は名指して errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := nestedOnly(block(t, "rule {\n\tz = 1\n}\n"), "x", []string{"a"})
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "x の rule が読まない argument z")
	})

	t.Run("ラベルを持てば名指して errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := nestedOnly(block(t, "rule \"y\" {\n\ta = 1\n}\n"), "x", []string{"a"})
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "x の rule がラベルを持ちます")
	})

	t.Run("許さない block は名指して errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := nestedOnly(block(t, "rule {\n\tz {}\n}\n"), "x", nil, "b")
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "x の rule が読まない block z")
	})
}

func Test_sharingSame(t *testing.T) {
	t.Parallel()

	n := denyNamesOf(t)
	key := "ssm get-service-setting --setting-id " + sharingSettingID

	for name, c := range map[string]struct {
		resp string
		same bool
	}{
		"Disable なら打つ":        {`{"ServiceSetting":{"SettingId":"` + sharingSettingID + `","SettingValue":"Disable"}}`, true},
		"ID が同じ設定の ARN でも打つ":  {`{"ServiceSetting":{"SettingId":"arn:aws:ssm:` + testRegion + `:` + stagingAccount + `:servicesetting` + sharingSettingID + `","SettingValue":"Disable"}}`, true},
		"Enable なら打たない":       {`{"ServiceSetting":{"SettingId":"` + sharingSettingID + `","SettingValue":"Enable"}}`, false},
		"ID が無ければ打たない":        {`{"ServiceSetting":{"SettingValue":"Disable"}}`, false},
		"別の設定の ID なら打たない":     {`{"ServiceSetting":{"SettingId":"/ssm/automation/customer-script-log-destination","SettingValue":"Disable"}}`, false},
		"別のアカウントの ARN なら打たない": {`{"ServiceSetting":{"SettingId":"arn:aws:ssm:` + testRegion + `:999999999999:servicesetting` + sharingSettingID + `","SettingValue":"Disable"}}`, false},
		"欄が無ければ打たない":          {`{}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			skip, err := sharingSame(testClient(newFakeAWS(t, map[string]awsResult{key: ok(c.resp)})), n)
			require.NoError(t, err)
			assert.Equal(t, c.same, skip == "")
		})
	}
}

func Test_aliasAbsent(t *testing.T) {
	t.Parallel()

	n := denyNames{project: testProject}

	for name, c := range map[string]struct {
		resp   string
		absent bool
	}{
		"試す名前が無ければ打つ":  {`{"AccountAliases":["tabp-sandbox-1"]}`, true},
		"試す名前が在れば打たない": {`{"AccountAliases":["` + denyProbeName + `"]}`, false},
		"欄が無ければ打たない":   {`{}`, false},
		"続きの頁が在れば打たない": {`{"AccountAliases":[],"IsTruncated":true}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			skip, err := aliasAbsent(testClient(newFakeAWS(t, map[string]awsResult{"iam list-account-aliases": ok(c.resp)})), n)
			require.NoError(t, err)
			assert.Equal(t, c.absent, skip == "")
		})
	}
}

func Test_sameObject(t *testing.T) {
	t.Parallel()

	want := pabConfig{true, true, true, true}

	for name, c := range map[string]struct {
		got  string
		same bool
	}{
		"欄も値も同じ": {`{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}`, true},
		"値が違う":   {`{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":false}`, false},
		"欄が多い":   {`{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true,"X":1}`, false},
		"欄が少ない":  {`{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var got map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(c.got), &got))
			assert.Equal(t, c.same, sameObject(got, want))
		})
	}
}

func Test_literalBool(t *testing.T) {
	t.Parallel()

	b := parseHCL(t, "a = true\nb = \"true\"\nc = var.x\n")

	t.Run("真偽の literal を読む", func(t *testing.T) {
		t.Parallel()

		v, err := literalBool(b.Attributes["a"], "r")
		require.NoError(t, err)
		assert.True(t, v)
	})

	for _, name := range []string{"b", "c"} {
		t.Run(name+" は真偽の literal でないので errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := literalBool(b.Attributes[name], "r")
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_readPAB(t *testing.T) {
	t.Parallel()

	t.Run("4項目を読む", func(t *testing.T) {
		t.Parallel()

		p, err := readPAB(parseHCL(t, strings.Replace(denyAccountTF, "restrict_public_buckets = true", "restrict_public_buckets = false", 1)))
		require.NoError(t, err)
		assert.Equal(t, pabConfig{true, true, true, false}, p)
	})

	t.Run("count を持てば errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readPAB(parseHCL(t, strings.Replace(denyAccountTF, "block_public_acls       = true", "count = 0\n\tblock_public_acls       = true", 1)))
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "count")
	})

	t.Run("項目が欠ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readPAB(parseHCL(t, strings.Replace(denyAccountTF, "block_public_policy     = true\n", "", 1)))
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "block_public_policy")
	})
}

func Test_readEMR(t *testing.T) {
	t.Parallel()

	t.Run("block と範囲を読む", func(t *testing.T) {
		t.Parallel()

		e, err := readEMR(parseHCL(t, strings.Replace(denyRegionalTF, "max_range = 22", "max_range = 23", 1)))
		require.NoError(t, err)
		assert.Equal(t, emrConfig{true, []portRange{{22, 23}}}, e)
	})

	t.Run("block_public_security_group_rules が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readEMR(parseHCL(t, strings.Replace(denyRegionalTF, "block_public_security_group_rules = true\n", "", 1)))
		require.ErrorIs(t, err, errDeclShape)
	})

	for name, src := range map[string]string{
		"port が範囲の外":                   strings.Replace(denyRegionalTF, "max_range = 22", "max_range = 65536", 1),
		"min_range が max_range より大きい":  strings.Replace(denyRegionalTF, "min_range = 22", "min_range = 23", 1),
		"範囲の block が読まない argument を持つ": strings.Replace(denyRegionalTF, "max_range = 22", "max_range = 22\n\t\tx = 1", 1),
		"範囲の block が子の block を持つ":      strings.Replace(denyRegionalTF, "max_range = 22", "max_range = 22\n\t\tx {}", 1),
		"読まない argument を持つ":            strings.Replace(denyRegionalTF, "block_public_security_group_rules = true", "block_public_security_group_rules = true\n\tcount = 0", 1),
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readEMR(parseHCL(t, src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("範囲の値が整数でなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readEMR(parseHCL(t, strings.Replace(denyRegionalTF, "max_range = 22", "max_range = 22.5", 1)))
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_readSharing(t *testing.T) {
	t.Parallel()

	t.Run("公開共有の setting_value を読み、ほかの service setting を読み飛ばす", func(t *testing.T) {
		t.Parallel()

		v, err := readSharing(parseHCL(t, denyRegionalTF))
		require.NoError(t, err)
		assert.Equal(t, "Disable", v)
	})

	t.Run("公開共有が2つ在れば errDeclShape", func(t *testing.T) {
		t.Parallel()

		first, _, found := strings.Cut(denyRegionalTF, "resource \"aws_ssm_service_setting\" \"automation")
		require.True(t, found)

		_, err := readSharing(parseHCL(t, denyRegionalTF+strings.Replace(first, "document_public_sharing", "again", 1)))
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("読まない argument を持てば errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readSharing(parseHCL(t, strings.Replace(denyRegionalTF, `setting_value = "Disable"`, "setting_value = \"Disable\"\n\tcount = 0", 1)))
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("setting_id が literal でなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		_, err := readSharing(parseHCL(t, strings.Replace(denyRegionalTF, `setting_id    = "/ssm/automation/customer-script-log-destination"`, `setting_id    = var.x`, 1)))
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_overlapProblems(t *testing.T) {
	t.Parallel()

	n := denyNamesOf(t)
	probe := func(t *testing.T, action string) denyProbe {
		t.Helper()

		i := slices.IndexFunc(baselineDenyPlan.probes, func(p denyProbe) bool { return p.action == action })
		require.GreaterOrEqual(t, i, 0)

		return baselineDenyPlan.probes[i]
	}

	t.Run("Action と名前に当たる文が overlaps の理由を持てば、何も返さない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, overlapProblems(n.decl, baselineDenyPlan, probe(t, "ssm:UpdateServiceSetting"), n))
	})

	t.Run("overlaps に理由の無い文が当たれば、その文を名指す", func(t *testing.T) {
		t.Parallel()

		plan := baselineDenyPlan
		plan.overlaps = slices.DeleteFunc(slices.Clone(plan.overlaps), func(u stagingUntested) bool { return u.name == "DenyUnusedRegions" })
		got := overlapProblems(n.decl, plan, probe(t, "ssm:UpdateServiceSetting"), n)
		assert.Equal(t, []string{"deny-enable-region の文 DenyUnusedRegions も ssm:UpdateServiceSetting に当たり、拒否の出どころを見分けられない"}, got)
	})

	// 重なりの照合も、judge と同じく sandbox の記号を ID に置き換えて照らす。置き換えないと、この文を飛ばす。
	t.Run("sandbox の ID を記号で名指す文も、要求の名前に当たれば重なりとして名指す", func(t *testing.T) {
		t.Parallel()

		d := denyDeclOf(t, replaceOnce(t, denyPoliciesTF(t), `{ Sid = "DenyGuardDutyStop", Action = ["guardduty:DeleteDetector"], Resource = "*" }`,
			`{ Sid = "DenyGuardDutyStop", Action = ["ssm:UpdateServiceSetting"], Resource = "arn:aws:ssm:*:${aws_organizations_account.this["sandbox"].id}:servicesetting/*" }`))
		m := n
		m.decl = d

		got := overlapProblems(d, baselineDenyPlan, probe(t, "ssm:UpdateServiceSetting"), m)
		assert.Equal(t, []string{"deny-guardduty-stop の文 DenyGuardDutyStop も ssm:UpdateServiceSetting に当たり、拒否の出どころを見分けられない"}, got)
	})

	t.Run("Resource が要求の名前に当たらない文は数えない", func(t *testing.T) {
		t.Parallel()

		plan := baselineDenyPlan
		plan.overlaps = nil
		got := overlapProblems(n.decl, plan, probe(t, "iam:DeleteAccountAlias"), n)
		assert.Equal(t, []string{
			"data-perimeter-prod-resources の文 DenyProdResources も iam:DeleteAccountAlias に当たり、拒否の出どころを見分けられない",
			"deny-bootstrap-role の文 DenyOrganizationAccountAccessRole も iam:DeleteAccountAlias に当たり、拒否の出どころを見分けられない",
			"deny-root-user の文 DenyRootUser も iam:DeleteAccountAlias に当たり、拒否の出どころを見分けられない",
		}, got)
	})
}

func Test_requireAdminRole(t *testing.T) {
	t.Parallel()

	t.Run("boundary も inline policy も無く、付くのが AdministratorAccess だけなら通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, requireAdminRole(testClient(newFakeAWS(t, denyReads())), "tabp-break-glass", "aws"))
	})

	t.Run("partition の違う AdministratorAccess は認めない", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, requireAdminRole(testClient(newFakeAWS(t, denyReads())), "tabp-break-glass", "aws-us-gov"), errPrecondition)
	})

	t.Run("managed policy の一覧に続きの頁が在れば errAWSResponse", func(t *testing.T) {
		t.Parallel()

		m := denyReads()
		m["iam list-attached-role-policies --role-name tabp-break-glass"] = ok(`{"AttachedPolicies":[{"PolicyArn":"` + denyAdminARN + `"}],"IsTruncated":true}`)
		require.ErrorIs(t, requireAdminRole(testClient(newFakeAWS(t, m)), "tabp-break-glass", "aws"), errAWSResponse)
	})

	t.Run("role の欄が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		m := denyReads()
		m["iam get-role --role-name tabp-break-glass"] = ok(`{}`)
		require.ErrorIs(t, requireAdminRole(testClient(newFakeAWS(t, m)), "tabp-break-glass", "aws"), errAWSResponse)
	})
}

func Test_denyLabel(t *testing.T) {
	t.Parallel()

	t.Run("policy・Sid・Action・操作を並べる", func(t *testing.T) {
		t.Parallel()

		n := denyNames{project: testProject}
		p := baselineDenyPlan.probes[len(baselineDenyPlan.probes)-1]
		assert.Equal(t, "deny-baseline-stop / DenyBaselineStop / iam:DeleteAccountAlias: aws iam delete-account-alias", denyLabel(p, n))
	})
}

func Test_runDenyProbe(t *testing.T) {
	t.Parallel()

	n := denyNamesOf(t)
	p := baselineDenyPlan.probes[len(baselineDenyPlan.probes)-1]
	write := strings.Join(p.args(n), " ")

	for name, c := range map[string]struct {
		pre    awsResult
		res    awsResult
		ok     bool
		wrote  bool
		reason string
	}{
		"SCP に拒まれれば ✅":       {ok(`{"AccountAliases":[]}`), fail(t, deniedBy(asStaging(p), "service control")), true, true, "SCP の明示の拒否で拒まれた"},
		"拒まれなければ ❌":          {ok(`{"AccountAliases":[]}`), ok(`{}`), false, true, "拒まれなかった"},
		"前提の応答が読めなければ打たずに ❌": {ok(`[]`), awsResult{}, false, false, "前提の応答を読めない"},
		"前提が崩れていれば打たずに ❌":    {ok(`{"AccountAliases":["` + denyProbeName + `"]}`), awsResult{}, false, false, "を試していない"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			m := map[string]awsResult{"iam list-account-aliases": c.pre}
			if c.wrote {
				m[write] = c.res
			}

			f := newFakeAWS(t, m)

			var out bytes.Buffer

			r := newReport(&out, "t")
			require.NoError(t, runDenyProbe(denyClient(f), r, p, n))
			assert.Equal(t, c.ok, r.result() == nil)
			assert.Contains(t, out.String(), c.reason)
			assert.Equal(t, c.wrote, len(f.writes()) == 1)
		})
	}
}

func Test_objectList(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		raw      string
		readable bool
		n        int
	}{
		"object の並びを読む": {`[{"name":"a"},{}]`, true, 2},
		"空の並びを読む":       {`[]`, true, 0},
		"欄が無ければ読めない":    {``, false, 0},
		"null は読めない":    {`null`, false, 0},
		"並びでなければ読めない":   {`{}`, false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			items, readable := objectList(json.RawMessage(c.raw))
			assert.Equal(t, c.readable, readable)
			assert.Len(t, items, c.n)
		})
	}
}

func Test_hasNextToken(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		resp string
		more bool
	}{
		"token が無い":    {`{}`, false},
		"token が空":     {`{"NextToken":""}`, false},
		"token が null": {`{"NextToken":null}`, false},
		"token が在る":    {`{"NextToken":"t"}`, true},
		"token が読めない形": {`{"NextToken":1}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var resp map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(c.resp), &resp))
			assert.Equal(t, c.more, hasNextToken(resp))
		})
	}
}

func Test_onlyArguments(t *testing.T) {
	t.Parallel()

	b := parseHCL(t, "resource \"t\" \"x\" {\n\ta = 1\n\tn {}\n}\n").Blocks[0]

	t.Run("許した argument と block だけなら通す", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, onlyArguments(b, []string{"a"}, "n"))
	})

	t.Run("許さない argument は名指して errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := onlyArguments(b, nil, "n")
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "argument a")
	})

	t.Run("許さない block は名指して errDeclShape", func(t *testing.T) {
		t.Parallel()

		err := onlyArguments(b, []string{"a"})
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "block n")
	})
}

func Test_denyNames_probeContext(t *testing.T) {
	t.Parallel()

	t.Run("主体は、資格情報のアカウントの、organization-baseline の宣言の break-glass の role", func(t *testing.T) {
		t.Parallel()

		n := denyNamesOf(t)
		assert.Equal(t, probeContext{principal: "arn:aws:iam::" + n.account + ":role/break-glass/tabp-break-glass", account: n.account}, n.probeContext())
	})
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
