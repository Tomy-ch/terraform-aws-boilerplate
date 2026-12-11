package main

import (
	"encoding/json"
	"maps"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		path.Join("env", orgRootEnv, "main.tf"):            orgEnvMainTF,
		path.Join(denyUsecase, regionalControlsFile):       denyRegionalTF,
		path.Join(denyUsecase, accountControlsFile):        denyAccountTF,
		path.Join(denyUsecase, registryScanningFile):       denyScanningTF,
		path.Join("env", orgRootEnv, "providers.tf"):       denyAdminProvidersTF,
		path.Join(denyUsecase, "unused-so-paths-are-real"): "",
	}
}

func denyOptions(files map[string]string) options {
	o := testOptions()
	o.usecase = denyOrgDir
	o.readFile = readFiles(files)

	return o
}

// denyValuesOf は、fixture の account-baseline の、同じ値の put に使う値。
func denyValuesOf(t *testing.T) baselineValues {
	t.Helper()

	v, err := readBaselineValues(readFiles(denyFiles(t, denyPoliciesTF(t))), denyOrgDir)
	require.NoError(t, err)

	return v
}

// denyNamesOf は、organization-baseline-deny-probe が使う名前（末尾は denyProbeSuffix）。
func denyNamesOf(t *testing.T) stagingNames {
	t.Helper()

	d, err := readStagingDecl(readFiles(denyFiles(t, denyPoliciesTF(t))), denyOrgDir, testProject)
	require.NoError(t, err)

	return stagingNames{
		partition: "aws", account: stagingAccount, region: testRegion, project: testProject, decl: d, suffix: denyProbeSuffix,
		baseline: denyValuesOf(t),
	}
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

func Test_readBaselineValues(t *testing.T) {
	t.Parallel()

	t.Run("organization-baseline と同じ親の account-baseline から、同じ値の put に使う値を読む", func(t *testing.T) {
		t.Parallel()

		d := denyValuesOf(t)
		assert.Equal(t, pabConfig{true, true, true, true}, d.pab)
		assert.Equal(t, emrConfig{BlockPublicSecurityGroupRules: true, PermittedPublicSecurityGroupRuleRanges: []portRange{{22, 22}}}, d.emr)
		assert.Equal(t, "Disable", d.sharing)
		assert.Equal(t, registryScanning{"ENHANCED", []registryScanRule{{"CONTINUOUS_SCAN", []registryScanFilter{{"*", "WILDCARD"}}}}}, d.scanning)
	})

	t.Run("読めない宣言は errDeclShape か読み取りの失敗", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			file, src string
			drop      bool
		}{
			"PAB の項目が literal でない":          {file: path.Join(denyUsecase, accountControlsFile), src: strings.Replace(denyAccountTF, "ignore_public_acls      = true", "ignore_public_acls      = var.x", 1)},
			"PAB の項目が無い":                    {file: path.Join(denyUsecase, accountControlsFile), src: strings.Replace(denyAccountTF, "ignore_public_acls      = true\n", "", 1)},
			"PAB が2つ在る":                     {file: path.Join(denyUsecase, accountControlsFile), src: denyAccountTF + strings.Replace(denyAccountTF, `"this"`, `"other"`, 1)},
			"EMR の port が整数でない":             {file: path.Join(denyUsecase, regionalControlsFile), src: strings.Replace(denyRegionalTF, "min_range = 22", `min_range = "22"`, 1)},
			"EMR が読まない block を持つ":           {file: path.Join(denyUsecase, regionalControlsFile), src: strings.Replace(denyRegionalTF, "block_public_security_group_rules = true\n", "block_public_security_group_rules = true\n\n\tother_range {\n\t\tmin_range = 1\n\t\tmax_range = 1\n\t}\n", 1)},
			"公開共有の service setting が無い":     {file: path.Join(denyUsecase, regionalControlsFile), src: strings.Replace(denyRegionalTF, "public-sharing-permission", "other", 1)},
			"公開共有の値が literal でない":           {file: path.Join(denyUsecase, regionalControlsFile), src: strings.Replace(denyRegionalTF, `setting_value = "Disable"`, `setting_value = var.x`, 1)},
			"account-controls が無い":          {file: path.Join(denyUsecase, accountControlsFile), drop: true},
			"registry-scanning が無い":         {file: path.Join(denyUsecase, registryScanningFile), drop: true},
			"registry のスキャンの値が literal でない": {file: path.Join(denyUsecase, registryScanningFile), src: strings.Replace(denyScanningTF, `scan_type = "ENHANCED"`, `scan_type = var.x`, 1)},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				files := maps.Clone(denyFiles(t, denyPoliciesTF(t)))
				if c.drop {
					delete(files, c.file)
				} else {
					files[c.file] = c.src
				}

				_, err := readBaselineValues(readFiles(files), denyOrgDir)
				require.Error(t, err)

				if !c.drop {
					require.ErrorIs(t, err, errDeclShape)
				}
			})
		}
	})
}

func Test_orgUsedRegions(t *testing.T) {
	t.Parallel()

	t.Run("組織の root の provider のリージョンと us-east-1", func(t *testing.T) {
		t.Parallel()

		used, home, err := orgUsedRegions(denyOptions(denyFiles(t, denyPoliciesTF(t))))
		require.NoError(t, err)
		assert.Equal(t, "ap-northeast-1", home)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, used)
	})

	t.Run("provider のリージョンが us-east-1 なら1つだけ", func(t *testing.T) {
		t.Parallel()

		files := denyFiles(t, denyPoliciesTF(t))
		files[path.Join("env", orgRootEnv, "providers.tf")] = "provider \"aws\" {\n  region = \"us-east-1\"\n}\n"
		used, _, err := orgUsedRegions(denyOptions(files))
		require.NoError(t, err)
		assert.Equal(t, []string{"us-east-1"}, used)
	})

	t.Run("organization-baseline を呼ぶ root の providers.tf が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := denyFiles(t, denyPoliciesTF(t))
		delete(files, path.Join("env", orgRootEnv, "providers.tf"))
		_, _, err := orgUsedRegions(denyOptions(files))
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_readBaselineValues_registryScanningMissing(t *testing.T) {
	t.Parallel()

	t.Run("registry-scanning の宣言が無ければ、読み取りの失敗を返す", func(t *testing.T) {
		t.Parallel()

		files := maps.Clone(denyFiles(t, denyPoliciesTF(t)))
		delete(files, path.Join(denyUsecase, registryScanningFile))

		_, err := readBaselineValues(readFiles(files), denyOrgDir)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func Test_namedAbsent(t *testing.T) {
	t.Parallel()

	pre := namedAbsent("describe-delivery-channels", "DeliveryChannels", "name", "delivery channel")
	n := stagingNames{project: testProject, suffix: denyProbeSuffix}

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

	n := stagingNames{project: testProject, suffix: denyProbeSuffix}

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
