package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

const (
	stagingAccount = "444444444444"
	// stagingProdAccount と stagingManagement は、prd と管理アカウントの ID。
	stagingProdAccount = "555555555555"
	stagingManagement  = "123456789012"
	stagingAccountIDs  = "ssm get-parameter --name arn:aws:ssm:" + testRegion + ":" + stagingManagement + ":parameter/tabp/organization-baseline/account-ids"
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
	}

	final_targets = {
		data-perimeter-org-principals  = ["Security", "Workloads", "Sandbox"]
		data-perimeter-prod-principals = ["Prod"]
	}

	attachments = merge(
		{ "deny-leave-and-close/root" = { policy = "deny-leave-and-close", target_id = local.root_id } },
		{ for k in [
			"deny-state-write",
			"protect-governance-roles",
			"deny-guardduty-stop",
			"deny-root-user",
			"deny-iam-user",
			"deny-baseline-stop",
			"deny-enable-region",
			"protect-log-vault",
			"data-perimeter-prod-resources",
			"ec2-defaults",
		] : "${k}/policy-staging" => { policy = k, target_id = aws_organizations_organizational_unit.top["PolicyStaging"].id } },
		{ for p, ous in local.final_targets :
		"${p}/policy-staging-sandbox" => { policy = p, target_id = aws_organizations_organizational_unit.top["PolicyStaging"].id } if contains(ous, "Sandbox") },
	)
}
`
)

// emptyStagedTF は、PolicyStaging へ付ける一覧を空にした fixture。
func emptyStagedTF() string {
	head, _, _ := strings.Cut(stagingPoliciesTF, "{ for k in [")

	return head + `{ for k in [] : "${k}/policy-staging" => {} },` + "\n\t)\n}\n"
}

func stagingFiles(policies string) map[string]string {
	return map[string]string{
		path.Join(testUsecase, usecaseFile):  stagingMainTF,
		path.Join(testUsecase, policiesFile): policies,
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

	return stagingNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, prodAccount: stagingProdAccount,
		decl: stagingDeclOf(t, stagingPoliciesTF)}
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

// stagingWorld は、sandbox の break-glass の資格情報で、前提の読み取りが「無い」を返し、試しの要求が respond の応答を返す世界。
func stagingWorld(t *testing.T, respond func(p stagingProbe) awsResult) *fakeAWS {
	t.Helper()

	m := map[string]awsResult{
		"sts get-caller-identity":             ok(stagingCaller),
		"organizations describe-organization": ok(`{"Organization":{"MasterAccountId":"` + stagingManagement + `"}}`),
		stagingAccountIDs:                     ok(`{"Parameter":{"Value":"{\"prd\":\"` + stagingProdAccount + `\",\"sandbox\":\"` + stagingAccount + `\"}"}}`),
		"account get-account-information":     ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`),
		"iam list-role-policies":              fail(t, "An error occurred (NoSuchEntity) when calling the ListRolePolicies operation: x"),
		"iam get-user":                        fail(t, "An error occurred (NoSuchEntity) when calling the GetUser operation: x"),
		"guardduty list-detectors":            ok(`{"DetectorIds":[]}`),
		"account get-region-opt-status":       ok(`{"RegionName":"` + testRegion + `","RegionOptStatus":"ENABLED_BY_DEFAULT"}`),
		"logs describe-log-groups":            ok(`{"logGroups":[]}`),
		"logs get-delivery-source":            fail(t, "An error occurred (ResourceNotFoundException) when calling the GetDeliverySource operation: x"),
		"logs get-delivery-destination":       fail(t, "An error occurred (ResourceNotFoundException) when calling the GetDeliveryDestination operation: x"),
		"logs get-delivery":                   fail(t, "An error occurred (ResourceNotFoundException) when calling the GetDelivery operation: x"),
		"cloudwatch describe-alarms":          ok(`{"MetricAlarms":[],"CompositeAlarms":[]}`),
		"configservice describe-configuration-recorders": fail(t,
			"An error occurred (NoSuchConfigurationRecorderException) when calling the DescribeConfigurationRecorders operation: x"),
	}

	n := stagingNamesOf(t)
	for _, p := range stagingProbes {
		m[strings.Join(p.args(n), " ")] = respond(p)
	}

	return newFakeAWS(t, m)
}

func scpDenied(t *testing.T) func(p stagingProbe) awsResult {
	return func(p stagingProbe) awsResult { return fail(t, deniedBy(p, "service control")) }
}

func stagingClient(f *fakeAWS) *client {
	return testClient(f, entries["staging-probe"].writes...)
}

func runProbe(t *testing.T, f *fakeAWS, policies, input string) (string, error) {
	t.Helper()

	term, out := tty(input)
	err := probeStagingPolicies(stagingOptions(policies), stagingClient(f), term)

	return out.String(), err
}

func Test_readStagingDecl(t *testing.T) {
	t.Parallel()

	t.Run("試している policy を最終の付け先にも広げていれば errDeclShape", func(t *testing.T) {
		t.Parallel()

		policies := strings.Replace(stagingPoliciesTF, `data-perimeter-prod-principals = ["Prod"]`, `data-perimeter-prod-principals = ["Prod"]
		deny-root-user                 = ["Sandbox"]`, 1)
		require.NotEqual(t, stagingPoliciesTF, policies)

		_, err := readStagingDecl(readFiles(stagingFiles(policies)), testUsecase, testProject)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "deny-root-user")
	})

	t.Run("PolicyStaging の policy、SCP の文、role と保管庫の名前を読む", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, stagingPoliciesTF)
		assert.Len(t, d.staged, 10)
		assert.Equal(t, []string{"data-perimeter-org-principals"}, d.mirrored)
		assert.NotContains(t, d.staged, "deny-leave-and-close")
		assert.Equal(t, []string{"arn:aws:iam::*:role/break-glass/tabp-break-glass"}, d.statements["DenyBreakGlassRoleChange"].resources)
		assert.Equal(t, "protect-log-vault", d.statements["DenyVaultLogChange"].policy)
		assert.Len(t, d.statements["DenyVaultLogChange"].resources, 4)
		assert.Equal(t, []string{"s3:PutInventoryConfiguration"}, d.statements["DenyVaultInventoryChange"].actions)
		assert.Equal(t, "tabp-log-archive-audit", d.vaultPrefix)
		assert.Equal(t, "/bootstrap/", d.bootstrapReadPath)
		assert.Equal(t, "tabp-bootstrap-read", d.bootstrapReadRole)
	})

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
		"PolicyStaging へ付ける一覧が空":      {func(*testing.T) string { return emptyStagedTF() }, "空でない文字列の literal の並びではありません"},
		"PolicyStaging へ付ける for 式が if で絞る": {func(t *testing.T) string {
			return sub(t, `.id } },`, `.id } if k != "" },`)
		}, "if で一覧を絞っています"},
		"attachments が無い": {func(t *testing.T) string { return sub(t, "\tattachments = merge(", "\tother = merge(") }, "attachments"},
		"vault_prefix が無い": {func(t *testing.T) string {
			return sub(t, "\tvault_prefix                    =", "\tother_prefix                    =")
		}, "vault_prefix"},
		"Sid が literal でない": {func(t *testing.T) string { return sub(t, `Sid = "DenyGuardDutyStop"`, `Sid = local.vault_prefix`) }, "deny-guardduty-stop: 文の Sid が空でない文字列の literal ではありません"},
		"Sid が空":            {func(t *testing.T) string { return sub(t, `Sid = "DenyGuardDutyStop"`, `Sid = ""`) }, "deny-guardduty-stop: 文の Sid が空でない文字列の literal ではありません"},
		"Sid が2つの並び":        {func(t *testing.T) string { return sub(t, `Sid = "DenyGuardDutyStop"`, `Sid = ["a", "b"]`) }, "deny-guardduty-stop: 文の Sid が空でない文字列の literal ではありません"},
		"Action が無い":        {func(t *testing.T) string { return sub(t, `Action = ["guardduty:DeleteDetector"], `, ``) }, "DenyGuardDutyStop の Action"},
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

		body, err := parseFile(readFiles(map[string]string{"p.tf": "locals {\n\tservice_control_policies = " + value + "\n}\n"}), "p.tf")
		require.NoError(t, err)

		_, _, err = readSCPStatements(body, &hcl.EvalContext{})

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

		return readStatement(e, &hcl.EvalContext{Variables: map[string]cty.Value{"local": cty.ObjectVal(map[string]cty.Value{"p": cty.StringVal("arn:x")})}})
	}

	t.Run("Resource を文脈で評価する", func(t *testing.T) {
		t.Parallel()

		sid, s, err := statement(t, `{ Sid = "A", Action = ["a:B", "a:C"], Resource = local.p }`)
		require.NoError(t, err)
		assert.Equal(t, "A", sid)
		assert.Equal(t, stagingStatement{actions: []string{"a:B", "a:C"}, resources: []string{"arn:x"}}, s)
	})

	degenerate := map[string]string{
		"Sid が空":           `{ Sid = "", Action = "a:B", Resource = "*" }`,
		"Sid が2つの並び":       `{ Sid = ["A", "B"], Action = "a:B", Resource = "*" }`,
		"Action が空の並び":     `{ Sid = "A", Action = [], Resource = "*" }`,
		"Resource が空の並び":   `{ Sid = "A", Action = "a:B", Resource = [] }`,
		"Resource が評価できない": `{ Sid = "A", Action = "a:B", Resource = local.nothing }`,
		"Sid が2回書かれる":      `{ Sid = "A", Sid = "B", Action = "a:B", Resource = "*" }`,
	}

	for name, src := range degenerate {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, _, err := statement(t, src)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("Action と Resource は文字列でも並びでも受ける", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, stagingPoliciesTF)
		assert.Equal(t, []string{"account:EnableRegion"}, d.statements["DenyEnableRegion"].actions)
		assert.Equal(t, []string{"*"}, d.statements["DenyEnableRegion"].resources)
	})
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

func Test_stagingNames_arn(t *testing.T) {
	t.Parallel()

	t.Run("partition と資格情報のアカウントで ARN を組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "arn:aws:logs:"+testRegion+":"+stagingAccount+":x", stagingNamesOf(t).arn("logs", testRegion, "x"))
	})
}

func Test_stagingNames_probeName(t *testing.T) {
	t.Parallel()

	t.Run("project に固定の末尾を付ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "tabp-staging-probe", stagingNamesOf(t).probeName())
	})
}

func Test_stagingNames_vaultName(t *testing.T) {
	t.Parallel()

	t.Run("保管庫の接頭辞に固定の末尾を付ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "tabp-log-archive-audit-staging-probe", stagingNamesOf(t).vaultName())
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

func Test_prodFunctionARN(t *testing.T) {
	t.Parallel()

	t.Run("prd のアカウントの、存在しないはずの名前の関数の ARN を組む", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "arn:aws:lambda:"+testRegion+":"+stagingProdAccount+":function:tabp-staging-probe", prodFunctionARN(stagingNamesOf(t)))
	})

	t.Run("資格情報の partition で組む", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)
		n.partition = "aws-cn"
		assert.Equal(t, "arn:aws-cn:lambda:"+testRegion+":"+stagingProdAccount+":function:tabp-staging-probe", prodFunctionARN(n))
	})
}

func Test_readProdAccount(t *testing.T) {
	t.Parallel()

	org := ok(`{"Organization":{"MasterAccountId":"` + stagingManagement + `"}}`)
	param := func(value string) awsResult {
		b, err := json.Marshal(map[string]any{"Parameter": map[string]string{"Value": value}})
		require.NoError(t, err)

		return ok(string(b))
	}

	t.Run("管理アカウントが共有する parameter から prd のアカウントの ID を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			"organizations describe-organization": org,
			stagingAccountIDs:                     param(`{"prd":"` + stagingProdAccount + `","dev":"111111111111"}`),
		})
		got, err := readProdAccount(testClient(f), "aws", testProject)
		require.NoError(t, err)
		assert.Equal(t, stagingProdAccount, got)
	})

	t.Run("組織の読み取りが拒まれれば、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"organizations describe-organization": fail(t,
			"An error occurred (AccessDeniedException) when calling the DescribeOrganization operation: User: arn:aws:sts::"+stagingAccount+":assumed-role/x/y is not authorized")})
		_, err := readProdAccount(testClient(f), "aws", testProject)
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, err.Error(), stagingAccount)
	})

	for name, body := range map[string]string{
		"管理アカウントの ID が無い":     `{"Organization":{}}`,
		"管理アカウントの ID が12桁でない": `{"Organization":{"MasterAccountId":"123"}}`,
		"組織の応答が null":         `null`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{"organizations describe-organization": ok(body)})
			_, err := readProdAccount(testClient(f), "aws", testProject)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("parameter の ARN は資格情報の partition で組む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			"organizations describe-organization":                            org,
			strings.Replace(stagingAccountIDs, "arn:aws:", "arn:aws-cn:", 1): param(`{"prd":"` + stagingProdAccount + `"}`),
		})
		got, err := readProdAccount(testClient(f), "aws-cn", testProject)
		require.NoError(t, err)
		assert.Equal(t, stagingProdAccount, got)
	})

	t.Run("parameter の応答が null なら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"organizations describe-organization": org, stagingAccountIDs: ok(`null`)})
		_, err := readProdAccount(testClient(f), "aws", testProject)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("parameter の読み取りが拒まれれば、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			"organizations describe-organization": org,
			stagingAccountIDs:                     fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: x"),
		})
		_, err := readProdAccount(testClient(f), "aws", testProject)
		require.ErrorIs(t, err, errAWSFailed)
	})

	for name, value := range map[string]string{
		"値が JSON でない":      `not json`,
		"値が空":              ``,
		"値が null":          `null`,
		"prd の値が文字列でない":    `{"prd":555555555555}`,
		"prd が無い":          `{"dev":"111111111111"}`,
		"prd の ID が12桁でない": `{"prd":"55555"}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{"organizations describe-organization": org, stagingAccountIDs: param(value)})
			_, err := readProdAccount(testClient(f), "aws", testProject)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_roleARN(t *testing.T) {
	t.Parallel()

	t.Run("path を含む role の ARN", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "arn:aws:iam::"+stagingAccount+":role/break-glass/r", roleARN(stagingNamesOf(t), "/break-glass/", "r"))
	})
}

func Test_deleteRolePolicyProbe(t *testing.T) {
	t.Parallel()

	t.Run("role が無ければ試す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"iam list-role-policies": fail(t, "An error occurred (NoSuchEntity) when calling the ListRolePolicies operation: x")})
		skip, err := stagingProbes[0].pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	t.Run("role の読み取りが拒まれれば、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"iam list-role-policies": fail(t, "An error occurred (AccessDenied) when calling the ListRolePolicies operation: x")})
		_, err := stagingProbes[0].pre(testClient(f), stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSFailed)
	})

	p := stagingProbes[0]

	t.Run("role が同じ名前の inline policy を持てば試さない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"iam list-role-policies": ok(`{"PolicyNames":["tabp-staging-probe"]}`)})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Contains(t, skip, "inline policy tabp-staging-probe")
	})

	t.Run("role が在っても、その名前の inline policy が無ければ試す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"iam list-role-policies": ok(`{"PolicyNames":["other"]}`)})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	t.Run("break-glass の role の、存在しない inline policy を名指す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"iam", "delete-role-policy", "--role-name", "tabp-break-glass", "--policy-name", "tabp-staging-probe"}, p.args(stagingNamesOf(t)))
	})
}

func Test_absentProbe(t *testing.T) {
	t.Parallel()

	t.Run("対象が無ければ試す", func(t *testing.T) {
		t.Parallel()

		i := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.operation == "DeleteDeliverySource" })
		f := newFakeAWS(t, map[string]awsResult{"logs get-delivery-source --name tabp-log-archive-audit-staging-probe": fail(t,
			"An error occurred (ResourceNotFoundException) when calling the GetDeliverySource operation: x")})
		skip, err := stagingProbes[i].pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Empty(t, skip)
	})

	i := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.operation == "DeleteDeliverySource" })
	p := stagingProbes[i]

	t.Run("対象が在れば試さない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"logs get-delivery-source": ok(`{"deliverySource":{}}`)})
		skip, err := p.pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Equal(t, "delivery source が在る", skip)
	})

	t.Run("読み取りが拒まれれば、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"logs get-delivery-source": fail(t, "An error occurred (AccessDeniedException) when calling the GetDeliverySource operation: x")})
		_, err := p.pre(testClient(f), stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_stagingExists(t *testing.T) {
	t.Parallel()

	t.Run("読み取りが通れば「在る」", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"logs get-delivery --id x": ok(`{"delivery":{}}`)})
		found, err := stagingExists("logs", "get-delivery", "--id", "x")(testClient(f), stagingNames{})
		require.NoError(t, err)
		assert.True(t, found)
	})

	t.Run("ほかの失敗は、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"logs get-delivery --id x": fail(t, "An error occurred (AccessDeniedException) when calling the GetDelivery operation: x")})
		_, err := stagingExists("logs", "get-delivery", "--id", "x")(testClient(f), stagingNames{})
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("notFound の code の失敗は「無い」", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"logs get-delivery": fail(t, "An error occurred (ResourceNotFoundException) when calling the GetDelivery operation: x")})
		found, err := stagingExists("logs", "get-delivery", "--id", "x")(testClient(f), stagingNames{})
		require.NoError(t, err)
		assert.False(t, found)
	})
}

func Test_stagingProbes(t *testing.T) {
	t.Parallel()

	// 前提の読み取りは完全な引数列で引くので、読む対象の名前を誤れば想定外の呼び出しで落ちる。present は対象が在る応答、
	// missing は無い応答、skip は在るときの試さない理由。
	notFound := func(code, operation string) awsResult {
		return fail(t, "An error occurred ("+code+") when calling the "+operation+" operation: x")
	}

	roleHas := ok(`{"PolicyNames":["tabp-staging-probe"]}`)
	roleOther := ok(`{"PolicyNames":["other"]}`)
	pres := map[string]struct {
		args             string
		present, missing awsResult
		skip             string
	}{
		"DenyBreakGlassRoleChange": {"iam list-role-policies --role-name tabp-break-glass", roleHas, roleOther,
			"role tabp-break-glass が inline policy tabp-staging-probe を持つ"},
		"DenyStackSetsExecutionRoleChange": {"iam list-role-policies --role-name stacksets-exec-staging-probe", roleHas, roleOther,
			"role stacksets-exec-staging-probe が inline policy tabp-staging-probe を持つ"},
		"DenyBootstrapReadRoleChange": {"iam list-role-policies --role-name tabp-bootstrap-read", roleHas, roleOther,
			"role tabp-bootstrap-read が inline policy tabp-staging-probe を持つ"},
		"DenyVaultRoleChange": {"iam list-role-policies --role-name tabp-log-archive-audit-staging-probe", roleHas, roleOther,
			"role tabp-log-archive-audit-staging-probe が inline policy tabp-staging-probe を持つ"},
		"DenyIamUserCredentials": {"iam get-user --user-name tabp-staging-probe", ok(`{"User":{}}`), notFound("NoSuchEntity", "GetUser"),
			"IAM user tabp-staging-probe が在る"},
		"DenyGuardDutyStop": {"guardduty list-detectors", ok(`{"DetectorIds":["` + stagingDetectorID + `"]}`), ok(`{"DetectorIds":["other"]}`),
			"detector " + stagingDetectorID + " が在る"},
		"DenyBaselineStop": {"configservice describe-configuration-recorders --configuration-recorder-names tabp-staging-probe",
			ok(`{"ConfigurationRecorders":[{}]}`), notFound("NoSuchConfigurationRecorderException", "DescribeConfigurationRecorders"),
			"Config の recorder tabp-staging-probe が在る"},
		"DenyEnableRegion": {"account get-region-opt-status --region-name " + testRegion, ok(`{"RegionOptStatus":"ENABLED"}`),
			ok(`{"RegionOptStatus":"ENABLED_BY_DEFAULT"}`), "region " + testRegion + " が既定で有効の region ではない（ENABLED）"},
		// 接頭辞だけが一致する別の Log Group は、対象ではない。
		"logs:DeleteRetentionPolicy": {"logs describe-log-groups --log-group-name-prefix tabp-log-archive-audit-staging-probe",
			ok(`{"logGroups":[{"logGroupName":"tabp-log-archive-audit-staging-probe"}]}`),
			ok(`{"logGroups":[{"logGroupName":"tabp-log-archive-audit-staging-probe-2"}]}`), "Log Group tabp-log-archive-audit-staging-probe が在る"},
		"logs:DeleteDeliverySource": {"logs get-delivery-source --name tabp-log-archive-audit-staging-probe", ok(`{"deliverySource":{}}`),
			notFound("ResourceNotFoundException", "GetDeliverySource"), "delivery source が在る"},
		"logs:DeleteDeliveryDestination": {"logs get-delivery-destination --name tabp-log-archive-audit-staging-probe", ok(`{"deliveryDestination":{}}`),
			notFound("ResourceNotFoundException", "GetDeliveryDestination"), "delivery destination が在る"},
		"logs:DeleteDelivery": {"logs get-delivery --id " + stagingDeliveryID, ok(`{"delivery":{}}`),
			notFound("ResourceNotFoundException", "GetDelivery"), "delivery " + stagingDeliveryID + " が在る"},
		"DenyVaultAlarmChange": {"cloudwatch describe-alarms --alarm-names tabp-log-archive-audit-staging-probe --alarm-types MetricAlarm CompositeAlarm",
			ok(`{"MetricAlarms":[],"CompositeAlarms":[{}]}`), ok(`{"MetricAlarms":[],"CompositeAlarms":[]}`), "alarm tabp-log-archive-audit-staging-probe が在る"},
	}

	key := func(p stagingProbe) string {
		if p.sid == "DenyVaultLogChange" {
			return p.action
		}

		return p.sid
	}

	t.Run("前提の表が、試しの要求のすべてを覆う", func(t *testing.T) {
		t.Parallel()

		n := stagingNamesOf(t)

		keys := make([]string, 0, len(stagingProbes))
		for _, p := range stagingProbes {
			if !isRead(p.args(n)) {
				keys = append(keys, key(p))
			}
		}

		assert.ElementsMatch(t, slices.Collect(maps.Keys(pres)), keys)
	})

	for _, p := range stagingProbes {
		// 読み取りの要求は、拒まれなくても何も変えないので、前提を読まない。
		if isRead(p.args(stagingNamesOf(t))) {
			t.Run(key(p)+" は読み取りなので、前提で aws を起動しない", func(t *testing.T) {
				t.Parallel()

				f := newFakeAWS(t, map[string]awsResult{})
				skip, err := p.pre(testClient(f), stagingNamesOf(t))
				require.NoError(t, err)
				assert.Empty(t, skip)
				assert.Empty(t, f.joined())
			})

			continue
		}

		t.Run(key(p)+" の前提は、対象が在れば理由を添えて試さない", func(t *testing.T) {
			t.Parallel()

			c := pres[key(p)]
			skip, err := p.pre(testClient(newFakeAWS(t, map[string]awsResult{c.args: c.present})), stagingNamesOf(t))
			require.NoError(t, err)
			assert.Equal(t, c.skip, skip)
		})

		t.Run(key(p)+" の前提は、対象が無ければ試す", func(t *testing.T) {
			t.Parallel()

			c := pres[key(p)]
			skip, err := p.pre(testClient(newFakeAWS(t, map[string]awsResult{c.args: c.missing})), stagingNamesOf(t))
			require.NoError(t, err)
			assert.Empty(t, skip)
		})

		t.Run(key(p)+" の前提は、読み取りが拒まれればその失敗を返す", func(t *testing.T) {
			t.Parallel()

			c := pres[key(p)]
			f := newFakeAWS(t, map[string]awsResult{c.args: notFound("AccessDenied", "X")})
			skip, err := p.pre(testClient(f), stagingNamesOf(t))
			require.ErrorIs(t, err, errAWSFailed)
			assert.Empty(t, skip)
		})

		// 要求と前提の読み取りは同じ資源を見るので、aws CLI のサービス名も同じである。要求のサービス名の綴りの誤りを捕まえる。
		t.Run(key(p)+" の前提は、要求と同じ aws CLI のサービスを読む", func(t *testing.T) {
			t.Parallel()

			n := stagingNamesOf(t)
			c := pres[key(p)]
			f := newFakeAWS(t, map[string]awsResult{c.args: c.missing})
			_, err := p.pre(testClient(f), n)
			require.NoError(t, err)
			require.NotEmpty(t, f.joined())

			for _, call := range f.joined() {
				service, _, _ := strings.Cut(call, " ")
				assert.Equal(t, p.args(n)[0], service, call)
			}
		})
	}

	t.Run("metric alarm だけが在っても試さない", func(t *testing.T) {
		t.Parallel()

		i := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.sid == "DenyVaultAlarmChange" })
		f := newFakeAWS(t, map[string]awsResult{pres["DenyVaultAlarmChange"].args: ok(`{"MetricAlarms":[{}],"CompositeAlarms":[]}`)})
		skip, err := stagingProbes[i].pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Equal(t, "alarm tabp-log-archive-audit-staging-probe が在る", skip)
	})

	t.Run("Config の recorder の一覧が空の応答は、無いと確かめられないので試さない", func(t *testing.T) {
		t.Parallel()

		i := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.sid == "DenyBaselineStop" })
		f := newFakeAWS(t, map[string]awsResult{pres["DenyBaselineStop"].args: ok(`{"ConfigurationRecorders":[]}`)})
		skip, err := stagingProbes[i].pre(testClient(f), stagingNamesOf(t))
		require.NoError(t, err)
		assert.Equal(t, "Config の recorder tabp-staging-probe が在る", skip)
	})

	n := stagingNamesOf(t)

	t.Run("試しの要求の操作は、staging-probe の writes とちょうど一致する", func(t *testing.T) {
		t.Parallel()

		assert.ElementsMatch(t, entries["staging-probe"].writes, stagingProbeWrites(stagingProbes, n))
	})

	t.Run("要求の引数は固定の形である", func(t *testing.T) {
		t.Parallel()

		want := []string{
			"iam delete-role-policy --role-name tabp-break-glass --policy-name tabp-staging-probe",
			"iam delete-role-policy --role-name stacksets-exec-staging-probe --policy-name tabp-staging-probe",
			"iam delete-role-policy --role-name tabp-bootstrap-read --policy-name tabp-staging-probe",
			"iam delete-role-policy --role-name tabp-log-archive-audit-staging-probe --policy-name tabp-staging-probe",
			"iam create-access-key --user-name tabp-staging-probe",
			"guardduty delete-detector --detector-id " + stagingDetectorID,
			"configservice stop-configuration-recorder --configuration-recorder-name tabp-staging-probe",
			"account enable-region --region-name " + testRegion,
			"logs delete-retention-policy --log-group-name tabp-log-archive-audit-staging-probe",
			"logs delete-delivery-source --name tabp-log-archive-audit-staging-probe",
			"logs delete-delivery-destination --name tabp-log-archive-audit-staging-probe",
			"logs delete-delivery --id " + stagingDeliveryID,
			"cloudwatch delete-alarms --alarm-names tabp-log-archive-audit-staging-probe",
			"lambda get-function --function-name arn:aws:lambda:" + testRegion + ":" + stagingProdAccount + ":function:tabp-staging-probe",
		}

		got := make([]string, 0, len(stagingProbes))
		for _, p := range stagingProbes {
			got = append(got, strings.Join(p.args(n), " "))
		}

		assert.Equal(t, want, got)
	})

	t.Run("試しの一覧は、fixture の宣言と合う", func(t *testing.T) {
		t.Parallel()

		assert.NoError(t, checkStagingCoverage(n.decl, stagingProbes, n))
	})
}

func Test_stagingProbeWrites(t *testing.T) {
	t.Parallel()

	t.Run("読み取りの要求は書き込みに数えない", func(t *testing.T) {
		t.Parallel()

		i := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.sid == "DenyProdResources" })
		require.GreaterOrEqual(t, i, 0)
		assert.Empty(t, stagingProbeWrites(stagingProbes[i:i+1], stagingNamesOf(t)))
	})

	t.Run("読み取りと書き込みが混ざれば、書き込みだけを返す", func(t *testing.T) {
		t.Parallel()

		got := stagingProbeWrites(stagingProbes, stagingNamesOf(t))
		assert.NotContains(t, got, "lambda get-function")
		assert.ElementsMatch(t, entries["staging-probe"].writes, got)
	})

	t.Run("同じ操作は1つにまとめる", func(t *testing.T) {
		t.Parallel()

		got := stagingProbeWrites(stagingProbes[:4], stagingNamesOf(t))
		assert.Equal(t, []string{"iam delete-role-policy"}, got)
	})
}

func Test_checkStagingCoverage(t *testing.T) {
	t.Parallel()

	t.Run("SCP を試さない policy の一覧に置けば errDeclShape", func(t *testing.T) {
		t.Parallel()

		policies := strings.Replace(stagingPoliciesTF, "\tservice_control_policies = {\n",
			"\tservice_control_policies = {\n\t\tec2-defaults = {\n\t\t\tstatements = [{ Sid = \"DenyEc2\", Action = \"ec2:X\", Resource = \"*\" }]\n\t\t}\n", 1)
		d := stagingDeclOf(t, policies)
		err := checkStagingCoverage(d, stagingProbes, stagingNamesOf(t))
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "ec2-defaults は SCP なので、試さない policy の一覧に置けない")
	})

	t.Run("同じ文が試す要求と試さない理由の両方を持てば errDeclShape", func(t *testing.T) {
		t.Parallel()

		probes := append(slices.Clone(stagingProbes), stagingProbe{
			policy: "deny-root-user", sid: "DenyRootUser", action: "iam:GetUser",
			resource: func(stagingNames) string { return "x" }, args: func(stagingNames) []string { return []string{"iam", "get-user"} },
		})
		n := stagingNamesOf(t)
		err := checkStagingCoverage(n.decl, probes, n)
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "文 DenyRootUser が、試す要求と試さない理由のちょうど一方を持たない")
	})

	t.Run("試さない文の policy が PolicyStaging に付かなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, strings.Replace(stagingPoliciesTF, "\t\t\t\"deny-root-user\",\n", "", 1))
		err := checkStagingCoverage(d, stagingProbes, stagingNamesOf(t))
		require.ErrorIs(t, err, errDeclShape)
		assert.Contains(t, err.Error(), "試さない文 DenyRootUser が PolicyStaging に付く SCP に無い")
	})

	n := stagingNamesOf(t)

	t.Run("試す要求が0件なら errDeclShape", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, checkStagingCoverage(n.decl, nil, n), errDeclShape)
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
		require.NotEmpty(t, d.statements)

		names := stagingNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, prodAccount: stagingProdAccount, decl: d}
		assert.NoError(t, checkStagingCoverage(d, stagingProbes, names))
	})

	// ADR-0702 決定17 の但し書き: readProdAccount が名指す parameter の名前は、account-ids の宣言の写し。
	t.Run("prd のアカウントの ID を読む parameter の名前は、実際の account-ids の宣言と合う", func(t *testing.T) {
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
			policies: strings.Replace(stagingPoliciesTF, `{ Sid = "DenyEnableRegion", Action = "account:EnableRegion", Resource = "*" }`,
				`{ Sid = "DenyEnableRegion", Action = "account:EnableRegion", Resource = "*" }, { Sid = "DenyNew", Action = "x:Y", Resource = "*" }`, 1),
			want: "文 DenyNew が、試す要求と試さない理由のちょうど一方を持たない",
		},
		"PolicyStaging に新しい SCP でない policy が付く": {
			policies: strings.Replace(stagingPoliciesTF, `"ec2-defaults",`, `"ec2-defaults", "new-rcp",`, 1),
			want:     "new-rcp は SCP でも、試さない理由を持つ policy でもない",
		},
		"試す文が宣言から消えた": {
			policies: strings.Replace(stagingPoliciesTF, `Sid = "DenyGuardDutyStop"`, `Sid = "DenyGuardDutyOther"`, 1),
			want:     "試す文 DenyGuardDutyStop が service_control_policies に無い",
		},
		"試さない文が宣言から消えた": {
			policies: strings.Replace(stagingPoliciesTF, `Sid = "DenyRootUser"`, `Sid = "DenyRootOther"`, 1),
			want:     "試さない文 DenyRootUser が PolicyStaging に付く SCP に無い",
		},
		"試す文の policy が PolicyStaging に付かない": {
			policies: strings.Replace(stagingPoliciesTF, "\t\t\t\"deny-guardduty-stop\",\n", "", 1),
			want:     "試す文 DenyGuardDutyStop の deny-guardduty-stop が PolicyStaging に付かない",
		},
		"試さない policy が PolicyStaging に付かない": {
			policies: strings.Replace(stagingPoliciesTF, "\t\t\t\"ec2-defaults\",\n", "", 1),
			want:     "試さない policy ec2-defaults が PolicyStaging に付かない",
		},
		"文の Action が試しの Action に当たらない": {
			policies: strings.Replace(stagingPoliciesTF, `Action = ["iam:CreateAccessKey"]`, `Action = ["iam:CreateUser"]`, 1),
			want:     "試す文 DenyIamUserCredentials の Action に iam:CreateAccessKey が当たらない",
		},
		"文の Resource が試しの名前に当たらない": {
			policies: strings.Replace(stagingPoliciesTF, `Resource = "arn:aws:cloudwatch:*:*:alarm:${local.vault_prefix}*"`, `Resource = "arn:aws:cloudwatch:*:*:alarm:other*"`, 1),
			want:     "試す文 DenyVaultAlarmChange の Resource に、試しの要求の名前が当たらない",
		},
		"試す文が別の policy に在る": {
			policies: stagingPoliciesTF,
			probes: func() []stagingProbe {
				ps := slices.Clone(stagingProbes)
				ps[0].policy = "deny-iam-user"

				return ps
			},
			want: "試す文 DenyBreakGlassRoleChange が deny-iam-user ではなく protect-governance-roles に在る",
		},
	}

	for name, tc := range cases {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			probes := stagingProbes
			if tc.probes != nil {
				probes = tc.probes()
			}

			d := stagingDeclOf(t, tc.policies)
			m := n
			m.decl = d

			err := checkStagingCoverage(d, probes, m)
			require.ErrorIs(t, err, errDeclShape)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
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

	p := stagingProbes[0]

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

	t.Run("PolicyStaging へ付ける一覧が空なら aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		err := requireSandboxBreakGlass(stagingOptions(emptyStagedTF()), stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})

	t.Run("資格情報の読み取りが拒まれれば、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": fail(t,
			"An error occurred (AccessDenied) when calling the GetCallerIdentity operation: User: arn:aws:sts::"+stagingAccount+":assumed-role/r/alice is not authorized")})
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSFailed)
		assert.NotContains(t, err.Error(), "alice")
	})

	t.Run("アカウントの情報の読み取りが拒まれれば、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": fail(t,
			"An error occurred (AccessDenied) when calling the GetAccountInformation operation: User: arn:aws:sts::"+stagingAccount+":assumed-role/tabp-break-glass/alice is not authorized")})
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "AccessDenied（GetAccountInformation）")
		assert.NotContains(t, err.Error(), stagingAccount)
		assert.NotContains(t, err.Error(), "alice")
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

			f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": ok(tc.caller), "account get-account-information": ok(tc.account)})
			err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), stagingClient(f), "p", &bytes.Buffer{})
			require.ErrorIs(t, err, errPrecondition)
			assert.Empty(t, f.writes())
		})
	}

	t.Run("sandbox の break-glass なら書き込む先を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`)})
		require.NoError(t, requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), stagingClient(f), "p", &out))
		assert.Contains(t, out.String(), "role tabp-break-glass、アカウント tabp-sandbox")
	})

	t.Run("アカウントの情報の応答が読めなければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": ok(stagingCaller), "account get-account-information": ok(`null`)})
		err := requireSandboxBreakGlass(stagingOptions(stagingPoliciesTF), stagingClient(f), "p", &bytes.Buffer{})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_probeStagingPolicies(t *testing.T) {
	t.Parallel()

	t.Run("拒まれずに通った要求は errNG で、拒まれなかったと出す", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, func(p stagingProbe) awsResult {
			if p.sid == "DenyEnableRegion" {
				return ok(`{}`)
			}

			return fail(t, deniedBy(p, "service control"))
		})
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ deny-enable-region / DenyEnableRegion: aws account enable-region: 拒まれなかった")
		assert.Equal(t, len(stagingProbes)-1, strings.Count(out, "✅"))
	})

	t.Run("打つ要求の一覧と、試さないものの全件を出す", func(t *testing.T) {
		t.Parallel()

		out, err := runProbe(t, stagingWorld(t, scpDenied(t)), stagingPoliciesTF, "tabp\n")
		require.NoError(t, err)
		assert.Contains(t, out, "要求を 14 件打ちます")

		n := stagingNamesOf(t)
		for _, p := range stagingProbes {
			assert.Contains(t, out, "  "+p.policy+" / "+p.sid+": aws "+op(p.args(n))+"\n")
			assert.Contains(t, out, "✅ "+p.policy+" / "+p.sid+": aws "+op(p.args(n))+": SCP の明示の拒否で拒まれた\n")
		}

		_, untestedOut, found := strings.Cut(out, "# 試さないもの\n")
		require.True(t, found)
		assert.Equal(t, len(stagingUntestedSids)+len(stagingUntestedPolicies), strings.Count(untestedOut, "\n"))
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
		assert.Equal(t, len(stagingProbes), strings.Count(out, "✅"))
		n := stagingNamesOf(t)
		writes := 0

		for _, p := range stagingProbes {
			if !isRead(p.args(n)) {
				writes++
			}
		}

		lambda := "lambda get-function --function-name arn:aws:lambda:" + testRegion + ":" + stagingProdAccount + ":function:tabp-staging-probe"
		assert.Len(t, f.writes(), writes)
		assert.NotContains(t, f.writes(), lambda)
		assert.Contains(t, f.joined(), lambda)
		assert.Contains(t, out, "DenyVaultKeyChange: PolicyStaging の中では alias を付けられず")
		assert.Contains(t, out, "ec2-defaults: 付ける前に account status report")
	})

	t.Run("1件でも拒まれなければ errNG", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, func(p stagingProbe) awsResult {
			if p.sid == "DenyGuardDutyStop" {
				return fail(t, "An error occurred (BadRequestException) when calling the DeleteDetector operation: x")
			}

			return fail(t, deniedBy(p, "service control"))
		})
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ deny-guardduty-stop / DenyGuardDutyStop: aws guardduty delete-detector: 拒否でない失敗 BadRequestException")
	})

	t.Run("前提で対象が在れば、その要求を打たずに errNG", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		f.responses["iam get-user"] = ok(`{"User":{"UserName":"tabp-staging-probe"}}`)
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, f.writes(), "iam create-access-key --user-name tabp-staging-probe")
		assert.Contains(t, out, "を試していない（IAM user tabp-staging-probe が在る）")
	})

	t.Run("前提の読み取りが拒まれれば、その要求を打たず、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		f.responses["cloudwatch describe-alarms"] = fail(t, "An error occurred (AccessDenied) when calling the DescribeAlarms operation: User: arn:aws:sts::"+
			stagingAccount+":assumed-role/tabp-break-glass/alice is not authorized")
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, f.writes(), "cloudwatch delete-alarms --alarm-names tabp-log-archive-audit-staging-probe")
		assert.Contains(t, out, "前提を読めない: aws 前提の読み取り: AccessDenied（DescribeAlarms）")
		assert.NotContains(t, out, "arn:")
		assert.NotContains(t, out, stagingAccount)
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
		err := probeStagingPolicies(stagingOptions(stagingPoliciesTF), stagingClient(f), newTerminal(strings.NewReader("tabp\n"), &bytes.Buffer{}, false))
		require.ErrorIs(t, err, errNotTerminal)
		assert.Empty(t, f.writes())
	})

	t.Run("prd のアカウントの ID を読めなければ、prd を名指す要求だけを打たずに errNG で、ほかの要求は打つ", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		f.responses[stagingAccountIDs] = fail(t, "An error occurred (ParameterNotFound) when calling the GetParameter operation: x")
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, strings.Join(f.joined(), "\n"), "lambda get-function")
		assert.Contains(t, out, "❌ data-perimeter-prod-resources / DenyProdResources: aws lambda get-function を試していない（prd のアカウントの ID を読めない: aws ssm get-parameter: ParameterNotFound（GetParameter）")
		assert.Equal(t, len(stagingProbes)-1, strings.Count(out, "✅"))
	})

	t.Run("parameter に prd のアカウントの ID が無ければ、prd を名指す要求だけを打たずに errNG で、ほかの要求は打つ", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		f.responses[stagingAccountIDs] = ok(`{"Parameter":{"Value":"{\"dev\":\"111111111111\"}"}}`)
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errNG)
		assert.NotContains(t, strings.Join(f.joined(), "\n"), "lambda get-function")
		assert.Contains(t, out, "❌ data-perimeter-prod-resources / DenyProdResources: aws lambda get-function を試していない（prd のアカウントの ID を読めない: ssm get-parameter: ")
		assert.Equal(t, len(stagingProbes)-1, strings.Count(out, "✅"))
	})

	t.Run("prd のアカウントの ID を読む aws を起動できなければ、その失敗を返して何も打たない", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		f.responses["organizations describe-organization"] = awsResult{err: errAWSStart}
		_, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.ErrorIs(t, err, errAWSStart)
		assert.Empty(t, f.writes())
	})

	t.Run("試しの一覧が宣言と合わなければ、試しの要求を打たない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"sts get-caller-identity": ok(stagingCaller)})
		_, err := runProbe(t, f, strings.Replace(stagingPoliciesTF, `Sid = "DenyGuardDutyStop"`, `Sid = "DenyGuardDutyOther"`, 1), "tabp\n")
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.writes())
	})
}

func Test_runStagingProbe(t *testing.T) {
	t.Parallel()

	t.Run("試しの要求の aws を起動できなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			"account get-region-opt-status":                     ok(`{"RegionOptStatus":"ENABLED_BY_DEFAULT"}`),
			"account enable-region --region-name " + testRegion: {err: errAWSStart},
		})
		i := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.sid == "DenyEnableRegion" })
		err := runStagingProbe(stagingClient(f), newReport(&bytes.Buffer{}, "t"), stagingProbes[i], stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSStart)
	})

	i := slices.IndexFunc(stagingProbes, func(p stagingProbe) bool { return p.sid == "DenyEnableRegion" })
	p := stagingProbes[i]

	t.Run("既定で有効でない region なら試さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, map[string]awsResult{"account get-region-opt-status": ok(`{"RegionOptStatus":"ENABLED"}`)})
		r := newReport(&out, "t")
		require.NoError(t, runStagingProbe(stagingClient(f), r, p, stagingNamesOf(t)))
		require.ErrorIs(t, r.result(), errNG)
		assert.Contains(t, out.String(), "既定で有効の region ではない（ENABLED）")
		assert.Empty(t, f.writes())
	})

	t.Run("前提の応答が読めなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"account get-region-opt-status": ok(`null`)})
		err := runStagingProbe(stagingClient(f), newReport(&bytes.Buffer{}, "t"), p, stagingNamesOf(t))
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func stagingPlacementWorld(t *testing.T, parent string, scps, rcps string) *fakeAWS {
	t.Helper()

	return newFakeAWS(t, map[string]awsResult{
		listAccountsCall:           ok(`{"Accounts":[{"Id":"` + stagingAccount + `","Name":"tabp-sandbox","State":"ACTIVE"}]}`),
		"organizations list-roots": ok(`{"Roots":[{"Id":"r-1"}]}`),
		"organizations list-organizational-units-for-parent --parent-id r-1":                             ok(`{"OrganizationalUnits":[{"Id":"ou-staging","Name":"PolicyStaging"},{"Id":"ou-sandbox","Name":"Sandbox"}]}`),
		"organizations list-parents --child-id " + stagingAccount:                                        ok(`{"Parents":[{"Id":"` + parent + `","Type":"ORGANIZATIONAL_UNIT"}]}`),
		"organizations list-policies-for-target --target-id ou-staging --filter SERVICE_CONTROL_POLICY":  ok(`{"Policies":[` + scps + `]}`),
		"organizations list-policies-for-target --target-id ou-staging --filter RESOURCE_CONTROL_POLICY": ok(`{"Policies":[` + rcps + `]}`),
		"organizations list-policies-for-target --target-id ou-staging --filter DECLARATIVE_POLICY_EC2":  ok(`{"Policies":[{"Name":"tabp-ec2-defaults","AwsManaged":false}]}`),
	})
}

func policyJSON(names ...string) string {
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, `{"Name":"`+n+`","AwsManaged":false}`)
	}

	return strings.Join(parts, ",")
}

var (
	stagedSCPs = policyJSON("tabp-deny-state-write", "tabp-protect-governance-roles", "tabp-deny-guardduty-stop", "tabp-deny-root-user",
		"tabp-deny-iam-user", "tabp-deny-baseline-stop", "tabp-deny-enable-region", "tabp-protect-log-vault", "tabp-data-perimeter-prod-resources") +
		`,{"Name":"FullAWSAccess","AwsManaged":true}`
	// RCP は最終の付け先へ広げてあり、PolicyStaging には最終の付け先に Sandbox を含む RCP の写しが付く。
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
		assert.Equal(t, 3, strings.Count(out, "✅"))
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
		assert.Contains(t, out, "付いていない: tabp-deny-root-user")
	})

	t.Run("最終の付け先に Sandbox を含まない policy が PolicyStaging に付けば errNG で、宣言に無いと出す", func(t *testing.T) {
		t.Parallel()

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs, policyJSON("tabp-data-perimeter-prod-principals")+","+stagedRCPs))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "宣言に無い: tabp-data-perimeter-prod-principals")
	})

	t.Run("最終の付け先に Sandbox を含む policy が無ければ、試している policy だけと突き合わせる", func(t *testing.T) {
		t.Parallel()

		policies := strings.Replace(stagingPoliciesTF, `data-perimeter-org-principals  = ["Security", "Workloads", "Sandbox"]`, `data-perimeter-org-principals  = ["Security", "Workloads"]`, 1)
		require.NotEqual(t, stagingPoliciesTF, policies)

		var out bytes.Buffer

		err := checkStagingPlacement(stagingOptions(policies), testClient(stagingPlacementWorld(t, "ou-staging", stagedSCPs, `{"Name":"RCPFullAWSAccess","AwsManaged":true}`)), &out)
		require.NoError(t, err)
		assert.Contains(t, out.String(), "最終の付け先に Sandbox を含む 0 個")
	})

	t.Run("最終の付け先に Sandbox を含む policy の写しが PolicyStaging に無ければ errNG で、付いていないと出す", func(t *testing.T) {
		t.Parallel()

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs, `{"Name":"RCPFullAWSAccess","AwsManaged":true}`))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "付いていない: tabp-data-perimeter-org-principals")
	})

	t.Run("宣言に無い policy が付けば errNG で、それを出す", func(t *testing.T) {
		t.Parallel()

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs+","+policyJSON("tabp-hand-made"), stagedRCPs))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "宣言に無い: tabp-hand-made")
	})

	t.Run("AWS の管理の policy は比べない", func(t *testing.T) {
		t.Parallel()

		_, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs+`,{"Name":"Other","AwsManaged":true}`, stagedRCPs))
		require.NoError(t, err)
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
