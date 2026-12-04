package main

import (
	"bytes"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	stagingAccount = "444444444444"
	stagingCaller  = `{"Account":"` + stagingAccount + `","Arn":"arn:aws:sts::` + stagingAccount + `:assumed-role/tabp-break-glass/alice"}`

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
			statements = [{ Sid = "DenyBaselineStop", Action = ["ec2:DisableEbsEncryptionByDefault"], Resource = "*", Condition = local.vault_exception }]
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
			"data-perimeter-org-principals",
			"data-perimeter-prod-principals",
			"ec2-defaults",
		] : "${k}/policy-staging" => { policy = k, target_id = aws_organizations_organizational_unit.top["PolicyStaging"].id } },
	)
}
`
)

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

	return stagingNames{partition: "aws", account: stagingAccount, region: testRegion, project: testProject, decl: stagingDeclOf(t, stagingPoliciesTF)}
}

// deniedBy は、p の要求が、reason の種類の policy の明示の拒否で拒まれた aws CLI の stderr。reason が空なら種類を載せない。
func deniedBy(p stagingProbe, reason string) string {
	s := "An error occurred (" + map[bool]string{true: "UnauthorizedOperation", false: "AccessDenied"}[p.operation == "DisableEbsEncryptionByDefault"] +
		") when calling the " + p.operation + " operation: User: arn:aws:sts::" + stagingAccount + ":assumed-role/tabp-break-glass/alice" +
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
		"sts get-caller-identity":         ok(stagingCaller),
		"account get-account-information": ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`),
		"iam list-role-policies":          fail(t, "An error occurred (NoSuchEntity) when calling the ListRolePolicies operation: x"),
		"iam get-user":                    fail(t, "An error occurred (NoSuchEntity) when calling the GetUser operation: x"),
		"guardduty list-detectors":        ok(`{"DetectorIds":[]}`),
		"account get-region-opt-status":   ok(`{"RegionName":"` + testRegion + `","RegionOptStatus":"ENABLED_BY_DEFAULT"}`),
		"logs describe-log-groups":        ok(`{"logGroups":[]}`),
		"logs get-delivery-source":        fail(t, "An error occurred (ResourceNotFoundException) when calling the GetDeliverySource operation: x"),
		"logs get-delivery-destination":   fail(t, "An error occurred (ResourceNotFoundException) when calling the GetDeliveryDestination operation: x"),
		"logs get-delivery":               fail(t, "An error occurred (ResourceNotFoundException) when calling the GetDelivery operation: x"),
		"cloudwatch describe-alarms":      ok(`{"MetricAlarms":[],"CompositeAlarms":[]}`),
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

	t.Run("PolicyStaging の policy、SCP の文、role と保管庫の名前を読む", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, stagingPoliciesTF)
		assert.Len(t, d.staged, 12)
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

	head, _, found := strings.Cut(stagingPoliciesTF, `{ for k in [`)
	require.True(t, found)

	degenerate := map[string]string{
		"PolicyStaging へ付ける for 式が無い":  strings.Replace(stagingPoliciesTF, `"${k}/policy-staging"`, `"${k}/other"`, 1),
		"PolicyStaging へ付ける一覧が空":       head + `{ for k in [] : "${k}/policy-staging" => {} },` + "\n\t)\n}\n",
		"Sid が literal でない":            strings.Replace(stagingPoliciesTF, `Sid = "DenyGuardDutyStop"`, `Sid = local.vault_prefix`, 1),
		"Action が無い":                   strings.Replace(stagingPoliciesTF, `Action = ["guardduty:DeleteDetector"], `, ``, 1),
		"Resource が評価できない":             strings.Replace(stagingPoliciesTF, `Resource = local.stacksets_exec_role_arn_pattern`, `Resource = local.nothing`, 1),
		"Sid が2つ在る":                    strings.Replace(stagingPoliciesTF, `Sid = "DenyEnableRegion"`, `Sid = "DenyGuardDutyStop"`, 1),
		"service_control_policies が無い": strings.Replace(stagingPoliciesTF, "service_control_policies =", "other_policies =", 1),
		"statements が空":                strings.Replace(stagingPoliciesTF, `statements = [{ Sid = "DenyRootUser", Action = "*", Resource = "*" }]`, `statements = []`, 1),
	}

	for name, policies := range degenerate {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readStagingDecl(readFiles(stagingFiles(policies)), testUsecase, testProject)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_readStagedPolicies(t *testing.T) {
	t.Parallel()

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
	})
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

	t.Run("policy ごとの Sid を宣言の順に持つ", func(t *testing.T) {
		t.Parallel()

		d := stagingDeclOf(t, stagingPoliciesTF)
		assert.Equal(t, []string{"DenyBreakGlassRoleChange", "DenyStackSetsExecutionRoleChange", "DenyBootstrapReadRoleChange"}, d.sids["protect-governance-roles"])
	})
}

func Test_readStatement(t *testing.T) {
	t.Parallel()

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

func Test_roleARN(t *testing.T) {
	t.Parallel()

	t.Run("path を含む role の ARN", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "arn:aws:iam::"+stagingAccount+":role/break-glass/r", roleARN(stagingNamesOf(t), "/break-glass/", "r"))
	})
}

func Test_deleteRolePolicyProbe(t *testing.T) {
	t.Parallel()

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

	n := stagingNamesOf(t)

	t.Run("試しの要求の操作は、staging-probe の writes とちょうど一致する", func(t *testing.T) {
		t.Parallel()

		assert.ElementsMatch(t, entries["staging-probe"].writes, stagingProbeWrites(stagingProbes, n))
	})

	t.Run("要求の引数は、拒まれなくても何も変えない固定の形である", func(t *testing.T) {
		t.Parallel()

		want := []string{
			"iam delete-role-policy --role-name tabp-break-glass --policy-name tabp-staging-probe",
			"iam delete-role-policy --role-name stacksets-exec-staging-probe --policy-name tabp-staging-probe",
			"iam delete-role-policy --role-name tabp-bootstrap-read --policy-name tabp-staging-probe",
			"iam delete-role-policy --role-name tabp-log-archive-audit-staging-probe --policy-name tabp-staging-probe",
			"iam create-access-key --user-name tabp-staging-probe",
			"guardduty delete-detector --detector-id " + stagingDetectorID,
			"ec2 disable-ebs-encryption-by-default --dry-run",
			"account enable-region --region-name " + testRegion,
			"logs delete-retention-policy --log-group-name tabp-log-archive-audit-staging-probe",
			"logs delete-delivery-source --name tabp-log-archive-audit-staging-probe",
			"logs delete-delivery-destination --name tabp-log-archive-audit-staging-probe",
			"logs delete-delivery --id " + stagingDeliveryID,
			"cloudwatch delete-alarms --alarm-names tabp-log-archive-audit-staging-probe",
		}

		got := make([]string, 0, len(stagingProbes))
		for _, p := range stagingProbes {
			got = append(got, strings.Join(p.args(n), " "))
		}

		assert.Equal(t, want, got)
	})

	t.Run("試しの要求は、どれも打つ前に前提を読む", func(t *testing.T) {
		t.Parallel()

		for _, p := range stagingProbes {
			assert.NotNil(t, p.pre, p.sid)
		}
	})

	t.Run("試しの一覧は、fixture の宣言と合う", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, checkStagingCoverage(n.decl, stagingProbes, n))
	})
}

func Test_stagingProbeWrites(t *testing.T) {
	t.Parallel()

	t.Run("同じ操作は1つにまとめる", func(t *testing.T) {
		t.Parallel()

		got := stagingProbeWrites(stagingProbes[:4], stagingNamesOf(t))
		assert.Equal(t, []string{"iam delete-role-policy"}, got)
	})
}

func Test_checkStagingCoverage(t *testing.T) {
	t.Parallel()

	n := stagingNamesOf(t)

	t.Run("試す要求が0件なら errDeclShape", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, checkStagingCoverage(n.decl, nil, n), errDeclShape)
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
		"SCP の明示の拒否は拒否":            {func(t *testing.T) awsResult { return fail(t, deniedBy(p, "service control")) }, true, "SCP の明示の拒否"},
		"種類を載せない拒否は、SCP と区別しない拒否":  {func(t *testing.T) awsResult { return fail(t, deniedBy(p, "")) }, true, "SCP の拒否と区別しない"},
		"RCP の拒否は拒否でない":            {func(t *testing.T) awsResult { return fail(t, deniedBy(p, "resource control")) }, false, "RCP が拒んだ"},
		"identity-based の拒否は拒否でない": {func(t *testing.T) awsResult { return fail(t, deniedBy(p, "identity-based")) }, false, "explicit:identity-based"},
		"成功は拒否でない":                 {func(*testing.T) awsResult { return ok(`{}`) }, false, "拒まれなかった"},
		"dry-run の通過は拒否でない": {func(t *testing.T) awsResult {
			return fail(t, "An error occurred (DryRunOperation) when calling the DeleteRolePolicy operation: would have succeeded")
		}, false, "dry-run が通った"},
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

	t.Run("すべて SCP に拒まれれば通し、試さないものを理由つきで出す", func(t *testing.T) {
		t.Parallel()

		f := stagingWorld(t, scpDenied(t))
		out, err := runProbe(t, f, stagingPoliciesTF, "tabp\n")
		require.NoError(t, err)
		assert.Equal(t, len(stagingProbes), strings.Count(out, "✅"))
		assert.Len(t, f.writes(), len(stagingProbes))
		assert.Contains(t, out, "DenyVaultKeyChange: PolicyStaging の RCP")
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
		require.Error(t, err)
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
	stagedRCPs = policyJSON("tabp-data-perimeter-org-principals", "tabp-data-perimeter-prod-principals") + `,{"Name":"RCPFullAWSAccess","AwsManaged":true}`
)

func runPlacement(t *testing.T, f *fakeAWS) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := checkStagingPlacement(stagingOptions(stagingPoliciesTF), testClient(f), &out)

	return out.String(), err
}

func Test_checkStagingPlacement(t *testing.T) {
	t.Parallel()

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

		out, err := runPlacement(t, stagingPlacementWorld(t, "ou-staging", stagedSCPs, policyJSON("tabp-data-perimeter-org-principals")))
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "付いていない: tabp-data-perimeter-prod-principals")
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

	t.Run("宣言を読めなければ aws を起動しない", func(t *testing.T) {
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
