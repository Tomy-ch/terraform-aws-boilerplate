package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	inspectorDelegatedTF = `resource "aws_inspector2_delegated_admin_account" "this" {
	for_each = var.delegated_admin_regions

	region     = each.key
	account_id = aws_organizations_account.this["security"].id
}
`
	inspectorUsecaseTF = `module "organization" {
	source = "./internal/organization"

	delegated_admin_regions = module.default_regions.by_partition[data.aws_partition.current.partition]
}

module "default_regions" {
	source = "../../modules/default-regions"
}
`
	inspectorAccounts    = `{"Id":"111111111111","Name":"tabp-admin","State":"ACTIVE"},{"Id":"222222222222","Name":"tabp-security","State":"ACTIVE"}`
	inspectorListAdmins  = "inspector2 list-delegated-admin-accounts"
	inspectorOrgAdmins   = "organizations list-delegated-administrators --service-principal inspector2.amazonaws.com"
	inspectorGetRole     = "iam get-role --role-name AWSServiceRoleForAmazonInspector2"
	inspectorGetPolicy   = "organizations describe-resource-policy"
	inspectorAccess      = "organizations list-aws-service-access-for-organization"
	inspectorAdminJSON   = `{"delegatedAdminAccounts":[{"accountId":"222222222222","status":"ENABLED"}]}`
	inspectorNoAdminJSON = `{"delegatedAdminAccounts":[]}`
	inspectorPolicyJSON  = `{"ResourcePolicy":{"ResourcePolicySummary":{"Id":"rp-1"}}}`
)

func inspectorFiles() map[string]string {
	return map[string]string{
		path.Join(testUsecase, delegatedFile): inspectorDelegatedTF,
		path.Join(testUsecase, usecaseFile):   inspectorUsecaseTF,
		abRegionsPath:                         abRegionsTF,
	}
}

// inspectorWorld は、前提がすべて成り立つ世界。委任管理者の指定は、どのリージョンでも security のアカウントだけで ENABLED。
func inspectorWorld(t *testing.T) *fakeAWS {
	t.Helper()

	return newFakeAWS(t, map[string]awsResult{
		"sts get-caller-identity":             ok(`{"Account":"111111111111","Arn":"arn:aws:iam::111111111111:user/alice"}`),
		"organizations describe-organization": ok(`{"Organization":{"MasterAccountId":"111111111111"}}`),
		"organizations list-accounts":         ok(`{"Accounts":[` + inspectorAccounts + `]}`),
		inspectorAccess:                       ok(`{"EnabledServicePrincipals":[{"ServicePrincipal":"inspector2.amazonaws.com"}]}`),
		inspectorOrgAdmins:                    ok(`{"DelegatedAdministrators":[{"Id":"222222222222"}]}`),
		inspectorListAdmins:                   ok(inspectorAdminJSON),
		inspectorGetRole:                      ok(`{"Role":{"RoleName":"AWSServiceRoleForAmazonInspector2"}}`),
		inspectorGetPolicy:                    fail(t, "An error occurred (ResourcePolicyNotFoundException) when calling the DescribeResourcePolicy operation"),
		listRoots:                             ok(rootsJSON),
	})
}

func calledRegions(f *fakeAWS, operation string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out []string

	for _, c := range f.calls {
		if op(c) == operation {
			out = append(out, c[len(c)-1])
		}
	}

	return out
}

func Test_readInspectorShape(t *testing.T) {
	t.Parallel()

	t.Run("委任先の env と、指定を置くリージョンの集合を読む", func(t *testing.T) {
		t.Parallel()

		got, err := readInspectorShape(testOptionsUC(inspectorFiles()))
		require.NoError(t, err)
		assert.Equal(t, inspectorShape{env: "security", regions: map[string][]string{"aws": {"ap-northeast-1", "us-east-1"}}}, got)
	})

	// 実際の organization-baseline は、指定を使うリージョン（provider のリージョンと us-east-1）に置く（repository-wide/ADR-0209）。
	t.Run("実際の organization-baseline から、-region と us-east-1 を読む", func(t *testing.T) {
		t.Parallel()

		_, self, _, ok := runtime.Caller(0)
		require.True(t, ok)

		o := testOptions()
		o.usecase = filepath.Join(filepath.Dir(self), "..", "..", "usecases", "organization-baseline")
		o.readFile = os.ReadFile
		o.region = "eu-west-2"

		got, err := readInspectorShape(o)
		require.NoError(t, err)
		assert.Equal(t, inspectorShape{env: "security", regions: map[string][]string{"aws": {"eu-west-2", "us-east-1"}}}, got)
	})

	replaced := func(name, old, repl string) map[string]string {
		files := inspectorFiles()
		require.Contains(t, files[name], old)
		files[name] = strings.Replace(files[name], old, repl, 1)

		return files
	}

	delegated, usecase := path.Join(testUsecase, delegatedFile), path.Join(testUsecase, usecaseFile)

	for name, files := range map[string]map[string]string{
		"指定の resource が無ければ":                   replaced(delegated, "aws_inspector2_delegated_admin_account", "aws_guardduty_organization_admin_account"),
		"指定の resource が2つなら":                   replaced(delegated, inspectorDelegatedTF, inspectorDelegatedTF+strings.Replace(inspectorDelegatedTF, `"this"`, `"other"`, 1)),
		"for_each が無ければ":                       replaced(delegated, "for_each = var.delegated_admin_regions", ""),
		"for_each が別の variable なら":             replaced(delegated, "var.delegated_admin_regions", "var.other_regions"),
		"for_each が literal の集合なら":             replaced(delegated, "var.delegated_admin_regions", `toset(["us-east-1"])`),
		"region が無ければ":                         replaced(delegated, "region     = each.key", ""),
		"region が each.key でなければ":              replaced(delegated, "region     = each.key", `region     = "us-east-1"`),
		"account_id がアカウントの参照でなければ":            replaced(delegated, `aws_organizations_account.this["security"].id`, `"222222222222"`),
		"internal/organization の module が無ければ": replaced(usecase, `"./internal/organization"`, `"./internal/other"`),
		"delegated_admin_regions を渡していなければ":    replaced(usecase, "delegated_admin_regions = module.default_regions.by_partition[data.aws_partition.current.partition]", ""),
		"delegated_admin_regions が literal なら": replaced(usecase, "module.default_regions.by_partition[data.aws_partition.current.partition]", `toset(["us-east-1"])`),
		"リージョンの集合が空なら":                         replaced(abRegionsPath, `toset(["ap-northeast-1", "us-east-1"])`, "toset([])"),
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readInspectorShape(testOptionsUC(files))
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	for _, name := range []string{delegated, usecase, abRegionsPath} {
		t.Run(name+" を読めなければ errHCL", func(t *testing.T) {
			t.Parallel()

			files := inspectorFiles()
			delete(files, name)
			_, err := readInspectorShape(testOptionsUC(files))
			require.ErrorIs(t, err, errHCL)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func Test_isVariableRef(t *testing.T) {
	t.Parallel()

	for src, want := range map[string]bool{
		"x = var.regions":          true,
		"x = var.other":            false,
		"x = var.regions.aws":      false,
		"x = local.regions":        false,
		"x = var.regions[0]":       false,
		`x = toset(["us-east-1"])`: false,
	} {
		t.Run(src, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, isVariableRef(parseBody(t, src).Attributes["x"], "regions"))
		})
	}

	t.Run("attribute が無ければ false", func(t *testing.T) {
		t.Parallel()
		assert.False(t, isVariableRef(nil, "regions"))
	})
}

func Test_isEachKey(t *testing.T) {
	t.Parallel()

	for src, want := range map[string]bool{
		"x = each.key":        true,
		"x = each.value":      false,
		"x = each.key.name":   false,
		"x = var.key":         false,
		`x = "us-east-1"`:     false,
		"x = lower(each.key)": false,
	} {
		t.Run(src, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, want, isEachKey(parseBody(t, src).Attributes["x"]))
		})
	}

	t.Run("attribute が無ければ false", func(t *testing.T) {
		t.Parallel()
		assert.False(t, isEachKey(nil))
	})
}

func Test_managementPartition(t *testing.T) {
	t.Parallel()

	world := func(t *testing.T, caller, master string) *fakeAWS {
		t.Helper()

		return newFakeAWS(t, map[string]awsResult{
			"sts get-caller-identity":             ok(caller),
			"organizations describe-organization": ok(master),
		})
	}

	const mgmt = `{"Organization":{"MasterAccountId":"111111111111"}}`

	t.Run("管理アカウントの資格情報なら、ARN の partition を返す", func(t *testing.T) {
		t.Parallel()

		got, err := managementPartition(testClient(world(t, `{"Account":"111111111111","Arn":"arn:aws-us-gov:iam::111111111111:user/alice"}`, mgmt)))
		require.NoError(t, err)
		assert.Equal(t, "aws-us-gov", got)
	})

	t.Run("メンバーアカウントの資格情報なら errPrecondition", func(t *testing.T) {
		t.Parallel()

		_, err := managementPartition(testClient(world(t, `{"Account":"222222222222","Arn":"arn:aws:sts::222222222222:assumed-role/r/alice"}`, mgmt)))
		require.ErrorIs(t, err, errPrecondition)
	})

	for name, caller := range map[string]string{
		"Account の無い応答は":      `{"Arn":"arn:aws:iam::111111111111:user/alice"}`,
		"ARN の無い応答は":          `{"Account":"111111111111"}`,
		"ARN の形でない応答は":        `{"Account":"111111111111","Arn":"alice"}`,
		"partition の空の ARN は": `{"Account":"111111111111","Arn":"arn::iam::111111111111:user/alice"}`,
	} {
		t.Run(name+" errAWSResponse で、組織を読まない", func(t *testing.T) {
			t.Parallel()

			f := world(t, caller, mgmt)
			_, err := managementPartition(testClient(f))
			require.ErrorIs(t, err, errAWSResponse)
			assert.Equal(t, []string{"sts get-caller-identity"}, f.ops())
		})
	}

	t.Run("管理アカウントの ID の無い応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := managementPartition(testClient(world(t, `{"Account":"111111111111","Arn":"arn:aws:iam::111111111111:user/alice"}`, `{"Organization":{}}`)))
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_hasOrgResourcePolicy(t *testing.T) {
	t.Parallel()

	has := func(t *testing.T, r awsResult) (bool, error) {
		t.Helper()

		return hasOrgResourcePolicy(testClient(newFakeAWS(t, map[string]awsResult{inspectorGetPolicy: r})))
	}

	t.Run("policy の Id が在れば true", func(t *testing.T) {
		t.Parallel()

		got, err := has(t, ok(inspectorPolicyJSON))
		require.NoError(t, err)
		assert.True(t, got)
	})

	t.Run("error code が ResourcePolicyNotFoundException なら false", func(t *testing.T) {
		t.Parallel()

		got, err := has(t, fail(t, "An error occurred (ResourcePolicyNotFoundException) when calling the DescribeResourcePolicy operation: none"))
		require.NoError(t, err)
		assert.False(t, got)
	})

	for name, stdout := range map[string]string{
		"空の object の応答は":     `{}`,
		"Id の無い policy の応答は": `{"ResourcePolicy":{"ResourcePolicySummary":{}}}`,
	} {
		t.Run(name+" errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := has(t, ok(stdout))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	for name, stderr := range map[string]string{
		"拒否の文の中に無いことの code が現れても": "An error occurred (AccessDeniedException) when calling the DescribeResourcePolicy operation: ResourcePolicyNotFoundException",
		"code を読めない失敗は":           "ResourcePolicyNotFoundException",
		"ほかの code の失敗は":           "An error occurred (ThrottlingException) when calling the DescribeResourcePolicy operation",
	} {
		t.Run(name+"、無いと読まずに errAWSFailed", func(t *testing.T) {
			t.Parallel()

			got, err := has(t, fail(t, stderr))
			require.ErrorIs(t, err, errAWSFailed)
			assert.False(t, got)
		})
	}

	t.Run("起動の失敗は errAWSStart", func(t *testing.T) {
		t.Parallel()

		_, err := has(t, awsResult{err: os.ErrNotExist})
		require.ErrorIs(t, err, errAWSStart)
	})
}

func Test_failedWithCode(t *testing.T) {
	t.Parallel()

	failed := func(t *testing.T, stderr string) error {
		t.Helper()

		_, err := testClient(newFakeAWS(t, map[string]awsResult{inspectorGetRole: fail(t, stderr)})).call("", strings.Fields(inspectorGetRole)...)
		require.ErrorIs(t, err, errAWSFailed)

		return err
	}

	t.Run("失敗の error code が一致すれば true", func(t *testing.T) {
		t.Parallel()
		assert.True(t, failedWithCode(failed(t, "An error occurred (NoSuchEntity) when calling the GetRole operation: x"), "NoSuchEntity", "GetRole"))
	})

	t.Run("失敗の文の中に語が現れるだけなら false", func(t *testing.T) {
		t.Parallel()
		assert.False(t, failedWithCode(failed(t, "An error occurred (AccessDenied) when calling the GetRole operation: NoSuchEntity"), "NoSuchEntity", "GetRole"))
	})

	t.Run("code を読めない失敗は false", func(t *testing.T) {
		t.Parallel()
		assert.False(t, failedWithCode(failed(t, "NoSuchEntity"), "NoSuchEntity", "GetRole"))
	})

	t.Run("code が一致しても、別の操作の失敗なら false", func(t *testing.T) {
		t.Parallel()
		assert.False(t, failedWithCode(failed(t, "An error occurred (NoSuchEntity) when calling the AssumeRole operation: x"), "NoSuchEntity", "GetRole"))
	})

	t.Run("最初の失敗が別の code なら、後ろに同じ形の文が続いても false", func(t *testing.T) {
		t.Parallel()
		assert.False(t, failedWithCode(failed(t, "An error occurred (AccessDenied) when calling the GetRole operation: An error occurred (NoSuchEntity) when calling the GetRole operation: x"), "NoSuchEntity", "GetRole"))
	})

	t.Run("aws の失敗でない error は、文が同じ形でも false", func(t *testing.T) {
		t.Parallel()
		assert.False(t, failedWithCode(xerrors.New("An error occurred (NoSuchEntity) when calling the GetRole operation: x"), "NoSuchEntity", "GetRole"))
	})
}

func Test_hasInspectorRole(t *testing.T) {
	t.Parallel()

	has := func(t *testing.T, r awsResult) (bool, error) {
		t.Helper()

		return hasInspectorRole(testClient(newFakeAWS(t, map[string]awsResult{inspectorGetRole: r})))
	}

	t.Run("role が在れば true", func(t *testing.T) {
		t.Parallel()

		got, err := has(t, ok(`{"Role":{"RoleName":"AWSServiceRoleForAmazonInspector2"}}`))
		require.NoError(t, err)
		assert.True(t, got)
	})

	t.Run("error code が NoSuchEntity なら false", func(t *testing.T) {
		t.Parallel()

		got, err := has(t, fail(t, "An error occurred (NoSuchEntity) when calling the GetRole operation: not found"))
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("拒否の詳細に NoSuchEntity が現れても、無いと読まずに errAWSFailed", func(t *testing.T) {
		t.Parallel()

		got, err := has(t, fail(t, "An error occurred (AccessDenied) when calling the GetRole operation: NoSuchEntity"))
		require.ErrorIs(t, err, errAWSFailed)
		assert.False(t, got)
	})

	for name, stdout := range map[string]string{
		"RoleName の無い応答は": `{"Role":{}}`,
		"別の role の応答は":    `{"Role":{"RoleName":"AWSServiceRoleForConfig"}}`,
	} {
		t.Run(name+" errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := has(t, ok(stdout))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_inspectorPolicyTypeStatus(t *testing.T) {
	t.Parallel()

	root := func(t *testing.T, types string) orgRoot {
		t.Helper()

		var r orgRoot
		require.NoError(t, json.Unmarshal([]byte(`{"Id":"r-1","PolicyTypes":[`+types+`]}`), &r))

		return r
	}

	for name, tc := range map[string]struct{ types, want string }{
		"型が一覧に無ければ「無い」":   {`{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"}`, "無い"},
		"一覧が空なら「無い」":      {``, "無い"},
		"型が在れば、その Status": {`{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"},{"Type":"INSPECTOR_POLICY","Status":"PENDING_ENABLE"}`, "PENDING_ENABLE"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := inspectorPolicyTypeStatus(root(t, tc.types))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	for name, types := range map[string]string{
		"Status の無い型は": `{"Type":"INSPECTOR_POLICY"}`,
		"同じ型が2つ在れば":    `{"Type":"INSPECTOR_POLICY","Status":"ENABLED"},{"Type":"INSPECTOR_POLICY","Status":"ENABLED"}`,
	} {
		t.Run(name+" errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := inspectorPolicyTypeStatus(root(t, types))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_inspectorAdmins(t *testing.T) {
	t.Parallel()

	t.Run("渡した region の指定の一覧を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{inspectorListAdmins: ok(inspectorAdminJSON)})
		got, err := inspectorAdmins(testClient(f), "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, []inspectorAdmin{{AccountID: "222222222222", Status: "ENABLED"}}, got)
		assert.Equal(t, []string{"us-east-1"}, calledRegions(f, inspectorListAdmins))
	})

	t.Run("指定が0件なら、空の一覧を返す", func(t *testing.T) {
		t.Parallel()

		got, err := inspectorAdmins(testClient(newFakeAWS(t, map[string]awsResult{inspectorListAdmins: ok(inspectorNoAdminJSON)})), "us-east-1")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, stdout := range map[string]string{
		"一覧の無い応答は":          `{}`,
		"一覧が null の応答は":     `{"delegatedAdminAccounts":null}`,
		"accountId の欠けた指定は": `{"delegatedAdminAccounts":[{"status":"ENABLED"}]}`,
		"status の欠けた指定は":    `{"delegatedAdminAccounts":[{"accountId":"222222222222"}]}`,
		"知らない status は":     `{"delegatedAdminAccounts":[{"accountId":"222222222222","status":"CREATING"}]}`,
	} {
		t.Run(name+" errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err := inspectorAdmins(testClient(newFakeAWS(t, map[string]awsResult{inspectorListAdmins: ok(stdout)})), "us-east-1")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("失敗は、code と操作の名前だけの errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{inspectorListAdmins: fail(t, "An error occurred (AccessDeniedException) when calling the ListDelegatedAdminAccounts operation: User: arn:aws:iam::111111111111:user/alice is not authorized")})
		_, err := inspectorAdmins(testClient(f), "us-east-1")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "us-east-1")
		assert.Contains(t, err.Error(), "AccessDeniedException")
		assert.NotContains(t, err.Error(), "111111111111")
	})
}

func Test_checkInspectorPreflight(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, f *fakeAWS, files map[string]string) (string, error) {
		t.Helper()

		var out bytes.Buffer

		err := checkInspectorPreflight(testOptionsUC(files), testClient(f), &out)

		return out.String(), err
	}

	t.Run("前提がすべて成り立てば、宣言のリージョンのそれぞれを読んで ✅ だけを出す", func(t *testing.T) {
		t.Parallel()

		f := inspectorWorld(t)
		out, err := check(t, f, inspectorFiles())
		require.NoError(t, err)
		assert.Equal(t, strings.Join([]string{
			"# Inspector を Organizations の policy で配る前提（3.9）",
			"✅ inspector2.amazonaws.com の信頼アクセスが有効である",
			"✅ Organizations の inspector2.amazonaws.com の委任管理者が tabp-security（222222222222）だけ（今: 222222222222）",
			"# 委任管理者の指定を読むリージョン: 2（ap-northeast-1・us-east-1）",
			"✅ ap-northeast-1 の Inspector の委任管理者が tabp-security（222222222222）だけで ENABLED（今: 222222222222 ENABLED）",
			"✅ us-east-1 の Inspector の委任管理者が tabp-security（222222222222）だけで ENABLED（今: 222222222222 ENABLED）",
			"✅ 管理アカウントに AWSServiceRoleForAmazonInspector2 が在る",
			"# 判定しない項目",
			"  組織の resource-based policy: 無い",
			"  Root での INSPECTOR_POLICY の状態: 無い",
			"",
		}, "\n"), out)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, calledRegions(f, inspectorListAdmins))
		assert.Empty(t, f.writes())
	})

	t.Run("宣言の委任先と、呼び手の partition のリージョンの集合で照合する", func(t *testing.T) {
		t.Parallel()

		files := inspectorFiles()
		files[path.Join(testUsecase, delegatedFile)] = strings.Replace(inspectorDelegatedTF, `this["security"]`, `this["log-archive"]`, 1)
		files[abRegionsPath] = strings.Replace(abRegionsTF, "aws = toset(", `aws-us-gov = toset(["us-gov-west-1", "us-gov-east-1", "us-gov-west-2"])`+"\n\t\taws = toset(", 1)

		f := inspectorWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"111111111111","Arn":"arn:aws-us-gov:iam::111111111111:user/alice"}`)
		f.responses["organizations list-accounts"] = ok(`{"Accounts":[` + inspectorAccounts + `,{"Id":"333333333333","Name":"tabp-log-archive","State":"ACTIVE"}]}`)

		out, err := check(t, f, files)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ Organizations の inspector2.amazonaws.com の委任管理者が tabp-log-archive（333333333333）だけ（今: 222222222222）")
		assert.Contains(t, out, "# 委任管理者の指定を読むリージョン: 3（us-gov-west-1・us-gov-east-1・us-gov-west-2）")

		for _, region := range []string{"us-gov-west-1", "us-gov-east-1", "us-gov-west-2"} {
			assert.Contains(t, out, "❌ "+region+" の Inspector の委任管理者が tabp-log-archive（333333333333）だけで ENABLED（今: 222222222222 ENABLED）")
		}

		assert.Equal(t, []string{"us-gov-west-1", "us-gov-east-1", "us-gov-west-2"}, calledRegions(f, inspectorListAdmins))
		assert.Equal(t, 4, strings.Count(out, "❌"))

		f.responses[inspectorOrgAdmins] = ok(`{"DelegatedAdministrators":[{"Id":"333333333333"}]}`)
		f.responses[inspectorListAdmins] = ok(`{"delegatedAdminAccounts":[{"accountId":"333333333333","status":"ENABLED"}]}`)

		out, err = check(t, f, files)
		require.NoError(t, err)
		assert.NotContains(t, out, "❌")
		assert.Equal(t, 6, strings.Count(out, "✅"))
	})

	t.Run("resource-based policy が在り、型が有効でも、判定せずに出す", func(t *testing.T) {
		t.Parallel()

		f := inspectorWorld(t)
		f.responses[inspectorGetPolicy] = ok(inspectorPolicyJSON)
		f.responses[listRoots] = ok(`{"Roots":[{"Id":"r-1","PolicyTypes":[{"Type":"INSPECTOR_POLICY","Status":"ENABLED"}]}]}`)

		out, err := check(t, f, inspectorFiles())
		require.NoError(t, err)
		assert.Contains(t, out, "  組織の resource-based policy: 在る\n")
		assert.Contains(t, out, "  Root での INSPECTOR_POLICY の状態: ENABLED\n")
		assert.Equal(t, 5, strings.Count(out, "✅"))
	})

	ngs := map[string]struct {
		key, stdout, want string
	}{
		"信頼アクセスが無ければ":                    {inspectorAccess, `{"EnabledServicePrincipals":[{"ServicePrincipal":"config.amazonaws.com"}]}`, "❌ inspector2.amazonaws.com の信頼アクセスが有効である"},
		"Organizations の委任管理者が無ければ":      {inspectorOrgAdmins, `{"DelegatedAdministrators":[]}`, "❌ Organizations の inspector2.amazonaws.com の委任管理者が tabp-security（222222222222）だけ（今: なし）"},
		"Organizations の委任管理者が別のアカウントなら": {inspectorOrgAdmins, `{"DelegatedAdministrators":[{"Id":"111111111111"}]}`, "（今: 111111111111）"},
		"Organizations の委任管理者がほかにも在れば":   {inspectorOrgAdmins, `{"DelegatedAdministrators":[{"Id":"222222222222"},{"Id":"111111111111"}]}`, "（今: 222222222222・111111111111）"},
	}
	for name, tc := range ngs {
		t.Run(name+" その行だけ ❌", func(t *testing.T) {
			t.Parallel()

			f := inspectorWorld(t)
			f.responses[tc.key] = ok(tc.stdout)

			out, err := check(t, f, inspectorFiles())
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, tc.want)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Equal(t, 4, strings.Count(out, "✅"))
		})
	}

	for name, tc := range map[string]struct{ stdout, now string }{
		"指定が無ければ":          {inspectorNoAdminJSON, "なし"},
		"指定が別のアカウントなら":     {`{"delegatedAdminAccounts":[{"accountId":"111111111111","status":"ENABLED"}]}`, "111111111111 ENABLED"},
		"指定が外している途中なら":     {`{"delegatedAdminAccounts":[{"accountId":"222222222222","status":"DISABLE_IN_PROGRESS"}]}`, "222222222222 DISABLE_IN_PROGRESS"},
		"指定がほかのアカウントにも在れば": {`{"delegatedAdminAccounts":[{"accountId":"222222222222","status":"ENABLED"},{"accountId":"111111111111","status":"ENABLED"}]}`, "222222222222 ENABLED・111111111111 ENABLED"},
	} {
		t.Run("最後のリージョンだけ"+name+"、そのリージョンの行だけ ❌", func(t *testing.T) {
			t.Parallel()

			f := inspectorWorld(t)
			f.seq = map[string][]awsResult{inspectorListAdmins: {ok(inspectorAdminJSON), ok(tc.stdout)}}

			out, err := check(t, f, inspectorFiles())
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "✅ ap-northeast-1 の Inspector の委任管理者")
			assert.Contains(t, out, "❌ us-east-1 の Inspector の委任管理者が tabp-security（222222222222）だけで ENABLED（今: "+tc.now+"）")
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	t.Run("service-linked role が無ければ、その行だけ ❌", func(t *testing.T) {
		t.Parallel()

		f := inspectorWorld(t)
		f.responses[inspectorGetRole] = fail(t, "An error occurred (NoSuchEntity) when calling the GetRole operation")

		out, err := check(t, f, inspectorFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 管理アカウントに AWSServiceRoleForAmazonInspector2 が在る")
		assert.Equal(t, 1, strings.Count(out, "❌"))
	})

	for name, accounts := range map[string]string{
		"委任先のアカウントが無ければ":          `{"Id":"111111111111","Name":"tabp-admin","State":"ACTIVE"}`,
		"委任先のアカウントが ACTIVE でなければ": `{"Id":"222222222222","Name":"tabp-security","State":"SUSPENDED"}`,
	} {
		t.Run(name+"、Inspector も IAM も読まずに ❌", func(t *testing.T) {
			t.Parallel()

			f := inspectorWorld(t)
			f.responses["organizations list-accounts"] = ok(`{"Accounts":[` + accounts + `]}`)

			out, err := check(t, f, inspectorFiles())
			require.ErrorIs(t, err, errNG)
			assert.Contains(t, out, "❌ 委任先のアカウント tabp-security が ACTIVE で在る")
			assert.NotContains(t, out, "✅")
			assert.Equal(t, []string{"sts get-caller-identity", "organizations describe-organization", "organizations list-accounts"}, f.ops())
		})
	}

	t.Run("資格情報が組織の管理アカウントのものでなければ errPrecondition で、組織も Inspector も IAM も読まない", func(t *testing.T) {
		t.Parallel()

		f := inspectorWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"222222222222","Arn":"arn:aws:sts::222222222222:assumed-role/r/alice"}`)

		out, err := check(t, f, inspectorFiles())
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, out)
		assert.Equal(t, []string{"sts get-caller-identity", "organizations describe-organization"}, f.ops())
	})

	t.Run("呼び手の partition にリージョンの集合が無ければ、1つも判定せずに ❌", func(t *testing.T) {
		t.Parallel()

		f := inspectorWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Account":"111111111111","Arn":"arn:aws-cn:iam::111111111111:user/alice"}`)

		out, err := check(t, f, inspectorFiles())
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ partition aws-cn に、委任管理者の指定を置くリージョンの集合が在る")
		assert.NotContains(t, out, "✅")
		assert.NotContains(t, f.ops(), inspectorListAdmins)
	})

	t.Run("宣言を読めなければ errDeclShape で、aws を1つも起動しない", func(t *testing.T) {
		t.Parallel()

		files := inspectorFiles()
		files[path.Join(testUsecase, delegatedFile)] = strings.Replace(inspectorDelegatedTF, "var.delegated_admin_regions", `toset(["us-east-1"])`, 1)

		f := inspectorWorld(t)
		out, err := check(t, f, files)
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.calls)
		assert.Empty(t, out)
	})

	stops := map[string]struct {
		key    string
		result func(t *testing.T) awsResult
		want   error
	}{
		"信頼アクセスの一覧の無い応答は":               {inspectorAccess, func(*testing.T) awsResult { return ok(`{}`) }, errAWSResponse},
		"Organizations の委任管理者の一覧の無い応答は": {inspectorOrgAdmins, func(*testing.T) awsResult { return ok(`{}`) }, errAWSResponse},
		"Inspector の指定の一覧の無い応答は":        {inspectorListAdmins, func(*testing.T) awsResult { return ok(`{}`) }, errAWSResponse},
		"Inspector の指定の読み取りが拒まれれば": {inspectorListAdmins, func(t *testing.T) awsResult {
			t.Helper()

			return fail(t, "An error occurred (AccessDeniedException) when calling the ListDelegatedAdminAccounts operation")
		}, errAWSFailed},
		"role の RoleName の無い応答は": {inspectorGetRole, func(*testing.T) awsResult { return ok(`{"Role":{}}`) }, errAWSResponse},
		"role の読み取りが拒まれれば、詳細に NoSuchEntity が現れても": {inspectorGetRole, func(t *testing.T) awsResult {
			t.Helper()

			return fail(t, "An error occurred (AccessDenied) when calling the GetRole operation: NoSuchEntity")
		}, errAWSFailed},
		"resource-based policy の読み取りが、無いことのほかで落ちれば": {inspectorGetPolicy, func(t *testing.T) awsResult {
			t.Helper()

			return fail(t, "An error occurred (AccessDeniedException) when calling the DescribeResourcePolicy operation")
		}, errAWSFailed},
		"resource-based policy の Id の無い応答は": {inspectorGetPolicy, func(*testing.T) awsResult { return ok(`{}`) }, errAWSResponse},
		"INSPECTOR_POLICY の Status の無い応答は": {listRoots, func(*testing.T) awsResult {
			return ok(`{"Roots":[{"Id":"r-1","PolicyTypes":[{"Type":"INSPECTOR_POLICY"}]}]}`)
		}, errAWSResponse},
		"Root が2つの応答は": {listRoots, func(*testing.T) awsResult { return ok(`{"Roots":[{"Id":"r-1"},{"Id":"r-2"}]}`) }, errNoRoot},
	}
	for name, tc := range stops {
		t.Run(name+"、❌ にせずに止まる", func(t *testing.T) {
			t.Parallel()

			f := inspectorWorld(t)
			f.responses[tc.key] = tc.result(t)

			out, err := check(t, f, inspectorFiles())
			require.ErrorIs(t, err, tc.want)
			require.NotErrorIs(t, err, errNG)
			assert.NotContains(t, out, "❌")
			assert.NotContains(t, out, "判定しない項目")
		})
	}

	t.Run("読み取りのほかの操作を起動しない", func(t *testing.T) {
		t.Parallel()

		f := inspectorWorld(t)
		_, err := check(t, f, inspectorFiles())
		require.NoError(t, err)

		for _, o := range f.ops() {
			assert.True(t, isRead(nil, strings.Fields(o)), o)
		}
	})
}
