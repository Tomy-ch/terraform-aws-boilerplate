package main

import (
	"bytes"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	getMacieSession        = "macie2 get-macie-session"
	describeMacieOrgConfig = "macie2 describe-organization-configuration"
	getMacieMemberLA       = "macie2 get-member --id " + auditLA
	getMacieMemberDev      = "macie2 get-member --id 444444444444"
	getAutomatedDiscovery  = "macie2 get-automated-discovery-configuration"
)

const (
	macieTF = `module "macie" {
	source = "./internal/macie"

	regions = module.default_regions.used_by_partition[data.aws_partition.current.partition]
}
`
	macieMainTF = `resource "aws_macie2_organization_configuration" "this" {
	for_each = var.regions

	region      = each.key
	auto_enable = true
}
`
)

func macieFiles() map[string]string {
	files := sectoolFiles()
	files[path.Join(testUsecase, macieFile)] = macieTF
	files[path.Join(testUsecase, sectoolRegionsFile)] = sectoolRegionsTF
	files[path.Join(testUsecase, "internal/macie", macieModuleMain)] = macieMainTF
	files[abRegionsPath] = abRegionsTF

	return files
}

func macieOptions() options {
	o := sectoolOptions()
	o.readFile = readFiles(macieFiles())

	return o
}

// macieWorld は、security のアカウントの資格情報で、どのリージョンにも、security の session が ENABLED で、組織の設定の
// autoEnable が true で、log-archive と dev が Enabled のメンバーで、自動の機微データ検出が ENABLED でメンバーへの自動の有効化が
// ALL の世界。
func macieWorld(t *testing.T) *fakeAWS {
	t.Helper()

	f := newFakeAWS(t, map[string]awsResult{
		getAccountInfo:         ok(okSecurityInfo),
		describeOrg:            orgOf(auditOrgID),
		accountIDsParam:        accountIDsOf(t, `{"log-archive":"`+auditLA+`","security":"333333333333","dev":"444444444444"}`),
		getMacieSession:        ok(`{"status":"ENABLED","findingPublishingFrequency":"FIFTEEN_MINUTES"}`),
		describeMacieOrgConfig: ok(`{"autoEnable":true,"maxAccountLimitReached":false}`),
		getMacieMemberLA:       ok(`{"accountId":"` + auditLA + `","relationshipStatus":"Enabled"}`),
		getMacieMemberDev:      ok(`{"accountId":"444444444444","relationshipStatus":"Enabled"}`),
		getAutomatedDiscovery:  ok(`{"status":"ENABLED","autoEnableOrganizationMembers":"ALL"}`),
	})
	maps.Copy(f.responses, callerResult("333333333333", "arn:aws:sts::333333333333:assumed-role/tabp-read-only/s"))

	return f
}

func Test_readMacieRegions(t *testing.T) {
	t.Parallel()

	t.Run("module の regions が引く使うリージョンを整列して読む", func(t *testing.T) {
		t.Parallel()

		got, err := readMacieRegions(macieOptions())
		require.NoError(t, err)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, got)
	})

	t.Run("-region が us-east-1 なら us-east-1 だけを読む", func(t *testing.T) {
		t.Parallel()

		o := macieOptions()
		o.region = "us-east-1"

		got, err := readMacieRegions(o)
		require.NoError(t, err)
		assert.Equal(t, []string{"us-east-1"}, got)
	})

	macieFileName := macieFile
	for name, tc := range map[string]struct{ file, src string }{
		"for_each が var.regions でない":      {"internal/macie/" + macieModuleMain, "resource \"aws_macie2_organization_configuration\" \"this\" {\n\tfor_each = toset([\"us-east-1\"])\n\tregion = each.key\n}\n"},
		"region が each.key でない":           {"internal/macie/" + macieModuleMain, "resource \"aws_macie2_organization_configuration\" \"this\" {\n\tfor_each = var.regions\n}\n"},
		"組織の設定の resource が無い":             {"internal/macie/" + macieModuleMain, "locals {}\n"},
		"module macie が count を持つ":        {macieFileName, strings.Replace(macieTF, "source = \"./internal/macie\"", "source = \"./internal/macie\"\n\tcount = 0", 1)},
		"module macie が for_each を持つ":     {macieFileName, strings.Replace(macieTF, "source = \"./internal/macie\"", "source = \"./internal/macie\"\n\tfor_each = toset([])", 1)},
		"regions が module の output を引かない": {macieFileName, "module \"macie\" {\n\tsource = \"./internal/macie\"\n\tregions = toset([\"us-east-1\"])\n}\n"},
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			files := macieFiles()
			files[path.Join(testUsecase, tc.file)] = tc.src
			o := macieOptions()
			o.readFile = readFiles(files)

			_, err := readMacieRegions(o)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("macie.tf が無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		files := macieFiles()
		delete(files, path.Join(testUsecase, macieFile))
		o := macieOptions()
		o.readFile = readFiles(files)

		_, err := readMacieRegions(o)
		require.ErrorIs(t, err, errHCL)
	})

	for name, regionsTF := range map[string]string{
		"regions.tf が空":            "",
		"regions.tf がほかの block だけ": "locals {}\n",
	} {
		t.Run("root のファイルと regions.tf を合わせて module default_regions が無ければ errDeclShape（"+name+"）", func(t *testing.T) {
			t.Parallel()

			files := macieFiles()
			files[path.Join(testUsecase, sectoolRegionsFile)] = regionsTF
			o := sectoolOptions()
			o.readFile = readFiles(files)

			_, err := readMacieRegions(o)
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("macie.tf にも module default_regions が在れば errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := macieFiles()
		files[path.Join(testUsecase, macieFile)] = sectoolRegionsTF + "\n" + macieTF
		o := sectoolOptions()
		o.readFile = readFiles(files)

		_, err := readMacieRegions(o)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("module macie が macie.tf に無く regions.tf に在れば errDeclShape", func(t *testing.T) {
		t.Parallel()

		files := macieFiles()
		files[path.Join(testUsecase, macieFile)] = "locals {}\n"
		files[path.Join(testUsecase, sectoolRegionsFile)] = sectoolRegionsTF + "\n" + macieTF
		o := sectoolOptions()
		o.readFile = readFiles(files)

		_, err := readMacieRegions(o)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("regions.tf が無ければ errHCL", func(t *testing.T) {
		t.Parallel()

		files := macieFiles()
		delete(files, path.Join(testUsecase, sectoolRegionsFile))
		o := sectoolOptions()
		o.readFile = readFiles(files)

		_, err := readMacieRegions(o)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("実の宣言（usecases/security-tooling）から使うリージョンを読む", func(t *testing.T) {
		t.Parallel()

		o := sectoolOptions()
		o.usecase, o.readFile = realSectoolDir, os.ReadFile

		got, err := readMacieRegions(o)
		require.NoError(t, err)
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, got)
	})
}

func Test_macieMembers(t *testing.T) {
	t.Parallel()

	t.Run("security のほかのアカウントを返す", func(t *testing.T) {
		t.Parallel()

		got, err := macieMembers(map[string]string{"log-archive": auditLA, "security": "333333333333", "dev": "444444444444"})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"log-archive": auditLA, "dev": "444444444444"}, got)
	})

	t.Run("security のほかのアカウントが無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := macieMembers(map[string]string{"security": "333333333333"})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_readMacieSessionStatus(t *testing.T) {
	t.Parallel()

	t.Run("指定のリージョンの session の状態を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getMacieSession: ok(`{"status":"PAUSED"}`)})

		got, err := readMacieSessionStatus(testClient(f), "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, "PAUSED", got)
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, getMacieSession))
	})

	t.Run("status の無い応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getMacieSession: ok(`{}`)})

		_, err := readMacieSessionStatus(testClient(f), "us-east-1")
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_readMacieAutoEnable(t *testing.T) {
	t.Parallel()

	t.Run("指定のリージョンの autoEnable を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeMacieOrgConfig: ok(`{"autoEnable":false}`)})

		got, err := readMacieAutoEnable(testClient(f), "us-east-1")
		require.NoError(t, err)
		assert.False(t, got)
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, describeMacieOrgConfig))
	})

	t.Run("autoEnable の無い応答は errAWSResponse（false と読まない）", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeMacieOrgConfig: ok(`{"maxAccountLimitReached":false}`)})

		_, err := readMacieAutoEnable(testClient(f), "us-east-1")
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_readMacieMemberStatus(t *testing.T) {
	t.Parallel()

	t.Run("指定のリージョンのメンバーの関係の状態を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getMacieMemberLA: ok(`{"relationshipStatus":"Removed"}`)})

		got, err := readMacieMemberStatus(testClient(f), "us-east-1", auditLA)
		require.NoError(t, err)
		assert.Equal(t, "Removed", got)
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, getMacieMemberLA))
	})

	t.Run("relationshipStatus の無い応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getMacieMemberLA: ok(`{"accountId":"` + auditLA + `"}`)})

		_, err := readMacieMemberStatus(testClient(f), "us-east-1", auditLA)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("メンバーでないアカウントの読み取りの失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getMacieMemberLA: fail(t, "An error occurred (ResourceNotFoundException) when calling the GetMember operation: x")})

		_, err := readMacieMemberStatus(testClient(f), "us-east-1", auditLA)
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_readAutomatedDiscovery(t *testing.T) {
	t.Parallel()

	t.Run("指定のリージョンの状態と新しいメンバーへの自動の有効化を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAutomatedDiscovery: ok(`{"status":"ENABLED","autoEnableOrganizationMembers":"ALL"}`)})

		got, err := readAutomatedDiscovery(testClient(f), "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, automatedDiscovery{status: "ENABLED", autoEnable: "ALL"}, got)
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, getAutomatedDiscovery))
	})

	t.Run("autoEnableOrganizationMembers が無ければ空で読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAutomatedDiscovery: ok(`{"status":"DISABLED"}`)})

		got, err := readAutomatedDiscovery(testClient(f), "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, automatedDiscovery{status: "DISABLED"}, got)
	})

	t.Run("status が空なら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAutomatedDiscovery: ok(`{"status":"","autoEnableOrganizationMembers":"NONE"}`)})

		_, err := readAutomatedDiscovery(testClient(f), "us-east-1")
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("status の無い応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAutomatedDiscovery: ok(`{"autoEnableOrganizationMembers":"NONE"}`)})

		_, err := readAutomatedDiscovery(testClient(f), "us-east-1")
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("欄名は大文字小文字まで一致するものだけを読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAutomatedDiscovery: ok(`{"status":"ENABLED","AutoEnableOrganizationMembers":"ALL"}`)})

		got, err := readAutomatedDiscovery(testClient(f), "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, automatedDiscovery{status: "ENABLED"}, got)
	})

	for name, tc := range map[string]struct {
		body string
		want automatedDiscovery
	}{
		"ENABLED と ALL の組":                     {`{"status":"ENABLED","autoEnableOrganizationMembers":"ALL"}`, automatedDiscovery{status: "ENABLED", autoEnable: "ALL"}},
		"autoEnableOrganizationMembers が null": {`{"status":"ENABLED","autoEnableOrganizationMembers":null}`, automatedDiscovery{status: "ENABLED"}},
	} {
		t.Run(name+"を読む", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{getAutomatedDiscovery: ok(tc.body)})

			got, err := readAutomatedDiscovery(testClient(f), "us-east-1")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	for name, body := range map[string]string{
		"status が null":                         `{"status":null,"autoEnableOrganizationMembers":"ALL"}`,
		"先頭が大文字の Status だけ":                     `{"Status":"ENABLED","autoEnableOrganizationMembers":"ALL"}`,
		"status が文字列でない":                        `{"status":1,"autoEnableOrganizationMembers":"ALL"}`,
		"autoEnableOrganizationMembers が文字列でない": `{"status":"ENABLED","autoEnableOrganizationMembers":["ALL"]}`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{getAutomatedDiscovery: ok(body)})

			_, err := readAutomatedDiscovery(testClient(f), "us-east-1")
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_judgeAutomatedDiscovery(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		d    automatedDiscovery
		ok   bool
		line string
	}{
		"ENABLED で ALL":  {automatedDiscovery{status: "ENABLED", autoEnable: "ALL"}, true, "us-east-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が ALL"},
		"DISABLED":       {automatedDiscovery{status: "DISABLED", autoEnable: "ALL"}, false, "us-east-1: 自動の機微データ検出が DISABLED で、メンバーへの自動の有効化が ALL"},
		"ENABLED で NEW":  {automatedDiscovery{status: "ENABLED", autoEnable: "NEW"}, false, "us-east-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が NEW"},
		"ENABLED で NONE": {automatedDiscovery{status: "ENABLED", autoEnable: "NONE"}, false, "us-east-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が NONE"},
		"自動の有効化が無い":      {automatedDiscovery{status: "ENABLED"}, false, "us-east-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が (空)"},
		"status だけが小文字":  {automatedDiscovery{status: "enabled", autoEnable: "ALL"}, false, "us-east-1: 自動の機微データ検出が enabled で、メンバーへの自動の有効化が ALL"},
		"自動の有効化だけが小文字":   {automatedDiscovery{status: "ENABLED", autoEnable: "all"}, false, "us-east-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が all"},
		"自動の有効化が一覧に無い値":  {automatedDiscovery{status: "ENABLED", autoEnable: "SOMETHING_NEW"}, false, "us-east-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が SOMETHING_NEW"},
		"出さない形の値":        {automatedDiscovery{status: "x y", autoEnable: "\x1b[31m"}, false, "us-east-1: 自動の機微データ検出が (出さない値) で、メンバーへの自動の有効化が (出さない値)"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ok, line := judgeAutomatedDiscovery("us-east-1", tc.d)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.line, line)
		})
	}
}

func Test_checkMacie(t *testing.T) {
	t.Parallel()

	t.Run("使うリージョンのすべてで有効で、自動の機微データ検出が ENABLED で ALL なら通し、書き込まない", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)

		var out bytes.Buffer

		require.NoError(t, checkMacie(macieOptions(), testClient(f), &out))

		for _, region := range []string{"ap-northeast-1", "us-east-1"} {
			assert.Contains(t, out.String(), "✅ "+region+": security の Macie の session が ENABLED")
			assert.Contains(t, out.String(), "✅ "+region+": 組織の設定の autoEnable が true")
			assert.Contains(t, out.String(), "✅ "+region+": dev のメンバーの状態が Enabled")
			assert.Contains(t, out.String(), "✅ "+region+": log-archive のメンバーの状態が Enabled")
			assert.Contains(t, out.String(), "✅ "+region+": 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が ALL")
		}

		assert.NotContains(t, out.String(), "security のメンバー")
		assert.NotContains(t, out.String(), auditLA)

		for _, op := range []string{getMacieSession, describeMacieOrgConfig, getMacieMemberLA, getMacieMemberDev, getAutomatedDiscovery} {
			assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, calledRegionsOf(f, op), op)
		}

		assert.Empty(t, f.writes())
	})

	t.Run("provider の region が us-east-1 なら、宣言から読んだ us-east-1 だけを読む", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)
		f.responses[strings.Replace(accountIDsParam, ":"+testRegion+":", ":us-east-1:", 1)] = accountIDsOf(t, `{"log-archive":"`+auditLA+`","security":"333333333333"}`)
		o := macieOptions()
		o.region = "us-east-1"
		c := testClient(f)
		c.region = "us-east-1"

		var out bytes.Buffer

		require.NoError(t, checkMacie(o, c, &out))
		assert.Equal(t, []string{"us-east-1"}, calledRegionsOf(f, getMacieSession))
		assert.Empty(t, calledRegionsOf(f, getMacieMemberDev))
	})

	for name, tc := range map[string]struct {
		responses map[string]awsResult
		line      string
	}{
		"session が PAUSED":   {map[string]awsResult{getMacieSession: ok(`{"status":"PAUSED"}`)}, "❌ ap-northeast-1: security の Macie の session が PAUSED"},
		"autoEnable が false": {map[string]awsResult{describeMacieOrgConfig: ok(`{"autoEnable":false}`)}, "❌ ap-northeast-1: 組織の設定の autoEnable が false"},
		"メンバーが Removed":      {map[string]awsResult{getMacieMemberDev: ok(`{"relationshipStatus":"Removed"}`)}, "❌ ap-northeast-1: dev のメンバーの状態が Removed"},
		"メンバーでない": {map[string]awsResult{
			getMacieMemberDev: fail(t, "An error occurred (ResourceNotFoundException) when calling the GetMember operation: x"),
		}, "❌ ap-northeast-1: dev のメンバーの状態を読めない"},
		"session を読めない": {map[string]awsResult{
			getMacieSession: fail(t, "An error occurred (AccessDeniedException) when calling the GetMacieSession operation: x"),
		}, "❌ ap-northeast-1: security の Macie の session を読めない"},
		"組織の設定を読めない": {map[string]awsResult{
			describeMacieOrgConfig: fail(t, "An error occurred (AccessDeniedException) when calling the DescribeOrganizationConfiguration operation: x"),
		}, "❌ ap-northeast-1: 組織の設定を読めない"},
		"自動の機微データ検出を読めない": {map[string]awsResult{
			getAutomatedDiscovery: fail(t, "An error occurred (AccessDeniedException) when calling the GetAutomatedDiscoveryConfiguration operation: x"),
		}, "❌ ap-northeast-1: 自動の機微データ検出の設定を読めない"},
		"自動の機微データ検出の status が無い": {map[string]awsResult{getAutomatedDiscovery: ok(`{}`)}, "❌ ap-northeast-1: 自動の機微データ検出の設定を読めない"},
		"自動の機微データ検出の status が空":  {map[string]awsResult{getAutomatedDiscovery: ok(`{"status":""}`)}, "❌ ap-northeast-1: 自動の機微データ検出の設定を読めない"},
		"自動の機微データ検出が DISABLED": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":"DISABLED","autoEnableOrganizationMembers":"ALL"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出が DISABLED で、メンバーへの自動の有効化が ALL"},
		"メンバーへの自動の有効化が NEW": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":"ENABLED","autoEnableOrganizationMembers":"NEW"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が NEW"},
		"メンバーへの自動の有効化が NONE": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":"ENABLED","autoEnableOrganizationMembers":"NONE"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が NONE"},
		"メンバーへの自動の有効化が無い": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":"ENABLED"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が (空)"},
		"メンバーへの自動の有効化の欄名の先頭が大文字": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":"ENABLED","AutoEnableOrganizationMembers":"ALL"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が (空)"},
		"status だけが小文字": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":"enabled","autoEnableOrganizationMembers":"ALL"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出が enabled で、メンバーへの自動の有効化が ALL"},
		"メンバーへの自動の有効化だけが小文字": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":"ENABLED","autoEnableOrganizationMembers":"all"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が all"},
		"メンバーへの自動の有効化が一覧に無い値": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":"ENABLED","autoEnableOrganizationMembers":"SOMETHING_NEW"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が SOMETHING_NEW"},
		"自動の機微データ検出の status が文字列でない": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":1,"autoEnableOrganizationMembers":"ALL"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出の設定を読めない"},
		"メンバーへの自動の有効化が文字列でない": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"status":"ENABLED","autoEnableOrganizationMembers":["ALL"]}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出の設定を読めない"},
		"status の欄名の先頭が大文字": {map[string]awsResult{
			getAutomatedDiscovery: ok(`{"Status":"ENABLED","autoEnableOrganizationMembers":"ALL"}`),
		}, "❌ ap-northeast-1: 自動の機微データ検出の設定を読めない"},
	} {
		t.Run(name+"なら errNG で、ほかの項目とリージョンへ進む", func(t *testing.T) {
			t.Parallel()

			f := macieWorld(t)
			for k, v := range tc.responses {
				f.responses[k] = v
			}

			var out bytes.Buffer

			require.ErrorIs(t, checkMacie(macieOptions(), testClient(f), &out), errNG)
			assert.Contains(t, out.String(), tc.line)
			assert.Contains(t, out.String(), "✅ ap-northeast-1: log-archive のメンバーの状態が Enabled")
			assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, calledRegionsOf(f, getMacieMemberLA))
		})
	}

	t.Run("メンバーが Enabled でない行と読めない行に、足す入口を添え、Enabled の行には添えない", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)
		f.responses[getMacieMemberDev] = fail(t, "An error occurred (ResourceNotFoundException) when calling the GetMember operation: x")
		f.responses[getMacieMemberLA] = ok(`{"relationshipStatus":"Paused"}`)

		var out bytes.Buffer

		require.ErrorIs(t, checkMacie(macieOptions(), testClient(f), &out), errNG)
		assert.Contains(t, out.String(), "❌ ap-northeast-1: log-archive のメンバーの状態が Paused。メンバーでなければ make setup-security-tooling-macie-members で足す")
		assert.Contains(t, out.String(), "）。メンバーでなければ make setup-security-tooling-macie-members で足す")
		assert.Equal(t, 4, strings.Count(out.String(), "setup-security-tooling-macie-members"))
	})

	for name, tc := range map[string]struct {
		firstRegion string
		code        int
		lines       []string
	}{
		"すべてのリージョンで ENABLED と ALL": {`{"status":"ENABLED","autoEnableOrganizationMembers":"ALL"}`, 0, []string{
			"✅ ap-northeast-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が ALL",
			"✅ us-east-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が ALL",
		}},
		"先頭のリージョンだけ NONE": {`{"status":"ENABLED","autoEnableOrganizationMembers":"NONE"}`, 1, []string{
			"❌ ap-northeast-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が NONE",
			"✅ us-east-1: 自動の機微データ検出が ENABLED で、メンバーへの自動の有効化が ALL",
		}},
	} {
		t.Run("入口から起動して"+name+"なら、終了コードが "+strconv.Itoa(tc.code), func(t *testing.T) {
			t.Parallel()

			f := macieWorld(t)
			d := testDeps(f, "", nil)
			d.readFile = readFiles(macieFiles())
			base := d.aws
			d.aws = func(args ...string) awsResult {
				r := base(args...)
				if args[len(args)-1] == "ap-northeast-1" && strings.Join(stripCommon(args), " ") == getAutomatedDiscovery {
					return ok(tc.firstRegion)
				}

				return r
			}

			var out bytes.Buffer

			code := execute([]string{"sectool-macie-check", "-project", testProject, "-region", testRegion, "-usecase", testUsecase}, &out, d)
			assert.Equal(t, tc.code, code)

			discovery := slices.DeleteFunc(strings.Split(out.String(), "\n"), func(l string) bool { return !strings.Contains(l, "自動の機微データ検出") })
			assert.ElementsMatch(t, tc.lines, discovery)
		})
	}

	t.Run("資格情報が security のアカウントでなければ、何も読まずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)
		f.responses[getAccountInfo] = ok(`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`)

		var out bytes.Buffer

		require.ErrorIs(t, checkMacie(macieOptions(), testClient(f), &out), errPrecondition)
		assert.Empty(t, calledRegionsOf(f, getMacieSession))
	})

	t.Run("資格情報のアカウントの ID が一覧の security と違えば、Macie を読まずに errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)
		maps.Copy(f.responses, callerResult("999999999999", "arn:aws:sts::999999999999:assumed-role/x/s"))

		var out bytes.Buffer

		require.ErrorIs(t, checkMacie(macieOptions(), testClient(f), &out), errPrecondition)
		assert.Empty(t, calledRegionsOf(f, getMacieSession))
	})

	t.Run("アカウントの ID の一覧に security のほかが無ければ、Macie を読まずに errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)
		f.responses[accountIDsParam] = accountIDsOf(t, `{"security":"333333333333"}`)

		var out bytes.Buffer

		require.ErrorIs(t, checkMacie(macieOptions(), testClient(f), &out), errAWSResponse)
		assert.Empty(t, calledRegionsOf(f, getMacieSession))
	})

	t.Run("宣言が読めなければ、Macie を読まずに errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := macieWorld(t)
		files := macieFiles()
		files[path.Join(testUsecase, "internal/macie", macieModuleMain)] = "locals {}\n"
		o := macieOptions()
		o.readFile = readFiles(files)

		var out bytes.Buffer

		require.ErrorIs(t, checkMacie(o, testClient(f), &out), errDeclShape)
		assert.Empty(t, calledRegionsOf(f, getMacieSession))
	})

	checkMacieRegionalCases(t)
}

func Test_requireSecurityCaller(t *testing.T) {
	t.Parallel()

	ids := map[string]string{"security": "333333333333", "dev": "444444444444"}

	t.Run("資格情報のアカウントが一覧の security なら、その ID を返す", func(t *testing.T) {
		t.Parallel()

		got, err := requireSecurityCaller("333333333333", ids)
		require.NoError(t, err)
		assert.Equal(t, "333333333333", got)
	})

	t.Run("資格情報のアカウントが違えば errPrecondition", func(t *testing.T) {
		t.Parallel()

		_, err := requireSecurityCaller("444444444444", ids)
		require.ErrorIs(t, err, errPrecondition)
	})

	t.Run("一覧に security が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := requireSecurityCaller("333333333333", map[string]string{"dev": "444444444444"})
		require.ErrorIs(t, err, errAWSResponse)
	})
}
