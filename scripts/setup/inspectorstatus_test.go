package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	imsAccountInfo = "account get-account-information"
	imsScanConfig  = "ecr get-registry-scanning-configuration"
	icAutoEnable   = "inspector2 describe-organization-configuration"
)

func runShowInspectorStatus(t *testing.T, f *fakeAWS) (string, error) {
	t.Helper()

	o, org := icOptions(t, f, icFiles())

	var out bytes.Buffer

	err := showInspectorStatus(o, namedClient(f, inspectorStatusRead), &out, org)

	return out.String(), err
}

func Test_showInspectorStatus(t *testing.T) {
	t.Parallel()

	t.Run("判定の記号を出さずに、型・実効の policy・関連づけ・状態・自動の有効化を出す", func(t *testing.T) {
		t.Parallel()

		out, err := runShowInspectorStatus(t, icWorld(t))
		require.NoError(t, err)
		assert.NotContains(t, out, "✅")
		assert.NotContains(t, out, "❌")
		assert.Contains(t, out, "Root での INSPECTOR_POLICY の状態: ENABLED")
		assert.Contains(t, out, "実効の Inspector の policy: sandbox: 在る")
		assert.Contains(t, out, "実効の Inspector の policy: dev: 無い")
		assert.Contains(t, out, "## ap-northeast-1（自動の有効化: すべて false）")
		assert.Contains(t, out, "  sandbox: 関連づけ ENABLED、ec2=ENABLED ecr=ENABLED lambda=ENABLED lambdaCode=ENABLED")
		assert.Contains(t, out, "  security: 関連づけ 一覧に無い、")
		assert.NotContains(t, out, "333333333333")
	})

	t.Run("型が有効でなければ、実効の policy を読まずに状態を出す", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses["organizations list-roots"+icOrg] = ok(`{"Roots":[{"Id":"r-r1ab","PolicyTypes":[]}]}`)
		out, err := runShowInspectorStatus(t, f)
		require.NoError(t, err)
		assert.Contains(t, out, "Root での INSPECTOR_POLICY の状態: 無い")
		assert.NotContains(t, strings.Join(f.joined(), "\n"), "describe-effective-policy")
		assert.Contains(t, out, "  sandbox: 関連づけ ENABLED")
	})

	t.Run("アカウントごとの失敗は、無効と読まずに失敗として出す", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icStatusCall] = ok(`{"accounts":[` + icState("222222222222", "ENABLED") + `,` + icState("444444444444", "ENABLED") +
			`],"failedAccounts":[{"accountId":"333333333333","errorCode":"ACCESS_DENIED"}]}`)
		out, err := runShowInspectorStatus(t, f)
		require.NoError(t, err)
		assert.Contains(t, out, "  sandbox: 関連づけ ENABLED、状態を読めない（ACCESS_DENIED）")
	})

	t.Run("どのアカウントの状態も読めなければ、errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icStatusCall] = ok(`{"accounts":[],"failedAccounts":[{"accountId":"222222222222","errorCode":"ACCESS_DENIED"},` +
			`{"accountId":"333333333333","errorCode":"ACCESS_DENIED"},{"accountId":"444444444444","errorCode":"ACCESS_DENIED"}]}`)
		_, err := runShowInspectorStatus(t, f)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("どのアカウントの scan type の状態の欄も無ければ、errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		f.responses[icStatusCall] = ok(`{"accounts":[{"accountId":"222222222222","resourceState":{}},{"accountId":"333333333333","resourceState":{}},` +
			`{"accountId":"444444444444","resourceState":{}}]}`)
		_, err := runShowInspectorStatus(t, f)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("宣言の scan type の欄が1つでも読めれば成功する", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		state := `{"accountId":"%s","resourceState":{"ec2":{"status":"ENABLED"}}}`
		f.responses[icStatusCall] = ok(`{"accounts":[` + strings.Replace(state, "%s", "222222222222", 1) + `,` + strings.Replace(state, "%s", "333333333333", 1) +
			`],"failedAccounts":[{"accountId":"444444444444","errorCode":"ACCESS_DENIED"}]}`)
		out, err := runShowInspectorStatus(t, f)
		require.NoError(t, err)
		assert.Contains(t, out, "  sandbox: 関連づけ ENABLED、ec2=ENABLED ecr=欄が無い")
	})

	t.Run("宣言の scan type の欄が無く、宣言の外の欄だけなら、errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		state := `{"accountId":"%s","resourceState":{"unexpected":{"status":"ENABLED"}}}`
		f.responses[icStatusCall] = ok(`{"accounts":[` + strings.Replace(state, "%s", "222222222222", 1) + `,` + strings.Replace(state, "%s", "333333333333", 1) +
			`,` + strings.Replace(state, "%s", "444444444444", 1) + `]}`)
		_, err := runShowInspectorStatus(t, f)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("宣言が読めなければ、AWS を呼ばずに失敗する", func(t *testing.T) {
		t.Parallel()

		f := icWorld(t)
		o, org := icOptions(t, f, withFile(icFiles(), policiesFile, "locals {}\n"))
		err := showInspectorStatus(o, namedClient(f, inspectorStatusRead), &bytes.Buffer{}, org)
		require.ErrorIs(t, err, errDeclShape)
		assert.Empty(t, f.joined())
	})
}

func Test_formatStatus(t *testing.T) {
	t.Parallel()

	t.Run("宣言の順に並べ、無い欄は「欄が無い」", func(t *testing.T) {
		t.Parallel()

		d := inspectorDecl{scans: []inspectorScan{inspectorScanKinds["ec2_scanning"], inspectorCodeScan}}
		assert.Equal(t, "ec2=ENABLED lambdaCode=欄が無い", formatStatus(d, inspectorAccountState{status: map[string]string{"ec2": "ENABLED"}}))
	})
}

func Test_readAutoEnable(t *testing.T) {
	t.Parallel()

	read := func(t *testing.T, resp string) (string, error) {
		t.Helper()

		return readAutoEnable(testClient(newFakeAWS(t, map[string]awsResult{icAutoEnable: ok(resp)})), "ap-northeast-1")
	}

	t.Run("true の欄だけを並べる", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, `{"autoEnable":{"ecr":true,"ec2":true,"lambda":false}}`)
		require.NoError(t, err)
		assert.Equal(t, "ec2・ecr が true", got)
	})

	t.Run("true が無ければ「すべて false」", func(t *testing.T) {
		t.Parallel()

		got, err := read(t, `{"autoEnable":{"ec2":false}}`)
		require.NoError(t, err)
		assert.Equal(t, "すべて false", got)
	})

	t.Run("autoEnable が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := read(t, `{}`)
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func imsWorld(t *testing.T) *fakeAWS {
	t.Helper()

	return newFakeAWS(t, map[string]awsResult{
		"sts get-caller-identity": ok(`{"Account":"333333333333","Arn":"arn:aws:sts::333333333333:assumed-role/ReadOnly/alice"}`),
		imsAccountInfo:            ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`),
		inspectorGetRole:          ok(`{"Role":{"RoleName":"AWSServiceRoleForAmazonInspector2"}}`),
		imsScanConfig: ok(`{"registryId":"333333333333","scanningConfiguration":{"scanType":"ENHANCED","rules":[` +
			`{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]}]}}`),
	})
}

func runMemberStatus(t *testing.T, f *fakeAWS) (string, error) {
	t.Helper()

	o := testOptionsUC(icFiles())
	o.env = "sandbox"

	var out bytes.Buffer

	err := showInspectorMemberStatus(o, testClient(f), &out)

	return out.String(), err
}

func Test_showInspectorMemberStatus(t *testing.T) {
	t.Parallel()

	t.Run("service-linked role と、宣言のリージョンのそれぞれの registry のスキャンの設定を出す", func(t *testing.T) {
		t.Parallel()

		f := imsWorld(t)
		out, err := runMemberStatus(t, f)
		require.NoError(t, err)
		assert.Contains(t, out, "AWSServiceRoleForAmazonInspector2: 在る")
		assert.Contains(t, out, "registry のスキャンの設定: ap-northeast-1: ENHANCED、規則 1\n  規則 1: 頻度 CONTINUOUS_SCAN、filter * (WILDCARD)\n")
		assert.Contains(t, out, "registry のスキャンの設定: us-east-1: ENHANCED、規則 1\n  規則 1: 頻度 CONTINUOUS_SCAN、filter * (WILDCARD)\n")
		assert.NotContains(t, out, "333333333333")
		assert.NotContains(t, out, "✅")
	})

	t.Run("service-linked role が無ければ「無い」と出す", func(t *testing.T) {
		t.Parallel()

		f := imsWorld(t)
		f.responses[inspectorGetRole] = fail(t, "An error occurred (NoSuchEntity) when calling the GetRole operation: none")
		out, err := runMemberStatus(t, f)
		require.NoError(t, err)
		assert.Contains(t, out, "AWSServiceRoleForAmazonInspector2: 無い")
	})

	t.Run("資格情報が ENV の ACTIVE のアカウントでなければ errPrecondition で、何も読まない", func(t *testing.T) {
		t.Parallel()

		for _, info := range []string{`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`, `{"AccountName":"tabp-sandbox","AccountState":"SUSPENDED"}`} {
			f := imsWorld(t)
			f.responses[imsAccountInfo] = ok(info)
			_, err := runMemberStatus(t, f)
			require.ErrorIs(t, err, errPrecondition)
			assert.NotContains(t, f.ops(), "iam get-role")
			assert.NotContains(t, f.ops(), imsScanConfig)
		}
	})

	t.Run("規則ごとに、頻度と filter を応答の順に出す", func(t *testing.T) {
		t.Parallel()

		f := imsWorld(t)
		f.responses[imsScanConfig] = ok(`{"scanningConfiguration":{"scanType":"ENHANCED","rules":[` +
			`{"scanFrequency":"SCAN_ON_PUSH","repositoryFilters":[{"filter":"tabp-sandbox/*","filterType":"WILDCARD"},{"filter":"app","filterType":"WILDCARD"}]},` +
			`{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[]}]}}`)
		out, err := runMemberStatus(t, f)
		require.NoError(t, err)
		assert.Contains(t, out, "ap-northeast-1: ENHANCED、規則 2\n"+
			"  規則 1: 頻度 SCAN_ON_PUSH、filter tabp-sandbox/* (WILDCARD)、app (WILDCARD)\n"+
			"  規則 2: 頻度 CONTINUOUS_SCAN、filter なし\n")
	})

	t.Run("規則が0件なら、規則の行を出さない", func(t *testing.T) {
		t.Parallel()

		f := imsWorld(t)
		f.responses[imsScanConfig] = ok(`{"scanningConfiguration":{"scanType":"BASIC","rules":[]}}`)
		out, err := runMemberStatus(t, f)
		require.NoError(t, err)
		assert.Contains(t, out, "registry のスキャンの設定: ap-northeast-1: BASIC、規則 0\n")
		assert.NotContains(t, out, "  規則 1")
	})

	t.Run("2つ目の規則の2つ目の filter が欠けていれば、リージョンと規則の番号を添えて止まり、そのリージョンの行を出さない", func(t *testing.T) {
		t.Parallel()

		f := imsWorld(t)
		f.responses[imsScanConfig] = ok(`{"scanningConfiguration":{"scanType":"ENHANCED","rules":[` +
			`{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]},` +
			`{"scanFrequency":"SCAN_ON_PUSH","repositoryFilters":[{"filter":"app","filterType":"WILDCARD"},{"filter":"x"}]}]}}`)
		out, err := runMemberStatus(t, f)
		require.ErrorIs(t, err, errAWSResponse)
		assert.Contains(t, err.Error(), "（ap-northeast-1）の規則 2")
		assert.NotContains(t, out, "registry のスキャンの設定: ap-northeast-1")
		assert.NotContains(t, out, "  規則 1")
	})

	for name, rules := range map[string]string{
		"規則の頻度が欠けた応答は errAWSResponse":      `[{"repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]}]`,
		"filter の値が欠けた応答は errAWSResponse":  `[{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filterType":"WILDCARD"}]}]`,
		"filter の種類が欠けた応答は errAWSResponse": `[{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*"}]}]`,
		"filter の欄が無い応答は errAWSResponse":   `[{"scanFrequency":"CONTINUOUS_SCAN"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := imsWorld(t)
			f.responses[imsScanConfig] = ok(`{"scanningConfiguration":{"scanType":"ENHANCED","rules":` + rules + `}}`)
			_, err := runMemberStatus(t, f)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("リージョンごとの応答を、そのリージョンの見出しの下に出す", func(t *testing.T) {
		t.Parallel()

		f := imsWorld(t)
		f.seq = map[string][]awsResult{imsScanConfig: {
			ok(`{"scanningConfiguration":{"scanType":"ENHANCED","rules":[{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]}]}}`),
			ok(`{"scanningConfiguration":{"scanType":"ENHANCED","rules":[{"scanFrequency":"SCAN_ON_PUSH","repositoryFilters":[{"filter":"app","filterType":"WILDCARD"}]}]}}`),
		}}
		out, err := runMemberStatus(t, f)
		require.NoError(t, err)
		assert.Contains(t, out, "registry のスキャンの設定: ap-northeast-1: ENHANCED、規則 1\n  規則 1: 頻度 CONTINUOUS_SCAN、filter * (WILDCARD)\n"+
			"registry のスキャンの設定: us-east-1: ENHANCED、規則 1\n  規則 1: 頻度 SCAN_ON_PUSH、filter app (WILDCARD)\n")
		var regions []string
		for _, c := range f.calls {
			if strings.Contains(strings.Join(c, " "), imsScanConfig) {
				for i, a := range c {
					if a == "--region" && i+1 < len(c) {
						regions = append(regions, c[i+1])
					}
				}
			}
		}
		assert.Equal(t, []string{"ap-northeast-1", "us-east-1"}, regions)
	})

	t.Run("scanType の無い応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := imsWorld(t)
		f.responses[imsScanConfig] = ok(`{"scanningConfiguration":{}}`)
		_, err := runMemberStatus(t, f)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("資格情報の partition に宣言の集合が無ければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		f := imsWorld(t)
		f.responses["sts get-caller-identity"] = ok(`{"Arn":"arn:aws-cn:sts::333333333333:assumed-role/ReadOnly/alice"}`)
		_, err := runMemberStatus(t, f)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_scanningRule_describe(t *testing.T) {
	t.Parallel()

	rule := func(t *testing.T, body string) scanningRule {
		t.Helper()

		var r scanningRule
		require.NoError(t, json.Unmarshal([]byte(body), &r))

		return r
	}

	t.Run("頻度と、filter を応答の順に値と種類で出す", func(t *testing.T) {
		t.Parallel()

		got, err := rule(t, `{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":"WILDCARD"},{"filter":"app","filterType":"WILDCARD"}]}`).describe()
		require.NoError(t, err)
		assert.Equal(t, "頻度 CONTINUOUS_SCAN、filter * (WILDCARD)、app (WILDCARD)", got)
	})

	t.Run("filter の欄が空の配列なら「filter なし」", func(t *testing.T) {
		t.Parallel()

		got, err := rule(t, `{"scanFrequency":"SCAN_ON_PUSH","repositoryFilters":[]}`).describe()
		require.NoError(t, err)
		assert.Equal(t, "頻度 SCAN_ON_PUSH、filter なし", got)
	})

	t.Run("filter の欄が無いか null なら、「filter なし」と読まず errAWSResponse", func(t *testing.T) {
		t.Parallel()

		for _, body := range []string{`{"scanFrequency":"SCAN_ON_PUSH"}`, `{"scanFrequency":"SCAN_ON_PUSH","repositoryFilters":null}`} {
			_, err := rule(t, body).describe()
			require.ErrorIs(t, err, errAWSResponse, body)
		}
	})

	t.Run("頻度か、filter の値か種類が空なら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		for _, body := range []string{
			`{"repositoryFilters":[{"filter":"*","filterType":"WILDCARD"}]}`,
			`{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"","filterType":"WILDCARD"}]}`,
			`{"scanFrequency":"CONTINUOUS_SCAN","repositoryFilters":[{"filter":"*","filterType":""}]}`,
		} {
			_, err := rule(t, body).describe()
			require.ErrorIs(t, err, errAWSResponse, body)
		}
	})
}
