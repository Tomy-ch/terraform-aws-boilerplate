package main

import (
	"bytes"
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
		f.responses["organizations list-roots"+icOrg] = ok(`{"Roots":[{"Id":"r-1","PolicyTypes":[]}]}`)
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
		imsScanConfig:             ok(`{"registryId":"333333333333","scanningConfiguration":{"scanType":"ENHANCED","rules":[{},{}]}}`),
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
		assert.Contains(t, out, "registry のスキャンの設定: ap-northeast-1: ENHANCED、規則 2")
		assert.Contains(t, out, "registry のスキャンの設定: us-east-1: ENHANCED、規則 2")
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
