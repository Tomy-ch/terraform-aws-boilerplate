package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const accountIDsParam = "ssm get-parameter --name arn:aws:ssm:" + testRegion + ":" + auditAdmin + ":parameter/tabp/organization-baseline/account-ids"

func accountIDsOf(t *testing.T, value string) awsResult {
	t.Helper()

	b, err := json.Marshal(map[string]any{"Parameter": map[string]string{"Value": value}})
	require.NoError(t, err)

	return ok(string(b))
}

func Test_readOrgIdentity(t *testing.T) {
	t.Parallel()

	t.Run("組織の ID と管理アカウントの ID を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeOrg: ok(`{"Organization":{"Id":"` + auditOrgID + `","MasterAccountId":"` + auditAdmin + `"}}`)})
		got, err := readOrgIdentity(testClient(f))
		require.NoError(t, err)
		assert.Equal(t, orgIdentity{id: auditOrgID, management: auditAdmin}, got)
	})

	t.Run("読み取りが拒まれれば、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeOrg: fail(t,
			"An error occurred (AccessDeniedException) when calling the DescribeOrganization operation: User: arn:aws:sts::"+auditLA+":assumed-role/role-mark/session-mark is not authorized")})
		_, err := readOrgIdentity(testClient(f))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Equal(t, "aws organizations describe-organization: AccessDeniedException（DescribeOrganization）: aws の呼び出しが失敗しました", err.Error())
	})

	for name, body := range map[string]string{
		"管理アカウントの ID が無い":     `{"Organization":{"Id":"` + auditOrgID + `"}}`,
		"管理アカウントの ID が12桁でない": `{"Organization":{"MasterAccountId":"1111"}}`,
		"Organization が無い":    `{}`,
		"応答が null":            `null`,
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{describeOrg: ok(body)})
			_, err := readOrgIdentity(testClient(f))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}
}

func Test_readAccountIDs(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, partition string, responses map[string]awsResult) (map[string]string, error) {
		t.Helper()

		return readAccountIDs(testClient(newFakeAWS(t, responses)), partition, testProject, auditAdmin)
	}

	t.Run("共有の parameter の対応表に、admin として管理アカウントの ID を足す", func(t *testing.T) {
		t.Parallel()

		got, err := run(t, "aws", map[string]awsResult{accountIDsParam: accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`)})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"admin": auditAdmin, "log-archive": auditLA}, got)
	})

	t.Run("parameter が admin を持っていても、管理アカウントの ID で上書きする", func(t *testing.T) {
		t.Parallel()

		got, err := run(t, "aws", map[string]awsResult{accountIDsParam: accountIDsOf(t, `{"admin":"`+auditLA+`"}`)})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"admin": auditAdmin}, got)
	})

	t.Run("空の対応表は、admin だけを持つ", func(t *testing.T) {
		t.Parallel()

		got, err := run(t, "aws", map[string]awsResult{accountIDsParam: accountIDsOf(t, `{}`)})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"admin": auditAdmin}, got)
	})

	t.Run("parameter の ARN は、渡した partition と client の region と管理アカウントで組む", func(t *testing.T) {
		t.Parallel()

		got, err := run(t, "aws-cn", map[string]awsResult{
			strings.Replace(accountIDsParam, "arn:aws:", "arn:aws-cn:", 1): accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`),
		})
		require.NoError(t, err)
		assert.Equal(t, auditLA, got["log-archive"])
	})

	t.Run("読み取りが拒まれれば、失敗の文は code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		_, err := run(t, "aws", map[string]awsResult{accountIDsParam: fail(t,
			"An error occurred (AccessDeniedException) when calling the GetParameter operation: User: arn:aws:sts::"+auditLA+":assumed-role/role-mark/session-mark is not authorized to perform: ssm:GetParameter on resource: arn:aws:ssm:"+testRegion+":"+auditAdmin+":parameter/tabp/organization-baseline/account-ids")})
		require.ErrorIs(t, err, errAWSFailed)
		assert.Equal(t, "aws ssm get-parameter: AccessDeniedException（GetParameter）: aws の呼び出しが失敗しました", err.Error())
	})

	for name, value := range map[string]string{
		"値が JSON でない":     `not json`,
		"値が空":             ``,
		"値が null":         `null`,
		"値が配列":            `["` + auditLA + `"]`,
		"ID が文字列でない":      `{"log-archive":222222222222}`,
		"ID が12桁でない":      `{"log-archive":"2222"}`,
		"ID が空":           `{"log-archive":""}`,
		"env が空":          `{"":"` + auditLA + `"}`,
		"1つだけ ID が12桁でない": `{"log-archive":"` + auditLA + `","dev":"x"}`,
	} {
		t.Run(name+"なら errAWSResponse で、値を文に載せない", func(t *testing.T) {
			t.Parallel()

			_, err := run(t, "aws", map[string]awsResult{accountIDsParam: accountIDsOf(t, value)})
			require.ErrorIs(t, err, errAWSResponse)
			assert.NotContains(t, err.Error(), auditLA)
		})
	}

	t.Run("parameter の応答が null なら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := run(t, "aws", map[string]awsResult{accountIDsParam: ok(`null`)})
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_readAccountIDsParameter(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, responses map[string]awsResult) (map[string]string, error) {
		t.Helper()

		return readAccountIDsParameter(testClient(newFakeAWS(t, responses)), testRegion, "aws", testProject, auditAdmin)
	}

	t.Run("共有の parameter の対応表を、admin を足さずにそのまま返す", func(t *testing.T) {
		t.Parallel()

		got, err := run(t, map[string]awsResult{accountIDsParam: accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`)})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"log-archive": auditLA}, got)
	})

	t.Run("parameter が admin を持てば、上書きせずにその値のまま返す", func(t *testing.T) {
		t.Parallel()

		got, err := run(t, map[string]awsResult{accountIDsParam: accountIDsOf(t, `{"admin":"`+auditLA+`"}`)})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"admin": auditLA}, got)
	})

	t.Run("読み取りが拒まれれば errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err := run(t, map[string]awsResult{accountIDsParam: fail(t, "An error occurred (AccessDeniedException) when calling the GetParameter operation: x")})
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("parameter は渡した region で、その region の ARN を名指して読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{
			strings.Replace(accountIDsParam, testRegion, "us-west-2", 1): accountIDsOf(t, `{"log-archive":"`+auditLA+`"}`),
		})
		_, err := readAccountIDsParameter(testClient(f), "us-west-2", "aws", testProject, auditAdmin)
		require.NoError(t, err)
		require.Len(t, f.calls, 1)
		assert.Equal(t, []string{"--region", "us-west-2"}, f.calls[0][len(f.calls[0])-2:])
	})

	for name, value := range map[string]string{
		"値が JSON でない":   `not json`,
		"値が null":       `null`,
		"ID が12桁でない":    `{"log-archive":"2222"}`,
		"env が空":        `{"":"` + auditLA + `"}`,
		"ID が11桁":       `{"log-archive":"22222222222"}`,
		"ID が13桁":       `{"log-archive":"2222222222222"}`,
		"同じ env が2回現れる": `{"log-archive":"` + auditAdmin + `","log-archive":"` + auditLA + `"}`,
		"env が ARN の形":  `{"arn:aws:ssm:x:` + auditAdmin + `:parameter/p":"` + auditLA + `"}`,
		"env が大文字を含む":   `{"Dev":"` + auditLA + `"}`,
	} {
		t.Run(name+"なら errAWSResponse で、値を文に載せない", func(t *testing.T) {
			t.Parallel()

			_, err := run(t, map[string]awsResult{accountIDsParam: accountIDsOf(t, value)})
			require.ErrorIs(t, err, errAWSResponse)
			assert.NotContains(t, err.Error(), auditLA)
		})
	}
}

func Test_decodeAccountIDs(t *testing.T) {
	t.Parallel()

	t.Run("文字列の値の object を読む", func(t *testing.T) {
		t.Parallel()

		got, ok := decodeAccountIDs(`{"sandbox":"` + auditLA + `","dev":"` + auditAdmin + `"}`)
		require.True(t, ok)
		assert.Equal(t, map[string]string{"sandbox": auditLA, "dev": auditAdmin}, got)
	})

	t.Run("空の object は空の対応表", func(t *testing.T) {
		t.Parallel()

		got, ok := decodeAccountIDs(`{}`)
		require.True(t, ok)
		assert.Empty(t, got)
	})

	for name, value := range map[string]string{
		"同じ key が2回現れる":    `{"sandbox":"` + auditAdmin + `","sandbox":"` + auditLA + `"}`,
		"object の後ろに余りが在る": `{"sandbox":"` + auditLA + `"} {}`,
		"値が文字列でない":         `{"sandbox":1}`,
		"値が null":          `{"sandbox":null}`,
		"値が object":        `{"sandbox":{}}`,
		"object でない":       `["` + auditLA + `"]`,
		"null":             `null`,
		"空":                ``,
		"閉じていない":           `{"sandbox":"` + auditLA + `"`,
	} {
		t.Run(name+"なら false", func(t *testing.T) {
			t.Parallel()

			_, ok := decodeAccountIDs(value)
			assert.False(t, ok)
		})
	}
}
