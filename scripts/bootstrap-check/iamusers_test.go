package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// iamUsersDescs は、iam-users の desc を、表と独立に書いたもの（ADR-0702 決定15）。順序も出力の契約である。
var iamUsersDescs = []string{
	"呼び出し元が IAM user でも root でもない",
	"IAM user が break-glass の宣言の 2 つ（path /break-glass/ の break-glass-1・break-glass-2）だけ",
	"root にアクセスキーが無い",
	"root に MFA が在る",
	"割り当てられていない仮想 MFA デバイスが無い",
	"どの IAM user もアクセスキーを持たない",
}

const (
	usersBreakGlass = `{"Users":[{"UserName":"break-glass-1","Path":"/break-glass/"},{"UserName":"break-glass-2","Path":"/break-glass/"}]}`
	noKeys          = `{"AccessKeyMetadata":[]}`
	oneKey          = `{"AccessKeyMetadata":[{"AccessKeyId":"AKIAEXAMPLE"}]}`
)

var (
	callerKey     = jsonKey("sts", "get-caller-identity")
	listUsersKey  = jsonKey("iam", "list-users")
	summaryKey    = jsonKey("iam", "get-account-summary")
	unassignedKey = jsonKey("iam", "list-virtual-mfa-devices", "--assignment-status", "Unassigned")
)

func accessKeysKey(user string) string {
	return jsonKey("iam", "list-access-keys", "--user-name", user)
}

// iamUsersResponses は、iam-users の表のすべてが ok になる応答。
func iamUsersResponses() map[string]awsResult {
	return map[string]awsResult{
		callerKey:                      okResult(`{"Arn":"arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_tabp-read-only_0123456789abcdef/alice"}`),
		listUsersKey:                   okResult(usersBreakGlass),
		summaryKey:                     okResult(`{"SummaryMap":{"AccountAccessKeysPresent":0,"AccountMFAEnabled":1}}`),
		unassignedKey:                  okResult(`{"VirtualMFADevices":[]}`),
		accessKeysKey("break-glass-1"): okResult(noKeys),
		accessKeysKey("break-glass-2"): okResult(noKeys),
	}
}

// evalCheck は、c を fake の応答に対して評価する。
func evalCheck(t *testing.T, c check, responses map[string]awsResult) (verdict, error) {
	t.Helper()

	return c.eval(newQuery(verifyFake(t, responses, nil).fn, testRegion))
}

func Test_listUsers(t *testing.T) {
	t.Parallel()

	t.Run("UserName と Path を応答の順で返す", func(t *testing.T) {
		t.Parallel()

		users, reason, err := listUsers(newQuery(verifyFake(t, map[string]awsResult{listUsersKey: okResult(usersBreakGlass)}, nil).fn, testRegion))

		require.NoError(t, err)
		assert.Empty(t, reason)
		assert.Equal(t, []iamUser{{name: "break-glass-1", path: "/break-glass/"}, {name: "break-glass-2", path: "/break-glass/"}}, users)
	})

	t.Run("user が1つも無ければ空で、理由を返さない", func(t *testing.T) {
		t.Parallel()

		users, reason, err := listUsers(newQuery(verifyFake(t, map[string]awsResult{listUsersKey: okResult(`{"Users":[]}`)}, nil).fn, testRegion))

		require.NoError(t, err)
		assert.Empty(t, reason)
		assert.Empty(t, users)
	})

	for name, tc := range map[string]struct {
		result awsResult
		reason string
	}{
		"呼び出しが失敗":          {awsError("AccessDenied"), "呼び出しが失敗: An error occurred (AccessDenied) when calling the X operation: detail"},
		"Users が配列でない":     {okResult(`{"Users":{}}`), "応答を読めない"},
		"Users が無い":        {okResult(`{}`), "応答を読めない"},
		"UserName が文字列でない": {okResult(`{"Users":[{"UserName":1,"Path":"/"}]}`), "応答を読めない"},
		"Path が無い":         {okResult(`{"Users":[{"UserName":"break-glass-1"}]}`), "応答を読めない"},
	} {
		t.Run(name+"なら理由を返す", func(t *testing.T) {
			t.Parallel()

			users, reason, err := listUsers(newQuery(verifyFake(t, map[string]awsResult{listUsersKey: tc.result}, nil).fn, testRegion))

			require.NoError(t, err)
			assert.Equal(t, tc.reason, reason)
			assert.Nil(t, users)
		})
	}

	t.Run("aws を起動できなければ errAWSStart", func(t *testing.T) {
		t.Parallel()

		_, _, err := listUsers(newQuery(func(...string) awsResult { return awsResult{err: os.ErrNotExist} }, testRegion))

		require.ErrorIs(t, err, errAWSStart)
	})
}

func Test_callerCheck(t *testing.T) {
	t.Parallel()

	for name, arn := range map[string]string{
		"assumed-role": "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_tabp-read-only_0123456789abcdef/alice",
		"break-glass の role を引き受けた主体": "arn:aws:sts::123456789012:assumed-role/tabp-break-glass/bob",
	} {
		t.Run(name+"なら ok", func(t *testing.T) {
			t.Parallel()

			v, err := evalCheck(t, callerCheck(), map[string]awsResult{callerKey: okResult(`{"Arn":"` + arn + `"}`)})

			require.NoError(t, err)
			assert.Equal(t, verdict{ok: true}, v)
		})
	}

	for name, tc := range map[string]struct {
		result awsResult
		reason string
	}{
		"IAM user":    {okResult(`{"Arn":"arn:aws:iam::123456789012:user/break-glass/break-glass-1"}`), "IAM user で呼んでいる"},
		"root":        {okResult(`{"Arn":"arn:aws:iam::123456789012:root"}`), "root で呼んでいる"},
		"Arn が無い":     {okResult(`{}`), "応答を読めない"},
		"Arn が文字列でない": {okResult(`{"Arn":1}`), "応答を読めない"},
		"呼び出しが失敗":     {awsError("ExpiredToken"), "呼び出しが失敗: An error occurred (ExpiredToken) when calling the X operation: detail"},
	} {
		t.Run(name+"なら NG で、ARN を出さない", func(t *testing.T) {
			t.Parallel()

			v, err := evalCheck(t, callerCheck(), map[string]awsResult{callerKey: tc.result})

			require.NoError(t, err)
			assert.Equal(t, verdict{reason: tc.reason}, v)
			assert.NotContains(t, v.reason, "123456789012")
		})
	}
}

func Test_declaredUsersCheck(t *testing.T) {
	t.Parallel()

	t.Run("desc は宣言の user と path を名指す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, iamUsersDescs[1], declaredUsersCheck().desc)
	})

	t.Run("break-glass の2つだけなら ok", func(t *testing.T) {
		t.Parallel()

		v, err := evalCheck(t, declaredUsersCheck(), map[string]awsResult{listUsersKey: okResult(usersBreakGlass)})

		require.NoError(t, err)
		assert.Equal(t, verdict{ok: true}, v)
	})

	for name, tc := range map[string]struct {
		result awsResult
		reason string
	}{
		"宣言の外の user が在る": {okResult(`{"Users":[{"UserName":"break-glass-1","Path":"/break-glass/"},{"UserName":"break-glass-2","Path":"/break-glass/"},` +
			`{"UserName":"tabp-trail","Path":"/"},{"UserName":"alice","Path":"/"}]}`), "宣言の外の user が 2 つ在る"},
		"break-glass の名前でも path が違う": {okResult(`{"Users":[{"UserName":"break-glass-1","Path":"/break-glass/"},{"UserName":"break-glass-2","Path":"/"}]}`),
			"宣言の user のうち 1 つが無い、宣言の外の user が 1 つ在る"},
		"break-glass が1つ欠ける": {okResult(`{"Users":[{"UserName":"break-glass-1","Path":"/break-glass/"}]}`), "宣言の user のうち 1 つが無い"},
		"user が1つも無い":        {okResult(`{"Users":[]}`), "宣言の user のうち 2 つが無い"},
		"応答が配列でない":           {okResult(`{"Users":"x"}`), "応答を読めない"},
		"呼び出しが失敗":            {awsError("AccessDenied"), "呼び出しが失敗: An error occurred (AccessDenied) when calling the X operation: detail"},
	} {
		t.Run(name+"なら NG で、宣言の外の user の名前を出さない", func(t *testing.T) {
			t.Parallel()

			v, err := evalCheck(t, declaredUsersCheck(), map[string]awsResult{listUsersKey: tc.result})

			require.NoError(t, err)
			assert.Equal(t, verdict{reason: tc.reason}, v)
			assert.NotContains(t, v.reason, "alice")
			assert.NotContains(t, v.reason, "tabp-trail")
		})
	}
}

func Test_noAccessKeysCheck(t *testing.T) {
	t.Parallel()

	t.Run("どの user もアクセスキーを持たなければ ok", func(t *testing.T) {
		t.Parallel()

		v, err := evalCheck(t, noAccessKeysCheck(), map[string]awsResult{
			listUsersKey: okResult(usersBreakGlass), accessKeysKey("break-glass-1"): okResult(noKeys), accessKeysKey("break-glass-2"): okResult(noKeys),
		})

		require.NoError(t, err)
		assert.Equal(t, verdict{ok: true}, v)
	})

	t.Run("宣言の外の user のアクセスキーも数え、名前を出さない", func(t *testing.T) {
		t.Parallel()

		v, err := evalCheck(t, noAccessKeysCheck(), map[string]awsResult{
			listUsersKey:                   okResult(`{"Users":[{"UserName":"break-glass-1","Path":"/break-glass/"},{"UserName":"alice","Path":"/"}]}`),
			accessKeysKey("break-glass-1"): okResult(noKeys), accessKeysKey("alice"): okResult(oneKey),
		})

		require.NoError(t, err)
		assert.Equal(t, verdict{reason: "アクセスキーを持つ user が 1 つ在る"}, v)
		assert.NotContains(t, v.reason, "alice")
	})

	for name, tc := range map[string]struct {
		responses map[string]awsResult
		reason    string
	}{
		"break-glass の user がアクセスキーを持つ": {map[string]awsResult{
			listUsersKey: okResult(usersBreakGlass), accessKeysKey("break-glass-1"): okResult(noKeys), accessKeysKey("break-glass-2"): okResult(oneKey),
		}, "アクセスキーを持つ user が 1 つ在る"},
		"user の一覧の呼び出しが失敗": {map[string]awsResult{listUsersKey: awsError("AccessDenied")},
			"IAM user の一覧を読めない: 呼び出しが失敗: An error occurred (AccessDenied) when calling the X operation: detail"},
		"user の一覧が配列でない": {map[string]awsResult{listUsersKey: okResult(`{"Users":{}}`)}, "IAM user の一覧を読めない: 応答を読めない"},
		"user が1つも無い":    {map[string]awsResult{listUsersKey: okResult(`{"Users":[]}`)}, "IAM user が1つも無い"},
		"list-access-keys が失敗": {map[string]awsResult{listUsersKey: okResult(usersBreakGlass), accessKeysKey("break-glass-1"): awsError("NoSuchEntity")},
			"呼び出しが失敗: An error occurred (NoSuchEntity) when calling the X operation: detail"},
		"AccessKeyMetadata が配列でない": {map[string]awsResult{listUsersKey: okResult(usersBreakGlass), accessKeysKey("break-glass-1"): okResult(`{}`)}, "応答を読めない"},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			v, err := evalCheck(t, noAccessKeysCheck(), tc.responses)

			require.NoError(t, err)
			assert.Equal(t, verdict{reason: tc.reason}, v)
		})
	}

	t.Run("aws を起動できなければ errAWSStart", func(t *testing.T) {
		t.Parallel()

		_, err := noAccessKeysCheck().eval(newQuery(func(...string) awsResult { return awsResult{err: os.ErrNotExist} }, testRegion))

		require.ErrorIs(t, err, errAWSStart)
	})
}

func Test_unassignedMFACheck(t *testing.T) {
	t.Parallel()

	t.Run("0件なら ok", func(t *testing.T) {
		t.Parallel()

		v, err := evalCheck(t, unassignedMFACheck(), map[string]awsResult{unassignedKey: okResult(`{"VirtualMFADevices":[]}`)})

		require.NoError(t, err)
		assert.Equal(t, verdict{ok: true}, v)
	})

	for name, tc := range map[string]struct {
		result awsResult
		reason string
	}{
		"割り当ての無い仮想 MFA が残る": {okResult(`{"VirtualMFADevices":[{"SerialNumber":"arn:aws:iam::123456789012:mfa/x"}]}`), "1 つ在る"},
		"応答が配列でない":          {okResult(`{}`), "応答を読めない"},
		"呼び出しが失敗":           {awsError("AccessDenied"), "呼び出しが失敗: An error occurred (AccessDenied) when calling the X operation: detail"},
	} {
		t.Run(name+"なら NG で、シリアル番号を出さない", func(t *testing.T) {
			t.Parallel()

			v, err := evalCheck(t, unassignedMFACheck(), map[string]awsResult{unassignedKey: tc.result})

			require.NoError(t, err)
			assert.Equal(t, verdict{reason: tc.reason}, v)
			assert.NotContains(t, v.reason, "123456789012")
		})
	}
}

func Test_iamUsersSteps(t *testing.T) {
	t.Parallel()

	t.Run("すべて満たせば NG 0 件", func(t *testing.T) {
		t.Parallel()

		steps := iamUsersSteps()
		lines, err := runStepLines(t, verifyFake(t, iamUsersResponses(), nil), steps)

		require.NoError(t, err)
		assert.Equal(t, append(okLines(iamUsersDescs), "# 結果: 6 件のうち NG 0 件"), lines)
	})

	for name, tc := range map[string]struct {
		override map[string]awsResult
		line     string
	}{
		"root のアクセスキーが在る": {map[string]awsResult{summaryKey: okResult(`{"SummaryMap":{"AccountAccessKeysPresent":1,"AccountMFAEnabled":1}}`)}, "NG  " + iamUsersDescs[2]},
		"root に MFA が無い":  {map[string]awsResult{summaryKey: okResult(`{"SummaryMap":{"AccountAccessKeysPresent":0,"AccountMFAEnabled":0}}`)}, "NG  " + iamUsersDescs[3]},
		"呼び出し元が IAM user": {map[string]awsResult{callerKey: okResult(`{"Arn":"arn:aws:iam::123456789012:user/tabp-trail"}`)}, "NG  " + iamUsersDescs[0] + "（IAM user で呼んでいる）"},
	} {
		t.Run(name+"なら、その行だけが NG", func(t *testing.T) {
			t.Parallel()

			lines, err := runStepLines(t, verifyFake(t, iamUsersResponses(), tc.override), iamUsersSteps())

			require.ErrorIs(t, err, errMismatch)
			assert.Contains(t, lines, tc.line)
			assert.Equal(t, "# 結果: 6 件のうち NG 1 件", lines[len(lines)-1])
		})
	}

	t.Run("summary を読めなければ、その2行が理由を添えて NG", func(t *testing.T) {
		t.Parallel()

		lines, err := runStepLines(t, verifyFake(t, iamUsersResponses(), map[string]awsResult{summaryKey: okResult(`[]`)}), iamUsersSteps())

		require.ErrorIs(t, err, errMismatch)
		assert.Contains(t, lines, "NG  "+iamUsersDescs[2]+"（応答を読めない）")
		assert.Contains(t, lines, "NG  "+iamUsersDescs[3]+"（応答を読めない）")
	})

	t.Run("読むだけの操作しか呼ばない", func(t *testing.T) {
		t.Parallel()

		f := verifyFake(t, iamUsersResponses(), nil)
		_, err := runStepLines(t, f, iamUsersSteps())

		require.NoError(t, err)
		assert.Empty(t, writeOps(f.calls))
	})
}
