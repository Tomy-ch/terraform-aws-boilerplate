package main

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// recordingClient は、SDK が送る要求を記録し、status で答える HTTP の client です。ネットワークへ出ない。
type recordingClient struct {
	mu       sync.Mutex
	status   int
	body     string
	requests []*http.Request
}

func (c *recordingClient) Do(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests = append(c.requests, r)
	body := c.body
	if body == "" {
		body = `{"__type":"KMSInternalException","message":"m"}`
	}
	resp := jsonResponse(c.status, body)
	resp.Header.Set("x-amzn-RequestId", "req-1")
	resp.Request = r

	return resp, nil
}

func Test_awsConfig(t *testing.T) {
	// t.Setenv を使うので並行にしない。
	t.Run("AWS_* と HOME の共有の設定を読まず、名指した region と資格情報で1回だけ送る", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".aws"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(home, ".aws", "config"), []byte("[default]\nregion = eu-west-1\nendpoint_url = https://evil.example\ncredential_process = /bin/false\n"), 0o600))
		t.Setenv("HOME", home)
		t.Setenv("AWS_REGION", "eu-west-1")
		t.Setenv("AWS_DEFAULT_REGION", "eu-west-1")
		t.Setenv("AWS_ENDPOINT_URL", "https://evil.example")
		t.Setenv("AWS_ENDPOINT_URL_KMS", "https://evil.example")
		t.Setenv("AWS_ACCESS_KEY_ID", "AKENV")
		t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
		t.Setenv("AWS_PROFILE", "other")
		t.Setenv("AWS_MAX_ATTEMPTS", "5")
		t.Setenv("AWS_RETRY_MODE", "adaptive")

		client := &recordingClient{status: http.StatusInternalServerError}
		creds := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "AKMECH", SecretAccessKey: "s"}, nil
		})
		_, err := kms.NewFromConfig(awsConfig(testRegion, creds, client)).DescribeKey(context.Background(), &kms.DescribeKeyInput{KeyId: aws.String("k")})
		require.Error(t, err)
		require.Len(t, client.requests, 1, "SDK は再試行しない（送り直すかは機構が決める）")
		r := client.requests[0]
		assert.Equal(t, "kms."+testRegion+".amazonaws.com", r.URL.Host)
		assert.Contains(t, r.Header.Get("Authorization"), "Credential=AKMECH/")
		assert.NotContains(t, r.Header.Get("Authorization"), "AKENV")
	})
}

func Test_newServices(t *testing.T) {
	t.Parallel()

	t.Run("session の資格情報で4つの client を組む", func(t *testing.T) {
		t.Parallel()

		client := &recordingClient{status: http.StatusOK}
		s := session{creds: aws.Credentials{AccessKeyID: "AKSESSION", SecretAccessKey: "s", SessionToken: "tok"}}
		svc := newServices(testRegion, s, client)
		require.NotNil(t, svc.kms)
		assert.NotNil(t, svc.sns)
		assert.NotNil(t, svc.ledger)
		assert.NotNil(t, svc.trail)
		_, _ = svc.kms.DescribeKey(context.Background(), &kms.DescribeKeyInput{KeyId: aws.String("k")})
		require.Len(t, client.requests, 1)
		assert.Contains(t, client.requests[0].Header.Get("Authorization"), "Credential=AKSESSION/")
		assert.Equal(t, "tok", client.requests[0].Header.Get("X-Amz-Security-Token"))
	})
}

func Test_oidcToken(t *testing.T) {
	t.Parallel()

	t.Run("audience を STS にして bearer を付けて要求し、JWT を返す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		got, err := oidcToken(context.Background(), w.deps())
		require.NoError(t, err)
		assert.Equal(t, w.token(), got)
	})

	for name, url := range map[string]string{
		"空":                       "",
		"http":                    "http://pipelines.actions.githubusercontent.com/t",
		"GitHub Actions の外の host": "https://evil.example/t",
		"suffix だけの host":         "https://actions.githubusercontent.com/t",
		"利用者を含む":                  "https://u@pipelines.actions.githubusercontent.com/t",
	} {
		t.Run("要求先が"+name+"なら、要求せずに errOIDC", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			w.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = url
			d := w.deps()
			called := false
			d.http = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { called = true; return nil, errNoResponse })}
			_, err := oidcToken(context.Background(), d)
			require.ErrorIs(t, err, errOIDC)
			assert.False(t, called)
		})
	}

	for name, resp := range map[string]struct {
		status int
		body   string
	}{
		"200 でない":   {http.StatusForbidden, `{"value":"a.b.c"}`},
		"JSON でない":  {http.StatusOK, `x`},
		"JWT の形でない": {http.StatusOK, `{"value":"a.b"}`},
		"空の部分を持つ":   {http.StatusOK, `{"value":"a..c"}`},
		"空白を含む":     {http.StatusOK, `{"value":"a.b c.d"}`},
		"上限を超える":    {http.StatusOK, `{"value":"a.` + strings.Repeat("b", maxTokenSize) + `.c"}`},
	} {
		t.Run("応答が"+name+"なら errOIDC", func(t *testing.T) {
			t.Parallel()

			d := newWorld(t).deps()
			d.http = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return jsonResponse(resp.status, resp.body), nil })}
			_, err := oidcToken(context.Background(), d)
			require.ErrorIs(t, err, errOIDC)
		})
	}

	t.Run("bearer が無ければ errOIDC", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		delete(w.env, "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
		_, err := oidcToken(context.Background(), w.deps())
		require.ErrorIs(t, err, errOIDC)
	})

	t.Run("要求が失敗すれば、要求先と bearer を文に入れずに errOIDC", func(t *testing.T) {
		t.Parallel()

		d := newWorld(t).deps()
		d.http = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, errNoResponse })}
		_, err := oidcToken(context.Background(), d)
		require.ErrorIs(t, err, errOIDC)
		assert.NotContains(t, err.Error(), "bearer-x")
		assert.NotContains(t, err.Error(), "pipelines")
	})
}

func Test_assumeRole(t *testing.T) {
	t.Parallel()

	t.Run("RoleSessionName を実行 ID にして引き受け、session を返す", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		got, err := assumeRole(context.Background(), w.deps(), testRegion, applyRole, "e-1")
		require.NoError(t, err)
		assert.Equal(t, "arn:aws:sts::"+testAccount+":assumed-role/proj-stg-ci-ops-apply/e-1", got.ARN)
		assert.Equal(t, testAccount, got.Account)
		assert.Equal(t, "aws", got.Partition)
		assert.Equal(t, "e-1", got.Name)
		assert.Equal(t, "AROAPROJSTGCIOPSAPPLY:e-1", got.AssumedRoleID)
		assert.Equal(t, "AK-proj-stg-ci-ops-apply", got.AccessKeyID)
		assert.Equal(t, testNow, got.Started)
		assert.Equal(t, testNow.Add(time.Hour), got.Expires)
		require.Len(t, w.sts.calls, 1)
		c := w.sts.calls[0]
		assert.Equal(t, "e-1", aws.ToString(c.RoleSessionName))
		assert.Equal(t, w.token(), aws.ToString(c.WebIdentityToken))
		assert.Equal(t, oidcClaims{RunID: applyRun, RunAttempt: "1", Repository: testRepo, Environment: "stg-ops-apply"}, got.Claims, "STS に渡した token の claim")
		assert.Equal(t, int32(sessionSeconds), aws.ToInt32(c.DurationSeconds))
	})

	for name, c := range map[string]struct {
		role, id string
		want     error
	}{
		"role の ARN でない":       {"arn:aws:iam::" + testAccount + ":user/u", "e-1", errUsage},
		"実行 ID が STS の下限に満たない": {applyRole, "e", errUsage},
		"実行 ID が STS の上限を超える":  {applyRole, strings.Repeat("e", 65), errUsage},
		"実行 ID が使えない文字を含む":     {applyRole, "e/1", errUsage},
	} {
		t.Run(name+"なら、引き受けずに errUsage", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			_, err := assumeRole(context.Background(), w.deps(), testRegion, c.role, c.id)
			require.ErrorIs(t, err, c.want)
			assert.Empty(t, w.sts.calls)
		})
	}

	t.Run("STS の上限ちょうど（64文字）の実行 ID は通る", func(t *testing.T) {
		t.Parallel()

		_, err := assumeRole(context.Background(), newWorld(t).deps(), testRegion, applyRole, strings.Repeat("e", 64))
		require.NoError(t, err)
	})

	for name, arn := range map[string]string{
		"別の role":    "arn:aws:sts::" + testAccount + ":assumed-role/other/e-1",
		"別の session": "arn:aws:sts::" + testAccount + ":assumed-role/proj-stg-ci-ops-apply/e-2",
		"別の account": "arn:aws:sts::111111111111:assumed-role/proj-stg-ci-ops-apply/e-1",
		"形の違う ARN":   "arn:aws:iam::" + testAccount + ":role/proj-stg-ci-ops-apply",
	} {
		t.Run("返った session が"+name+"なら errAssume", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			w.sts.arn = arn
			_, err := assumeRole(context.Background(), w.deps(), testRegion, applyRole, "e-1")
			require.ErrorIs(t, err, errAssume)
		})
	}

	for name, id := range map[string]string{
		"別の session の名前": "AROAEXAMPLE1:e-2",
		"role でない主体の ID": "AIDAEXAMPLE1:e-1",
		"role の ID が無い":  "e-1",
		"区切りの無い値":        "AROAEXAMPLE1",
		"空":              "",
		"小文字の role の ID": "AROAexample:e-1",
	} {
		t.Run("返った AssumedRoleId が"+name+"なら errAssume", func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			w.sts.assumedID = &id
			_, err := assumeRole(context.Background(), w.deps(), testRegion, applyRole, "e-1")
			require.ErrorIs(t, err, errAssume)
		})
	}

	t.Run("STS のエラーは、AWS のエラーの文を入れずに errAssume", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.sts.err = apiErr{code: "AccessDenied", status: 403}
		_, err := assumeRole(context.Background(), w.deps(), testRegion, applyRole, "e-1")
		require.ErrorIs(t, err, errAssume)
		assert.NotContains(t, err.Error(), "secret message")
	})

	t.Run("応答に資格情報が無ければ errAssume", func(t *testing.T) {
		t.Parallel()

		d := newWorld(t).deps()
		d.sts = func(string) stsAPI { return emptySTS{} }
		_, err := assumeRole(context.Background(), d, testRegion, applyRole, "e-1")
		require.ErrorIs(t, err, errAssume)
	})

	t.Run("OIDC の token を取れなければ、引き受けずに errOIDC", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.env["ACTIONS_ID_TOKEN_REQUEST_URL"] = ""
		_, err := assumeRole(context.Background(), w.deps(), testRegion, applyRole, "e-1")
		require.ErrorIs(t, err, errOIDC)
		assert.Empty(t, w.sts.calls)
	})
}

type emptySTS struct{}

func (emptySTS) AssumeRoleWithWebIdentity(context.Context, *sts.AssumeRoleWithWebIdentityInput, ...func(*sts.Options)) (*sts.AssumeRoleWithWebIdentityOutput, error) {
	return &sts.AssumeRoleWithWebIdentityOutput{}, nil
}

func Test_classify(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		status int
		body   string
		want   callResult
	}{
		"実物の SDK の 400 の code の在るエラーは処理されなかった": {400, `{"__type":"NotFoundException","message":"m"}`, callResult{Answered: true, Status: 400, Code: "NotFoundException", RequestID: "req-1"}},
		"実物の SDK の 500 は結果を決められない":             {500, `{"__type":"KMSInternalException","message":"m"}`, callResult{Status: 500, Code: "KMSInternalException", RequestID: "req-1"}},
		"実物の SDK の本体を読めない 400 は結果を決められない":      {400, `not json`, callResult{Status: 400, RequestID: "req-1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := &recordingClient{status: c.status, body: c.body}
			creds := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "AK", SecretAccessKey: "s"}, nil
			})
			_, err := kms.NewFromConfig(awsConfig(testRegion, creds, client)).DescribeKey(context.Background(), &kms.DescribeKeyInput{KeyId: aws.String("k")})
			require.Error(t, err)
			assert.Equal(t, c.want, classify(err, middleware.Metadata{}))
		})
	}

	for name, c := range map[string]struct {
		err  error
		md   middleware.Metadata
		want callResult
	}{
		"成功は応答の metadata の要求 ID":           {nil, withRequestID("r1"), callResult{Answered: true, Status: 200, RequestID: "r1"}},
		"成功で要求 ID が無ければ空":                  {nil, middleware.Metadata{}, callResult{Answered: true, Status: 200}},
		"4xx の code の在る AWS のエラーは処理されなかった": {apiErr{code: "X", status: 400, reqID: "r2"}, middleware.Metadata{}, callResult{Answered: true, Status: 400, Code: "X", RequestID: "r2"}},
		"499 の code の在るエラーも処理されなかった":       {apiErr{code: "X", status: 499}, middleware.Metadata{}, callResult{Answered: true, Status: 499, Code: "X"}},
		"5xx は結果を決められない":                   {apiErr{code: "KMSInternalException", status: 500}, middleware.Metadata{}, callResult{Status: 500, Code: "KMSInternalException"}},
		"code の無い 4xx は結果を決められない":          {apiErr{status: 400}, middleware.Metadata{}, callResult{Status: 400}},
		"SDK が code を読めない 4xx は結果を決められない":  {apiErr{code: unknownCode, status: 400}, middleware.Metadata{}, callResult{Status: 400, Code: unknownCode}},
		"本体を読めない応答は結果を決められない":              {statusOnly{status: 400}, middleware.Metadata{}, callResult{Status: 400}},
		"包んだ AWS のエラーも同じ":                  {wrapErr(apiErr{code: "X", status: 400}), middleware.Metadata{}, callResult{Answered: true, Status: 400, Code: "X"}},
		"応答の無い失敗は届いたか決められない":               {errNoResponse, middleware.Metadata{}, callResult{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, classify(c.err, c.md))
		})
	}
}

func wrapErr(err error) error { return xerrors.Wrap(err, "包む") }

func Test_awsError(t *testing.T) {
	t.Parallel()

	t.Run("publicdiag の文法の欄だけを入れ、AWS のエラーの文を入れない", func(t *testing.T) {
		t.Parallel()

		err := awsError(errAWS, "KMS", "DescribeKey", apiErr{code: "AccessDeniedException", status: 400})
		require.ErrorIs(t, err, errAWS)
		assert.Contains(t, err.Error(), "診断: kind=api-error; service=KMS; operation=DescribeKey; status=400; code=AccessDeniedException")
		assert.NotContains(t, err.Error(), "secret message")
	})

	t.Run("応答の無い失敗は状態と code を持たない", func(t *testing.T) {
		t.Parallel()

		err := awsError(errAWS, "SNS", "DeleteTopic", errNoResponse)
		require.ErrorIs(t, err, errAWS)
		assert.Contains(t, err.Error(), "診断: kind=api-error; service=SNS; operation=DeleteTopic")
		assert.NotContains(t, err.Error(), "status=")
		assert.NotContains(t, err.Error(), errNoResponse.Error())
	})
}

func Test_diagError_Error(t *testing.T) {
	t.Parallel()

	t.Run("診断の行と包んだ誤りの文", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "診断: code=X: "+errAWS.Error(), diagError{line: "診断: code=X", err: errAWS}.Error())
	})
}

func Test_diagError_Unwrap(t *testing.T) {
	t.Parallel()

	t.Run("包んだ誤りを返す", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, diagError{line: "診断: code=X", err: errAWS}.Unwrap(), errAWS)
	})
}

// statusOnly は、状態だけを持ち、サービスのエラーの code を持たない誤り（smithy.DeserializationError を包んだ応答）の偽物です。
type statusOnly struct{ status int }

func (e statusOnly) Error() string       { return "deserialization failed" }
func (e statusOnly) HTTPStatusCode() int { return e.status }

func Test_tokenClaims(t *testing.T) {
	t.Parallel()

	t.Run("payload の run・run の試行・repository・environment を読む", func(t *testing.T) {
		t.Parallel()

		got, err := tokenClaims(newWorld(t).token())
		require.NoError(t, err)
		assert.Equal(t, oidcClaims{RunID: applyRun, RunAttempt: "1", Repository: testRepo, Environment: "stg-ops-apply"}, got)
	})

	for name, token := range map[string]string{
		"JWT の形でない":            "a.b",
		"payload が base64 でない": "a.!!!.c",
		"payload が JSON でない":   "a.eA.c",
		"run_id が文字列でない":       "a." + base64.RawURLEncoding.EncodeToString([]byte(`{"run_id":1}`)) + ".c",
	} {
		t.Run(name+"なら errOIDC", func(t *testing.T) {
			t.Parallel()

			_, err := tokenClaims(token)
			require.ErrorIs(t, err, errOIDC)
		})
	}
}

func Test_newHTTPClient(t *testing.T) {
	t.Parallel()

	t.Run("redirect を辿らず、送り先のほかへ要求を送らない", func(t *testing.T) {
		t.Parallel()

		var hosts []string
		c := newHTTPClient()
		c.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			hosts = append(hosts, r.URL.Host)
			resp := jsonResponse(http.StatusTemporaryRedirect, ``)
			resp.Header.Set("Location", "https://other.example/x")

			return resp, nil
		})
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://sts.amazonaws.com/", nil)
		require.NoError(t, err)
		resp, err := c.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		require.ErrorIs(t, err, errRedirect)
		assert.Equal(t, []string{"sts.amazonaws.com"}, hosts)
	})

	t.Run("プロキシの環境変数を読まない", func(t *testing.T) {
		t.Parallel()

		tr, ok := newHTTPClient().Transport.(*http.Transport)
		require.True(t, ok)
		assert.Nil(t, tr.Proxy)
	})
}
