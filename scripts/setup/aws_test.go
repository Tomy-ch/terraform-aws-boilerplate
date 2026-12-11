package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"terraform-aws-boilerplate/scripts/lib/awsenv"
	"terraform-aws-boilerplate/scripts/lib/fakeexec"
	"terraform-aws-boilerplate/scripts/lib/xerrors"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_awsProfile(t *testing.T) {
	t.Parallel()

	t.Run("AWS_PROFILE を返す", func(t *testing.T) {
		t.Parallel()

		p, err := awsProfile(profileEnv)
		require.NoError(t, err)
		assert.Equal(t, "p", p)
	})

	t.Run("AWS_PROFILE が空なら errNoProfile", func(t *testing.T) {
		t.Parallel()

		_, err := awsProfile(func(string) string { return "" })
		require.ErrorIs(t, err, errNoProfile)
	})

	for _, k := range awsenv.StaticCredentials {
		t.Run(k+" が在れば、AWS_PROFILE が在っても errStaticCredentials", func(t *testing.T) {
			t.Parallel()

			_, err := awsProfile(func(name string) string {
				if name == k || name == "AWS_PROFILE" {
					return "x"
				}

				return ""
			})
			require.ErrorIs(t, err, errStaticCredentials)
			assert.Contains(t, err.Error(), k)
		})
	}

	t.Run("静的な資格情報が在り AWS_PROFILE が空なら、errStaticCredentials を先に返す", func(t *testing.T) {
		t.Parallel()

		_, err := awsProfile(func(name string) string {
			if name == "AWS_SESSION_TOKEN" {
				return "x"
			}

			return ""
		})
		require.ErrorIs(t, err, errStaticCredentials)
	})
}

func Test_hostAWS(t *testing.T) {
	t.Parallel()

	t.Run("引数どおりに起動し、標準出力と標準エラーを返す", func(t *testing.T) {
		t.Parallel()

		bin := filepath.Join(t.TempDir(), "aws")
		fakeexec.Write(t, bin, "#!/bin/sh\necho \"out:$*\"\necho err >&2\n", 0o700)

		r := hostAWS(bin)("ssm", "get-parameter")
		require.NoError(t, r.err)
		assert.Equal(t, "out:ssm get-parameter\n", string(r.stdout))
		assert.Equal(t, "err\n", r.stderr)
	})

	t.Run("非ゼロの終了は *exec.ExitError", func(t *testing.T) {
		t.Parallel()

		bin := filepath.Join(t.TempDir(), "aws")
		fakeexec.Write(t, bin, "#!/bin/sh\nexit 3\n", 0o700)

		r := hostAWS(bin)("x", "y")

		var exitErr *exec.ExitError
		require.ErrorAs(t, r.err, &exitErr)
		assert.Equal(t, 3, exitErr.ExitCode())
	})

	t.Run("起動できなければ err を返す", func(t *testing.T) {
		t.Parallel()

		r := hostAWS(filepath.Join(t.TempDir(), "missing"))("x", "y")
		require.Error(t, r.err)
		assert.ErrorIs(t, r.err, os.ErrNotExist)
	})
}

func Test_op(t *testing.T) {
	t.Parallel()

	t.Run("サービスと操作を繋ぐ", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "ssm put-parameter", op([]string{"ssm", "put-parameter", "--name", "x"}))
	})

	t.Run("2つに満たなければそのまま繋ぐ", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "ssm", op([]string{"ssm"}))
	})
}

func Test_isRead(t *testing.T) {
	t.Parallel()

	named := []string{"inspector2 batch-get-account-status"}

	cases := map[string]struct {
		named, args []string
		want        bool
	}{
		"get- は読み取り":               {nil, []string{"ssm", "get-parameter"}, true},
		"list- は読み取り":              {nil, []string{"organizations", "list-accounts"}, true},
		"describe- は読み取り":          {nil, []string{"cloudformation", "describe-organizations-access"}, true},
		"put- は読み取りでない":            {nil, []string{"ssm", "put-parameter"}, false},
		"activate- は読み取りでない":       {nil, []string{"cloudformation", "activate-organizations-access"}, false},
		"simulate- は確認でも組まない":      {nil, []string{"iam", "simulate-principal-policy"}, false},
		"操作が無ければ読み取りでない":           {nil, []string{"ssm"}, false},
		"名指しした操作は読み取り":             {named, []string{"inspector2", "batch-get-account-status", "--account-ids", "1"}, true},
		"名指しが無ければ、同じ操作は読み取りでない":    {nil, []string{"inspector2", "batch-get-account-status"}, false},
		"名指しと同じ接頭辞の別の操作は読み取りでない":   {named, []string{"inspector2", "batch-get-free-trial-info"}, false},
		"名指しの操作名に語を足した操作は読み取りでない":  {named, []string{"inspector2", "batch-get-account-status-v2"}, false},
		"名指しの操作名の前半だけの操作は読み取りでない":  {named, []string{"inspector2", "batch-get-account"}, false},
		"別のサービスの同じ操作名は読み取りでない":     {named, []string{"guardduty", "batch-get-account-status"}, false},
		"名指しのサービスだけでは読み取りでない":      {named, []string{"inspector2"}, false},
		"名指しがあっても、動詞の形の読み取りは読み取り":  {named, []string{"inspector2", "list-members"}, true},
		"名指しを wildcard として読まない":    {[]string{"inspector2 batch-get-*"}, []string{"inspector2", "batch-get-account-status"}, false},
		"名指しを接頭辞として読まない":           {[]string{"inspector2 batch-get-"}, []string{"inspector2", "batch-get-account-status"}, false},
		"サービスと操作を1語に繋いだ引数は読み取りでない": {named, []string{"inspector2 batch-get-account-status"}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, isRead(tc.named, tc.args))
		})
	}
}

func Test_client_namedReads(t *testing.T) {
	t.Parallel()

	const named = "inspector2 batch-get-account-status"

	args := []string{"inspector2", "batch-get-account-status"}

	t.Run("名指しした client は、読み取りの経路から起動する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{named: ok(`{"accounts":[]}`)})

		var v struct{ Accounts []struct{} }
		require.NoError(t, namedClient(f, named).readIn("us-east-1", &v, args...))
		assert.Equal(t, []string{named}, f.ops())
		assert.Empty(t, f.writes())
	})

	t.Run("偽の aws は、名指しした読み取りを書き込みとして扱わず、書き込みの後の応答へ進めない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{named: ok(`{}`), "ssm get-parameter": ok(`{"v":"before"}`)})
		f.onWrite(named, map[string]awsResult{"ssm get-parameter": ok(`{"v":"after"}`)})

		c := namedClient(f, named)

		var v struct{ V string }
		require.NoError(t, c.read(&v, args...))
		require.NoError(t, c.read(&v, "ssm", "get-parameter"))
		assert.Equal(t, "before", v.V)

		require.NoError(t, c.read(&v, append(append([]string{}, args...), "--account-ids", "x")...))
		assert.Empty(t, f.writes())

		g := newFakeAWS(t, map[string]awsResult{named: ok(`{}`), "ssm get-parameter": ok(`{"v":"before"}`)})
		g.onWrite(named, map[string]awsResult{"ssm get-parameter": ok(`{"v":"after"}`)})
		_, err := testClient(g, named).call("", args...)
		require.NoError(t, err)
		require.NoError(t, testClient(g).read(&v, "ssm", "get-parameter"))
		assert.Equal(t, "after", v.V)
		assert.Equal(t, []string{named}, g.writes())
	})

	t.Run("名指しした client は、call からも起動する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{named: ok(`{}`)})
		_, err := namedClient(f, named).call("", args...)
		require.NoError(t, err)
		assert.Equal(t, []string{named}, f.ops())
	})

	refused := map[string]func(c *client) error{
		"write":       func(c *client) error { return c.write(args...) },
		"writeIn":     func(c *client) error { return c.writeIn("us-east-1", args...) },
		"writeSecret": func(c *client) error { return c.writeSecret(map[string]any{"k": "v"}, args...) },
	}
	for name, do := range refused {
		t.Run("名指しした操作は、"+name+" からは起動しない", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, nil)
			require.ErrorIs(t, do(namedClient(f, named)), errNotAllowed)
			assert.Empty(t, f.calls)
		})
	}

	others := map[string][]string{
		"同じ接頭辞の別の操作":   {"inspector2", "batch-get-free-trial-info"},
		"末尾に語を足した操作名":  {"inspector2", "batch-get-account-status-v2"},
		"別のサービスの同じ操作名": {"guardduty", "batch-get-account-status"},
	}
	for name, other := range others {
		t.Run(name+"は、読み取りの経路からも call からも起動しない", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, nil)
			c := namedClient(f, named)

			var v struct{}
			require.ErrorIs(t, c.readIn("", &v, other...), errNotAllowed)

			_, err := c.call("", other...)
			require.ErrorIs(t, err, errNotAllowed)
			assert.Empty(t, f.calls)
		})
	}

	t.Run("名指ししていない client は、同じ操作を読み取りの経路からも call からも起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		c := testClient(f)

		var v struct{}
		require.ErrorIs(t, c.read(&v, args...), errNotAllowed)

		_, err := c.call("", args...)
		require.ErrorIs(t, err, errNotAllowed)
		assert.Empty(t, f.calls)
	})

	t.Run("名指しした操作を書き込みの一覧にも持つ client でも、書き込みの経路からは起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		c := namedClient(f, named)
		c.writes = []string{named}
		require.ErrorIs(t, c.write(args...), errNotAllowed)
		assert.Empty(t, f.calls)
	})
}

func Test_client_call(t *testing.T) {
	t.Parallel()

	t.Run("--output json と client の region を付けて起動する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ssm get-parameter": ok("{}")})
		_, err := testClient(f).call("", "ssm", "get-parameter")
		require.NoError(t, err)
		assert.Equal(t, [][]string{{"ssm", "get-parameter", "--output", "json", "--region", testRegion}}, f.calls)
	})

	t.Run("profile を持てば、--profile を --output の前に付けて起動する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"organizations list-accounts": ok("{}")})
		c := testClient(f)
		c.profile = "tabp-ec2-report"
		_, err := c.call("", "organizations", "list-accounts")
		require.NoError(t, err)
		assert.Equal(t, [][]string{{"organizations", "list-accounts", "--profile", "tabp-ec2-report", "--output", "json", "--region", testRegion}}, f.calls)
	})

	t.Run("region を渡せば、client の region の代わりに使う", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"service-quotas list-service-quotas": ok("{}")})
		_, err := testClient(f).call("us-east-1", "service-quotas", "list-service-quotas")
		require.NoError(t, err)
		assert.Equal(t, "us-east-1", f.calls[0][len(f.calls[0])-1])
	})

	t.Run("一覧に無い書き込みの操作は起動せずに errNotAllowed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		_, err := testClient(f, "ssm put-parameter").call("", "ssm", "delete-parameter")
		require.ErrorIs(t, err, errNotAllowed)
		assert.Empty(t, f.calls)
	})

	t.Run("一覧に在る書き込みの操作は起動する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ssm put-parameter": ok("")})
		_, err := testClient(f, "ssm put-parameter").call("", "ssm", "put-parameter")
		require.NoError(t, err)
		assert.Equal(t, []string{"ssm put-parameter"}, f.writes())
	})

	t.Run("非ゼロの終了は、標準エラーの最初の行を添えて errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ssm get-parameter": fail(t, "\nAn error occurred (AccessDenied)\nmore")})
		_, err := testClient(f).call("", "ssm", "get-parameter")
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "An error occurred (AccessDenied)")
	})

	t.Run("起動の失敗は errAWSStart", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ssm get-parameter": {err: os.ErrNotExist}})
		_, err := testClient(f).call("", "ssm", "get-parameter")
		require.ErrorIs(t, err, errAWSStart)
		assert.ErrorIs(t, err, os.ErrNotExist)
	})
}

func Test_client_read(t *testing.T) {
	t.Parallel()

	t.Run("応答の JSON を読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"account get-primary-email": ok(`{"PrimaryEmail":"a@b.c"}`)})

		var v struct{ PrimaryEmail string }
		require.NoError(t, testClient(f).read(&v, "account", "get-primary-email"))
		assert.Equal(t, "a@b.c", v.PrimaryEmail)
	})

	for name, stdout := range map[string]string{
		"JSON でない応答は errAWSResponse":     "not json",
		"空の応答は errAWSResponse":           " \n",
		"null の応答は errAWSResponse":       "null",
		"配列の応答は errAWSResponse":          `[{"PrimaryEmail":"a@b.c"}]`,
		"壊れた object の応答は errAWSResponse": `{"PrimaryEmail":`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{"account get-primary-email": ok(stdout)})

			var v struct{ PrimaryEmail string }
			require.ErrorIs(t, testClient(f).read(&v, "account", "get-primary-email"), errAWSResponse)
		})
	}

	t.Run("書き込みの操作は、一覧に在っても read からは起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)

		var v struct{}
		require.ErrorIs(t, testClient(f, "ssm put-parameter").read(&v, "ssm", "put-parameter"), errNotAllowed)
		assert.Empty(t, f.calls)
	})
}

func Test_client_readIn(t *testing.T) {
	t.Parallel()

	t.Run("渡した region で読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"service-quotas get-service-quota": ok(`{"Quota":{"Value":10}}`)})

		var v struct{ Quota struct{ Value float64 } }
		require.NoError(t, testClient(f).readIn("us-east-1", &v, "service-quotas", "get-service-quota"))
		assert.InDelta(t, 10, v.Quota.Value, 0)
		assert.Equal(t, "us-east-1", f.calls[0][len(f.calls[0])-1])
	})
}

func Test_client_readOptional(t *testing.T) {
	t.Parallel()

	t.Run("notFound の失敗は、無い（false）として返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ssm get-parameter": fail(t, "An error occurred (ParameterNotFound) when calling")})

		var v struct{}
		found, err := testClient(f).readOptional("ParameterNotFound", &v, "ssm", "get-parameter")
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("ほかの失敗はエラーのまま返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ssm get-parameter": fail(t, "An error occurred (AccessDeniedException)")})

		var v struct{}
		_, err := testClient(f).readOptional("ParameterNotFound", &v, "ssm", "get-parameter")
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("在れば true", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ssm get-parameter": ok("{}")})

		var v struct{}
		found, err := testClient(f).readOptional("ParameterNotFound", &v, "ssm", "get-parameter")
		require.NoError(t, err)
		assert.True(t, found)
	})
}

func Test_client_readOptionalIn(t *testing.T) {
	t.Parallel()

	t.Run("渡した region で読み、在れば true", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"kms describe-key": ok("{}")})

		var v struct{}
		found, err := testClient(f).readOptionalIn("us-east-1", "NotFoundException", &v, "kms", "describe-key")
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, "us-east-1", f.calls[0][len(f.calls[0])-1])
	})

	t.Run("notFound の失敗は、無い（false）として返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"kms describe-key": fail(t, "An error occurred (NotFoundException)")})

		var v struct{}
		found, err := testClient(f).readOptionalIn("us-east-1", "NotFoundException", &v, "kms", "describe-key")
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("ほかの失敗はエラーのまま返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"kms describe-key": fail(t, "An error occurred (AccessDeniedException)")})

		var v struct{}
		_, err := testClient(f).readOptionalIn("us-east-1", "NotFoundException", &v, "kms", "describe-key")
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("region が空なら client の region で読む", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"kms describe-key": ok("{}")})

		var v struct{}
		_, err := testClient(f).readOptionalIn("", "NotFoundException", &v, "kms", "describe-key")
		require.NoError(t, err)
		assert.Equal(t, testRegion, f.calls[0][len(f.calls[0])-1])
	})
}

func Test_client_write(t *testing.T) {
	t.Parallel()

	t.Run("一覧に在る書き込みを起動する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ssm put-parameter --name n": ok("")})
		require.NoError(t, testClient(f, "ssm put-parameter").write("ssm", "put-parameter", "--name", "n"))
		assert.Equal(t, []string{"ssm put-parameter --name n"}, f.writes())
	})

	t.Run("読み取りの操作は write からは起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		require.ErrorIs(t, testClient(f).write("ssm", "get-parameter"), errNotAllowed)
		assert.Empty(t, f.calls)
	})

	t.Run("失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ssm put-parameter": fail(t, "boom")})
		err := testClient(f, "ssm put-parameter").write("ssm", "put-parameter")
		require.ErrorIs(t, err, errAWSFailed)
		assert.False(t, xerrors.Is(err, errNotAllowed))
		assert.Equal(t, []string{"ssm put-parameter"}, f.writes())
	})
}

func Test_firstLine(t *testing.T) {
	t.Parallel()

	t.Run("空白だけでない最初の行", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "b", firstLine(" \n\nb\r\nc"))
	})

	t.Run("無ければ「不明」", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "不明", firstLine(" \n"))
	})
}

func Test_client_writeSecret(t *testing.T) {
	t.Parallel()

	t.Run("起動の途中で中断のシグナルを受ければ、一時ファイルを消して errInterrupted", func(t *testing.T) {
		t.Parallel()

		var (
			name string
			sig  chan<- os.Signal
		)

		c := &client{region: testRegion, writes: []string{"iam create-login-profile"}}
		c.notify = func(ch chan<- os.Signal) func() { sig = ch; return func() {} }
		c.aws = func(args ...string) awsResult {
			name = strings.TrimPrefix(args[3], "file://")

			info, err := os.Stat(name)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

			sig <- syscall.SIGINT

			return ok("")
		}

		require.ErrorIs(t, c.writeSecret(map[string]any{"Password": "p"}, "iam", "create-login-profile"), errInterrupted)
		_, err := os.Stat(name)
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	const accept = "account accept-primary-email-update --account-id 222222222222 --primary-email n@x.y"

	t.Run("秘密を引数に載せず、所有者だけが読める一時ファイルで渡し、起動の後に消す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{accept: ok("")})
		require.NoError(t, testClient(f, "account accept-primary-email-update").writeSecret(map[string]any{"Otp": "ABC123"}, strings.Fields(accept)...))
		assert.Equal(t, []string{`{"Otp":"ABC123"}`}, f.secrets)
		assert.NotContains(t, strings.Join(f.joined(), " "), "ABC123")

		file := strings.TrimPrefix(f.calls[0][len(f.calls[0])-5], "file://")
		_, err := os.Stat(file)
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("書き込みが失敗しても一時ファイルを消し、errAWSFailed を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{accept: fail(t, "ValidationException")})
		err := testClient(f, "account accept-primary-email-update").writeSecret(map[string]any{"Otp": "ABC123"}, strings.Fields(accept)...)
		require.ErrorIs(t, err, errAWSFailed)

		file := strings.TrimPrefix(f.calls[0][len(f.calls[0])-5], "file://")
		_, statErr := os.Stat(file)
		require.ErrorIs(t, statErr, os.ErrNotExist)
	})

	t.Run("一覧に無い書き込みは、一時ファイルを作らずに errNotAllowed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		require.ErrorIs(t, testClient(f).writeSecret(map[string]any{"Otp": "x"}, strings.Fields(accept)...), errNotAllowed)
		assert.Empty(t, f.calls)
	})

	t.Run("読み取りの操作は errNotAllowed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		require.ErrorIs(t, testClient(f).writeSecret(nil, "ssm", "get-parameter"), errNotAllowed)
		assert.Empty(t, f.calls)
	})

	t.Run("起動の前に中断のシグナルを受けていれば、aws を起動せずに errInterrupted", func(t *testing.T) {
		t.Parallel()

		c := &client{region: testRegion, writes: []string{"iam create-login-profile"}}
		c.notify = func(ch chan<- os.Signal) func() { ch <- syscall.SIGINT; return func() {} }
		c.aws = func(...string) awsResult { t.Error("aws を起動した"); return ok("") }

		err := c.writeSecret(map[string]any{"Password": "p"}, "iam", "create-login-profile")
		require.ErrorIs(t, err, errInterrupted)
		assert.Contains(t, err.Error(), "書き込む前に止めました")
	})

	interrupted := func(t *testing.T, res awsResult) error {
		t.Helper()

		var sig chan<- os.Signal

		c := &client{region: testRegion, writes: []string{"iam create-login-profile"}}
		c.notify = func(ch chan<- os.Signal) func() { sig = ch; return func() {} }
		c.aws = func(...string) awsResult { sig <- syscall.SIGINT; return res }

		return c.writeSecret(map[string]any{"Password": "p"}, "iam", "create-login-profile")
	}

	t.Run("起動の途中の中断で aws が成功していれば、書き込みが終わっていることを伝える", func(t *testing.T) {
		t.Parallel()

		err := interrupted(t, ok(""))
		require.ErrorIs(t, err, errInterrupted)
		assert.NotErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "書き込みは終わっています")
	})

	t.Run("起動の途中の中断で aws が失敗していれば、その失敗も残す", func(t *testing.T) {
		t.Parallel()

		err := interrupted(t, fail(t, "An error occurred (PasswordPolicyViolation)"))
		require.ErrorIs(t, err, errInterrupted)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "PasswordPolicyViolation")
		assert.Contains(t, err.Error(), "書き込まれたかは分かりません")
	})
}

func Test_client_writeSecretIn(t *testing.T) {
	t.Parallel()

	const create = "macie2 create-member"

	t.Run("渡した region で、秘密を引数に載せずに一時ファイルで渡す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{create: ok("{}")})
		require.NoError(t, testClient(f, create).writeSecretIn("us-east-1", map[string]any{"account": map[string]string{"email": "m@example.org"}}, "macie2", "create-member"))
		assert.Equal(t, "us-east-1", f.calls[0][len(f.calls[0])-1])
		assert.Equal(t, []string{`{"account":{"email":"m@example.org"}}`}, f.secrets)
		assert.NotContains(t, strings.Join(f.joined(), " "), "m@example.org")
	})

	t.Run("region が空なら client の region を使う", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{create: ok("{}")})
		require.NoError(t, testClient(f, create).writeSecretIn("", map[string]any{}, "macie2", "create-member"))
		assert.Equal(t, testRegion, f.calls[0][len(f.calls[0])-1])
	})

	t.Run("一覧に無い書き込みは errNotAllowed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		require.ErrorIs(t, testClient(f).writeSecretIn("us-east-1", map[string]any{}, "macie2", "create-member"), errNotAllowed)
		assert.Empty(t, f.calls)
	})
}

func Test_client_writeIn(t *testing.T) {
	t.Parallel()

	t.Run("渡した region で書き込みを起動する", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{"ce tag-resource --resource-arn a": ok("")})
		require.NoError(t, testClient(f, "ce tag-resource").writeIn("us-east-1", "ce", "tag-resource", "--resource-arn", "a"))
		require.Len(t, f.calls, 1)
		assert.Equal(t, "us-east-1", f.calls[0][len(f.calls[0])-1])
	})

	t.Run("読み取りの操作は errNotAllowed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		require.ErrorIs(t, testClient(f).writeIn("us-east-1", "ce", "get-anomaly-monitors"), errNotAllowed)
		assert.Empty(t, f.calls)
	})
}

func Test_quietAWS(t *testing.T) {
	t.Parallel()

	t.Run("aws の失敗を code と操作の名前だけにする", func(t *testing.T) {
		t.Parallel()

		in := xerrorsWrapFailed("An error occurred (AccessDenied) when calling the ListObjectsV2 operation: on resource AWSLogs/" + auditOrgID + "/")
		err := quietAWS("s3api list-objects-v2", in)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "aws s3api list-objects-v2: AccessDenied（ListObjectsV2）")
		assert.NotContains(t, err.Error(), auditOrgID)
	})

	t.Run("code を読めなければ文を出さない", func(t *testing.T) {
		t.Parallel()

		err := quietAWS("s3api list-objects-v2", xerrorsWrapFailed("AWSLogs/"+auditOrgID+"/"))
		require.ErrorIs(t, err, errAWSFailed)
		assert.Contains(t, err.Error(), "code を読めません")
		assert.NotContains(t, err.Error(), auditOrgID)
	})

	t.Run("aws の失敗でなければそのまま返す", func(t *testing.T) {
		t.Parallel()

		in := xerrors.Join(errAWSStart, xerrors.New("AWSLogs/"+auditOrgID+"/"))
		assert.Same(t, in, quietAWS("s3api list-objects-v2", in))
	})
}
