package main

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/awsenv"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun/tooltest"
)

func Test_ssoLoginCommand(t *testing.T) {
	t.Parallel()

	t.Run("profile を --profile の値にして aws sso login を起動する", func(t *testing.T) {
		t.Parallel()

		c := command(context.Background(), "/x", []string{"A=1"}, stepSSOLogin, "tabp-read-only")

		requireBuilt(t, c)
		assert.Equal(t, []string{"aws", "sso", "login", "--profile", "tabp-read-only"}, c.Args)
		assert.Equal(t, "/x", c.Dir)
		assert.Equal(t, []string{"A=1"}, c.Env)
	})

	for name, operands := range map[string][]string{
		"operand が無い":   nil,
		"operand が2つ在る": {"a", "b"},
	} {
		t.Run(name+"なら起動せずに失敗するコマンド", func(t *testing.T) {
			t.Parallel()

			c := ssoLoginCommand(context.Background(), operands)

			require.Error(t, c.Err)
			assert.NotErrorIs(t, c.Err, exec.ErrNotFound)
			_, err := toolrun.Exec(c)
			require.ErrorIs(t, err, toolrun.ErrTool)
		})
	}
}

// ssoDeps は、偽の道具と、環境 environ を持つ sso-login の依存。
func ssoDeps(tool toolFunc, environ []string) deps {
	return deps{environ: environ, tool: tool, stderr: &bytes.Buffer{}, stdin: strings.NewReader("")}
}

func Test_ssoLogin(t *testing.T) {
	t.Parallel()

	t.Run("profile を operand にして sso login の段を1回だけ起動し、出力を人の端末へ流す", func(t *testing.T) {
		t.Parallel()

		f := tooltest.New(t)
		f.Set(stepSSOLogin, "out", "ブラウザで承認してください\n")

		var out bytes.Buffer

		got, err := ssoLogin([]string{"-profile", "tabp-read-only"}, ssoDeps(f.Tool(), []string{"HOME=/h"}), &out)

		require.NoError(t, err)
		assert.Equal(t, "✅ profile tabp-read-only の session を取り直しました", got)
		assert.Equal(t, []string{stepSSOLogin + " tabp-read-only"}, f.Args())
		assert.Equal(t, "ブラウザで承認してください\n", out.String())
	})

	t.Run("aws sso login が 0 以外で終われば errSSOLogin", func(t *testing.T) {
		t.Parallel()

		f := tooltest.New(t)
		f.Set(stepSSOLogin, "rc", "255")

		_, err := ssoLogin([]string{"-profile", "p"}, ssoDeps(f.Tool(), nil), &bytes.Buffer{})

		require.ErrorIs(t, err, errSSOLogin)
		assert.Equal(t, 2, exitCode(err))
	})

	t.Run("aws を起動できなければ ErrTool で、終了コード 2", func(t *testing.T) {
		t.Parallel()

		_, err := ssoLogin([]string{"-profile", "p"}, ssoDeps(tooltest.Missing, nil), &bytes.Buffer{})

		require.ErrorIs(t, err, toolrun.ErrTool)
		assert.Equal(t, 2, exitCode(err))
	})

	for name, tc := range map[string]struct {
		args []string
		want error
	}{
		"-profile が無い":  {nil, errSSONoProfile},
		"-profile が空":   {[]string{"-profile", ""}, errSSONoProfile},
		"profile に空白":   {[]string{"-profile", "a b"}, errSSOProfile},
		"profile に /":   {[]string{"-profile", "a/b"}, errSSOProfile},
		"profile が65文字": {[]string{"-profile", strings.Repeat("a", 65)}, errSSOProfile},
		"知らない flag":     {[]string{"-profile", "p", "-x"}, errUsage},
		"余分な引数":         {[]string{"-profile", "p", "x"}, errUsage},
	} {
		t.Run(name+"なら aws を起動しない", func(t *testing.T) {
			t.Parallel()

			f := tooltest.New(t)

			_, err := ssoLogin(tc.args, ssoDeps(f.Tool(), nil), &bytes.Buffer{})

			require.ErrorIs(t, err, tc.want)
			assert.Nil(t, f.Args())
		})
	}

	t.Run("profile が64文字なら起動する", func(t *testing.T) {
		t.Parallel()

		f := tooltest.New(t)
		p := strings.Repeat("a", 64)

		_, err := ssoLogin([]string{"-profile", p}, ssoDeps(f.Tool(), nil), &bytes.Buffer{})

		require.NoError(t, err)
		assert.Equal(t, []string{stepSSOLogin + " " + p}, f.Args())
	})

	for _, name := range awsenv.StaticCredentials {
		t.Run("環境に "+name+" が在れば aws を起動しない", func(t *testing.T) {
			t.Parallel()

			f := tooltest.New(t)

			_, err := ssoLogin([]string{"-profile", "p"}, ssoDeps(f.Tool(), []string{name + "=x"}), &bytes.Buffer{})

			require.ErrorIs(t, err, errSSOEnv)
			assert.Contains(t, err.Error(), name)
			assert.Nil(t, f.Args())
		})
	}
}
