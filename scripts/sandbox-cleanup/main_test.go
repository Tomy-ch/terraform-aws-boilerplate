package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("書けない") }

func Test_execute(t *testing.T) {
	t.Parallel()

	t.Run("引数の誤りは2で、結果を書かない", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)

		var out bytes.Buffer
		assert.Equal(t, 2, execute([]string{"guard", "-work", work}, &out, d))
		assert.Contains(t, out.String(), errUsage.Error())
		assert.NoDirExists(t, filepath.Join(work, resultsDir))
	})

	t.Run("guard が通れば0を結果へ書く", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, guardResponses())
		writeLeftovers(t, work, validSet())

		var out bytes.Buffer
		assert.Equal(t, 0, execute(guardArgs(work), &out, d))
		assert.Equal(t, "0", readResult(t, work, "guard"))
		assertPublic(t, out.String())
	})

	t.Run("期待と違えば1を結果へ書く", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, guardResponses())
		writeLeftovers(t, work, validSet())
		args := guardArgs(work)
		args[len(args)-1] = "555555555555"

		var out bytes.Buffer
		assert.Equal(t, 1, execute(args, &out, d))
		assert.Equal(t, "1", readResult(t, work, "guard"))
	})

	t.Run("aws の要求の失敗は2で、診断の欄を許可の文法で出す", func(t *testing.T) {
		t.Parallel()

		r := guardResponses()
		r["sts get-caller-identity"] = result{err: &awsError{call: "sts get-caller-identity", fields: []publicdiag.Field{{Name: "kind", Value: "cli"}, {Name: "code", Value: "ExpiredToken"}}}}
		d, _, _, work := testDeps(t, r)
		writeLeftovers(t, work, validSet())

		var out bytes.Buffer
		assert.Equal(t, 2, execute(guardArgs(work), &out, d))
		assert.Contains(t, out.String(), publicdiag.Prefix+"kind=cli; code=ExpiredToken")
		assert.Equal(t, "2", readResult(t, work, "guard"))
		assertPublic(t, out.String())
	})

	t.Run("出力を書けなければ2", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, guardResponses())
		assert.Equal(t, 2, execute(guardArgs(work), errWriter{}, d))
		assert.Equal(t, "2", readResult(t, work, "guard"))
	})

	t.Run("結果を書けなければ2", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, guardResponses())
		d.writeFile = failingWrite(filepath.Join(resultsDir, "guard"))

		var out bytes.Buffer
		assert.Equal(t, 2, execute(guardArgs(work), &out, d))
	})
}

func Test_awsError_Error(t *testing.T) {
	t.Parallel()

	t.Run("errAWS の文と呼び出しだけで、欄を入れない", func(t *testing.T) {
		t.Parallel()

		e := &awsError{call: "iam list-account-aliases", fields: []publicdiag.Field{{Name: "code", Value: "AccessDenied"}}}
		assert.Equal(t, errAWS.Error()+": iam list-account-aliases", e.Error())
	})
}

func Test_awsError_Unwrap(t *testing.T) {
	t.Parallel()

	t.Run("errAWS に当たる", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, &awsError{call: "sts get-caller-identity"}, errAWS)
	})
}

func tool(t *testing.T, name, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	fakeexec.Write(t, path, body, 0o755)

	return path
}

func Test_hostAWS(t *testing.T) {
	t.Parallel()

	t.Run("引数をそのまま渡し、stdout を返す", func(t *testing.T) {
		t.Parallel()

		out, err := hostAWS(tool(t, "aws", "#!/bin/sh\necho \"$@\"\n"))("iam", "list-account-aliases")
		require.NoError(t, err)
		assert.Equal(t, "iam list-account-aliases\n", string(out))
	})

	t.Run("失敗は awsError で、stderr を入れずに許可の文法の欄だけを取る", func(t *testing.T) {
		t.Parallel()

		stderr := "An error occurred (AccessDenied) when calling the GetParameter operation: User: arn:aws:sts::" + sandbox +
			":assumed-role/x/y is not authorized to perform: ssm:GetParameter on resource: x because no identity-based policy allows the ssm:GetParameter action"
		_, err := hostAWS(tool(t, "aws", "#!/bin/sh\nprintf '%s' '"+stderr+"' >&2\nexit 254\n"))("ssm", "get-parameter", "--name", paramName)
		require.ErrorIs(t, err, errAWS)

		var ae *awsError
		require.ErrorAs(t, err, &ae)
		assert.Equal(t, "ssm get-parameter", ae.call)
		assert.Equal(t, []publicdiag.Field{
			{Name: "kind", Value: "cli"}, {Name: "code", Value: "AccessDenied"}, {Name: "operation", Value: "GetParameter"},
			{Name: "action", Value: "ssm:GetParameter"}, {Name: "reason", Value: "implicit:identity-based"},
		}, ae.fields)
		assert.NotContains(t, err.Error(), sandbox)
	})

	t.Run("aws が無ければ errAWS で、awsError でない", func(t *testing.T) {
		t.Parallel()

		_, err := hostAWS(filepath.Join(t.TempDir(), "absent"))("iam", "list-account-aliases")
		require.ErrorIs(t, err, errAWS)

		var ae *awsError
		assert.False(t, errors.As(err, &ae))
	})
}

func Test_hostNuke(t *testing.T) {
	t.Parallel()

	t.Run("引数をそのまま渡し、stdout と stderr を分けて返す", func(t *testing.T) {
		t.Parallel()

		res, err := hostNuke(tool(t, "aws-nuke", "#!/bin/sh\necho \"$@\"\necho e >&2\n"), "run", "--config", "/x")
		require.NoError(t, err)
		assert.Equal(t, "run --config /x\n", string(res.stdout))
		assert.Equal(t, "e\n", string(res.stderr))
		assert.Equal(t, 0, res.code)
	})

	t.Run("0 でない終了は code で返し、error にしない", func(t *testing.T) {
		t.Parallel()

		res, err := hostNuke(tool(t, "aws-nuke", "#!/bin/sh\necho out\nexit 3\n"), "run")
		require.NoError(t, err)
		assert.Equal(t, 3, res.code)
		assert.Equal(t, "out\n", string(res.stdout))
	})

	t.Run("aws-nuke が無ければ errNuke", func(t *testing.T) {
		t.Parallel()

		_, err := hostNuke(filepath.Join(t.TempDir(), "absent"), "run")
		require.ErrorIs(t, err, errNuke)
	})

	t.Run("実行できなければ errNuke", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "aws-nuke")
		require.NoError(t, os.WriteFile(path, []byte("not a program"), 0o600))

		_, err := hostNuke(path, "run")
		require.ErrorIs(t, err, errNuke)
	})
}

func Test_parseArgs(t *testing.T) {
	t.Parallel()

	t.Run("入口ごとの flag を読む", func(t *testing.T) {
		t.Parallel()

		o, err := parseArgs(guardArgs("/work"))
		require.NoError(t, err)
		assert.Equal(t, options{mode: "guard", region: region, profile: profile, work: "/work", project: project, expectedAccount: sandbox}, o)

		o, err = parseArgs(nukeCLIArgs("/work"))
		require.NoError(t, err)
		assert.Equal(t, options{mode: "nuke", nukeMode: modeDryRun, profile: profile, work: "/work", awsNuke: nukeBin}, o)

		o, err = parseArgs(removeCLIArgs("/work"))
		require.NoError(t, err)
		assert.Equal(t, options{mode: "nuke", nukeMode: modeRemove, profile: profile, work: "/work", awsNuke: nukeBin}, o)

		o, err = parseArgs(scheduleCLIArgs("/work"))
		require.NoError(t, err)
		assert.Equal(t, options{mode: "schedule-keys", profile: profile, work: "/work"}, o)

		o, err = parseArgs([]string{"verdict", "-work", "/work"})
		require.NoError(t, err)
		assert.Equal(t, options{mode: "verdict", work: "/work"}, o)
	})

	for name, args := range map[string][]string{
		"引数が無い":                   nil,
		"知らない入口":                  {"delete", "-work", "/work"},
		"入口に無い flag":              {"verdict", "-work", "/work", "-profile", profile},
		"要る flag が欠ける":            {"nuke", "-mode", modeDryRun, "-work", "/work", "-aws-nuke", nukeBin},
		"空の値":                     {"verdict", "-work", ""},
		"位置引数が余る":                 {"verdict", "-work", "/work", "extra"},
		"知らない flag":               {"verdict", "-work", "/work", "-no-dry-run"},
		"形に当たらない値（-mode）":         {"nuke", "-mode", "delete", "-profile", profile, "-work", "/work", "-aws-nuke", nukeBin},
		"schedule-keys に -region": {"schedule-keys", "-profile", profile, "-work", "/work", "-region", region},
		"schedule-keys に -mode":   {"schedule-keys", "-mode", modeRemove, "-profile", profile, "-work", "/work"},
	} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()

			_, err := parseArgs(args)
			require.ErrorIs(t, err, errUsage)
		})
	}
}

func Test_options_invalid(t *testing.T) {
	t.Parallel()

	t.Run("形に当たれば空文字", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, options{region: region, work: "/w", project: project, expectedAccount: sandbox, nukeMode: modeDryRun, profile: profile}.invalid())
		assert.Empty(t, options{nukeMode: modeRemove}.invalid())
		assert.Empty(t, options{}.invalid())
	})

	long := strings.Repeat("a", maxAlias-len("-sandbox-000000000000"))

	for name, o := range map[string]options{
		"リージョンの形でない region":            {region: "tokyo"},
		"相対の -work":                    {work: "work"},
		"大文字の project":                 {project: "Tabp"},
		"ハイフンで終わる project":             {project: "tabp-"},
		"alias が63文字を超える project":      {project: long + "a"},
		"11桁の -expected-account":       {expectedAccount: "11111111111"},
		"13桁の -expected-account":       {expectedAccount: "1111111111111"},
		"dry-run でも remove でもない -mode": {nukeMode: "delete"},
		"大文字の -mode":                   {nukeMode: "Remove"},
		"空白を含む -profile":               {profile: "a b"},
	} {
		t.Run(name+"は理由を返す", func(t *testing.T) {
			t.Parallel()

			assert.NotEmpty(t, o.invalid())
		})
	}

	t.Run("alias がちょうど63文字の project は通る", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, options{project: long}.invalid())
		assert.Len(t, aliasFor(long, sandbox), maxAlias)
	})
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("verdict は資格情報の環境変数を見ずに結果を読む", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)
		d.getenv = func(string) string { return "x" }

		require.NoError(t, resetResults(d, work))

		var out bytes.Buffer
		_, err := run([]string{"verdict", "-work", work}, &out, d)
		require.ErrorIs(t, err, errUndecided)
	})

	t.Run("静的な資格情報の環境変数が在れば aws を起動しない", func(t *testing.T) {
		t.Parallel()

		d, fa, _, work := testDeps(t, guardResponses())
		d.getenv = func(k string) string {
			if k == "AWS_ACCESS_KEY_ID" {
				return "x"
			}

			return ""
		}

		var out bytes.Buffer
		_, err := run(guardArgs(work), &out, d)
		require.ErrorIs(t, err, errPrecondition)
		assert.Contains(t, err.Error(), "AWS_ACCESS_KEY_ID")
		assert.Empty(t, fa.calls)
	})

	for _, args := range []func(string) []string{guardArgs, nukeCLIArgs, removeCLIArgs, scheduleCLIArgs} {
		t.Run(strings.Join(args("/w")[:3], " ")+" は AWS_NUKE_ の環境変数が在れば aws も aws-nuke も起動せず、名前だけを出す", func(t *testing.T) {
			t.Parallel()

			d, fa, fn, work := testDeps(t, guardResponses())
			d.environ = func() []string {
				return []string{"PATH=/bin", "AWS_NUKE_NO_DRY_RUN=secret-value", "AWS_NUKE_NO_ALIAS_CHECK=true"}
			}
			writeGuard(t, work, validGuard())
			writeLeftovers(t, work, validSet())

			var out bytes.Buffer
			code := execute(args(work), &out, d)
			assert.Equal(t, 2, code)
			assert.Contains(t, out.String(), "aws-nuke の設定を変える環境変数が在ります: AWS_NUKE_NO_ALIAS_CHECK・AWS_NUKE_NO_DRY_RUN")
			assert.NotContains(t, out.String(), "secret-value")
			assert.Empty(t, fa.calls)
			assert.Empty(t, fn.calls)
		})
	}

	t.Run("AWS_NUKE_ で始まらない環境変数は見ない", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, guardResponses())
		d.environ = func() []string { return []string{"XAWS_NUKE_X=1", "AWS_NUKE=1", "aws_nuke_no_dry_run=1"} }
		writeLeftovers(t, work, validSet())

		var out bytes.Buffer
		_, err := run(guardArgs(work), &out, d)
		require.NoError(t, err, out.String())
	})

	t.Run("schedule-keys は静的な資格情報の環境変数が在れば aws を起動しない", func(t *testing.T) {
		t.Parallel()

		d, fa, _, work := testDeps(t, nil)
		d.getenv = func(k string) string {
			if k == "AWS_SESSION_TOKEN" {
				return "x"
			}

			return ""
		}

		var out bytes.Buffer
		_, err := run(scheduleCLIArgs(work), &out, d)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, fa.calls)
	})

	t.Run("nuke -mode remove は aws-nuke が引き受ける role の環境変数が在れば起動しない", func(t *testing.T) {
		t.Parallel()

		d, _, fn, work := testDeps(t, nil)
		d.getenv = func(k string) string {
			if k == "AWS_ASSUME_ROLE_SESSION_NAME" {
				return "x"
			}

			return ""
		}
		writeGuard(t, work, validGuard())
		writeLeftovers(t, work, validSet())

		var out bytes.Buffer
		_, err := run(removeCLIArgs(work), &out, d)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, fn.calls)
	})

	t.Run("nuke は aws-nuke が引き受ける role の環境変数が在れば起動しない", func(t *testing.T) {
		t.Parallel()

		d, _, fn, work := testDeps(t, nil)
		d.getenv = func(k string) string {
			if k == "AWS_ASSUME_ROLE_ARN" {
				return "x"
			}

			return ""
		}
		writeGuard(t, work, validGuard())
		writeLeftovers(t, work, validSet())

		var out bytes.Buffer
		_, err := run(nukeCLIArgs(work), &out, d)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, fn.calls)
	})

	t.Run("guard の AWS_ASSUME_ROLE_ARN は見ない（aws CLI は読まない）", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, guardResponses())
		writeLeftovers(t, work, validSet())
		d.getenv = func(k string) string {
			if k == "AWS_ASSUME_ROLE_ARN" {
				return "x"
			}

			return ""
		}

		var out bytes.Buffer
		_, err := run(guardArgs(work), &out, d)
		require.NoError(t, err)
	})

	t.Run("目的が NG を出せば errNG", func(t *testing.T) {
		t.Parallel()

		r := guardResponses()
		r["iam list-account-aliases"] = result{out: `{"AccountAliases":[]}`}
		d, _, _, work := testDeps(t, r)
		writeLeftovers(t, work, validSet())

		var out bytes.Buffer
		o, err := run(guardArgs(work), &out, d)
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, "guard", o.mode)
	})
}

func Test_nukeEnvNames(t *testing.T) {
	t.Parallel()

	t.Run("AWS_NUKE_ で始まる名前だけを、値を除いて昇順で返す", func(t *testing.T) {
		t.Parallel()

		got := nukeEnvNames([]string{"AWS_NUKE_NO_DRY_RUN=1", "PATH=/bin", "AWS_NUKE_=", "AWS_NUKE_CONFIG=/x", "AWS_NUKE=1", "XAWS_NUKE_A=1"})
		assert.Equal(t, []string{"AWS_NUKE_", "AWS_NUKE_CONFIG", "AWS_NUKE_NO_DRY_RUN"}, got)
	})

	t.Run("無ければ空", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, nukeEnvNames(nil))
		assert.Empty(t, nukeEnvNames([]string{"HOME=/h"}))
	})
}

func Test_report_ok(t *testing.T) {
	t.Parallel()

	t.Run("✅ の行と診断の行を出し、NG にしない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		r := &report{out: &out}
		r.ok("確かめた", publicdiag.Field{Name: "count", Value: "1"})
		assert.Equal(t, "✅ 確かめた\n"+publicdiag.Prefix+"count=1\n", out.String())
		assert.False(t, r.ng)
	})
}

func Test_report_fail(t *testing.T) {
	t.Parallel()

	t.Run("❌ の行を出し、NG にする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		r := &report{out: &out}
		r.fail("合わない")
		assert.Equal(t, "❌ 合わない\n", out.String())
		assert.True(t, r.ng)
	})
}

func Test_report_note(t *testing.T) {
	t.Parallel()

	t.Run("⚠️ の行を出し、NG にしない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		r := &report{out: &out}
		r.note("拒まれた", publicdiag.Field{Name: "code", Value: "AccessDenied"})
		assert.Equal(t, "⚠️ 拒まれた\n"+publicdiag.Prefix+"code=AccessDenied\n", out.String())
		assert.False(t, r.ng)
	})
}

func Test_report_line(t *testing.T) {
	t.Parallel()

	t.Run("文法に当たらない欄は伏せて数を出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		(&report{out: &out}).line("", []publicdiag.Field{{Name: "code", Value: "AccessDenied"}, {Name: "resource", Value: bucket}})
		assert.Equal(t, publicdiag.Prefix+"code=AccessDenied\n"+publicdiag.Prefix+"masked=1\n", out.String())
	})

	t.Run("どの欄も出せなければ伏せた数だけ", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		(&report{out: &out}).line("", []publicdiag.Field{{Name: "resource", Value: bucket}})
		assert.Equal(t, publicdiag.Prefix+"masked=1\n", out.String())
	})

	t.Run("文も欄も無ければ何も出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer
		(&report{out: &out}).line("", nil)
		assert.Empty(t, out.String())
	})
}

func Test_report_result(t *testing.T) {
	t.Parallel()

	t.Run("NG が無ければ nil", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, (&report{}).result())
	})

	t.Run("NG があれば errNG", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, (&report{ng: true}).result(), errNG)
	})
}
