package main

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setFlag は、args の flag の直後の値を value に替える。flag が無ければテストを失敗させる。
func setFlag(t *testing.T, args []string, flag, value string) {
	t.Helper()

	i := slices.Index(args, flag)
	require.True(t, i >= 0 && i+1 < len(args), flag)

	args[i+1] = value
}

func projectArgs() []string {
	return []string{"project", "-decl", "decl.json", "-work", work, "-run-id", "12345678901", "-run-attempt", "1"}
}

func residueArgs() []string {
	return []string{"residue", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work}
}

func Test_execute(t *testing.T) {
	t.Parallel()

	t.Run("宣言どおりなら0で、行を書く", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, destroyed(t)).withRecord(t, testRecord())

		var out bytes.Buffer

		assert.Equal(t, 0, execute(residueArgs(), &out, h.d))
		assert.Contains(t, out.String(), "✅ この run の記録した鍵は、どれも削除待ちで")
		assertPublic(t, out.String())
	})

	t.Run("余剰か期待の欠けは1で、errNG の文を書く", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		withStateKey(&rec, otherKey)
		h := newHarness(t, destroyed(t)).withRecord(t, rec)

		var out bytes.Buffer

		assert.Equal(t, 1, execute(residueArgs(), &out, h.d))
		assert.Contains(t, out.String(), errNG.Error())
		assertPublic(t, out.String())
	})

	t.Run("aws の要求の失敗は2で、その診断の欄も書く", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		r["kms list-keys"] = cliFailure(explicitDenyStderr("AccessDeniedException", "ListKeys", "kms:ListKeys", "identity-based"))
		h := newHarness(t, r).withRecord(t, testRecord())

		var out bytes.Buffer

		assert.Equal(t, 2, execute(residueArgs(), &out, h.d))
		assert.Equal(t, errAWS.Error()+": kms list-keys\n"+
			"診断: kind=cli; operation=ListKeys; code=AccessDeniedException; action=kms:ListKeys; reason=explicit:identity-based\n", out.String())
		assertPublic(t, out.String())
	})

	for name, c := range map[string]struct {
		edit func(t *testing.T, args []string, r map[string]result)
		want error
	}{
		"aws の起動の失敗":   {func(_ *testing.T, _ []string, r map[string]result) { r["kms list-keys"] = result{err: errAWS} }, errAWS},
		"読めない応答":       {func(_ *testing.T, _ []string, r map[string]result) { r["iam list-roles"] = result{out: `{}`} }, errResponse},
		"読めない宣言":       {func(t *testing.T, args []string, _ map[string]result) { setFlag(t, args, "-decl", "absent.json") }, errDeclaration},
		"引数の誤り":        {func(t *testing.T, args []string, _ map[string]result) { setFlag(t, args, "-region", "tokyo") }, errUsage},
		"接頭辞の形でない run": {func(t *testing.T, args []string, _ map[string]result) { setFlag(t, args, "-run", "tabp") }, errUsage},
	} {
		t.Run(name+"は2で、その文を公開の面の形で書く", func(t *testing.T) {
			t.Parallel()

			r := destroyed(t)
			args := residueArgs()
			c.edit(t, args, r)
			h := newHarness(t, r).withRecord(t, testRecord())

			var out bytes.Buffer

			assert.Equal(t, 2, execute(args, &out, h.d))
			assert.Contains(t, out.String(), c.want.Error())
			assertPublic(t, out.String())
		})
	}

	t.Run("前提が無ければ2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		var out bytes.Buffer

		assert.Equal(t, 2, execute([]string{"e2e", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work}, &out, h.d))
		assert.Contains(t, out.String(), errPrecondition.Error())
		assert.Empty(t, h.aws.calls)
	})

	t.Run("出力を書けなければ2で、段の結果も2にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, destroyed(t)).withRecord(t, testRecord())

		assert.Equal(t, 2, execute(residueArgs(), failWriter{}, h.d))
		assert.Equal(t, "2\n", string(h.fs.files[resultPath("residue")]))
	})

	t.Run("段の終了コードを作業ディレクトリへ書く", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		withStateKey(&rec, otherKey)
		h := newHarness(t, destroyed(t)).withRecord(t, rec)

		assert.Equal(t, 1, execute(residueArgs(), &bytes.Buffer{}, h.d))
		assert.Equal(t, "1\n", string(h.fs.files[resultPath("residue")]))
	})

	t.Run("引数を読めた後の誤りも2として書く", func(t *testing.T) {
		t.Parallel()

		args := residueArgs()
		setFlag(t, args, "-run", "tabp")
		h := newHarness(t, nil)

		assert.Equal(t, 2, execute(args, &bytes.Buffer{}, h.d))
		assert.Equal(t, "2\n", string(h.fs.files[resultPath("residue")]))
	})

	t.Run("引数を読めなければ結果を書かない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		assert.Equal(t, 2, execute([]string{"residue", "-work", work}, &bytes.Buffer{}, h.d))
		assert.NotContains(t, h.fs.files, resultPath("residue"))
	})

	t.Run("結果を書けなければ2で、その文を書く", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, destroyed(t)).withRecord(t, testRecord())
		h.fs.failWrite[resultPath("residue")] = true

		var out bytes.Buffer

		assert.Equal(t, 2, execute(residueArgs(), &out, h.d))
		assert.Contains(t, out.String(), errPrecondition.Error())
	})

	t.Run("verdict は結果を書かない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")

		assert.Equal(t, 0, execute([]string{"verdict", "-decl", "decl.json", "-work", work}, &bytes.Buffer{}, h.d))
		assert.Empty(t, h.fs.dirs)
	})

	t.Run("project が前の run の結果を置き直すので、どの段も引数を読めなければ verdict は2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")

		assert.Equal(t, 0, execute(projectArgs(), &bytes.Buffer{}, h.d))

		for _, s := range testSteps {
			args := []string{s, "-work", work}
			if mode, expect, _ := strings.Cut(s, "-"); mode == "destroy" {
				args = []string{mode, "-work", work, "-expect", expect}
			}

			assert.Equal(t, 2, execute(args, &bytes.Buffer{}, h.d), s)
		}

		var out bytes.Buffer

		assert.Equal(t, 2, execute([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d))
		assert.NotContains(t, out.String(), "✅")
	})

	t.Run("verdict は最も悪い段の値で終える", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")
		h.fs.files[resultPath("apply")] = []byte("2\n")

		var out bytes.Buffer

		assert.Equal(t, 2, execute([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d))
		assert.Contains(t, out.String(), errUndecided.Error())
	})
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("x") }

func Test_awsError_Error(t *testing.T) {
	t.Parallel()

	t.Run("errAWS の文と呼び出しだけで、欄を入れない", func(t *testing.T) {
		t.Parallel()

		e := &awsError{call: "kms list-keys", fields: []publicdiag.Field{{Name: "code", Value: "AccessDenied"}}}
		assert.Equal(t, errAWS.Error()+": kms list-keys", e.Error())
	})
}

func Test_awsError_Unwrap(t *testing.T) {
	t.Parallel()

	t.Run("errAWS に当たる", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, &awsError{call: "kms list-keys"}, errAWS)
	})
}

func Test_hostAWS(t *testing.T) {
	t.Parallel()

	tool := func(t *testing.T, body string) string {
		t.Helper()

		path := filepath.Join(t.TempDir(), "aws")
		fakeexec.Write(t, path, body, 0o755)

		return path
	}

	t.Run("引数をそのまま渡し、stdout を返す", func(t *testing.T) {
		t.Parallel()

		out, err := hostAWS(tool(t, "#!/bin/sh\necho \"$@\"\n"))("kms", "list-keys")
		require.NoError(t, err)
		assert.Equal(t, "kms list-keys\n", string(out))
	})

	t.Run("失敗は awsError で、stderr を入れない", func(t *testing.T) {
		t.Parallel()

		_, err := hostAWS(tool(t, "#!/bin/sh\necho 'arn:aws:iam::111111111111:role/x' >&2\nexit 254\n"))("kms", "list-keys", "--region", region)
		require.ErrorIs(t, err, errAWS)

		var ae *awsError
		require.ErrorAs(t, err, &ae)
		assert.Empty(t, ae.fields)
		assert.NotContains(t, err.Error(), "111111111111")
		assert.Contains(t, err.Error(), "kms list-keys")
		assert.NotContains(t, err.Error(), region)
	})

	t.Run("失敗の stderr から許可の文法の欄だけを取る", func(t *testing.T) {
		t.Parallel()

		body := "#!/bin/sh\nprintf '%s' '" + explicitDenyStderr("AccessDenied", "GetRole", "iam:GetRole", "identity-based") + "' >&2\nexit 254\n"

		_, err := hostAWS(tool(t, body))("iam", "get-role")

		var ae *awsError
		require.ErrorAs(t, err, &ae)
		assert.Equal(t, []publicdiag.Field{
			{Name: "kind", Value: "cli"}, {Name: "code", Value: "AccessDenied"}, {Name: "operation", Value: "GetRole"},
			{Name: "action", Value: "iam:GetRole"}, {Name: "reason", Value: "explicit:identity-based"},
		}, ae.fields)
	})

	t.Run("aws が無ければ errAWS で、awsError でない", func(t *testing.T) {
		t.Parallel()

		_, err := hostAWS(filepath.Join(t.TempDir(), "absent"))("kms", "list-keys")
		require.ErrorIs(t, err, errAWS)

		var ae *awsError
		assert.False(t, errors.As(err, &ae))
	})
}

func Test_parseArgs(t *testing.T) {
	t.Parallel()

	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	none := env(nil)

	for name, c := range map[string]struct {
		args []string
		want options
	}{
		"project": {
			[]string{"project", "-decl", "d", "-work", work, "-run-id", "12", "-run-attempt", "1"},
			options{mode: "project", decl: "d", work: work, runID: "12", runAttempt: "1"},
		},
		"apply": {
			[]string{"apply", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath, "-role-arn", roleARN},
			options{mode: "apply", decl: "d", region: region, run: thisRun, work: work, fixture: fixture, lock: lockPath, roleARN: roleARN},
		},
		"present": {
			[]string{"present", "-decl", "d", "-region", region, "-run", thisRun, "-work", work},
			options{mode: "present", decl: "d", region: region, run: thisRun, work: work},
		},
		"drift": {
			[]string{"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN},
			options{mode: "drift", decl: "d", region: region, run: thisRun, work: work, fixture: fixture, roleARN: roleARN},
		},
		"backend-write": {
			[]string{"backend-write", "-decl", "d", "-run", thisRun, "-work", work, "-fixture", bwFixture},
			options{mode: "backend-write", decl: "d", run: thisRun, work: work, fixture: bwFixture},
		},
		"e2e": {
			[]string{"e2e", "-decl", "d", "-region", region, "-run", thisRun, "-work", work},
			options{mode: "e2e", decl: "d", region: region, run: thisRun, work: work},
		},
		"deny": {
			[]string{"deny", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-resident", residentName},
			options{mode: "deny", decl: "d", region: region, run: thisRun, work: work, resident: residentName},
		},
		"destroy": {
			[]string{"destroy", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN, "-expect", "not-empty"},
			options{mode: "destroy", decl: "d", region: region, run: thisRun, work: work, fixture: fixture, roleARN: roleARN, expect: "not-empty"},
		},
		"empty-versions": {
			[]string{"empty-versions", "-decl", "d", "-region", region, "-run", thisRun, "-work", work},
			options{mode: "empty-versions", decl: "d", region: region, run: thisRun, work: work},
		},
		"residue":      {residueArgs(), options{mode: "residue", decl: "decl.json", region: region, run: thisRun, work: work}},
		"verdict":      {[]string{"verdict", "-decl", "d", "-work", work}, options{mode: "verdict", decl: "d", work: work}},
		"declarations": {[]string{"declarations", "-repo", "/repo"}, options{mode: "declarations", repo: "/repo"}},
	} {
		t.Run(name+" の引数を読む", func(t *testing.T) {
			t.Parallel()

			o, err := parseArgs(c.args, none)
			require.NoError(t, err)
			assert.Equal(t, c.want, o)
		})
	}

	t.Run("project は省いた run の ID と試行を GITHUB_RUN_ID と GITHUB_RUN_ATTEMPT から読む", func(t *testing.T) {
		t.Parallel()

		o, err := parseArgs([]string{"project", "-decl", "d", "-work", work}, env(map[string]string{"GITHUB_RUN_ID": "99", "GITHUB_RUN_ATTEMPT": "2"}))
		require.NoError(t, err)
		assert.Equal(t, options{mode: "project", decl: "d", work: work, runID: "99", runAttempt: "2"}, o)
	})

	t.Run("project は flag を env より先に読む", func(t *testing.T) {
		t.Parallel()

		o, err := parseArgs([]string{"project", "-decl", "d", "-work", work, "-run-id", "5", "-run-attempt", "3"}, env(map[string]string{"GITHUB_RUN_ID": "99", "GITHUB_RUN_ATTEMPT": "2"}))
		require.NoError(t, err)
		assert.Equal(t, "5", o.runID)
		assert.Equal(t, "3", o.runAttempt)
	})

	t.Run("project でない入口は GITHUB_RUN_ID を読まない", func(t *testing.T) {
		t.Parallel()

		o, err := parseArgs(residueArgs(), env(map[string]string{"GITHUB_RUN_ID": "99", "GITHUB_RUN_ATTEMPT": "2"}))
		require.NoError(t, err)
		assert.Empty(t, o.runID)
	})

	for name, args := range map[string][]string{
		"引数が無い":                    nil,
		"知らない入口":                   {"cleanup", "-decl", "d", "-region", region, "-run", thisRun},
		"入口が flag の後":              {"-decl", "d", "present", "-region", region, "-run", thisRun},
		"宣言が無い":                    {"present", "-region", region, "-run", thisRun, "-work", work},
		"run が無い":                  {"present", "-decl", "d", "-region", region, "-work", work},
		"work が無い":                 {"present", "-decl", "d", "-region", region, "-run", thisRun},
		"present に入口の外の flag":      {"present", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-expect", "clean"},
		"project に run の ID が無い":   {"project", "-decl", "d", "-work", work, "-run-attempt", "1"},
		"project に -work が無い":      {"project", "-decl", "d", "-run-id", "1", "-run-attempt", "1"},
		"project に -run":           {"project", "-decl", "d", "-work", work, "-run-id", "1", "-run-attempt", "1", "-run", thisRun},
		"空の値":                      {"present", "-decl", "d", "-region", region, "-run", "", "-work", work},
		"余分な引数":                    append(residueArgs(), "x"),
		"知らない flag":                append(residueArgs(), "-force"),
		"region の形でない":             {"present", "-decl", "d", "-region", "tokyo", "-run", thisRun, "-work", work},
		"destroy に -expect が無い":    {"destroy", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN},
		"apply に -region が無い":      {"apply", "-decl", "d", "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath, "-role-arn", roleARN},
		"verdict に -decl が無い":      {"verdict", "-work", work},
		"declarations に -repo が無い": {"declarations"},
		"declarations の -repo が相対": {"declarations", "-repo", "repo"},
		"declarations に -decl":     {"declarations", "-repo", "/repo", "-decl", "d"},
	} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()

			_, err := parseArgs(args, none)
			require.ErrorIs(t, err, errUsage)
		})
	}
}

func Test_options_invalid(t *testing.T) {
	t.Parallel()

	t.Run("空の欄は見ない", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, options{}.invalid())
	})

	t.Run("形に当たる値を受ける", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, options{region: region, work: work, fixture: fixture, roleARN: roleARN, resident: residentName, expect: expectClean}.invalid())
		assert.Empty(t, options{expect: expectNotEmpty}.invalid())
	})

	for name, c := range map[string]struct {
		o    options
		want string
	}{
		"region の形でない":            {options{region: "tokyo"}, "-region"},
		"相対の work":                {options{work: "work"}, "-work と -fixture"},
		"相対の fixture":             {options{fixture: "usecases/x"}, "-work と -fixture"},
		"検証の role でない ARN":        {options{roleARN: "arn:aws:iam::111111111111:role/tabp-sandbox-ci-apply"}, "-role-arn"},
		"path を持つ role の ARN":     {options{roleARN: "arn:aws:iam::111111111111:role/x/tabp-sandbox-ci-integration"}, "-role-arn"},
		"アカウントが12桁でない role の ARN": {options{roleARN: "arn:aws:iam::1111:role/tabp-sandbox-ci-integration"}, "-role-arn"},
		"記号を含む常駐の project":        {options{resident: "tabp-x"}, "-resident"},
		"大文字の常駐の project":         {options{resident: "Tabp"}, "-resident"},
		"知らない -expect":            {options{expect: "fail"}, "-expect"},
	} {
		t.Run(name+"を、その flag の理由で落とす", func(t *testing.T) {
			t.Parallel()

			assert.True(t, strings.HasPrefix(c.o.invalid(), c.want), c.o.invalid())
		})
	}
}

// runErr は、run の error だけを返す。
func runErr(args []string, out io.Writer, d deps) error {
	_, err := run(args, out, d)

	return err
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("project は前の run の段の結果をすべて2で置き直し、複製の project だけを出し、道具を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")

		var out bytes.Buffer

		require.NoError(t, runErr(projectArgs(), &out, h.d))
		assert.Equal(t, "itsb5o6aqt11\n", out.String())
		assert.Empty(t, h.aws.calls)

		for _, s := range testSteps {
			assert.Equal(t, "2\n", string(h.fs.files[resultPath(s)]), s)
		}
	})

	t.Run("project が組めなければ値を出さない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		args := projectArgs()
		setFlag(t, args, "-run-id", "18446744073709551615")

		var out bytes.Buffer

		require.ErrorIs(t, runErr(args, &out, h.d), errUsage)
		assert.Empty(t, out.String())
	})

	t.Run("project が段の結果を置き直せなければ値を出さず errPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.failWrite[resultPath("residue")] = true

		var out bytes.Buffer

		require.ErrorIs(t, runErr(projectArgs(), &out, h.d), errPrecondition)
		assert.Empty(t, out.String())
	})

	for name, c := range map[string]struct {
		args   []string
		files  map[string]string
		tf     []tfStep
		awsKey string
		aws    string
	}{
		"apply は fixture の init から": {
			args:  []string{"apply", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath, "-role-arn", roleARN},
			files: map[string]string{lockPath: "lock"},
			tf:    []tfStep{{dir: fixture, dataDir: replicaDataDir, args: []string{"init", "-input=false", "-lockfile=readonly", "-no-color"}, err: errTerraform}},
		},
		"drift は plan から": {
			args: []string{"drift", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN},
			tf: []tfStep{{
				dir: fixture, dataDir: replicaDataDir, err: errTerraform,
				args: withVars("plan", "-detailed-exitcode", "-input=false", "-json", statePathFlag),
			}},
		},
		"backend-write は複製の state Bucket の backend の init から": {
			args: []string{"backend-write", "-decl", "decl.json", "-run", thisRun, "-work", work, "-fixture", bwFixture},
			tf: []tfStep{{
				dir: bwFixture, dataDir: bwDataDir, err: errTerraform,
				args: []string{
					"init", "-input=false", "-lockfile=readonly", "-no-color", "-reconfigure",
					"-backend-config=bucket=" + stateBucket, "-backend-config=key=" + workloadStateKey, "-backend-config=region=" + region,
					"-backend-config=kms_key_id=" + ownKeyARN, "-backend-config=use_lockfile=true", "-backend-config=encrypt=true",
				},
			}},
		},
		"destroy は fixture の destroy から": {
			args:  []string{"destroy", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN, "-expect", expectClean},
			files: map[string]string{filepath.Join(work, stateFile): "{}"},
			tf: []tfStep{{
				dir: fixture, dataDir: replicaDataDir, err: errTerraform,
				args: withVars("destroy", "-auto-approve", "-input=false", "-json", statePathFlag),
			}},
		},
		"empty-versions は記録の state Bucket の版の列挙から": {
			args:   []string{"empty-versions", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work},
			awsKey: "s3api list-object-versions " + stateBucket,
			aws:    "s3api list-object-versions --bucket " + stateBucket + tail,
		},
		"e2e は backend-write の state の head-object から": {
			args:   []string{"e2e", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work},
			awsKey: "s3api head-object " + stateBucket + " " + workloadStateKey,
			aws:    "s3api head-object --bucket " + stateBucket + " --key " + workloadStateKey + tail,
		},
		"deny は常駐の alias の describe-key から": {
			args:   []string{"deny", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-resident", residentName},
			awsKey: "kms describe-key alias/" + residentName + "-sandbox-tfstate",
			aws:    "kms describe-key --region " + region + " --key-id alias/" + residentName + "-sandbox-tfstate --output json",
		},
	} {
		t.Run(c.args[0]+" の入口を呼ぶ: "+name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil, c.tf...).withRecord(t, testRecord())
			for p, body := range c.files {
				h.fs.files[p] = []byte(body)
			}

			want := errTerraform
			if c.aws != "" {
				h.aws.responses[c.awsKey] = result{err: errAWS}
				want = errAWS
			}

			require.ErrorIs(t, runErr(c.args, &bytes.Buffer{}, h.d), want)

			if c.aws != "" {
				assert.Equal(t, []string{c.aws}, h.aws.calls)
			} else {
				assert.Empty(t, h.aws.calls)
			}
		})
	}

	t.Run("present は apply の後の在庫を宣言の数と記録と照らす", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		rec := testRecord()
		r["s3api list-buckets"] = names(t, "Buckets", "Name", rec.buckets()...)
		r["kms list-aliases"] = names(t, "Aliases", "AliasName", rec.Resources["kms-alias"]...)
		r["iam list-roles"] = names(t, "Roles", "RoleName", rec.Resources["iam-role"]...)
		key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))
		key(t, r, outputKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))
		h := newHarness(t, r).withRecord(t, rec)

		var out bytes.Buffer

		require.NoError(t, runErr([]string{"present", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work}, &out, h.d))
		assert.Equal(t, 5, strings.Count(out.String(), "✅"))
		assert.Contains(t, out.String(), "診断: kind=residue; resource=iam-role; count=4")
		assert.Contains(t, out.String(), "✅ 記録した資源が、すべてこの run の資源として見える")
		assertPublic(t, out.String())
	})

	t.Run("present は destroy の後の在庫を NG にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, destroyed(t))

		var out bytes.Buffer

		err := runErr([]string{"present", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work}, &out, h.d)
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, 4, strings.Count(out.String(), "❌"))
		assert.Contains(t, out.String(), "診断: kind=residue; resource=s3-bucket; count=0")
		assert.Contains(t, out.String(), "診断: kind=residue; resource=iam-role; count=0")
		assert.Contains(t, out.String(), "⚠️ apply の記録が無いので")
	})

	t.Run("residue は記録と違う鍵 ID を期待残存の欠けにする", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		withStateKey(&rec, otherKey)
		h := newHarness(t, destroyed(t)).withRecord(t, rec)

		var out bytes.Buffer

		require.ErrorIs(t, runErr(residueArgs(), &out, h.d), errNG)
		assert.Contains(t, out.String(), "❌ この run の記録した鍵が見えない")
		assertPublic(t, out.String())
	})

	t.Run("宣言が読めなければ道具を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		args := residueArgs()
		setFlag(t, args, "-decl", "absent.json")

		require.ErrorIs(t, runErr(args, &bytes.Buffer{}, h.d), errDeclaration)
		assert.Empty(t, h.aws.calls)
	})

	t.Run("run が宣言の接頭辞の形でなければ道具を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		args := residueArgs()
		setFlag(t, args, "-run", "tabp")

		err := runErr(args, &bytes.Buffer{}, h.d)
		require.ErrorIs(t, err, errUsage)
		assert.Contains(t, err.Error(), "-run が宣言の接頭辞")
		assert.Empty(t, h.aws.calls)
	})

	t.Run("常駐の project が複製の接頭辞で始まれば道具を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil).withRecord(t, testRecord())

		err := runErr([]string{"deny", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-resident", "itsbx"}, &bytes.Buffer{}, h.d)
		require.ErrorIs(t, err, errUsage)
		assert.Contains(t, err.Error(), "-resident が複製の接頭辞")
		assert.Empty(t, h.aws.calls)
	})

	t.Run("読めた引数を返し、引数を読めなければ空の options を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, destroyed(t)).withRecord(t, testRecord())

		o, err := run(residueArgs(), &bytes.Buffer{}, h.d)
		require.NoError(t, err)
		assert.Equal(t, options{mode: "residue", decl: "decl.json", region: region, run: thisRun, work: work}, o)

		o, err = run([]string{"residue"}, &bytes.Buffer{}, h.d)
		require.ErrorIs(t, err, errUsage)
		assert.Equal(t, options{}, o)
	})

	t.Run("verdict は、宣言の段の一覧で段の結果を照らす", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		for _, s := range testSteps {
			h.fs.files[filepath.Join(work, resultsDir, s)] = []byte("0\n")
		}

		var out bytes.Buffer

		require.NoError(t, runErr([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d))
		assert.Empty(t, h.aws.calls)
		assert.Equal(t, "✅ apply: 0\n✅ present: 0\n✅ drift: 0\n✅ backend-write: 0\n✅ e2e: 0\n✅ deny: 0\n"+
			"✅ destroy-not-empty: 0\n✅ empty-versions: 0\n✅ destroy-clean: 0\n✅ residue: 0\n", out.String())
	})

	// 段の一覧は宣言から読むので、宣言を読めなければ、どの段が何を返したかを出してから判定できない（2）にする。
	t.Run("verdict は、宣言を読めなければ、置き場の結果の行を出して errUndecided", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		delete(h.fs.files, "decl.json")

		for _, s := range testSteps {
			h.fs.files[filepath.Join(work, resultsDir, s)] = []byte("0\n")
		}

		h.fs.files[filepath.Join(work, resultsDir, "residue")] = []byte("1\n")

		var out bytes.Buffer

		require.ErrorIs(t, runErr([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d), errUndecided)
		assert.Contains(t, out.String(), "❌ 期待残存の宣言を読めないので、段の一覧が無い（2 と読む）\n")
		assert.Equal(t, 9, strings.Count(out.String(), ": 0\n"))
		assert.Contains(t, out.String(), "❌ residue: 1\n")
		assert.Empty(t, h.aws.calls)
	})

	for _, args := range [][]string{
		{"empty-versions", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work},
		{"destroy", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN, "-expect", "not-empty"},
	} {
		t.Run("destroy が clean だけの宣言では、"+args[0]+" は何も起動せず、結果も書かずに0", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			h.fs.files["decl.json"] = []byte(strings.Replace(declJSON, `"destroy":["not-empty","empty-versions","clean"]`, `"destroy":["clean"]`, 1))
			before := len(h.fs.files)

			var out bytes.Buffer

			assert.Equal(t, 0, execute(args, &out, h.d))
			assert.Equal(t, "⚠️ 宣言がこの段を持たないので、何も起動しない\n", out.String())
			assert.Empty(t, h.aws.calls)
			assert.Len(t, h.fs.files, before, "結果を書くと、verdict が段の名前でない結果として 2 にする")
		})
	}

	t.Run("列挙が読めなければ確認の行を出さない", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		r["iam list-roles"] = result{out: `{}`}
		h := newHarness(t, r).withRecord(t, testRecord())

		var out bytes.Buffer

		require.ErrorIs(t, runErr(residueArgs(), &out, h.d), errResponse)
		assert.Empty(t, out.String())
	})
}

func Test_report_ok(t *testing.T) {
	t.Parallel()

	t.Run("✅ の行と診断の行を出し、NG にしない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { r.ok("確かめた", residueFields("kms-key", "PendingDeletion", 1)...) })
		require.NoError(t, err)
		assert.Equal(t, "✅ 確かめた\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n", out)
	})
}

func Test_report_fail(t *testing.T) {
	t.Parallel()

	t.Run("❌ の行を出し、NG にする", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { r.fail("合わない") })
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, "❌ 合わない\n", out)
	})
}

func Test_report_note(t *testing.T) {
	t.Parallel()

	t.Run("⚠️ の行を出し、NG にしない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { r.note("省いた") })
		require.NoError(t, err)
		assert.Equal(t, "⚠️ 省いた\n", out)
	})
}

func Test_report_line(t *testing.T) {
	t.Parallel()

	t.Run("欄が無ければ診断の行を出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(&report{out: &out}).line("x", nil)
		assert.Equal(t, "x\n", out.String())
	})

	t.Run("文が空なら診断の行だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(&report{out: &out}).line("", exitFields(1))
		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
	})

	t.Run("名前や鍵 ID を受けた欄は伏せて数だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(&report{out: &out}).line("x", residueFields(thisRun+"-sandbox-tfstate", ownKey, 1)[:3])
		assert.Equal(t, "x\n診断: kind=residue\n診断: masked=2\n", out.String())
		assertPublic(t, out.String())
	})

	t.Run("どの欄も出せなければ伏せた数だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(&report{out: &out}).line("x", residueFields("s3-object", "", 0)[1:2])
		assert.Equal(t, "x\n診断: masked=1\n", out.String())
	})
}

func Test_report_result(t *testing.T) {
	t.Parallel()

	t.Run("NG の行が無ければ nil", func(t *testing.T) {
		t.Parallel()

		r := &report{out: &bytes.Buffer{}}
		r.ok("a")
		r.note("b")
		require.NoError(t, r.result())
	})

	t.Run("NG の行が1つでもあれば、後に ✅ が続いても errNG", func(t *testing.T) {
		t.Parallel()

		r := &report{out: &bytes.Buffer{}}
		r.fail("b")
		r.ok("c")
		require.ErrorIs(t, r.result(), errNG)
	})
}
