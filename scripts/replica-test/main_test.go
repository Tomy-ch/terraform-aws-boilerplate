package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/replica/replicatest"
	"terraform-aws-boilerplate/scripts/lib/xerrors"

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

	t.Run("余剰か期待の欠けは1で、replica.ErrNG の文を書く", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		withStateKey(&rec, otherKey)
		h := newHarness(t, destroyed(t)).withRecord(t, rec)

		var out bytes.Buffer

		assert.Equal(t, 1, execute(residueArgs(), &out, h.d))
		assert.Contains(t, out.String(), replica.ErrNG.Error())
		assertPublic(t, out.String())
	})

	t.Run("aws の要求の失敗は2で、その診断の欄も書く", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		r["kms list-keys"] = replicatest.CLIFailure(replicatest.ExplicitDenyStderr("AccessDeniedException", "ListKeys", "kms:ListKeys", "identity-based"))
		h := newHarness(t, r).withRecord(t, testRecord())

		var out bytes.Buffer

		assert.Equal(t, 2, execute(residueArgs(), &out, h.d))
		assert.Equal(t, replica.ErrAWS.Error()+": kms list-keys\n"+
			"診断: kind=cli; operation=ListKeys; code=AccessDeniedException; action=kms:ListKeys; reason=explicit:identity-based\n", out.String())
		assertPublic(t, out.String())
	})

	for name, c := range map[string]struct {
		edit func(t *testing.T, args []string, r map[string]replicatest.Result)
		want error
	}{
		"aws の起動の失敗": {func(_ *testing.T, _ []string, r map[string]replicatest.Result) {
			r["kms list-keys"] = replicatest.Result{Err: replica.ErrAWS}
		}, replica.ErrAWS},
		"読めない応答": {func(_ *testing.T, _ []string, r map[string]replicatest.Result) {
			r["iam list-roles"] = replicatest.Result{Out: `{}`}
		}, replica.ErrResponse},
		"読めない宣言": {func(t *testing.T, args []string, _ map[string]replicatest.Result) {
			setFlag(t, args, "-decl", "absent.json")
		}, errDeclaration},
		"引数の誤り": {func(t *testing.T, args []string, _ map[string]replicatest.Result) {
			setFlag(t, args, "-region", "tokyo")
		}, errUsage},
		"接頭辞の形でない run": {func(t *testing.T, args []string, _ map[string]replicatest.Result) { setFlag(t, args, "-run", "tabp") }, errUsage},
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

	for name, text := range map[string]string{
		"ARN": roleARN + " を引き受けられない", "URL": "https://example.invalid/x を読めない", "12 桁の数字": "アカウント 111111111111 が違う",
		"種類の ID": "vpce-0a1b2c3d が残る", "鍵の ID": "鍵 " + otherKey + " が残る", "run の project": "複製 " + thisRun + " が残る",
	} {
		for kind, sentinel := range map[string]error{"replica.ErrNG": replica.ErrNG, "replica.ErrAWS": replica.ErrAWS} {
			t.Run("形に当たる文（"+name+"）の "+kind+" は、固定の文だけを書いて2で、段の結果も2", func(t *testing.T) {
				t.Parallel()

				r := destroyed(t)
				r["kms list-keys"] = replicatest.Result{Err: xerrors.Wrap(sentinel, text)}
				h := newHarness(t, r).withRecord(t, testRecord())

				var out bytes.Buffer

				assert.Equal(t, 2, execute(residueArgs(), &out, h.d))
				assert.Equal(t, replica.Withheld+"\n", out.String())
				assert.Equal(t, "2\n", string(h.fs.Files[resultPath("residue")]))
			})
		}
	}

	t.Run("形に当たらない文の replica.ErrNG は、その文を書いて1（別の run の project は形でない）", func(t *testing.T) {
		t.Parallel()

		text := "複製 " + pastRun + " が残る"
		r := destroyed(t)
		r["kms list-keys"] = replicatest.Result{Err: xerrors.Wrap(replica.ErrNG, text)}
		h := newHarness(t, r).withRecord(t, testRecord())

		var out bytes.Buffer

		assert.Equal(t, 1, execute(residueArgs(), &out, h.d))
		assert.Contains(t, out.String(), text)
		assert.Equal(t, "1\n", string(h.fs.Files[resultPath("residue")]))
	})

	applyArgs := func() []string {
		return []string{"apply", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath, "-role-arn", roleARN}
	}

	t.Run("output が1つ欠けた apply は、その output の名前（_arn で終わる）を含む文をそのまま書いて2", func(t *testing.T) {
		t.Parallel()

		var outputs map[string]any
		require.NoError(t, json.Unmarshal([]byte(outputsJSON(t)), &outputs))
		require.Contains(t, outputs, "state_key_arn")
		delete(outputs, "state_key_arn")

		steps := applySteps(t)
		steps[2].Out = toJSON(t, outputs)
		h := newHarness(t, nil, steps...)
		h.fs.Files[lockPath] = []byte("lock")

		var out bytes.Buffer

		assert.Equal(t, 2, execute(applyArgs(), &out, h.d))
		assert.Equal(t, "state_key_arn: "+replica.ErrOutputs.Error()+"\n", out.String())
		assert.Equal(t, "2\n", string(h.fs.Files[resultPath("apply")]))
	})

	for name, c := range map[string]struct {
		edit func(h *harness)
		want string
	}{
		"正本の lock を読めない":       {func(h *harness) { delete(h.fs.Files, lockPath) }, "provider の版の正本の lock を読めません"},
		"fixture へ lock を写せない": {func(h *harness) { h.fs.FailWrite[fixture+"/.terraform.lock.hcl"] = true }, "fixture へ lock を写せません"},
		"作業ディレクトリを作れない":        {func(h *harness) { h.fs.FailMkdir = true }, "作業ディレクトリを作れません"},
	} {
		t.Run("apply の失敗（"+name+"）は、固定の文を伏せずに書いて2", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			h.fs.Files[lockPath] = []byte("lock")
			c.edit(h)

			var out bytes.Buffer

			assert.Equal(t, 2, execute(applyArgs(), &out, h.d))
			assert.Contains(t, out.String(), c.want+": "+replica.ErrPrecondition.Error()+"\n")
			assert.NotContains(t, out.String(), replica.Withheld)
			assert.Zero(t, h.tf.Used())
		})
	}

	for name, c := range map[string]struct {
		role []string
		want string
	}{
		"形に当たらない値": {[]string{"-role-arn", "x"}, "-role-arn が path を持たない <project>-sandbox-ci-<検証の role> の ARN の形に当たりません"},
		"検証の入口が割り当てない role": {
			[]string{"-role-arn", "arn:aws:iam::111111111111:role/tabp-sandbox-ci-cleanup"}, "-role-arn が path を持たない <project>-sandbox-ci-<検証の role> の ARN の形に当たりません",
		},
		"ほかの usecase の検証の role": {
			[]string{"-role-arn", "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration-config"}, "-role-arn が、宣言の usecase の検証の role の ARN でない",
		},
		"空の値": {[]string{"-role-arn", ""}, "apply の -role-arn（空の値は渡せません。要らなければ flag ごと省きます）"},
		"省略":  {nil, "apply の -role-arn（宣言の fixture_vars の値を、検証の role の ARN から組みます）"},
	} {
		t.Run("-role-arn の使い方の誤り（"+name+"）の文は、伏せずに書いて2", func(t *testing.T) {
			t.Parallel()

			args := applyArgs()
			args = append(args[:len(args)-2], c.role...)
			h := newHarness(t, nil)

			var out bytes.Buffer

			assert.Equal(t, 2, execute(args, &out, h.d))
			assert.Contains(t, out.String(), c.want+": "+errUsage.Error()+"\n")
			assert.NotContains(t, out.String(), replica.Withheld)
		})
	}

	t.Run("verdict は、名前が形に当たる段の行を伏せ、すべての結果が0でも2", func(t *testing.T) {
		t.Parallel()

		const probe = "vpc-deadbeef"

		h := newHarness(t, nil)
		h.fs.Files["decl.json"] = []byte(strings.Replace(declJSON, `"probes":["backend-write","e2e","deny"]`, `"probes":["backend-write","`+probe+`"]`, 1))

		decl, err := readDeclaration(h.d.readFile, "decl.json")
		require.NoError(t, err)
		require.Contains(t, decl.Steps(), probe)

		for _, s := range decl.Steps() {
			h.fs.Files[resultPath(s)] = []byte("0\n")
		}

		var out bytes.Buffer

		assert.Equal(t, 2, execute([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d))
		assert.NotContains(t, out.String(), probe)
		assert.Equal(t, 1, strings.Count(out.String(), replica.Withheld+"\n"))
		assert.Contains(t, out.String(), "✅ backend-write: 0\n")
		assert.Contains(t, out.String(), "✅ residue: 0\n")
		assert.Contains(t, out.String(), errUndecided.Error())
	})

	t.Run("verdict は、読めない宣言の path が形に当たれば、path を伏せ、読めた段の行を残して2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files[resultPath("apply")] = []byte("0\n")
		h.fs.Files[resultPath("drift")] = []byte("1\n")

		var out bytes.Buffer

		assert.Equal(t, 2, execute([]string{"verdict", "-decl", "/work/111111111111.json", "-work", work}, &out, h.d))
		assert.True(t, strings.HasPrefix(out.String(), replica.Withheld+"\n"), out.String())
		assert.NotContains(t, out.String(), "111111111111")
		assert.Contains(t, out.String(), "✅ apply: 0\n")
		assert.Contains(t, out.String(), "❌ drift: 1\n")
		assert.Contains(t, out.String(), errUndecided.Error())
	})

	t.Run("verdict は、読めない宣言の path が形に当たらなければ、その path の文をそのまま書く", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		var out bytes.Buffer

		assert.Equal(t, 2, execute([]string{"verdict", "-decl", "absent.json", "-work", work}, &out, h.d))
		assert.True(t, strings.HasPrefix(out.String(), "absent.json: "+errDeclaration.Error()+"\n"), out.String())
		assert.NotContains(t, out.String(), replica.Withheld)
	})

	t.Run("driver のセンチネルの文は、どれも形に当たらない", func(t *testing.T) {
		t.Parallel()

		for _, err := range []error{errUsage, errUndecided, errUnrecorded, errUnproven, errDeclaration} {
			require.NotEmpty(t, err.Error())
			assert.False(t, replica.Unpublishable(err.Error(), thisRun), err.Error())
		}
	})

	t.Run("前提が無ければ2", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		var out bytes.Buffer

		assert.Equal(t, 2, execute([]string{"drift", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN}, &out, h.d))
		assert.Contains(t, out.String(), replica.ErrPrecondition.Error())
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("drift で差分の資源を読めなくても、差分ありの1を返し、段の結果も1にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil,
			replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: withVars("plan", "-detailed-exitcode", "-input=false", "-json", statePathFlag, driftPlanFlag), Code: 2},
			replicatest.TFStep{Dir: fixture, DataDir: replicaDataDir, Args: []string{"show", "-json", work + "/drift.tfplan"}, Out: "{}"},
		).withRecord(t, testRecord())

		var out bytes.Buffer

		assert.Equal(t, 1, execute([]string{"drift", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN}, &out, h.d))
		assert.Equal(t, "1\n", string(h.fs.Files[resultPath("drift")]))
		assert.Contains(t, out.String(), "❌ apply の直後の plan に差分がある")
		assert.Contains(t, out.String(), "⚠️ 保存した plan から差分の資源を読めない\n")
	})

	t.Run("出力を書けなければ2で、段の結果も2にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, destroyed(t)).withRecord(t, testRecord())

		assert.Equal(t, 2, execute(residueArgs(), failWriter{}, h.d))
		assert.Equal(t, "2\n", string(h.fs.Files[resultPath("residue")]))
	})

	t.Run("段の終了コードを作業ディレクトリへ書く", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		withStateKey(&rec, otherKey)
		h := newHarness(t, destroyed(t)).withRecord(t, rec)

		assert.Equal(t, 1, execute(residueArgs(), &bytes.Buffer{}, h.d))
		assert.Equal(t, "1\n", string(h.fs.Files[resultPath("residue")]))
	})

	t.Run("引数を読めた後の誤りも2として書く", func(t *testing.T) {
		t.Parallel()

		args := residueArgs()
		setFlag(t, args, "-run", "tabp")
		h := newHarness(t, nil)

		assert.Equal(t, 2, execute(args, &bytes.Buffer{}, h.d))
		assert.Equal(t, "2\n", string(h.fs.Files[resultPath("residue")]))
	})

	t.Run("引数を読めなければ結果を書かない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		assert.Equal(t, 2, execute([]string{"residue", "-work", work}, &bytes.Buffer{}, h.d))
		assert.NotContains(t, h.fs.Files, resultPath("residue"))
	})

	t.Run("結果を書けなければ2で、その文を書く", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, destroyed(t)).withRecord(t, testRecord())
		h.fs.FailWrite[resultPath("residue")] = true

		var out bytes.Buffer

		assert.Equal(t, 2, execute(residueArgs(), &out, h.d))
		assert.Contains(t, out.String(), replica.ErrPrecondition.Error())
	})

	t.Run("verdict は結果を書かない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		allResults(h, "0")

		assert.Equal(t, 0, execute([]string{"verdict", "-decl", "decl.json", "-work", work}, &bytes.Buffer{}, h.d))
		assert.Empty(t, h.fs.Dirs)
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
		h.fs.Files[resultPath("apply")] = []byte("2\n")

		var out bytes.Buffer

		assert.Equal(t, 2, execute([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d))
		assert.Contains(t, out.String(), errUndecided.Error())
	})
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("x") }

func Test_newJob(t *testing.T) {
	t.Parallel()

	t.Run("引数を持ち、Report の行を out へ出し、leftovers-report でない入口は端末の writer を持たない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		o := options{mode: "residue", run: thisRun, work: work}

		var out bytes.Buffer

		j := newJob(o, testDecl(t), h.d, &out)
		j.r.OK("確かめた")

		assert.Equal(t, o, j.o)
		assert.Equal(t, "state-backend", j.decl.Usecase)
		assert.NotNil(t, j.d.aws)
		assert.Nil(t, j.local)
		assert.Equal(t, "✅ 確かめた\n", out.String())
	})

	t.Run("端末の writer は、leftovers-report の入口だけが持つ", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		for mode := range modeFlags {
			j := newJob(options{mode: mode}, declaration{}, deps{}, &out)

			if mode == "leftovers-report" {
				assert.Same(t, &out, j.local, mode)
			} else {
				assert.Nil(t, j.local, mode)
			}
		}
	})

	t.Run("Report は、-run の字面を含む文を伏せる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		j := newJob(options{run: thisRun}, declaration{}, deps{}, &out)
		j.r.Note("複製 " + thisRun + " が残る")
		j.r.Note("複製 " + pastRun + " が残る")

		assert.Equal(t, replica.Withheld+"\n⚠️ 複製 "+pastRun+" が残る\n", out.String())
		require.ErrorIs(t, j.r.Result(), replica.ErrUnpublishable)
	})

	t.Run("-run を持たない入口の Report は、run の字面を見ない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		j := newJob(options{}, declaration{}, deps{}, &out)
		j.r.Note("複製 " + thisRun + " が残る")

		require.NoError(t, j.r.Result())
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
		"destroy": {
			[]string{"destroy", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN, "-expect", "not-empty"},
			options{mode: "destroy", decl: "d", region: region, run: thisRun, work: work, fixture: fixture, roleARN: roleARN, expect: "not-empty"},
		},
		"empty-versions": {
			[]string{"empty-versions", "-decl", "d", "-region", region, "-run", thisRun, "-work", work},
			options{mode: "empty-versions", decl: "d", region: region, run: thisRun, work: work},
		},
		"-role-arn を省いた apply": {
			[]string{"apply", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath},
			options{mode: "apply", decl: "d", region: region, run: thisRun, work: work, fixture: fixture, lock: lockPath},
		},
		"-role-arn を省いた drift": {
			[]string{"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture},
			options{mode: "drift", decl: "d", region: region, run: thisRun, work: work, fixture: fixture},
		},
		"-role-arn を省いた destroy": {
			[]string{"destroy", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-expect", "clean"},
			options{mode: "destroy", decl: "d", region: region, run: thisRun, work: work, fixture: fixture, expect: "clean"},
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
		"検証の中身の段 backend-write":    {"backend-write", "-decl", "d", "-run", thisRun, "-work", work, "-fixture", fixture},
		"検証の中身の段 e2e":              {"e2e", "-decl", "d", "-region", region, "-run", thisRun, "-work", work},
		"検証の中身の段 deny":             {"deny", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-resident", residentName},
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
		"present に -role-arn":      {"present", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-role-arn", roleARN},
		"apply の -role-arn が形の外":   {"apply", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath, "-role-arn", "arn:aws:iam::111111111111:role/tabp-sandbox-ci-apply"},
		"apply に -lock が無い":        {"apply", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN},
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

func Test_parseArgs_emptyRole(t *testing.T) {
	t.Parallel()

	none := func(string) string { return "" }

	for name, args := range map[string][]string{
		"apply に空の -role-arn=":                   {"apply", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath, "-role-arn="},
		"apply に空の値の -role-arn":                  {"apply", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath, "-role-arn", ""},
		"drift に空の -role-arn=":                   {"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn="},
		"destroy に空の -role-arn=":                 {"destroy", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn=", "-expect", "clean"},
		"present に空の -role-arn=":                 {"present", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-role-arn="},
		"値の後ろに空の -role-arn= を重ねる":                {"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN, "-role-arn="},
		"空の -role-arn= の後ろに値を重ねる":                {"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn=", "-role-arn", roleARN},
		"値・空・値の順に重ねる":                            {"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN, "-role-arn=", "-role-arn", roleARN},
		"-role-arn を持たない入口（present）に、空の後ろに値を重ねる": {"present", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-role-arn=", "-role-arn", roleARN},
		"-role-arn を持たない入口（present）に、値の後ろに空を重ねる": {"present", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-role-arn", roleARN, "-role-arn="},
		"空の後ろに、形の外の値を重ねる":                        {"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn=", "-role-arn", "x"},
	} {
		t.Run(name+"と、error にせず emptyRole に控え、段と -work を返す", func(t *testing.T) {
			t.Parallel()

			o, err := parseArgs(args, none)
			require.NoError(t, err)
			assert.True(t, o.emptyRole)
			assert.Empty(t, o.roleARN)
			assert.Equal(t, args[0], o.mode)
			assert.Equal(t, work, o.work)

			_, err = run(args, &bytes.Buffer{}, deps{getenv: none, readFile: func(string) ([]byte, error) { return nil, errors.New("x") }})
			require.ErrorIs(t, err, errUsage)
		})
	}

	for name, args := range map[string][]string{
		"-role-arn を省く":     {"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture},
		"-role-arn に値を渡す":   {"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN},
		"-role-arn に値を2回渡す": {"drift", "-decl", "d", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN, "-role-arn=" + roleARN},
	} {
		t.Run(name+"と、emptyRole は false", func(t *testing.T) {
			t.Parallel()

			o, err := parseArgs(args, none)
			require.NoError(t, err)
			assert.False(t, o.emptyRole)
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
		assert.Empty(t, h.aws.Calls)

		for _, s := range testSteps {
			assert.Equal(t, "2\n", string(h.fs.Files[resultPath(s)]), s)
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

	t.Run("project が段の結果を置き直せなければ値を出さず replica.ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.FailWrite[resultPath("residue")] = true

		var out bytes.Buffer

		require.ErrorIs(t, runErr(projectArgs(), &out, h.d), replica.ErrPrecondition)
		assert.Empty(t, out.String())
	})

	for name, c := range map[string]struct {
		args   []string
		files  map[string]string
		tf     []replicatest.TFStep
		awsKey string
		aws    string
	}{
		"apply は fixture の init から": {
			args:  []string{"apply", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath, "-role-arn", roleARN},
			files: map[string]string{lockPath: "lock"},
			tf:    []replicatest.TFStep{{Dir: fixture, DataDir: replicaDataDir, Args: []string{"init", "-input=false", "-lockfile=readonly", "-no-color"}, Err: replica.ErrTerraform}},
		},
		"drift は plan から": {
			args: []string{"drift", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN},
			tf: []replicatest.TFStep{{
				Dir: fixture, DataDir: replicaDataDir, Err: replica.ErrTerraform,
				Args: withVars("plan", "-detailed-exitcode", "-input=false", "-json", statePathFlag, driftPlanFlag),
			}},
		},
		"destroy は fixture の destroy から": {
			args:  []string{"destroy", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN, "-expect", expectClean},
			files: map[string]string{filepath.Join(work, replica.FixtureState): "{}"},
			tf: []replicatest.TFStep{{
				Dir: fixture, DataDir: replicaDataDir, Err: replica.ErrTerraform,
				Args: withVars("destroy", "-auto-approve", "-input=false", "-json", statePathFlag),
			}},
		},
		"empty-versions は記録の state Bucket の版の列挙から": {
			args:   []string{"empty-versions", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work},
			awsKey: "s3api list-object-versions " + stateBucket,
			aws:    "s3api list-object-versions --bucket " + stateBucket + tail,
		},
	} {
		t.Run(c.args[0]+" の入口を呼ぶ: "+name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil, c.tf...).withRecord(t, testRecord())
			for p, body := range c.files {
				h.fs.Files[p] = []byte(body)
			}

			want := replica.ErrTerraform
			if c.aws != "" {
				h.aws.Responses[c.awsKey] = replicatest.Result{Err: replica.ErrAWS}
				want = replica.ErrAWS
			}

			require.ErrorIs(t, runErr(c.args, &bytes.Buffer{}, h.d), want)

			if c.aws != "" {
				assert.Equal(t, []string{c.aws}, h.aws.Calls)
			} else {
				assert.Empty(t, h.aws.Calls)
			}
		})
	}

	t.Run("present は apply の後の在庫を宣言の数と記録と照らす", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		rec := testRecord()
		r["s3api list-buckets"] = names(t, "Buckets", "Name", rec.Buckets()...)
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
		require.ErrorIs(t, err, replica.ErrNG)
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

		require.ErrorIs(t, runErr(residueArgs(), &out, h.d), replica.ErrNG)
		assert.Contains(t, out.String(), "❌ この run の記録した鍵が見えない")
		assertPublic(t, out.String())
	})

	t.Run("宣言が読めなければ道具を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		args := residueArgs()
		setFlag(t, args, "-decl", "absent.json")

		require.ErrorIs(t, runErr(args, &bytes.Buffer{}, h.d), errDeclaration)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("run が宣言の接頭辞の形でなければ道具を起動しない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		args := residueArgs()
		setFlag(t, args, "-run", "tabp")

		err := runErr(args, &bytes.Buffer{}, h.d)
		require.ErrorIs(t, err, errUsage)
		assert.Contains(t, err.Error(), "-run が宣言の接頭辞")
		assert.Empty(t, h.aws.Calls)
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
			h.fs.Files[filepath.Join(work, replica.ResultsDir, s)] = []byte("0\n")
		}

		var out bytes.Buffer

		require.NoError(t, runErr([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d))
		assert.Empty(t, h.aws.Calls)
		assert.Equal(t, "✅ apply: 0\n✅ present: 0\n✅ drift: 0\n✅ backend-write: 0\n✅ e2e: 0\n✅ deny: 0\n"+
			"✅ destroy-not-empty: 0\n✅ empty-versions: 0\n✅ destroy-clean: 0\n✅ residue: 0\n", out.String())
	})

	// 段の一覧は宣言から読むので、宣言を読めなければ、どの段が何を返したかを出してから判定できない（2）にする。
	t.Run("verdict は、宣言を読めなければ、置き場の結果の行を出して errUndecided", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		delete(h.fs.Files, "decl.json")

		for _, s := range testSteps {
			h.fs.Files[filepath.Join(work, replica.ResultsDir, s)] = []byte("0\n")
		}

		h.fs.Files[filepath.Join(work, replica.ResultsDir, "residue")] = []byte("1\n")

		var out bytes.Buffer

		require.ErrorIs(t, runErr([]string{"verdict", "-decl", "decl.json", "-work", work}, &out, h.d), errUndecided)
		assert.Contains(t, out.String(), "❌ 期待残存の宣言を読めないので、段の一覧が無い（2 と読む）\n")
		assert.Equal(t, len(replica.CommonSteps())-1, strings.Count(out.String(), ": 0\n"))
		assert.Contains(t, out.String(), "❌ residue: 1\n")
		assert.Empty(t, h.aws.Calls)
	})

	for _, args := range [][]string{
		{"empty-versions", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work},
		{"destroy", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn", roleARN, "-expect", "not-empty"},
	} {
		t.Run("destroy が clean だけの宣言では、"+args[0]+" は何も起動せず、結果も書かずに0", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			h.fs.Files["decl.json"] = []byte(strings.Replace(declJSON, `"destroy":["not-empty","empty-versions","clean"]`, `"destroy":["clean"]`, 1))
			before := len(h.fs.Files)

			var out bytes.Buffer

			assert.Equal(t, 0, execute(args, &out, h.d))
			assert.Equal(t, "⚠️ 宣言がこの段を持たないので、何も起動しない\n", out.String())
			assert.Empty(t, h.aws.Calls)
			assert.Len(t, h.fs.Files, before, "結果を書くと、verdict が段の名前でない結果として 2 にする")
		})
	}

	for _, args := range [][]string{
		{"empty-versions", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-role-arn=", "-role-arn", roleARN},
		{"destroy", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-role-arn=", "-expect", "not-empty"},
	} {
		t.Run("destroy が clean だけの宣言では、空の -role-arn= を渡した "+args[0]+" は 2 で終え、宣言に無い段の結果を書かない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			h.fs.Files["decl.json"] = []byte(strings.Replace(declJSON, `"destroy":["not-empty","empty-versions","clean"]`, `"destroy":["clean"]`, 1))
			before := len(h.fs.Files)

			var out bytes.Buffer

			assert.Equal(t, 2, execute(args, &out, h.d), out.String())
			assert.Empty(t, h.aws.Calls)
			assert.Zero(t, h.tf.Used())
			assert.Len(t, h.fs.Files, before, "結果を書くと、verdict が段の名前でない結果として 2 にする")
		})
	}

	t.Run("列挙が読めなければ確認の行を出さない", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		r["iam list-roles"] = replicatest.Result{Out: `{}`}
		h := newHarness(t, r).withRecord(t, testRecord())

		var out bytes.Buffer

		require.ErrorIs(t, runErr(residueArgs(), &out, h.d), replica.ErrResponse)
		assert.Empty(t, out.String())
	})
}

func Test_roleMismatch(t *testing.T) {
	t.Parallel()

	const configRole = "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration-config"

	t.Run("宣言の usecase に割り当てた検証の role なら false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, roleMismatch(testDecl(t), options{roleARN: roleARN}))
		assert.False(t, roleMismatch(configDecl(t), options{roleARN: configRole}))
	})

	t.Run("ほかの usecase に割り当てた検証の role なら true", func(t *testing.T) {
		t.Parallel()

		assert.True(t, roleMismatch(testDecl(t), options{roleARN: configRole}))
		assert.True(t, roleMismatch(configDecl(t), options{roleARN: roleARN}))
	})

	t.Run("-role-arn を渡さなければ false", func(t *testing.T) {
		t.Parallel()

		assert.False(t, roleMismatch(configDecl(t), options{}))
	})
}

func Test_roleMissing(t *testing.T) {
	t.Parallel()

	noVars := func(t *testing.T) declaration {
		t.Helper()

		return declWith(t, `"fixture_vars":["integration_role_arn","permissions_boundary_arn"]`, `"fixture_vars":[]`)
	}

	for _, mode := range []string{"apply", "drift", "destroy"} {
		t.Run(mode+" は、宣言の fixture_vars が在って -role-arn が無ければ true", func(t *testing.T) {
			t.Parallel()

			assert.True(t, roleMissing(testDecl(t), options{mode: mode}))
			assert.True(t, roleMissing(declWith(t, `["integration_role_arn","permissions_boundary_arn"]`, `["permissions_boundary_arn"]`), options{mode: mode}))
		})

		t.Run(mode+" は、-role-arn が在るか、宣言の fixture_vars が空なら false", func(t *testing.T) {
			t.Parallel()

			assert.False(t, roleMissing(testDecl(t), options{mode: mode, roleARN: roleARN}))
			assert.False(t, roleMissing(noVars(t), options{mode: mode}))
		})
	}

	t.Run("fixture へ -var を渡さない入口は false", func(t *testing.T) {
		t.Parallel()

		for _, mode := range []string{"present", "empty-versions", "residue", "leftovers", "verdict"} {
			assert.False(t, roleMissing(testDecl(t), options{mode: mode}), mode)
		}
	})
}

func Test_run_roleARN(t *testing.T) {
	t.Parallel()

	const noVars = `"fixture_vars":[]`

	args := map[string][]string{
		"apply":   {"apply", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-lock", lockPath},
		"drift":   {"drift", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture},
		"destroy": {"destroy", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-expect", expectClean},
	}

	steps := map[string]replicatest.TFStep{
		"apply": {Dir: fixture, DataDir: replicaDataDir, Args: []string{"init", "-input=false", "-lockfile=readonly", "-no-color"}, Err: replica.ErrTerraform},
		"drift": {
			Dir: fixture, DataDir: replicaDataDir, Err: replica.ErrTerraform,
			Args: []string{"plan", "-detailed-exitcode", "-input=false", "-json", statePathFlag, driftPlanFlag, "-var=project=" + thisRun},
		},
		"destroy": {
			Dir: fixture, DataDir: replicaDataDir, Err: replica.ErrTerraform,
			Args: []string{"destroy", "-auto-approve", "-input=false", "-json", statePathFlag, "-var=project=" + thisRun},
		},
	}

	files := func(h *harness) {
		h.fs.Files[lockPath] = []byte("lock")
		h.fs.Files[filepath.Join(work, "replica.tfstate")] = []byte("{}")
	}

	for mode := range args {
		t.Run(mode+" は、宣言の fixture_vars が在って -role-arn が無ければ、何も起動せず 2 で、結果に 2 を書く", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil).withRecord(t, testRecord())
			files(h)

			var out bytes.Buffer

			assert.Equal(t, 2, execute(args[mode], &out, h.d))
			assert.Contains(t, out.String(), errUsage.Error())
			assert.Contains(t, out.String(), mode+" の -role-arn")
			assert.Zero(t, h.tf.Used())
			assert.Empty(t, h.aws.Calls)

			step := mode
			if mode == "destroy" {
				step = replica.StepDestroyClean
			}

			assert.Equal(t, "2\n", string(h.fs.Files[resultPath(step)]))
			assert.NotContains(t, h.fs.Files, fixture+"/.terraform.lock.hcl")
		})

		t.Run(mode+" は、宣言の fixture_vars が空なら、-role-arn が無くても terraform を起動し、project だけを渡す", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil, steps[mode]).withRecord(t, testRecord())
			files(h)
			h.fs.Files["decl.json"] = []byte(strings.Replace(declJSON, `"fixture_vars":["integration_role_arn","permissions_boundary_arn"]`, noVars, 1))

			require.ErrorIs(t, runErr(args[mode], &bytes.Buffer{}, h.d), replica.ErrTerraform)
			assert.Equal(t, 1, h.tf.Used())
		})

		t.Run(mode+" は、宣言の fixture_vars が空でも、渡された -role-arn の形を見る", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)
			files(h)
			h.fs.Files["decl.json"] = []byte(strings.Replace(declJSON, `"fixture_vars":["integration_role_arn","permissions_boundary_arn"]`, noVars, 1))

			bad := append(slices.Clone(args[mode]), "-role-arn", "arn:aws:iam::111111111111:role/tabp-sandbox-ci-apply")

			require.ErrorIs(t, runErr(bad, &bytes.Buffer{}, h.d), errUsage)
			assert.Zero(t, h.tf.Used())
		})
	}

	for mode := range args {
		t.Run(mode+" は、宣言の fixture_vars が空でも、空の値の -role-arn= を省略と読まず、何も起動せず 2", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil).withRecord(t, testRecord())
			files(h)
			h.fs.Files["decl.json"] = []byte(strings.Replace(declJSON, `"fixture_vars":["integration_role_arn","permissions_boundary_arn"]`, noVars, 1))

			var out bytes.Buffer

			assert.Equal(t, 2, execute(append(slices.Clone(args[mode]), "-role-arn="), &out, h.d))
			assert.Contains(t, out.String(), errUsage.Error())
			assert.Contains(t, out.String(), mode+" の -role-arn")
			assert.Zero(t, h.tf.Used())
			assert.NotContains(t, h.fs.Files, fixture+"/.terraform.lock.hcl")
		})

		for name, extra := range map[string][]string{
			"空だけ":       {"-role-arn="},
			"空が先で、値が後ろ": {"-role-arn=", "-role-arn", roleARN},
			"値が先で、空が後ろ": {"-role-arn", roleARN, "-role-arn="},
		} {
			t.Run(mode+" は、空の値の -role-arn=（"+name+"）で、terraform を起動せず 2 で終え、前の結果 0 を 2 に置き直す", func(t *testing.T) {
				t.Parallel()

				step := mode
				if mode == "destroy" {
					step = replica.StepDestroyClean
				}

				for _, decl := range []string{declJSON, strings.Replace(declJSON, `"fixture_vars":["integration_role_arn","permissions_boundary_arn"]`, noVars, 1)} {
					h := newHarness(t, nil).withRecord(t, testRecord())
					files(h)
					h.fs.Files["decl.json"] = []byte(decl)
					h.fs.Files[resultPath(step)] = []byte("0\n")

					var out bytes.Buffer

					assert.Equal(t, 2, execute(append(slices.Clone(args[mode]), extra...), &out, h.d))
					assert.Equal(t, "2\n", string(h.fs.Files[resultPath(step)]))
					assert.Contains(t, out.String(), mode+" の -role-arn")
					assert.Zero(t, h.tf.Used())
					assert.Empty(t, h.aws.Calls)
					assert.NotContains(t, h.fs.Files, fixture+"/.terraform.lock.hcl")
				}
			})
		}
	}

	t.Run("destroy が clean だけの宣言の1回目の destroy は、-role-arn が無くても、段を持たないことを先に見る", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)
		h.fs.Files["decl.json"] = []byte(strings.Replace(declJSON, `"destroy":["not-empty","empty-versions","clean"]`, `"destroy":["clean"]`, 1))

		var out bytes.Buffer

		notEmpty := []string{"destroy", "-decl", "decl.json", "-region", region, "-run", thisRun, "-work", work, "-fixture", fixture, "-expect", expectNotEmpty}

		assert.Equal(t, 0, execute(notEmpty, &out, h.d))
		assert.Equal(t, "⚠️ 宣言がこの段を持たないので、何も起動しない\n", out.String())
	})
}

func Test_deps_files(t *testing.T) {
	t.Parallel()

	t.Run("結果の書き込みは、deps の mkdirAll と writeFile を通る", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		require.NoError(t, replica.WriteResult(h.d.files(), work, "e2e", 0))
		assert.Equal(t, []string{filepath.Join(work, replica.ResultsDir)}, h.fs.Dirs)
		assert.Equal(t, "0\n", string(h.fs.Files[resultPath("e2e")]))
	})
}
