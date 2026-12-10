package replica_test

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const tool = "replica-probe-x"

// stage は、偽の aws・terraform・file を持つ Env と、その出力。宣言は decl.json に置く。
type stage struct {
	env replica.Env
	aws *replicatest.FakeAWS
	tf  *replicatest.FakeTF
	fs  *replicatest.FakeFS
	out *bytes.Buffer
}

func newStage(t *testing.T, responses map[string]replicatest.Result, steps ...replicatest.TFStep) *stage {
	t.Helper()

	s := &stage{
		aws: replicatest.NewFakeAWS(t, responses), tf: replicatest.NewFakeTF(t, steps...),
		fs: replicatest.NewFakeFS(map[string][]byte{"decl.json": []byte(declJSON)}), out: &bytes.Buffer{},
	}
	s.env = replica.Env{AWS: s.aws.Run, Terraform: s.tf.Run, ReadFile: s.fs.ReadFile, WriteFile: s.fs.WriteFile, MkdirAll: s.fs.MkdirAll, Stdout: s.out}

	return s
}

// probes は、テストの宣言の probes と同じ集合の、aws の段。名前 name の段だけが run を呼ぶ。
func probes(name string, flags []string, run func(*replica.Stage) error) map[string]replica.Step {
	return toolProbes(name, flags, replica.ToolAWS, run)
}

// toolProbes は、probes の、名前 name の段の道具を tool にしたもの。
func toolProbes(name string, flags []string, tool replica.Tool, run func(*replica.Stage) error) map[string]replica.Step {
	steps := map[string]replica.Step{}

	for _, n := range []string{"backend-write", "e2e", "deny"} {
		steps[n] = replica.Step{Tool: replica.ToolAWS, Run: func(s *replica.Stage) error {
			s.Report.OK("確かめた")

			return nil
		}}
	}

	step := replica.Step{Flags: flags, Tool: tool, Run: run}
	if slices.Contains(flags, "fixture") {
		step.Fixture = name
	}

	steps[name] = step

	return steps
}

func commonArgs(step string, extra ...string) []string {
	return append([]string{step, "-decl", "decl.json", "-run", thisRun, "-work", work}, extra...)
}

func ok(s *replica.Stage) error {
	s.Report.OK("確かめた")

	return nil
}

func TestHostEnv(t *testing.T) {
	t.Parallel()

	t.Run("外へ出る口を、すべて持つ", func(t *testing.T) {
		t.Parallel()

		env := replica.HostEnv()

		assert.NotNil(t, env.AWS)
		assert.NotNil(t, env.Terraform)
		assert.NotNil(t, env.ReadFile)
		assert.NotNil(t, env.WriteFile)
		assert.NotNil(t, env.MkdirAll)
		assert.Equal(t, os.Stdout, env.Stdout)
	})
}

func TestStage_Record(t *testing.T) {
	t.Parallel()

	decl := testDecl(t)
	withRecord := func(t *testing.T, s *stage) {
		t.Helper()

		s.fs.Files[filepath.Join(work, replica.RecordFile)] = []byte(toJSON(t, testRecord()))
	}

	t.Run("記録を読む", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		withRecord(t, s)

		rec, err := (&replica.Stage{Args: replica.Args{Run: thisRun, Work: work, Region: region}, Decl: decl, Env: s.env}).Record()
		require.NoError(t, err)
		assert.Equal(t, testRecord(), rec)
	})

	t.Run("記録が無ければ ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		_, err := (&replica.Stage{Args: replica.Args{Run: thisRun, Work: work}, Decl: decl, Env: newStage(t, nil).env}).Record()
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})

	t.Run("読めない記録は ErrRecord", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		s.fs.Files[filepath.Join(work, replica.RecordFile)] = []byte("{")

		_, err := (&replica.Stage{Args: replica.Args{Run: thisRun, Work: work}, Decl: decl, Env: s.env}).Record()
		require.ErrorIs(t, err, replica.ErrRecord)
	})

	t.Run("-region が記録の region と違えば ErrRecord、-region が無ければ比べない", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		withRecord(t, s)

		_, err := (&replica.Stage{Args: replica.Args{Run: thisRun, Work: work, Region: "us-east-1"}, Decl: decl, Env: s.env}).Record()
		require.ErrorIs(t, err, replica.ErrRecord)

		_, err = (&replica.Stage{Args: replica.Args{Run: thisRun, Work: work}, Decl: decl, Env: s.env}).Record()
		require.NoError(t, err)
	})
}

func TestTool_only(t *testing.T) {
	t.Parallel()

	t.Run("terraform の段は、aws の口を呼ぶと、何も起動せず ErrPrecondition で、terraform の口は元のまま", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, map[string]replicatest.Result{"sts get-caller-identity": {Out: "{}"}},
			replicatest.TFStep{Dir: fixture, DataDir: work + "/replica", Args: []string{"show"}, Out: "o", Code: 2})
		env, breached := replica.ToolTerraform.Only(s.env)
		require.False(t, breached())

		out, err := env.AWS("sts", "get-caller-identity")
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.True(t, breached())
		assert.Nil(t, out)
		assert.Empty(t, s.aws.Calls)

		got, code, err := env.Terraform(fixture, work+"/replica", "show")
		require.NoError(t, err)
		assert.Equal(t, "o", string(got))
		assert.Equal(t, 2, code)
	})

	t.Run("aws の段は、terraform の口を呼ぶと、何も起動せず ErrPrecondition で、aws の口は元のまま", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, map[string]replicatest.Result{"sts get-caller-identity": {Out: "{}"}})
		env, breached := replica.ToolAWS.Only(s.env)

		out, code, err := env.Terraform(fixture, work+"/replica", "apply", "-auto-approve")
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.True(t, breached())
		assert.Nil(t, out)
		assert.Zero(t, code)
		assert.Zero(t, s.tf.Used())

		got, err := env.AWS("sts", "get-caller-identity")
		require.NoError(t, err)
		assert.Equal(t, "{}", string(got))
		assert.Equal(t, []string{"sts get-caller-identity"}, s.aws.Calls)
	})

	for _, tool := range []replica.Tool{"", "AWS", "terraform,aws"} {
		t.Run("2つの値のどちらでもない道具（"+string(tool)+"）は、両方の口を塞ぐ", func(t *testing.T) {
			t.Parallel()

			s := newStage(t, nil)
			env, _ := tool.Only(s.env)

			_, err := env.AWS("sts", "get-caller-identity")
			require.ErrorIs(t, err, replica.ErrPrecondition)

			_, _, err = env.Terraform(fixture, work+"/replica", "show")
			require.ErrorIs(t, err, replica.ErrPrecondition)

			assert.Empty(t, s.aws.Calls)
			assert.Zero(t, s.tf.Used())
		})
	}

	t.Run("道具でない口と、渡した Env は変えない", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, map[string]replicatest.Result{"sts get-caller-identity": {Out: "{}"}},
			replicatest.TFStep{Dir: fixture, DataDir: work + "/replica", Args: []string{"show"}})
		env, breached := replica.ToolTerraform.Only(s.env)

		assert.Equal(t, s.out, env.Stdout)
		assert.NotNil(t, env.ReadFile)
		assert.NotNil(t, env.WriteFile)
		assert.NotNil(t, env.MkdirAll)

		_, err := s.env.AWS("sts", "get-caller-identity")
		require.NoError(t, err)

		_, _, err = env.Terraform(fixture, work+"/replica", "show")
		require.NoError(t, err)
		assert.False(t, breached(), "段の道具の口の呼び出しは、控えない")
	})
}

func TestStage_FixtureTerraform(t *testing.T) {
	t.Parallel()

	const (
		dataDir = work + "/replica"
		state   = "-state=" + work + "/replica.tfstate"
		project = "-var=project=" + thisRun
	)

	noVars := func(t *testing.T) replica.Declaration {
		t.Helper()

		d, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(otherDeclJSON), nil }, "decl.json")
		require.NoError(t, err)
		require.Empty(t, d.FixtureVars)

		return d
	}

	stageOf := func(s *stage, d replica.Declaration, out *bytes.Buffer) *replica.Stage {
		return &replica.Stage{Args: replica.Args{Run: thisRun, Work: work, Fixture: fixture}, Decl: d, Env: s.env, Report: replica.NewReport(out)}
	}

	for name, c := range map[string]struct {
		opts replica.FixtureOpts
		args []string
		want []string
	}{
		"どちらも無し（show）": {replica.FixtureOpts{}, []string{"show", "-json", "/work/oob.tfplan"}, []string{"show", "-json", "/work/oob.tfplan"}},
		"State だけ（保存した plan の apply）": {
			replica.FixtureOpts{State: true}, []string{"apply", "-input=false", "-json", "/work/oob.tfplan"},
			[]string{"apply", state, "-input=false", "-json", "/work/oob.tfplan"},
		},
		"Vars だけ": {replica.FixtureOpts{Vars: true}, []string{"plan", "-json"}, []string{"plan", project, "-json"}},
		"State と Vars（plan）": {
			replica.FixtureOpts{State: true, Vars: true}, []string{"plan", "-detailed-exitcode", "-input=false", "-json", "-out=/work/oob.tfplan"},
			[]string{"plan", state, project, "-detailed-exitcode", "-input=false", "-json", "-out=/work/oob.tfplan"},
		},
		"サブコマンドだけの args に State と Vars": {replica.FixtureOpts{State: true, Vars: true}, []string{"plan"}, []string{"plan", state, project}},
		"State と Vars（保存しない plan）": {
			replica.FixtureOpts{State: true, Vars: true}, []string{"plan", "-detailed-exitcode", "-input=false", "-json"},
			[]string{"plan", state, project, "-detailed-exitcode", "-input=false", "-json"},
		},
	} {
		t.Run("足す引数を、サブコマンドの直後に置く: "+name, func(t *testing.T) {
			t.Parallel()

			s := newStage(t, nil, replicatest.TFStep{Dir: fixture, DataDir: dataDir, Args: c.want, Out: "o"})
			args := slices.Clone(c.args)

			var out bytes.Buffer

			got, code, err := stageOf(s, noVars(t), &out).FixtureTerraform(c.opts, args...)
			require.NoError(t, err)
			assert.Equal(t, "o", string(got))
			assert.Zero(t, code)
			assert.Equal(t, 1, s.tf.Used())
			assert.Equal(t, c.args, args, "呼び手の args を書き換えない")
			assert.Empty(t, out.String())
		})
	}

	t.Run("作業 directory は段の -fixture、TF_DATA_DIR は driver の fixture と同じ名前", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil, replicatest.TFStep{Dir: fixture, DataDir: filepath.Join(work, replica.FixtureData), Args: []string{"plan", "-state=" + filepath.Join(work, replica.FixtureState)}})

		_, _, err := stageOf(s, noVars(t), &bytes.Buffer{}).FixtureTerraform(replica.FixtureOpts{State: true}, "plan")
		require.NoError(t, err)
		assert.Equal(t, 1, s.tf.Used())
		assert.Equal(t, "replica.tfstate", replica.FixtureState)
		assert.Equal(t, "replica", replica.FixtureData)
	})

	for _, code := range []int{1, 2} {
		t.Run("0 でない終了（"+strconv.Itoa(code)+"）を error にせず、stdout と終了コードを返し、公開の面へ何も出さない", func(t *testing.T) {
			t.Parallel()

			line := diagLine(t, "Error acquiring the state lock", "x", "")
			s := newStage(t, nil, replicatest.TFStep{
				Dir: fixture, DataDir: dataDir, Args: []string{"plan", state, project, "-detailed-exitcode"}, Out: line, Code: code,
			})

			var out bytes.Buffer

			st := stageOf(s, noVars(t), &out)

			got, exit, err := st.FixtureTerraform(replica.FixtureOpts{State: true, Vars: true}, "plan", "-detailed-exitcode")
			require.NoError(t, err)
			assert.Equal(t, line, string(got))
			assert.Equal(t, code, exit)
			assert.Empty(t, out.String())
			assert.Zero(t, st.Report.Checks())
		})
	}

	t.Run("起動できなければ、その error を返す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil, replicatest.TFStep{Dir: fixture, DataDir: dataDir, Args: []string{"show"}, Err: replica.ErrTerraform})

		_, _, err := stageOf(s, noVars(t), &bytes.Buffer{}).FixtureTerraform(replica.FixtureOpts{}, "show")
		require.ErrorIs(t, err, replica.ErrTerraform)
	})

	t.Run("-fixture を宣言していない段は、何も起動せず ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		st := stageOf(s, noVars(t), &bytes.Buffer{})
		st.Args.Fixture = ""

		for _, opts := range []replica.FixtureOpts{{}, {State: true, Vars: true}} {
			_, _, err := st.FixtureTerraform(opts, "show")
			require.ErrorIs(t, err, replica.ErrPrecondition)
		}

		assert.Zero(t, s.tf.Used())
	})

	t.Run("サブコマンドの無い呼び出しは、何も起動せず ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		_, _, err := stageOf(s, noVars(t), &bytes.Buffer{}).FixtureTerraform(replica.FixtureOpts{State: true})
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Zero(t, s.tf.Used())
	})

	for name, args := range map[string][]string{
		"サブコマンドが destroy":          {"destroy", "-auto-approve"},
		"サブコマンドが init":             {"init"},
		"サブコマンドが validate":         {"validate", "-json"},
		"サブコマンドが output":           {"output", "-json"},
		"サブコマンドが state":            {"state", "rm", "x"},
		"サブコマンドが空文字":               {""},
		"サブコマンドが大文字の Plan":         {"Plan"},
		"サブコマンドの前に flag":           {"-json", "plan"},
		"サブコマンドの位置に -chdir":        {"-chdir=/tmp", "plan"},
		"plan の後ろに -chdir=<dir>":   {"plan", "-chdir=/tmp"},
		"apply の後ろに -chdir と値":     {"apply", "-chdir", "/tmp", "/work/oob.tfplan"},
		"show の最後に -chdir":         {"show", "-json", "/work/oob.tfplan", "-chdir=/tmp"},
		"plan の後ろに -chdir で始まる別の語": {"plan", "-chdirx"},
	} {
		t.Run(name+"の呼び出しは、何も起動せず ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			s := newStage(t, nil)

			for _, opts := range []replica.FixtureOpts{{}, {State: true, Vars: true}} {
				out, code, err := stageOf(s, noVars(t), &bytes.Buffer{}).FixtureTerraform(opts, args...)
				require.ErrorIs(t, err, replica.ErrPrecondition)
				assert.Nil(t, out)
				assert.Zero(t, code)
			}

			assert.Zero(t, s.tf.Used())
		})
	}

	for _, flag := range []string{
		"-state", "-state=/x.tfstate", "-state-out", "-state-out=/x.tfstate", "-backup", "-backup=-", "-var", "-var=project=other", "-var-file", "-var-file=x.tfvars",
		"--state=/x.tfstate", "--state-out=/x.tfstate", "--backup=-", "--var=project=other", "--var-file=x.tfvars", "--var",
	} {
		t.Run("args に "+flag+" が在れば、指定（opts）に依らず、何も起動せず ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			s := newStage(t, nil)

			for _, opts := range []replica.FixtureOpts{{}, {State: true}, {Vars: true}, {State: true, Vars: true}} {
				for _, args := range [][]string{{"plan", flag}, {"apply", "-input=false", flag, "/work/oob.tfplan"}, {"plan", "-json", flag, "x"}} {
					out, code, err := stageOf(s, noVars(t), &bytes.Buffer{}).FixtureTerraform(opts, args...)
					require.ErrorIs(t, err, replica.ErrPrecondition)
					assert.Nil(t, out)
					assert.Zero(t, code)
				}
			}

			assert.Zero(t, s.tf.Used())
		})
	}

	for name, args := range map[string][]string{
		"plan の path が無い":                {"apply"},
		"flag だけで、plan の path が無い":       {"apply", "-input=false", "-json"},
		"-auto-approve":                  {"apply", "-auto-approve", "/work/x.tfplan"},
		"plan の path の後ろに -auto-approve": {"apply", "/work/x.tfplan", "-auto-approve"},
		"-auto-approve=true":             {"apply", "-auto-approve=true", "/work/x.tfplan"},
		"--auto-approve":                 {"apply", "--auto-approve", "/work/x.tfplan"},
		"--auto-approve=true":            {"apply", "--auto-approve=true", "/work/x.tfplan"},
		"plan の path が2つ":                {"apply", "/work/x.tfplan", "/work/y.tfplan"},
		"値を別の語で渡す flag と plan の path":    {"apply", "-lock-timeout", "5s", "/work/x.tfplan"},
		"値を別の語で渡す flag で終わる（path が無い）":   {"apply", "-input=false", "-lock-timeout", "5s"},
		"空文字の引数":                         {"apply", ""},
		"plan の path が最後でない":             {"apply", "/work/x.tfplan", "-json"},
	} {
		t.Run("apply が保存した plan を当てる形でない（"+name+"）呼び出しは、何も起動せず ErrPrecondition", func(t *testing.T) {
			t.Parallel()

			s := newStage(t, nil)

			for _, opts := range []replica.FixtureOpts{{}, {State: true}} {
				out, code, err := stageOf(s, noVars(t), &bytes.Buffer{}).FixtureTerraform(opts, args...)
				require.ErrorIs(t, err, replica.ErrPrecondition)
				assert.Nil(t, out)
				assert.Zero(t, code)
			}

			assert.Zero(t, s.tf.Used())
		})
	}

	t.Run("plan と show は、flag でない引数の数と -auto-approve を見ない", func(t *testing.T) {
		t.Parallel()

		for _, args := range [][]string{{"plan"}, {"plan", "-auto-approve"}, {"show", "-json"}, {"show", "/work/x.tfplan", "/work/y.tfplan"}} {
			s := newStage(t, nil, replicatest.TFStep{Dir: fixture, DataDir: dataDir, Args: args})

			_, _, err := stageOf(s, noVars(t), &bytes.Buffer{}).FixtureTerraform(replica.FixtureOpts{}, args...)
			require.NoError(t, err, args)
			assert.Equal(t, 1, s.tf.Used(), args)
		}
	})

	t.Run("state と入力でない flag と、plan の file の path は通す（名前が似た flag と、値に = と -var を持つ引数も）", func(t *testing.T) {
		t.Parallel()

		args := []string{"plan", "-detailed-exitcode", "-input=false", "-json", "-out=/work/-var.tfplan", "-statex", "-variable=1", "-target=a.b=-state"}
		s := newStage(t, nil, replicatest.TFStep{Dir: fixture, DataDir: dataDir, Args: append([]string{"plan", state, project}, args[1:]...), Code: 2})

		_, code, err := stageOf(s, noVars(t), &bytes.Buffer{}).FixtureTerraform(replica.FixtureOpts{State: true, Vars: true}, args...)
		require.NoError(t, err)
		assert.Equal(t, 2, code)

		s = newStage(t, nil, replicatest.TFStep{Dir: fixture, DataDir: dataDir, Args: []string{"apply", state, "-input=false", "-json", "/work/state/var.tfplan"}})

		_, _, err = stageOf(s, noVars(t), &bytes.Buffer{}).FixtureTerraform(replica.FixtureOpts{State: true}, "apply", "-input=false", "-json", "/work/state/var.tfplan")
		require.NoError(t, err)
	})

	t.Run("fixture_vars の在る宣言で Vars を指定すれば、何も起動せず ErrPrecondition", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		for _, opts := range []replica.FixtureOpts{{Vars: true}, {State: true, Vars: true}} {
			_, _, err := stageOf(s, testDecl(t), &bytes.Buffer{}).FixtureTerraform(opts, "plan")
			require.ErrorIs(t, err, replica.ErrPrecondition)
		}

		assert.Zero(t, s.tf.Used())
	})

	t.Run("fixture_vars の在る宣言でも、Vars を指定しなければ起動する", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil, replicatest.TFStep{Dir: fixture, DataDir: dataDir, Args: []string{"apply", state, "/work/oob.tfplan"}})

		_, _, err := stageOf(s, testDecl(t), &bytes.Buffer{}).FixtureTerraform(replica.FixtureOpts{State: true}, "apply", "/work/oob.tfplan")
		require.NoError(t, err)
		assert.Equal(t, 1, s.tf.Used())
	})

	t.Run("aws の段が呼ぶと、塞いだ口が、何も起動せず ErrPrecondition を返す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		st := stageOf(s, noVars(t), &bytes.Buffer{})
		st.Env, _ = replica.ToolAWS.Only(s.env)

		_, _, err := st.FixtureTerraform(replica.FixtureOpts{State: true, Vars: true}, "plan")
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Zero(t, s.tf.Used())
	})
}

func Test_flagName(t *testing.T) {
	t.Parallel()

	for arg, want := range map[string]string{
		"-auto-approve": "-auto-approve", "-auto-approve=true": "-auto-approve", "--auto-approve": "-auto-approve",
		"--auto-approve=false": "-auto-approve", "-var=a=b": "-var", "/work/x.tfplan": "/work/x.tfplan", "---x": "--x", "": "",
	} {
		t.Run("引数 "+strconv.Quote(arg), func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, want, replica.FlagName(arg))
		})
	}
}

func Test_savedPlanApply(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		args []string
		want bool
	}{
		"plan の path だけ":                     {[]string{"/work/x.tfplan"}, true},
		"flag と、最後に plan の path":             {[]string{"-input=false", "-json", "/work/x.tfplan"}, true},
		"plan の path の後ろに flag（path が最後でない）": {[]string{"/work/x.tfplan", "-json"}, false},
		"値を取らない flag の全部と plan の path":       {[]string{"-json", "-no-color", "-compact-warnings", "/work/x.tfplan"}, true},
		"-- で始まる、値を取らない flag":                {[]string{"--json", "--no-color", "/work/x.tfplan"}, true},
		"-- で始まる -名前=値":                      {[]string{"--input=false", "/work/x.tfplan"}, true},
		"値を別の語で渡す flag と plan の path":        {[]string{"-lock-timeout", "5s", "/work/x.tfplan"}, false},
		"値を別の語で渡す flag で終わる（path が無い）":       {[]string{"-input=false", "-lock-timeout", "5s"}, false},
		"-- で始まる、値を別の語で渡す flag":              {[]string{"--lock-timeout", "5s", "/work/x.tfplan"}, false},
		"値を続けない、知らない flag":                   {[]string{"-lock-timeout", "/work/x.tfplan"}, false},
		"空文字の引数だけ":                           {[]string{""}, false},
		"flag の後ろに空文字":                       {[]string{"-json", ""}, false},
		"flag の前に空文字":                        {[]string{"", "-json", "/work/x.tfplan"}, false},
		"名前の無い flag（-=値）":                    {[]string{"-=x", "/work/x.tfplan"}, false},
		"- が3つで始まる flag":                     {[]string{"---json=x", "/work/x.tfplan"}, false},
		"- だけの引数が最後":                         {[]string{"-json", "-"}, false},
		"引数が無い":                              {nil, false},
		"flag だけ":                            {[]string{"-input=false", "-json"}, false},
		"plan の path が2つ":                    {[]string{"/work/x.tfplan", "/work/y.tfplan"}, false},
		"-auto-approve と plan の path":        {[]string{"-auto-approve", "/work/x.tfplan"}, false},
		"plan の path と -auto-approve":        {[]string{"/work/x.tfplan", "-auto-approve"}, false},
		"-auto-approve=false":                {[]string{"-auto-approve=false", "/work/x.tfplan"}, false},
		"--auto-approve":                     {[]string{"--auto-approve", "/work/x.tfplan"}, false},
		"--auto-approve=true":                {[]string{"--auto-approve=true", "/work/x.tfplan"}, false},
		"名前が似た flag（-auto-approvex=1）は、受ける flag の名前でない": {[]string{"-auto-approvex=1", "/work/x.tfplan"}, false},
		"受ける flag の値に -auto-approve を持つ":                {[]string{"-lock-timeout=-auto-approve", "/work/x.tfplan"}, true},
		"-lock=false と -parallelism=5":                  {[]string{"-lock=false", "-parallelism=5", "/work/x.tfplan"}, true},
		"plan を作り直す flag（-target=）":                     {[]string{"-target=aws_instance.example", "/work/x.tfplan"}, false},
		"plan を作り直す flag（-replace=）":                    {[]string{"-replace=aws_instance.example", "/work/x.tfplan"}, false},
		"plan を作り直す flag（-destroy=true）":                {[]string{"-destroy=true", "/work/x.tfplan"}, false},
		"plan を作り直す flag（-refresh-only=true）":           {[]string{"-refresh-only=true", "/work/x.tfplan"}, false},
		"-out= は apply の flag でない":                      {[]string{"-out=/work/y.tfplan", "/work/x.tfplan"}, false},
		"値を取らない flag に値を結ぶ（-json=true）":                 {[]string{"-json=true", "/work/x.tfplan"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, replica.SavedPlanApply(c.args))
		})
	}
}

func Test_hasManagedFlag(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{
		"flag の位置の -backup":            {"plan", "-out", "/work/x.tfplan", "-backup"},
		"-out を値と分けた直後の -backup":       {"plan", "-out", "-backup"},
		"-out を値と分けた直後の -state=/other": {"apply", "-out", "-state=/other"},
		"別の flag の値の -out の後ろの -var":   {"plan", "-generate-config-out", "-out", "-var=project=other"},
		"-out= で結んだ値の後ろの -state":       {"plan", "-out=/work/x.tfplan", "-state=/other"},
		"--out の値の後ろの --state":         {"plan", "--out", "/work/x.tfplan", "--state", "/other"},
	} {
		t.Run(name+"は、口が決める flag を持つ", func(t *testing.T) {
			t.Parallel()

			assert.True(t, replica.HasManagedFlag(args))
		})
	}

	for name, args := range map[string][]string{
		"-out= で結んだ、- で始まる値": {"plan", "-input=false", "-out=-backup", "-detailed-exitcode"},
		"-out が最後":           {"plan", "-out"},
		"口が決める flag の無い引数":   {"show", "-json", "/work/x.tfplan"},
		"引数が無い":              {},
	} {
		t.Run(name+"は、口が決める flag を持たない", func(t *testing.T) {
			t.Parallel()

			assert.False(t, replica.HasManagedFlag(args))
		})
	}
}

func Test_managedFlag(t *testing.T) {
	t.Parallel()

	for _, arg := range []string{
		"-state", "-state=/x", "--state", "--state=/x", "-state-out", "-state-out=/x", "--state-out=/x", "-backup", "-backup=-", "--backup",
		"-var", "-var=a=b", "--var=a=b", "-var-file", "-var-file=x.tfvars", "--var-file", "-state=", "-var=",
	} {
		t.Run(arg+" は、口が決める flag", func(t *testing.T) {
			t.Parallel()

			assert.True(t, replica.ManagedFlag(arg))
		})
	}

	for _, arg := range []string{
		"-out=/work/x.tfplan", "-detailed-exitcode", "-json", "-input=false", "/work/state/var.tfplan", "-statex", "-states=1", "-variable=1", "-var-files=x",
		"-target=a=-var", "state", "var=1", "---var=1", "-State=/x", "",
	} {
		t.Run(arg+" は、口が決める flag でない", func(t *testing.T) {
			t.Parallel()

			assert.False(t, replica.ManagedFlag(arg))
		})
	}
}

func TestStage_Terraform(t *testing.T) {
	t.Parallel()

	t.Run("作業ディレクトリの下の TF_DATA_DIR で起動し、失敗の行を段の Report へ出す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil, replicatest.TFStep{Dir: fixture, DataDir: work + "/probe", Args: []string{"init"}, Code: 1})

		var out bytes.Buffer

		_, err := (&replica.Stage{Args: replica.Args{Work: work}, Env: s.env, Report: replica.NewReport(&out)}).Terraform(fixture, "probe", false, "init")
		require.ErrorIs(t, err, replica.ErrTerraform)
		assert.Equal(t, "診断: kind=core; exit=1\n", out.String())
		assert.Equal(t, 1, s.tf.Used())
	})
}

func TestStage_Terraform_success(t *testing.T) {
	t.Parallel()

	t.Run("0 の終了は stdout を返し、行を出さない", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil, replicatest.TFStep{Dir: fixture, DataDir: work + "/probe", Args: []string{"apply", "-json"}, Out: "{}"})

		var out bytes.Buffer

		got, err := (&replica.Stage{Args: replica.Args{Work: work}, Env: s.env, Report: replica.NewReport(&out)}).Terraform(fixture, "probe", true, "apply", "-json")
		require.NoError(t, err)
		assert.Equal(t, "{}", string(got))
		assert.Empty(t, out.String())
	})
}

func Test_Main(t *testing.T) {
	t.Parallel()

	t.Run("段が通れば 0 で、出力を書き、結果に 0 を置く", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		assert.Equal(t, 0, replica.Main(tool, probes("e2e", []string{"region"}, ok), commonArgs("e2e", "-region", region), s.env))
		assert.Equal(t, "✅ 確かめた\n", s.out.String())
		assert.Equal(t, "0\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("段が nil を返しても、Fail を出していれば 1", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		fail := func(st *replica.Stage) error {
			st.Report.Fail("合わない")

			return nil
		}

		assert.Equal(t, 1, replica.Main(tool, probes("e2e", nil, fail), commonArgs("e2e"), s.env))
		assert.Equal(t, "❌ 合わない\n"+replica.ErrNG.Error()+"\n", s.out.String())
		assert.Equal(t, "1\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("Fail を出した後に、ErrNG でない error を返した段は 2 で、Fail の行も出す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		broken := func(st *replica.Stage) error {
			st.Report.Fail("合わない")

			return replica.ErrResponse
		}

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, broken), commonArgs("e2e"), s.env))
		assert.Equal(t, "❌ 合わない\n"+replica.ErrResponse.Error()+"\n", s.out.String())
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	for name, text := range map[string]string{
		"ARN": roleARN + " を引き受けられない", "URL": "https://example.invalid/x を読めない", "12 桁の数字": "アカウント 111111111111 が違う",
		"種類の ID": "sg-0a1b2c3d が残る", "鍵の ID": "鍵 " + hexKeyID + " が残る", "run の project": "複製 " + thisRun + " が残る",
	} {
		for kind, sentinel := range map[string]error{"ErrNG": replica.ErrNG, "ErrResponse": replica.ErrResponse} {
			t.Run("段が、形に当たる文（"+name+"）の "+kind+" を返せば、固定の文だけを出して 2", func(t *testing.T) {
				t.Parallel()

				s := newStage(t, nil)
				leak := func(st *replica.Stage) error {
					st.Report.OK("確かめた")

					return xerrors.Wrap(sentinel, text)
				}

				assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, leak), commonArgs("e2e"), s.env))
				assert.Equal(t, "✅ 確かめた\n"+replica.Withheld+"\n", s.out.String())
				assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
			})
		}
	}

	t.Run("別の run の project を含む error の文は、形でないので、そのまま出す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		text := "複製 " + pastRun + " が残る"

		assert.Equal(t, 1, replica.Main(tool, probes("e2e", nil, func(*replica.Stage) error { return xerrors.Wrap(replica.ErrNG, text) }), commonArgs("e2e"), s.env))
		assert.Contains(t, s.out.String(), text)
		assert.Equal(t, "1\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("Report に、形に当たる文を渡した段は、Fail を出していても、nil を返しても 2 で、字面を出さない", func(t *testing.T) {
		t.Parallel()

		for name, text := range map[string]string{"鍵の ID": "鍵 " + hexKeyID + " が残る", "run の project": "複製 " + thisRun + " が残る"} {
			s := newStage(t, nil)
			leak := func(st *replica.Stage) error {
				st.Report.Fail("合わない")
				st.Report.OK(text, replica.ExitFields(1)...)

				return nil
			}

			assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, leak), commonArgs("e2e"), s.env), name)
			assert.Equal(t, "❌ 合わない\n"+replica.Withheld+"\n"+replica.ErrUnpublishable.Error()+"\n", s.out.String(), name)
			assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]), name)
		}
	})

	t.Run("Report に、形に当たる文を渡した段は、ErrNG を返しても 2", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		leak := func(st *replica.Stage) error {
			st.Report.Note("鍵 " + hexKeyID + " が残る")

			return replica.ErrNG
		}

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, leak), commonArgs("e2e"), s.env))
		assert.Equal(t, replica.Withheld+"\n"+replica.ErrUnpublishable.Error()+"\n", s.out.String())
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("形に当たる文の error でも、aws の要求の失敗の診断の欄は出す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		leak := func(*replica.Stage) error {
			return &replica.AWSError{Call: "kms describe-key " + hexKeyID, Fields: replica.ExitFields(1)}
		}

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, leak), commonArgs("e2e"), s.env))
		assert.Equal(t, replica.Withheld+"\n診断: kind=core; exit=1\n", s.out.String())
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("段が ErrNG を返せば 1", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		assert.Equal(t, 1, replica.Main(tool, probes("e2e", nil, func(*replica.Stage) error { return replica.ErrNG }), commonArgs("e2e"), s.env))
		assert.Equal(t, "1\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("宣言を読めなければ、段を呼ばず、前の成功の結果を 2 に置き直して 2", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		delete(s.fs.Files, "decl.json")
		s.fs.Files[resultPath("e2e")] = []byte("0\n")

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, ok), commonArgs("e2e"), s.env))
		assert.Contains(t, s.out.String(), replica.ErrDeclaration.Error())
		assert.NotContains(t, s.out.String(), "✅")
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("-run が宣言の複製の project の形に当たらなければ、結果に 2 を置いて 2", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, ok), []string{"e2e", "-decl", "decl.json", "-run", "tabp", "-work", work}, s.env))
		assert.NotContains(t, s.out.String(), "✅")
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("確かめを1つも出さずに終えた段は 2", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		silent := func(st *replica.Stage) error {
			st.Report.Note("省いた")

			return nil
		}

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, silent), commonArgs("e2e"), s.env))
		assert.Contains(t, s.out.String(), replica.ErrNoChecks.Error())
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("aws の要求の失敗は 2 で、診断の欄を出す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, map[string]replicatest.Result{"iam get-role": s3Denied("GetRole", "iam:GetRole")})
		call := func(st *replica.Stage) error {
			_, err := st.Env.AWS("iam", "get-role")

			return err
		}

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, call), commonArgs("e2e"), s.env))
		assert.Equal(t, replica.ErrAWS.Error()+": iam get-role\n"+
			"診断: kind=cli; operation=GetRole; code=AccessDenied; action=iam:GetRole; reason=explicit:resource-based\n", s.out.String())
		assertPublic(t, s.out.String())
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("aws の段が terraform の口を呼び、その error を捨てて確かめを出して nil を返しても 2 で、結果に 2 を書く", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		steps := toolProbes("backend-write", []string{"fixture"}, replica.ToolAWS, func(st *replica.Stage) error {
			_, _, _ = st.Env.Terraform(st.Args.Fixture, work+"/probe", "init")
			st.Report.OK("確かめた")

			return nil
		})

		assert.Equal(t, 2, replica.Main(tool, steps, commonArgs("backend-write", "-fixture", fixture), s.env))
		assert.Contains(t, s.out.String(), replica.ErrPrecondition.Error())
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("backend-write")]))
		assert.Zero(t, s.tf.Used())
		assertPublic(t, s.out.String())
	})

	t.Run("terraform の段が aws の口を呼び、その error を捨てて確かめを出して nil を返しても 2 で、結果に 2 を書く", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, map[string]replicatest.Result{"sts get-caller-identity": {Out: "{}"}})

		steps := toolProbes("e2e", nil, replica.ToolTerraform, func(st *replica.Stage) error {
			_, _ = st.Env.AWS("sts", "get-caller-identity")
			st.Report.OK("確かめた")

			return nil
		})

		assert.Equal(t, 2, replica.Main(tool, steps, commonArgs("e2e"), s.env))
		assert.Contains(t, s.out.String(), replica.ErrPrecondition.Error())
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
		assert.Empty(t, s.aws.Calls)
	})

	t.Run("塞いだ口を呼んだ段は、Fail を出していても、別の error を返していても 2", func(t *testing.T) {
		t.Parallel()

		for name, finish := range map[string]func(st *replica.Stage) error{
			"Fail を出す":     func(st *replica.Stage) error { st.Report.Fail("合わない"); return nil },
			"別の error を返す": func(*replica.Stage) error { return replica.ErrNG },
		} {
			s := newStage(t, nil)

			steps := toolProbes("e2e", nil, replica.ToolAWS, func(st *replica.Stage) error {
				_, _, _ = st.Env.Terraform(fixture, work+"/probe", "init")

				return finish(st)
			})

			assert.Equal(t, 2, replica.Main(tool, steps, commonArgs("e2e"), s.env), name)
			assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]), name)
		}
	})

	t.Run("引数を読めなければ 2 で、結果を置かない", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, ok), []string{"e2e", "-decl", "decl.json"}, s.env))
		assert.Contains(t, s.out.String(), "使い方: ")
		assert.Empty(t, s.fs.Dirs)
	})

	t.Run("binary が持たない段は 2 で、結果を置かない", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, ok), commonArgs("check"), s.env))
		assert.Empty(t, s.fs.Dirs)
	})

	t.Run("宣言の probes に無い段を持つ binary は、どの段の起動も、結果に 2 を置いて 2", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		steps := probes("e2e", nil, ok)
		steps["extra"] = replica.Step{Tool: replica.ToolAWS, Run: ok}

		for _, step := range []string{"extra", "e2e"} {
			assert.Equal(t, 2, replica.Main(tool, steps, commonArgs(step), s.env), step)
			assert.Equal(t, "2\n", string(s.fs.Files[resultPath(step)]), step)
		}

		assert.Contains(t, s.out.String(), "宣言の pre_probes・probes・post_probes が、"+tool+" の持つ段と違います")
	})

	// 区分は、起動する段だけでなく登録の全体で照らす。名前の揃った登録でも、区分だけ違えば、どの段も呼ばずに 2。
	withPre := strings.Replace(declJSON, `"probes":["backend-write","e2e","deny"],`, `"pre_probes":["before"],"probes":["backend-write","e2e","deny"],`, 1)

	for name, c := range map[string]struct {
		mutate func(map[string]replica.Step)
		step   string
	}{
		"作る前の段を区分なしで登録":  {func(m map[string]replica.Step) { s := m["before"]; s.When = replica.WhenProbe; m["before"] = s }, "e2e"},
		"通常の段を作る前の区分で登録": {func(m map[string]replica.Step) { s := m["e2e"]; s.When = replica.WhenPre; m["e2e"] = s }, "before"},
	} {
		t.Run(name+"した binary は、別の段も呼ばずに、結果に 2 を置いて 2", func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, declJSON, withPre)

			s := newStage(t, nil)
			s.fs.Files["decl.json"] = []byte(withPre)

			called := 0
			counting := func(st *replica.Stage) error { called++; return ok(st) }

			steps := probes("e2e", nil, counting)
			steps["before"] = replica.Step{When: replica.WhenPre, Tool: replica.ToolAWS, Run: counting}

			require.Equal(t, 0, replica.Main(tool, steps, commonArgs("before"), s.env), "区分の揃った登録は通る")
			require.Equal(t, 1, called)

			called = 0
			c.mutate(steps)

			assert.Equal(t, 2, replica.Main(tool, steps, commonArgs(c.step), s.env))
			assert.Equal(t, "2\n", string(s.fs.Files[resultPath(c.step)]))
			assert.Zero(t, called)
			assert.Contains(t, s.out.String(), "宣言の pre_probes・probes・post_probes が、"+tool+" の持つ段と違います")
		})
	}

	t.Run("destroy の後の段を宣言する usecase の binary は、probes と post_probes の和の段を持つ", func(t *testing.T) {
		t.Parallel()

		withPost := strings.Replace(declJSON, `"probes":["backend-write","e2e","deny"],`, `"probes":["backend-write","e2e","deny"],"post_probes":["after"],`, 1)
		require.NotEqual(t, declJSON, withPost)

		s := newStage(t, nil)
		s.fs.Files["decl.json"] = []byte(withPost)

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, ok), commonArgs("e2e"), s.env), "後の段を持たない binary")
		assert.Contains(t, s.out.String(), "宣言の pre_probes・probes・post_probes が、"+tool+" の持つ段と違います")

		steps := probes("e2e", nil, ok)
		steps["after"] = replica.Step{Tool: replica.ToolAWS, Run: ok}

		assert.Equal(t, 2, replica.Main(tool, steps, commonArgs("after"), s.env), "後の段を、apply と destroy の間の区分で登録した binary")

		steps["after"] = replica.Step{When: replica.WhenPost, Tool: replica.ToolAWS, Run: ok}

		for _, step := range []string{"e2e", "after"} {
			assert.Equal(t, 0, replica.Main(tool, steps, commonArgs(step), s.env), step)
			assert.Equal(t, "0\n", string(s.fs.Files[resultPath(step)]), step)
		}
	})

	t.Run("段の数が同じでも名前が違う binary は、段を一度も呼ばず、結果に 2 を置いて 2", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		called := 0
		steps := probes("e2e", nil, func(st *replica.Stage) error {
			called++

			return ok(st)
		})
		delete(steps, "deny")
		steps["denial"] = replica.Step{Tool: replica.ToolAWS, Run: ok}

		assert.Equal(t, 2, replica.Main(tool, steps, commonArgs("e2e"), s.env))
		assert.Contains(t, s.out.String(), replica.ErrDeclaration.Error())
		assert.Zero(t, called)
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("形に当たらない段の登録を持つ binary は、どの段も呼ばず、結果を書かずに 2", func(t *testing.T) {
		t.Parallel()

		for name, extra := range map[string]replica.Step{
			"../x":  {Tool: replica.ToolAWS, Run: ok},
			"apply": {Tool: replica.ToolAWS, Run: ok},
			"typo":  {Flags: []string{"zone"}, Tool: replica.ToolAWS, Run: ok},
			"norun": {Tool: replica.ToolAWS},
			"plain": {Run: ok},
		} {
			s := newStage(t, nil)
			steps := probes("e2e", nil, ok)
			steps[name] = extra

			assert.Equal(t, 2, replica.Main(tool, steps, commonArgs("e2e"), s.env), name)
			assert.Contains(t, s.out.String(), "段の登録が、段の名前か flag か道具の形に当たりません", name)
			assert.NotContains(t, s.out.String(), "✅", name)
			assert.Empty(t, s.fs.Dirs, name)
		}
	})

	t.Run("宣言の probes の段を欠く binary も、結果に 2 を置いて 2", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		steps := probes("e2e", nil, ok)
		delete(steps, "deny")

		assert.Equal(t, 2, replica.Main(tool, steps, commonArgs("e2e"), s.env))
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("出力を書けなければ 2 で、結果も 2", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		s.env.Stdout = failingWriter{}

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, ok), commonArgs("e2e"), s.env))
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("結果を書けなければ 2", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		s.fs.FailWrite[resultPath("e2e")] = true

		assert.Equal(t, 2, replica.Main(tool, probes("e2e", nil, ok), commonArgs("e2e"), s.env))
		assert.Contains(t, s.out.String(), replica.ErrPrecondition.Error())
	})
}

func Test_run(t *testing.T) {
	t.Parallel()

	call := func(t *testing.T, s *stage, steps map[string]replica.Step, argv []string) (replica.Args, error) {
		t.Helper()

		return replica.Run(tool, steps, argv, s.env, s.out)
	}

	t.Run("段へ、引数・宣言・Env・Report を渡す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		var got replica.Stage

		args, err := call(t, s, probes("deny", []string{"region", "resident"}, func(st *replica.Stage) error {
			got = *st

			return ok(st)
		}), commonArgs("deny", "-region", region, "-resident", residentName))
		require.NoError(t, err)
		assert.Equal(t, replica.Args{Step: "deny", Decl: "decl.json", Run: thisRun, Work: work, Region: region, Resident: residentName}, args)
		assert.Equal(t, args, got.Args)
		assert.Equal(t, "state-backend", got.Decl.Usecase)
		assert.NotNil(t, got.Env.AWS)
	})

	t.Run("読めない宣言は ErrDeclaration で、読めた引数を返す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		delete(s.fs.Files, "decl.json")

		args, err := call(t, s, probes("e2e", nil, ok), commonArgs("e2e"))
		require.ErrorIs(t, err, replica.ErrDeclaration)
		assert.Equal(t, "e2e", args.Step)
	})

	t.Run("-run が宣言の複製の project の形に当たらなければ、段を呼ばずに ErrUsage", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)
		called := false

		_, err := call(t, s, probes("e2e", nil, func(*replica.Stage) error {
			called = true

			return nil
		}), []string{"e2e", "-decl", "decl.json", "-run", "tabp", "-work", work})
		require.ErrorIs(t, err, replica.ErrUsage)
		assert.False(t, called)
	})

	t.Run("-resident が複製の接頭辞で始まれば、段を呼ばずに ErrUsage", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		_, err := call(t, s, probes("deny", []string{"resident"}, ok), commonArgs("deny", "-resident", "itsbx"))
		require.ErrorIs(t, err, replica.ErrUsage)
		assert.Contains(t, err.Error(), "-resident が複製の接頭辞")
		assert.Empty(t, s.out.String())
	})

	t.Run("aws の段が terraform の口を呼ぶと、何も起動せず ErrPrecondition で、偽の道具の呼び出しの列は空", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		_, err := call(t, s, toolProbes("backend-write", []string{"fixture"}, replica.ToolAWS, func(st *replica.Stage) error {
			_, err := st.Terraform(st.Args.Fixture, "probe", false, "init")

			return err
		}), commonArgs("backend-write", "-fixture", fixture))
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Zero(t, s.tf.Used())
		assert.Empty(t, s.aws.Calls)
	})

	t.Run("terraform の段が aws の口を呼ぶと、何も起動せず ErrPrecondition で、偽の道具の呼び出しの列は空", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, map[string]replicatest.Result{"sts get-caller-identity": {Out: "{}"}})

		_, err := call(t, s, toolProbes("e2e", nil, replica.ToolTerraform, func(st *replica.Stage) error {
			_, err := st.Env.AWS("sts", "get-caller-identity")

			return err
		}), commonArgs("e2e"))
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, s.aws.Calls)
		assert.Zero(t, s.tf.Used())
	})

	t.Run("段は、自分の道具の口を呼べる", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, map[string]replicatest.Result{"sts get-caller-identity": {Out: "{}"}},
			replicatest.TFStep{Dir: fixture, DataDir: work + "/probe", Args: []string{"init"}})

		_, err := call(t, s, toolProbes("backend-write", []string{"fixture"}, replica.ToolTerraform, func(st *replica.Stage) error {
			if _, err := st.Terraform(st.Args.Fixture, "probe", false, "init"); err != nil {
				return err
			}

			return ok(st)
		}), commonArgs("backend-write", "-fixture", fixture))
		require.NoError(t, err)
		assert.Equal(t, 1, s.tf.Used())

		_, err = call(t, s, toolProbes("e2e", nil, replica.ToolAWS, func(st *replica.Stage) error {
			if _, err := st.Env.AWS("sts", "get-caller-identity"); err != nil {
				return err
			}

			return ok(st)
		}), commonArgs("e2e"))
		require.NoError(t, err)
		assert.Equal(t, []string{"sts get-caller-identity"}, s.aws.Calls)
	})

	t.Run("段の error は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		s := newStage(t, nil)

		_, err := call(t, s, probes("e2e", nil, func(*replica.Stage) error { return replica.ErrResponse }), commonArgs("e2e"))
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_parseArgs(t *testing.T) {
	t.Parallel()

	steps := probes("deny", []string{"region", "resident"}, ok)

	t.Run("共通の3つと、段が宣言した flag を読む", func(t *testing.T) {
		t.Parallel()

		args, step, err := replica.ParseArgs(tool, steps, commonArgs("deny", "-region", region, "-resident", residentName))
		require.NoError(t, err)
		assert.Equal(t, replica.Args{Step: "deny", Decl: "decl.json", Run: thisRun, Work: work, Region: region, Resident: residentName}, args)
		assert.Equal(t, []string{"region", "resident"}, step.Flags)
	})

	for name, argv := range map[string][]string{
		"段が無い":            {},
		"binary が持たない段":   commonArgs("check"),
		"-work の欠け":       {"deny", "-decl", "decl.json", "-run", thisRun, "-region", region, "-resident", residentName},
		"-decl の欠け":       {"deny", "-run", thisRun, "-work", work, "-region", region, "-resident", residentName},
		"-run の欠け":        {"deny", "-decl", "decl.json", "-work", work, "-region", region, "-resident", residentName},
		"空の値の flag":       commonArgs("deny", "-region", "", "-resident", residentName),
		"段が宣言した flag の欠け": commonArgs("deny", "-region", region),
		"段が宣言しない flag":    commonArgs("deny", "-region", region, "-resident", residentName, "-fixture", fixture),
		"知らない flag":       commonArgs("deny", "-region", region, "-resident", residentName, "-x", "1"),
		"余った引数":           commonArgs("deny", "-region", region, "-resident", residentName, "extra"),
		"形に当たらない値":        commonArgs("deny", "-region", "tokyo", "-resident", residentName),
	} {
		t.Run(name+"は ErrUsage で、空の引数を返す", func(t *testing.T) {
			t.Parallel()

			args, _, err := replica.ParseArgs(tool, steps, argv)
			require.ErrorIs(t, err, replica.ErrUsage)
			assert.Equal(t, replica.Args{}, args)
		})
	}
}

func Test_registered(t *testing.T) {
	t.Parallel()

	const aws, terraform = replica.ToolAWS, replica.ToolTerraform

	t.Run("名前が宣言の probes の形で、Run を持ち、道具が terraform か aws で、flag が region・resident・fixture だけなら true", func(t *testing.T) {
		t.Parallel()

		assert.True(t, replica.Registered(map[string]replica.Step{
			"backend-write": {Flags: []string{"fixture"}, Fixture: "backend-write", Tool: terraform, Run: ok},
			"deny":          {Flags: []string{"region", "resident"}, Tool: aws, Run: ok}, "e2e": {Tool: aws, Run: ok},
		}))
		assert.True(t, replica.Registered(nil))
	})

	for name, steps := range map[string]map[string]replica.Step{
		"path の区切りを含む名前":                     {"../x": {Tool: aws, Run: ok}},
		"大文字の名前":                             {"E2E": {Tool: aws, Run: ok}},
		"空の名前":                               {"": {Tool: aws, Run: ok}},
		"検証の driver の段と同じ名前":                 {"residue": {Tool: aws, Run: ok}},
		"Run が無い":                            {"e2e": {Tool: aws}},
		"知らない flag":                          {"e2e": {Flags: []string{"zone"}, Tool: aws, Run: ok}},
		"共通の flag を Flags に書く":               {"e2e": {Flags: []string{"work"}, Tool: aws, Run: ok}},
		"正しい段と、形の外の段":                        {"e2e": {Tool: aws, Run: ok}, "x/y": {Tool: aws, Run: ok}},
		"道具が無い":                              {"e2e": {Run: ok}},
		"道具が2つの値のどちらでもない":                    {"e2e": {Tool: "terraform,aws", Run: ok}},
		"道具が大文字":                             {"e2e": {Tool: "AWS", Run: ok}},
		"正しい段と、道具の無い段":                       {"e2e": {Tool: terraform, Run: ok}, "deny": {Run: ok}},
		"段の登録を出す目的と同じ名前":                     {"steps": {Tool: aws, Run: ok}},
		"flag の重なり":                          {"e2e": {Flags: []string{"region", "region"}, Tool: aws, Run: ok}},
		"fixture の flag に directory が無い":     {"oob": {Flags: []string{"fixture"}, Tool: terraform, Run: ok}},
		"fixture の flag が無いのに directory を書く": {"oob": {Fixture: "replica", Tool: terraform, Run: ok}},
		"fixture の directory が path を含む":     {"oob": {Flags: []string{"fixture"}, Fixture: "../replica", Tool: terraform, Run: ok}},
	} {
		t.Run(name+"は false", func(t *testing.T) {
			t.Parallel()

			assert.False(t, replica.Registered(steps))
		})
	}
}

func TestArgs_invalid(t *testing.T) {
	t.Parallel()

	valid := replica.Args{Step: "deny", Decl: "decl.json", Run: thisRun, Work: work, Region: region, Resident: residentName, Fixture: fixture}

	t.Run("形に当たる値は空文字", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, valid.Invalid())
		assert.Empty(t, replica.Args{Work: work}.Invalid())
	})

	for name, c := range map[string]struct {
		edit func(a *replica.Args)
		want string
	}{
		"リージョンの名前でない -region": {func(a *replica.Args) { a.Region = "tokyo" }, "-region が"},
		"相対の -work":        {func(a *replica.Args) { a.Work = "work" }, "-work と -fixture は"},
		"空の -work":         {func(a *replica.Args) { a.Work = "" }, "-work と -fixture は"},
		"相対の -fixture":     {func(a *replica.Args) { a.Fixture = "fixture" }, "-work と -fixture は"},
		"記号を含む -resident":  {func(a *replica.Args) { a.Resident = "tabp-x" }, "-resident が"},
		"大文字を含む -resident": {func(a *replica.Args) { a.Resident = "Tabp" }, "-resident が"},
	} {
		t.Run(name+"は、その flag の理由を返す", func(t *testing.T) {
			t.Parallel()

			a := valid
			c.edit(&a)

			assert.True(t, strings.HasPrefix(a.Invalid(), c.want), a.Invalid())
		})
	}
}

func TestIntegrationRoleARN(t *testing.T) {
	t.Parallel()

	const (
		integration = "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration"
		config      = "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration-config"
	)

	t.Run("usecase の検証の role の ARN を受ける", func(t *testing.T) {
		t.Parallel()

		assert.True(t, replica.IntegrationRoleARN(integration, "state-backend"))
		assert.True(t, replica.IntegrationRoleARN("arn:aws-cn:iam::111111111111:role/tabp-sandbox-ci-integration", "image-registry"))
		assert.True(t, replica.IntegrationRoleARN(config, "account-baseline"))
	})

	t.Run("ほかの usecase に割り当てた検証の role の ARN は受けない", func(t *testing.T) {
		t.Parallel()

		assert.False(t, replica.IntegrationRoleARN(integration, "account-baseline"))
		assert.False(t, replica.IntegrationRoleARN(config, "state-backend"))
	})

	t.Run("usecase が空なら、検証の入口が割り当てるどれかの role を受ける", func(t *testing.T) {
		t.Parallel()

		assert.True(t, replica.IntegrationRoleARN(integration, ""))
		assert.True(t, replica.IntegrationRoleARN(config, ""))
		assert.False(t, replica.IntegrationRoleARN("arn:aws:iam::111111111111:role/tabp-sandbox-ci-cleanup", ""))
	})

	for name, arn := range map[string]string{
		"path を持つ":        "arn:aws:iam::111111111111:role/x/tabp-sandbox-ci-integration",
		"アカウントが12桁でない":    "arn:aws:iam::1111:role/tabp-sandbox-ci-integration",
		"sandbox の外の env": "arn:aws:iam::111111111111:role/tabp-dev-ci-integration",
		"role の語が - で終わる": "arn:aws:iam::111111111111:role/tabp-sandbox-ci-integration-",
		"role の語が無い":      "arn:aws:iam::111111111111:role/tabp-sandbox-ci-",
		"iam でない":         "arn:aws:sts::111111111111:role/tabp-sandbox-ci-integration",
	} {
		t.Run(name+"の ARN は受けない", func(t *testing.T) {
			t.Parallel()

			assert.False(t, replica.IntegrationRoleARN(arn, ""))
			assert.False(t, replica.IntegrationRoleARN(arn, "state-backend"))
		})
	}
}
