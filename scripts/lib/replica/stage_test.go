package replica_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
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

// probes は、テストの宣言の probes と同じ集合の段。名前 name の段だけが run を呼ぶ。
func probes(name string, flags []string, run func(*replica.Stage) error) map[string]replica.Step {
	steps := map[string]replica.Step{}

	for _, n := range []string{"backend-write", "e2e", "deny"} {
		steps[n] = replica.Step{Run: func(s *replica.Stage) error {
			s.Report.OK("確かめた")

			return nil
		}}
	}

	steps[name] = replica.Step{Flags: flags, Run: run}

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
		steps["extra"] = replica.Step{Run: ok}

		for _, step := range []string{"extra", "e2e"} {
			assert.Equal(t, 2, replica.Main(tool, steps, commonArgs(step), s.env), step)
			assert.Equal(t, "2\n", string(s.fs.Files[resultPath(step)]), step)
		}

		assert.Contains(t, s.out.String(), "宣言の probes が、"+tool+" の持つ段と違います")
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
		steps["denial"] = replica.Step{Run: ok}

		assert.Equal(t, 2, replica.Main(tool, steps, commonArgs("e2e"), s.env))
		assert.Contains(t, s.out.String(), replica.ErrDeclaration.Error())
		assert.Zero(t, called)
		assert.Equal(t, "2\n", string(s.fs.Files[resultPath("e2e")]))
	})

	t.Run("形に当たらない段の登録を持つ binary は、どの段も呼ばず、結果を書かずに 2", func(t *testing.T) {
		t.Parallel()

		for name, extra := range map[string]replica.Step{
			"../x":  {Run: ok},
			"apply": {Run: ok},
			"typo":  {Flags: []string{"regoin"}, Run: ok},
			"norun": {},
		} {
			s := newStage(t, nil)
			steps := probes("e2e", nil, ok)
			steps[name] = extra

			assert.Equal(t, 2, replica.Main(tool, steps, commonArgs("e2e"), s.env), name)
			assert.Contains(t, s.out.String(), "段の登録が、段の名前か flag の形に当たりません", name)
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

	t.Run("名前が宣言の probes の形で、Run を持ち、flag が region・resident・fixture だけなら true", func(t *testing.T) {
		t.Parallel()

		assert.True(t, replica.Registered(map[string]replica.Step{
			"backend-write": {Flags: []string{"fixture"}, Run: ok}, "deny": {Flags: []string{"region", "resident"}, Run: ok}, "e2e": {Run: ok},
		}))
		assert.True(t, replica.Registered(nil))
	})

	for name, steps := range map[string]map[string]replica.Step{
		"path の区切りを含む名前":       {"../x": {Run: ok}},
		"大文字の名前":               {"E2E": {Run: ok}},
		"空の名前":                 {"": {Run: ok}},
		"検証の driver の段と同じ名前":   {"residue": {Run: ok}},
		"Run が無い":              {"e2e": {}},
		"知らない flag":            {"e2e": {Flags: []string{"regoin"}, Run: ok}},
		"共通の flag を Flags に書く": {"e2e": {Flags: []string{"work"}, Run: ok}},
		"正しい段と、形の外の段":          {"e2e": {Run: ok}, "x/y": {Run: ok}},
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
