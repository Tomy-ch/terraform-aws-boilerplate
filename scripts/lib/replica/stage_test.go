package replica_test

import (
	"bytes"
	"os"
	"path/filepath"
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

// probes は、テストの宣言の probes（backend-write・e2e・deny）と同じ集合の段。名前 name の段だけが run を呼ぶ。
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

func TestMain(t *testing.T) {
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
		assert.Contains(t, s.out.String(), replica.ErrAWS.Error()+": iam get-role\n診断: ")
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
		"Run の無い段":        commonArgs("broken"),
		"共通の flag の欠け":    {"deny", "-decl", "decl.json", "-run", thisRun, "-region", region, "-resident", residentName},
		"段が宣言した flag の欠け": commonArgs("deny", "-region", region),
		"段が宣言しない flag":    commonArgs("deny", "-region", region, "-resident", residentName, "-fixture", fixture),
		"知らない flag":       commonArgs("deny", "-region", region, "-resident", residentName, "-x", "1"),
		"余った引数":           commonArgs("deny", "-region", region, "-resident", residentName, "extra"),
		"形に当たらない値":        commonArgs("deny", "-region", "tokyo", "-resident", residentName),
	} {
		t.Run(name+"は ErrUsage で、空の引数を返す", func(t *testing.T) {
			t.Parallel()

			withBroken := probes("deny", []string{"region", "resident"}, ok)
			withBroken["broken"] = replica.Step{}

			args, _, err := replica.ParseArgs(tool, withBroken, argv)
			require.ErrorIs(t, err, replica.ErrUsage)
			assert.Equal(t, replica.Args{}, args)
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

	for name, edit := range map[string]func(a *replica.Args){
		"リージョンの名前でない -region": func(a *replica.Args) { a.Region = "tokyo" },
		"相対の -work":       func(a *replica.Args) { a.Work = "work" },
		"相対の -fixture":    func(a *replica.Args) { a.Fixture = "fixture" },
		"記号を含む -resident": func(a *replica.Args) { a.Resident = "tabp-x" },
	} {
		t.Run(name+"は理由を返す", func(t *testing.T) {
			t.Parallel()

			a := valid
			edit(&a)

			assert.NotEmpty(t, a.Invalid())
		})
	}
}
